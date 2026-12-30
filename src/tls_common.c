#include "tls_common.h"

#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <netdb.h>
#include <netinet/in.h>
#include <openssl/err.h>
#include <openssl/rand.h>
#include <openssl/x509v3.h>
#include <poll.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <time.h>
#include <unistd.h>

void pq_init(void) {
  /* OpenSSL 3 initializes automatically; keep explicit for clarity. */
  OPENSSL_init_ssl(0, NULL);
}

void pq_print_errors(const char *prefix) {
  unsigned long err = ERR_get_error();
  if (err == 0) {
    fprintf(stderr, "%s: no OpenSSL error detail\n", prefix);
    return;
  }
  do {
    char buf[256];
    ERR_error_string_n(err, buf, sizeof(buf));
    fprintf(stderr, "%s: %s\n", prefix, buf);
    err = ERR_get_error();
  } while (err != 0);
}

const char *pq_env(const char *name, const char *def) {
  const char *v = getenv(name);
  return (v != NULL && v[0] != '\0') ? v : def;
}

SSL_CTX *pq_make_ctx(int is_server, const char *cert_file, const char *key_file,
                     const char *ca_file, const char *groups) {
  SSL_CTX *ctx;
  const SSL_METHOD *method = is_server ? TLS_server_method() : TLS_client_method();
  ctx = SSL_CTX_new(method);
  if (ctx == NULL) {
    pq_print_errors("SSL_CTX_new");
    return NULL;
  }
  if (SSL_CTX_set_min_proto_version(ctx, TLS1_3_VERSION) != 1 ||
      SSL_CTX_set_max_proto_version(ctx, TLS1_3_VERSION) != 1) {
    pq_print_errors("set TLS 1.3 version bounds");
    SSL_CTX_free(ctx);
    return NULL;
  }
  SSL_CTX_set_options(ctx, SSL_OP_NO_TICKET | SSL_OP_NO_COMPRESSION);
  SSL_CTX_set_session_cache_mode(ctx, SSL_SESS_CACHE_OFF);
  if (!is_server) {
    SSL_CTX_set_session_cache_mode(ctx, SSL_SESS_CACHE_OFF);
    SSL_CTX_set_num_tickets(ctx, 0);
  } else {
    SSL_CTX_set_num_tickets(ctx, 0);
  }
  if (groups == NULL || groups[0] == '\0') {
    fprintf(stderr, "group list is required (X25519 or X25519MLKEM768)\n");
    SSL_CTX_free(ctx);
    return NULL;
  }
  if (SSL_CTX_set1_groups_list(ctx, groups) != 1) {
    fprintf(stderr, "failed to set group list '%s'\n", groups);
    pq_print_errors("SSL_CTX_set1_groups_list");
    SSL_CTX_free(ctx);
    return NULL;
  }
  if (is_server) {
    if (cert_file == NULL || key_file == NULL) {
      fprintf(stderr, "server certificate and key are required\n");
      SSL_CTX_free(ctx);
      return NULL;
    }
    if (SSL_CTX_use_certificate_chain_file(ctx, cert_file) != 1) {
      fprintf(stderr, "failed to load certificate '%s'\n", cert_file);
      pq_print_errors("SSL_CTX_use_certificate_chain_file");
      SSL_CTX_free(ctx);
      return NULL;
    }
    if (SSL_CTX_use_PrivateKey_file(ctx, key_file, SSL_FILETYPE_PEM) != 1) {
      fprintf(stderr, "failed to load private key '%s'\n", key_file);
      pq_print_errors("SSL_CTX_use_PrivateKey_file");
      SSL_CTX_free(ctx);
      return NULL;
    }
    if (SSL_CTX_check_private_key(ctx) != 1) {
      fprintf(stderr, "private key does not match certificate\n");
      pq_print_errors("SSL_CTX_check_private_key");
      SSL_CTX_free(ctx);
      return NULL;
    }
    SSL_CTX_set_verify(ctx, SSL_VERIFY_NONE, NULL);
  } else {
    if (ca_file == NULL) {
      fprintf(stderr, "CA file is required for strict peer verification\n");
      SSL_CTX_free(ctx);
      return NULL;
    }
    if (SSL_CTX_load_verify_locations(ctx, ca_file, NULL) != 1) {
      fprintf(stderr, "failed to load CA file '%s'\n", ca_file);
      pq_print_errors("SSL_CTX_load_verify_locations");
      SSL_CTX_free(ctx);
      return NULL;
    }
    SSL_CTX_set_verify(ctx, SSL_VERIFY_PEER, NULL);
    SSL_CTX_set_verify_depth(ctx, 4);
  }
  return ctx;
}

/* Opt-in only: default context keeps tickets and session cache disabled. */
int pq_ctx_enable_server_tickets(SSL_CTX *ctx) {
  SSL_CTX_clear_options(ctx, SSL_OP_NO_TICKET);
  SSL_CTX_set_session_cache_mode(ctx, SSL_SESS_CACHE_SERVER);
  if (SSL_CTX_set_num_tickets(ctx, 2) != 1) {
    pq_print_errors("SSL_CTX_set_num_tickets");
    return -1;
  }
  return 0;
}

int pq_ctx_enable_client_resumption(SSL_CTX *ctx) {
  SSL_CTX_clear_options(ctx, SSL_OP_NO_TICKET);
  SSL_CTX_set_session_cache_mode(ctx, SSL_SESS_CACHE_CLIENT);
  return 0;
}

int pq_ssl_set_peer(SSL *ssl, const char *server_name) {
  if (server_name == NULL || server_name[0] == '\0') {
    fprintf(stderr, "server name is required for hostname verification\n");
    return -1;
  }
  if (SSL_set_tlsext_host_name(ssl, server_name) != 1) {
    pq_print_errors("SSL_set_tlsext_host_name");
    return -1;
  }
  X509_VERIFY_PARAM *param = SSL_get0_param(ssl);
  X509_VERIFY_PARAM_set_hostflags(param, X509_CHECK_FLAG_NO_PARTIAL_WILDCARDS);
  if (X509_VERIFY_PARAM_set1_host(param, server_name, 0) != 1) {
    pq_print_errors("X509_VERIFY_PARAM_set1_host");
    return -1;
  }
  return 0;
}

int pq_observe_group(SSL *ssl, char *group_out, size_t group_len,
                     char *version_out, size_t version_len) {
  int nid = SSL_get_negotiated_group(ssl);
  if (nid <= 0) {
    fprintf(stderr, "no negotiated group available on SSL object\n");
    return -1;
  }
  const char *name = SSL_group_to_name(ssl, nid);
  if (name == NULL || name[0] == '\0') {
    fprintf(stderr, "negotiated group NID %d has no name\n", nid);
    return -1;
  }
  const char *ver = SSL_get_version(ssl);
  if (ver == NULL || ver[0] == '\0') {
    fprintf(stderr, "no TLS version available on SSL object\n");
    return -1;
  }
  if (strlen(name) >= group_len || strlen(ver) >= version_len) {
    fprintf(stderr, "observed group/version buffer too small\n");
    return -1;
  }
  strcpy(group_out, name);
  strcpy(version_out, ver);
  return 0;
}

void pq_uuid4(char out[PQ_REQUEST_ID_LEN + 1]) {
  unsigned char b[16];
  if (RAND_bytes(b, sizeof(b)) != 1) {
    fprintf(stderr, "RAND_bytes failed\n");
    exit(1);
  }
  b[6] = (unsigned char)((b[6] & 0x0f) | 0x40);
  b[8] = (unsigned char)((b[8] & 0x3f) | 0x80);
  snprintf(out, PQ_REQUEST_ID_LEN + 1,
           "%02x%02x%02x%02x-%02x%02x-%02x%02x-%02x%02x-%02x%02x%02x%02x%02x%02x",
           b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7], b[8], b[9], b[10],
           b[11], b[12], b[13], b[14], b[15]);
}

static int is_hex(char c) {
  return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') ||
         (c >= 'A' && c <= 'F');
}

int pq_valid_uuid(const char *s) {
  if (s == NULL || strlen(s) != PQ_REQUEST_ID_LEN) return 0;
  for (int i = 0; i < PQ_REQUEST_ID_LEN; i++) {
    if (i == 8 || i == 13 || i == 18 || i == 23) {
      if (s[i] != '-') return 0;
    } else if (!is_hex(s[i])) {
      return 0;
    }
  }
  return 1;
}

typedef struct {
  char *buf;
  size_t cap;
  size_t len;
} jbuf_t;

static void jb_puts(jbuf_t *j, const char *s) {
  while (*s != '\0' && j->len + 1 < j->cap) j->buf[j->len++] = *s++;
  j->buf[j->len] = '\0';
}

static void jb_putc(jbuf_t *j, char c) {
  if (j->len + 1 < j->cap) {
    j->buf[j->len++] = c;
    j->buf[j->len] = '\0';
  }
}

static void jb_put_json_string(jbuf_t *j, const char *s) {
  jb_putc(j, '"');
  for (; s != NULL && *s != '\0'; s++) {
    unsigned char c = (unsigned char)*s;
    if (c == '"' || c == '\\') {
      jb_putc(j, '\\');
      jb_putc(j, (char)c);
    } else if (c < 0x20 || c >= 0x7f) {
      char esc[8];
      snprintf(esc, sizeof(esc), "\\u%04x", c);
      jb_puts(j, esc);
    } else {
      jb_putc(j, (char)c);
    }
  }
  jb_putc(j, '"');
}

static void jb_field_str(jbuf_t *j, const char *key, const char *val) {
  if (val == NULL) return;
  jb_putc(j, ',');
  jb_put_json_string(j, key);
  jb_putc(j, ':');
  jb_put_json_string(j, val);
}

static void jb_field_nullable(jbuf_t *j, const char *key, const char *val) {
  jb_putc(j, ',');
  jb_put_json_string(j, key);
  jb_putc(j, ':');
  if (val == NULL) {
    jb_puts(j, "null");
  } else {
    jb_put_json_string(j, val);
  }
}

int pq_emit_event(const pq_event_t *ev) {
  char ts[32];
  time_t now = time(NULL);
  struct tm tmv;
  gmtime_r(&now, &tmv);
  strftime(ts, sizeof(ts), "%Y-%m-%dT%H:%M:%SZ", &tmv);

  char buf[2048];
  jbuf_t j = {buf, sizeof(buf), 0};
  buf[0] = '\0';
  jb_puts(&j, "{\"schema\":\"pqcutover.event.v1\"");
  jb_field_str(&j, "event_type", ev->event_type);
  jb_field_nullable(&j, "hop", ev->hop);
  jb_field_str(&j, "side", ev->side);
  jb_field_nullable(&j, "from", ev->from);
  jb_field_nullable(&j, "to", ev->to);
  jb_field_nullable(&j, "request_id", ev->request_id);
  jb_field_nullable(&j, "observation_id", ev->observation_id);
  jb_field_nullable(&j, "tls_version", ev->tls_version);
  jb_field_nullable(&j, "group", ev->group);
  if (ev->session_reused != NULL &&
      (strcmp(ev->session_reused, "true") == 0 ||
       strcmp(ev->session_reused, "false") == 0)) {
    jb_puts(&j, ",\"session_reused\":");
    jb_puts(&j, ev->session_reused);
  }
  jb_field_nullable(&j, "stage", ev->stage);
  jb_field_nullable(&j, "reason", ev->reason);
  jb_field_str(&j, "observed_at", ts);
  jb_puts(&j, "}\n");

  size_t off = 0;
  while (off < j.len) {
    ssize_t w = write(STDOUT_FILENO, buf + off, j.len - off);
    if (w < 0) {
      if (errno == EINTR) continue;
      return -1;
    }
    off += (size_t)w;
  }
  return 0;
}

int pq_set_timeout(int fd, int timeout_ms) {
  struct timeval tv;
  tv.tv_sec = timeout_ms / 1000;
  tv.tv_usec = (timeout_ms % 1000) * 1000;
  if (setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv)) != 0) return -1;
  if (setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv)) != 0) return -1;
  return 0;
}

int pq_connect_tcp(const char *host, const char *port, int timeout_ms) {
  struct addrinfo hints;
  struct addrinfo *res = NULL;
  memset(&hints, 0, sizeof(hints));
  hints.ai_family = AF_UNSPEC;
  hints.ai_socktype = SOCK_STREAM;
  int rc = getaddrinfo(host, port, &hints, &res);
  if (rc != 0) {
    fprintf(stderr, "resolve %s:%s failed: %s\n", host, port, gai_strerror(rc));
    return -1;
  }
  int fd = -1;
  for (struct addrinfo *ai = res; ai != NULL; ai = ai->ai_next) {
    fd = socket(ai->ai_family, ai->ai_socktype, ai->ai_protocol);
    if (fd < 0) continue;
    int flags = fcntl(fd, F_GETFL, 0);
    if (flags >= 0) fcntl(fd, F_SETFL, flags | O_NONBLOCK);
    int c = connect(fd, ai->ai_addr, ai->ai_addrlen);
    if (c != 0 && errno == EINPROGRESS) {
      struct pollfd pfd;
      pfd.fd = fd;
      pfd.events = POLLOUT;
      pfd.revents = 0;
      int pr = poll(&pfd, 1, timeout_ms);
      if (pr > 0) {
        int soerr = 0;
        socklen_t slen = sizeof(soerr);
        if (getsockopt(fd, SOL_SOCKET, SO_ERROR, &soerr, &slen) == 0 && soerr == 0) {
          c = 0;
        } else {
          c = -1;
          errno = soerr;
        }
      } else {
        c = -1;
        errno = (pr == 0) ? ETIMEDOUT : errno;
      }
    }
    if (c == 0) {
      if (flags >= 0) fcntl(fd, F_SETFL, flags & ~O_NONBLOCK);
      if (pq_set_timeout(fd, timeout_ms) != 0) {
        close(fd);
        fd = -1;
        continue;
      }
      break;
    }
    close(fd);
    fd = -1;
  }
  freeaddrinfo(res);
  if (fd < 0) {
    fprintf(stderr, "connect %s:%s failed: %s\n", host, port, strerror(errno));
  }
  return fd;
}

int pq_listen_tcp(const char *bind_addr, const char *port, int backlog) {
  struct addrinfo hints;
  struct addrinfo *res = NULL;
  memset(&hints, 0, sizeof(hints));
  hints.ai_family = AF_INET;
  hints.ai_socktype = SOCK_STREAM;
  hints.ai_flags = AI_PASSIVE;
  const char *node = (bind_addr != NULL && bind_addr[0] != '\0') ? bind_addr : NULL;
  int rc = getaddrinfo(node, port, &hints, &res);
  if (rc != 0) {
    fprintf(stderr, "resolve bind %s:%s failed: %s\n",
            node ? node : "0.0.0.0", port, gai_strerror(rc));
    return -1;
  }
  int fd = -1;
  for (struct addrinfo *ai = res; ai != NULL; ai = ai->ai_next) {
    fd = socket(ai->ai_family, ai->ai_socktype, ai->ai_protocol);
    if (fd < 0) continue;
    int one = 1;
    setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
    if (bind(fd, ai->ai_addr, ai->ai_addrlen) == 0 && listen(fd, backlog) == 0) break;
    close(fd);
    fd = -1;
  }
  freeaddrinfo(res);
  if (fd < 0) {
    fprintf(stderr, "listen %s:%s failed: %s\n",
            node ? node : "0.0.0.0", port, strerror(errno));
  }
  return fd;
}

int pq_ssl_write_all(SSL *ssl, const void *buf, size_t len) {
  size_t off = 0;
  while (off < len) {
    int chunk = (len - off > 16384) ? 16384 : (int)(len - off);
    int w = SSL_write(ssl, (const char *)buf + off, chunk);
    if (w <= 0) {
      pq_print_errors("SSL_write");
      return -1;
    }
    off += (size_t)w;
  }
  return 0;
}

/* Returns 0 on success, negative on malformed/oversized/duplicate header,
 * -1 on read failure/timeout. */
static int find_content_length(const char *buf, size_t header_len, long *cl_out) {
  if (header_len < 4) return -3;
  size_t pos = 0;
  while (pos + 1 < header_len && !(buf[pos] == '\r' && buf[pos + 1] == '\n')) pos++;
  if (pos + 2 > header_len) return -3;
  pos += 2;
  size_t headers_end = header_len - 2; /* points at the final blank CRLF */
  int found = 0;
  long cl = 0;
  while (pos < headers_end) {
    size_t line_end = pos;
    while (line_end + 1 < headers_end && !(buf[line_end] == '\r' && buf[line_end + 1] == '\n')) {
      line_end++;
    }
    if (line_end + 2 > headers_end) return -3;
    size_t len = line_end - pos;
    if (len == 0) break;
    const char *line = buf + pos;
    size_t colon = 0;
    while (colon < len && line[colon] != ':') colon++;
    if (colon == 0 || colon == len) return -3;
    if (colon == 17 && strncasecmp(line, "Transfer-Encoding", 17) == 0) return -4;
    if (colon == 14 && strncasecmp(line, "Content-Length", 14) == 0) {
      if (found) return -2;
      found = 1;
      size_t v = colon + 1;
      while (v < len && (line[v] == ' ' || line[v] == '\t')) v++;
      if (v >= len) return -3;
      for (; v < len; v++) {
        if (line[v] < '0' || line[v] > '9') return -3;
        cl = cl * 10 + (line[v] - '0');
        if (cl > 100000) return -3;
      }
    }
    pos = line_end + 2;
  }
  if (!found) return -1;
  *cl_out = cl;
  return 0;
}

int pq_ssl_read_http(SSL *ssl, char *out, size_t out_cap, size_t *total_out,
                     size_t *header_len_out) {
  size_t used = 0;
  int have_headers = 0;
  size_t header_len = 0;
  while (!have_headers) {
    if (used >= out_cap) return -2;
    if (used >= PQ_MAX_HEADER) return -2;
    int r = SSL_read(ssl, out + used, (int)(out_cap - used));
    if (r <= 0) return -1;
    size_t scan_from = (used >= 3) ? used - 3 : 0;
    used += (size_t)r;
    for (size_t i = scan_from; i + 4 <= used; i++) {
      if (memcmp(out + i, "\r\n\r\n", 4) == 0) {
        header_len = i + 4;
        have_headers = 1;
        break;
      }
    }
    if (!have_headers && used > PQ_MAX_HEADER) return -2;
  }
  long cl = 0;
  int rc = find_content_length(out, header_len, &cl);
  if (rc != 0) return rc;
  if (cl < 0 || cl > PQ_MAX_BODY) return -2;
  if (header_len + (size_t)cl > out_cap) return -2;
  size_t total = header_len + (size_t)cl;
  while (used < total) {
    int r = SSL_read(ssl, out + used, (int)(total - used));
    if (r <= 0) return -1;
    used += (size_t)r;
  }
  *total_out = total;
  *header_len_out = header_len;
  return 0;
}

static const char *line_value(const char *line, size_t len, size_t colon,
                              size_t *vlen) {
  size_t v = colon + 1;
  while (v < len && (line[v] == ' ' || line[v] == '\t')) v++;
  size_t e = len;
  while (e > v && (line[e - 1] == ' ' || line[e - 1] == '\t')) e--;
  *vlen = e - v;
  return line + v;
}

int pq_parse_request(char *buf, size_t total, size_t header_len,
                     pq_request_t *out, const char **reason) {
  memset(out, 0, sizeof(*out));
  if (header_len < 4 || total < header_len) {
    *reason = "malformed_request";
    return -1;
  }
  size_t line_end = 0;
  while (line_end + 1 < header_len && !(buf[line_end] == '\r' && buf[line_end + 1] == '\n')) {
    line_end++;
  }
  if (line_end + 2 > header_len) {
    *reason = "malformed_request_line";
    return -1;
  }
  if (line_end != 20 || memcmp(buf, "POST /probe HTTP/1.1", 20) != 0) {
    *reason = "bad_request_line";
    return -1;
  }
  int have_host = 0, have_id = 0, have_cl = 0, have_conn = 0;
  long declared_cl = -1;
  size_t pos = line_end + 2;
  size_t headers_end = header_len - 2;
  while (pos < headers_end) {
    size_t le = pos;
    while (le + 1 < headers_end && !(buf[le] == '\r' && buf[le + 1] == '\n')) le++;
    if (le + 2 > headers_end) {
      *reason = "malformed_header";
      return -1;
    }
    size_t len = le - pos;
    if (len == 0) {
      *reason = "malformed_header";
      return -1;
    }
    const char *line = buf + pos;
    if (line[0] == ' ' || line[0] == '\t') {
      *reason = "obs_fold_not_allowed";
      return -1;
    }
    size_t colon = 0;
    while (colon < len && line[colon] != ':') colon++;
    if (colon == 0 || colon == len) {
      *reason = "malformed_header";
      return -1;
    }
    for (size_t i = 0; i < colon; i++) {
      unsigned char c = (unsigned char)line[i];
      if (c <= 0x20 || c >= 0x7f) {
        *reason = "malformed_header_name";
        return -1;
      }
    }
    size_t vlen = 0;
    const char *val = line_value(line, len, colon, &vlen);
    if (vlen == 0 || vlen > 128) {
      *reason = "malformed_header_value";
      return -1;
    }
    for (size_t i = 0; i < vlen; i++) {
      unsigned char c = (unsigned char)val[i];
      if (c < 0x20 || c >= 0x7f) {
        *reason = "malformed_header_value";
        return -1;
      }
    }
    if (colon == 4 && strncasecmp(line, "Host", 4) == 0) {
      if (have_host) {
        *reason = "duplicate_header";
        return -1;
      }
      have_host = 1;
    } else if (colon == 12 && strncasecmp(line, "X-Request-ID", 12) == 0) {
      if (have_id) {
        *reason = "duplicate_request_id";
        return -1;
      }
      if (vlen != PQ_REQUEST_ID_LEN || val[PQ_REQUEST_ID_LEN] != '\0') {
        char tmp[64];
        if (vlen >= sizeof(tmp)) {
          *reason = "invalid_request_id";
          return -1;
        }
        memcpy(tmp, val, vlen);
        tmp[vlen] = '\0';
        if (!pq_valid_uuid(tmp)) {
          *reason = "invalid_request_id";
          return -1;
        }
        memcpy(out->request_id, tmp, vlen + 1);
      } else {
        memcpy(out->request_id, val, PQ_REQUEST_ID_LEN);
        out->request_id[PQ_REQUEST_ID_LEN] = '\0';
        if (!pq_valid_uuid(out->request_id)) {
          *reason = "invalid_request_id";
          return -1;
        }
      }
      have_id = 1;
    } else if (colon == 14 && strncasecmp(line, "Content-Length", 14) == 0) {
      if (have_cl) {
        *reason = "duplicate_header";
        return -1;
      }
      have_cl = 1;
      declared_cl = 0;
      for (size_t i = 0; i < vlen; i++) {
        if (val[i] < '0' || val[i] > '9') {
          *reason = "invalid_content_length";
          return -1;
        }
        declared_cl = declared_cl * 10 + (val[i] - '0');
        if (declared_cl > PQ_MAX_BODY) {
          *reason = "body_too_large";
          return -1;
        }
      }
    } else if (colon == 10 && strncasecmp(line, "Connection", 10) == 0) {
      if (have_conn) {
        *reason = "duplicate_header";
        return -1;
      }
      have_conn = 1;
      if (vlen != 5 || strncasecmp(val, "close", 5) != 0) {
        *reason = "bad_connection_header";
        return -1;
      }
    } else {
      *reason = "unknown_header";
      return -1;
    }
    pos = le + 2;
  }
  if (!have_id) {
    *reason = "missing_request_id";
    return -1;
  }
  if (!have_host) {
    *reason = "missing_host";
    return -1;
  }
  if (!have_cl) {
    *reason = "missing_content_length";
    return -1;
  }
  if (declared_cl < 0 || (size_t)declared_cl != total - header_len) {
    *reason = "content_length_mismatch";
    return -1;
  }
  if ((size_t)declared_cl < 1 || (size_t)declared_cl > PQ_MAX_BODY) {
    *reason = "invalid_body_length";
    return -1;
  }
  out->body_len = (size_t)declared_cl;
  memcpy(out->body, buf + header_len, out->body_len);
  out->body[out->body_len] = '\0';

  char expected[PQ_MAX_BODY + 16];
  int n = snprintf(expected, sizeof(expected), "PQPROBE %s", out->request_id);
  if (n < 0 || (size_t)n != out->body_len || memcmp(expected, out->body, out->body_len) != 0) {
    *reason = "request_id_body_mismatch";
    return -1;
  }
  return 0;
}

int pq_parse_response(const char *buf, size_t total, size_t header_len,
                      int *status_out, const char **body, size_t *body_len,
                      const char **reason) {
  *status_out = 0;
  *body = NULL;
  *body_len = 0;
  if (header_len < 4 || total < header_len) {
    *reason = "malformed_response";
    return -1;
  }
  if (header_len < 12 || memcmp(buf, "HTTP/1.1 ", 9) != 0) {
    *reason = "bad_status_line";
    return -1;
  }
  int code = 0;
  for (int i = 9; i < 12; i++) {
    if (buf[i] < '0' || buf[i] > '9') {
      *reason = "bad_status_line";
      return -1;
    }
    code = code * 10 + (buf[i] - '0');
  }
  if (buf[12] != ' ' && buf[12] != '\r') {
    *reason = "bad_status_line";
    return -1;
  }
  size_t line_end = 0;
  while (line_end + 1 < header_len && !(buf[line_end] == '\r' && buf[line_end + 1] == '\n')) {
    line_end++;
  }
  if (line_end + 2 > header_len) {
    *reason = "bad_status_line";
    return -1;
  }
  size_t pos = line_end + 2;
  size_t headers_end = header_len - 2;
  int have_cl = 0, have_ct = 0, have_conn = 0;
  long declared_cl = -1;
  while (pos < headers_end) {
    size_t le = pos;
    while (le + 1 < headers_end && !(buf[le] == '\r' && buf[le + 1] == '\n')) le++;
    if (le + 2 > headers_end) {
      *reason = "malformed_response_header";
      return -1;
    }
    size_t len = le - pos;
    if (len == 0) break;
    const char *line = buf + pos;
    size_t colon = 0;
    while (colon < len && line[colon] != ':') colon++;
    if (colon == 0 || colon == len) {
      *reason = "malformed_response_header";
      return -1;
    }
    size_t vlen = 0;
    const char *val = line_value(line, len, colon, &vlen);
    if (colon == 14 && strncasecmp(line, "Content-Length", 14) == 0) {
      if (have_cl) {
        *reason = "duplicate_header";
        return -1;
      }
      have_cl = 1;
      declared_cl = 0;
      if (vlen == 0) {
        *reason = "invalid_content_length";
        return -1;
      }
      for (size_t i = 0; i < vlen; i++) {
        if (val[i] < '0' || val[i] > '9') {
          *reason = "invalid_content_length";
          return -1;
        }
        declared_cl = declared_cl * 10 + (val[i] - '0');
        if (declared_cl > PQ_MAX_BODY) {
          *reason = "body_too_large";
          return -1;
        }
      }
    } else if (colon == 12 && strncasecmp(line, "Content-Type", 12) == 0) {
      if (have_ct) {
        *reason = "duplicate_header";
        return -1;
      }
      have_ct = 1;
    } else if (colon == 10 && strncasecmp(line, "Connection", 10) == 0) {
      if (have_conn) {
        *reason = "duplicate_header";
        return -1;
      }
      have_conn = 1;
    } else if (colon == 6 && strncasecmp(line, "Server", 6) == 0) {
      /* Common HTTP/1.1 header sent by real proxies such as nginx. */
    } else if (colon == 4 && strncasecmp(line, "Date", 4) == 0) {
      /* Common HTTP/1.1 header sent by real proxies such as nginx. */
    } else {
      *reason = "unknown_response_header";
      return -1;
    }
    pos = le + 2;
  }
  if (!have_cl) {
    *reason = "missing_content_length";
    return -1;
  }
  if ((size_t)declared_cl != total - header_len) {
    *reason = "content_length_mismatch";
    return -1;
  }
  *status_out = code;
  *body = buf + header_len;
  *body_len = (size_t)declared_cl;
  return 0;
}

int pq_build_request(const char *host, const char *request_id,
                     const char *id_header_mode, char *out, size_t out_cap,
                     size_t *out_len) {
  const char *mode = (id_header_mode != NULL && id_header_mode[0] != '\0')
                         ? id_header_mode
                         : "normal";
  char body_id[PQ_REQUEST_ID_LEN + 1];
  strcpy(body_id, request_id);
  if (strcmp(mode, "mismatch-body") == 0) {
    body_id[0] = (body_id[0] == '0') ? '1' : '0';
  }
  char id_header[160];
  if (strcmp(mode, "missing") == 0) {
    id_header[0] = '\0';
  } else if (strcmp(mode, "duplicate") == 0) {
    snprintf(id_header, sizeof(id_header),
             "X-Request-ID: %s\r\nX-Request-ID: %s\r\n", request_id, request_id);
  } else {
    snprintf(id_header, sizeof(id_header), "X-Request-ID: %s\r\n", request_id);
  }
  char body[PQ_MAX_BODY + 1];
  int blen = snprintf(body, sizeof(body), "PQPROBE %s", body_id);
  if (blen < 0) return -1;
  int n = snprintf(out, out_cap,
                   "POST /probe HTTP/1.1\r\nHost: %s\r\n%sContent-Length: %d\r\n"
                   "Connection: close\r\n\r\n%s",
                   host, id_header, blen, body);
  if (n < 0 || (size_t)n >= out_cap) return -1;
  *out_len = (size_t)n;
  return 0;
}

size_t pq_build_response(int status, const char *reason, const char *body,
                         size_t body_len, char *out, size_t out_cap) {
  int n = snprintf(out, out_cap,
                   "HTTP/1.1 %d %s\r\nContent-Type: text/plain\r\n"
                   "Content-Length: %zu\r\nConnection: close\r\n\r\n",
                   status, reason, body_len);
  if (n < 0 || (size_t)n >= out_cap) return 0;
  size_t total = (size_t)n;
  if (body_len > 0) {
    if (total + body_len >= out_cap) return 0;
    memcpy(out + total, body, body_len);
    total += body_len;
  }
  return total;
}
