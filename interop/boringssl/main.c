/* BoringSSL peer for the cross-library interop probes.
 * One-shot client or server on loopback, strict verification, TLS 1.3 only,
 * fresh connection, actual negotiated group read from the request socket. */
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <netdb.h>
#include <netinet/in.h>
#include <openssl/err.h>
#include <openssl/rand.h>
#include <openssl/ssl.h>
#include <openssl/x509.h>
#include <poll.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <time.h>
#include <unistd.h>

#ifndef BORINGSSL_PIN_COMMIT
#define BORINGSSL_PIN_COMMIT "unknown"
#endif

#define INTEROP_SCHEMA "pqcutover.interop.event.v1"
#define STACK_NAME "boringssl"
#define PQ_MAX_HEADER 8192
#define PQ_MAX_BODY 512
#define PQ_HTTP_CAP (PQ_MAX_HEADER + PQ_MAX_BODY)
#define PQ_REQUEST_ID_LEN 36

typedef struct {
  char request_id[PQ_REQUEST_ID_LEN + 1];
  char body[PQ_MAX_BODY + 1];
  size_t body_len;
} pq_request_t;

static const char *env_or(const char *name, const char *def) {
  const char *v = getenv(name);
  return (v != NULL && v[0] != '\0') ? v : def;
}

static int get_timeout_ms(void) {
  int timeout_ms = atoi(env_or("PQ_TIMEOUT_MS", "5000"));
  if (timeout_ms < 100 || timeout_ms > 60000) timeout_ms = 5000;
  return timeout_ms;
}

static long long now_ms(void) {
  struct timespec ts;
  clock_gettime(CLOCK_MONOTONIC, &ts);
  return (long long)ts.tv_sec * 1000 + (long long)(ts.tv_nsec / 1000000);
}

static void utc_now(char *out, size_t cap) {
  time_t now = time(NULL);
  struct tm tmv;
  gmtime_r(&now, &tmv);
  strftime(out, cap, "%Y-%m-%dT%H:%M:%SZ", &tmv);
}

typedef struct {
  char buf[1024];
  size_t len;
} ectx_t;

static void eb_puts(ectx_t *e, const char *s) {
  while (s != NULL && *s != '\0' && e->len + 1 < sizeof(e->buf)) {
    e->buf[e->len++] = *s++;
  }
  e->buf[e->len] = '\0';
}

static void eb_json(ectx_t *e, const char *s) {
  eb_puts(e, "\"");
  for (const char *p = s; p != NULL && *p != '\0'; p++) {
    unsigned char c = (unsigned char)*p;
    if (c == '"' || c == '\\') {
      char t[3] = {'\\', (char)c, '\0'};
      eb_puts(e, t);
    } else if (c < 0x20 || c >= 0x7f) {
      char t[8];
      snprintf(t, sizeof(t), "\\u%04x", c);
      eb_puts(e, t);
    } else {
      char t[2] = {(char)c, '\0'};
      eb_puts(e, t);
    }
  }
  eb_puts(e, "\"");
}

static void eb_kv(ectx_t *e, const char *key, const char *val) {
  if (val == NULL) return;
  eb_puts(e, ",");
  eb_json(e, key);
  eb_puts(e, ":");
  eb_json(e, val);
}

static void emit_line(const char *event_type, const char *side,
                      const char *request_id, const char *observation_id,
                      const char *tls_version, const char *group,
                      const char *stage, const char *reason) {
  char ts[32];
  utc_now(ts, sizeof(ts));
  ectx_t e;
  e.len = 0;
  e.buf[0] = '\0';
  eb_puts(&e, "{\"schema\":\"");
  eb_puts(&e, INTEROP_SCHEMA);
  eb_puts(&e, "\",\"event_type\":");
  eb_json(&e, event_type);
  eb_puts(&e, ",\"side\":");
  eb_json(&e, side);
  eb_puts(&e, ",\"stack\":\"");
  eb_puts(&e, STACK_NAME);
  eb_puts(&e, "\"");
  eb_kv(&e, "request_id", request_id);
  eb_kv(&e, "observation_id", observation_id);
  eb_kv(&e, "tls_version", tls_version);
  eb_kv(&e, "group", group);
  eb_kv(&e, "stage", stage);
  eb_kv(&e, "reason", reason);
  eb_puts(&e, ",\"observed_at\":");
  eb_json(&e, ts);
  eb_puts(&e, "}\n");

  size_t off = 0;
  while (off < e.len) {
    ssize_t w = write(STDOUT_FILENO, e.buf + off, e.len - off);
    if (w < 0) {
      if (errno == EINTR) continue;
      break;
    }
    if (w == 0) break;
    off += (size_t)w;
  }
}

static void emit_error(const char *side, const char *request_id,
                       const char *stage, const char *reason) {
  emit_line("transport_error", side, request_id, NULL, NULL, NULL, stage,
            reason);
}

static void emit_observation(const char *side, const char *request_id,
                             const char *observation_id, const char *version,
                             const char *group) {
  emit_line("handshake_observation", side, request_id, observation_id, version,
            group, NULL, NULL);
}

static int is_hex(char c) {
  return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') ||
         (c >= 'A' && c <= 'F');
}

static int valid_uuid(const char *s) {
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

static int new_uuid(char out[PQ_REQUEST_ID_LEN + 1]) {
  unsigned char b[16];
  if (RAND_bytes(b, sizeof(b)) != 1) return -1;
  b[6] = (unsigned char)((b[6] & 0x0f) | 0x40);
  b[8] = (unsigned char)((b[8] & 0x3f) | 0x80);
  snprintf(out, PQ_REQUEST_ID_LEN + 1,
           "%02x%02x%02x%02x-%02x%02x-%02x%02x-%02x%02x-%02x%02x%02x%02x%02x%02x",
           b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7], b[8], b[9], b[10],
           b[11], b[12], b[13], b[14], b[15]);
  return 0;
}

static int parse_groups(const char *spec, uint16_t *ids, size_t max_ids) {
  if (spec == NULL || spec[0] == '\0') return -1;
  char copy[256];
  if (strlen(spec) >= sizeof(copy)) return -1;
  strcpy(copy, spec);
  size_t count = 0;
  char *save = NULL;
  for (char *tok = strtok_r(copy, ":", &save); tok != NULL;
       tok = strtok_r(NULL, ":", &save)) {
    uint16_t id;
    if (strcmp(tok, "X25519") == 0) {
      id = SSL_GROUP_X25519;
    } else if (strcmp(tok, "X25519MLKEM768") == 0) {
      id = SSL_GROUP_X25519_MLKEM768;
    } else {
      return -1;
    }
    for (size_t i = 0; i < count; i++) {
      if (ids[i] == id) return -1;
    }
    if (count >= max_ids) return -1;
    ids[count++] = id;
  }
  return count > 0 ? (int)count : -1;
}

static int set_timeout(int fd, int timeout_ms) {
  struct timeval tv;
  tv.tv_sec = timeout_ms / 1000;
  tv.tv_usec = (timeout_ms % 1000) * 1000;
  if (setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv)) != 0) return -1;
  if (setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv)) != 0) return -1;
  return 0;
}

static int connect_tcp(const char *host, const char *port, int timeout_ms) {
  struct addrinfo hints;
  struct addrinfo *res = NULL;
  memset(&hints, 0, sizeof(hints));
  hints.ai_family = AF_UNSPEC;
  hints.ai_socktype = SOCK_STREAM;
  int rc = getaddrinfo(host, port, &hints, &res);
  if (rc != 0) {
    fprintf(stderr, "resolve %s:%s failed: %s\n", host, port,
            gai_strerror(rc));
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
        if (getsockopt(fd, SOL_SOCKET, SO_ERROR, &soerr, &slen) == 0 &&
            soerr == 0) {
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
      if (set_timeout(fd, timeout_ms) != 0) {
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

static int listen_tcp(const char *bind_addr, const char *port, int backlog) {
  struct addrinfo hints;
  struct addrinfo *res = NULL;
  memset(&hints, 0, sizeof(hints));
  hints.ai_family = AF_INET;
  hints.ai_socktype = SOCK_STREAM;
  hints.ai_flags = AI_PASSIVE;
  const char *node =
      (bind_addr != NULL && bind_addr[0] != '\0') ? bind_addr : NULL;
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
    if (bind(fd, ai->ai_addr, ai->ai_addrlen) == 0 && listen(fd, backlog) == 0)
      break;
    close(fd);
    fd = -1;
  }
  freeaddrinfo(res);
  if (fd < 0) {
    fprintf(stderr, "listen %s:%s failed: %s\n", node ? node : "0.0.0.0", port,
            strerror(errno));
  }
  return fd;
}

static SSL_CTX *make_ctx(int is_server, const char *cert_file,
                         const char *key_file, const char *ca_file,
                         const char *groups_spec) {
  SSL_CTX *ctx =
      SSL_CTX_new(is_server ? TLS_server_method() : TLS_client_method());
  if (ctx == NULL) {
    ERR_print_errors_fp(stderr);
    return NULL;
  }
  if (SSL_CTX_set_min_proto_version(ctx, TLS1_3_VERSION) != 1 ||
      SSL_CTX_set_max_proto_version(ctx, TLS1_3_VERSION) != 1) {
    ERR_print_errors_fp(stderr);
    SSL_CTX_free(ctx);
    return NULL;
  }
  SSL_CTX_set_options(ctx, SSL_OP_NO_TICKET);
  SSL_CTX_set_session_cache_mode(ctx, SSL_SESS_CACHE_OFF);
  uint16_t ids[8];
  int n = parse_groups(groups_spec, ids, 8);
  if (n < 0 || SSL_CTX_set1_group_ids(ctx, ids, (size_t)n) != 1) {
    fprintf(stderr, "failed to set group list '%s'\n", groups_spec);
    ERR_print_errors_fp(stderr);
    SSL_CTX_free(ctx);
    return NULL;
  }
  if (is_server) {
    if (SSL_CTX_use_certificate_chain_file(ctx, cert_file) != 1) {
      fprintf(stderr, "failed to load certificate '%s'\n", cert_file);
      ERR_print_errors_fp(stderr);
      SSL_CTX_free(ctx);
      return NULL;
    }
    if (SSL_CTX_use_PrivateKey_file(ctx, key_file, SSL_FILETYPE_PEM) != 1) {
      fprintf(stderr, "failed to load private key '%s'\n", key_file);
      ERR_print_errors_fp(stderr);
      SSL_CTX_free(ctx);
      return NULL;
    }
    if (SSL_CTX_check_private_key(ctx) != 1) {
      fprintf(stderr, "private key does not match certificate\n");
      ERR_print_errors_fp(stderr);
      SSL_CTX_free(ctx);
      return NULL;
    }
    SSL_CTX_set_verify(ctx, SSL_VERIFY_NONE, NULL);
  } else {
    if (SSL_CTX_load_verify_locations(ctx, ca_file, NULL) != 1) {
      fprintf(stderr, "failed to load CA file '%s'\n", ca_file);
      ERR_print_errors_fp(stderr);
      SSL_CTX_free(ctx);
      return NULL;
    }
    SSL_CTX_set_verify(ctx, SSL_VERIFY_PEER, NULL);
    SSL_CTX_set_verify_depth(ctx, 4);
  }
  return ctx;
}

static int set_peer(SSL *ssl, const char *server_name) {
  if (server_name == NULL || server_name[0] == '\0') return -1;
  if (SSL_set_tlsext_host_name(ssl, server_name) != 1) return -1;
  X509_VERIFY_PARAM *param = SSL_get0_param(ssl);
  X509_VERIFY_PARAM_set_hostflags(
      param, X509_CHECK_FLAG_NEVER_CHECK_SUBJECT |
                 X509_CHECK_FLAG_NO_PARTIAL_WILDCARDS);
  if (X509_VERIFY_PARAM_set1_host(param, server_name,
                                   strlen(server_name)) != 1) {
    return -1;
  }
  return 0;
}

static int observe(SSL *ssl, char *group_out, size_t group_len,
                   char *version_out, size_t version_len) {
  uint16_t gid = SSL_get_group_id(ssl);
  if (gid == 0) return -1;
  const char *name = SSL_get_group_name(gid);
  const char *ver = SSL_get_version(ssl);
  if (name == NULL || name[0] == '\0' || ver == NULL || ver[0] == '\0')
    return -1;
  if (strlen(name) >= group_len || strlen(ver) >= version_len) return -1;
  strcpy(group_out, name);
  strcpy(version_out, ver);
  return 0;
}

static int ssl_handshake(SSL *ssl, int is_server, int timeout_ms) {
  long long deadline = now_ms() + timeout_ms;
  for (;;) {
    int rc = is_server ? SSL_accept(ssl) : SSL_connect(ssl);
    if (rc == 1) return 0;
    int err = SSL_get_error(ssl, rc);
    if ((err == SSL_ERROR_WANT_READ || err == SSL_ERROR_WANT_WRITE) &&
        now_ms() < deadline) {
      continue;
    }
    return -1;
  }
}

static int ssl_write_all(SSL *ssl, const void *buf, size_t len,
                         int timeout_ms) {
  long long deadline = now_ms() + timeout_ms;
  size_t off = 0;
  while (off < len) {
    int chunk = (len - off > 16384) ? 16384 : (int)(len - off);
    int w = SSL_write(ssl, (const char *)buf + off, chunk);
    if (w > 0) {
      off += (size_t)w;
      continue;
    }
    int err = SSL_get_error(ssl, w);
    if ((err == SSL_ERROR_WANT_READ || err == SSL_ERROR_WANT_WRITE) &&
        now_ms() < deadline) {
      continue;
    }
    ERR_print_errors_fp(stderr);
    return -1;
  }
  return 0;
}

static int ssl_read_some(SSL *ssl, char *buf, int len, long long deadline) {
  for (;;) {
    int r = SSL_read(ssl, buf, len);
    if (r > 0) return r;
    int err = SSL_get_error(ssl, r);
    if ((err == SSL_ERROR_WANT_READ || err == SSL_ERROR_WANT_WRITE) &&
        now_ms() < deadline) {
      continue;
    }
    return -1;
  }
}

static int find_content_length(const char *buf, size_t header_len,
                               long *cl_out) {
  if (header_len < 4) return -3;
  size_t pos = 0;
  while (pos + 1 < header_len && !(buf[pos] == '\r' && buf[pos + 1] == '\n'))
    pos++;
  if (pos + 2 > header_len) return -3;
  pos += 2;
  size_t headers_end = header_len - 2;
  int found = 0;
  long cl = 0;
  while (pos < headers_end) {
    size_t line_end = pos;
    while (line_end + 1 < headers_end &&
           !(buf[line_end] == '\r' && buf[line_end + 1] == '\n')) {
      line_end++;
    }
    if (line_end + 2 > headers_end) return -3;
    size_t len = line_end - pos;
    const char *line = buf + pos;
    size_t colon = 0;
    while (colon < len && line[colon] != ':') colon++;
    if (colon == 14 && strncasecmp(line, "Content-Length", 14) == 0) {
      if (found) return -3;
      size_t v = colon + 1;
      while (v < len && (line[v] == ' ' || line[v] == '\t')) v++;
      size_t e = len;
      while (e > v && (line[e - 1] == ' ' || line[e - 1] == '\t')) e--;
      if (e == v) return -3;
      for (size_t i = v; i < e; i++) {
        if (line[i] < '0' || line[i] > '9') return -3;
        cl = cl * 10 + (line[i] - '0');
        if (cl > PQ_MAX_BODY) return -2;
      }
      found = 1;
    }
    pos = line_end + 2;
  }
  if (!found) return -1;
  *cl_out = cl;
  return 0;
}

static int ssl_read_http(SSL *ssl, char *out, size_t out_cap,
                         size_t *total_out, size_t *header_len_out,
                         int timeout_ms) {
  size_t used = 0;
  int have_headers = 0;
  size_t header_len = 0;
  long long deadline = now_ms() + timeout_ms;
  while (!have_headers) {
    if (used >= out_cap) return -2;
    if (used >= PQ_MAX_HEADER) return -2;
    int r = ssl_read_some(ssl, out + used, (int)(out_cap - used), deadline);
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
    int r = ssl_read_some(ssl, out + used, (int)(total - used), deadline);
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

static int parse_request(char *buf, size_t total, size_t header_len,
                         pq_request_t *out, const char **reason) {
  memset(out, 0, sizeof(*out));
  if (header_len < 4 || total < header_len) {
    *reason = "malformed_request";
    return -1;
  }
  size_t line_end = 0;
  while (line_end + 1 < header_len &&
         !(buf[line_end] == '\r' && buf[line_end + 1] == '\n')) {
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
    while (le + 1 < headers_end &&
           !(buf[le] == '\r' && buf[le + 1] == '\n')) {
      le++;
    }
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
      char tmp[PQ_MAX_BODY + 1];
      if (vlen >= sizeof(tmp)) {
        *reason = "invalid_request_id";
        return -1;
      }
      memcpy(tmp, val, vlen);
      tmp[vlen] = '\0';
      if (!valid_uuid(tmp)) {
        *reason = "invalid_request_id";
        return -1;
      }
      memcpy(out->request_id, tmp, vlen + 1);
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
  if (n < 0 || (size_t)n != out->body_len ||
      memcmp(expected, out->body, out->body_len) != 0) {
    *reason = "request_id_body_mismatch";
    return -1;
  }
  return 0;
}

static int parse_response(const char *buf, size_t total, size_t header_len,
                          int *status_out, const char **body,
                          size_t *body_len, const char **reason) {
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
  while (line_end + 1 < header_len &&
         !(buf[line_end] == '\r' && buf[line_end + 1] == '\n')) {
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
    while (le + 1 < headers_end &&
           !(buf[le] == '\r' && buf[le + 1] == '\n')) {
      le++;
    }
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

static int build_request(const char *host, const char *request_id, char *out,
                         size_t out_cap, size_t *out_len) {
  char body[PQ_MAX_BODY + 1];
  int blen = snprintf(body, sizeof(body), "PQPROBE %s", request_id);
  if (blen < 0) return -1;
  int n = snprintf(out, out_cap,
                   "POST /probe HTTP/1.1\r\nHost: %s\r\nX-Request-ID: %s\r\n"
                   "Content-Length: %d\r\nConnection: close\r\n\r\n%s",
                   host, request_id, blen, body);
  if (n < 0 || (size_t)n >= out_cap) return -1;
  *out_len = (size_t)n;
  return 0;
}

static size_t build_response(int status, const char *reason, const char *body,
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

static int load_request_id(char out[PQ_REQUEST_ID_LEN + 1]) {
  const char *rid_env = env_or("PQ_REQUEST_ID", "");
  if (!valid_uuid(rid_env)) return -1;
  strcpy(out, rid_env);
  return 0;
}

static int run_client(void) {
  const char *host = env_or("PQ_HOST", "127.0.0.1");
  const char *port = env_or("PQ_PORT", "19443");
  const char *server_name = env_or("PQ_SERVER_NAME", "localhost");
  const char *ca_file = env_or("PQ_CLIENT_CA", "/fixtures/certs/ca.crt");
  const char *groups = env_or("PQ_CLIENT_GROUPS", "X25519MLKEM768");
  int timeout_ms = get_timeout_ms();
  char request_id[PQ_REQUEST_ID_LEN + 1];
  const char *rid_env = env_or("PQ_REQUEST_ID", "");
  if (load_request_id(request_id) != 0) {
    emit_error("client", NULL, "config",
               rid_env[0] ? "invalid_request_id" : "missing_request_id");
    return 2;
  }

  SSL_CTX *ctx = make_ctx(0, NULL, NULL, ca_file, groups);
  if (ctx == NULL) {
    emit_error("client", request_id, "config", "tls_context_failed");
    return 2;
  }
  int fd = connect_tcp(host, port, timeout_ms);
  if (fd < 0) {
    emit_error("client", request_id, "tcp_connect", "connect_failed");
    SSL_CTX_free(ctx);
    return 3;
  }
  SSL *ssl = SSL_new(ctx);
  if (ssl == NULL) {
    emit_error("client", request_id, "handshake", "ssl_new_failed");
    close(fd);
    SSL_CTX_free(ctx);
    return 4;
  }
  SSL_set_fd(ssl, fd);
  if (set_peer(ssl, server_name) != 0) {
    emit_error("client", request_id, "handshake", "peer_name_config_failed");
    SSL_free(ssl);
    close(fd);
    SSL_CTX_free(ctx);
    return 4;
  }
  if (ssl_handshake(ssl, 0, timeout_ms) != 0) {
    fprintf(stderr, "interop-boringssl client handshake failed\n");
    ERR_print_errors_fp(stderr);
    ERR_clear_error();
    emit_error("client", request_id, "handshake", "handshake_failed");
    SSL_free(ssl);
    close(fd);
    SSL_CTX_free(ctx);
    return 4;
  }
  char group[64] = {0};
  char version[32] = {0};
  if (observe(ssl, group, sizeof(group), version, sizeof(version)) != 0) {
    emit_error("client", request_id, "observe", "group_observation_failed");
    SSL_free(ssl);
    close(fd);
    SSL_CTX_free(ctx);
    return 5;
  }

  char req[1024];
  size_t req_len = 0;
  if (build_request(server_name, request_id, req, sizeof(req), &req_len) !=
          0 ||
      ssl_write_all(ssl, req, req_len, timeout_ms) != 0) {
    emit_error("client", request_id, "request", "write_failed");
    SSL_free(ssl);
    close(fd);
    SSL_CTX_free(ctx);
    return 6;
  }
  char resp[PQ_HTTP_CAP];
  size_t total = 0, header_len = 0;
  if (ssl_read_http(ssl, resp, sizeof(resp), &total, &header_len,
                    timeout_ms) != 0) {
    emit_error("client", request_id, "response",
               "absent_or_malformed_response");
    SSL_free(ssl);
    close(fd);
    SSL_CTX_free(ctx);
    return 7;
  }
  int status = 0;
  const char *body = NULL;
  size_t body_len = 0;
  const char *reason = NULL;
  if (parse_response(resp, total, header_len, &status, &body, &body_len,
                     &reason) != 0) {
    emit_error("client", request_id, "response",
               reason ? reason : "malformed_response");
    SSL_free(ssl);
    close(fd);
    SSL_CTX_free(ctx);
    return 7;
  }
  if (status != 200) {
    char rbuf[48];
    snprintf(rbuf, sizeof(rbuf), "http_status_%d", status);
    emit_error("client", request_id, "response", rbuf);
    SSL_free(ssl);
    close(fd);
    SSL_CTX_free(ctx);
    return 8;
  }
  char expected[PQ_MAX_BODY + 1];
  int elen = snprintf(expected, sizeof(expected), "PQPROBE %s", request_id);
  if (elen < 0 || body_len != (size_t)elen ||
      memcmp(body, expected, body_len) != 0) {
    emit_error("client", request_id, "response", "body_echo_mismatch");
    SSL_free(ssl);
    close(fd);
    SSL_CTX_free(ctx);
    return 9;
  }
  char obs_id[PQ_REQUEST_ID_LEN + 1];
  if (new_uuid(obs_id) != 0) {
    emit_error("client", request_id, "observe", "observation_id_failed");
    SSL_free(ssl);
    close(fd);
    SSL_CTX_free(ctx);
    return 5;
  }
  emit_observation("client", request_id, obs_id, version, group);
  SSL_shutdown(ssl);
  SSL_free(ssl);
  close(fd);
  SSL_CTX_free(ctx);
  return 0;
}

static int run_server(void) {
  const char *bind_addr = env_or("PQ_BIND", "127.0.0.1");
  const char *port = env_or("PQ_PORT", "19443");
  const char *cert = env_or("PQ_SERVER_CERT", "/fixtures/certs/server.crt");
  const char *key = env_or("PQ_SERVER_KEY", "/fixtures/certs/server.key");
  const char *groups = env_or("PQ_SERVER_GROUPS", "X25519MLKEM768");
  int timeout_ms = get_timeout_ms();
  char request_id[PQ_REQUEST_ID_LEN + 1];
  const char *rid_env = env_or("PQ_REQUEST_ID", "");
  if (load_request_id(request_id) != 0) {
    emit_error("server", NULL, "config",
               rid_env[0] ? "invalid_request_id" : "missing_request_id");
    return 2;
  }

  SSL_CTX *ctx = make_ctx(1, cert, key, NULL, groups);
  if (ctx == NULL) {
    emit_error("server", request_id, "config", "tls_context_failed");
    return 2;
  }
  int lfd = listen_tcp(bind_addr, port, 4);
  if (lfd < 0) {
    emit_error("server", request_id, "listen", "listen_failed");
    SSL_CTX_free(ctx);
    return 3;
  }
  struct pollfd pfd;
  pfd.fd = lfd;
  pfd.events = POLLIN;
  pfd.revents = 0;
  int pr = poll(&pfd, 1, timeout_ms);
  if (pr <= 0) {
    emit_error("server", request_id, "accept",
               pr == 0 ? "accept_timeout" : "accept_failed");
    close(lfd);
    SSL_CTX_free(ctx);
    return 3;
  }
  int cfd = accept(lfd, NULL, NULL);
  close(lfd);
  if (cfd < 0) {
    emit_error("server", request_id, "accept", "accept_failed");
    SSL_CTX_free(ctx);
    return 3;
  }
  set_timeout(cfd, timeout_ms);
  SSL *ssl = SSL_new(ctx);
  if (ssl == NULL) {
    emit_error("server", request_id, "handshake", "ssl_new_failed");
    close(cfd);
    SSL_CTX_free(ctx);
    return 4;
  }
  SSL_set_fd(ssl, cfd);
  if (ssl_handshake(ssl, 1, timeout_ms) != 0) {
    fprintf(stderr, "interop-boringssl server handshake failed\n");
    ERR_print_errors_fp(stderr);
    ERR_clear_error();
    emit_error("server", request_id, "handshake", "handshake_failed");
    SSL_free(ssl);
    close(cfd);
    SSL_CTX_free(ctx);
    return 4;
  }
  char group[64] = {0};
  char version[32] = {0};
  if (observe(ssl, group, sizeof(group), version, sizeof(version)) != 0) {
    emit_error("server", request_id, "observe", "group_observation_failed");
    SSL_free(ssl);
    close(cfd);
    SSL_CTX_free(ctx);
    return 5;
  }

  char req_buf[PQ_HTTP_CAP];
  size_t total = 0, header_len = 0;
  if (ssl_read_http(ssl, req_buf, sizeof(req_buf), &total, &header_len,
                    timeout_ms) != 0) {
    emit_error("server", request_id, "request",
               "absent_or_malformed_request");
    SSL_free(ssl);
    close(cfd);
    SSL_CTX_free(ctx);
    return 6;
  }
  pq_request_t req;
  const char *reason = NULL;
  if (parse_request(req_buf, total, header_len, &req, &reason) != 0) {
    char out[256];
    size_t n = build_response(400, "Bad Request", NULL, 0, out, sizeof(out));
    if (n > 0) ssl_write_all(ssl, out, n, timeout_ms);
    emit_error("server", request_id, "request",
               reason ? reason : "bad_request");
    SSL_shutdown(ssl);
    SSL_free(ssl);
    close(cfd);
    SSL_CTX_free(ctx);
    return 6;
  }
  char obs_id[PQ_REQUEST_ID_LEN + 1];
  if (new_uuid(obs_id) != 0) {
    emit_error("server", req.request_id, "observe", "observation_id_failed");
    SSL_free(ssl);
    close(cfd);
    SSL_CTX_free(ctx);
    return 5;
  }
  emit_observation("server", req.request_id, obs_id, version, group);

  char out[PQ_HTTP_CAP];
  size_t n =
      build_response(200, "OK", req.body, req.body_len, out, sizeof(out));
  if (n == 0 || ssl_write_all(ssl, out, n, timeout_ms) != 0) {
    SSL_free(ssl);
    close(cfd);
    SSL_CTX_free(ctx);
    return 7;
  }
  SSL_shutdown(ssl);
  SSL_free(ssl);
  close(cfd);
  SSL_CTX_free(ctx);
  return 0;
}

int main(int argc, char **argv) {
  signal(SIGPIPE, SIG_IGN);
  if (argc >= 2 && strcmp(argv[1], "--version") == 0) {
    printf("BoringSSL %s\n", BORINGSSL_PIN_COMMIT);
    return 0;
  }
  if (argc < 2 ||
      (strcmp(argv[1], "client") != 0 && strcmp(argv[1], "server") != 0)) {
    fprintf(stderr, "usage: %s client|server|--version\n", argv[0]);
    return 2;
  }
  if (strcmp(argv[1], "client") == 0) return run_client();
  return run_server();
}
