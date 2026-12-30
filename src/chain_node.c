#include "tls_common.h"

#include <errno.h>
#include <openssl/err.h>
#include <openssl/ssl.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>

/* Synthetic multi-hop chain fixture node. Roles: client, relay, backend.
 * Every role uses fresh TLS 1.3 connections with strict CA/hostname checks
 * on outbound sides and emits sanitized chain events with schema
 * pqcutover.chain.event.v1. */

#define CHAIN_SCHEMA "pqcutover.chain.event.v1"
#define CHAIN_NODE_VERSION "pqcutover-chain-node 1"

typedef struct {
  const char *node;
  const char *prev;
  const char *next;
  const char *in_hop;
  const char *out_hop;
  const char *server_name;
  const char *port;
  const char *bind_addr;
  const char *cert;
  const char *key;
  const char *ca;
  const char *in_groups;
  const char *out_groups;
  int suppress_in;
  int suppress_out;
  int timeout_ms;
} chain_cfg_t;

typedef struct {
  char *buf;
  size_t cap;
  size_t len;
} jb_t;

static void jb_puts(jb_t *j, const char *s) {
  while (*s != '\0' && j->len + 1 < j->cap) j->buf[j->len++] = *s++;
  j->buf[j->len] = '\0';
}

static void jb_putc(jb_t *j, char c) {
  if (j->len + 1 < j->cap) j->buf[j->len++] = c;
  j->buf[j->len] = '\0';
}

static void jb_json_string(jb_t *j, const char *s) {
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

static void jb_field(jb_t *j, const char *key, const char *val) {
  if (val == NULL) return;
  jb_putc(j, ',');
  jb_json_string(j, key);
  jb_putc(j, ':');
  jb_json_string(j, val);
}

static void chain_envelope(char *buf, size_t cap, jb_t *j) {
  memset(j, 0, sizeof(*j));
  j->buf = buf;
  j->cap = cap;
  buf[0] = '\0';
  char ts[32];
  time_t now = time(NULL);
  struct tm tmv;
  gmtime_r(&now, &tmv);
  strftime(ts, sizeof(ts), "%Y-%m-%dT%H:%M:%SZ", &tmv);
  jb_puts(j, "{\"schema\":");
  jb_json_string(j, CHAIN_SCHEMA);
  jb_field(j, "observed_at", ts);
}

static void emit_chain_event(const char *event_type, const char *hop,
                             const char *side, const char *from, const char *to,
                             const char *request_id, const char *observation_id,
                             const char *tls_version, const char *group,
                             const char *stage, const char *reason) {
  char buf[2048];
  jb_t j;
  chain_envelope(buf, sizeof(buf), &j);
  jb_field(&j, "event_type", event_type);
  jb_field(&j, "hop", hop);
  jb_field(&j, "side", side);
  jb_field(&j, "from", from);
  jb_field(&j, "to", to);
  jb_field(&j, "request_id", request_id);
  jb_field(&j, "observation_id", observation_id);
  jb_field(&j, "tls_version", tls_version);
  jb_field(&j, "group", group);
  jb_field(&j, "stage", stage);
  jb_field(&j, "reason", reason);
  jb_puts(&j, "}\n");

  size_t off = 0;
  while (off < j.len) {
    ssize_t w = write(STDOUT_FILENO, buf + off, j.len - off);
    if (w < 0) {
      if (errno == EINTR) continue;
      return;
    }
    off += (size_t)w;
  }
}

static void emit_observation(const char *node, const char *hop, const char *from,
                             const char *to, const char *request_id,
                             const char *group, const char *version) {
  char oid[PQ_REQUEST_ID_LEN + 1];
  pq_uuid4(oid);
  emit_chain_event("chain_hop_observation", hop, node, from, to, request_id, oid,
                   version, group, NULL, NULL);
}

static void emit_transport_error(const char *node, const char *hop,
                                 const char *from, const char *to,
                                 const char *request_id, const char *stage,
                                 const char *reason) {
  emit_chain_event("chain_transport_error", hop, node, from, to, request_id,
                   NULL, NULL, NULL, stage, reason);
}

static int env_flag(const char *name) {
  return strcmp(pq_env(name, "0"), "1") == 0;
}

static void close_ssl(SSL *ssl, int fd, int do_shutdown) {
  if (ssl != NULL) {
    if (do_shutdown) SSL_shutdown(ssl);
    SSL_free(ssl);
  }
  if (fd >= 0) close(fd);
}

static void send_status(SSL *ssl, int status, const char *reason) {
  char out[256];
  size_t n = pq_build_response(status, reason, NULL, 0, out, sizeof(out));
  if (n > 0) pq_ssl_write_all(ssl, out, n);
}

static void load_cfg(chain_cfg_t *cfg) {
  memset(cfg, 0, sizeof(*cfg));
  cfg->node = pq_env("PQ_CHAIN_NODE", "edge");
  cfg->prev = pq_env("PQ_CHAIN_PREV", "");
  cfg->next = pq_env("PQ_CHAIN_NEXT", "");
  cfg->in_hop = pq_env("PQ_CHAIN_IN_HOP", "");
  cfg->out_hop = pq_env("PQ_CHAIN_OUT_HOP", "");
  cfg->server_name = pq_env("PQ_CHAIN_SERVER_NAME", cfg->next);
  cfg->port = pq_env("PQ_CHAIN_PORT", "8443");
  cfg->bind_addr = pq_env("PQ_BIND", "0.0.0.0");
  cfg->cert = pq_env("PQ_CHAIN_CERT", "/fixtures/certs/server.crt");
  cfg->key = pq_env("PQ_CHAIN_KEY", "/fixtures/certs/server.key");
  cfg->ca = pq_env("PQ_CHAIN_CA", "/fixtures/certs/ca.crt");
  cfg->in_groups = pq_env("PQ_CHAIN_IN_GROUPS", "X25519MLKEM768");
  cfg->out_groups = pq_env("PQ_CHAIN_OUT_GROUPS", "X25519MLKEM768");
  cfg->suppress_in = env_flag("PQ_CHAIN_SUPPRESS_IN");
  cfg->suppress_out = env_flag("PQ_CHAIN_SUPPRESS_OUT");
  cfg->timeout_ms = atoi(pq_env("PQ_TIMEOUT_MS", "5000"));
  if (cfg->timeout_ms < 100 || cfg->timeout_ms > 60000) cfg->timeout_ms = 5000;
}

static int run_client(const chain_cfg_t *cfg) {
  char request_id[PQ_REQUEST_ID_LEN + 1];
  const char *id_env = pq_env("PQ_REQUEST_ID", "");
  if (id_env[0] != '\0') {
    if (!pq_valid_uuid(id_env)) {
      fprintf(stderr, "PQ_REQUEST_ID is not a valid UUID\n");
      return 2;
    }
    strcpy(request_id, id_env);
  } else {
    pq_uuid4(request_id);
  }

  SSL_CTX *ctx = pq_make_ctx(0, NULL, NULL, cfg->ca, cfg->out_groups);
  if (ctx == NULL) {
    emit_transport_error(cfg->node, cfg->out_hop, cfg->node, cfg->next,
                         request_id, "config", "tls_context_failed");
    return 2;
  }
  int fd = pq_connect_tcp(cfg->next, cfg->port, cfg->timeout_ms);
  if (fd < 0) {
    emit_transport_error(cfg->node, cfg->out_hop, cfg->node, cfg->next,
                         request_id, "tcp_connect", "connect_failed");
    SSL_CTX_free(ctx);
    return 3;
  }
  SSL *ssl = SSL_new(ctx);
  if (ssl == NULL) {
    emit_transport_error(cfg->node, cfg->out_hop, cfg->node, cfg->next,
                         request_id, "handshake", "ssl_new_failed");
    close_ssl(NULL, fd, 0);
    SSL_CTX_free(ctx);
    return 3;
  }
  SSL_set_fd(ssl, fd);
  if (pq_ssl_set_peer(ssl, cfg->server_name) != 0) {
    emit_transport_error(cfg->node, cfg->out_hop, cfg->node, cfg->next,
                         request_id, "handshake", "peer_name_config_failed");
    close_ssl(ssl, fd, 0);
    SSL_CTX_free(ctx);
    return 3;
  }
  if (SSL_connect(ssl) != 1) {
    pq_print_errors("chain client handshake failed");
    ERR_clear_error();
    emit_transport_error(cfg->node, cfg->out_hop, cfg->node, cfg->next,
                         request_id, "handshake", "handshake_failed");
    close_ssl(ssl, fd, 0);
    SSL_CTX_free(ctx);
    return 4;
  }

  char group[64] = {0};
  char version[32] = {0};
  if (pq_observe_group(ssl, group, sizeof(group), version, sizeof(version)) != 0) {
    emit_transport_error(cfg->node, cfg->out_hop, cfg->node, cfg->next,
                         request_id, "observe", "group_observation_failed");
    close_ssl(ssl, fd, 0);
    SSL_CTX_free(ctx);
    return 5;
  }

  char req[1024];
  size_t req_len = 0;
  if (pq_build_request(cfg->server_name, request_id, "normal", req, sizeof(req),
                       &req_len) != 0) {
    emit_transport_error(cfg->node, cfg->out_hop, cfg->node, cfg->next,
                         request_id, "request", "request_build_failed");
    close_ssl(ssl, fd, 0);
    SSL_CTX_free(ctx);
    return 5;
  }
  if (pq_ssl_write_all(ssl, req, req_len) != 0) {
    emit_transport_error(cfg->node, cfg->out_hop, cfg->node, cfg->next,
                         request_id, "request", "write_failed");
    close_ssl(ssl, fd, 0);
    SSL_CTX_free(ctx);
    return 6;
  }

  char resp[PQ_HTTP_CAP];
  size_t total = 0, header_len = 0;
  if (pq_ssl_read_http(ssl, resp, sizeof(resp), &total, &header_len) != 0) {
    emit_transport_error(cfg->node, cfg->out_hop, cfg->node, cfg->next,
                         request_id, "response", "absent_or_malformed_response");
    close_ssl(ssl, fd, 0);
    SSL_CTX_free(ctx);
    return 7;
  }
  int status = 0;
  const char *body = NULL;
  size_t body_len = 0;
  const char *reason = NULL;
  if (pq_parse_response(resp, total, header_len, &status, &body, &body_len,
                        &reason) != 0) {
    emit_transport_error(cfg->node, cfg->out_hop, cfg->node, cfg->next,
                         request_id, "response",
                         reason ? reason : "malformed_response");
    close_ssl(ssl, fd, 0);
    SSL_CTX_free(ctx);
    return 7;
  }
  if (status != 200) {
    char rbuf[48];
    snprintf(rbuf, sizeof(rbuf), "http_status_%d", status);
    emit_transport_error(cfg->node, cfg->out_hop, cfg->node, cfg->next,
                         request_id, "response", rbuf);
    close_ssl(ssl, fd, 0);
    SSL_CTX_free(ctx);
    return 8;
  }
  char expected[PQ_MAX_BODY + 1];
  int n = snprintf(expected, sizeof(expected), "PQPROBE %s", request_id);
  size_t expected_len = (n > 0) ? (size_t)n : 0;
  if (body_len != expected_len || memcmp(body, expected, expected_len) != 0) {
    emit_transport_error(cfg->node, cfg->out_hop, cfg->node, cfg->next,
                         request_id, "response", "body_echo_mismatch");
    close_ssl(ssl, fd, 0);
    SSL_CTX_free(ctx);
    return 9;
  }

  if (!cfg->suppress_out) {
    emit_observation(cfg->node, cfg->out_hop, cfg->node, cfg->next, request_id,
                     group, version);
  }
  close_ssl(ssl, fd, 1);
  SSL_CTX_free(ctx);
  return 0;
}

static void handle_relay_connection(const chain_cfg_t *cfg, SSL_CTX *out_ctx,
                                    SSL *cssl) {
  char in_group[64] = {0};
  char in_version[32] = {0};
  if (pq_observe_group(cssl, in_group, sizeof(in_group), in_version,
                       sizeof(in_version)) != 0) {
    emit_transport_error(cfg->node, cfg->in_hop, cfg->prev, cfg->node, NULL,
                         "inbound_observe", "group_observation_failed");
    send_status(cssl, 502, "Bad Gateway");
    return;
  }

  char req_buf[PQ_HTTP_CAP];
  size_t total = 0, header_len = 0;
  if (pq_ssl_read_http(cssl, req_buf, sizeof(req_buf), &total, &header_len) != 0) {
    emit_transport_error(cfg->node, cfg->in_hop, cfg->prev, cfg->node, NULL,
                         "inbound_request", "read_failed");
    return;
  }
  pq_request_t req;
  const char *reason = NULL;
  if (pq_parse_request(req_buf, total, header_len, &req, &reason) != 0) {
    emit_transport_error(cfg->node, cfg->in_hop, cfg->prev, cfg->node, NULL,
                         "request_parse", reason ? reason : "bad_request");
    send_status(cssl, 400, "Bad Request");
    return;
  }
  if (!cfg->suppress_in) {
    emit_observation(cfg->node, cfg->in_hop, cfg->prev, cfg->node,
                     req.request_id, in_group, in_version);
  }

  int ufd = pq_connect_tcp(cfg->next, cfg->port, cfg->timeout_ms);
  if (ufd < 0) {
    emit_transport_error(cfg->node, cfg->out_hop, cfg->node, cfg->next,
                         req.request_id, "upstream_connect", "connect_failed");
    send_status(cssl, 502, "Bad Gateway");
    return;
  }
  SSL *ussl = SSL_new(out_ctx);
  if (ussl == NULL) {
    emit_transport_error(cfg->node, cfg->out_hop, cfg->node, cfg->next,
                         req.request_id, "upstream_handshake", "ssl_new_failed");
    close(ufd);
    send_status(cssl, 502, "Bad Gateway");
    return;
  }
  SSL_set_fd(ussl, ufd);
  if (pq_ssl_set_peer(ussl, cfg->server_name) != 0 || SSL_connect(ussl) != 1) {
    pq_print_errors("chain relay upstream handshake failed");
    ERR_clear_error();
    SSL_free(ussl);
    close(ufd);
    emit_transport_error(cfg->node, cfg->out_hop, cfg->node, cfg->next,
                         req.request_id, "upstream_handshake", "handshake_failed");
    send_status(cssl, 502, "Bad Gateway");
    return;
  }

  char out_group[64] = {0};
  char out_version[32] = {0};
  if (pq_observe_group(ussl, out_group, sizeof(out_group), out_version,
                       sizeof(out_version)) != 0) {
    SSL_free(ussl);
    close(ufd);
    emit_transport_error(cfg->node, cfg->out_hop, cfg->node, cfg->next,
                         req.request_id, "upstream_observe",
                         "group_observation_failed");
    send_status(cssl, 502, "Bad Gateway");
    return;
  }
  if (!cfg->suppress_out) {
    emit_observation(cfg->node, cfg->out_hop, cfg->node, cfg->next,
                     req.request_id, out_group, out_version);
  }

  char up_req[1024];
  size_t up_req_len = 0;
  if (pq_build_request(cfg->next, req.request_id, "normal", up_req,
                       sizeof(up_req), &up_req_len) != 0 ||
      pq_ssl_write_all(ussl, up_req, up_req_len) != 0) {
    SSL_free(ussl);
    close(ufd);
    emit_transport_error(cfg->node, cfg->out_hop, cfg->node, cfg->next,
                         req.request_id, "upstream_request", "write_failed");
    send_status(cssl, 502, "Bad Gateway");
    return;
  }

  char resp_buf[PQ_HTTP_CAP];
  size_t resp_total = 0, resp_header_len = 0;
  if (pq_ssl_read_http(ussl, resp_buf, sizeof(resp_buf), &resp_total,
                       &resp_header_len) != 0) {
    SSL_free(ussl);
    close(ufd);
    emit_transport_error(cfg->node, cfg->out_hop, cfg->node, cfg->next,
                         req.request_id, "upstream_response",
                         "absent_or_malformed_response");
    send_status(cssl, 502, "Bad Gateway");
    return;
  }
  int status = 0;
  const char *body = NULL;
  size_t body_len = 0;
  const char *rreason = NULL;
  if (pq_parse_response(resp_buf, resp_total, resp_header_len, &status, &body,
                        &body_len, &rreason) != 0) {
    SSL_free(ussl);
    close(ufd);
    emit_transport_error(cfg->node, cfg->out_hop, cfg->node, cfg->next,
                         req.request_id, "upstream_response",
                         rreason ? rreason : "malformed_response");
    send_status(cssl, 502, "Bad Gateway");
    return;
  }
  if (status != 200 || body_len != req.body_len ||
      memcmp(body, req.body, req.body_len) != 0) {
    SSL_free(ussl);
    close(ufd);
    emit_transport_error(cfg->node, cfg->out_hop, cfg->node, cfg->next,
                         req.request_id, "upstream_response",
                         status != 200 ? "backend_status_non_200"
                                       : "backend_body_mismatch");
    send_status(cssl, 502, "Bad Gateway");
    return;
  }

  SSL_shutdown(ussl);
  SSL_free(ussl);
  close(ufd);

  char out[PQ_HTTP_CAP];
  size_t n = pq_build_response(200, "OK", body, body_len, out, sizeof(out));
  if (n > 0) pq_ssl_write_all(cssl, out, n);
}

static int run_relay(const chain_cfg_t *cfg) {
  SSL_CTX *in_ctx = pq_make_ctx(1, cfg->cert, cfg->key, NULL, cfg->in_groups);
  if (in_ctx == NULL) return 1;
  SSL_CTX *out_ctx = pq_make_ctx(0, NULL, NULL, cfg->ca, cfg->out_groups);
  if (out_ctx == NULL) {
    SSL_CTX_free(in_ctx);
    return 1;
  }
  int lfd = pq_listen_tcp(cfg->bind_addr, cfg->port, 16);
  if (lfd < 0) {
    SSL_CTX_free(out_ctx);
    SSL_CTX_free(in_ctx);
    return 1;
  }
  for (;;) {
    int cfd = accept(lfd, NULL, NULL);
    if (cfd < 0) continue;
    pq_set_timeout(cfd, cfg->timeout_ms);
    SSL *cssl = SSL_new(in_ctx);
    if (cssl == NULL) {
      close(cfd);
      continue;
    }
    SSL_set_fd(cssl, cfd);
    if (SSL_accept(cssl) != 1) {
      ERR_clear_error();
      SSL_free(cssl);
      close(cfd);
      continue;
    }
    handle_relay_connection(cfg, out_ctx, cssl);
    SSL_shutdown(cssl);
    SSL_free(cssl);
    close(cfd);
  }
  /* not reached */
}

static int run_backend(const chain_cfg_t *cfg) {
  SSL_CTX *ctx = pq_make_ctx(1, cfg->cert, cfg->key, NULL, cfg->in_groups);
  if (ctx == NULL) return 1;
  int lfd = pq_listen_tcp(cfg->bind_addr, cfg->port, 16);
  if (lfd < 0) {
    SSL_CTX_free(ctx);
    return 1;
  }
  for (;;) {
    int cfd = accept(lfd, NULL, NULL);
    if (cfd < 0) continue;
    pq_set_timeout(cfd, cfg->timeout_ms);
    SSL *ssl = SSL_new(ctx);
    if (ssl == NULL) {
      close(cfd);
      continue;
    }
    SSL_set_fd(ssl, cfd);
    if (SSL_accept(ssl) != 1) {
      ERR_clear_error();
      SSL_free(ssl);
      close(cfd);
      continue;
    }

    char group[64] = {0};
    char version[32] = {0};
    if (pq_observe_group(ssl, group, sizeof(group), version, sizeof(version)) != 0) {
      emit_transport_error(cfg->node, cfg->in_hop, cfg->prev, cfg->node, NULL,
                           "inbound_observe", "group_observation_failed");
      close_ssl(ssl, cfd, 0);
      continue;
    }

    char req_buf[PQ_HTTP_CAP];
    size_t total = 0, header_len = 0;
    if (pq_ssl_read_http(ssl, req_buf, sizeof(req_buf), &total, &header_len) != 0) {
      emit_transport_error(cfg->node, cfg->in_hop, cfg->prev, cfg->node, NULL,
                           "inbound_request", "read_failed");
      close_ssl(ssl, cfd, 0);
      continue;
    }
    pq_request_t req;
    const char *reason = NULL;
    if (pq_parse_request(req_buf, total, header_len, &req, &reason) != 0) {
      emit_transport_error(cfg->node, cfg->in_hop, cfg->prev, cfg->node, NULL,
                           "request_parse", reason ? reason : "bad_request");
      send_status(ssl, 400, "Bad Request");
      close_ssl(ssl, cfd, 0);
      continue;
    }
    if (!cfg->suppress_in) {
      emit_observation(cfg->node, cfg->in_hop, cfg->prev, cfg->node,
                       req.request_id, group, version);
    }

    char out[PQ_HTTP_CAP];
    size_t n = pq_build_response(200, "OK", req.body, req.body_len, out,
                                 sizeof(out));
    if (n > 0) pq_ssl_write_all(ssl, out, n);
    close_ssl(ssl, cfd, 1);
  }
  /* not reached */
}

int main(int argc, char **argv) {
  if (argc == 2 && strcmp(argv[1], "version") == 0) {
    printf("%s\n", CHAIN_NODE_VERSION);
    return 0;
  }
  if (argc != 2 ||
      (strcmp(argv[1], "client") != 0 && strcmp(argv[1], "relay") != 0 &&
       strcmp(argv[1], "backend") != 0)) {
    fprintf(stderr, "usage: chain-node client|relay|backend|version\n");
    return 2;
  }
  signal(SIGPIPE, SIG_IGN);
  pq_init();

  chain_cfg_t cfg;
  load_cfg(&cfg);
  if (strcmp(argv[1], "client") == 0) {
    if (cfg.next[0] == '\0' || cfg.out_hop[0] == '\0' || cfg.server_name[0] == '\0') {
      fprintf(stderr, "client requires PQ_CHAIN_NEXT, PQ_CHAIN_OUT_HOP and PQ_CHAIN_SERVER_NAME\n");
      return 2;
    }
    return run_client(&cfg);
  }
  if (strcmp(argv[1], "relay") == 0) {
    if (cfg.prev[0] == '\0' || cfg.next[0] == '\0' || cfg.in_hop[0] == '\0' ||
        cfg.out_hop[0] == '\0' || cfg.server_name[0] == '\0') {
      fprintf(stderr, "relay requires PQ_CHAIN_PREV, PQ_CHAIN_NEXT, PQ_CHAIN_IN_HOP, PQ_CHAIN_OUT_HOP and PQ_CHAIN_SERVER_NAME\n");
      return 2;
    }
    return run_relay(&cfg);
  }
  if (cfg.prev[0] == '\0' || cfg.in_hop[0] == '\0') {
    fprintf(stderr, "backend requires PQ_CHAIN_PREV and PQ_CHAIN_IN_HOP\n");
    return 2;
  }
  return run_backend(&cfg);
}
