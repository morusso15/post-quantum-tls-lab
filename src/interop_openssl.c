/* OpenSSL 3.5.6 peer for the cross-library interop probes.
 * One-shot client or server on loopback, strict verification, TLS 1.3 only,
 * fresh connection, actual negotiated group read from the request socket. */
#include "tls_common.h"

#include <errno.h>
#include <openssl/crypto.h>
#include <openssl/err.h>
#include <openssl/ssl.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>

#define INTEROP_SCHEMA "pqcutover.interop.event.v1"
#define STACK_NAME "openssl"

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

static void eb_put(ectx_t *e, const char *s) {
  while (s != NULL && *s != '\0' && e->len + 1 < sizeof(e->buf)) {
    e->buf[e->len++] = *s++;
  }
  e->buf[e->len] = '\0';
}

static void eb_field(ectx_t *e, const char *key, const char *val) {
  if (val == NULL) return;
  eb_put(e, ",\"");
  eb_put(e, key);
  eb_put(e, "\":\"");
  eb_put(e, val);
  eb_put(e, "\"");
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
  eb_put(&e, "{\"schema\":\"");
  eb_put(&e, INTEROP_SCHEMA);
  eb_put(&e, "\",\"event_type\":\"");
  eb_put(&e, event_type);
  eb_put(&e, "\",\"side\":\"");
  eb_put(&e, side);
  eb_put(&e, "\",\"stack\":\"");
  eb_put(&e, STACK_NAME);
  eb_put(&e, "\"");
  if (request_id != NULL && request_id[0] != '\0') {
    eb_field(&e, "request_id", request_id);
  }
  eb_field(&e, "observation_id", observation_id);
  eb_field(&e, "tls_version", tls_version);
  eb_field(&e, "group", group);
  eb_field(&e, "stage", stage);
  eb_field(&e, "reason", reason);
  eb_field(&e, "observed_at", ts);
  eb_put(&e, "}\n");
  size_t written = 0;
  while (written < e.len) {
    ssize_t w = write(STDOUT_FILENO, e.buf + written, e.len - written);
    if (w < 0) {
      if (errno == EINTR) continue;
      break;
    }
    if (w == 0) break;
    written += (size_t)w;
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

static int get_timeout_ms(void) {
  int timeout_ms = atoi(pq_env("PQ_TIMEOUT_MS", "5000"));
  if (timeout_ms < 100 || timeout_ms > 60000) timeout_ms = 5000;
  return timeout_ms;
}

static int run_client(void) {
  const char *host = pq_env("PQ_HOST", "127.0.0.1");
  const char *port = pq_env("PQ_PORT", "19443");
  const char *server_name = pq_env("PQ_SERVER_NAME", "localhost");
  const char *ca_file = pq_env("PQ_CLIENT_CA", "/fixtures/certs/ca.crt");
  const char *groups = pq_env("PQ_CLIENT_GROUPS", "X25519MLKEM768");
  int timeout_ms = get_timeout_ms();
  char request_id[PQ_REQUEST_ID_LEN + 1];
  const char *rid_env = pq_env("PQ_REQUEST_ID", "");
  if (!pq_valid_uuid(rid_env)) {
    emit_error("client", NULL, "config",
               rid_env[0] ? "invalid_request_id" : "missing_request_id");
    return 2;
  }
  strcpy(request_id, rid_env);

  SSL_CTX *ctx = pq_make_ctx(0, NULL, NULL, ca_file, groups);
  if (ctx == NULL) {
    emit_error("client", request_id, "config", "tls_context_failed");
    return 2;
  }
  int fd = pq_connect_tcp(host, port, timeout_ms);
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
  if (pq_ssl_set_peer(ssl, server_name) != 0) {
    emit_error("client", request_id, "handshake", "peer_name_config_failed");
    SSL_free(ssl);
    close(fd);
    SSL_CTX_free(ctx);
    return 4;
  }
  if (SSL_connect(ssl) != 1) {
    pq_print_errors("interop-openssl client handshake failed");
    ERR_clear_error();
    emit_error("client", request_id, "handshake", "handshake_failed");
    SSL_free(ssl);
    close(fd);
    SSL_CTX_free(ctx);
    return 4;
  }
  char group[64] = {0};
  char version[32] = {0};
  if (pq_observe_group(ssl, group, sizeof(group), version, sizeof(version)) !=
      0) {
    emit_error("client", request_id, "observe", "group_observation_failed");
    SSL_free(ssl);
    close(fd);
    SSL_CTX_free(ctx);
    return 5;
  }

  char req[1024];
  size_t req_len = 0;
  if (pq_build_request(server_name, request_id, "normal", req, sizeof(req),
                       &req_len) != 0 ||
      pq_ssl_write_all(ssl, req, req_len) != 0) {
    emit_error("client", request_id, "request", "write_failed");
    SSL_free(ssl);
    close(fd);
    SSL_CTX_free(ctx);
    return 6;
  }
  char resp[PQ_HTTP_CAP];
  size_t total = 0, header_len = 0;
  if (pq_ssl_read_http(ssl, resp, sizeof(resp), &total, &header_len) != 0) {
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
  if (pq_parse_response(resp, total, header_len, &status, &body, &body_len,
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
  pq_uuid4(obs_id);
  emit_observation("client", request_id, obs_id, version, group);
  SSL_shutdown(ssl);
  SSL_free(ssl);
  close(fd);
  SSL_CTX_free(ctx);
  return 0;
}

static int run_server(void) {
  const char *bind_addr = pq_env("PQ_BIND", "127.0.0.1");
  const char *port = pq_env("PQ_PORT", "19443");
  const char *cert = pq_env("PQ_SERVER_CERT", "/fixtures/certs/server.crt");
  const char *key = pq_env("PQ_SERVER_KEY", "/fixtures/certs/server.key");
  const char *groups = pq_env("PQ_SERVER_GROUPS", "X25519MLKEM768");
  int timeout_ms = get_timeout_ms();
  char request_id[PQ_REQUEST_ID_LEN + 1];
  const char *rid_env = pq_env("PQ_REQUEST_ID", "");
  if (!pq_valid_uuid(rid_env)) {
    emit_error("server", NULL, "config",
               rid_env[0] ? "invalid_request_id" : "missing_request_id");
    return 2;
  }
  strcpy(request_id, rid_env);

  SSL_CTX *ctx = pq_make_ctx(1, cert, key, NULL, groups);
  if (ctx == NULL) {
    emit_error("server", request_id, "config", "tls_context_failed");
    return 2;
  }
  int lfd = pq_listen_tcp(bind_addr, port, 4);
  if (lfd < 0) {
    emit_error("server", request_id, "listen", "listen_failed");
    SSL_CTX_free(ctx);
    return 3;
  }
  if (pq_set_timeout(lfd, timeout_ms) != 0) {
    emit_error("server", request_id, "listen", "timeout_config_failed");
    close(lfd);
    SSL_CTX_free(ctx);
    return 3;
  }
  int cfd = accept(lfd, NULL, NULL);
  if (cfd < 0) {
    int e = errno;
    close(lfd);
    SSL_CTX_free(ctx);
    emit_error("server", request_id, "accept",
               (e == EAGAIN || e == EWOULDBLOCK) ? "accept_timeout"
                                                  : "accept_failed");
    return 3;
  }
  close(lfd);
  pq_set_timeout(cfd, timeout_ms);
  SSL *ssl = SSL_new(ctx);
  if (ssl == NULL) {
    emit_error("server", request_id, "handshake", "ssl_new_failed");
    close(cfd);
    SSL_CTX_free(ctx);
    return 4;
  }
  SSL_set_fd(ssl, cfd);
  if (SSL_accept(ssl) != 1) {
    pq_print_errors("interop-openssl server handshake failed");
    ERR_clear_error();
    emit_error("server", request_id, "handshake", "handshake_failed");
    SSL_free(ssl);
    close(cfd);
    SSL_CTX_free(ctx);
    return 4;
  }
  char group[64] = {0};
  char version[32] = {0};
  if (pq_observe_group(ssl, group, sizeof(group), version, sizeof(version)) !=
      0) {
    emit_error("server", request_id, "observe", "group_observation_failed");
    SSL_free(ssl);
    close(cfd);
    SSL_CTX_free(ctx);
    return 5;
  }

  char req_buf[PQ_HTTP_CAP];
  size_t total = 0, header_len = 0;
  if (pq_ssl_read_http(ssl, req_buf, sizeof(req_buf), &total, &header_len) !=
      0) {
    emit_error("server", request_id, "request",
               "absent_or_malformed_request");
    SSL_free(ssl);
    close(cfd);
    SSL_CTX_free(ctx);
    return 6;
  }
  pq_request_t req;
  const char *reason = NULL;
  if (pq_parse_request(req_buf, total, header_len, &req, &reason) != 0) {
    char out[256];
    size_t n = pq_build_response(400, "Bad Request", NULL, 0, out, sizeof(out));
    if (n > 0) pq_ssl_write_all(ssl, out, n);
    emit_error("server", request_id, "request",
               reason ? reason : "bad_request");
    SSL_shutdown(ssl);
    SSL_free(ssl);
    close(cfd);
    SSL_CTX_free(ctx);
    return 6;
  }
  char obs_id[PQ_REQUEST_ID_LEN + 1];
  pq_uuid4(obs_id);
  emit_observation("server", req.request_id, obs_id, version, group);

  char out[PQ_HTTP_CAP];
  size_t n = pq_build_response(200, "OK", req.body, req.body_len, out,
                               sizeof(out));
  if (n == 0 || pq_ssl_write_all(ssl, out, n) != 0) {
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
    printf("%s\n", OpenSSL_version(OPENSSL_VERSION));
    return 0;
  }
  if (argc < 2 ||
      (strcmp(argv[1], "client") != 0 && strcmp(argv[1], "server") != 0)) {
    fprintf(stderr, "usage: %s client|server|--version\n", argv[0]);
    return 2;
  }
  pq_init();
  if (strcmp(argv[1], "client") == 0) return run_client();
  return run_server();
}
