#include "tls_common.h"

#include <openssl/err.h>
#include <openssl/ssl.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

static void emit_error(const char *request_id, const char *stage,
                       const char *reason) {
  pq_event_t ev;
  memset(&ev, 0, sizeof(ev));
  strcpy(ev.event_type, "transport_error");
  ev.hop = "A";
  ev.side = "client";
  ev.from = "client";
  ev.to = "edge";
  ev.request_id = request_id;
  ev.stage = stage;
  ev.reason = reason;
  pq_emit_event(&ev);
}

static void close_tls(SSL *ssl, int fd, int do_shutdown) {
  if (ssl != NULL) {
    if (do_shutdown) SSL_shutdown(ssl);
    SSL_free(ssl);
  }
  if (fd >= 0) close(fd);
}

typedef struct {
  SSL_CTX *ctx;
  const char *host;
  const char *port;
  const char *server_name;
  const char *id_mode;
  int timeout_ms;
  int resumption_enabled;
} client_cfg_t;

/* One fresh TCP + TLS connection carrying one HTTP request. */
static int send_one(client_cfg_t *cfg, const char *request_id,
                    SSL_SESSION *resume_session, int require_reuse,
                    SSL_SESSION **new_session_out) {
  if (new_session_out != NULL) *new_session_out = NULL;

  int fd = pq_connect_tcp(cfg->host, cfg->port, cfg->timeout_ms);
  if (fd < 0) {
    emit_error(request_id, "tcp_connect", "connect_failed");
    return 3;
  }
  SSL *ssl = SSL_new(cfg->ctx);
  if (ssl == NULL) {
    pq_print_errors("SSL_new");
    emit_error(request_id, "handshake", "ssl_new_failed");
    close_tls(NULL, fd, 0);
    return 3;
  }
  SSL_set_fd(ssl, fd);
  if (pq_ssl_set_peer(ssl, cfg->server_name) != 0) {
    emit_error(request_id, "handshake", "peer_name_config_failed");
    close_tls(ssl, fd, 0);
    return 3;
  }
  if (resume_session != NULL) {
    if (SSL_set_session(ssl, resume_session) != 1) {
      pq_print_errors("SSL_set_session");
      emit_error(request_id, "handshake", "session_set_failed");
      close_tls(ssl, fd, 0);
      return 3;
    }
  }
  if (SSL_connect(ssl) != 1) {
    long vr = SSL_get_verify_result(ssl);
    pq_print_errors("TLS handshake failed");
    fprintf(stderr, "verify result: %ld (%s)\n", vr,
            X509_verify_cert_error_string(vr));
    emit_error(request_id, "handshake", "handshake_failed");
    close_tls(ssl, fd, 0);
    return 4;
  }

  int reused = SSL_session_reused(ssl);
  if (require_reuse && reused != 1) {
    emit_error(request_id, "resumption", "session_not_reused");
    close_tls(ssl, fd, 0);
    return 10;
  }

  char group[64] = {0};
  char version[32] = {0};
  if (pq_observe_group(ssl, group, sizeof(group), version, sizeof(version)) != 0) {
    emit_error(request_id, "observe", "group_observation_failed");
    close_tls(ssl, fd, 0);
    return 5;
  }

  char req[1024];
  size_t req_len = 0;
  if (pq_build_request(cfg->host, request_id, cfg->id_mode, req, sizeof(req),
                       &req_len) != 0) {
    emit_error(request_id, "request", "request_build_failed");
    close_tls(ssl, fd, 0);
    return 5;
  }
  if (pq_ssl_write_all(ssl, req, req_len) != 0) {
    emit_error(request_id, "request", "write_failed");
    close_tls(ssl, fd, 0);
    return 6;
  }

  char resp[PQ_HTTP_CAP];
  size_t total = 0, header_len = 0;
  int rr = pq_ssl_read_http(ssl, resp, sizeof(resp), &total, &header_len);
  if (rr != 0) {
    emit_error(request_id, "response", "absent_or_malformed_response");
    close_tls(ssl, fd, 0);
    return 7;
  }
  int status = 0;
  const char *body = NULL;
  size_t body_len = 0;
  const char *reason = NULL;
  if (pq_parse_response(resp, total, header_len, &status, &body, &body_len,
                        &reason) != 0) {
    emit_error(request_id, "response", reason ? reason : "malformed_response");
    close_tls(ssl, fd, 0);
    return 7;
  }
  if (status != 200) {
    char rbuf[48];
    snprintf(rbuf, sizeof(rbuf), "http_status_%d", status);
    emit_error(request_id, "response", rbuf);
    close_tls(ssl, fd, 0);
    return 8;
  }

  /* Expected body is the exact request body for normal mode. */
  char expected[PQ_MAX_BODY + 1];
  size_t expected_len = 0;
  {
    char body_id[PQ_REQUEST_ID_LEN + 1];
    strcpy(body_id, request_id);
    if (strcmp(cfg->id_mode, "mismatch-body") == 0) {
      body_id[0] = (body_id[0] == '0') ? '1' : '0';
    }
    int n = snprintf(expected, sizeof(expected), "PQPROBE %s", body_id);
    expected_len = (n > 0) ? (size_t)n : 0;
  }
  if (body_len != expected_len || memcmp(body, expected, expected_len) != 0) {
    emit_error(request_id, "response", "body_echo_mismatch");
    close_tls(ssl, fd, 0);
    return 9;
  }

  char obs_id[PQ_REQUEST_ID_LEN + 1];
  pq_uuid4(obs_id);
  pq_event_t ev;
  memset(&ev, 0, sizeof(ev));
  strcpy(ev.event_type, "hop_observation");
  ev.hop = "A";
  ev.side = "client";
  ev.from = "client";
  ev.to = "edge";
  ev.request_id = request_id;
  ev.observation_id = obs_id;
  ev.tls_version = version;
  ev.group = group;
  if (cfg->resumption_enabled) {
    ev.session_reused = reused == 1 ? "true" : "false";
  }
  pq_emit_event(&ev);

  if (new_session_out != NULL) {
    SSL_SESSION *next = SSL_get1_session(ssl);
    if (next == NULL) {
      emit_error(request_id, "resumption", "session_not_available");
      close_tls(ssl, fd, 1);
      return 10;
    }
    *new_session_out = next;
  }

  close_tls(ssl, fd, 1);
  return 0;
}

int main(void) {
  signal(SIGPIPE, SIG_IGN);
  pq_init();

  const char *host = pq_env("PQ_EDGE_HOST", "edge");
  const char *port = pq_env("PQ_EDGE_PORT", "8443");
  const char *server_name = pq_env("PQ_SERVER_NAME", "edge");
  const char *ca_file = pq_env("PQ_CA", "/fixtures/certs/ca.crt");
  const char *groups = pq_env("PQ_GROUPS", "X25519MLKEM768");
  const char *id_mode = pq_env("PQ_TEST_ID_MODE", "normal");
  int timeout_ms = atoi(pq_env("PQ_TIMEOUT_MS", "5000"));
  if (timeout_ms < 100 || timeout_ms > 60000) timeout_ms = 5000;
  int resumption_enabled = strcmp(pq_env("PQ_SESSION_RESUME", "0"), "1") == 0;
  int session_requests = atoi(pq_env("PQ_SESSION_REQUESTS", "1"));
  if (session_requests < 1) session_requests = 1;
  if (session_requests > 4) session_requests = 4;
  if (resumption_enabled && session_requests < 2) session_requests = 2;

  char request_id[PQ_REQUEST_ID_LEN + 1];
  const char *id_env = pq_env("PQ_REQUEST_ID", "");
  if (id_env[0] != '\0') {
    if (!pq_valid_uuid(id_env)) {
      fprintf(stderr, "PQ_REQUEST_ID is not a valid UUID\n");
      emit_error(NULL, "config", "invalid_request_id");
      return 2;
    }
    strcpy(request_id, id_env);
  } else {
    pq_uuid4(request_id);
  }

  SSL_CTX *ctx = pq_make_ctx(0, NULL, NULL, ca_file, groups);
  if (ctx == NULL) {
    emit_error(request_id, "config", "tls_context_failed");
    return 2;
  }
  if (resumption_enabled && pq_ctx_enable_client_resumption(ctx) != 0) {
    emit_error(request_id, "config", "resumption_config_failed");
    SSL_CTX_free(ctx);
    return 2;
  }

  client_cfg_t cfg = {ctx, host, port, server_name, id_mode, timeout_ms,
                      resumption_enabled};
  SSL_SESSION *resume_session = NULL;

  for (int attempt = 0; attempt < session_requests; attempt++) {
    char attempt_id[PQ_REQUEST_ID_LEN + 1];
    if (attempt == 0) {
      strcpy(attempt_id, request_id);
    } else {
      pq_uuid4(attempt_id);
    }
    SSL_SESSION *next_session = NULL;
    int rc = send_one(&cfg, attempt_id, resume_session,
                      resumption_enabled && attempt > 0, &next_session);
    if (rc != 0) {
      SSL_SESSION_free(next_session);
      SSL_SESSION_free(resume_session);
      SSL_CTX_free(ctx);
      return rc;
    }
    if (resumption_enabled) {
      SSL_SESSION_free(resume_session);
      resume_session = next_session;
    } else {
      SSL_SESSION_free(next_session);
    }
  }

  SSL_SESSION_free(resume_session);
  SSL_CTX_free(ctx);
  return 0;
}
