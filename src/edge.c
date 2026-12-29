#include "tls_common.h"

#include <openssl/err.h>
#include <openssl/ssl.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

static int timeout_ms = 5000;

static void send_status(SSL *ssl, int status, const char *reason) {
  char out[256];
  size_t n = pq_build_response(status, reason, NULL, 0, out, sizeof(out));
  if (n > 0) pq_ssl_write_all(ssl, out, n);
}

static void emit_transport_error(const char *request_id, const char *stage,
                                 const char *reason) {
  pq_event_t ev;
  memset(&ev, 0, sizeof(ev));
  strcpy(ev.event_type, "transport_error");
  ev.hop = "B";
  ev.side = "edge";
  ev.from = "edge";
  ev.to = "backend";
  ev.request_id = request_id;
  ev.stage = stage;
  ev.reason = reason;
  pq_emit_event(&ev);
}

static void emit_hop_observation(const char *hop, const char *from, const char *to,
                                 const char *request_id, const char *group,
                                 const char *version,
                                 const char *session_reused) {
  char obs_id[PQ_REQUEST_ID_LEN + 1];
  pq_uuid4(obs_id);
  pq_event_t ev;
  memset(&ev, 0, sizeof(ev));
  strcpy(ev.event_type, "hop_observation");
  ev.hop = hop;
  ev.side = "edge";
  ev.from = from;
  ev.to = to;
  ev.request_id = request_id;
  ev.observation_id = obs_id;
  ev.tls_version = version;
  ev.group = group;
  ev.session_reused = session_reused;
  pq_emit_event(&ev);
}

int main(void) {
  signal(SIGPIPE, SIG_IGN);
  pq_init();

  const char *bind_addr = pq_env("PQ_BIND", "0.0.0.0");
  const char *port = pq_env("PQ_PORT", "8443");
  const char *cert = pq_env("PQ_CERT", "/fixtures/certs/server.crt");
  const char *key = pq_env("PQ_KEY", "/fixtures/certs/server.key");
  const char *hop_a_groups = pq_env("PQ_GROUPS", "X25519MLKEM768");
  const char *up_host = pq_env("PQ_UPSTREAM_HOST", "backend");
  const char *up_port = pq_env("PQ_UPSTREAM_PORT", "8443");
  const char *up_name = pq_env("PQ_UPSTREAM_SERVER_NAME", "backend");
  const char *up_ca = pq_env("PQ_UPSTREAM_CA", "/fixtures/certs/ca.crt");
  const char *up_groups = pq_env("PQ_UPSTREAM_GROUPS", "X25519MLKEM768");
  int suppress_hop_b = strcmp(pq_env("PQ_SUPPRESS_HOP_B", "0"), "1") == 0;
  int hop_a_tickets = strcmp(pq_env("PQ_SESSION_TICKETS", "0"), "1") == 0;
  int upstream_resume = strcmp(pq_env("PQ_UPSTREAM_RESUME", "0"), "1") == 0;
  timeout_ms = atoi(pq_env("PQ_TIMEOUT_MS", "5000"));
  if (timeout_ms < 100 || timeout_ms > 60000) timeout_ms = 5000;

  SSL_CTX *in_ctx = pq_make_ctx(1, cert, key, NULL, hop_a_groups);
  if (in_ctx == NULL) return 1;
  if (hop_a_tickets && pq_ctx_enable_server_tickets(in_ctx) != 0) {
    SSL_CTX_free(in_ctx);
    return 1;
  }
  SSL_CTX *out_ctx = pq_make_ctx(0, NULL, NULL, up_ca, up_groups);
  if (out_ctx == NULL) {
    SSL_CTX_free(in_ctx);
    return 1;
  }
  if (upstream_resume && pq_ctx_enable_client_resumption(out_ctx) != 0) {
    SSL_CTX_free(out_ctx);
    SSL_CTX_free(in_ctx);
    return 1;
  }
  SSL_SESSION *up_session = NULL;
  int lfd = pq_listen_tcp(bind_addr, port, 16);
  if (lfd < 0) {
    SSL_CTX_free(out_ctx);
    SSL_CTX_free(in_ctx);
    return 1;
  }

  for (;;) {
    int cfd = accept(lfd, NULL, NULL);
    if (cfd < 0) continue;
    pq_set_timeout(cfd, timeout_ms);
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

    char group_a[64] = {0};
    char version_a[32] = {0};
    if (pq_observe_group(cssl, group_a, sizeof(group_a), version_a, sizeof(version_a)) != 0) {
      SSL_free(cssl);
      close(cfd);
      continue;
    }
    int reused_a = SSL_session_reused(cssl);
    const char *reuse_a = hop_a_tickets ? (reused_a == 1 ? "true" : "false") : NULL;

    char req_buf[PQ_HTTP_CAP];
    size_t total = 0, header_len = 0;
    if (pq_ssl_read_http(cssl, req_buf, sizeof(req_buf), &total, &header_len) != 0) {
      SSL_free(cssl);
      close(cfd);
      continue;
    }
    pq_request_t req;
    const char *reason = NULL;
    if (pq_parse_request(req_buf, total, header_len, &req, &reason) != 0) {
      pq_event_t ev;
      memset(&ev, 0, sizeof(ev));
      strcpy(ev.event_type, "edge_reject");
      ev.hop = "A";
      ev.side = "edge";
      ev.from = "client";
      ev.to = "edge";
      ev.stage = "request_parse";
      ev.reason = reason ? reason : "bad_request";
      pq_emit_event(&ev);
      send_status(cssl, 400, "Bad Request");
      SSL_shutdown(cssl);
      SSL_free(cssl);
      close(cfd);
      continue;
    }

    emit_hop_observation("A", "client", "edge", req.request_id, group_a,
                         version_a, reuse_a);

    /* Fresh upstream TCP + TLS connection for every request. Resumption is
     * opt-in for the resumption test only; default is a full handshake. */
    int ufd = pq_connect_tcp(up_host, up_port, timeout_ms);
    if (ufd < 0) {
      send_status(cssl, 502, "Bad Gateway");
      emit_transport_error(req.request_id, "upstream_connect", "connect_failed");
      SSL_shutdown(cssl);
      SSL_free(cssl);
      close(cfd);
      continue;
    }
    SSL *ussl = SSL_new(out_ctx);
    if (ussl == NULL) {
      close(ufd);
      send_status(cssl, 502, "Bad Gateway");
      emit_transport_error(req.request_id, "upstream_handshake", "ssl_new_failed");
      SSL_free(cssl);
      close(cfd);
      continue;
    }
    SSL_set_fd(ussl, ufd);
    if (upstream_resume && up_session != NULL) {
      if (SSL_set_session(ussl, up_session) != 1) {
        pq_print_errors("SSL_set_session");
        SSL_free(ussl);
        close(ufd);
        send_status(cssl, 502, "Bad Gateway");
        emit_transport_error(req.request_id, "upstream_handshake",
                             "session_set_failed");
        SSL_shutdown(cssl);
        SSL_free(cssl);
        close(cfd);
        continue;
      }
    }
    if (pq_ssl_set_peer(ussl, up_name) != 0 || SSL_connect(ussl) != 1) {
      pq_print_errors("upstream handshake failed");
      ERR_clear_error();
      SSL_free(ussl);
      close(ufd);
      send_status(cssl, 502, "Bad Gateway");
      emit_transport_error(req.request_id, "upstream_handshake", "handshake_failed");
      SSL_shutdown(cssl);
      SSL_free(cssl);
      close(cfd);
      continue;
    }
    int reused_b = SSL_session_reused(ussl);
    if (upstream_resume && up_session != NULL && reused_b != 1) {
      SSL_free(ussl);
      close(ufd);
      send_status(cssl, 502, "Bad Gateway");
      emit_transport_error(req.request_id, "upstream_resumption",
                           "session_not_reused");
      SSL_shutdown(cssl);
      SSL_free(cssl);
      close(cfd);
      continue;
    }
    const char *reuse_b = upstream_resume ? (reused_b == 1 ? "true" : "false") : NULL;

    char group_b[64] = {0};
    char version_b[32] = {0};
    if (pq_observe_group(ussl, group_b, sizeof(group_b), version_b, sizeof(version_b)) != 0) {
      SSL_free(ussl);
      close(ufd);
      send_status(cssl, 502, "Bad Gateway");
      emit_transport_error(req.request_id, "upstream_observe", "group_observation_failed");
      SSL_shutdown(cssl);
      SSL_free(cssl);
      close(cfd);
      continue;
    }

    if (!suppress_hop_b) {
      emit_hop_observation("B", "edge", "backend", req.request_id, group_b,
                           version_b, reuse_b);
    }

    char up_req[1024];
    size_t up_req_len = 0;
    if (pq_build_request(up_host, req.request_id, "normal", up_req, sizeof(up_req),
                         &up_req_len) != 0 ||
        pq_ssl_write_all(ussl, up_req, up_req_len) != 0) {
      SSL_free(ussl);
      close(ufd);
      send_status(cssl, 502, "Bad Gateway");
      emit_transport_error(req.request_id, "upstream_request", "write_failed");
      SSL_shutdown(cssl);
      SSL_free(cssl);
      close(cfd);
      continue;
    }

    char resp_buf[PQ_HTTP_CAP];
    size_t resp_total = 0, resp_header_len = 0;
    if (pq_ssl_read_http(ussl, resp_buf, sizeof(resp_buf), &resp_total,
                         &resp_header_len) != 0) {
      SSL_free(ussl);
      close(ufd);
      send_status(cssl, 502, "Bad Gateway");
      emit_transport_error(req.request_id, "upstream_response", "absent_or_malformed_response");
      SSL_shutdown(cssl);
      SSL_free(cssl);
      close(cfd);
      continue;
    }
    int status = 0;
    const char *body = NULL;
    size_t body_len = 0;
    const char *rreason = NULL;
    if (pq_parse_response(resp_buf, resp_total, resp_header_len, &status, &body,
                          &body_len, &rreason) != 0) {
      SSL_free(ussl);
      close(ufd);
      send_status(cssl, 502, "Bad Gateway");
      emit_transport_error(req.request_id, "upstream_response",
                           rreason ? rreason : "malformed_response");
      SSL_shutdown(cssl);
      SSL_free(cssl);
      close(cfd);
      continue;
    }
    if (status != 200 || body_len != req.body_len ||
        memcmp(body, req.body, req.body_len) != 0) {
      SSL_free(ussl);
      close(ufd);
      send_status(cssl, 502, "Bad Gateway");
      emit_transport_error(req.request_id, "upstream_response",
                           status != 200 ? "backend_status_non_200"
                                         : "backend_body_mismatch");
      SSL_shutdown(cssl);
      SSL_free(cssl);
      close(cfd);
      continue;
    }

    if (upstream_resume) {
      SSL_SESSION *next_session = SSL_get1_session(ussl);
      if (next_session == NULL) {
        SSL_free(ussl);
        close(ufd);
        send_status(cssl, 502, "Bad Gateway");
        emit_transport_error(req.request_id, "upstream_resumption",
                             "session_not_available");
        SSL_shutdown(cssl);
        SSL_free(cssl);
        close(cfd);
        continue;
      }
      SSL_SESSION_free(up_session);
      up_session = next_session;
    }

    SSL_shutdown(ussl);
    SSL_free(ussl);
    close(ufd);

    char out[PQ_HTTP_CAP];
    size_t n = pq_build_response(200, "OK", body, body_len, out, sizeof(out));
    if (n > 0) pq_ssl_write_all(cssl, out, n);
    SSL_shutdown(cssl);
    SSL_free(cssl);
    close(cfd);
  }
  /* not reached */
}
