#include "tls_common.h"

#include <openssl/err.h>
#include <openssl/ssl.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

int main(void) {
  signal(SIGPIPE, SIG_IGN);
  pq_init();

  const char *bind_addr = pq_env("PQ_BIND", "0.0.0.0");
  const char *port = pq_env("PQ_PORT", "8443");
  const char *cert = pq_env("PQ_CERT", "/fixtures/certs/server.crt");
  const char *key = pq_env("PQ_KEY", "/fixtures/certs/server.key");
  const char *groups = pq_env("PQ_GROUPS", "X25519MLKEM768");
  int suppress = strcmp(pq_env("PQ_SUPPRESS_OBSERVATION", "0"), "1") == 0;
  int no_response = strcmp(pq_env("PQ_NO_RESPONSE", "0"), "1") == 0;
  int tickets = strcmp(pq_env("PQ_SESSION_TICKETS", "0"), "1") == 0;
  int timeout_ms = atoi(pq_env("PQ_TIMEOUT_MS", "5000"));
  if (timeout_ms < 100 || timeout_ms > 60000) timeout_ms = 5000;

  SSL_CTX *ctx = pq_make_ctx(1, cert, key, NULL, groups);
  if (ctx == NULL) return 1;
  if (tickets && pq_ctx_enable_server_tickets(ctx) != 0) {
    SSL_CTX_free(ctx);
    return 1;
  }
  int lfd = pq_listen_tcp(bind_addr, port, 16);
  if (lfd < 0) {
    SSL_CTX_free(ctx);
    return 1;
  }

  for (;;) {
    int cfd = accept(lfd, NULL, NULL);
    if (cfd < 0) continue;
    pq_set_timeout(cfd, timeout_ms);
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
      SSL_shutdown(ssl);
      SSL_free(ssl);
      close(cfd);
      continue;
    }
    int reused = SSL_session_reused(ssl);
    const char *reuse_flag = tickets ? (reused == 1 ? "true" : "false") : NULL;

    char req_buf[PQ_HTTP_CAP];
    size_t total = 0, header_len = 0;
    if (pq_ssl_read_http(ssl, req_buf, sizeof(req_buf), &total, &header_len) != 0) {
      SSL_shutdown(ssl);
      SSL_free(ssl);
      close(cfd);
      continue;
    }
    pq_request_t req;
    const char *reason = NULL;
    if (pq_parse_request(req_buf, total, header_len, &req, &reason) != 0) {
      char out[256];
      size_t n = pq_build_response(400, "Bad Request", NULL, 0, out, sizeof(out));
      if (n > 0) pq_ssl_write_all(ssl, out, n);
      SSL_shutdown(ssl);
      SSL_free(ssl);
      close(cfd);
      continue;
    }

    if (!suppress) {
      char obs_id[PQ_REQUEST_ID_LEN + 1];
      pq_uuid4(obs_id);
      pq_event_t ev;
      memset(&ev, 0, sizeof(ev));
      strcpy(ev.event_type, "hop_observation");
      ev.hop = "B";
      ev.side = "backend";
      ev.from = "edge";
      ev.to = "backend";
      ev.request_id = req.request_id;
      ev.observation_id = obs_id;
      ev.tls_version = version;
      ev.group = group;
      ev.session_reused = reuse_flag;
      pq_emit_event(&ev);
    }

    if (no_response) {
      SSL_shutdown(ssl);
      SSL_free(ssl);
      close(cfd);
      continue;
    }

    char out[PQ_HTTP_CAP];
    size_t n = pq_build_response(200, "OK", req.body, req.body_len, out, sizeof(out));
    if (n > 0) pq_ssl_write_all(ssl, out, n);
    SSL_shutdown(ssl);
    SSL_free(ssl);
    close(cfd);
  }
  /* not reached */
}
