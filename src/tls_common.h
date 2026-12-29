#ifndef PQ_TLS_COMMON_H
#define PQ_TLS_COMMON_H

#include <stddef.h>
#include <sys/types.h>
#include <openssl/ssl.h>

#define PQ_MAX_HEADER 8192
#define PQ_MAX_BODY 512
#define PQ_HTTP_CAP (PQ_MAX_HEADER + PQ_MAX_BODY)
#define PQ_REQUEST_ID_LEN 36

typedef struct {
  char event_type[32];
  const char *hop;
  const char *side;
  const char *from;
  const char *to;
  const char *request_id;
  const char *observation_id;
  const char *tls_version;
  const char *group;
  const char *session_reused;
  const char *stage;
  const char *reason;
} pq_event_t;

typedef struct {
  char request_id[PQ_REQUEST_ID_LEN + 1];
  char body[PQ_MAX_BODY + 1];
  size_t body_len;
} pq_request_t;

void pq_init(void);
void pq_print_errors(const char *prefix);
SSL_CTX *pq_make_ctx(int is_server, const char *cert_file, const char *key_file,
                     const char *ca_file, const char *groups);
int pq_ctx_enable_server_tickets(SSL_CTX *ctx);
int pq_ctx_enable_client_resumption(SSL_CTX *ctx);
int pq_ssl_set_peer(SSL *ssl, const char *server_name);
int pq_observe_group(SSL *ssl, char *group_out, size_t group_len,
                     char *version_out, size_t version_len);
void pq_uuid4(char out[PQ_REQUEST_ID_LEN + 1]);
int pq_valid_uuid(const char *s);
int pq_emit_event(const pq_event_t *ev);

int pq_connect_tcp(const char *host, const char *port, int timeout_ms);
int pq_listen_tcp(const char *bind_addr, const char *port, int backlog);
int pq_set_timeout(int fd, int timeout_ms);
int pq_ssl_write_all(SSL *ssl, const void *buf, size_t len);
int pq_ssl_read_http(SSL *ssl, char *out, size_t out_cap, size_t *total_out,
                     size_t *header_len_out);
int pq_parse_request(char *buf, size_t total, size_t header_len,
                     pq_request_t *out, const char **reason);
int pq_parse_response(const char *buf, size_t total, size_t header_len,
                      int *status_out, const char **body, size_t *body_len,
                      const char **reason);
int pq_build_request(const char *host, const char *request_id,
                     const char *id_header_mode, char *out, size_t out_cap,
                     size_t *out_len);
size_t pq_build_response(int status, const char *reason, const char *body,
                         size_t body_len, char *out, size_t out_cap);
const char *pq_env(const char *name, const char *def);

#endif
