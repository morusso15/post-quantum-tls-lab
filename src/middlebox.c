/* Synthetic TCP middlebox relay for packet-size and cost measurements.
 *
 * Runs on loopback inside one fresh container between a pinned client stack
 * and server stack. It parses only the first TLS record and handshake header
 * to measure the ClientHello, then applies one deterministic policy:
 *   pass          forward everything unchanged
 *   limit-reject  close both sides when ClientHello record exceeds a limit
 *   limit-drop    hold both sides for a fixed time, then close (silent drop)
 *   fragment      forward in small chunks with a fixed delay between chunks
 *   drop-after    forward a fixed byte count, then close (truncated flight)
 *
 * It emits one sanitized JSONL event with byte counts and monotonic timing.
 * It never logs payload bytes, keys, or certificate contents. */
#include <arpa/inet.h>
#include <errno.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <poll.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <time.h>
#include <unistd.h>

#define MB_SCHEMA "pqcutover.middlebox.event.v1"
#define MB_EVENT_TYPE "middlebox_result"
#define MB_VERSION "pqcutover-middlebox 1"
#define MB_REQUEST_ID_LEN 36
#define MB_MAX_RECORD 16384
#define MB_FIRST_CAP (5 + MB_MAX_RECORD)

typedef struct {
  char request_id[MB_REQUEST_ID_LEN + 1];
  char mode[32];
  int front_port;
  int backend_port;
  int limit_bytes;
  int chunk_bytes;
  int chunk_delay_ms;
  int drop_after_client_bytes;
  int drop_wait_ms;
  int accept_timeout_ms;
  int hello_timeout_ms;
  int relay_timeout_ms;
} mb_config_t;

typedef struct {
  char buf[2048];
  size_t len;
} ebuf_t;

static const char *env_or(const char *name, const char *def) {
  const char *v = getenv(name);
  return (v != NULL && v[0] != '\0') ? v : def;
}

static int parse_int_range(const char *s, int min, int max, int *out) {
  if (s == NULL || s[0] == '\0') return -1;
  errno = 0;
  char *end = NULL;
  long v = strtol(s, &end, 10);
  if (errno != 0 || end == s || *end != '\0' || v < min || v > max) return -1;
  *out = (int)v;
  return 0;
}

static int env_int(const char *name, const char *def, int min, int max,
                   int *out) {
  return parse_int_range(env_or(name, def), min, max, out);
}

static int is_hex(char c) {
  return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') ||
         (c >= 'A' && c <= 'F');
}

static int valid_uuid(const char *s) {
  if (s == NULL || strlen(s) != MB_REQUEST_ID_LEN) return 0;
  for (int i = 0; i < MB_REQUEST_ID_LEN; i++) {
    if (i == 8 || i == 13 || i == 18 || i == 23) {
      if (s[i] != '-') return 0;
    } else if (!is_hex(s[i])) {
      return 0;
    }
  }
  return 1;
}

static long long mono_ms(void) {
  struct timespec ts;
  clock_gettime(CLOCK_MONOTONIC, &ts);
  return (long long)ts.tv_sec * 1000 + (long long)(ts.tv_nsec / 1000000);
}

static void sleep_ms(int ms) {
  struct timespec req;
  req.tv_sec = ms / 1000;
  req.tv_nsec = (long)(ms % 1000) * 1000000L;
  while (nanosleep(&req, &req) != 0 && errno == EINTR) {
  }
}

static void utc_now(char *out, size_t cap) {
  time_t now = time(NULL);
  struct tm tmv;
  gmtime_r(&now, &tmv);
  strftime(out, cap, "%Y-%m-%dT%H:%M:%SZ", &tmv);
}

static void eb_puts(ebuf_t *e, const char *s) {
  while (s != NULL && *s != '\0' && e->len + 1 < sizeof(e->buf)) {
    e->buf[e->len++] = *s++;
  }
  e->buf[e->len] = '\0';
}

static void eb_str(ebuf_t *e, const char *key, const char *val) {
  if (val == NULL) return;
  eb_puts(e, ",\"");
  eb_puts(e, key);
  eb_puts(e, "\":\"");
  eb_puts(e, val);
  eb_puts(e, "\"");
}

static void eb_num(ebuf_t *e, const char *key, long long val) {
  char num[32];
  snprintf(num, sizeof(num), "%lld", val);
  eb_puts(e, ",\"");
  eb_puts(e, key);
  eb_puts(e, "\":");
  eb_puts(e, num);
}

static void emit_event(const mb_config_t *c, const char *action,
                       const char *reason, long long hello_bytes,
                       long long record_bytes, long long client_forwarded,
                       long long server_forwarded, long long client_chunks,
                       long long server_chunks, long long duration_ms,
                       long long hello_ms, long long first_server_ms) {
  char ts[32];
  utc_now(ts, sizeof(ts));
  ebuf_t e;
  e.len = 0;
  e.buf[0] = '\0';
  eb_puts(&e, "{\"schema\":\"");
  eb_puts(&e, MB_SCHEMA);
  eb_puts(&e, "\"");
  eb_str(&e, "event_type", MB_EVENT_TYPE);
  eb_str(&e, "request_id", c->request_id);
  eb_str(&e, "mode", c->mode);
  eb_str(&e, "action", action);
  eb_str(&e, "reason", reason);
  eb_num(&e, "limit_bytes", c->limit_bytes);
  eb_num(&e, "chunk_bytes", c->chunk_bytes);
  eb_num(&e, "chunk_delay_ms", c->chunk_delay_ms);
  eb_num(&e, "drop_after_client_bytes", c->drop_after_client_bytes);
  eb_num(&e, "drop_wait_ms", c->drop_wait_ms);
  eb_num(&e, "client_hello_bytes", hello_bytes);
  eb_num(&e, "client_hello_record_bytes", record_bytes);
  eb_num(&e, "client_bytes_forwarded", client_forwarded);
  eb_num(&e, "server_bytes_forwarded", server_forwarded);
  eb_num(&e, "total_bytes_forwarded", client_forwarded + server_forwarded);
  eb_num(&e, "client_chunks", client_chunks);
  eb_num(&e, "server_chunks", server_chunks);
  eb_num(&e, "duration_ms", duration_ms);
  eb_num(&e, "client_hello_ms", hello_ms);
  eb_num(&e, "first_server_byte_ms", first_server_ms);
  eb_str(&e, "observed_at", ts);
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

static void emit_error(const mb_config_t *c, const char *action,
                       const char *reason) {
  emit_event(c, action, reason, -1, -1, 0, 0, 0, 0, -1, -1, -1);
}

static int load_config(mb_config_t *c, char *err, size_t err_cap) {
  memset(c, 0, sizeof(*c));
  const char *rid = env_or("PQ_MB_REQUEST_ID", env_or("PQ_REQUEST_ID", ""));
  if (!valid_uuid(rid)) {
    snprintf(err, err_cap, "missing or invalid PQ_MB_REQUEST_ID/PQ_REQUEST_ID");
    return -1;
  }
  memcpy(c->request_id, rid, MB_REQUEST_ID_LEN);
  c->request_id[MB_REQUEST_ID_LEN] = '\0';

  const char *mode = env_or("PQ_MB_MODE", "pass");
  if (strcmp(mode, "pass") != 0 && strcmp(mode, "limit-reject") != 0 &&
      strcmp(mode, "limit-drop") != 0 && strcmp(mode, "fragment") != 0 &&
      strcmp(mode, "drop-after") != 0) {
    snprintf(err, err_cap, "unsupported PQ_MB_MODE");
    return -1;
  }
  snprintf(c->mode, sizeof(c->mode), "%s", mode);

  if (env_int("PQ_MB_PORT", "19443", 1, 65535, &c->front_port) != 0 ||
      env_int("PQ_MB_TARGET_PORT", "19543", 1, 65535, &c->backend_port) != 0) {
    snprintf(err, err_cap, "invalid listen or target port");
    return -1;
  }
  if (c->front_port == c->backend_port) {
    snprintf(err, err_cap, "listen and target ports must differ");
    return -1;
  }
  if (env_int("PQ_MB_LIMIT_BYTES", "0", 0, 65535, &c->limit_bytes) != 0 ||
      env_int("PQ_MB_CHUNK_BYTES", "0", 0, 8192, &c->chunk_bytes) != 0 ||
      env_int("PQ_MB_CHUNK_DELAY_MS", "0", 0, 1000, &c->chunk_delay_ms) != 0 ||
      env_int("PQ_MB_DROP_AFTER_CLIENT_BYTES", "0", 0, MB_MAX_RECORD,
              &c->drop_after_client_bytes) != 0 ||
      env_int("PQ_MB_DROP_WAIT_MS", "0", 0, 10000, &c->drop_wait_ms) != 0 ||
      env_int("PQ_MB_ACCEPT_TIMEOUT_MS", "5000", 100, 60000,
              &c->accept_timeout_ms) != 0 ||
      env_int("PQ_MB_HELLO_TIMEOUT_MS", "5000", 100, 60000,
              &c->hello_timeout_ms) != 0 ||
      env_int("PQ_MB_RELAY_TIMEOUT_MS", "5000", 100, 60000,
              &c->relay_timeout_ms) != 0) {
    snprintf(err, err_cap, "invalid numeric middlebox setting");
    return -1;
  }
  if ((strcmp(c->mode, "limit-reject") == 0 ||
       strcmp(c->mode, "limit-drop") == 0) &&
      c->limit_bytes <= 0) {
    snprintf(err, err_cap, "limit mode requires PQ_MB_LIMIT_BYTES > 0");
    return -1;
  }
  if (strcmp(c->mode, "fragment") == 0 && c->chunk_bytes <= 0) {
    snprintf(err, err_cap, "fragment mode requires PQ_MB_CHUNK_BYTES > 0");
    return -1;
  }
  if (strcmp(c->mode, "drop-after") == 0 && c->drop_after_client_bytes <= 0) {
    snprintf(err, err_cap,
             "drop-after mode requires PQ_MB_DROP_AFTER_CLIENT_BYTES > 0");
    return -1;
  }
  return 0;
}

static int set_sock_timeout(int fd, int timeout_ms) {
  struct timeval tv;
  tv.tv_sec = timeout_ms / 1000;
  tv.tv_usec = (timeout_ms % 1000) * 1000;
  if (setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv)) != 0) return -1;
  if (setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv)) != 0) return -1;
  int one = 1;
  if (setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &one, sizeof(one)) != 0)
    return -1;
  return 0;
}

static int listen_loopback(int port) {
  int fd = socket(AF_INET, SOCK_STREAM, 0);
  if (fd < 0) return -1;
  int one = 1;
  if (setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one)) != 0) {
    close(fd);
    return -1;
  }
  struct sockaddr_in addr;
  memset(&addr, 0, sizeof(addr));
  addr.sin_family = AF_INET;
  addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
  addr.sin_port = htons((uint16_t)port);
  if (bind(fd, (struct sockaddr *)&addr, sizeof(addr)) != 0 ||
      listen(fd, 4) != 0) {
    close(fd);
    return -1;
  }
  return fd;
}

static int connect_backend(int port, int timeout_ms) {
  struct sockaddr_in addr;
  memset(&addr, 0, sizeof(addr));
  addr.sin_family = AF_INET;
  addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
  addr.sin_port = htons((uint16_t)port);
  long long deadline = mono_ms() + timeout_ms;
  for (;;) {
    int fd = socket(AF_INET, SOCK_STREAM, 0);
    if (fd < 0) return -1;
    if (connect(fd, (struct sockaddr *)&addr, sizeof(addr)) == 0) {
      if (set_sock_timeout(fd, timeout_ms) != 0) {
        close(fd);
        return -1;
      }
      return fd;
    }
    close(fd);
    if (mono_ms() >= deadline) return -1;
    sleep_ms(10);
  }
}

static int wait_readable(int fd, long long deadline) {
  for (;;) {
    long long remain = deadline - mono_ms();
    if (remain <= 0) return 0;
    struct pollfd pfd;
    pfd.fd = fd;
    pfd.events = POLLIN;
    pfd.revents = 0;
    int pr = poll(&pfd, 1, (int)remain);
    if (pr < 0) {
      if (errno == EINTR) continue;
      return -1;
    }
    if (pr == 0) return 0;
    return 1;
  }
}

static int read_exact(int fd, unsigned char *buf, size_t len,
                      long long deadline, int *timed_out) {
  size_t got = 0;
  *timed_out = 0;
  while (got < len) {
    int ready = wait_readable(fd, deadline);
    if (ready == 0) {
      *timed_out = 1;
      return -1;
    }
    if (ready < 0) return -1;
    ssize_t n = recv(fd, buf + got, len - got, 0);
    if (n > 0) {
      got += (size_t)n;
    } else if (n == 0) {
      return -1;
    } else {
      if (errno == EINTR) continue;
      if (errno == EAGAIN || errno == EWOULDBLOCK) continue;
      return -1;
    }
  }
  return 0;
}

static int forward_all(int dst, const unsigned char *data, size_t len,
                       int chunk_bytes, int chunk_delay_ms,
                       long long *bytes_out, long long *chunks_out,
                       long long deadline) {
  size_t off = 0;
  while (off < len) {
    if (mono_ms() >= deadline) return -1;
    size_t remain = len - off;
    size_t want = (chunk_bytes > 0 && remain > (size_t)chunk_bytes)
                      ? (size_t)chunk_bytes
                      : remain;
    if (chunk_delay_ms > 0 && *chunks_out > 0) sleep_ms(chunk_delay_ms);
    ssize_t n = send(dst, data + off, want, 0);
    if (n < 0) {
      if (errno == EINTR) continue;
      if (errno == EPIPE || errno == ECONNRESET) return -2;
      return -1;
    }
    if (n == 0) return -1;
    off += (size_t)n;
    *bytes_out += (long long)n;
    (*chunks_out)++;
  }
  return 0;
}

static void close_pair(int cfd, int sfd) {
  if (cfd >= 0) {
    shutdown(cfd, SHUT_RDWR);
    close(cfd);
  }
  if (sfd >= 0) {
    shutdown(sfd, SHUT_RDWR);
    close(sfd);
  }
}

int main(int argc, char **argv) {
  signal(SIGPIPE, SIG_IGN);
  if (argc >= 2 && strcmp(argv[1], "--version") == 0) {
    printf("%s\n", MB_VERSION);
    return 0;
  }
  if (argc != 1) {
    fprintf(stderr, "usage: %s [--version]\n", argv[0]);
    return 2;
  }

  mb_config_t cfg;
  char err[160];
  if (load_config(&cfg, err, sizeof(err)) != 0) {
    fprintf(stderr, "middlebox config error: %s\n", err);
    return 2;
  }

  int lfd = listen_loopback(cfg.front_port);
  if (lfd < 0) {
    emit_error(&cfg, "error", "listen_failed");
    return 1;
  }
  struct pollfd lp;
  lp.fd = lfd;
  lp.events = POLLIN;
  lp.revents = 0;
  int pr = poll(&lp, 1, cfg.accept_timeout_ms);
  if (pr <= 0) {
    close(lfd);
    emit_error(&cfg, "error", pr == 0 ? "accept_timeout" : "accept_failed");
    return 1;
  }
  int cfd = accept(lfd, NULL, NULL);
  close(lfd);
  if (cfd < 0) {
    emit_error(&cfg, "error", "accept_failed");
    return 1;
  }
  set_sock_timeout(cfd, cfg.relay_timeout_ms);

  int sfd = connect_backend(cfg.backend_port, 2000);
  if (sfd < 0) {
    close_pair(cfd, -1);
    emit_error(&cfg, "error", "backend_connect_failed");
    return 1;
  }

  long long t_first = mono_ms();
  long long hello_deadline = t_first + cfg.hello_timeout_ms;
  unsigned char first[MB_FIRST_CAP];

  int timed_out = 0;
  if (read_exact(cfd, first, 5, hello_deadline, &timed_out) != 0) {
    close_pair(cfd, sfd);
    emit_error(&cfg, "error", timed_out ? "client_hello_timeout"
                                       : "client_hello_incomplete");
    return 1;
  }
  if (first[0] != 0x16) {
    close_pair(cfd, sfd);
    emit_error(&cfg, "invalid_handshake", "unexpected_client_record");
    return 1;
  }
  size_t rec_len = ((size_t)first[3] << 8) | (size_t)first[4];
  if (rec_len < 4 || rec_len > MB_MAX_RECORD) {
    close_pair(cfd, sfd);
    emit_error(&cfg, "invalid_handshake", "invalid_tls_record_length");
    return 1;
  }
  if (read_exact(cfd, first + 5, rec_len, hello_deadline, &timed_out) != 0) {
    close_pair(cfd, sfd);
    emit_error(&cfg, "error", timed_out ? "client_hello_timeout"
                                       : "client_hello_incomplete");
    return 1;
  }
  long long t_hello_done = mono_ms();
  long long hello_ms = t_hello_done - t_first;
  long long record_bytes = (long long)(5 + rec_len);
  if (first[5] != 0x01) {
    close_pair(cfd, sfd);
    emit_event(&cfg, "invalid_handshake", "unexpected_handshake_type", -1,
               record_bytes, 0, 0, 0, 0, mono_ms() - t_first, hello_ms, -1);
    return 1;
  }
  long long hello_len = ((long long)first[6] << 16) |
                        ((long long)first[7] << 8) | (long long)first[8];
  long long hello_bytes = 4 + hello_len;
  if (hello_bytes < 4 || hello_bytes > MB_MAX_RECORD + 4) {
    close_pair(cfd, sfd);
    emit_event(&cfg, "invalid_handshake", "invalid_client_hello_length", -1,
               record_bytes, 0, 0, 0, 0, mono_ms() - t_first, hello_ms, -1);
    return 1;
  }

  long long client_bytes = 0, server_bytes = 0, client_chunks = 0,
            server_chunks = 0;
  long long t_first_server = -1;

  if ((strcmp(cfg.mode, "limit-reject") == 0 ||
       strcmp(cfg.mode, "limit-drop") == 0) &&
      record_bytes > cfg.limit_bytes) {
    int drop = strcmp(cfg.mode, "limit-drop") == 0;
    if (drop && cfg.drop_wait_ms > 0) sleep_ms(cfg.drop_wait_ms);
    long long duration = mono_ms() - t_first;
    close_pair(cfd, sfd);
    emit_event(&cfg, drop ? "drop_oversize" : "reject_oversize",
               "oversize_client_hello", hello_bytes, record_bytes, 0, 0, 0, 0,
               duration, hello_ms, -1);
    return 0;
  }

  if (strcmp(cfg.mode, "drop-after") == 0) {
    size_t cap = (size_t)cfg.drop_after_client_bytes;
    if ((long long)cap > record_bytes) cap = (size_t)record_bytes;
    long long relay_deadline = mono_ms() + cfg.relay_timeout_ms;
    int frc = forward_all(sfd, first, cap, 0, 0, &client_bytes,
                          &client_chunks, relay_deadline);
    if (frc != 0) {
      long long duration = mono_ms() - t_first;
      close_pair(cfd, sfd);
      emit_event(&cfg, "relay_error",
                 frc == -2 ? "peer_closed" : "forward_failed", hello_bytes,
                 record_bytes, client_bytes, server_bytes, client_chunks,
                 server_chunks, duration, hello_ms, t_first_server);
      return 1;
    }
    if (cfg.drop_wait_ms > 0) sleep_ms(cfg.drop_wait_ms);
    long long duration = mono_ms() - t_first;
    close_pair(cfd, sfd);
    emit_event(&cfg, "drop_after_bytes", "client_byte_limit", hello_bytes,
               record_bytes, client_bytes, server_bytes, client_chunks,
               server_chunks, duration, hello_ms, -1);
    return 0;
  }

  long long relay_deadline = mono_ms() + cfg.relay_timeout_ms;
  int frc = forward_all(sfd, first, (size_t)record_bytes, cfg.chunk_bytes,
                        cfg.chunk_delay_ms, &client_bytes, &client_chunks,
                        relay_deadline);
  if (frc != 0) {
    long long duration = mono_ms() - t_first;
    close_pair(cfd, sfd);
    emit_event(&cfg, "relay_error",
               frc == -2 ? "peer_closed" : "forward_failed", hello_bytes,
               record_bytes, client_bytes, server_bytes, client_chunks,
               server_chunks, duration, hello_ms, t_first_server);
    return 1;
  }

  const char *action = "forwarded";
  const char *reason = NULL;
  int c_eof = 0, s_eof = 0;
  unsigned char buf[4096];
  while (!c_eof || !s_eof) {
    if (mono_ms() >= relay_deadline) {
      action = "relay_timeout";
      reason = "relay_deadline";
      break;
    }
    struct pollfd pfds[2];
    int dirs[2];
    int nfds = 0;
    if (!c_eof) {
      pfds[nfds].fd = cfd;
      pfds[nfds].events = POLLIN;
      pfds[nfds].revents = 0;
      dirs[nfds] = 0;
      nfds++;
    }
    if (!s_eof) {
      pfds[nfds].fd = sfd;
      pfds[nfds].events = POLLIN;
      pfds[nfds].revents = 0;
      dirs[nfds] = 1;
      nfds++;
    }
    long long remain = relay_deadline - mono_ms();
    if (remain <= 0) continue;
    int ready = poll(pfds, (nfds_t)nfds, (int)remain);
    if (ready < 0) {
      if (errno == EINTR) continue;
      action = "relay_error";
      reason = "poll_failed";
      break;
    }
    if (ready == 0) continue;
    int failed = 0;
    for (int i = 0; i < nfds; i++) {
      if (!(pfds[i].revents & (POLLIN | POLLHUP | POLLERR))) continue;
      int from = dirs[i] == 0 ? cfd : sfd;
      int to = dirs[i] == 0 ? sfd : cfd;
      ssize_t n = recv(from, buf, sizeof(buf), 0);
      if (n > 0) {
        if (dirs[i] == 1 && t_first_server < 0) t_first_server = mono_ms();
        if (dirs[i] == 0) {
          int ret = forward_all(to, buf, (size_t)n, cfg.chunk_bytes,
                                cfg.chunk_delay_ms, &client_bytes,
                                &client_chunks, relay_deadline);
          if (ret == -2) {
            s_eof = 1;
            shutdown(cfd, SHUT_WR);
          } else if (ret != 0) {
            failed = 1;
            break;
          }
        } else {
          int ret = forward_all(to, buf, (size_t)n, cfg.chunk_bytes,
                                cfg.chunk_delay_ms, &server_bytes,
                                &server_chunks, relay_deadline);
          if (ret == -2) {
            c_eof = 1;
            shutdown(sfd, SHUT_WR);
          } else if (ret != 0) {
            failed = 1;
            break;
          }
        }
      } else if (n == 0 || errno == ECONNRESET) {
        if (dirs[i] == 0) {
          c_eof = 1;
          shutdown(sfd, SHUT_WR);
        } else {
          s_eof = 1;
          shutdown(cfd, SHUT_WR);
        }
      } else if (errno != EINTR && errno != EAGAIN && errno != EWOULDBLOCK) {
        failed = 1;
        break;
      }
    }
    if (failed) {
      action = "relay_error";
      reason = "relay_io_failed";
      break;
    }
  }

  long long duration = mono_ms() - t_first;
  long long first_server_ms =
      t_first_server >= 0 ? (t_first_server - t_first) : -1;
  close_pair(cfd, sfd);
  emit_event(&cfg, action, reason, hello_bytes, record_bytes, client_bytes,
             server_bytes, client_chunks, server_chunks, duration, hello_ms,
             first_server_ms);
  return strcmp(action, "forwarded") == 0 ? 0 : 1;
}
