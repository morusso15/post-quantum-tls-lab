#!/usr/bin/env bash
# Build the nginx configuration from environment, then run nginx in the
# foreground. Local synthetic lab only; no ports are published by Compose.
set -euo pipefail

ROLE="${PQ_PROXY_ROLE:-}"
case "$ROLE" in
  edge|backend) ;;
  *) echo "invalid PQ_PROXY_ROLE: $ROLE" >&2; exit 2 ;;
esac

IN_GROUPS="${PQ_GROUPS:-X25519MLKEM768}"
CERT="${PQ_CERT:-/fixtures/certs/server.crt}"
KEY="${PQ_KEY:-/fixtures/certs/server.key}"
SUPPRESS="${PQ_SUPPRESS_OBSERVATION:-0}"
UPSTREAM_HOST="${PQ_UPSTREAM_HOST:-backend}"
UPSTREAM_PORT="${PQ_UPSTREAM_PORT:-8443}"
UPSTREAM_GROUPS="${PQ_UPSTREAM_GROUPS:-X25519MLKEM768}"
UPSTREAM_CA="${PQ_UPSTREAM_CA:-/fixtures/certs/ca.crt}"

for value in "$IN_GROUPS" "$UPSTREAM_GROUPS"; do
  case "$value" in
    ""|*[!A-Za-z0-9_:/.,-]*) echo "invalid TLS group list: $value" >&2; exit 2 ;;
  esac
done
case "$UPSTREAM_HOST" in
  ""|*[!A-Za-z0-9.-]*) echo "invalid upstream host: $UPSTREAM_HOST" >&2; exit 2 ;;
esac
case "$UPSTREAM_PORT" in
  ""|*[!0-9]*) echo "invalid upstream port: $UPSTREAM_PORT" >&2; exit 2 ;;
esac

mkdir -p /tmp/logs
if [ "$SUPPRESS" = "1" ]; then
  ACCESS_LOG="access_log off;"
else
  ACCESS_LOG="access_log /dev/stdout pqproxy;"
fi

cat > /tmp/nginx.conf <<EOF
worker_processes 1;
error_log /dev/stderr warn;
pid /tmp/nginx.pid;
lock_file /tmp/nginx.lock;
events { worker_connections 64; }
http {
    log_format pqproxy 'PQPROXY {"role":"${ROLE}","request_id":"\$http_x_request_id","tls_version":"\$ssl_protocol","group":"\$ssl_curve","status":"\$status"}';
    ${ACCESS_LOG}
    client_body_temp_path /tmp/client_temp;
    proxy_temp_path /tmp/proxy_temp;
    fastcgi_temp_path /tmp/fastcgi_temp;
    uwsgi_temp_path /tmp/uwsgi_temp;
    scgi_temp_path /tmp/scgi_temp;
    server {
        listen 8443 ssl;
        server_name ${ROLE};
        ssl_certificate ${CERT};
        ssl_certificate_key ${KEY};
        ssl_protocols TLSv1.3;
        ssl_ecdh_curve ${IN_GROUPS};
        ssl_session_tickets off;
        ssl_session_cache off;
EOF

if [ "$ROLE" = "edge" ]; then
  cat >> /tmp/nginx.conf <<EOF
        location = /probe {
            proxy_pass https://${UPSTREAM_HOST}:${UPSTREAM_PORT};
            proxy_http_version 1.1;
            proxy_set_header Host ${UPSTREAM_HOST};
            proxy_set_header X-Request-ID \$http_x_request_id;
            proxy_set_header Connection "";
            proxy_ssl_protocols TLSv1.3;
            proxy_ssl_conf_command Groups ${UPSTREAM_GROUPS};
            proxy_ssl_verify on;
            proxy_ssl_verify_depth 2;
            proxy_ssl_trusted_certificate ${UPSTREAM_CA};
            proxy_ssl_server_name on;
            proxy_ssl_name ${UPSTREAM_HOST};
            proxy_ssl_session_reuse off;
        }
EOF
else
  cat >> /tmp/nginx.conf <<EOF
        location = /probe {
            limit_except POST { deny all; }
            default_type text/plain;
            return 200 "PQPROBE \$http_x_request_id";
        }
        location / { return 404; }
EOF
fi

cat >> /tmp/nginx.conf <<EOF
    }
}
EOF

/opt/nginx/sbin/nginx -t -c /tmp/nginx.conf -p /tmp
exec /opt/nginx/sbin/nginx -e /dev/stderr -g 'daemon off;' -c /tmp/nginx.conf -p /tmp
