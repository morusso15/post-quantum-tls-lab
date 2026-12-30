# syntax=docker/dockerfile:1
# Post-Quantum TLS Lab fixture image. Multi-stage build, pinned OpenSSL, no host mounts.
ARG DEBIAN_TAG=bookworm-slim

FROM debian:${DEBIAN_TAG} AS openssl-build
ARG OPENSSL_VERSION=3.5.6
ARG OPENSSL_SHA256=deae7c80cba99c4b4f940ecadb3c3338b13cb77418409238e57d7f31f2a3b736
RUN apt-get update \
    && apt-get install -y --no-install-recommends build-essential ca-certificates curl perl \
    && rm -rf /var/lib/apt/lists/*
WORKDIR /usr/src
RUN curl -fsSL -o openssl.tar.gz \
        "https://github.com/openssl/openssl/releases/download/openssl-${OPENSSL_VERSION}/openssl-${OPENSSL_VERSION}.tar.gz" \
    && echo "${OPENSSL_SHA256}  openssl.tar.gz" | sha256sum -c - \
    && tar -xzf openssl.tar.gz \
    && cd "openssl-${OPENSSL_VERSION}" \
    && ./Configure --prefix=/opt/openssl --libdir=lib --openssldir=/opt/openssl/ssl \
        shared no-tests \
    && make -j"$(nproc)" \
    && make install_sw \
    && mkdir -p /opt/openssl/ssl && : > /opt/openssl/ssl/openssl.cnf \
    && rm -rf /usr/src/*

FROM openssl-build AS app-build
ENV LD_LIBRARY_PATH=/opt/openssl/lib PATH=/opt/openssl/bin:${PATH}
WORKDIR /src
COPY src ./src
RUN mkdir -p /out \
    && for bin in client edge backend; do \
         gcc -std=c17 -O2 -D_POSIX_C_SOURCE=200809L -D_DEFAULT_SOURCE -Wall -Wextra -Werror \
           -I/opt/openssl/include \
           src/tls_common.c "src/${bin}.c" \
           -o "/out/${bin}" \
           -L/opt/openssl/lib -Wl,-rpath,/opt/openssl/lib -lssl -lcrypto; \
       done \
    && gcc -std=c17 -O2 -D_POSIX_C_SOURCE=200809L -D_DEFAULT_SOURCE -Wall -Wextra -Werror \
         -I/opt/openssl/include \
         src/tls_common.c src/interop_openssl.c \
         -o /out/interop-openssl \
         -L/opt/openssl/lib -Wl,-rpath,/opt/openssl/lib -lssl -lcrypto \
    && gcc -std=c17 -O2 -D_POSIX_C_SOURCE=200809L -D_DEFAULT_SOURCE -Wall -Wextra -Werror \
         -I/opt/openssl/include \
         src/tls_common.c src/chain_node.c \
         -o /out/chain-node \
         -L/opt/openssl/lib -Wl,-rpath,/opt/openssl/lib -lssl -lcrypto \
    && gcc -std=c17 -O2 -D_POSIX_C_SOURCE=200809L -D_DEFAULT_SOURCE -Wall -Wextra -Werror \
         src/middlebox.c -o /out/middlebox \
    && /opt/openssl/bin/openssl version

FROM openssl-build AS fixtures
ENV LD_LIBRARY_PATH=/opt/openssl/lib PATH=/opt/openssl/bin:${PATH}
COPY scripts/generate-fixture-certs.sh /usr/local/bin/generate-fixture-certs.sh
RUN chmod +x /usr/local/bin/generate-fixture-certs.sh \
    && OPENSSL=/opt/openssl/bin/openssl /usr/local/bin/generate-fixture-certs.sh /fixtures/certs \
    && chmod -R a+rX /fixtures

FROM debian:${DEBIAN_TAG} AS runtime
RUN apt-get update \
    && apt-get install -y --no-install-recommends bash ca-certificates \
    && rm -rf /var/lib/apt/lists/* \
    && useradd --system --no-create-home --uid 10001 pquser
COPY --from=openssl-build /opt/openssl /opt/openssl
COPY --from=app-build /out/client /out/edge /out/backend /out/chain-node /out/interop-openssl /out/middlebox /usr/local/bin/
COPY --from=fixtures /fixtures/certs /fixtures/certs
COPY scripts/loopback-smoke.sh /usr/local/bin/loopback-smoke.sh
RUN chmod +x /usr/local/bin/loopback-smoke.sh \
    && chmod -R a+rX /fixtures
ENV PATH="/opt/openssl/bin:${PATH}" \
    LD_LIBRARY_PATH="/opt/openssl/lib"
USER pquser
WORKDIR /tmp
CMD ["/bin/sh", "-c", "/opt/openssl/bin/openssl version; uname -m"]
