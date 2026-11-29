FROM node:22-bookworm-slim

ARG TARGETARCH=amd64
ARG TRIVY_VERSION=0.76.2
ARG GRYPE_VERSION=0.121.3
ARG TESTSSL_VERSION=3.2.5
ARG TESTSSL_SHA256=23bb53d50ae093b89631e9fff547c087f632bf35f7a3d7dc78dd4ffff56cd779

WORKDIR /app

RUN apt-get update \
    && apt-get install -y --no-install-recommends bash bsdextrautils ca-certificates curl openssl procps tar \
    && rm -rf /var/lib/apt/lists/*

# Install a pinned testssl.sh release for URL scans.
RUN set -eux; \
    cd /tmp; \
    curl -fsSLo testssl.tar.gz "https://github.com/testssl/testssl.sh/archive/refs/tags/v${TESTSSL_VERSION}.tar.gz"; \
    echo "${TESTSSL_SHA256}  testssl.tar.gz" | sha256sum -c -; \
    mkdir -p /opt/testssl; \
    tar -xzf testssl.tar.gz --strip-components=1 -C /opt/testssl; \
    ln -s /opt/testssl/testssl.sh /usr/local/bin/testssl; \
    testssl -v; \
    rm -f /tmp/testssl.tar.gz

# Install the scanners in the app image so Docker scans work in hosted runtimes.
RUN set -eux; \
    case "$TARGETARCH" in \
      amd64) trivy_arch='64bit'; grype_arch='amd64' ;; \
      arm64) trivy_arch='ARM64'; grype_arch='arm64' ;; \
      *) echo "Unsupported TARGETARCH: $TARGETARCH" >&2; exit 1 ;; \
    esac; \
    cd /tmp; \
    trivy_file="trivy_${TRIVY_VERSION}_Linux-${trivy_arch}.tar.gz"; \
    curl -fsSLO "https://github.com/aquasecurity/trivy/releases/download/v${TRIVY_VERSION}/${trivy_file}"; \
    curl -fsSLO "https://github.com/aquasecurity/trivy/releases/download/v${TRIVY_VERSION}/trivy_${TRIVY_VERSION}_checksums.txt"; \
    grep " ${trivy_file}$" "trivy_${TRIVY_VERSION}_checksums.txt" | sha256sum -c -; \
    tar -xzf "$trivy_file" trivy; \
    install -m 0755 trivy /usr/local/bin/trivy; \
    grype_file="grype_${GRYPE_VERSION}_linux_${grype_arch}.tar.gz"; \
    curl -fsSLO "https://github.com/anchore/grype/releases/download/v${GRYPE_VERSION}/${grype_file}"; \
    curl -fsSLO "https://github.com/anchore/grype/releases/download/v${GRYPE_VERSION}/grype_${GRYPE_VERSION}_checksums.txt"; \
    grep " ${grype_file}$" "grype_${GRYPE_VERSION}_checksums.txt" | sha256sum -c -; \
    tar -xzf "$grype_file" grype; \
    install -m 0755 grype /usr/local/bin/grype; \
    rm -f /tmp/trivy* /tmp/grype*

COPY package*.json ./
RUN npm ci --omit=dev

COPY --chown=node:node . .
RUN chown -R node:node /app

ENV NODE_ENV=production
ENV TRIVY_CACHE_DIR=/tmp/trivy-cache
ENV GRYPE_DB_CACHE_DIR=/tmp/grype-cache
USER node

EXPOSE 8080
CMD ["npm", "start"]
