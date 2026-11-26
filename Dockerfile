FROM node:22-bookworm-slim

ARG TARGETARCH=amd64
ARG TRIVY_VERSION=0.76.2
ARG GRYPE_VERSION=0.121.3

WORKDIR /app

RUN apt-get update \
    && apt-get install -y --no-install-recommends ca-certificates curl tar \
    && rm -rf /var/lib/apt/lists/*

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
