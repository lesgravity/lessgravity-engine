# ==============================================================================
# Lessgravity Engine — Production Multi-Arch Docker Image
# Bundles:
#   1. Lessgravity Engine Core (Multi-Account AI Gateway, RBAC, Quotas, Sandbox, PC Bridge)
#   2. sing-box & Xray (VLESS / Reality / VMess / Shadowsocks / Trojan / Hysteria2 tunnels)
#   3. Embedded Lessgravity Web UI & Admin Console (when engine/web-dist is present)
# ==============================================================================

FROM node:22-bookworm-slim AS engine-builder
WORKDIR /build/engine
COPY engine/package.json engine/package-lock.json* ./
RUN npm install
COPY engine/tsconfig.json ./
COPY engine/src ./src
RUN npm run build && npm prune --omit=dev

FROM debian:bookworm-slim AS singbox-fetcher
ARG TARGETARCH
ARG SINGBOX_VERSION=1.14.6
ARG XRAY_VERSION=26.11.9
RUN apt-get update && apt-get install -y --no-install-recommends curl ca-certificates tar unzip && rm -rf /var/lib/apt/lists/*
RUN set -eux; \
    ARCH="${TARGETARCH:-$(uname -m)}"; \
    if [ "$ARCH" = "x86_64" ]; then ARCH="amd64"; fi; \
    if [ "$ARCH" = "aarch64" ]; then ARCH="arm64"; fi; \
    curl -fsSL "https://github.com/SagerNet/sing-box/releases/download/v${SINGBOX_VERSION}/sing-box-${SINGBOX_VERSION}-linux-${ARCH}.tar.gz" -o /tmp/sb.tar.gz; \
    tar -xzf /tmp/sb.tar.gz -C /tmp; \
    mv "/tmp/sing-box-${SINGBOX_VERSION}-linux-${ARCH}/sing-box" /usr/local/bin/sing-box; \
    chmod +x /usr/local/bin/sing-box; \
    XRAY_ARCH="64"; \
    if [ "$ARCH" = "arm64" ]; then XRAY_ARCH="arm64-v8a"; fi; \
    curl -fsSL "https://github.com/XTLS/Xray-core/releases/download/v${XRAY_VERSION}/Xray-linux-${XRAY_ARCH}.zip" -o /tmp/xray.zip; \
    unzip -o /tmp/xray.zip xray -d /usr/local/bin/; \
    chmod +x /usr/local/bin/xray

FROM node:22-bookworm-slim AS runtime
RUN apt-get update && apt-get install -y --no-install-recommends \
      bash ca-certificates curl git python3 ripgrep unzip \
    && rm -rf /var/lib/apt/lists/*

COPY --from=singbox-fetcher /usr/local/bin/sing-box /usr/local/bin/sing-box
COPY --from=singbox-fetcher /usr/local/bin/xray /usr/local/bin/xray

WORKDIR /app
COPY --from=engine-builder /build/engine/package.json ./engine/package.json
COPY --from=engine-builder /build/engine/node_modules ./engine/node_modules
COPY --from=engine-builder /build/engine/dist ./engine/dist
RUN mkdir -p ./engine/web-dist
COPY engine/web-dist ./engine/web-dist
COPY docker-entrypoint.sh /usr/local/bin/docker-entrypoint.sh
RUN chmod +x /usr/local/bin/docker-entrypoint.sh

ENV NODE_ENV=production \
    HOST=0.0.0.0 \
    PORT=8787 \
    DATA_DIR=/data \
    SANDBOX_ROOT=/data/workspaces \
    WEB_DIST_DIR=/app/engine/web-dist \
    SINGBOX_BIN=/usr/local/bin/sing-box \
    XRAY_BIN=/usr/local/bin/xray

VOLUME ["/data"]
EXPOSE 8787

HEALTHCHECK --interval=15s --timeout=5s --start-period=10s --retries=5 \
  CMD curl -fsS http://127.0.0.1:${PORT}/health || exit 1

ENTRYPOINT ["/usr/local/bin/docker-entrypoint.sh"]
