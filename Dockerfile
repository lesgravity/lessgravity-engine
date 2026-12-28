# ==============================================================================
# Lessgravity Engine — Production Multi-Arch Docker Image
# Bundles:
#   1. Lessgravity Engine Core (PostgreSQL, Multi-Account AI Gateway, RBAC,
#      Quotas, Jailed Sandbox, Multi-Terminal Manager, Claude-Compatible Plugins)
#   2. sing-box & Xray (VLESS / Reality / VMess / Shadowsocks / Trojan / Hysteria2)
#   3. Embedded Lessgravity Web UI (auto-built from lesgravity/Lessgravity if absent)
# ==============================================================================

# Production-only node_modules derived solely from package-lock.json so minor version
# bumps in package.json NEVER invalidate the ~59 MB node_modules Docker layer!
FROM node:22-bookworm-slim AS prod-deps
WORKDIR /deps
COPY engine/package-lock.json ./package-lock.json
RUN node -e 'const fs=require("fs");const l=JSON.parse(fs.readFileSync("package-lock.json","utf8"));const p=l.packages?.[""]||{};fs.writeFileSync("package.json",JSON.stringify({name:p.name||l.name||"lessgravity-engine-core",version:p.version||l.version||"2.0.0",type:"module",dependencies:p.dependencies||{},devDependencies:p.devDependencies||{}},null,2))' \
  && npm ci --omit=dev --no-audit --no-fund

FROM node:22-bookworm-slim AS engine-builder
WORKDIR /build/engine
COPY engine/package.json engine/package-lock.json* ./
RUN npm ci --no-audit --no-fund || npm install --no-audit --no-fund
COPY engine/tsconfig.json ./
COPY engine/src ./src
RUN npm run build && find /build/engine/dist -name '*.map' -delete

FROM node:22-bookworm-slim AS web-builder
ARG AUTO_FETCH_WEB_UI=true
ARG WEB_REPO_URL=https://github.com/lesgravity/Lessgravity.git
ARG WEB_REPO_REF=main
WORKDIR /build
COPY engine/web-dist /web-dist
RUN set -eux; \
    if [ ! -f /web-dist/index.html ] && [ "${AUTO_FETCH_WEB_UI}" = "true" ]; then \
      apt-get update && apt-get install -y --no-install-recommends git ca-certificates && rm -rf /var/lib/apt/lists/*; \
      git clone --depth 1 --branch "${WEB_REPO_REF}" "${WEB_REPO_URL}" /build/web-src; \
      cd /build/web-src && ELECTRON_SKIP_BINARY_DOWNLOAD=1 npm ci && npm run build:web; \
      rm -rf /web-dist && mkdir -p /web-dist && cp -R /build/web-src/dist/. /web-dist/; \
      rm -rf /build/web-src; \
    fi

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
      bash bubblewrap ca-certificates curl git openssh-client python3 ripgrep unzip \
    && rm -rf /var/lib/apt/lists/*

COPY --from=singbox-fetcher /usr/local/bin/sing-box /usr/local/bin/sing-box
COPY --from=singbox-fetcher /usr/local/bin/xray /usr/local/bin/xray

# Ephemeral loopback-only Git askpass helper (tokens never enter sandbox env or .git/config)
RUN printf '%s\n' \
  '#!/usr/bin/env node' \
  'const prompt = process.argv[2] || "";' \
  'const ticket = process.env.LG_GIT_TICKET || "";' \
  'const authUrl = process.env.LG_GIT_AUTH_URL || "";' \
  'if (!ticket || !authUrl) process.exit(0);' \
  '(async () => {' \
  '  try {' \
  '    const res = await fetch(authUrl, {' \
  '      method: "POST",' \
  '      headers: { "Content-Type": "application/json" },' \
  '      body: JSON.stringify({ ticket, prompt }),' \
  '      signal: AbortSignal.timeout(8000),' \
  '    });' \
  '    if (!res.ok) process.exit(0);' \
  '    const val = await res.text();' \
  '    if (val) process.stdout.write(val + "\n");' \
  '  } catch { process.exit(0); }' \
  '})();' \
  > /usr/local/bin/lg-git-askpass && chmod 755 /usr/local/bin/lg-git-askpass

WORKDIR /app
# Order layers from least-frequently-changing to most-frequently-changing for fast OTA pulls
COPY --from=prod-deps /deps/node_modules ./engine/node_modules
COPY docker-entrypoint.sh /usr/local/bin/docker-entrypoint.sh
RUN chmod +x /usr/local/bin/docker-entrypoint.sh
COPY --from=engine-builder /build/engine/package.json ./engine/package.json
COPY --from=engine-builder /build/engine/dist ./engine/dist
COPY --from=web-builder /web-dist ./engine/web-dist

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
