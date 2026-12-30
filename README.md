<p align="center">
  <a href="https://github.com/lesgravity/lessgravity-engine">
    <img src="assets/icon.png" alt="Lessgravity Engine" width="124">
  </a>
</p>

<h1 align="center">Lessgravity Engine</h1>

<p align="center">
  <a href="./README.md"><img src="https://img.shields.io/badge/Language-English-7C3AED?style=for-the-badge" alt="English" /></a>
  <a href="./README.ru.md"><img src="https://img.shields.io/badge/Язык-Русский-1F2937?style=for-the-badge" alt="Русский" /></a>
</p>

<p align="center">
  Self-contained PostgreSQL-backed server core for the Lessgravity ecosystem: unified multi-protocol AI gateway,<br>
  <strong>Vanilla</strong> agent engine + harness platform (<strong>Claude Code · Codex · OpenCode · Gemini CLI</strong>), <code>bwrap</code> sandbox, and proxy router.
</p>

<p align="center">
  <a href="https://github.com/lesgravity/lessgravity-engine/actions/workflows/docker-publish.yml"><img alt="Docker build & tests" src="https://img.shields.io/github/actions/workflow/status/lesgravity/lessgravity-engine/docker-publish.yml?style=flat-square&branch=main&label=build%20%26%20tests&labelColor=0e0e12&color=27272e" /></a>
  <a href="https://github.com/lesgravity/lessgravity-engine/releases/latest"><img alt="Latest release" src="https://img.shields.io/github/v/release/lesgravity/lessgravity-engine?style=flat-square&labelColor=0e0e12&color=27272e" /></a>
  <a href="https://github.com/lesgravity/lessgravity-engine/pkgs/container/lessgravity-engine"><img alt="ghcr.io" src="https://img.shields.io/badge/ghcr.io-lesgravity%2Flessgravity--engine-27272e?style=flat-square&labelColor=0e0e12&logo=docker&logoColor=white" /></a>
  <img alt="PostgreSQL" src="https://img.shields.io/badge/postgresql-17-27272e?style=flat-square&labelColor=0e0e12&logo=postgresql&logoColor=white" />
  <img alt="Node" src="https://img.shields.io/badge/node-%E2%89%A522.13-27272e?style=flat-square&labelColor=0e0e12&logo=node.js&logoColor=white" />
  <img alt="TypeScript" src="https://img.shields.io/badge/typescript-5.8-27272e?style=flat-square&labelColor=0e0e12&logo=typescript&logoColor=white" />
  <a href="./LICENSE"><img alt="License" src="https://img.shields.io/badge/license-MIT-27272e?style=flat-square&labelColor=0e0e12" /></a>
</p>

<p align="center">
  <a href="https://github.com/lesgravity/Lessgravity">Client (Electron + Web)</a> ·
  <a href="#features">Features</a> ·
  <a href="#quick-start">Quick Start</a> ·
  <a href="#configuration">Configuration</a> ·
  <a href="#api">API</a> ·
  <a href="#architecture">Architecture</a> ·
  <a href="./CONTRIBUTING.md">Contributing</a> ·
  <a href="#license">License</a>
</p>

---

**Lessgravity Engine** is a standalone Node.js 22+ backend and agent server (`Fastify` + **PostgreSQL**: external `PostgreSQL 17` via `DATABASE_URL` or embedded `PGlite`). It unifies all your subscriptions, API keys, and local LLMs behind a single multi-protocol gateway, runs agent tasks 24/7 (via the built-in **Vanilla** engine or external harnesses), enforces Linux kernel-level sandbox isolation, and keeps your full session history on the server.

## Features

- **Unified Multi-Protocol AI Gateway:** `/v1/models` (unified catalog of models and orchestrators), `/v1/messages` + `/v1/messages/count_tokens` (Anthropic / Claude Code), `/v1/responses` (OpenAI Responses / Codex), `/v1/chat/completions` (OpenAI / OpenCode), and `/v1beta/models/:action` (Gemini CLI) — all backed by unified routing, proxies, quotas, and automatic account failover.
- **Harness Platform (`Vanilla` + External CLIs):** Built-in native **Vanilla** engine by default, plus on-demand installation and updates for **Claude Code**, **OpenAI Codex**, **OpenCode**, and **Gemini CLI** along with their native plugins. In managed sessions, the engine issues ephemeral `lg_gw_*` tokens (`gateway_only`, with no access to `/api/*`) and routes all harness traffic through the session's selected model.
- **Strict Sandbox Isolation (`bwrap` + UID Jail + Fail-Closed):** In Linux Docker, sandbox and harness processes run under a unique unprivileged UID per session inside isolated mount/PID/IPC/UTS namespaces (`bubblewrap` with `--cap-drop ALL`, `/workspace`, `/tmp`, read-only `/lg-temp` session attachments, strict `env` filtering, and symlink guards); live isolation diagnostics are exposed via `GET /health`.
- **Multi-Terminals (Sandbox, PC & SSH) & Token-Efficient Tools:** Persistent per-session terminals across `sandbox`, local `pc` (with automatic background completion watchers), and remote `ssh`, command-indexed output reading (forward and reverse order), compact ANSI/progress-bar compression, native MCP image blocks, shared project Git operations, and flexible file tools (`outline`, line ranges, patch, pattern search).
- **Collaborative Subagents, Fast Search & Windowed History:** Per-subagent model selection (or parent model inheritance), parallel delegation, inter-agent messaging, peer chat transcripts with full-content search/sorting (`SubagentCollaborationHub`), `liveRun` restart recovery, and fast windowed message pagination (`aroundSeq` / `afterSeq`) for massive sessions.
- **Standalone MCP Servers & Required Plugins:** Built-in standalone MCP server manager alongside native plugin manifests (`"required": true` + `riskWarning`). The engine automatically installs `antigravity-fix` on first startup (migrating the legacy `lessgravity-antigravity-fix` in place), and disabling or removing a required plugin via API requires `confirmRisk` — otherwise returning `409 PLUGIN_REQUIRED_CONFIRM`.
- **Multi-PC Support via PC Bridge:** Connect any number of computers to a single account; the agent selects targets via `pc_id` (`pc_list_devices`) and sees which machine originated a request, while local project directories are stored per PC (falling back to the session folder when unset).
- **Native Lessgravity Plugins (Platform v2):** `lessgravity-plugin.json` format supporting 24/7 services, provider hooks (`provider.beforeRequest`), custom HTTP routes, MCP servers, rules, skills, `settingsSchema`, auto-updates, and automatic GitHub icon fetching.
- **Proxies, `sing-box` / `xray` & "1 IP per Provider" Isolation:** HTTP/SOCKS5, VLESS Reality (`finalmask`), VMess, Shadowsocks, Trojan, Hysteria2, subscriptions with `x-hwid` support and placeholder filtering; strictly prevents two accounts of the same provider from sharing an egress IP simultaneously (while allowing different providers on the same IP), with country fallback and DoH.
- **Local LLMs & Subscription Pools:** Auto-discovery of local APIs (`Ollama`, `LM Studio`, `vLLM`, `llama.cpp`) on both the Engine host and the user's PC, plus Antigravity, Claude, Codex, GitHub Copilot (exact AI credit parser), Gemini, GLM, Kimi, ZCode, DeepSeek, OpenRouter, and xAI.
- **Autonomous Server Self-Updates & Web UI Builds:** Built-in background update loop (under the `always` policy) and manual updates through the Docker Engine API with automatic cleanup of old containers/images and automatic rollback on failure.
- **PostgreSQL + Security:** AES-256-GCM vault for secrets, host-only `LESSGRAVITY_ADMIN_KEY` master key via `.env`, multi-token per-user `lg_usr_...` API keys with expiry dates and token limits, audit logs, and SSRF protection.

## Quick Start

### Docker Compose (Recommended)

Brings up `lessgravity-engine` alongside `postgres:17-alpine`, `bubblewrap`, and self-update support:

```bash
git clone https://github.com/lesgravity/lessgravity-engine.git
cd lessgravity-engine

cp .env.example .env
# set a strong LESSGRAVITY_ADMIN_KEY (docker-compose.yml also starts cleanly if .env is omitted)
docker compose up -d
```

### Prebuilt Image from GHCR

```bash
docker run -d --name lessgravity-engine \
  -p 8787:8787 \
  -e LESSGRAVITY_ADMIN_KEY=lg_admin_your_secret_key \
  -v lessgravity_data:/data \
  -v lessgravity_workspaces:/data/workspaces \
  -v /var/run/docker.sock:/var/run/docker.sock \
  ghcr.io/lesgravity/lessgravity-engine:latest
```

> Mounting `/var/run/docker.sock` is optional: it allows the server to self-update with automatic rollback from the Admin/Settings UI (agent sandboxes never have access to it).

### Locally Without Docker (Node.js ≥ 22.13)

```bash
npm ci --prefix engine
npm run build
npm start            # http://127.0.0.1:8787 (embedded PostgreSQL via PGlite)
```

### Verification

```bash
curl -s http://127.0.0.1:8787/health
curl -s -H "Authorization: Bearer $LESSGRAVITY_ADMIN_KEY" http://127.0.0.1:8787/api/dashboard/overview
```

## Configuration

All settings are read from `.env` (see [`.env.example`](./.env.example)); most runtime parameters can also be changed live in the Admin panel.

| Variable | Default | Purpose |
| --- | --- | --- |
| `LESSGRAVITY_ADMIN_KEY` | — | Full-access master key (configured **only** in the host `.env`) |
| `LESSGRAVITY_ENCRYPTION_SECRET` | auto | Secret for the AES-256-GCM vault storing OAuth tokens, API keys, and proxies |
| `DATABASE_URL` | empty (`PGlite`) | PostgreSQL connection string (`postgres:17-alpine` in `docker-compose.yml`) |
| `LESSGRAVITY_IMAGE_TAG` | `latest` | Docker image tag (`latest`, `2.48`…) for version pinning |
| `HOST` / `PORT` / `PUBLIC_URL` | `0.0.0.0` / `8787` / — | HTTP + WebSocket listener and external URL for OAuth redirects |
| `DATA_DIR` | `./data` | Data directory (`pgdata/`, `harnesses/`, `plugins/`, vault) |
| `SANDBOX_ROOT` | `./data/workspaces` | Isolated project workspaces, `temp/`, and agent session directories |
| `SINGBOX_BIN` / `SINGBOX_BASE_PORT` | `sing-box` / `20100` | `sing-box` binary path and base port for local tunnels |
| `DEFAULT_DOH_SERVERS` / `FORCE_IPV4` | Cloudflare/Google/Quad9 / `true` | Anti-block DNS-over-HTTPS resolution and IPv4 enforcement |
| `MAX_BODY_MB` / `LOG_LEVEL` | `100` / `info` | Request body size limit (multimodal attachments) and log verbosity |
| `GOOGLE_OAUTH_CLIENT_ID` / `_SECRET` | — | Custom OAuth client credentials for Antigravity / Gemini sign-in |

## API

| Group | Endpoints |
| --- | --- |
| Gateway | `POST /v1/chat/completions`, `POST /v1/responses`, `POST /v1/messages`, `POST /v1/messages/count_tokens`, `POST /v1beta/models/:action`, `GET /v1/models` |
| Harnesses & Native Plugins | `GET /api/harnesses`, `POST /api/harnesses/check-updates`, `POST /api/harnesses/:id/{install,update}`, `DELETE /api/harnesses/:id`, `GET /api/harnesses/:id/plugins/search`, `POST /api/harnesses/:id/plugins/import-github`, `GET /api/harnesses/:id/plugins/:pid/details`, `PATCH /api/harnesses/:id/plugins/:pid{/config}` |
| Lessgravity Plugins & MCP | `GET/POST /api/plugins`, `POST /api/plugins/import-github`, `GET /api/plugins/github-search`, `POST /api/plugins/{check-updates,update-all}`, `PATCH/DELETE /api/plugins/:id` (`confirmRisk` for required), `/api/mcp/*` (standalone MCP servers) |
| Accounts, Local APIs & Quotas | `GET/POST /api/accounts`, `POST /api/accounts/discover-local`, `GET /api/accounts/stats`, `GET /api/pricing/fx`, `POST /api/accounts/refresh-all`, `/api/accounts/oauth/*` |
| Proxies & Bypass | `/api/proxies`, `/api/proxies/:id/probe`, `/api/proxies/canary-sweep`, `/api/proxy-subscriptions`, `/api/bypass-rules`, `POST /api/singbox/reload`, `POST /api/doh/test` |
| Projects, Sessions, Search & Queue | `/api/projects`, `/api/sessions`, `/api/import/sessions`, `/api/templates/*`, `/api/sessions/:id/messages` (`aroundSeq`/`afterSeq`), `/api/sessions/:id/subagents`, `/api/sessions/:id/queue(+/:itemId,/reorder,/run-next)`, `/api/sessions/:id/questions/:qId/answer`, `/api/sessions/:id/{stop,continue}` |
| Terminals, Git, Previews & Context | `/api/sessions/:id/terminals(+/:tid/{exec,output,write})`, `/api/git/*`, `GET /api/sessions/:id/files/raw`, `GET /api/sessions/:id/context`, `POST /api/sessions/:id/context/compact`, `/api/sessions/:id/followg(+/sync)` |
| Versions & Self-Update | `GET /api/updates/status`, `GET /api/updates/server-progress`, `POST /api/updates/apply-server`, `PATCH /api/updates/config` |
| PC Bridge | `GET /api/pc-bridge/status` (all PCs for the account), `DELETE /api/pc-bridge/binding?clientId=` (disconnect a PC), `GET /api/pc-approvals`, `POST /api/pc-approvals/:id/decision`, `WS /ws/pc-bridge` |
| Admin & Events | `/api/users`, `/api/admin/settings`, `/api/model-routes`, `/api/dashboard/overview`, `/api/stats/tokens`, `/api/logs/{requests,audit}`, `GET /health`, `WS /ws/events` |

## Architecture

```text
engine/
├── src/
│   ├── index.ts                 # Fastify bootstrap: CORS, WS, static assets, route registration
│   ├── config/                  # Typed .env config and two-part versions (version.ts)
│   ├── db/                      # PostgreSQL driver (pg + PGlite) and schema migrations
│   ├── security/                # RBAC, ephemeral gateway_only tokens (auth.ts), AES-256-GCM vault
│   ├── harnesses/               # Harness catalog, manager, native plugins, and CLI adapters
│   ├── plugins/                 # Native Lessgravity plugins (lessgravity-plugin.json), GitHub metadata/icons, 24/7 runtime
│   ├── updater/                 # Autonomous and manual Docker self-updater with rollback
│   ├── gateway/routes.ts        # Unified OpenAI / Anthropic / Responses / Gemini gateway
│   ├── providers/               # catalog, pricing, copilot-quota, accounts, oauth, router, adapters, orchestrator, local-api-scanner
│   ├── network/                 # proxy-manager (1-IP isolation), sing-box / xray, DoH
│   ├── agent/
│   │   ├── runner.ts            # Vanilla agent loop + slim external harness wrapper + liveRun snapshots
│   │   ├── subagent-hub.ts      # Collaborative subagents, peer messages, transcript search & sorting
│   │   ├── sandbox.ts           # Project/session workspaces, diffStats, temp, .followg / .ignoreg
│   │   ├── sandbox-jail.ts      # bwrap + unique-UID isolation + /lg-temp ro mount + fail-closed + symlink guard
│   │   ├── terminal-manager.ts  # Multi-terminals (sandbox/PC/SSH) with command indexing, watchers & compression
│   │   ├── session-git.ts       # Multi-repo Git operations across sandbox and PC workspaces
│   │   ├── tools.ts             # Agent tool schemas, web-tools, cross-session & SSH file ops
│   │   ├── context.ts           # Token estimation, sliding-window and mid-turn compaction
│   │   └── pc-bridge.ts         # Local PC Bridge + remote harness launcher and local API scanner
│   ├── api/                     # admin, session, plugin, harness, mcp, git, template & update routes
│   └── events/bus.ts            # Pub/sub bus for WebSocket events
├── tests/                       # 209+ E2E and unit tests (node:test + tsx on PostgreSQL)
└── web-dist/                    # Embedded Web UI (built inside Docker from lesgravity/Lessgravity)
```

## Development & Tests

```bash
cd engine
npm ci
npm run typecheck  # tsc --noEmit
npm run build      # tsc -> engine/dist
npm test           # node:test (209+ E2E and unit tests)
```

Multi-arch images (`linux/amd64`, `linux/arm64`) are built and published automatically via `.github/workflows/docker-publish.yml` after all Linux tests pass.

## Links & Community

- **Client (Desktop & Web):** [lesgravity/Lessgravity](https://github.com/lesgravity/Lessgravity)
- **Multi-Harness Integration Plugin:** [lesgravity/lessgravity-harness-plugin](https://github.com/lesgravity/lessgravity-harness-plugin)
- **Required Antigravity Plugin (auto-installed):** [lesgravity/antigravity-fix](https://github.com/lesgravity/antigravity-fix)
- **Telegram Bot (Server Plugin):** [lesgravity/lessgravity-tg-bot](https://github.com/lesgravity/lessgravity-tg-bot)
- **Plugin Authoring Skills:** [lesgravity/lessgravity-plugin-skills](https://github.com/lesgravity/lessgravity-plugin-skills)
- **Contributing & Policies:** [CONTRIBUTING.md](./CONTRIBUTING.md) · [CODE_OF_CONDUCT.md](./CODE_OF_CONDUCT.md) · [Security Policy](https://github.com/lesgravity/.github/blob/main/SECURITY.md)

## License

[MIT](./LICENSE).
