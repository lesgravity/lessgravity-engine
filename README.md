<p align="center">
  <a href="https://github.com/lesgravity/lessgravity-engine">
    <img src="assets/logo.svg" alt="Lessgravity Engine" width="112">
  </a>
</p>

<h1 align="center">Lessgravity Engine</h1>

<p align="center">
  Самодостаточное серверное ядро экосистемы Lessgravity: мульти-аккаунтный AI-шлюз,<br>
  нативный агентный движок с очередью задач, антиблок-роутер и песочница — в одном Docker-контейнере.
</p>

<p align="center">
  <a href="https://github.com/lesgravity/lessgravity-engine/actions/workflows/docker-publish.yml"><img alt="Docker build & tests" src="https://img.shields.io/github/actions/workflow/status/lesgravity/lessgravity-engine/docker-publish.yml?style=flat-square&branch=main&label=build%20%26%20tests" /></a>
  <a href="https://github.com/lesgravity/lessgravity-engine/pkgs/container/lessgravity-engine"><img alt="ghcr.io" src="https://img.shields.io/badge/ghcr.io-lesgravity%2Flessgravity--engine-2496ed?style=flat-square&logo=docker&logoColor=white" /></a>
  <img alt="Node" src="https://img.shields.io/badge/node-%E2%89%A522.13-339933?style=flat-square&logo=node.js&logoColor=white" />
  <img alt="TypeScript" src="https://img.shields.io/badge/typescript-5.8-3178c6?style=flat-square&logo=typescript&logoColor=white" />
  <a href="./LICENSE"><img alt="License" src="https://img.shields.io/badge/license-MIT-0b7285?style=flat-square" /></a>
</p>

<p align="center">
  <a href="https://github.com/lesgravity/Lessgravity">Клиент (Electron + Web)</a> ·
  <a href="#быстрый-старт">Быстрый старт</a> ·
  <a href="#конфигурация">Конфигурация</a> ·
  <a href="#api">API</a> ·
  <a href="#архитектура">Архитектура</a>
</p>

---

**Lessgravity Engine** — самостоятельный бэкенд и агентный сервер на Node.js 22+ (`Fastify` + встроенный `node:sqlite`). Он объединяет пулы подписок и API-ключей, раздаёт единый OpenAI / Anthropic / Gemini-совместимый API, обходит блокировки через `sing-box`, хранит сессии, песочницы и очереди сообщений на сервере — задачи продолжают выполняться, даже если клиент закрыт или компьютер выключен.

## Возможности

- **Единый AI-шлюз:** `/v1/models` (смежный каталог всех подключённых подписок, API и оркестраторов), `/v1/chat/completions` (OpenAI), `/v1/responses` (Codex), `/v1/messages` (Anthropic), `/v1beta/models/:action` (Gemini).
- **Нативное агентное ядро:** автономный цикл выполнения с параллельными вызовами инструментов, трекером плана (`session_update_plan`), интерактивными уточняющими опросниками (`session_ask_user`), серверной очередью Pull Message (добавление, редактирование, удаление, DnD-сортировка, автозапуск), чекпоинтами и откатом файлов.
- **Умное сжатие контекста:** скользящая суммаризация с объединением предыдущих сводок, безопасное сжатие внутри длинных шагов без разрыва пар `tool_call / tool_result`, аварийное авто-сжатие при `context_length` и откат сводок при редактировании/реверте.
- **API-first ценообразование и мультивалютность:** приоритет точных цифр от API (`usage.cost`, `cost_in_usd_ticks`), автообновляемый каталог цен и контекстных окон, живые курсы валют (`USD / CNY / RUB / EUR / GBP`), калибровка списаний по реальному изменению баланса API, честный учёт кэш-хитов (`prompt_cache_hit_tokens`, `cached_tokens`).
- **Пулы подписок и квот:** Antigravity, Claude, Codex, GitHub Copilot (точный парсер AI-кредитов и лимитов), Gemini, GLM, Kimi, ZCode, DeepSeek, OpenRouter, xAI, CLIProxyAPI, Custom OpenAI/Anthropic; OAuth 2.0 PKCE, автообновление по 401, мгновенная ротация при 429/403, мультиролевые оркестраторы.
- **Прокси и антиблок:** HTTP/SOCKS5 + встроенный `sing-box` (VLESS / Reality / VMess / Shadowsocks / Trojan / Hysteria2 + подписки), лок прокси-пула с фоллбеком по стране, Canary-проверка по реальному ответу API, DoH, приоритет IPv4.
- **Двухуровневая авторизация и Local PC Bridge:** мастер-ключ `LESSGRAVITY_ADMIN_KEY` только из `.env`, пользовательские ключи `lg_usr_...` с персональными квотами, и WebSocket-мост к локальному ПК с гибкими разрешениями и `.followg` / `.ignoreg` синхронизацией.

## Быстрый старт

### Docker Compose (рекомендуется)

```bash
git clone https://github.com/lesgravity/lessgravity-engine.git
cd lessgravity-engine

cp .env.example .env
# обязательно задайте сильный LESSGRAVITY_ADMIN_KEY
docker compose up -d --build
```

### Готовый образ из GHCR

```bash
docker run -d --name lessgravity-engine \
  -p 8787:8787 \
  -e LESSGRAVITY_ADMIN_KEY=lg_admin_your_secret_key \
  -v lessgravity_data:/data \
  -v lessgravity_workspaces:/data/workspaces \
  ghcr.io/lesgravity/lessgravity-engine:latest
```

### Локально, без Docker (Node.js ≥ 22.13)

```bash
npm install --prefix engine
npm run build
npm start            # http://127.0.0.1:8787
```

### Проверка

```bash
curl -s http://127.0.0.1:8787/health
curl -s -H "Authorization: Bearer $LESSGRAVITY_ADMIN_KEY" http://127.0.0.1:8787/api/dashboard/overview
```

## Конфигурация

Все параметры читаются из `.env` (шаблон — [`.env.example`](./.env.example)); большинство настроек меняется на лету через админку.

| Переменная | По умолчанию | Назначение |
| --- | --- | --- |
| `LESSGRAVITY_ADMIN_KEY` | — | Мастер-ключ с полными правами (задаётся **только** в `.env` на хосте) |
| `LESSGRAVITY_ENCRYPTION_SECRET` | авто | Секрет AES-256-GCM хранилища OAuth-токенов, API-ключей и прокси |
| `HOST` / `PORT` / `PUBLIC_URL` | `0.0.0.0` / `8787` / — | HTTP + WebSocket листенер и внешний адрес для OAuth-редиректов |
| `DATA_DIR` | `./data` | База SQLite (`lessgravity.sqlite` + WAL) и зашифрованный vault |
| `SANDBOX_ROOT` | `./data/workspaces` | Рабочие папки проектов, `temp/` и сессий агента |
| `SINGBOX_BIN` / `SINGBOX_BASE_PORT` | `sing-box` / `20100` | Бинарь `sing-box` и базовый порт локальных туннелей |
| `DEFAULT_DOH_SERVERS` / `FORCE_IPV4` | Cloudflare/Google/Quad9 / `true` | Антиблок-резолвинг DNS-over-HTTPS и IPv4 |
| `MAX_BODY_MB` / `LOG_LEVEL` | `100` / `info` | Лимит тела (мультимодальные вложения) и уровень логирования |
| `GOOGLE_OAUTH_CLIENT_ID` / `_SECRET` | — | Свой OAuth-клиент для входа в Antigravity / Gemini |
| `LESSGRAVITY_LOCAL_DEPLOY` | `false` | Автоматически выставляется клиентом при локальном деплое |

## API

| Группа | Эндпоинты |
| --- | --- |
| Шлюз | `POST /v1/chat/completions`, `POST /v1/responses`, `POST /v1/messages`, `POST /v1beta/models/:action`, `GET /v1/models` |
| Аккаунты, квоты и цены | `GET/POST /api/accounts`, `GET /api/accounts/stats`, `GET /api/pricing/fx`, `POST /api/accounts/refresh-all`, `GET/POST /api/accounts/{export,import}`, `/api/accounts/oauth/*` |
| Прокси и обход | `/api/proxies`, `/api/proxies/:id/probe`, `/api/proxies/canary-sweep`, `/api/proxy-subscriptions`, `/api/bypass-rules`, `POST /api/singbox/reload`, `POST /api/doh/test` |
| Проекты, сессии и очередь | `/api/projects`, `/api/sessions`, `/api/sessions/:id/messages`, `/api/sessions/:id/queue(+/:itemId,/reorder,/run-next)`, `/api/sessions/:id/questions/:qId/answer`, `/api/sessions/:id/{stop,continue}` |
| Контекст и файлы | `GET /api/sessions/:id/context`, `POST /api/sessions/:id/context/compact`, `GET /api/sessions/:id/usage`, `/api/sessions/:id/files`, `/api/sessions/:id/followg(+/sync)`, `GET /api/sessions/:id/diff` |
| PC Bridge | `GET /api/pc-bridge/status`, `GET /api/pc-approvals`, `POST /api/pc-approvals/:id/decision`, `WS /ws/pc-bridge` |
| Админ и аудит | `/api/users`, `/api/users/:id/api-keys`, `/api/admin/settings`, `/api/model-routes`, `/api/dashboard/overview`, `/api/stats/tokens`, `/api/logs/{requests,audit}`, `GET /api/auth/me` |
| События | `GET /health`, `WS /ws/events` |

## Архитектура

```text
engine/
├── src/
│   ├── index.ts                 # bootstrap Fastify: CORS, WS, статика, роуты
│   ├── config/env.ts            # типизированное чтение .env
│   ├── db/database.ts           # SQLite (node:sqlite, WAL), миграции
│   ├── security/                # RBAC-ключи (auth) и AES-256-GCM vault (crypto)
│   ├── gateway/routes.ts        # OpenAI / Anthropic / Gemini / Responses шлюз
│   ├── providers/
│   │   ├── catalog.ts           # каталог провайдеров и базовых моделей
│   │   ├── pricing.ts           # API-first движок цен, каталог тарифов и живые курсы FX
│   │   ├── copilot-quota.ts     # точный парсер квот и AI-кредитов GitHub Copilot
│   │   ├── accounts.ts          # пулы аккаунтов, квоты, health, биллинг, OAuth
│   │   ├── oauth.ts             # PKCE / device-flow / импорт креденшелов
│   │   ├── router.ts            # выбор аккаунта, ротация 429/403, кулдауны
│   │   ├── adapters.ts          # трансляция протоколов, стриминг, учёт кэша и cost
│   │   ├── orchestrator.ts      # мультиролевые схемы, effort, фоновые даунгрейды
│   │   └── antigravity-client.ts# клиент Cloud Code Assist / Antigravity
│   ├── network/                 # proxy-manager, sing-box, DoH
│   ├── agent/
│   │   ├── runner.ts            # агентный цикл, очередь Pull Message, опросники, сжатие
│   │   ├── sandbox.ts           # workspace проекта/сессии, temp, .followg / .ignoreg
│   │   ├── tools.ts             # схемы инструментов агента
│   │   ├── context.ts           # оценка токенов, скользящая и mid-turn суммаризация
│   │   └── pc-bridge.ts         # Local PC Bridge + ручные подтверждения
│   ├── api/                     # admin-routes и session-routes
│   └── events/bus.ts            # pub/sub для WebSocket-событий
├── tests/                       # node:test + tsx (E2E и юнит-тесты)
└── web-dist/                    # встроенная веб-консоль (собирается в Docker-образе)
```

Данные внутри контейнера: `/data/lessgravity.sqlite` (+WAL) — сессии, аккаунты, логи, кэш курсов/тарифов и настройки; `/data/workspaces` — проекты, `temp/` и файлы сессий.

## Разработка

```bash
npm run dev        # tsx watch
npm run typecheck  # tsc --noEmit
npm test           # node:test (53 E2E и юнит-теста)
npm run build      # tsc -> engine/dist
```

Полная пересборка multi-arch образа:

```bash
docker build -t ghcr.io/lesgravity/lessgravity-engine:latest .
# CI: .github/workflows/docker-publish.yml (tests -> linux/amd64 + linux/arm64 -> ghcr.io)
```

## Лицензия

[MIT](./LICENSE).
