<p align="center">
  <a href="https://github.com/lesgravity/lessgravity-engine">
    <img src="assets/logo.svg" alt="Lessgravity Engine" width="112">
  </a>
</p>

<h1 align="center">Lessgravity Engine</h1>

<p align="center">
  Самодостаточное серверное ядро экосистемы Lessgravity на PostgreSQL: мульти-аккаунтный AI-шлюз,<br>
  нативный агентный движок с очередью задач, антиблок-роутер и изолированная песочница — в одном Docker-стеке.
</p>

<p align="center">
  <a href="https://github.com/lesgravity/lessgravity-engine/actions/workflows/docker-publish.yml"><img alt="Docker build & tests" src="https://img.shields.io/github/actions/workflow/status/lesgravity/lessgravity-engine/docker-publish.yml?style=flat-square&branch=main&label=build%20%26%20tests" /></a>
  <a href="https://github.com/lesgravity/lessgravity-engine/pkgs/container/lessgravity-engine"><img alt="ghcr.io" src="https://img.shields.io/badge/ghcr.io-lesgravity%2Flessgravity--engine-2496ed?style=flat-square&logo=docker&logoColor=white" /></a>
  <img alt="PostgreSQL" src="https://img.shields.io/badge/postgresql-17-4169e1?style=flat-square&logo=postgresql&logoColor=white" />
  <img alt="Node" src="https://img.shields.io/badge/node-%E2%89%A522.13-339933?style=flat-square&logo=node.js&logoColor=white" />
  <img alt="TypeScript" src="https://img.shields.io/badge/typescript-5.8-3178c6?style=flat-square&logo=typescript&logoColor=white" />
  <a href="./LICENSE"><img alt="License" src="https://img.shields.io/badge/license-MIT-0b7285?style=flat-square" /></a>
</p>

<p align="center">
  <a href="https://github.com/lesgravity/Lessgravity">Клиент (Electron + Web)</a> ·
  <a href="#быстрый-старт">Быстрый старт</a> ·
  <a href="#конфигурация">Конфигурация</a> ·
  <a href="#api">API</a> ·
  <a href="#архитектура">Архитектура</a> ·
  <a href="#лицензия">Лицензия</a>
</p>

---

**Lessgravity Engine** — самостоятельный бэкенд и агентный сервер на Node.js 22+ (`Fastify` + **PostgreSQL**: внешний сервер через `DATABASE_URL` или встроенный PostgreSQL `PGlite`). Он объединяет пулы подписок и API-ключей, раздаёт единый OpenAI / Anthropic / Gemini-совместимый API, обходит блокировки через `sing-box`, хранит сессии, изолированные песочницы, плагины и очереди сообщений на сервере — задачи продолжают выполняться, даже если клиент закрыт или компьютер выключен.

## Возможности

- **База данных PostgreSQL:** нативная работа с `PostgreSQL 17` (`pg.Pool` по `DATABASE_URL`) в Docker Compose и встроенным PostgreSQL (`@electric-sql/pglite`) в автономном режиме.
- **Строгая изоляция песочницы сервера (Sandbox Jail):** агент на сервере имеет доступ исключительно к своей рабочей папке — блокируются выход через `../`, симлинки наружу, хост-пути (`/data`, `/app`, `/etc/shadow`, `/proc`, `docker.sock`), секреты окружения сервера; в Linux Docker дополнительно применяется `bubblewrap` (`bwrap`).
- **Менеджер терминалов и экономия токенов CLI:** агент может запускать и удерживать несколько постоянных терминалов в рамках сессии (`sandbox` внутри песочницы или `pc` по нужному пути через PC Bridge), сохраняя `cwd`/окружение/venv между командами, сжимая ANSI/прогресс-бары/дубликаты и читая вывод инкрементальными дельтами.
- **Плагины и скиллы (совместимость с Claude Code):** хранение в PostgreSQL, парсер `.claude-plugin/plugin.json`, `SKILL.md`, `commands/*.md`, `agents/*.md`, `.mcp.json`, `hooks/hooks.json` и `lessgravity-plugin.json` с декларативной схемой настроек `settingsSchema`, инструмент `skill_load`, импорт и поиск по GitHub.
- **Самообновление сервера и автосборка Web UI:** при обновлении фронта в `lesgravity/Lessgravity` Docker-образ автоматически пересобирается со свежим Web UI; при подключении Docker Engine API сервер умеет сам скачивать новые 2-значные версии и атомарно перезапускать себя с автоматическим откатом при ошибке.
- **Импорт сессий и проектов:** `POST /api/import/sessions` переносит историю и проекты из сторонних ИИ-приложений на ПК с автопривязкой папок и дедупликацией.
- **Единый AI-шлюз:** `/v1/models` (смежный каталог всех подключённых подписок, API и оркестраторов), `/v1/chat/completions` (OpenAI), `/v1/responses` (Codex), `/v1/messages` (Anthropic), `/v1beta/models/:action` (Gemini).
- **Нативное агентное ядро:** автономный цикл выполнения с параллельными вызовами инструментов, стабильным prefix-кэшем промптов, трекером плана (`session_update_plan`), интерактивными уточняющими опросниками (`session_ask_user`), серверной очередью Pull Message (редактирование, удаление, DnD-сортировка, автозапуск), чекпоинтами и откатом файлов.
- **Умное сжатие контекста:** скользящая суммаризация с объединением предыдущих сводок, практический порог для сверхдлинных 1M-окон, безопасное сжатие без разрыва пар `tool_call / tool_result`, аварийное авто-сжатие при `context_length` и откат сводок при редактировании/реверте.
- **API-first ценообразование и мультивалютность:** приоритет точных цифр от API (`usage.cost`, `cost_in_usd_ticks`), автообновляемый каталог цен и контекстных окон, живые курсы валют (`USD / CNY / RUB / EUR / GBP`), честный учёт кэш-хитов (`prompt_cache_hit_tokens`, `cached_tokens`) и непиковых скидок.
- **Пулы подписок и квот:** Antigravity, Claude, Codex, GitHub Copilot (точный парсер AI-кредитов и лимитов), Gemini, GLM, Kimi, ZCode, DeepSeek, OpenRouter, xAI, CLIProxyAPI, Custom OpenAI/Anthropic; OAuth 2.0 PKCE, автообновление по 401, мгновенная ротация при 429/403, мультиролевые оркестраторы.
- **Прокси и антиблок:** HTTP/SOCKS5 + встроенный `sing-box` (VLESS / Reality / VMess / Shadowsocks / Trojan / Hysteria2 + подписки), лок прокси-пула с фоллбеком по стране, Canary-проверка по реальному ответу API, DoH, приоритет IPv4.
- **Двухуровневая авторизация и Local PC Bridge:** мастер-ключ `LESSGRAVITY_ADMIN_KEY` только из `.env`, пользовательские ключи `lg_usr_...` с персональными квотами, и WebSocket-мост к локальному ПК с гибкими разрешениями и `.followg` / `.ignoreg` синхронизацией.

## Быстрый старт

### Docker Compose (рекомендуется)

Поднимает `lessgravity-engine` вместе с `postgres:17-alpine` и поддержкой самообновления:

```bash
git clone https://github.com/lesgravity/lessgravity-engine.git
cd lessgravity-engine

cp .env.example .env
# обязательно задайте сильный LESSGRAVITY_ADMIN_KEY
docker compose up -d
```

### Готовый образ из GHCR

```bash
docker run -d --name lessgravity-engine \
  -p 8787:8787 \
  -e LESSGRAVITY_ADMIN_KEY=lg_admin_your_secret_key \
  -v lessgravity_data:/data \
  -v lessgravity_workspaces:/data/workspaces \
  -v /var/run/docker.sock:/var/run/docker.sock \
  ghcr.io/lesgravity/lessgravity-engine:latest
```

> Монтирование `/var/run/docker.sock` опционально: оно позволяет серверу обновлять себя из админки/настроек с автооткатом (песочница агента к нему доступа не имеет).

### Локально, без Docker (Node.js ≥ 22.13)

```bash
npm install --prefix engine
npm run build
npm start            # http://127.0.0.1:8787 (встроенный PostgreSQL PGlite)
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
| `DATABASE_URL` | пусто (`PGlite`) | Строка подключения к PostgreSQL (в `docker-compose.yml` поднимается `postgres:17-alpine`) |
| `LESSGRAVITY_IMAGE_TAG` | `latest` | Тег Docker-образа (`latest`, `2.0`, `2.2`…) для управления версией |
| `HOST` / `PORT` / `PUBLIC_URL` | `0.0.0.0` / `8787` / — | HTTP + WebSocket листенер и внешний адрес для OAuth-редиректов |
| `DATA_DIR` | `./data` | Каталог встроенного PostgreSQL (`pgdata/`) и зашифрованного vault |
| `SANDBOX_ROOT` | `./data/workspaces` | Изолированные рабочие папки проектов, `temp/` и сессий агента |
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
| Проекты, сессии и очередь | `/api/projects`, `/api/sessions`, `/api/import/sessions`, `/api/sessions/:id/messages`, `/api/sessions/:id/queue(+/:itemId,/reorder,/run-next)`, `/api/sessions/:id/questions/:qId/answer`, `/api/sessions/:id/{stop,continue}` |
| Терминалы, контекст и файлы | `/api/sessions/:id/terminals(+/:tid/{exec,output,write})`, `GET /api/sessions/:id/context`, `POST /api/sessions/:id/context/compact`, `GET /api/sessions/:id/usage`, `/api/sessions/:id/files`, `/api/sessions/:id/followg(+/sync)`, `GET /api/sessions/:id/diff` |
| Плагины и скиллы | `GET/POST /api/plugins`, `POST /api/plugins/import-github`, `GET /api/plugins/github-search`, `PATCH/DELETE /api/plugins/:id`, `POST /api/plugins/:id/skills` |
| Версии и самообновление | `GET /api/updates/status`, `GET /api/updates/server-progress`, `POST /api/updates/apply-server`, `PATCH /api/updates/config`, `POST /api/updates/plan-server` |
| PC Bridge | `GET /api/pc-bridge/status`, `GET /api/pc-approvals`, `POST /api/pc-approvals/:id/decision`, `WS /ws/pc-bridge` |
| Админ и аудит | `/api/users`, `/api/users/:id/api-keys`, `/api/admin/settings`, `/api/model-routes`, `/api/dashboard/overview`, `/api/stats/tokens`, `GET/DELETE /api/logs/requests`, `GET /api/logs/audit`, `GET /api/auth/me` |
| События | `GET /health`, `WS /ws/events` |

## Архитектура

```text
engine/
├── src/
│   ├── index.ts                 # bootstrap Fastify: CORS, WS, статика, роуты
│   ├── config/                  # типизированный .env и 2-значные версии (version.ts)
│   ├── db/                      # PostgreSQL-драйвер (pg + PGlite) и миграции (database.ts)
│   ├── security/                # RBAC-ключи (auth) и AES-256-GCM vault (crypto)
│   ├── plugins/                 # парсер Claude Code / Lessgravity плагинов и PluginManager
│   ├── updater/                 # Docker Engine API самообновление сервера с автооткатом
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
│   │   ├── runner.ts            # агентный цикл, стабильный prefix-кэш, очередь Pull Message, опросники, импорт
│   │   ├── sandbox.ts           # workspace проекта/сессии, temp, .followg / .ignoreg
│   │   ├── sandbox-jail.ts      # строгая изоляция (bwrap / restricted shell / symlink guard)
│   │   ├── terminal-manager.ts  # мульти-терминалы сессии (sandbox + PC) и сжатие вывода
│   │   ├── tools.ts             # схемы инструментов агента (включая terminal_* и skill_load)
│   │   ├── context.ts           # оценка токенов, скользящая и mid-turn суммаризация
│   │   └── pc-bridge.ts         # Local PC Bridge + ручные подтверждения
│   ├── api/                     # admin-routes, session-routes, plugin-routes, update-routes
│   └── events/bus.ts            # pub/sub для WebSocket-событий
├── tests/                       # node:test + tsx (E2E и юнит-тесты на PostgreSQL)
└── web-dist/                    # встроенный Web UI (автоматически собирается из lesgravity/Lessgravity)
```

Данные: PostgreSQL (`lessgravity_pgdata` в Docker Compose или `/data/pgdata` при встроенном PGlite) — сессии, аккаунты, плагины, логи, кэш курсов/тарифов и настройки; `/data/workspaces` — изолированные песочницы проектов и сессий.

## Разработка

```bash
npm run dev        # tsx watch
npm run typecheck  # tsc --noEmit
npm test           # node:test (E2E и юнит-тесты на PostgreSQL)
npm run build      # tsc -> engine/dist
```

Полная пересборка multi-arch образа:

```bash
docker build -t ghcr.io/lesgravity/lessgravity-engine:latest .
# CI: .github/workflows/docker-publish.yml (tests -> linux/amd64 + linux/arm64 -> ghcr.io)
```

## Лицензия

[MIT](./LICENSE).
