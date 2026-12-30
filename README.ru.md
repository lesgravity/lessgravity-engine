<p align="center">
  <a href="https://github.com/lesgravity/lessgravity-engine">
    <img src="assets/icon.png" alt="Lessgravity Engine" width="124">
  </a>
</p>

<h1 align="center">Lessgravity Engine</h1>

<p align="center">
  <a href="./README.md"><img src="https://img.shields.io/badge/Language-English-1F2937?style=for-the-badge" alt="English" /></a>
  <a href="./README.ru.md"><img src="https://img.shields.io/badge/Язык-Русский-7C3AED?style=for-the-badge" alt="Русский" /></a>
</p>

<p align="center">
  Самодостаточное серверное ядро экосистемы Lessgravity на PostgreSQL: единый мультипротокольный AI-шлюз,<br>
  агентный движок <strong>Vanilla</strong> + платформа харнессов (<strong>Claude Code · Codex · OpenCode · Gemini CLI</strong>), <code>bwrap</code>-песочница и прокси-роутер.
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
  <a href="https://github.com/lesgravity/Lessgravity">Клиент (Electron + Web)</a> ·
  <a href="#возможности">Возможности</a> ·
  <a href="#быстрый-старт">Быстрый старт</a> ·
  <a href="#конфигурация">Конфигурация</a> ·
  <a href="#api">API</a> ·
  <a href="#архитектура">Архитектура</a> ·
  <a href="./CONTRIBUTING.md">Участие</a> ·
  <a href="#лицензия">Лицензия</a>
</p>

---

**Lessgravity Engine** — автономный бэкенд и агентный сервер на Node.js 22+ (`Fastify` + **PostgreSQL**: внешний `PostgreSQL 17` через `DATABASE_URL` или встроенный `PGlite`). Он объединяет все ваши подписки, API-ключи и локальные LLM в единый мультипротокольный шлюз, выполняет задачи 24/7 (через встроенный **Vanilla** или внешние харнессы), изолирует песочницы на уровне ядра Linux и хранит всю историю на сервере.

## Возможности

- **Единый мультипротокольный AI-шлюз:** `/v1/models` (единый каталог моделей и оркестраторов), `/v1/messages` + `/v1/messages/count_tokens` (Anthropic / Claude Code), `/v1/responses` (OpenAI Responses / Codex), `/v1/chat/completions` (OpenAI / OpenCode) и `/v1beta/models/:action` (Gemini CLI) — с единым роутингом, прокси, квотами и авто-переключением аккаунтов.
- **Платформа харнессов (`Vanilla` + внешние CLI):** встроенный нативный движок **Vanilla** по умолчанию плюс установка/обновление по желанию **Claude Code**, **OpenAI Codex**, **OpenCode** и **Gemini CLI** со своими нативными плагинами. В управляемых сессиях движок выдаёт одноразовый токен `lg_gw_*` (`gateway_only`, без доступа к `/api/*`) и принудительно маршрутизирует все запросы харнесса через выбранную модель сессии.
- **Строгая изоляция песочницы (`bwrap` + UID jail + Fail-Closed):** в Linux Docker процессы песочницы и харнессов запускаются под уникальным непривилегированным UID на каждую сессию в изолированном mount/PID/IPC/UTS namespace (`bubblewrap` с `--cap-drop ALL`, `/workspace`, `/tmp`, read-only `/lg-temp` для вложений сессии, строгим фильтром `env` и защитой от симлинков); диагностика изоляции видна прямо в `GET /health`.
- **Мульти-терминалы (Sandbox, ПК и SSH) и токен-эффективные инструменты:** постоянные терминалы на сессию (`sandbox`, локальный `pc` с фоновым отслеживанием завершения и удалённый `ssh`), чтение вывода по индексации команд (прямой и обратный порядок), компактное сжатие ANSI/прогресс-баров, нативные MCP-блоки изображений, мульти-репозиторный Git и гибкие файловые инструменты (`outline`, диапазоны, патч, поиск по шаблону).
- **Субагенты, полнотекстовый поиск и оконная история:** выбор модели для субагентов (или наследование модели родителя), параллельное делегирование, обмен сообщениями и поиск/сортировка по транскриптам субагентов (`SubagentCollaborationHub`), восстановление `liveRun` после перезапуска и быстрая оконная пагинация сообщений (`aroundSeq` / `afterSeq`) для больших чатов.
- **Standalone MCP-серверы и обязательные плагины:** встроенный менеджер независимых MCP-серверов наряду с манифестами плагинов (`"required": true` и `riskWarning`). Движок сам ставит `antigravity-fix` при первом запуске (старый `lessgravity-antigravity-fix` переносится на месте), а отключение или удаление такого плагина через API требует `confirmRisk` — иначе ответ `409 PLUGIN_REQUIRED_CONFIRM`.
- **Несколько ПК через PC Bridge:** к одному аккаунту можно подключить любое число компьютеров; агент выбирает ПК параметром `pc_id` (`pc_list_devices`), видит источник запроса, а локальные папки проектов хранятся по каждому ПК отдельно (если пути нет — работа идёт в папке сессии).
- **Нативные плагины Lessgravity (Platform v2):** формат `lessgravity-plugin.json` с 24/7-сервисами, провайдерными хуками (`provider.beforeRequest`), кастомными HTTP-маршрутами, MCP, правилами, скиллами, `settingsSchema`, автообновлением и автоподгрузкой иконок с GitHub.
- **Прокси, `sing-box` / `xray` и изоляция «1 IP на провайдера»:** HTTP/SOCKS5, VLESS Reality (`finalmask`), VMess, Shadowsocks, Trojan, Hysteria2, подписки с поддержкой `x-hwid` и фильтрацией заглушек; строгий запрет использовать один выходной IP одновременно для двух аккаунтов одного сервиса (при разрешении разных провайдеров на одном IP), fallback по стране и DoH.
- **Локальные LLM и пулы подписок:** автообнаружение локальных API (`Ollama`, `LM Studio`, `vLLM`, `llama.cpp`) на хосте движка и на ПК пользователя, плюс Antigravity, Claude, Codex, GitHub Copilot (точный парсер AI-кредитов), Gemini, GLM, Kimi, ZCode, DeepSeek, OpenRouter, xAI.
- **Автономное самообновление сервера и автосборка Web UI:** встроенный цикл фонового обновления (при политике `always`) и ручное обновление через Docker Engine API с автоматической очисткой старых контейнеров/образов и откатом при ошибке.
- **PostgreSQL + безопасность:** AES-256-GCM vault для секретов, мастер-ключ `LESSGRAVITY_ADMIN_KEY` только из `.env`, пользовательские мульти-токены `lg_usr_...` со сроком действия и лимитами токенов, аудит-логи и SSRF-защита.

## Быстрый старт

### Docker Compose (рекомендуется)

Поднимает `lessgravity-engine` вместе с `postgres:17-alpine`, `bubblewrap` и поддержкой самообновления:

```bash
git clone https://github.com/lesgravity/lessgravity-engine.git
cd lessgravity-engine

cp .env.example .env
# задайте сильный LESSGRAVITY_ADMIN_KEY (docker-compose.yml также работает и без .env)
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
npm ci --prefix engine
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
| `DATABASE_URL` | пусто (`PGlite`) | Строка подключения к PostgreSQL (`postgres:17-alpine` в `docker-compose.yml`) |
| `LESSGRAVITY_IMAGE_TAG` | `latest` | Тег Docker-образа (`latest`, `2.48`…) для управления версией |
| `HOST` / `PORT` / `PUBLIC_URL` | `0.0.0.0` / `8787` / — | HTTP + WebSocket листенер и внешний адрес для OAuth-редиректов |
| `DATA_DIR` | `./data` | Каталог данных (`pgdata/`, `harnesses/`, `plugins/`, vault) |
| `SANDBOX_ROOT` | `./data/workspaces` | Изолированные рабочие папки проектов, `temp/` и сессий агента |
| `SINGBOX_BIN` / `SINGBOX_BASE_PORT` | `sing-box` / `20100` | Бинарь `sing-box` и базовый порт локальных туннелей |
| `DEFAULT_DOH_SERVERS` / `FORCE_IPV4` | Cloudflare/Google/Quad9 / `true` | Антиблок-резолвинг DNS-over-HTTPS и IPv4 |
| `MAX_BODY_MB` / `LOG_LEVEL` | `100` / `info` | Лимит тела (мультимодальные вложения) и уровень логирования |
| `GOOGLE_OAUTH_CLIENT_ID` / `_SECRET` | — | Свой OAuth-клиент для входа в Antigravity / Gemini |

## API

| Группа | Эндпоинты |
| --- | --- |
| Шлюз | `POST /v1/chat/completions`, `POST /v1/responses`, `POST /v1/messages`, `POST /v1/messages/count_tokens`, `POST /v1beta/models/:action`, `GET /v1/models` |
| Харнессы и их плагины | `GET /api/harnesses`, `POST /api/harnesses/check-updates`, `POST /api/harnesses/:id/{install,update}`, `DELETE /api/harnesses/:id`, `GET /api/harnesses/:id/plugins/search`, `POST /api/harnesses/:id/plugins/import-github`, `GET /api/harnesses/:id/plugins/:pid/details`, `PATCH /api/harnesses/:id/plugins/:pid{/config}` |
| Плагины и MCP | `GET/POST /api/plugins`, `POST /api/plugins/import-github`, `GET /api/plugins/github-search`, `POST /api/plugins/{check-updates,update-all}`, `PATCH/DELETE /api/plugins/:id` (`confirmRisk` для обязательных), `/api/mcp/*` (standalone MCP) |
| Аккаунты, локальные API, квоты | `GET/POST /api/accounts`, `POST /api/accounts/discover-local`, `GET /api/accounts/stats`, `GET /api/pricing/fx`, `POST /api/accounts/refresh-all`, `/api/accounts/oauth/*` |
| Прокси и обход | `/api/proxies`, `/api/proxies/:id/probe`, `/api/proxies/canary-sweep`, `/api/proxy-subscriptions`, `/api/bypass-rules`, `POST /api/singbox/reload`, `POST /api/doh/test` |
| Проекты, сессии, поиск и очередь | `/api/projects`, `/api/sessions`, `/api/import/sessions`, `/api/templates/*`, `/api/sessions/:id/messages` (`aroundSeq`/`afterSeq`), `/api/sessions/:id/subagents`, `/api/sessions/:id/queue(+/:itemId,/reorder,/run-next)`, `/api/sessions/:id/questions/:qId/answer`, `/api/sessions/:id/{stop,continue}` |
| Терминалы, Git, превью, контекст | `/api/sessions/:id/terminals(+/:tid/{exec,output,write})`, `/api/git/*`, `GET /api/sessions/:id/files/raw`, `GET /api/sessions/:id/context`, `POST /api/sessions/:id/context/compact`, `/api/sessions/:id/followg(+/sync)` |
| Версии и самообновление | `GET /api/updates/status`, `GET /api/updates/server-progress`, `POST /api/updates/apply-server`, `PATCH /api/updates/config` |
| PC Bridge | `GET /api/pc-bridge/status` (все ПК аккаунта), `DELETE /api/pc-bridge/binding?clientId=` (отключить ПК), `GET /api/pc-approvals`, `POST /api/pc-approvals/:id/decision`, `WS /ws/pc-bridge` |
| Админ и события | `/api/users`, `/api/admin/settings`, `/api/model-routes`, `/api/dashboard/overview`, `/api/stats/tokens`, `/api/logs/{requests,audit}`, `GET /health`, `WS /ws/events` |

## Архитектура

```text
engine/
├── src/
│   ├── index.ts                 # bootstrap Fastify: CORS, WS, статика, роуты
│   ├── config/                  # типизированный .env и 2-значные версии (version.ts)
│   ├── db/                      # PostgreSQL-драйвер (pg + PGlite) и миграции
│   ├── security/                # RBAC, эфемерные gateway_only токены (auth.ts), AES-256-GCM vault
│   ├── harnesses/               # каталог, менеджер, нативные плагины и CLI-адаптеры харнессов
│   ├── plugins/                 # нативные плагины Lessgravity (lessgravity-plugin.json), GitHub-мета/иконки, 24/7 runtime
│   ├── updater/                 # автономное и ручное самообновление Docker-контейнера с откатом
│   ├── gateway/routes.ts        # OpenAI / Anthropic / Responses / Gemini единый шлюз
│   ├── providers/               # catalog, pricing, copilot-quota, accounts, oauth, router, adapters, orchestrator, local-api-scanner
│   ├── network/                 # proxy-manager (1-IP изоляция), sing-box / xray, DoH
│   ├── agent/
│   │   ├── runner.ts            # агентный цикл Vanilla + slim-обёртка внешних харнессов + liveRun снимки
│   │   ├── subagent-hub.ts      # коллаборация субагентов, peer-чаты, полнотекстовый поиск и сортировка
│   │   ├── sandbox.ts           # workspace проекта/сессии, diffStats, temp, .followg / .ignoreg
│   │   ├── sandbox-jail.ts      # bwrap + unique-UID изоляция + /lg-temp ro + fail-closed + symlink guard
│   │   ├── terminal-manager.ts  # мульти-терминалы (sandbox/ПК/SSH) с индексацией, watchers и сжатием вывода
│   │   ├── session-git.ts       # мульти-репозиторный Git в песочнице и на ПК
│   │   ├── tools.ts             # схемы инструментов агента, web-tools, cross-session и SSH file ops
│   │   ├── context.ts           # оценка токенов, скользящая и mid-turn суммаризация
│   │   └── pc-bridge.ts         # Local PC Bridge + запуск харнессов и локального сканера на ПК
│   ├── api/                     # admin, session, plugin, harness, mcp, git, template и update роуты
│   └── events/bus.ts            # pub/sub для WebSocket-событий
├── tests/                       # 209+ E2E и юнит-тестов (node:test + tsx на PostgreSQL)
└── web-dist/                    # встроенный Web UI (собирается в Docker из lesgravity/Lessgravity)
```

## Разработка и тесты

```bash
cd engine
npm ci
npm run typecheck  # tsc --noEmit
npm run build      # tsc -> engine/dist
npm test           # node:test (209+ E2E и юнит-тестов)
```

Сборка multi-arch образа (`linux/amd64`, `linux/arm64`) выполняется автоматически в `.github/workflows/docker-publish.yml` после прохождения всех Linux-тестов.

## Ссылки и сообщество

- **Клиент (Desktop & Web):** [lesgravity/Lessgravity](https://github.com/lesgravity/Lessgravity)
- **Плагин интеграции для харнессов:** [lesgravity/lessgravity-harness-plugin](https://github.com/lesgravity/lessgravity-harness-plugin)
- **Обязательный плагин Antigravity (ставится автоматически):** [lesgravity/antigravity-fix](https://github.com/lesgravity/antigravity-fix)
- **Telegram-бот (плагин сервера):** [lesgravity/lessgravity-tg-bot](https://github.com/lesgravity/lessgravity-tg-bot)
- **Скиллы для создания плагинов:** [lesgravity/lessgravity-plugin-skills](https://github.com/lesgravity/lessgravity-plugin-skills)
- **Участие и правила:** [CONTRIBUTING.md](./CONTRIBUTING.md) · [CODE_OF_CONDUCT.md](./CODE_OF_CONDUCT.md) · [Security Policy](https://github.com/lesgravity/.github/blob/main/SECURITY.md)

## Лицензия

[MIT](./LICENSE).
