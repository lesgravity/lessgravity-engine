# Руководство по участию в разработке (Contributing)

Спасибо за интерес к **Lessgravity Engine**! Перед началом работы ознакомьтесь с [Кодексом поведения](./CODE_OF_CONDUCT.md) и правилами ниже.

## Структура репозитория

- `engine/src/agent/` — нативный агентный движок Vanilla, песочница (`sandbox.ts`, `sandbox-jail.ts`), мульти-терминалы, PC Bridge и коллаборация субагентов.
- `engine/src/harnesses/` — платформа подключаемых харнессов (`Claude Code`, `OpenAI Codex`, `OpenCode`, `Gemini CLI`) и их нативных плагинов.
- `engine/src/gateway/` — единый мультипротокольный AI-шлюз (`/v1/messages`, `/v1/responses`, `/v1/chat/completions`, `/v1beta/models/*`).
- `engine/src/providers/` — роутер моделей, адаптеры провайдеров, оркестраторы, OAuth/квоты и авто-поиск локальных API.
- `engine/src/proxy/` — пулы прокси, Xray/sing-box, изоляция «1 IP на провайдера», региональные обходы.
- `engine/src/plugins/` — менеджер нативных плагинов Lessgravity (`lessgravity-plugin.json`) и хост 24/7-сервисов.
- `engine/tests/` — интеграционные и модульные тесты (Node built-in `node:test`, без мока БД/песочницы там, где важна реальная проверка).

## Локальный запуск и тесты

Требуется **Node.js 22+**:

```bash
cd engine
npm ci
npm run typecheck
npm run build
npm test
```

Для проверки в Docker:

```bash
docker compose up -d --build
```

## Правила для Pull Request

1. Создавайте ветку от `main` (`feat/...`, `fix/...`, `security/...`).
2. Любое исправление бага или усиление безопасности должно сопровождаться регрессионным тестом в `engine/tests/`.
3. Убедитесь, что `npm run typecheck`, `npm run build` и `npm test` в `engine/` полностью проходят на Linux-совместимом окружении.
4. **Никогда** не коммитьте `web-dist/`, `.env`, базы данных, ключи, прокси-ссылки или абсолютные локальные пути (`/Users/...`).
5. Изменения безопасности песочницы (`sandbox-jail.ts`, `sandbox.ts`, `terminal-manager.ts`) и авторизации (`auth.ts`) обязательно проверяются на отсутствие утечек `env`, обхода симлинков и эскалации скоупов (`gateway_only`).
6. О критических уязвимостях сообщайте приватно через **Security → Advisories → Report a vulnerability**.
