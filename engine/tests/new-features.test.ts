import assert from "node:assert/strict"
import { mkdtempSync, rmSync } from "node:fs"
import { createServer, type Server } from "node:http"
import { tmpdir } from "node:os"
import { join } from "node:path"
import { after, before, describe, it } from "node:test"
import { createEngineServer, type EngineServerBundle } from "../src/index.js"
import { canonicalModelKey } from "../src/providers/antigravity-client.js"
import { looksLikeSimpleChat, normalizeOrchestrator, pickOrchestratorStage } from "../src/providers/orchestrator.js"

describe("Lessgravity New Features — Deduplication, Orchestrators, Plan Tracker & Prompt Enhancer", () => {
  let tmpDir: string
  let mockServer: Server
  let mockBaseUrl: string
  let bundle: EngineServerBundle
  const adminKey = "test-admin-key-123456"
  const observedUpstreamModels: string[] = []
  let mockMode: "plan_then_done" | "enhance" = "enhance"

  before(async () => {
    tmpDir = mkdtempSync(join(tmpdir(), "lg-new-feat-"))

    mockServer = createServer((req, res) => {
      const chunks: Buffer[] = []
      req.on("data", (c) => chunks.push(c))
      req.on("end", () => {
        const bodyRaw = Buffer.concat(chunks).toString("utf8")
        const body = bodyRaw ? JSON.parse(bodyRaw) : {}
        if (body.model) observedUpstreamModels.push(String(body.model))

        if (req.url?.includes("/chat/completions")) {
          if (body.stream) {
            res.writeHead(200, { "Content-Type": "text/event-stream" })
            const hasToolMsg = Array.isArray(body.messages) && body.messages.some((m: { role?: string }) => m.role === "tool")
            if (mockMode === "plan_then_done" && !hasToolMsg) {
              const tcChunk = {
                id: "chatcmpl-1",
                choices: [
                  {
                    index: 0,
                    delta: {
                      tool_calls: [
                        {
                          index: 0,
                          id: "call_plan_1",
                          type: "function",
                          function: {
                            name: "session_update_plan",
                            arguments: JSON.stringify({
                              title: "Тестовый план",
                              steps: [
                                { id: "1", title: "Анализ кода", status: "done" },
                                { id: "2", title: "Реализация фичи", status: "in_progress", detail: "Работаю" },
                              ],
                            }),
                          },
                        },
                      ],
                    },
                    finish_reason: null,
                  },
                ],
              }
              res.write(`data: ${JSON.stringify(tcChunk)}\n\n`)
              res.write(
                `data: ${JSON.stringify({
                  id: "chatcmpl-1",
                  choices: [{ index: 0, delta: {}, finish_reason: "tool_calls" }],
                  usage: { prompt_tokens: 100, completion_tokens: 40 },
                })}\n\n`
              )
              res.write("data: [DONE]\n\n")
              res.end()
              return
            }

            res.write(
              `data: ${JSON.stringify({
                id: "chatcmpl-2",
                choices: [{ index: 0, delta: { content: "План создан и задача выполнена." }, finish_reason: null }],
              })}\n\n`
            )
            res.write(
              `data: ${JSON.stringify({
                id: "chatcmpl-2",
                choices: [{ index: 0, delta: {}, finish_reason: "stop" }],
                usage: { prompt_tokens: 120, completion_tokens: 30 },
              })}\n\n`
            )
            res.write("data: [DONE]\n\n")
            res.end()
            return
          }

          res.writeHead(200, { "Content-Type": "application/json" })
          res.end(
            JSON.stringify({
              id: "chatcmpl-enh",
              choices: [
                {
                  index: 0,
                  message: {
                    role: "assistant",
                    content: "```markdown\nСделай рефакторинг модуля авторизации с сохранением обратной совместимости.\n```",
                  },
                  finish_reason: "stop",
                },
              ],
              usage: { prompt_tokens: 50, completion_tokens: 25 },
            })
          )
          return
        }

        res.writeHead(404)
        res.end("{}")
      })
    })

    await new Promise<void>((resolve) => mockServer.listen(0, "127.0.0.1", resolve))
    const addr = mockServer.address() as { port: number }
    mockBaseUrl = `http://127.0.0.1:${addr.port}/v1`

    bundle = await createEngineServer({
      host: "127.0.0.1",
      port: 0,
      dataDir: tmpDir,
      sandboxRoot: join(tmpDir, "workspaces"),
      adminApiKey: adminKey,
      encryptionSecret: "unit-test-secret-0123456789abcdef",
      logLevel: "silent",
      webDistDir: join(tmpDir, "no-web-dist"),
    })
  })

  after(async () => {
    await bundle.close()
    await new Promise<void>((resolve) => mockServer.close(() => resolve()))
    rmSync(tmpDir, { recursive: true, force: true })
  })

  it("1. Normalizes version separators without breaking ISO dates & merges cross-provider models", async () => {
    assert.equal(canonicalModelKey("claude-opus-5-5"), "claude-opus-5.5")
    assert.equal(canonicalModelKey("claude-opus-5.5"), "claude-opus-5.5")
    assert.equal(canonicalModelKey("claude-sonnet-5-5"), "claude-sonnet-5.5")
    assert.equal(canonicalModelKey("gpt-4o-2024-11-20"), "gpt-4o-2024-11-20")
    assert.equal(canonicalModelKey("gpt-4.1-2025-04-14"), "gpt-4.1-2025-04-14")

    // Add two accounts with dash vs dot variants of Claude Opus 5.5 & Sonnet 5.5
    await bundle.accounts.createAccount({
      ownerUserId: null,
      isShared: true,
      provider: "antigravity",
      authType: "oauth",
      label: "Antigravity Sub",
      tier: "ultra",
      credentials: { accessToken: "fake-ag-tok" },
      models: [
        "claude-opus-5-5-low",
        "claude-opus-5-5-medium",
        "claude-opus-5-5-high",
        "claude-sonnet-5-5-medium",
      ],
      enabled: true,
    })

    await bundle.accounts.createAccount({
      ownerUserId: null,
      isShared: true,
      provider: "copilot",
      authType: "oauth",
      label: "Copilot Sub",
      tier: "pro",
      credentials: { accessToken: "fake-cp-tok", baseUrl: mockBaseUrl },
      models: ["claude-opus-5.5", "claude-sonnet-5.5", "gpt-4o-2024-11-20"],
      enabled: true,
    })

    const res = await bundle.app.inject({
      method: "GET",
      url: "/v1/models",
      headers: { Authorization: `Bearer ${adminKey}` },
    })
    assert.equal(res.statusCode, 200)
    const body = res.json() as {
      data: Array<{
        id: string
        displayName: string
        providers: string[]
        accountsTotal: number
        availableEfforts?: string[]
      }>
    }

    const opusEntries = body.data.filter((m) => m.id.includes("claude-opus-5"))
    const sonnetEntries = body.data.filter((m) => m.id.includes("claude-sonnet-5"))
    assert.equal(opusEntries.length, 1, "Claude Opus 5.5 must merge into 1 unified model")
    assert.equal(sonnetEntries.length, 1, "Claude Sonnet 5.5 must merge into 1 unified model")
    assert.equal(opusEntries[0].id, "claude-opus-5.5")
    assert.deepEqual(opusEntries[0].providers.sort(), ["antigravity", "copilot"])
    assert.equal(opusEntries[0].accountsTotal, 2)
    assert.deepEqual(opusEntries[0].availableEfforts, ["low", "medium", "high"])
    assert.ok(body.data.some((m) => m.id === "gpt-4o-2024-11-20"), "ISO dates must remain intact")
  })

  it("2. Persists multi-role orchestrator schemas, exposes them in /v1/models, and picks stages", async () => {
    const createRes = await bundle.app.inject({
      method: "POST",
      url: "/api/model-routes",
      headers: { Authorization: `Bearer ${adminKey}` },
      payload: {
        name: "Инженерный оркестратор",
        pattern: "eng-orch",
        matchType: "exact",
        strategy: "highest_quota",
        orchestrator: {
          mode: "smart_stages",
          description: "Планировщик → Исполнитель → Проверяющий",
          roles: {
            planner: { enabled: true, model: "claude-opus-5.5", effort: "high" },
            worker: { enabled: true, model: "claude-sonnet-5.5", fallbackModels: ["claude-opus-5.5"], effort: "medium" },
            reviewer: { enabled: true, model: "claude-opus-5.5", effort: "medium" },
            fast: { enabled: true, model: "gpt-4o-2024-11-20", effort: "low" },
          },
        },
      },
    })
    assert.equal(createRes.statusCode, 200)
    const { route } = createRes.json()
    assert.equal(route.targetModel, "claude-sonnet-5.5")
    assert.equal(route.orchestrator.mode, "smart_stages")
    assert.equal(route.orchestrator.roles.planner.model, "claude-opus-5.5")

    const modelsRes = await bundle.app.inject({
      method: "GET",
      url: "/v1/models",
      headers: { Authorization: `Bearer ${adminKey}` },
    })
    const orchModel = modelsRes.json().data.find((m: { id: string }) => m.id === "eng-orch")
    assert.ok(orchModel)
    assert.equal(orchModel.isOrchestrator, true)
    assert.equal(orchModel.orchestratorMode, "smart_stages")
    assert.equal(orchModel.orchestratorRoles.length, 4)

    // Verify pure stage selection logic
    const schema = normalizeOrchestrator(route.orchestrator, { targetModel: "claude-sonnet-5.5", fallbackModels: [] })
    assert.equal(looksLikeSimpleChat("Привет, как дела?", false), true)
    assert.equal(looksLikeSimpleChat("Исправь баг в файле router.ts", false), false)
    assert.equal(
      pickOrchestratorStage(schema, { step: 0, toolStepsInRun: 0, isSimpleChat: true, hasPlan: false }).role,
      "fast"
    )
    assert.equal(
      pickOrchestratorStage(schema, { step: 0, toolStepsInRun: 0, isSimpleChat: false, hasPlan: false }).role,
      "planner"
    )
    assert.equal(
      pickOrchestratorStage(schema, { step: 1, toolStepsInRun: 1, isSimpleChat: false, hasPlan: true }).role,
      "worker"
    )
    assert.equal(
      pickOrchestratorStage(schema, { step: 2, toolStepsInRun: 2, isSimpleChat: false, hasPlan: true, forceRole: "reviewer" }).role,
      "reviewer"
    )
  })

  it("3. Enhances draft prompt via POST /api/prompt/enhance using selected model & strips code fences", async () => {
    await bundle.accounts.createAccount({
      ownerUserId: null,
      isShared: true,
      provider: "custom_openai",
      authType: "api_key",
      label: "Mock Enhancer API",
      tier: "payg",
      credentials: { apiKey: "mock-key", baseUrl: mockBaseUrl },
      models: ["mock-enhancer-model"],
      enabled: true,
    })

    mockMode = "enhance"
    const res = await bundle.app.inject({
      method: "POST",
      url: "/api/prompt/enhance",
      headers: { Authorization: `Bearer ${adminKey}` },
      payload: {
        prompt: "почини авторизацию плз",
        model: "mock-enhancer-model",
      },
    })
    assert.equal(res.statusCode, 200)
    const body = res.json() as { enhancedPrompt: string; model: string }
    assert.equal(
      body.enhancedPrompt,
      "Сделай рефакторинг модуля авторизации с сохранением обратной совместимости."
    )
    assert.equal(body.model, "mock-enhancer-model")
    assert.ok(observedUpstreamModels.includes("mock-enhancer-model"))
  })

  it("4. Executes session_update_plan tool, saves metadata.plan, mirrors temp/PLAN.md & emits session.plan event", async () => {
    mockMode = "plan_then_done"
    const createSess = await bundle.app.inject({
      method: "POST",
      url: "/api/sessions",
      headers: { Authorization: `Bearer ${adminKey}` },
      payload: { title: "Plan Test", model: "mock-enhancer-model", runtime: "native" },
    })
    assert.equal(createSess.statusCode, 200)
    const sessionId = createSess.json().session.id as string

    const planEvents: Array<Record<string, unknown>> = []
    const unsub = (bundle.sessions as unknown as { bus: { subscribe: (fn: (ev: { type: string; payload: Record<string, unknown> }) => void) => () => void } }).bus.subscribe(
      (ev) => {
        if (ev.type === "session.plan") planEvents.push(ev.payload)
      }
    )

    await bundle.app.inject({
      method: "POST",
      url: `/api/sessions/${sessionId}/messages`,
      headers: { Authorization: `Bearer ${adminKey}` },
      payload: { content: "Сделай сложную задачу по плану", model: "mock-enhancer-model", runtime: "native" },
    })

    // Poll until session returns to idle
    for (let i = 0; i < 40; i++) {
      const det = await bundle.app.inject({
        method: "GET",
        url: `/api/sessions/${sessionId}`,
        headers: { Authorization: `Bearer ${adminKey}` },
      })
      if (det.json().session.status === "idle") break
      await new Promise((r) => setTimeout(r, 50))
    }
    unsub()

    const finalDet = await bundle.app.inject({
      method: "GET",
      url: `/api/sessions/${sessionId}`,
      headers: { Authorization: `Bearer ${adminKey}` },
    })
    const plan = finalDet.json().session.metadata?.plan
    assert.ok(plan, "session.metadata.plan must be persisted")
    assert.equal(plan.title, "Тестовый план")
    assert.equal(plan.steps.length, 2)
    assert.equal(plan.steps[0].status, "done")
    assert.equal(plan.steps[1].status, "in_progress")
    assert.equal(planEvents.length, 1, "session.plan event must be published")

    const planFileRes = await bundle.app.inject({
      method: "GET",
      url: `/api/sessions/${sessionId}/files?path=temp%2FPLAN.md`,
      headers: { Authorization: `Bearer ${adminKey}` },
    })
    assert.equal(planFileRes.statusCode, 200)
    assert.ok(String(planFileRes.json().content).includes("Тестовый план"))
  })

  it("5. Rotates automatically on 429 / model_not_supported, updates per-model quota to 0%, and formats friendly Russian errors", async () => {
    let acc1Hits = 0
    let acc2Hits = 0
    const rotServer = createServer((req, res) => {
      const chunks: Buffer[] = []
      req.on("data", (c) => chunks.push(c))
      req.on("end", () => {
        const authHdr = String(req.headers.authorization || "")
        if (req.url?.includes("/models")) {
          res.writeHead(200, { "Content-Type": "application/json" })
          res.end(
            JSON.stringify({
              data: [
                { id: "claude-opus-5.5", name: "Claude Opus 5.5", capabilities: { type: "chat" }, policy: { state: "disabled" }, supported_endpoints: ["/chat/completions"] },
                { id: "gpt-6-luna-decisions", name: "Decisions", capabilities: { type: "decisions" }, supported_endpoints: ["/v1/decisions"] },
                { id: "gpt-5.6-luna", name: "Responses Only", capabilities: { type: "chat" }, policy: { state: "enabled" }, supported_endpoints: ["/responses"] },
                { id: "text-embedding-3-small", name: "Embed", capabilities: { type: "embeddings" } },
                { id: "copilot-search-a", name: "Search", preview: true, model_picker_enabled: false, capabilities: { type: "chat" }, supported_endpoints: ["/chat/completions"] },
                { id: "gpt-4.1", name: "GPT-4.1", capabilities: { type: "chat" }, policy: { state: "enabled" }, supported_endpoints: ["/chat/completions"] },
                { id: "gpt-4.1-2025-04-14", name: "GPT-4.1", capabilities: { type: "chat" }, policy: { state: "enabled" }, supported_endpoints: ["/chat/completions"] },
                { id: "kimi-k3", name: "Kimi K3", capabilities: { type: "chat" }, policy: { state: "enabled" }, supported_endpoints: ["/chat/completions"] },
              ],
            })
          )
          return
        }
        if (authHdr.includes("key-rate-limited")) {
          acc1Hits++
          res.writeHead(429, { "Content-Type": "application/json", "Retry-After": "90" })
          res.end(JSON.stringify({ error: { message: "RESOURCE_EXHAUSTED: model quota exceeded", code: "rate_limit_exceeded" } }))
          return
        }
        if (authHdr.includes("key-always-429")) {
          res.writeHead(429, { "Content-Type": "application/json", "Retry-After": "120" })
          res.end(JSON.stringify({ error: { message: "Too many requests", code: "rate_limit_exceeded" } }))
          return
        }
        acc2Hits++
        res.writeHead(200, { "Content-Type": "application/json" })
        res.end(
          JSON.stringify({
            id: "chatcmpl-rot",
            choices: [{ index: 0, message: { role: "assistant", content: "OK from backup account" }, finish_reason: "stop" }],
            usage: { prompt_tokens: 10, completion_tokens: 5 },
          })
        )
      })
    })
    await new Promise<void>((resolve) => rotServer.listen(0, "127.0.0.1", resolve))
    const rotPort = (rotServer.address() as { port: number }).port
    const rotBase = `http://127.0.0.1:${rotPort}/v1`

    try {
      // Test Copilot strict real-API filtering (zero hardcoded data)
      const cpAcc = await bundle.accounts.createAccount({
        ownerUserId: null,
        isShared: true,
        provider: "copilot",
        authType: "oauth",
        label: "Copilot Filter Test",
        tier: "pro",
        proxyMode: "direct",
        credentials: { accessToken: "tok-filter", baseUrl: rotBase },
        models: [],
        enabled: true,
      })
      const refRes = await bundle.accounts.refreshAccountQuotaAndModels(cpAcc.id)
      assert.equal(refRes.ok, true)
      assert.deepEqual(refRes.discoveredModels.sort(), ["gpt-4.1", "kimi-k3"])
      await bundle.accounts.deleteAccount(cpAcc.id)

      // Test automatic 429 rotation + instant per-model quota update + skipping cooled-down account on next call
      const acc1 = await bundle.accounts.createAccount({
        ownerUserId: null,
        isShared: true,
        provider: "custom_openai",
        authType: "api_key",
        label: "Primary 429 Account",
        tier: "ultra",
        priority: 100,
        proxyMode: "direct",
        credentials: { apiKey: "key-rate-limited", baseUrl: rotBase },
        models: ["rot-test-model", "other-healthy-model"],
        enabled: true,
      })
      const acc2 = await bundle.accounts.createAccount({
        ownerUserId: null,
        isShared: true,
        provider: "custom_openai",
        authType: "api_key",
        label: "Backup Healthy Account",
        tier: "pro",
        priority: 50,
        proxyMode: "direct",
        credentials: { apiKey: "key-healthy", baseUrl: rotBase },
        models: ["rot-test-model"],
        enabled: true,
      })

      const chat1 = await bundle.app.inject({
        method: "POST",
        url: "/v1/chat/completions",
        headers: { Authorization: `Bearer ${adminKey}` },
        payload: { model: "rot-test-model", messages: [{ role: "user", content: "hi" }] },
      })
      assert.equal(chat1.statusCode, 200)
      assert.equal(chat1.json().choices[0].message.content, "OK from backup account")
      assert.equal(acc1Hits, 1)
      assert.equal(acc2Hits, 1)

      // Verify per-model quota immediately set to 0% with cooldownUntil
      const refreshedAcc1 = (await bundle.accounts.getById(acc1.id))!
      assert.equal(refreshedAcc1.quota.perModel?.["rot-test-model"]?.remainingPct, 0)
      assert.ok(refreshedAcc1.quota.perModel?.["rot-test-model"]?.cooldownUntil)

      // Second request MUST skip Primary 429 Account immediately and hit Backup directly!
      const chat2 = await bundle.app.inject({
        method: "POST",
        url: "/v1/chat/completions",
        headers: { Authorization: `Bearer ${adminKey}` },
        payload: { model: "rot-test-model", messages: [{ role: "user", content: "hi again" }] },
      })
      assert.equal(chat2.statusCode, 200)
      assert.equal(acc1Hits, 1, "Cooled-down account must be skipped on subsequent requests")
      assert.equal(acc2Hits, 2)

      // Test friendly Russian 429 error when ALL accounts fail
      const accOnly429 = await bundle.accounts.createAccount({
        ownerUserId: null,
        isShared: true,
        provider: "custom_openai",
        authType: "api_key",
        label: "Always 429 Account",
        tier: "pro",
        proxyMode: "direct",
        credentials: { apiKey: "key-always-429", baseUrl: rotBase },
        models: ["only-429-model"],
        enabled: true,
      })
      const failChat = await bundle.app.inject({
        method: "POST",
        url: "/v1/chat/completions",
        headers: { Authorization: `Bearer ${adminKey}` },
        payload: { model: "only-429-model", messages: [{ role: "user", content: "test" }] },
      })
      assert.ok(failChat.statusCode >= 400)
      const errMsg = String(failChat.json().error?.message || "")
      assert.ok(errMsg.includes("429"), `Expected friendly 429 message, got: ${errMsg}`)
      assert.ok(errMsg.includes("Always 429 Account"), `Expected account summary, got: ${errMsg}`)
      assert.ok(errMsg.includes("мин") || errMsg.includes("сек"), `Expected wait hint, got: ${errMsg}`)

      await bundle.accounts.deleteAccount(acc1.id)
      await bundle.accounts.deleteAccount(acc2.id)
      await bundle.accounts.deleteAccount(accOnly429.id)
    } finally {
      await new Promise<void>((resolve) => rotServer.close(() => resolve()))
    }
  })

  it("6. Computes accurate line diff stats on file create/edit/delete & supports country/direct OAuth routing", async () => {
    const createSess = await bundle.app.inject({
      method: "POST",
      url: "/api/sessions",
      headers: { Authorization: `Bearer ${adminKey}` },
      payload: { title: "Diff Stats Test", model: "mock-enhancer-model", runtime: "native" },
    })
    assert.equal(createSess.statusCode, 200)
    const sessionId = createSess.json().session.id as string
    const sess = (await bundle.sessions.getSession(sessionId))!

    const wr1 = (bundle.sessions as unknown as { sandbox: { writeFile: (dir: string, rel: string, c: string) => { created: boolean; addedLines: number; removedLines: number } } }).sandbox.writeFile(
      sess.sandboxPath,
      "src/hello.ts",
      "line1\nline2\nline3"
    )
    assert.equal(wr1.created, true)
    assert.equal(wr1.addedLines, 3)
    assert.equal(wr1.removedLines, 0)

    const ed1 = (bundle.sessions as unknown as { sandbox: { editFile: (dir: string, rel: string, o: string, n: string) => { created: boolean; addedLines: number; removedLines: number } } }).sandbox.editFile(
      sess.sandboxPath,
      "src/hello.ts",
      "line2",
      "line2_mod\nline2_extra"
    )
    assert.equal(ed1.created, false)
    assert.equal(ed1.addedLines, 2)
    assert.equal(ed1.removedLines, 1)

    const oauthRes = await bundle.app.inject({
      method: "POST",
      url: "/api/accounts/oauth/start",
      headers: { Authorization: `Bearer ${adminKey}` },
      payload: {
        provider: "antigravity",
        isShared: true,
        proxyMode: "auto",
        proxyCountry: "DE",
      },
    })
    assert.equal(oauthRes.statusCode, 200)
    const st = oauthRes.json().state as string
    const row = (await bundle.database.queryOne<{ extra_json: string }>("SELECT extra_json FROM oauth_states WHERE state = ?", [st]))!
    const extra = JSON.parse(row.extra_json)
    assert.equal(extra.proxyMode, "auto")
    assert.equal(extra.proxyCountry, "DE")

    const directRes = await bundle.app.inject({
      method: "POST",
      url: "/api/accounts/oauth/start",
      headers: { Authorization: `Bearer ${adminKey}` },
      payload: {
        provider: "antigravity",
        isShared: true,
        proxyMode: "direct",
      },
    })
    assert.equal(directRes.statusCode, 200)
    const stDirect = directRes.json().state as string
    const rowDirect = (await bundle.database.queryOne<{ extra_json: string }>("SELECT extra_json FROM oauth_states WHERE state = ?", [stDirect]))!
    assert.equal(JSON.parse(rowDirect.extra_json).proxyMode, "direct")
  })

  it("7. Filters disabled/tiered/preview duplicate models, forces lowest effort on prompt enhance & supports zcode provider", async () => {
    const metaRes = await bundle.app.inject({
      method: "GET",
      url: "/api/providers/meta",
      headers: { Authorization: `Bearer ${adminKey}` },
    })
    assert.equal(metaRes.statusCode, 200)
    assert.ok(metaRes.json().providers.zcode, "zcode provider metadata must be registered")

    const dupAcc = await bundle.accounts.createAccount({
      ownerUserId: null,
      isShared: true,
      provider: "antigravity",
      authType: "oauth",
      label: "Antigravity Disabled/Tiered Test",
      tier: "free",
      credentials: { accessToken: "fake-tok-2" },
      models: [
        "claude-opus-5-5-disabled-low",
        "claude-opus-5-5-disabled-medium",
        "claude-opus-5-5-tiered-medium",
        "gemini-3.8-flash-tiered",
      ],
      enabled: true,
    })

    const mRes = await bundle.app.inject({
      method: "GET",
      url: "/v1/models",
      headers: { Authorization: `Bearer ${adminKey}` },
    })
    const list = mRes.json().data as Array<{ id: string; displayName: string }>
    assert.equal(
      list.filter((m) => m.displayName === "Claude Opus 5.5").length,
      1,
      "Must never show duplicate Claude Opus 5.5 entries or disabled models"
    )
    assert.ok(
      !list.some((m) => m.id.includes("disabled")),
      "Disabled models must never appear in unified catalog"
    )
    await bundle.accounts.deleteAccount(dupAcc.id)

    // Verify enhancePrompt always picks lowest effort variant (low instead of high) even if caller passes high
    const effAcc = await bundle.accounts.createAccount({
      ownerUserId: null,
      isShared: true,
      provider: "custom_openai",
      authType: "api_key",
      label: "Effort Enhancer Test",
      tier: "payg",
      proxyMode: "direct",
      credentials: { apiKey: "mock-key", baseUrl: mockBaseUrl },
      models: ["fast-enh-low", "fast-enh-medium", "fast-enh-high"],
      enabled: true,
    })
    mockMode = "enhance"
    const enhRes = await bundle.app.inject({
      method: "POST",
      url: "/api/prompt/enhance",
      headers: { Authorization: `Bearer ${adminKey}` },
      payload: {
        prompt: "сделай красиво",
        model: "fast-enh",
        reasoningEffort: "high",
      },
    })
    assert.equal(enhRes.statusCode, 200)
    assert.equal(enhRes.json().model, "fast-enh-low", "Prompt enhancer must pick lowest available effort")
    await bundle.accounts.deleteAccount(effAcc.id)
  })
})
