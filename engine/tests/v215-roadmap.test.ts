import assert from "node:assert/strict"
import { mkdtempSync, rmSync } from "node:fs"
import { tmpdir } from "node:os"
import { join } from "node:path"
import { describe, it } from "node:test"
import { createEngineServer } from "../src/index.js"
import {
  collectOrchestratorModels,
  normalizeOrchestrator,
  pickOrchestratorStage,
  resolveGraphExecutionPlan,
} from "../src/providers/orchestrator.js"
import type { OrchestratorSchema } from "../src/providers/types.js"

describe("v2.15 Roadmap — Graph Orchestrator, Plugin Updates, Update Policies & Subagents", () => {
  it("evaluates conditional router, weighted load balancer, sequential pipeline, and parallel synthesizer graphs", () => {
    const weightedGraph: OrchestratorSchema = normalizeOrchestrator(
      {
        mode: "graph",
        uiMode: "graph",
        description: "Router + Weighted Balancer + Reviewer",
        graph: {
          nodes: [
            { id: "in", kind: "input", label: "Вход", x: 0, y: 120 },
            { id: "r1", kind: "router", label: "Роутер задач", x: 200, y: 120 },
            {
              id: "fast1",
              kind: "model",
              label: "Быстрый ответ",
              roleHint: "fast",
              model: "gemini-2.5-flash",
              provider: "antigravity",
              effort: "low",
              taskPrompt: "Отвечай кратко.",
              x: 420,
              y: 20,
            },
            {
              id: "bal1",
              kind: "balancer",
              label: "Балансировщик кодеров",
              balanceStrategy: "weighted",
              fanOutMode: "select_one",
              x: 420,
              y: 220,
            },
            {
              id: "coderA",
              kind: "model",
              label: "Claude Coder",
              roleHint: "worker",
              model: "claude-sonnet-4-5",
              provider: "claude",
              loadWeight: 70,
              taskPrompt: "Реализуй фичу аккуратно.",
              x: 680,
              y: 160,
            },
            {
              id: "coderB",
              kind: "model",
              label: "DeepSeek Coder",
              roleHint: "worker",
              model: "deepseek-chat",
              provider: "deepseek",
              loadWeight: 30,
              taskPrompt: "Реализуй фичу быстро.",
              x: 680,
              y: 300,
            },
            {
              id: "rev1",
              kind: "model",
              label: "Ревьюер",
              roleHint: "reviewer",
              model: "claude-opus-4-5",
              provider: "anthropic",
              effort: "high",
              taskPrompt: "Проверь баги и edge-кейсы.",
              x: 940,
              y: 220,
            },
          ],
          edges: [
            { id: "e1", source: "in", target: "r1" },
            { id: "e2", source: "r1", target: "fast1", conditionType: "simple_chat" },
            { id: "e3", source: "r1", target: "bal1", conditionType: "default" },
            { id: "e4", source: "bal1", target: "coderA", weight: 70 },
            { id: "e5", source: "bal1", target: "coderB", weight: 30 },
            { id: "e6", source: "coderA", target: "rev1" },
            { id: "e7", source: "coderB", target: "rev1" },
          ],
        },
      },
      { targetModel: "claude-sonnet-4-5", fallbackModels: [] }
    )

    assert.equal(weightedGraph.mode, "graph")
    const collected = collectOrchestratorModels(weightedGraph)
    assert.ok(collected.models.includes("gemini-2.5-flash"))
    assert.ok(collected.models.includes("claude-sonnet-4-5"))
    assert.ok(collected.models.includes("deepseek-chat"))
    assert.ok(collected.models.includes("claude-opus-4-5"))

    // 1. Simple chat routes to fast1
    const fastStage = pickOrchestratorStage(weightedGraph, {
      step: 0,
      toolStepsInRun: 0,
      isSimpleChat: true,
      hasPlan: false,
      userPrompt: "Привет!",
    })
    assert.equal(fastStage.model, "gemini-2.5-flash")
    assert.equal(fastStage.provider, "antigravity")
    assert.equal(fastStage.graphTotalStages, 1)

    // 2. Complex coding task hits weighted balancer -> 2 stages (coder -> reviewer), with sibling failover!
    const planSeq0 = resolveGraphExecutionPlan(weightedGraph, {
      step: 0,
      toolStepsInRun: 0,
      isSimpleChat: false,
      hasPlan: false,
      userPrompt: "Реализуй REST API на TypeScript",
      dispatchSequence: 10, // slot 10 < 70 => coderA
    })
    assert.equal(planSeq0.length, 2)
    assert.equal(planSeq0[0].model, "claude-sonnet-4-5")
    assert.equal(planSeq0[0].provider, "claude")
    assert.ok(planSeq0[0].fallbackModels.includes("deepseek:deepseek-chat"))
    assert.equal(planSeq0[1].model, "claude-opus-4-5")
    assert.equal(planSeq0[1].provider, "anthropic")

    const planSeq75 = resolveGraphExecutionPlan(weightedGraph, {
      step: 0,
      toolStepsInRun: 0,
      isSimpleChat: false,
      hasPlan: false,
      userPrompt: "Реализуй REST API на TypeScript",
      dispatchSequence: 75, // slot 75 >= 70 => coderB
    })
    assert.equal(planSeq75[0].model, "deepseek-chat")
    assert.equal(planSeq75[0].provider, "deepseek")
    assert.ok(planSeq75[0].fallbackModels.includes("claude:claude-sonnet-4-5"))

    // 3. Parallel fan-out + synthesizer
    const parallelGraph = normalizeOrchestrator(
      {
        mode: "graph",
        uiMode: "graph",
        graph: {
          nodes: [
            { id: "in", kind: "input", label: "Вход", x: 0, y: 100 },
            { id: "fan", kind: "balancer", label: "Эксперты", fanOutMode: "parallel_synthesize", x: 200, y: 100 },
            { id: "m1", kind: "model", label: "Архитектор", model: "claude-opus-4-5", taskPrompt: "Оцени архитектуру", x: 420, y: 20 },
            { id: "m2", kind: "model", label: "Безопасность", model: "gpt-5", taskPrompt: "Найди уязвимости", x: 420, y: 180 },
            { id: "syn", kind: "synthesizer", label: "Синтезатор", model: "gemini-2.5-pro", taskPrompt: "Объедини отчёты", x: 660, y: 100 },
          ],
          edges: [
            { id: "e1", source: "in", target: "fan" },
            { id: "e2", source: "fan", target: "m1" },
            { id: "e3", source: "fan", target: "m2" },
            { id: "e4", source: "m1", target: "syn" },
            { id: "e5", source: "m2", target: "syn" },
          ],
        },
      },
      { targetModel: "gemini-2.5-pro", fallbackModels: [] }
    )
    const parallelPlan = resolveGraphExecutionPlan(parallelGraph, {
      step: 0,
      toolStepsInRun: 0,
      isSimpleChat: false,
      hasPlan: false,
      userPrompt: "Проведи аудит сервиса",
    })
    assert.equal(parallelPlan.length, 1)
    assert.equal(parallelPlan[0].model, "gemini-2.5-pro")
    assert.equal(parallelPlan[0].parallelBranches?.length, 2)
    assert.equal(parallelPlan[0].parallelBranches?.[0].label, "Архитектор")
    assert.equal(parallelPlan[0].parallelBranches?.[1].label, "Безопасность")
  })

  it("supports 3-tier plugin auto-update controls, serverAutoUpdatePolicy, and user app preferences", async () => {
    const dir = mkdtempSync(join(tmpdir(), "lg-v215-test-"))
    const bundle = await createEngineServer({
      dataDir: dir,
      adminApiKey: "lg_admin_v215_test",
      logLevel: "silent",
      port: 0,
    })

    try {
      const headers = { Authorization: "Bearer lg_admin_v215_test" }

      // 1. Update policy: switch to "always"
      const cfgRes = await bundle.app.inject({
        method: "PATCH",
        url: "/api/updates/config",
        headers,
        payload: { serverAutoUpdatePolicy: "always" },
      })
      assert.equal(cfgRes.statusCode, 200)
      const cfgJson = cfgRes.json() as { serverAutoUpdatePolicy: string; serverAutoUpdateEnabled: boolean }
      assert.equal(cfgJson.serverAutoUpdatePolicy, "always")
      assert.equal(cfgJson.serverAutoUpdateEnabled, true)

      // 2. User preferences: theme, language, clientAutoUpdatePolicy, personal pluginAutoUpdate
      const prefPatch = await bundle.app.inject({
        method: "PATCH",
        url: "/api/user/preferences",
        headers,
        payload: {
          pluginAutoUpdate: false,
          appTheme: "emerald-matrix",
          appLanguage: "en",
          clientAutoUpdatePolicy: "always",
          compactUi: true,
        },
      })
      assert.equal(prefPatch.statusCode, 200)
      const prefJson = prefPatch.json() as { effective: Record<string, unknown> }
      assert.equal(prefJson.effective.pluginAutoUpdate, false)
      assert.equal(prefJson.effective.appTheme, "emerald-matrix")
      assert.equal(prefJson.effective.appLanguage, "en")
      assert.equal(prefJson.effective.clientAutoUpdatePolicy, "always")
      assert.equal(prefJson.effective.compactUi, true)

      // 3. Install a GitHub-sourced plugin (personal & global) and verify 3-tier auto-update resolution
      const personalPlg = await bundle.plugins.installPlugin(
        {
          slug: "demo-personal-plugin",
          name: "Demo Personal Plugin",
          version: "1.0.0",
          source: "github",
          sourceUrl: "https://github.com/example/demo-personal-plugin",
          scope: "user",
          isShared: false,
        },
        { userId: "admin", isShared: false, source: "github", sourceUrl: "https://github.com/example/demo-personal-plugin" }
      )
      // User global pluginAutoUpdate is false -> effectiveAutoUpdate must be false!
      assert.equal(await bundle.plugins.isAutoUpdateEffective(personalPlg), false)

      // Enable user global pluginAutoUpdate -> now effectiveAutoUpdate becomes true!
      await bundle.database.updateUserPreferences("admin", { pluginAutoUpdate: true })
      assert.equal(await bundle.plugins.isAutoUpdateEffective(personalPlg), true)

      // Disable per-plugin autoUpdate via PATCH -> effectiveAutoUpdate becomes false!
      const patchPlgRes = await bundle.app.inject({
        method: "PATCH",
        url: `/api/plugins/${personalPlg.id}`,
        headers,
        payload: { autoUpdate: false },
      })
      assert.equal(patchPlgRes.statusCode, 200)
      const reloadedPersonal = (await bundle.plugins.getById(personalPlg.id))!
      assert.equal(reloadedPersonal.autoUpdate, false)
      assert.equal(await bundle.plugins.isAutoUpdateEffective(reloadedPersonal), false)

      // Global server plugin respects serverPluginAutoUpdate!
      const globalPlg = await bundle.plugins.installPlugin(
        {
          slug: "demo-global-plugin",
          name: "Demo Global Plugin",
          version: "1.0.0",
          source: "github",
          sourceUrl: "https://github.com/example/demo-global-plugin",
          scope: "global",
          isShared: true,
        },
        { userId: null, isShared: true, source: "github", sourceUrl: "https://github.com/example/demo-global-plugin" }
      )
      assert.equal(await bundle.plugins.isAutoUpdateEffective(globalPlg), true)
      await bundle.database.updateSettings({ serverPluginAutoUpdate: false })
      assert.equal(await bundle.plugins.isAutoUpdateEffective(globalPlg), false)

      // 4. Save & reload a Graph Orchestrator via /api/model-routes
      const routeRes = await bundle.app.inject({
        method: "POST",
        url: "/api/model-routes",
        headers,
        payload: {
          name: "Visual Load Balancer",
          pattern: "visual-lb",
          matchType: "exact",
          targetModel: "gpt-5",
          strategy: "highest_quota",
          orchestrator: {
            mode: "graph",
            uiMode: "graph",
            graph: {
              nodes: [
                { id: "in", kind: "input", label: "Вход", x: 20, y: 120 },
                { id: "bal", kind: "balancer", label: "Распределение", balanceStrategy: "round_robin", x: 220, y: 120 },
                { id: "m1", kind: "model", label: "GPT-5", model: "gpt-5", provider: "openai", loadWeight: 50, x: 460, y: 40 },
                { id: "m2", kind: "model", label: "Claude", model: "claude-sonnet-4-5", provider: "anthropic", loadWeight: 50, x: 460, y: 200 },
              ],
              edges: [
                { id: "e1", source: "in", target: "bal" },
                { id: "e2", source: "bal", target: "m1" },
                { id: "e3", source: "bal", target: "m2" },
              ],
            },
          },
        },
      })
      assert.equal(routeRes.statusCode, 200)
      const listRes = await bundle.app.inject({ method: "GET", url: "/api/model-routes", headers })
      assert.equal(listRes.statusCode, 200)
      const routes = (listRes.json() as { routes: Array<{ pattern: string; orchestrator: OrchestratorSchema }> }).routes
      const savedGraph = routes.find((r) => r.pattern === "visual-lb")
      assert.ok(savedGraph)
      assert.equal(savedGraph.orchestrator.mode, "graph")
      assert.equal(savedGraph.orchestrator.graph?.nodes.length, 4)
      assert.equal(savedGraph.orchestrator.graph?.edges.length, 3)

      // 5. Verify dynamic model-created subagents (`subagent_create` & `subagent_list`)
      const sessRes = await bundle.app.inject({
        method: "POST",
        url: "/api/sessions",
        headers,
        payload: { title: "Subagent Test", model: "auto" },
      })
      assert.equal(sessRes.statusCode, 200)
      const createdSess = (sessRes.json() as { session: { id: string } }).session
      const sessRecord = (await bundle.sessions.getSession(createdSess.id))!
      const auth = {
        userId: "admin",
        username: "admin",
        displayName: "Admin",
        role: "admin" as const,
        isMasterAdmin: true,
        apiKeyId: null,
        scopes: ["*"],
        quotas: {
          maxRequestsPerMinute: 0,
          maxDailyTokens: 0,
          maxMonthlyTokens: 0,
          allowedProviders: ["*"],
          allowedModels: ["*"],
          canUseSharedAccounts: true,
          canAddOwnAccounts: true,
          canUseSandbox: true,
          canUsePcBridge: true,
          canManageOwnProxies: true,
          maxConcurrentSessions: 10,
        },
      }
      // Invoke executeToolCall via bracket access for deterministic unit verification
      const execFn = (
        bundle.sessions as unknown as {
          executeToolCall: (...a: unknown[]) => Promise<Record<string, unknown>>
        }
      ).executeToolCall.bind(bundle.sessions)

      const createOut = await execFn(auth, sessRecord, "run_1", "tc_1", "subagent_create", {
        name: "Security Auditor",
        role: "Security Auditor",
        system_prompt: "Audit authentication and injection risks.",
        tool_preset: "read_only",
        model: "claude-opus-4-5",
      })
      assert.equal(createOut.ok, true)

      const listOut = await execFn(auth, sessRecord, "run_1", "tc_2", "subagent_list", {})
      assert.equal(listOut.ok, true)
      const customList = listOut.customSubagents as Array<{ name: string; role: string; toolPreset: string }>
      assert.equal(customList.length, 1)
      assert.equal(customList[0].name, "security-auditor")
      assert.equal(customList[0].toolPreset, "read_only")
    } finally {
      await bundle.close()
      rmSync(dir, { recursive: true, force: true })
    }
  })
})
