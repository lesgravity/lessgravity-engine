import assert from "node:assert/strict"
import { mkdtempSync, rmSync } from "node:fs"
import { createServer, type IncomingMessage, type ServerResponse } from "node:http"
import { tmpdir } from "node:os"
import { after, before, describe, it } from "node:test"
import { createEngineServer } from "../src/index.js"

describe("Pull Message Queue, Interactive Agent Questions & Enriched Quota Telemetry (E2E)", () => {
  const ADMIN_KEY = "lg_test_queue_admin_key_999"
  let tempDir = ""
  let mockServer: ReturnType<typeof createServer>
  let mockUrl = ""
  let engine: Awaited<ReturnType<typeof createEngineServer>>
  let engineUrl = ""

  let holdFirstPromptRelease: (() => void) | null = null
  let holdNextPrompt = false
  let triggerQuestionTool = false
  const receivedUserPrompts: string[] = []

  before(async () => {
    tempDir = mkdtempSync(`${tmpdir()}/lg-queue-e2e-`)

    mockServer = createServer(async (req: IncomingMessage, res: ServerResponse) => {
      const chunks: Buffer[] = []
      for await (const ch of req) chunks.push(Buffer.from(ch))
      const raw = Buffer.concat(chunks).toString("utf8")
      const body = raw ? (JSON.parse(raw) as Record<string, unknown>) : {}
      const messages = Array.isArray(body.messages) ? (body.messages as Array<Record<string, unknown>>) : []

      if (req.url?.includes("/user/balance")) {
        res.writeHead(200, { "Content-Type": "application/json" })
        res.end(
          JSON.stringify({
            is_available: true,
            balance_infos: [{ currency: "CNY", total_balance: "42.50", granted_balance: "0", topped_up_balance: "42.50" }],
          })
        )
        return
      }

      if (req.url?.includes("/models")) {
        res.writeHead(200, { "Content-Type": "application/json" })
        res.end(JSON.stringify({ data: [{ id: "deepseek-chat" }] }))
        return
      }

      const lastUser = [...messages].reverse().find((m) => m.role === "user")
      const lastUserText = typeof lastUser?.content === "string" ? lastUser.content : ""
      const lastTool = [...messages].reverse().find((m) => m.role === "tool")

      // Hold the first request so the test can safely enqueue, edit, reorder, and delete queued Pull Messages while busy!
      if (holdNextPrompt && !lastTool) {
        holdNextPrompt = false
        await new Promise<void>((resolve) => {
          holdFirstPromptRelease = resolve
        })
      }

      // Interactive questionnaire flow (`session_ask_user`)
      if (triggerQuestionTool && !lastTool) {
        triggerQuestionTool = false
        if (body.stream) {
          res.writeHead(200, { "Content-Type": "text/event-stream" })
          res.write(
            `data: ${JSON.stringify({
              id: "cmpl_q1",
              choices: [
                {
                  index: 0,
                  delta: {
                    tool_calls: [
                      {
                        index: 0,
                        id: "call_ask_1",
                        type: "function",
                        function: {
                          name: "session_ask_user",
                          arguments: JSON.stringify({
                            title: "Уточнение стека",
                            questions: [
                              {
                                id: "framework",
                                question: "Какой фреймворк использовать?",
                                options: [
                                  { label: "Fastify", description: "Быстрый и строгий" },
                                  { label: "Express", description: "Классический" },
                                ],
                              },
                            ],
                          }),
                        },
                      },
                    ],
                  },
                  finish_reason: "tool_calls",
                },
              ],
            })}\n\n`
          )
          res.write("data: [DONE]\n\n")
          res.end()
          return
        }
      }

      if (lastTool && lastTool.tool_call_id === "call_ask_1") {
        const answerPayload = String(lastTool.content || "")
        const reply = `Принято! Использую ответ пользователя: ${answerPayload}`
        res.writeHead(200, { "Content-Type": "text/event-stream" })
        res.write(
          `data: ${JSON.stringify({
            id: "cmpl_q2",
            choices: [{ index: 0, delta: { content: reply }, finish_reason: "stop" }],
            usage: { prompt_tokens: 1200, completion_tokens: 150, prompt_cache_hit_tokens: 600 },
          })}\n\n`
        )
        res.write("data: [DONE]\n\n")
        res.end()
        return
      }

      receivedUserPrompts.push(lastUserText)
      const reply = `Готово по запросу: ${lastUserText}`
      if (body.stream) {
        res.writeHead(200, { "Content-Type": "text/event-stream" })
        res.write(
          `data: ${JSON.stringify({
            id: `cmpl_${Date.now()}`,
            choices: [{ index: 0, delta: { content: reply }, finish_reason: "stop" }],
            usage: { prompt_tokens: 1000, completion_tokens: 200, prompt_cache_hit_tokens: 500 },
          })}\n\n`
        )
        res.write("data: [DONE]\n\n")
        res.end()
        return
      }
      res.writeHead(200, { "Content-Type": "application/json" })
      res.end(
        JSON.stringify({
          id: "cmpl_sync",
          choices: [{ index: 0, message: { role: "assistant", content: reply }, finish_reason: "stop" }],
          usage: { prompt_tokens: 1000, completion_tokens: 200, prompt_cache_hit_tokens: 500 },
        })
      )
    })

    await new Promise<void>((resolve) => mockServer.listen(0, "127.0.0.1", () => resolve()))
    const mAddr = mockServer.address() as { port: number }
    mockUrl = `http://127.0.0.1:${mAddr.port}`

    engine = await createEngineServer({
      port: 0,
      host: "127.0.0.1",
      dataDir: tempDir,
      workspacesDir: `${tempDir}/workspaces`,
      adminApiKey: ADMIN_KEY,
      logLevel: "silent",
      isLocalDeploy: true,
    })
    await engine.app.listen({ port: 0, host: "127.0.0.1" })
    const eAddr = engine.app.server.address() as { port: number }
    engineUrl = `http://127.0.0.1:${eAddr.port}`

    // Add one DeepSeek CNY API account pointing at mock upstream
    const addAcc = await fetch(`${engineUrl}/api/accounts`, {
      method: "POST",
      headers: { Authorization: `Bearer ${ADMIN_KEY}`, "Content-Type": "application/json" },
      body: JSON.stringify({
        provider: "deepseek",
        label: "DeepSeek CNY Mock",
        tier: "payg",
        proxyMode: "direct",
        models: ["deepseek-chat"],
        credentials: { apiKey: "sk-mock-ds", baseUrl: mockUrl },
      }),
    })
    assert.equal(addAcc.status, 200)
    const { account } = (await addAcc.json()) as { account: { id: string } }
    // Sync balance so balanceCurrency = CNY is populated
    await fetch(`${engineUrl}/api/accounts/${account.id}/refresh`, {
      method: "POST",
      headers: { Authorization: `Bearer ${ADMIN_KEY}` },
    })
  })

  after(async () => {
    await engine.close()
    mockServer.closeAllConnections?.()
    await new Promise<void>((resolve) => mockServer.close(() => resolve()))
    rmSync(tempDir, { recursive: true, force: true })
  })

  it("queues Pull Messages while busy, supports edit/reorder/delete, and auto-runs them in order", async () => {
    const sessRes = await fetch(`${engineUrl}/api/sessions`, {
      method: "POST",
      headers: { Authorization: `Bearer ${ADMIN_KEY}`, "Content-Type": "application/json" },
      body: JSON.stringify({ title: "Queue Test", model: "deepseek-chat" }),
    })
    const { session } = (await sessRes.json()) as { session: { id: string } }

    // 1. Start initial prompt that stays held inside mock upstream
    holdNextPrompt = true
    const first = await fetch(`${engineUrl}/api/sessions/${session.id}/messages`, {
      method: "POST",
      headers: { Authorization: `Bearer ${ADMIN_KEY}`, "Content-Type": "application/json" },
      body: JSON.stringify({ content: "Task 0 (active)" }),
    })
    assert.equal(first.status, 200)
    const firstJson = (await first.json()) as { queued: boolean; runId: string }
    assert.equal(firstJson.queued, false)
    assert.ok(firstJson.runId)

    // Wait briefly until mock server holds the active request
    for (let i = 0; i < 30 && !holdFirstPromptRelease; i++) {
      await new Promise((r) => setTimeout(r, 20))
    }
    assert.ok(holdFirstPromptRelease, "expected initial run to be in-flight")

    // 2. Enqueue M1, M2, M3 while busy — MUST be queued without aborting Task 0!
    const q1 = (await (
      await fetch(`${engineUrl}/api/sessions/${session.id}/messages`, {
        method: "POST",
        headers: { Authorization: `Bearer ${ADMIN_KEY}`, "Content-Type": "application/json" },
        body: JSON.stringify({ content: "Task 1 (delete me)" }),
      })
    ).json()) as { queued: boolean; queuedMessage: { id: string }; queue: Array<{ id: string }> }
    assert.equal(q1.queued, true)
    assert.equal(q1.queue.length, 1)

    const q2 = (await (
      await fetch(`${engineUrl}/api/sessions/${session.id}/messages`, {
        method: "POST",
        headers: { Authorization: `Bearer ${ADMIN_KEY}`, "Content-Type": "application/json" },
        body: JSON.stringify({ content: "Task 2 (original)" }),
      })
    ).json()) as { queued: boolean; queuedMessage: { id: string }; queue: Array<{ id: string }> }
    assert.equal(q2.queued, true)

    const q3 = (await (
      await fetch(`${engineUrl}/api/sessions/${session.id}/messages`, {
        method: "POST",
        headers: { Authorization: `Bearer ${ADMIN_KEY}`, "Content-Type": "application/json" },
        body: JSON.stringify({ content: "Task 3 (move first)" }),
      })
    ).json()) as { queued: boolean; queuedMessage: { id: string }; queue: Array<{ id: string }> }
    assert.equal(q3.queued, true)
    assert.equal(q3.queue.length, 3)

    // 3. Edit M2
    const editRes = await fetch(`${engineUrl}/api/sessions/${session.id}/queue/${q2.queuedMessage.id}`, {
      method: "PATCH",
      headers: { Authorization: `Bearer ${ADMIN_KEY}`, "Content-Type": "application/json" },
      body: JSON.stringify({ content: "Task 2 (edited)" }),
    })
    assert.equal(editRes.status, 200)

    // 4. Reorder: [M3, M2, M1]
    const reorderRes = await fetch(`${engineUrl}/api/sessions/${session.id}/queue/reorder`, {
      method: "POST",
      headers: { Authorization: `Bearer ${ADMIN_KEY}`, "Content-Type": "application/json" },
      body: JSON.stringify({ ids: [q3.queuedMessage.id, q2.queuedMessage.id, q1.queuedMessage.id] }),
    })
    assert.equal(reorderRes.status, 200)
    const reordered = (await reorderRes.json()) as { queue: Array<{ id: string; content: string }> }
    assert.deepEqual(
      reordered.queue.map((x) => x.content),
      ["Task 3 (move first)", "Task 2 (edited)", "Task 1 (delete me)"]
    )

    // 5. Delete M1 -> queue is now [M3, M2(edited)]
    const delRes = await fetch(`${engineUrl}/api/sessions/${session.id}/queue/${q1.queuedMessage.id}`, {
      method: "DELETE",
      headers: { Authorization: `Bearer ${ADMIN_KEY}` },
    })
    assert.equal(delRes.status, 200)

    // 6. Release Task 0 -> engine must automatically execute M3 then M2(edited)!
    const release = holdFirstPromptRelease as (() => void) | null
    holdFirstPromptRelease = null
    release?.()

    let finalDetail: { session: { status: string }; messages: Array<{ role: string; content: string }>; queue: unknown[] } | null = null
    for (let i = 0; i < 60; i++) {
      await new Promise((r) => setTimeout(r, 50))
      const det = (await (
        await fetch(`${engineUrl}/api/sessions/${session.id}`, { headers: { Authorization: `Bearer ${ADMIN_KEY}` } })
      ).json()) as typeof finalDetail
      if (det && det.session.status === "idle" && det.queue.length === 0 && det.messages.length >= 6) {
        finalDetail = det
        break
      }
    }

    assert.ok(finalDetail, "expected all queued messages to drain automatically")
    assert.equal(finalDetail.queue.length, 0)
    const userContents = finalDetail.messages.filter((m) => m.role === "user").map((m) => m.content)
    assert.deepEqual(userContents, ["Task 0 (active)", "Task 3 (move first)", "Task 2 (edited)"])
  })

  it("pauses on session_ask_user, exposes pendingQuestion, and resumes with user's choice", async () => {
    const sessRes = await fetch(`${engineUrl}/api/sessions`, {
      method: "POST",
      headers: { Authorization: `Bearer ${ADMIN_KEY}`, "Content-Type": "application/json" },
      body: JSON.stringify({ title: "Question Test", model: "deepseek-chat" }),
    })
    const { session } = (await sessRes.json()) as { session: { id: string } }

    triggerQuestionTool = true
    await fetch(`${engineUrl}/api/sessions/${session.id}/messages`, {
      method: "POST",
      headers: { Authorization: `Bearer ${ADMIN_KEY}`, "Content-Type": "application/json" },
      body: JSON.stringify({ content: "Создай сервер API" }),
    })

    // Poll until pendingQuestion is active and status === awaiting_user_input
    let questionId = ""
    for (let i = 0; i < 50; i++) {
      await new Promise((r) => setTimeout(r, 40))
      const det = (await (
        await fetch(`${engineUrl}/api/sessions/${session.id}`, { headers: { Authorization: `Bearer ${ADMIN_KEY}` } })
      ).json()) as { session: { status: string }; pendingQuestion?: { id: string; questions: Array<{ id: string }> } | null }
      if (det.session.status === "awaiting_user_input" && det.pendingQuestion?.id) {
        questionId = det.pendingQuestion.id
        break
      }
    }
    assert.ok(questionId, "expected session to pause in awaiting_user_input with pendingQuestion")

    // Answer the interactive questionnaire
    const ansRes = await fetch(`${engineUrl}/api/sessions/${session.id}/questions/${questionId}/answer`, {
      method: "POST",
      headers: { Authorization: `Bearer ${ADMIN_KEY}`, "Content-Type": "application/json" },
      body: JSON.stringify({
        answers: { framework: ["Fastify"] },
        customText: { framework: "с TypeScript" },
      }),
    })
    assert.equal(ansRes.status, 200)

    // Wait for completion and verify the agent received the exact answer!
    let finalAssistant = ""
    for (let i = 0; i < 50; i++) {
      await new Promise((r) => setTimeout(r, 50))
      const det = (await (
        await fetch(`${engineUrl}/api/sessions/${session.id}`, { headers: { Authorization: `Bearer ${ADMIN_KEY}` } })
      ).json()) as { session: { status: string }; pendingQuestion: unknown; messages: Array<{ role: string; content: string }> }
      if (det.session.status === "idle" && det.pendingQuestion === null) {
        finalAssistant = [...det.messages].reverse().find((m) => m.role === "assistant")?.content || ""
        if (finalAssistant) break
      }
    }
    assert.match(finalAssistant, /Fastify/)
    assert.match(finalAssistant, /TypeScript/)
  })

  it("returns enriched /api/accounts/stats telemetry (24h hourly, 14d daily, models, providers, FX, native CNY)", async () => {
    const res = await fetch(`${engineUrl}/api/accounts/stats`, {
      headers: { Authorization: `Bearer ${ADMIN_KEY}` },
    })
    assert.equal(res.status, 200)
    const data = (await res.json()) as {
      fxRates: { base: string; rates: Record<string, number> }
      hourly24h: Array<{ hour: string; tokens: number }>
      daily14d: Array<{ day: string; tokens: number }>
      byModel: Array<{ model: string; tokens: number }>
      byProvider: Array<{ provider: string; balanceCurrency: string | null }>
      costSourceBreakdown24h: Record<string, number>
      accounts: Array<{ billing?: { balanceCurrency?: string; balanceAmount?: number } | null; stats: { costCurrency?: string; costNative24h?: number; costUsd24h: number } }>
    }

    assert.equal(data.fxRates.base, "USD")
    assert.ok(data.fxRates.rates.CNY > 1)
    assert.ok(data.fxRates.rates.RUB > 10)
    assert.equal(data.hourly24h.length, 24)
    assert.equal(data.daily14d.length, 14)
    assert.ok(data.byModel.some((m) => m.model === "deepseek-chat" && m.tokens > 0))
    assert.ok(data.byProvider.some((p) => p.provider === "deepseek" && p.balanceCurrency === "CNY"))
    const dsAcc = data.accounts.find((a) => a.billing?.balanceCurrency === "CNY")
    assert.ok(dsAcc, "expected DeepSeek account with CNY billing")
    assert.equal(dsAcc.stats.costCurrency, "CNY")
    assert.ok((dsAcc.stats.costNative24h ?? 0) > dsAcc.stats.costUsd24h, "CNY spend must be > USD spend")
  })
})
