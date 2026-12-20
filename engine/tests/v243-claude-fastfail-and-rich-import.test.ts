import assert from "node:assert/strict"
import { EventEmitter } from "node:events"
import { mkdtempSync, rmSync } from "node:fs"
import { createServer, type AddressInfo } from "node:http"
import { tmpdir } from "node:os"
import { join } from "node:path"
import { after, describe, it } from "node:test"
import { compareTwoDigitVersions, ENGINE_VERSION } from "../src/config/version.js"
import { createEngineServer } from "../src/index.js"

const tempDirs: string[] = []

after(() => {
  for (const dir of tempDirs) {
    try {
      rmSync(dir, { recursive: true, force: true })
    } catch {
      // ignore cleanup errors
    }
  }
})

function makeTempDir(prefix: string): string {
  const dir = mkdtempSync(join(tmpdir(), prefix))
  tempDirs.push(dir)
  return dir
}

describe("v2.43 Claude Code Failover, Cloud Code Sanitization, Socket Hygiene & Rich Import", () => {
  it("1. Sanitizes Claude Code system prompt for Antigravity, fails over cleanly in auto mode, and sets x-should-retry:false on exhausted 429", async () => {
    assert.ok(compareTwoDigitVersions(ENGINE_VERSION, "2.43") >= 0)
    const dataDir = makeTempDir("lg-v243-router-")
    let antigravityHits = 0
    let lastAntigravityBody = ""
    let openaiHits = 0
    let lastOpenAiModel = ""

    const upstream = createServer(async (req, res) => {
      const url = req.url || "/"
      const chunks: Buffer[] = []
      for await (const ch of req) chunks.push(ch as Buffer)
      const bodyStr = Buffer.concat(chunks).toString("utf8")

      if (url.includes("/v1internal")) {
        antigravityHits++
        lastAntigravityBody = bodyStr
        res.writeHead(429, { "content-type": "application/json" })
        res.end(
          JSON.stringify({
            error: {
              code: 429,
              status: "RESOURCE_EXHAUSTED",
              message: "Quota exhausted for Gemini Helium",
            },
          })
        )
        return
      }

      if (url.includes("/chat/completions")) {
        openaiHits++
        try {
          const parsed = JSON.parse(bodyStr) as { model?: string }
          lastOpenAiModel = String(parsed.model || "")
        } catch {
          // ignore
        }
        res.writeHead(200, { "content-type": "application/json" })
        res.end(
          JSON.stringify({
            id: "chatcmpl_v243",
            object: "chat.completion",
            model: lastOpenAiModel || "gpt-4.1",
            choices: [
              {
                index: 0,
                message: { role: "assistant", content: "OK_NON_AG" },
                finish_reason: "stop",
              },
            ],
            usage: { prompt_tokens: 12, completion_tokens: 3, total_tokens: 15 },
          })
        )
        return
      }

      res.writeHead(404)
      res.end("not found")
    })

    await new Promise<void>((resolveListen) => upstream.listen(0, "127.0.0.1", resolveListen))
    const upstreamUrl = `http://127.0.0.1:${(upstream.address() as AddressInfo).port}`

    const bundle = await createEngineServer({
      host: "127.0.0.1",
      port: 0,
      publicUrl: "http://127.0.0.1:0",
      dataDir,
      sandboxRoot: join(dataDir, "workspaces"),
      webDistDir: join(dataDir, "no-web-dist"),
      adminApiKey: "test-v243-admin-key",
      encryptionSecret: "test-v243-secret",
      databaseUrl: "",
      singboxBin: "nonexistent-sing-box",
      xrayBin: "nonexistent-xray",
      singboxBasePort: 25180,
      defaultDohServers: ["https://1.1.1.1/dns-query"],
      forceIpv4: true,
      localDeploy: true,
      maxBodyMb: 10,
      logLevel: "silent",
      googleOAuthClientId: "",
      googleOAuthClientSecret: "",
    })

    try {
      const ag1 = await bundle.accounts.createAccount({
        ownerUserId: null,
        isShared: true,
        provider: "antigravity",
        authType: "oauth",
        label: "Mock AG #1",
        tier: "pro",
        proxyMode: "direct",
        models: ["gemini-helium-low"],
        credentials: { accessToken: "mock-ag-1", baseUrl: upstreamUrl, projectId: "proj-1" },
      })
      const ag2 = await bundle.accounts.createAccount({
        ownerUserId: null,
        isShared: true,
        provider: "antigravity",
        authType: "oauth",
        label: "Mock AG #2",
        tier: "pro",
        proxyMode: "direct",
        models: ["gemini-helium-low"],
        credentials: { accessToken: "mock-ag-2", baseUrl: upstreamUrl, projectId: "proj-2" },
      })
      const copilotAcc = await bundle.accounts.createAccount({
        ownerUserId: null,
        isShared: true,
        provider: "openai",
        authType: "api_key",
        label: "Mock Copilot Gateway",
        tier: "pro",
        proxyMode: "direct",
        models: ["claude-haiku-4.5", "gpt-4.1"],
        credentials: { apiKey: "sk-mock-copilot", baseUrl: `${upstreamUrl}/v1` },
      })
      await bundle.accounts.markModelUnavailable(
        copilotAcc.id,
        "claude-haiku-4.5",
        "Модель недоступна на этом аккаунте"
      )

      const modelsRes = await bundle.app.inject({
        method: "GET",
        url: "/v1/models",
        headers: { authorization: "Bearer test-v243-admin-key" },
      })
      assert.equal(modelsRes.statusCode, 200)
      const catalogIds = ((modelsRes.json() as { data: Array<{ id: string }> }).data || []).map((m) => m.id)
      assert.ok(!catalogIds.includes("claude-haiku-4.5"), "Unavailable model must be excluded from /v1/models")
      assert.ok(catalogIds.includes("gpt-4.1"))

      const authService = (
        bundle.sessions as unknown as {
          harnessDeps: {
            authService: {
              mintEphemeralGatewayToken: (p: {
                userId: string
                sessionId: string
                harnessId: string
                sessionModel?: string
                sessionReasoningEffort?: string
                enforceSessionModel?: boolean
              }) => { token: string }
            }
          }
        }
      ).harnessDeps.authService

      // 1a. auto mode skips unavailable claude-haiku-4.5, sanitizes Cloud Code systemInstruction, and fails over cleanly to gpt-4.1
      const autoToken = authService.mintEphemeralGatewayToken({
        userId: "admin",
        sessionId: "sess_v243_auto",
        harnessId: "claude-code",
        sessionModel: "auto",
        enforceSessionModel: true,
      })

      const resAuto = await bundle.app.inject({
        method: "POST",
        url: "/v1/messages",
        headers: {
          authorization: `Bearer ${autoToken.token}`,
          "content-type": "application/json",
          "anthropic-version": "2023-06-01",
        },
        payload: {
          model: "claude-sonnet-4-6",
          max_tokens: 256,
          stream: false,
          system: [
            { type: "text", text: "x-anthropic-billing-header: cc_version=2.1.348; cc_entrypoint=sdk-cli;" },
            { type: "text", text: "You are a Claude agent, built on Anthropic's Claude Agent SDK." },
            { type: "text", text: "# Memory\nKeep user notes here." },
          ],
          messages: [{ role: "user", content: "Say OK" }],
        },
      })
      assert.equal(resAuto.statusCode, 200, resAuto.body)
      assert.equal(openaiHits, 1)
      assert.equal(lastOpenAiModel, "gpt-4.1")
      if (antigravityHits > 0) {
        assert.ok(!lastAntigravityBody.includes("x-anthropic-billing-header"))
        assert.ok(!lastAntigravityBody.includes("Claude Agent SDK"))
        assert.ok(lastAntigravityBody.includes("Keep user notes here."))
      }

      // 1b. Explicit gemini-helium with Claude Code exhausts Antigravity 429 cleanly with x-should-retry: false
      const agOnlyToken = authService.mintEphemeralGatewayToken({
        userId: "admin",
        sessionId: "sess_v243_ag_failfast",
        harnessId: "claude-code",
        sessionModel: "gemini-helium",
        sessionReasoningEffort: "low",
        enforceSessionModel: true,
      })

      const resAg = await bundle.app.inject({
        method: "POST",
        url: "/v1/messages",
        headers: {
          authorization: `Bearer ${agOnlyToken.token}`,
          "content-type": "application/json",
          "anthropic-version": "2023-06-01",
        },
        payload: {
          model: "claude-sonnet-4-6",
          max_tokens: 256,
          stream: true,
          messages: [{ role: "user", content: "Say OK" }],
        },
      })
      assert.equal(resAg.statusCode, 429, resAg.body)
      assert.equal(resAg.headers["x-should-retry"], "false")

      const freshAg1 = await bundle.accounts.getById(ag1.id)
      const freshAg2 = await bundle.accounts.getById(ag2.id)
      assert.ok(freshAg1 && freshAg2)
      assert.equal(freshAg1?.cooldownUntil, null)
      assert.equal(freshAg2?.cooldownUntil, null)
    } finally {
      await bundle.close()
      await new Promise<void>((resolveClose) => upstream.close(() => resolveClose()))
    }
  })

  it("2. ProxyManager attaches 0 'timeout' listeners to free sockets across repeated pooling events", async () => {
    const dataDir = makeTempDir("lg-v243-sock-")
    const bundle = await createEngineServer({
      host: "127.0.0.1",
      port: 0,
      publicUrl: "http://127.0.0.1:0",
      dataDir,
      sandboxRoot: join(dataDir, "workspaces"),
      webDistDir: join(dataDir, "no-web-dist"),
      adminApiKey: "test-v243-admin-key",
      encryptionSecret: "test-v243-secret",
      databaseUrl: "",
      singboxBin: "nonexistent-sing-box",
      xrayBin: "nonexistent-xray",
      singboxBasePort: 25190,
      defaultDohServers: ["https://1.1.1.1/dns-query"],
      forceIpv4: true,
      localDeploy: true,
      maxBodyMb: 10,
      logLevel: "silent",
      googleOAuthClientId: "",
      googleOAuthClientSecret: "",
    })

    try {
      const pm = bundle.proxies as unknown as {
        getOrCreateProxyAgent: (proxyUrl: string) => EventEmitter & { destroy: () => void }
      }
      const agent = pm.getOrCreateProxyAgent("http://127.0.0.1:18999")
      const mockSocket = new EventEmitter() as EventEmitter & {
        destroyed: boolean
        destroy: () => void
      }
      mockSocket.destroyed = false
      mockSocket.destroy = () => {
        mockSocket.destroyed = true
      }

      for (let i = 0; i < 20; i++) {
        agent.emit("free", mockSocket)
      }
      assert.equal(mockSocket.listenerCount("timeout"), 0)
      assert.ok(mockSocket.listenerCount("close") <= 1)

      mockSocket.emit("close")
      agent.destroy()
    } finally {
      await bundle.close()
    }
  })

  it("3. Imports >500 messages via chunked append, preserves subagents/plan/stats, exports bundle & batch moves/deletes", async () => {
    const dataDir = makeTempDir("lg-v243-import-")
    const bundle = await createEngineServer({
      host: "127.0.0.1",
      port: 0,
      publicUrl: "http://127.0.0.1:0",
      dataDir,
      sandboxRoot: join(dataDir, "workspaces"),
      webDistDir: join(dataDir, "no-web-dist"),
      adminApiKey: "test-v243-admin-key",
      encryptionSecret: "test-v243-secret",
      databaseUrl: "",
      singboxBin: "nonexistent-sing-box",
      xrayBin: "nonexistent-xray",
      singboxBasePort: 25200,
      defaultDohServers: ["https://1.1.1.1/dns-query"],
      forceIpv4: true,
      localDeploy: true,
      maxBodyMb: 10,
      logLevel: "silent",
      googleOAuthClientId: "",
      googleOAuthClientSecret: "",
    })

    const headers = {
      authorization: "Bearer test-v243-admin-key",
      "content-type": "application/json",
    }

    try {
      const baseMs = Date.UTC(2026, 11, 19, 10, 0, 0)
      const messages: Array<Record<string, unknown>> = []
      let expectedDistinctToolCalls = 0

      // Build 520 messages (user + assistant toolCalls + tool outputs + final assistant messages)
      for (let t = 0; t < 130; t++) {
        const tsUser = new Date(baseMs + t * 20_000).toISOString()
        const tsAsst1 = new Date(baseMs + t * 20_000 + 2_000).toISOString()
        const tsTool = new Date(baseMs + t * 20_000 + 4_000).toISOString()
        const tsAsst2 = new Date(baseMs + t * 20_000 + 8_000).toISOString()
        const tcId = `tc_v243_${t}`
        expectedDistinctToolCalls++

        messages.push({
          role: "user",
          content: `Turn ${t + 1}`,
          createdAt: tsUser,
          ...(t === 0
            ? {
                attachments: [
                  {
                    id: "att_1",
                    name: "shot.png",
                    mimeType: "image/png",
                    size: 16,
                    kind: "image",
                    dataUrl:
                      "data:image/png;base64,iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR42mP8z8BQDwAEhQGAhKmMIQAAAABJRU5ErkJggg==",
                  },
                ],
              }
            : {}),
        })
        messages.push({
          role: "assistant",
          content: "",
          thinking: t % 10 === 0 ? `Reasoning ${t}` : undefined,
          toolCalls: [{ id: tcId, name: "sandbox_read_file", arguments: JSON.stringify({ path: "README.md" }) }],
          model: "claude-sonnet-4-6",
          usage: { inputTokens: 1000, cachedTokens: 800, outputTokens: 150, latencyMs: 400 },
          createdAt: tsAsst1,
        })
        messages.push({
          role: "tool",
          content: "OK",
          toolCallId: tcId,
          toolName: "sandbox_read_file",
          createdAt: tsTool,
        })
        messages.push({
          role: "assistant",
          content: `Done turn ${t + 1}`,
          model: "claude-sonnet-4-6",
          usage: { inputTokens: 1100, cachedTokens: 900, outputTokens: 200, latencyMs: 600 },
          createdAt: tsAsst2,
        })
      }
      assert.equal(messages.length, 520)

      const headMessages = messages.slice(0, 250)
      const tailMessages = messages.slice(250)

      const createRes = await bundle.app.inject({
        method: "POST",
        url: "/api/import/sessions",
        headers,
        payload: {
          items: [
            {
              externalKey: "antigravity:test-v243-huge",
              sourceApp: "Antigravity IDE",
              title: "Huge Rich Session",
              model: "claude-sonnet-4-6",
              runtime: "claude-code",
              harnessSessionId: "ag-huge-sid",
              plan: {
                title: "Main Plan",
                updatedAt: new Date(baseMs).toISOString(),
                steps: [
                  { id: "s1", title: "Step 1", status: "done" },
                  { id: "s2", title: "Step 2", status: "in_progress" },
                  { id: "s3", title: "Step 3", status: "pending" },
                ],
              },
              messages: headMessages,
            },
          ],
        },
      })
      assert.equal(createRes.statusCode, 200, createRes.body)
      const createdJson = createRes.json() as {
        importedSessions: number
        importedMessages: number
        sessionIds: string[]
      }
      assert.equal(createdJson.importedSessions, 1)
      assert.equal(createdJson.importedMessages, 250)
      const sessionId = createdJson.sessionIds[0]
      assert.ok(sessionId)

      const appendRes = await bundle.app.inject({
        method: "POST",
        url: `/api/import/sessions/${sessionId}/append`,
        headers,
        payload: {
          messages: tailMessages,
          subagents: [
            {
              subagentId: "sub_v243_1",
              agentName: "research",
              role: "Codebase Researcher",
              model: "gemini-4-neon",
              status: "completed",
              step: 2,
              maxSteps: 10,
              task: "Inspect codebase",
              summary: "Inspected everything",
              startedAt: new Date(baseMs).toISOString(),
              finishedAt: new Date(baseMs + 5000).toISOString(),
              transcript: [
                { index: 0, timestamp: new Date(baseMs).toISOString(), role: "user", content: "Inspect" },
                { index: 1, timestamp: new Date(baseMs + 3000).toISOString(), role: "assistant", content: "All good" },
              ],
            },
            {
              subagentId: "sub_v243_2",
              agentName: "verifier",
              role: "Test Runner",
              model: "gpt-4.1",
              status: "completed",
              step: 1,
              maxSteps: 5,
              task: "Verify tests",
              summary: "Passed",
              startedAt: new Date(baseMs).toISOString(),
              finishedAt: new Date(baseMs + 4000).toISOString(),
              transcript: [
                { index: 0, timestamp: new Date(baseMs).toISOString(), role: "user", content: "Verify" },
              ],
            },
          ],
          subagentMessages: [
            {
              id: "pm_1",
              fromId: "sub_v243_1",
              fromName: "research",
              fromRole: "Codebase Researcher",
              to: "coordinator",
              message: "Report ready",
              timestamp: new Date(baseMs + 4500).toISOString(),
            },
          ],
          importedTempFiles: [
            {
              path: "artifacts/report.md",
              encoding: "base64",
              data: Buffer.from("# Summary\nEverything works\n", "utf8").toString("base64"),
            },
          ],
        },
      })
      assert.equal(appendRes.statusCode, 200, appendRes.body)
      const appendJson = appendRes.json() as {
        appendedMessages: number
        appendedSubagents: number
        appendedFiles: number
      }
      assert.equal(appendJson.appendedMessages, 270)
      assert.equal(appendJson.appendedSubagents, 2)
      assert.equal(appendJson.appendedFiles, 1)

      // Verify full untruncated message count + plan + runtime
      const getSess = await bundle.app.inject({
        method: "GET",
        url: `/api/sessions/${sessionId}`,
        headers,
      })
      assert.equal(getSess.statusCode, 200)
      const sessPayload = getSess.json() as {
        session: { runtime: string; metadata: { plan?: { steps: unknown[] } } }
        messages: unknown[]
        subagents: { runs: unknown[]; peerMessages: unknown[] }
      }
      assert.equal(sessPayload.messages.length, 520, "Zero 400-message truncation!")
      assert.equal(sessPayload.session.runtime, "claude-code")
      assert.equal(sessPayload.session.metadata.plan?.steps.length, 3)
      assert.equal(sessPayload.subagents.runs.length, 2)
      assert.equal(sessPayload.subagents.peerMessages.length, 1)

      // Verify session usage stats (no double-counted tools, cached <= input, bounded duration)
      const usageRes = await bundle.app.inject({
        method: "GET",
        url: `/api/sessions/${sessionId}/usage`,
        headers,
      })
      assert.equal(usageRes.statusCode, 200)
      const usageJson = usageRes.json() as {
        usage: {
          tokens: { input: number; output: number; cached: number; total: number }
          toolCalls: { total: number; byTool: Array<{ name: string; count: number }> }
          durationMs: number
        }
      }
      assert.ok(usageJson.usage.tokens.cached <= usageJson.usage.tokens.input)
      assert.equal(usageJson.usage.tokens.input, 130 * (1000 + 1100))
      assert.equal(usageJson.usage.tokens.output, 130 * (150 + 200))
      assert.equal(usageJson.usage.toolCalls.total, expectedDistinctToolCalls)
      assert.ok(usageJson.usage.durationMs > 0)

      // Overwrite existing import cleanly replaces old partial data
      const overwriteRes = await bundle.app.inject({
        method: "POST",
        url: "/api/import/sessions",
        headers,
        payload: {
          overwriteExisting: true,
          items: [
            {
              externalKey: "antigravity:test-v243-huge",
              sourceApp: "Antigravity IDE",
              title: "Huge Rich Session Updated",
              model: "claude-sonnet-4-6",
              messages: [
                ...messages,
                { role: "user", content: "Extra follow-up", createdAt: new Date(baseMs + 5_000_000).toISOString() },
              ],
            },
          ],
        },
      })
      assert.equal(overwriteRes.statusCode, 200)
      assert.equal((overwriteRes.json() as { updatedSessions: number }).updatedSessions, 1)

      // Export bundle roundtrip
      const exportRes = await bundle.app.inject({
        method: "GET",
        url: `/api/sessions/${sessionId}/export`,
        headers,
      })
      assert.equal(exportRes.statusCode, 200)
      const exported = exportRes.json() as {
        format: string
        item: { title: string; messages: unknown[]; subagents: unknown[]; plan?: { steps: unknown[] } }
      }
      assert.equal(exported.format, "lessgravity-session-v1")
      assert.equal(exported.item.title, "Huge Rich Session Updated")
      assert.equal(exported.item.messages.length, 521)
      assert.equal(exported.item.subagents.length, 2)
      assert.equal(exported.item.plan?.steps.length, 3)

      // Batch move & batch delete across projects
      const projRes = await bundle.app.inject({
        method: "POST",
        url: "/api/projects",
        headers,
        payload: { name: "TestBatchProj", rootPath: makeTempDir("lg-v243-proj-") },
      })
      assert.equal(projRes.statusCode, 200, projRes.body)
      const projectId = (projRes.json() as { project: { id: string } }).project.id

      const sess2Res = await bundle.app.inject({
        method: "POST",
        url: "/api/sessions",
        headers,
        payload: { title: "Second Session" },
      })
      assert.equal(sess2Res.statusCode, 200)
      const sessionId2 = (sess2Res.json() as { session: { id: string } }).session.id

      const moveToProj = await bundle.app.inject({
        method: "POST",
        url: "/api/sessions/batch-move",
        headers,
        payload: { sessionIds: [sessionId, sessionId2], projectId },
      })
      assert.equal(moveToProj.statusCode, 200)
      assert.equal((moveToProj.json() as { movedCount: number }).movedCount, 2)

      const moveToNull = await bundle.app.inject({
        method: "POST",
        url: "/api/sessions/batch-move",
        headers,
        payload: { sessionIds: [sessionId, sessionId2], projectId: null },
      })
      assert.equal(moveToNull.statusCode, 200)
      assert.equal((moveToNull.json() as { movedCount: number }).movedCount, 2)

      const batchDel = await bundle.app.inject({
        method: "POST",
        url: "/api/sessions/batch-delete",
        headers,
        payload: { sessionIds: [sessionId, sessionId2] },
      })
      assert.equal(batchDel.statusCode, 200)
      assert.equal((batchDel.json() as { deletedCount: number }).deletedCount, 2)

      const listRes = await bundle.app.inject({ method: "GET", url: "/api/sessions", headers })
      const listedIds = ((listRes.json() as { sessions: Array<{ id: string }> }).sessions || []).map((s) => s.id)
      assert.ok(!listedIds.includes(sessionId))
      assert.ok(!listedIds.includes(sessionId2))

      // 3b. Verify PostgreSQL/PGlite NUL byte (0x00) + lone surrogate sanitization on import
      const nulRes = await bundle.app.inject({
        method: "POST",
        url: "/api/import/sessions",
        headers,
        payload: {
          items: [
            {
              externalKey: "antigravity:test-nul-bytes",
              sourceApp: "Antigravity IDE",
              title: "Binary\u0000Title",
              model: "gpt-4.1",
              messages: [
                { role: "user", content: "Check \u0000 nul byte \uD800 surrogate" },
                {
                  role: "assistant",
                  content: "Output ok",
                  thinking: "Think\u0000ing",
                  toolCalls: [{ id: "tc_nul", name: "run_command", arguments: "{\"cmd\":\"cat\u0000bin\"}" }],
                },
                { role: "tool", content: "ELF\u0000\u0000binary\u0000output", toolCallId: "tc_nul", toolName: "run_command" },
              ],
            },
          ],
        },
      })
      assert.equal(nulRes.statusCode, 200, nulRes.body)
      const nulSid = (nulRes.json() as { sessionIds: string[] }).sessionIds[0]
      assert.ok(nulSid)
      const nulDetail = await bundle.app.inject({ method: "GET", url: `/api/sessions/${nulSid}`, headers })
      assert.equal(nulDetail.statusCode, 200)
      const nulMsgs = (nulDetail.json() as { messages: Array<{ content: string }> }).messages
      assert.equal(nulMsgs.length, 3)
      assert.ok(!nulMsgs[2].content.includes("\u0000"))

      // 3c. Verify continueSession deletes trailing error bubbles & NEVER adds fake user message
      const contSess = await bundle.app.inject({
        method: "POST",
        url: "/api/sessions",
        headers,
        payload: { title: "Continue Clean Test", model: "gpt-4.1" },
      })
      const contSid = (contSess.json() as { session: { id: string } }).session.id
      await bundle.sessions.appendMessage({
        sessionId: contSid,
        userId: "admin",
        role: "user",
        content: "Реальная задача пользователя",
      })
      await bundle.sessions.appendMessage({
        sessionId: contSid,
        userId: "admin",
        role: "assistant",
        content: "Google Antigravity отклонил запрос от Claude Code (HTTP 429)",
        usage: { isError: true, error: true },
      })
      const contRes = await bundle.app.inject({
        method: "POST",
        url: `/api/sessions/${contSid}/continue`,
        headers,
        payload: { model: "gpt-4.1", runtime: "vanilla" },
      })
      assert.equal(contRes.statusCode, 200, contRes.body)
      assert.equal((contRes.json() as { removedErrorMessages: number }).removedErrorMessages, 1)
      await bundle.sessions.stopRun(contSid)
      const contMsgsRes = await bundle.app.inject({ method: "GET", url: `/api/sessions/${contSid}`, headers })
      const contMsgs = (contMsgsRes.json() as { messages: Array<{ role: string; content: string }> }).messages
      const userMsgs = contMsgs.filter((m) => m.role === "user")
      assert.equal(userMsgs.length, 1, "Must NEVER append a fake 'Продолжай выполнение задачи...' user message!")
      assert.equal(userMsgs[0].content, "Реальная задача пользователя")
    } finally {
      await bundle.close()
    }
  })
})
