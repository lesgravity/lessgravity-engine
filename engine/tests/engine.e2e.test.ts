import assert from "node:assert/strict"
import { createHash } from "node:crypto"
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, statSync, writeFileSync } from "node:fs"
import http from "node:http"
import { tmpdir } from "node:os"
import { dirname, join, resolve } from "node:path"
import { after, before, describe, it } from "node:test"
import WebSocket from "ws"
import { IgnoregMatcher } from "../src/agent/ignoreg.js"
import { createEngineServer, type EngineServerBundle } from "../src/index.js"
import { detectCountryFromName, parseProxyUri, parseSubscriptionPayload } from "../src/network/singbox.js"

const ADMIN_KEY = "lg_admin_test_master_secret_999"

describe("Lessgravity Engine — Full E2E Integration Suite", () => {
  let tempDir: string
  let engine: EngineServerBundle
  let engineUrl: string
  let mockUpstream: http.Server
  let mockUpstreamUrl: string
  let failFirstAccountWith429 = true
  let toolCallMode: "none" | "sandbox" | "pc_bridge" = "none"

  before(async () => {
    tempDir = mkdtempSync(join(tmpdir(), "lessgravity-e2e-"))

    // Spin up a realistic mock upstream AI server supporting non-stream, SSE streaming, 429 simulation, and tool calls
    mockUpstream = http.createServer(async (req, res) => {
      const chunks: Buffer[] = []
      for await (const c of req) chunks.push(c as Buffer)
      const rawBody = Buffer.concat(chunks).toString("utf8")
      const body = rawBody ? (JSON.parse(rawBody) as Record<string, unknown>) : {}
      const authHeader = req.headers.authorization || ""

      if (req.url === "/v1/models") {
        const isDeepSeek = authHeader.includes("ds-live-key")
        res.writeHead(200, {
        "Content-Type": "application/json",
        "x-ratelimit-limit-requests": "60",
        "x-ratelimit-remaining-requests": "58",
        "x-ratelimit-limit-tokens": "100000",
        "x-ratelimit-remaining-tokens": "99500",
      })
        res.end(
          JSON.stringify({
            data: isDeepSeek
              ? [{ id: "deepseek-chat" }, { id: "deepseek-reasoner" }]
              : [{ id: "mock-flagship-1" }, { id: "mock-fast-1" }],
          })
        )
        return
      }

      if (req.url === "/user/balance" || req.url === "/v1/user/balance") {
        res.writeHead(200, {
        "Content-Type": "application/json",
        "x-ratelimit-limit-requests": "60",
        "x-ratelimit-remaining-requests": "58",
        "x-ratelimit-limit-tokens": "100000",
        "x-ratelimit-remaining-tokens": "99500",
      })
        res.end(
          JSON.stringify({
            is_available: true,
            balance_infos: [
              {
                currency: "USD",
                total_balance: "12.50",
                granted_balance: "2.50",
                topped_up_balance: "10.00",
              },
            ],
          })
        )
        return
      }

      // Mock Antigravity / Gemini 4 & Vertex Claude streaming endpoint with STRICT protocol validation!
      if (req.url?.includes("v1internal:streamGenerateContent")) {
        const reqModel = String(body.model || "")
        const innerReq = (body.request as Record<string, unknown>) || {}
        const contents = (innerReq.contents as Array<{ role: string; parts: Array<Record<string, unknown>> }>) || []
        const genCfg = (innerReq.generationConfig as Record<string, unknown>) || {}
        const hasToolResp = contents.some((c) => c.parts?.some((p) => Boolean(p.functionResponse)))

        if (/claude/i.test(reqModel)) {
          // Strictly validate Vertex Claude rules:
          // 1) No temperature/topP when thinkingConfig is active
          if (genCfg.thinkingConfig && (genCfg.temperature !== undefined || genCfg.topP !== undefined)) {
            res.writeHead(400, { "Content-Type": "application/json" })
            res.end(JSON.stringify({ error: { code: 400, message: "temperature may only be set to 1 when thinking is enabled" } }))
            return
          }
          if (hasToolResp) {
            const fcPart = contents
              .filter((c) => c.role === "model")
              .flatMap((c) => c.parts || [])
              .find((p) => Boolean(p.functionCall))
            const frPart = contents
              .filter((c) => c.role === "user")
              .flatMap((c) => c.parts || [])
              .find((p) => Boolean(p.functionResponse))
            const fcObj = (fcPart?.functionCall as Record<string, unknown>) || {}
            const frObj = (frPart?.functionResponse as Record<string, unknown>) || {}
            const thoughtPart = contents
              .filter((c) => c.role === "model")
              .flatMap((c) => c.parts || [])
              .find((p) => p.thought === true)
            if (!fcObj.id) {
              res.writeHead(400, { "Content-Type": "application/json" })
              res.end(JSON.stringify({ error: { code: 400, message: "messages.1.content.0.tool_use.id: Field required" } }))
              return
            }
            if (!frObj.id || frObj.id !== fcObj.id) {
              res.writeHead(400, { "Content-Type": "application/json" })
              res.end(JSON.stringify({ error: { code: 400, message: "tool_result.tool_use_id must match tool_use.id" } }))
              return
            }
            if (!thoughtPart || thoughtPart.thoughtSignature !== "sig_vrtx_claude_xyz") {
              res.writeHead(400, { "Content-Type": "application/json" })
              res.end(JSON.stringify({ error: { code: 400, message: "Expected signed thinking block before tool_use" } }))
              return
            }
            res.writeHead(200, { "Content-Type": "text/event-stream" })
            res.write(
              `data: ${JSON.stringify({
                response: {
                  candidates: [{ content: { role: "model", parts: [{ text: "Vertex Claude tool_use.id + thinking signature verified!" }] } }],
                  usageMetadata: { promptTokenCount: 1200, candidatesTokenCount: 150 },
                },
              })}\n\n`
            )
            res.end()
            return
          }

          res.writeHead(200, { "Content-Type": "text/event-stream" })
          res.write(
            `data: ${JSON.stringify({
              response: {
                candidates: [
                  {
                    content: {
                      role: "model",
                      parts: [
                        { thought: true, text: "Checking files with Claude...", thoughtSignature: "sig_vrtx_claude_xyz" },
                        { functionCall: { id: "toolu_vrtx_test_01", name: "sandbox_list_files", args: {} } },
                      ],
                    },
                  },
                ],
                usageMetadata: { promptTokenCount: 900, candidatesTokenCount: 120 },
              },
            })}\n\n`
          )
          res.end()
          return
        }

        if (hasToolResp) {
          const modelCallPart = contents
            .filter((c) => c.role === "model")
            .flatMap((c) => c.parts || [])
            .find((p) => Boolean(p.functionCall))
          if (!modelCallPart || modelCallPart.thoughtSignature !== "sig_test_gemini4_abc") {
            res.writeHead(400, { "Content-Type": "application/json" })
            res.end(
              JSON.stringify({
                error: {
                  code: 400,
                  message: "Function call is missing a thought_signature in functionCall parts.",
                },
              })
            )
            return
          }
          res.writeHead(200, { "Content-Type": "text/event-stream" })
          const chunk = {
            response: {
              candidates: [
                {
                  content: {
                    role: "model",
                    parts: [{ text: "Gemini 4 multi-step tool call succeeded with valid thoughtSignature!" }],
                  },
                },
              ],
              usageMetadata: { promptTokenCount: 1500, candidatesTokenCount: 400 },
            },
          }
          res.write(`data: ${JSON.stringify(chunk)}\n\n`)
          res.end()
          return
        }

        res.writeHead(200, { "Content-Type": "text/event-stream" })
        const chunk = {
          response: {
            candidates: [
              {
                content: {
                  role: "model",
                  parts: [
                    { thought: true, text: "Inspecting sandbox files first..." },
                    {
                      functionCall: { id: "call_gemini_01", name: "sandbox_list_files", args: {} },
                      thoughtSignature: "sig_test_gemini4_abc",
                    },
                  ],
                },
              },
            ],
            usageMetadata: { promptTokenCount: 1000, candidatesTokenCount: 200 },
          },
        }
        res.write(`data: ${JSON.stringify(chunk)}\n\n`)
        res.end()
        return
      }

      // Mock Direct Anthropic /v1/messages with STRICT alternation, tool_use.id & thinking checks!
      if (req.url === "/v1/messages") {
        const msgs = (body.messages as Array<{ role: string; content: Array<Record<string, unknown>> }>) || []
        for (let i = 1; i < msgs.length; i++) {
          if (msgs[i].role === msgs[i - 1].role) {
            res.writeHead(400, { "Content-Type": "application/json" })
            res.end(JSON.stringify({ error: { type: "invalid_request_error", message: "messages: roles must alternate" } }))
            return
          }
        }
        if (body.thinking && (body.temperature !== undefined || body.top_p !== undefined)) {
          res.writeHead(400, { "Content-Type": "application/json" })
          res.end(JSON.stringify({ error: { type: "invalid_request_error", message: "temperature forbidden with thinking" } }))
          return
        }
        res.writeHead(200, {
        "Content-Type": "application/json",
        "x-ratelimit-limit-requests": "60",
        "x-ratelimit-remaining-requests": "58",
        "x-ratelimit-limit-tokens": "100000",
        "x-ratelimit-remaining-tokens": "99500",
      })
        res.end(
          JSON.stringify({
            id: "msg_mock_anth",
            type: "message",
            role: "assistant",
            model: body.model,
            content: [{ type: "text", text: "Direct Anthropic parallel tool_result & thinking OK!" }],
            stop_reason: "end_turn",
            usage: { input_tokens: 100, output_tokens: 20 },
          })
        )
        return
      }

      // Strict check: GLM / DeepSeek must NEVER receive unknown `reasoning_effort` parameter
      if (String(body.model || "").startsWith("glm-") && body.reasoning_effort !== undefined) {
        res.writeHead(400, { "Content-Type": "application/json" })
        res.end(JSON.stringify({ error: { message: "Unknown parameter: reasoning_effort" } }))
        return
      }

      // Simulate 429 Too Many Requests on account 1 to verify automatic self-healing rotation to account 2!
      if (failFirstAccountWith429 && authHeader.includes("key-acc-1")) {
        res.writeHead(429, { "Content-Type": "application/json" })
        res.end(JSON.stringify({ error: { message: "Rate limit exceeded on acc-1" } }))
        return
      }

      const messages = (body.messages as Array<Record<string, unknown>>) || []
      const hasToolResult = messages.some((m) => m.role === "tool")

      if (body.stream) {
        res.writeHead(200, { "Content-Type": "text/event-stream" })
        if (!hasToolResult && toolCallMode === "sandbox") {
          const tc = {
            index: 0,
            id: "call_sb_1",
            type: "function",
            function: {
              name: "sandbox_write_file",
              arguments: JSON.stringify({ path: "hello.txt", content: "Saved in server sandbox!" }),
            },
          }
          res.write(
            `data: ${JSON.stringify({
              id: "cmpl_1",
              choices: [{ index: 0, delta: { tool_calls: [tc] }, finish_reason: "tool_calls" }],
            })}\n\n`
          )
        } else if (!hasToolResult && toolCallMode === "pc_bridge") {
          const tc = {
            index: 0,
            id: "call_pc_1",
            type: "function",
            function: {
              name: "pc_read_file",
              arguments: JSON.stringify({
                path: "/Users/demo/secret.txt",
                reason: "Verify local config outside sandbox",
              }),
            },
          }
          res.write(
            `data: ${JSON.stringify({
              id: "cmpl_2",
              choices: [{ index: 0, delta: { tool_calls: [tc] }, finish_reason: "tool_calls" }],
            })}\n\n`
          )
        } else {
          const lastTool = [...messages].reverse().find((m) => m.role === "tool")
          const replyText = lastTool
            ? `Completed with tool result: ${String(lastTool.content).slice(0, 120)}`
            : `Hello from Lessgravity upstream via ${authHeader.slice(-9)}`
          res.write(
            `data: ${JSON.stringify({
              id: "cmpl_3",
              choices: [{ index: 0, delta: { reasoning_content: "Checking context..." }, finish_reason: null }],
            })}\n\n`
          )
          res.write(
            `data: ${JSON.stringify({
              id: "cmpl_3",
              choices: [{ index: 0, delta: { content: replyText }, finish_reason: "stop" }],
            })}\n\n`
          )
        }
        res.write(
          `data: ${JSON.stringify({
            id: "cmpl_u",
            choices: [],
            usage: { prompt_tokens: 42, completion_tokens: 18 },
          })}\n\n`
        )
        res.write("data: [DONE]\n\n")
        res.end()
        return
      }

      res.writeHead(200, {
        "Content-Type": "application/json",
        "x-ratelimit-limit-requests": "60",
        "x-ratelimit-remaining-requests": "58",
        "x-ratelimit-limit-tokens": "100000",
        "x-ratelimit-remaining-tokens": "99500",
      })
      res.end(
        JSON.stringify({
          id: "cmpl_sync",
          object: "chat.completion",
          choices: [
            {
              index: 0,
              message: {
                role: "assistant",
                content: `Sync reply via ${authHeader.slice(-9)}`,
              },
              finish_reason: "stop",
            },
          ],
          usage: { prompt_tokens: 25, completion_tokens: 10 },
        })
      )
    })

    await new Promise<void>((resolve) => mockUpstream.listen(0, "127.0.0.1", resolve))
    const upstreamAddr = mockUpstream.address() as { port: number }
    mockUpstreamUrl = `http://127.0.0.1:${upstreamAddr.port}/v1`

    engine = await createEngineServer({
      host: "127.0.0.1",
      port: 0,
      dataDir: tempDir,
      sandboxRoot: join(tempDir, "workspaces"),
      adminApiKey: ADMIN_KEY,
      adminKeySource: "env",
      encryptionSecret: "test-vault-secret-1234567890",
      logLevel: "silent",
    })

    await engine.app.listen({ host: "127.0.0.1", port: 0 })
    const addr = engine.app.server.address() as { port: number }
    engineUrl = `http://127.0.0.1:${addr.port}`
  })

  after(async () => {
    await engine.close()
    mockUpstream.closeAllConnections?.()
    await new Promise<void>((resolve) => mockUpstream.close(() => resolve()))
    rmSync(tempDir, { recursive: true, force: true })
  })

  it("1. Enforces .env Master Admin Key vs Unauthorized & Scoped User Keys (RBAC)", async () => {
    const unauth = await fetch(`${engineUrl}/api/auth/me`)
    assert.equal(unauth.status, 401)

    const adminMe = await fetch(`${engineUrl}/api/auth/me`, {
      headers: { Authorization: `Bearer ${ADMIN_KEY}` },
    })
    assert.equal(adminMe.status, 200)
    const adminBody = (await adminMe.json()) as { user: { role: string; isMasterAdmin: boolean } }
    assert.equal(adminBody.user.role, "admin")
    assert.equal(adminBody.user.isMasterAdmin, true)

    // Create a restricted user with a scoped User API Key
    const createUserRes = await fetch(`${engineUrl}/api/users`, {
      method: "POST",
      headers: { Authorization: `Bearer ${ADMIN_KEY}`, "Content-Type": "application/json" },
      body: JSON.stringify({
        username: "alice",
        displayName: "Alice Dev",
        quotas: {
          maxRequestsPerMinute: 10,
          canUseSharedAccounts: true,
          canAddOwnAccounts: true,
          canUseSandbox: true,
          canUsePcBridge: true,
          allowedModels: ["mock-flagship-1", "auto"],
        },
      }),
    })
    assert.equal(createUserRes.status, 200)
    const created = (await createUserRes.json()) as { initialApiKey: { key: string } }
    const userKey = created.initialApiKey.key
    assert.ok(userKey.startsWith("lg_usr_"))

    // Restricted user cannot access admin endpoints
    const forbiddenUsers = await fetch(`${engineUrl}/api/users`, {
      headers: { Authorization: `Bearer ${userKey}` },
    })
    assert.equal(forbiddenUsers.status, 403)

    const forbiddenSettingsPatch = await fetch(`${engineUrl}/api/settings`, {
      method: "PATCH",
      headers: { Authorization: `Bearer ${userKey}`, "Content-Type": "application/json" },
      body: JSON.stringify({ serverName: "Hacked" }),
    })
    assert.equal(forbiddenSettingsPatch.status, 403)

    // Admin CAN update settings live without SSH
    const adminSettingsPatch = await fetch(`${engineUrl}/api/settings`, {
      method: "PATCH",
      headers: { Authorization: `Bearer ${ADMIN_KEY}`, "Content-Type": "application/json" },
      body: JSON.stringify({ serverName: "Lessgravity Prod Node" }),
    })
    assert.equal(adminSettingsPatch.status, 200)
    const patched = (await adminSettingsPatch.json()) as { settings: { serverName: string } }
    assert.equal(patched.settings.serverName, "Lessgravity Prod Node")
  })

  it("2. Parses HTTP/SOCKS5/VLESS Reality/Shadowsocks/Trojan/Hysteria2 proxy URIs & subscriptions", () => {
    const vless = parseProxyUri(
      "vless://11111111-2222-3333-4444-555555555555@eu.example.com:443?security=reality&pbk=PUBKEY123&sid=ab12&sni=www.google.com&fp=chrome&flow=xtls-rprx-vision#EU-Reality"
    )
    assert.equal(vless.protocol, "vless")
    assert.equal(vless.name, "EU-Reality")
    assert.equal((vless.singboxOutbound as Record<string, unknown>).flow, "xtls-rprx-vision")

    const ss = parseProxyUri("ss://YWVzLTI1Ni1nY206cGFzczEyMw@10.0.0.1:8388#SS-Node")
    assert.equal(ss.protocol, "shadowsocks")
    assert.equal(ss.host, "10.0.0.1")

    const trojan = parseProxyUri("trojan://secretpass@tr.example.com:443?sni=tr.example.com#TR-1")
    assert.equal(trojan.protocol, "trojan")

    const hy2 = parseProxyUri("hy2://pw123@hy.example.com:8443?sni=hy.example.com#HY-1")
    assert.equal(hy2.protocol, "hysteria2")

    const base64Sub = Buffer.from(
      "socks5://user:pass@127.0.0.1:1080#LocalSocks\nhttp://127.0.0.1:8080#LocalHttp"
    ).toString("base64")
    const parsedSub = parseSubscriptionPayload(base64Sub)
    assert.equal(parsedSub.length, 2)
    assert.equal(parsedSub[0].protocol, "socks5")
    assert.equal(parsedSub[1].protocol, "http")
    assert.equal(detectCountryFromName("🇩🇪 Германия 1"), "DE")
    assert.equal(detectCountryFromName("🇵🇱 Польша 2 | Gemini"), "PL")
    assert.equal(detectCountryFromName("🇺🇸 США 1"), "US")
  })

  it("2b. Exposes ZERO fake/stub models before accounts connect & generates real OAuth browser URLs", async () => {
    const emptyModelsRes = await fetch(`${engineUrl}/v1/models`, {
      headers: { Authorization: `Bearer ${ADMIN_KEY}` },
    })
    assert.equal(emptyModelsRes.status, 200)
    const emptyModels = (await emptyModelsRes.json()) as { data: unknown[] }
    assert.equal(emptyModels.data.length, 0)

    const emptyRoutesRes = await fetch(`${engineUrl}/api/model-routes`, {
      headers: { Authorization: `Bearer ${ADMIN_KEY}` },
    })
    assert.equal(emptyRoutesRes.status, 200)
    const emptyRoutes = (await emptyRoutesRes.json()) as { routes: unknown[] }
    assert.equal(emptyRoutes.routes.length, 0)

    const oauthChecks = [
      { provider: "antigravity", expectedPort: 51121, expectedHost: "accounts.google.com" },
      { provider: "claude", expectedPort: 54545, expectedHost: "claude.ai" },
      { provider: "codex", expectedPort: 1455, expectedHost: "auth.openai.com" },
      { provider: "gemini", expectedPort: 51121, expectedHost: "accounts.google.com" },
    ]
    for (const check of oauthChecks) {
      const res = await fetch(`${engineUrl}/api/accounts/oauth/start`, {
        method: "POST",
        headers: { Authorization: `Bearer ${ADMIN_KEY}`, "Content-Type": "application/json" },
        body: JSON.stringify({ provider: check.provider }),
      })
      assert.equal(res.status, 200)
      const json = (await res.json()) as { authUrl: string; callbackPort: number; callbackPath: string }
      assert.equal(json.callbackPort, check.expectedPort)
      assert.ok(json.authUrl.includes(check.expectedHost), `${check.provider} url: ${json.authUrl}`)
    }
  })

  it("3. Builds unified mixed model list & auto-rotates seamlessly when Account #1 hits 429", async () => {
    // Add 2 accounts backing the same model — Account #1 has higher priority, hits 429, engine self-heals to Account #2!
    const acc1Res = await fetch(`${engineUrl}/api/accounts`, {
      method: "POST",
      headers: { Authorization: `Bearer ${ADMIN_KEY}`, "Content-Type": "application/json" },
      body: JSON.stringify({
        provider: "custom_openai",
        label: "Primary Subscription #1",
        tier: "ultra",
        priority: 90,
        proxyMode: "direct",
        models: ["mock-flagship-1", "mock-fast-1", "mock-reasoner-low", "mock-reasoner-medium", "mock-reasoner-high"],
        credentials: { apiKey: "key-acc-1", baseUrl: mockUpstreamUrl },
      }),
    })
    assert.equal(acc1Res.status, 200)

    const acc2Res = await fetch(`${engineUrl}/api/accounts`, {
      method: "POST",
      headers: { Authorization: `Bearer ${ADMIN_KEY}`, "Content-Type": "application/json" },
      body: JSON.stringify({
        provider: "glm",
        label: "Backup Subscription #2",
        tier: "pro",
        priority: 50,
        proxyMode: "direct",
        models: ["mock-flagship-1"],
        credentials: { apiKey: "key-acc-2", baseUrl: mockUpstreamUrl },
      }),
    })
    assert.equal(acc2Res.status, 200)

    // Verify /v1/models returns mixed model catalog with both providers merged AND effort variants collapsed into 1 model!
    const modelsRes = await fetch(`${engineUrl}/v1/models`, {
      headers: { Authorization: `Bearer ${ADMIN_KEY}` },
    })
    const modelsJson = (await modelsRes.json()) as {
      data: Array<{
        id: string
        providers: string[]
        accountsReady: number
        availableEfforts?: string[]
        effortVariants?: Record<string, string>
      }>
    }
    const flagship = modelsJson.data.find((m) => m.id === "mock-flagship-1")
    assert.ok(flagship)
    assert.equal(flagship.accountsReady, 2)
    assert.ok(flagship.providers.includes("custom_openai"))
    assert.ok(flagship.providers.includes("glm"))

    // Verify effort variants (low/medium/high) collapsed into ONE base model "mock-reasoner"
    const reasoner = modelsJson.data.find((m) => m.id === "mock-reasoner")
    assert.ok(reasoner, "mock-reasoner base model should exist")
    assert.deepEqual(reasoner.availableEfforts, ["low", "medium", "high"])
    assert.equal(reasoner.effortVariants?.high, "mock-reasoner-high")
    assert.equal(modelsJson.data.some((m) => m.id === "mock-reasoner-high"), false)

    // OpenAI endpoint: Account #1 returns 429 -> Engine automatically fails over to Account #2!
    const chatRes = await fetch(`${engineUrl}/v1/chat/completions`, {
      method: "POST",
      headers: { Authorization: `Bearer ${ADMIN_KEY}`, "Content-Type": "application/json" },
      body: JSON.stringify({
        model: "mock-flagship-1",
        messages: [{ role: "user", content: "Ping!" }],
      }),
    })
    assert.equal(chatRes.status, 200)
    const chatJson = (await chatRes.json()) as {
      choices: Array<{ message: { content: string } }>
      lessgravity: { account: string; retries: number }
    }
    assert.ok(chatJson.choices[0].message.content.includes("key-acc-2"))
    assert.equal(chatJson.lessgravity.account, "Backup Subscription #2")
    assert.equal(chatJson.lessgravity.retries, 1)

    // Anthropic Messages endpoint (/v1/messages) compatibility check
    const anthRes = await fetch(`${engineUrl}/v1/messages`, {
      method: "POST",
      headers: { "x-api-key": ADMIN_KEY, "Content-Type": "application/json" },
      body: JSON.stringify({
        model: "mock-flagship-1",
        max_tokens: 128,
        messages: [{ role: "user", content: "Hello Claude protocol" }],
      }),
    })
    assert.equal(anthRes.status, 200)
    const anthJson = (await anthRes.json()) as { type: string; content: Array<{ text: string }> }
    assert.equal(anthJson.type, "message")
    assert.ok(anthJson.content[0].text.includes("key-acc-2"))
  })

  it("4. Runs persistent server-side sandbox agent session (works with PC offline)", async () => {
    failFirstAccountWith429 = false
    toolCallMode = "sandbox"

    const sessRes = await fetch(`${engineUrl}/api/sessions`, {
      method: "POST",
      headers: { Authorization: `Bearer ${ADMIN_KEY}`, "Content-Type": "application/json" },
      body: JSON.stringify({ title: "Sandbox Autonomy Test", model: "mock-flagship-1", runtime: "native" }),
    })
    const { session } = (await sessRes.json()) as { session: { id: string } }

    const sendRes = await fetch(`${engineUrl}/api/sessions/${session.id}/messages`, {
      method: "POST",
      headers: { Authorization: `Bearer ${ADMIN_KEY}`, "Content-Type": "application/json" },
      body: JSON.stringify({ content: "Create hello.txt in sandbox" }),
    })
    assert.equal(sendRes.status, 200)

    // Wait for background autonomous server run to settle
    let detail: { session: { status: string }; messages: Array<{ role: string; content: string }> } | null = null
    for (let i = 0; i < 30; i++) {
      await new Promise((r) => setTimeout(r, 100))
      const r = await fetch(`${engineUrl}/api/sessions/${session.id}`, {
        headers: { Authorization: `Bearer ${ADMIN_KEY}` },
      })
      detail = (await r.json()) as typeof detail
      if (detail?.session.status === "idle" && detail.messages.length >= 4) break
    }

    assert.ok(detail)
    assert.equal(detail.session.status, "idle")

    // Verify file persisted in server sandbox
    const fileRes = await fetch(
      `${engineUrl}/api/sessions/${session.id}/files?path=hello.txt`,
      { headers: { Authorization: `Bearer ${ADMIN_KEY}` } }
    )
    assert.equal(fileRes.status, 200)
    const fileJson = (await fileRes.json()) as { content: string }
    assert.equal(fileJson.content, "Saved in server sandbox!")
  })

  it("5. Enforces strict manual per-call approval for Local PC Bridge tools", async () => {
    toolCallMode = "pc_bridge"
    let pcExecutedCount = 0

    // Connect a mock desktop Local PC Bridge client over reverse WebSocket
    const wsUrl = `${engineUrl.replace(/^http/, "ws")}/ws/pc-bridge?token=${encodeURIComponent(ADMIN_KEY)}`
    const pcWs = new WebSocket(wsUrl)
    await new Promise<void>((resolve, reject) => {
      pcWs.on("open", () => {
        pcWs.send(
          JSON.stringify({
            type: "register",
            clientId: "test_pc_client",
            hostname: "dev-workstation",
            platform: "darwin",
            arch: "arm64",
            capabilities: ["pc_read_file"],
          })
        )
        resolve()
      })
      pcWs.on("error", reject)
    })

    pcWs.on("message", (raw) => {
      const msg = JSON.parse(raw.toString("utf8")) as {
        type: string
        requestId?: string
        approvalId?: string
      }
      if (msg.type === "execute_tool" && msg.requestId) {
        assert.ok(msg.approvalId, "PC Bridge must receive verified approvalId")
        pcExecutedCount++
        pcWs.send(
          JSON.stringify({
            type: "tool_result",
            requestId: msg.requestId,
            ok: true,
            data: { content: "LOCAL_PC_SECRET_VALUE=42" },
          })
        )
      }
    })

    await new Promise((r) => setTimeout(r, 100))

    // Verify server reports PC is ONLINE
    const statusRes = await fetch(`${engineUrl}/api/pc-bridge/status`, {
      headers: { Authorization: `Bearer ${ADMIN_KEY}` },
    })
    const statusJson = (await statusRes.json()) as { online: boolean }
    assert.equal(statusJson.online, true)

    // Start session where agent calls pc_read_file
    const sessRes = await fetch(`${engineUrl}/api/sessions`, {
      method: "POST",
      headers: { Authorization: `Bearer ${ADMIN_KEY}`, "Content-Type": "application/json" },
      body: JSON.stringify({ title: "PC Approval Test", model: "mock-flagship-1", runtime: "native" }),
    })
    const { session } = (await sessRes.json()) as { session: { id: string } }

    await fetch(`${engineUrl}/api/sessions/${session.id}/messages`, {
      method: "POST",
      headers: { Authorization: `Bearer ${ADMIN_KEY}`, "Content-Type": "application/json" },
      body: JSON.stringify({ content: "Check my local PC file" }),
    })

    // Poll until approval request appears
    let pendingId = ""
    for (let i = 0; i < 30; i++) {
      await new Promise((r) => setTimeout(r, 100))
      const apRes = await fetch(`${engineUrl}/api/pc-approvals?status=pending`, {
        headers: { Authorization: `Bearer ${ADMIN_KEY}` },
      })
      const apJson = (await apRes.json()) as { approvals: Array<{ id: string; toolName: string }> }
      if (apJson.approvals.length > 0) {
        pendingId = apJson.approvals[0].id
        break
      }
    }

    assert.ok(pendingId, "Expected pending manual approval request")
    // CRITICAL SECURITY ASSERTION: PC MUST NOT HAVE EXECUTED ANYTHING BEFORE MANUAL APPROVAL!
    assert.equal(pcExecutedCount, 0)

    // User manually clicks "Approve Once"
    const approveRes = await fetch(`${engineUrl}/api/pc-approvals/${pendingId}/decision`, {
      method: "POST",
      headers: { Authorization: `Bearer ${ADMIN_KEY}`, "Content-Type": "application/json" },
      body: JSON.stringify({ approved: true }),
    })
    assert.equal(approveRes.status, 200)

    // Wait for agent to finish with the approved local PC result
    let finalMessages: Array<{ role: string; content: string }> = []
    for (let i = 0; i < 30; i++) {
      await new Promise((r) => setTimeout(r, 100))
      const r = await fetch(`${engineUrl}/api/sessions/${session.id}`, {
        headers: { Authorization: `Bearer ${ADMIN_KEY}` },
      })
      const d = (await r.json()) as { session: { status: string }; messages: typeof finalMessages }
      if (d.session.status === "idle" && d.messages.length >= 4) {
        finalMessages = d.messages
        break
      }
    }

    assert.equal(pcExecutedCount, 1)
    const lastAssistant = [...finalMessages].reverse().find((m) => m.role === "assistant")
    assert.ok(lastAssistant?.content.includes("LOCAL_PC_SECRET_VALUE=42"))

    pcWs.close()
    await fetch(`${engineUrl}/api/pc-bridge/binding`, {
      method: "DELETE",
      headers: { Authorization: `Bearer ${ADMIN_KEY}` },
    })
  })

  it("6. Preserves Gemini 4 thought_signature in tool calls, computes accurate thousandth USD costs, collapses effort stats & tracks active quota refreshes", async () => {
    // Create a mock Antigravity account with Gemini 4 effort variants
    const agAccRes = await fetch(`${engineUrl}/api/accounts`, {
      method: "POST",
      headers: { Authorization: `Bearer ${ADMIN_KEY}`, "Content-Type": "application/json" },
      body: JSON.stringify({
        provider: "antigravity",
        label: "Mock Antigravity Gemini 4",
        tier: "pro",
        priority: 95,
        proxyMode: "direct",
        models: ["gemini-4-carbon-low", "gemini-4-carbon-high"],
        credentials: { accessToken: "ag-test-token", projectId: "test-proj", baseUrl: mockUpstreamUrl },
      }),
    })
    assert.equal(agAccRes.status, 200)
    const { account: agAcc } = (await agAccRes.json()) as { account: { id: string } }

    // Create a second idle account that must NOT be queued for active-only quota refresh
    const idleAccRes = await fetch(`${engineUrl}/api/accounts`, {
      method: "POST",
      headers: { Authorization: `Bearer ${ADMIN_KEY}`, "Content-Type": "application/json" },
      body: JSON.stringify({
        provider: "deepseek",
        label: "Idle Account",
        tier: "payg",
        proxyMode: "direct",
        models: ["deepseek-chat"],
        credentials: { apiKey: "idle-key", baseUrl: mockUpstreamUrl },
      }),
    })
    assert.equal(idleAccRes.status, 200)
    const { account: idleAcc } = (await idleAccRes.json()) as { account: { id: string } }

    // Run a multi-step Gemini 4 agent session (Step 1 calls sandbox_list_files with thoughtSignature; Step 2 MUST replay it!)
    const sessRes = await fetch(`${engineUrl}/api/sessions`, {
      method: "POST",
      headers: { Authorization: `Bearer ${ADMIN_KEY}`, "Content-Type": "application/json" },
      body: JSON.stringify({
        title: "Gemini 4 Thought Signature Test",
        model: "gemini-4-carbon",
        reasoningEffort: "high",
        runtime: "native",
      }),
    })
    assert.equal(sessRes.status, 200)
    const { session } = (await sessRes.json()) as { session: { id: string } }

    const msgRes = await fetch(`${engineUrl}/api/sessions/${session.id}/messages`, {
      method: "POST",
      headers: { Authorization: `Bearer ${ADMIN_KEY}`, "Content-Type": "application/json" },
      body: JSON.stringify({ content: "Check sandbox files with Gemini 4" }),
    })
    assert.equal(msgRes.status, 200)

    let detail: { session: { status: string }; messages: Array<{ role: string; content: string }> } | null = null
    for (let i = 0; i < 40; i++) {
      await new Promise((r) => setTimeout(r, 100))
      const r = await fetch(`${engineUrl}/api/sessions/${session.id}`, {
        headers: { Authorization: `Bearer ${ADMIN_KEY}` },
      })
      detail = (await r.json()) as typeof detail
      if (detail?.session.status === "idle" && detail.messages.length >= 4) break
    }
    assert.ok(detail)
    assert.equal(detail.session.status, "idle")
    const lastAssistant = [...detail.messages].reverse().find((m) => m.role === "assistant")
    assert.ok(
      lastAssistant?.content.includes("valid thoughtSignature"),
      `Expected Gemini 4 tool loop success, got: ${lastAssistant?.content}`
    )

    // Also run a request on gemini-4-carbon-low so both -high and -low exist in request_logs
    await fetch(`${engineUrl}/api/sessions/${session.id}/messages`, {
      method: "POST",
      headers: { Authorization: `Bearer ${ADMIN_KEY}`, "Content-Type": "application/json" },
      body: JSON.stringify({ content: "Second run on low effort", reasoningEffort: "low" }),
    })
    for (let i = 0; i < 40; i++) {
      await new Promise((r) => setTimeout(r, 100))
      const r = await fetch(`${engineUrl}/api/sessions/${session.id}`, {
        headers: { Authorization: `Bearer ${ADMIN_KEY}` },
      })
      const d = (await r.json()) as { session: { status: string }; messages: unknown[] }
      if (d.session.status === "idle" && d.messages.length >= 6) break
    }

    // Verify /api/stats/tokens collapses gemini-4-carbon-high + gemini-4-carbon-low into ONE "gemini-4-carbon" row with > 0 USD cost!
    const statsRes = await fetch(`${engineUrl}/api/stats/tokens`, {
      headers: { Authorization: `Bearer ${ADMIN_KEY}` },
    })
    assert.equal(statsRes.status, 200)
    const statsJson = (await statsRes.json()) as {
      byModel: Array<{
        model: string
        displayName: string
        requests: number
        cost_usd: number
        cost_usd_exact: number
        efforts: string[]
      }>
      byProvider: Array<{ provider: string; cost_usd: number }>
    }
    const carbonRows = statsJson.byModel.filter((m) => m.model.startsWith("gemini-4-carbon"))
    assert.equal(carbonRows.length, 1, `Expected 1 collapsed gemini-4-carbon row, got: ${JSON.stringify(carbonRows)}`)
    assert.equal(carbonRows[0].model, "gemini-4-carbon")
    assert.ok(carbonRows[0].requests >= 3, `Expected >= 3 requests merged, got ${carbonRows[0].requests}`)
    assert.ok(carbonRows[0].efforts.includes("high"), "Expected 'high' effort merged")
    assert.ok(carbonRows[0].efforts.includes("low"), "Expected 'low' effort merged")
    // All models (including OAuth subscriptions) compute API-equivalent USD cost so users can track spend everywhere
    assert.ok(carbonRows[0].cost_usd > 0, `Expected non-zero API-equivalent cost for OAuth subscription, got ${carbonRows[0].cost_usd}`)

    // Verify ONLY used accounts are queued for the 1-minute active quota refresher (idle account MUST NOT be included!)
    const pendingRefresh = engine.accounts.getPendingQuotaRefreshIds()
    assert.ok(pendingRefresh.includes(agAcc.id), "Used Antigravity account must be queued for 1-min quota refresh")
    assert.equal(pendingRefresh.includes(idleAcc.id), false, "Idle account must NOT be queued for quota refresh")
  })

  it("7. Passes strict protocol validation for Vertex Claude (tool_use.id + thinking signature), Direct Anthropic (parallel tool_result merge + no temp with thinking), and GLM (no reasoning_effort)", async () => {
    // 7a. Antigravity Vertex Claude multi-step tool call (must send functionCall.id, functionResponse.id, and signed thought!)
    const agClaudeAcc = await fetch(`${engineUrl}/api/accounts`, {
      method: "POST",
      headers: { Authorization: `Bearer ${ADMIN_KEY}`, "Content-Type": "application/json" },
      body: JSON.stringify({
        provider: "antigravity",
        label: "Mock Vertex Claude",
        tier: "pro",
        priority: 99,
        proxyMode: "direct",
        models: ["claude-sonnet-5-5-high"],
        credentials: { accessToken: "ag-claude-token", projectId: "test-proj", baseUrl: mockUpstreamUrl },
      }),
    })
    assert.equal(agClaudeAcc.status, 200)

    const sessRes = await fetch(`${engineUrl}/api/sessions`, {
      method: "POST",
      headers: { Authorization: `Bearer ${ADMIN_KEY}`, "Content-Type": "application/json" },
      body: JSON.stringify({ title: "Vertex Claude Protocol Test", model: "claude-sonnet-5-5", runtime: "native" }),
    })
    const { session } = (await sessRes.json()) as { session: { id: string } }
    await fetch(`${engineUrl}/api/sessions/${session.id}/messages`, {
      method: "POST",
      headers: { Authorization: `Bearer ${ADMIN_KEY}`, "Content-Type": "application/json" },
      body: JSON.stringify({ content: "List files with Claude", reasoningEffort: "high" }),
    })

    let detail: { session: { status: string }; messages: Array<{ role: string; content: string }> } | null = null
    for (let i = 0; i < 40; i++) {
      await new Promise((r) => setTimeout(r, 100))
      const r = await fetch(`${engineUrl}/api/sessions/${session.id}`, {
        headers: { Authorization: `Bearer ${ADMIN_KEY}` },
      })
      detail = (await r.json()) as typeof detail
      if (detail?.session.status === "idle" && detail.messages.length >= 4) break
    }
    const finalClaudeMsg = [...(detail?.messages || [])].reverse().find((m) => m.role === "assistant")
    assert.ok(
      finalClaudeMsg?.content.includes("Vertex Claude tool_use.id + thinking signature verified!"),
      `Expected Vertex Claude strict check to pass, got: ${finalClaudeMsg?.content}`
    )

    // 7b. Direct Anthropic with parallel tool_result blocks + temperature + thinking (must merge user turns & strip temperature!)
    await fetch(`${engineUrl}/api/accounts`, {
      method: "POST",
      headers: { Authorization: `Bearer ${ADMIN_KEY}`, "Content-Type": "application/json" },
      body: JSON.stringify({
        provider: "anthropic",
        label: "Mock Direct Anthropic",
        tier: "payg",
        proxyMode: "direct",
        models: ["claude-direct-test"],
        credentials: { apiKey: "sk-ant-test", baseUrl: mockUpstreamUrl },
      }),
    })
    const directAnthRes = await fetch(`${engineUrl}/v1/chat/completions`, {
      method: "POST",
      headers: { Authorization: `Bearer ${ADMIN_KEY}`, "Content-Type": "application/json" },
      body: JSON.stringify({
        model: "claude-direct-test",
        temperature: 0.7,
        reasoning_effort: "high",
        messages: [
          { role: "user", content: "Run two tools" },
          {
            role: "assistant",
            content: null,
            tool_calls: [
              { id: "call_a", type: "function", function: { name: "t1", arguments: "{}" } },
              { id: "call_b", type: "function", function: { name: "t2", arguments: "{}" } },
            ],
          },
          { role: "tool", tool_call_id: "call_a", content: '{"ok":true}' },
          { role: "tool", tool_call_id: "call_b", content: '{"ok":true}' },
        ],
      }),
    })
    assert.equal(directAnthRes.status, 200)
    const directAnthJson = (await directAnthRes.json()) as { choices: Array<{ message: { content: string } }> }
    assert.ok(directAnthJson.choices[0].message.content.includes("Direct Anthropic parallel tool_result"))

    // 7c. GLM must NOT receive unknown `reasoning_effort` parameter
    await fetch(`${engineUrl}/api/accounts`, {
      method: "POST",
      headers: { Authorization: `Bearer ${ADMIN_KEY}`, "Content-Type": "application/json" },
      body: JSON.stringify({
        provider: "glm",
        label: "Mock GLM Strict",
        tier: "payg",
        proxyMode: "direct",
        models: ["glm-4.6"],
        credentials: { apiKey: "glm-test-key", baseUrl: mockUpstreamUrl },
      }),
    })
    toolCallMode = "none"
    const glmRes = await fetch(`${engineUrl}/v1/chat/completions`, {
      method: "POST",
      headers: { Authorization: `Bearer ${ADMIN_KEY}`, "Content-Type": "application/json" },
      body: JSON.stringify({
        model: "glm-4.6",
        reasoning_effort: "high",
        messages: [{ role: "user", content: "Hello GLM" }],
      }),
    })
    assert.equal(glmRes.status, 200)
  })

  it("8. Supports Projects with default folders, session settings updates, and lazy per-session AppData temp directories", async () => {
    // Create a project with default folder, model, and system prompt
    const projRes = await fetch(`${engineUrl}/api/projects`, {
      method: "POST",
      headers: { Authorization: `Bearer ${ADMIN_KEY}`, "Content-Type": "application/json" },
      body: JSON.stringify({
        name: "My Demo Project",
        rootPath: "/Users/test/Projects/MyDemo",
        defaultModel: "mock-flagship-1",
        defaultPermissionMode: "ask_smart",
        defaultSystemPrompt: "Always write clean TypeScript.",
      }),
    })
    assert.equal(projRes.status, 200)
    const { project } = (await projRes.json()) as { project: { id: string; name: string; rootPath: string } }
    assert.equal(project.name, "My Demo Project")
    assert.equal(project.rootPath, "/Users/test/Projects/MyDemo")

    // Create a session inside the project and verify it inherits defaults!
    const sessRes = await fetch(`${engineUrl}/api/sessions`, {
      method: "POST",
      headers: { Authorization: `Bearer ${ADMIN_KEY}`, "Content-Type": "application/json" },
      body: JSON.stringify({ title: "Feature Sprint", projectId: project.id }),
    })
    assert.equal(sessRes.status, 200)
    const { session } = (await sessRes.json()) as {
      session: { id: string; projectId: string; model: string; metadata: Record<string, unknown> }
    }
    assert.equal(session.projectId, project.id)
    assert.equal(session.model, "mock-flagship-1")
    assert.equal(session.metadata.workingDir, "/Users/test/Projects/MyDemo")
    assert.equal(session.metadata.permissionMode, "ask_smart")

    // Update session settings (title, workingDir, systemPrompt, permissionMode)
    const updRes = await fetch(`${engineUrl}/api/sessions/${session.id}`, {
      method: "PATCH",
      headers: { Authorization: `Bearer ${ADMIN_KEY}`, "Content-Type": "application/json" },
      body: JSON.stringify({
        title: "Renamed Sprint",
        workingDir: "/Users/test/Projects/MyDemo/sub",
        permissionMode: "full_access",
        systemPrompt: "Custom sprint prompt",
      }),
    })
    assert.equal(updRes.status, 200)
    const { session: updated } = (await updRes.json()) as {
      session: { title: string; systemPrompt: string; metadata: Record<string, unknown> }
    }
    assert.equal(updated.title, "Renamed Sprint")
    assert.equal(updated.systemPrompt, "Custom sprint prompt")
    assert.equal(updated.metadata.workingDir, "/Users/test/Projects/MyDemo/sub")
    assert.equal(updated.metadata.permissionMode, "full_access")

    // Verify GET /api/sessions/:id returns project, workingDir, and lazy tempDir info
    const detRes = await fetch(`${engineUrl}/api/sessions/${session.id}`, {
      headers: { Authorization: `Bearer ${ADMIN_KEY}` },
    })
    assert.equal(detRes.status, 200)
    const det = (await detRes.json()) as {
      project: { id: string } | null
      workingDir: string
      tempDir: { path: string; location: string }
    }
    assert.ok(det.project?.id && det.project.id === project.id)
    assert.equal(det.workingDir, "/Users/test/Projects/MyDemo/sub")
    // Sessions of one project share ONE temp folder + ONE sandbox workspace (project scope).
    assert.ok(det.tempDir.path.includes("session-temp") && det.tempDir.path.includes(`proj_${project.id}`))

    const secondSessRes = await fetch(`${engineUrl}/api/sessions`, {
      method: "POST",
      headers: { Authorization: `Bearer ${ADMIN_KEY}`, "Content-Type": "application/json" },
      body: JSON.stringify({ title: "Second Sprint", projectId: project.id }),
    })
    assert.equal(secondSessRes.status, 200)
    const { session: secondSession } = (await secondSessRes.json()) as {
      session: { id: string; sandboxPath: string }
    }
    const secondDet = (await (
      await fetch(`${engineUrl}/api/sessions/${secondSession.id}`, { headers: { Authorization: `Bearer ${ADMIN_KEY}` } })
    ).json()) as { tempDir: { path: string }; session: { sandboxPath: string } }
    const firstDet = (await (
      await fetch(`${engineUrl}/api/sessions/${session.id}`, { headers: { Authorization: `Bearer ${ADMIN_KEY}` } })
    ).json()) as { session: { sandboxPath: string } }
    // Both sessions of the project share the same project temp root and sandbox workspace,
    // while each session keeps its own personal subfolder inside the project temp root.
    assert.equal(dirname(secondDet.tempDir.path), dirname(det.tempDir.path))
    assert.notEqual(secondDet.tempDir.path, det.tempDir.path)
    assert.equal(secondDet.session.sandboxPath, firstDet.session.sandboxPath)
    await fetch(`${engineUrl}/api/sessions/${secondSession.id}`, {
      method: "DELETE",
      headers: { Authorization: `Bearer ${ADMIN_KEY}` },
    })

    // Delete project -> session remains intact with projectId = null
    const delProj = await fetch(`${engineUrl}/api/projects/${project.id}`, {
      method: "DELETE",
      headers: { Authorization: `Bearer ${ADMIN_KEY}` },
    })
    assert.equal(delProj.status, 200)
    const afterDel = (await (
      await fetch(`${engineUrl}/api/sessions/${session.id}`, { headers: { Authorization: `Bearer ${ADMIN_KEY}` } })
    ).json()) as { session: { projectId: string | null } }
    assert.equal(afterDel.session.projectId, null)
  })

  it("9. Tracks API-key live balance, real USD spend, rate-limit headers, and monthly budget separately from subscriptions", async () => {
    // Create a DeepSeek API-key account pointing to mockUpstream
    const dsCreateRes = await fetch(`${engineUrl}/api/accounts`, {
      method: "POST",
      headers: { Authorization: `Bearer ${ADMIN_KEY}`, "Content-Type": "application/json" },
      body: JSON.stringify({
        provider: "deepseek",
        authType: "api_key",
        label: "DeepSeek Live Key",
        tier: "payg",
        proxyMode: "direct",
        credentials: { apiKey: "ds-live-key-123456", baseUrl: mockUpstreamUrl },
      }),
    })
    assert.equal(dsCreateRes.status, 200)
    const { account: dsAcc } = (await dsCreateRes.json()) as {
      account: {
        id: string
        models: string[]
        billing?: {
          mode: string
          balanceAvailable?: boolean
          balanceAmount?: number | null
          balanceCurrency?: string
          grantedBalance?: number | null
          toppedUpBalance?: number | null
          spentUsd?: number
          monthlyBudgetUsd?: number | null
          rateLimit?: {
            requestsLimit?: number | null
            requestsRemaining?: number | null
            tokensLimit?: number | null
            tokensRemaining?: number | null
          }
        }
      }
    }
    assert.ok(dsAcc.models.includes("deepseek-chat"))
    assert.equal(dsAcc.billing?.mode, "payg")
    assert.equal(dsAcc.billing?.balanceAvailable, true)
    assert.equal(dsAcc.billing?.balanceAmount, 12.5)
    assert.equal(dsAcc.billing?.balanceCurrency, "USD")
    assert.equal(dsAcc.billing?.grantedBalance, 2.5)
    assert.equal(dsAcc.billing?.toppedUpBalance, 10)

    // Send a request through DeepSeek API key and verify rate-limit headers + spend are recorded
    const chatRes = await fetch(`${engineUrl}/v1/chat/completions`, {
      method: "POST",
      headers: { Authorization: `Bearer ${ADMIN_KEY}`, "Content-Type": "application/json" },
      body: JSON.stringify({
        model: "deepseek-chat",
        messages: [{ role: "user", content: "Ping DeepSeek" }],
      }),
    })
    assert.equal(chatRes.status, 200)

    // Set a monthly budget via PATCH /api/accounts/:id
    const budgetRes = await fetch(`${engineUrl}/api/accounts/${dsAcc.id}`, {
      method: "PATCH",
      headers: { Authorization: `Bearer ${ADMIN_KEY}`, "Content-Type": "application/json" },
      body: JSON.stringify({ monthlyBudgetUsd: 25 }),
    })
    assert.equal(budgetRes.status, 200)
    const { account: updatedDs } = (await budgetRes.json()) as {
      account: {
        quota: { overallRemainingPct: number; fiveHourRemainingPct?: number }
        billing?: {
          spentUsd?: number
          spent24hUsd?: number
          requests24h?: number
          monthlyBudgetUsd?: number | null
          rateLimit?: {
            requestsLimit?: number | null
            requestsRemaining?: number | null
            tokensLimit?: number | null
            tokensRemaining?: number | null
          }
        }
      }
    }
    assert.equal(updatedDs.billing?.monthlyBudgetUsd, 25)
    assert.equal(updatedDs.billing?.requests24h, 1)
    assert.ok((updatedDs.billing?.spentUsd ?? 0) > 0, "DeepSeek spend should be tracked in USD")
    assert.equal(updatedDs.billing?.rateLimit?.requestsLimit, 60)
    assert.equal(updatedDs.billing?.rateLimit?.requestsRemaining, 58)
    assert.equal(updatedDs.billing?.rateLimit?.tokensLimit, 100000)
    assert.equal(updatedDs.billing?.rateLimit?.tokensRemaining, 99500)
    // API key should never suffer fake 5h subscription quota decrement
    assert.equal(updatedDs.quota.fiveHourRemainingPct, 100)

    // Dashboard overview providerStats marks deepseek as API-only with live balance & spend
    const ovRes = await fetch(`${engineUrl}/api/dashboard/overview`, {
      headers: { Authorization: `Bearer ${ADMIN_KEY}` },
    })
    assert.equal(ovRes.status, 200)
    const ov = (await ovRes.json()) as {
      providerStats: Record<
        string,
        {
          isApiOnly: boolean
          avgQuotaPct: number | null
          balanceAmount: number | null
          balanceCurrency: string | null
          spentUsd: number
        }
      >
    }
    assert.equal(ov.providerStats.deepseek.isApiOnly, true)
    assert.equal(ov.providerStats.deepseek.avgQuotaPct, null)
    assert.equal(ov.providerStats.deepseek.balanceCurrency, "USD")
    assert.ok((ov.providerStats.deepseek.balanceAmount ?? 0) > 12)
    assert.ok(ov.providerStats.deepseek.spentUsd > 0)
  })

  it("10. Defaults API-key priority below subscription accounts & emits live session.stage progress events", async () => {
    // 1. Default priority: API key gets 20, OAuth subscription gets 50; router prefers subscription for shared model!
    const apiAccRes = await fetch(`${engineUrl}/api/accounts`, {
      method: "POST",
      headers: { Authorization: `Bearer ${ADMIN_KEY}`, "Content-Type": "application/json" },
      body: JSON.stringify({
        provider: "custom_openai",
        authType: "api_key",
        label: "Shared Model API Key",
        tier: "payg",
        proxyMode: "direct",
        models: ["shared-priority-model"],
        credentials: { apiKey: "key-api-lowprio", baseUrl: mockUpstreamUrl },
      }),
    })
    assert.equal(apiAccRes.status, 200)
    const { account: apiAcc } = (await apiAccRes.json()) as { account: { id: string; priority: number } }
    assert.equal(apiAcc.priority, 20)

    const subAccRes = await fetch(`${engineUrl}/api/accounts`, {
      method: "POST",
      headers: { Authorization: `Bearer ${ADMIN_KEY}`, "Content-Type": "application/json" },
      body: JSON.stringify({
        provider: "custom_openai",
        authType: "oauth",
        label: "Shared Model Subscription",
        tier: "pro",
        proxyMode: "direct",
        models: ["shared-priority-model"],
        credentials: { accessToken: "tok-sub-hiprio", baseUrl: mockUpstreamUrl },
      }),
    })
    assert.equal(subAccRes.status, 200)
    const { account: subAcc } = (await subAccRes.json()) as { account: { id: string; priority: number } }
    assert.equal(subAcc.priority, 50)

    // Even when subscription quota is 60% vs API key 100%, subscription MUST win by default!
    await fetch(`${engineUrl}/api/accounts/${subAcc.id}`, {
      method: "PATCH",
      headers: { Authorization: `Bearer ${ADMIN_KEY}`, "Content-Type": "application/json" },
      body: JSON.stringify({ quota: { overallRemainingPct: 60 } }),
    })

    const routedRes = await fetch(`${engineUrl}/v1/chat/completions`, {
      method: "POST",
      headers: { Authorization: `Bearer ${ADMIN_KEY}`, "Content-Type": "application/json" },
      body: JSON.stringify({
        model: "shared-priority-model",
        messages: [{ role: "user", content: "Who serves this?" }],
      }),
    })
    assert.equal(routedRes.status, 200)
    const routedJson = (await routedRes.json()) as { choices: Array<{ message: { content: string } }> }
    assert.ok(
      routedJson.choices[0].message.content.includes("ub-hiprio"),
      `Expected subscription account to win over API key, got: ${routedJson.choices[0].message.content}`
    )

    // 2. Live session.stage events emitted through WebSocket during a tool-calling agent session
    const sessRes = await fetch(`${engineUrl}/api/sessions`, {
      method: "POST",
      headers: { Authorization: `Bearer ${ADMIN_KEY}`, "Content-Type": "application/json" },
      body: JSON.stringify({ title: "Stage Telemetry Test", model: "shared-priority-model", runtime: "native" }),
    })
    assert.equal(sessRes.status, 200)
    const { session } = (await sessRes.json()) as { session: { id: string } }

    const wsUrl = engineUrl.replace(/^http/, "ws") + `/ws/events?api_key=${encodeURIComponent(ADMIN_KEY)}`
    const ws = new WebSocket(wsUrl)
    await new Promise<void>((resolve, reject) => {
      ws.once("open", () => resolve())
      ws.once("error", reject)
    })

    const stages: string[] = []
    const donePromise = new Promise<void>((resolve) => {
      ws.on("message", (raw) => {
        const ev = JSON.parse(String(raw)) as { type: string; sessionId?: string; payload?: Record<string, unknown> }
        if (ev.sessionId !== session.id) return
        if (ev.type === "session.stage" && typeof ev.payload?.phase === "string") {
          stages.push(ev.payload.phase)
        }
        if (ev.type === "session.status" && ev.payload?.status === "idle") {
          resolve()
        }
      })
    })

    toolCallMode = "sandbox"
    const msgRes = await fetch(`${engineUrl}/api/sessions/${session.id}/messages`, {
      method: "POST",
      headers: { Authorization: `Bearer ${ADMIN_KEY}`, "Content-Type": "application/json" },
      body: JSON.stringify({ content: "Create hello.txt and confirm" }),
    })
    assert.equal(msgRes.status, 200)
    await donePromise
    ws.close()
    toolCallMode = "none"

    assert.ok(stages.includes("preparing"), `Expected preparing stage, got: ${stages.join(", ")}`)
    assert.ok(stages.includes("waiting_api"), `Expected waiting_api stage, got: ${stages.join(", ")}`)
    assert.ok(stages.includes("tool_running"), `Expected tool_running stage, got: ${stages.join(", ")}`)
    assert.ok(stages.includes("processing_tool"), `Expected processing_tool stage, got: ${stages.join(", ")}`)
    assert.ok(stages.includes("thinking"), `Expected thinking stage, got: ${stages.join(", ")}`)
    assert.ok(stages.includes("writing"), `Expected writing stage, got: ${stages.join(", ")}`)
  })

  it("11. Displays temp/ in sandbox, syncs ONLY files listed in temp/.followg with PC, ignores directories, and deletes tracked files everywhere", async () => {
    const mockPcRoot = mkdtempSync(join(tmpdir(), "lessgravity-pc-sync-"))
    const mockPcAppData = join(mockPcRoot, "AppData")
    const mockProjectDir = join(mockPcRoot, "MyProject")
    mkdirSync(join(mockProjectDir, "src"), { recursive: true })
    mkdirSync(join(mockProjectDir, "only-a-folder"), { recursive: true })
    writeFileSync(join(mockProjectDir, "src", "app.ts"), "export const v = 1\n", "utf8")

    // Connect a mock PC Bridge client supporting session_temp_* and followg_* RPCs
    const pcWsUrl = engineUrl.replace(/^http/, "ws") + `/ws/pc-bridge?token=${encodeURIComponent(ADMIN_KEY)}`
    const pcWs = new WebSocket(pcWsUrl)
    await new Promise<void>((resolveOk, reject) => {
      pcWs.once("open", () => {
        pcWs.send(
          JSON.stringify({
            type: "register",
            clientId: "pc_followg_test",
            hostname: "dev-sync-host",
            platform: process.platform,
            arch: process.arch,
            homeDir: mockPcRoot,
            appDataDir: mockPcAppData,
            capabilities: [
              "pc_read_file",
              "pc_write_file",
              "pc_delete_file",
              "session_temp_list",
              "session_temp_read",
              "session_temp_write",
              "session_temp_delete",
              "followg_stat_read",
              "followg_write_file",
              "followg_delete_file",
            ],
          })
        )
        setTimeout(() => resolveOk(), 60)
      })
      pcWs.once("error", reject)
    })

    pcWs.on("message", (raw) => {
      const msg = JSON.parse(String(raw)) as {
        type: string
        requestId?: string
        toolName?: string
        args?: Record<string, unknown>
      }
      if (msg.type !== "execute_tool" || !msg.requestId || !msg.toolName) return
      const args = msg.args || {}
      try {
        let data: unknown = { ok: true }
        if (msg.toolName === "followg_stat_read") {
          const target = resolve(String(args.path || ""))
          if (!existsSync(target)) {
            data = { exists: false, isDir: false, path: target }
          } else {
            const st = statSync(target)
            if (st.isDirectory()) {
              data = { exists: true, isDir: true, path: target }
            } else {
              const content = readFileSync(target, "utf8")
              data = {
                exists: true,
                isDir: false,
                path: target,
                size: st.size,
                mtimeMs: st.mtimeMs,
                sha256: createHash("sha256").update(content, "utf8").digest("hex"),
                content,
              }
            }
          }
        } else if (msg.toolName === "followg_write_file") {
          const target = resolve(String(args.path || ""))
          const content = String(args.content ?? "")
          mkdirSync(dirname(target), { recursive: true })
          writeFileSync(target, content, "utf8")
          const st = statSync(target)
          data = {
            ok: true,
            path: target,
            size: st.size,
            mtimeMs: st.mtimeMs,
            sha256: createHash("sha256").update(content, "utf8").digest("hex"),
          }
        } else if (msg.toolName === "followg_delete_file") {
          const target = resolve(String(args.path || ""))
          if (!existsSync(target) || statSync(target).isDirectory()) {
            data = { ok: true, deleted: false, path: target }
          } else {
            rmSync(target, { force: true })
            data = { ok: true, deleted: true, path: target }
          }
        } else if (msg.toolName === "session_temp_write") {
          const sid = String(args.sessionId || "")
          const full = resolve(mockPcAppData, "session-temp", sid, String(args.filename || ""))
          mkdirSync(dirname(full), { recursive: true })
          writeFileSync(full, String(args.content ?? ""), "utf8")
          data = { ok: true, path: String(args.filename || "") }
        } else if (msg.toolName === "session_temp_read") {
          const sid = String(args.sessionId || "")
          const full = resolve(mockPcAppData, "session-temp", sid, String(args.filename || ""))
          const content = readFileSync(full, "utf8")
          data = { ok: true, path: String(args.filename || ""), content, size: Buffer.byteLength(content) }
        } else if (msg.toolName === "session_temp_list") {
          data = { ok: true, dir: mockPcAppData, exists: false, files: [] }
        } else if (msg.toolName === "session_temp_delete") {
          const sid = String(args.sessionId || "")
          const full = resolve(mockPcAppData, "session-temp", sid, String(args.filename || ""))
          if (existsSync(full)) rmSync(full, { force: true })
          data = { ok: true, deleted: true, path: String(args.filename || "") }
        }
        pcWs.send(JSON.stringify({ type: "tool_result", requestId: msg.requestId, ok: true, data }))
      } catch (err) {
        pcWs.send(
          JSON.stringify({
            type: "tool_result",
            requestId: msg.requestId,
            ok: false,
            error: err instanceof Error ? err.message : String(err),
          })
        )
      }
    })

    try {
      const sessRes = await fetch(`${engineUrl}/api/sessions`, {
        method: "POST",
        headers: { Authorization: `Bearer ${ADMIN_KEY}`, "Content-Type": "application/json" },
        body: JSON.stringify({ title: "Followg Sync Test", workingDir: mockProjectDir }),
      })
      assert.equal(sessRes.status, 200)
      const { session } = (await sessRes.json()) as { session: { id: string } }

      // 1. Write temp/.followg with a real PC file + two directories (directories MUST be ignored!)
      const putFollowg = await fetch(`${engineUrl}/api/sessions/${session.id}/files`, {
        method: "PUT",
        headers: { Authorization: `Bearer ${ADMIN_KEY}`, "Content-Type": "application/json" },
        body: JSON.stringify({
          path: "temp/.followg",
          content: "src/app.ts\nsrc/\nonly-a-folder\n",
        }),
      })
      assert.equal(putFollowg.status, 200)
      const putData = (await putFollowg.json()) as {
        sync?: { syncedToSandbox: string[]; skipped: Array<{ line: string; reason: string }> }
      }
      assert.ok(putData.sync?.syncedToSandbox.includes("src/app.ts"), "PC file should pull into sandbox")
      assert.ok(
        putData.sync?.skipped.some((s) => s.reason === "directory_ignored"),
        "Directories in .followg must be ignored"
      )

      // 2. Sandbox file listing MUST display temp/, temp/.followg, and tracked src/app.ts!
      const listRes = await fetch(`${engineUrl}/api/sessions/${session.id}/files`, {
        headers: { Authorization: `Bearer ${ADMIN_KEY}` },
      })
      assert.equal(listRes.status, 200)
      const listed = (await listRes.json()) as {
        files: Array<{ path: string; type: string; tracked?: boolean }>
      }
      assert.ok(listed.files.some((f) => f.path === "temp" && f.type === "dir"))
      assert.ok(listed.files.some((f) => f.path === "temp/.followg" && f.type === "file"))
      assert.ok(listed.files.some((f) => f.path === "src/app.ts" && f.tracked === true))
      assert.ok(!listed.files.some((f) => f.path === "only-a-folder"))

      // 3. Edit src/app.ts in sandbox -> automatically syncs to PC!
      const updRes = await fetch(`${engineUrl}/api/sessions/${session.id}/files`, {
        method: "PUT",
        headers: { Authorization: `Bearer ${ADMIN_KEY}`, "Content-Type": "application/json" },
        body: JSON.stringify({ path: "src/app.ts", content: "export const v = 2\n" }),
      })
      assert.equal(updRes.status, 200)
      assert.equal(readFileSync(join(mockProjectDir, "src", "app.ts"), "utf8"), "export const v = 2\n")

      // 4. Delete src/app.ts on PC -> sync deletes it from sandbox & removes from .followg!
      rmSync(join(mockProjectDir, "src", "app.ts"))
      const syncDelRes = await fetch(`${engineUrl}/api/sessions/${session.id}/followg/sync`, {
        method: "POST",
        headers: { Authorization: `Bearer ${ADMIN_KEY}` },
      })
      assert.equal(syncDelRes.status, 200)
      const syncDel = (await syncDelRes.json()) as { deletedEverywhere: string[] }
      assert.ok(syncDel.deletedEverywhere.includes("src/app.ts"))

      const afterPcDel = (await (
        await fetch(`${engineUrl}/api/sessions/${session.id}/files`, {
          headers: { Authorization: `Bearer ${ADMIN_KEY}` },
        })
      ).json()) as { files: Array<{ path: string }> }
      assert.ok(!afterPcDel.files.some((f) => f.path === "src/app.ts"))

      // 5. Create new file in sandbox -> auto-tracked & synced to PC -> DELETE via API removes from BOTH!
      await fetch(`${engineUrl}/api/sessions/${session.id}/files`, {
        method: "PUT",
        headers: { Authorization: `Bearer ${ADMIN_KEY}`, "Content-Type": "application/json" },
        body: JSON.stringify({ path: "src/newfile.ts", content: "export const created = true\n" }),
      })
      assert.equal(existsSync(join(mockProjectDir, "src", "newfile.ts")), true)

      const delApiRes = await fetch(
        `${engineUrl}/api/sessions/${session.id}/files?path=${encodeURIComponent("src/newfile.ts")}`,
        { method: "DELETE", headers: { Authorization: `Bearer ${ADMIN_KEY}` } }
      )
      assert.equal(delApiRes.status, 200)
      assert.equal(existsSync(join(mockProjectDir, "src", "newfile.ts")), false)
    } finally {
      pcWs.close()
      rmSync(mockPcRoot, { recursive: true, force: true })
    }
  })

  it("12. Allows personal/shared Model Router profiles as full models in /v1/models and supports multimodal chat attachments", async () => {
    // 1. Create a non-admin user and verify they CAN create their own custom profile in Model Router Center!
    const uRes = await fetch(`${engineUrl}/api/users`, {
      method: "POST",
      headers: { Authorization: `Bearer ${ADMIN_KEY}`, "Content-Type": "application/json" },
      body: JSON.stringify({ username: "profile_tester", displayName: "profile_tester", createInitialKey: true }),
    })
    assert.equal(uRes.status, 200)
    const { initialApiKey } = (await uRes.json()) as { initialApiKey: { key: string } }
    const userKey = initialApiKey.key

    const createProfileRes = await fetch(`${engineUrl}/api/model-routes`, {
      method: "POST",
      headers: { Authorization: `Bearer ${userKey}`, "Content-Type": "application/json" },
      body: JSON.stringify({
        name: "My Ultra Pack",
        pattern: "my-ultra",
        matchType: "exact",
        strategy: "highest_quota",
        targetModel: "deepseek-chat",
        fallbackModels: ["glm-4.6"],
      }),
    })
    assert.equal(createProfileRes.status, 200)
    const { route } = (await createProfileRes.json()) as {
      route: { id: string; ownerUserId: string | null; pattern: string }
    }
    assert.ok(route.ownerUserId, "Non-admin route should be personal")
    assert.equal(route.pattern, "my-ultra")

    // Verify the profile appears as a full-fledged model in /v1/models for that user!
    const modelsRes = await fetch(`${engineUrl}/v1/models`, {
      headers: { Authorization: `Bearer ${userKey}` },
    })
    assert.equal(modelsRes.status, 200)
    const modelsJson = (await modelsRes.json()) as {
      data: Array<{ id: string; displayName: string; isProfile?: boolean; profileModels?: string[] }>
    }
    const ultraModel = modelsJson.data.find((m) => m.id === "my-ultra")
    assert.ok(ultraModel, "Saved exact profile must show up as a model in /v1/models")
    assert.equal(ultraModel.displayName, "My Ultra Pack")
    assert.equal(ultraModel.isProfile, true)
    assert.deepEqual(ultraModel.profileModels, ["deepseek-chat", "glm-4.6"])

    // Verify user can invoke their custom profile directly via /v1/chat/completions
    const routeCallRes = await fetch(`${engineUrl}/v1/chat/completions`, {
      method: "POST",
      headers: { Authorization: `Bearer ${userKey}`, "Content-Type": "application/json" },
      body: JSON.stringify({
        model: "my-ultra",
        messages: [{ role: "user", content: "Ping custom profile" }],
      }),
    })
    assert.equal(routeCallRes.status, 200)

    // 2. Send a session message with image + text file attachments (no caption text needed!)
    const sessRes = await fetch(`${engineUrl}/api/sessions`, {
      method: "POST",
      headers: { Authorization: `Bearer ${ADMIN_KEY}`, "Content-Type": "application/json" },
      body: JSON.stringify({ title: "Attachments Test", model: "deepseek-chat" }),
    })
    const { session } = (await sessRes.json()) as { session: { id: string } }

    const tinyPngDataUrl =
      "data:image/png;base64,iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAQAAAC1HAwCAAAAC0lEQVR42mP8/x8AAwMCAO+aU9sAAAAASUVORK5CYII="
    const sendRes = await fetch(`${engineUrl}/api/sessions/${session.id}/messages`, {
      method: "POST",
      headers: { Authorization: `Bearer ${ADMIN_KEY}`, "Content-Type": "application/json" },
      body: JSON.stringify({
        content: "",
        attachments: [
          {
            id: "att_img_1",
            name: "screenshot.png",
            mimeType: "image/png",
            size: 68,
            kind: "image",
            dataUrl: tinyPngDataUrl,
          },
          {
            id: "att_txt_1",
            name: "notes.py",
            mimeType: "text/x-python",
            size: 24,
            kind: "text",
            textContent: "print('hello attachment')\n",
          },
        ],
      }),
    })
    assert.equal(sendRes.status, 200)
    const sent = (await sendRes.json()) as {
      userMessage: { attachments: Array<{ name: string; savedPath?: string; kind: string }> }
    }
    assert.equal(sent.userMessage.attachments.length, 2)
    assert.equal(sent.userMessage.attachments[0].kind, "image")
    assert.ok(sent.userMessage.attachments[0].savedPath?.startsWith("temp/attachments/"))
    assert.equal(sent.userMessage.attachments[1].name, "notes.py")

    // Verify attachments are persisted when reading back session details & saved inside temp/
    const detRes = await fetch(`${engineUrl}/api/sessions/${session.id}`, {
      headers: { Authorization: `Bearer ${ADMIN_KEY}` },
    })
    const det = (await detRes.json()) as {
      messages: Array<{ role: string; attachments?: Array<{ name: string; dataUrl?: string }> }>
    }
    const userMsg = det.messages.find((m) => m.role === "user")
    assert.equal(userMsg?.attachments?.length, 2)
    assert.equal(userMsg?.attachments?.[0].dataUrl, tinyPngDataUrl)

    const filesRes = await fetch(`${engineUrl}/api/sessions/${session.id}/files`, {
      headers: { Authorization: `Bearer ${ADMIN_KEY}` },
    })
    const filesJson = (await filesRes.json()) as { files: Array<{ path: string }> }
    assert.ok(filesJson.files.some((f) => f.path.includes("notes.py")))

    // Clean up user's custom profile
    const delProfileRes = await fetch(`${engineUrl}/api/model-routes/${route.id}`, {
      method: "DELETE",
      headers: { Authorization: `Bearer ${userKey}` },
    })
    assert.equal(delProfileRes.status, 200)
  })

  it("13. Supports Proxy Pool Lock + same-country fallback, profile effort, .ignoreg rules, and sequential session titles", async () => {
    // 1. Proxy Pool Lock + Same-Country Fallback
    const subA = "sub_pool_alpha"
    const subB = "sub_pool_beta"
    const nowIso = new Date().toISOString()
    await engine.database.execute(
      "INSERT INTO proxy_subscriptions (id, name, url_enc, auto_update_minutes, enabled, created_at) VALUES (?, ?, ?, 60, 1, ?)",
      [subA, "Alpha Pool", "enc_alpha", nowIso]
    )
    await engine.database.execute(
      "INSERT INTO proxy_subscriptions (id, name, url_enc, auto_update_minutes, enabled, created_at) VALUES (?, ?, ?, 60, 1, ?)",
      [subB, "Beta Pool", "enc_beta", nowIso]
    )
    const pAlphaDe = await engine.proxies.addProxy({
      uri: "http://10.10.1.1:8080#Alpha-DE",
      country: "DE",
      subscriptionId: subA,
    })
    const pBetaDe = await engine.proxies.addProxy({
      uri: "http://10.10.2.1:8080#Beta-DE",
      country: "DE",
      subscriptionId: subB,
    })
    const pBetaUs = await engine.proxies.addProxy({
      uri: "http://10.10.2.2:8080#Beta-US",
      country: "US",
      subscriptionId: subB,
    })

    // While Alpha pool is healthy -> MUST pick Alpha-DE
    const routeLocked = await engine.proxies.resolveRoute("https://api.openai.com/v1/chat/completions", {
      preferredProxyMode: "pool",
      preferredProxyId: subA,
    })
    assert.equal(routeLocked.mode, "proxy")
    assert.equal(routeLocked.proxy?.id, pAlphaDe.id)

    // When Alpha-DE is unavailable -> MUST fall back to Beta-DE (same country!), NOT Beta-US!
    const routeFallback = await engine.proxies.resolveRoute("https://api.openai.com/v1/chat/completions", {
      preferredProxyMode: "pool",
      preferredProxyId: subA,
      excludeProxyIds: [pAlphaDe.id],
    })
    assert.equal(routeFallback.mode, "proxy")
    assert.equal(routeFallback.proxy?.id, pBetaDe.id)

    await engine.proxies.deleteProxy(pAlphaDe.id)
    await engine.proxies.deleteProxy(pBetaDe.id)
    await engine.proxies.deleteProxy(pBetaUs.id)
    await engine.database.execute("DELETE FROM proxy_subscriptions WHERE id IN (?, ?)", [subA, subB])

    // 2. Router Profile exposes availableEfforts + defaultEffort in /v1/models
    const profRes = await fetch(`${engineUrl}/api/model-routes`, {
      method: "POST",
      headers: { Authorization: `Bearer ${ADMIN_KEY}`, "Content-Type": "application/json" },
      body: JSON.stringify({
        name: "Effort Profile",
        pattern: "effort-profile",
        matchType: "exact",
        targetModel: "deepseek-chat",
        strategy: "highest_quota",
        fallbackModels: [],
      }),
    })
    assert.equal(profRes.status, 200)
    const { route: effRoute } = (await profRes.json()) as { route: { id: string } }

    const modsRes = await fetch(`${engineUrl}/v1/models`, {
      headers: { Authorization: `Bearer ${ADMIN_KEY}` },
    })
    const modsJson = (await modsRes.json()) as {
      data: Array<{ id: string; isProfile?: boolean; availableEfforts?: string[]; defaultEffort?: string }>
    }
    const effModel = modsJson.data.find((m) => m.id === "effort-profile")
    assert.ok(effModel?.isProfile)
    assert.ok(Array.isArray(effModel?.availableEfforts) && effModel.availableEfforts.length >= 3)
    assert.ok(effModel?.defaultEffort)

    await fetch(`${engineUrl}/api/model-routes/${effRoute.id}`, {
      method: "DELETE",
      headers: { Authorization: `Bearer ${ADMIN_KEY}` },
    })

    // 3. .ignoreg gitignore-style matcher (dirs, wildcards, negations)
    const matcher = new IgnoregMatcher([
      "node_modules/\ndist/\n*.log\nsrc/**/*.spec.ts\n!dist/keep.js\n",
    ])
    assert.equal(matcher.isIgnored("node_modules", true), true)
    assert.equal(matcher.isIgnored("node_modules/pkg/index.js", false), true)
    assert.equal(matcher.isIgnored("dist/bundle.js", false), true)
    assert.equal(matcher.isIgnored("dist/keep.js", false), false)
    assert.equal(matcher.isIgnored("app.log", false), true)
    assert.equal(matcher.isIgnored("src/core/foo.spec.ts", false), true)
    assert.equal(matcher.isIgnored("src/core/foo.ts", false), false)

    // 4. Sequential session default naming ('Сессия №N')
    const s1Res = await fetch(`${engineUrl}/api/sessions`, {
      method: "POST",
      headers: { Authorization: `Bearer ${ADMIN_KEY}`, "Content-Type": "application/json" },
      body: JSON.stringify({ model: "auto" }),
    })
    const { session: s1 } = (await s1Res.json()) as { session: { id: string; title: string } }
    assert.match(s1.title, /^Сессия №\d+$/)
    const n1 = Number(s1.title.replace(/\D+/g, ""))

    const s2Res = await fetch(`${engineUrl}/api/sessions`, {
      method: "POST",
      headers: { Authorization: `Bearer ${ADMIN_KEY}`, "Content-Type": "application/json" },
      body: JSON.stringify({ model: "auto" }),
    })
    const { session: s2 } = (await s2Res.json()) as { session: { id: string; title: string } }
    assert.equal(s2.title, `Сессия №${n1 + 1}`)

    // Verify temp/.ignoreg can be saved via PUT /api/sessions/:id/files
    const putIg = await fetch(`${engineUrl}/api/sessions/${s1.id}/files`, {
      method: "PUT",
      headers: { Authorization: `Bearer ${ADMIN_KEY}`, "Content-Type": "application/json" },
      body: JSON.stringify({ path: "temp/.ignoreg", content: "dist/\n*.log\n" }),
    })
    assert.equal(putIg.status, 200)

    // 5. Continue an errored session cleanly (strips error bubble and resumes run)
    const nowC = new Date().toISOString()
    await engine.database.execute(
      `INSERT INTO session_messages (id, session_id, seq, role, content, thinking, tool_calls_json, tool_call_id, tool_name, model, account_id, usage_json, attachments_json, created_at)
       VALUES (?, ?, 1, 'user', 'Finish task', '', NULL, NULL, NULL, '', '', '{}', '[]', ?)`,
      ["msg_cont_u1", s1.id, nowC]
    )
    await engine.database.execute(
      `INSERT INTO session_messages (id, session_id, seq, role, content, thinking, tool_calls_json, tool_call_id, tool_name, model, account_id, usage_json, attachments_json, created_at)
       VALUES (?, ?, 2, 'assistant', 'Error during agent execution: aborted', '', NULL, NULL, NULL, '', '', '{}', '[]', ?)`,
      ["msg_cont_err1", s1.id, nowC]
    )

    const contRes = await fetch(`${engineUrl}/api/sessions/${s1.id}/continue`, {
      method: "POST",
      headers: { Authorization: `Bearer ${ADMIN_KEY}`, "Content-Type": "application/json" },
      body: JSON.stringify({ model: "deepseek-chat" }),
    })
    assert.equal(contRes.status, 200)
    const contJson = (await contRes.json()) as { runId: string; removedErrorMessages: number }
    assert.ok(contJson.runId)
    assert.equal(contJson.removedErrorMessages, 1)

    // Wait briefly for resumed run to complete cleanly
    for (let i = 0; i < 40; i++) {
      await new Promise((r) => setTimeout(r, 50))
      const cur = await engine.sessions.getSession(s1.id)
      if (cur && cur.status === "idle") break
    }
    const afterContMsgs = await engine.sessions.listMessages(s1.id)
    assert.ok(!afterContMsgs.some((m) => m.content.startsWith("Error during agent execution:")))
    assert.ok(afterContMsgs.some((m) => m.role === "assistant" && m.content.length > 0))
  })

  it("14. Exposes live context fill status, compacts long histories into temp/context and reports it over the API", async () => {
    const sessRes = await fetch(`${engineUrl}/api/sessions`, {
      method: "POST",
      headers: { Authorization: `Bearer ${ADMIN_KEY}`, "Content-Type": "application/json" },
      body: JSON.stringify({ title: "Context Meter Sprint", model: "mock-flagship-1" }),
    })
    assert.equal(sessRes.status, 200)
    const { session } = (await sessRes.json()) as { session: { id: string } }

    // Fresh session: meter is available, nothing to compact yet
    const freshRes = await fetch(`${engineUrl}/api/sessions/${session.id}/context`, {
      headers: { Authorization: `Bearer ${ADMIN_KEY}` },
    })
    assert.equal(freshRes.status, 200)
    const fresh = (await freshRes.json()) as {
      context: {
        usedTokens: number
        limitTokens: number
        percent: number
        systemTokens: number
        canCompact: boolean
        autoCompactEnabled: boolean
        autoCompactAtPct: number
      }
    }
    assert.ok(fresh.context.limitTokens > 0)
    assert.ok(fresh.context.systemTokens > 0)
    assert.ok(fresh.context.usedTokens >= fresh.context.systemTokens)
    assert.ok(fresh.context.percent >= 0 && fresh.context.percent <= 100)
    assert.equal(fresh.context.canCompact, false)
    assert.equal(fresh.context.autoCompactEnabled, true)
    assert.ok(fresh.context.autoCompactAtPct > 0.1 && fresh.context.autoCompactAtPct < 1)

    const emptyCompactRes = await fetch(`${engineUrl}/api/sessions/${session.id}/context/compact`, {
      method: "POST",
      headers: { Authorization: `Bearer ${ADMIN_KEY}`, "Content-Type": "application/json" },
      body: JSON.stringify({ mode: "manual" }),
    })
    assert.equal(emptyCompactRes.status, 409)

    // Seed a large history directly (as the agent loop would after many tool steps)
    const bigChunk = "x".repeat(9_000)
    for (let i = 0; i < 40; i++) {
      engine.sessions["appendMessage"]({
        sessionId: session.id,
        userId: "admin",
        role: "user",
        content: `Шаг ${i}: прочитай файл ${bigChunk}`,
      })
      engine.sessions["appendMessage"]({
        sessionId: session.id,
        userId: "admin",
        role: "assistant",
        content: "",
        toolCalls: [{ id: `tc_${i}`, name: "sandbox_read_file", arguments: '{"path":"src/index.ts"}' }],
      })
      engine.sessions["appendMessage"]({
        sessionId: session.id,
        userId: "admin",
        role: "tool",
        content: `тело файла ${bigChunk}`,
        toolCallId: `tc_${i}`,
        toolName: "sandbox_read_file",
      })
    }

    const beforeRes = await fetch(`${engineUrl}/api/sessions/${session.id}/context`, {
      headers: { Authorization: `Bearer ${ADMIN_KEY}` },
    })
    const before = (await beforeRes.json()) as { context: { usedTokens: number; canCompact: boolean } }
    assert.equal(before.context.canCompact, true)

    const compactRes = await fetch(`${engineUrl}/api/sessions/${session.id}/context/compact`, {
      method: "POST",
      headers: { Authorization: `Bearer ${ADMIN_KEY}`, "Content-Type": "application/json" },
      body: JSON.stringify({ mode: "manual" }),
    })
    assert.equal(compactRes.status, 200)
    const compacted = (await compactRes.json()) as {
      ok: boolean
      compaction: { upToSeq: number; coveredMessages: number; tokensBefore: number; tokensAfter: number; summaryPath: string }
      context: { usedTokens: number; compactedMessages: number; messagesInPrompt: number; compaction: { summaryPath: string } | null }
    }
    assert.equal(compacted.ok, true)
    assert.ok(compacted.compaction.coveredMessages >= 2)
    assert.ok(compacted.compaction.tokensAfter < compacted.compaction.tokensBefore)
    assert.ok(compacted.context.usedTokens < before.context.usedTokens)
    assert.ok(compacted.context.messagesInPrompt < 120)
    assert.equal(compacted.context.compactedMessages, compacted.compaction.coveredMessages)

    // Summary + full transcript live inside temp/context/ (server temp dir of the session scope)
    const detRes2 = (await (
      await fetch(`${engineUrl}/api/sessions/${session.id}`, { headers: { Authorization: `Bearer ${ADMIN_KEY}` } })
    ).json()) as { tempDir: { path: string } }
    const summaryFile = readFileSync(join(detRes2.tempDir.path, compacted.compaction.summaryPath), "utf8")
    assert.match(summaryFile, /# Сжатие контекста/)
    assert.match(summaryFile, /## Сводка/)

    const afterRes = await fetch(`${engineUrl}/api/sessions/${session.id}/context`, {
      headers: { Authorization: `Bearer ${ADMIN_KEY}` },
    })
    const after = (await afterRes.json()) as { context: { compaction: { summaryPath: string } | null } }
    assert.ok(after.context.compaction)
    assert.equal(after.context.compaction?.summaryPath, compacted.compaction.summaryPath)
  })
})
