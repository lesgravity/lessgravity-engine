import assert from "node:assert/strict"
import { mkdtempSync, rmSync } from "node:fs"
import { createServer, type Server } from "node:http"
import { tmpdir } from "node:os"
import { join } from "node:path"
import { after, describe, it } from "node:test"
import { extractStreamingToolPreview } from "../src/agent/runner.js"
import type { EngineEnv } from "../src/config/env.js"
import { createEngineServer } from "../src/index.js"

function makeEnv(baseDir: string): EngineEnv {
  return {
    host: "127.0.0.1",
    port: 0,
    publicUrl: "http://127.0.0.1:0",
    dataDir: join(baseDir, "data"),
    sandboxRoot: join(baseDir, "workspaces"),
    webDistDir: join(baseDir, "no-web-dist"),
    adminApiKey: "test-v256-admin-key",
    encryptionSecret: "test-v256-secret",
    databaseUrl: "",
    singboxBin: "sing-box",
    xrayBin: "xray",
    singboxBasePort: 25300,
    defaultDohServers: ["https://1.1.1.1/dns-query"],
    forceIpv4: true,
    localDeploy: true,
    maxBodyMb: 10,
    logLevel: "silent",
    googleOAuthClientId: "",
    googleOAuthClientSecret: "",
  }
}

describe("v2.56: Disabled accounts mid-request failover, user token limits, API key expiry & RPM removal", () => {
  const tmpRoots: string[] = []
  const servers: Server[] = []

  after(async () => {
    for (const s of servers) {
      await new Promise<void>((resolve) => s.close(() => resolve()))
    }
    for (const d of tmpRoots) {
      rmSync(d, { recursive: true, force: true })
    }
  })

  it("1. Disabling an account immediately blocks new requests AND aborts/fails over an in-flight request to the next enabled account", async () => {
    const tmp = mkdtempSync(join(tmpdir(), "lg-v256-acc-"))
    tmpRoots.push(tmp)
    const env = makeEnv(tmp)
    const bundle = await createEngineServer(env)
    const adminHeaders = { Authorization: `Bearer ${env.adminApiKey}` }

    let acc1InFlightStarted!: () => void
    const acc1StartedPromise = new Promise<void>((resolve) => {
      acc1InFlightStarted = resolve
    })
    const seenKeys: string[] = []
    let delayAcc1 = false

    const upstream = createServer((req, res) => {
      const authHeader = String(req.headers.authorization || "")
      seenKeys.push(authHeader)
      req.resume()
      req.on("end", () => {
        if (authHeader.includes("sk-acc-1") && delayAcc1) {
          acc1InFlightStarted()
          const timer = setTimeout(() => {
            if (!res.writableEnded) {
              res.writeHead(200, { "Content-Type": "application/json" })
              res.end(
                JSON.stringify({
                  id: "cmpl-1",
                  object: "chat.completion",
                  model: "mock-v256-model",
                  choices: [{ index: 0, message: { role: "assistant", content: "from-acc-1-slow" }, finish_reason: "stop" }],
                  usage: { prompt_tokens: 10, completion_tokens: 5, total_tokens: 15 },
                })
              )
            }
          }, 5_000)
          req.on("close", () => clearTimeout(timer))
          return
        }
        const replyText = authHeader.includes("sk-acc-1") ? "from-acc-1" : "from-acc-2"
        res.writeHead(200, { "Content-Type": "application/json" })
        res.end(
          JSON.stringify({
            id: "cmpl-ok",
            object: "chat.completion",
            model: "mock-v256-model",
            choices: [{ index: 0, message: { role: "assistant", content: replyText }, finish_reason: "stop" }],
            usage: { prompt_tokens: 10, completion_tokens: 5, total_tokens: 15 },
          })
        )
      })
    })
    servers.push(upstream)
    await new Promise<void>((resolve) => upstream.listen(0, "127.0.0.1", () => resolve()))
    const addr = upstream.address()
    assert.ok(addr && typeof addr === "object")
    const baseUrl = `http://127.0.0.1:${addr.port}/v1`

    try {
      const acc1 = await bundle.accounts.createAccount({
        ownerUserId: null,
        isShared: true,
        provider: "openai",
        authType: "api_key",
        label: "Primary Acc",
        credentials: { apiKey: "sk-acc-1", baseUrl },
        proxyMode: "direct",
        models: ["mock-v256-model"],
        priority: 90,
        enabled: true,
      })
      const acc2 = await bundle.accounts.createAccount({
        ownerUserId: null,
        isShared: true,
        provider: "openai",
        authType: "api_key",
        label: "Backup Acc",
        credentials: { apiKey: "sk-acc-2", baseUrl },
        proxyMode: "direct",
        models: ["mock-v256-model"],
        priority: 50,
        enabled: true,
      })

      const auth = await bundle.authService.authenticateToken(env.adminApiKey)
      assert.ok(auth)

      // 1) Warm up session affinity on Primary Acc
      const first = await bundle.router.dispatchChat(
        auth,
        {
          model: "mock-v256-model",
          sessionId: "sess-affinity-test",
          messages: [{ role: "user", content: "hello" }],
        },
        "openai"
      )
      assert.equal(first.content, "from-acc-1")

      // 2) Start an in-flight request on Primary Acc, then disable Primary Acc mid-flight!
      delayAcc1 = true
      const inFlightPromise = bundle.router.dispatchChat(
        auth,
        {
          model: "mock-v256-model",
          sessionId: "sess-affinity-test",
          messages: [{ role: "user", content: "mid-flight disable" }],
        },
        "openai"
      )
      await acc1StartedPromise

      const disableRes = await bundle.app.inject({
        method: "PATCH",
        url: `/api/accounts/${acc1.id}`,
        headers: adminHeaders,
        payload: { enabled: false },
      })
      assert.equal(disableRes.statusCode, 200)

      // In-flight request MUST abort acc1 and immediately fail over to acc2!
      const failedOver = await inFlightPromise
      assert.equal(failedOver.content, "from-acc-2")

      // 3) Subsequent request with the same sessionId must NOT touch disabled acc1
      const beforeCount = seenKeys.length
      const nextRes = await bundle.router.dispatchChat(
        auth,
        {
          model: "mock-v256-model",
          sessionId: "sess-affinity-test",
          messages: [{ role: "user", content: "after disable" }],
        },
        "openai"
      )
      assert.equal(nextRes.content, "from-acc-2")
      assert.ok(seenKeys.slice(beforeCount).every((k) => k.includes("sk-acc-2")))

      // 4) Disabling the last remaining account makes requests fail immediately (no available account)
      await bundle.accounts.updateAccount(acc2.id, { enabled: false })
      await assert.rejects(
        () =>
          bundle.router.dispatchChat(
            auth,
            { model: "mock-v256-model", messages: [{ role: "user", content: "none left" }] },
            "openai"
          ),
        /модель|аккаунт|account|model|доступн/i
      )
    } finally {
      await bundle.close()
    }
  })

  it("2. User creation supports optional monthly token limits (0=unlimited, >0 enforced), optional API key expiration, and has zero RPM fields", async () => {
    const tmp = mkdtempSync(join(tmpdir(), "lg-v256-usr-"))
    tmpRoots.push(tmp)
    const env = makeEnv(tmp)
    const bundle = await createEngineServer(env)
    const adminHeaders = { Authorization: `Bearer ${env.adminApiKey}` }

    try {
      const futureIso = new Date(Date.now() + 30 * 24 * 60 * 60 * 1000).toISOString()
      const pastIso = new Date(Date.now() - 60_000).toISOString()

      // Create user with 10,000,000 monthly token limit and expiring initial key
      const createRes = await bundle.app.inject({
        method: "POST",
        url: "/api/users",
        headers: adminHeaders,
        payload: {
          username: "token_limited_user",
          quotas: {
            maxMonthlyTokens: 10_000_000,
            // Legacy RPM passed by old clients must be stripped
            maxRequestsPerMinute: 1,
          },
          initialKeyExpiresAt: futureIso,
        },
      })
      assert.equal(createRes.statusCode, 200)
      const created = createRes.json() as {
        user: { id: string; quotas: Record<string, unknown> }
        initialApiKey: { id: string; key: string; expiresAt: string | null }
      }
      assert.equal(created.user.quotas.maxMonthlyTokens, 10_000_000)
      assert.equal("maxRequestsPerMinute" in created.user.quotas, false)
      assert.equal(created.initialApiKey.expiresAt, futureIso)

      // Future-expiring key authenticates cleanly and /api/auth/me returns apiKeyExpiresAt + no RPM
      const meRes = await bundle.app.inject({
        method: "GET",
        url: "/api/auth/me",
        headers: { Authorization: `Bearer ${created.initialApiKey.key}` },
      })
      assert.equal(meRes.statusCode, 200)
      const meBody = meRes.json() as { user: { apiKeyExpiresAt: string | null; quotas: Record<string, unknown> } }
      assert.equal(meBody.user.apiKeyExpiresAt, futureIso)
      assert.equal("maxRequestsPerMinute" in meBody.user.quotas, false)

      // Even many rapid quota checks never trigger an RPM limit
      const userAuth = await bundle.authService.authenticateToken(created.initialApiKey.key)
      assert.ok(userAuth)
      for (let i = 0; i < 20; i++) {
        const chk = await bundle.authService.checkRateAndQuota(userAuth, "gpt-5", "openai")
        assert.equal(chk.allowed, true)
      }

      // Issue an already-expired key -> must be rejected with 401
      const expiredKeyRes = await bundle.app.inject({
        method: "POST",
        url: `/api/users/${created.user.id}/api-keys`,
        headers: adminHeaders,
        payload: { name: "Expired Key", expiresAt: pastIso },
      })
      assert.equal(expiredKeyRes.statusCode, 200)
      const expiredKey = (expiredKeyRes.json() as { key: string; expiresAt: string | null }).key
      const rejectedMe = await bundle.app.inject({
        method: "GET",
        url: "/api/auth/me",
        headers: { Authorization: `Bearer ${expiredKey}` },
      })
      assert.equal(rejectedMe.statusCode, 401)

      // Invalid expiresAt must return 400
      const invalidExpRes = await bundle.app.inject({
        method: "POST",
        url: `/api/users/${created.user.id}/api-keys`,
        headers: adminHeaders,
        payload: { name: "Bad Date", expiresAt: "not-a-date" },
      })
      assert.equal(invalidExpRes.statusCode, 400)

      // Simulate reaching 10,000,000 monthly tokens in request_logs -> checkRateAndQuota & router both reject!
      await bundle.database.execute(
        `INSERT INTO request_logs (
          id, timestamp, user_id, api_key_id, protocol, requested_model, resolved_model,
          provider, account_id, account_label, proxy_id, proxy_name, status_code,
          latency_ms, input_tokens, output_tokens, cached_tokens, estimated_cost_usd,
          cost_native, cost_currency, cost_source, retries, error_message
        ) VALUES (?, ?, ?, ?, 'openai', 'gpt-5', 'gpt-5', 'openai', NULL, '', NULL, 'direct', 200, 100, 6000000, 4000000, 0, 0, 0, 'USD', 'catalog', 0, '')`,
        ["log_v256_1", new Date().toISOString(), created.user.id, created.initialApiKey.id]
      )

      const blockedQuota = await bundle.authService.checkRateAndQuota(userAuth, "gpt-5", "openai")
      assert.equal(blockedQuota.allowed, false)
      assert.equal(blockedQuota.statusCode, 429)
      assert.match(blockedQuota.reason || "", /Monthly token quota reached/)

      // Router also enforces monthly token quota (covers Vanilla chat sessions too)
      await assert.rejects(
        () =>
          bundle.router.dispatchChat(
            userAuth,
            { model: "gpt-5", messages: [{ role: "user", content: "over quota" }] },
            "openai"
          ),
        /Monthly token quota reached/
      )

      // GET /api/users reports monthlyTokensUsed = 10_000_000 and expiresAt on keys
      const listRes = await bundle.app.inject({
        method: "GET",
        url: "/api/users",
        headers: adminHeaders,
      })
      assert.equal(listRes.statusCode, 200)
      const listed = (listRes.json() as {
        users: Array<{
          id: string
          monthlyTokensUsed: number
          quotas: Record<string, unknown>
          apiKeys: Array<{ id: string; expiresAt: string | null }>
        }>
      }).users.find((u) => u.id === created.user.id)
      assert.ok(listed)
      assert.equal(listed.monthlyTokensUsed, 10_000_000)
      assert.equal("maxRequestsPerMinute" in listed.quotas, false)
      assert.ok(listed.apiKeys.some((k) => k.expiresAt === futureIso))

      // Raising limit to 20,000,000 or setting 0 (unlimited) unblocks user immediately
      const patchUnlimited = await bundle.app.inject({
        method: "PATCH",
        url: `/api/users/${created.user.id}`,
        headers: adminHeaders,
        payload: { quotas: { maxMonthlyTokens: 0 } },
      })
      assert.equal(patchUnlimited.statusCode, 200)
      const refreshedAuth = await bundle.authService.authenticateToken(created.initialApiKey.key)
      assert.ok(refreshedAuth)
      const unblocked = await bundle.authService.checkRateAndQuota(refreshedAuth, "gpt-5", "openai")
      assert.equal(unblocked.allowed, true)
    } finally {
      await bundle.close()
    }
  })

  it("3. Aborted mid-stream request NEVER returns clean EOF / 200 OK, and runner never silently saves empty thought-only turns", async () => {
    const tmp = mkdtempSync(join(tmpdir(), "lg-v256-stream-"))
    tmpRoots.push(tmp)
    const env = makeEnv(tmp)
    const bundle = await createEngineServer(env)

    let firstChunkSent!: () => void
    const firstChunkPromise = new Promise<void>((resolve) => {
      firstChunkSent = resolve
    })

    const upstream = createServer((req, res) => {
      req.resume()
      req.on("end", () => {
        res.writeHead(200, {
          "Content-Type": "text/event-stream",
          "Cache-Control": "no-cache",
        })
        res.write(
          `data: ${JSON.stringify({
            id: "chatcmpl-stream",
            object: "chat.completion.chunk",
            model: "mock-stream-model",
            choices: [{ index: 0, delta: { reasoning_content: "Deep thinking paragraph 1..." }, finish_reason: null }],
          })}\n\n`
        )
        firstChunkSent()
        const timer = setTimeout(() => {
          if (!res.writableEnded) {
            res.write("data: [DONE]\n\n")
            res.end()
          }
        }, 10_000)
        req.on("close", () => clearTimeout(timer))
      })
    })
    servers.push(upstream)
    await new Promise<void>((resolve) => upstream.listen(0, "127.0.0.1", () => resolve()))
    const addr = upstream.address()
    assert.ok(addr && typeof addr === "object")

    try {
      await bundle.accounts.createAccount({
        ownerUserId: null,
        isShared: true,
        provider: "openai",
        authType: "api_key",
        label: "Stream Acc",
        credentials: { apiKey: "sk-stream-1", baseUrl: `http://127.0.0.1:${addr.port}/v1` },
        proxyMode: "direct",
        models: ["mock-stream-model"],
        priority: 90,
        enabled: true,
      })

      const auth = await bundle.authService.authenticateToken(env.adminApiKey)
      assert.ok(auth)
      const ac = new AbortController()
      const chunks: string[] = []
      const runStream = (async () => {
        for await (const chunk of bundle.router.dispatchChatStream(
          auth,
          { model: "mock-stream-model", messages: [{ role: "user", content: "think" }], stream: true },
          "openai",
          ac.signal
        )) {
          if (chunk.type === "thinking") chunks.push(chunk.delta)
        }
      })()

      await firstChunkPromise
      await new Promise((r) => setTimeout(r, 40))
      ac.abort(new Error("User stopped"))

      await assert.rejects(() => runStream, /abort|cancel|stopped/i)
      assert.ok(chunks.length >= 1)

      // Must NOT have logged a fake HTTP 200 for the aborted stream!
      const logs = await bundle.database.query<{ status_code: number }>(
        "SELECT status_code FROM request_logs WHERE requested_model = 'mock-stream-model'"
      )
      assert.equal(logs.filter((l) => l.status_code === 200).length, 0)
    } finally {
      await bundle.close()
    }
  })

  it("4. Extracts streaming reason/content/raw previews, exposes liveRun snapshot on GET /api/sessions/:id, and never poisons null proxy ping with LLM TTFT", async () => {
    // A. extractStreamingToolPreview extracts reason, partial unclosed code, and raw unrecognized buffer
    const partialWrite = `{"path":"src/botw_hooks.cpp","reason":"Implement 60fps VFR hook","content":"void hook() {\\n  int x = 1;\\n  return;`
    const p1 = extractStreamingToolPreview(partialWrite)
    assert.equal(p1.targetPreview, "src/botw_hooks.cpp")
    assert.equal(p1.reasonPreview, "Implement 60fps VFR hook")
    assert.ok(p1.contentPreview.includes("void hook()"))
    assert.ok(p1.contentPreview.includes("int x = 1;"))

    const unrecognized = `{"custom_payload": "working on binary offsets 0x969AD0`
    const p2 = extractStreamingToolPreview(unrecognized)
    assert.ok(p2.rawPreview.includes("0x969AD0"))

    // B. Proxy latency_ms stays null when preserveNetworkPing=true (never overwritten with 12s LLM TTFT)
    const tmp = mkdtempSync(join(tmpdir(), "lg-v256-live-"))
    tmpRoots.push(tmp)
    const env = makeEnv(tmp)
    const bundle = await createEngineServer(env)
    const adminHeaders = { Authorization: `Bearer ${env.adminApiKey}` }

    try {
      const prx = await bundle.proxies.addProxy({
        name: "CH Test Proxy",
        uri: "http://127.0.0.1:19999",
        country: "CH",
      })
      assert.equal(prx.latencyMs, null)
      await bundle.proxies.recordProxyOutcome(prx.id, "daily-cloudcode-pa.googleapis.com", {
        ok: true,
        statusCode: 200,
        latencyMs: 12_450,
        preserveNetworkPing: true,
      })
      const afterLlm = await bundle.proxies.getProxyById(prx.id)
      assert.ok(afterLlm)
      assert.equal(afterLlm.latencyMs, null)

      // Real network probe sets ping, and subsequent failed timeout probe does NOT overwrite it with 4500ms
      await bundle.proxies.recordProxyOutcome(prx.id, "__liveness__", {
        ok: true,
        statusCode: 200,
        latencyMs: 185,
      })
      await bundle.proxies.recordProxyOutcome(prx.id, "__liveness__", {
        ok: false,
        statusCode: 0,
        latencyMs: 4507,
        error: "timeout",
      })
      const afterFail = await bundle.proxies.getProxyById(prx.id)
      assert.equal(afterFail?.latencyMs, 185)

      // C. liveRun snapshot survives client reload / restart via GET /api/sessions/:id
      const auth = await bundle.authService.authenticateToken(env.adminApiKey)
      assert.ok(auth)
      const sess = await bundle.sessions.createSession(auth, { title: "Live Recovery Test" })

      // Simulate active run emitting stage + thinking + preparing tool call
      const activeRunsMap = (bundle.sessions as unknown as { activeRunIds: Map<string, string> }).activeRunIds
      activeRunsMap.set(sess.id, "run_live_1")
      const bus = (bundle.sessions as unknown as { bus: { publish: (ev: Record<string, unknown>) => void } }).bus
      bus.publish({
        type: "session.stage",
        userId: auth.userId,
        sessionId: sess.id,
        payload: { runId: "run_live_1", phase: "thinking", label: "Модель размышляет...", resolvedModel: "gemini-4-neon-xhigh" },
      })
      bus.publish({
        type: "session.thinking",
        userId: auth.userId,
        sessionId: sess.id,
        payload: { runId: "run_live_1", delta: "Analyzing offsets..." },
      })
      bus.publish({
        type: "session.tool_call",
        userId: auth.userId,
        sessionId: sess.id,
        payload: {
          runId: "run_live_1",
          toolCallId: "tc_live_1",
          name: "pc_write_file",
          args: { path: "botw_hooks.cpp", reason: "Write audio hook" },
          phase: "preparing",
          streamingChars: 1200,
          streamingLines: 40,
          targetPreview: "botw_hooks.cpp",
          reasonPreview: "Write audio hook",
          contentPreview: "void applyAudio() {}",
        },
      })

      const detailRes = await bundle.app.inject({
        method: "GET",
        url: `/api/sessions/${sess.id}?turns=6`,
        headers: adminHeaders,
      })
      assert.equal(detailRes.statusCode, 200)
      const detail = detailRes.json() as {
        liveRun: {
          runId: string
          streamingThinking: string
          stage: { phase: string; label: string } | null
          liveTools: Array<{ toolCallId: string; reasonPreview?: string; contentPreview?: string }>
        } | null
      }
      assert.ok(detail.liveRun)
      assert.equal(detail.liveRun.runId, "run_live_1")
      assert.equal(detail.liveRun.streamingThinking, "Analyzing offsets...")
      assert.equal(detail.liveRun.stage?.phase, "thinking")
      assert.equal(detail.liveRun.liveTools.length, 1)
      assert.equal(detail.liveRun.liveTools[0].reasonPreview, "Write audio hook")
      assert.equal(detail.liveRun.liveTools[0].contentPreview, "void applyAudio() {}")

      activeRunsMap.delete(sess.id)
      bus.publish({ type: "session.status", userId: auth.userId, sessionId: sess.id, payload: { status: "idle" } })
      assert.equal(bundle.sessions.getLiveRunSnapshot(sess.id), null)
    } finally {
      await bundle.close()
    }
  })
})
