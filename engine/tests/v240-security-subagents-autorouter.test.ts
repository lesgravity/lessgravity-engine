import assert from "node:assert/strict"
import { mkdtempSync, rmSync } from "node:fs"
import { createServer } from "node:http"
import { tmpdir } from "node:os"
import { join } from "node:path"
import { after, describe, it } from "node:test"
import WebSocket from "ws"
import { compareTwoDigitVersions, ENGINE_VERSION } from "../src/config/version.js"
import { createEngineServer } from "../src/index.js"
import {
  detectCountryFromName,
  isAutoRouterProxy,
  parseProxyUri,
} from "../src/network/singbox.js"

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

describe("v2.40 VPN Auto-Router Avoidance, Live Subagent Chats & Regular-User RBAC Hardening", () => {
  it("1. Accurately detects VPN auto-routers and eliminates 2-letter country false positives", async () => {
    assert.ok(compareTwoDigitVersions(ENGINE_VERSION, "2.40") >= 0)

    // Country false-positive fixes ("EU", lowercase "in"/"at"/"it"/"de"/"us" inside English words)
    assert.equal(detectCountryFromName("EU-Germany Frankfurt"), "DE")
    assert.equal(detectCountryFromName("DE-Frankfurt-01"), "DE")
    assert.equal(detectCountryFromName("🇮🇳 India Mumbai"), "IN")
    assert.equal(detectCountryFromName("main-server-01"), "")
    assert.equal(detectCountryFromName("auto-login-gateway"), "")
    assert.equal(detectCountryFromName("fast-route-exit"), "")
    assert.equal(detectCountryFromName("EU Optimal Pool"), "")

    // Auto-router detection
    assert.equal(
      isAutoRouterProxy({ name: "⚡ Auto Best", country: "" }),
      true
    )
    assert.equal(
      isAutoRouterProxy({ name: "⚖️ Load Balancer Pool", country: "DE" }),
      true
    )
    assert.equal(
      isAutoRouterProxy({ name: "🌐 Select Fastest Region", country: "" }),
      true
    )
    assert.equal(
      isAutoRouterProxy({ name: "VLESS Node #3", country: "", subscriptionId: "sub_1" }),
      true
    )
    assert.equal(
      isAutoRouterProxy({ name: "🇩🇪 Germany 1", country: "DE" }),
      false
    )

    const parsedAuto = parseProxyUri(
      "vless://11111111-1111-1111-1111-111111111111@198.51.100.10:443?security=tls#⚡ Авто-выбор"
    )
    assert.equal(parsedAuto.country, "")

    const parsedDe = parseProxyUri(
      "vless://22222222-2222-2222-2222-222222222222@198.51.100.11:443?security=tls#🇩🇪 Germany 1"
    )
    assert.equal(parsedDe.country, "DE")

    // Live ProxyManager.resolveRoute() auto-router avoidance
    const dir = makeTempDir("lg-v240-autorouter-")
    const adminKey = "lg-v240-autorouter-admin"
    const bundle = await createEngineServer({
      port: 0,
      host: "127.0.0.1",
      dataDir: dir,
      sandboxRoot: join(dir, "workspaces"),
      adminApiKey: adminKey,
      encryptionSecret: "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
      logLevel: "silent",
      canaryIntervalSec: 0,
      quotaSweepIntervalSec: 0,
    })

    try {
      const settings = bundle.database.getSettings()
      assert.equal(settings.avoidAutoRouterProxies, true)
      assert.equal(settings.allowUserServerPlugins, false)
      assert.equal(settings.allowUserHarnesses, false)

      const autoProxy = await bundle.proxies.addProxy({
        uri: "socks5://198.51.100.10:1080#⚡ Auto Best",
      })
      const deProxy = await bundle.proxies.addProxy({
        uri: "socks5://198.51.100.11:1081#🇩🇪 Germany 1",
      })

      // Auto-router has LOWER latency (15ms) than Germany node (90ms), yet must be avoided by default
      await bundle.database.execute(
        "UPDATE proxies SET health_status = 'healthy', latency_ms = ? WHERE id = ?",
        [15, autoProxy.id]
      )
      await bundle.database.execute(
        "UPDATE proxies SET health_status = 'healthy', latency_ms = ? WHERE id = ?",
        [90, deProxy.id]
      )

      const routeWithAvoidance = await bundle.proxies.resolveRoute("https://api.openai.com/v1/chat/completions", {
        preferredProxyMode: "auto",
      })
      assert.equal(routeWithAvoidance.mode, "proxy")
      assert.equal(routeWithAvoidance.proxy?.id, deProxy.id)

      // Disabling Germany when an unchecked/slower Netherlands node is also available still avoids auto-router;
      // turning avoidAutoRouterProxies OFF lets the faster auto-router (15ms) win over 90ms Germany!
      const nlProxy = await bundle.proxies.addProxy({
        uri: "socks5://198.51.100.12:1082#🇳🇱 Netherlands 1",
      })
      await bundle.database.execute(
        "UPDATE proxies SET health_status = 'healthy', latency_ms = ? WHERE id = ?",
        [140, nlProxy.id]
      )
      await bundle.proxies.updateProxy(deProxy.id, { enabled: false })
      const routeAvoidedNlFallback = await bundle.proxies.resolveRoute(
        "https://api.openai.com/v1/chat/completions",
        { preferredProxyMode: "auto" }
      )
      assert.equal(routeAvoidedNlFallback.proxy?.id, nlProxy.id)
      const persistedAuto = await bundle.proxies.getProxyById(autoProxy.id)
      assert.equal(persistedAuto?.country, "")

      // Turning avoidAutoRouterProxies OFF permits faster auto-router selection
      await bundle.proxies.updateProxy(deProxy.id, { enabled: true })
      await bundle.database.updateSettings({ avoidAutoRouterProxies: false })
      const routeAllowed = await bundle.proxies.resolveRoute("https://api.openai.com/v1/chat/completions", {
        preferredProxyMode: "auto",
      })
      assert.equal(routeAllowed.mode, "proxy")
      assert.equal(routeAllowed.proxy?.id, autoProxy.id)
    } finally {
      await bundle.close()
    }
  })

  it("2. Streams & persists subagent chats, exposes /subagents APIs, supports /stop, and enforces session ownership", async () => {
    const dir = makeTempDir("lg-v240-subagents-")
    const adminKey = "lg-v240-sub-admin"
    let llmCall = 0
    let subagentDelayResolve: (() => void) | null = null

    const mockUpstream = createServer((req, res) => {
      let raw = ""
      req.on("data", (chunk) => (raw += chunk.toString("utf8")))
      req.on("end", async () => {
        const body = JSON.parse(raw || "{}") as {
          messages?: Array<{ role: string; content: string }>
        }
        llmCall++
        const sysMsg = body.messages?.find((m) => m.role === "system")?.content || ""
        const isSubagent = sysMsg.includes("YOUR_IDENTITY: subagentId=")

        res.writeHead(200, { "Content-Type": "text/event-stream" })
        if (isSubagent) {
          if (sysMsg.includes("SLOW_SUBAGENT_TASK")) {
            await new Promise<void>((resolve) => {
              subagentDelayResolve = resolve
              setTimeout(resolve, 4000)
            })
          }
          const deltaChunk = {
            id: `sub_${llmCall}`,
            choices: [
              {
                delta: {
                  reasoning_content: "Inspecting subagent target.",
                  content: "Subagent finished inspection.",
                },
                finish_reason: "stop",
              },
            ],
            usage: { prompt_tokens: 40, completion_tokens: 18 },
          }
          res.write(`data: ${JSON.stringify(deltaChunk)}\n\n`)
          res.write("data: [DONE]\n\n")
          res.end()
          return
        }

        if (llmCall === 1) {
          const delegateChunk = {
            id: "p1",
            choices: [
              {
                delta: {
                  tool_calls: [
                    {
                      index: 0,
                      id: "tc_del_1",
                      type: "function",
                      function: {
                        name: "agent_delegate",
                        arguments: JSON.stringify({
                          agent_name: "auditor",
                          role: "Code Auditor",
                          task: "Check workspace layout cleanly.",
                          readonly: true,
                        }),
                      },
                    },
                  ],
                },
                finish_reason: "tool_calls",
              },
            ],
          }
          res.write(`data: ${JSON.stringify(delegateChunk)}\n\n`)
          res.write("data: [DONE]\n\n")
          res.end()
        } else {
          const finalChunk = {
            id: `p_${llmCall}`,
            choices: [{ delta: { content: "Delegated audit complete." }, finish_reason: "stop" }],
            usage: { prompt_tokens: 90, completion_tokens: 10 },
          }
          res.write(`data: ${JSON.stringify(finalChunk)}\n\n`)
          res.write("data: [DONE]\n\n")
          res.end()
        }
      })
    })

    await new Promise<void>((r) => mockUpstream.listen(0, "127.0.0.1", r))
    const upstreamPort = (mockUpstream.address() as { port: number }).port

    const bundle = await createEngineServer({
      port: 0,
      host: "127.0.0.1",
      dataDir: dir,
      sandboxRoot: join(dir, "workspaces"),
      adminApiKey: adminKey,
      encryptionSecret: "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
      logLevel: "silent",
      canaryIntervalSec: 0,
      quotaSweepIntervalSec: 0,
    })

    const address = await bundle.app.listen({ port: 0, host: "127.0.0.1" })
    const wsBase = address.replace(/^http/, "ws")

    const aliceRes0 = await bundle.app.inject({
      method: "POST",
      url: "/api/users",
      headers: { authorization: `Bearer ${adminKey}` },
      payload: { username: "alice_sub", role: "user" },
    })
    const bobRes0 = await bundle.app.inject({
      method: "POST",
      url: "/api/users",
      headers: { authorization: `Bearer ${adminKey}` },
      payload: { username: "bob_sub", role: "user" },
    })
    const aliceKey = (aliceRes0.json() as { initialApiKey: { key: string } }).initialApiKey.key
    const bobKey = (bobRes0.json() as { initialApiKey: { key: string } }).initialApiKey.key

    const subEvents: Array<Record<string, unknown>> = []
    const ws = new WebSocket(`${wsBase}/ws/events`, {
      headers: { authorization: `Bearer ${aliceKey}` },
    })
    await new Promise<void>((resolve, reject) => {
      ws.on("open", () => resolve())
      ws.on("error", reject)
    })
    ws.on("message", (raw) => {
      try {
        const msg = JSON.parse(raw.toString("utf8")) as {
          type?: string
          payload?: Record<string, unknown>
        }
        if (msg.type === "session.subagent" && msg.payload) {
          subEvents.push(msg.payload)
        }
      } catch {
        // ignore parse errors
      }
    })

    try {
      await bundle.accounts.createAccount({
        ownerUserId: null,
        isShared: true,
        provider: "custom_openai",
        authType: "api_key",
        label: "Mock Subagent Upstream",
        tier: "payg",
        credentials: { apiKey: "mock-key", baseUrl: `http://127.0.0.1:${upstreamPort}/v1` },
        models: ["sub-gpt"],
      })

      const sessRes = await bundle.app.inject({
        method: "POST",
        url: "/api/sessions",
        headers: { authorization: `Bearer ${aliceKey}` },
        payload: { title: "Alice Subagent Session", model: "sub-gpt" },
      })
      assert.equal(sessRes.statusCode, 200)
      const sessionId = (sessRes.json() as { session: { id: string } }).session.id

      const msgRes = await bundle.app.inject({
        method: "POST",
        url: `/api/sessions/${sessionId}/messages`,
        headers: { authorization: `Bearer ${aliceKey}` },
        payload: { content: "Delegate audit" },
      })
      assert.equal(msgRes.statusCode, 200)

      for (let i = 0; i < 60; i++) {
        const s = await bundle.sessions.getSession(sessionId)
        if (s?.status === "idle") break
        await new Promise((r) => setTimeout(r, 50))
      }

      // Live streaming delta + started + entry + completed events must have fired
      assert.ok(subEvents.some((e) => e.status === "started"))
      assert.ok(subEvents.some((e) => e.status === "delta"))
      assert.ok(subEvents.some((e) => e.status === "entry"))
      assert.ok(subEvents.some((e) => e.status === "completed"))

      const fullSess = await bundle.app.inject({
        method: "GET",
        url: `/api/sessions/${sessionId}`,
        headers: { authorization: `Bearer ${aliceKey}` },
      })
      assert.equal(fullSess.statusCode, 200)
      const fullJson = fullSess.json() as {
        subagents: { runs: Array<{ subagentId: string; status: string; taskPreview?: string }> }
      }
      assert.ok(Array.isArray(fullJson.subagents?.runs))
      assert.equal(fullJson.subagents.runs.length, 1)
      const subId = fullJson.subagents.runs[0].subagentId
      assert.equal(fullJson.subagents.runs[0].status, "completed")

      const listRes = await bundle.app.inject({
        method: "GET",
        url: `/api/sessions/${sessionId}/subagents`,
        headers: { authorization: `Bearer ${aliceKey}` },
      })
      assert.equal(listRes.statusCode, 200)

      const detailRes = await bundle.app.inject({
        method: "GET",
        url: `/api/sessions/${sessionId}/subagents/${subId}`,
        headers: { authorization: `Bearer ${aliceKey}` },
      })
      assert.equal(detailRes.statusCode, 200)
      const detailJson = detailRes.json() as {
        run: {
          agentName: string
          summary?: string
          transcript: Array<{ role: string; content: string; thinking?: string }>
        }
      }
      assert.equal(detailJson.run.agentName, "auditor")
      assert.ok(detailJson.run.summary?.includes("Subagent finished inspection"))
      assert.ok(
        detailJson.run.transcript.some((e) => e.content.includes("Subagent finished inspection"))
      )

      // Cross-user isolation: Bob gets 403/404 on Alice's subagent endpoints
      const bobList = await bundle.app.inject({
        method: "GET",
        url: `/api/sessions/${sessionId}/subagents`,
        headers: { authorization: `Bearer ${bobKey}` },
      })
      assert.ok(bobList.statusCode === 403 || bobList.statusCode === 404)

      const bobDetail = await bundle.app.inject({
        method: "GET",
        url: `/api/sessions/${sessionId}/subagents/${subId}`,
        headers: { authorization: `Bearer ${bobKey}` },
      })
      assert.ok(bobDetail.statusCode === 403 || bobDetail.statusCode === 404)

      const bobStop = await bundle.app.inject({
        method: "POST",
        url: `/api/sessions/${sessionId}/subagents/${subId}/stop`,
        headers: { authorization: `Bearer ${bobKey}` },
      })
      assert.ok(bobStop.statusCode === 403 || bobStop.statusCode === 404)
    } finally {
      ws.close()
      if (subagentDelayResolve) subagentDelayResolve()
      await bundle.close()
      await new Promise<void>((r) => mockUpstream.close(() => r()))
    }
  })

  it("3. Enforces comprehensive regular-user RBAC & redaction across plugins, harnesses, proxies, accounts, settings & WS", async () => {
    const dir = makeTempDir("lg-v240-rbac-")
    const adminKey = "lg-v240-rbac-admin"

    const bundle = await createEngineServer({
      port: 0,
      host: "127.0.0.1",
      dataDir: dir,
      sandboxRoot: join(dir, "workspaces"),
      adminApiKey: adminKey,
      encryptionSecret: "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
      logLevel: "silent",
      canaryIntervalSec: 0,
      quotaSweepIntervalSec: 0,
    })

    const address = await bundle.app.listen({ port: 0, host: "127.0.0.1" })
    const wsBase = address.replace(/^http/, "ws")

    try {
      // Admin sets up shared secret account, global proxy, and shared local account
      const adminProxy = await bundle.proxies.addProxy({
        uri: "socks5://198.51.100.55:1080#🇩🇪 Admin Global Proxy",
        ownerUserId: null,
      })
      const sharedAcc = await bundle.accounts.createAccount({
        ownerUserId: null,
        isShared: true,
        provider: "anthropic",
        authType: "api_key",
        label: "Admin Personal Secret Key",
        email: "boss-private@example.com",
        tier: "max",
        credentials: { apiKey: "sk-ant-super-secret-admin-key-12345" },
        models: ["claude-sonnet-4-6"],
        proxyMode: "specific",
        proxyId: adminProxy.id,
      })
      const sharedLocalAcc = await bundle.accounts.createAccount({
        ownerUserId: null,
        isShared: true,
        provider: "custom_openai",
        authType: "api_key",
        label: "Shared Host Ollama",
        tier: "free",
        credentials: { apiKey: "admin-local-secret", baseUrl: "http://127.0.0.1:11434/v1" },
        models: ["qwen3:32b"],
      })

      // Create regular users Alice (permitted to add own accounts, NOT manage proxies) and Bob
      const aliceRes = await bundle.app.inject({
        method: "POST",
        url: "/api/users",
        headers: { authorization: `Bearer ${adminKey}` },
        payload: {
          username: "alice_rbac",
          role: "user",
          quotas: { canAddOwnAccounts: true, canManageOwnProxies: false },
        },
      })
      const aliceUserId = (aliceRes.json() as { user: { id: string } }).user.id
      const aliceKey = (aliceRes.json() as { initialApiKey: { key: string } }).initialApiKey.key

      const bobRes = await bundle.app.inject({
        method: "POST",
        url: "/api/users",
        headers: { authorization: `Bearer ${adminKey}` },
        payload: {
          username: "bob_rbac",
          role: "user",
          quotas: { canAddOwnAccounts: true, canManageOwnProxies: false },
        },
      })
      const bobKey = (bobRes.json() as { initialApiKey: { key: string } }).initialApiKey.key

      const gwKeyRes = await bundle.app.inject({
        method: "POST",
        url: `/api/users/${aliceUserId}/api-keys`,
        headers: { authorization: `Bearer ${adminKey}` },
        payload: { name: "Gateway Only Test Key", scopes: ["gateway_only"] },
      })
      const gwKey = (gwKeyRes.json() as { key: string }).key

      // A. Non-admin gets 403 installing server plugins or mutating server harnesses
      const serverPlugInstall = await bundle.app.inject({
        method: "POST",
        url: "/api/plugins",
        headers: { authorization: `Bearer ${aliceKey}` },
        payload: {
          runtime: "server",
          name: "Attempted Server Plugin",
          files: { "plugin.json": JSON.stringify({ name: "bad-srv", runtime: "server" }) },
        },
      })
      assert.equal(serverPlugInstall.statusCode, 403)

      const crossPlugInstall = await bundle.app.inject({
        method: "POST",
        url: "/api/plugins",
        headers: { authorization: `Bearer ${aliceKey}` },
        payload: {
          runtime: "cross-platform",
          name: "Attempted Cross Plugin",
          files: { "plugin.json": JSON.stringify({ name: "bad-xplat", runtime: "cross-platform" }) },
        },
      })
      assert.equal(crossPlugInstall.statusCode, 403)

      for (const harnessCall of [
        { method: "POST" as const, url: "/api/harnesses/claude-code/install", payload: { scope: "server" } },
        { method: "POST" as const, url: "/api/harnesses/claude-code/plugins/install-default", payload: {} },
        { method: "POST" as const, url: "/api/harnesses/claude-code/plugins/import-github", payload: { repo: "a/b" } },
        { method: "PATCH" as const, url: "/api/harnesses/claude-code/settings", payload: { executionTarget: "engine" } },
      ]) {
        const res = await bundle.app.inject({
          method: harnessCall.method,
          url: harnessCall.url,
          headers: { authorization: `Bearer ${aliceKey}` },
          payload: harnessCall.payload,
        })
        assert.equal(res.statusCode, 403, `${harnessCall.method} ${harnessCall.url} must return 403 for user`)
      }

      // B. Redacted read endpoints for regular users
      const settingsRes = await bundle.app.inject({
        method: "GET",
        url: "/api/settings",
        headers: { authorization: `Bearer ${aliceKey}` },
      })
      assert.equal(settingsRes.statusCode, 200)
      const settingsJson = settingsRes.json() as Record<string, unknown>
      assert.equal(settingsJson.canEdit, false)
      assert.equal(settingsJson.database, undefined)
      assert.equal(settingsJson.singbox, undefined)
      const pubSettings = settingsJson.settings as Record<string, unknown>
      assert.equal(pubSettings.dohServers, undefined)

      const meRes = await bundle.app.inject({
        method: "GET",
        url: "/api/auth/me",
        headers: { authorization: `Bearer ${aliceKey}` },
      })
      const meServer = (meRes.json() as { server: Record<string, unknown> }).server
      assert.equal(meServer.database, undefined)
      assert.equal(meServer.singbox, undefined)
      assert.equal(meServer.isLocalDeploy, undefined)

      const proxiesRes = await bundle.app.inject({
        method: "GET",
        url: "/api/proxies",
        headers: { authorization: `Bearer ${aliceKey}` },
      })
      const proxiesJson = proxiesRes.json() as Record<string, unknown>
      assert.deepEqual(proxiesJson.proxies, [])
      assert.deepEqual(proxiesJson.subscriptions, [])
      assert.equal(proxiesJson.bypassRules, undefined)
      assert.equal(proxiesJson.singbox, undefined)
      assert.equal(proxiesJson.subscriptionHwid, undefined)

      const updStatus = await bundle.app.inject({
        method: "GET",
        url: "/api/updates/status",
        headers: { authorization: `Bearer ${aliceKey}` },
      })
      const updJson = updStatus.json() as Record<string, unknown>
      assert.equal(updJson.dockerImage, undefined)
      assert.equal(updJson.bootId, undefined)
      assert.equal(updJson.serverAutoUpdatePolicy, undefined)

      const updProg = await bundle.app.inject({
        method: "GET",
        url: "/api/updates/server-progress",
        headers: { authorization: `Bearer ${aliceKey}` },
      })
      assert.deepEqual(updProg.json(), { serverVersion: ENGINE_VERSION })

      const harnessesRes = await bundle.app.inject({
        method: "GET",
        url: "/api/harnesses",
        headers: { authorization: `Bearer ${aliceKey}` },
      })
      assert.equal(harnessesRes.statusCode, 200)
      const harnessesList = (harnessesRes.json() as { harnesses: Array<Record<string, unknown>> }).harnesses
      for (const h of harnessesList) {
        assert.equal(h.binaryPath, null)
        assert.equal(h.configContent, undefined)
        const plugins = Array.isArray(h.plugins) ? (h.plugins as Array<Record<string, unknown>>) : []
        for (const pl of plugins) {
          assert.equal(pl.installPath || "", "")
        }
      }

      // C. Shared admin account credentials/email/proxy masked on GET /api/accounts & /stats
      const accsRes = await bundle.app.inject({
        method: "GET",
        url: "/api/accounts",
        headers: { authorization: `Bearer ${aliceKey}` },
      })
      const sharedView = (accsRes.json() as { accounts: Array<Record<string, unknown>> }).accounts.find(
        (a) => a.id === sharedAcc.id
      )!
      assert.ok(sharedView)
      assert.equal(sharedView.email, "")
      assert.notEqual(sharedView.label, "Admin Personal Secret Key")
      assert.equal(sharedView.proxyId, null)
      assert.equal((sharedView.credentialSummary as { secretHint: string }).secretHint, "")

      const statsRes = await bundle.app.inject({
        method: "GET",
        url: "/api/accounts/stats",
        headers: { authorization: `Bearer ${aliceKey}` },
      })
      const statsJson = statsRes.json() as { sweep?: unknown; accounts: Array<Record<string, unknown>> }
      assert.equal(statsJson.sweep, undefined)
      const sharedStat = statsJson.accounts.find((a) => a.id === sharedAcc.id)!
      assert.equal(sharedStat.email, "")

      // D. Alice blocked refreshing shared admin account or binding admin global proxy
      const refreshShared = await bundle.app.inject({
        method: "POST",
        url: `/api/accounts/${sharedAcc.id}/refresh`,
        headers: { authorization: `Bearer ${aliceKey}` },
      })
      assert.equal(refreshShared.statusCode, 403)

      const bindGlobalProxyPost = await bundle.app.inject({
        method: "POST",
        url: "/api/accounts",
        headers: { authorization: `Bearer ${aliceKey}` },
        payload: {
          provider: "openai",
          authType: "api_key",
          label: "Alice Key",
          proxyMode: "specific",
          proxyId: adminProxy.id,
          credentials: { apiKey: "sk-test" },
        },
      })
      assert.equal(bindGlobalProxyPost.statusCode, 403)

      const oauthBindProxy = await bundle.app.inject({
        method: "POST",
        url: "/api/accounts/oauth/start",
        headers: { authorization: `Bearer ${aliceKey}` },
        payload: { provider: "antigravity", proxyMode: "specific", proxyId: adminProxy.id },
      })
      assert.equal(oauthBindProxy.statusCode, 403)

      // E. Probe direct / DoH test / cross-user OAuth poll / projectId takeover / connect-local shared overwrite
      const probeDirect = await bundle.app.inject({
        method: "POST",
        url: "/api/proxies/direct/probe",
        headers: { authorization: `Bearer ${aliceKey}` },
        payload: {},
      })
      assert.equal(probeDirect.statusCode, 403)

      const dohTest = await bundle.app.inject({
        method: "POST",
        url: "/api/doh/test",
        headers: { authorization: `Bearer ${aliceKey}` },
        payload: { hostname: "api.openai.com" },
      })
      assert.equal(dohTest.statusCode, 403)

      // Bob creates a project; Alice tries attaching Bob's projectId via PATCH /api/sessions/:id -> 403
      const bobProj = await bundle.app.inject({
        method: "POST",
        url: "/api/projects",
        headers: { authorization: `Bearer ${bobKey}` },
        payload: { name: "Bob Secret Project", rootPath: join(dir, "bob-proj") },
      })
      const bobProjectId = (bobProj.json() as { project: { id: string } }).project.id

      const aliceSess = await bundle.app.inject({
        method: "POST",
        url: "/api/sessions",
        headers: { authorization: `Bearer ${aliceKey}` },
        payload: { title: "Alice Session" },
      })
      const aliceSessionId = (aliceSess.json() as { session: { id: string } }).session.id

      const patchHijack = await bundle.app.inject({
        method: "PATCH",
        url: `/api/sessions/${aliceSessionId}`,
        headers: { authorization: `Bearer ${aliceKey}` },
        payload: { projectId: bobProjectId },
      })
      assert.equal(patchHijack.statusCode, 403)

      // connect-local as Alice on exact same localhost URL must NOT overwrite admin's shared local account
      const aliceConnectLocal = await bundle.app.inject({
        method: "POST",
        url: "/api/accounts/connect-local",
        headers: { authorization: `Bearer ${aliceKey}` },
        payload: {
          baseUrl: "http://127.0.0.1:11434/v1",
          label: "Alice Ollama",
          apiKey: "alice-key",
          models: ["llama3.2"],
        },
      })
      assert.equal(aliceConnectLocal.statusCode, 200)
      const adminSharedStillIntact = await bundle.accounts.getById(sharedLocalAcc.id)
      assert.equal(adminSharedStillIntact?.ownerUserId, null)
      assert.equal(adminSharedStillIntact?.label, "Shared Host Ollama")
      assert.equal(adminSharedStillIntact?.credentials.apiKey, "admin-local-secret")

      // F. WS /ws/proxy-tunnel rejects gatewayOnly keys with 4403
      const wsCloseCode = await new Promise<number>((resolve) => {
        const ws = new WebSocket(`${wsBase}/ws/proxy-tunnel?host=example.com&port=443`, {
          headers: { authorization: `Bearer ${gwKey}` },
        })
        ws.on("close", (code) => resolve(code))
        ws.on("error", () => resolve(4403))
      })
      assert.equal(wsCloseCode, 4403)
    } finally {
      await bundle.close()
    }
  })
})
