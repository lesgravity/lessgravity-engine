import assert from "node:assert/strict"
import http from "node:http"
import net from "node:net"
import { mkdtempSync, rmSync } from "node:fs"
import { tmpdir } from "node:os"
import { join } from "node:path"
import { after, describe, it } from "node:test"
import WebSocket from "ws"
import { createEngineServer } from "../src/index.js"
import type { EngineEnv } from "../src/config/env.js"
import { EngineDatabase } from "../src/db/database.js"
import { EventBus } from "../src/events/bus.js"
import { GOOGLE_GEO_CACHE_KEY, ProxyManager, validateTunnelTarget } from "../src/network/proxy-manager.js"
import { getOAuthConfig } from "../src/providers/oauth.js"
import { CryptoVault } from "../src/security/crypto.js"

function makeTestEnv(dataDir: string): EngineEnv {
  return {
    host: "127.0.0.1",
    port: 0,
    publicUrl: "http://127.0.0.1:0",
    dataDir,
    sandboxRoot: join(dataDir, "workspaces"),
    webDistDir: join(dataDir, "no-web-dist"),
    adminApiKey: "test-tunnel-admin-key",
    encryptionSecret: "test-tunnel-secret",
    databaseUrl: "",
    singboxBin: "nonexistent-sing-box",
    xrayBin: "nonexistent-xray",
    singboxBasePort: 23900,
    defaultDohServers: ["https://1.1.1.1/dns-query"],
    forceIpv4: true,
    localDeploy: true,
    maxBodyMb: 10,
    logLevel: "silent",
    googleOAuthClientId: "",
    googleOAuthClientSecret: "",
  }
}

describe("Proxy Google GeoIP verification & /ws/proxy-tunnel", () => {
  const dirsToClean: string[] = []

  after(() => {
    for (const d of dirsToClean) {
      rmSync(d, { recursive: true, force: true })
    }
  })

  it("blocks private, loopback, internal hostnames and non-HTTP(S) ports in validateTunnelTarget", () => {
    const blockedCases: Array<[string, number]> = [
      ["127.0.0.1", 443],
      ["localhost", 443],
      ["sub.localhost", 443],
      ["10.0.0.1", 443],
      ["172.16.5.10", 443],
      ["192.168.1.1", 443],
      ["169.254.169.254", 80],
      ["100.64.0.1", 443],
      ["::1", 443],
      ["fc00::1", 443],
      ["fe80::1", 443],
      ["::ffff:127.0.0.1", 443],
      ["postgres", 443],
      ["db.internal", 443],
      ["printer.local", 443],
      ["accounts.google.com", 22],
      ["accounts.google.com", 5432],
      ["accounts.google.com", 8787],
      ["accounts.google.com", 20100],
      ["", 443],
      ["accounts.google.com/evil", 443],
    ]
    for (const [host, port] of blockedCases) {
      const res = validateTunnelTarget(host, port)
      assert.equal(res.ok, false, `Expected ${host}:${port} to be blocked`)
    }

    const allowedCases: Array<[string, number]> = [
      ["accounts.google.com", 443],
      ["antigravity.google", 443],
      ["claude.ai", 443],
      ["auth.openai.com", 443],
      ["github.com", 80],
      ["8.8.8.8", 443],
    ]
    for (const [host, port] of allowedCases) {
      const res = validateTunnelTarget(host, port)
      assert.equal(res.ok, true, `Expected ${host}:${port} to be allowed, got: ${res.reason}`)
    }
  })

  it("skips a Gemini-tagged proxy that Google classifies as hl=ru and picks a clean hl=en proxy", async () => {
    const dataDir = mkdtempSync(join(tmpdir(), "lg-google-geo-"))
    dirsToClean.push(dataDir)

    const env = makeTestEnv(dataDir)
    const db = await EngineDatabase.create(env)
    const vault = new CryptoVault(env.encryptionSecret)
    const bus = new EventBus()
    const proxies = new ProxyManager(env, db, vault, bus)

    await db.updateSettings({ autoProxyEnabled: true })

    // Add two HTTP proxies: Poland|Gemini gets +450 name bonus normally, Sweden does not
    const poland = await proxies.addProxy({
      uri: "http://127.0.0.1:29991",
      name: "🇵🇱 Польша 1 | Gemini",
      country: "PL",
    })
    const sweden = await proxies.addProxy({
      uri: "http://127.0.0.1:29992",
      name: "🇸🇪 Швеция 1",
      country: "SE",
    })

    let probeCalls = 0
    // Stub probeProxyGoogleGeo so test is deterministic and requires zero external network
    proxies.probeProxyGoogleGeo = async (proxy) => {
      probeCalls++
      if (proxy.id === poland.id) {
        return {
          ok: false,
          blocked: true,
          hl: "ru",
          latencyMs: 42,
          error: "Google определяет IP прокси как RU (hl=ru)",
        }
      }
      return {
        ok: true,
        blocked: false,
        hl: "en",
        latencyMs: 55,
      }
    }

    // Simulate a legacy HTTP 404 canary entry on Poland|Gemini (from runCanarySweep) —
    // resolveGoogleCleanRoute MUST NOT trust a 404 canary entry without `__google_geo__`!
    await proxies.recordProxyOutcome(poland.id, "daily-cloudcode-pa.googleapis.com", {
      ok: true,
      statusCode: 404,
      latencyMs: 120,
    })

    const first = await proxies.resolveGoogleCleanRoute({ preferredProxyMode: "auto" })
    assert.equal(first.mode, "proxy")
    assert.equal(first.proxy?.id, sweden.id)
    assert.equal(first.googleGeoVerified, true)
    assert.equal(first.googleHl, "en")

    // Verify Poland got domain-level cooldown on BOTH `__google_geo__` and `daily-cloudcode-pa.googleapis.com`
    // WITHOUT global health_status='blocked'
    const polandAfter = await proxies.getProxyById(poland.id)
    assert.ok(polandAfter)
    assert.equal(polandAfter.verifiedDomains[GOOGLE_GEO_CACHE_KEY]?.ok, false)
    assert.equal(polandAfter.verifiedDomains["daily-cloudcode-pa.googleapis.com"]?.ok, false)
    assert.ok(polandAfter.verifiedDomains["daily-cloudcode-pa.googleapis.com"]?.cooldownUntil)
    assert.notEqual(polandAfter.healthStatus, "blocked")

    // probeProxyCanary on daily-cloudcode-pa.googleapis.com MUST also use Google GeoIP (never overwrite with 404 ok!)
    const canaryRes = await proxies.probeProxyCanary(poland.id, "https://daily-cloudcode-pa.googleapis.com/")
    assert.equal(canaryRes.ok, false)
    assert.equal(canaryRes.statusCode, 451)
    const polandAfterCanary = await proxies.getProxyById(poland.id)
    assert.equal(polandAfterCanary?.verifiedDomains[GOOGLE_GEO_CACHE_KEY]?.ok, false)
    assert.equal(polandAfterCanary?.verifiedDomains["daily-cloudcode-pa.googleapis.com"]?.ok, false)

    // Second call should hit 30-min `__google_geo__` cache for Sweden with ZERO extra probe calls!
    const callsBeforeSecond = probeCalls
    const second = await proxies.resolveGoogleCleanRoute({ preferredProxyMode: "auto" })
    assert.equal(second.proxy?.id, sweden.id)
    assert.equal(second.googleGeoVerified, true)
    assert.equal(probeCalls, callsBeforeSecond)

    proxies.shutdown()
    await db.close()
  })

  it("authenticates, enforces SSRF checks, and relays binary traffic on /ws/proxy-tunnel", async () => {
    const dataDir = mkdtempSync(join(tmpdir(), "lg-ws-tunnel-"))
    dirsToClean.push(dataDir)

    // 1. Mock upstream echo server (simulates remote HTTPS target behind proxy)
    const echoServer = net.createServer((sock) => {
      sock.on("data", (chunk) => {
        sock.write(Buffer.concat([Buffer.from("ECHO:"), chunk]))
      })
    })
    await new Promise<void>((r) => echoServer.listen(0, "127.0.0.1", r))
    const echoPort = (echoServer.address() as net.AddressInfo).port

    // 2. Mock local HTTP CONNECT proxy (simulates sing-box/xray localPort)
    let lastConnectTarget = ""
    const mockProxy = http.createServer((_req, res) => {
      res.writeHead(405)
      res.end()
    })
    mockProxy.on("connect", (req, clientSocket, head) => {
      lastConnectTarget = req.url || ""
      const upstream = net.connect(echoPort, "127.0.0.1", () => {
        clientSocket.write("HTTP/1.1 200 Connection Established\r\n\r\n")
        if (head.length > 0) upstream.write(head)
        upstream.pipe(clientSocket)
        clientSocket.pipe(upstream)
      })
      upstream.on("error", () => clientSocket.destroy())
      clientSocket.on("error", () => upstream.destroy())
    })
    await new Promise<void>((r) => mockProxy.listen(0, "127.0.0.1", r))
    const proxyPort = (mockProxy.address() as net.AddressInfo).port

    const env = makeTestEnv(dataDir)
    const engine = await createEngineServer(env)
    await engine.app.listen({ host: "127.0.0.1", port: 0 })
    const addr = engine.app.server.address() as net.AddressInfo
    const wsBase = `ws://127.0.0.1:${addr.port}`

    try {
      const addedProxy = await engine.proxies.addProxy({
        uri: `http://127.0.0.1:${proxyPort}`,
        name: "Mock Sweden Node",
        country: "SE",
      })

      // (a) Unauthorized must be rejected with 4401
      const unauthCode = await new Promise<number>((resolveClose) => {
        const ws = new WebSocket(`${wsBase}/ws/proxy-tunnel?host=accounts.google.com&port=443`)
        ws.on("close", (code) => resolveClose(code))
      })
      assert.equal(unauthCode, 4401)

      // (b) SSRF target 127.0.0.1 must be rejected with 4403
      const ssrfCode = await new Promise<number>((resolveClose) => {
        const ws = new WebSocket(`${wsBase}/ws/proxy-tunnel?host=127.0.0.1&port=443`, {
          headers: { Authorization: `Bearer ${env.adminApiKey}` },
        })
        ws.on("close", (code) => resolveClose(code))
      })
      assert.equal(ssrfCode, 4403)

      // (c) Valid public target through specific proxy relays binary data cleanly
      const replyPayload = await new Promise<string>((resolveData, rejectData) => {
        const ws = new WebSocket(
          `${wsBase}/ws/proxy-tunnel?host=accounts.google.com&port=443&proxyMode=specific&proxyId=${encodeURIComponent(addedProxy.id)}`,
          { headers: { Authorization: `Bearer ${env.adminApiKey}` } }
        )
        let gotReady = false
        ws.on("message", (data, isBinary) => {
          if (!isBinary) {
            const msg = JSON.parse(data.toString("utf8")) as { type: string; proxyId?: string }
            assert.equal(msg.type, "ready")
            assert.equal(msg.proxyId, addedProxy.id)
            gotReady = true
            ws.send(Buffer.from("HELLO-OAUTH-TLS"))
          } else {
            assert.equal(gotReady, true)
            const text = Buffer.isBuffer(data) ? data.toString("utf8") : Buffer.from(data as ArrayBuffer).toString("utf8")
            ws.close()
            resolveData(text)
          }
        })
        ws.on("error", rejectData)
      })

      assert.equal(lastConnectTarget, "accounts.google.com:443")
      assert.equal(replyPayload, "ECHO:HELLO-OAUTH-TLS")
    } finally {
      await engine.close()
      mockProxy.close()
      echoServer.close()
    }
  })

  it("uses Gemini CLI OAuth client for Gemini, routes Gemini OAuth via Cloud Code PA (avoiding 403 scopes error), and supports plugin PKCE delegation", async () => {
    const agCfg = getOAuthConfig("antigravity")
    const gemCfg = getOAuthConfig("gemini")
    assert.ok(agCfg && gemCfg)
    assert.notEqual(agCfg.clientId, gemCfg.clientId)
    assert.ok(agCfg.clientId.startsWith("1071006060591-"))
    assert.ok(gemCfg.clientId.startsWith("681255809395-"))

    const dataDir = mkdtempSync(join(tmpdir(), "lg-gemini-cloudcode-"))
    dirsToClean.push(dataDir)

    const upstreamHits: string[] = []
    const mockCloudCode = http.createServer((req, res) => {
      const chunks: Buffer[] = []
      req.on("data", (c) => chunks.push(Buffer.from(c)))
      req.on("end", () => {
        upstreamHits.push(req.url || "")
        res.writeHead(200, { "Content-Type": "application/json" })
        if ((req.url || "").includes("loadCodeAssist")) {
          res.end(
            JSON.stringify({
              cloudaicompanionProject: "aicode-consumers",
              paidTier: { id: "g1-pro-tier", name: "Google AI Pro" },
            })
          )
          return
        }
        if ((req.url || "").includes("fetchAvailableModels")) {
          res.end(
            JSON.stringify({
              models: {
                "gemini-4-hydrogen-medium": {
                  displayName: "Gemini 4 Hydrogen (Medium)",
                  modelProvider: "MODEL_PROVIDER_GOOGLE",
                  quotaInfo: { remainingFraction: 0.98, resetTime: "2026-12-07T15:00:00Z" },
                },
                "claude-opus-5-5-high": {
                  displayName: "Claude Opus 5.5 (High)",
                  modelProvider: "MODEL_PROVIDER_ANTHROPIC",
                  quotaInfo: { remainingFraction: 1, resetTime: "2026-12-07T15:00:00Z" },
                },
              },
            })
          )
          return
        }
        if ((req.url || "").includes("retrieveUserQuotaSummary")) {
          res.end(
            JSON.stringify({
              groups: [
                {
                  displayName: "Gemini Models",
                  buckets: [{ window: "weekly", remainingFraction: 0.91, resetTime: "2026-12-14T00:00:00Z" }],
                },
                {
                  displayName: "Claude & GPT Models",
                  buckets: [{ window: "weekly", remainingFraction: 1, resetTime: "2026-12-14T00:00:00Z" }],
                },
              ],
            })
          )
          return
        }
        res.end(
          JSON.stringify({
            response: {
              candidates: [{ content: { role: "model", parts: [{ text: "gemini-oauth-ok" }] }, finishReason: "STOP" }],
              usageMetadata: { promptTokenCount: 8, candidatesTokenCount: 3 },
            },
          })
        )
      })
    })
    await new Promise<void>((r) => mockCloudCode.listen(0, "127.0.0.1", r))
    const ccPort = (mockCloudCode.address() as net.AddressInfo).port

    const env = makeTestEnv(dataDir)
    const engine = await createEngineServer(env)
    try {
      // 1) Create a Gemini OAuth account (no apiKey) pointed at mock Cloud Code PA
      const acc = await engine.accounts.createAccount({
        ownerUserId: null,
        isShared: true,
        provider: "gemini",
        authType: "oauth",
        label: "Gemini Pro OAuth",
        email: "user@example.com",
        tier: "pro",
        proxyMode: "direct",
        proxyId: null,
        models: [],
        credentials: {
          accessToken: "ya29.mock_gemini_oauth_token",
          refreshToken: "1//mock_refresh",
          baseUrl: `http://127.0.0.1:${ccPort}`,
        },
      })

      // Refresh must hit v1internal:fetchAvailableModels (NOT /v1beta/models!) and keep only Gemini models/groups
      const refreshed = await engine.accounts.refreshAccountQuotaAndModels(acc.id)
      assert.equal(refreshed.ok, true)
      assert.deepEqual(refreshed.discoveredModels, ["gemini-4-hydrogen-medium"])
      assert.equal(refreshed.account?.quota.subscriptionName, "Google AI Pro")
      assert.equal(refreshed.account?.quota.groups?.length, 1)
      assert.equal(refreshed.account?.quota.groups?.[0]?.id, "gemini")

      // Chat must invoke /v1internal:generateContent and unwrap { response: { candidates } }
      const chatRes = await engine.app.inject({
        method: "POST",
        url: "/v1/chat/completions",
        headers: { authorization: `Bearer ${env.adminApiKey}` },
        payload: { model: "gemini-4-hydrogen-medium", messages: [{ role: "user", content: "ping" }] },
      })
      assert.equal(chatRes.statusCode, 200)
      const chatJson = chatRes.json() as { choices: Array<{ message: { content: string } }> }
      assert.equal(chatJson.choices[0].message.content, "gemini-oauth-ok")
      assert.ok(upstreamHits.some((u) => u.includes("/v1internal:generateContent")))
      assert.ok(!upstreamHits.some((u) => u.includes("/v1beta/models")))

      // 2) Install a plugin that returns { delegateToEnginePkce: true } on /auth/login
      const inst = await engine.app.inject({
        method: "POST",
        url: "/api/plugins",
        headers: { authorization: `Bearer ${env.adminApiKey}` },
        payload: {
          name: "Hybrid Antigravity Plugin",
          scope: "global",
          files: {
            "lessgravity-plugin.json": JSON.stringify({
              name: "Hybrid Antigravity Plugin",
              version: "1.0",
              runtime: "server",
              capabilities: ["service", "routes"],
              permissions: ["routes:register"],
              engine: {
                entry: "server/index.mjs",
                service: { autoStart: true },
                routes: [{ method: "POST", path: "/auth/login", auth: "user" }],
              },
            }),
            "server/index.mjs": `
              export default {
                async onHttpRequest(req) {
                  if (req.path === "/auth/login") {
                    return { status: 200, body: { ok: true, delegateToEnginePkce: true } }
                  }
                  return { status: 404, body: {} }
                }
              }
            `,
          },
        },
      })
      assert.equal(inst.statusCode, 200)

      const startAg = await engine.app.inject({
        method: "POST",
        url: "/api/accounts/oauth/start",
        headers: { authorization: `Bearer ${env.adminApiKey}` },
        payload: { provider: "antigravity", isShared: true, proxyMode: "direct" },
      })
      assert.equal(startAg.statusCode, 200)
      const startAgJson = startAg.json() as { authUrl: string; callbackPort: number; authMode?: string }
      assert.equal(startAgJson.callbackPort, 51121)
      assert.notEqual(startAgJson.authMode, "plugin_auth_code")
      assert.ok(startAgJson.authUrl.includes("localhost%3A51121%2Foauth-callback"))
    } finally {
      await engine.close()
      mockCloudCode.close()
    }
  })
})
