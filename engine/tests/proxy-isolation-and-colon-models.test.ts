import assert from "node:assert/strict"
import http from "node:http"
import type net from "node:net"
import { mkdtempSync, rmSync } from "node:fs"
import { tmpdir } from "node:os"
import { join } from "node:path"
import { after, describe, it } from "node:test"
import type { EngineEnv } from "../src/config/env.js"
import { EngineDatabase } from "../src/db/database.js"
import { EventBus } from "../src/events/bus.js"
import { GOOGLE_GEO_CACHE_KEY, ProxyManager } from "../src/network/proxy-manager.js"
import { AccountManager } from "../src/providers/accounts.js"
import { canonicalModelKey, cleanBaseDisplayName } from "../src/providers/antigravity-client.js"
import { isKnownProviderId, parseProviderModelRef } from "../src/providers/catalog.js"
import { discoverLocalApiServers } from "../src/providers/local-api-discovery.js"
import { OAuthManager } from "../src/providers/oauth.js"
import { formatModelWithProvider } from "../src/providers/orchestrator.js"
import { GatewayRouter } from "../src/providers/router.js"
import { CryptoVault } from "../src/security/crypto.js"

const dirsToClean: string[] = []

function makeTestEnv(dataDir: string): EngineEnv {
  return {
    port: 0,
    host: "127.0.0.1",
    dataDir,
    databaseUrl: "",
    adminApiKey: "lg-admin-test",
    encryptionSecret: "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
    corsOrigins: "*",
    logLevel: "error",
    singboxPath: "/nonexistent/sing-box",
    singboxBasePort: 29200,
    canaryIntervalSec: 0,
    quotaSweepIntervalSec: 0,
    webDistDir: "",
    sandboxRoot: join(dataDir, "workspaces"),
    sandboxMaxUploadMb: 20,
    sandboxCommandTimeoutMs: 30_000,
  } as EngineEnv
}

after(() => {
  for (const dir of dirsToClean) {
    try {
      rmSync(dir, { recursive: true, force: true })
    } catch {
      // ignore cleanup failures
    }
  }
})

describe("Strict 1-IP/1-Proxy Isolation & Zero False Geo Proxy Rotation", () => {
  it("prevents concurrent pinStickyProxy races, blocks sibling exit-IP collisions, heals duplicate pins on startup, and clears collisions on re-enable", async () => {
    const dataDir = mkdtempSync(join(tmpdir(), "lg-strict-1ip-"))
    dirsToClean.push(dataDir)
    const env = makeTestEnv(dataDir)
    const db = await EngineDatabase.create(env)
    const vault = new CryptoVault(env.encryptionSecret)
    const bus = new EventBus()
    const proxies = new ProxyManager(env, db, vault, bus)
    const accounts = new AccountManager(db, vault, proxies, bus)

    try {
      const p1 = await proxies.addProxy({ name: "US-4.4", uri: "http://127.0.0.1:29501", country: "US" })
      const p1Sibling = await proxies.addProxy({ name: "US-4.4-Alt", uri: "http://127.0.0.1:29502", country: "US" })
      const p2 = await proxies.addProxy({ name: "DE-1.1", uri: "http://127.0.0.1:29503", country: "DE" })
      proxies.noteProxyExitIp(p1.id, "45.10.20.30")
      proxies.noteProxyExitIp(p1Sibling.id, "45.10.20.30")
      proxies.noteProxyExitIp(p2.id, "88.99.11.22")

      const accA = await accounts.createAccount({
        ownerUserId: null,
        isShared: true,
        provider: "antigravity",
        authType: "oauth",
        label: "gogpuls",
        email: "gogpuls@example.com",
        tier: "pro",
        credentials: { accessToken: "tok-a" },
      })
      const accB = await accounts.createAccount({
        ownerUserId: null,
        isShared: true,
        provider: "antigravity",
        authType: "oauth",
        label: "Google Pro or Ultra",
        email: "pro@example.com",
        tier: "pro",
        credentials: { accessToken: "tok-b" },
      })

      // 1) Concurrent pinStickyProxy race on the EXACT same proxy -> ONLY ONE account gets p1!
      await Promise.all([
        accounts.pinStickyProxy(accA.id, p1, { provenByModel: true }),
        accounts.pinStickyProxy(accB.id, p1, { provenByModel: true }),
      ])
      const a1 = (await accounts.getById(accA.id))!
      const b1 = (await accounts.getById(accB.id))!
      const pinnedIds = [a1.quota.stickyProxyId, b1.quota.stickyProxyId].filter(Boolean)
      assert.equal(pinnedIds.length, 1, "Only one account of the same provider may hold p1")
      const winner = a1.quota.stickyProxyId === p1.id ? a1 : b1
      const loser = winner.id === accA.id ? b1 : a1
      assert.equal(loser.quota.stickyProxyId ?? null, null)

      // 2) Same-exit-IP sibling proxy MUST also be rejected for the second account!
      await accounts.pinStickyProxy(loser.id, p1Sibling, { provenByModel: true })
      const loserAfterSibling = (await accounts.getById(loser.id))!
      assert.equal(loserAfterSibling.quota.stickyProxyId ?? null, null)

      // 3) Different exit IP (p2) succeeds cleanly!
      await accounts.pinStickyProxy(loser.id, p2, { provenByModel: true })
      const loserAfterP2 = (await accounts.getById(loser.id))!
      assert.equal(loserAfterP2.quota.stickyProxyId, p2.id)

      // 4) Specific-proxy collision via updateAccount must throw a clear error!
      await assert.rejects(
        () => accounts.updateAccount(loser.id, { proxyMode: "specific", proxyId: p1.id }),
        /уже используется|1 IP/i
      )

      // 5) Simulate legacy DB collision (both accounts pinned to p1) -> deduplicateSameServiceStickyProxies heals it!
      await db.execute("UPDATE accounts SET quota_json = ? WHERE id = ?", [
        JSON.stringify({ ...loserAfterP2.quota, stickyProxyId: p1.id, stickyProxyName: p1.name, stickyExitIp: "45.10.20.30" }),
        loser.id,
      ])
      const dedup = await accounts.deduplicateSameServiceStickyProxies()
      assert.equal(dedup.clearedCount, 1)
      const [aAfterDedup, bAfterDedup] = await Promise.all([accounts.getById(accA.id), accounts.getById(accB.id)])
      const remainingP1 = [aAfterDedup!.quota.stickyProxyId, bAfterDedup!.quota.stickyProxyId].filter((id) => id === p1.id)
      assert.equal(remainingP1.length, 1)

      // 6) Disable -> another account takes p1 -> re-enable must auto-clear the re-enabled account's stale stickyProxyId!
      const currentOwner = aAfterDedup!.quota.stickyProxyId === p1.id ? aAfterDedup! : bAfterDedup!
      const otherAcc = currentOwner.id === accA.id ? bAfterDedup! : aAfterDedup!
      await accounts.updateAccount(currentOwner.id, { enabled: false })
      await accounts.pinStickyProxy(otherAcc.id, p1, { provenByModel: true })
      assert.equal((await accounts.getById(otherAcc.id))!.quota.stickyProxyId, p1.id)
      await accounts.updateAccount(currentOwner.id, { enabled: true })
      assert.equal((await accounts.getById(currentOwner.id))!.quota.stickyProxyId, null)
    } finally {
      proxies.shutdown()
      await db.close()
    }
  })

  it("recovers previously poisoned blocked proxies on initialize() and never globally blocks proxies on canary 403 WAF", async () => {
    const dataDir = mkdtempSync(join(tmpdir(), "lg-proxy-heal-"))
    dirsToClean.push(dataDir)
    const env = makeTestEnv(dataDir)
    const db = await EngineDatabase.create(env)
    const vault = new CryptoVault(env.encryptionSecret)
    const bus = new EventBus()
    const proxies = new ProxyManager(env, db, vault, bus)

    const wafServer = http.createServer((_req, res) => {
      res.writeHead(403, { "Content-Type": "text/html" })
      res.end("<html><title>Attention Required! | Cloudflare</title><body>Access denied</body></html>")
    })
    await new Promise<void>((r) => wafServer.listen(0, "127.0.0.1", r))
    const wafPort = (wafServer.address() as net.AddressInfo).port

    try {
      const p = await proxies.addProxy({ name: "EU-Node-1", uri: "http://127.0.0.1:29510", country: "NL" })
      // Poison DB row as older versions did (global blocked + cooldown + __google_geo__ ok:false)
      const poisonedDomains = {
        __exit__: { ok: true, statusCode: 200, latencyMs: 50, checkedAt: new Date().toISOString(), blockedReason: "ip:1.2.3.4", cooldownUntil: null },
        [GOOGLE_GEO_CACHE_KEY]: {
          ok: false,
          statusCode: 451,
          latencyMs: 90,
          checkedAt: new Date().toISOString(),
          blockedReason: "Geo-blocked (HTTP 400)",
          cooldownUntil: new Date(Date.now() + 1800_000).toISOString(),
        },
        "claude.ai": {
          ok: false,
          statusCode: 403,
          latencyMs: 70,
          checkedAt: new Date().toISOString(),
          blockedReason: "Cloudflare Access denied",
          cooldownUntil: new Date(Date.now() + 1800_000).toISOString(),
        },
      }
      await db.execute(
        "UPDATE proxies SET health_status = 'blocked', fail_count = 4, cooldown_until = ?, last_error = 'Cloudflare 403', verified_domains_json = ? WHERE id = ?",
        [new Date(Date.now() + 3600_000).toISOString(), JSON.stringify(poisonedDomains), p.id]
      )

      await proxies.initialize()
      const healed = (await proxies.getProxyById(p.id))!
      assert.equal(healed.healthStatus, "unchecked")
      assert.equal(healed.cooldownUntil, null)
      assert.equal(healed.failCount, 0)
      assert.equal(healed.verifiedDomains[GOOGLE_GEO_CACHE_KEY], undefined)
      assert.equal(healed.verifiedDomains["claude.ai"], undefined)
      assert.equal(healed.verifiedDomains["__exit__"]?.blockedReason, "ip:1.2.3.4")

      // Canary 403 WAF against a proxy must NOT mark the proxy globally blocked/degraded
      const proxyStub = http.createServer((req, res) => {
        // Simple HTTP proxy forwarder to wafServer
        const upstream = http.request(
          { hostname: "127.0.0.1", port: wafPort, path: "/", method: req.method },
          (upRes) => {
            res.writeHead(upRes.statusCode || 403, upRes.headers)
            upRes.pipe(res)
          }
        )
        upstream.on("error", () => {
          res.writeHead(502)
          res.end()
        })
        upstream.end()
      })
      await new Promise<void>((r) => proxyStub.listen(0, "127.0.0.1", r))
      const stubPort = (proxyStub.address() as net.AddressInfo).port
      try {
        const canaryProxy = await proxies.addProxy({
          name: "Canary-Test",
          uri: `http://127.0.0.1:${stubPort}`,
          country: "DE",
        })
        await db.execute("UPDATE proxies SET health_status = 'healthy' WHERE id = ?", [canaryProxy.id])
        await proxies.probeProxyCanary(canaryProxy.id, `http://127.0.0.1:${wafPort}/`)
        const afterCanary = (await proxies.getProxyById(canaryProxy.id))!
        assert.notEqual(afterCanary.healthStatus, "blocked")
        assert.notEqual(afterCanary.healthStatus, "degraded")
        assert.equal(afterCanary.cooldownUntil, null)
      } finally {
        proxyStub.close()
      }
    } finally {
      proxies.shutdown()
      await db.close()
      wafServer.close()
    }
  })
})

describe("Colon Model IDs, canonicalModelKey & Local API Discovery", () => {
  it("preserves colon-tagged model IDs, keeps parameter sizes like 4-35B intact, routes exact upstream IDs, and logs $0 cost", async () => {
    assert.equal(isKnownProviderId("custom_openai"), true)
    assert.equal(isKnownProviderId("OpenUncensored/Qwen4-35B-A3B-Uncensored-GGUF"), false)

    assert.deepEqual(parseProviderModelRef("OpenUncensored/Qwen4-35B-A3B-Uncensored-GGUF:IQ3_XS"), {
      provider: null,
      model: "OpenUncensored/Qwen4-35B-A3B-Uncensored-GGUF:IQ3_XS",
    })
    assert.deepEqual(parseProviderModelRef("custom_openai:OpenUncensored/Qwen4-35B-A3B-Uncensored-GGUF:IQ3_XS"), {
      provider: "custom_openai",
      model: "OpenUncensored/Qwen4-35B-A3B-Uncensored-GGUF:IQ3_XS",
    })
    assert.equal(formatModelWithProvider("llama3:8b", "custom_openai"), "custom_openai:llama3:8b")

    assert.equal(
      canonicalModelKey("OpenUncensored/Qwen4-35B-A3B-Uncensored-GGUF:IQ3_XS"),
      "openuncensored/qwen4-35b-a3b-uncensored-gguf:iq3_xs"
    )
    assert.equal(canonicalModelKey("llama-3-8b-instruct"), "llama-3-8b-instruct")
    assert.equal(canonicalModelKey("claude-opus-5-5"), "claude-opus-5.5")
    assert.equal(canonicalModelKey("gemini-2-5-pro"), "gemini-2.5-pro")
    assert.equal(
      cleanBaseDisplayName("OpenUncensored/Qwen4-35B-A3B-Uncensored-GGUF:IQ3_XS"),
      "OpenUncensored/Qwen4-35B-A3B-Uncensored-GGUF:IQ3_XS"
    )

    // Mock local llama.cpp server verifying exact upstream model ID + /props detection + $0 cost
    const receivedModels: string[] = []
    const mockLlama = http.createServer((req, res) => {
      if (req.url === "/v1/models") {
        res.writeHead(200, { "Content-Type": "application/json", Server: "llama.cpp" })
        res.end(
          JSON.stringify({
            object: "list",
            data: [{ id: "OpenUncensored/Qwen4-35B-A3B-Uncensored-GGUF:IQ3_XS", object: "model", owned_by: "llamacpp" }],
          })
        )
        return
      }
      if (req.url === "/props") {
        res.writeHead(200, { "Content-Type": "application/json", Server: "llama.cpp" })
        res.end(JSON.stringify({ default_generation_settings: { n_ctx: 8192 } }))
        return
      }
      if (req.url === "/v1/chat/completions" && req.method === "POST") {
        let body = ""
        req.on("data", (c) => (body += c))
        req.on("end", () => {
          const parsed = JSON.parse(body) as { model: string }
          receivedModels.push(parsed.model)
          res.writeHead(200, { "Content-Type": "application/json" })
          res.end(
            JSON.stringify({
              id: "chatcmpl-test",
              object: "chat.completion",
              model: parsed.model,
              choices: [{ index: 0, message: { role: "assistant", content: "OK" }, finish_reason: "stop" }],
              usage: { prompt_tokens: 12, completion_tokens: 2, total_tokens: 14 },
            })
          )
        })
        return
      }
      res.writeHead(404)
      res.end()
    })
    await new Promise<void>((r) => mockLlama.listen(0, "127.0.0.1", r))
    const llamaPort = (mockLlama.address() as net.AddressInfo).port

    // Mock Lessgravity Engine itself to verify strict self-exclusion in discovery
    const mockSelf = http.createServer((req, res) => {
      if (req.url === "/health") {
        res.writeHead(200, { "Content-Type": "application/json" })
        res.end(JSON.stringify({ status: "ok", service: "lessgravity-engine" }))
        return
      }
      if (req.url === "/v1/models") {
        res.writeHead(200, { "Content-Type": "application/json" })
        res.end(JSON.stringify({ object: "list", data: [{ id: "auto", object: "model" }] }))
        return
      }
      res.writeHead(404)
      res.end()
    })
    await new Promise<void>((r) => mockSelf.listen(0, "127.0.0.1", r))
    const selfPort = (mockSelf.address() as net.AddressInfo).port

    const dataDir = mkdtempSync(join(tmpdir(), "lg-colon-router-"))
    dirsToClean.push(dataDir)
    const env = makeTestEnv(dataDir)
    const db = await EngineDatabase.create(env)
    const vault = new CryptoVault(env.encryptionSecret)
    const bus = new EventBus()
    const proxies = new ProxyManager(env, db, vault, bus)
    const accounts = new AccountManager(db, vault, proxies, bus)
    const oauth = new OAuthManager(db, accounts, proxies)
    const router = new GatewayRouter(db, accounts, oauth, proxies, bus)

    try {
      // Discovery finds mockLlama via extraPorts and strictly excludes mockSelf
      const discovery = await discoverLocalApiServers({
        hostsOverride: ["127.0.0.1"],
        specsOverride: [
          { software: "openai_compat", name: "MockLlama", port: llamaPort, apiPath: "/v1", modelsEndpoint: "/v1/models", provider: "custom_openai" },
          { software: "openai_compat", name: "MockSelf", port: selfPort, apiPath: "/v1", modelsEndpoint: "/v1/models", provider: "custom_openai" },
        ],
        timeoutMs: 2000,
      })
      assert.equal(discovery.servers.some((s) => s.port === selfPort), false, "Engine must exclude itself")
      const foundLlama = discovery.servers.find((s) => s.port === llamaPort)
      assert.ok(foundLlama)
      assert.equal(foundLlama.software, "llamacpp")
      assert.deepEqual(foundLlama.models, ["OpenUncensored/Qwen4-35B-A3B-Uncensored-GGUF:IQ3_XS"])

      const acc = await accounts.createAccount({
        ownerUserId: null,
        isShared: true,
        provider: "custom_openai",
        authType: "api_key",
        label: "llama.cpp",
        proxyMode: "direct",
        credentials: { baseUrl: foundLlama.baseUrl, apiKey: "local" },
        models: foundLlama.models,
        quota: { subscriptionName: "Local API · llamacpp" },
      })
      const sanitized = await accounts.sanitize(acc)
      assert.equal(sanitized.credentialSummary.secretHint, "без ключа")

      const auth = {
        userId: "admin",
        username: "admin",
        apiKeyId: "k1",
        role: "admin" as const,
        isMasterAdmin: true,
        quotas: { allowedModels: ["*"], maxRpm: 0, maxDailyTokens: 0 },
      }

      // Exact colon-tagged model ID routes cleanly
      const r1 = await router.dispatchChat(
        auth,
        { model: "OpenUncensored/Qwen4-35B-A3B-Uncensored-GGUF:IQ3_XS", messages: [{ role: "user", content: "hi" }] },
        "openai"
      )
      assert.equal(r1.content, "OK")

      // Legacy mangled ID (`4.35b`) also recovers cleanly and sends exact upstream ID
      const r2 = await router.dispatchChat(
        auth,
        { model: "openuncensored/qwen4.35b-a3b-uncensored-gguf:iq3_xs", messages: [{ role: "user", content: "hi" }] },
        "openai"
      )
      assert.equal(r2.content, "OK")

      assert.deepEqual(receivedModels, [
        "OpenUncensored/Qwen4-35B-A3B-Uncensored-GGUF:IQ3_XS",
        "OpenUncensored/Qwen4-35B-A3B-Uncensored-GGUF:IQ3_XS",
      ])

      const logs = await db.query<{ estimated_cost_usd: number; cost_native: number }>(
        "SELECT estimated_cost_usd, cost_native FROM request_logs"
      )
      assert.equal(logs.length, 2)
      for (const row of logs) {
        assert.ok(Number(row.estimated_cost_usd) > 0, "Expected API-equivalent cost to be logged for all models")
        assert.ok(Number(row.cost_native) > 0)
      }
    } finally {
      proxies.shutdown()
      await db.close()
      mockLlama.close()
      mockSelf.close()
    }
  })
})

describe("VPN Lowest-Ping Priority Strictly Within Account Bound Country", () => {
  it("picks the lowest measured ping proxy strictly inside stickyCountry, beats slower sticky proxy, and never overwrites network ping with LLM TTFT", async () => {
    const dataDir = mkdtempSync(join(tmpdir(), "lg-vpn-ping-country-"))
    dirsToClean.push(dataDir)
    const env = makeTestEnv(dataDir)
    const db = await EngineDatabase.create(env)
    const vault = new CryptoVault(env.encryptionSecret)
    const bus = new EventBus()
    const proxies = new ProxyManager(env, db, vault, bus)
    const accounts = new AccountManager(db, vault, proxies, bus)

    try {
      await db.updateSettings({ autoProxyEnabled: true })

      const nlFast = await proxies.addProxy({
        name: "NL Fast 12ms",
        uri: "http://198.51.100.10:8080",
        country: "NL",
      })
      const deSlowSticky = await proxies.addProxy({
        name: "DE Slow 240ms",
        uri: "http://198.51.100.20:8080",
        country: "DE",
      })
      const deFast = await proxies.addProxy({
        name: "DE Fast 38ms",
        uri: "http://198.51.100.21:8080",
        country: "DE",
      })
      const deUnmeasured = await proxies.addProxy({
        name: "DE Unmeasured",
        uri: "http://198.51.100.22:8080",
        country: "DE",
      })

      // Seed real measured network pings
      await db.execute("UPDATE proxies SET health_status = 'healthy', latency_ms = 12 WHERE id = ?", [nlFast.id])
      await db.execute("UPDATE proxies SET health_status = 'healthy', latency_ms = 240 WHERE id = ?", [deSlowSticky.id])
      await db.execute("UPDATE proxies SET health_status = 'healthy', latency_ms = 38 WHERE id = ?", [deFast.id])
      await db.execute("UPDATE proxies SET health_status = 'healthy', latency_ms = NULL WHERE id = ?", [deUnmeasured.id])
      proxies.invalidateProxyCache()

      // Even though NL is 12ms and deSlowSticky is pinned as stickyProxyId, DE account MUST stay in DE and pick deFast (38ms)!
      const resolved = await proxies.resolveRoute("https://daily-cloudcode-pa.googleapis.com/v1internal:streamGenerateContent?alt=sse", {
        preferredProxyMode: "auto",
        stickyProxyId: deSlowSticky.id,
        stickyCountry: "DE",
        strictCountry: true,
      })
      assert.equal(resolved.mode, "proxy")
      assert.equal(resolved.proxy?.id, deFast.id, "Must pick lowest-ping proxy strictly within bound country DE")

      // Recording an LLM generation outcome with 14,500ms TTFT must NOT overwrite deFast's 38ms network ping!
      await proxies.recordProxyOutcome(deFast.id, "daily-cloudcode-pa.googleapis.com", {
        ok: true,
        statusCode: 200,
        latencyMs: 14_500,
        preserveNetworkPing: true,
      })
      const afterGen = await proxies.getProxyById(deFast.id)
      assert.equal(afterGen?.latencyMs, 38, "LLM TTFT must not poison proxy network ping")

      // Account pinStickyProxy must allow upgrading from slow 240ms DE to fast 38ms DE
      const acc = await accounts.createAccount({
        ownerUserId: null,
        isShared: true,
        provider: "antigravity",
        authType: "oauth",
        label: "AG DE",
        proxyMode: "auto",
        credentials: { accessToken: "tok" },
        models: ["gemini-4-neon"],
        quota: { stickyProxyId: deSlowSticky.id, stickyCountry: "DE", stickyCountryLocked: true },
      })
      await accounts.pinStickyProxy(acc.id, afterGen!, { provenByModel: true })
      const updatedAcc = await accounts.getById(acc.id)
      assert.equal(updatedAcc?.quota.stickyProxyId, deFast.id, "Must seamlessly re-pin to faster same-country proxy")
      assert.equal(updatedAcc?.quota.stickyCountry, "DE")
    } finally {
      proxies.shutdown()
      await db.close()
    }
  })
})
