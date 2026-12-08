import assert from "node:assert/strict"
import http from "node:http"
import net from "node:net"
import { mkdtempSync, rmSync } from "node:fs"
import { tmpdir } from "node:os"
import { join } from "node:path"
import { after, describe, it } from "node:test"
import type { EngineEnv } from "../src/config/env.js"
import { EngineDatabase } from "../src/db/database.js"
import { EventBus } from "../src/events/bus.js"
import { ProxyManager } from "../src/network/proxy-manager.js"
import { classifyDnsAnswer, SmartDnsUnlocker } from "../src/network/smart-dns.js"
import { AccountManager } from "../src/providers/accounts.js"
import { UpstreamHttpError } from "../src/providers/adapters.js"
import { OAuthManager, parseOAuthTokenError } from "../src/providers/oauth.js"
import { GatewayRouter } from "../src/providers/router.js"
import { CryptoVault } from "../src/security/crypto.js"

function makeTestEnv(dataDir: string): EngineEnv {
  return {
    host: "127.0.0.1",
    port: 0,
    publicUrl: "http://127.0.0.1:0",
    dataDir,
    sandboxRoot: join(dataDir, "workspaces"),
    webDistDir: join(dataDir, "no-web-dist"),
    adminApiKey: "test-auth-admin-key",
    adminKeySource: "env",
    encryptionSecret: "test-auth-secret",
    databaseUrl: "",
    singboxBin: "nonexistent-sing-box",
    xrayBin: "nonexistent-xray",
    singboxBasePort: 24950,
    defaultDohServers: ["https://1.1.1.1/dns-query"],
    forceIpv4: true,
    isLocalDeploy: true,
    maxBodyMb: 10,
    logLevel: "silent",
  }
}

describe("OAuth auto-refresh lifecycle & proxy failover regression suite", () => {
  const dirsToClean: string[] = []

  after(() => {
    for (const d of dirsToClean) {
      rmSync(d, { recursive: true, force: true })
    }
  })

  it("classifies permanent OAuth revocation vs transient errors accurately", () => {
    assert.equal(
      parseOAuthTokenError(JSON.stringify({ error: "invalid_grant", error_description: "Token has been expired or revoked." })).isPermanent,
      true
    )
    assert.equal(
      parseOAuthTokenError(JSON.stringify({ error: "temporarily_unavailable", error_description: "Try again" })).isPermanent,
      false
    )
    assert.equal(parseOAuthTokenError("<html>502 Bad Gateway</html>").isPermanent, false)
  })

  it("deduplicates concurrent OAuth refreshes (singleflight), preserves health on transient errors, and auto-heals expired_401 in maintainOAuthTokens()", async () => {
    const dataDir = mkdtempSync(join(tmpdir(), "lg-oauth-lifecycle-"))
    dirsToClean.push(dataDir)
    const env = makeTestEnv(dataDir)
    const db = await EngineDatabase.create(env)
    const vault = new CryptoVault(env.encryptionSecret)
    const bus = new EventBus()
    const proxies = new ProxyManager(env, db, vault, bus)
    const accounts = new AccountManager(db, vault, proxies, bus)
    const oauth = new OAuthManager(db, proxies, accounts)
    accounts.setTokenLifecycle((acc, opts) => oauth.ensureFreshAccountToken(acc, opts))

    let refreshMode: "ok" | "transient_503" | "invalid_grant" = "ok"
    let refreshCallCount = 0

    // Stub routedFetch + fetchTokenEndpoint path by intercepting proxies.routedFetch
    const origRoutedFetch = proxies.routedFetch.bind(proxies)
    proxies.routedFetch = async (url, options) => {
      if (url.includes("oauth2.googleapis.com/token")) {
        refreshCallCount++
        await new Promise((r) => setTimeout(r, 60))
        if (refreshMode === "transient_503") {
          return {
            response: new Response("service unavailable", { status: 503 }),
            route: { mode: "direct", proxy: null, effectiveProxyUrl: null, forceIpv4: true, dohEnabled: false, matchedRule: null },
            latencyMs: 20,
          }
        }
        if (refreshMode === "invalid_grant") {
          return {
            response: new Response(
              JSON.stringify({ error: "invalid_grant", error_description: "Token has been expired or revoked." }),
              { status: 400, headers: { "Content-Type": "application/json" } }
            ),
            route: { mode: "direct", proxy: null, effectiveProxyUrl: null, forceIpv4: true, dohEnabled: false, matchedRule: null },
            latencyMs: 20,
          }
        }
        return {
          response: new Response(
            JSON.stringify({
              access_token: `ya29.fresh-${refreshCallCount}`,
              expires_in: 3600,
              token_type: "Bearer",
            }),
            { status: 200, headers: { "Content-Type": "application/json" } }
          ),
          route: { mode: "direct", proxy: null, effectiveProxyUrl: null, forceIpv4: true, dohEnabled: false, matchedRule: null },
          latencyMs: 20,
        }
      }
      return origRoutedFetch(url, options)
    }

    try {
      const expiringSoonIso = new Date(Date.now() + 90_000).toISOString()
      const acc = await accounts.createAccount({
        ownerUserId: null,
        isShared: true,
        provider: "antigravity",
        authType: "oauth",
        label: "Test Antigravity",
        email: "user@example.com",
        credentials: {
          accessToken: "ya29.old-token",
          refreshToken: "1//valid-refresh-token",
          expiresAt: expiringSoonIso,
          projectId: "test-proj",
          pluginManaged: false,
        },
        models: ["gemini-4-hydrogen-medium"],
      })

      // 1) Singleflight: 4 concurrent ensureFreshAccountToken calls must hit token endpoint ONLY ONCE!
      const [r1, r2, r3, r4] = await Promise.all([
        oauth.ensureFreshAccountToken(acc),
        oauth.ensureFreshAccountToken(acc),
        oauth.ensureFreshAccountToken(acc),
        oauth.ensureFreshAccountToken(acc),
      ])
      assert.equal(refreshCallCount, 1)
      assert.equal(r1.status, "refreshed")
      assert.equal(r2.status, "refreshed")
      assert.equal(r3.account?.credentials.accessToken, "ya29.fresh-1")
      assert.equal(r4.account?.credentials.accessToken, "ya29.fresh-1")

      // 2) Fresh token should NOT trigger another network call when checked again without force
      const freshAcc = (await accounts.getById(acc.id))!
      const rFresh = await oauth.ensureFreshAccountToken(freshAcc)
      assert.equal(rFresh.status, "fresh")
      assert.equal(refreshCallCount, 1)

      // 3) Transient 503 during forced refresh must NOT mark account as expired_401!
      // Also stub globalThis.fetch so direct fallback also returns 503
      const origFetch = globalThis.fetch
      globalThis.fetch = (async () => new Response("upstream 503", { status: 503 })) as typeof fetch
      try {
        refreshMode = "transient_503"
        const rTransient = await oauth.ensureFreshAccountToken(freshAcc, { force: true })
        assert.equal(rTransient.status, "transient_error")
        const afterTransient = (await accounts.getById(acc.id))!
        assert.equal(afterTransient.healthStatus, "healthy")
      } finally {
        globalThis.fetch = origFetch
      }

      // 4) Background maintainOAuthTokens() must auto-heal an account stuck in expired_401 when refreshToken works!
      await accounts.updateAccount(acc.id, {
        healthStatus: "expired_401",
        lastError: "Old 401 before fix",
        credentials: { expiresAt: new Date(Date.now() - 60_000).toISOString() },
      })
      refreshMode = "ok"
      const callsBeforeHeal = refreshCallCount
      await accounts.maintainOAuthTokens()
      const healed = (await accounts.getById(acc.id))!
      assert.equal(healed.healthStatus, "healthy")
      assert.ok(healed.credentials.accessToken?.startsWith("ya29.fresh-"))
      assert.equal(refreshCallCount, callsBeforeHeal + 1)

      // 5) Permanent invalid_grant marks expired_401 and backs off subsequent maintainOAuthTokens() calls
      await accounts.updateAccount(acc.id, {
        credentials: { expiresAt: new Date(Date.now() - 60_000).toISOString() },
      })
      refreshMode = "invalid_grant"
      const origFetch2 = globalThis.fetch
      globalThis.fetch = (async () =>
        new Response(JSON.stringify({ error: "invalid_grant" }), { status: 400 })) as typeof fetch
      try {
        await accounts.maintainOAuthTokens()
        const revoked = (await accounts.getById(acc.id))!
        assert.equal(revoked.healthStatus, "expired_401")
        const callsAfterRevoke = refreshCallCount
        // Calling maintainOAuthTokens() again immediately must skip due to revocation backoff
        await accounts.maintainOAuthTokens()
        assert.equal(refreshCallCount, callsAfterRevoke)
      } finally {
        globalThis.fetch = origFetch2
      }
    } finally {
      proxies.shutdown()
      await db.close()
    }
  })

  it("refreshes Engine PKCE OAuth tokens on 401 EVEN WHEN an active Antigravity provider plugin is installed", async () => {
    const dataDir = mkdtempSync(join(tmpdir(), "lg-router-plugin-401-"))
    dirsToClean.push(dataDir)
    const env = makeTestEnv(dataDir)
    const db = await EngineDatabase.create(env)
    const vault = new CryptoVault(env.encryptionSecret)
    const bus = new EventBus()
    const proxies = new ProxyManager(env, db, vault, bus)
    const accounts = new AccountManager(db, vault, proxies, bus)
    const oauth = new OAuthManager(db, proxies, accounts)
    accounts.setTokenLifecycle((acc, opts) => oauth.ensureFreshAccountToken(acc, opts))
    const router = new GatewayRouter(db, accounts, oauth, proxies, bus)

    // Register a mock active plugin for provider "antigravity" — this previously caused
    // router.ts to set `isPluginManaged = true` and SKIP OAuth refresh on 401!
    const fakePluginRuntime = {
      findActiveProviderPluginForUserId: () => ({ id: "plg_fake_antigravity", name: "lessgravity-antigravity-fix" }),
      getProviderPluginMeta: () => ({ oauthMode: "engine_pkce" }),
      callPluginRoute: async () => ({ status: 200, json: {} }),
      runProviderBeforeRequest: async (_provider: string, req: unknown) => req,
      runProviderAfterResponse: async (_provider: string, res: unknown) => res,
    }
    router.setPluginRuntime(fakePluginRuntime as never)

    let tokenRefreshed = false
    let upstreamCalls = 0
    const origRoutedFetch = proxies.routedFetch.bind(proxies)
    proxies.routedFetch = async (url, options) => {
      if (url.includes("oauth2.googleapis.com/token")) {
        tokenRefreshed = true
        return {
          response: new Response(
            JSON.stringify({ access_token: "ya29.auto-refreshed-on-401", expires_in: 3600 }),
            { status: 200, headers: { "Content-Type": "application/json" } }
          ),
          route: { mode: "direct", proxy: null, effectiveProxyUrl: null, forceIpv4: true, dohEnabled: false, matchedRule: null },
          latencyMs: 15,
        }
      }
      if (url.includes("daily-cloudcode-pa.googleapis.com")) {
        upstreamCalls++
        const auth = String((options?.headers as Record<string, string>)?.Authorization || "")
        if (auth === "Bearer ya29.stale-but-unexpired") {
          return {
            response: new Response(JSON.stringify({ error: { code: 401, message: "UNAUTHENTICATED" } }), { status: 401 }),
            route: { mode: "direct", proxy: null, effectiveProxyUrl: null, forceIpv4: true, dohEnabled: false, matchedRule: null },
            latencyMs: 15,
          }
        }
        assert.equal(auth, "Bearer ya29.auto-refreshed-on-401")
        return {
          response: new Response(
            JSON.stringify({
              response: {
                candidates: [{ content: { parts: [{ text: "Hello after auto-refresh!" }] }, finishReason: "STOP" }],
                usageMetadata: { promptTokenCount: 5, candidatesTokenCount: 4 },
              },
            }),
            { status: 200, headers: { "Content-Type": "application/json" } }
          ),
          route: { mode: "direct", proxy: null, effectiveProxyUrl: null, forceIpv4: true, dohEnabled: false, matchedRule: null },
          latencyMs: 25,
        }
      }
      return origRoutedFetch(url, options)
    }

    try {
      await accounts.createAccount({
        ownerUserId: null,
        isShared: true,
        provider: "antigravity",
        authType: "oauth",
        label: "Artem PKCE",
        email: "artem@example.com",
        credentials: {
          accessToken: "ya29.stale-but-unexpired",
          refreshToken: "1//valid-pkce-refresh",
          expiresAt: new Date(Date.now() + 30 * 60_000).toISOString(),
          projectId: "proj-1",
          pluginManaged: false,
        },
        models: ["gemini-4-hydrogen-medium"],
      })

      const result = await router.dispatchChat(
        {
          userId: "admin",
          username: "admin",
          role: "admin",
          keyId: "test",
          scopes: ["*"],
          rateLimitRpm: 1000,
        },
        {
          model: "gemini-4-hydrogen-medium",
          messages: [{ role: "user", content: "Ping" }],
        },
        "openai"
      )

      assert.equal(tokenRefreshed, true)
      assert.equal(upstreamCalls, 2)
      assert.equal(result.content, "Hello after auto-refresh!")
    } finally {
      proxies.shutdown()
      await db.close()
    }
  })

  it("enforces exact single-stage timeout (no 2x HttpsProxyAgent doubling) and immediately cools down dead proxy on fail #1", async () => {
    const dataDir = mkdtempSync(join(tmpdir(), "lg-proxy-timeout-"))
    dirsToClean.push(dataDir)

    // Mock HTTP proxy that accepts TCP + replies 200 Connection Established (just like local xray inbound!),
    // then hangs forever on TLS handshake so we verify connectTimer is NOT prematurely cleared!
    const hangingProxy = net.createServer((socket) => {
      socket.once("data", () => {
        socket.write("HTTP/1.1 200 Connection Established\r\n\r\n")
        // Intentionally never complete TLS handshake!
      })
    })
    await new Promise<void>((r) => hangingProxy.listen(0, "127.0.0.1", r))
    const hangPort = (hangingProxy.address() as net.AddressInfo).port

    const env = makeTestEnv(dataDir)
    const db = await EngineDatabase.create(env)
    const vault = new CryptoVault(env.encryptionSecret)
    const bus = new EventBus()
    const proxies = new ProxyManager(env, db, vault, bus)

    try {
      const added = await proxies.addProxy({
        name: "Hanging Xray Sim",
        uri: `http://127.0.0.1:${hangPort}`,
      })

      const started = Date.now()
      await assert.rejects(
        () =>
          proxies.routedFetch("https://daily-cloudcode-pa.googleapis.com/v1internal:loadCodeAssist", {
            method: "POST",
            body: "{}",
            preferredProxyMode: "specific",
            preferredProxyId: added.id,
            timeoutMs: 900,
          }),
        /timeout|aborted|socket|hang/i
      )
      const elapsed = Date.now() - started
      // Must fail near ~900ms (single stage), NEVER ~1800ms+ (old 2x doubling bug)!
      assert.ok(elapsed < 1550, `Expected single-stage timeout < 1550ms, got ${elapsed}ms`)

      // Must IMMEDIATELY mark degraded + set cooldown on fail #1 (not wait for fail #3!)
      const afterFail = (await proxies.getProxyById(added.id))!
      assert.equal(afterFail.failCount, 1)
      assert.equal(afterFail.healthStatus, "degraded")
      assert.ok(afterFail.cooldownUntil && Date.parse(afterFail.cooldownUntil) > Date.now())
    } finally {
      proxies.shutdown()
      await db.close()
      hangingProxy.close()
    }
  })

  it("supports updateSubscription(), deduplicates sibling proxies by exit IP, and never misclassifies sibling Google /16 IPs as Smart-DNS substituted", async () => {
    const dataDir = mkdtempSync(join(tmpdir(), "lg-sub-exitip-"))
    dirsToClean.push(dataDir)

    const subServer = http.createServer((_req, res) => {
      res.writeHead(200, { "Content-Type": "text/plain" })
      res.end(
        [
          "http://127.0.0.1:29911#NL-Node-A",
          "http://127.0.0.1:29912#NL-Node-B",
        ].join("\n")
      )
    })
    await new Promise<void>((r) => subServer.listen(0, "127.0.0.1", r))
    const subPort = (subServer.address() as net.AddressInfo).port

    const env = makeTestEnv(dataDir)
    const db = await EngineDatabase.create(env)
    const vault = new CryptoVault(env.encryptionSecret)
    const bus = new EventBus()
    const proxies = new ProxyManager(env, db, vault, bus)

    try {
      const added = await proxies.addSubscription({
        name: "test-vpn",
        url: `http://127.0.0.1:${subPort}/sub`,
      })
      assert.equal(added.importedCount, 2)

      // Default autoUpdateMinutes is 30, and updateSubscription() updates it cleanly
      const listBefore = await proxies.listSubscriptions()
      assert.equal(listBefore[0].autoUpdateMinutes, 30)
      const updated = await proxies.updateSubscription(added.subscriptionId, { autoUpdateMinutes: 15 })
      assert.equal(updated?.autoUpdateMinutes, 15)

      // Exit-IP sibling propagation: penalizing Node A with shared exit IP 31.59.85.3 must also penalize Node B
      const all = await proxies.listProxies()
      const nodeA = all.find((p) => p.name === "NL-Node-A")!
      const nodeB = all.find((p) => p.name === "NL-Node-B")!
      proxies.noteProxyExitIp(nodeA.id, "31.59.85.3")
      proxies.noteProxyExitIp(nodeB.id, "31.59.85.3")
      await proxies.penalizeProxyGeoBlock(
        nodeA.id,
        "daily-cloudcode-pa.googleapis.com",
        400,
        120,
        "User location is not supported"
      )
      const nodeBAfter = (await proxies.getProxyById(nodeB.id))!
      assert.equal(nodeBAfter.verifiedDomains["daily-cloudcode-pa.googleapis.com"]?.ok, false)

      // Smart-DNS: sibling Google /16 (142.251.150.2) must classify as passthrough when Google authoritative prefixes are present
      const unlocker = new SmartDnsUnlocker()
      assert.equal(
        classifyDnsAnswer(["142.251.150.2"], ["172.217.113.4", "142.251.0.1"], []),
        "passthrough"
      )
      assert.equal(
        classifyDnsAnswer(["48.102.233.174"], ["172.217.113.4", "142.251.0.1"], []),
        "substituted"
      )
      // Verify UpstreamHttpError carries geoBlockExhausted flag cleanly
      const geoErr = new UpstreamHttpError(
        400,
        "User location is not supported",
        { mode: "direct", proxy: null, effectiveProxyUrl: null, forceIpv4: true, dohEnabled: false, matchedRule: null },
        undefined,
        { geoBlockExhausted: true, geoBlockedUniqueIps: 4 }
      )
      assert.equal(geoErr.geoBlockExhausted, true)
      assert.equal(geoErr.geoBlockedUniqueIps, 4)
      assert.ok(unlocker)
    } finally {
      proxies.shutdown()
      await db.close()
      subServer.close()
    }
  })

  it("stays strictly inside stickyCountry across retries, respects strictCountry lock in resolveRoute & pinStickyProxy, and enables direct Smart-DNS bypass", async () => {
    const dataDir = mkdtempSync(join(tmpdir(), "lg-country-sticky-"))
    dirsToClean.push(dataDir)
    const env = makeTestEnv(dataDir)
    const db = await EngineDatabase.create(env)
    const vault = new CryptoVault(env.encryptionSecret)
    const bus = new EventBus()
    const proxies = new ProxyManager(env, db, vault, bus)
    const accounts = new AccountManager(db, vault, proxies, bus)
    await db.updateSettings({ autoProxyEnabled: true })

    try {
      const pl1 = await proxies.addProxy({ name: "PL Node 1", uri: "http://127.0.0.1:29921", country: "PL" })
      const pl2 = await proxies.addProxy({ name: "PL Node 2", uri: "http://127.0.0.1:29922", country: "PL" })
      const fr1 = await proxies.addProxy({ name: "FR Node 1", uri: "http://127.0.0.1:29923", country: "FR" })
      // Make FR look healthier/faster than PL-2 to verify country-sticky fallback still chooses PL-2 first!
      await db.execute("UPDATE proxies SET health_status = 'healthy', latency_ms = 20 WHERE id = ?", [fr1.id])
      await db.execute("UPDATE proxies SET health_status = 'healthy', latency_ms = 250 WHERE id IN (?, ?)", [pl1.id, pl2.id])

      // 1) Even with excluded.size === 1 (PL-1 failed), stickyCountry="PL" MUST pick PL-2 instead of jumping to FR-1!
      const retryRoute = await proxies.resolveRoute(
        "https://daily-cloudcode-pa.googleapis.com/v1internal:generateContent",
        {
          preferredProxyMode: "auto",
          stickyProxyId: pl1.id,
          stickyCountry: "PL",
          excludeProxyIds: [pl1.id],
        }
      )
      assert.equal(retryRoute.proxy?.id, pl2.id)

      // 2) Even in regular "auto" ("🔒 1 страна · 1 прокси", strictCountry=false), once ALL PL nodes are
      // excluded and FR is NOT model-proven, resolveRoute MUST NOT hop randomly to FR!
      const exhaustedAuto = await proxies.resolveRoute(
        "https://daily-cloudcode-pa.googleapis.com/v1internal:generateContent",
        {
          preferredProxyMode: "auto",
          stickyProxyId: pl1.id,
          stickyCountry: "PL",
          excludeProxyIds: [pl1.id, pl2.id],
        }
      )
      assert.notEqual(exhaustedAuto.proxy?.id, fr1.id)

      // 2b) NEVER select a RU proxy for geo-restricted Google AI targets AND recover from corrupted stickyCountry="RU"!
      const ru1 = await proxies.addProxy({ name: "RU Node 1", uri: "http://127.0.0.1:29924", country: "RU" })
      await db.execute("UPDATE proxies SET health_status = 'healthy', latency_ms = 5 WHERE id = ?", [ru1.id])
      const noRuRoute = await proxies.resolveRoute(
        "https://daily-cloudcode-pa.googleapis.com/v1internal:generateContent",
        {
          preferredProxyMode: "pool",
          excludeProxyIds: [pl1.id, pl2.id, fr1.id],
        }
      )
      assert.notEqual(noRuRoute.proxy?.id, ru1.id)
      const recoverFromRu = await proxies.resolveRoute(
        "https://daily-cloudcode-pa.googleapis.com/v1internal:generateContent",
        {
          preferredProxyMode: "auto",
          stickyProxyId: ru1.id,
          stickyCountry: "RU",
        }
      )
      assert.notEqual(recoverFromRu.proxy?.id, ru1.id)
      assert.ok(recoverFromRu.proxy && recoverFromRu.proxy.country !== "RU")

      // 2c) With strictCountry=true and ALL PL nodes excluded, resolveRoute MUST NOT jump silently to FR-1!
      const exhaustedLocked = await proxies.resolveRoute(
        "https://daily-cloudcode-pa.googleapis.com/v1internal:generateContent",
        {
          preferredProxyMode: "auto",
          stickyProxyId: pl1.id,
          stickyCountry: "PL",
          strictCountry: true,
          excludeProxyIds: [pl1.id, pl2.id],
        }
      )
      assert.notEqual(exhaustedLocked.proxy?.id, fr1.id)

      // 3) pinStickyProxy MUST refuse RU proxies and MUST NOT overwrite a locked stickyCountry ("PL") with "FR"!
      const acc = await accounts.createAccount({
        ownerUserId: null,
        isShared: true,
        provider: "antigravity",
        authType: "oauth",
        label: "Country Locked Account",
        email: "locked@example.com",
        credentials: { accessToken: "ya29.test" },
        quota: {
          stickyCountry: "PL",
          stickyCountryLocked: true,
        },
      })
      assert.equal(acc.quota.stickyCountry, "PL")
      assert.equal(acc.quota.stickyCountryLocked, true)
      await accounts.pinStickyProxy(acc.id, { id: ru1.id, name: ru1.name, country: "RU" }, { provenByModel: true })
      assert.equal((await accounts.getById(acc.id))!.quota.stickyProxyId, null)
      await accounts.pinStickyProxy(acc.id, { id: fr1.id, name: fr1.name, country: "FR" }, { provenByModel: true })
      const afterForeignPin = (await accounts.getById(acc.id))!
      assert.equal(afterForeignPin.quota.stickyCountry, "PL")
      assert.equal(afterForeignPin.quota.stickyProxyId, null)

      // Pinning a proxy from the SAME locked country ("PL") works cleanly
      await accounts.pinStickyProxy(acc.id, { id: pl2.id, name: pl2.name, country: "PL" }, { provenByModel: true })
      const afterSameCountryPin = (await accounts.getById(acc.id))!
      assert.equal(afterSameCountryPin.quota.stickyCountry, "PL")
      assert.equal(afterSameCountryPin.quota.stickyProxyId, pl2.id)

      // 4) Direct mode ("Нет — напрямую без прокси") MUST pick up verified Smart-DNS substituted IPv4!
      const smart = (proxies as unknown as { smartDns: SmartDnsUnlocker }).smartDns
      smart.getCachedAddresses = (host: string) =>
        host.toLowerCase() === "daily-cloudcode-pa.googleapis.com" ? ["45.15.184.29"] : []
      const directRoute = await proxies.resolveRoute(
        "https://daily-cloudcode-pa.googleapis.com/v1internal:generateContent",
        { preferredProxyMode: "direct" }
      )
      assert.equal(directRoute.mode, "direct")
      assert.equal(directRoute.smartDnsIp, "45.15.184.29")
    } finally {
      proxies.shutdown()
      await db.close()
    }
  })
})
