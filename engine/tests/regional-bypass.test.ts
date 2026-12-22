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
import {
  GOOGLE_GEO_CACHE_KEY,
  GOOGLE_PROVEN_CACHE_KEY,
  ProxyManager,
  type ResolvedRoute,
} from "../src/network/proxy-manager.js"
import { parseProxyUri, parseSubscriptionPayload } from "../src/network/singbox.js"
import {
  buildDnsWireQuery,
  classifyDnsAnswer,
  isPublicUnicastIpv4,
  parseCustomSmartDnsServer,
  parseDnsWireARecords,
  SmartDnsUnlocker,
} from "../src/network/smart-dns.js"
import { AccountManager } from "../src/providers/accounts.js"
import { parseUpstreamError, UpstreamHttpError } from "../src/providers/adapters.js"
import { OAuthManager } from "../src/providers/oauth.js"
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
    adminApiKey: "test-bypass-admin-key",
    adminKeySource: "env",
    encryptionSecret: "test-bypass-secret",
    databaseUrl: "",
    singboxBin: "nonexistent-sing-box",
    xrayBin: "nonexistent-xray",
    singboxBasePort: 24900,
    defaultDohServers: ["https://1.1.1.1/dns-query"],
    forceIpv4: true,
    isLocalDeploy: true,
    maxBodyMb: 10,
    logLevel: "silent",
  }
}

describe("Regional bypass (Smart-DNS, Cloudflare exit-trace, proven routes & failover)", () => {
  const dirsToClean: string[] = []

  after(() => {
    for (const d of dirsToClean) {
      rmSync(d, { recursive: true, force: true })
    }
  })

  it("classifies Smart-DNS substituted vs passthrough/sibling answers and parses DNS wire A records", () => {
    // Passthrough: same /16 as honest reference (172.217.x.x)
    assert.equal(
      classifyDnsAnswer(["172.217.119.4"], ["172.217.113.4", "172.217.114.4"], ["46.29.165.153"]),
      "passthrough"
    )
    // Sibling: different Google /16 (142.250.x.x vs 172.217.x.x), NOT in provider's learned proxy /16
    assert.equal(
      classifyDnsAnswer(["142.250.185.10"], ["172.217.113.4"], ["46.29.165.153"]),
      "sibling"
    )
    // Substituted: matches provider's learned proxy /16 (46.29.x.x)
    assert.equal(
      classifyDnsAnswer(["46.29.165.200"], ["172.217.113.4"], ["46.29.165.153"]),
      "substituted"
    )
    // ISP DPI stub answers (8.6.112.0, 8.47.69.0) and 0.0.0.0 must be rejected as non-public/invalid
    assert.equal(isPublicUnicastIpv4("8.6.112.0"), false)
    assert.equal(isPublicUnicastIpv4("8.47.69.0"), false)
    assert.equal(isPublicUnicastIpv4("0.0.0.0"), false)
    assert.equal(isPublicUnicastIpv4("100.64.1.1"), false)
    assert.equal(isPublicUnicastIpv4("46.29.165.153"), true)

    // Custom Smart-DNS server formats (UDP, DoH, DoT)
    assert.deepEqual(parseCustomSmartDnsServer("77.88.8.8"), { kind: "udp", ip: "77.88.8.8" })
    assert.deepEqual(parseCustomSmartDnsServer("https://dns.dns-ai.ru/dns-query"), {
      kind: "doh",
      host: "dns.dns-ai.ru",
      path: "/dns-query",
    })
    assert.deepEqual(parseCustomSmartDnsServer("tls://dns.comss.one"), {
      kind: "dot",
      host: "dns.comss.one",
      port: 853,
    })
    assert.equal(parseCustomSmartDnsServer("127.0.0.1"), null)

    // Build RFC 1035 query and parse synthesized compressed A-record reply
    const q = buildDnsWireQuery("daily-cloudcode-pa.googleapis.com", 0x4242, 1)
    assert.equal(q.readUInt16BE(0), 0x4242)
    const header = Buffer.from(q.subarray(0, 12))
    header.writeUInt16BE(0x8180, 2) // QR=1, RD=1, RA=1, RCODE=0
    header.writeUInt16BE(1, 6) // ANCOUNT=1
    const answer = Buffer.from([
      0xc0, 0x0c, // pointer to question name
      0x00, 0x01, // TYPE A
      0x00, 0x01, // CLASS IN
      0x00, 0x00, 0x00, 0x3c, // TTL 60
      0x00, 0x04, // RDLENGTH 4
      46, 29, 165, 153,
    ])
    const reply = Buffer.concat([header, q.subarray(12), answer])
    assert.deepEqual(parseDnsWireARecords(reply), ["46.29.165.153"])

    // Feedback preserves region refusal and ranks proven ahead of unproven
    const unlocker = new SmartDnsUnlocker()
    const epMap = new Map([
      [
        "46.29.165.153",
        {
          ip: "46.29.165.153",
          provider: "dns-ai.ru",
          checkedAt: Date.now(),
          latencyMs: 120,
          reachable: true,
          refused: false,
          proven: false,
        },
      ],
      [
        "45.15.184.29",
        {
          ip: "45.15.184.29",
          provider: "dns-ai.ru",
          checkedAt: Date.now(),
          latencyMs: 300,
          reachable: true,
          refused: false,
          proven: false,
        },
      ],
    ])
    ;(unlocker as unknown as { hostEndpoints: Map<string, typeof epMap> }).hostEndpoints.set(
      "daily-cloudcode-pa.googleapis.com",
      epMap
    )
    assert.deepEqual(unlocker.getCachedAddresses("daily-cloudcode-pa.googleapis.com"), [
      "46.29.165.153",
      "45.15.184.29",
    ])
    // Slower endpoint becomes model-proven -> must outrank faster unproven endpoint
    unlocker.feedback("daily-cloudcode-pa.googleapis.com", "45.15.184.29", true)
    assert.deepEqual(unlocker.getCachedAddresses("daily-cloudcode-pa.googleapis.com"), [
      "45.15.184.29",
      "46.29.165.153",
    ])
    // Region refusal excludes endpoint immediately
    unlocker.feedback("daily-cloudcode-pa.googleapis.com", "45.15.184.29", false)
    assert.deepEqual(unlocker.getCachedAddresses("daily-cloudcode-pa.googleapis.com"), ["46.29.165.153"])
  })

  it("parses Xray v26 finalmask (fm) in VLESS URIs and Happ/Xray JSON array subscription payloads", () => {
    const fm = JSON.stringify({
      tcp: [{ type: "fragment", settings: { delays: ["0"], length: "10-20", packets: "tlshello" } }],
    })
    const vlessUri = `vless://11111111-2222-3333-4444-555555555555@31.59.86.243:443?encryption=none&flow=xtls-rprx-vision&type=tcp&security=reality&sni=d1-nl.cloud-cdn.xyz&fp=firefox&pbk=testPubKey&sid=abcd&fm=${encodeURIComponent(fm)}#%F0%9F%87%B3%F0%9F%87%B1%20%D0%9D%D0%B8%D0%B4%D0%B5%D1%80%D0%BB%D0%B0%D0%BD%D0%B4%D1%8B%201`
    const parsed = parseProxyUri(vlessUri)
    assert.equal(parsed.country, "NL")
    const stream = (parsed.xrayOutbound as { streamSettings?: Record<string, unknown> })?.streamSettings
    assert.ok(stream?.finalmask)
    assert.deepEqual(stream?.finalmask, JSON.parse(fm))

    // Happ / v2rayNG JSON array subscription format (prefers fragment20 outbound)
    const happJson = JSON.stringify([
      {
        remarks: "🇳🇱 Нидерланды 1",
        outbounds: [
          {
            tag: "proxy",
            protocol: "vless",
            settings: {
              vnext: [{ address: "31.59.86.243", port: 443, users: [{ id: "11111111-2222-3333-4444-555555555555", encryption: "none", flow: "xtls-rprx-vision" }] }],
            },
            streamSettings: {
              network: "tcp",
              security: "reality",
              realitySettings: { serverName: "d1-nl.cloud-cdn.xyz", publicKey: "pk", shortId: "01", fingerprint: "firefox" },
            },
          },
          {
            tag: "fragment20",
            protocol: "vless",
            settings: {
              vnext: [{ address: "31.59.86.195", port: 443, users: [{ id: "11111111-2222-3333-4444-555555555555", encryption: "none", flow: "xtls-rprx-vision" }] }],
            },
            streamSettings: {
              network: "tcp",
              security: "reality",
              realitySettings: { serverName: "d1-nl.cloud-cdn.xyz", publicKey: "pk", shortId: "01", fingerprint: "firefox" },
              finalmask: JSON.parse(fm),
            },
          },
        ],
      },
    ])
    const subNodes = parseSubscriptionPayload(happJson)
    assert.equal(subNodes.length, 1)
    assert.equal(subNodes[0].name, "🇳🇱 Нидерланды 1")
    assert.equal(subNodes[0].host, "31.59.86.195")
    assert.equal(subNodes[0].country, "NL")
    assert.deepEqual(
      (subNodes[0].xrayOutbound as { streamSettings?: Record<string, unknown> })?.streamSettings?.finalmask,
      JSON.parse(fm)
    )
  })

  it("preserves proxy IDs on subscription sync, fails over on region-400, migrates stickyProxyId to proven proxy, and never leaks to direct RU", async () => {
    const dataDir = mkdtempSync(join(tmpdir(), "lg-reg-bypass-"))
    dirsToClean.push(dataDir)

    // Mock subscription HTTP endpoint that rotates NL IP while keeping SE unchanged
    let subGeneration = 1
    const subServer = http.createServer((_req, res) => {
      res.writeHead(200, { "Content-Type": "text/plain" })
      if (subGeneration === 1) {
        res.end(
          [
            "http://127.0.0.1:29801#%F0%9F%87%B3%F0%9F%87%B1%204.3%20-%20%D0%9D%D0%B8%D0%B4%D0%B5%D1%80%D0%BB%D0%B0%D0%BD%D0%B4%D1%8B%2010.60/200.00%20GB",
            "http://127.0.0.1:29802#%F0%9F%87%B8%F0%9F%87%AA%203.5%20-%20%D0%A8%D0%B2%D0%B5%D1%86%D0%B8%D1%8F%2010.60/200.00%20GB",
          ].join("\n")
        )
      } else {
        // Traffic counter changed (17.43/200.00 GB) and NL port rotated 29801 -> 29811, while SE stayed 29802
        res.end(
          [
            "http://127.0.0.1:29811#%F0%9F%87%B3%F0%9F%87%B1%204.3%20-%20%D0%9D%D0%B8%D0%B4%D0%B5%D1%80%D0%BB%D0%B0%D0%BD%D0%B4%D1%8B%2017.43/200.00%20GB",
            "http://127.0.0.1:29802#%F0%9F%87%B8%F0%9F%87%AA%203.5%20-%20%D0%A8%D0%B2%D0%B5%D1%86%D0%B8%D1%8F%2017.43/200.00%20GB",
          ].join("\n")
        )
      }
    })
    await new Promise<void>((r) => subServer.listen(0, "127.0.0.1", r))
    const subPort = (subServer.address() as net.AddressInfo).port

    const env = makeTestEnv(dataDir)
    const db = await EngineDatabase.create(env)
    const vault = new CryptoVault(env.encryptionSecret)
    const bus = new EventBus()
    const proxies = new ProxyManager(env, db, vault, bus)
    const accounts = new AccountManager(db, vault, proxies, bus)
    await db.updateSettings({ autoProxyEnabled: true })

    try {
      const added = await proxies.addSubscription({
        name: "duckvpn-test",
        url: `http://127.0.0.1:${subPort}/sub`,
        autoUpdateMinutes: 60,
      })
      assert.equal(added.importedCount, 2)

      const initialList = await proxies.listProxies()
      const nlBefore = initialList.find((p) => p.name.includes("Нидерланды"))!
      const seBefore = initialList.find((p) => p.name.includes("Швеция"))!
      assert.ok(nlBefore && seBefore)

      // Mark SE as model-proven and NL as geo-blocked before sync
      await proxies.markProxyProven(seBefore.id, "daily-cloudcode-pa.googleapis.com", 180)
      await proxies.penalizeProxyGeoBlock(nlBefore.id, "daily-cloudcode-pa.googleapis.com", 400, 110, "User location is not supported")

      // Sync generation 2: BOTH proxy IDs must survive; SE keeps `__google_proven__`, NL resets cooldown because port changed!
      subGeneration = 2
      const synced2 = await proxies.syncSubscription(added.subscriptionId)
      assert.equal(synced2.importedCount, 2)

      const nlAfterSync = (await proxies.getProxyById(nlBefore.id))!
      const seAfterSync = (await proxies.getProxyById(seBefore.id))!
      assert.equal(nlAfterSync.port, 29811)
      assert.equal(nlAfterSync.verifiedDomains[GOOGLE_GEO_CACHE_KEY], undefined)
      assert.equal(seAfterSync.port, 29802)
      assert.equal(seAfterSync.verifiedDomains[GOOGLE_PROVEN_CACHE_KEY]?.ok, true)

      // Create an Antigravity account initially pinned to NL (unproven)
      const acc = await accounts.createAccount({
        ownerUserId: null,
        isShared: true,
        provider: "antigravity",
        authType: "oauth",
        label: "deepseekapi",
        email: "user@example.com",
        tier: "pro",
        quota: {
          stickyProxyId: nlBefore.id,
          stickyProxyName: nlAfterSync.name,
          stickyCountry: "NL",
        },
        credentials: { accessToken: "ya29.test", projectId: "aicode-consumers" },
      })

      // Simulate NL returning HTTP 400 User location is not supported -> regional errors MUST NOT ban/rotate healthy proxies!
      await proxies.penalizeProxyGeoBlock(
        nlBefore.id,
        "daily-cloudcode-pa.googleapis.com",
        400,
        95,
        "User location is not supported for the API use."
      )

      // 1) resolveRoute MUST keep the working stickyProxyId (NL) instead of unfairly rotating away on a regional error!
      const resolved = await proxies.resolveRoute(
        "https://daily-cloudcode-pa.googleapis.com/v1internal:streamGenerateContent?alt=sse",
        {
          preferredProxyMode: "auto",
          stickyProxyId: acc.quota.stickyProxyId,
          stickyCountry: acc.quota.stickyCountry,
        }
      )
      assert.equal(resolved.mode, "proxy")
      assert.equal(resolved.proxy?.id, nlBefore.id)

      // 2) In "auto" ("🔒 1 страна · 1 прокси"), pinStickyProxy MUST NOT hop countries (NL -> SE) while NL
      //    still has a live unique-IP proxy — EVEN when `provenByModel: true`! It migrates ONLY once NL has none.
      await accounts.pinStickyProxy(acc.id, seAfterSync, { provenByModel: true })
      const accStayedNl = (await accounts.getById(acc.id))!
      assert.equal(accStayedNl.quota.stickyProxyId, nlBefore.id)
      assert.equal(accStayedNl.quota.stickyCountry, "NL")

      await db.execute("UPDATE proxies SET health_status = 'degraded' WHERE id = ?", [nlBefore.id])
      await accounts.pinStickyProxy(acc.id, seAfterSync, { provenByModel: true })
      const accMigrated = (await accounts.getById(acc.id))!
      assert.equal(accMigrated.quota.stickyProxyId, seBefore.id)
      assert.equal(accMigrated.quota.stickyCountry, "SE")
      await db.execute("UPDATE proxies SET health_status = 'healthy' WHERE id = ?", [nlBefore.id])

      // 3) Even after geo error callbacks, proxies NEVER disappear onto raw Russian `direct`!
      proxies.smartDns.resolveSubstitutedAddresses = async () => []
      await proxies.penalizeProxyGeoBlock(seBefore.id, "daily-cloudcode-pa.googleapis.com", 400, 120, "temp bench")
      const fallbackRoute = await proxies.resolveRoute(
        "https://daily-cloudcode-pa.googleapis.com/v1internal:streamGenerateContent?alt=sse",
        { preferredProxyMode: "auto" }
      )
      assert.equal(fallbackRoute.mode, "proxy")
      assert.ok(fallbackRoute.proxy?.id === nlBefore.id || fallbackRoute.proxy?.id === seBefore.id)
    } finally {
      proxies.shutdown()
      await db.close()
      subServer.close()
    }
  })

  it("classifies 403 UNSUPPORTED_LOCATION as geo_block and extracts 403 VALIDATION_REQUIRED verification URL", () => {
    const dummyRoute = {
      mode: "proxy" as const,
      proxy: null,
      effectiveProxyUrl: null,
      forceIpv4: true,
      dohEnabled: false,
      matchedRule: null,
    }

    const onboardErr = new UpstreamHttpError(
      403,
      JSON.stringify({
        error: {
          code: 403,
          message: "Your current account is not eligible for Antigravity, because it is not currently available in your location.",
          status: "PERMISSION_DENIED",
          details: [{ reason: "UNSUPPORTED_LOCATION" }],
        },
      }),
      dummyRoute
    )
    const parsedGeo = parseUpstreamError(onboardErr)
    assert.equal(parsedGeo.kind, "geo_block")

    const verifyErr = new UpstreamHttpError(
      403,
      JSON.stringify({
        error: {
          code: 403,
          message: "Account verification required",
          status: "PERMISSION_DENIED",
          details: [
            {
              reason: "VALIDATION_REQUIRED",
              metadata: { validation_url: "https://accounts.google.com/signin/continue?sarp=1" },
            },
          ],
        },
      }),
      dummyRoute
    )
    const parsedVerify = parseUpstreamError(verifyErr)
    assert.equal(parsedVerify.kind, "forbidden_403")
    assert.ok(parsedVerify.shortReason.includes("VALIDATION_REQUIRED"))
    assert.ok(parsedVerify.shortReason.includes("https://accounts.google.com/signin/continue?sarp=1"))
  })

  it("accepts multi-/16 Smart-DNS egresses (sibling /16 outside Google blocks), ranks direct answers first, and tunnels CONNECT <smartDnsIp>:443 with authentic TLS SNI over the same proxy", async () => {
    // 1) SmartDnsUnlocker must accept a dedicated Cloud Code /16 (31.58.216.201) even when
    //    dns-ai.ru previously learned a different /16 (31.31.207.68) from chatgpt.com!
    const smart = new SmartDnsUnlocker()
    ;(
      smart as unknown as {
        learnedProxyIps: Map<string, { ips: Set<string>; updatedAt: number }>
      }
    ).learnedProxyIps.set("dns-ai.ru", { ips: new Set(["31.31.207.68"]), updatedAt: Date.now() })
    ;(
      smart as unknown as { queryReferenceIps: (domain: string) => Promise<string[]> }
    ).queryReferenceIps = async () => ["172.217.113.4", "142.250.0.1", "172.217.0.1"]
    let dnsRound = 0
    ;(
      smart as unknown as {
        askProvider: (slot: { name: string }, domain: string) => Promise<string[]>
      }
    ).askProvider = async (slot) => {
      if (slot.name === "dns-ai.ru") {
        dnsRound++
        return dnsRound === 1 ? ["31.58.216.201"] : ["31.58.216.202"]
      }
      return []
    }
    smart.probeSubstitutedEndpoint = async (_host, ip) => ({
      reachable: true,
      refused: false,
      latencyMs: ip === "31.58.216.201" ? 180 : 120,
    })

    const discovered = await smart.resolveSubstitutedAddresses("daily-cloudcode-pa.googleapis.com")
    assert.deepEqual(discovered, ["31.58.216.201"])

    // If 31.58.216.201 gets refused at generation time, forceRefresh immediately discovers rotated 31.58.216.202
    smart.feedback("daily-cloudcode-pa.googleapis.com", "31.58.216.201", false)
    const rotated = await smart.resolveSubstitutedAddresses("daily-cloudcode-pa.googleapis.com", ["31.58.216.201"], {
      forceRefresh: true,
    })
    assert.deepEqual(rotated, ["31.58.216.202"])

    // Direct answer strictly outranks faster borrowed cross-domain IP
    const epMap = (
      smart as unknown as {
        hostEndpoints: Map<
          string,
          Map<
            string,
            {
              ip: string
              provider: string
              checkedAt: number
              latencyMs: number
              reachable: boolean
              refused: boolean
              proven: boolean
              directAnswer?: boolean
            }
          >
        >
      }
    ).hostEndpoints.get("daily-cloudcode-pa.googleapis.com")!
    epMap.set("31.31.207.68", {
      ip: "31.31.207.68",
      provider: "dns-ai.ru",
      checkedAt: Date.now(),
      latencyMs: 10,
      reachable: true,
      refused: false,
      proven: false,
      directAnswer: false,
    })
    assert.equal(smart.getCachedAddresses("daily-cloudcode-pa.googleapis.com")[0], "31.58.216.202")

    // 2) Wire-level check: when route.mode === "proxy" && route.smartDnsIp is set, ProxyManager sends
    //    CONNECT <smartDnsIp>:443 through the user's proxy AND sets TLS SNI = daily-cloudcode-pa.googleapis.com!
    const netMod = await import("node:net")
    let observedConnectTarget = ""
    let observedTlsSni = ""
    const inspectProxy = netMod.createServer((socket) => {
      let phase: "connect" | "tls" = "connect"
      let buf = Buffer.alloc(0)
      socket.on("data", (chunk) => {
        buf = Buffer.concat([buf, chunk])
        if (phase === "connect") {
          const idx = buf.indexOf("\r\n\r\n")
          if (idx === -1) return
          const firstLine = buf.subarray(0, idx).toString("latin1").split("\r\n")[0] || ""
          observedConnectTarget = firstLine.split(" ")[1] || ""
          buf = buf.subarray(idx + 4)
          phase = "tls"
          socket.write("HTTP/1.1 200 Connection Established\r\n\r\n")
        }
        if (phase === "tls" && buf.length > 45) {
          const ascii = buf.toString("latin1")
          if (ascii.includes("generativelanguage.googleapis.com")) {
            observedTlsSni = "generativelanguage.googleapis.com"
          } else if (ascii.includes("daily-cloudcode-pa.googleapis.com")) {
            observedTlsSni = "daily-cloudcode-pa.googleapis.com"
          }
          socket.destroy()
        }
      })
    })
    await new Promise<void>((r) => inspectProxy.listen(0, "127.0.0.1", r))
    const inspectPort = (inspectProxy.address() as net.AddressInfo).port

    const dataDir = mkdtempSync(join(tmpdir(), "lg-smartdns-proxy-wire-"))
    dirsToClean.push(dataDir)
    const env = makeTestEnv(dataDir)
    const db = await EngineDatabase.create(env)
    const vault = new CryptoVault(env.encryptionSecret)
    const bus = new EventBus()
    const proxies = new ProxyManager(env, db, vault, bus)
    try {
      const p = await proxies.addProxy({ name: "EE Soda Test", uri: `http://127.0.0.1:${inspectPort}`, country: "EE" })
      await (
        proxies as unknown as {
          executeSingleRoutedFetch: (
            url: string,
            route: Record<string, unknown>,
            opts: Record<string, unknown>
          ) => Promise<unknown>
        }
      )
        .executeSingleRoutedFetch(
          "https://daily-cloudcode-pa.googleapis.com/v1internal:generateContent",
          {
            mode: "proxy",
            proxy: p,
            effectiveProxyUrl: `http://127.0.0.1:${inspectPort}`,
            forceIpv4: false,
            dohEnabled: false,
            matchedRule: null,
            smartDnsIp: "31.58.216.201",
          },
          { method: "POST", body: "{}", timeoutMs: 3000, skipRecordOutcome: true }
        )
        .catch(() => {})

      assert.equal(observedConnectTarget, "31.58.216.201:443")
      assert.equal(observedTlsSni, "daily-cloudcode-pa.googleapis.com")

      // 3) Wire-level check for proxy_carrier: CONNECT <smartDnsIp>:443 + TLS SNI = generativelanguage.googleapis.com!
      observedConnectTarget = ""
      observedTlsSni = ""
      await (
        proxies as unknown as {
          executeSingleRoutedFetch: (
            url: string,
            route: Record<string, unknown>,
            opts: Record<string, unknown>
          ) => Promise<unknown>
        }
      )
        .executeSingleRoutedFetch(
          "https://daily-cloudcode-pa.googleapis.com/v1internal:generateContent",
          {
            mode: "proxy",
            proxy: p,
            effectiveProxyUrl: `http://127.0.0.1:${inspectPort}`,
            forceIpv4: false,
            dohEnabled: false,
            matchedRule: null,
            smartDnsIp: "31.31.207.68",
            carrierSni: "generativelanguage.googleapis.com",
          },
          { method: "POST", body: "{}", timeoutMs: 3000, skipRecordOutcome: true }
        )
        .catch(() => {})

      assert.equal(observedConnectTarget, "31.31.207.68:443")
      assert.equal(observedTlsSni, "generativelanguage.googleapis.com")

      // 4) markProxyProven persists smart_dns:proxy_carrier and re-hydrates across restarts
      await proxies.markProxyProven(p.id, "daily-cloudcode-pa.googleapis.com", 420, {
        smartDnsBypass: "proxy_carrier",
      })
      const reloaded = await proxies.getProxyById(p.id)
      assert.equal(reloaded?.verifiedDomains[GOOGLE_PROVEN_CACHE_KEY]?.blockedReason, "smart_dns:proxy_carrier")
    } finally {
      proxies.shutdown()
      await db.close()
      inspectProxy.close()
    }
  })

  it("proactively uses Smart-DNS in direct (no-VPN) mode, never hops CH -> EE or poisons Smart-DNS on proxy TLS errors, and keeps geo-bypass statuses silent in GatewayRouter", async () => {
    const dataDir = mkdtempSync(join(tmpdir(), "lg-proactive-geo-"))
    dirsToClean.push(dataDir)
    const env = makeTestEnv(dataDir)
    const db = await EngineDatabase.create(env)
    const vault = new CryptoVault(env.encryptionSecret)
    const bus = new EventBus()
    const proxies = new ProxyManager(env, db, vault, bus)
    const accounts = new AccountManager(db, vault, proxies, bus)
    const oauth = new OAuthManager(env, db, accounts, proxies)
    const router = new GatewayRouter(db, accounts, oauth, proxies, bus)
    await db.updateSettings({ autoProxyEnabled: true, smartDnsBypassEnabled: true })

    try {
      // 1) warmGateHosts warms direct + carrier-SNI, and direct (no-VPN) mode proactively uses Smart-DNS on Attempt #1
      const warmed: string[] = []
      proxies.smartDns.resolveSubstitutedAddresses = async (host) => {
        warmed.push(`direct:${host}`)
        return ["191.217.212.117"]
      }
      proxies.smartDns.resolveCarrierSniAddresses = async (host, carrier) => {
        warmed.push(`carrier:${host}@${carrier}`)
        return ["31.31.207.68"]
      }
      await proxies.smartDns.warmGateHosts()
      assert.ok(warmed.includes("direct:daily-cloudcode-pa.googleapis.com"))
      assert.ok(warmed.includes("carrier:daily-cloudcode-pa.googleapis.com@generativelanguage.googleapis.com"))

      const attemptedRoutes: Array<{ mode: string; proxyId: string | null; smartDnsIp: string | null }> = []
      const pmAny = proxies as unknown as {
        executeSingleRoutedFetch: (
          url: string,
          route: { mode: string; proxy: { id: string; country: string; name: string } | null; smartDnsIp?: string | null },
          opts: Record<string, unknown>
        ) => Promise<{ response: Response; route: unknown; latencyMs: number }>
      }
      pmAny.executeSingleRoutedFetch = async (_url, route) => {
        attemptedRoutes.push({
          mode: route.mode,
          proxyId: route.proxy?.id || null,
          smartDnsIp: route.smartDnsIp || null,
        })
        return {
          response: new Response(JSON.stringify({ ok: true }), { status: 200 }),
          route,
          latencyMs: 120,
        }
      }
      const directRes = await proxies.routedFetch(
        "https://daily-cloudcode-pa.googleapis.com/v1internal:generateContent",
        { preferredProxyMode: "direct", method: "POST", body: "{}" }
      )
      assert.equal(directRes.response.status, 200)
      assert.equal(attemptedRoutes.length, 1)
      assert.equal(attemptedRoutes[0].mode, "direct")
      assert.equal(attemptedRoutes[0].smartDnsIp, "191.217.212.117")

      // 2) CH proxy whose proxy_smart TLS tunnel fails (like EU VPN -> RU Smart-DNS bad record mac) MUST:
      //    - NOT poison 191.217.212.117 in SmartDnsUnlocker
      //    - Immediately fall back in-place to direct_smart on 191.217.212.117 preserving CH proxy metadata
      //    - NEVER hop to EE proxy!
      const ch1 = await proxies.addProxy({ name: "CH Node 1", uri: "http://127.0.0.1:29951", country: "CH" })
      const ee1 = await proxies.addProxy({ name: "EE Node 1", uri: "http://127.0.0.1:29952", country: "EE" })
      await db.execute("UPDATE proxies SET health_status = 'healthy', latency_ms = 20 WHERE id IN (?, ?)", [ch1.id, ee1.id])

      const smartEndpoints = (
        proxies.smartDns as unknown as { hostEndpoints: Map<string, Map<string, Record<string, unknown>>> }
      ).hostEndpoints
      smartEndpoints.set(
        "daily-cloudcode-pa.googleapis.com",
        new Map([
          [
            "191.217.212.117",
            {
              ip: "191.217.212.117",
              provider: "dns-ai.ru",
              checkedAt: Date.now(),
              latencyMs: 150,
              reachable: true,
              refused: false,
              proven: true,
              directAnswer: true,
            },
          ],
        ])
      )

      attemptedRoutes.length = 0
      const progressMessages: string[] = []
      pmAny.executeSingleRoutedFetch = async (_url, route) => {
        attemptedRoutes.push({
          mode: route.mode,
          proxyId: route.proxy?.id || null,
          smartDnsIp: route.smartDnsIp || null,
        })
        if (route.mode === "proxy" && route.smartDnsIp === "191.217.212.117") {
          throw new Error("SSL routines:decryption failed or bad record mac")
        }
        return {
          response: new Response(JSON.stringify({ ok: true }), { status: 200 }),
          route,
          latencyMs: 140,
        }
      }
      const chRes = await proxies.routedFetch(
        "https://daily-cloudcode-pa.googleapis.com/v1internal:generateContent",
        {
          preferredProxyMode: "auto",
          stickyProxyId: ch1.id,
          stickyCountry: "CH",
          method: "POST",
          body: "{}",
          onProgress: (info) => progressMessages.push(info.message),
        }
      )
      assert.equal(chRes.response.status, 200)
      // Must preserve CH proxy metadata and NEVER touch EE proxy or emit noisy geo/proxy banners
      assert.equal(chRes.route.proxy?.id, ch1.id)
      assert.equal(attemptedRoutes.some((r) => r.proxyId === ee1.id), false)
      assert.equal(progressMessages.length, 0)
      // 191.217.212.117 must NOT be poisoned!
      assert.deepEqual(proxies.smartDns.getCachedAddresses("daily-cloudcode-pa.googleapis.com"), ["191.217.212.117"])

      // Follow-up request uses learned direct_smart on Attempt #1 (1 call total!)
      attemptedRoutes.length = 0
      const chFollowup = await proxies.routedFetch(
        "https://daily-cloudcode-pa.googleapis.com/v1internal:generateContent",
        {
          preferredProxyMode: "auto",
          stickyProxyId: ch1.id,
          stickyCountry: "CH",
          method: "POST",
          body: "{}",
        }
      )
      assert.equal(chFollowup.response.status, 200)
      assert.equal(attemptedRoutes.length, 1)
      assert.equal(attemptedRoutes[0].mode, "direct")
      assert.equal(attemptedRoutes[0].proxyId, ch1.id)
      assert.equal(attemptedRoutes[0].smartDnsIp, "191.217.212.117")

      // 3) GatewayRouter stops rotating same-provider Antigravity accounts on geo_block AND emits zero geo stage banners
      const ag1 = await accounts.createAccount({
        ownerUserId: null,
        isShared: true,
        provider: "antigravity",
        authType: "oauth",
        label: "AG-One",
        email: "ag1@example.com",
        credentials: { accessToken: "ya29.1", projectId: "proj-1" },
        models: ["gemini-helium"],
        proxyMode: "direct",
      })
      const ag2 = await accounts.createAccount({
        ownerUserId: null,
        isShared: true,
        provider: "antigravity",
        authType: "oauth",
        label: "AG-Two",
        email: "ag2@example.com",
        credentials: { accessToken: "ya29.2", projectId: "proj-2" },
        models: ["gemini-helium"],
        proxyMode: "direct",
      })
      assert.ok(ag1.id && ag2.id)

      let geoFetchCalls = 0
      proxies.routedFetch = async () => {
        geoFetchCalls++
        return {
          response: new Response(
            JSON.stringify({ error: { code: 400, message: "User location is not supported for the API use." } }),
            { status: 400, headers: { "content-type": "application/json" } }
          ),
          route: {
            mode: "direct",
            proxy: null,
            effectiveProxyUrl: null,
            forceIpv4: true,
            dohEnabled: false,
            matchedRule: null,
          },
          latencyMs: 50,
        }
      }

      const stageLabels: string[] = []
      await assert.rejects(
        async () => {
          const gen = router.dispatchChatStream(
            { userId: "admin", role: "admin", apiKeyId: null },
            { model: "gemini-helium", messages: [{ role: "user", content: "hi" }], stream: true },
            "openai",
            undefined,
            (s) => stageLabels.push(s.label)
          )
          for await (const _chunk of gen) {
            // consume
          }
        },
        /геоблок|локац|location/i
      )
      // Must rotate cleanly to AG-Two instead of aborting prematurely on the first account's geo_block!
      assert.equal(geoFetchCalls, 2)
      // Must emit ZERO noisy geo-block / Smart-DNS / proxy-switch status labels!
      assert.equal(
        stageLabels.some((l) => /геоблок|smart-dns|carrier-sni|переключени|резервных узлов/i.test(l)),
        false,
        `Unexpected noisy stage labels: ${JSON.stringify(stageLabels)}`
      )
    } finally {
      proxies.shutdown()
      await db.close()
    }
  })

  it("resolves live Smart-DNS IPs immediately without waiting for dead sibling IPs, separates transport_error vs geo_refused, preserves generation timeoutMs, and ignores user aborts on proxy health", async () => {
    // 1. Per-IP early resolve: 1 fast live IP + 3 slow dead IPs -> must resolve in < 700ms (not 2200ms!)
    const unlocker = new SmartDnsUnlocker()
    const uAny = unlocker as unknown as {
      getProviders: () => Array<{ name: string; server: { kind: "doh"; host: string; path: string } }>
      askProvider: (slot: unknown, domain: string) => Promise<string[]>
      queryReferenceIps: (domain: string) => Promise<string[]>
      probeSubstitutedEndpoint: (host: string, ip: string, timeoutMs?: number) => Promise<{
        reachable: boolean
        refused: boolean
        latencyMs: number
      }>
      hostEndpoints: Map<string, Map<string, { refused?: boolean; transportBenchedUntil?: number }>>
    }
    uAny.getProviders = () => [
      { name: "geohide.ru", server: { kind: "doh", host: "dns.geohide.ru", path: "/dns-query" } },
    ]
    uAny.queryReferenceIps = async () => ["172.217.116.4"]
    uAny.askProvider = async () => ["5.83.158.212", "45.131.64.204", "37.221.93.141", "77.90.47.167"]
    uAny.probeSubstitutedEndpoint = async (_host, ip) => {
      if (ip === "45.131.64.204") {
        await new Promise((r) => setTimeout(r, 20))
        return { reachable: true, refused: false, latencyMs: 20 }
      }
      await new Promise((r) => setTimeout(r, 1500))
      return { reachable: false, refused: false, latencyMs: 1500 }
    }

    const t0 = Date.now()
    const fastIps = await unlocker.resolveSubstitutedAddresses("daily-cloudcode-pa.googleapis.com")
    const elapsed = Date.now() - t0
    assert.deepEqual(fastIps, ["45.131.64.204"])
    assert.ok(elapsed < 750, `Expected early per-IP resolve < 750ms, got ${elapsed}ms`)

    // 2. transport_error must NOT poison IP as geo-refused (sets short transportBenchedUntil, keeps refused=false)
    unlocker.feedback("daily-cloudcode-pa.googleapis.com", "45.131.64.204", false, "transport_error")
    const epAfterTransport = uAny.hostEndpoints.get("daily-cloudcode-pa.googleapis.com")?.get("45.131.64.204")
    assert.equal(epAfterTransport?.refused, false)
    assert.ok((epAfterTransport?.transportBenchedUntil || 0) > Date.now())
    assert.deepEqual(unlocker.getCachedAddresses("daily-cloudcode-pa.googleapis.com"), [])
    // Simulating bench expiry immediately restores it without a 25-minute refusal ban
    if (epAfterTransport) epAfterTransport.transportBenchedUntil = Date.now() - 1
    assert.deepEqual(unlocker.getCachedAddresses("daily-cloudcode-pa.googleapis.com"), ["45.131.64.204"])

    // 3. ProxyManager: tryInPlaceGeoBypass preserves full timeoutMs (120s) for generation calls + resilient single blip
    const tmpDir = mkdtempSync(join(tmpdir(), "lg-smart-timeout-"))
    const env = makeTestEnv(tmpDir)
    const db = await EngineDatabase.create(env)
    const vault = new CryptoVault("test-secret-smart-timeout")
    const bus = new EventBus()
    const proxies = new ProxyManager(env, db, vault, bus)
    try {
      const ee = await proxies.addProxy({
        name: "🇪🇪 Dino VPN | Эстония",
        uri: "http://127.0.0.1:29991",
      })
      await db.execute("UPDATE proxies SET country = 'EE', health_status = 'healthy', latency_ms = 80 WHERE id = ?", [ee.id])

      // 3a. Single transient failure on a healthy proxy gives 15s cooldown and keeps health_status = 'healthy'
      await proxies.recordProxyOutcome(ee.id, "daily-cloudcode-pa.googleapis.com", {
        ok: false,
        statusCode: 0,
        latencyMs: 500,
        error: "socket hang up",
      })
      const afterBlip = await proxies.getProxyById(ee.id)
      assert.equal(afterBlip?.healthStatus, "healthy")
      assert.ok(afterBlip?.cooldownUntil)
      const cdMs = Date.parse(afterBlip!.cooldownUntil!) - Date.now()
      assert.ok(cdMs > 5_000 && cdMs <= 20_000, `Expected ~15s single-blip cooldown, got ${cdMs}ms`)

      // Reset cooldown for generation timeout test
      await db.execute("UPDATE proxies SET cooldown_until = NULL, fail_count = 0 WHERE id = ?", [ee.id])
      const smartEndpoints = (
        proxies.smartDns as unknown as { hostEndpoints: Map<string, Map<string, Record<string, unknown>>> }
      ).hostEndpoints
      smartEndpoints.set(
        "daily-cloudcode-pa.googleapis.com",
        new Map([
          [
            "45.131.64.204",
            {
              ip: "45.131.64.204",
              provider: "geohide.ru",
              checkedAt: Date.now(),
              latencyMs: 120,
              reachable: true,
              refused: false,
              proven: true,
              directAnswer: true,
            },
          ],
        ])
      )
      const observedTimeouts: Array<{ smartIp: string | null; timeoutMs: number | undefined; connectTimeoutMs: number | undefined }> = []
      const pmAny = proxies as unknown as {
        executeSingleRoutedFetch: (
          url: string,
          route: ResolvedRoute,
          opts: { timeoutMs?: number; connectTimeoutMs?: number }
        ) => Promise<{ response: Response; route: ResolvedRoute; latencyMs: number }>
      }
      pmAny.executeSingleRoutedFetch = async (_url, route, opts) => {
        observedTimeouts.push({
          smartIp: route.smartDnsIp || null,
          timeoutMs: opts.timeoutMs,
          connectTimeoutMs: opts.connectTimeoutMs,
        })
        if (!route.smartDnsIp) {
          return {
            response: new Response(
              JSON.stringify({ error: { code: 400, message: "User location is not supported for the API use." } }),
              { status: 400 }
            ),
            route,
            latencyMs: 100,
          }
        }
        return {
          response: new Response(JSON.stringify({ ok: true }), { status: 200 }),
          route,
          latencyMs: 250,
        }
      }
      // Mark proxy direct-clean first so attempt #1 hits raw proxy -> 400 -> enters tryInPlaceGeoBypass
      await proxies.markProxyProven(ee.id, "daily-cloudcode-pa.googleapis.com", 100)
      const res = await proxies.routedFetch(
        "https://daily-cloudcode-pa.googleapis.com/v1internal:streamGenerateContent?alt=sse",
        {
          preferredProxyMode: "auto",
          stickyProxyId: ee.id,
          stickyCountry: "EE",
          method: "POST",
          body: "{}",
          timeoutMs: 180_000,
        }
      )
      assert.equal(res.response.status, 200)
      const smartCall = observedTimeouts.find((c) => c.smartIp === "45.131.64.204")
      assert.ok(smartCall, "Expected tryInPlaceGeoBypass to route via 45.131.64.204")
      assert.equal(smartCall!.timeoutMs, 180_000, "Must preserve full 180s headers timeout for reasoning models!")
      assert.equal(smartCall!.connectTimeoutMs, 5_000, "Must keep fast 5s connect/TLS timeout for 2-hop VLESS+Smart-DNS!")
    } finally {
      proxies.shutdown()
      await db.close()
      rmSync(tmpDir, { recursive: true, force: true })
    }
  })
})
