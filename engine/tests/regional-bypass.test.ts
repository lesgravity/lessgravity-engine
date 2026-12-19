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

      // 2) pinStickyProxy({ provenByModel: true }) still migrates cleanly when a new model-proven proxy is explicitly pinned!
      await accounts.pinStickyProxy(acc.id, seAfterSync, { provenByModel: true })
      const accMigrated = (await accounts.getById(acc.id))!
      assert.equal(accMigrated.quota.stickyProxyId, seBefore.id)
      assert.equal(accMigrated.quota.stickyCountry, "SE")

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
})
