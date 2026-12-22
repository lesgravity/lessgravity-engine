import dgram from "node:dgram"
import dns from "node:dns/promises"
import http2 from "node:http2"
import net from "node:net"
import tls from "node:tls"

/**
 * Geo-unblocking Smart-DNS resolver & substituted-IPv4 verifier.
 *
 * Implements the DNS regional-bypass architecture:
 * 1. Queries geo-unblocking DNS/DoH/DoT providers in parallel with honest reference
 *    resolvers (`8.8.8.8`, `1.1.1.1`) and learns provider proxy netblocks across
 *    control domains (`chatgpt.com`, `api.openai.com`, `claude.ai`, `gemini.google.com`, `ai.google.dev`).
 * 2. Accepts ONLY substituted public IPv4 addresses (outside reference `/16` netblocks
 *    and excluding ISP DPI stub answers `8.6.112.0`, `8.47.69.0`).
 * 3. Verifies every candidate substituted IPv4 end-to-end over TLS 443 with strict
 *    certificate validation for the target Google/AI hostname (zero MITM, no custom CA)
 *    and an HTTP gate probe (`POST /v1internal:loadCodeAssist` for Cloud Code PA) before
 *    offering it as a route.
 * 4. Ranks verified addresses by `(!proven, latencyMs)` and records live model feedback
 *    (`proven` on 200 model generation, `refused` on region-400/403).
 */

const DNS_AI_ENDPOINTS_URL = "https://github.com/confeden/DNS-AI/raw/refs/heads/main/endpoints.json"
const DNS_AI_BUILTIN_SERIAL = 10
const DNS_AI_BUILTIN_V4 = ["45.15.184.29", "46.29.165.153"]
const DNS_AI_REFRESH_MS = 24 * 60 * 60 * 1000
const DNS_AI_RETRY_MS = 10 * 60 * 1000

const REFERENCE_UDP_SERVERS = ["8.8.8.8", "1.1.1.1"]
const REFERENCE_DOH_URLS = [
  "https://dns.google/dns-query",
  "https://cloudflare-dns.com/dns-query",
  "https://1.1.1.1/dns-query",
]
const REFERENCE_STUB_IPS = new Set(["8.6.112.0", "8.47.69.0", "0.0.0.0", "127.0.0.1"])

// Well-known Google authoritative /16 prefixes ALWAYS merged into reference IPs on Google hosts
// so passthrough Google IPs in sibling Google /16 blocks (e.g. 142.251.x vs 172.217.x) are NEVER
// misclassified as Smart-DNS substituted proxies, AND substituted IPs still classify cleanly when
// external reference DNS servers are unreachable inside a restricted network/container.
const GOOGLE_AUTHORITATIVE_REF_IPS = [
  "142.250.0.1",
  "142.251.0.1",
  "172.217.0.1",
  "172.253.0.1",
  "173.194.0.1",
  "216.58.0.1",
  "216.239.0.1",
  "74.125.0.1",
  "72.14.0.1",
  "64.233.0.1",
  "66.102.0.1",
  "66.249.0.1",
  "209.85.0.1",
  "108.177.0.1",
  "192.178.0.1",
]
const XBOX_DNS_UDP_SERVERS = ["176.99.11.77", "80.78.247.254"]

const CONTROL_NAMES = [
  "chatgpt.com",
  "api.openai.com",
  "claude.ai",
  "gemini.google.com",
  "ai.google.dev",
]

const BENCH_FIRST_MS = 30_000
const BENCH_MAX_MS = 15 * 60 * 1000
const ENDPOINT_FRESH_MS = 25 * 60 * 1000
const REFUSED_COOLDOWN_MS = 5 * 60 * 1000
const TRANSPORT_BENCH_MS = 45 * 1000
const PROXY_SET_TTL_MS = 30 * 60 * 1000
const NEGATIVE_DISCOVERY_TTL_MS = 5_000
const PROVIDER_ANSWER_CACHE_MS = 60_000

const GATE_WARM_HOSTS = [
  "daily-cloudcode-pa.googleapis.com",
  "cloudcode-pa.googleapis.com",
] as const
const GATE_CARRIER_SNI_HOST = "generativelanguage.googleapis.com"

export type SmartDnsVerdict = "substituted" | "sibling" | "passthrough" | "unknown"

export type CustomSmartDnsServer =
  | { kind: "udp"; ip: string }
  | { kind: "doh"; host: string; path: string; addrs?: string[] }
  | { kind: "dot"; host: string; port: number }

export interface VerifiedSmartDnsEndpoint {
  ip: string
  provider: string
  checkedAt: number
  latencyMs: number
  reachable: boolean
  refused: boolean
  refusedUntil?: number
  transportBenchedUntil?: number
  proven: boolean
  /** True when the provider returned this IP directly for the target hostname (beats borrowed cross-domain IPs). */
  directAnswer?: boolean
}

export function isPublicUnicastIpv4(ip: string): boolean {
  if (net.isIP(ip) !== 4) return false
  if (REFERENCE_STUB_IPS.has(ip)) return false
  const parts = ip.split(".").map((n) => Number(n))
  if (parts.length !== 4 || parts.some((n) => !Number.isInteger(n) || n < 0 || n > 255)) return false
  const [a, b, c] = parts
  if (a === 0 || a === 10 || a === 127) return false
  // Russian ISP DPI DNS stub prefixes (`8.6.112.*`, `8.47.69.*`)
  if (a === 8 && ((b === 6 && c === 112) || (b === 47 && c === 69))) return false
  if (a === 100 && b >= 64 && b <= 127) return false // CGNAT
  if (a === 169 && b === 254) return false // Link-local
  if (a === 172 && b >= 16 && b <= 31) return false // RFC1918
  if (a === 192 && b === 168) return false // RFC1918
  if (a === 192 && b === 0 && (c === 0 || c === 2)) return false
  if (a === 198 && (b === 18 || b === 19 || b === 51)) return false
  if (a === 203 && b === 0 && c === 113) return false
  if (a >= 224) return false // Multicast / reserved
  return true
}

export function ipv4Block16(ip: string): number | null {
  if (net.isIP(ip) !== 4) return null
  const parts = ip.split(".").map((n) => Number(n))
  if (parts.length !== 4) return null
  return ((parts[0] & 0xff) << 8) | (parts[1] & 0xff)
}

/**
 * Classifies candidate IPv4 answers against honest reference answers and learned provider proxy blocks.
 */
export function classifyDnsAnswer(
  candidateIps: string[],
  referenceIps: string[],
  knownProxyIps: string[]
): SmartDnsVerdict {
  const cleanCandidates = candidateIps.filter(isPublicUnicastIpv4)
  if (cleanCandidates.length === 0) return "unknown"

  const cleanReference = referenceIps.filter(isPublicUnicastIpv4)
  if (cleanReference.length === 0) return "unknown"

  const refBlocks = new Set<number>()
  for (const ip of cleanReference) {
    const blk = ipv4Block16(ip)
    if (blk !== null) refBlocks.add(blk)
  }
  if (refBlocks.size === 0) return "unknown"

  for (const ip of cleanCandidates) {
    const blk = ipv4Block16(ip)
    if (blk !== null && refBlocks.has(blk)) {
      return "passthrough"
    }
  }

  const cleanKnown = knownProxyIps.filter(isPublicUnicastIpv4)
  if (cleanKnown.length === 0) {
    return "substituted"
  }

  const proxyBlocks = new Set<number>()
  for (const ip of cleanKnown) {
    const blk = ipv4Block16(ip)
    if (blk !== null) proxyBlocks.add(blk)
  }
  for (const ip of cleanCandidates) {
    const blk = ipv4Block16(ip)
    if (blk !== null && proxyBlocks.has(blk)) {
      return "substituted"
    }
  }
  return "sibling"
}

export function parseCustomSmartDnsServer(rawToken: string): CustomSmartDnsServer | null {
  const token = rawToken.trim()
  if (!token) return null
  const lower = token.toLowerCase()

  if (lower.startsWith("https://") || lower.startsWith("doh://")) {
    try {
      const normalized = lower.startsWith("doh://") ? `https://${token.slice(6)}` : token
      const u = new URL(normalized)
      if (u.port && u.port !== "443") return null
      const host = u.hostname.toLowerCase()
      if (!host || host === "localhost" || (net.isIP(host) === 4 && !isPublicUnicastIpv4(host))) return null
      const path = u.pathname && u.pathname !== "/" ? u.pathname : "/dns-query"
      return { kind: "doh", host, path }
    } catch {
      return null
    }
  }

  if (lower.startsWith("tls://") || lower.startsWith("dot://")) {
    const rest = token.slice(6).replace(/\/+$/, "")
    const colonIdx = rest.lastIndexOf(":")
    let host = rest
    let port = 853
    if (colonIdx > 0) {
      host = rest.slice(0, colonIdx)
      port = Number(rest.slice(colonIdx + 1))
      if (!Number.isInteger(port) || port <= 0 || port > 65535) return null
    }
    host = host.toLowerCase()
    if (!host || host === "localhost" || (net.isIP(host) === 4 && !isPublicUnicastIpv4(host))) return null
    return { kind: "dot", host, port }
  }

  if (isPublicUnicastIpv4(token)) {
    return { kind: "udp", ip: token }
  }
  return null
}

export function buildDnsWireQuery(domain: string, txId = 0x5a5a, qtype = 1): Buffer {
  const clean = domain.trim().replace(/\.+$/, "").toLowerCase()
  const labelBuffers: Buffer[] = []
  for (const label of clean.split(".")) {
    const b = Buffer.from(label, "ascii")
    if (b.length === 0 || b.length > 63) throw new Error(`Invalid DNS label in ${domain}`)
    labelBuffers.push(Buffer.from([b.length]), b)
  }
  labelBuffers.push(Buffer.from([0]))

  const header = Buffer.alloc(12)
  header.writeUInt16BE(txId & 0xffff, 0)
  header.writeUInt16BE(0x0100, 2) // RD=1
  header.writeUInt16BE(1, 4) // QDCOUNT=1

  const questionTail = Buffer.alloc(4)
  questionTail.writeUInt16BE(qtype, 0)
  questionTail.writeUInt16BE(1, 2) // CLASS IN

  return Buffer.concat([header, ...labelBuffers, questionTail])
}

export function parseDnsWireARecords(buf: Buffer): string[] {
  if (buf.length < 12) return []
  const flags = buf.readUInt16BE(2)
  const rcode = flags & 0x0f
  if (rcode !== 0) return []
  const qdCount = buf.readUInt16BE(4)
  const anCount = buf.readUInt16BE(6)

  const skipName = (startOffset: number): number => {
    let offset = startOffset
    let jumps = 0
    while (offset < buf.length && jumps < 32) {
      const len = buf[offset]
      if (len === 0) return offset + 1
      if ((len & 0xc0) === 0xc0) return offset + 2
      offset += 1 + len
      jumps++
    }
    return buf.length + 1
  }

  let offset = 12
  for (let i = 0; i < qdCount; i++) {
    offset = skipName(offset) + 4
    if (offset > buf.length) return []
  }

  const ips: string[] = []
  for (let i = 0; i < anCount && offset < buf.length; i++) {
    offset = skipName(offset)
    if (offset + 10 > buf.length) break
    const rtype = buf.readUInt16BE(offset)
    const rclass = buf.readUInt16BE(offset + 2)
    const rdLength = buf.readUInt16BE(offset + 8)
    offset += 10
    if (offset + rdLength > buf.length) break
    if (rtype === 1 && rclass === 1 && rdLength === 4) {
      const ip = `${buf[offset]}.${buf[offset + 1]}.${buf[offset + 2]}.${buf[offset + 3]}`
      if (!ips.includes(ip)) ips.push(ip)
    }
    offset += rdLength
  }
  return ips
}

interface ProviderSlot {
  name: string
  server: CustomSmartDnsServer
}

export class SmartDnsUnlocker {
  private dnsAiAddrs: string[] = [...DNS_AI_BUILTIN_V4]
  private dnsAiSerial = DNS_AI_BUILTIN_SERIAL
  private dnsAiNextRefreshAt = 0
  private dnsAiRefreshInflight = false

  private readonly addrBench = new Map<string, { until: number; fails: number }>()
  private readonly hostAddrMemo = new Map<string, { ips: string[]; expiresAt: number }>()
  private readonly learnedProxyIps = new Map<string, { ips: Set<string>; updatedAt: number }>()
  private readonly hostEndpoints = new Map<string, Map<string, VerifiedSmartDnsEndpoint>>()
  private readonly discoveredCandidates = new Map<string, Map<string, { ip: string; provider: string; discoveredAt: number }>>()
  private readonly providerAnswerMemo = new Map<string, { ips: string[]; expiresAt: number }>()
  private readonly providerAnswerInflight = new Map<string, Promise<string[]>>()
  private readonly inflightChecks = new Map<string, Promise<string[]>>()
  private readonly negativeCheckMemo = new Map<string, number>()
  private customServers: CustomSmartDnsServer[] = []
  private rotationIdx = 0

  constructor(customDnsList?: string[]) {
    if (customDnsList && customDnsList.length > 0) {
      this.setCustomServers(customDnsList)
    }
  }

  setCustomServers(tokens: string[]): void {
    const parsed: CustomSmartDnsServer[] = []
    for (const raw of tokens) {
      for (const word of raw.split(/[\s,;]+/)) {
        const s = parseCustomSmartDnsServer(word)
        if (!s) continue
        // Skip standard non-substituting public DoH servers so we don't waste race slots on passthrough resolvers
        if (
          s.kind === "doh" &&
          (s.host === "cloudflare-dns.com" ||
            s.host === "one.one.one.one" ||
            s.host === "1.1.1.1" ||
            s.host === "dns.google" ||
            s.host === "8.8.8.8" ||
            s.host === "dns.quad9.net")
        ) {
          continue
        }
        if ((s.kind === "udp" && (s.ip === "8.8.8.8" || s.ip === "1.1.1.1" || s.ip === "9.9.9.9")) || parsed.length >= 8) {
          continue
        }
        parsed.push(s)
      }
    }
    this.customServers = parsed
    this.negativeCheckMemo.clear()
  }

  private getProviders(): ProviderSlot[] {
    const slots: ProviderSlot[] = [
      {
        name: "dns-ai.ru",
        server: { kind: "doh", host: "dns.dns-ai.ru", path: "/dns-query", addrs: this.dnsAiAddrs },
      },
      {
        name: "malw.link",
        server: { kind: "doh", host: "dns.malw.link", path: "/dns-query" },
      },
      {
        name: "comss.one",
        server: { kind: "doh", host: "dns.comss.one", path: "/dns-query" },
      },
      {
        name: "geohide.ru",
        server: { kind: "doh", host: "dns.geohide.ru", path: "/dns-query" },
      },
    ]
    this.customServers.forEach((server, idx) => {
      slots.push({ name: `custom-${idx + 1}`, server })
    })
    return slots
  }

  private isBenched(ip: string, now = Date.now()): boolean {
    const b = this.addrBench.get(ip)
    return Boolean(b && b.until > now)
  }

  private benchAddr(ip: string): void {
    const prev = this.addrBench.get(ip)
    const fails = (prev?.fails ?? 0) + 1
    const delay = Math.min(BENCH_MAX_MS, BENCH_FIRST_MS * Math.pow(2, Math.min(5, fails - 1)))
    this.addrBench.set(ip, { until: Date.now() + delay, fails })
  }

  private unbenchAddr(ip: string): void {
    this.addrBench.delete(ip)
  }

  private maybeRefreshDnsAiEndpoints(): void {
    const now = Date.now()
    if (this.dnsAiRefreshInflight || now < this.dnsAiNextRefreshAt) return
    this.dnsAiRefreshInflight = true

    ;(async () => {
      try {
        const resolved = await Promise.race([
          dns.resolve4("dns.dns-ai.ru").catch(() => [] as string[]),
          new Promise<string[]>((resolve) => setTimeout(() => resolve([]), 2500)),
        ])
        const validDns = resolved.filter(isPublicUnicastIpv4)

        const res = await fetch(DNS_AI_ENDPOINTS_URL, {
          headers: { Accept: "application/json", "User-Agent": "Lessgravity-Engine/2.14" },
          signal: AbortSignal.timeout(5000),
        })
        if (res.ok) {
          const json = (await res.json()) as { v?: number; serial?: number; v4?: string[] }
          if (json.v === 1 && typeof json.serial === "number" && json.serial >= this.dnsAiSerial && Array.isArray(json.v4)) {
            const feedV4 = json.v4.map((s) => String(s).trim()).filter(isPublicUnicastIpv4)
            const merged = Array.from(new Set([...validDns, ...feedV4]))
            if (merged.length > 0) {
              this.dnsAiAddrs = merged.slice(0, 12)
              this.dnsAiSerial = json.serial
            }
          }
        } else if (validDns.length > 0) {
          this.dnsAiAddrs = Array.from(new Set([...validDns, ...this.dnsAiAddrs])).slice(0, 12)
        }
        this.dnsAiNextRefreshAt = Date.now() + DNS_AI_REFRESH_MS
      } catch {
        this.dnsAiNextRefreshAt = Date.now() + DNS_AI_RETRY_MS
      } finally {
        this.dnsAiRefreshInflight = false
      }
    })()
  }

  private async resolveResolverHostIps(host: string, seedAddrs?: string[], timeoutMs = 1000): Promise<string[]> {
    if (net.isIP(host) === 4) return [host]
    const now = Date.now()
    const cached = this.hostAddrMemo.get(host)
    if (cached && cached.expiresAt > now && cached.ips.length > 0) {
      return cached.ips
    }
    const cleanSeeds = (seedAddrs || []).filter(isPublicUnicastIpv4)
    const resolved = await Promise.race([
      dns.resolve4(host).catch(() => [] as string[]),
      new Promise<string[]>((resolve) => setTimeout(() => resolve([]), cleanSeeds.length > 0 ? Math.min(700, timeoutMs) : timeoutMs)),
    ])
    const combined = Array.from(new Set([...resolved.filter(isPublicUnicastIpv4), ...cleanSeeds]))
    if (combined.length > 0) {
      this.hostAddrMemo.set(host, { ips: combined, expiresAt: now + 10 * 60 * 1000 })
      return combined
    }
    return cached?.ips || []
  }

  private queryUdp(serverIp: string, domain: string, timeoutMs: number): Promise<string[]> {
    return new Promise((resolve, reject) => {
      const txId = Math.floor(Math.random() * 0xfffe) + 1
      const wire = buildDnsWireQuery(domain, txId, 1)
      const sock = dgram.createSocket("udp4")
      let settled = false
      const finish = (err: Error | null, ips?: string[]) => {
        if (settled) return
        settled = true
        clearTimeout(timer)
        try {
          sock.close()
        } catch {
          // ignore
        }
        if (err) reject(err)
        else resolve(ips || [])
      }
      const timer = setTimeout(() => finish(new Error(`UDP DNS timeout (${serverIp})`)), timeoutMs)
      sock.on("error", (err) => finish(err))
      sock.on("message", (msg) => {
        if (msg.length < 12 || msg.readUInt16BE(0) !== txId) return
        finish(null, parseDnsWireARecords(msg))
      })
      sock.send(wire, 53, serverIp, (err) => {
        if (err) finish(err)
      })
    })
  }

  private queryDot(host: string, port: number, ip: string, domain: string, timeoutMs: number): Promise<string[]> {
    return new Promise((resolve, reject) => {
      const txId = Math.floor(Math.random() * 0xfffe) + 1
      const wire = buildDnsWireQuery(domain, txId, 1)
      const framed = Buffer.alloc(2 + wire.length)
      framed.writeUInt16BE(wire.length, 0)
      wire.copy(framed, 2)

      let settled = false
      const sock = tls.connect({
        host: ip,
        port,
        servername: net.isIP(host) === 0 ? host : undefined,
      })
      const finish = (err: Error | null, ips?: string[]) => {
        if (settled) return
        settled = true
        clearTimeout(timer)
        sock.destroy()
        if (err) reject(err)
        else resolve(ips || [])
      }
      const timer = setTimeout(() => finish(new Error(`DoT timeout (${host}@${ip})`)), timeoutMs)
      let buf = Buffer.alloc(0)
      sock.once("secureConnect", () => {
        sock.setNoDelay(true)
        sock.write(framed)
      })
      sock.on("data", (chunk: Buffer) => {
        buf = Buffer.concat([buf, chunk])
        if (buf.length < 2) return
        const msgLen = buf.readUInt16BE(0)
        if (msgLen < 12 || msgLen > 16384) {
          finish(new Error("Invalid DoT reply length"))
          return
        }
        if (buf.length < 2 + msgLen) return
        const payload = buf.subarray(2, 2 + msgLen)
        finish(null, parseDnsWireARecords(payload))
      })
      sock.once("error", (err) => finish(err))
      sock.once("close", () => finish(new Error("DoT closed before reply")))
    })
  }

  private queryDohH2SingleIp(host: string, path: string, ip: string, domain: string, timeoutMs: number): Promise<string[]> {
    return new Promise((resolve, reject) => {
      const txId = Math.floor(Math.random() * 0xfffe) + 1
      const wire = buildDnsWireQuery(domain, txId, 1)
      const b64url = wire.toString("base64").replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "")

      let settled = false
      const client = http2.connect(`https://${host}`, {
        createConnection: () =>
          tls.connect({
            host: ip,
            port: 443,
            servername: net.isIP(host) === 0 ? host : undefined,
            ALPNProtocols: ["h2"],
          }),
      })
      const finish = (err: Error | null, ips?: string[]) => {
        if (settled) return
        settled = true
        clearTimeout(timer)
        try {
          client.destroy()
        } catch {
          // ignore
        }
        if (err) reject(err)
        else resolve(ips || [])
      }
      const timer = setTimeout(() => finish(new Error(`DoH timeout (${host}@${ip})`)), timeoutMs)
      client.once("error", (err) => finish(err))

      const req = client.request({
        ":method": "GET",
        ":path": `${path}?dns=${b64url}`,
        accept: "application/dns-message",
      })
      const chunks: Buffer[] = []
      let status = 0
      req.on("response", (headers) => {
        status = Number(headers[":status"] || 0)
      })
      req.on("data", (chunk: Buffer) => {
        chunks.push(chunk)
      })
      req.on("end", () => {
        if (status < 200 || status >= 300) {
          finish(new Error(`DoH HTTP ${status} from ${host}@${ip}`))
          return
        }
        finish(null, parseDnsWireARecords(Buffer.concat(chunks)))
      })
      req.once("error", (err) => finish(err))
      req.end()
    })
  }

  private async queryDohHttpsFetch(host: string, path: string, domain: string, timeoutMs: number): Promise<string[]> {
    const txId = Math.floor(Math.random() * 0xfffe) + 1
    const wire = buildDnsWireQuery(domain, txId, 1)
    const b64url = wire.toString("base64").replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "")
    const res = await fetch(`https://${host}${path}?dns=${b64url}`, {
      method: "GET",
      headers: { Accept: "application/dns-message" },
      signal: AbortSignal.timeout(timeoutMs),
    })
    if (!res.ok) throw new Error(`DoH HTTP ${res.status} from ${host}`)
    const buf = Buffer.from(await res.arrayBuffer())
    return parseDnsWireARecords(buf)
  }

  private async askProvider(slot: ProviderSlot, domain: string, budgetMs = 2600): Promise<string[]> {
    const cacheKey = `${slot.name}|${domain.toLowerCase()}`
    const cached = this.providerAnswerMemo.get(cacheKey)
    if (cached && cached.expiresAt > Date.now()) {
      return cached.ips
    }
    const existingInflight = this.providerAnswerInflight.get(cacheKey)
    if (existingInflight) return existingInflight

    const task = this.askProviderUncached(slot, domain, budgetMs)
      .then((ips) => {
        if (ips.length > 0) {
          this.providerAnswerMemo.set(cacheKey, { ips, expiresAt: Date.now() + PROVIDER_ANSWER_CACHE_MS })
        }
        return ips
      })
      .finally(() => {
        if (this.providerAnswerInflight.get(cacheKey) === task) {
          this.providerAnswerInflight.delete(cacheKey)
        }
      })
    this.providerAnswerInflight.set(cacheKey, task)
    return task
  }

  private async askProviderUncached(slot: ProviderSlot, domain: string, budgetMs = 2600): Promise<string[]> {
    if (slot.name === "dns-ai.ru") {
      this.maybeRefreshDnsAiEndpoints()
    }
    const s = slot.server
    if (s.kind === "udp") {
      return await this.queryUdp(s.ip, domain, budgetMs).catch(() => [] as string[])
    }

    const started = Date.now()
    const deadline = started + budgetMs
    const ips = await this.resolveResolverHostIps(
      s.host,
      s.kind === "doh" ? s.addrs : undefined,
      Math.min(1000, Math.max(400, Math.floor(budgetMs * 0.4)))
    )
    const now = Date.now()

    if (ips.length > 0) {
      const start = this.rotationIdx++
      const ordered: string[] = []
      for (let step = 0; step < ips.length; step++) {
        const cand = ips[(start + step) % ips.length]
        if (!this.isBenched(cand, now)) ordered.push(cand)
      }
      const plan = ordered.length > 0 ? ordered : ips

      // Race up to 3 candidate IPs + standard HTTPS DoH fetch in parallel so multi-A-record / CDN
      // DoH hosts (like geohide.ru) always answer in ~300-400ms even if a single IP or H2 path drops.
      const left = deadline - Date.now()
      if (left > 250) {
        const slice = Math.min(1800, left)
        const batch = plan.slice(0, Math.min(3, plan.length))
        const racers: Array<Promise<string[]>> = batch.map(async (ip) => {
          try {
            const res =
              s.kind === "doh"
                ? await this.queryDohH2SingleIp(s.host, s.path, ip, domain, slice)
                : await this.queryDot(s.host, s.port, ip, domain, slice)
            this.unbenchAddr(ip)
            if (res.length === 0) throw new Error("Empty DNS answer")
            return res
          } catch (err) {
            if (slice >= 900) this.benchAddr(ip)
            throw err
          }
        })
        if (s.kind === "doh" && s.host !== "dns.dns-ai.ru") {
          racers.push(
            this.queryDohHttpsFetch(s.host, s.path, domain, slice).then((res) => {
              if (res.length === 0) throw new Error("Empty DoH HTTPS answer")
              return res
            })
          )
        }
        try {
          const winner = await Promise.any(racers)
          if (winner.length > 0) return winner
        } catch {
          // All parallel attempts failed; fall through to remaining HTTPS fetch budget if any
        }
      }
    }

    // Fallback to standard HTTPS/1.1+H2 wire DoH via fetch (handles geohide.ru & custom DoH endpoints cleanly)
    const left = deadline - Date.now()
    if (s.kind === "doh" && s.host !== "dns.dns-ai.ru" && left > 400) {
      try {
        const res = await this.queryDohHttpsFetch(s.host, s.path, domain, Math.min(2000, left))
        if (res.length > 0) return res
      } catch {
        // non-fatal
      }
    }
    return []
  }

  private async queryReferenceIps(domain: string, timeoutMs = 1800): Promise<string[]> {
    const out: string[] = []
    const pushAll = (ips: string[]) => {
      for (const ip of ips) {
        if (isPublicUnicastIpv4(ip) && !out.includes(ip)) out.push(ip)
      }
    }

    // 1. Race honest UDP:53 resolvers, system resolver (filtering DPI stubs!), and public DoH wire resolvers!
    // Fixes Docker / VPN networks where raw UDP:53 to 8.8.8.8/1.1.1.1 is dropped or blocked.
    const wire = buildDnsWireQuery(domain, 0x5151, 1)
    const b64url = wire.toString("base64").replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "")

    const tasks: Array<Promise<string[]>> = [
      ...REFERENCE_UDP_SERVERS.map((srv) => this.queryUdp(srv, domain, timeoutMs)),
      dns.resolve4(domain).then((ips) => ips.filter(isPublicUnicastIpv4)),
      ...REFERENCE_DOH_URLS.map(async (dohUrl) => {
        const res = await fetch(`${dohUrl}?dns=${b64url}`, {
          headers: { Accept: "application/dns-message" },
          signal: AbortSignal.timeout(timeoutMs),
        })
        if (!res.ok) return []
        return parseDnsWireARecords(Buffer.from(await res.arrayBuffer()))
      }),
    ]

    const settled = await Promise.allSettled(tasks)
    for (const r of settled) {
      if (r.status === "fulfilled") pushAll(r.value)
    }

    // 2. Always union authoritative Google /16 prefixes on Google hosts so passthrough IPs from
    // a sibling Google /16 (e.g. 142.251.x vs 172.217.x) are NEVER misclassified as substituted,
    // while substituted proxy IPs (e.g. dns-ai.ru / malw.link / geohide.ru) still classify cleanly
    // even when external reference DNS servers are blocked!
    const lower = domain.toLowerCase()
    if (lower.endsWith(".googleapis.com") || lower.endsWith(".google.com") || lower.endsWith(".google.dev")) {
      pushAll(GOOGLE_AUTHORITATIVE_REF_IPS)
    }
    return out
  }

  private async ensureLearnedProxySets(providers: ProviderSlot[]): Promise<void> {
    const now = Date.now()
    const needsLearn = providers.some((p) => {
      const entry = this.learnedProxyIps.get(p.name)
      return !entry || now - entry.updatedAt >= PROXY_SET_TTL_MS
    })
    if (!needsLearn) return

    const controlDomain = CONTROL_NAMES[this.rotationIdx++ % CONTROL_NAMES.length]
    const refIps = await this.queryReferenceIps(controlDomain, 1600)
    if (refIps.length === 0) return

    await Promise.allSettled(
      providers.map(async (p) => {
        const ans = await this.askProvider(p, controlDomain, 2200)
        if (classifyDnsAnswer(ans, refIps, []) === "substituted") {
          const existing = this.learnedProxyIps.get(p.name)?.ips || new Set<string>()
          for (const ip of ans.filter(isPublicUnicastIpv4)) existing.add(ip)
          this.learnedProxyIps.set(p.name, { ips: existing, updatedAt: Date.now() })
        }
      })
    )
  }

  /**
   * Probes a candidate substituted IPv4 over direct TLS (strict CA + SNI validation, zero MITM)
   * and sends a lightweight HTTP gate probe to ensure transport works and is not geo-refused.
   * Optionally accepts `carrierSni` (e.g. `generativelanguage.googleapis.com` for Google's ESF
   * wildcard `*.googleapis.com` cert while keeping `Host: daily-cloudcode-pa.googleapis.com`).
   */
  async probeSubstitutedEndpoint(
    hostname: string,
    ip: string,
    timeoutMs = 3200,
    carrierSni?: string
  ): Promise<{ reachable: boolean; refused: boolean; latencyMs: number; error?: string }> {
    const started = Date.now()
    const isCloudCode =
      hostname === "daily-cloudcode-pa.googleapis.com" ||
      hostname === "cloudcode-pa.googleapis.com" ||
      hostname === "aicode.googleapis.com"

    return new Promise((resolve) => {
      let settled = false
      const sock = tls.connect({
        host: ip,
        port: 443,
        servername: carrierSni || hostname,
        rejectUnauthorized: true,
        ALPNProtocols: ["http/1.1"],
      })

      const finish = (res: { reachable: boolean; refused: boolean; latencyMs: number; error?: string }) => {
        if (settled) return
        settled = true
        clearTimeout(timer)
        sock.destroy()
        resolve(res)
      }

      const timer = setTimeout(() => {
        finish({ reachable: false, refused: false, latencyMs: Date.now() - started, error: "Smart-DNS probe timeout" })
      }, timeoutMs)

      let raw = Buffer.alloc(0)
      sock.once("secureConnect", () => {
        sock.setNoDelay(true)
        const reqText = isCloudCode
          ? `POST /v1internal:loadCodeAssist HTTP/1.1\r\nHost: ${hostname}\r\nContent-Type: application/json\r\nContent-Length: 2\r\nAccept-Encoding: identity\r\nConnection: close\r\n\r\n{}`
          : `HEAD / HTTP/1.1\r\nHost: ${hostname}\r\nAccept-Encoding: identity\r\nConnection: close\r\n\r\n`
        sock.write(reqText)
      })

      sock.on("data", (chunk: Buffer) => {
        raw = Buffer.concat([raw, chunk])
        const text = raw.toString("latin1")
        const headerEnd = text.indexOf("\r\n\r\n")
        if (headerEnd === -1 && raw.length < 16384) return
        const lower = text.toLowerCase()
        const firstLine = lower.split("\r\n")[0] || ""
        const statusMatch = /^http\/\d+\.\d+\s+(\d{3})/.exec(firstLine)
        const status = statusMatch ? Number(statusMatch[1]) : 0

        if (!isCloudCode && status > 0) {
          if (status === 451) {
            finish({ reachable: false, refused: true, latencyMs: Date.now() - started })
          } else if (status < 500) {
            finish({ reachable: true, refused: false, latencyMs: Date.now() - started })
          } else {
            finish({ reachable: false, refused: false, latencyMs: Date.now() - started, error: `HTTP ${status}` })
          }
          return
        }

        // Wait for body snippet on Cloud Code 400/403 so we catch "User location is not supported"
        const contentLenMatch = /\r\ncontent-length:\s*(\d+)/i.exec(text)
        const expectedBody = contentLenMatch ? Math.min(4096, Number(contentLenMatch[1])) : 0
        if (expectedBody > 0 && raw.length < headerEnd + 4 + expectedBody && raw.length < 8192) {
          return
        }

        if (lower.includes("user location is not supported") || lower.includes("unsupported_location") || status === 451) {
          finish({ reachable: false, refused: true, latencyMs: Date.now() - started })
          return
        }
        if ((status >= 200 && status < 300) || status === 400 || status === 401 || status === 403 || status === 404) {
          finish({ reachable: true, refused: false, latencyMs: Date.now() - started })
          return
        }
        if (status >= 500) {
          finish({ reachable: false, refused: false, latencyMs: Date.now() - started, error: `HTTP ${status}` })
        }
      })

      sock.once("end", () => {
        const lower = raw.toString("latin1").toLowerCase()
        const statusMatch = /^http\/\d+\.\d+\s+(\d{3})/.exec(lower)
        const status = statusMatch ? Number(statusMatch[1]) : 0
        if (lower.includes("user location is not supported") || lower.includes("unsupported_location") || status === 451) {
          finish({ reachable: false, refused: true, latencyMs: Date.now() - started })
        } else if ((status >= 200 && status < 300) || status === 401 || status === 403 || status === 404) {
          finish({ reachable: true, refused: false, latencyMs: Date.now() - started })
        } else {
          finish({ reachable: false, refused: false, latencyMs: Date.now() - started, error: status ? `HTTP ${status}` : "EOF" })
        }
      })

      sock.once("error", (err) => {
        finish({ reachable: false, refused: false, latencyMs: Date.now() - started, error: err.message })
      })
    })
  }

  /**
   * Records real model outcome on a substituted Smart-DNS IPv4.
   * - `"geo_refused"` (HTTP 400/403/451 geo-block from upstream): benches the IP for 5 minutes so
   *   unauthenticated 401 transport probes cannot resurrect a geo-refused exit IP.
   * - `"transport_error"` (timeout / socket hang up / transient proxy hiccup): applies ONLY a short
   *   20-second soft bench without poisoning the IP as geo-refused!
   */
  feedback(
    hostname: string,
    ip: string,
    answered: boolean,
    reason: "geo_refused" | "transport_error" = "geo_refused",
    observedLatencyMs?: number
  ): void {
    const hostKey = hostname.toLowerCase()
    let map = this.hostEndpoints.get(hostKey)
    if (!map) {
      map = new Map()
      this.hostEndpoints.set(hostKey, map)
    }
    let entry = map.get(ip)
    const now = Date.now()
    if (!entry) {
      if (!answered) {
        map.set(ip, {
          ip,
          provider: "runtime",
          checkedAt: now,
          latencyMs: 500,
          reachable: reason === "transport_error",
          refused: reason === "geo_refused",
          refusedUntil: reason === "geo_refused" ? now + REFUSED_COOLDOWN_MS : 0,
          transportBenchedUntil: reason === "transport_error" ? now + TRANSPORT_BENCH_MS : 0,
          proven: false,
          directAnswer: true,
        })
        return
      }
      entry = {
        ip,
        provider: "proxy_verified",
        checkedAt: now,
        latencyMs:
          typeof observedLatencyMs === "number" && Number.isFinite(observedLatencyMs) && observedLatencyMs > 0
            ? Math.min(30_000, Math.round(observedLatencyMs))
            : 250,
        reachable: true,
        refused: false,
        refusedUntil: 0,
        transportBenchedUntil: 0,
        proven: true,
        directAnswer: true,
      }
      map.set(ip, entry)
      this.negativeCheckMemo.delete(hostKey)
      return
    }
    if (answered) {
      entry.proven = true
      entry.refused = false
      entry.refusedUntil = 0
      entry.transportBenchedUntil = 0
      entry.reachable = true
      if (typeof observedLatencyMs === "number" && Number.isFinite(observedLatencyMs) && observedLatencyMs > 0) {
        const clamped = Math.min(30_000, Math.round(observedLatencyMs))
        entry.latencyMs = entry.latencyMs > 0 ? Math.round(entry.latencyMs * 0.6 + clamped * 0.4) : clamped
      }
      entry.checkedAt = now
      this.negativeCheckMemo.delete(hostKey)
    } else if (reason === "transport_error") {
      entry.proven = false
      entry.latencyMs = Math.max(entry.latencyMs || 0, 12_000)
      entry.transportBenchedUntil = now + TRANSPORT_BENCH_MS
    } else {
      entry.refused = true
      entry.refusedUntil = now + REFUSED_COOLDOWN_MS
      entry.proven = false
      entry.checkedAt = now
    }
  }

  /**
   * Records a substituted Smart-DNS IP that was verified via an outbound user proxy tunnel
   * (e.g. when the host's local ISP/TSPU drops direct probes to `geohide.ru` IPs while the
   * user's EU/UK proxy reaches them cleanly over verified Google TLS in ~500ms).
   */
  recordProxyVerifiedEndpoint(hostname: string, ip: string, latencyMs: number, provider = "proxy_verified"): void {
    if (!isPublicUnicastIpv4(ip)) return
    const hostKey = hostname.toLowerCase()
    const targets =
      hostKey === "daily-cloudcode-pa.googleapis.com" || hostKey === "cloudcode-pa.googleapis.com"
        ? ["daily-cloudcode-pa.googleapis.com", "cloudcode-pa.googleapis.com"]
        : [hostKey]
    const now = Date.now()
    for (const key of targets) {
      let map = this.hostEndpoints.get(key)
      if (!map) {
        map = new Map()
        this.hostEndpoints.set(key, map)
      }
      const prev = map.get(ip)
      if (prev?.refused && (prev.refusedUntil ?? prev.checkedAt + REFUSED_COOLDOWN_MS) > now) continue
      map.set(ip, {
        ip,
        provider: prev?.provider || provider,
        checkedAt: now,
        latencyMs: Math.max(20, Math.min(10_000, Math.round(latencyMs))),
        reachable: true,
        refused: false,
        refusedUntil: 0,
        transportBenchedUntil: 0,
        proven: Boolean(prev?.proven),
        directAnswer: true,
      })
      this.negativeCheckMemo.delete(key)
    }
  }

  /**
   * Returns all valid substituted Smart-DNS IPv4 candidates returned by Smart-DNS providers for `hostname`
   * (excluding geo-refused or transport-benched IPs), even if direct host-ISP TLS probes timed out due to
   * local TSPU/DPI — allowing proxy tunnels outside the restricted region to probe & use them cleanly.
   */
  getDiscoveredCandidateAddresses(hostname: string, excludeIps?: Iterable<string>): string[] {
    const hostKey = hostname.toLowerCase()
    const excluded = new Set(excludeIps || [])
    const now = Date.now()
    const keys =
      hostKey === "daily-cloudcode-pa.googleapis.com" || hostKey === "cloudcode-pa.googleapis.com"
        ? [hostKey, hostKey === "daily-cloudcode-pa.googleapis.com" ? "cloudcode-pa.googleapis.com" : "daily-cloudcode-pa.googleapis.com"]
        : [hostKey]
    const seen = new Set<string>()
    const out: string[] = []
    for (const k of keys) {
      const cMap = this.discoveredCandidates.get(k)
      if (!cMap) continue
      const epMap = this.hostEndpoints.get(k)
      for (const item of cMap.values()) {
        if (now - item.discoveredAt >= PROXY_SET_TTL_MS) continue
        if (excluded.has(item.ip) || seen.has(item.ip)) continue
        const ep = epMap?.get(item.ip)
        if (ep?.refused && (ep.refusedUntil ?? ep.checkedAt + REFUSED_COOLDOWN_MS) > now) continue
        if (ep?.transportBenchedUntil && ep.transportBenchedUntil > now) continue
        seen.add(item.ip)
        out.push(item.ip)
      }
    }
    return out
  }

  registerDiscoveredCandidates(hostKey: string, ips: string[], providerName: string): void {
    this.recordDiscoveredCandidates(hostKey.toLowerCase(), ips, providerName)
  }

  private recordDiscoveredCandidates(hostKey: string, ips: string[], providerName: string): void {
    const keys =
      hostKey === "daily-cloudcode-pa.googleapis.com" || hostKey === "cloudcode-pa.googleapis.com"
        ? ["daily-cloudcode-pa.googleapis.com", "cloudcode-pa.googleapis.com"]
        : [hostKey]
    const now = Date.now()
    for (const k of keys) {
      let cMap = this.discoveredCandidates.get(k)
      if (!cMap) {
        cMap = new Map()
        this.discoveredCandidates.set(k, cMap)
      }
      for (const ip of ips) {
        if (isPublicUnicastIpv4(ip)) {
          cMap.set(ip, { ip, provider: providerName, discoveredAt: now })
        }
      }
    }
  }

  getCachedAddresses(hostname: string): string[] {
    const hostKey = hostname.toLowerCase()
    const map = this.hostEndpoints.get(hostKey)
    if (!map) return []
    const now = Date.now()
    const usable = Array.from(map.values()).filter((e) => {
      if (!e.reachable || now - e.checkedAt >= ENDPOINT_FRESH_MS) return false
      if (e.refused && (e.refusedUntil ?? e.checkedAt + REFUSED_COOLDOWN_MS) > now) return false
      if (e.transportBenchedUntil && e.transportBenchedUntil > now) return false
      return true
    })
    usable.sort((a, b) => {
      // A once-proven IP that degraded to sluggish >=18s EWMA must NOT outrank fast verified siblings!
      const aFastProven = a.proven && a.latencyMs < 18_000
      const bFastProven = b.proven && b.latencyMs < 18_000
      return (
        Number(bFastProven) - Number(aFastProven) ||
        Number(b.directAnswer !== false) - Number(a.directAnswer !== false) ||
        a.latencyMs - b.latencyMs
      )
    })
    return usable.map((e) => e.ip)
  }

  /**
   * Resolves and verifies substituted Smart-DNS IPv4 addresses for `hostname`.
   * Returns empty array if no provider currently substitutes `hostname` with a live, valid TLS frontend.
   */
  async resolveSubstitutedAddresses(
    hostname: string,
    excludeIps?: Iterable<string>,
    options?: { forceRefresh?: boolean }
  ): Promise<string[]> {
    const hostKey = hostname.toLowerCase()
    const excluded = new Set(excludeIps || [])
    const forceRefresh = Boolean(options?.forceRefresh)
    if (!forceRefresh) {
      const cached = this.getCachedAddresses(hostKey).filter((ip) => !excluded.has(ip))
      if (cached.length > 0) return cached
      const negUntil = this.negativeCheckMemo.get(hostKey)
      if (negUntil && negUntil > Date.now()) return []
    } else {
      this.negativeCheckMemo.delete(hostKey)
    }

    // Reuse an active inflight discovery instead of discarding it and restarting a slow cold crawl!
    let inflight = this.inflightChecks.get(hostKey)
    if (!inflight) {
      inflight = this.discoverAndVerifyHost(hostKey)
        .then((res) => {
          if (res.length === 0) {
            this.negativeCheckMemo.set(hostKey, Date.now() + NEGATIVE_DISCOVERY_TTL_MS)
          } else {
            this.negativeCheckMemo.delete(hostKey)
          }
          return res
        })
        .finally(() => {
          if (this.inflightChecks.get(hostKey) === inflight) {
            this.inflightChecks.delete(hostKey)
          }
        })
      this.inflightChecks.set(hostKey, inflight)
    }
    const discovered = await inflight
    return discovered.filter((ip) => !excluded.has(ip))
  }

  /**
   * Proactively warms verified substituted IPv4 routes for Google Cloud Code gate hosts at engine startup
   * and periodically in the background. Runs sequentially (primary host first, sharing answers with sibling)
   * so providers like `geohide.ru` are never hit with burst rate-limiting!
   */
  async warmGateHosts(): Promise<void> {
    this.maybeRefreshDnsAiEndpoints()
    const primaryHost = GATE_WARM_HOSTS[0]
    const primaryIps = await this.resolveSubstitutedAddresses(primaryHost).catch(() => [] as string[])
    if (primaryIps.length > 0) {
      // Mirror verified primary Cloud Code endpoints onto the sibling host without extra DoH bursts
      const srcMap = this.hostEndpoints.get(primaryHost)
      if (srcMap) {
        for (const altHost of GATE_WARM_HOSTS.slice(1)) {
          let dstMap = this.hostEndpoints.get(altHost)
          if (!dstMap) {
            dstMap = new Map()
            this.hostEndpoints.set(altHost, dstMap)
          }
          for (const [ip, ep] of srcMap.entries()) {
            if (ep.reachable && !ep.refused && !dstMap.has(ip)) {
              dstMap.set(ip, { ...ep })
            }
          }
        }
      }
    }
    // Warm carrier-SNI sequentially AFTER primary direct discovery so providers like geohide.ru
    // hit the 60s cached DoH answer instead of burst rate-limiting parallel queries!
    await this.resolveCarrierSniAddresses(primaryHost, GATE_CARRIER_SNI_HOST).catch(() => [] as string[])
  }

  /**
   * Resolves substituted Smart-DNS IPv4 addresses for a carrier SNI (`generativelanguage.googleapis.com`),
   * including resolvers like `xbox-dns.ru` that dropped `cloudcode-pa` while keeping `generativelanguage`.
   * Because Google's ESF frontend routes `*.googleapis.com` on the HTTP `Host` header inside a verified
   * `*.googleapis.com` TLS connection (zero MITM), a carrier SNI reaches `daily-cloudcode-pa.googleapis.com`.
   */
  async resolveCarrierSniAddresses(
    targetHostname: string,
    carrierHost = "generativelanguage.googleapis.com",
    excludeIps?: Iterable<string>,
    options?: { forceRefresh?: boolean }
  ): Promise<string[]> {
    const cacheKey = `${targetHostname.toLowerCase()}@carrier:${carrierHost.toLowerCase()}`
    const excluded = new Set(excludeIps || [])
    const forceRefresh = Boolean(options?.forceRefresh)
    if (!forceRefresh) {
      const cached = this.getCachedAddresses(cacheKey).filter((ip) => !excluded.has(ip))
      if (cached.length > 0) return cached
      const negUntil = this.negativeCheckMemo.get(cacheKey)
      if (negUntil && negUntil > Date.now()) return []
    } else {
      this.negativeCheckMemo.delete(cacheKey)
    }

    let inflight = this.inflightChecks.get(cacheKey)
    if (!inflight) {
      inflight = this.discoverCarrierEndpoints(targetHostname.toLowerCase(), carrierHost.toLowerCase(), cacheKey)
        .then((res) => {
          if (res.length === 0) {
            this.negativeCheckMemo.set(cacheKey, Date.now() + NEGATIVE_DISCOVERY_TTL_MS)
          } else {
            this.negativeCheckMemo.delete(cacheKey)
          }
          return res
        })
        .finally(() => {
          if (this.inflightChecks.get(cacheKey) === inflight) {
            this.inflightChecks.delete(cacheKey)
          }
        })
      this.inflightChecks.set(cacheKey, inflight)
    }
    const discovered = await inflight
    return discovered.filter((ip) => !excluded.has(ip))
  }

  private async discoverCarrierEndpoints(
    targetHost: string,
    carrierHost: string,
    cacheKey: string
  ): Promise<string[]> {
    const providers: ProviderSlot[] = [
      ...this.getProviders(),
      ...XBOX_DNS_UDP_SERVERS.map((ip, idx) => ({
        name: `xbox-dns-${idx + 1}`,
        server: { kind: "udp" as const, ip },
      })),
    ]
    let epMap = this.hostEndpoints.get(cacheKey)
    if (!epMap) {
      epMap = new Map()
      this.hostEndpoints.set(cacheKey, epMap)
    }

    // Stream each provider's lookup directly into TLS carrier-SNI probing with early resolve.
    // CRITICAL: Some providers (e.g. geohide.ru) return substituted IPs ONLY for `targetHost`
    // (`daily-cloudcode-pa.googleapis.com`) and return empty for `generativelanguage.googleapis.com`,
    // yet those exact IPs accept carrier-SNI `generativelanguage.googleapis.com` in ~280ms!
    // Query BOTH `carrierHost` and `targetHost` (plus any already-learned proxy IPs) in parallel.
    const refCarrierPromise = this.queryReferenceIps(carrierHost, 1600)
    const refTargetPromise =
      targetHost !== carrierHost ? this.queryReferenceIps(targetHost, 1600) : refCarrierPromise
    const probedIps = new Set<string>()
    let earlyResolve: (() => void) | null = null
    let graceTimer: ReturnType<typeof setTimeout> | null = null
    const earlyReady = new Promise<void>((resolve) => {
      earlyResolve = resolve
    })

    const triggerEarlyResolve = () => {
      if (!graceTimer) {
        graceTimer = setTimeout(() => {
          earlyResolve?.()
        }, 250)
      }
    }

    const probeCarrierIp = async (ip: string, providerName: string): Promise<boolean> => {
      if (probedIps.has(ip)) {
        const existing = epMap!.get(ip)
        const alive = Boolean(
          existing?.reachable &&
            !(existing.refused && (existing.refusedUntil ?? existing.checkedAt + REFUSED_COOLDOWN_MS) > Date.now())
        )
        if (alive) triggerEarlyResolve()
        return alive
      }
      probedIps.add(ip)
      const existing = epMap!.get(ip)
      const now = Date.now()
      const stillRefused = Boolean(
        existing?.refused && (existing.refusedUntil ?? existing.checkedAt + REFUSED_COOLDOWN_MS) > now
      )
      if (stillRefused) return false
      const probe = await this.probeSubstitutedEndpoint(targetHost, ip, 2600, carrierHost)
      const isRefused = probe.refused
      epMap!.set(ip, {
        ip,
        provider: providerName,
        checkedAt: Date.now(),
        latencyMs: probe.latencyMs,
        reachable: probe.reachable,
        refused: isRefused,
        refusedUntil: isRefused ? Date.now() + REFUSED_COOLDOWN_MS : 0,
        transportBenchedUntil: existing?.transportBenchedUntil && existing.transportBenchedUntil > Date.now()
          ? existing.transportBenchedUntil
          : 0,
        proven: isRefused ? false : Boolean(existing?.proven),
        directAnswer: true,
      })
      const ok = probe.reachable && !isRefused
      if (ok) triggerEarlyResolve()
      return ok
    }

    const providerTasks = providers.map(async (p) => {
      const budget = p.name === "geohide.ru" ? 3000 : 2200
      const [ansCarrier, ansTarget, refCarrier, refTarget] = await Promise.all([
        this.askProvider(p, carrierHost, budget),
        targetHost !== carrierHost ? this.askProvider(p, targetHost, budget) : Promise.resolve([] as string[]),
        refCarrierPromise,
        refTargetPromise,
      ])
      const known = Array.from(this.learnedProxyIps.get(p.name)?.ips || [])
      const candidateIps = new Set<string>()

      const vCarrier = classifyDnsAnswer(ansCarrier, refCarrier, known)
      if (vCarrier === "substituted" || vCarrier === "sibling") {
        for (const ip of ansCarrier.filter(isPublicUnicastIpv4)) candidateIps.add(ip)
      }
      if (targetHost !== carrierHost) {
        const vTarget = classifyDnsAnswer(ansTarget, refTarget, known)
        if (vTarget === "substituted" || vTarget === "sibling") {
          for (const ip of ansTarget.filter(isPublicUnicastIpv4)) candidateIps.add(ip)
        }
      }
      for (const ip of known) {
        if (isPublicUnicastIpv4(ip)) candidateIps.add(ip)
      }
      if (candidateIps.size === 0) return

      // Trigger early resolve as soon as ANY individual IP verifies healthy (never block behind dead sibling IPs!)
      await Promise.all(Array.from(candidateIps).map((ip) => probeCarrierIp(ip, p.name)))
    })

    const allDone = Promise.allSettled(providerTasks).then(() => {
      if (graceTimer) clearTimeout(graceTimer)
      earlyResolve?.()
    })

    await Promise.race([earlyReady, allDone])
    const found = this.getCachedAddresses(cacheKey)
    if (found.length > 0) return found
    await allDone
    return this.getCachedAddresses(cacheKey)
  }

  private async discoverAndVerifyHost(hostKey: string): Promise<string[]> {
    const providers = this.getProviders()
    let epMap = this.hostEndpoints.get(hostKey)
    if (!epMap) {
      epMap = new Map()
      this.hostEndpoints.set(hostKey, epMap)
    }

    // Fetch honest reference IPs (with authoritative Google /16 blocks) in parallel with direct provider queries.
    // Do NOT block behind slow sequential control-domain learning: providers like dns-ai.ru serve dedicated
    // per-service /16 egress pools (e.g. cloudcode-pa on 31.58.x.x vs chatgpt.com on 31.31.x.x)!
    const refPromise = this.queryReferenceIps(hostKey, 1400)
    const probedIps = new Set<string>()

    const isCloudCodeHost =
      hostKey === "daily-cloudcode-pa.googleapis.com" || hostKey === "cloudcode-pa.googleapis.com"
    const carrierCacheKey = `${hostKey}@carrier:${GATE_CARRIER_SNI_HOST}`

    // Stream each provider's lookup directly into TLS probing without waiting for dead providers or dead
    // sibling IPs (e.g. geohide.ru returns 2 fast IPs + 3 dead IPs) to time out!
    // Trigger a brief 250ms grace window the INSTANT any single direct substituted IP verifies healthy.
    let earlyResolve: (() => void) | null = null
    let graceTimer: ReturnType<typeof setTimeout> | null = null
    const earlyReady = new Promise<void>((resolve) => {
      earlyResolve = resolve
    })
    const triggerEarlyResolve = () => {
      if (!graceTimer) {
        graceTimer = setTimeout(() => {
          earlyResolve?.()
        }, 250)
      }
    }

    const probeCandidate = async (ip: string, providerName: string, directAnswer: boolean): Promise<boolean> => {
      if (probedIps.has(ip)) {
        const existing = epMap!.get(ip)
        if (existing && directAnswer && !existing.directAnswer) {
          existing.directAnswer = true
        }
        const alive = Boolean(
          existing?.reachable &&
            !(existing.refused && (existing.refusedUntil ?? existing.checkedAt + REFUSED_COOLDOWN_MS) > Date.now())
        )
        if (alive && directAnswer) triggerEarlyResolve()
        return alive
      }
      probedIps.add(ip)
      const existing = epMap!.get(ip)
      const now = Date.now()
      // Never allow an unauthenticated probe to erase a fresh measured region refusal (5m window)
      if (existing?.refused && (existing.refusedUntil ?? existing.checkedAt + REFUSED_COOLDOWN_MS) > now) {
        return false
      }
      const probe = await this.probeSubstitutedEndpoint(hostKey, ip, 2600)
      const isRefused = probe.refused
      epMap!.set(ip, {
        ip,
        provider: providerName,
        checkedAt: Date.now(),
        latencyMs: probe.latencyMs,
        reachable: probe.reachable,
        refused: isRefused,
        refusedUntil: isRefused ? Date.now() + REFUSED_COOLDOWN_MS : 0,
        transportBenchedUntil: existing?.transportBenchedUntil && existing.transportBenchedUntil > Date.now()
          ? existing.transportBenchedUntil
          : 0,
        proven: isRefused ? false : Boolean(existing?.proven),
        directAnswer: directAnswer || Boolean(existing?.directAnswer),
      })
      const ok = probe.reachable && !isRefused
      if (ok && directAnswer) {
        triggerEarlyResolve()
      }
      // Opportunistically test carrier-SNI in the background when direct SNI fails on Cloud Code hosts
      // (non-blocking so a dead IP never doubles discovery latency from 2.6s -> 5.2s!).
      if (isCloudCodeHost && !ok) {
        void this.probeSubstitutedEndpoint(hostKey, ip, 2600, GATE_CARRIER_SNI_HOST)
          .then((cProbe) => {
            if (!cProbe.reachable || cProbe.refused) return
            let cMap = this.hostEndpoints.get(carrierCacheKey)
            if (!cMap) {
              cMap = new Map()
              this.hostEndpoints.set(carrierCacheKey, cMap)
            }
            const prevC = cMap.get(ip)
            const prevRefused = Boolean(
              prevC?.refused && (prevC.refusedUntil ?? prevC.checkedAt + REFUSED_COOLDOWN_MS) > Date.now()
            )
            if (!prevRefused) {
              cMap.set(ip, {
                ip,
                provider: providerName,
                checkedAt: Date.now(),
                latencyMs: cProbe.latencyMs,
                reachable: true,
                refused: false,
                refusedUntil: 0,
                proven: Boolean(prevC?.proven),
                directAnswer: true,
              })
              this.negativeCheckMemo.delete(carrierCacheKey)
            }
          })
          .catch(() => {})
      }
      return ok
    }

    const providerTasks = providers.map(async (p) => {
      const budget = p.name === "geohide.ru" ? 3000 : 2200
      const [ans, refIps] = await Promise.all([this.askProvider(p, hostKey, budget), refPromise])
      const known = Array.from(this.learnedProxyIps.get(p.name)?.ips || [])
      const verdict = classifyDnsAnswer(ans, refIps, known)
      // Accept both "substituted" and "sibling" for direct answers: `classifyDnsAnswer` has already rejected
      // every passthrough/Google IP via `refIps` (including GOOGLE_AUTHORITATIVE_REF_IPS), and `probeCandidate`
      // strictly verifies Google's real TLS certificate + HTTP gate probe (zero MITM).
      if (verdict !== "substituted" && verdict !== "sibling") return
      const validIps = ans.filter(isPublicUnicastIpv4)
      if (validIps.length === 0) return

      // Also feed learnedProxyIps & discoveredCandidates with verified non-passthrough answers from this provider
      const learned = this.learnedProxyIps.get(p.name)?.ips || new Set<string>()
      for (const ip of validIps) learned.add(ip)
      this.learnedProxyIps.set(p.name, { ips: learned, updatedAt: Date.now() })
      this.recordDiscoveredCandidates(hostKey, validIps, p.name)

      // Probe every IP in parallel; `probeCandidate` fires `triggerEarlyResolve()` the instant ANY IP succeeds!
      await Promise.all(validIps.map((ip) => probeCandidate(ip, p.name, true)))
    })

    const allDone = Promise.allSettled(providerTasks).then(() => {
      if (graceTimer) clearTimeout(graceTimer)
      earlyResolve?.()
    })

    await Promise.race([earlyReady, allDone])

    const directFound = this.getCachedAddresses(hostKey)
    if (directFound.length > 0) {
      return directFound
    }

    // Only if NO direct answer succeeded AND no provider returned substituted candidates for `hostKey`,
    // try cross-domain learned proxy egresses (avoids burning 3-5s on control domains when direct
    // ISP probes simply timed out under local TSPU while proxy-side verification can use the candidates!).
    await allDone
    const afterAll = this.getCachedAddresses(hostKey)
    if (afterAll.length > 0) return afterAll
    if (this.getDiscoveredCandidateAddresses(hostKey).length > 0) return []

    await this.ensureLearnedProxySets(providers).catch(() => {})
    const borrowedCandidates: Array<[string, string]> = []
    for (const p of providers) {
      const known = this.learnedProxyIps.get(p.name)?.ips
      if (!known) continue
      for (const ip of known) {
        if (isPublicUnicastIpv4(ip) && !probedIps.has(ip)) {
          borrowedCandidates.push([ip, p.name])
        }
      }
    }
    if (borrowedCandidates.length > 0) {
      await Promise.allSettled(borrowedCandidates.map(([ip, providerName]) => probeCandidate(ip, providerName, false)))
    }

    return this.getCachedAddresses(hostKey)
  }
}
