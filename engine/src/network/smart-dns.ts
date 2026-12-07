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
const DNS_AI_BUILTIN_V4 = ["46.29.165.153", "45.15.184.29"]
const DNS_AI_REFRESH_MS = 24 * 60 * 60 * 1000
const DNS_AI_RETRY_MS = 10 * 60 * 1000

const REFERENCE_UDP_SERVERS = ["8.8.8.8", "1.1.1.1"]
const REFERENCE_STUB_IPS = new Set(["8.6.112.0", "8.47.69.0", "0.0.0.0", "127.0.0.1"])

const CONTROL_NAMES = [
  "chatgpt.com",
  "api.openai.com",
  "claude.ai",
  "gemini.google.com",
  "ai.google.dev",
]

export const SMART_DNS_CORE_HOSTS = [
  "daily-cloudcode-pa.googleapis.com",
  "cloudcode-pa.googleapis.com",
  "aicode.googleapis.com",
  "generativelanguage.googleapis.com",
] as const

const BENCH_FIRST_MS = 30_000
const BENCH_MAX_MS = 15 * 60 * 1000
const ENDPOINT_FRESH_MS = 25 * 60 * 1000
const PROXY_SET_TTL_MS = 30 * 60 * 1000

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
  proven: boolean
}

export function isPublicUnicastIpv4(ip: string): boolean {
  if (net.isIP(ip) !== 4) return false
  if (REFERENCE_STUB_IPS.has(ip)) return false
  const parts = ip.split(".").map((n) => Number(n))
  if (parts.length !== 4 || parts.some((n) => !Number.isInteger(n) || n < 0 || n > 255)) return false
  const [a, b, c] = parts
  if (a === 0 || a === 10 || a === 127) return false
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
  private readonly inflightChecks = new Map<string, Promise<string[]>>()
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
  }

  private getProviders(): ProviderSlot[] {
    const slots: ProviderSlot[] = [
      {
        name: "dns-ai.ru",
        server: { kind: "doh", host: "dns.dns-ai.ru", path: "/dns-query", addrs: this.dnsAiAddrs },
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
        const resolved = await dns.resolve4("dns.dns-ai.ru").catch(() => [] as string[])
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

  private async resolveResolverHostIps(host: string, seedAddrs?: string[]): Promise<string[]> {
    if (net.isIP(host) === 4) return [host]
    const now = Date.now()
    const cached = this.hostAddrMemo.get(host)
    if (cached && cached.expiresAt > now && cached.ips.length > 0) {
      return cached.ips
    }
    const resolved = await dns.resolve4(host).catch(() => [] as string[])
    const combined = Array.from(new Set([...resolved.filter(isPublicUnicastIpv4), ...(seedAddrs || []).filter(isPublicUnicastIpv4)]))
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

  private async askProvider(slot: ProviderSlot, domain: string, budgetMs = 2600): Promise<string[]> {
    if (slot.name === "dns-ai.ru") {
      this.maybeRefreshDnsAiEndpoints()
    }
    const s = slot.server
    if (s.kind === "udp") {
      return await this.queryUdp(s.ip, domain, budgetMs)
    }

    const ips = await this.resolveResolverHostIps(s.host, s.kind === "doh" ? s.addrs : undefined)
    if (ips.length === 0) return []

    const now = Date.now()
    const start = this.rotationIdx++
    const ordered: string[] = []
    for (let step = 0; step < ips.length; step++) {
      const cand = ips[(start + step) % ips.length]
      if (!this.isBenched(cand, now)) ordered.push(cand)
    }
    const plan = ordered.length > 0 ? ordered : ips
    const deadline = now + budgetMs

    for (const ip of plan) {
      const left = deadline - Date.now()
      if (left <= 150) break
      const slice = Math.min(2000, left)
      try {
        const res =
          s.kind === "doh"
            ? await this.queryDohH2SingleIp(s.host, s.path, ip, domain, slice)
            : await this.queryDot(s.host, s.port, ip, domain, slice)
        this.unbenchAddr(ip)
        if (res.length > 0) return res
      } catch {
        if (slice >= 1000) this.benchAddr(ip)
      }
    }
    return []
  }

  private async queryReferenceIps(domain: string, timeoutMs = 1800): Promise<string[]> {
    const settled = await Promise.allSettled(
      REFERENCE_UDP_SERVERS.map((srv) => this.queryUdp(srv, domain, timeoutMs))
    )
    const out: string[] = []
    for (const r of settled) {
      if (r.status === "fulfilled") {
        for (const ip of r.value) {
          if (isPublicUnicastIpv4(ip) && !out.includes(ip)) out.push(ip)
        }
      }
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
   * Probes a candidate substituted IPv4 over direct TLS (strict CA + SNI validation for `hostname`,
   * zero MITM) and sends a lightweight HTTP gate probe to ensure transport works and is not geo-refused.
   */
  async probeSubstitutedEndpoint(
    hostname: string,
    ip: string,
    timeoutMs = 3200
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
        servername: hostname,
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
   * A region refusal stays excluded even if unauthenticated transport probes still return 401.
   */
  feedback(hostname: string, ip: string, answered: boolean): void {
    const hostKey = hostname.toLowerCase()
    const map = this.hostEndpoints.get(hostKey)
    const entry = map?.get(ip)
    if (!entry) return
    if (answered) {
      entry.proven = true
      entry.refused = false
      entry.reachable = true
      entry.checkedAt = Date.now()
    } else {
      entry.refused = true
      entry.proven = false
      entry.checkedAt = Date.now()
    }
  }

  getCachedAddresses(hostname: string): string[] {
    const hostKey = hostname.toLowerCase()
    const map = this.hostEndpoints.get(hostKey)
    if (!map) return []
    const now = Date.now()
    const usable = Array.from(map.values()).filter(
      (e) => e.reachable && !e.refused && now - e.checkedAt < ENDPOINT_FRESH_MS
    )
    usable.sort((a, b) => Number(b.proven) - Number(a.proven) || a.latencyMs - b.latencyMs)
    return usable.map((e) => e.ip)
  }

  /**
   * Resolves and verifies substituted Smart-DNS IPv4 addresses for `hostname`.
   * Returns empty array if no provider currently substitutes `hostname` with a live, valid TLS frontend.
   */
  async resolveSubstitutedAddresses(hostname: string, excludeIps?: Iterable<string>): Promise<string[]> {
    const hostKey = hostname.toLowerCase()
    const excluded = new Set(excludeIps || [])
    const cached = this.getCachedAddresses(hostKey).filter((ip) => !excluded.has(ip))
    if (cached.length > 0) return cached

    let inflight = this.inflightChecks.get(hostKey)
    if (!inflight) {
      inflight = this.discoverAndVerifyHost(hostKey).finally(() => {
        this.inflightChecks.delete(hostKey)
      })
      this.inflightChecks.set(hostKey, inflight)
    }
    const discovered = await inflight
    return discovered.filter((ip) => !excluded.has(ip))
  }

  private async discoverAndVerifyHost(hostKey: string): Promise<string[]> {
    const providers = this.getProviders()
    await this.ensureLearnedProxySets(providers)
    const refIps = await this.queryReferenceIps(hostKey, 1800)

    const candidates = new Map<string, string>() // ip -> providerName
    await Promise.allSettled(
      providers.map(async (p) => {
        const ans = await this.askProvider(p, hostKey, 2500)
        const known = Array.from(this.learnedProxyIps.get(p.name)?.ips || [])
        const verdict = classifyDnsAnswer(ans, refIps, known)
        if (verdict === "substituted") {
          for (const ip of ans.filter(isPublicUnicastIpv4)) {
            if (!candidates.has(ip)) candidates.set(ip, p.name)
          }
        }
      })
    )

    // Also include learned proxy egresses from providers that front multi-SNI reverse proxies
    for (const p of providers) {
      const known = this.learnedProxyIps.get(p.name)?.ips
      if (!known) continue
      for (const ip of known) {
        if (isPublicUnicastIpv4(ip) && !candidates.has(ip)) {
          candidates.set(ip, p.name)
        }
      }
    }

    if (candidates.size === 0) return []

    let epMap = this.hostEndpoints.get(hostKey)
    if (!epMap) {
      epMap = new Map()
      this.hostEndpoints.set(hostKey, epMap)
    }

    await Promise.allSettled(
      Array.from(candidates.entries()).map(async ([ip, providerName]) => {
        const existing = epMap!.get(ip)
        // Never allow an unauthenticated probe to erase a measured region refusal
        if (existing?.refused && Date.now() - existing.checkedAt < ENDPOINT_FRESH_MS) {
          return
        }
        const probe = await this.probeSubstitutedEndpoint(hostKey, ip, 3000)
        epMap!.set(ip, {
          ip,
          provider: providerName,
          checkedAt: Date.now(),
          latencyMs: probe.latencyMs,
          reachable: probe.reachable,
          refused: existing?.refused || probe.refused,
          proven: probe.refused ? false : Boolean(existing?.proven),
        })
      })
    )

    return this.getCachedAddresses(hostKey)
  }
}
