import { randomBytes } from "node:crypto"
import dns from "node:dns/promises"
import http from "node:http"
import http2 from "node:http2"
import https from "node:https"
import net from "node:net"
import { Readable } from "node:stream"
import tls from "node:tls"
import {
  constants as zlibConstants,
  createBrotliDecompress,
  createGunzip,
  createInflate,
  gzipSync,
} from "node:zlib"
import { HttpsProxyAgent } from "https-proxy-agent"
import { SocksProxyAgent } from "socks-proxy-agent"
import type { EngineEnv } from "../config/env.js"
import type { EngineDatabase } from "../db/database.js"
import type { EventBus } from "../events/bus.js"
import type { CryptoVault } from "../security/crypto.js"
import { generateId } from "../security/crypto.js"
import { DohResolver } from "./doh.js"
import {
  buildDnsWireQuery,
  classifyDnsAnswer,
  isPublicUnicastIpv4,
  parseDnsWireARecords,
  SmartDnsUnlocker,
} from "./smart-dns.js"
import {
  detectCountryFromName,
  isAutoRouterProxy,
  isSingboxProtocol,
  parseProxyUri,
  parseSubscriptionPayload,
  SingboxManager,
  type ParsedProxyUri,
  type ProxyProtocol,
  type SingboxNodeBinding,
} from "./singbox.js"

export interface DomainVerification {
  ok: boolean
  statusCode: number
  latencyMs: number
  checkedAt: string
  blockedReason?: string
  cooldownUntil?: string | null
}

export interface ProxyRecord {
  id: string
  ownerUserId: string | null
  name: string
  protocol: ProxyProtocol
  rawUri: string
  host: string
  port: number
  country: string
  tags: string[]
  subscriptionId: string | null
  localPort: number | null
  enabled: boolean
  healthStatus: "healthy" | "degraded" | "blocked" | "unchecked"
  latencyMs: number | null
  verifiedDomains: Record<string, DomainVerification>
  failCount: number
  cooldownUntil: string | null
  lastCheckedAt: string | null
  lastError: string
  isAutoRouter?: boolean
  createdAt: string
  updatedAt: string
}

export interface BypassRuleRecord {
  id: string
  domainPattern: string
  service: string
  strategy: "auto_canary" | "proxy_pool" | "specific_proxy" | "direct"
  proxyId: string | null
  forceIpv4: boolean
  dohEnabled: boolean
  canaryUrl: string
  enabled: boolean
  priority: number
  createdAt: string
}

export interface ResolvedRoute {
  mode: "direct" | "proxy"
  proxy: ProxyRecord | null
  effectiveProxyUrl: string | null
  forceIpv4: boolean
  dohEnabled: boolean
  matchedRule: BypassRuleRecord | null
  smartDnsIp?: string | null
  carrierSni?: string | null
}

export interface RoutedFetchProgress {
  phase: "proxy_failover" | "unchecked_probe" | "smart_dns" | "carrier_sni"
  message: string
  proxyName?: string
  attempt: number
  total?: number
}

export interface RoutedFetchOptions {
  method?: string
  headers?: Record<string, string>
  body?: string | Buffer
  timeoutMs?: number
  connectTimeoutMs?: number
  failoverBudgetMs?: number
  signal?: AbortSignal
  preferredProxyMode?: "auto" | "direct" | "specific" | "pool"
  preferredProxyId?: string | null
  stickyProxyId?: string | null
  stickyCountry?: string | null
  strictCountry?: boolean
  avoidProxyIds?: string[]
  /** Softly deprioritized proxy ID (e.g. just reset by the user so a fresh router is picked first). */
  softAvoidProxyId?: string | null
  /** Hard-excluded external exit IPs already owned by another active account of the SAME provider. */
  blockedExitIps?: string[]
  /** True when another active account of the SAME provider already uses direct (server IP) routing. */
  blockDirectForSameService?: boolean
  ownerUserId?: string | null
  excludeProxyIds?: string[]
  skipRecordOutcome?: boolean
  /** Pre-resolved route reused on attempt 0 to eliminate redundant route resolution work. */
  preResolvedRoute?: ResolvedRoute
  /** Internal flag used when retrying without Content-Encoding: gzip if an upstream rejects gzip. */
  skipAutoGzip?: boolean
  onProgress?: (info: RoutedFetchProgress) => void
}

const RESTRICTED_ORIGIN_COUNTRIES = new Set(["RU", "BY", "CN", "HK", "MO", "IR", "KP", "SY", "CU"])
const TRACE_HOSTS = ["www.cloudflare.com", "chatgpt.com", "claude.ai"] as const
const MACHINE_EXIT_TTL_MS = 10 * 60 * 1000
const GOOGLE_CLOUDCODE_HOST = "daily-cloudcode-pa.googleapis.com"
const GOOGLE_CLOUDCODE_ALT_HOST = "cloudcode-pa.googleapis.com"
const GOOGLE_AICODE_HOST = "aicode.googleapis.com"
export const GOOGLE_GEO_CACHE_KEY = "__google_geo__"
export const GOOGLE_PROVEN_CACHE_KEY = "__google_proven__"
const PROXY_EXIT_META_KEY = "__exit__"
const GOOGLE_CARRIER_SNI_HOST = "generativelanguage.googleapis.com"
const GOOGLE_AI_HOSTS = new Set([
  GOOGLE_CLOUDCODE_HOST,
  GOOGLE_CLOUDCODE_ALT_HOST,
  GOOGLE_AICODE_HOST,
  "generativelanguage.googleapis.com",
])
const GOOGLE_GEO_CACHE_TTL_MS = 30 * 60 * 1000
const GOOGLE_PROVEN_TTL_MS = 60 * 60 * 1000
const GEO_RESTRICTED_AI_HOSTS = [
  "googleapis.com",
  "anthropic.com",
  "claude.ai",
  "openai.com",
  "chatgpt.com",
  "githubcopilot.com",
]

function normalizeSubscriptionNodeKey(name: string): string {
  return name
    .replace(/\s+\d+(?:\.\d+)?\s*\/\s*\d+(?:\.\d+)?\s*(?:kb|mb|gb|tb)\b.*$/i, "")
    .replace(/\s+/g, " ")
    .trim()
    .toLowerCase()
}

export function buildSubscriptionRequestHeaders(ua: string, hwid: string): Record<string, string> {
  return {
    "User-Agent": ua,
    "x-hwid": hwid,
    "x-device-os": "macOS",
    "x-ver-os": "15.2",
    "x-device-model": "MacBookPro18,3",
    Accept: "*/*",
  }
}

export function isPlaceholderSubscriptionNode(node: ParsedProxyUri): boolean {
  const host = String(node.host || "")
    .trim()
    .replace(/^\[|\]$/g, "")
    .toLowerCase()
  const port = Number(node.port)
  if (!host || host === "0.0.0.0" || host === "::") {
    return true
  }
  if (!Number.isFinite(port) || port <= 1) {
    return true
  }
  // VPN tunnel protocols (VLESS/VMess/Trojan/Shadowsocks/Hysteria2) pointing to loopback are always
  // synthetic panel banner/info nodes; local HTTP/SOCKS5 proxies on 127.0.0.1:<port> remain valid.
  if (
    isSingboxProtocol(node.protocol) &&
    (host === "127.0.0.1" || host === "::1" || host === "localhost")
  ) {
    return true
  }
  return false
}

export function isModelGenerationUrl(rawUrl: string): boolean {
  const lower = rawUrl.toLowerCase()
  return (
    lower.includes(":generatecontent") ||
    lower.includes(":streamgeneratecontent") ||
    lower.includes("/chat/completions") ||
    lower.includes("/v1/messages") ||
    lower.includes("/v1/responses") ||
    lower.includes("/responses")
  )
}

function isPrivateOrReservedIpv4(ip: string): boolean {
  const parts = ip.split(".").map((n) => Number(n))
  if (parts.length !== 4 || parts.some((n) => !Number.isInteger(n) || n < 0 || n > 255)) return true
  const [a, b] = parts
  if (a === 0 || a === 10 || a === 127) return true
  if (a === 100 && b >= 64 && b <= 127) return true // CGNAT
  if (a === 169 && b === 254) return true // Link-local / cloud metadata
  if (a === 172 && b >= 16 && b <= 31) return true // RFC1918
  if (a === 192 && b === 168) return true // RFC1918
  if (a === 192 && b === 0 && (parts[2] === 0 || parts[2] === 2)) return true
  if (a === 198 && (b === 18 || b === 19)) return true
  if (a >= 224) return true // Multicast / reserved
  return false
}

function isPrivateOrReservedIp(ip: string): boolean {
  const trimmed = ip.trim().toLowerCase()
  const ver = net.isIP(trimmed)
  if (ver === 4) return isPrivateOrReservedIpv4(trimmed)
  if (ver === 6) {
    if (trimmed === "::" || trimmed === "::1") return true
    if (trimmed.startsWith("fe80:") || trimmed.startsWith("fc") || trimmed.startsWith("fd") || trimmed.startsWith("ff")) {
      return true
    }
    const v4Mapped = /^::ffff:(\d+\.\d+\.\d+\.\d+)$/i.exec(trimmed)
    if (v4Mapped) return isPrivateOrReservedIpv4(v4Mapped[1])
    return false
  }
  return true
}

export function validateTunnelTarget(hostRaw: string, portRaw: number): { ok: boolean; host: string; port: number; reason?: string } {
  const host = String(hostRaw || "").trim().replace(/^\[|\]$/g, "").toLowerCase()
  const port = Number(portRaw)
  if (!Number.isInteger(port) || (port !== 443 && port !== 80)) {
    return { ok: false, host, port, reason: "Only ports 443 and 80 are allowed for proxy tunnel" }
  }
  if (!host || host.length > 253 || /[\s/\\@#?:"'<>|`$;\r\n]/.test(host)) {
    return { ok: false, host, port, reason: "Invalid target hostname" }
  }
  if (
    host === "localhost" ||
    host.endsWith(".localhost") ||
    host.endsWith(".local") ||
    host.endsWith(".internal") ||
    host.endsWith(".lan") ||
    host.endsWith(".home.arpa")
  ) {
    return { ok: false, host, port, reason: "Private/local hostnames are blocked" }
  }
  const ipVer = net.isIP(host)
  if (ipVer !== 0) {
    if (isPrivateOrReservedIp(host)) {
      return { ok: false, host, port, reason: "Private or loopback IP addresses are blocked" }
    }
    return { ok: true, host, port }
  }
  if (!host.includes(".") || !/^[a-z0-9.-]+$/.test(host) || host.startsWith(".") || host.endsWith(".") || host.includes("..")) {
    return { ok: false, host, port, reason: "Public FQDN required for proxy tunnel" }
  }
  return { ok: true, host, port }
}

function parseCdnCgiTrace(body: string): { ip?: string; loc?: string } {
  const ipMatch = /^ip=([^\r\n]+)$/m.exec(body)
  const locMatch = /^loc=([A-Za-z]{2})$/m.exec(body)
  return {
    ip: ipMatch?.[1]?.trim() || undefined,
    loc: locMatch?.[1]?.trim().toUpperCase() || undefined,
  }
}

export interface GoogleGeoProbeResult {
  ok: boolean
  blocked: boolean
  hl?: string
  latencyMs: number
  error?: string
}

export interface GoogleCleanRouteResult extends ResolvedRoute {
  googleHl?: string
  googleGeoVerified?: boolean
  googleGeoWarning?: string
}

export interface OpenedTcpTunnel {
  socket: net.Socket
  initialData: Buffer
  route: ResolvedRoute
}

function isGeoRestrictedAiHost(hostname: string): boolean {
  const lower = hostname.toLowerCase()
  return GEO_RESTRICTED_AI_HOSTS.some((h) => lower === h || lower.endsWith(`.${h}`))
}

export interface RoutedFetchResult {
  response: Response
  route: ResolvedRoute
  latencyMs: number
  geoBlockExhausted?: boolean
  geoBlockedProxyCount?: number
  geoBlockedUniqueIps?: number
}

/**
 * Transport-layer error carrying the exact `ResolvedRoute` (proxy + Smart-DNS IP) that failed or
 * stalled so higher layers (`GatewayRouter`) can immediately bench/exclude that route on retry.
 */
export class RoutedTransportError extends Error {
  constructor(
    message: string,
    public readonly route: ResolvedRoute,
    cause?: unknown
  ) {
    super(message)
    this.name = "RoutedTransportError"
    if (cause !== undefined) {
      ;(this as { cause?: unknown }).cause = cause
    }
  }
}

const GEO_BLOCK_SIGNATURES = [
  "unsupported_country",
  "unsupported_location",
  "country, region, or territory not supported",
  "region not supported",
  "region is not supported",
  "not available in your country",
  "not currently available in your location",
  "user location is not supported",
  "location is not supported",
  "cf-error-details",
  "attention required! | cloudflare",
]

const HTTP2_UPSTREAM_HOSTS = new Set([
  "daily-cloudcode-pa.googleapis.com",
  "cloudcode-pa.googleapis.com",
  "aicode.googleapis.com",
  "generativelanguage.googleapis.com",
  "api.anthropic.com",
  "api.openai.com",
  "chatgpt.com",
  "api.deepseek.com",
  "openrouter.ai",
  "api.githubcopilot.com",
  "api.individual.githubcopilot.com",
  "api.business.githubcopilot.com",
  "zcode.z.ai",
  "api.z.ai",
  "api.x.ai",
  "api.moonshot.ai",
])

const GZIP_REQUEST_HOSTS = new Set([
  "daily-cloudcode-pa.googleapis.com",
  "cloudcode-pa.googleapis.com",
  "aicode.googleapis.com",
  "generativelanguage.googleapis.com",
  "api.anthropic.com",
  "api.openai.com",
  "chatgpt.com",
  "api.individual.githubcopilot.com",
  "api.deepseek.com",
  "openrouter.ai",
  "api.x.ai",
])

const H2_FORBIDDEN_REQ_HEADERS = new Set([
  "host",
  "connection",
  "keep-alive",
  "proxy-connection",
  "transfer-encoding",
  "upgrade",
])

const H2_POOL_IDLE_TTL_MS = 120_000
const H2_POOL_PING_INTERVAL_MS = 15_000
const H2_POOL_MAX_SESSIONS = 24
const PROXY_LIST_CACHE_TTL_MS = 5_000

interface PooledH2Session {
  key: string
  session: http2.ClientHttp2Session
  proxyId: string | null
  proxyUrl: string | null
  createdAt: number
  lastUsedAt: number
  pingTimer: ReturnType<typeof setInterval>
}

export class ProxyManager {
  public readonly doh = new DohResolver()
  public readonly smartDns = new SmartDnsUnlocker()
  public readonly singbox: SingboxManager
  private canaryTimer: ReturnType<typeof setInterval> | null = null
  private subSyncTimer: ReturnType<typeof setInterval> | null = null
  private smartDnsWarmTimer: ReturnType<typeof setInterval> | null = null
  private machineExitCache: { country: string; ip: string; checkedAt: number } | null = null
  private machineExitInflight: Promise<{ country: string; ip: string } | null> | null = null
  private readonly agentCache = new Map<string, http.Agent>()
  private directHttpsAgent: https.Agent | null = null
  private readonly h2Pool = new Map<string, PooledH2Session>()
  private readonly h2Inflight = new Map<string, Promise<http2.ClientHttp2Session | null>>()
  private allProxiesCache: { items: ProxyRecord[]; expiresAt: number } | null = null
  private bypassRulesCache: { items: BypassRuleRecord[]; expiresAt: number } | null = null
  private readonly freeSocketTimers = new WeakMap<net.Socket, ReturnType<typeof setTimeout>>()
  private readonly freeSocketCloseHooked = new WeakSet<net.Socket>()
  private readonly tunnelRouteCache = new Map<string, { route: ResolvedRoute; expiresAt: number }>()
  private readonly proxyExitIps = new Map<string, string>()
  private readonly persistedExitIps = new Set<string>()
  private readonly gzipRejectedHosts = new Set<string>()
  private readonly smartDnsRecheckAt = new Map<string, number>()
  private readonly proxyRequiresCarrierSni = new Set<string>()
  /** Maps proxyId -> learned Smart-DNS bypass mode so follow-up turns succeed on Attempt 1 in ~1.5s! */
  private readonly proxyRequiresSmartDns = new Map<
    string,
    "proxy_smart" | "proxy_carrier" | "direct_smart" | "direct_carrier"
  >()
  private poolWarmInflight: Promise<void> | null = null
  private lastAutoSubRefreshAt = 0
  private hwidInitInflight: Promise<string> | null = null
  private startupWarmTimer: ReturnType<typeof setTimeout> | null = null
  private smartDnsStartupTimer: ReturnType<typeof setTimeout> | null = null
  private directSmartDnsBlockedUntil = 0
  private activeGenerationRequests = 0
  private readonly idleTrafficWaiters = new Set<() => void>()

  private isDirectSmartDnsBlocked(): boolean {
    return Date.now() < this.directSmartDnsBlockedUntil
  }

  private noteDirectSmartDnsBlocked(ttlMs = 10 * 60 * 1000): void {
    this.directSmartDnsBlockedUntil = Math.max(this.directSmartDnsBlockedUntil, Date.now() + ttlMs)
  }

  /**
   * Proactively warms verified Smart-DNS routes for Google Cloud Code (`daily-cloudcode-pa`).
   * If direct host-ISP DoH/TLS probes yield 0 endpoints (e.g. RU ISP/TSPU blocks direct Smart-DNS),
   * falls back to warming via 1 healthy non-restricted foreign proxy so Attempt #1 on user chats has
   * a 0ms warm Smart-DNS table instead of a 3-5s cold discovery penalty!
   */
  private async warmSmartDnsPool(): Promise<void> {
    if (this.database.getSettings().smartDnsBypassEnabled === false) return
    if (this.activeGenerationRequests > 0) return
    await this.smartDns.warmGateHosts().catch(() => {})
    if (this.getWarmSmartDnsAddresses(GOOGLE_CLOUDCODE_HOST, true).length > 0) return
    if (this.activeGenerationRequests > 0) return

    const machineBlocked = await this.isMachineExitBlocked().catch(() => false)
    if (machineBlocked) {
      this.noteDirectSmartDnsBlocked()
    }
    const allProxies = (await this.listProxies(undefined, true)).filter((p) => {
      if (!p.enabled || !this.getEffectiveProxyUrl(p)) return false
      if (p.healthStatus === "degraded" || p.healthStatus === "blocked") return false
      if (isSingboxProtocol(p.protocol) && !this.singbox.getStatus().running) return false
      const c = (p.country || detectCountryFromName(p.name)).trim().toUpperCase()
      if (c && RESTRICTED_ORIGIN_COUNTRIES.has(c)) return false
      return true
    })
    if (allProxies.length === 0) return
    allProxies.sort((a, b) => {
      const aHealthy = a.healthStatus === "healthy" ? 0 : 1
      const bHealthy = b.healthStatus === "healthy" ? 0 : 1
      return aHealthy - bHealthy || (a.latencyMs ?? 500) - (b.latencyMs ?? 500)
    })
    for (const candidate of allProxies.slice(0, 2)) {
      if (this.activeGenerationRequests > 0) return
      const effUrl = this.getEffectiveProxyUrl(candidate)
      if (!effUrl) continue
      const probeRoute: ResolvedRoute = {
        mode: "proxy",
        proxy: candidate,
        effectiveProxyUrl: effUrl,
        forceIpv4: false,
        dohEnabled: false,
        matchedRule: null,
      }
      const ips = await this.querySmartDnsViaProxy(probeRoute, GOOGLE_CLOUDCODE_HOST, 4_500).catch(() => [] as string[])
      const cands = Array.from(
        new Set([...ips, ...this.smartDns.getDiscoveredCandidateAddresses(GOOGLE_CLOUDCODE_HOST)])
      )
      if (cands.length === 0) continue
      const verified = await this.probeSmartDnsCandidatesViaProxy(probeRoute, GOOGLE_CLOUDCODE_HOST, cands, 2_800).catch(
        () => [] as string[]
      )
      if (verified.length > 0) return
    }
  }

  private beginGenerationTraffic(): void {
    this.activeGenerationRequests++
  }

  private endGenerationTraffic(): void {
    this.activeGenerationRequests = Math.max(0, this.activeGenerationRequests - 1)
    if (this.activeGenerationRequests === 0 && this.idleTrafficWaiters.size > 0) {
      for (const wake of Array.from(this.idleTrafficWaiters)) {
        this.idleTrafficWaiters.delete(wake)
        wake()
      }
    }
  }

  /** Pauses background maintenance probes while any live user LLM generation request is in flight. */
  private waitForIdleTraffic(maxWaitMs = 20_000): Promise<void> {
    if (this.activeGenerationRequests <= 0) return Promise.resolve()
    return new Promise((resolve) => {
      const done = () => {
        clearTimeout(timer)
        this.idleTrafficWaiters.delete(done)
        resolve()
      }
      const timer = setTimeout(done, maxWaitMs)
      timer.unref?.()
      this.idleTrafficWaiters.add(done)
    })
  }

  async getOrCreateSubscriptionHwid(): Promise<string> {
    const existing = String(this.database.getSettings().subscriptionHwid || "").trim()
    if (existing) return existing
    if (this.hwidInitInflight) return this.hwidInitInflight
    this.hwidInitInflight = (async () => {
      const recheck = String(this.database.getSettings().subscriptionHwid || "").trim()
      if (recheck) return recheck
      const subscriptionHwid = randomBytes(16).toString("hex")
      await this.database.updateSettings({ subscriptionHwid })
      return subscriptionHwid
    })().finally(() => {
      this.hwidInitInflight = null
    })
    return this.hwidInitInflight
  }

  private invalidateProxyCache(): void {
    this.allProxiesCache = null
  }

  private invalidateBypassRulesCache(): void {
    this.bypassRulesCache = null
  }

  private evictH2Entry(key: string): void {
    const entry = this.h2Pool.get(key)
    if (!entry) return
    this.h2Pool.delete(key)
    clearInterval(entry.pingTimer)
    try {
      if (!entry.session.destroyed) entry.session.destroy()
    } catch {
      // ignore
    }
  }

  private closeH2SessionsFor(proxyId: string | null, proxyUrl: string | null): void {
    for (const [key, entry] of this.h2Pool.entries()) {
      if ((proxyId && entry.proxyId === proxyId) || (proxyUrl && entry.proxyUrl === proxyUrl)) {
        this.evictH2Entry(key)
      }
    }
  }

  private closeAllH2Sessions(): void {
    for (const key of Array.from(this.h2Pool.keys())) {
      this.evictH2Entry(key)
    }
    this.h2Inflight.clear()
  }

  private hasWarmH2SessionForProxy(proxyId: string): boolean {
    for (const entry of this.h2Pool.values()) {
      if (entry.proxyId === proxyId && !entry.session.destroyed && !entry.session.closed) {
        return true
      }
    }
    return false
  }

  /**
   * Immediately closes and evicts pooled keep-alive sockets & HTTP/2 sessions for a proxy that just returned
   * a regional refusal or hard connection failure, preventing sticky reuse of a refused exit.
   */
  cutProxyTunnels(proxyOrUrl: ProxyRecord | string | null | undefined): void {
    if (!proxyOrUrl) return
    const url = typeof proxyOrUrl === "string" ? proxyOrUrl : this.getEffectiveProxyUrl(proxyOrUrl)
    if (url) {
      const cached = this.agentCache.get(url)
      if (cached) {
        try {
          cached.destroy()
        } catch {
          // ignore
        }
        this.agentCache.delete(url)
      }
    }
    const proxyId = typeof proxyOrUrl === "string" ? null : proxyOrUrl.id
    this.closeH2SessionsFor(proxyId, url)
    for (const [key, entry] of this.tunnelRouteCache.entries()) {
      if ((proxyId && entry.route.proxy?.id === proxyId) || (url && entry.route.effectiveProxyUrl === url)) {
        this.tunnelRouteCache.delete(key)
      }
    }
  }

  private resetAllProxyAgents(): void {
    for (const agent of this.agentCache.values()) {
      try {
        agent.destroy()
      } catch {
        // ignore
      }
    }
    this.agentCache.clear()
    this.closeAllH2Sessions()
    this.tunnelRouteCache.clear()
  }

  private clearFreeSocketTimer(sock: net.Socket): void {
    const existing = this.freeSocketTimers.get(sock)
    if (existing) {
      clearTimeout(existing)
      this.freeSocketTimers.delete(sock)
    }
  }

  private getOrCreateProxyAgent(proxyUrl: string): http.Agent {
    let cached = this.agentCache.get(proxyUrl)
    if (!cached) {
      const agentOpts = { keepAlive: true, keepAliveMsecs: 15_000, maxFreeSockets: 4 }
      cached = proxyUrl.startsWith("socks")
        ? new SocksProxyAgent(proxyUrl, agentOpts)
        : new HttpsProxyAgent(proxyUrl, agentOpts)
      // Evict idle free sockets after 90s using WeakMap timers (0 "timeout" listeners on TLSSocket!)
      const agentRef = cached
      cached.on("free", (sock: net.Socket) => {
        this.clearFreeSocketTimer(sock)
        const timer = setTimeout(() => {
          this.freeSocketTimers.delete(sock)
          const freeBuckets = Object.values(
            (agentRef as unknown as { freeSockets?: Record<string, net.Socket[]> }).freeSockets || {}
          )
          const stillIdle = freeBuckets.some((bucket) => Array.isArray(bucket) && bucket.includes(sock))
          if (stillIdle && !sock.destroyed) {
            try {
              sock.destroy()
            } catch {
              // ignore
            }
          }
        }, 90_000)
        timer.unref?.()
        this.freeSocketTimers.set(sock, timer)
        if (!this.freeSocketCloseHooked.has(sock)) {
          this.freeSocketCloseHooked.add(sock)
          sock.once("close", () => this.clearFreeSocketTimer(sock))
        }
      })
      if (this.agentCache.size > 64) {
        const firstKey = this.agentCache.keys().next().value
        if (firstKey) {
          this.agentCache.get(firstKey)?.destroy()
          this.agentCache.delete(firstKey)
        }
      }
      this.agentCache.set(proxyUrl, cached)
    }
    return cached
  }

  private noteProxyExitIp(proxyId: string, ip?: string | null): void {
    const clean = String(ip || "").trim()
    if (!clean) return
    this.proxyExitIps.set(proxyId, clean)
    const dedupeKey = `${proxyId}:${clean}`
    if (this.persistedExitIps.has(dedupeKey)) return
    this.persistedExitIps.add(dedupeKey)
    if (this.persistedExitIps.size > 1024) {
      const oldest = this.persistedExitIps.values().next().value
      if (oldest) this.persistedExitIps.delete(oldest)
    }
    this.getProxyById(proxyId)
      .then((proxy) => {
        if (!proxy) return
        const existingTag = proxy.verifiedDomains[PROXY_EXIT_META_KEY]?.blockedReason
        if (existingTag === `ip:${clean}`) return
        const nextVd = {
          ...proxy.verifiedDomains,
          [PROXY_EXIT_META_KEY]: {
            ok: true,
            statusCode: 200,
            latencyMs: proxy.latencyMs || 0,
            checkedAt: new Date().toISOString(),
            blockedReason: `ip:${clean}`,
            cooldownUntil: null,
          },
        }
        return this.database
          .execute("UPDATE proxies SET verified_domains_json = ? WHERE id = ?", [JSON.stringify(nextVd), proxyId])
          .then(() => this.invalidateProxyCache())
      })
      .catch(() => {})
  }

  private getKnownExitIp(proxy: ProxyRecord): string | null {
    const mem = this.proxyExitIps.get(proxy.id)
    if (mem) return mem
    const persisted = proxy.verifiedDomains[PROXY_EXIT_META_KEY]?.blockedReason
    if (persisted && persisted.startsWith("ip:")) {
      const ip = persisted.slice(3).trim()
      if (ip) {
        this.proxyExitIps.set(proxy.id, ip)
        return ip
      }
    }
    return null
  }

  async getProxyKnownExitIpById(proxyId: string): Promise<string | null> {
    if (!proxyId) return null
    const mem = this.proxyExitIps.get(proxyId)
    if (mem) return mem
    const p = await this.getProxyById(proxyId)
    return p ? this.getKnownExitIp(p) : null
  }

  getCachedMachineExitIp(): string | null {
    return this.machineExitCache?.ip || null
  }

  private async buildSameServiceIpGuard(
    options?: { avoidProxyIds?: string[]; blockedExitIps?: string[] },
    knownProxies?: ProxyRecord[]
  ): Promise<{ blockedIps: Set<string>; avoidIds: Set<string>; isBlocked: (p: ProxyRecord) => boolean }> {
    const avoidIds = new Set<string>((options?.avoidProxyIds || []).filter(Boolean))
    const blockedIps = new Set<string>(
      (options?.blockedExitIps || []).map((s) => String(s || "").trim()).filter(Boolean)
    )
    if (avoidIds.size > 0) {
      const byId = knownProxies ? new Map(knownProxies.map((p) => [p.id, p])) : null
      for (const pid of avoidIds) {
        const mem = this.proxyExitIps.get(pid)
        if (mem) {
          blockedIps.add(mem)
          continue
        }
        const p = byId ? byId.get(pid) : await this.getProxyById(pid)
        const ip = p ? this.getKnownExitIp(p) : null
        if (ip) blockedIps.add(ip)
      }
    }
    // Strict 1-exit-IP-per-provider rule:
    // - When a proxy's real exit IP is known, decide strictly by exit IP (ignoring proxy.id!).
    // - When a proxy's exit IP is not known yet, avoid reusing the exact same unprobed proxy ID
    //   already held by another active account of the same provider.
    const isBlocked = (p: ProxyRecord): boolean => {
      const ip = this.getKnownExitIp(p)
      if (ip) return blockedIps.has(ip)
      return avoidIds.has(p.id)
    }
    return { blockedIps, avoidIds, isBlocked }
  }

  constructor(
    private readonly env: EngineEnv,
    private readonly database: EngineDatabase,
    private readonly vault: CryptoVault,
    private readonly bus: EventBus
  ) {
    this.singbox = new SingboxManager(env)
  }

  async initialize(): Promise<void> {
    // Backfill ISO-2 country codes from proxy names/flags for all existing proxies
    // and clear legacy LLM-TTFT-poisoned latencies (> 3500ms) so warm healthy nodes aren't falsely penalized
    const existing = await this.listProxies()
    for (const p of existing) {
      if (!p.country) {
        const detected = detectCountryFromName(p.name)
        if (detected) {
          await this.database.execute("UPDATE proxies SET country = ? WHERE id = ?", [detected, p.id])
        }
      }
      if (p.healthStatus === "healthy" && typeof p.latencyMs === "number" && p.latencyMs > 3500) {
        await this.database.execute("UPDATE proxies SET latency_ms = NULL WHERE id = ?", [p.id])
      }
    }
    // Recover all proxies previously poisoned by false geo/canary/WAF blocks (400/403/451/hl=/cloudflare/access denied)
    const POISON_ERR_RE = /\(hl=|geo|canary|waf|403|400|451|location|region|country|cloudflare|access denied|eligible/i
    for (const p of existing) {
      let vdChanged = false
      const cleaned: Record<string, DomainVerification> = {}
      for (const [k, v] of Object.entries(p.verifiedDomains || {})) {
        const isPoisonEntry =
          v &&
          v.ok === false &&
          (k === GOOGLE_GEO_CACHE_KEY ||
            v.statusCode === 400 ||
            v.statusCode === 403 ||
            v.statusCode === 451 ||
            (v.blockedReason ? POISON_ERR_RE.test(v.blockedReason) : false))
        if (isPoisonEntry) {
          vdChanged = true
          continue
        }
        cleaned[k] = v
      }
      const isPoisonedProxy =
        p.healthStatus === "blocked" ||
        (Boolean(p.cooldownUntil) && POISON_ERR_RE.test(p.lastError || "")) ||
        (p.healthStatus === "degraded" && POISON_ERR_RE.test(p.lastError || ""))
      if (isPoisonedProxy) {
        await this.database.execute(
          `UPDATE proxies
           SET health_status = 'unchecked', cooldown_until = NULL, fail_count = 0, last_error = '', verified_domains_json = ?
           WHERE id = ?`,
          [JSON.stringify(cleaned), p.id]
        )
      } else if (vdChanged) {
        await this.database.execute(
          "UPDATE proxies SET verified_domains_json = ?, cooldown_until = NULL, fail_count = 0 WHERE id = ?",
          [JSON.stringify(cleaned), p.id]
        )
      }
    }
    if (this.singbox.hasXray()) {
      await this.database.execute(
        `UPDATE proxies
         SET health_status = 'unchecked', fail_count = 0, cooldown_until = NULL, last_error = '', verified_domains_json = '{}'
         WHERE protocol = 'vless' AND health_status IN ('degraded', 'blocked')`
      )
    }
    const settings = this.database.getSettings()
    const customSmartDns = [
      ...(settings.dohServers || []),
      ...(process.env.SMART_DNS_SERVERS ? process.env.SMART_DNS_SERVERS.split(/[\s,;]+/) : []),
    ]
    this.smartDns.setCustomServers(customSmartDns)

    await this.syncSingbox()

    // Non-blocking auto-sync of stale proxy subscriptions + parallel liveness warmup + proactive Smart-DNS
    // gate warming on startup (mirroring confeden/Antigravity's pre-warmed route table so Attempt #1 succeeds
    // with zero 400 geo-block roundtrips in both direct/no-VPN and proxy modes!).
    if (this.env.logLevel !== "silent") {
      if (settings.smartDnsBypassEnabled !== false) {
        // Defer Smart-DNS warmup by 2s so xray/sing-box finishes binding local ports and proxy-assisted
        // Smart-DNS warmup succeeds immediately on RU ISPs with 0ms cold-start on the first user chat!
        this.smartDnsStartupTimer = setTimeout(() => {
          this.smartDnsStartupTimer = null
          this.warmSmartDnsPool().catch(() => {})
        }, 2_000)
        this.smartDnsStartupTimer.unref()
        this.smartDnsWarmTimer = setInterval(() => {
          if (this.database.getSettings().smartDnsBypassEnabled !== false) {
            this.warmSmartDnsPool().catch(() => {})
          }
        }, 12 * 60 * 1000)
        this.smartDnsWarmTimer.unref()
      }
      // Defer background subscription sync + unchecked proxy warmup by 15s so startup & immediate user
      // chat requests get 100% of uplink + xray capacity without competing with 100+ background probes!
      this.startupWarmTimer = setTimeout(() => {
        this.startupWarmTimer = null
        this.syncStaleSubscriptions()
          .then(() => this.warmProxyPoolHealth({ onlyUnchecked: true }))
          .catch(() => {})
      }, 15_000)
      this.startupWarmTimer.unref()
    } else {
      this.syncStaleSubscriptions().catch(() => {})
    }
    this.subSyncTimer = setInterval(() => {
      this.syncStaleSubscriptions().catch(() => {})
    }, 5 * 60 * 1000)
    this.subSyncTimer.unref()

    if (settings.canaryProbeIntervalSec > 0) {
      this.canaryTimer = setInterval(() => {
        if (this.activeGenerationRequests > 0) return
        this.runCanarySweep({ background: true }).catch(() => {})
      }, Math.max(60, settings.canaryProbeIntervalSec) * 1000)
      this.canaryTimer.unref()
    }
  }

  shutdown(): void {
    if (this.startupWarmTimer) {
      clearTimeout(this.startupWarmTimer)
      this.startupWarmTimer = null
    }
    if (this.smartDnsStartupTimer) {
      clearTimeout(this.smartDnsStartupTimer)
      this.smartDnsStartupTimer = null
    }
    if (this.canaryTimer) {
      clearInterval(this.canaryTimer)
      this.canaryTimer = null
    }
    if (this.subSyncTimer) {
      clearInterval(this.subSyncTimer)
      this.subSyncTimer = null
    }
    if (this.smartDnsWarmTimer) {
      clearInterval(this.smartDnsWarmTimer)
      this.smartDnsWarmTimer = null
    }
    for (const agent of this.agentCache.values()) {
      agent.destroy()
    }
    this.agentCache.clear()
    if (this.directHttpsAgent) {
      this.directHttpsAgent.destroy()
      this.directHttpsAgent = null
    }
    this.closeAllH2Sessions()
    this.tunnelRouteCache.clear()
    this.singbox.stop()
  }

  /**
   * Clears cached `__google_proven__` / Smart-DNS boost on a proxy after an account explicitly resets
   * its sticky binding, so the reset proxy doesn't retain an unfair +2000 tie-breaker advantage.
   */
  async clearProxyProvenBoost(proxyId: string): Promise<void> {
    if (!proxyId) return
    const p = await this.getProxyById(proxyId)
    if (!p) return
    if (!p.verifiedDomains[GOOGLE_PROVEN_CACHE_KEY]) return
    const verified = { ...p.verifiedDomains }
    delete verified[GOOGLE_PROVEN_CACHE_KEY]
    await this.database.execute(
      "UPDATE proxies SET verified_domains_json = ?, updated_at = ? WHERE id = ?",
      [JSON.stringify(verified), new Date().toISOString(), proxyId]
    )
    this.invalidateProxyCache()
  }

  private getOrCreateDirectHttpsAgent(): https.Agent {
    if (!this.directHttpsAgent) {
      this.directHttpsAgent = new https.Agent({
        keepAlive: true,
        keepAliveMsecs: 15_000,
        maxSockets: 16,
        maxFreeSockets: 4,
      })
    }
    return this.directHttpsAgent
  }

  private mapProxyRow(row: Record<string, unknown>): ProxyRecord {
    const id = String(row.id)
    const verifiedDomains: Record<string, DomainVerification> = JSON.parse(String(row.verified_domains_json || "{}"))
    const exitTag = verifiedDomains[PROXY_EXIT_META_KEY]?.blockedReason
    if (exitTag && exitTag.startsWith("ip:")) {
      const ip = exitTag.slice(3).trim()
      if (ip) this.proxyExitIps.set(id, ip)
    }
    const provenTag = verifiedDomains[GOOGLE_PROVEN_CACHE_KEY]?.blockedReason
    if (provenTag && provenTag.startsWith("carrier_sni:")) {
      this.proxyRequiresCarrierSni.add(id)
    } else if (!this.proxyRequiresSmartDns.has(id)) {
      if (provenTag === "smart_dns:proxy_carrier") {
        this.proxyRequiresSmartDns.set(id, "proxy_carrier")
      } else if (provenTag === "smart_dns:direct_carrier") {
        this.proxyRequiresSmartDns.set(id, "direct_carrier")
      } else if (provenTag === "smart_dns:direct") {
        this.proxyRequiresSmartDns.set(id, "direct_smart")
      } else if (provenTag === "smart_dns:auto") {
        this.proxyRequiresSmartDns.set(id, "proxy_smart")
      }
    }
    const name = String(row.name)
    const country = String(row.country || "")
    const tags = JSON.parse(String(row.tags_json || "[]")) as string[]
    const subscriptionId = row.subscription_id ? String(row.subscription_id) : null
    const isAutoRouter = isAutoRouterProxy({ name, country, tags, subscriptionId })
    return {
      id,
      ownerUserId: row.owner_user_id ? String(row.owner_user_id) : null,
      name,
      protocol: String(row.protocol) as ProxyProtocol,
      rawUri: this.vault.decryptSafe(String(row.raw_uri_enc || ""), ""),
      host: String(row.host || ""),
      port: Number(row.port || 0),
      country: isAutoRouter ? "" : country,
      tags,
      subscriptionId,
      localPort: row.local_port != null ? Number(row.local_port) : null,
      enabled: Boolean(row.enabled),
      healthStatus: String(row.health_status || "unchecked") as ProxyRecord["healthStatus"],
      latencyMs: row.latency_ms != null ? Number(row.latency_ms) : null,
      verifiedDomains,
      failCount: Number(row.fail_count || 0),
      cooldownUntil: row.cooldown_until ? String(row.cooldown_until) : null,
      lastCheckedAt: row.last_checked_at ? String(row.last_checked_at) : null,
      lastError: String(row.last_error || ""),
      isAutoRouter,
      createdAt: String(row.created_at),
      updatedAt: String(row.updated_at),
    }
  }

  sanitizeProxy(p: ProxyRecord): Omit<ProxyRecord, "rawUri"> & { maskedUri: string } {
    const { rawUri, ...rest } = p
    const maskedUri = rawUri
      .replace(/(:\/\/)([^@/?#]+)(@)/, "$1***$3")
      .replace(/([?&](?:xalt|pbk|sid|password)=)[^&#]*/gi, "$1***")
    return { ...rest, maskedUri }
  }

  async listProxies(ownerUserId?: string | null, includeGlobal = true): Promise<ProxyRecord[]> {
    const canCache = this.env.logLevel !== "silent"
    let allItems: ProxyRecord[]
    if (canCache && this.allProxiesCache && this.allProxiesCache.expiresAt > Date.now()) {
      allItems = this.allProxiesCache.items
    } else {
      const rows = await this.database.query<Record<string, unknown>>(
        "SELECT * FROM proxies ORDER BY created_at DESC"
      )
      allItems = rows.map((r) => this.mapProxyRow(r))
      if (canCache) {
        this.allProxiesCache = { items: allItems, expiresAt: Date.now() + PROXY_LIST_CACHE_TTL_MS }
      }
    }
    if (!ownerUserId) return allItems
    if (includeGlobal) {
      return allItems.filter((p) => p.ownerUserId === null || p.ownerUserId === ownerUserId)
    }
    return allItems.filter((p) => p.ownerUserId === ownerUserId)
  }

  async getProxyById(id: string): Promise<ProxyRecord | null> {
    if (this.env.logLevel !== "silent" && this.allProxiesCache && this.allProxiesCache.expiresAt > Date.now()) {
      const hit = this.allProxiesCache.items.find((p) => p.id === id)
      if (hit) return hit
    }
    const row = await this.database.queryOne<Record<string, unknown>>(
      "SELECT * FROM proxies WHERE id = ?",
      [id]
    )
    return row ? this.mapProxyRow(row) : null
  }

  async addProxy(params: {
    uri: string
    name?: string
    country?: string
    tags?: string[]
    ownerUserId?: string | null
    subscriptionId?: string | null
    enabled?: boolean
  }): Promise<ProxyRecord> {
    const parsed = parseProxyUri(params.uri, params.name)
    const id = generateId("prx")
    const now = new Date().toISOString()

    await this.database.execute(
      `INSERT INTO proxies (
        id, owner_user_id, name, protocol, raw_uri_enc, host, port, country, tags_json,
        subscription_id, local_port, enabled, health_status, verified_domains_json,
        fail_count, created_at, updated_at
      ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, NULL, ?, 'unchecked', '{}', 0, ?, ?)`,
      [
        id,
        params.ownerUserId ?? null,
        parsed.name,
        parsed.protocol,
        this.vault.encrypt(parsed.rawUri),
        parsed.host,
        parsed.port,
        params.country || parsed.country || detectCountryFromName(parsed.name) || "",
        JSON.stringify(params.tags || []),
        params.subscriptionId ?? null,
        params.enabled === false ? 0 : 1,
        now,
        now,
      ]
    )

    this.invalidateProxyCache()
    if (isSingboxProtocol(parsed.protocol)) await this.syncSingbox()
    const created = (await this.getProxyById(id))!
    this.bus.publish({
      type: "proxy.updated",
      userId: created.ownerUserId,
      payload: { action: "created", proxy: this.sanitizeProxy(created) },
    })
    return created
  }

  async updateProxy(
    id: string,
    patch: {
      name?: string
      uri?: string
      country?: string
      tags?: string[]
      enabled?: boolean
      resetCooldown?: boolean
    }
  ): Promise<ProxyRecord | null> {
    const existing = await this.getProxyById(id)
    if (!existing) return null

    let protocol = existing.protocol
    let rawUri = existing.rawUri
    let host = existing.host
    let port = existing.port
    let name = patch.name ?? existing.name

    if (patch.uri) {
      const parsed = parseProxyUri(patch.uri, patch.name)
      protocol = parsed.protocol
      rawUri = parsed.rawUri
      host = parsed.host
      port = parsed.port
      name = patch.name || parsed.name
    }

    const now = new Date().toISOString()
    await this.database.execute(
      `UPDATE proxies SET
        name = ?, protocol = ?, raw_uri_enc = ?, host = ?, port = ?, country = ?,
        tags_json = ?, enabled = ?, fail_count = ?, cooldown_until = ?, updated_at = ?
       WHERE id = ?`,
      [
        name,
        protocol,
        this.vault.encrypt(rawUri),
        host,
        port,
        patch.country ?? existing.country,
        JSON.stringify(patch.tags ?? existing.tags),
        patch.enabled === undefined ? (existing.enabled ? 1 : 0) : patch.enabled ? 1 : 0,
        patch.resetCooldown ? 0 : existing.failCount,
        patch.resetCooldown ? null : existing.cooldownUntil,
        now,
        id,
      ]
    )

    this.invalidateProxyCache()
    if (isSingboxProtocol(protocol) || isSingboxProtocol(existing.protocol)) {
      await this.syncSingbox()
    }
    const updated = (await this.getProxyById(id))!
    this.bus.publish({
      type: "proxy.updated",
      userId: updated.ownerUserId,
      payload: { action: "updated", proxy: this.sanitizeProxy(updated) },
    })
    return updated
  }

  async deleteProxy(id: string): Promise<boolean> {
    const existing = await this.getProxyById(id)
    if (!existing) return false
    await this.database.execute("DELETE FROM proxies WHERE id = ?", [id])
    this.invalidateProxyCache()
    if (isSingboxProtocol(existing.protocol)) await this.syncSingbox()
    this.bus.publish({
      type: "proxy.updated",
      userId: existing.ownerUserId,
      payload: { action: "deleted", proxyId: id },
    })
    return true
  }

  async addSubscription(params: {
    name: string
    url: string
    autoUpdateMinutes?: number
  }): Promise<{ subscriptionId: string; importedCount: number; error?: string }> {
    const id = generateId("sub")
    const now = new Date().toISOString()
    await this.database.execute(
      `INSERT INTO proxy_subscriptions (id, name, url_enc, auto_update_minutes, enabled, created_at)
       VALUES (?, ?, ?, ?, 1, ?)`,
      [id, params.name, this.vault.encrypt(params.url), params.autoUpdateMinutes ?? 30, now]
    )
    const syncResult = await this.syncSubscription(id)
    return { subscriptionId: id, importedCount: syncResult.importedCount, error: syncResult.error }
  }

  async listSubscriptions() {
    const rows = await this.database.query<Record<string, unknown>>(
      "SELECT * FROM proxy_subscriptions ORDER BY created_at DESC"
    )
    return rows.map((r) => ({
      id: String(r.id),
      name: String(r.name),
      autoUpdateMinutes: Number(r.auto_update_minutes),
      lastSyncedAt: r.last_synced_at ? String(r.last_synced_at) : null,
      nodeCount: Number(r.node_count || 0),
      lastError: String(r.last_error || ""),
      enabled: Boolean(r.enabled),
      createdAt: String(r.created_at),
    }))
  }

  async deleteSubscription(id: string): Promise<boolean> {
    const res = await this.database.execute("DELETE FROM proxy_subscriptions WHERE id = ?", [id])
    await this.syncSingbox()
    return Number(res.changes) > 0
  }

  async updateSubscription(
    id: string,
    patch: { name?: string; autoUpdateMinutes?: number; enabled?: boolean }
  ): Promise<ReturnType<ProxyManager["listSubscriptions"]> extends Promise<Array<infer T>> ? T | null : never> {
    const existing = await this.database.queryOne<Record<string, unknown>>(
      "SELECT * FROM proxy_subscriptions WHERE id = ?",
      [id]
    )
    if (!existing) return null
    const nextName = typeof patch.name === "string" && patch.name.trim() ? patch.name.trim() : String(existing.name)
    const nextInterval =
      typeof patch.autoUpdateMinutes === "number" && Number.isFinite(patch.autoUpdateMinutes)
        ? Math.max(0, Math.min(10_080, Math.round(patch.autoUpdateMinutes)))
        : Number(existing.auto_update_minutes)
    const nextEnabled =
      typeof patch.enabled === "boolean" ? (patch.enabled ? 1 : 0) : Number(existing.enabled ?? 1)
    await this.database.execute(
      "UPDATE proxy_subscriptions SET name = ?, auto_update_minutes = ?, enabled = ? WHERE id = ?",
      [nextName, nextInterval, nextEnabled, id]
    )
    const list = await this.listSubscriptions()
    return list.find((s) => s.id === id) || null
  }

  async syncStaleSubscriptions(): Promise<void> {
    const rows = await this.database.query<Record<string, unknown>>(
      "SELECT id, auto_update_minutes, last_synced_at, enabled FROM proxy_subscriptions WHERE enabled = 1"
    )
    const now = Date.now()
    for (const r of rows) {
      const intervalMin = Number(r.auto_update_minutes || 0)
      if (intervalMin <= 0) continue
      const lastTs = r.last_synced_at ? Date.parse(String(r.last_synced_at)) : 0
      if (!Number.isFinite(lastTs) || now - lastTs >= Math.max(5, intervalMin) * 60 * 1000) {
        await this.syncSubscription(String(r.id)).catch(() => {})
      }
    }
  }

  async syncSubscription(id: string): Promise<{ importedCount: number; error?: string }> {
    const row = await this.database.queryOne<Record<string, unknown>>(
      "SELECT * FROM proxy_subscriptions WHERE id = ?",
      [id]
    )
    if (!row) return { importedCount: 0, error: "Subscription not found" }

    const url = this.vault.decryptSafe(String(row.url_enc || ""), "")
    if (!url) {
      return {
        importedCount: 0,
        error: "Не удалось расшифровать URL подписки (ключ шифрования сервера был изменён).",
      }
    }
    try {
      const hwid = await this.getOrCreateSubscriptionHwid()
      // Try modern Happ/Remnawave/Hiddify UAs with HWID headers so panels return full server configs
      // instead of HWID-required placeholder banner nodes (e.g. 0.0.0.0:1).
      const subUserAgents = [
        "Happ/3.0.0/macOS",
        "Happ/3.0",
        "v2raytun/3.0",
        "HiddifyNext/2.5.7",
        "v2rayNG/1.9.16",
        "Lessgravity-Engine/2.37",
      ]
      const fetchPayloadWithUa = async (ua: string): Promise<string> => {
        const headers = buildSubscriptionRequestHeaders(ua, hwid)
        let payload = ""
        let directErr: unknown = null
        const controller = new AbortController()
        const timer = setTimeout(() => controller.abort(), 12_000)
        try {
          const res = await fetch(url, {
            headers,
            signal: controller.signal,
          })
          if (!res.ok) throw new Error(`HTTP ${res.status}`)
          payload = await res.text()
        } catch (err) {
          directErr = err
        } finally {
          clearTimeout(timer)
        }

        // If direct fetch of the VPN subscription URL failed (e.g. ISP blocks the provider's domain),
        // try fetching the updated list through an existing alive proxy in the pool!
        if (!payload && directErr) {
          const anyAlive = (await this.listProxies(undefined, true)).some(
            (p) => p.enabled && p.healthStatus !== "blocked" && Boolean(this.getEffectiveProxyUrl(p))
          )
          if (!anyAlive) throw directErr
          const proxied = await this.routedFetch(url, {
            method: "GET",
            headers,
            preferredProxyMode: "auto",
            timeoutMs: 12_000,
            failoverBudgetMs: 12_000,
            skipRecordOutcome: true,
          })
          if (!proxied.response.ok) {
            throw new Error(`HTTP ${proxied.response.status}`)
          }
          payload = await proxied.response.text()
        }
        return payload
      }

      let nodes: ParsedProxyUri[] = []
      const bannerNames: string[] = []
      let lastFetchErr: unknown = null
      for (const ua of subUserAgents) {
        try {
          const payload = await fetchPayloadWithUa(ua)
          const parsed = parseSubscriptionPayload(payload)
          if (parsed.length > 0) {
            const realNodes = parsed.filter((n) => !isPlaceholderSubscriptionNode(n))
            const placeholderNodes = parsed.filter((n) => isPlaceholderSubscriptionNode(n))
            if (realNodes.length > 0) {
              nodes = realNodes
              break
            }
            for (const p of placeholderNodes) {
              const label = String(p.name || "").trim()
              if (label && !bannerNames.includes(label)) {
                bannerNames.push(label)
              }
            }
          }
        } catch (err) {
          lastFetchErr = err
        }
      }
      if (nodes.length === 0) {
        if (bannerNames.length > 0) {
          throw new Error(
            `Подписка вернула служебное сообщение вместо серверов: "${bannerNames.join("; ")}". Проверьте HWID или статус подписки.`
          )
        }
        if (lastFetchErr) throw lastFetchErr
        throw new Error("Подписка вернула пустой список узлов")
      }

      // Non-destructive sync: match existing proxies by exact host:port or normalized base label
      // so account `stickyProxyId` / `proxy_id` bindings and proven domain metrics survive updates!
      const existingRows = await this.database.query<Record<string, unknown>>(
        "SELECT * FROM proxies WHERE subscription_id = ?",
        [id]
      )
      const existingProxies = existingRows.map((r) => this.mapProxyRow(r))
      const claimedIds = new Set<string>()
      const now = new Date().toISOString()

      for (const node of nodes) {
        const normKey = normalizeSubscriptionNodeKey(node.name)
        const match =
          existingProxies.find(
            (e) =>
              !claimedIds.has(e.id) &&
              e.protocol === node.protocol &&
              normalizeSubscriptionNodeKey(e.name) === normKey
          ) ||
          existingProxies.find(
            (e) =>
              !claimedIds.has(e.id) &&
              e.protocol === node.protocol &&
              e.host === node.host &&
              e.port === node.port
          )

        const autoRouter = isAutoRouterProxy({ name: node.name, country: node.country, subscriptionId: id })
        const country = autoRouter ? "" : node.country || detectCountryFromName(node.name) || match?.country || ""
        const baseTags = new Set<string>(match?.tags?.length ? match.tags : ["subscription"])
        baseTags.add("subscription")
        if (autoRouter) baseTags.add("auto_router")
        else baseTags.delete("auto_router")
        const tagsJson = JSON.stringify(Array.from(baseTags))
        if (match) {
          claimedIds.add(match.id)
          // Reset health/cooldown when host, port, OR transport/REALITY keys changed (ignoring `#fragment`
          // label/traffic-counter updates) so repaired routers come back immediately while proven nodes stay intact!
          const stripTransportFingerprint = (uri: string): string => {
            if (uri.startsWith("vmess://")) {
              try {
                const decoded = JSON.parse(Buffer.from(uri.slice(8), "base64").toString("utf8")) as Record<string, unknown>
                delete decoded.ps
                return `vmess://${JSON.stringify(decoded)}`
              } catch {
                // fall through
              }
            }
            const hashIdx = uri.indexOf("#")
            return hashIdx >= 0 ? uri.slice(0, hashIdx) : uri
          }
          const configChanged =
            match.host !== node.host ||
            match.port !== node.port ||
            stripTransportFingerprint(match.rawUri) !== stripTransportFingerprint(node.rawUri)
          if (configChanged) {
            this.proxyExitIps.delete(match.id)
            this.proxyRequiresCarrierSni.delete(match.id)
            this.proxyRequiresSmartDns.delete(match.id)
          }
          await this.database.execute(
            `UPDATE proxies SET
              name = ?, protocol = ?, raw_uri_enc = ?, host = ?, port = ?, country = ?, tags_json = ?,
              health_status = ?, verified_domains_json = ?, fail_count = ?, cooldown_until = ?,
              last_error = ?, updated_at = ?
             WHERE id = ?`,
            [
              node.name,
              node.protocol,
              this.vault.encrypt(node.rawUri),
              node.host,
              node.port,
              country,
              tagsJson,
              configChanged ? "unchecked" : match.healthStatus,
              configChanged ? "{}" : JSON.stringify(match.verifiedDomains),
              configChanged ? 0 : match.failCount,
              configChanged ? null : match.cooldownUntil,
              configChanged ? "" : match.lastError,
              now,
              match.id,
            ]
          )
        } else {
          await this.database.execute(
            `INSERT INTO proxies (
              id, owner_user_id, name, protocol, raw_uri_enc, host, port, country, tags_json,
              subscription_id, local_port, enabled, health_status, verified_domains_json,
              fail_count, created_at, updated_at
            ) VALUES (?, NULL, ?, ?, ?, ?, ?, ?, ?, ?, NULL, 1, 'unchecked', '{}', 0, ?, ?)`,
            [
              generateId("prx"),
              node.name,
              node.protocol,
              this.vault.encrypt(node.rawUri),
              node.host,
              node.port,
              country,
              tagsJson,
              id,
              now,
              now,
            ]
          )
        }
      }

      for (const old of existingProxies) {
        if (!claimedIds.has(old.id)) {
          this.cutProxyTunnels(old)
          await this.database.execute("DELETE FROM proxies WHERE id = ?", [old.id])
        }
      }

      await this.database.execute(
        "UPDATE proxy_subscriptions SET last_synced_at = ?, node_count = ?, last_error = '' WHERE id = ?",
        [now, nodes.length, id]
      )
      this.invalidateProxyCache()

      await this.syncSingbox()
      if (this.env.logLevel !== "silent") {
        this.warmProxyPoolHealth({ onlyUnchecked: true, includeDegraded: true }).catch(() => {})
      }
      return { importedCount: nodes.length }
    } catch (err) {
      const msg = err instanceof Error ? err.message : String(err)
      await this.database.execute("UPDATE proxy_subscriptions SET last_error = ? WHERE id = ?", [msg, id])
      return { importedCount: 0, error: msg }
    }
  }

  /**
   * Automatically refreshes enabled VPN subscriptions (throttled to once per 5 min) when
   * live traffic detects that subscription routers went stale/unreachable.
   */
  maybeRefreshDegradedSubscriptions(): void {
    const now = Date.now()
    if (now - this.lastAutoSubRefreshAt < 5 * 60_000) return
    this.lastAutoSubRefreshAt = now
    ;(async () => {
      try {
        const subs = await this.database.query<{ id: string }>(
          "SELECT id FROM proxy_subscriptions WHERE enabled = 1"
        )
        for (const s of subs) {
          await this.syncSubscription(String(s.id)).catch(() => {})
        }
      } catch {
        // non-fatal
      }
    })()
  }

  /**
   * Non-blocking parallel background liveness sweep (10 concurrent workers, 3.2s budget each)
   * so dead subscription routers are benched and live nodes have exit IP + latency ready
   * BEFORE the user sends a chat request!
   */
  async warmProxyPoolHealth(options?: {
    onlyUnchecked?: boolean
    includeDegraded?: boolean
    force?: boolean
    maxNodes?: number
  }): Promise<void> {
    if (this.poolWarmInflight) return this.poolWarmInflight
    this.poolWarmInflight = (async () => {
      try {
        const all = await this.listProxies(undefined, true)
        const now = Date.now()
        const targets = all
          .filter((p) => {
            if (!p.enabled || !this.getEffectiveProxyUrl(p)) return false
            if (isSingboxProtocol(p.protocol) && !this.singbox.getStatus().running) return false
            if (options?.force) return true
            if (options?.onlyUnchecked) {
              if (p.healthStatus === "unchecked" || !this.getKnownExitIp(p)) return true
              if (options.includeDegraded && p.healthStatus === "degraded") return true
              return false
            }
            const stale = !p.lastCheckedAt || now - Date.parse(p.lastCheckedAt) > 10 * 60_000
            return p.healthStatus === "unchecked" || stale
          })
          .sort((a, b) => Number(isAutoRouterProxy(a)) - Number(isAutoRouterProxy(b)))
          .slice(0, options?.maxNodes ?? 500)

        if (targets.length === 0) return

        const concurrency = options?.force ? 8 : 4
        let cursor = 0
        let aliveCount = 0
        let deadCount = 0
        const worker = async () => {
          while (cursor < targets.length) {
            if (!options?.force && this.activeGenerationRequests > 0) {
              await this.waitForIdleTraffic(20_000)
            }
            const p = targets[cursor++]
            const effectiveProxyUrl = this.getEffectiveProxyUrl(p)
            if (!effectiveProxyUrl) continue
            const route: ResolvedRoute = {
              mode: "proxy",
              proxy: p,
              effectiveProxyUrl,
              forceIpv4: false,
              dohEnabled: false,
              matchedRule: null,
            }
            const trace = await this.probeExitTrace(route, 4500)
            if (trace.ok && trace.loc) {
              aliveCount++
              await this.persistProxyTraceHealthy(p, trace.ip, trace.loc, trace.latencyMs).catch(() => {})
            } else {
              deadCount++
              await this.recordProxyOutcome(p.id, "__liveness__", {
                ok: false,
                statusCode: 0,
                latencyMs: trace.latencyMs,
                domainOnly: true,
                domainCooldownSec: 60,
                error: trace.error || "Proxy liveness probe timeout",
              }).catch(() => {})
            }
          }
        }
        await Promise.all(Array.from({ length: Math.min(concurrency, targets.length) }, () => worker()))

        // If >60% of checked subscription nodes are dead, auto-refresh subscriptions in background
        if (deadCount >= 4 && deadCount > aliveCount * 1.5 && targets.some((t) => Boolean(t.subscriptionId))) {
          this.maybeRefreshDegradedSubscriptions()
        }
      } finally {
        this.poolWarmInflight = null
      }
    })()
    return this.poolWarmInflight
  }

  private async persistProxyTraceHealthy(
    proxy: ProxyRecord,
    ip: string | undefined,
    loc: string,
    latencyMs: number
  ): Promise<void> {
    const fresh = (await this.getProxyById(proxy.id)) || proxy
    const nowIso = new Date().toISOString()
    const verified = { ...fresh.verifiedDomains }
    const country = loc.trim().toUpperCase()
    if (ip) {
      this.noteProxyExitIp(proxy.id, ip)
      verified[PROXY_EXIT_META_KEY] = {
        ok: true,
        statusCode: 200,
        latencyMs,
        checkedAt: nowIso,
        blockedReason: `ip:${ip}`,
        cooldownUntil: null,
      }
    }
    const prevHealth = fresh.healthStatus
    // NEVER overwrite an auto-router's empty country with a transient runtime trace country
    const autoRouter = isAutoRouterProxy(fresh)
    const nextCountry = autoRouter ? "" : fresh.country || (/^[A-Z]{2}$/.test(country) ? country : "")
    await this.database.execute(
      `UPDATE proxies SET
        country = ?, health_status = 'healthy', latency_ms = ?, verified_domains_json = ?,
        fail_count = 0, cooldown_until = NULL, last_checked_at = ?, last_error = '', updated_at = ?
       WHERE id = ?`,
      [nextCountry, latencyMs || fresh.latencyMs, JSON.stringify(verified), nowIso, nowIso, proxy.id]
    )
    this.invalidateProxyCache()
    if (prevHealth !== "healthy") {
      const updated = await this.getProxyById(proxy.id)
      if (updated) {
        this.bus.publish({
          type: "proxy.updated",
          userId: updated.ownerUserId,
          payload: {
            action: "health_changed",
            previousStatus: prevHealth,
            proxy: this.sanitizeProxy(updated),
          },
        })
      }
    }
  }

  async syncSingbox(): Promise<void> {
    this.invalidateProxyCache()
    // Deterministic ordering by id keeps local_port assignments stable across subscription syncs
    const all = (await this.listProxies(undefined, true)).sort((a, b) => a.id.localeCompare(b.id))
    const singboxNodes: SingboxNodeBinding[] = []
    let portOffset = 0

    for (const proxy of all) {
      if (!proxy.enabled || !isSingboxProtocol(proxy.protocol)) {
        if (proxy.localPort !== null) {
          await this.database.execute("UPDATE proxies SET local_port = NULL WHERE id = ?", [proxy.id])
        }
        continue
      }
      try {
        const parsed = parseProxyUri(proxy.rawUri, proxy.name)
        if (!parsed.singboxOutbound && !parsed.xrayOutbound && !(parsed.xrayOutbounds && parsed.xrayOutbounds.length > 0)) continue
        const localPort = this.env.singboxBasePort + portOffset++
        await this.database.execute("UPDATE proxies SET local_port = ? WHERE id = ?", [localPort, proxy.id])
        singboxNodes.push({
          proxyId: proxy.id,
          name: proxy.name,
          localPort,
          outbound: parsed.singboxOutbound || {},
          xrayOutbound: parsed.xrayOutbound,
          xrayOutbounds: parsed.xrayOutbounds,
        })
      } catch {
        // skip malformed
      }
    }

    // Evict all pooled HTTP/SOCKS keep-alive sockets pointing at the old xray/sing-box instance!
    this.invalidateProxyCache()
    this.resetAllProxyAgents()
    const settings = this.database.getSettings()
    await this.singbox.reload(singboxNodes, settings.dohServers)
    this.tunnelRouteCache.clear()
  }

  getEffectiveProxyUrl(proxy: ProxyRecord): string | null {
    if (!proxy.enabled) return null
    if (isSingboxProtocol(proxy.protocol)) {
      if (!proxy.localPort) return null
      return `http://127.0.0.1:${proxy.localPort}`
    }
    return proxy.rawUri
  }

  async listBypassRules(): Promise<BypassRuleRecord[]> {
    const canCache = this.env.logLevel !== "silent"
    if (canCache && this.bypassRulesCache && this.bypassRulesCache.expiresAt > Date.now()) {
      return this.bypassRulesCache.items
    }
    const rows = await this.database.query<Record<string, unknown>>(
      "SELECT * FROM bypass_rules ORDER BY priority ASC, created_at ASC"
    )
    const items = rows.map((r) => ({
      id: String(r.id),
      domainPattern: String(r.domain_pattern),
      service: String(r.service),
      strategy: String(r.strategy) as BypassRuleRecord["strategy"],
      proxyId: r.proxy_id ? String(r.proxy_id) : null,
      forceIpv4: Boolean(r.force_ipv4),
      dohEnabled: Boolean(r.doh_enabled),
      canaryUrl: String(r.canary_url || ""),
      enabled: Boolean(r.enabled),
      priority: Number(r.priority || 50),
      createdAt: String(r.created_at),
    }))
    if (canCache) {
      this.bypassRulesCache = { items, expiresAt: Date.now() + PROXY_LIST_CACHE_TTL_MS }
    }
    return items
  }

  async upsertBypassRule(rule: Partial<BypassRuleRecord> & { domainPattern: string; service: string }): Promise<BypassRuleRecord> {
    const id = rule.id || generateId("rule")
    const now = new Date().toISOString()
    await this.database.execute(
      `INSERT INTO bypass_rules (id, domain_pattern, service, strategy, proxy_id, force_ipv4, doh_enabled, canary_url, enabled, priority, created_at)
       VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
       ON CONFLICT (id) DO UPDATE SET
         domain_pattern = excluded.domain_pattern,
         service = excluded.service,
         strategy = excluded.strategy,
         proxy_id = excluded.proxy_id,
         force_ipv4 = excluded.force_ipv4,
         doh_enabled = excluded.doh_enabled,
         canary_url = excluded.canary_url,
         enabled = excluded.enabled,
         priority = excluded.priority`,
      [
        id,
        rule.domainPattern,
        rule.service,
        rule.strategy || "auto_canary",
        rule.proxyId ?? null,
        rule.forceIpv4 === false ? 0 : 1,
        rule.dohEnabled === false ? 0 : 1,
        rule.canaryUrl || `https://${rule.domainPattern}/`,
        rule.enabled === false ? 0 : 1,
        rule.priority ?? 50,
        now,
      ]
    )
    this.invalidateBypassRulesCache()
    const rules = await this.listBypassRules()
    return rules.find((r) => r.id === id)!
  }

  async deleteBypassRule(id: string): Promise<boolean> {
    const res = await this.database.execute("DELETE FROM bypass_rules WHERE id = ?", [id])
    this.invalidateBypassRulesCache()
    return Number(res.changes) > 0
  }

  async matchBypassRule(hostname: string): Promise<BypassRuleRecord | null> {
    const rules = (await this.listBypassRules()).filter((r) => r.enabled)
    const lower = hostname.toLowerCase()
    for (const rule of rules) {
      const pattern = rule.domainPattern.toLowerCase()
      if (pattern === lower) return rule
      if (pattern.startsWith("*.") && lower.endsWith(pattern.slice(1))) return rule
      if (lower.endsWith(`.${pattern}`)) return rule
    }
    return null
  }

  async resolveRoute(
    targetUrl: string,
    options?: {
      preferredProxyMode?: "auto" | "direct" | "specific" | "pool"
      preferredProxyId?: string | null
      stickyProxyId?: string | null
      stickyCountry?: string | null
      strictCountry?: boolean
      avoidProxyIds?: string[]
      softAvoidProxyId?: string | null
      blockedExitIps?: string[]
      blockDirectForSameService?: boolean
      allowCrossCountryFallback?: boolean
      ownerUserId?: string | null
      excludeProxyIds?: string[]
    }
  ): Promise<ResolvedRoute> {
    const settings = this.database.getSettings()
    const parsed = new URL(targetUrl)
    const hostname = parsed.hostname
    const isLoopbackTarget =
      hostname === "localhost" || hostname === "127.0.0.1" || hostname === "::1" || hostname === "[::1]"
    const matchedRule = await this.matchBypassRule(hostname)
    const forceIpv4 = matchedRule ? matchedRule.forceIpv4 : settings.forceIpv4
    const dohEnabled = matchedRule ? matchedRule.dohEnabled : settings.dohEnabled
    const excluded = new Set(options?.excludeProxyIds || [])
    const ipGuard = isLoopbackTarget
      ? { blockedIps: new Set<string>(), avoidIds: new Set<string>(), isBlocked: () => false }
      : await this.buildSameServiceIpGuard(options)
    const geoRestrictedTarget = isGeoRestrictedAiHost(hostname)
    const rawStickyCountry = (options?.stickyCountry || "").trim().toUpperCase()
    // Never trap a geo-restricted Western AI account inside a restricted origin country (e.g. RU) unless explicitly forced
    const stickyCountry =
      geoRestrictedTarget && rawStickyCountry && RESTRICTED_ORIGIN_COUNTRIES.has(rawStickyCountry) && !options?.strictCountry
        ? ""
        : rawStickyCountry
    const strictCountry = Boolean(options?.strictCountry && stickyCountry)

    const isGoogleAiTarget = GOOGLE_AI_HOSTS.has(hostname.toLowerCase())
    const nowMs = Date.now()

    if (options?.preferredProxyMode === "direct") {
      if (options.blockDirectForSameService && !isLoopbackTarget) {
        throw new Error(
          "Прямое подключение (IP сервера) уже используется другим активным аккаунтом этого же провайдера. 1 IP не может обслуживать 2 аккаунта одного сервиса — выберите прокси с другим IP."
        )
      }
      // Software regional bypass works proactively in "direct" (no-VPN) mode — identical to confeden/Antigravity!
      if (settings.smartDnsBypassEnabled !== false && geoRestrictedTarget && parsed.protocol === "https:") {
        const hostLower = hostname.toLowerCase()
        const isCloudCode = hostLower === GOOGLE_CLOUDCODE_HOST || hostLower === GOOGLE_CLOUDCODE_ALT_HOST
        const cachedSmart = this.smartDns.getCachedAddresses(hostname)
        if (cachedSmart.length > 0) {
          return {
            mode: "direct",
            proxy: null,
            effectiveProxyUrl: null,
            forceIpv4: true,
            dohEnabled,
            matchedRule,
            smartDnsIp: cachedSmart[0],
          }
        }
        const carrierKey = `${hostLower}@carrier:${GOOGLE_CARRIER_SNI_HOST}`
        const cachedCarrier = isCloudCode ? this.smartDns.getCachedAddresses(carrierKey) : []
        if (cachedCarrier.length > 0) {
          return {
            mode: "direct",
            proxy: null,
            effectiveProxyUrl: null,
            forceIpv4: true,
            dohEnabled,
            matchedRule,
            smartDnsIp: cachedCarrier[0],
            carrierSni: GOOGLE_CARRIER_SNI_HOST,
          }
        }
        if (isCloudCode && this.env.logLevel !== "silent") {
          const discovered = await Promise.race([
            this.smartDns.resolveSubstitutedAddresses(hostname).catch(() => [] as string[]),
            new Promise<string[]>((resolve) => setTimeout(() => resolve([]), 2_200)),
          ])
          if (discovered.length > 0) {
            return {
              mode: "direct",
              proxy: null,
              effectiveProxyUrl: null,
              forceIpv4: true,
              dohEnabled,
              matchedRule,
              smartDnsIp: discovered[0],
            }
          }
          const discoveredCarrier = await Promise.race([
            this.smartDns.resolveCarrierSniAddresses(hostname, GOOGLE_CARRIER_SNI_HOST).catch(() => [] as string[]),
            new Promise<string[]>((resolve) => setTimeout(() => resolve([]), 1_800)),
          ])
          if (discoveredCarrier.length > 0) {
            return {
              mode: "direct",
              proxy: null,
              effectiveProxyUrl: null,
              forceIpv4: true,
              dohEnabled,
              matchedRule,
              smartDnsIp: discoveredCarrier[0],
              carrierSni: GOOGLE_CARRIER_SNI_HOST,
            }
          }
        }
      }
      return {
        mode: "direct",
        proxy: null,
        effectiveProxyUrl: null,
        forceIpv4,
        dohEnabled,
        matchedRule,
      }
    }

    const avoidAutoRouters = settings.avoidAutoRouterProxies !== false

    if (options?.preferredProxyMode === "specific" && options.preferredProxyId) {
      const bound = await this.getProxyById(options.preferredProxyId)
      if (bound && options.ownerUserId && bound.ownerUserId !== null && bound.ownerUserId !== options.ownerUserId) {
        throw new Error("Forbidden: выбранный прокси принадлежит другому пользователю")
      }
      if (bound && bound.enabled && !excluded.has(bound.id)) {
        if (ipGuard.isBlocked(bound)) {
          const dupIp = this.getKnownExitIp(bound)
          throw new Error(
            `Прокси «${bound.name}»${dupIp ? ` (IP ${dupIp})` : ""} использует тот же выходной IP, что и другой активный аккаунт этого же провайдера. 1 IP может обслуживать только 1 аккаунт одного сервиса.`
          )
        }
        const url = this.getEffectiveProxyUrl(bound)
        if (url) return { mode: "proxy", proxy: bound, effectiveProxyUrl: url, forceIpv4, dohEnabled, matchedRule }
      }
    }

    // Note: in `auto` mode, do NOT blindly short-circuit to `stickyProxyId` before comparing ping
    // against healthier/lower-latency proxies strictly inside the account's bound `stickyCountry`!
    // Candidate selection below enforces strict country binding + lowest measured ping with a small
    // hysteresis bonus for `stickyProxyId` so fast same-country nodes always win without flapping.
    if (
      options?.preferredProxyMode === "auto" &&
      options.stickyProxyId &&
      !stickyCountry &&
      !excluded.has(options.stickyProxyId) &&
      !settings.autoProxyEnabled
    ) {
      const pinned = await this.getProxyById(options.stickyProxyId)
      const pinnedOwnedOrGlobal =
        !pinned || !options.ownerUserId || pinned.ownerUserId === null || pinned.ownerUserId === options.ownerUserId
      const pinnedAutoBlocked = Boolean(avoidAutoRouters && pinned && isAutoRouterProxy(pinned))
      const pinnedCountry = pinned ? (pinned.country || detectCountryFromName(pinned.name)).trim().toUpperCase() : ""
      const wrongLockedCountry = Boolean(strictCountry && pinnedCountry && pinnedCountry !== stickyCountry)
      const restrictedSticky = Boolean(geoRestrictedTarget && pinnedCountry && RESTRICTED_ORIGIN_COUNTRIES.has(pinnedCountry))
      const dc = pinned?.verifiedDomains[hostname]
      const isNonTransportStatus = dc?.statusCode === 400 || dc?.statusCode === 403 || dc?.statusCode === 451
      const domainCooled = Boolean(dc?.cooldownUntil && !isNonTransportStatus && Date.parse(dc.cooldownUntil) > nowMs)
      const pinnedAlive =
        pinned &&
        pinnedOwnedOrGlobal &&
        !pinnedAutoBlocked &&
        pinned.enabled &&
        pinned.healthStatus !== "blocked" &&
        !ipGuard.isBlocked(pinned) &&
        !wrongLockedCountry &&
        !restrictedSticky &&
        !domainCooled &&
        !(pinned.cooldownUntil && Date.parse(pinned.cooldownUntil) > nowMs) &&
        !(isSingboxProtocol(pinned.protocol) && !this.singbox.getStatus().running)
      if (pinnedAlive) {
        const pinnedUrl = this.getEffectiveProxyUrl(pinned)
        if (pinnedUrl) {
          return { mode: "proxy", proxy: pinned, effectiveProxyUrl: pinnedUrl, forceIpv4, dohEnabled, matchedRule }
        }
      }
    }

    if (
      matchedRule?.strategy === "direct" &&
      options?.preferredProxyMode !== "pool" &&
      !(options?.blockDirectForSameService && !isLoopbackTarget)
    ) {
      return { mode: "direct", proxy: null, effectiveProxyUrl: null, forceIpv4, dohEnabled, matchedRule }
    }
    if (matchedRule?.strategy === "specific_proxy" && matchedRule.proxyId) {
      const bound = await this.getProxyById(matchedRule.proxyId)
      if (bound && bound.enabled && !excluded.has(bound.id) && !ipGuard.isBlocked(bound)) {
        const url = this.getEffectiveProxyUrl(bound)
        if (url) return { mode: "proxy", proxy: bound, effectiveProxyUrl: url, forceIpv4, dohEnabled, matchedRule }
      }
    }

    const shouldUsePool =
      options?.preferredProxyMode === "pool" ||
      (options?.preferredProxyMode === "auto" && Boolean(stickyCountry)) ||
      settings.autoProxyEnabled ||
      matchedRule?.strategy === "auto_canary" ||
      matchedRule?.strategy === "proxy_pool"

    if (shouldUsePool) {
      const now = Date.now()
      const allProxies = await this.listProxies(options?.ownerUserId, true)
      const poolIpGuard = await this.buildSameServiceIpGuard(options, allProxies)
      let skippedByIpIsolation = 0
      const lockedPoolId =
        options?.preferredProxyMode === "pool" && options.preferredProxyId
          ? options.preferredProxyId
          : null
      const matchesLockedPool = (p: ProxyRecord): boolean => {
        if (!lockedPoolId) return true
        if (lockedPoolId === "__manual__") return p.subscriptionId === null
        return p.subscriptionId === lockedPoolId
      }

      const lockedPoolCountries = new Set<string>()
      if (lockedPoolId) {
        for (const p of allProxies) {
          if (!p.enabled || !matchesLockedPool(p)) continue
          const c = (p.country || detectCountryFromName(p.name)).trim().toUpperCase()
          if (c) lockedPoolCountries.add(c)
        }
      }

      let allCandidates = allProxies.filter((p) => {
        if (!p.enabled || excluded.has(p.id)) return false
        if (!this.getEffectiveProxyUrl(p)) return false
        if (poolIpGuard.isBlocked(p)) {
          skippedByIpIsolation++
          return false
        }
        if (p.cooldownUntil && new Date(p.cooldownUntil).getTime() > now) return false
        const pCountry = (p.country || detectCountryFromName(p.name)).trim().toUpperCase()
        // NEVER route Western geo-restricted AI targets (Google/Claude/OpenAI/Copilot) through RU/BY/CN/... proxies!
        if (
          geoRestrictedTarget &&
          pCountry &&
          RESTRICTED_ORIGIN_COUNTRIES.has(pCountry) &&
          !(strictCountry && stickyCountry === pCountry)
        ) {
          return false
        }
        const dc = p.verifiedDomains[hostname]
        const isNonTransportStatus = dc?.statusCode === 400 || dc?.statusCode === 403 || dc?.statusCode === 451
        if (dc?.cooldownUntil && !isNonTransportStatus && new Date(dc.cooldownUntil).getTime() > now) return false
        if (isSingboxProtocol(p.protocol) && !this.singbox.getStatus().running) return false
        return true
      })

      // "Being last is the punishment; disappearing is not":
      // Recover transport-alive proxies whose ONLY cooldown is per-domain geo cooldown (never resurrect
      // TCP/TLS-dead `degraded`/`blocked` proxies or proxies violating 1-exit-IP-per-provider!).
      const findBenchedAliveProxies = (countryFilter?: string): ProxyRecord[] => {
        const list = allProxies.filter((p) => {
          if (!p.enabled || excluded.has(p.id)) return false
          if (!this.getEffectiveProxyUrl(p)) return false
          if (poolIpGuard.isBlocked(p)) return false
          if (p.healthStatus === "degraded" || p.healthStatus === "blocked") return false
          if (p.cooldownUntil && new Date(p.cooldownUntil).getTime() > now) return false
          if (isSingboxProtocol(p.protocol) && !this.singbox.getStatus().running) return false
          if (avoidAutoRouters && isAutoRouterProxy(p) && countryFilter) return false
          const pCountry = (p.country || detectCountryFromName(p.name)).trim().toUpperCase()
          if (countryFilter) {
            return Boolean(pCountry && pCountry === countryFilter)
          }
          if (geoRestrictedTarget && pCountry && RESTRICTED_ORIGIN_COUNTRIES.has(pCountry)) return false
          return true
        })
        if (avoidAutoRouters && !countryFilter) {
          const nonAutoBenched = list.filter((p) => !isAutoRouterProxy(p))
          if (nonAutoBenched.length > 0) list.splice(0, list.length, ...nonAutoBenched)
        }
        if (list.length > 1) {
          const earliestExpiry = (p: ProxyRecord): number => {
            const times: number[] = []
            if (p.cooldownUntil) times.push(Date.parse(p.cooldownUntil))
            const dc = p.verifiedDomains[hostname]
            if (dc?.cooldownUntil) times.push(Date.parse(dc.cooldownUntil))
            if (isGoogleAiTarget) {
              const gGeo = p.verifiedDomains[GOOGLE_GEO_CACHE_KEY]
              if (gGeo?.cooldownUntil) times.push(Date.parse(gGeo.cooldownUntil))
            }
            const valid = times.filter(Number.isFinite)
            return valid.length > 0 ? Math.max(...valid) : 0
          }
          list.sort((a, b) => earliestExpiry(a) - earliestExpiry(b))
        }
        return list
      }

      if (allCandidates.length === 0 && geoRestrictedTarget) {
        const benchedForeign = findBenchedAliveProxies()
        if (benchedForeign.length > 0) {
          allCandidates = benchedForeign
        }
      }

      if (avoidAutoRouters && allCandidates.length > 0) {
        const nonAutoCandidates = allCandidates.filter((p) => !isAutoRouterProxy(p))
        if (nonAutoCandidates.length > 0) {
          allCandidates = nonAutoCandidates
        }
      }

      let candidates = allCandidates
      if (lockedPoolId && allCandidates.length > 0) {
        const inLockedPool = allCandidates.filter(matchesLockedPool)
        if (inLockedPool.length > 0) {
          // Strict preference: stay inside the locked proxy pool while any node in it is available
          candidates = inLockedPool
        } else {
          // Locked pool has no healthy nodes left -> fail over to another pool with the SAME country!
          const sameCountryFallback = allCandidates.filter((p) => {
            if (avoidAutoRouters && isAutoRouterProxy(p)) return false
            const c = (p.country || detectCountryFromName(p.name)).trim().toUpperCase()
            if (!c) return false
            if (stickyCountry && c === stickyCountry) return true
            return lockedPoolCountries.has(c)
          })
          candidates = sameCountryFallback.length > 0 ? sameCountryFallback : allCandidates
        }
      } else if (stickyCountry) {
        // Stay strictly inside `stickyCountry` across ALL retry attempts while that country has
        // legally usable unique-IP proxies, so normal failovers NEVER hop countries unnecessarily!
        const sameCountryNodes = allCandidates.filter((p) => {
          if (avoidAutoRouters && isAutoRouterProxy(p)) return false
          const c = (p.country || detectCountryFromName(p.name)).trim().toUpperCase()
          return Boolean(c && c === stickyCountry)
        })
        // Check whether `stickyCountry` has ANY non-IP-blocked enabled proxy at all (ignoring `excluded`).
        // If another active account of the same provider owns the ONLY exit IP(s) in `stickyCountry`,
        // staying trapped in `stickyCountry` would deadlock even though other countries have free unique IPs!
        const sameCountryHasAnyUniqueIpProxy = allProxies.some((p) => {
          if (!p.enabled) return false
          if (!this.getEffectiveProxyUrl(p)) return false
          if (isSingboxProtocol(p.protocol) && !this.singbox.getStatus().running) return false
          if (poolIpGuard.isBlocked(p)) return false
          if (avoidAutoRouters && isAutoRouterProxy(p)) return false
          const c = (p.country || detectCountryFromName(p.name)).trim().toUpperCase()
          return Boolean(c && c === stickyCountry)
        })
        if (strictCountry) {
          // User explicitly locked this country (`country:XX`): NEVER leave this country!
          candidates =
            sameCountryNodes.length > 0
              ? sameCountryNodes
              : geoRestrictedTarget
                ? findBenchedAliveProxies(stickyCountry)
                : []
        } else if (options?.preferredProxyMode === "auto") {
          // Mode "auto" ("🔒 1 страна · 1 прокси"): stay inside `stickyCountry` while it has usable
          // unique-IP proxies. Escape to another non-restricted country ONLY when:
          //  1) `stickyCountry` has ZERO proxies with a unique IP (all occupied by another account of same service), OR
          //  2) Caller explicitly enabled `allowCrossCountryFallback` after exhausting every `stickyCountry` node!
          if (sameCountryNodes.length > 0) {
            candidates = sameCountryNodes
          } else if (!sameCountryHasAnyUniqueIpProxy && allCandidates.length > 0) {
            candidates = allCandidates
          } else if (geoRestrictedTarget) {
            const benchedSameCountry = findBenchedAliveProxies(stickyCountry)
            candidates =
              benchedSameCountry.length > 0
                ? benchedSameCountry
                : options?.allowCrossCountryFallback && allCandidates.length > 0
                  ? allCandidates
                  : []
          } else if (options?.allowCrossCountryFallback && allCandidates.length > 0) {
            candidates = allCandidates
          } else {
            candidates = []
          }
        } else if (sameCountryNodes.length > 0) {
          // Mode "pool": prefer same country first, then allow pool rotation
          candidates = sameCountryNodes
        }
      }

      if (candidates.length > 0) {
        // Strict lowest-ping-first ranking within the account's bound country:
        // 1) Tier: eligible same-country healthy node > unchecked > degraded > blocked
        //    (avoiding auto-routers, geo-restricted origins, and recently-reset nodes).
        // 2) Within the same tier: LOWEST measured ping (`latencyMs`) wins decisively!
        //    Unmeasured nodes (`latencyMs == null`) get 9999ms so measured low-ping servers
        //    always beat unmeasured ones. Sticky proxy gets only a tiny 25ms hysteresis tie-breaker
        //    so a faster same-country server always wins while avoiding jitter flapping.
        const candidateRank = (p: ProxyRecord): { tier: number; effLatencyMs: number } => {
          const pCountry = (p.country || detectCountryFromName(p.name)).toUpperCase()
          let tier = 0
          // Strictly keep bound-country matches in the top tier
          if (stickyCountry && pCountry !== stickyCountry) tier += 50
          else if (lockedPoolCountries.size > 0 && (!pCountry || !lockedPoolCountries.has(pCountry))) tier += 30
          if (options?.softAvoidProxyId && p.id === options.softAvoidProxyId) tier += 40
          if (avoidAutoRouters && isAutoRouterProxy(p)) tier += 35
          if (geoRestrictedTarget && pCountry && RESTRICTED_ORIGIN_COUNTRIES.has(pCountry)) tier += 30
          if (p.healthStatus === "healthy") tier += 0
          else if (p.healthStatus === "unchecked") tier += 5
          else if (p.healthStatus === "degraded") tier += 15
          else if (p.healthStatus === "blocked") tier += 45

          const hasMeasuredPing = typeof p.latencyMs === "number" && Number.isFinite(p.latencyMs) && p.latencyMs > 0
          let effLatencyMs = hasMeasuredPing ? Math.round(p.latencyMs!) : 9_999
          // Penalize recent transport failures
          effLatencyMs += p.failCount * 150
          if (isGoogleAiTarget) {
            const gGeo = p.verifiedDomains[GOOGLE_GEO_CACHE_KEY]
            if (gGeo && !gGeo.ok && gGeo.cooldownUntil && Date.parse(gGeo.cooldownUntil) > now) {
              effLatencyMs += 600
            }
            const proven = p.verifiedDomains[GOOGLE_PROVEN_CACHE_KEY]
            const provenFresh =
              proven?.ok &&
              proven.checkedAt &&
              now - Date.parse(proven.checkedAt) < GOOGLE_PROVEN_TTL_MS
            if (provenFresh) {
              const isTwoHopSmart = Boolean(proven.blockedReason && proven.blockedReason.startsWith("smart_dns:"))
              if (isTwoHopSmart) {
                // 2-hop Smart-DNS relay sits below 1-hop direct-clean healthy nodes (tier 0)
                // while remaining above unchecked (tier 5) and degraded (tier 15) nodes.
                tier += 3
                effLatencyMs -= 10
              } else {
                // Modest tie-breaker favoring proven 1-hop clean Google nodes without overriding a big ping advantage
                effLatencyMs -= 35
              }
            }
          }
          // Hysteresis for already-pinned healthy proxy + warm HTTP/2 connection bonus:
          // avoids tearing down a warm multiplexed H2 tunnel & losing 500-2500ms on cold TCP+TLS+H2 handshake
          // when two same-country nodes have similar pings, while still letting a dramatically faster node win.
          if (options?.stickyProxyId && p.id === options.stickyProxyId && p.healthStatus === "healthy" && p.failCount === 0) {
            effLatencyMs -= 120
          }
          if (p.healthStatus === "healthy" && p.failCount === 0 && this.hasWarmH2SessionForProxy(p.id)) {
            effLatencyMs -= 250
          }
          if (avoidAutoRouters && !pCountry) {
            effLatencyMs += 400
          }
          return { tier, effLatencyMs }
        }

        candidates.sort((a, b) => {
          const ra = candidateRank(a)
          const rb = candidateRank(b)
          if (ra.tier !== rb.tier) return ra.tier - rb.tier
          return ra.effLatencyMs - rb.effLatencyMs
        })

        const chosen = candidates[0]
        const effectiveProxyUrl = this.getEffectiveProxyUrl(chosen)
        if (effectiveProxyUrl) {
          return { mode: "proxy", proxy: chosen, effectiveProxyUrl, forceIpv4, dohEnabled, matchedRule }
        }
      } else if (
        skippedByIpIsolation > 0 &&
        excluded.size === 0 &&
        (poolIpGuard.blockedIps.size > 0 || poolIpGuard.avoidIds.size > 0)
      ) {
        const ipHint =
          poolIpGuard.blockedIps.size > 0
            ? ` (${Array.from(poolIpGuard.blockedIps).slice(0, 3).join(", ")})`
            : ""
        if (strictCountry && stickyCountry && allCandidates.length > 0) {
          throw new Error(
            `В закреплённой стране ${stickyCountry} нет свободного прокси с уникальным IP: все прокси этой страны разделяют IP${ipHint} с другим активным аккаунтом этого же сервиса. Смените страну или сбросьте прикрепление.`
          )
        }
        if (allCandidates.length === 0) {
          throw new Error(
            `Нет доступного прокси с уникальным выходным IP: все доступные прокси разделяют IP${ipHint} с другим активным аккаунтом этого же провайдера. 1 IP не может обслуживать 2 аккаунта одного сервиса.`
          )
        }
      }
    }

    // Smart-DNS geo-unblocking fallback (routes via external substituted proxy IPv4, NOT machine direct IP!).
    // During Phase 1 retry loops (`excluded.size > 0`), use ONLY instant cached Smart-DNS addresses so
    // `resolveRoute()` never stalls Phase 1 before Phase 2 (unchecked proxies) & Phase 3 (bounded Smart-DNS + carrier-SNI)!
    if (geoRestrictedTarget && parsed.protocol === "https:") {
      const cachedSmart = this.smartDns
        .getCachedAddresses(hostname)
        .filter((ip) => !ipGuard.blockedIps.has(ip))
      const smartIps =
        cachedSmart.length > 0
          ? cachedSmart
          : excluded.size === 0
            ? await Promise.race([
                this.smartDns
                  .resolveSubstitutedAddresses(hostname, ipGuard.blockedIps)
                  .catch(() => [] as string[]),
                new Promise<string[]>((resolveWait) => setTimeout(() => resolveWait([]), 2_200)),
              ])
            : []
      if (smartIps.length > 0) {
        return {
          mode: "direct",
          proxy: null,
          effectiveProxyUrl: null,
          forceIpv4: true,
          dohEnabled,
          matchedRule,
          smartDnsIp: smartIps[0],
        }
      }
    }

    if (options?.blockDirectForSameService && !isLoopbackTarget) {
      throw new Error(
        "Прямое подключение (IP сервера) уже используется другим активным аккаунтом этого же провайдера. Добавьте прокси с уникальным выходным IP."
      )
    }

    return { mode: "direct", proxy: null, effectiveProxyUrl: null, forceIpv4, dohEnabled, matchedRule }
  }

  async recordProxyOutcome(
    proxyId: string,
    hostname: string,
    outcome: {
      ok: boolean
      statusCode: number
      latencyMs: number
      error?: string
      blocked?: boolean
      domainOnly?: boolean
      domainCooldownSec?: number
      /** When true (model generation requests), never overwrite the proxy's real network ping with LLM TTFT. */
      preserveNetworkPing?: boolean
    }
  ): Promise<void> {
    const proxy = await this.getProxyById(proxyId)
    if (!proxy) return

    const settings = this.database.getSettings()
    const now = new Date()
    const nowIso = now.toISOString()
    const verified = { ...proxy.verifiedDomains }

    const failCount = outcome.domainOnly
      ? proxy.failCount
      : outcome.ok
        ? 0
        : proxy.failCount + 1
    let cooldownUntil: string | null = outcome.domainOnly ? proxy.cooldownUntil : null
    let domainCooldown: string | null = null

    if (!outcome.ok) {
      const isHardTransportFail = !outcome.domainOnly && outcome.statusCode === 0
      const errLower = String(outcome.error || "").toLowerCase()
      const isHardDeadProxy =
        errLower.includes("econnrefused") ||
        errLower.includes("connect rejected") ||
        errLower.includes("socks5") ||
        errLower.includes("enotfound")
      // Resilient single-blip handling: a single transient `socket hang up` / timeout on a previously
      // healthy proxy should NOT bench the user's sticky proxy for 90-180s and kick the account onto
      // a degraded sibling node! Give a brief 15s cooldown on fail #1, escalating on fail #2+ or hard dead.
      const isSingleTransientBlip =
        isHardTransportFail &&
        !outcome.blocked &&
        !isHardDeadProxy &&
        proxy.healthStatus === "healthy" &&
        failCount === 1
      const baseCooldown = isSingleTransientBlip
        ? 15
        : isHardTransportFail
          ? Math.max(60, Math.round(settings.proxyFailCooldownSec * 0.5))
          : settings.proxyFailCooldownSec
      const backoffSec =
        outcome.domainCooldownSec ??
        Math.min(3600, baseCooldown * Math.pow(2, Math.min(4, Math.max(0, failCount - 1))))
      const until = new Date(now.getTime() + backoffSec * 1000).toISOString()
      domainCooldown = until
      // Immediately cool down a genuinely dead/timed-out proxy on a real request's hard transport failure
      // (background warmup/canary probes pass `domainOnly: true` so they never globally degrade proxies!)
      if (!outcome.domainOnly && (isHardTransportFail || failCount >= 2)) cooldownUntil = until
    }

    const prevTag = verified[hostname]?.blockedReason
    const preserveSmartTag =
      outcome.ok &&
      !outcome.error &&
      typeof prevTag === "string" &&
      (prevTag.startsWith("smart_dns:") || prevTag.startsWith("carrier_sni:"))

    verified[hostname] = {
      ok: outcome.ok,
      statusCode: outcome.statusCode,
      latencyMs: outcome.latencyMs,
      checkedAt: nowIso,
      blockedReason: preserveSmartTag ? prevTag : outcome.error,
      cooldownUntil: domainCooldown,
    }

    const isSingleTransientHealthyBlip =
      !outcome.ok &&
      !outcome.domainOnly &&
      !outcome.blocked &&
      outcome.statusCode === 0 &&
      proxy.healthStatus === "healthy" &&
      failCount === 1 &&
      !/econnrefused|connect rejected|socks5|enotfound/i.test(String(outcome.error || ""))

    const healthStatus: ProxyRecord["healthStatus"] = outcome.domainOnly
      ? outcome.ok && proxy.healthStatus === "unchecked"
        ? "healthy"
        : proxy.healthStatus
      : outcome.ok
        ? "healthy"
        : outcome.blocked
          ? "blocked"
          : isSingleTransientHealthyBlip
            ? "healthy"
            : outcome.statusCode === 0 || failCount >= 2
              ? "degraded"
              : proxy.healthStatus

    // Keep the proxy's true network ping intact:
    // - NEVER let multi-second LLM TTFT (`preserveNetworkPing`) pollute `proxies.latency_ms`, even when `proxy.latencyMs` is null!
    // - NEVER let failed timeout probes (e.g. 4500ms / 280s) overwrite a measured healthy ping!
    const nextProxyLatencyMs = outcome.preserveNetworkPing
      ? proxy.latencyMs
      : outcome.ok && typeof outcome.latencyMs === "number" && outcome.latencyMs > 0
        ? outcome.latencyMs
        : proxy.latencyMs

    await this.database.execute(
      `UPDATE proxies SET
        health_status = ?, latency_ms = ?, verified_domains_json = ?,
        fail_count = ?, cooldown_until = ?, last_checked_at = ?, last_error = ?, updated_at = ?
       WHERE id = ?`,
      [
        healthStatus,
        nextProxyLatencyMs,
        JSON.stringify(verified),
        failCount,
        cooldownUntil,
        nowIso,
        outcome.domainOnly ? proxy.lastError : outcome.error || "",
        nowIso,
        proxyId,
      ]
    )
    this.invalidateProxyCache()
    if (healthStatus !== proxy.healthStatus) {
      const updated = await this.getProxyById(proxyId)
      if (updated) {
        this.bus.publish({
          type: "proxy.updated",
          userId: updated.ownerUserId,
          payload: {
            action: "health_changed",
            previousStatus: proxy.healthStatus,
            proxy: this.sanitizeProxy(updated),
          },
        })
      }
    }
  }

  /**
   * Credits a proxy as Tier-0 model-proven (`__google_proven__`) when it delivers a real 200 OK
   * model generation response (`generateContent` / `streamGenerateContent` / `/chat/completions` / `/v1/messages`).
   */
  async markProxyProven(
    proxyId: string,
    hostname: string,
    latencyMs: number,
    opts?: {
      carrierSni?: string
      smartDnsBypass?: boolean | "proxy_smart" | "proxy_carrier" | "direct_smart" | "direct_carrier"
      preserveNetworkPing?: boolean
    }
  ): Promise<void> {
    const proxy = await this.getProxyById(proxyId)
    if (!proxy) return
    const nowIso = new Date().toISOString()
    const hostLower = hostname.toLowerCase()
    const verified = { ...proxy.verifiedDomains }
    const modeTag = opts?.smartDnsBypass === "proxy_carrier"
      ? "smart_dns:proxy_carrier"
      : opts?.smartDnsBypass === "direct_carrier"
        ? "smart_dns:direct_carrier"
        : opts?.smartDnsBypass === "direct_smart"
          ? "smart_dns:direct"
          : opts?.smartDnsBypass
            ? "smart_dns:auto"
            : opts?.carrierSni
              ? `carrier_sni:${opts.carrierSni}`
              : undefined
    const entry: DomainVerification = {
      ok: true,
      statusCode: 200,
      latencyMs,
      checkedAt: nowIso,
      ...(modeTag ? { blockedReason: modeTag } : {}),
      cooldownUntil: null,
    }
    verified[hostLower] = entry
    if (GOOGLE_AI_HOSTS.has(hostLower)) {
      verified[GOOGLE_PROVEN_CACHE_KEY] = entry
      verified[GOOGLE_GEO_CACHE_KEY] = entry
      verified[GOOGLE_CLOUDCODE_HOST] = entry
      verified[GOOGLE_CLOUDCODE_ALT_HOST] = entry
    }
    const prevHealth = proxy.healthStatus
    const nextLatencyMs =
      opts?.preserveNetworkPing !== false
        ? proxy.latencyMs
        : latencyMs > 0
          ? latencyMs
          : proxy.latencyMs
    await this.database.execute(
      `UPDATE proxies SET
        health_status = 'healthy', latency_ms = ?, verified_domains_json = ?,
        fail_count = 0, cooldown_until = NULL, last_checked_at = ?, last_error = '', updated_at = ?
       WHERE id = ?`,
      [nextLatencyMs, JSON.stringify(verified), nowIso, nowIso, proxyId]
    )
    this.invalidateProxyCache()
    if (prevHealth !== "healthy") {
      const updated = await this.getProxyById(proxyId)
      if (updated) {
        this.bus.publish({
          type: "proxy.updated",
          userId: updated.ownerUserId,
          payload: {
            action: "health_changed",
            previousStatus: prevHealth,
            proxy: this.sanitizeProxy(updated),
          },
        })
      }
    }
  }

  /**
   * Safe no-op for legacy callers: regional/geo responses are account or bypass issues, NOT proxy failures.
   * Only cuts pooled keep-alive tunnels without setting any cooldown or poisoning verifiedDomains.
   */
  async penalizeProxyGeoBlock(
    proxyId: string,
    _hostname: string,
    _statusCode: number,
    _latencyMs: number,
    _reason?: string
  ): Promise<void> {
    const proxy = await this.getProxyById(proxyId)
    if (!proxy) return
    this.cutProxyTunnels(proxy)
  }

  /**
   * Determines exit IP and ISO-2 country via `/cdn-cgi/trace` across `www.cloudflare.com`, `chatgpt.com`, `claude.ai`.
   */
  async probeExitTrace(
    route: ResolvedRoute,
    timeoutMs = 3200
  ): Promise<{ ok: boolean; ip?: string; loc?: string; latencyMs: number; error?: string }> {
    const started = Date.now()
    let lastErr = "Trace unreachable"
    for (const host of TRACE_HOSTS) {
      const left = timeoutMs - (Date.now() - started)
      if (left <= 400) break
      try {
        const { response } = await this.executeSingleRoutedFetch(`https://${host}/cdn-cgi/trace`, route, {
          method: "GET",
          headers: {
            "User-Agent": "curl/8.7.1",
            Accept: "text/plain, */*",
            "Accept-Encoding": "identity",
          },
          timeoutMs: Math.min(2400, left),
          skipRecordOutcome: true,
        })
        const body = (await response.text()).slice(0, 2048)
        if (response.ok) {
          const { ip, loc } = parseCdnCgiTrace(body)
          if (loc) {
            return { ok: true, ip, loc, latencyMs: Date.now() - started }
          }
        }
        lastErr = `HTTP ${response.status} from ${host}`
      } catch (err) {
        lastErr = err instanceof Error ? err.message : String(err)
      }
    }
    return { ok: false, latencyMs: Date.now() - started, error: lastErr }
  }

  /**
   * Checks the server's own direct exit region (cached 10m) so geo-restricted AI calls
   * never silently fall back onto a blocked local ISP IP (RU/BY/CN/etc.).
   */
  async getMachineExitRegion(): Promise<{ country: string; ip: string } | null> {
    const now = Date.now()
    if (this.machineExitCache && now - this.machineExitCache.checkedAt < MACHINE_EXIT_TTL_MS) {
      return { country: this.machineExitCache.country, ip: this.machineExitCache.ip }
    }
    if (this.machineExitInflight) return this.machineExitInflight

    this.machineExitInflight = (async () => {
      try {
        const directRoute: ResolvedRoute = {
          mode: "direct",
          proxy: null,
          effectiveProxyUrl: null,
          forceIpv4: true,
          dohEnabled: false,
          matchedRule: null,
        }
        const trace = await this.probeExitTrace(directRoute, 2800)
        if (trace.ok && trace.loc) {
          this.machineExitCache = { country: trace.loc, ip: trace.ip || "", checkedAt: Date.now() }
          return { country: trace.loc, ip: trace.ip || "" }
        }
        return null
      } finally {
        this.machineExitInflight = null
      }
    })()
    return this.machineExitInflight
  }

  async isMachineExitBlocked(): Promise<boolean> {
    const exit = await this.getMachineExitRegion()
    if (!exit?.country) return false
    return RESTRICTED_ORIGIN_COUNTRIES.has(exit.country.toUpperCase())
  }

  /**
   * Verifies a proxy for Google Cloud Code / Antigravity / Gemini:
   * 1. Fast `/cdn-cgi/trace` exit-country check (rejects only actual restricted regions: RU/BY/CN/HK/MO/IR/KP/SY/CU,
   *    eliminating false `www.google.com` `<html lang="ru">` rejections on European hosting subnets).
   * 2. End-to-end TLS + HTTP `POST /v1internal:loadCodeAssist` reachability check against `daily-cloudcode-pa.googleapis.com`.
   */
  async probeProxyGoogleGeo(proxy: ProxyRecord, timeoutMs = 4500): Promise<GoogleGeoProbeResult> {
    // Respect already model-proven proxies if checked recently (60m TTL)
    const proven = proxy.verifiedDomains[GOOGLE_PROVEN_CACHE_KEY]
    if (proven?.ok && proven.checkedAt && Date.now() - Date.parse(proven.checkedAt) < GOOGLE_PROVEN_TTL_MS) {
      return {
        ok: true,
        blocked: false,
        hl: (proxy.country || "en").toLowerCase(),
        latencyMs: proven.latencyMs || proxy.latencyMs || 100,
      }
    }

    const effectiveProxyUrl = this.getEffectiveProxyUrl(proxy)
    if (!effectiveProxyUrl) {
      return { ok: false, blocked: false, latencyMs: 0, error: "Proxy has no active local endpoint" }
    }
    const route: ResolvedRoute = {
      mode: "proxy",
      proxy,
      effectiveProxyUrl,
      forceIpv4: false,
      dohEnabled: false,
      matchedRule: null,
    }
    const started = Date.now()
    try {
      const traceBudget = Math.max(1800, Math.min(timeoutMs - 800, 3200))
      const trace = await this.probeExitTrace(route, traceBudget)
      if (!trace.ok || !trace.loc) {
        return {
          ok: false,
          blocked: false,
          latencyMs: Date.now() - started,
          error: trace.error || `Прокси «${proxy.name}» не отвечает`,
        }
      }

      const exitCountry = trace.loc.toUpperCase()
      if (trace.ip) {
        this.noteProxyExitIp(proxy.id, trace.ip)
        const freshP = (await this.getProxyById(proxy.id)) || proxy
        const nextVd = {
          ...freshP.verifiedDomains,
          [PROXY_EXIT_META_KEY]: {
            ok: true,
            statusCode: 200,
            latencyMs: trace.latencyMs,
            checkedAt: new Date().toISOString(),
            blockedReason: `ip:${trace.ip}`,
            cooldownUntil: null,
          },
        }
        this.database
          .execute("UPDATE proxies SET verified_domains_json = ? WHERE id = ?", [JSON.stringify(nextVd), proxy.id])
          .then(() => this.invalidateProxyCache())
          .catch(() => {})
      }
      if (!proxy.country && !isAutoRouterProxy(proxy) && /^[A-Z]{2}$/.test(exitCountry)) {
        this.database
          .execute("UPDATE proxies SET country = ? WHERE id = ?", [exitCountry, proxy.id])
          .then(() => this.invalidateProxyCache())
          .catch(() => {})
      }

      if (RESTRICTED_ORIGIN_COUNTRIES.has(exitCountry)) {
        return {
          ok: false,
          blocked: false,
          hl: exitCountry.toLowerCase(),
          latencyMs: Date.now() - started,
          error: `Выходной регион прокси «${proxy.name}» (${exitCountry}${trace.ip ? `, ${trace.ip}` : ""}) относится к ограниченным регионам`,
        }
      }

      // End-to-end TLS + HTTP connectivity verification against Google Cloud Code PA
      // (connectivity only: any HTTP < 500 including 400/401/403/404/451 proves the proxy reaches Google cleanly!)
      const ccBudget = Math.max(1800, timeoutMs - (Date.now() - started))
      const { response: ccRes } = await this.executeSingleRoutedFetch(
        `https://${GOOGLE_CLOUDCODE_HOST}/v1internal:loadCodeAssist`,
        route,
        {
          method: "POST",
          headers: {
            "Content-Type": "application/json",
            Accept: "application/json",
            "Accept-Encoding": "identity",
            "User-Agent": "antigravity/hub/2.38.0 (aidev_client; os_type=darwin; arch=arm64)",
          },
          body: "{}",
          timeoutMs: ccBudget,
          skipRecordOutcome: true,
        }
      )
      await ccRes.text().catch(() => "")
      if (ccRes.status >= 500) {
        return {
          ok: false,
          blocked: false,
          hl: exitCountry.toLowerCase(),
          latencyMs: Date.now() - started,
          error: `Google Cloud Code HTTP ${ccRes.status}`,
        }
      }

      return {
        ok: true,
        blocked: false,
        hl: exitCountry.toLowerCase(),
        latencyMs: Date.now() - started,
      }
    } catch (err) {
      return {
        ok: false,
        blocked: false,
        latencyMs: Date.now() - started,
        error: err instanceof Error ? err.message : String(err),
      }
    }
  }

  /**
   * Resolves a proxy guaranteed to be recognized by Google as a supported non-restricted region
   * (skipping VPN nodes that ipinfo labels PL/NL/US while Google's own GeoIP labels them `hl=ru`).
   */
  async resolveGoogleCleanRoute(options?: {
    preferredProxyMode?: "auto" | "direct" | "specific" | "pool"
    preferredProxyId?: string | null
    stickyProxyId?: string | null
    stickyCountry?: string | null
    strictCountry?: boolean
    avoidProxyIds?: string[]
    blockedExitIps?: string[]
    blockDirectForSameService?: boolean
    ownerUserId?: string | null
    excludeProxyIds?: string[]
    maxProbes?: number
  }): Promise<GoogleCleanRouteResult> {
    const targetUrl = `https://${GOOGLE_CLOUDCODE_HOST}/v1internal:loadCodeAssist`
    const mode = options?.preferredProxyMode || "auto"

    if (mode === "direct") {
      const direct = await this.resolveRoute(targetUrl, { ...options, preferredProxyMode: "direct" })
      return { ...direct, googleGeoVerified: false }
    }

    const isFreshGoogleVerified = (p: ProxyRecord): boolean => {
      // Check ONLY our dedicated `__google_geo__` marker so an unauthenticated HTTP 404 from
      // runCanarySweep() on daily-cloudcode-pa.googleapis.com NEVER fools us into skipping GeoIP verification!
      const gGeo = p.verifiedDomains[GOOGLE_GEO_CACHE_KEY]
      if (!gGeo?.ok || !gGeo.checkedAt) return false
      const age = Date.now() - Date.parse(gGeo.checkedAt)
      return Number.isFinite(age) && age >= 0 && age < GOOGLE_GEO_CACHE_TTL_MS
    }

    const markGoogleProbeOutcome = async (proxyId: string, probe: GoogleGeoProbeResult): Promise<void> => {
      const payload = {
        ok: probe.ok,
        statusCode: probe.ok ? 200 : 0,
        latencyMs: probe.latencyMs,
        blocked: false,
        error: probe.error,
        domainOnly: true,
        domainCooldownSec: 60,
      }
      await this.recordProxyOutcome(proxyId, GOOGLE_GEO_CACHE_KEY, payload)
      await this.recordProxyOutcome(proxyId, GOOGLE_CLOUDCODE_HOST, payload)
      await this.recordProxyOutcome(proxyId, GOOGLE_CLOUDCODE_ALT_HOST, payload)
    }

    // Explicit specific proxy: respect user's choice, probe to give clear warning if Google flags it as RU
    if (mode === "specific" && options?.preferredProxyId) {
      const route = await this.resolveRoute(targetUrl, options)
      if (!route.proxy) return { ...route, googleGeoVerified: false }
      if (isFreshGoogleVerified(route.proxy)) {
        return { ...route, googleGeoVerified: true }
      }
      const probe = await this.probeProxyGoogleGeo(route.proxy, 2600)
      await markGoogleProbeOutcome(route.proxy.id, probe).catch(() => {})
      return {
        ...route,
        googleHl: probe.hl,
        googleGeoVerified: probe.ok,
        ...(probe.blocked ? { googleGeoWarning: probe.error } : {}),
      }
    }

    // Auto / pool mode: race batches of 6 proxies and return IMMEDIATELY on the FIRST clean node
    // (never wait 2.5-4s for dead proxies in the same batch to time out once a fast clean node responds!)
    const tried = new Set<string>(options?.excludeProxyIds || [])
    const maxProbes = Math.max(6, Math.min(options?.maxProbes ?? 36, 60))
    let firstFallback: ResolvedRoute | null = null
    let probesRun = 0

    while (probesRun < maxProbes) {
      const batch: ResolvedRoute[] = []
      const batchExcluded = new Set<string>(tried)

      while (batch.length < 6 && probesRun + batch.length < maxProbes) {
        const candidate = await this.resolveRoute(targetUrl, {
          ...options,
          excludeProxyIds: Array.from(batchExcluded),
        })
        if (candidate.mode !== "proxy" || !candidate.proxy) break
        if (!firstFallback) firstFallback = candidate
        if (isFreshGoogleVerified(candidate.proxy)) {
          return { ...candidate, googleGeoVerified: true }
        }
        batch.push(candidate)
        batchExcluded.add(candidate.proxy.id)
      }

      if (batch.length === 0) break
      probesRun += batch.length

      // Launch all probes in the batch concurrently and settle the moment ANY candidate succeeds
      const finishedPersists: Promise<void>[] = []
      const winner = await new Promise<{ cand: ResolvedRoute; probe: GoogleGeoProbeResult } | null>((resolveBatch) => {
        let settled = false
        let remaining = batch.length
        for (const cand of batch) {
          this.probeProxyGoogleGeo(cand.proxy!, 4000)
            .then((probe) => {
              if (probe.ok && !settled) {
                settled = true
                resolveBatch({ cand, probe })
                return
              }
              finishedPersists.push(markGoogleProbeOutcome(cand.proxy!.id, probe).catch(() => {}))
              remaining--
              if (!settled && remaining <= 0) resolveBatch(null)
            })
            .catch(() => {
              remaining--
              if (!settled && remaining <= 0) resolveBatch(null)
            })
        }
      })

      if (winner) {
        await Promise.all([
          markGoogleProbeOutcome(winner.cand.proxy!.id, winner.probe).catch(() => {}),
          ...finishedPersists,
        ])
        return {
          ...winner.cand,
          googleHl: winner.probe.hl,
          googleGeoVerified: true,
        }
      }

      if (finishedPersists.length > 0) {
        await Promise.all(finishedPersists)
      }

      for (const cand of batch) {
        tried.add(cand.proxy!.id)
      }
    }

    if (firstFallback) {
      return {
        ...firstFallback,
        googleGeoVerified: false,
        googleGeoWarning:
          "Ни один из проверенных прокси не прошёл Google GeoIP (возможно, Google определяет их как RU) — попробуйте добавить или выбрать другой узел.",
      }
    }
    const direct = await this.resolveRoute(targetUrl, { ...options, preferredProxyMode: "direct" })
    return { ...direct, googleGeoVerified: false }
  }

  /**
   * Opens a raw TCP tunnel to a validated public host:port through the resolved Engine proxy
   * (xray/sing-box HTTP CONNECT, upstream HTTP/HTTPS proxy, SOCKS5 proxy, or SSRF-checked direct TCP).
   * Used by `/ws/proxy-tunnel` so Lessgravity Desktop's embedded OAuth BrowserWindow shares the exact
   * same verified proxy exit IP as the Engine without exposing internal sing-box ports.
   */
  async openTcpTunnel(params: {
    host: string
    port: number
    proxyMode?: "auto" | "direct" | "specific" | "pool"
    proxyId?: string | null
    proxyCountry?: string | null
    ownerUserId?: string | null
    preferGoogleClean?: boolean
    timeoutMs?: number
  }): Promise<OpenedTcpTunnel> {
    const check = validateTunnelTarget(params.host, params.port)
    if (!check.ok) {
      throw new Error(check.reason || "Blocked tunnel target")
    }
    const { host, port } = check
    const timeoutMs = params.timeoutMs ?? 15_000
    const mode = params.proxyMode || (params.proxyId ? "specific" : "auto")
    const targetUrl = `${port === 443 ? "https" : "http"}://${host}:${port}/`

    // Fast 15s in-memory route cache so 25+ parallel HTTPS assets inside the login browser
    // do NOT hit PostgreSQL or re-probe proxies on every single TCP socket!
    const cacheKey = `${mode}|${params.proxyId || ""}|${params.proxyCountry || ""}|${params.ownerUserId || ""}|${params.preferGoogleClean ? "g" : "n"}`
    const cached = this.tunnelRouteCache.get(cacheKey)
    let route: ResolvedRoute
    if (cached && cached.expiresAt > Date.now()) {
      route = cached.route
    } else {
      route =
        params.preferGoogleClean && mode !== "direct" && !params.proxyId
          ? await this.resolveGoogleCleanRoute({
              preferredProxyMode: mode,
              preferredProxyId: params.proxyId ?? null,
              stickyCountry: params.proxyCountry ?? null,
              ownerUserId: params.ownerUserId ?? null,
            })
          : await this.resolveRoute(targetUrl, {
              preferredProxyMode: mode,
              preferredProxyId: params.proxyId ?? null,
              stickyCountry: params.proxyCountry ?? null,
              ownerUserId: params.ownerUserId ?? null,
            })
      this.tunnelRouteCache.set(cacheKey, { route, expiresAt: Date.now() + 15_000 })
      if (this.tunnelRouteCache.size > 64) {
        const oldestKey = this.tunnelRouteCache.keys().next().value
        if (oldestKey) this.tunnelRouteCache.delete(oldestKey)
      }
    }

    if (route.mode === "direct" || !route.effectiveProxyUrl) {
      // Prevent DNS-rebinding SSRF when tunneling directly from Engine (or use verified Smart-DNS substituted IPv4)
      let resolvedAddress = route.smartDnsIp || host
      if (net.isIP(resolvedAddress) === 0) {
        const records = await dns.lookup(host, { all: true })
        if (!records.length || records.some((r) => isPrivateOrReservedIp(r.address))) {
          throw new Error("Target DNS resolved to private or loopback address")
        }
        const preferred = route.forceIpv4 ? records.find((r) => r.family === 4) || records[0] : records[0]
        resolvedAddress = preferred.address
      } else if (isPrivateOrReservedIp(resolvedAddress)) {
        throw new Error("Target resolved to private or loopback address")
      }
      const socket = await new Promise<net.Socket>((resolveConnect, rejectConnect) => {
        const sock = net.connect({ host: resolvedAddress, port })
        const timer = setTimeout(() => {
          sock.destroy()
          rejectConnect(new Error(`Direct tunnel timeout to ${host}:${port}`))
        }, timeoutMs)
        sock.once("connect", () => {
          clearTimeout(timer)
          sock.setNoDelay(true)
          resolveConnect(sock)
        })
        sock.once("error", (err) => {
          clearTimeout(timer)
          rejectConnect(err)
        })
      })
      return { socket, initialData: Buffer.alloc(0), route }
    }

    const proxyParsed = new URL(route.effectiveProxyUrl)
    const proto = proxyParsed.protocol.toLowerCase()
    const proxyHost = proxyParsed.hostname
    const proxyPort = Number(proxyParsed.port) || (proto === "https:" ? 443 : proto.startsWith("socks") ? 1080 : 80)
    const proxyUser = proxyParsed.username ? decodeURIComponent(proxyParsed.username) : ""
    const proxyPass = proxyParsed.password ? decodeURIComponent(proxyParsed.password) : ""

    if (proto === "socks5:" || proto === "socks5h:" || proto === "socks:") {
      return await this.openSocks5Tunnel({
        proxyHost,
        proxyPort,
        proxyUser,
        proxyPass,
        targetHost: host,
        targetPort: port,
        timeoutMs,
        route,
      })
    }

    // HTTP / HTTPS proxy CONNECT (covers all sing-box/xray localPort nodes & manual HTTP/HTTPS proxies)
    return await this.openHttpConnectTunnel({
      proxyHost,
      proxyPort,
      useTls: proto === "https:",
      proxyUser,
      proxyPass,
      targetHost: host,
      targetPort: port,
      timeoutMs,
      route,
    })
  }

  private openHttpConnectTunnel(params: {
    proxyHost: string
    proxyPort: number
    useTls: boolean
    proxyUser: string
    proxyPass: string
    targetHost: string
    targetPort: number
    timeoutMs: number
    route: ResolvedRoute
  }): Promise<OpenedTcpTunnel> {
    return new Promise((resolveTunnel, rejectTunnel) => {
      let settled = false
      const sock: net.Socket = params.useTls
        ? tls.connect({ host: params.proxyHost, port: params.proxyPort, servername: params.proxyHost })
        : net.connect({ host: params.proxyHost, port: params.proxyPort })

      const timer = setTimeout(() => {
        if (settled) return
        settled = true
        sock.destroy()
        rejectTunnel(new Error(`Proxy CONNECT timeout (${params.targetHost}:${params.targetPort})`))
      }, params.timeoutMs)

      const fail = (err: Error) => {
        if (settled) return
        settled = true
        clearTimeout(timer)
        sock.destroy()
        rejectTunnel(err)
      }

      let headerBuf = Buffer.alloc(0)
      const onData = (chunk: Buffer) => {
        headerBuf = Buffer.concat([headerBuf, chunk])
        const idx = headerBuf.indexOf("\r\n\r\n")
        if (idx === -1) {
          if (headerBuf.length > 16_384) fail(new Error("Proxy CONNECT header overflow"))
          return
        }
        sock.removeListener("data", onData)
        sock.removeListener("error", fail)
        sock.removeListener("close", onCloseBeforeReady)
        clearTimeout(timer)

        const headStr = headerBuf.subarray(0, idx).toString("latin1")
        const statusLine = headStr.split("\r\n")[0] || ""
        const match = /^HTTP\/\d+\.\d+\s+(\d{3})/i.exec(statusLine)
        const code = match ? Number(match[1]) : 0
        if (code < 200 || code >= 300) {
          settled = true
          sock.destroy()
          rejectTunnel(new Error(`Proxy CONNECT rejected: ${statusLine || "unknown error"}`))
          return
        }
        settled = true
        sock.setNoDelay(true)
        const initialData = headerBuf.subarray(idx + 4)
        resolveTunnel({ socket: sock, initialData, route: params.route })
      }

      const onCloseBeforeReady = () => fail(new Error("Proxy closed connection before CONNECT completed"))

      sock.on("data", onData)
      sock.once("error", fail)
      sock.once("close", onCloseBeforeReady)

      const sendConnect = () => {
        const lines = [
          `CONNECT ${params.targetHost}:${params.targetPort} HTTP/1.1`,
          `Host: ${params.targetHost}:${params.targetPort}`,
          "Proxy-Connection: keep-alive",
        ]
        if (params.proxyUser || params.proxyPass) {
          const auth = Buffer.from(`${params.proxyUser}:${params.proxyPass}`).toString("base64")
          lines.push(`Proxy-Authorization: Basic ${auth}`)
        }
        lines.push("", "")
        sock.write(lines.join("\r\n"))
      }

      if (params.useTls) {
        sock.once("secureConnect", sendConnect)
      } else {
        sock.once("connect", sendConnect)
      }
    })
  }

  private openSocks5Tunnel(params: {
    proxyHost: string
    proxyPort: number
    proxyUser: string
    proxyPass: string
    targetHost: string
    targetPort: number
    timeoutMs: number
    route: ResolvedRoute
  }): Promise<OpenedTcpTunnel> {
    return new Promise((resolveTunnel, rejectTunnel) => {
      let settled = false
      const sock = net.connect({ host: params.proxyHost, port: params.proxyPort })
      const hasAuth = Boolean(params.proxyUser || params.proxyPass)
      let stage: "greeting" | "auth" | "connect" = "greeting"
      let buf = Buffer.alloc(0)

      const timer = setTimeout(() => {
        if (settled) return
        settled = true
        sock.destroy()
        rejectTunnel(new Error(`SOCKS5 tunnel timeout (${params.targetHost}:${params.targetPort})`))
      }, params.timeoutMs)

      const fail = (err: Error) => {
        if (settled) return
        settled = true
        clearTimeout(timer)
        sock.destroy()
        rejectTunnel(err)
      }

      const sendConnectReq = () => {
        const hostBuf = Buffer.from(params.targetHost, "utf8")
        if (hostBuf.length > 255) {
          fail(new Error("Target hostname too long for SOCKS5"))
          return
        }
        const req = Buffer.alloc(7 + hostBuf.length)
        req[0] = 0x05 // VER
        req[1] = 0x01 // CMD=CONNECT
        req[2] = 0x00 // RSV
        req[3] = 0x03 // ATYP=DOMAINNAME
        req[4] = hostBuf.length
        hostBuf.copy(req, 5)
        req.writeUInt16BE(params.targetPort, 5 + hostBuf.length)
        stage = "connect"
        sock.write(req)
      }

      const onData = (chunk: Buffer) => {
        buf = Buffer.concat([buf, chunk])
        if (stage === "greeting") {
          if (buf.length < 2) return
          if (buf[0] !== 0x05) return fail(new Error("Invalid SOCKS5 greeting response"))
          const method = buf[1]
          buf = buf.subarray(2)
          if (method === 0x00) {
            sendConnectReq()
          } else if (method === 0x02 && hasAuth) {
            const uBuf = Buffer.from(params.proxyUser, "utf8")
            const pBuf = Buffer.from(params.proxyPass, "utf8")
            const authReq = Buffer.concat([Buffer.from([0x01, uBuf.length]), uBuf, Buffer.from([pBuf.length]), pBuf])
            stage = "auth"
            sock.write(authReq)
          } else {
            return fail(new Error(`SOCKS5 proxy rejected auth method (${method})`))
          }
        }
        if (stage === "auth") {
          if (buf.length < 2) return
          if (buf[1] !== 0x00) return fail(new Error("SOCKS5 authentication failed"))
          buf = buf.subarray(2)
          sendConnectReq()
        }
        if (stage === "connect") {
          if (buf.length < 4) return
          if (buf[0] !== 0x05 || buf[1] !== 0x00) {
            return fail(new Error(`SOCKS5 CONNECT failed (rep=0x${buf[1].toString(16)})`))
          }
          const atyp = buf[3]
          let totalLen = 0
          if (atyp === 0x01) totalLen = 4 + 4 + 2
          else if (atyp === 0x04) totalLen = 4 + 16 + 2
          else if (atyp === 0x03) {
            if (buf.length < 5) return
            totalLen = 5 + buf[4] + 2
          } else {
            return fail(new Error(`Unsupported SOCKS5 ATYP (${atyp})`))
          }
          if (buf.length < totalLen) return

          sock.removeListener("data", onData)
          sock.removeListener("error", fail)
          sock.removeListener("close", onCloseBeforeReady)
          clearTimeout(timer)
          settled = true
          sock.setNoDelay(true)
          const initialData = buf.subarray(totalLen)
          resolveTunnel({ socket: sock, initialData, route: params.route })
        }
      }

      const onCloseBeforeReady = () => fail(new Error("SOCKS5 proxy closed before handshake completed"))

      sock.on("data", onData)
      sock.once("error", fail)
      sock.once("close", onCloseBeforeReady)
      sock.once("connect", () => {
        sock.write(hasAuth ? Buffer.from([0x05, 0x02, 0x00, 0x02]) : Buffer.from([0x05, 0x01, 0x00]))
      })
    })
  }

  /**
   * Probes up to `maxBatch` unchecked sing-box/xray proxies in parallel (fast 3.2s trace) so live
   * failover discovers working nodes in <= 3.2s instead of crawling 20+ dead nodes sequentially.
   */
  private async raceUncheckedProxies(
    candidates: ProxyRecord[],
    triedExitIps: ReadonlySet<string>,
    maxBatch = 10
  ): Promise<ProxyRecord[]> {
    const ordered = [...candidates].sort(
      (a, b) => Number(isAutoRouterProxy(a)) - Number(isAutoRouterProxy(b))
    )
    const batch = ordered.slice(0, maxBatch)
    if (batch.length === 0) return []
    const live: Array<{ proxy: ProxyRecord; latencyMs: number; exitIp?: string }> = []

    await Promise.allSettled(
      batch.map(async (p) => {
        const effectiveProxyUrl = this.getEffectiveProxyUrl(p)
        if (!effectiveProxyUrl) return
        const route: ResolvedRoute = {
          mode: "proxy",
          proxy: p,
          effectiveProxyUrl,
          forceIpv4: false,
          dohEnabled: false,
          matchedRule: null,
        }
        const trace = await this.probeExitTrace(route, 3_200)
        if (trace.ok && trace.loc) {
          await this.persistProxyTraceHealthy(p, trace.ip, trace.loc, trace.latencyMs).catch(() => {})
          const exitCountry = trace.loc.toUpperCase()
          const autoRouter = isAutoRouterProxy(p)
          if (!RESTRICTED_ORIGIN_COUNTRIES.has(exitCountry)) {
            live.push({
              proxy: {
                ...p,
                healthStatus: "healthy",
                latencyMs: trace.latencyMs,
                country: autoRouter ? "" : p.country || exitCountry,
              },
              latencyMs: trace.latencyMs,
              exitIp: trace.ip,
            })
          }
        } else {
          await this.recordProxyOutcome(p.id, "__liveness__", {
            ok: false,
            statusCode: 0,
            latencyMs: trace.latencyMs,
            domainOnly: true,
            domainCooldownSec: 60,
            error: trace.error || "Proxy liveness timeout",
          }).catch(() => {})
        }
      })
    )

    live.sort((a, b) => a.latencyMs - b.latencyMs)
    const seenIps = new Set<string>(triedExitIps)
    const uniqueLive: ProxyRecord[] = []
    for (const item of live) {
      if (item.exitIp && seenIps.has(item.exitIp)) continue
      if (item.exitIp) seenIps.add(item.exitIp)
      uniqueLive.push(item.proxy)
    }
    return uniqueLive
  }

  private deriveSmartDnsMode(
    route: ResolvedRoute
  ): "proxy_smart" | "proxy_carrier" | "direct_smart" | "direct_carrier" | undefined {
    if (!route.smartDnsIp) return undefined
    if (route.mode === "direct") return route.carrierSni ? "direct_carrier" : "direct_smart"
    return route.carrierSni ? "proxy_carrier" : "proxy_smart"
  }

  private isLocalProxyRefusedError(err: unknown): boolean {
    const msg = (err instanceof Error ? err.message : String(err || "")).toLowerCase()
    return msg.includes("econnrefused") && (msg.includes("127.0.0.1") || msg.includes("localhost") || msg.includes("::1"))
  }

  /**
   * Resolves a fast cached (or freshly discovered) Smart-DNS route for a proxy on Attempt #1 so:
   *  - Proxies that already learned a Smart-DNS mode (`proxy_smart` / `direct_smart` / `direct_carrier`)
   *    go straight to it with zero 400 roundtrips (~1.5-2.5s).
   *  - Proxies on Google Cloud Code (`daily-cloudcode-pa.googleapis.com`) that have NOT been proven
   *    direct-clean proactively use an already-warm Smart-DNS IP on Attempt #1 (`proxy_smart`), mirroring
   *    confeden/Antigravity's always-on Smart-DNS gate table with ZERO 400 geo-block roundtrips!
   *  - `direct_smart` / `direct_carrier` preserve `proxy: route.proxy` metadata (with `mode: "direct"`)
   *    so sticky proxy pinning and request logs never detach or hop countries!
   */
  private getWarmSmartDnsAddresses(hostname: string, isGoogleCloudCodeHost: boolean): string[] {
    const direct = this.smartDns.getCachedAddresses(hostname)
    if (direct.length > 0 || !isGoogleCloudCodeHost) return direct
    const sibling =
      hostname.toLowerCase() === GOOGLE_CLOUDCODE_HOST ? GOOGLE_CLOUDCODE_ALT_HOST : GOOGLE_CLOUDCODE_HOST
    return this.smartDns.getCachedAddresses(sibling)
  }

  private getWarmCarrierAddresses(hostname: string, isGoogleCloudCodeHost: boolean): string[] {
    if (!isGoogleCloudCodeHost) return []
    const hostLower = hostname.toLowerCase()
    const direct = this.smartDns.getCachedAddresses(`${hostLower}@carrier:${GOOGLE_CARRIER_SNI_HOST}`)
    if (direct.length > 0) return direct
    const sibling = hostLower === GOOGLE_CLOUDCODE_HOST ? GOOGLE_CLOUDCODE_ALT_HOST : GOOGLE_CLOUDCODE_HOST
    return this.smartDns.getCachedAddresses(`${sibling}@carrier:${GOOGLE_CARRIER_SNI_HOST}`)
  }

  /**
   * Races parallel TLS-SNI probes to Smart-DNS candidate IPs THROUGH the user's active outbound proxy
   * (`route.proxy`), resolving ~500ms after the first verified Google TLS handshake succeeds.
   * Critical when the host's local ISP/TSPU drops direct probes to `geohide.ru` IPs while the user's
   * EU/UK VPN proxy reaches them cleanly over verified Google TLS (`rejectUnauthorized: true`, zero MITM!).
   */
  private async probeSmartDnsCandidatesViaProxy(
    route: ResolvedRoute,
    hostname: string,
    candidateIps: string[],
    timeoutMs = 2_800
  ): Promise<string[]> {
    if (route.mode !== "proxy" || !route.effectiveProxyUrl || candidateIps.length === 0) return []
    const unique = Array.from(new Set(candidateIps)).slice(0, 6)
    let proxyParsed: URL
    try {
      proxyParsed = new URL(route.effectiveProxyUrl)
    } catch {
      return []
    }
    const proto = proxyParsed.protocol.toLowerCase()
    const proxyHost = proxyParsed.hostname
    const proxyPort =
      Number(proxyParsed.port) || (proto === "https:" ? 443 : proto.startsWith("socks") ? 1080 : 80)
    const proxyUser = proxyParsed.username ? decodeURIComponent(proxyParsed.username) : ""
    const proxyPass = proxyParsed.password ? decodeURIComponent(proxyParsed.password) : ""
    const isSocks = proto === "socks5:" || proto === "socks5h:" || proto === "socks:"

    const winners: Array<{ ip: string; latencyMs: number }> = []
    let earlyResolve: (() => void) | null = null
    let graceTimer: ReturnType<typeof setTimeout> | null = null
    const earlyDone = new Promise<void>((r) => {
      earlyResolve = r
    })

    const probeOne = async (ip: string): Promise<void> => {
      const t0 = Date.now()
      let rawSock: net.Socket | null = null
      let tlsSock: tls.TLSSocket | null = null
      try {
        const tunnel = isSocks
          ? await this.openSocks5Tunnel({
              proxyHost,
              proxyPort,
              proxyUser,
              proxyPass,
              targetHost: ip,
              targetPort: 443,
              timeoutMs,
              route,
            })
          : await this.openHttpConnectTunnel({
              proxyHost,
              proxyPort,
              useTls: proto === "https:",
              proxyUser,
              proxyPass,
              targetHost: ip,
              targetPort: 443,
              timeoutMs,
              route,
            })
        rawSock = tunnel.socket
        const left = Math.max(500, timeoutMs - (Date.now() - t0))
        await new Promise<void>((res, rej) => {
          let done = false
          const sock = tls.connect({
            socket: tunnel.socket,
            servername: hostname,
            rejectUnauthorized: true,
            ALPNProtocols: ["h2", "http/1.1"],
          })
          tlsSock = sock
          const tmr = setTimeout(() => {
            if (done) return
            done = true
            sock.destroy()
            rej(new Error("TLS probe timeout"))
          }, left)
          sock.once("secureConnect", () => {
            if (done) return
            done = true
            clearTimeout(tmr)
            sock.destroy()
            res()
          })
          sock.once("error", (err) => {
            if (done) return
            done = true
            clearTimeout(tmr)
            sock.destroy()
            rej(err)
          })
        })
        const latencyMs = Date.now() - t0
        winners.push({ ip, latencyMs })
        this.smartDns.recordProxyVerifiedEndpoint(hostname, ip, latencyMs)
        if (!graceTimer) {
          graceTimer = setTimeout(() => earlyResolve?.(), 150)
        }
      } catch {
        if (tlsSock && !(tlsSock as tls.TLSSocket).destroyed) (tlsSock as tls.TLSSocket).destroy()
        if (rawSock && !rawSock.destroyed) rawSock.destroy()
        // Bench dead candidate IPs (e.g. unreachable malw.link IP) for 20s so we don't re-probe them on every attempt
        this.smartDns.feedback(hostname, ip, false, "transport_error")
      }
    }

    const allTasks = Promise.allSettled(unique.map((ip) => probeOne(ip))).then(() => {
      if (graceTimer) clearTimeout(graceTimer)
      earlyResolve?.()
    })
    await Promise.race([earlyDone, allTasks])
    winners.sort((a, b) => a.latencyMs - b.latencyMs)
    return winners.map((w) => w.ip)
  }

  /**
   * Queries Smart-DNS DoH providers (`dns.geohide.ru`, `dns.dns-ai.ru`) THROUGH the user's active
   * outbound VPN proxy (`route.proxy`) when the host's local ISP/TSPU drops direct DoH queries.
   * Returns verified non-Google substituted IPv4 candidates in ~600-900ms!
   */
  private async querySmartDnsViaProxy(
    route: ResolvedRoute,
    hostname: string,
    timeoutMs = 2_800
  ): Promise<string[]> {
    if (route.mode !== "proxy" || !route.effectiveProxyUrl) return []
    const agent = this.getOrCreateProxyAgent(route.effectiveProxyUrl)
    const wire = buildDnsWireQuery(hostname, Math.floor(Math.random() * 0xfffe) + 1, 1)
    const b64url = wire.toString("base64").replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "")
    const endpoints: Array<{ name: string; url: string }> = [
      { name: "geohide.ru", url: `https://dns.geohide.ru/dns-query?dns=${b64url}` },
      { name: "dns-ai.ru", url: `https://dns.dns-ai.ru/dns-query?dns=${b64url}` },
    ]
    const googleRefStubs = [
      "142.250.0.1", "142.251.0.1", "172.217.0.1", "172.253.0.1", "173.194.0.1",
      "216.58.0.1", "216.239.0.1", "74.125.0.1", "64.233.0.1", "209.85.0.1", "108.177.0.1",
    ]
    const fetchOne = (ep: { name: string; url: string }): Promise<{ name: string; ips: string[] }> =>
      new Promise((resolveOne, rejectOne) => {
        let done = false
        const req = https.get(
          ep.url,
          { agent, headers: { Accept: "application/dns-message", "Accept-Encoding": "identity" } },
          (res) => {
            const chunks: Buffer[] = []
            res.on("data", (c: Buffer) => chunks.push(c))
            res.on("end", () => {
              if (done) return
              done = true
              clearTimeout(tmr)
              if ((res.statusCode || 0) < 200 || (res.statusCode || 0) >= 300) {
                rejectOne(new Error(`DoH HTTP ${res.statusCode}`))
                return
              }
              const parsed = parseDnsWireARecords(Buffer.concat(chunks)).filter(isPublicUnicastIpv4)
              const verdict = classifyDnsAnswer(parsed, googleRefStubs, [])
              if (parsed.length === 0 || (verdict !== "substituted" && verdict !== "sibling")) {
                rejectOne(new Error("No substituted IPs"))
                return
              }
              this.smartDns.registerDiscoveredCandidates(hostname, parsed, ep.name)
              resolveOne({ name: ep.name, ips: parsed })
            })
            res.on("error", (err) => {
              if (done) return
              done = true
              clearTimeout(tmr)
              rejectOne(err)
            })
          }
        )
        const tmr = setTimeout(() => {
          if (done) return
          done = true
          req.destroy()
          rejectOne(new Error("Proxy DoH timeout"))
        }, timeoutMs)
        req.on("error", (err) => {
          if (done) return
          done = true
          clearTimeout(tmr)
          rejectOne(err)
        })
      })

    try {
      const winner = await Promise.any(endpoints.map((ep) => fetchOne(ep)))
      return winner.ips
    } catch {
      return []
    }
  }

  private async resolveSmartDnsIpForProxy(
    route: ResolvedRoute,
    hostname: string,
    isGoogleCloudCodeHost: boolean,
    excludeIps?: Iterable<string>,
    discoveryTimeoutMs = 3_000
  ): Promise<string[]> {
    const excluded = new Set(excludeIps || [])
    const warm = this.getWarmSmartDnsAddresses(hostname, isGoogleCloudCodeHost).filter((ip) => !excluded.has(ip))
    if (warm.length > 0) return warm

    // Fast path: if DoH already discovered >=2 candidate IPs (e.g. geohide.ru's 5-IP pool)
    // even while direct host-ISP probes timed out under RU TSPU, immediately verify them THROUGH `route.proxy`!
    const existingCandidates = this.smartDns.getDiscoveredCandidateAddresses(hostname, excluded)
    if (existingCandidates.length >= 2 && route.mode === "proxy" && route.proxy) {
      const viaProxy = await this.probeSmartDnsCandidatesViaProxy(route, hostname, existingCandidates, 2_500)
      if (viaProxy.length > 0) return viaProxy
    }

    // Race direct Smart-DNS discovery AGAINST proxy-tunneled DoH + proxy TLS probe in parallel!
    // Whichever delivers a verified live Google TLS endpoint first wins (~1.2s even when RU ISP drops
    // 100% of direct DoH AND direct Smart-DNS probes)!
    const directBranch = (async (): Promise<string[]> => {
      const resolved = (
        await Promise.race([
          this.smartDns.resolveSubstitutedAddresses(hostname, excluded).catch(() => [] as string[]),
          new Promise<string[]>((resolve) => setTimeout(() => resolve([]), Math.min(discoveryTimeoutMs, 2_200))),
        ])
      ).filter((ip) => !excluded.has(ip))
      if (resolved.length > 0) return resolved
      throw new Error("no direct smart-dns")
    })()

    const proxyBranch = (async (): Promise<string[]> => {
      if (route.mode !== "proxy" || !route.proxy || this.env.logLevel === "silent") {
        throw new Error("proxy doh disabled")
      }
      const dohIps = (await this.querySmartDnsViaProxy(route, hostname, 4_500).catch(() => [] as string[])).filter(
        (ip) => !excluded.has(ip)
      )
      const cands = Array.from(
        new Set([...dohIps, ...this.smartDns.getDiscoveredCandidateAddresses(hostname, excluded)])
      ).filter((ip) => !excluded.has(ip))
      if (cands.length === 0) throw new Error("no proxy doh candidates")
      const viaProxy = await this.probeSmartDnsCandidatesViaProxy(route, hostname, cands, 2_500)
      if (viaProxy.length > 0) return viaProxy
      throw new Error("no proxy-verified smart-dns")
    })()

    try {
      return await Promise.any([directBranch, proxyBranch])
    } catch {
      return []
    }
  }

  private async resolvePreAppliedSmartDnsRoute(
    route: ResolvedRoute,
    hostname: string,
    isGoogleCloudCodeHost: boolean
  ): Promise<{
    route: ResolvedRoute
    smartIp: string
    fbKey: string
    mode: "proxy_smart" | "proxy_carrier" | "direct_smart" | "direct_carrier"
    proactive?: boolean
  } | null> {
    if (!route.proxy || this.database.getSettings().smartDnsBypassEnabled === false) return null
    const hostLower = hostname.toLowerCase()
    let learnedMode = this.proxyRequiresSmartDns.get(route.proxy.id)

    // Hydrate persisted Smart-DNS mode from DB across Engine restarts so Attempt #1 skips geo-400!
    if (!learnedMode) {
      const provenEntry = route.proxy.verifiedDomains[GOOGLE_PROVEN_CACHE_KEY]
      const persistedTag = provenEntry?.blockedReason || ""
      if (persistedTag === "smart_dns:auto") learnedMode = "proxy_smart"
      else if (persistedTag === "smart_dns:proxy_carrier") learnedMode = "proxy_carrier"
      else if (persistedTag === "smart_dns:direct") learnedMode = "direct_smart"
      else if (provenEntry && persistedTag === "smart_dns:direct_carrier") learnedMode = "direct_carrier"
      if (learnedMode) this.proxyRequiresSmartDns.set(route.proxy.id, learnedMode)
    }

    // Periodically allow a background 1-hop re-check every 30 min for 2-hop `smart_dns:auto` relays
    // so proxies whose upstream IP becomes direct-clean aren't permanently stuck on 2-hop Smart-DNS.
    if (learnedMode === "proxy_smart" && isGoogleCloudCodeHost) {
      const provenEntry = route.proxy.verifiedDomains[GOOGLE_PROVEN_CACHE_KEY]
      const ageMs = provenEntry?.checkedAt ? Date.now() - Date.parse(provenEntry.checkedAt) : 0
      const lastRecheck = this.smartDnsRecheckAt.get(route.proxy.id) || 0
      if (ageMs > 30 * 60_000 && Date.now() - lastRecheck > 30 * 60_000) {
        this.smartDnsRecheckAt.set(route.proxy.id, Date.now())
        const recheckProxy = route.proxy
        const recheckRoute: ResolvedRoute = { ...route, smartDnsIp: null, carrierSni: null }
        this.executeSingleRoutedFetch(
          `https://${GOOGLE_CLOUDCODE_HOST}/v1internal:loadCodeAssist`,
          recheckRoute,
          {
            method: "POST",
            headers: { "Content-Type": "application/json", Accept: "application/json" },
            body: "{}",
            timeoutMs: 3_500,
            skipRecordOutcome: true,
          }
        )
          .then(async (probeRes) => {
            const st = probeRes.response.status
            const bodyTxt = await probeRes.response.text().catch(() => "")
            const isGeo = st === 451 || ((st === 400 || st === 403) && GEO_BLOCK_SIGNATURES.some((sig) => bodyTxt.toLowerCase().includes(sig)))
            if (st > 0 && st < 500 && !isGeo) {
              this.proxyRequiresSmartDns.delete(recheckProxy.id)
              await this.markProxyProven(recheckProxy.id, GOOGLE_CLOUDCODE_HOST, probeRes.latencyMs)
            }
          })
          .catch(() => {})
      }
    }

    // Never route stale persisted `direct_smart` / `direct_carrier` through a blocked local host ISP!
    if (this.isDirectSmartDnsBlocked()) {
      if (learnedMode === "direct_smart") learnedMode = "proxy_smart"
      else if (learnedMode === "direct_carrier") learnedMode = "proxy_carrier"
    }

    if (!learnedMode) {
      // Proactive Attempt #1 Smart-DNS for Google Cloud Code when warm Smart-DNS route is already in RAM
      // and this proxy has NOT been proven direct-clean on Google Cloud Code.
      if (!isGoogleCloudCodeHost || this.proxyRequiresCarrierSni.has(route.proxy.id)) return null
      const provenEntry = route.proxy.verifiedDomains[GOOGLE_PROVEN_CACHE_KEY]
      const isProvenDirectClean = Boolean(provenEntry?.ok && !provenEntry.blockedReason)
      if (isProvenDirectClean) return null

      const warmSmart = this.getWarmSmartDnsAddresses(hostname, isGoogleCloudCodeHost)[0]
      if (warmSmart) {
        return {
          mode: "proxy_smart",
          smartIp: warmSmart,
          fbKey: hostLower,
          proactive: true,
          route: { ...route, smartDnsIp: warmSmart, carrierSni: null },
        }
      }
      const carrierFbKey = `${hostLower}@carrier:${GOOGLE_CARRIER_SNI_HOST}`
      const warmCarrier = this.getWarmCarrierAddresses(hostname, isGoogleCloudCodeHost)[0]
      if (warmCarrier) {
        return {
          mode: "proxy_carrier",
          smartIp: warmCarrier,
          fbKey: carrierFbKey,
          proactive: true,
          route: { ...route, smartDnsIp: warmCarrier, carrierSni: GOOGLE_CARRIER_SNI_HOST },
        }
      }
      return null
    }

    if ((learnedMode === "proxy_carrier" || learnedMode === "direct_carrier") && isGoogleCloudCodeHost) {
      const fbKey = `${hostLower}@carrier:${GOOGLE_CARRIER_SNI_HOST}`
      const warmCarrier = this.getWarmCarrierAddresses(hostname, isGoogleCloudCodeHost)[0]
      if (warmCarrier) {
        if (learnedMode === "proxy_carrier") {
          return {
            mode: "proxy_carrier",
            smartIp: warmCarrier,
            fbKey,
            route: {
              ...route,
              smartDnsIp: warmCarrier,
              carrierSni: GOOGLE_CARRIER_SNI_HOST,
            },
          }
        }
        return {
          mode: "direct_carrier",
          smartIp: warmCarrier,
          fbKey,
          route: {
            mode: "direct",
            proxy: route.proxy,
            effectiveProxyUrl: null,
            forceIpv4: true,
            dohEnabled: false,
            matchedRule: route.matchedRule,
            smartDnsIp: warmCarrier,
            carrierSni: GOOGLE_CARRIER_SNI_HOST,
          },
        }
      }

      // CRITICAL FALLBACK: If carrier-SNI cache is cold (e.g. right after restart when geohide.ru serves
      // direct SNI on `45.131.64.204` / `37.221.93.128` rather than carrier-SNI), NEVER return null and
      // fire a raw geo-blocked 400 request! Immediately use warm/proxy-verified direct Smart-DNS (`proxy_smart`
      // / `direct_smart`), which also supports native HTTP/2 multiplexing!
      const fallbackSmart = (
        await this.resolveSmartDnsIpForProxy(route, hostname, isGoogleCloudCodeHost, undefined, 2_800)
      )[0]
      if (fallbackSmart) {
        const useDirect = learnedMode === "direct_carrier"
        return {
          mode: useDirect ? "direct_smart" : "proxy_smart",
          smartIp: fallbackSmart,
          fbKey: hostLower,
          route: useDirect
            ? {
                mode: "direct",
                proxy: route.proxy,
                effectiveProxyUrl: null,
                forceIpv4: true,
                dohEnabled: false,
                matchedRule: route.matchedRule,
                smartDnsIp: fallbackSmart,
                carrierSni: null,
              }
            : { ...route, smartDnsIp: fallbackSmart, carrierSni: null },
        }
      }

      const resolvedCarrier = (
        await Promise.race([
          this.smartDns.resolveCarrierSniAddresses(hostname, GOOGLE_CARRIER_SNI_HOST).catch(() => [] as string[]),
          new Promise<string[]>((resolve) => setTimeout(() => resolve([]), 2_500)),
        ])
      )[0]
      if (!resolvedCarrier) return null
      if (learnedMode === "proxy_carrier") {
        return {
          mode: "proxy_carrier",
          smartIp: resolvedCarrier,
          fbKey,
          route: {
            ...route,
            smartDnsIp: resolvedCarrier,
            carrierSni: GOOGLE_CARRIER_SNI_HOST,
          },
        }
      }
      return {
        mode: "direct_carrier",
        smartIp: resolvedCarrier,
        fbKey,
        route: {
          mode: "direct",
          proxy: route.proxy,
          effectiveProxyUrl: null,
          forceIpv4: true,
          dohEnabled: false,
          matchedRule: route.matchedRule,
          smartDnsIp: resolvedCarrier,
          carrierSni: GOOGLE_CARRIER_SNI_HOST,
        },
      }
    }

    const ip = (await this.resolveSmartDnsIpForProxy(route, hostname, isGoogleCloudCodeHost, undefined, 2_800))[0]
    if (!ip) {
      // Fallback to warm carrier-SNI IP if direct Smart-DNS wasn't reachable yet
      if (isGoogleCloudCodeHost) {
        const warmCarrier = this.getWarmCarrierAddresses(hostname, true)[0]
        if (warmCarrier) {
          const fbKey = `${hostLower}@carrier:${GOOGLE_CARRIER_SNI_HOST}`
          return learnedMode === "direct_smart"
            ? {
                mode: "direct_carrier",
                smartIp: warmCarrier,
                fbKey,
                route: {
                  mode: "direct",
                  proxy: route.proxy,
                  effectiveProxyUrl: null,
                  forceIpv4: true,
                  dohEnabled: false,
                  matchedRule: route.matchedRule,
                  smartDnsIp: warmCarrier,
                  carrierSni: GOOGLE_CARRIER_SNI_HOST,
                },
              }
            : {
                mode: "proxy_carrier",
                smartIp: warmCarrier,
                fbKey,
                route: { ...route, smartDnsIp: warmCarrier, carrierSni: GOOGLE_CARRIER_SNI_HOST },
              }
        }
      }
      return null
    }

    if (learnedMode === "direct_smart") {
      return {
        mode: "direct_smart",
        smartIp: ip,
        fbKey: hostLower,
        route: {
          mode: "direct",
          proxy: route.proxy,
          effectiveProxyUrl: null,
          forceIpv4: true,
          dohEnabled: false,
          matchedRule: route.matchedRule,
          smartDnsIp: ip,
          carrierSni: null,
        },
      }
    }

    return {
      mode: "proxy_smart",
      smartIp: ip,
      fbKey: hostLower,
      route: { ...route, smartDnsIp: ip, carrierSni: null },
    }
  }

  /**
   * In-place software geo-unblocking for Google / AI HTTPS endpoints without switching or penalizing
   * the user's selected proxy/VPN:
   *  1. Resolves verified substituted Smart-DNS IPv4s (e.g. dns-ai.ru -> 31.58.x.x / 31.31.x.x).
   *  2. When a proxy is active, tries `CONNECT <smartDnsIp>:443` through the EXACT SAME proxy first
   *     with strict end-to-end Google TLS (`servername = hostname`, `Host = hostname`, zero MITM!).
   *  3. Falls back to direct Smart-DNS (routing via external SNI proxy IP, never raw ISP IP) when
   *     in direct mode or if the proxy cannot reach `<smartDnsIp>:443`.
   *  4. If a Smart-DNS IP (e.g. dns-ai.ru `31.31.207.68`) returns 400 with default SNI on Cloud Code,
   *     IMMEDIATELY retries that SAME Smart-DNS IP with Google ESF carrier-SNI
   *     (`servername = generativelanguage.googleapis.com`, `Host = daily-cloudcode-pa.googleapis.com`) —
   *     zero extra DNS roundtrip, instant HTTP 200 OK!
   *  5. Remembers the winning mode (`proxy_smart` / `direct_smart` / `direct_carrier`) for `route.proxy`
   *     so every subsequent request succeeds on Attempt 1 (~1.5s)!
   */
  private async tryInPlaceGeoBypass(params: {
    url: string
    parsedUrl: URL
    hostname: string
    isGoogleCloudCodeHost: boolean
    isGenerationCall: boolean
    route: ResolvedRoute
    originProxy?: ProxyRecord | null
    failedSmartDnsIp?: string | null
    failedCarrierSni?: string | null
    skipProxyOnFailedIp?: boolean
    options: RoutedFetchOptions
    blockedExitIps?: ReadonlySet<string>
    attemptNumber: number
  }): Promise<RoutedFetchResult | null> {
    const {
      url,
      parsedUrl,
      hostname,
      isGoogleCloudCodeHost,
      isGenerationCall,
      route,
      options,
      blockedExitIps,
      attemptNumber,
    } = params
    if (
      parsedUrl.protocol !== "https:" ||
      options.signal?.aborted ||
      this.database.getSettings().smartDnsBypassEnabled === false
    ) {
      return null
    }

    const originProxy = params.originProxy ?? route.proxy ?? null
    const hostLower = hostname.toLowerCase()
    const carrierFbKey = `${hostLower}@carrier:${GOOGLE_CARRIER_SNI_HOST}`
    // Smart-DNS endpoints are shared public SNI reverse proxies (like confeden/Antigravity),
    // NOT user VPN exit IPs — never exclude them via `blockedExitIps`!
    const triedSmart = new Set<string>()
    const triedCarrier = new Set<string>()
    const prevSmartIp = params.failedSmartDnsIp ?? route.smartDnsIp ?? null
    const prevCarrierSni = params.failedCarrierSni ?? route.carrierSni ?? null
    if (prevSmartIp) {
      const fbKey = prevCarrierSni ? `${hostLower}@carrier:${prevCarrierSni}` : hostLower
      this.smartDns.feedback(fbKey, prevSmartIp, false, "geo_refused")
      if (prevCarrierSni) triedCarrier.add(prevSmartIp)
      else triedSmart.add(prevSmartIp)
    }

    // NEVER clamp response-header timeout down to 10s for real model generation calls!
    // Reasoning models (e.g. `gemini-4-neon-xhigh`) legitimately think for 12-40s before streaming
    // their first HTTP byte; `connectTimeoutMs` (3.5s/4.5s) already detects dead Smart-DNS IPs fast!
    const smartHeadersTimeoutMs = isGenerationCall
      ? options.timeoutMs ?? 120_000
      : Math.min(options.timeoutMs ?? 60_000, 15_000)

    // Keep geo-bypass 100% silent — never emit noisy Smart-DNS/geo-block progress banners into chat UI.
    void attemptNumber
    void blockedExitIps
    const bypassDeadline = Date.now() + 45_000
    const hasBypassBudget = () => Date.now() < bypassDeadline

    const evalSmartResponse = async (
      res: RoutedFetchResult,
      ip: string,
      fbKey: string,
      learnedMode: "proxy_smart" | "proxy_carrier" | "direct_smart" | "direct_carrier"
    ): Promise<{ accepted: true; result: RoutedFetchResult } | { accepted: false; geoRefused: boolean }> => {
      const st = res.response.status
      if (st >= 200 && st < 300) {
        if (isGenerationCall) this.smartDns.feedback(fbKey, ip, true, "geo_refused", res.latencyMs)
        if (originProxy) {
          this.proxyRequiresSmartDns.set(originProxy.id, learnedMode)
          if (isGenerationCall && !options.skipRecordOutcome) {
            this.markProxyProven(originProxy.id, hostname, res.latencyMs, { smartDnsBypass: learnedMode }).catch(() => {})
          }
        }
        return { accepted: true, result: res }
      }
      if (st === 400 || st === 403 || st === 451) {
        const body = await res.response.text()
        const lower = body.toLowerCase()
        const isGeo = st === 451 || GEO_BLOCK_SIGNATURES.some((sig) => lower.includes(sig))
        if (!isGeo) {
          if (originProxy) this.proxyRequiresSmartDns.set(originProxy.id, learnedMode)
          return {
            accepted: true,
            result: {
              ...res,
              response: new Response(body, {
                status: st,
                statusText: res.response.statusText,
                headers: res.response.headers,
              }),
            },
          }
        }
        this.smartDns.feedback(fbKey, ip, false, "geo_refused")
        return { accepted: false, geoRefused: true }
      }
      // Non-geo status (e.g. 429 capacity / 401 auth / 5xx): geo-block IS bypassed!
      if (originProxy) this.proxyRequiresSmartDns.set(originProxy.id, learnedMode)
      return { accepted: true, result: res }
    }

    let didCutProxy = false
    const tryCarrierOnIp = async (ip: string, skipProxyCarrier = false): Promise<RoutedFetchResult | null> => {
      if (!isGoogleCloudCodeHost || triedCarrier.has(ip) || options.signal?.aborted) return null
      triedCarrier.add(ip)

      // 1. Prefer carrier-SNI tunneled through the EXACT SAME user proxy (`CONNECT <smartDnsIp>:443`,
      //    TLS SNI = `generativelanguage.googleapis.com`, HTTP Host = `daily-cloudcode-pa.googleapis.com`)
      //    so per-account proxy separation and sticky routing remain 100% intact!
      if (!skipProxyCarrier && route.mode === "proxy" && route.proxy) {
        try {
          if (!didCutProxy) {
            this.cutProxyTunnels(route.proxy)
            didCutProxy = true
          }
          const proxyCarrierRoute: ResolvedRoute = {
            ...route,
            smartDnsIp: ip,
            carrierSni: GOOGLE_CARRIER_SNI_HOST,
          }
          const res = await this.executeSingleRoutedFetch(url, proxyCarrierRoute, {
            ...options,
            skipRecordOutcome: true,
            connectTimeoutMs: 5_000,
            timeoutMs: smartHeadersTimeoutMs,
          })
          const verdict = await evalSmartResponse(res, ip, carrierFbKey, "proxy_carrier")
          if (verdict.accepted) return verdict.result
        } catch {
          // fall back to direct_carrier on the same Smart-DNS IP
        }
      }

      // 2. Fallback: direct carrier-SNI to Smart-DNS IP (ONLY when direct host-ISP Smart-DNS is not blocked!)
      if (!options.signal?.aborted && !(route.mode === "proxy" && this.isDirectSmartDnsBlocked())) {
        try {
          const cr: ResolvedRoute = {
            mode: "direct",
            proxy: originProxy,
            effectiveProxyUrl: null,
            forceIpv4: true,
            dohEnabled: false,
            matchedRule: route.matchedRule,
            smartDnsIp: ip,
            carrierSni: GOOGLE_CARRIER_SNI_HOST,
          }
          const res = await this.executeSingleRoutedFetch(url, cr, {
            ...options,
            skipRecordOutcome: true,
            connectTimeoutMs: 4_500,
            timeoutMs: smartHeadersTimeoutMs,
          })
          const verdict = await evalSmartResponse(res, ip, carrierFbKey, "direct_carrier")
          if (verdict.accepted) return verdict.result
        } catch {
          if (route.mode === "proxy" && (await this.isMachineExitBlocked().catch(() => false))) {
            this.noteDirectSmartDnsBlocked()
          }
        }
      }
      return null
    }

    // 0. FAST-PATH (0ms DNS wait): If `prevSmartIp` (e.g. dns-ai.ru 31.31.207.68) just returned geo-400 on
    //    default SNI (`daily-cloudcode-pa`), IMMEDIATELY retry that SAME IP with carrier-SNI
    //    (`generativelanguage.googleapis.com`) BEFORE spending seconds on extra DNS discovery!
    if (isGoogleCloudCodeHost && prevSmartIp && !prevCarrierSni && !options.signal?.aborted) {
      const instantCarrierWin = await tryCarrierOnIp(
        prevSmartIp,
        Boolean(params.skipProxyOnFailedIp || route.mode === "direct")
      )
      if (instantCarrierWin) return instantCarrierWin
    }

    // Try up to 2 discovery passes: warm/live first (resolves in 0ms warm or ~0.7s cold via per-IP early
    // resolve!), then one forceRefresh pass ONLY if pass 0 hit geo-refusals on stale cached IPs.
    const hasWarmCarrier = isGoogleCloudCodeHost && this.getWarmCarrierAddresses(hostname, isGoogleCloudCodeHost).length > 0
    for (let pass = 0; pass < 2; pass++) {
      if (options.signal?.aborted || !hasBypassBudget()) return null
      const skipDirectDiscovery = Boolean(route.mode === "proxy" && route.proxy && this.isDirectSmartDnsBlocked())
      let smartIps: string[] = []
      if (!skipDirectDiscovery) {
        smartIps = await Promise.race([
          this.smartDns
            .resolveSubstitutedAddresses(hostname, triedSmart, { forceRefresh: pass === 1 })
            .catch(() => [] as string[]),
          new Promise<string[]>((resolve) => setTimeout(() => resolve([]), 4_000)),
        ])
      }
      if (smartIps.length === 0 && isGoogleCloudCodeHost) {
        smartIps = this.getWarmSmartDnsAddresses(hostname, true).filter((ip) => !triedSmart.has(ip))
      }
      if (smartIps.length === 0 && route.mode === "proxy" && route.proxy) {
        let candidates = this.smartDns.getDiscoveredCandidateAddresses(hostname, triedSmart)
        if (candidates.length < 2 && this.env.logLevel !== "silent") {
          const proxyDoh = await this.querySmartDnsViaProxy(route, hostname, 4_500).catch(() => [] as string[])
          candidates = Array.from(new Set([...proxyDoh, ...candidates])).filter((ip) => !triedSmart.has(ip))
        }
        if (candidates.length > 0) {
          smartIps = await this.probeSmartDnsCandidatesViaProxy(route, hostname, candidates, 2_800)
        }
      }
      if (smartIps.length === 0) {
        if (pass === 0 && !hasWarmCarrier && !skipDirectDiscovery) continue
        break
      }

      let sawGeoRefusal = false
      for (const ip of smartIps.slice(0, 2)) {
        if (options.signal?.aborted || !hasBypassBudget()) return null
        triedSmart.add(ip)

        // 1. When a proxy is active, tunnel CONNECT <smartDnsIp>:443 through the EXACT SAME proxy first!
        let proxyTransportFailed = false
        let refusedOnDefaultSni = false
        if (route.mode === "proxy" && route.proxy) {
          try {
            if (!didCutProxy) {
              this.cutProxyTunnels(route.proxy)
              didCutProxy = true
            }
            const proxySmartRoute: ResolvedRoute = {
              ...route,
              smartDnsIp: ip,
              carrierSni: null,
            }
            const res = await this.executeSingleRoutedFetch(url, proxySmartRoute, {
              ...options,
              skipRecordOutcome: true,
              connectTimeoutMs: 5_000,
              timeoutMs: smartHeadersTimeoutMs,
            })
            const verdict = await evalSmartResponse(res, ip, hostLower, "proxy_smart")
            if (verdict.accepted) return verdict.result
            if (verdict.geoRefused) {
              sawGeoRefusal = true
              refusedOnDefaultSni = true
            }
          } catch {
            proxyTransportFailed = true
            this.smartDns.feedback(hostLower, ip, false, "transport_error")
          }
        }

        // 2. Direct Smart-DNS (skip when host ISP is known to block direct Smart-DNS while a proxy is active!)
        if (
          (route.mode === "direct" || proxyTransportFailed || refusedOnDefaultSni) &&
          !(route.mode === "proxy" && this.isDirectSmartDnsBlocked())
        ) {
          try {
            const directSmartRoute: ResolvedRoute = {
              mode: "direct",
              proxy: originProxy,
              effectiveProxyUrl: null,
              forceIpv4: true,
              dohEnabled: false,
              matchedRule: route.matchedRule,
              smartDnsIp: ip,
              carrierSni: null,
            }
            const res = await this.executeSingleRoutedFetch(url, directSmartRoute, {
              ...options,
              skipRecordOutcome: true,
              connectTimeoutMs: 4_500,
              timeoutMs: smartHeadersTimeoutMs,
            })
            const verdict = await evalSmartResponse(res, ip, hostLower, "direct_smart")
            if (verdict.accepted) return verdict.result
            if (verdict.geoRefused) {
              sawGeoRefusal = true
              refusedOnDefaultSni = true
            }
          } catch {
            if (route.mode === "proxy" && (await this.isMachineExitBlocked().catch(() => false))) {
              this.noteDirectSmartDnsBlocked()
            }
          }
        }

        // 3. CRITICAL: If this Smart-DNS IP returned geo-400 on default SNI (`daily-cloudcode-pa`),
        //    IMMEDIATELY retry that SAME IP with Google ESF carrier-SNI (`generativelanguage.googleapis.com`)!
        if (refusedOnDefaultSni && isGoogleCloudCodeHost) {
          const carrierWin = await tryCarrierOnIp(ip, proxyTransportFailed)
          if (carrierWin) return carrierWin
        }
      }

      // Only run a second forceRefresh pass if pass 0 hit geo-refusals on stale cached IPs
      if (!sawGeoRefusal) break
    }

    // 4. Fallback: carrier-SNI (`generativelanguage.googleapis.com`) via Smart-DNS carrier discovery, then over the EXACT SAME proxy
    if (isGoogleCloudCodeHost && !options.signal?.aborted && hasBypassBudget()) {
      let carrierIps = await Promise.race([
        this.smartDns
          .resolveCarrierSniAddresses(hostname, GOOGLE_CARRIER_SNI_HOST, triedCarrier)
          .catch(() => [] as string[]),
        new Promise<string[]>((resolve) => setTimeout(() => resolve([]), 5_000)),
      ])
      if (carrierIps.length === 0) {
        carrierIps = this.getWarmCarrierAddresses(hostname, true).filter((ip) => !triedCarrier.has(ip))
      }
      for (const ip of carrierIps.slice(0, 2)) {
        const carrierWin = await tryCarrierOnIp(ip)
        if (carrierWin) return carrierWin
      }

      if (route.mode === "proxy" && route.proxy && !route.carrierSni) {
        try {
          if (!didCutProxy) {
            this.cutProxyTunnels(route.proxy)
            didCutProxy = true
          }
          const carrierRes = await this.executeSingleRoutedFetch(
            url,
            { ...route, smartDnsIp: null, carrierSni: GOOGLE_CARRIER_SNI_HOST },
            { ...options, skipRecordOutcome: true }
          )
          const cSt = carrierRes.response.status
          if (cSt >= 200 && cSt < 300) {
            this.proxyRequiresCarrierSni.add(route.proxy.id)
            if (isGenerationCall && !options.skipRecordOutcome) {
              this.markProxyProven(route.proxy.id, hostname, carrierRes.latencyMs, {
                carrierSni: GOOGLE_CARRIER_SNI_HOST,
              }).catch(() => {})
            }
            return carrierRes
          }
          if (cSt !== 400 && cSt !== 403 && cSt !== 451) {
            return carrierRes
          }
          const cText = await carrierRes.response.text()
          const cLower = cText.toLowerCase()
          const cIsGeo = cSt === 451 || GEO_BLOCK_SIGNATURES.some((sig) => cLower.includes(sig))
          if (!cIsGeo) {
            this.proxyRequiresCarrierSni.add(route.proxy.id)
            return {
              ...carrierRes,
              response: new Response(cText, {
                status: cSt,
                statusText: carrierRes.response.statusText,
                headers: carrierRes.response.headers,
              }),
            }
          }
        } catch {
          // non-fatal
        }
      }
    }

    return null
  }

  async routedFetch(url: string, options: RoutedFetchOptions = {}): Promise<RoutedFetchResult> {
    const isGen = isModelGenerationUrl(url)
    if (isGen) this.beginGenerationTraffic()
    try {
      return await this.routedFetchInternal(url, options)
    } finally {
      if (isGen) this.endGenerationTraffic()
    }
  }

  private async routedFetchInternal(url: string, options: RoutedFetchOptions = {}): Promise<RoutedFetchResult> {
    const mode = options.preferredProxyMode || "auto"
    const parsedUrl = new URL(url)
    const hostname = parsedUrl.hostname
    const hostLower = hostname.toLowerCase()
    const isGoogleCloudCodeHost = hostLower === GOOGLE_CLOUDCODE_HOST || hostLower === GOOGLE_CLOUDCODE_ALT_HOST
    const geoRestrictedTarget = isGeoRestrictedAiHost(hostname)
    const isGenerationCall = isModelGenerationUrl(url)

    if (mode === "specific") {
      const preRoute =
        options.preResolvedRoute?.mode === "proxy" &&
        options.preResolvedRoute.proxy?.id &&
        options.preResolvedRoute.proxy.id === options.preferredProxyId
          ? options.preResolvedRoute
          : null
      const route =
        preRoute ||
        (await this.resolveRoute(url, {
          preferredProxyMode: mode,
          preferredProxyId: options.preferredProxyId,
          stickyProxyId: options.stickyProxyId,
          stickyCountry: options.stickyCountry,
          strictCountry: options.strictCountry,
          avoidProxyIds: options.avoidProxyIds,
          blockedExitIps: options.blockedExitIps,
          blockDirectForSameService: options.blockDirectForSameService,
          ownerUserId: options.ownerUserId,
          excludeProxyIds: options.excludeProxyIds,
        }))
      const specGuard = await this.buildSameServiceIpGuard(options)
      if (
        route.proxy &&
        (specGuard.blockedIps.size > 0 || (options.avoidProxyIds && options.avoidProxyIds.length > 0)) &&
        !this.getKnownExitIp(route.proxy)
      ) {
        const tr = await this.probeExitTrace(route, 2600).catch(() => null)
        if (tr?.ok && tr.ip) {
          this.noteProxyExitIp(route.proxy.id, tr.ip)
          if (specGuard.blockedIps.has(tr.ip)) {
            throw new Error(
              `Прокси «${route.proxy.name}» (IP ${tr.ip}) имеет тот же выходной IP, что и другой активный аккаунт этого же провайдера. 1 IP может обслуживать только 1 аккаунт одного сервиса.`
            )
          }
        }
      }
      const preAppliedSmart =
        route.proxy && geoRestrictedTarget && parsedUrl.protocol === "https:"
          ? await this.resolvePreAppliedSmartDnsRoute(route, hostname, isGoogleCloudCodeHost)
          : null
      const useStoredCarrier = Boolean(
        !preAppliedSmart && route.proxy && isGoogleCloudCodeHost && this.proxyRequiresCarrierSni.has(route.proxy.id)
      )
      const firstRoute: ResolvedRoute = preAppliedSmart
        ? preAppliedSmart.route
        : useStoredCarrier
          ? { ...route, carrierSni: GOOGLE_CARRIER_SNI_HOST }
          : route
      let firstRes: RoutedFetchResult
      try {
        firstRes = await this.executeSingleRoutedFetch(
          url,
          firstRoute,
          preAppliedSmart?.mode === "proxy_smart" || preAppliedSmart?.mode === "proxy_carrier"
            ? { ...options, connectTimeoutMs: 5_000, skipRecordOutcome: true }
            : options
        )
      } catch (err) {
        if (!preAppliedSmart || options.signal?.aborted) throw err
        // Immediately bench the stalled/failed Smart-DNS IP for 45s so we rotate to a fast sibling IP!
        this.smartDns.feedback(preAppliedSmart.fbKey, preAppliedSmart.smartIp, false, "transport_error")
        const isProxyTunnelSmart = preAppliedSmart.mode === "proxy_smart" || preAppliedSmart.mode === "proxy_carrier"
        let recoveredRes: RoutedFetchResult | null = null

        // 1. Fast sibling Smart-DNS IP failover through the EXACT SAME user proxy (0ms DNS wait!)
        if (isProxyTunnelSmart && !this.isLocalProxyRefusedError(err)) {
          const altIp =
            this.getWarmSmartDnsAddresses(hostname, isGoogleCloudCodeHost).find((ip) => ip !== preAppliedSmart.smartIp) ||
            this.smartDns.getDiscoveredCandidateAddresses(hostname, [preAppliedSmart.smartIp])[0]
          if (altIp) {
            try {
              const altRoute: ResolvedRoute = {
                ...route,
                smartDnsIp: altIp,
                carrierSni: preAppliedSmart.mode === "proxy_carrier" ? GOOGLE_CARRIER_SNI_HOST : null,
              }
              recoveredRes = await this.executeSingleRoutedFetch(url, altRoute, {
                ...options,
                connectTimeoutMs: 5_000,
                skipRecordOutcome: true,
              })
            } catch {
              this.smartDns.feedback(preAppliedSmart.fbKey, altIp, false, "transport_error")
            }
          }
        }

        // 2. Direct Smart-DNS fallback ONLY when host ISP is not blocked (never waste 4.5s on RU TSPU!)
        if (!recoveredRes && isProxyTunnelSmart && !this.isLocalProxyRefusedError(err) && !this.isDirectSmartDnsBlocked()) {
          const directFallbackRoute: ResolvedRoute = {
            mode: "direct",
            proxy: route.proxy,
            effectiveProxyUrl: null,
            forceIpv4: true,
            dohEnabled: false,
            matchedRule: route.matchedRule,
            smartDnsIp: preAppliedSmart.smartIp,
            carrierSni: preAppliedSmart.mode === "proxy_carrier" ? GOOGLE_CARRIER_SNI_HOST : null,
          }
          try {
            recoveredRes = await this.executeSingleRoutedFetch(url, directFallbackRoute, {
              ...options,
              connectTimeoutMs: 4_500,
              skipRecordOutcome: true,
            })
          } catch {
            if (await this.isMachineExitBlocked().catch(() => false)) {
              this.noteDirectSmartDnsBlocked()
            }
          }
        }

        if (recoveredRes) {
          firstRes = recoveredRes
        } else if (preAppliedSmart.proactive) {
          if (route.proxy) this.proxyRequiresSmartDns.delete(route.proxy.id)
          firstRes = await this.executeSingleRoutedFetch(url, route, options)
        } else {
          if (route.proxy && !options.skipRecordOutcome) {
            await this.recordProxyOutcome(route.proxy.id, hostname, {
              ok: false,
              statusCode: 0,
              latencyMs: 0,
              error: err instanceof Error ? err.message : String(err),
            }).catch(() => {})
          }
          throw err instanceof RoutedTransportError ? err : new RoutedTransportError(err instanceof Error ? err.message : String(err), firstRoute, err)
        }
      }
      const st = firstRes.response.status
      if (
        route.proxy &&
        geoRestrictedTarget &&
        parsedUrl.protocol === "https:" &&
        !options.signal?.aborted &&
        (st === 451 || st === 400 || st === 403)
      ) {
        const errText = await firstRes.response.text()
        const lower = errText.toLowerCase()
        const isGeo = st === 451 || GEO_BLOCK_SIGNATURES.some((sig) => lower.includes(sig))
        const rebuilt = new Response(errText, {
          status: st,
          statusText: firstRes.response.statusText,
          headers: firstRes.response.headers,
        })
        if (!isGeo) return { ...firstRes, response: rebuilt }

        if (useStoredCarrier) this.proxyRequiresCarrierSni.delete(route.proxy.id)
        if (firstRes.route.smartDnsIp) this.proxyRequiresSmartDns.delete(route.proxy.id)
        const bypassed = await this.tryInPlaceGeoBypass({
          url,
          parsedUrl,
          hostname,
          isGoogleCloudCodeHost,
          isGenerationCall,
          route,
          originProxy: route.proxy,
          failedSmartDnsIp: firstRes.route.smartDnsIp ?? null,
          failedCarrierSni: firstRes.route.carrierSni ?? null,
          options,
          blockedExitIps: specGuard.blockedIps,
          attemptNumber: 1,
        })
        if (bypassed) return bypassed
        return { ...firstRes, response: rebuilt }
      }
      if (st >= 200 && st < 300) {
        const derivedMode = this.deriveSmartDnsMode(firstRes.route)
        if (derivedMode && route.proxy) {
          this.proxyRequiresSmartDns.set(route.proxy.id, derivedMode)
        }
        if (isGenerationCall && !options.skipRecordOutcome) {
          if (firstRes.route.smartDnsIp) {
            const fbKey = firstRes.route.carrierSni ? `${hostLower}@carrier:${firstRes.route.carrierSni}` : hostLower
            this.smartDns.feedback(fbKey, firstRes.route.smartDnsIp, true, "geo_refused", firstRes.latencyMs)
          }
          if (route.proxy) {
            const learnedMode = derivedMode || this.proxyRequiresSmartDns.get(route.proxy.id)
            this.markProxyProven(route.proxy.id, hostname, firstRes.latencyMs, {
              ...(firstRes.route.carrierSni && !learnedMode ? { carrierSni: firstRes.route.carrierSni } : {}),
              ...(learnedMode ? { smartDnsBypass: learnedMode } : firstRes.route.smartDnsIp ? { smartDnsBypass: true } : {}),
            }).catch(() => {})
          }
        }
      }
      return firstRes
    }

    // Software Smart-DNS regional bypass works PROACTIVELY EVEN IN "direct" (no-VPN) mode!
    if (mode === "direct") {
      let route = await this.resolveRoute(url, {
        preferredProxyMode: "direct",
        blockDirectForSameService: options.blockDirectForSameService,
        ownerUserId: options.ownerUserId,
      })
      // If cache was cold at resolveRoute time, proactively discover a verified Smart-DNS IP BEFORE Attempt #1
      // on Google Cloud Code hosts so zero raw geo-400 roundtrip happens (identical to confeden/Antigravity!).
      if (
        !route.smartDnsIp &&
        isGoogleCloudCodeHost &&
        parsedUrl.protocol === "https:" &&
        this.database.getSettings().smartDnsBypassEnabled !== false &&
        !options.signal?.aborted
      ) {
        const proactiveIps = await Promise.race([
          this.smartDns.resolveSubstitutedAddresses(hostname).catch(() => [] as string[]),
          new Promise<string[]>((resolve) => setTimeout(() => resolve([]), 2_200)),
        ])
        if (proactiveIps.length > 0) {
          route = { ...route, forceIpv4: true, smartDnsIp: proactiveIps[0], carrierSni: null }
        } else {
          const proactiveCarrier = await Promise.race([
            this.smartDns.resolveCarrierSniAddresses(hostname, GOOGLE_CARRIER_SNI_HOST).catch(() => [] as string[]),
            new Promise<string[]>((resolve) => setTimeout(() => resolve([]), 1_800)),
          ])
          if (proactiveCarrier.length > 0) {
            route = {
              ...route,
              forceIpv4: true,
              smartDnsIp: proactiveCarrier[0],
              carrierSni: GOOGLE_CARRIER_SNI_HOST,
            }
          }
        }
      }
      let directRes: RoutedFetchResult
      try {
        directRes = await this.executeSingleRoutedFetch(url, route, options)
      } catch (err) {
        if (!route.smartDnsIp || options.signal?.aborted) throw err
        const fbKey = route.carrierSni ? `${hostLower}@carrier:${route.carrierSni}` : hostLower
        this.smartDns.feedback(fbKey, route.smartDnsIp, false, "transport_error")
        const bypassed = await this.tryInPlaceGeoBypass({
          url,
          parsedUrl,
          hostname,
          isGoogleCloudCodeHost,
          isGenerationCall,
          route: { ...route, smartDnsIp: null, carrierSni: null },
          failedSmartDnsIp: route.smartDnsIp,
          failedCarrierSni: route.carrierSni ?? null,
          options,
          attemptNumber: 1,
        })
        if (bypassed) return bypassed
        directRes = await this.executeSingleRoutedFetch(url, { ...route, smartDnsIp: null, carrierSni: null }, options)
      }
      const st = directRes.response.status
      if (st >= 200 && st < 300 && isGenerationCall && directRes.route.smartDnsIp) {
        const fbKey = directRes.route.carrierSni ? `${hostLower}@carrier:${directRes.route.carrierSni}` : hostLower
        this.smartDns.feedback(fbKey, directRes.route.smartDnsIp, true, "geo_refused", directRes.latencyMs)
      }
      if (
        geoRestrictedTarget &&
        parsedUrl.protocol === "https:" &&
        !options.signal?.aborted &&
        (st === 451 || st === 400 || st === 403)
      ) {
        const errText = await directRes.response.text()
        const lower = errText.toLowerCase()
        const isGeo = st === 451 || GEO_BLOCK_SIGNATURES.some((sig) => lower.includes(sig))
        const rebuilt = new Response(errText, {
          status: st,
          statusText: directRes.response.statusText,
          headers: directRes.response.headers,
        })
        if (!isGeo) return { ...directRes, response: rebuilt }

        const bypassed = await this.tryInPlaceGeoBypass({
          url,
          parsedUrl,
          hostname,
          isGoogleCloudCodeHost,
          isGenerationCall,
          route,
          failedSmartDnsIp: directRes.route.smartDnsIp ?? null,
          failedCarrierSni: directRes.route.carrierSni ?? null,
          options,
          attemptNumber: 1,
        })
        if (bypassed) return bypassed
        return { ...directRes, response: rebuilt, geoBlockExhausted: true }
      }
      return directRes
    }

    // Automatic sticky-aware, country-respecting, exit-IP-deduplicated failover across healthy proxies,
    // fast parallel unchecked discovery, carrier-SNI (for | Gemini nodes), and parallel Smart-DNS bypass!
    const triedProxyIds = new Set<string>(options.excludeProxyIds || [])
    const triedExitIps = new Set<string>()
    const triedSmartDnsIps = new Set<string>()
    const triedCarrierIps = new Set<string>()
    const geoBlockedExitIps = new Set<string>()
    let timeoutFailuresOnSub = 0
    let attemptCounter = 0
    let lastError: unknown = null
    let lastGeoBlockedResult: RoutedFetchResult | null = null

    const failoverStarted = Date.now()
    const failoverBudgetMs = options.failoverBudgetMs ?? 22_000
    const hasBudget = () => Date.now() - failoverStarted < failoverBudgetMs

    const allEnabled = (await this.listProxies(options.ownerUserId, true)).filter((p) => p.enabled)
    const fetchIpGuard = await this.buildSameServiceIpGuard(options, allEnabled)
    for (const ip of fetchIpGuard.blockedIps) {
      triedExitIps.add(ip)
    }
    const markProxyAndSameExitTried = (proxy: ProxyRecord, isGeoBlock: boolean) => {
      triedProxyIds.add(proxy.id)
      const ip = this.getKnownExitIp(proxy)
      if (ip) {
        triedExitIps.add(ip)
        if (isGeoBlock) geoBlockedExitIps.add(ip)
        for (const other of allEnabled) {
          if (other.id !== proxy.id && this.getKnownExitIp(other) === ip) {
            triedProxyIds.add(other.id)
          }
        }
      } else if (isGeoBlock) {
        geoBlockedExitIps.add(proxy.id)
      }
    }

    const runRouteAttempt = async (
      route: ResolvedRoute,
      attemptOpts: RoutedFetchOptions,
      baseProxyRoute?: ResolvedRoute | null
    ): Promise<{ ok: true; result: RoutedFetchResult } | { ok: false; geoBlocked: boolean }> => {
      const res = await this.executeSingleRoutedFetch(url, route, attemptOpts)
      const st = res.response.status
      const originProxy = baseProxyRoute?.proxy ?? route.proxy ?? null
      if (st === 451 || st === 400 || st === 403) {
        const errText = await res.response.text()
        const lower = errText.toLowerCase()
        const isGeo = st === 451 || GEO_BLOCK_SIGNATURES.some((sig) => lower.includes(sig))
        const rebuilt = new Response(errText, {
          status: st,
          statusText: res.response.statusText,
          headers: res.response.headers,
        })
        if (isGeo && originProxy) {
          // Regional/geo refusal on a WORKING proxy: close pooled keep-alive tunnels immediately (D26)
          // and solve in-place via Smart-DNS + carrier-SNI without blaming or hopping user's proxy country.
          this.cutProxyTunnels(originProxy)
          if (route.carrierSni && !route.smartDnsIp) {
            this.proxyRequiresCarrierSni.delete(originProxy.id)
          }
          if (route.smartDnsIp) {
            this.proxyRequiresSmartDns.delete(originProxy.id)
          } else if (
            isGoogleCloudCodeHost &&
            originProxy.verifiedDomains[GOOGLE_PROVEN_CACHE_KEY]?.ok &&
            !originProxy.verifiedDomains[GOOGLE_PROVEN_CACHE_KEY]?.blockedReason
          ) {
            this.clearProxyProvenBoost(originProxy.id).catch(() => {})
          }
          if (geoRestrictedTarget && parsedUrl.protocol === "https:" && !options.signal?.aborted) {
            const bypassed = await this.tryInPlaceGeoBypass({
              url,
              parsedUrl,
              hostname,
              isGoogleCloudCodeHost,
              isGenerationCall,
              route: baseProxyRoute || route,
              originProxy,
              failedSmartDnsIp: route.smartDnsIp ?? null,
              failedCarrierSni: route.carrierSni ?? null,
              skipProxyOnFailedIp: route.mode === "direct" && Boolean(baseProxyRoute?.proxy),
              options: attemptOpts,
              blockedExitIps: fetchIpGuard.blockedIps,
              attemptNumber: attemptCounter,
            })
            if (bypassed) return { ok: true, result: bypassed }
          }
          return { ok: true, result: { ...res, response: rebuilt } }
        }
        if (isGeo && route.smartDnsIp) {
          const fbKey = route.carrierSni ? `${hostLower}@carrier:${route.carrierSni}` : hostLower
          this.smartDns.feedback(fbKey, route.smartDnsIp, false, "geo_refused")
          if (route.carrierSni) triedCarrierIps.add(route.smartDnsIp)
          else triedSmartDnsIps.add(route.smartDnsIp)
          geoBlockedExitIps.add(route.smartDnsIp)
          lastGeoBlockedResult = { ...res, response: rebuilt }
          return { ok: false, geoBlocked: true }
        }
        return { ok: true, result: { ...res, response: rebuilt } }
      }

      if (st >= 200 && st < 300) {
        const derivedMode = this.deriveSmartDnsMode(route)
        if (derivedMode && originProxy) {
          this.proxyRequiresSmartDns.set(originProxy.id, derivedMode)
        }
        if (isGenerationCall && !options.skipRecordOutcome) {
          if (route.smartDnsIp) {
            const fbKey = route.carrierSni ? `${hostLower}@carrier:${route.carrierSni}` : hostLower
            this.smartDns.feedback(fbKey, route.smartDnsIp, true, "geo_refused", res.latencyMs)
          }
          if (originProxy) {
            const learnedMode = derivedMode || this.proxyRequiresSmartDns.get(originProxy.id)
            this.markProxyProven(originProxy.id, hostname, res.latencyMs, {
              ...(route.carrierSni && !learnedMode ? { carrierSni: route.carrierSni } : {}),
              ...(learnedMode ? { smartDnsBypass: learnedMode } : route.smartDnsIp ? { smartDnsBypass: true } : {}),
            }).catch(() => {})
          }
        }
      }
      return { ok: true, result: res }
    }

    // Count unchecked sing-box/xray subscription nodes so we decide when to use fast parallel pre-probing
    const avoidAutoRouters = this.database.getSettings().avoidAutoRouterProxies !== false
    const rawStickyUpper = (options.stickyCountry || "").trim().toUpperCase()
    const stickyCountryUpper =
      rawStickyUpper &&
      !(geoRestrictedTarget && RESTRICTED_ORIGIN_COUNTRIES.has(rawStickyUpper) && !options.strictCountry)
        ? rawStickyUpper
        : ""
    // Determine whether the account's established stickyCountry still has ANY live (non-degraded/non-blocked)
    // enabled unique-IP proxy in DB. In "auto" ("🔒 1 страна · 1 прокси"), NEVER hop to another country
    // (e.g. CH -> EE) while stickyCountry still has working unique-IP proxies!
    const stickyCountryHasAnyLiveUniqueIpProxy = Boolean(
      stickyCountryUpper &&
        allEnabled.some((p) => {
          if (!this.getEffectiveProxyUrl(p)) return false
          if (p.healthStatus === "degraded" || p.healthStatus === "blocked") return false
          if (isSingboxProtocol(p.protocol) && !this.singbox.getStatus().running) return false
          if (fetchIpGuard.isBlocked(p)) return false
          if (avoidAutoRouters && isAutoRouterProxy(p)) return false
          const c = (p.country || detectCountryFromName(p.name)).trim().toUpperCase()
          return c === stickyCountryUpper
        })
    )
    const allUncheckedSingbox = allEnabled.filter(
      (p) =>
        p.healthStatus === "unchecked" &&
        !triedProxyIds.has(p.id) &&
        !fetchIpGuard.isBlocked(p) &&
        isSingboxProtocol(p.protocol) &&
        Boolean(this.getEffectiveProxyUrl(p)) &&
        !(geoRestrictedTarget && p.country && RESTRICTED_ORIGIN_COUNTRIES.has(p.country.toUpperCase()))
    )
    const nonAutoUnchecked = avoidAutoRouters ? allUncheckedSingbox.filter((p) => !isAutoRouterProxy(p)) : []
    const uncheckedSingboxNodes = nonAutoUnchecked.length > 0 ? nonAutoUnchecked : allUncheckedSingbox
    const shouldBatchUnchecked = uncheckedSingboxNodes.length > 3

    // PHASE 1: Sticky / proven / known-healthy proxies (strictly same-country while stickyCountry has
    // any live unique-IP proxy — NEVER hop countries like CH -> EE on transient hiccups or geo-blocks!)
    const maxPhase1Attempts = 10
    let allowCrossCountry = false
    let ipIsolationError: unknown = null
    let phase1ProxyAttempts = 0
    for (let attempt = 0; attempt < maxPhase1Attempts; attempt++) {
      // Always allow at least 3 healthy same-country proxy attempts even if Attempt #0 spent >22s
      // stalling on a bad VPN node — never dump straight to Phase 3 `direct` after 1 proxy timeout!
      if (attempt > 0 && !hasBudget() && phase1ProxyAttempts >= 3) break
      let route: ResolvedRoute
      try {
        const usablePreRoute =
          attempt === 0 &&
          options.preResolvedRoute?.mode === "proxy" &&
          options.preResolvedRoute.proxy &&
          !triedProxyIds.has(options.preResolvedRoute.proxy.id) &&
          !fetchIpGuard.isBlocked(options.preResolvedRoute.proxy) &&
          this.getEffectiveProxyUrl(options.preResolvedRoute.proxy)
            ? options.preResolvedRoute
            : null
        route =
          usablePreRoute ||
          (await this.resolveRoute(url, {
            preferredProxyMode: mode,
            preferredProxyId: options.preferredProxyId,
            stickyProxyId: options.stickyProxyId,
            stickyCountry: options.stickyCountry,
            strictCountry: options.strictCountry,
            avoidProxyIds: options.avoidProxyIds,
            softAvoidProxyId: options.softAvoidProxyId,
            blockedExitIps: Array.from(fetchIpGuard.blockedIps),
            blockDirectForSameService: options.blockDirectForSameService,
            allowCrossCountryFallback: allowCrossCountry,
            ownerUserId: options.ownerUserId,
            excludeProxyIds: Array.from(triedProxyIds),
          }))
      } catch (err) {
        ipIsolationError = err
        // NEVER abort Phase 2 (unchecked proxies) & Phase 3 (Smart-DNS / carrier-SNI) prematurely!
        break
      }

      // Only allow cross-country escape in `auto` mode when `stickyCountry` genuinely has ZERO live
      // unique-IP proxies left in the entire DB (never escape CH -> EE while CH proxies exist!).
      if (
        route.mode === "direct" &&
        !allowCrossCountry &&
        !options.strictCountry &&
        Boolean(stickyCountryUpper) &&
        !stickyCountryHasAnyLiveUniqueIpProxy &&
        mode === "auto"
      ) {
        allowCrossCountry = true
        try {
          const crossRoute = await this.resolveRoute(url, {
            preferredProxyMode: mode,
            preferredProxyId: options.preferredProxyId,
            stickyProxyId: options.stickyProxyId,
            stickyCountry: options.stickyCountry,
            strictCountry: false,
            avoidProxyIds: options.avoidProxyIds,
            blockedExitIps: Array.from(fetchIpGuard.blockedIps),
            blockDirectForSameService: options.blockDirectForSameService,
            allowCrossCountryFallback: true,
            ownerUserId: options.ownerUserId,
            excludeProxyIds: Array.from(triedProxyIds),
          })
          if (crossRoute.mode === "proxy" && crossRoute.proxy) {
            route = crossRoute
          }
        } catch (err) {
          ipIsolationError = err
          break
        }
      }

      // Strict runtime exit-IP verification when another active account of the same provider owns exit IP(s)
      // or avoids specific proxy IDs and this proxy's exit IP hasn't been probed yet: trace BEFORE sending!
      if (
        route.proxy &&
        (fetchIpGuard.blockedIps.size > 0 || (options.avoidProxyIds && options.avoidProxyIds.length > 0)) &&
        !this.getKnownExitIp(route.proxy)
      ) {
        const tr = await this.probeExitTrace(route, 2400).catch(() => null)
        if (tr?.ok && tr.ip) {
          this.noteProxyExitIp(route.proxy.id, tr.ip)
          if (fetchIpGuard.blockedIps.has(tr.ip)) {
            markProxyAndSameExitTried(route.proxy, false)
            continue
          }
        }
      }

      if (route.mode === "direct" && route.smartDnsIp && triedSmartDnsIps.has(route.smartDnsIp)) {
        const nextSmart = await this.smartDns
          .resolveSubstitutedAddresses(hostname, triedSmartDnsIps)
          .catch(() => [] as string[])
        route = { ...route, smartDnsIp: nextSmart[0] || null }
      }

      if (route.mode === "direct" && !route.smartDnsIp) {
        if (attempt > 0 && lastGeoBlockedResult) break
        const autoLockedToCountry = Boolean(mode === "auto" && options.stickyCountry)
        if (
          geoRestrictedTarget &&
          (attempt > 0 || options.strictCountry || autoLockedToCountry) &&
          (await this.isMachineExitBlocked())
        ) {
          break
        }
        return this.executeSingleRoutedFetch(url, route, options)
      }

      // Skip crawling large pools of unchecked VLESS nodes sequentially — Phase 2 races them in parallel in <=3.2s!
      if (
        route.proxy &&
        route.proxy.healthStatus === "unchecked" &&
        shouldBatchUnchecked &&
        isSingboxProtocol(route.proxy.protocol) &&
        route.proxy.id !== options.stickyProxyId
      ) {
        break
      }

      attemptCounter++
      if (route.proxy) phase1ProxyAttempts++

      const attemptOpts: RoutedFetchOptions =
        attempt > 0 && route.proxy && route.proxy.healthStatus !== "healthy"
          ? {
              ...options,
              connectTimeoutMs: Math.min(options.connectTimeoutMs ?? 5_000, 5_000),
              timeoutMs: Math.min(options.timeoutMs ?? 60_000, isGenerationCall ? 35_000 : 8_000),
            }
          : options

      // Fast-path: apply learned OR proactive Attempt #1 Smart-DNS/carrier-SNI route so Google Cloud Code
      // succeeds on Attempt #1 (~1.5-2.5s) with ZERO geo-400 roundtrips!
      const preAppliedSmart =
        route.proxy && geoRestrictedTarget && parsedUrl.protocol === "https:"
          ? await this.resolvePreAppliedSmartDnsRoute(route, hostname, isGoogleCloudCodeHost)
          : null
      const preAppliedCarrierSni = Boolean(
        !preAppliedSmart && route.proxy && isGoogleCloudCodeHost && this.proxyRequiresCarrierSni.has(route.proxy.id)
      )
      const activeRoute: ResolvedRoute = preAppliedSmart
        ? preAppliedSmart.route
        : preAppliedCarrierSni
          ? { ...route, carrierSni: GOOGLE_CARRIER_SNI_HOST }
          : route
      const activeAttemptOpts: RoutedFetchOptions =
        preAppliedSmart?.mode === "proxy_smart" || preAppliedSmart?.mode === "proxy_carrier"
          ? { ...attemptOpts, connectTimeoutMs: 5_000, skipRecordOutcome: true }
          : attemptOpts

      try {
        const outcome = await runRouteAttempt(activeRoute, activeAttemptOpts, route.proxy ? route : null)
        if (outcome.ok) return outcome.result
        if (preAppliedCarrierSni && route.proxy) {
          this.proxyRequiresCarrierSni.delete(route.proxy.id)
        }
      } catch (err) {
        lastError = err
        if (options.signal?.aborted) throw err
        // Fast Smart-DNS failover without RU-ISP dead waits or doomed raw geo-400 retries:
        // 1. Bench the stalled Smart-DNS IP (45s) and immediately try a sibling Smart-DNS IP via the SAME proxy.
        // 2. Only try direct Smart-DNS fallback when host ISP is NOT blocked.
        // 3. If the proxy itself fails across 2 Smart-DNS IPs, record the real transient proxy failure,
        //    cut its tunnels, exclude it, and move straight to the next healthy proxy in the SAME country!
        if (preAppliedSmart && route.proxy) {
          this.smartDns.feedback(preAppliedSmart.fbKey, preAppliedSmart.smartIp, false, "transport_error")
          const isProxyTunnelSmart = preAppliedSmart.mode === "proxy_smart" || preAppliedSmart.mode === "proxy_carrier"

          if (isProxyTunnelSmart && !this.isLocalProxyRefusedError(err)) {
            const altIp =
              this.getWarmSmartDnsAddresses(hostname, isGoogleCloudCodeHost).find((ip) => ip !== preAppliedSmart.smartIp) ||
              this.smartDns.getDiscoveredCandidateAddresses(hostname, [preAppliedSmart.smartIp])[0]
            if (altIp) {
              try {
                const altRoute: ResolvedRoute = {
                  ...route,
                  smartDnsIp: altIp,
                  carrierSni: preAppliedSmart.mode === "proxy_carrier" ? GOOGLE_CARRIER_SNI_HOST : null,
                }
                const altOutcome = await runRouteAttempt(
                  altRoute,
                  { ...attemptOpts, connectTimeoutMs: 5_000, skipRecordOutcome: true },
                  route
                )
                if (altOutcome.ok) return altOutcome.result
              } catch (altErr) {
                lastError = altErr
                if (options.signal?.aborted) throw altErr
                this.smartDns.feedback(preAppliedSmart.fbKey, altIp, false, "transport_error")
              }
            }
          }

          if (isProxyTunnelSmart && !this.isLocalProxyRefusedError(err) && !this.isDirectSmartDnsBlocked()) {
            const directFallbackRoute: ResolvedRoute = {
              mode: "direct",
              proxy: route.proxy,
              effectiveProxyUrl: null,
              forceIpv4: true,
              dohEnabled: false,
              matchedRule: route.matchedRule,
              smartDnsIp: preAppliedSmart.smartIp,
              carrierSni: preAppliedSmart.mode === "proxy_carrier" ? GOOGLE_CARRIER_SNI_HOST : null,
            }
            try {
              const directOutcome = await runRouteAttempt(
                directFallbackRoute,
                { ...attemptOpts, connectTimeoutMs: 4_500, skipRecordOutcome: true },
                route
              )
              if (directOutcome.ok) return directOutcome.result
            } catch {
              if (await this.isMachineExitBlocked().catch(() => false)) {
                this.noteDirectSmartDnsBlocked()
              }
            }
          }

          if (preAppliedSmart.proactive) {
            // We hadn't proven this proxy actually needs Smart-DNS yet — try direct through this proxy once.
            this.proxyRequiresSmartDns.delete(route.proxy.id)
            try {
              const retryOutcome = await runRouteAttempt(route, attemptOpts, route)
              if (retryOutcome.ok) return retryOutcome.result
            } catch (retryErr) {
              lastError = retryErr
              if (options.signal?.aborted) throw retryErr
            }
          } else if (!options.skipRecordOutcome) {
            // Proxy already requires Smart-DNS and failed on multiple Smart-DNS IPs -> record real transient blip
            // so Phase 1 immediately rotates to the next healthy proxy in the SAME country instead of raw geo-400!
            await this.recordProxyOutcome(route.proxy.id, hostname, {
              ok: false,
              statusCode: 0,
              latencyMs: 0,
              error: err instanceof Error ? err.message : String(err),
            }).catch(() => {})
          }
        }
        if (route.proxy) {
          this.cutProxyTunnels(route.proxy)
          triedProxyIds.add(route.proxy.id)
          if (route.proxy.subscriptionId) timeoutFailuresOnSub++
          continue
        }
        if (route.smartDnsIp) {
          triedSmartDnsIps.add(route.smartDnsIp)
          continue
        }
        throw err
      }
    }

    // PHASE 2: Fast parallel liveness race for unchecked subscription nodes (<=3.2s instead of 27 × 15s!)
    // Stay strictly inside `stickyCountry` in `auto` mode whenever `stickyCountry` still has live unique-IP
    // proxies in DB (NEVER hop countries like CH -> EE!).
    const preferCountryUpper =
      stickyCountryUpper && (options.strictCountry || mode === "auto") ? stickyCountryUpper : ""
    const sameCountryUnchecked = preferCountryUpper
      ? uncheckedSingboxNodes.filter((p) => {
          if (triedProxyIds.has(p.id)) return false
          const c = (p.country || detectCountryFromName(p.name)).trim().toUpperCase()
          return c === preferCountryUpper
        })
      : []
    const lockedToStickyCountry = Boolean(
      preferCountryUpper && (options.strictCountry || (mode === "auto" && stickyCountryHasAnyLiveUniqueIpProxy))
    )
    const remainingUnchecked =
      sameCountryUnchecked.length > 0
        ? sameCountryUnchecked
        : lockedToStickyCountry
          ? []
          : uncheckedSingboxNodes.filter((p) => !triedProxyIds.has(p.id))
    if (shouldBatchUnchecked && remainingUnchecked.length > 0 && hasBudget() && !options.signal?.aborted) {
      const liveBatch = await this.raceUncheckedProxies(remainingUnchecked, triedExitIps, 10)
      if (liveBatch.length === 0) {
        timeoutFailuresOnSub += Math.min(10, remainingUnchecked.length)
      }
      for (const liveProxy of liveBatch.slice(0, 3)) {
        if (!hasBudget() || options.signal?.aborted) break
        const effectiveProxyUrl = this.getEffectiveProxyUrl(liveProxy)
        if (!effectiveProxyUrl) continue
        attemptCounter++
        const route: ResolvedRoute = {
          mode: "proxy",
          proxy: liveProxy,
          effectiveProxyUrl,
          forceIpv4: false,
          dohEnabled: false,
          matchedRule: null,
        }
        try {
          const outcome = await runRouteAttempt(route, options)
          if (outcome.ok) return outcome.result
        } catch (err) {
          lastError = err
          if (options.signal?.aborted) throw err
          this.cutProxyTunnels(liveProxy)
          triedProxyIds.add(liveProxy.id)
          if (liveProxy.subscriptionId) timeoutFailuresOnSub++
        }
      }
    }

    // Trigger non-blocking automatic VPN subscription refresh if many subscription routers timed out!
    if (timeoutFailuresOnSub >= 3) {
      this.maybeRefreshDegradedSubscriptions()
    }

    // PHASE 3: Parallel bounded software Smart-DNS bypass (direct substituted IPv4 + carrier-SNI in <= 6.5s!)
    // Smart-DNS routes through external shared SNI proxy IPs (never the blocked VPN IP or raw ISP IP).
    // Respect strictCountry and blockDirectForSameService so accounts pinned to a country/proxy never leak direct!
    if (
      this.database.getSettings().smartDnsBypassEnabled !== false &&
      geoRestrictedTarget &&
      parsedUrl.protocol === "https:" &&
      !options.strictCountry &&
      !options.blockDirectForSameService &&
      !options.signal?.aborted
    ) {
      const excludedSmart = new Set<string>(triedSmartDnsIps)
      const excludedCarrier = new Set<string>(triedCarrierIps)
      const [smartIps, carrierIps] = await Promise.race([
        Promise.all([
          this.smartDns.resolveSubstitutedAddresses(hostname, excludedSmart).catch(() => [] as string[]),
          isGoogleCloudCodeHost
            ? this.smartDns
                .resolveCarrierSniAddresses(hostname, GOOGLE_CARRIER_SNI_HOST, excludedCarrier)
                .catch(() => [] as string[])
            : Promise.resolve([] as string[]),
        ]),
        new Promise<[string[], string[]]>((resolve) => setTimeout(() => resolve([[], []]), 6_500)),
      ])
      const phase3HeadersTimeoutMs = isGenerationCall
        ? options.timeoutMs ?? 120_000
        : Math.min(options.timeoutMs ?? 60_000, 15_000)
      for (const ip of smartIps.slice(0, 2)) {
        if (options.signal?.aborted) break
        try {
          const smartRoute: ResolvedRoute = {
            mode: "direct",
            proxy: null,
            effectiveProxyUrl: null,
            forceIpv4: true,
            dohEnabled: false,
            matchedRule: null,
            smartDnsIp: ip,
          }
          const outcome = await runRouteAttempt(smartRoute, {
            ...options,
            connectTimeoutMs: 4_000,
            timeoutMs: phase3HeadersTimeoutMs,
          })
          if (outcome.ok) return outcome.result
        } catch (err) {
          lastError = err
        }
      }

      for (const ip of carrierIps.slice(0, 2)) {
        if (options.signal?.aborted) break
        try {
          const carrierRoute: ResolvedRoute = {
            mode: "direct",
            proxy: null,
            effectiveProxyUrl: null,
            forceIpv4: true,
            dohEnabled: false,
            matchedRule: null,
            smartDnsIp: ip,
            carrierSni: GOOGLE_CARRIER_SNI_HOST,
          }
          const outcome = await runRouteAttempt(carrierRoute, {
            ...options,
            connectTimeoutMs: 4_000,
            timeoutMs: phase3HeadersTimeoutMs,
          })
          if (outcome.ok) return outcome.result
        } catch (err) {
          lastError = err
        }
      }
    }

    const finalGeoBlocked = lastGeoBlockedResult as RoutedFetchResult | null
    if (finalGeoBlocked) {
      return {
        ...finalGeoBlocked,
        geoBlockExhausted: true,
        geoBlockedProxyCount: 0,
        geoBlockedUniqueIps: geoBlockedExitIps.size,
      }
    }

    // Final fallback to direct connection ONLY when NOT locked to a country, local machine exit
    // is NOT blocked, AND direct server IP is not already owned by another account of the same provider!
    if (
      mode === "auto" &&
      !options.strictCountry &&
      !options.blockDirectForSameService &&
      !ipIsolationError &&
      !(geoRestrictedTarget && (await this.isMachineExitBlocked()))
    ) {
      const directRoute = await this.resolveRoute(url, {
        preferredProxyMode: "direct",
        blockDirectForSameService: options.blockDirectForSameService,
        ownerUserId: options.ownerUserId,
      })
      return this.executeSingleRoutedFetch(url, directRoute, options)
    }

    throw ipIsolationError || lastError || new Error("All proxy candidates failed")
  }

  /**
   * Acquires or opens a persistent multiplexed HTTP/2 session (over direct TLS or HTTP/SOCKS5 proxy tunnel)
   * with TCP_NODELAY + 25s HTTP/2 PING keepalive so multi-step agent turns reuse a warm TLS + CWND pipe
   * (0ms handshake, HPACK headers, zero HTTP/1.1 chunk buffering). Returns `null` if ALPN negotiates HTTP/1.1.
   */
  private async getOrCreateH2Session(params: {
    poolKey: string
    origin: string
    connectHost: string
    servername: string
    route: ResolvedRoute
    connectTimeoutMs: number
    customLookup?: (
      host: string,
      lookupOptions: unknown,
      callbackArg?: unknown
    ) => void
  }): Promise<{ session: http2.ClientHttp2Session; reused: boolean; idleMs: number } | null> {
    const existing = this.h2Pool.get(params.poolKey)
    if (existing) {
      const s = existing.session
      const idleMs = Date.now() - existing.lastUsedAt
      if (!s.destroyed && !s.closed && idleMs < H2_POOL_IDLE_TTL_MS) {
        existing.lastUsedAt = Date.now()
        return { session: s, reused: true, idleMs }
      }
      this.evictH2Entry(params.poolKey)
    }

    let inflight = this.h2Inflight.get(params.poolKey)
    if (!inflight) {
      inflight = (async (): Promise<http2.ClientHttp2Session | null> => {
        let tlsSock: tls.TLSSocket | null = null
        try {
          if (params.route.mode === "proxy" && params.route.effectiveProxyUrl) {
            const proxyParsed = new URL(params.route.effectiveProxyUrl)
            const proto = proxyParsed.protocol.toLowerCase()
            const proxyHost = proxyParsed.hostname
            const proxyPort =
              Number(proxyParsed.port) || (proto === "https:" ? 443 : proto.startsWith("socks") ? 1080 : 80)
            const proxyUser = proxyParsed.username ? decodeURIComponent(proxyParsed.username) : ""
            const proxyPass = proxyParsed.password ? decodeURIComponent(proxyParsed.password) : ""

            const tunnel =
              proto === "socks5:" || proto === "socks5h:" || proto === "socks:"
                ? await this.openSocks5Tunnel({
                    proxyHost,
                    proxyPort,
                    proxyUser,
                    proxyPass,
                    targetHost: params.connectHost,
                    targetPort: 443,
                    timeoutMs: params.connectTimeoutMs,
                    route: params.route,
                  })
                : await this.openHttpConnectTunnel({
                    proxyHost,
                    proxyPort,
                    useTls: proto === "https:",
                    proxyUser,
                    proxyPass,
                    targetHost: params.connectHost,
                    targetPort: 443,
                    timeoutMs: params.connectTimeoutMs,
                    route: params.route,
                  })
            tunnel.socket.setNoDelay(true)
            tunnel.socket.setKeepAlive(true, 15_000)

            tlsSock = await new Promise<tls.TLSSocket>((resolveTls, rejectTls) => {
              let done = false
              const sock = tls.connect({
                socket: tunnel.socket,
                servername: params.servername,
                ALPNProtocols: ["h2", "http/1.1"],
              })
              const timer = setTimeout(() => {
                if (done) return
                done = true
                sock.destroy()
                rejectTls(new Error(`Proxy/TLS H2 handshake timeout after ${params.connectTimeoutMs}ms`))
              }, params.connectTimeoutMs)
              sock.once("secureConnect", () => {
                if (done) return
                done = true
                clearTimeout(timer)
                sock.setNoDelay(true)
                resolveTls(sock)
              })
              sock.once("error", (err) => {
                if (done) return
                done = true
                clearTimeout(timer)
                sock.destroy()
                rejectTls(err)
              })
            })
          } else {
            tlsSock = await new Promise<tls.TLSSocket>((resolveTls, rejectTls) => {
              let done = false
              const rawSock = net.connect({
                host: params.connectHost,
                port: 443,
                lookup: params.customLookup as never,
                family: params.route.forceIpv4 ? 4 : undefined,
                noDelay: true,
                keepAlive: true,
                keepAliveInitialDelay: 15_000,
              })
              const sock = tls.connect({
                socket: rawSock,
                servername: params.servername,
                ALPNProtocols: ["h2", "http/1.1"],
              })
              const timer = setTimeout(() => {
                if (done) return
                done = true
                sock.destroy()
                rawSock.destroy()
                rejectTls(new Error(`Direct TLS H2 handshake timeout after ${params.connectTimeoutMs}ms`))
              }, params.connectTimeoutMs)
              sock.once("secureConnect", () => {
                if (done) return
                done = true
                clearTimeout(timer)
                sock.setNoDelay(true)
                resolveTls(sock)
              })
              const fail = (err: Error) => {
                if (done) return
                done = true
                clearTimeout(timer)
                sock.destroy()
                rawSock.destroy()
                rejectTls(err)
              }
              sock.once("error", fail)
              rawSock.once("error", fail)
            })
          }

          if (tlsSock.alpnProtocol !== "h2") {
            tlsSock.destroy()
            return null
          }

          const readyTlsSock = tlsSock
          const h2Session = http2.connect(params.origin, {
            createConnection: () => readyTlsSock,
            settings: {
              enablePush: false,
              initialWindowSize: 1_048_576,
            },
          })
          try {
            h2Session.setLocalWindowSize(2_097_152)
          } catch {
            // ignore if session already closing
          }

          // Bound session pool size (LRU eviction) so memory stays minimal on 4GB RPi4
          if (this.h2Pool.size >= H2_POOL_MAX_SESSIONS) {
            let oldestKey: string | null = null
            let oldestAt = Infinity
            for (const [k, v] of this.h2Pool.entries()) {
              if (v.lastUsedAt < oldestAt) {
                oldestAt = v.lastUsedAt
                oldestKey = k
              }
            }
            if (oldestKey) this.evictH2Entry(oldestKey)
          }

          const pingTimer = setInterval(() => {
            const cur = this.h2Pool.get(params.poolKey)
            if (!cur || cur.session.destroyed || cur.session.closed) {
              this.evictH2Entry(params.poolKey)
              return
            }
            if (Date.now() - cur.lastUsedAt >= H2_POOL_IDLE_TTL_MS) {
              this.evictH2Entry(params.poolKey)
              return
            }
            try {
              cur.session.ping((err) => {
                if (err) this.evictH2Entry(params.poolKey)
              })
            } catch {
              this.evictH2Entry(params.poolKey)
            }
          }, H2_POOL_PING_INTERVAL_MS)
          pingTimer.unref?.()

          const cleanup = () => this.evictH2Entry(params.poolKey)
          h2Session.once("goaway", cleanup)
          h2Session.once("close", cleanup)
          h2Session.once("error", cleanup)

          this.h2Pool.set(params.poolKey, {
            key: params.poolKey,
            session: h2Session,
            proxyId: params.route.proxy?.id || null,
            proxyUrl: params.route.effectiveProxyUrl || null,
            createdAt: Date.now(),
            lastUsedAt: Date.now(),
            pingTimer,
          })
          return h2Session
        } catch (err) {
          if (tlsSock && !tlsSock.destroyed) tlsSock.destroy()
          throw err
        }
      })().finally(() => {
        if (this.h2Inflight.get(params.poolKey) === inflight) {
          this.h2Inflight.delete(params.poolKey)
        }
      })
      this.h2Inflight.set(params.poolKey, inflight)
    }

    const session = await inflight
    if (!session || session.destroyed || session.closed) return null
    return { session, reused: false, idleMs: 0 }
  }

  private async executeH2RoutedFetch(params: {
    parsedUrl: URL
    route: ResolvedRoute
    options: RoutedFetchOptions
    requestHeaders: Record<string, string>
    wireBody: Buffer | undefined
    connectHost: string
    effectiveServername: string
    connectBudgetMs: number
    timeoutMs: number
    customLookup?: (
      host: string,
      lookupOptions: unknown,
      callbackArg?: unknown
    ) => void
    started: number
  }): Promise<RoutedFetchResult | null> {
    const {
      parsedUrl,
      route,
      options,
      requestHeaders,
      wireBody,
      connectHost,
      effectiveServername,
      connectBudgetMs,
      timeoutMs,
      customLookup,
      started,
    } = params
    const poolKey = `${route.mode}|${route.effectiveProxyUrl || "direct"}|${connectHost}|${effectiveServername}`
    const origin = `https://${parsedUrl.host}`

    for (let h2Attempt = 0; h2Attempt < 2; h2Attempt++) {
      const acquired = await this.getOrCreateH2Session({
        poolKey,
        origin,
        connectHost,
        servername: effectiveServername,
        route,
        connectTimeoutMs: connectBudgetMs,
        customLookup,
      })
      if (!acquired) return null

      const { session, reused, idleMs } = acquired
      try {
        return await new Promise<RoutedFetchResult>((resolvePromise, reject) => {
          let settled = false
          const h2Headers: http2.OutgoingHttpHeaders = {
            ":method": options.method || "GET",
            ":path": `${parsedUrl.pathname}${parsedUrl.search}`,
            ":scheme": "https",
            ":authority": parsedUrl.host,
          }
          for (const [k, v] of Object.entries(requestHeaders)) {
            const lower = k.toLowerCase()
            if (H2_FORBIDDEN_REQ_HEADERS.has(lower)) continue
            h2Headers[lower] = v
          }

          const selfPool = this.h2Pool
          const idleBeforeReqMs = reused ? idleMs : 0
          const hostLower = parsedUrl.hostname.toLowerCase()
          const benchSmartDnsOnStall = () => {
            if (!route.smartDnsIp) return
            const fbKey = route.carrierSni ? `${hostLower}@carrier:${route.carrierSni}` : hostLower
            this.smartDns.feedback(fbKey, route.smartDnsIp, false, "transport_error")
          }
          let activeDecomp: (NodeJS.ReadWriteStream & { destroyed?: boolean; destroy?: (err?: Error) => void }) | null = null
          let activeFailStream: ((err: Error) => void) | null = null
          const stream = session.request(h2Headers)
          let watchdogTimer: ReturnType<typeof setTimeout> | null = null
          let pingAckTimer: ReturnType<typeof setTimeout> | null = null
          let uploadFlushTimer: ReturnType<typeof setTimeout> | null = null
          let stopPostHeadersWatchdog: (() => void) | null = null
          const clearUploadFlushTimer = () => {
            if (uploadFlushTimer) {
              clearTimeout(uploadFlushTimer)
              uploadFlushTimer = null
            }
          }
          const clearWatchdogs = () => {
            clearUploadFlushTimer()
            if (watchdogTimer) {
              clearTimeout(watchdogTimer)
              watchdogTimer = null
            }
            if (pingAckTimer) {
              clearTimeout(pingAckTimer)
              pingAckTimer = null
            }
          }

          // Active HTTP/2 transport liveness watchdog while waiting for response headers:
          // - On a healthy tunnel where a reasoning model thinks for 20-50s, Google GFE ACKs H2 PING in ~200ms.
          // - On a silently blackholed/stalled xray/VPN/Smart-DNS tunnel, PING times out in 4s -> fail fast in
          //   ~9-14s instead of hanging silently for 180 seconds!
          const scheduleH2LivenessPing = (delayMs: number) => {
            if (settled) return
            watchdogTimer = setTimeout(() => {
              if (settled || session.destroyed || session.closed) return
              pingAckTimer = setTimeout(() => {
                if (settled) return
                settled = true
                clearTimeout(headersTimer)
                clearWatchdogs()
                cleanupAbort()
                try {
                  stream.close(http2.constants.NGHTTP2_CANCEL)
                } catch {
                  // ignore
                }
                this.evictH2Entry(poolKey)
                if (route.proxy) this.cutProxyTunnels(route.proxy)
                benchSmartDnsOnStall()
                reject(new RoutedTransportError("HTTP/2 tunnel stalled (no PING ACK within 6000ms)", route))
              }, 6_000)
              try {
                session.ping((pingErr) => {
                  if (pingAckTimer) {
                    clearTimeout(pingAckTimer)
                    pingAckTimer = null
                  }
                  if (settled) return
                  if (pingErr) {
                    settled = true
                    clearTimeout(headersTimer)
                    clearWatchdogs()
                    cleanupAbort()
                    try {
                      stream.close(http2.constants.NGHTTP2_CANCEL)
                    } catch {
                      // ignore
                    }
                    this.evictH2Entry(poolKey)
                    if (route.proxy) this.cutProxyTunnels(route.proxy)
                    benchSmartDnsOnStall()
                    reject(new RoutedTransportError(`HTTP/2 tunnel ping failed: ${pingErr.message}`, route, pingErr))
                    return
                  }
                  const cur = selfPool.get(poolKey)
                  if (cur) cur.lastUsedAt = Date.now()
                  scheduleH2LivenessPing(10_000)
                })
              } catch (err) {
                if (pingAckTimer) {
                  clearTimeout(pingAckTimer)
                  pingAckTimer = null
                }
                if (!settled) {
                  settled = true
                  clearTimeout(headersTimer)
                  clearWatchdogs()
                  cleanupAbort()
                  this.evictH2Entry(poolKey)
                  benchSmartDnsOnStall()
                  reject(
                    new RoutedTransportError(
                      err instanceof Error ? err.message : String(err),
                      route,
                      err
                    )
                  )
                }
              }
            }, delayMs)
          }
          if (timeoutMs > 8_000) {
            scheduleH2LivenessPing(reused && idleBeforeReqMs > 10_000 ? 2_500 : 7_000)
          }

          // Upload-flush deadline: on healthy tunnels 1.5MB flushes in 0.5-3s. If a choked proxy or
          // Smart-DNS upload pipe cannot even sustain 40 KB/s (capped at 35s), abort fast and fail over!
          if (wireBody && wireBody.length > 0 && timeoutMs > 12_000) {
            const uploadFlushBudgetMs = Math.min(timeoutMs, Math.min(35_000, Math.max(12_000, Math.ceil(wireBody.length / 40))))
            uploadFlushTimer = setTimeout(() => {
              if (settled) return
              settled = true
              clearTimeout(headersTimer)
              clearWatchdogs()
              cleanupAbort()
              try {
                stream.close(http2.constants.NGHTTP2_CANCEL)
              } catch {
                // ignore
              }
              this.evictH2Entry(poolKey)
              if (route.proxy) this.cutProxyTunnels(route.proxy)
              benchSmartDnsOnStall()
              reject(
                new RoutedTransportError(
                  `HTTP/2 upload stalled after ${uploadFlushBudgetMs}ms (${Math.round(wireBody.length / 1024)}KB)`,
                  route
                )
              )
            }, uploadFlushBudgetMs)
          }

          const headersTimer = setTimeout(() => {
            if (!settled) {
              try {
                stream.close(http2.constants.NGHTTP2_CANCEL)
              } catch {
                // ignore
              }
              settled = true
              clearWatchdogs()
              cleanupAbort()
              this.evictH2Entry(poolKey)
              benchSmartDnsOnStall()
              reject(new RoutedTransportError(`Upstream timeout after ${timeoutMs}ms`, route))
            }
          }, timeoutMs)

          const onAbort = () => {
            clearWatchdogs()
            stopPostHeadersWatchdog?.()
            const abortErr = new Error("Request aborted")
            if (activeFailStream) {
              const fail = activeFailStream
              activeFailStream = null
              try {
                fail(abortErr)
              } catch {
                // ignore
              }
            }
            if (activeDecomp && !activeDecomp.destroyed) {
              try {
                activeDecomp.destroy?.(abortErr)
              } catch {
                // ignore
              }
            }
            try {
              if (!stream.destroyed) stream.close(http2.constants.NGHTTP2_CANCEL)
            } catch {
              // ignore
            }
            if (!settled) {
              settled = true
              clearTimeout(headersTimer)
              reject(abortErr)
            }
          }
          const cleanupAbort = () => {
            clearWatchdogs()
            stopPostHeadersWatchdog?.()
            if (options.signal) options.signal.removeEventListener("abort", onAbort)
          }

          if (options.signal) {
            if (options.signal.aborted) {
              onAbort()
              return
            }
            options.signal.addEventListener("abort", onAbort, { once: true })
          }

          stream.once("response", (resHeaders) => {
            if (settled) return
            settled = true
            clearTimeout(headersTimer)
            clearWatchdogs()
            const entry = selfPool.get(poolKey)
            if (entry) entry.lastUsedAt = Date.now()

            const status = Number(resHeaders[":status"] || 502)
            const headers = new Headers()
            for (const [key, val] of Object.entries(resHeaders)) {
              if (key.startsWith(":") || val === undefined) continue
              if (Array.isArray(val)) for (const v of val) headers.append(key, String(v))
              else headers.set(key, String(val))
            }

            const encoding = String(resHeaders["content-encoding"] || "").toLowerCase().trim()
            const bodyAllowed = status !== 204 && status !== 304
            let webStream: ReadableStream<Uint8Array> | null = null

            // Post-headers stream liveness watchdog: Google Cloud Code often returns `:status: 200`
            // headers immediately before streaming SSE frames. Keep monitoring BOTH connection liveness
            // (H2 PING every 10s with 7s ACK timeout — detects dead proxies in 10-17s!) AND stream-level
            // silence: crisp 60-90s before the first body byte arrives, then up to 240s once data has
            // started flowing so xhigh/max thinking models & large atomic Gemini functionCall payloads
            // are NEVER prematurely killed while the HTTP/2 tunnel is actively answering PINGs!
            const initialSilenceMs =
              timeoutMs >= 150_000 ? timeoutMs : Math.max(45_000, Math.min(timeoutMs, 55_000))
            const activeStreamSilenceMs = Math.max(initialSilenceMs, 240_000)
            const attachPostHeadersWatchdog = (onStall: (err: Error) => void) => {
              let stopped = false
              let receivedAnyData = false
              let silenceTimer: ReturnType<typeof setTimeout> | null = null
              let idlePingTimer: ReturnType<typeof setTimeout> | null = null
              let idlePingAckTimer: ReturnType<typeof setTimeout> | null = null

              const clearAll = () => {
                if (silenceTimer) {
                  clearTimeout(silenceTimer)
                  silenceTimer = null
                }
                if (idlePingTimer) {
                  clearTimeout(idlePingTimer)
                  idlePingTimer = null
                }
                if (idlePingAckTimer) {
                  clearTimeout(idlePingAckTimer)
                  idlePingAckTimer = null
                }
              }

              const triggerStall = (msg: string, cutProxy: boolean) => {
                if (stopped) return
                stopped = true
                clearAll()
                // Notify stream consumer FIRST so failStream() runs BEFORE stream.close() emits "close"!
                onStall(new RoutedTransportError(msg, route))
                try {
                  if (!stream.destroyed) stream.close(http2.constants.NGHTTP2_CANCEL)
                } catch {
                  // ignore
                }
                this.evictH2Entry(poolKey)
                if (cutProxy && route.proxy) this.cutProxyTunnels(route.proxy)
                benchSmartDnsOnStall()
              }

              const scheduleIdlePing = () => {
                if (stopped) return
                if (idlePingTimer) clearTimeout(idlePingTimer)
                idlePingTimer = setTimeout(() => {
                  if (stopped || session.destroyed || session.closed) return
                  idlePingAckTimer = setTimeout(() => {
                    triggerStall("HTTP/2 stream tunnel dead (no PING ACK within 7000ms)", true)
                  }, 7_000)
                  try {
                    session.ping((pingErr) => {
                      if (idlePingAckTimer) {
                        clearTimeout(idlePingAckTimer)
                        idlePingAckTimer = null
                      }
                      if (stopped) return
                      if (pingErr) {
                        triggerStall(`HTTP/2 stream ping failed: ${pingErr.message}`, true)
                        return
                      }
                      const cur = selfPool.get(poolKey)
                      if (cur) cur.lastUsedAt = Date.now()
                      scheduleIdlePing()
                    })
                  } catch (err) {
                    if (idlePingAckTimer) {
                      clearTimeout(idlePingAckTimer)
                      idlePingAckTimer = null
                    }
                    triggerStall(
                      `HTTP/2 stream ping error: ${err instanceof Error ? err.message : String(err)}`,
                      true
                    )
                  }
                }, 10_000)
              }

              const bump = (fromData = false) => {
                if (stopped) return
                if (fromData) receivedAnyData = true
                const silenceBudgetMs = receivedAnyData ? activeStreamSilenceMs : initialSilenceMs
                if (silenceTimer) clearTimeout(silenceTimer)
                silenceTimer = setTimeout(() => {
                  triggerStall(
                    `HTTP/2 stream stalled (${Math.round(silenceBudgetMs / 1000)}s without data)`,
                    false
                  )
                }, silenceBudgetMs)
                if (idlePingAckTimer) {
                  clearTimeout(idlePingAckTimer)
                  idlePingAckTimer = null
                }
                scheduleIdlePing()
              }

              const stop = () => {
                stopped = true
                clearAll()
              }

              stopPostHeadersWatchdog = stop
              bump(false)
              return { bump, stop }
            }

            if (bodyAllowed) {
              if (encoding === "gzip" || encoding === "x-gzip" || encoding === "deflate" || encoding === "br") {
                const decomp =
                  encoding === "br"
                    ? createBrotliDecompress({ flush: zlibConstants.BROTLI_OPERATION_FLUSH })
                    : encoding === "deflate"
                      ? createInflate({ flush: zlibConstants.Z_SYNC_FLUSH })
                      : createGunzip({ flush: zlibConstants.Z_SYNC_FLUSH })
                activeDecomp = decomp
                const monitor =
                  status >= 200 && status < 300
                    ? attachPostHeadersWatchdog((stallErr) => {
                        cleanupAbort()
                        if (!decomp.destroyed) decomp.destroy(stallErr)
                      })
                    : null
                if (monitor) {
                  stream.on("data", () => monitor.bump(true))
                }
                stream.pipe(decomp)
                headers.delete("content-encoding")
                headers.delete("content-length")
                stream.once("close", cleanupAbort)
                decomp.once("close", () => {
                  cleanupAbort()
                  const cur = selfPool.get(poolKey)
                  if (cur) cur.lastUsedAt = Date.now()
                })
                webStream = Readable.toWeb(decomp) as ReadableStream<Uint8Array>
              } else {
                // Direct zero-buffer push stream: enqueues each HTTP/2 DATA frame into the SSE reader immediately!
                webStream = new ReadableStream<Uint8Array>({
                  start(controller) {
                    let closed = false
                    let endedCleanly = false
                    const finish = () => {
                      if (closed) return
                      closed = true
                      activeFailStream = null
                      cleanupAbort()
                      const cur = selfPool.get(poolKey)
                      if (cur) cur.lastUsedAt = Date.now()
                      try {
                        controller.close()
                      } catch {
                        // ignore
                      }
                    }
                    const failStream = (err: Error) => {
                      if (closed) return
                      closed = true
                      activeFailStream = null
                      cleanupAbort()
                      try {
                        controller.error(err)
                      } catch {
                        // ignore
                      }
                    }
                    activeFailStream = failStream
                    if (options.signal?.aborted) {
                      failStream(new Error("Request aborted"))
                      return
                    }
                    const monitor =
                      status >= 200 && status < 300 ? attachPostHeadersWatchdog(failStream) : null
                    stream.on("data", (chunk: Buffer) => {
                      if (closed) return
                      monitor?.bump(true)
                      const cur = selfPool.get(poolKey)
                      if (cur) cur.lastUsedAt = Date.now()
                      controller.enqueue(new Uint8Array(chunk.buffer, chunk.byteOffset, chunk.byteLength))
                      if (controller.desiredSize !== null && controller.desiredSize <= 0) {
                        stream.pause()
                      }
                    })
                    stream.once("end", () => {
                      endedCleanly = true
                      finish()
                    })
                    stream.once("close", () => {
                      if (closed) return
                      if (endedCleanly) {
                        finish()
                      } else if (options.signal?.aborted) {
                        failStream(new Error("Request aborted"))
                      } else if (stream.rstCode && stream.rstCode !== http2.constants.NGHTTP2_NO_ERROR) {
                        failStream(
                          new RoutedTransportError(`HTTP/2 stream reset (rstCode=${stream.rstCode})`, route)
                        )
                      } else {
                        failStream(
                          new RoutedTransportError("HTTP/2 stream closed prematurely before end-of-stream", route)
                        )
                      }
                    })
                    stream.once("error", failStream)
                  },
                  pull() {
                    if (!stream.destroyed) stream.resume()
                  },
                  cancel() {
                    activeFailStream = null
                    cleanupAbort()
                    try {
                      if (!stream.destroyed) stream.close(http2.constants.NGHTTP2_CANCEL)
                    } catch {
                      // ignore
                    }
                  },
                })
              }
            } else {
              cleanupAbort()
            }

            const response = new Response(webStream, {
              status,
              statusText: "",
              headers,
            })
            const latencyMs = Date.now() - started
            if (
              !options.skipRecordOutcome &&
              route.mode === "proxy" &&
              route.proxy &&
              status < 500 &&
              status !== 400 &&
              status !== 403 &&
              status !== 451
            ) {
              this.recordProxyOutcome(route.proxy.id, parsedUrl.hostname, {
                ok: true,
                statusCode: status,
                latencyMs,
                preserveNetworkPing: isModelGenerationUrl(parsedUrl.href),
              }).catch(() => {})
            }
            resolvePromise({ response, route, latencyMs })
          })

          stream.on("error", (err) => {
            if (!settled) {
              settled = true
              clearTimeout(headersTimer)
              cleanupAbort()
              reject(new RoutedTransportError(err.message, route, err))
              return
            }
            cleanupAbort()
            if (activeDecomp && !activeDecomp.destroyed) {
              activeDecomp.destroy?.(err)
            }
          })

          if (wireBody && wireBody.length > 0) {
            stream.end(wireBody, () => clearUploadFlushTimer())
          } else {
            stream.end()
          }
        })
      } catch (err) {
        if (options.signal?.aborted) throw err
        // If a warm reused H2 session went stale mid-idle (GOAWAY / reset), evict and reopen once cleanly!
        if (reused && h2Attempt === 0) {
          this.evictH2Entry(poolKey)
          continue
        }
        this.evictH2Entry(poolKey)
        throw err
      }
    }
    return null
  }

  private async maybeRetryWithoutGzip(
    result: RoutedFetchResult,
    url: string,
    route: ResolvedRoute,
    options: RoutedFetchOptions,
    hostLower: string,
    usedAutoGzip: boolean,
    uncompressedBody?: Buffer
  ): Promise<RoutedFetchResult> {
    if (!usedAutoGzip || !uncompressedBody || options.signal?.aborted) return result
    const st = result.response.status
    if (st !== 415 && st !== 400 && st !== 501) return result
    const errText = await result.response.text().catch(() => "")
    if (st === 415 || /gzip|content-encoding|decompress|unsupported media|invalid json|parse/i.test(errText)) {
      this.gzipRejectedHosts.add(hostLower)
      return await this.executeSingleRoutedFetch(url, route, {
        ...options,
        body: uncompressedBody,
        skipAutoGzip: true,
      })
    }
    return {
      ...result,
      response: new Response(errText, {
        status: st,
        statusText: result.response.statusText,
        headers: result.response.headers,
      }),
    }
  }

  private async executeSingleRoutedFetch(
    url: string,
    route: ResolvedRoute,
    options: RoutedFetchOptions
  ): Promise<RoutedFetchResult> {
    const settings = this.database.getSettings()
    const parsedUrl = new URL(url)
    const isHttps = parsedUrl.protocol === "https:"
    const hostLower = parsedUrl.hostname.toLowerCase()
    const started = Date.now()

    let agent: http.Agent | undefined
    if (route.mode === "proxy" && route.effectiveProxyUrl) {
      agent = this.getOrCreateProxyAgent(route.effectiveProxyUrl)
    } else if (route.mode === "direct" && isHttps) {
      agent = this.getOrCreateDirectHttpsAgent()
    }

    const customLookup =
      route.mode === "direct" && route.smartDnsIp
        ? (
            _host: string,
            lookupOptions: unknown,
            callbackArg?: unknown
          ) => {
            const cb = (typeof lookupOptions === "function" ? lookupOptions : callbackArg) as (
              err: NodeJS.ErrnoException | null,
              address: string | Array<{ address: string; family: number }>,
              family?: number
            ) => void
            const opts = (typeof lookupOptions === "function" ? {} : (lookupOptions as { all?: boolean })) || {}
            if (opts.all) {
              cb(null, [{ address: route.smartDnsIp!, family: 4 }])
            } else {
              cb(null, route.smartDnsIp!, 4)
            }
          }
        : route.mode === "direct"
          ? this.doh.createLookupFn({
              dohServers: settings.dohServers,
              forceIpv4: route.forceIpv4,
              dohEnabled: route.dohEnabled,
            })
          : undefined

    // Support both Smart-DNS-over-proxy (`CONNECT <smartDnsIp>:443` with authentic target TLS SNI + Host)
    // and Google ESF carrier-SNI routing (`servername = generativelanguage.googleapis.com` while keeping
    // `Host: daily-cloudcode-pa.googleapis.com` over verified Google `*.googleapis.com` TLS, zero MITM).
    const useSmartDnsOverProxy = Boolean(isHttps && route.mode === "proxy" && route.smartDnsIp)
    const useCarrierSni = Boolean(isHttps && route.carrierSni)
    const requestTargetUrl = useSmartDnsOverProxy
      ? new URL(`${parsedUrl.protocol}//${route.smartDnsIp}${parsedUrl.pathname}${parsedUrl.search}`)
      : useCarrierSni && route.mode === "proxy"
        ? new URL(`${parsedUrl.protocol}//${route.carrierSni}${parsedUrl.pathname}${parsedUrl.search}`)
        : parsedUrl
    const requestHeaders: Record<string, string> = { ...(options.headers || {}) }
    if (useSmartDnsOverProxy || useCarrierSni) {
      requestHeaders.Host = parsedUrl.host
    }

    // Optimize large upstream POST payloads (e.g. 400K-token chats):
    // 1. Compress >=8KB request bodies with gzip (level 3) on verified AI hosts
    //    (auto-learning `gzipRejectedHosts` + retrying uncompressed if an endpoint rejects gzip).
    // 2. Always send explicit `Content-Length` instead of HTTP/1.1 `Transfer-Encoding: chunked`.
    let wireBody: Buffer | undefined
    let uncompressedBody: Buffer | undefined
    let usedAutoGzip = false
    if (options.body !== undefined && options.body !== "") {
      wireBody = Buffer.isBuffer(options.body) ? options.body : Buffer.from(options.body, "utf8")
      const hasContentEncoding = Object.keys(requestHeaders).some((k) => k.toLowerCase() === "content-encoding")
      if (
        !options.skipAutoGzip &&
        !hasContentEncoding &&
        wireBody.length >= 8_192 &&
        GZIP_REQUEST_HOSTS.has(hostLower) &&
        !this.gzipRejectedHosts.has(hostLower)
      ) {
        uncompressedBody = wireBody
        const compressed = gzipSync(wireBody, { level: 3 })
        if (compressed.length < wireBody.length * 0.9) {
          wireBody = compressed
          requestHeaders["Content-Encoding"] = "gzip"
          usedAutoGzip = true
        }
      }
      const existingClKey = Object.keys(requestHeaders).find((k) => k.toLowerCase() === "content-length")
      if (existingClKey) {
        requestHeaders[existingClKey] = String(wireBody.length)
      } else {
        requestHeaders["Content-Length"] = String(wireBody.length)
      }
    }

    const timeoutMs = options.timeoutMs ?? 60_000
    // Exact single-stage wall-clock timers (NO `timeout` passed into HttpsProxyAgent, which doubled every timeout 2x!):
    // - `connectTimer` bounds TCP + Proxy CONNECT + real TLS handshake (4.5s proxy / 7s direct, or explicit override).
    // - `headersTimer` bounds waiting for HTTP response headers to exact `timeoutMs`.
    const connectBudgetMs = Math.min(timeoutMs, options.connectTimeoutMs ?? (route.mode === "proxy" ? 4_500 : 7_000))

    // Persistent multiplexed HTTP/2 fast-path for official HTTPS AI upstreams (0ms reused TLS handshake,
    // warm TCP CWND for large uploads, HPACK headers, instant unbuffered SSE frame delivery!).
    // Skip H2 when cross-SNI `carrierSni` is active so HTTP/1.1 `Host:` routing avoids H2 421 Misdirected Request.
    if (!useCarrierSni && isHttps && (!parsedUrl.port || parsedUrl.port === "443") && HTTP2_UPSTREAM_HOSTS.has(hostLower)) {
      const connectHost = route.smartDnsIp
        ? route.smartDnsIp
        : useCarrierSni && route.mode === "proxy"
          ? route.carrierSni!
          : parsedUrl.hostname
      const h2Servername = useCarrierSni ? route.carrierSni! : parsedUrl.hostname
      try {
        const h2Res = await this.executeH2RoutedFetch({
          parsedUrl,
          route,
          options,
          requestHeaders,
          wireBody,
          connectHost,
          effectiveServername: h2Servername,
          connectBudgetMs,
          timeoutMs,
          customLookup,
          started,
        })
        if (h2Res) {
          return await this.maybeRetryWithoutGzip(
            h2Res,
            url,
            route,
            options,
            hostLower,
            usedAutoGzip,
            uncompressedBody
          )
        }
      } catch (h2Err) {
        const msg = h2Err instanceof Error ? h2Err.message : String(h2Err)
        const isAborted = Boolean(options.signal?.aborted) || msg === "Request aborted"
        if (isAborted) throw h2Err
        // If HTTP/2 failed strictly due to H2 protocol/ALPN incompatibility, fall through to HTTP/1.1;
        // if it was an upstream/proxy transport timeout or connect error, propagate directly without doubling wait!
        const isH2ProtocolFallback =
          /ERR_HTTP2|PROTOCOL_ERROR|REFUSED_STREAM|ALPN|ENHANCE_YOUR_CALM/i.test(msg)
        if (!isH2ProtocolFallback) {
          if (!options.skipRecordOutcome && route.mode === "proxy" && route.proxy) {
            await this.recordProxyOutcome(route.proxy.id, parsedUrl.hostname, {
              ok: false,
              statusCode: 0,
              latencyMs: Date.now() - started,
              error: msg,
            }).catch(() => {})
          }
          throw h2Err
        }
      }
    }

    const http1Res = await new Promise<RoutedFetchResult>((resolvePromise, reject) => {
      let settled = false
      let handshakeCompleted = false
      let attachedSocket: net.Socket | null = null

      const destroyReqAndSocket = (err: Error) => {
        try {
          req.destroy(err)
        } catch {
          // ignore
        }
        if (attachedSocket && !attachedSocket.destroyed) {
          try {
            attachedSocket.destroy(err)
          } catch {
            // ignore
          }
        }
      }

      let connectTimer: ReturnType<typeof setTimeout> | null = setTimeout(() => {
        if (!handshakeCompleted && !settled) {
          destroyReqAndSocket(new Error(`Proxy/TLS handshake timeout after ${connectBudgetMs}ms`))
        }
      }, connectBudgetMs)

      let headersTimer: ReturnType<typeof setTimeout> | null = setTimeout(() => {
        if (!settled) {
          destroyReqAndSocket(new Error(`Upstream timeout after ${timeoutMs}ms`))
        }
      }, timeoutMs)

      const clearConnectTimer = () => {
        handshakeCompleted = true
        if (connectTimer) {
          clearTimeout(connectTimer)
          connectTimer = null
        }
      }
      const clearHeadersTimer = () => {
        if (headersTimer) {
          clearTimeout(headersTimer)
          headersTimer = null
        }
      }
      const onAbort = () => destroyReqAndSocket(new Error("Request aborted"))
      const cleanupAll = () => {
        clearConnectTimer()
        clearHeadersTimer()
        if (options.signal) options.signal.removeEventListener("abort", onAbort)
      }

      const transport = isHttps ? https : http
      const effectiveServername = useCarrierSni
        ? route.carrierSni!
        : useSmartDnsOverProxy
          ? parsedUrl.hostname
          : undefined
      const reqOpts: https.RequestOptions = {
        method: options.method || "GET",
        headers: requestHeaders,
        agent,
        lookup: customLookup as never,
        family: route.mode === "direct" && route.forceIpv4 ? 4 : undefined,
        // CRITICAL: Always pass explicit `servername` when Smart-DNS-over-proxy or carrier-SNI is active,
        // so TLS SNI + certificate validation match the authentic Google/AI hostname (zero MITM!).
        ...(effectiveServername ? { servername: effectiveServername } : {}),
      }

      const req = transport.request(requestTargetUrl, reqOpts, (res) => {
        settled = true
        clearConnectTimer()
        clearHeadersTimer()
        const status = res.statusCode || 502
        const bodyAllowed = status !== 204 && status !== 304
        let postSilenceTimer: ReturnType<typeof setTimeout> | null = null
        const clearPostSilence = () => {
          if (postSilenceTimer) {
            clearTimeout(postSilenceTimer)
            postSilenceTimer = null
          }
        }
        const cleanupWithStream = () => {
          clearPostSilence()
          cleanupAll()
        }
        res.once("close", cleanupWithStream)
        res.once("end", cleanupWithStream)
        const headers = new Headers()
        for (const [key, val] of Object.entries(res.headers)) {
          if (val === undefined) continue
          if (Array.isArray(val)) for (const v of val) headers.append(key, v)
          else headers.set(key, val)
        }

        const encoding = String(res.headers["content-encoding"] || "").toLowerCase().trim()
        let bodyStream: Readable = res
        if (encoding === "gzip" || encoding === "x-gzip") {
          const gunzip = createGunzip({ flush: zlibConstants.Z_SYNC_FLUSH })
          res.pipe(gunzip)
          bodyStream = gunzip
          headers.delete("content-encoding")
          headers.delete("content-length")
        } else if (encoding === "deflate") {
          const inflate = createInflate({ flush: zlibConstants.Z_SYNC_FLUSH })
          res.pipe(inflate)
          bodyStream = inflate
          headers.delete("content-encoding")
          headers.delete("content-length")
        } else if (encoding === "br") {
          const brotli = createBrotliDecompress({ flush: zlibConstants.BROTLI_OPERATION_FLUSH })
          res.pipe(brotli)
          bodyStream = brotli
          headers.delete("content-encoding")
          headers.delete("content-length")
        }

        // Post-headers silence guard on HTTP/1.1 streams: crisp 60-90s before first byte,
        // then up to 240s after data starts flowing so deep-thinking models aren't killed mid-thought!
        if (bodyAllowed && status >= 200 && status < 300) {
          const initialHttp1SilenceMs =
            timeoutMs >= 150_000 ? timeoutMs : Math.max(60_000, Math.min(timeoutMs, 90_000))
          const activeHttp1SilenceMs = Math.max(initialHttp1SilenceMs, 240_000)
          let http1ReceivedData = false
          const bumpHttp1Silence = (fromData = false) => {
            if (fromData) http1ReceivedData = true
            const budgetMs = http1ReceivedData ? activeHttp1SilenceMs : initialHttp1SilenceMs
            clearPostSilence()
            postSilenceTimer = setTimeout(() => {
              clearPostSilence()
              if (route.smartDnsIp) {
                const fbKey = route.carrierSni ? `${hostLower}@carrier:${route.carrierSni}` : hostLower
                this.smartDns.feedback(fbKey, route.smartDnsIp, false, "transport_error")
              }
              const stallErr = new RoutedTransportError(
                `HTTP/1.1 stream stalled (${Math.round(budgetMs / 1000)}s without data)`,
                route
              )
              try {
                bodyStream.destroy(stallErr)
              } catch {
                // ignore
              }
              try {
                res.destroy(stallErr)
              } catch {
                // ignore
              }
            }, budgetMs)
          }
          bumpHttp1Silence(false)
          res.on("data", () => bumpHttp1Silence(true))
          bodyStream.once("close", clearPostSilence)
        }

        const webStream = Readable.toWeb(bodyStream) as ReadableStream<Uint8Array>
        const response = new Response(bodyAllowed ? webStream : null, {
          status,
          statusText: res.statusMessage || "",
          headers,
        })

        const latencyMs = Date.now() - started
        if (
          !options.skipRecordOutcome &&
          route.mode === "proxy" &&
          route.proxy &&
          status < 500 &&
          status !== 400 &&
          status !== 403 &&
          status !== 451
        ) {
          this.recordProxyOutcome(route.proxy.id, parsedUrl.hostname, {
            ok: true,
            statusCode: status,
            latencyMs,
            preserveNetworkPing: isModelGenerationUrl(parsedUrl.href),
          }).catch(() => {})
        }
        resolvePromise({ response, route, latencyMs })
      })

      req.on("error", (err) => {
        if (settled) return
        settled = true
        cleanupAll()
        // NEVER penalize or degrade a healthy proxy just because the user clicked Stop / aborted the request!
        const isAborted = Boolean(options.signal?.aborted) || err.message === "Request aborted"
        const wrappedErr = isAborted ? err : new RoutedTransportError(err.message, route, err)
        if (!isAborted && !options.skipRecordOutcome && route.mode === "proxy" && route.proxy) {
          this.recordProxyOutcome(route.proxy.id, parsedUrl.hostname, {
            ok: false,
            statusCode: 0,
            latencyMs: Date.now() - started,
            error: err.message,
          })
            .catch(() => {})
            .finally(() => reject(wrappedErr))
          return
        }
        reject(wrappedErr)
      })

      if (options.signal) {
        if (options.signal.aborted) {
          destroyReqAndSocket(new Error("Request aborted"))
          return
        }
        options.signal.addEventListener("abort", onAbort, { once: true })
      }

      req.on("socket", (sock) => {
        attachedSocket = sock
        try {
          sock.setNoDelay(true)
        } catch {
          // ignore
        }
        try {
          sock.setNoDelay?.(true)
        } catch {
          // ignore
        }
        if (isHttps) {
          // CRITICAL FIX: On HttpsProxyAgent wrapping a local 127.0.0.1 xray socket, `sock.connecting`
          // is ALREADY `false` and `sock.authorized` is ALREADY defined (`false`) BEFORE the remote TLS
          // handshake even starts! Only `getCipher()?.name` proves TLS handshake actually completed!
          const tlsSock = sock as tls.TLSSocket
          const cipherActive = typeof tlsSock.getCipher === "function" && Boolean(tlsSock.getCipher()?.name)
          if (cipherActive) {
            clearConnectTimer()
          } else {
            tlsSock.once("secureConnect", clearConnectTimer)
          }
        } else if (!sock.connecting) {
          clearConnectTimer()
        } else {
          sock.once("connect", clearConnectTimer)
        }
      })

      if (wireBody && wireBody.length > 0) req.end(wireBody)
      else req.end()
    })
    return await this.maybeRetryWithoutGzip(
      http1Res,
      url,
      route,
      options,
      hostLower,
      usedAutoGzip,
      uncompressedBody
    )
  }

  async probeProxyCanary(proxyId: string | null, canaryUrl: string): Promise<DomainVerification> {
    const parsed = new URL(canaryUrl)
    const started = Date.now()
    const hostLower = parsed.hostname.toLowerCase()

    // For Google AI endpoints (Antigravity / Gemini), check connectivity only — NEVER write a 30m geo ban!
    if (proxyId && GOOGLE_AI_HOSTS.has(hostLower)) {
      const proxy = await this.getProxyById(proxyId)
      if (proxy) {
        const geo = await this.probeProxyGoogleGeo(proxy, 4500)
        const result: DomainVerification = {
          ok: geo.ok,
          statusCode: geo.ok ? 200 : geo.blocked ? 451 : 0,
          latencyMs: geo.latencyMs,
          checkedAt: new Date().toISOString(),
          blockedReason: geo.ok ? undefined : geo.error || "Google connectivity check failed",
        }
        const outcomePayload = {
          ok: geo.ok,
          statusCode: result.statusCode,
          latencyMs: geo.latencyMs,
          blocked: false,
          error: result.blockedReason,
          domainOnly: true,
          domainCooldownSec: 60,
        }
        await this.recordProxyOutcome(proxyId, GOOGLE_GEO_CACHE_KEY, outcomePayload)
        await this.recordProxyOutcome(proxyId, hostLower, outcomePayload)
        return result
      }
    }

    try {
      const { response, latencyMs } = await this.routedFetch(canaryUrl, {
        method: "GET",
        headers: { "User-Agent": "Lessgravity-Canary/1.0", Accept: "application/json, */*" },
        timeoutMs: 10_000,
        preferredProxyMode: proxyId ? "specific" : "direct",
        preferredProxyId: proxyId,
        skipRecordOutcome: true,
      })

      const text = (await response.text()).slice(0, 2000).toLowerCase()
      const isGeoBlocked =
        response.status === 451 ||
        ((response.status === 403 || response.status === 400) &&
          GEO_BLOCK_SIGNATURES.some((sig) => text.includes(sig)))

      const ok = !isGeoBlocked && response.status > 0 && response.status < 500
      const result: DomainVerification = {
        ok,
        statusCode: response.status,
        latencyMs,
        checkedAt: new Date().toISOString(),
        blockedReason: isGeoBlocked
          ? `Geo-blocked or WAF challenged (HTTP ${response.status})`
          : ok
            ? undefined
            : `Upstream HTTP ${response.status}`,
      }

      if (proxyId) {
        await this.recordProxyOutcome(proxyId, parsed.hostname, {
          ok,
          statusCode: response.status,
          latencyMs,
          blocked: false,
          domainOnly: true,
          domainCooldownSec: isGeoBlocked ? 0 : 60,
          error: result.blockedReason,
        })
      }
      return result
    } catch (err) {
      const latencyMs = Date.now() - started
      const message = err instanceof Error ? err.message : String(err)
      const result: DomainVerification = {
        ok: false,
        statusCode: 0,
        latencyMs,
        checkedAt: new Date().toISOString(),
        blockedReason: message,
      }
      if (proxyId) {
        await this.recordProxyOutcome(proxyId, parsed.hostname, {
          ok: false,
          statusCode: 0,
          latencyMs,
          blocked: false,
          domainOnly: true,
          domainCooldownSec: 60,
          error: message,
        })
      }
      return result
    }
  }

  async runCanarySweep(options?: {
    background?: boolean
  }): Promise<Array<{ proxyId: string; domain: string; result: DomainVerification }>> {
    const isBg = Boolean(options?.background)
    if (isBg && this.activeGenerationRequests > 0) return []

    // Background sweeps must NEVER run a 500-node force-probe flood that starves live LLM uploads!
    // Only discover genuinely unchecked nodes (capped) on background sweeps; manual sweeps still check broadly.
    await this.warmProxyPoolHealth(
      isBg ? { onlyUnchecked: true, maxNodes: 20 } : { force: true, maxNodes: 500 }
    ).catch(() => {})

    const proxies = (await this.listProxies())
      .filter((p) => p.enabled && p.healthStatus === "healthy")
      .sort((a, b) => (a.latencyMs ?? 9999) - (b.latencyMs ?? 9999))
    const rules = (await this.listBypassRules()).filter((r) => r.enabled && r.canaryUrl)
    const results: Array<{ proxyId: string; domain: string; result: DomainVerification }> = []

    const concurrency = isBg ? 3 : 6
    const targets = proxies.slice(0, isBg ? 12 : 48)
    const maxRules = isBg ? 3 : 6
    let idx = 0
    const worker = async () => {
      while (idx < targets.length) {
        if (isBg && this.activeGenerationRequests > 0) return
        const proxy = targets[idx++]
        if (isSingboxProtocol(proxy.protocol) && !this.singbox.getStatus().running) continue
        for (const rule of rules.slice(0, maxRules)) {
          if (isBg && this.activeGenerationRequests > 0) return
          const result = await this.probeProxyCanary(proxy.id, rule.canaryUrl)
          results.push({ proxyId: proxy.id, domain: rule.domainPattern, result })
        }
      }
    }
    await Promise.all(Array.from({ length: Math.min(concurrency, targets.length) }, () => worker()))
    return results
  }
}
