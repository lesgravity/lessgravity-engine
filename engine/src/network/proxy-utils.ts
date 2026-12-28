import net from "node:net"
import { isSingboxProtocol, type ParsedProxyUri, type ProxyProtocol } from "./singbox.js"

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
  softAvoidProxyId?: string | null
  blockedExitIps?: string[]
  blockDirectForSameService?: boolean
  ownerUserId?: string | null
  excludeProxyIds?: string[]
  skipRecordOutcome?: boolean
  preResolvedRoute?: ResolvedRoute
  skipAutoGzip?: boolean
  onProgress?: (info: RoutedFetchProgress) => void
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

export const GOOGLE_GEO_CACHE_KEY = "__google_geo__"
export const GOOGLE_PROVEN_CACHE_KEY = "__google_proven__"

export const GEO_RESTRICTED_AI_HOSTS: readonly string[] = [
  "googleapis.com",
  "anthropic.com",
  "claude.ai",
  "openai.com",
  "chatgpt.com",
  "githubcopilot.com",
]

export function normalizeSubscriptionNodeKey(name: string): string {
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

export function isPrivateOrReservedIpv4(ip: string): boolean {
  const parts = ip.split(".").map((n) => Number(n))
  if (parts.length !== 4 || parts.some((n) => !Number.isInteger(n) || n < 0 || n > 255)) return true
  const [a, b] = parts
  if (a === 0 || a === 10 || a === 127) return true
  if (a === 100 && b >= 64 && b <= 127) return true
  if (a === 169 && b === 254) return true
  if (a === 172 && b >= 16 && b <= 31) return true
  if (a === 192 && b === 168) return true
  if (a === 192 && b === 0 && (parts[2] === 0 || parts[2] === 2)) return true
  if (a === 198 && (b === 18 || b === 19)) return true
  if (a >= 224) return true
  return false
}

export function isPrivateOrReservedIp(ip: string): boolean {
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

export function validateTunnelTarget(
  hostRaw: string,
  portRaw: number
): { ok: boolean; host: string; port: number; reason?: string } {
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

export function parseCdnCgiTrace(body: string): { ip?: string; loc?: string } {
  const ipMatch = /^ip=([^\r\n]+)$/m.exec(body)
  const locMatch = /^loc=([A-Za-z]{2})$/m.exec(body)
  return {
    ip: ipMatch?.[1]?.trim() || undefined,
    loc: locMatch?.[1]?.trim().toUpperCase() || undefined,
  }
}

export function isGeoRestrictedAiHost(hostname: string): boolean {
  const lower = hostname.toLowerCase()
  return GEO_RESTRICTED_AI_HOSTS.some((h) => lower === h || lower.endsWith(`.${h}`))
}
