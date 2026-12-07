import dns from "node:dns/promises"
import http from "node:http"
import https from "node:https"
import net from "node:net"
import { Readable } from "node:stream"
import tls from "node:tls"
import { constants as zlibConstants, createBrotliDecompress, createGunzip, createInflate } from "node:zlib"
import { HttpsProxyAgent } from "https-proxy-agent"
import { SocksProxyAgent } from "socks-proxy-agent"
import type { EngineEnv } from "../config/env.js"
import type { EngineDatabase } from "../db/database.js"
import type { EventBus } from "../events/bus.js"
import type { CryptoVault } from "../security/crypto.js"
import { generateId } from "../security/crypto.js"
import { DohResolver } from "./doh.js"
import {
  detectCountryFromName,
  isSingboxProtocol,
  parseProxyUri,
  parseSubscriptionPayload,
  SingboxManager,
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
}

export interface RoutedFetchOptions {
  method?: string
  headers?: Record<string, string>
  body?: string | Buffer
  timeoutMs?: number
  signal?: AbortSignal
  preferredProxyMode?: "auto" | "direct" | "specific" | "pool"
  preferredProxyId?: string | null
  stickyProxyId?: string | null
  stickyCountry?: string | null
  avoidProxyIds?: string[]
  ownerUserId?: string | null
  excludeProxyIds?: string[]
  skipRecordOutcome?: boolean
}

const RESTRICTED_ORIGIN_COUNTRIES = new Set(["RU", "BY", "CN", "IR", "KP", "SY", "CU"])
const GOOGLE_BLOCKED_HL = new Set(["ru", "be", "zh-cn", "fa", "ko-kp"])
const GOOGLE_CLOUDCODE_HOST = "daily-cloudcode-pa.googleapis.com"
const GOOGLE_CLOUDCODE_ALT_HOST = "cloudcode-pa.googleapis.com"
export const GOOGLE_GEO_CACHE_KEY = "__google_geo__"
const GOOGLE_AI_HOSTS = new Set([
  GOOGLE_CLOUDCODE_HOST,
  GOOGLE_CLOUDCODE_ALT_HOST,
  "generativelanguage.googleapis.com",
])
const GOOGLE_GEO_CACHE_TTL_MS = 30 * 60 * 1000
const GEO_RESTRICTED_AI_HOSTS = [
  "googleapis.com",
  "anthropic.com",
  "claude.ai",
  "openai.com",
  "chatgpt.com",
  "githubcopilot.com",
]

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

function isRestrictedGoogleHl(hl: string | undefined): boolean {
  if (!hl) return false
  const lower = hl.trim().toLowerCase()
  if (GOOGLE_BLOCKED_HL.has(lower)) return true
  if (lower.startsWith("ru-") || lower.startsWith("be-") || lower.startsWith("fa-")) return true
  return false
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
}

const GEO_BLOCK_SIGNATURES = [
  "unsupported_country",
  "country, region, or territory not supported",
  "access denied",
  "region not supported",
  "not available in your country",
  "account is ineligible",
  "location is not supported",
  "cf-error-details",
  "attention required! | cloudflare",
]

export class ProxyManager {
  public readonly doh = new DohResolver()
  public readonly singbox: SingboxManager
  private canaryTimer: ReturnType<typeof setInterval> | null = null
  private readonly agentCache = new Map<string, http.Agent>()
  private readonly tunnelRouteCache = new Map<string, { route: ResolvedRoute; expiresAt: number }>()

  private getOrCreateProxyAgent(proxyUrl: string): http.Agent {
    let cached = this.agentCache.get(proxyUrl)
    if (!cached) {
      cached = proxyUrl.startsWith("socks")
        ? new SocksProxyAgent(proxyUrl, { keepAlive: true, keepAliveMsecs: 15_000 })
        : new HttpsProxyAgent(proxyUrl, { keepAlive: true, keepAliveMsecs: 15_000 })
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
    const existing = await this.listProxies()
    for (const p of existing) {
      if (!p.country) {
        const detected = detectCountryFromName(p.name)
        if (detected) {
          await this.database.execute("UPDATE proxies SET country = ? WHERE id = ?", [detected, p.id])
        }
      }
    }
    // When Xray-core v26+ is available, clear legacy sing-box Reality/ECONNRESET errors on VLESS proxies on startup
    if (this.singbox.hasXray()) {
      await this.database.execute(
        `UPDATE proxies
         SET health_status = 'unchecked', fail_count = 0, cooldown_until = NULL, last_error = '', verified_domains_json = '{}'
         WHERE protocol = 'vless' AND health_status IN ('degraded', 'blocked')`
      )
    }
    await this.syncSingbox()
    const settings = this.database.getSettings()
    if (settings.canaryProbeIntervalSec > 0) {
      this.canaryTimer = setInterval(() => {
        this.runCanarySweep().catch(() => {})
      }, Math.max(60, settings.canaryProbeIntervalSec) * 1000)
      this.canaryTimer.unref()
    }
  }

  shutdown(): void {
    if (this.canaryTimer) {
      clearInterval(this.canaryTimer)
      this.canaryTimer = null
    }
    for (const agent of this.agentCache.values()) {
      agent.destroy()
    }
    this.agentCache.clear()
    this.tunnelRouteCache.clear()
    this.singbox.stop()
  }

  private mapProxyRow(row: Record<string, unknown>): ProxyRecord {
    return {
      id: String(row.id),
      ownerUserId: row.owner_user_id ? String(row.owner_user_id) : null,
      name: String(row.name),
      protocol: String(row.protocol) as ProxyProtocol,
      rawUri: this.vault.decryptSafe(String(row.raw_uri_enc || ""), ""),
      host: String(row.host || ""),
      port: Number(row.port || 0),
      country: String(row.country || ""),
      tags: JSON.parse(String(row.tags_json || "[]")),
      subscriptionId: row.subscription_id ? String(row.subscription_id) : null,
      localPort: row.local_port != null ? Number(row.local_port) : null,
      enabled: Boolean(row.enabled),
      healthStatus: String(row.health_status || "unchecked") as ProxyRecord["healthStatus"],
      latencyMs: row.latency_ms != null ? Number(row.latency_ms) : null,
      verifiedDomains: JSON.parse(String(row.verified_domains_json || "{}")),
      failCount: Number(row.fail_count || 0),
      cooldownUntil: row.cooldown_until ? String(row.cooldown_until) : null,
      lastCheckedAt: row.last_checked_at ? String(row.last_checked_at) : null,
      lastError: String(row.last_error || ""),
      createdAt: String(row.created_at),
      updatedAt: String(row.updated_at),
    }
  }

  sanitizeProxy(p: ProxyRecord): Omit<ProxyRecord, "rawUri"> & { maskedUri: string } {
    const { rawUri, ...rest } = p
    const maskedUri = rawUri.replace(/(:\/\/)([^@/?#]+)(@)/, "$1***$3")
    return { ...rest, maskedUri }
  }

  async listProxies(ownerUserId?: string | null, includeGlobal = true): Promise<ProxyRecord[]> {
    let rows: Record<string, unknown>[]
    if (!ownerUserId) {
      rows = await this.database.query<Record<string, unknown>>(
        "SELECT * FROM proxies ORDER BY created_at DESC"
      )
    } else if (includeGlobal) {
      rows = await this.database.query<Record<string, unknown>>(
        "SELECT * FROM proxies WHERE owner_user_id IS NULL OR owner_user_id = ? ORDER BY created_at DESC",
        [ownerUserId]
      )
    } else {
      rows = await this.database.query<Record<string, unknown>>(
        "SELECT * FROM proxies WHERE owner_user_id = ? ORDER BY created_at DESC",
        [ownerUserId]
      )
    }
    return rows.map((r) => this.mapProxyRow(r))
  }

  async getProxyById(id: string): Promise<ProxyRecord | null> {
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
      [id, params.name, this.vault.encrypt(params.url), params.autoUpdateMinutes ?? 60, now]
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
      const controller = new AbortController()
      const timer = setTimeout(() => controller.abort(), 15_000)
      let payload = ""
      try {
        const res = await fetch(url, {
          headers: { "User-Agent": "Lessgravity-Engine/2.0" },
          signal: controller.signal,
        })
        if (!res.ok) throw new Error(`HTTP ${res.status}`)
        payload = await res.text()
      } finally {
        clearTimeout(timer)
      }

      const nodes = parseSubscriptionPayload(payload)
      await this.database.execute("DELETE FROM proxies WHERE subscription_id = ?", [id])

      const now = new Date().toISOString()
      for (const node of nodes) {
        await this.database.execute(
          `INSERT INTO proxies (
            id, owner_user_id, name, protocol, raw_uri_enc, host, port, country, tags_json,
            subscription_id, local_port, enabled, health_status, verified_domains_json,
            fail_count, created_at, updated_at
          ) VALUES (?, NULL, ?, ?, ?, ?, ?, ?, '["subscription"]', ?, NULL, 1, 'unchecked', '{}', 0, ?, ?)`,
          [
            generateId("prx"),
            node.name,
            node.protocol,
            this.vault.encrypt(node.rawUri),
            node.host,
            node.port,
            node.country || detectCountryFromName(node.name) || "",
            id,
            now,
            now,
          ]
        )
      }

      await this.database.execute(
        "UPDATE proxy_subscriptions SET last_synced_at = ?, node_count = ?, last_error = '' WHERE id = ?",
        [now, nodes.length, id]
      )

      await this.syncSingbox()
      return { importedCount: nodes.length }
    } catch (err) {
      const msg = err instanceof Error ? err.message : String(err)
      await this.database.execute("UPDATE proxy_subscriptions SET last_error = ? WHERE id = ?", [msg, id])
      return { importedCount: 0, error: msg }
    }
  }

  async syncSingbox(): Promise<void> {
    const all = await this.listProxies(undefined, true)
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
        if (!parsed.singboxOutbound && !parsed.xrayOutbound) continue
        const localPort = this.env.singboxBasePort + portOffset++
        await this.database.execute("UPDATE proxies SET local_port = ? WHERE id = ?", [localPort, proxy.id])
        singboxNodes.push({
          proxyId: proxy.id,
          name: proxy.name,
          localPort,
          outbound: parsed.singboxOutbound || {},
          xrayOutbound: parsed.xrayOutbound,
        })
      } catch {
        // skip malformed
      }
    }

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
    const rows = await this.database.query<Record<string, unknown>>(
      "SELECT * FROM bypass_rules ORDER BY priority ASC, created_at ASC"
    )
    return rows.map((r) => ({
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
    const rules = await this.listBypassRules()
    return rules.find((r) => r.id === id)!
  }

  async deleteBypassRule(id: string): Promise<boolean> {
    const res = await this.database.execute("DELETE FROM bypass_rules WHERE id = ?", [id])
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
      avoidProxyIds?: string[]
      ownerUserId?: string | null
      excludeProxyIds?: string[]
    }
  ): Promise<ResolvedRoute> {
    const settings = this.database.getSettings()
    const parsed = new URL(targetUrl)
    const hostname = parsed.hostname
    const matchedRule = await this.matchBypassRule(hostname)
    const forceIpv4 = matchedRule ? matchedRule.forceIpv4 : settings.forceIpv4
    const dohEnabled = matchedRule ? matchedRule.dohEnabled : settings.dohEnabled
    const excluded = new Set(options?.excludeProxyIds || [])
    const avoidIds = new Set(options?.avoidProxyIds || [])
    const stickyCountry = (options?.stickyCountry || "").trim().toUpperCase()
    const geoRestrictedTarget = isGeoRestrictedAiHost(hostname)

    if (options?.preferredProxyMode === "direct") {
      return { mode: "direct", proxy: null, effectiveProxyUrl: null, forceIpv4, dohEnabled, matchedRule }
    }

    if (options?.preferredProxyMode === "specific" && options.preferredProxyId) {
      const bound = await this.getProxyById(options.preferredProxyId)
      if (bound && bound.enabled && !excluded.has(bound.id)) {
        const url = this.getEffectiveProxyUrl(bound)
        if (url) return { mode: "proxy", proxy: bound, effectiveProxyUrl: url, forceIpv4, dohEnabled, matchedRule }
      }
    }

    if (options?.preferredProxyMode === "auto" && options.stickyProxyId && !excluded.has(options.stickyProxyId)) {
      const pinned = await this.getProxyById(options.stickyProxyId)
      const pinnedAlive =
        pinned &&
        pinned.enabled &&
        pinned.healthStatus !== "blocked" &&
        !(pinned.cooldownUntil && Date.parse(pinned.cooldownUntil) > Date.now()) &&
        !(isSingboxProtocol(pinned.protocol) && !this.singbox.getStatus().running)
      if (pinnedAlive) {
        const pinnedUrl = this.getEffectiveProxyUrl(pinned)
        if (pinnedUrl) {
          return { mode: "proxy", proxy: pinned, effectiveProxyUrl: pinnedUrl, forceIpv4, dohEnabled, matchedRule }
        }
      }
    }

    if (matchedRule?.strategy === "direct" && options?.preferredProxyMode !== "pool") {
      return { mode: "direct", proxy: null, effectiveProxyUrl: null, forceIpv4, dohEnabled, matchedRule }
    }
    if (matchedRule?.strategy === "specific_proxy" && matchedRule.proxyId) {
      const bound = await this.getProxyById(matchedRule.proxyId)
      if (bound && bound.enabled && !excluded.has(bound.id)) {
        const url = this.getEffectiveProxyUrl(bound)
        if (url) return { mode: "proxy", proxy: bound, effectiveProxyUrl: url, forceIpv4, dohEnabled, matchedRule }
      }
    }

    const shouldUsePool =
      options?.preferredProxyMode === "pool" ||
      settings.autoProxyEnabled ||
      matchedRule?.strategy === "auto_canary" ||
      matchedRule?.strategy === "proxy_pool"

    if (shouldUsePool) {
      const now = Date.now()
      const allProxies = await this.listProxies(options?.ownerUserId, true)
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

      const isGoogleAiTarget = GOOGLE_AI_HOSTS.has(hostname.toLowerCase())
      const allCandidates = allProxies.filter((p) => {
        if (!p.enabled || excluded.has(p.id)) return false
        if (!this.getEffectiveProxyUrl(p)) return false
        if (p.cooldownUntil && new Date(p.cooldownUntil).getTime() > now) return false
        const dc = p.verifiedDomains[hostname]
        if (dc?.cooldownUntil && new Date(dc.cooldownUntil).getTime() > now) return false
        if (isGoogleAiTarget) {
          const gGeo = p.verifiedDomains[GOOGLE_GEO_CACHE_KEY]
          if (gGeo && !gGeo.ok && gGeo.cooldownUntil && new Date(gGeo.cooldownUntil).getTime() > now) return false
        }
        if (isSingboxProtocol(p.protocol) && !this.singbox.getStatus().running) return false
        return true
      })

      let candidates = allCandidates
      if (lockedPoolId && allCandidates.length > 0) {
        const inLockedPool = allCandidates.filter(matchesLockedPool)
        if (inLockedPool.length > 0) {
          // Strict preference: stay inside the locked proxy pool while any node in it is available
          candidates = inLockedPool
        } else {
          // Locked pool has no healthy nodes left -> fail over to another pool with the SAME country!
          const sameCountryFallback = allCandidates.filter((p) => {
            const c = (p.country || detectCountryFromName(p.name)).trim().toUpperCase()
            if (!c) return false
            if (stickyCountry && c === stickyCountry) return true
            return lockedPoolCountries.has(c)
          })
          candidates = sameCountryFallback.length > 0 ? sameCountryFallback : allCandidates
        }
      } else if (stickyCountry && allCandidates.length > 0) {
        // Default pool mode (no subscription lock): stay in the same country across ALL pools/subscriptions!
        const sameCountryNodes = allCandidates.filter((p) => {
          const c = (p.country || detectCountryFromName(p.name)).trim().toUpperCase()
          return Boolean(c && c === stickyCountry)
        })
        if (sameCountryNodes.length > 0) {
          candidates = sameCountryNodes
        }
      }

      if (candidates.length > 0) {
        candidates.sort((a, b) => {
          const score = (p: ProxyRecord) => {
            let s = 0
            // 1. Sticky per-account affinity: NEVER change proxy while the pinned proxy is healthy!
            if (options?.stickyProxyId && p.id === options.stickyProxyId) {
              s += 100_000
            }
            // 2. Same-country failover: if pinned proxy or locked pool died, stay in the EXACT same country!
            const pCountry = (p.country || detectCountryFromName(p.name)).toUpperCase()
            if (stickyCountry && pCountry && pCountry === stickyCountry) {
              s += 5_000
            } else if (lockedPoolCountries.size > 0 && pCountry && lockedPoolCountries.has(pCountry)) {
              s += 3_500
            }
            // 3. Per-service IP isolation: avoid proxies pinned to OTHER accounts of the SAME service
            // (different services are free to share the exact same proxy!)
            if (avoidIds.has(p.id) && p.id !== options?.stickyProxyId) {
              s -= 4_000
            }
            // 4. Deprioritize geo-blocked origin countries (RU/BY/CN/IR) for Western AI APIs
            if (geoRestrictedTarget && pCountry && RESTRICTED_ORIGIN_COUNTRIES.has(pCountry)) {
              s -= 2_500
            }
            // 5. Prefer service-tagged nodes on initial selection (e.g. "Poland | Gemini" for googleapis.com)
            const lowerName = p.name.toLowerCase()
            if (hostname.includes("googleapis.com") && lowerName.includes("gemini")) s += 450
            if (hostname.includes("anthropic.com") && lowerName.includes("claude")) s += 450
            if ((hostname.includes("openai.com") || hostname.includes("chatgpt.com")) && (lowerName.includes("openai") || lowerName.includes("chatgpt"))) s += 450

            const dc = p.verifiedDomains[hostname]
            if (dc?.ok) s += 1_500
            if (isGoogleAiTarget) {
              const gGeo = p.verifiedDomains[GOOGLE_GEO_CACHE_KEY]
              if (gGeo?.ok) s += 3_000
              else if (gGeo && !gGeo.ok) s -= 3_000
            }
            if (p.healthStatus === "healthy") s += 400
            if (p.healthStatus === "unchecked") s += 100
            if (p.healthStatus === "degraded") s -= 300
            if (p.healthStatus === "blocked") s -= 1_200
            s -= p.failCount * 60
            s -= Math.min(200, (p.latencyMs ?? 150) / 5)
            return s
          }
          return score(b) - score(a)
        })

        const chosen = candidates[0]
        const effectiveProxyUrl = this.getEffectiveProxyUrl(chosen)
        if (effectiveProxyUrl) {
          return { mode: "proxy", proxy: chosen, effectiveProxyUrl, forceIpv4, dohEnabled, matchedRule }
        }
      }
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
      const backoffSec =
        outcome.domainCooldownSec ??
        Math.min(3600, settings.proxyFailCooldownSec * Math.pow(2, Math.min(4, Math.max(0, failCount - 1))))
      const until = new Date(now.getTime() + backoffSec * 1000).toISOString()
      domainCooldown = until
      if (!outcome.domainOnly && failCount >= 3) cooldownUntil = until
    }

    verified[hostname] = {
      ok: outcome.ok,
      statusCode: outcome.statusCode,
      latencyMs: outcome.latencyMs,
      checkedAt: nowIso,
      blockedReason: outcome.error,
      cooldownUntil: domainCooldown,
    }

    const healthStatus: ProxyRecord["healthStatus"] = outcome.domainOnly
      ? outcome.ok && proxy.healthStatus === "unchecked"
        ? "healthy"
        : proxy.healthStatus
      : outcome.ok
        ? "healthy"
        : outcome.blocked
          ? "blocked"
          : failCount >= 2
            ? "degraded"
            : proxy.healthStatus

    await this.database.execute(
      `UPDATE proxies SET
        health_status = ?, latency_ms = ?, verified_domains_json = ?,
        fail_count = ?, cooldown_until = ?, last_checked_at = ?, last_error = ?, updated_at = ?
       WHERE id = ?`,
      [
        healthStatus,
        outcome.latencyMs || proxy.latencyMs,
        JSON.stringify(verified),
        failCount,
        cooldownUntil,
        nowIso,
        outcome.domainOnly ? proxy.lastError : outcome.error || "",
        nowIso,
        proxyId,
      ]
    )
  }

  /**
   * Probes Google directly through a specific proxy to verify Google's OWN GeoIP classification
   * (independent of ipinfo.io — many residential/hosting VPN nodes labeled PL/NL/US are classified
   * as Russia `hl=ru` by Google and immediately rejected by Antigravity `loadCodeAssist`).
   */
  async probeProxyGoogleGeo(proxy: ProxyRecord, timeoutMs = 4500): Promise<GoogleGeoProbeResult> {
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
    let targetUrl = "https://www.google.com/"
    try {
      for (let hop = 0; hop < 3; hop++) {
        const { response } = await this.executeSingleRoutedFetch(targetUrl, route, {
          method: "GET",
          headers: {
            "Accept-Language": "en-US,en;q=0.9",
            "User-Agent":
              "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/136.0.0.0 Safari/537.36",
            Accept: "text/html,application/xhtml+xml",
          },
          timeoutMs,
          skipRecordOutcome: true,
        })
        const latencyMs = Date.now() - started
        const status = response.status
        const location = response.headers.get("location") || ""

        if (status >= 300 && status < 400 && location) {
          const locLower = location.toLowerCase()
          const locHl = /[?&]hl=([a-zA-Z]{2}(?:-[a-zA-Z]{2})?)/i.exec(location)?.[1]?.toLowerCase()
          if (locLower.includes("google.ru") || locLower.includes("google.by") || locLower.includes("/sorry/") || isRestrictedGoogleHl(locHl)) {
            return {
              ok: false,
              blocked: true,
              hl: locHl || (locLower.includes("google.ru") ? "ru" : "blocked"),
              latencyMs,
              error: `Google GeoIP отклонил IP прокси «${proxy.name}» (редирект: ${locHl || "RU/sorry"})`,
            }
          }
          try {
            targetUrl = new URL(location, targetUrl).toString()
            continue
          } catch {
            // fall through
          }
        }

        const html = (await response.text()).slice(0, 16_384)
        const htmlLower = html.toLowerCase()

        if (status === 451 || status === 403 || htmlLower.includes("/sorry/index") || htmlLower.includes("unusual traffic")) {
          return {
            ok: false,
            blocked: true,
            latencyMs,
            error: `Google заблокировал/ограничил IP прокси «${proxy.name}» (HTTP ${status})`,
          }
        }

        const hlMatch =
          /\bhl=([a-zA-Z]{2}(?:-[a-zA-Z]{2})?)/i.exec(html) ||
          /<html[^>]*\blang=["']([a-zA-Z]{2}(?:-[a-zA-Z]{2})?)["']/i.exec(html)
        const hl = hlMatch?.[1]?.toLowerCase()

        if (isRestrictedGoogleHl(hl)) {
          return {
            ok: false,
            blocked: true,
            hl,
            latencyMs,
            error: `Google определяет IP прокси «${proxy.name}» как заблокированный регион (hl=${hl})`,
          }
        }

        if (status >= 200 && status < 400) {
          // Verify actual TLS + HTTP reachability to Google Cloud Code PA (`daily-cloudcode-pa.googleapis.com`).
          // Some VPN exit nodes pass `www.google.com` (`hl=en`) while actively resetting (`ECONNRESET`) or blackholing
          // `daily-cloudcode-pa.googleapis.com`, which breaks Antigravity & Gemini OAuth if selected!
          try {
            const { response: ccRes } = await this.executeSingleRoutedFetch(
              `https://${GOOGLE_CLOUDCODE_HOST}/`,
              route,
              {
                method: "GET",
                headers: {
                  "User-Agent": "antigravity/hub/2.38.0 (aidev_client; os_type=darwin; arch=arm64)",
                  Accept: "application/json, text/plain, */*",
                },
                timeoutMs: Math.max(2000, Math.min(timeoutMs, 3500)),
                skipRecordOutcome: true,
              }
            )
            await ccRes.text().catch(() => "")
            if (ccRes.status === 451) {
              return {
                ok: false,
                blocked: true,
                hl,
                latencyMs: Date.now() - started,
                error: `Google Cloud Code API недоступен по региону через прокси «${proxy.name}» (HTTP 451)`,
              }
            }
          } catch (ccErr) {
            return {
              ok: false,
              blocked: false,
              hl,
              latencyMs: Date.now() - started,
              error: `Прокси «${proxy.name}» сбрасывает соединение с Google Cloud Code API (${ccErr instanceof Error ? ccErr.message : String(ccErr)})`,
            }
          }
          return { ok: true, blocked: false, hl: hl || "en", latencyMs: Date.now() - started }
        }

        return {
          ok: false,
          blocked: false,
          hl,
          latencyMs,
          error: `Google probe HTTP ${status}`,
        }
      }
      return { ok: false, blocked: false, latencyMs: Date.now() - started, error: "Too many Google redirects" }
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
    avoidProxyIds?: string[]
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
        statusCode: probe.ok ? 200 : probe.blocked ? 451 : 0,
        latencyMs: probe.latencyMs,
        blocked: probe.blocked,
        error: probe.error,
        domainOnly: true,
        domainCooldownSec: probe.blocked ? 1800 : 120,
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
          this.probeProxyGoogleGeo(cand.proxy!, 2500)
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
      // Prevent DNS-rebinding SSRF when tunneling directly from Engine
      let resolvedAddress = host
      if (net.isIP(host) === 0) {
        const records = await dns.lookup(host, { all: true })
        if (!records.length || records.some((r) => isPrivateOrReservedIp(r.address))) {
          throw new Error("Target DNS resolved to private or loopback address")
        }
        const preferred = route.forceIpv4 ? records.find((r) => r.family === 4) || records[0] : records[0]
        resolvedAddress = preferred.address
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

  async routedFetch(url: string, options: RoutedFetchOptions = {}): Promise<RoutedFetchResult> {
    const mode = options.preferredProxyMode || "auto"
    if (mode === "specific" || mode === "direct") {
      const route = await this.resolveRoute(url, {
        preferredProxyMode: mode,
        preferredProxyId: options.preferredProxyId,
        stickyProxyId: options.stickyProxyId,
        stickyCountry: options.stickyCountry,
        avoidProxyIds: options.avoidProxyIds,
        ownerUserId: options.ownerUserId,
        excludeProxyIds: options.excludeProxyIds,
      })
      return this.executeSingleRoutedFetch(url, route, options)
    }

    // Automatic sticky-aware failover across proxy candidates (skipping dead & geo-blocked nodes!)
    const hostname = new URL(url).hostname
    const triedProxyIds = new Set<string>(options.excludeProxyIds || [])
    let lastError: unknown = null
    let lastGeoBlockedResult: RoutedFetchResult | null = null
    const enabledProxyCount = (await this.listProxies(options.ownerUserId, true)).filter((p) => p.enabled).length
    const maxProxyAttempts = Math.min(Math.max(6, enabledProxyCount), 30)

    for (let attempt = 0; attempt < maxProxyAttempts; attempt++) {
      const route = await this.resolveRoute(url, {
        preferredProxyMode: mode,
        preferredProxyId: options.preferredProxyId,
        stickyProxyId: options.stickyProxyId,
        stickyCountry: options.stickyCountry,
        avoidProxyIds: options.avoidProxyIds,
        ownerUserId: options.ownerUserId,
        excludeProxyIds: Array.from(triedProxyIds),
      })

      // If no proxy candidate remained and resolveRoute returned direct, try direct (unless we already tried it)
      if (route.mode === "direct") {
        if (attempt > 0 && lastGeoBlockedResult) {
          return lastGeoBlockedResult
        }
        try {
          const directRes = await this.executeSingleRoutedFetch(url, route, options)
          return directRes
        } catch (err) {
          throw err
        }
      }

      const attemptOpts: RoutedFetchOptions =
        attempt > 0 && route.proxy?.healthStatus !== "healthy"
          ? { ...options, timeoutMs: Math.min(options.timeoutMs ?? 60_000, 6_000) }
          : options

      try {
        const res = await this.executeSingleRoutedFetch(url, route, attemptOpts)
        const st = res.response.status
        // Inspect small non-2xx error bodies (400/403/451) for geo-blocks so we automatically fail over!
        if (st === 451 || st === 400 || st === 403) {
          const errText = await res.response.text()
          const lower = errText.toLowerCase()
          const isGeo = st === 451 || GEO_BLOCK_SIGNATURES.some((sig) => lower.includes(sig))
          const rebuilt = new Response(errText, {
            status: st,
            statusText: res.response.statusText,
            headers: res.response.headers,
          })
          if (isGeo && route.proxy) {
            await this.recordProxyOutcome(route.proxy.id, hostname, {
              ok: false,
              statusCode: st,
              latencyMs: res.latencyMs,
              blocked: true,
              error: `Geo-blocked (HTTP ${st})`,
            })
            triedProxyIds.add(route.proxy.id)
            lastGeoBlockedResult = { ...res, response: rebuilt }
            continue
          }
          return { ...res, response: rebuilt }
        }
        return res
      } catch (err) {
        lastError = err
        if (options.signal?.aborted) throw err
        if (route.proxy) {
          triedProxyIds.add(route.proxy.id)
          continue
        }
        throw err
      }
    }

    if (lastGeoBlockedResult) return lastGeoBlockedResult

    // Final fallback to direct connection when in 'auto' mode and proxies failed with transport errors
    if (mode === "auto") {
      const directRoute = await this.resolveRoute(url, {
        preferredProxyMode: "direct",
        ownerUserId: options.ownerUserId,
      })
      return this.executeSingleRoutedFetch(url, directRoute, options)
    }

    throw lastError || new Error("All proxy candidates failed")
  }

  private async executeSingleRoutedFetch(
    url: string,
    route: ResolvedRoute,
    options: RoutedFetchOptions
  ): Promise<RoutedFetchResult> {
    const settings = this.database.getSettings()
    const parsedUrl = new URL(url)
    const isHttps = parsedUrl.protocol === "https:"
    const started = Date.now()

    let agent: http.Agent | undefined
    if (route.mode === "proxy" && route.effectiveProxyUrl) {
      agent = this.getOrCreateProxyAgent(route.effectiveProxyUrl)
    }

    const customLookup =
      route.mode === "direct"
        ? this.doh.createLookupFn({
            dohServers: settings.dohServers,
            forceIpv4: route.forceIpv4,
            dohEnabled: route.dohEnabled,
          })
        : undefined

    const timeoutMs = options.timeoutMs ?? 60_000

    return new Promise<RoutedFetchResult>((resolvePromise, reject) => {
      const onAbort = () => req.destroy(new Error("Request aborted"))
      const cleanupAbort = () => {
        if (options.signal) options.signal.removeEventListener("abort", onAbort)
      }

      const transport = isHttps ? https : http
      const req = transport.request(
        parsedUrl,
        {
          method: options.method || "GET",
          headers: options.headers,
          agent,
          lookup: customLookup as never,
          family: route.mode === "direct" && route.forceIpv4 ? 4 : undefined,
          timeout: timeoutMs,
        },
        (res) => {
          // Keep streaming connections alive cleanly and clean up abort listener on finish
          res.once("close", cleanupAbort)
          res.once("end", cleanupAbort)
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

          const webStream = Readable.toWeb(bodyStream) as ReadableStream<Uint8Array>
          const status = res.statusCode || 502
          const bodyAllowed = status !== 204 && status !== 304
          const response = new Response(bodyAllowed ? webStream : null, {
            status,
            statusText: res.statusMessage || "",
            headers,
          })

          const latencyMs = Date.now() - started
          if (!options.skipRecordOutcome && route.proxy && status < 500 && status !== 403 && status !== 451) {
            this.recordProxyOutcome(route.proxy.id, parsedUrl.hostname, {
              ok: true,
              statusCode: status,
              latencyMs,
            }).catch(() => {})
          }
          resolvePromise({ response, route, latencyMs })
        }
      )

      if (options.signal) {
        if (options.signal.aborted) {
          req.destroy(new Error("Request aborted"))
          return
        }
        options.signal.addEventListener("abort", onAbort, { once: true })
      }

      req.on("timeout", () => req.destroy(new Error(`Upstream timeout after ${timeoutMs}ms`)))
      req.on("error", (err) => {
        cleanupAbort()
        if (!options.skipRecordOutcome && route.proxy) {
          this.recordProxyOutcome(route.proxy.id, parsedUrl.hostname, {
            ok: false,
            statusCode: 0,
            latencyMs: Date.now() - started,
            error: err.message,
          }).catch(() => {})
        }
        reject(err)
      })

      if (options.body) req.write(options.body)
      req.end()
    })
  }

  async probeProxyCanary(proxyId: string | null, canaryUrl: string): Promise<DomainVerification> {
    const parsed = new URL(canaryUrl)
    const started = Date.now()
    const hostLower = parsed.hostname.toLowerCase()

    // For Google AI endpoints (Antigravity / Gemini), unauthenticated GET returns HTTP 404 even from RU IPs.
    // Always run real Google GeoIP verification (`hl != ru`) instead of marking 404 as healthy!
    if (proxyId && GOOGLE_AI_HOSTS.has(hostLower)) {
      const proxy = await this.getProxyById(proxyId)
      if (proxy) {
        const geo = await this.probeProxyGoogleGeo(proxy, 4500)
        const result: DomainVerification = {
          ok: geo.ok,
          statusCode: geo.ok ? 200 : geo.blocked ? 451 : 0,
          latencyMs: geo.latencyMs,
          checkedAt: new Date().toISOString(),
          blockedReason: geo.ok ? undefined : geo.error || "Google GeoIP check failed",
        }
        const outcomePayload = {
          ok: geo.ok,
          statusCode: result.statusCode,
          latencyMs: geo.latencyMs,
          blocked: geo.blocked,
          error: result.blockedReason,
          domainOnly: true,
          domainCooldownSec: geo.blocked ? 1800 : 120,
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
          blocked: isGeoBlocked,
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
          error: message,
        })
      }
      return result
    }
  }

  async runCanarySweep(): Promise<Array<{ proxyId: string; domain: string; result: DomainVerification }>> {
    const proxies = (await this.listProxies()).filter((p) => p.enabled)
    const rules = (await this.listBypassRules()).filter((r) => r.enabled && r.canaryUrl)
    const results: Array<{ proxyId: string; domain: string; result: DomainVerification }> = []

    for (const proxy of proxies.slice(0, 12)) {
      if (isSingboxProtocol(proxy.protocol) && !this.singbox.getStatus().running) continue
      for (const rule of rules.slice(0, 6)) {
        const result = await this.probeProxyCanary(proxy.id, rule.canaryUrl)
        results.push({ proxyId: proxy.id, domain: rule.domainPattern, result })
      }
    }
    return results
  }
}
