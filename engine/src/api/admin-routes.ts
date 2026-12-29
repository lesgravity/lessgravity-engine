import { randomBytes, randomUUID } from "node:crypto"
import { isIP } from "node:net"
import type { FastifyInstance } from "fastify"
import type { PcBridgeHub } from "../agent/pc-bridge.js"
import type { AgentSessionRunner } from "../agent/runner.js"
import type { EngineEnv } from "../config/env.js"
import { ENGINE_VERSION } from "../config/version.js"
import {
  DEFAULT_USER_QUOTAS,
  normalizeUserQuotas,
  type EngineDatabase,
  type ServerSettings,
  type UserAgentPreferences,
  type UserQuotas,
} from "../db/database.js"
import type { EventBus } from "../events/bus.js"
import { validateTunnelTarget, type ProxyManager } from "../network/proxy-manager.js"
import type { AccountManager } from "../providers/accounts.js"
import { canonicalModelKey, cleanBaseDisplayName, parseEffortVariant } from "../providers/antigravity-client.js"
import { BUILTIN_MODEL_CATALOG, PROVIDER_META } from "../providers/catalog.js"
import {
  discoverLocalApiServers,
  isLocalOrLanUrl,
  localEndpointEquivalenceKey,
  normalizeLocalOpenAiBaseUrl,
  type DiscoveredLocalApiServer,
  type LocalApiSoftware,
} from "../providers/local-api-discovery.js"
import type { OAuthManager } from "../providers/oauth.js"
import { pricingRegistry } from "../providers/pricing.js"
import type { GatewayRouter } from "../providers/router.js"
import type { AccountTier, ProviderId } from "../providers/types.js"
import type { AuthContext, AuthService } from "../security/auth.js"
import { generateId, generateUserApiKey } from "../security/crypto.js"

function generateDefaultApiKeyName(): string {
  return randomUUID().slice(0, 8)
}

function escapeHtml(input: string): string {
  return String(input)
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;")
    .replace(/'/g, "&#39;")
}

function decodeMappedIpv4FromIpv6(host: string): string | null {
  const lower = host.toLowerCase()
  if (!lower.startsWith("::ffff:")) return null
  const rest = lower.slice(7)
  if (isIP(rest) === 4) return rest
  const hexMatch = /^([0-9a-f]{1,4}):([0-9a-f]{1,4})$/.exec(rest)
  if (!hexMatch) return null
  const hi = parseInt(hexMatch[1], 16)
  const lo = parseInt(hexMatch[2], 16)
  return `${(hi >> 8) & 0xff}.${hi & 0xff}.${(lo >> 8) & 0xff}.${lo & 0xff}`
}

function isIpv4CloudMetadata(ip: string): boolean {
  const parts = ip.split(".").map((x) => Number(x))
  return parts.length === 4 && parts[0] === 169 && parts[1] === 254
}

function isIpv4PrivateOrLocal(ip: string): boolean {
  const parts = ip.split(".").map((x) => Number(x))
  if (parts.length !== 4 || parts.some((n) => !Number.isInteger(n) || n < 0 || n > 255)) return true
  const [a, b] = parts
  if (a === 0 || a === 10 || a === 127) return true
  if (a === 169 && b === 254) return true
  if (a === 172 && b >= 16 && b <= 31) return true
  if (a === 192 && b === 168) return true
  if (a === 100 && b >= 64 && b <= 127) return true
  if (a >= 224) return true
  return false
}

function validateProbeCanaryUrl(
  rawUrl: string,
  isAdmin: boolean
): { ok: true; url: URL } | { ok: false; message: string } {
  let parsed: URL
  try {
    parsed = new URL(String(rawUrl || "").trim())
  } catch {
    return { ok: false, message: "Malformed canaryUrl" }
  }
  if (parsed.protocol !== "http:" && parsed.protocol !== "https:") {
    return { ok: false, message: "Only http:// and https:// canaryUrl protocols are allowed" }
  }
  const host = parsed.hostname.toLowerCase().replace(/^\[|\]$/g, "")
  if (!host) {
    return { ok: false, message: "Invalid canaryUrl hostname" }
  }

  const mappedV4 = decodeMappedIpv4FromIpv6(host)

  // Unconditionally block cloud metadata endpoints (AWS/GCP/Azure IMDS / link-local 169.254.0.0/16)
  if (
    host === "metadata.google.internal" ||
    host === "metadata.goog" ||
    host === "fd00:ec2::254" ||
    (isIP(host) === 4 && isIpv4CloudMetadata(host)) ||
    (mappedV4 !== null && isIpv4CloudMetadata(mappedV4))
  ) {
    return { ok: false, message: "Blocked cloud metadata canaryUrl host (SSRF protection)" }
  }

  if (!isAdmin) {
    if (
      host === "localhost" ||
      host.endsWith(".localhost") ||
      host.endsWith(".local") ||
      host.endsWith(".internal") ||
      host === "host.docker.internal"
    ) {
      return { ok: false, message: "Blocked private/local canaryUrl host (SSRF protection)" }
    }
    if (isIP(host) === 4 && isIpv4PrivateOrLocal(host)) {
      return { ok: false, message: "Blocked private/loopback IP canaryUrl (SSRF protection)" }
    }
    if (isIP(host) === 6) {
      if (
        host === "::1" ||
        host === "::" ||
        host.startsWith("fe80:") ||
        host.startsWith("fc") ||
        host.startsWith("fd") ||
        (mappedV4 !== null && isIpv4PrivateOrLocal(mappedV4))
      ) {
        return { ok: false, message: "Blocked private/loopback IPv6 canaryUrl (SSRF protection)" }
      }
    }
  }

  return { ok: true, url: parsed }
}

export function registerAdminAndManagementRoutes(
  app: FastifyInstance,
  deps: {
    env: EngineEnv
    database: EngineDatabase
    authService: AuthService
    accounts: AccountManager
    oauth: OAuthManager
    proxies: ProxyManager
    router: GatewayRouter
    pcBridge: PcBridgeHub
    sessions: AgentSessionRunner
    bus: EventBus
  }
): void {
  const { env, database, authService, accounts, oauth, proxies, router, pcBridge, sessions, bus } = deps

  type AccountRow = Awaited<ReturnType<AccountManager["listVisibleAccounts"]>>[number]

  async function sanitizeAccountForActor(acc: AccountRow, actorAuth: AuthContext) {
    const sanitized = await accounts.sanitize(acc)
    if (actorAuth.role === "admin" || acc.ownerUserId === actorAuth.userId) {
      return sanitized
    }
    return {
      ...sanitized,
      label: `Общий аккаунт (${sanitized.provider})`,
      email: "",
      stickyProxyId: null,
      stickyProxyName: null,
      stickyCountry: null,
      stickyCountryLocked: false,
      proxyMode: "auto" as const,
      proxyId: null,
      lastError: sanitized.lastError ? "Ошибка провайдера" : "",
      credentialSummary: {
        hasApiKey: false,
        hasAccessToken: false,
        hasRefreshToken: false,
        expiresAt: null,
        baseUrl: "",
        projectId: "",
        secretHint: "",
      },
    }
  }

  async function validateProxyAssignment(
    proxyId: unknown,
    actorAuth: AuthContext
  ): Promise<{ ok: true; proxyId: string | null } | { ok: false; status: number; message: string }> {
    const clean = typeof proxyId === "string" ? proxyId.trim() : ""
    if (!clean) return { ok: true, proxyId: null }
    if (clean === "direct") {
      return { ok: true, proxyId: null }
    }
    const existingProxy = await proxies.getProxyById(clean)
    if (!existingProxy) {
      return { ok: false, status: 404, message: `Proxy '${clean}' not found` }
    }
    if (actorAuth.role !== "admin" && existingProxy.ownerUserId !== actorAuth.userId) {
      return {
        ok: false,
        status: 403,
        message: "Forbidden: cannot bind global or another user's proxy",
      }
    }
    return { ok: true, proxyId: existingProxy.id }
  }

  // --- Auth Identity & Capabilities ---
  app.get("/api/auth/me", { preHandler: authService.requireAuth }, async (req) => {
    const auth = req.auth!
    const settings = database.getSettings()
    const onlinePcs = auth.quotas.canUsePcBridge
      ? pcBridge.getClientsForUser(auth.userId).filter((c) => c.userId === auth.userId)
      : []
    const pcOnline = onlinePcs.length > 0
    return {
      user: {
        id: auth.userId,
        username: auth.username,
        displayName: auth.displayName,
        role: auth.role,
        isMasterAdmin: auth.isMasterAdmin,
        apiKeyExpiresAt: auth.apiKeyExpiresAt ?? null,
        scopes: auth.scopes,
        quotas: normalizeUserQuotas(auth.quotas),
        onlinePcs,
      },
      server: {
        name: settings.serverName,
        version: ENGINE_VERSION,
        allowPcBridge: settings.allowPcBridge !== false,
        ...(auth.role === "admin"
          ? {
              database: database.getBackendInfo(),
              isLocalDeploy: env.isLocalDeploy,
              adminKeySource: env.adminKeySource,
              singbox: {
                available: proxies.singbox.getStatus().available,
                running: proxies.singbox.getStatus().running,
              },
            }
          : {}),
        agentCore: await sessions.getRuntimeTelemetry(
          auth.role === "admin" ? undefined : auth.userId
        ),
        pcOnline,
      },
    }
  })

  // --- Live FX Rates & Pricing Metadata ---
  app.get("/api/pricing/fx", { preHandler: authService.requireAuth }, async () => {
    return pricingRegistry.getFxRates()
  })

  // Helper: allows Admin to inspect any specific user's Dashboard / Quota telemetry via `?userId=<id>`
  const resolveInspectionScope = async (
    callerAuth: AuthContext,
    requestedUserId?: string
  ): Promise<{
    targetAuth: AuthContext
    strictLogUserId: string | null
    inspectedUser: { id: string; username: string; displayName: string; role: "admin" | "user" } | null
  }> => {
    const cleanTargetId = typeof requestedUserId === "string" ? requestedUserId.trim() : ""
    if (callerAuth.role === "admin" && cleanTargetId) {
      const row = await database.queryOne<{
        id: string
        username: string
        display_name: string
        role: string
        quotas_json: string
      }>("SELECT id, username, display_name, role, quotas_json FROM users WHERE id = ?", [cleanTargetId])
      if (row) {
        let quotas = DEFAULT_USER_QUOTAS
        try {
          quotas = { ...DEFAULT_USER_QUOTAS, ...JSON.parse(row.quotas_json || "{}") }
        } catch {
          // keep default
        }
        const targetRole: "admin" | "user" = row.role === "admin" ? "admin" : "user"
        const targetAuth: AuthContext = {
          userId: row.id,
          username: row.username,
          displayName: row.display_name || row.username,
          role: targetRole,
          isMasterAdmin: row.id === "admin",
          apiKeyId: null,
          scopes: ["*"],
          quotas,
        }
        return {
          targetAuth,
          strictLogUserId: row.id,
          inspectedUser: {
            id: row.id,
            username: row.username,
            displayName: row.display_name || row.username,
            role: targetRole,
          },
        }
      }
    }
    return {
      targetAuth: callerAuth,
      strictLogUserId: callerAuth.role === "admin" ? null : callerAuth.userId,
      inspectedUser: null,
    }
  }

  // --- Dashboard Overview (supports admin `?userId=<id>` per-user inspection!) ---
  app.get("/api/dashboard/overview", { preHandler: authService.requireAuth }, async (req) => {
    const query = (req.query || {}) as { userId?: string }
    const { targetAuth: auth, strictLogUserId, inspectedUser } = await resolveInspectionScope(
      req.auth!,
      query.userId
    )
    const callerIsAdmin = req.auth!.role === "admin"
    const visibleAccounts = await accounts.listVisibleAccounts(auth)
    const models = await router.getUnifiedModelCatalog(auth)
    const visibleProxies = callerIsAdmin
      ? await proxies.listProxies(strictLogUserId ? strictLogUserId : undefined, true)
      : auth.quotas.canManageOwnProxies
        ? await proxies.listProxies(auth.userId, false)
        : []
    const bestAccount = accounts.recommendBestAccount(visibleAccounts)

    // Group average quotas / API billing stats by provider
    const providerStats: Record<
      string,
      {
        total: number
        healthy: number
        rateLimited: number
        forbidden: number
        avgQuotaPct: number | null
        totalTokens: number
        isApiOnly: boolean
        balanceAmount: number | null
        balanceCurrency: string | null
        spentUsd: number
        spent24hUsd: number
        spentNative: number
        spent24hNative: number
        apiObservedSpentNative: number
        _subCount: number
        _subQuotaSum: number
      }
    > = {}

    for (const acc of visibleAccounts) {
      const sanitized = await accounts.sanitize(acc)
      const isApi = acc.authType === "api_key" || acc.authType === "relay"
      const bucket = providerStats[acc.provider] || {
        total: 0,
        healthy: 0,
        rateLimited: 0,
        forbidden: 0,
        avgQuotaPct: null,
        totalTokens: 0,
        isApiOnly: true,
        balanceAmount: null,
        balanceCurrency: null,
        spentUsd: 0,
        spent24hUsd: 0,
        spentNative: 0,
        spent24hNative: 0,
        apiObservedSpentNative: 0,
        _subCount: 0,
        _subQuotaSum: 0,
      }
      bucket.total++
      if (acc.healthStatus === "healthy") bucket.healthy++
      if (acc.healthStatus === "rate_limited") bucket.rateLimited++
      if (acc.healthStatus === "forbidden_403") bucket.forbidden++
      if (!isApi) {
        bucket.isApiOnly = false
        bucket._subCount++
        bucket._subQuotaSum += acc.quota.overallRemainingPct ?? 100
      } else if (sanitized.billing) {
        const cur = sanitized.billing.balanceCurrency || "USD"
        bucket.spentUsd += sanitized.billing.spentUsd ?? 0
        bucket.spent24hUsd += sanitized.billing.spent24hUsd ?? 0
        if (!bucket.balanceCurrency) bucket.balanceCurrency = cur
        if (bucket.balanceCurrency === cur) {
          bucket.spentNative += sanitized.billing.spentNative ?? sanitized.billing.spentUsd ?? 0
          bucket.spent24hNative += sanitized.billing.spent24hNative ?? sanitized.billing.spent24hUsd ?? 0
          bucket.apiObservedSpentNative += sanitized.billing.apiObservedSpentNative ?? 0
        }
        if (typeof sanitized.billing.balanceAmount === "number") {
          if (bucket.balanceAmount === null) {
            bucket.balanceAmount = sanitized.billing.balanceAmount
            bucket.balanceCurrency = cur
          } else if (bucket.balanceCurrency === cur) {
            bucket.balanceAmount = Number((bucket.balanceAmount + sanitized.billing.balanceAmount).toFixed(4))
          }
        }
      }
      bucket.totalTokens += acc.totalTokens
      providerStats[acc.provider] = bucket
    }
    const cleanProviderStats: Record<
      string,
      {
        total: number
        healthy: number
        rateLimited: number
        forbidden: number
        avgQuotaPct: number | null
        totalTokens: number
        isApiOnly: boolean
        balanceAmount: number | null
        balanceCurrency: string | null
        spentUsd: number
        spent24hUsd: number
        spentNative: number
        spent24hNative: number
        apiObservedSpentNative: number
      }
    > = {}
    for (const [provider, p] of Object.entries(providerStats)) {
      cleanProviderStats[provider] = {
        total: p.total,
        healthy: p.healthy,
        rateLimited: p.rateLimited,
        forbidden: p.forbidden,
        avgQuotaPct: p._subCount > 0 ? Math.round(p._subQuotaSum / p._subCount) : null,
        totalTokens: p.totalTokens,
        isApiOnly: p.isApiOnly,
        balanceAmount: p.balanceAmount,
        balanceCurrency: p.balanceCurrency,
        spentUsd: Number(p.spentUsd.toFixed(6)),
        spent24hUsd: Number(p.spent24hUsd.toFixed(6)),
        spentNative: Number(p.spentNative.toFixed(6)),
        spent24hNative: Number(p.spent24hNative.toFixed(6)),
        apiObservedSpentNative: Number(p.apiObservedSpentNative.toFixed(6)),
      }
    }

    const since24h = new Date(Date.now() - 24 * 3600 * 1000).toISOString()
    const stats24h =
      !strictLogUserId
        ? await database.queryOne<Record<string, number>>(
            `SELECT
              COUNT(*) as requests,
              SUM(CASE WHEN status_code >= 200 AND status_code < 300 THEN 1 ELSE 0 END) as successes,
              COALESCE(SUM(input_tokens), 0) as input_tokens,
              COALESCE(SUM(output_tokens), 0) as output_tokens,
              COALESCE(SUM(cached_tokens), 0) as cached_tokens,
              COALESCE(SUM(estimated_cost_usd), 0) as cost_usd,
              COALESCE(AVG(latency_ms), 0) as avg_latency_ms
             FROM request_logs WHERE timestamp >= ?`,
            [since24h]
          )
        : await database.queryOne<Record<string, number>>(
            `SELECT
              COUNT(*) as requests,
              SUM(CASE WHEN status_code >= 200 AND status_code < 300 THEN 1 ELSE 0 END) as successes,
              COALESCE(SUM(input_tokens), 0) as input_tokens,
              COALESCE(SUM(output_tokens), 0) as output_tokens,
              COALESCE(SUM(cached_tokens), 0) as cached_tokens,
              COALESCE(SUM(estimated_cost_usd), 0) as cost_usd,
              COALESCE(AVG(latency_ms), 0) as avg_latency_ms
             FROM request_logs WHERE user_id = ? AND timestamp >= ?`,
            [strictLogUserId, since24h]
          )

    return {
      ...(inspectedUser ? { inspectedUser } : {}),
      summary: {
        totalAccounts: visibleAccounts.length,
        healthyAccounts: visibleAccounts.filter((a) => a.enabled && a.healthStatus === "healthy").length,
        rateLimitedAccounts: visibleAccounts.filter((a) => a.healthStatus === "rate_limited").length,
        forbiddenAccounts: visibleAccounts.filter((a) => a.healthStatus === "forbidden_403").length,
        totalModels: models.length,
        totalProxies: visibleProxies.length,
        healthyProxies: visibleProxies.filter((p) => p.healthStatus === "healthy").length,
        pcOnline: pcBridge.isPcOnlineForUser(auth.userId),
        pendingPcApprovals: (await pcBridge.listApprovals(auth.userId, auth.role === "admin", "pending")).length,
      },
      bestRecommendedAccount: bestAccount
        ? await sanitizeAccountForActor(bestAccount, req.auth!)
        : null,
      providerStats: cleanProviderStats,
      stats24h: {
        requests: Number(stats24h?.requests || 0),
        successes: Number(stats24h?.successes || 0),
        inputTokens: Number(stats24h?.input_tokens || 0),
        outputTokens: Number(stats24h?.output_tokens || 0),
        cachedTokens: Number(stats24h?.cached_tokens || 0),
        costUsd: Number(Number(stats24h?.cost_usd || 0).toFixed(3)),
        costUsdExact: Number(Number(stats24h?.cost_usd || 0).toFixed(6)),
        avgLatencyMs: Math.round(Number(stats24h?.avg_latency_ms || 0)),
      },
      fxRates: pricingRegistry.getFxRates(),
      ...(req.auth!.role === "admin" ? { singbox: proxies.singbox.getStatus() } : {}),
      agentCore: await sessions.getRuntimeTelemetry(
        strictLogUserId ?? (req.auth!.role === "admin" ? undefined : auth.userId)
      ),
    }
  })

  // --- Provider Metadata & Builtin Catalog ---
  app.get("/api/providers/meta", { preHandler: authService.requireAuth }, async () => {
    return { providers: PROVIDER_META, builtinModels: BUILTIN_MODEL_CATALOG }
  })

  // --- Accounts CRUD + OAuth + Quota Refresh + Batch Import/Export ---
  app.get("/api/accounts", { preHandler: authService.requireAuth }, async (req) => {
    const visible = await accounts.listVisibleAccounts(req.auth!)
    const best = accounts.recommendBestAccount(visible)
    return {
      accounts: await Promise.all(visible.map((a) => sanitizeAccountForActor(a, req.auth!))),
      recommendedId: best?.id || null,
    }
  })

  /**
   * Rich quota & usage statistics per account — the same depth the session resources modal shows,
   * aggregated from request_logs (24h / 7d / lifetime) plus live quota windows.
   */
  app.get("/api/accounts/stats", { preHandler: authService.requireAuth }, async (req) => {
    const query = (req.query || {}) as { userId?: string }
    const { targetAuth: auth, strictLogUserId } = await resolveInspectionScope(req.auth!, query.userId)
    const visible = await accounts.listVisibleAccounts(auth)
    const now = Date.now()
    const since24h = new Date(now - 24 * 3600_000).toISOString()
    const since7d = new Date(now - 7 * 86400_000).toISOString()
    const since14d = new Date(now - 14 * 86400_000).toISOString()
    const userFilter = strictLogUserId ? " AND user_id = ?" : ""
    const withUser = (...args: string[]) => (strictLogUserId ? [...args, strictLogUserId] : args)

    interface AggRow {
      account_id: string
      requests: number
      input_tokens: number
      output_tokens: number
      cached_tokens: number
      cost_usd: number
      cost_native: number
      errors: number
      avg_latency: number
      max_latency: number
      first_at?: string | null
      last_at: string | null
    }
    const AGG_SQL = `SELECT account_id,
        COUNT(*) as requests,
        COALESCE(SUM(input_tokens), 0) as input_tokens,
        COALESCE(SUM(output_tokens), 0) as output_tokens,
        COALESCE(SUM(cached_tokens), 0) as cached_tokens,
        COALESCE(SUM(estimated_cost_usd), 0) as cost_usd,
        COALESCE(SUM(cost_native), 0) as cost_native,
        COALESCE(SUM(CASE WHEN status_code >= 400 THEN 1 ELSE 0 END), 0) as errors,
        COALESCE(AVG(latency_ms), 0) as avg_latency,
        COALESCE(MAX(latency_ms), 0) as max_latency,
        MAX(timestamp) as last_at
      FROM request_logs
      WHERE account_id IS NOT NULL AND timestamp >= ?${userFilter}
      GROUP BY account_id`

    const AGG_ALL_SQL = `SELECT account_id,
        COUNT(*) as requests,
        COALESCE(SUM(input_tokens), 0) as input_tokens,
        COALESCE(SUM(output_tokens), 0) as output_tokens,
        COALESCE(SUM(cached_tokens), 0) as cached_tokens,
        COALESCE(SUM(estimated_cost_usd), 0) as cost_usd,
        COALESCE(SUM(cost_native), 0) as cost_native,
        COALESCE(SUM(CASE WHEN status_code >= 400 THEN 1 ELSE 0 END), 0) as errors,
        COALESCE(AVG(latency_ms), 0) as avg_latency,
        COALESCE(MAX(latency_ms), 0) as max_latency,
        MIN(timestamp) as first_at,
        MAX(timestamp) as last_at
      FROM request_logs
      WHERE account_id IS NOT NULL${userFilter}
      GROUP BY account_id`

    const agg24 = await database.query<AggRow>(AGG_SQL, withUser(since24h))
    const agg7d = await database.query<AggRow>(AGG_SQL, withUser(since7d))
    const aggAll = await database.query<AggRow>(AGG_ALL_SQL, withUser())
    const by24h = new Map(agg24.map((row) => [row.account_id, row]))
    const by7d = new Map(agg7d.map((row) => [row.account_id, row]))
    const byAll = new Map(aggAll.map((row) => [row.account_id, row]))

    const seriesRows = await database.query<{
      account_id: string
      day: string
      requests: number
      tokens: number
      cost_usd: number
      errors: number
    }>(
      `SELECT account_id,
          substr(timestamp, 1, 10) as day,
          COUNT(*) as requests,
          COALESCE(SUM(input_tokens + output_tokens), 0) as tokens,
          COALESCE(SUM(estimated_cost_usd), 0) as cost_usd,
          COALESCE(SUM(CASE WHEN status_code >= 400 THEN 1 ELSE 0 END), 0) as errors
       FROM request_logs
       WHERE account_id IS NOT NULL AND timestamp >= ?${userFilter}
       GROUP BY account_id, day
       ORDER BY day ASC`,
      withUser(since7d)
    )

    const seriesByAccount = new Map<
      string,
      Array<{ day: string; requests: number; tokens: number; costUsd: number; errors: number }>
    >()
    for (const row of seriesRows) {
      const list = seriesByAccount.get(row.account_id) || []
      list.push({
        day: row.day,
        requests: Number(row.requests) || 0,
        tokens: Number(row.tokens) || 0,
        costUsd: Number(row.cost_usd) || 0,
        errors: Number(row.errors) || 0,
      })
      seriesByAccount.set(row.account_id, list)
    }

    // 24h hourly series (zero-filled for continuous SVG charts)
    const rawHourly = await database.query<{
      hour_key: string
      requests: number
      input_tokens: number
      output_tokens: number
      cached_tokens: number
      cost_usd: number
      errors: number
      avg_latency: number
    }>(
      `SELECT substr(timestamp, 1, 13) as hour_key,
          COUNT(*) as requests,
          COALESCE(SUM(input_tokens), 0) as input_tokens,
          COALESCE(SUM(output_tokens), 0) as output_tokens,
          COALESCE(SUM(cached_tokens), 0) as cached_tokens,
          COALESCE(SUM(estimated_cost_usd), 0) as cost_usd,
          COALESCE(SUM(CASE WHEN status_code >= 400 THEN 1 ELSE 0 END), 0) as errors,
          COALESCE(AVG(latency_ms), 0) as avg_latency
       FROM request_logs
       WHERE timestamp >= ?${userFilter}
       GROUP BY hour_key
       ORDER BY hour_key ASC`,
      withUser(since24h)
    )
    const hourlyMap = new Map(rawHourly.map((r) => [r.hour_key, r]))
    const hourly24h: Array<{
      hour: string
      label: string
      requests: number
      inputTokens: number
      outputTokens: number
      cachedTokens: number
      tokens: number
      costUsd: number
      errors: number
      avgLatencyMs: number
    }> = []
    for (let i = 23; i >= 0; i--) {
      const d = new Date(now - i * 3600_000)
      const key = d.toISOString().slice(0, 13)
      const label = `${String(d.getHours()).padStart(2, "0")}:00`
      const r = hourlyMap.get(key)
      const inTok = Number(r?.input_tokens) || 0
      const outTok = Number(r?.output_tokens) || 0
      hourly24h.push({
        hour: key,
        label,
        requests: Number(r?.requests) || 0,
        inputTokens: inTok,
        outputTokens: outTok,
        cachedTokens: Number(r?.cached_tokens) || 0,
        tokens: inTok + outTok,
        costUsd: Number(r?.cost_usd) || 0,
        errors: Number(r?.errors) || 0,
        avgLatencyMs: Math.round(Number(r?.avg_latency) || 0),
      })
    }

    // 14d daily series (zero-filled for continuous SVG charts)
    const rawDaily = await database.query<{
      day_key: string
      requests: number
      input_tokens: number
      output_tokens: number
      cached_tokens: number
      cost_usd: number
      errors: number
      avg_latency: number
    }>(
      `SELECT substr(timestamp, 1, 10) as day_key,
          COUNT(*) as requests,
          COALESCE(SUM(input_tokens), 0) as input_tokens,
          COALESCE(SUM(output_tokens), 0) as output_tokens,
          COALESCE(SUM(cached_tokens), 0) as cached_tokens,
          COALESCE(SUM(estimated_cost_usd), 0) as cost_usd,
          COALESCE(SUM(CASE WHEN status_code >= 400 THEN 1 ELSE 0 END), 0) as errors,
          COALESCE(AVG(latency_ms), 0) as avg_latency
       FROM request_logs
       WHERE timestamp >= ?${userFilter}
       GROUP BY day_key
       ORDER BY day_key ASC`,
      withUser(since14d)
    )
    const dailyMap = new Map(rawDaily.map((r) => [r.day_key, r]))
    const daily14d: Array<{
      day: string
      label: string
      requests: number
      inputTokens: number
      outputTokens: number
      cachedTokens: number
      tokens: number
      costUsd: number
      errors: number
      avgLatencyMs: number
    }> = []
    for (let i = 13; i >= 0; i--) {
      const d = new Date(now - i * 86400_000)
      const key = d.toISOString().slice(0, 10)
      const label = `${key.slice(8, 10)}.${key.slice(5, 7)}`
      const r = dailyMap.get(key)
      const inTok = Number(r?.input_tokens) || 0
      const outTok = Number(r?.output_tokens) || 0
      daily14d.push({
        day: key,
        label,
        requests: Number(r?.requests) || 0,
        inputTokens: inTok,
        outputTokens: outTok,
        cachedTokens: Number(r?.cached_tokens) || 0,
        tokens: inTok + outTok,
        costUsd: Number(r?.cost_usd) || 0,
        errors: Number(r?.errors) || 0,
        avgLatencyMs: Math.round(Number(r?.avg_latency) || 0),
      })
    }

    const rawAllTimeSummary = await database.query<{
      requests: number
      input_tokens: number
      output_tokens: number
      cached_tokens: number
      cost_usd: number
      errors: number
      avg_latency: number
      first_at: string | null
    }>(
      `SELECT COUNT(*) as requests,
          COALESCE(SUM(input_tokens), 0) as input_tokens,
          COALESCE(SUM(output_tokens), 0) as output_tokens,
          COALESCE(SUM(cached_tokens), 0) as cached_tokens,
          COALESCE(SUM(estimated_cost_usd), 0) as cost_usd,
          COALESCE(SUM(CASE WHEN status_code >= 400 THEN 1 ELSE 0 END), 0) as errors,
          COALESCE(AVG(latency_ms), 0) as avg_latency,
          MIN(timestamp) as first_at
       FROM request_logs
       WHERE 1=1${userFilter}`,
      withUser()
    )
    const allTimeSummaryRow = rawAllTimeSummary[0]

    const rawAllTimeDaily = await database.query<{
      day_key: string
      requests: number
      input_tokens: number
      output_tokens: number
      cached_tokens: number
      cost_usd: number
      errors: number
      avg_latency: number
    }>(
      `SELECT substr(timestamp, 1, 10) as day_key,
          COUNT(*) as requests,
          COALESCE(SUM(input_tokens), 0) as input_tokens,
          COALESCE(SUM(output_tokens), 0) as output_tokens,
          COALESCE(SUM(cached_tokens), 0) as cached_tokens,
          COALESCE(SUM(estimated_cost_usd), 0) as cost_usd,
          COALESCE(SUM(CASE WHEN status_code >= 400 THEN 1 ELSE 0 END), 0) as errors,
          COALESCE(AVG(latency_ms), 0) as avg_latency
       FROM request_logs
       WHERE 1=1${userFilter}
       GROUP BY day_key
       ORDER BY day_key ASC`,
      withUser()
    )
    const allTimeSeries: Array<{
      day: string
      label: string
      requests: number
      inputTokens: number
      outputTokens: number
      cachedTokens: number
      tokens: number
      costUsd: number
      errors: number
      avgLatencyMs: number
    }> = []
    if (rawAllTimeDaily.length > 0) {
      const allDailyMap = new Map(rawAllTimeDaily.map((row) => [row.day_key, row]))
      const firstDayKey = rawAllTimeDaily[0].day_key
      const todayKey = new Date(now).toISOString().slice(0, 10)
      const firstDayMs = Date.parse(`${firstDayKey}T00:00:00.000Z`)
      const todayMs = Date.parse(`${todayKey}T00:00:00.000Z`)
      const totalSpanDays =
        Number.isFinite(firstDayMs) && Number.isFinite(todayMs) && todayMs >= firstDayMs
          ? Math.floor((todayMs - firstDayMs) / 86400_000) + 1
          : rawAllTimeDaily.length

      if (totalSpanDays <= 31 && Number.isFinite(firstDayMs)) {
        for (let offset = 0; offset < totalSpanDays; offset++) {
          const dayDate = new Date(firstDayMs + offset * 86400_000)
          const dayKey = dayDate.toISOString().slice(0, 10)
          const row = allDailyMap.get(dayKey)
          const inTok = Number(row?.input_tokens) || 0
          const outTok = Number(row?.output_tokens) || 0
          allTimeSeries.push({
            day: dayKey,
            label: `${dayKey.slice(8, 10)}.${dayKey.slice(5, 7)}`,
            requests: Number(row?.requests) || 0,
            inputTokens: inTok,
            outputTokens: outTok,
            cachedTokens: Number(row?.cached_tokens) || 0,
            tokens: inTok + outTok,
            costUsd: Number(row?.cost_usd) || 0,
            errors: Number(row?.errors) || 0,
            avgLatencyMs: Math.round(Number(row?.avg_latency) || 0),
          })
        }
      } else if (totalSpanDays <= 180 && Number.isFinite(firstDayMs)) {
        const bucketDays = Math.max(2, Math.ceil(totalSpanDays / 26))
        for (let startOffset = 0; startOffset < totalSpanDays; startOffset += bucketDays) {
          const endOffset = Math.min(totalSpanDays - 1, startOffset + bucketDays - 1)
          const startDate = new Date(firstDayMs + startOffset * 86400_000)
          const startKey = startDate.toISOString().slice(0, 10)
          let requests = 0
          let inputTokens = 0
          let outputTokens = 0
          let cachedTokens = 0
          let costUsd = 0
          let errors = 0
          let latWeighted = 0
          let latReqs = 0
          for (let offset = startOffset; offset <= endOffset; offset++) {
            const key = new Date(firstDayMs + offset * 86400_000).toISOString().slice(0, 10)
            const row = allDailyMap.get(key)
            if (!row) continue
            const rowReqs = Number(row.requests) || 0
            requests += rowReqs
            inputTokens += Number(row.input_tokens) || 0
            outputTokens += Number(row.output_tokens) || 0
            cachedTokens += Number(row.cached_tokens) || 0
            costUsd += Number(row.cost_usd) || 0
            errors += Number(row.errors) || 0
            const rowLat = Number(row.avg_latency) || 0
            if (rowReqs > 0 && rowLat > 0) {
              latWeighted += rowLat * rowReqs
              latReqs += rowReqs
            }
          }
          allTimeSeries.push({
            day: startKey,
            label: `${startKey.slice(8, 10)}.${startKey.slice(5, 7)}`,
            requests,
            inputTokens,
            outputTokens,
            cachedTokens,
            tokens: inputTokens + outputTokens,
            costUsd,
            errors,
            avgLatencyMs: latReqs > 0 ? Math.round(latWeighted / latReqs) : 0,
          })
        }
      } else {
        const monthMap = new Map<
          string,
          {
            requests: number
            inputTokens: number
            outputTokens: number
            cachedTokens: number
            costUsd: number
            errors: number
            latWeighted: number
            latReqs: number
          }
        >()
        for (const row of rawAllTimeDaily) {
          const monthKey = row.day_key.slice(0, 7)
          const bucket = monthMap.get(monthKey) || {
            requests: 0,
            inputTokens: 0,
            outputTokens: 0,
            cachedTokens: 0,
            costUsd: 0,
            errors: 0,
            latWeighted: 0,
            latReqs: 0,
          }
          const rowReqs = Number(row.requests) || 0
          bucket.requests += rowReqs
          bucket.inputTokens += Number(row.input_tokens) || 0
          bucket.outputTokens += Number(row.output_tokens) || 0
          bucket.cachedTokens += Number(row.cached_tokens) || 0
          bucket.costUsd += Number(row.cost_usd) || 0
          bucket.errors += Number(row.errors) || 0
          const rowLat = Number(row.avg_latency) || 0
          if (rowReqs > 0 && rowLat > 0) {
            bucket.latWeighted += rowLat * rowReqs
            bucket.latReqs += rowReqs
          }
          monthMap.set(monthKey, bucket)
        }
        for (const [monthKey, bucket] of Array.from(monthMap.entries()).sort(([left], [right]) =>
          left.localeCompare(right)
        )) {
          allTimeSeries.push({
            day: monthKey,
            label: `${monthKey.slice(5, 7)}.${monthKey.slice(2, 4)}`,
            requests: bucket.requests,
            inputTokens: bucket.inputTokens,
            outputTokens: bucket.outputTokens,
            cachedTokens: bucket.cachedTokens,
            tokens: bucket.inputTokens + bucket.outputTokens,
            costUsd: bucket.costUsd,
            errors: bucket.errors,
            avgLatencyMs: bucket.latReqs > 0 ? Math.round(bucket.latWeighted / bucket.latReqs) : 0,
          })
        }
      }
    }

    // Top models breakdown (last 14d + 24h)
    const rawModels = await database.query<{
      model: string
      provider: string
      requests: number
      input_tokens: number
      output_tokens: number
      cached_tokens: number
      cost_usd: number
      avg_latency: number
      requests_24h: number
      tokens_24h: number
      cost_usd_24h: number
    }>(
      `SELECT resolved_model as model,
          provider,
          COUNT(*) as requests,
          COALESCE(SUM(input_tokens), 0) as input_tokens,
          COALESCE(SUM(output_tokens), 0) as output_tokens,
          COALESCE(SUM(cached_tokens), 0) as cached_tokens,
          COALESCE(SUM(estimated_cost_usd), 0) as cost_usd,
          COALESCE(AVG(latency_ms), 0) as avg_latency,
          SUM(CASE WHEN timestamp >= ? THEN 1 ELSE 0 END) as requests_24h,
          COALESCE(SUM(CASE WHEN timestamp >= ? THEN input_tokens + output_tokens ELSE 0 END), 0) as tokens_24h,
          COALESCE(SUM(CASE WHEN timestamp >= ? THEN estimated_cost_usd ELSE 0 END), 0) as cost_usd_24h
       FROM request_logs
       WHERE timestamp >= ?${userFilter}
       GROUP BY resolved_model, provider
       ORDER BY (COALESCE(SUM(input_tokens), 0) + COALESCE(SUM(output_tokens), 0)) DESC
       LIMIT 12`,
      !strictLogUserId
        ? [since24h, since24h, since24h, since14d]
        : [since24h, since24h, since24h, since14d, strictLogUserId]
    )
    const byModel = rawModels.map((r) => ({
      model: r.model,
      provider: r.provider,
      requests: Number(r.requests) || 0,
      inputTokens: Number(r.input_tokens) || 0,
      outputTokens: Number(r.output_tokens) || 0,
      cachedTokens: Number(r.cached_tokens) || 0,
      tokens: (Number(r.input_tokens) || 0) + (Number(r.output_tokens) || 0),
      costUsd: Number(r.cost_usd) || 0,
      avgLatencyMs: Math.round(Number(r.avg_latency) || 0),
      requests24h: Number(r.requests_24h) || 0,
      tokens24h: Number(r.tokens_24h) || 0,
      costUsd24h: Number(r.cost_usd_24h) || 0,
    }))

    const rawModelsAll = await database.query<{
      model: string
      provider: string
      requests: number
      input_tokens: number
      output_tokens: number
      cached_tokens: number
      cost_usd: number
      avg_latency: number
      requests_24h: number
      tokens_24h: number
      cost_usd_24h: number
    }>(
      `SELECT resolved_model as model,
          provider,
          COUNT(*) as requests,
          COALESCE(SUM(input_tokens), 0) as input_tokens,
          COALESCE(SUM(output_tokens), 0) as output_tokens,
          COALESCE(SUM(cached_tokens), 0) as cached_tokens,
          COALESCE(SUM(estimated_cost_usd), 0) as cost_usd,
          COALESCE(AVG(latency_ms), 0) as avg_latency,
          SUM(CASE WHEN timestamp >= ? THEN 1 ELSE 0 END) as requests_24h,
          COALESCE(SUM(CASE WHEN timestamp >= ? THEN input_tokens + output_tokens ELSE 0 END), 0) as tokens_24h,
          COALESCE(SUM(CASE WHEN timestamp >= ? THEN estimated_cost_usd ELSE 0 END), 0) as cost_usd_24h
       FROM request_logs
       WHERE 1=1${userFilter}
       GROUP BY resolved_model, provider
       ORDER BY (COALESCE(SUM(input_tokens), 0) + COALESCE(SUM(output_tokens), 0)) DESC
       LIMIT 12`,
      !strictLogUserId
        ? [since24h, since24h, since24h]
        : [since24h, since24h, since24h, strictLogUserId]
    )
    const byModelAll = rawModelsAll.map((row) => ({
      model: row.model,
      provider: row.provider,
      requests: Number(row.requests) || 0,
      inputTokens: Number(row.input_tokens) || 0,
      outputTokens: Number(row.output_tokens) || 0,
      cachedTokens: Number(row.cached_tokens) || 0,
      tokens: (Number(row.input_tokens) || 0) + (Number(row.output_tokens) || 0),
      costUsd: Number(row.cost_usd) || 0,
      avgLatencyMs: Math.round(Number(row.avg_latency) || 0),
      requests24h: Number(row.requests_24h) || 0,
      tokens24h: Number(row.tokens_24h) || 0,
      costUsd24h: Number(row.cost_usd_24h) || 0,
    }))

    // Cost source transparency breakdown (last 24h & all time)
    const rawCostSources = await database.query<{ src: string; cnt: number }>(
      `SELECT COALESCE(NULLIF(cost_source, ''), 'estimated') as src, COUNT(*) as cnt
       FROM request_logs
       WHERE timestamp >= ?${userFilter}
       GROUP BY src`,
      withUser(since24h)
    )
    const costSourceBreakdown24h: Record<string, number> = {
      subscription: 0,
      api_response: 0,
      api_catalog: 0,
      estimated: 0,
    }
    for (const r of rawCostSources) {
      costSourceBreakdown24h[r.src] = (costSourceBreakdown24h[r.src] || 0) + (Number(r.cnt) || 0)
    }

    const rawCostSourcesAll = await database.query<{ src: string; cnt: number }>(
      `SELECT COALESCE(NULLIF(cost_source, ''), 'estimated') as src, COUNT(*) as cnt
       FROM request_logs
       WHERE 1=1${userFilter}
       GROUP BY src`,
      withUser()
    )
    const costSourceBreakdownAll: Record<string, number> = {
      subscription: 0,
      api_response: 0,
      api_catalog: 0,
      estimated: 0,
    }
    for (const row of rawCostSourcesAll) {
      costSourceBreakdownAll[row.src] = (costSourceBreakdownAll[row.src] || 0) + (Number(row.cnt) || 0)
    }

    const stats = await Promise.all(visible.map(async (acc) => {
      const sanitized = await sanitizeAccountForActor(acc, req.auth!)
      const d24 = by24h.get(acc.id)
      const d7 = by7d.get(acc.id)
      const dAll = byAll.get(acc.id)
      const windows: Array<{
        group: string
        id: string
        label: string
        remainingPct: number
        resetAt: string | null
        unlimited: boolean
        used?: number
        limit?: number
        unit?: string
      }> = []
      for (const group of acc.quota.groups || []) {
        for (const w of group.windows || []) {
          windows.push({
            group: group.displayName,
            id: w.id,
            label: w.label,
            remainingPct: Number(w.remainingPct) || 0,
            resetAt: w.resetAt ?? null,
            unlimited: Boolean(w.unlimited),
            used: w.used,
            limit: w.limit,
            unit: w.unit,
          })
        }
      }
      const requests24h = Number(d24?.requests) || 0
      const errors24h = Number(d24?.errors) || 0
      const nativeCurrency = sanitized.billing?.balanceCurrency || "USD"
      return {
        id: acc.id,
        label: sanitized.label,
        email: sanitized.email,
        provider: acc.provider,
        authType: acc.authType,
        tier: acc.tier,
        enabled: acc.enabled,
        priority: acc.priority,
        healthStatus: acc.healthStatus,
        cooldownUntil: acc.cooldownUntil,
        lastUsedAt: acc.lastUsedAt,
        lastError: sanitized.lastError,
        subscriptionName: sanitized.subscriptionName || null,
        billing: sanitized.billing || null,
        quota: {
          overallRemainingPct: Number(acc.quota.overallRemainingPct ?? 0),
          fiveHourRemainingPct: acc.quota.fiveHourRemainingPct ?? null,
          weeklyRemainingPct: acc.quota.weeklyRemainingPct ?? null,
          resetAt: acc.quota.resetAt ?? null,
          lastCheckedAt: acc.quota.lastCheckedAt ?? null,
          source: acc.quota.source ?? null,
          credits: acc.quota.credits ?? null,
          windows,
          models: Object.entries(acc.quota.perModel || {})
            .slice(0, 24)
            .map(([model, bucket]) => ({
              model,
              remainingPct: Number(bucket?.remainingPct ?? 0),
              resetAt: bucket?.resetAt ?? null,
              usedRequests: bucket?.usedRequests,
              limitRequests: bucket?.limitRequests,
            })),
        },
        stats: {
          requests24h,
          errors24h,
          errorRate24h: requests24h > 0 ? errors24h / requests24h : 0,
          inputTokens24h: Number(d24?.input_tokens) || 0,
          outputTokens24h: Number(d24?.output_tokens) || 0,
          cachedTokens24h: Number(d24?.cached_tokens) || 0,
          tokens24h: (Number(d24?.input_tokens) || 0) + (Number(d24?.output_tokens) || 0),
          costUsd24h: Number(d24?.cost_usd) || 0,
          costNative24h:
            Number(d24?.cost_native) > 0
              ? Number(d24?.cost_native)
              : pricingRegistry.convertCurrency(Number(d24?.cost_usd) || 0, "USD", nativeCurrency),
          costCurrency: nativeCurrency,
          avgLatencyMs: Math.round(Number(d24?.avg_latency) || 0),
          maxLatencyMs: Math.round(Number(d24?.max_latency) || 0),
          lastRequestAt: d24?.last_at ?? null,
          requests7d: Number(d7?.requests) || 0,
          tokens7d: (Number(d7?.input_tokens) || 0) + (Number(d7?.output_tokens) || 0),
          costUsd7d: Number(d7?.cost_usd) || 0,
          costNative7d:
            Number(d7?.cost_native) > 0
              ? Number(d7?.cost_native)
              : pricingRegistry.convertCurrency(Number(d7?.cost_usd) || 0, "USD", nativeCurrency),
          errors7d: Number(d7?.errors) || 0,
          requestsAll: Number(dAll?.requests) || 0,
          inputTokensAll: Number(dAll?.input_tokens) || 0,
          outputTokensAll: Number(dAll?.output_tokens) || 0,
          cachedTokensAll: Number(dAll?.cached_tokens) || 0,
          tokensAll: (Number(dAll?.input_tokens) || 0) + (Number(dAll?.output_tokens) || 0),
          costUsdAll: Number(dAll?.cost_usd) || 0,
          costNativeAll:
            Number(dAll?.cost_native) > 0
              ? Number(dAll?.cost_native)
              : pricingRegistry.convertCurrency(Number(dAll?.cost_usd) || 0, "USD", nativeCurrency),
          errorsAll: Number(dAll?.errors) || 0,
          avgLatencyMsAll: Math.round(Number(dAll?.avg_latency) || 0),
          maxLatencyMsAll: Math.round(Number(dAll?.max_latency) || 0),
          firstRequestAt: dAll?.first_at ?? null,
          totalRequests: acc.totalRequests,
          totalTokens: acc.totalTokens,
          series: seriesByAccount.get(acc.id) || [],
        },
      }
    }))

    // Provider aggregation for Donut / Matrix charts
    const providerMap = new Map<
      string,
      {
        provider: string
        accounts: number
        healthy: number
        rateLimited: number
        forbidden: number
        isApiOnly: boolean
        subCount: number
        subQuotaSum: number
        balanceAmount: number | null
        balanceCurrency: string | null
        spentNative: number
        spent24hNative: number
        requests24h: number
        tokens24h: number
        cachedTokens24h: number
        costUsd24h: number
        requests7d: number
        tokens7d: number
        costUsd7d: number
        requestsAll: number
        tokensAll: number
        cachedTokensAll: number
        costUsdAll: number
      }
    >()
    for (const a of stats) {
      const isApi = a.authType === "api_key" || a.authType === "relay"
      const cur = providerMap.get(a.provider) || {
        provider: a.provider,
        accounts: 0,
        healthy: 0,
        rateLimited: 0,
        forbidden: 0,
        isApiOnly: true,
        subCount: 0,
        subQuotaSum: 0,
        balanceAmount: null,
        balanceCurrency: null,
        spentNative: 0,
        spent24hNative: 0,
        requests24h: 0,
        tokens24h: 0,
        cachedTokens24h: 0,
        costUsd24h: 0,
        requests7d: 0,
        tokens7d: 0,
        costUsd7d: 0,
        requestsAll: 0,
        tokensAll: 0,
        cachedTokensAll: 0,
        costUsdAll: 0,
      }
      cur.accounts += 1
      if (a.healthStatus === "healthy") cur.healthy += 1
      if (a.healthStatus === "rate_limited") cur.rateLimited += 1
      if (a.healthStatus === "forbidden_403") cur.forbidden += 1
      if (!isApi) {
        cur.isApiOnly = false
        cur.subCount += 1
        cur.subQuotaSum += a.quota.overallRemainingPct
      } else if (a.billing) {
        const bCur = a.billing.balanceCurrency || "USD"
        if (!cur.balanceCurrency) cur.balanceCurrency = bCur
        if (cur.balanceCurrency === bCur) {
          cur.spentNative += a.billing.spentNative ?? a.billing.spentUsd ?? 0
          cur.spent24hNative += a.billing.spent24hNative ?? a.billing.spent24hUsd ?? 0
          if (typeof a.billing.balanceAmount === "number") {
            cur.balanceAmount = Number(((cur.balanceAmount ?? 0) + a.billing.balanceAmount).toFixed(4))
          }
        }
      }
      cur.requests24h += a.stats.requests24h
      cur.tokens24h += a.stats.tokens24h
      cur.cachedTokens24h += a.stats.cachedTokens24h
      cur.costUsd24h += a.stats.costUsd24h
      cur.requests7d += a.stats.requests7d
      cur.tokens7d += a.stats.tokens7d
      cur.costUsd7d += a.stats.costUsd7d
      cur.requestsAll += a.stats.requestsAll
      cur.tokensAll += a.stats.tokensAll
      cur.cachedTokensAll += a.stats.cachedTokensAll
      cur.costUsdAll += a.stats.costUsdAll
      providerMap.set(a.provider, cur)
    }
    const byProvider = Array.from(providerMap.values())
      .map((p) => ({
        provider: p.provider,
        accounts: p.accounts,
        healthy: p.healthy,
        rateLimited: p.rateLimited,
        forbidden: p.forbidden,
        isApiOnly: p.isApiOnly,
        avgRemainingPct: p.subCount > 0 ? Math.round(p.subQuotaSum / p.subCount) : null,
        balanceAmount: p.balanceAmount,
        balanceCurrency: p.balanceCurrency,
        spentNative: Number(p.spentNative.toFixed(6)),
        spent24hNative: Number(p.spent24hNative.toFixed(6)),
        requests24h: p.requests24h,
        tokens24h: p.tokens24h,
        cachedTokens24h: p.cachedTokens24h,
        costUsd24h: Number(p.costUsd24h.toFixed(6)),
        requests7d: p.requests7d,
        tokens7d: p.tokens7d,
        costUsd7d: Number(p.costUsd7d.toFixed(6)),
        requestsAll: p.requestsAll,
        tokensAll: p.tokensAll,
        cachedTokensAll: p.cachedTokensAll,
        costUsdAll: Number(p.costUsdAll.toFixed(6)),
      }))
      .sort((a, b) => b.tokens7d - a.tokens7d || b.accounts - a.accounts)

    const totals = stats.reduce(
      (acc, a) => {
        const isApi = a.authType === "api_key" || a.authType === "relay"
        acc.accounts += 1
        if (isApi) acc.apiAccounts += 1
        else acc.subscriptionAccounts += 1
        if (a.enabled) acc.enabled += 1
        if (a.healthStatus === "healthy") acc.healthy += 1
        if (a.healthStatus === "rate_limited") acc.rateLimited += 1
        if (a.healthStatus === "forbidden_403") acc.forbidden += 1
        acc.requests24h += a.stats.requests24h
        acc.inputTokens24h += a.stats.inputTokens24h
        acc.outputTokens24h += a.stats.outputTokens24h
        acc.tokens24h += a.stats.tokens24h
        acc.cachedTokens24h += a.stats.cachedTokens24h
        acc.costUsd24h += a.stats.costUsd24h
        acc.errors24h += a.stats.errors24h
        if (a.stats.requests24h > 0 && a.stats.avgLatencyMs > 0) {
          acc._latencyWeighted += a.stats.avgLatencyMs * a.stats.requests24h
          acc._latencyRequests += a.stats.requests24h
        }
        acc.requests7d += a.stats.requests7d
        acc.tokens7d += a.stats.tokens7d
        acc.costUsd7d += a.stats.costUsd7d
        if (!isApi) {
          acc.quotaSum += a.quota.overallRemainingPct
          if (a.quota.overallRemainingPct <= 10) acc.critical += 1
          else if (a.quota.overallRemainingPct <= 30) acc.low += 1
        }
        return acc
      },
      {
        accounts: 0,
        subscriptionAccounts: 0,
        apiAccounts: 0,
        enabled: 0,
        healthy: 0,
        rateLimited: 0,
        forbidden: 0,
        requests24h: 0,
        inputTokens24h: 0,
        outputTokens24h: 0,
        tokens24h: 0,
        cachedTokens24h: 0,
        costUsd24h: 0,
        errors24h: 0,
        requests7d: 0,
        tokens7d: 0,
        costUsd7d: 0,
        quotaSum: 0,
        critical: 0,
        low: 0,
        _latencyWeighted: 0,
        _latencyRequests: 0,
      }
    )

    const settings = database.getSettings()
    const lastChecked = stats
      .map((a) => (a.quota.lastCheckedAt ? new Date(a.quota.lastCheckedAt).getTime() : 0))
      .filter((t) => Number.isFinite(t) && t > 0)

    const avgRemainingPct =
      totals.subscriptionAccounts > 0
        ? totals.quotaSum / totals.subscriptionAccounts
        : totals.accounts > 0
          ? 100
          : 0

    const requestsAll = Number(allTimeSummaryRow?.requests) || 0
    const inputTokensAll = Number(allTimeSummaryRow?.input_tokens) || 0
    const outputTokensAll = Number(allTimeSummaryRow?.output_tokens) || 0
    const cachedTokensAll = Number(allTimeSummaryRow?.cached_tokens) || 0
    const errorsAll = Number(allTimeSummaryRow?.errors) || 0

    return {
      generatedAt: new Date().toISOString(),
      fxRates: pricingRegistry.getFxRates(),
      ...(req.auth!.role === "admin" ? { sweep: accounts.getQuotaSweepStatus() } : {}),
      settings: {
        quotaPollIntervalSec: Number(settings.quotaPollIntervalSec) || 300,
        autoQuotaRefreshEnabled: settings.autoQuotaRefreshEnabled !== false,
      },
      freshness: {
        lastQuotaCheckAt: lastChecked.length ? new Date(Math.max(...lastChecked)).toISOString() : null,
      },
      totals: {
        accounts: totals.accounts,
        subscriptionAccounts: totals.subscriptionAccounts,
        apiAccounts: totals.apiAccounts,
        enabled: totals.enabled,
        healthy: totals.healthy,
        rateLimited: totals.rateLimited,
        forbidden: totals.forbidden,
        requests24h: totals.requests24h,
        inputTokens24h: totals.inputTokens24h,
        outputTokens24h: totals.outputTokens24h,
        tokens24h: totals.tokens24h,
        cachedTokens24h: totals.cachedTokens24h,
        costUsd24h: totals.costUsd24h,
        errors24h: totals.errors24h,
        requests7d: totals.requests7d,
        tokens7d: totals.tokens7d,
        costUsd7d: totals.costUsd7d,
        requestsAll,
        inputTokensAll,
        outputTokensAll,
        cachedTokensAll,
        tokensAll: inputTokensAll + outputTokensAll,
        costUsdAll: Number(allTimeSummaryRow?.cost_usd) || 0,
        errorsAll,
        avgLatencyMsAll: Math.round(Number(allTimeSummaryRow?.avg_latency) || 0),
        errorRateAll: requestsAll > 0 ? errorsAll / requestsAll : 0,
        firstLogAt: allTimeSummaryRow?.first_at ?? null,
        quotaSum: totals.quotaSum,
        critical: totals.critical,
        low: totals.low,
        avgRemainingPct,
        avgLatencyMs24h:
          totals._latencyRequests > 0 ? Math.round(totals._latencyWeighted / totals._latencyRequests) : 0,
        errorRate24h: totals.requests24h > 0 ? totals.errors24h / totals.requests24h : 0,
      },
      hourly24h,
      daily14d,
      allTimeSeries,
      byModel,
      byModelAll,
      byProvider,
      costSourceBreakdown24h,
      costSourceBreakdownAll,
      accounts: stats,
    }
  })

  /** Force a live quota sweep for every enabled account right now. */
  app.post("/api/accounts/refresh-quotas", { preHandler: authService.requireAdmin }, async () => {
    const res = await accounts.sweepAllQuotas(60_000)
    return { ...res, status: accounts.getQuotaSweepStatus() }
  })

  app.post("/api/accounts", { preHandler: authService.requireAuth }, async (req, reply) => {
    const auth = req.auth!
    if (auth.role !== "admin" && !auth.quotas.canAddOwnAccounts) {
      return reply.code(403).send({ error: { message: "Your API key cannot add custom accounts" } })
    }
    const body = (req.body || {}) as Record<string, unknown>
    const provider = String(body.provider || "") as ProviderId
    if (!PROVIDER_META[provider]) {
      return reply.code(400).send({ error: { message: `Invalid provider '${provider}'` } })
    }

    const isShared = auth.role === "admin" ? body.isShared !== false : false
    const ownerUserId = auth.role === "admin" && isShared ? null : auth.userId

    const proxyCheck = await validateProxyAssignment(body.proxyId, auth)
    if (!proxyCheck.ok) {
      return reply.code(proxyCheck.status).send({ error: { message: proxyCheck.message } })
    }

    const created = await accounts.createAccount({
      ownerUserId,
      isShared,
      provider,
      authType: body.authType as never,
      label: String(body.label || `${PROVIDER_META[provider].name} Account`),
      email: String(body.email || ""),
      tier: (body.tier as AccountTier) || undefined,
      credentials: (body.credentials as Record<string, never>) || {},
      quota:
        body.proxyCountry && body.proxyMode !== "direct"
          ? {
              stickyCountry: String(body.proxyCountry).trim().toUpperCase(),
              stickyCountryLocked: true,
            }
          : undefined,
      proxyMode: (body.proxyMode as never) || "auto",
      proxyId: proxyCheck.proxyId,
      models: Array.isArray(body.models) ? body.models.map(String) : undefined,
      priority: typeof body.priority === "number" ? body.priority : undefined,
      weight: typeof body.weight === "number" ? body.weight : 100,
      enabled: body.enabled !== false,
    })

    // Automatically discover live models immediately when adding an API-key/relay account without explicit models
    let finalSanitized = await accounts.sanitize(created)
    if (!Array.isArray(body.models) || body.models.length === 0) {
      try {
        const refreshed = await accounts.refreshAccountQuotaAndModels(created.id)
        if (refreshed.account) finalSanitized = refreshed.account
      } catch {
        // non-fatal if upstream unreachable right now
      }
    }

    await database.addAuditLog({
      actorUserId: auth.userId,
      action: "account.create",
      targetType: "account",
      targetId: created.id,
      details: { provider, label: created.label, isShared },
      ipAddress: req.ip,
    })
    return { account: finalSanitized }
  })

  app.patch("/api/accounts/:id", { preHandler: authService.requireAuth }, async (req, reply) => {
    const { id } = req.params as { id: string }
    const existing = await accounts.getById(id)
    if (!existing) return reply.code(404).send({ error: { message: "Account not found" } })
    if (req.auth!.role !== "admin" && existing.ownerUserId !== req.auth!.userId) {
      return reply.code(403).send({ error: { message: "Cannot edit another user's account" } })
    }
    const body = { ...((req.body || {}) as Record<string, unknown>) }
    if (body.proxyId !== undefined) {
      const proxyCheck = await validateProxyAssignment(body.proxyId, req.auth!)
      if (!proxyCheck.ok) {
        return reply.code(proxyCheck.status).send({ error: { message: proxyCheck.message } })
      }
      body.proxyId = proxyCheck.proxyId
    }
    if (body.stickyProxyId !== undefined) {
      const stickyCheck = await validateProxyAssignment(body.stickyProxyId, req.auth!)
      if (!stickyCheck.ok) {
        return reply.code(stickyCheck.status).send({ error: { message: stickyCheck.message } })
      }
    }
    if (req.auth!.role !== "admin") {
      delete body.isShared
      delete body.ownerUserId
    } else if (typeof body.isShared === "boolean") {
      body.ownerUserId = body.isShared ? null : req.auth!.userId
    }
    const updated = await accounts.updateAccount(id, body as never)
    return { account: updated ? await sanitizeAccountForActor(updated, req.auth!) : null }
  })

  app.delete("/api/accounts/:id", { preHandler: authService.requireAuth }, async (req, reply) => {
    const { id } = req.params as { id: string }
    const existing = await accounts.getById(id)
    if (!existing) return reply.code(404).send({ error: { message: "Account not found" } })
    if (req.auth!.role !== "admin" && existing.ownerUserId !== req.auth!.userId) {
      return reply.code(403).send({ error: { message: "Cannot delete another user's account" } })
    }
    await accounts.deleteAccount(id)
    await database.addAuditLog({
      actorUserId: req.auth!.userId,
      action: "account.delete",
      targetType: "account",
      targetId: id,
      ipAddress: req.ip,
    })
    return { ok: true }
  })

  app.post("/api/accounts/:id/refresh", { preHandler: authService.requireAuth }, async (req, reply) => {
    const auth = req.auth!
    const { id } = req.params as { id: string }
    const existing = await accounts.getById(id)
    if (!existing) return reply.code(404).send({ error: { message: "Account not found" } })
    const canRefresh = auth.role === "admin" || existing.ownerUserId === auth.userId
    if (!canRefresh) {
      return reply.code(403).send({ error: { message: "Cannot refresh another user's or shared account" } })
    }
    return await accounts.refreshAccountQuotaAndModels(id)
  })

  app.post("/api/accounts/refresh-all", { preHandler: authService.requireAuth }, async (req) => {
    const auth = req.auth!
    const visible = (await accounts.listVisibleAccounts(auth)).filter(
      (a) => a.enabled && (auth.role === "admin" || a.ownerUserId === auth.userId)
    )
    const results = []
    for (const acc of visible) {
      results.push(await accounts.refreshAccountQuotaAndModels(acc.id))
    }
    return { refreshed: results.length, results }
  })

  app.post("/api/accounts/discover-local", { preHandler: authService.requireAuth }, async (req, reply) => {
    const auth = req.auth!
    if (auth.role !== "admin" && !auth.quotas.canAddOwnAccounts) {
      return reply.code(403).send({ error: { message: "Your API key cannot add custom accounts" } })
    }
    const body = (req.body || {}) as {
      extraUrls?: string[]
      extraPorts?: number[]
      timeoutMs?: number
      pcLanIps?: string[]
      pcServers?: Array<{
        id?: string
        baseUrl?: string
        displayUrl?: string
        host?: string
        port?: number
        name?: string
        software?: string
        provider?: string
        models?: string[]
        modelCount?: number
        latencyMs?: number
        requiresAuth?: boolean
        processName?: string
      }>
    }

    const visible = await accounts.listVisibleAccounts(auth)
    const existingAccounts = visible.map((a) => ({
      id: a.id,
      provider: a.provider,
      baseUrl: a.credentials.baseUrl || null,
    }))

    // Exclude Engine's own HTTP port and sing-box local proxy port range so Engine NEVER discovers itself
    const excludePorts: number[] = [env.port]
    const sbBase = Number.isFinite(env.singboxBasePort) ? env.singboxBasePort : 20100
    for (let p = sbBase; p <= sbBase + 200; p++) {
      excludePorts.push(p)
    }
    const excludeSet = new Set(excludePorts)

    const requestExtraUrls = Array.isArray(body.extraUrls)
      ? body.extraUrls.map(String).map((s) => s.trim()).filter(Boolean)
      : []
    const requestExtraPorts = Array.isArray(body.extraPorts)
      ? body.extraPorts
          .map((p) => Math.round(Number(p)))
          .filter((p) => Number.isFinite(p) && p >= 1 && p <= 65535 && !excludeSet.has(p))
      : []
    const requestPcLanIps = Array.isArray(body.pcLanIps)
      ? Array.from(
          new Set(
            body.pcLanIps
              .map((ip) => String(ip || "").trim())
              .filter((ip) => ip && isLocalOrLanUrl(`http://${ip}:80`))
          )
        )
      : []

    const requestPcServers = Array.isArray(body.pcServers)
      ? body.pcServers
          .filter((s) => s && typeof s === "object" && Number.isFinite(Number(s.port)))
          .map((s) => {
            const port = Math.round(Number(s.port))
            const host = String(s.host || "127.0.0.1").trim()
            const baseUrl = String(s.baseUrl || `http://${host}:${port}/v1`).trim()
            const models = Array.isArray(s.models)
              ? Array.from(new Set(s.models.map(String).map((m) => m.trim()).filter(Boolean)))
              : []
            return {
              id: String(s.id || `pc:${port}`),
              software: String(s.software || "openai_compat"),
              name: String(s.name || `Local API (:${port})`),
              host,
              port,
              baseUrl,
              displayUrl: String(s.displayUrl || baseUrl),
              provider: String(s.provider || "custom_openai"),
              models,
              modelCount: models.length,
              latencyMs: Math.max(1, Number(s.latencyMs) || 1),
              requiresAuth: Boolean(s.requiresAuth),
              ...(typeof s.processName === "string" && s.processName.trim()
                ? { processName: s.processName.trim() }
                : {}),
              fromPcBridge: false,
            }
          })
          .filter((s) => s.port >= 1 && s.port <= 65535 && !excludeSet.has(s.port))
      : []

    const seedPorts = Array.from(
      new Set([...requestExtraPorts, ...requestPcServers.map((s) => s.port)])
    )
    const timeoutMs = typeof body.timeoutMs === "number" ? body.timeoutMs : undefined

    // Only admins scan Engine host/Docker network; regular users only scan their own connected PC Bridge
    const allowServerScan = auth.role === "admin"
    const emptyEngineScan = {
      servers: [] as DiscoveredLocalApiServer[],
      scannedHosts: [] as string[],
      scannedPorts: [] as number[],
      runningInDocker: false,
    }
    const [enginePass1, pcBridgeResult] = await Promise.all([
      allowServerScan
        ? discoverLocalApiServers({
            extraUrls: requestExtraUrls.length > 0 ? requestExtraUrls : undefined,
            extraPorts: seedPorts.length > 0 ? seedPorts : undefined,
            excludePorts,
            extraHosts: requestPcLanIps.length > 0 ? requestPcLanIps : undefined,
            existingAccounts,
            timeoutMs,
          })
        : Promise.resolve(emptyEngineScan),
      auth.role === "admin" || auth.quotas.canUsePcBridge
        ? pcBridge
            .scanLocalApisOnPc(auth.userId, {
              extraPorts: requestExtraPorts.length > 0 ? requestExtraPorts : undefined,
              extraUrls: requestExtraUrls.length > 0 ? requestExtraUrls : undefined,
              timeoutMs,
            })
            .catch(() => null)
        : Promise.resolve(null),
    ])

    const pcBridgeServers = (pcBridgeResult?.servers || [])
      .filter((s) => s.port >= 1 && s.port <= 65535 && !excludeSet.has(s.port))
      .map((s) => ({ ...s, fromPcBridge: true }))

    const allPcLanIps = Array.from(
      new Set([
        ...requestPcLanIps,
        ...(pcBridgeResult?.lanIps || []).filter((ip) => isLocalOrLanUrl(`http://${ip}:80`)),
      ])
    )
    const pcLanIpSet = new Set(allPcLanIps)

    // Feed ALL listening ports & LAN IPs discovered on the user's PC via PC Bridge into Engine verification probes
    const alreadyScannedPorts = new Set(enginePass1.scannedPorts)
    const alreadyScannedHosts = new Set(enginePass1.scannedHosts)
    const pcBridgePorts = Array.from(
      new Set([
        ...pcBridgeServers.map((s) => s.port),
        ...(pcBridgeResult?.listeningPorts || []),
      ])
    ).filter((p) => p >= 1 && p <= 65535 && !excludeSet.has(p))

    const newPortsForPass2 = pcBridgePorts.filter((p) => !alreadyScannedPorts.has(p))
    const newLanIpsForPass2 = allPcLanIps.filter((ip) => !alreadyScannedHosts.has(ip))
    const allPcActivePorts = Array.from(
      new Set([...pcBridgePorts, ...requestPcServers.map((s) => s.port)])
    )

    let enginePass2: Awaited<ReturnType<typeof discoverLocalApiServers>> | null = null
    if (allowServerScan && (newPortsForPass2.length > 0 || (newLanIpsForPass2.length > 0 && allPcActivePorts.length > 0))) {
      const pcProcByPort = new Map<number, string>()
      for (const s of [...pcBridgeServers, ...requestPcServers]) {
        if (s.processName && !pcProcByPort.has(s.port)) pcProcByPort.set(s.port, s.processName)
      }
      const pass2Ports =
        newPortsForPass2.length > 0
          ? Array.from(new Set([...newPortsForPass2, ...(newLanIpsForPass2.length > 0 ? allPcActivePorts : [])]))
          : allPcActivePorts
      const pass2Hosts =
        newPortsForPass2.length > 0
          ? Array.from(new Set([...enginePass1.scannedHosts, ...allPcLanIps]))
          : newLanIpsForPass2

      if (pass2Hosts.length > 0 && pass2Ports.length > 0) {
        enginePass2 = await discoverLocalApiServers({
          hostsOverride: pass2Hosts,
          specsOverride: pass2Ports.slice(0, 64).map((port) => ({
            port,
            defaultSoftware: "openai_compat" as LocalApiSoftware,
            defaultName: `Local API (:${port})`,
            provider: "custom_openai" as ProviderId,
            checkOllamaTags: true,
            checkLlamaProps: true,
            ...(pcProcByPort.get(port) ? { processName: pcProcByPort.get(port) } : {}),
          })),
          excludePorts,
          existingAccounts,
          timeoutMs: Math.min(timeoutMs ?? 1100, 1100),
          disablePortEnumeration: true,
        })
      }
    }

    const modelsOverlap = (a: string[], b: string[]): boolean => {
      if (a.length === 0 && b.length === 0) return true
      if (a.length === 0 || b.length === 0) return false
      const setA = new Set(a.map((m) => m.toLowerCase()))
      return b.some((m) => setA.has(m.toLowerCase()))
    }

    const sourcePriority = (s: DiscoveredLocalApiServer): number => {
      if (s.reachableFromEngine === false) return 10
      if (enginePass1.runningInDocker) {
        if (s.source === "docker_host") return 0
        if (s.source === "engine") return 1
        if (s.source === "lan") return 2
        return 3
      }
      if (s.source === "engine") return 0
      if (s.source === "docker_host") return 1
      if (s.source === "lan") return 2
      return 3
    }

    // Deduplicate all Engine-verified servers across loopback, Docker host, Docker gateway IP, and PC LAN IPs
    const mergedServers: DiscoveredLocalApiServer[] = []
    const mergeEngineCandidate = (cand: DiscoveredLocalApiServer) => {
      const candKey = localEndpointEquivalenceKey(cand.baseUrl)
      const candIsLocalOrPcLan =
        Boolean(candKey?.startsWith("local:")) || pcLanIpSet.has(cand.host)

      const existingIdx = mergedServers.findIndex((prev) => {
        const prevKey = localEndpointEquivalenceKey(prev.baseUrl)
        if (candKey && prevKey && candKey === prevKey) return true
        const prevIsLocalOrPcLan =
          Boolean(prevKey?.startsWith("local:")) || pcLanIpSet.has(prev.host)
        if (
          prev.port === cand.port &&
          candIsLocalOrPcLan &&
          prevIsLocalOrPcLan &&
          (modelsOverlap(prev.models, cand.models) || prev.software === cand.software)
        ) {
          return true
        }
        return false
      })

      if (existingIdx < 0) {
        mergedServers.push({ ...cand, reachableFromEngine: true })
        return
      }

      const prev = mergedServers[existingIdx]
      const mergedModels = Array.from(new Set([...prev.models, ...cand.models]))
      const winner = sourcePriority(cand) < sourcePriority(prev) ? { ...cand } : { ...prev }
      const loser = winner.baseUrl === cand.baseUrl ? prev : cand
      winner.models = mergedModels
      winner.modelCount = mergedModels.length
      if (!winner.processName && loser.processName) winner.processName = loser.processName
      if (winner.software === "openai_compat" && loser.software !== "openai_compat") {
        winner.software = loser.software
        winner.name = loser.name
      }
      winner.reachableFromEngine = true
      mergedServers[existingIdx] = winner
    }

    for (const s of [...enginePass1.servers, ...(enginePass2?.servers || [])]) {
      mergeEngineCandidate(s)
    }

    // Merge PC-discovered servers (from PC Bridge or Electron) — enrich verified ones, or keep unreachable ones with clear hint
    const allPcReported = [...pcBridgeServers, ...requestPcServers]
    const seenPcPorts = new Set<string>()
    for (const ps of allPcReported) {
      const pcKey = `${ps.host}:${ps.port}`
      if (seenPcPorts.has(pcKey)) continue
      seenPcPorts.add(pcKey)

      const matched = mergedServers.find((srv) => {
        if (srv.port !== ps.port) return false
        const srvKey = localEndpointEquivalenceKey(srv.baseUrl)
        const srvIsLocalOrPcLan =
          Boolean(srvKey?.startsWith("local:")) || pcLanIpSet.has(srv.host) || srv.host === ps.host
        return srvIsLocalOrPcLan && (modelsOverlap(srv.models, ps.models) || srv.software === ps.software)
      })

      if (matched) {
        if (!matched.processName && ps.processName) matched.processName = ps.processName
        if (matched.software === "openai_compat" && ps.software && ps.software !== "openai_compat") {
          matched.software = ps.software as LocalApiSoftware
          matched.name = ps.name
        }
        if (ps.models.length > 0) {
          matched.models = Array.from(new Set([...matched.models, ...ps.models]))
          matched.modelCount = matched.models.length
        }
        continue
      }

      // Server exists ONLY on the user's PC and could NOT be reached from Engine
      const pcOnlyHint = enginePass1.runningInDocker
        ? "Сервер найден на вашем ПК, но недоступен из Engine (слушает только 127.0.0.1 или Engine работает удалённо). Запустите его с --host 0.0.0.0 или используйте локальный Engine."
        : "Сервер слушает только 127.0.0.1 на вашем ПК и недоступен с удалённого Engine. Запустите его с --host 0.0.0.0 или используйте локальный Engine."

      mergedServers.push({
        id: `pc_bridge:${ps.host}:${ps.port}`,
        software: (ps.software || "openai_compat") as LocalApiSoftware,
        name: ps.name,
        host: ps.host,
        port: ps.port,
        baseUrl: ps.baseUrl,
        displayUrl: ps.displayUrl || ps.baseUrl,
        provider: (ps.provider === "cliproxyapi" ? "cliproxyapi" : "custom_openai") as ProviderId,
        models: ps.models,
        modelCount: ps.models.length,
        latencyMs: ps.latencyMs,
        requiresAuth: ps.requiresAuth,
        alreadyConnected: false,
        source: ps.fromPcBridge ? "pc_bridge" : "electron",
        reachableFromEngine: false,
        unreachableReason: pcOnlyHint,
        ...(ps.processName ? { processName: ps.processName } : {}),
      })
    }

    // Accurately tag `alreadyConnected` & `existingAccountId` across 127.0.0.1 / host.docker.internal / Docker GW / PC LAN IP
    const existingByKey = new Map<string, string>()
    const existingByLocalPort = new Map<number, string>()
    for (const acc of existingAccounts) {
      const k = localEndpointEquivalenceKey(acc.baseUrl)
      if (k && !existingByKey.has(k)) {
        existingByKey.set(k, acc.id)
      }
      if (acc.baseUrl && isLocalOrLanUrl(acc.baseUrl)) {
        try {
          const u = new URL(acc.baseUrl)
          const p = Number(u.port || (u.protocol === "https:" ? 443 : 80))
          const h = u.hostname.toLowerCase().replace(/^\[|\]$/g, "")
          if ((k?.startsWith("local:") || pcLanIpSet.has(h)) && !existingByLocalPort.has(p)) {
            existingByLocalPort.set(p, acc.id)
          }
        } catch {
          // ignore
        }
      }
    }

    const finalServers = mergedServers
      .map((s) => {
        const k = localEndpointEquivalenceKey(s.baseUrl)
        const isLocalOrPcLan = Boolean(k?.startsWith("local:")) || pcLanIpSet.has(s.host)
        const existingAccountId =
          (k ? existingByKey.get(k) : undefined) ||
          (isLocalOrPcLan ? existingByLocalPort.get(s.port) : undefined)
        return {
          ...s,
          alreadyConnected: Boolean(existingAccountId),
          ...(existingAccountId ? { existingAccountId } : {}),
        }
      })
      .sort(
        (a, b) =>
          Number(a.reachableFromEngine === false) - Number(b.reachableFromEngine === false) ||
          Number(a.alreadyConnected) - Number(b.alreadyConnected) ||
          b.modelCount - a.modelCount ||
          a.port - b.port
      )

    const scannedHosts = Array.from(
      new Set([...enginePass1.scannedHosts, ...(enginePass2?.scannedHosts || [])])
    )
    const scannedPorts = Array.from(
      new Set([...enginePass1.scannedPorts, ...(enginePass2?.scannedPorts || [])])
    ).sort((a, b) => a - b)

    return {
      runningInDocker: enginePass1.runningInDocker,
      scannedHosts,
      scannedPorts,
      pcBridgeConnected: Boolean(pcBridgeResult?.connected),
      ...(pcBridgeResult?.hostname ? { pcHostname: pcBridgeResult.hostname } : {}),
      servers: finalServers,
    }
  })

  app.post("/api/accounts/connect-local", { preHandler: authService.requireAuth }, async (req, reply) => {
    const auth = req.auth!
    if (auth.role !== "admin" && !auth.quotas.canAddOwnAccounts) {
      return reply.code(403).send({ error: { message: "Your API key cannot add custom accounts" } })
    }
    const body = (req.body || {}) as {
      servers?: Array<{
        baseUrl: string
        label?: string
        name?: string
        software?: string
        provider?: ProviderId
        apiKey?: string
        models?: string[]
        isShared?: boolean
      }>
      baseUrl?: string
      label?: string
      name?: string
      software?: string
      provider?: ProviderId
      apiKey?: string
      models?: string[]
      isShared?: boolean
    }

    const items =
      Array.isArray(body.servers) && body.servers.length > 0
        ? body.servers
        : body.baseUrl
          ? [
              {
                baseUrl: body.baseUrl,
                label: body.label,
                name: body.name,
                software: body.software,
                provider: body.provider,
                apiKey: body.apiKey,
                models: body.models,
                isShared: body.isShared,
              },
            ]
          : []

    if (items.length === 0) {
      return reply.code(400).send({ error: { message: "baseUrl or servers[] is required" } })
    }

    const visible = await accounts.listVisibleAccounts(auth)
    const connected: unknown[] = []
    const updated: unknown[] = []
    const errors: string[] = []

    for (const item of items.slice(0, 12)) {
      try {
        const normalizedUrl = normalizeLocalOpenAiBaseUrl(item.baseUrl)
        if (!isLocalOrLanUrl(normalizedUrl)) {
          errors.push(`URL '${item.baseUrl}' is not a local/LAN endpoint`)
          continue
        }
        const provider: ProviderId =
          item.provider && PROVIDER_META[item.provider]
            ? item.provider
            : item.software === "cliproxyapi"
              ? "cliproxyapi"
              : "custom_openai"
        const isShared = auth.role === "admin" ? item.isShared !== false : false
        const ownerUserId = auth.role === "admin" && isShared ? null : auth.userId
        const urlObj = new URL(normalizedUrl)
        const portStr = urlObj.port || (urlObj.protocol === "https:" ? "443" : "80")
        const rawLabel = (item.label?.trim() || item.name?.trim() || "Local API").trim()
        const hasPortSuffix = new RegExp(`\\(:${portStr}\\)$|:${portStr}\\b`).test(rawLabel)
        const label = hasPortSuffix ? rawLabel : `${rawLabel} (:${portStr})`
        const cleanModels = Array.isArray(item.models)
          ? Array.from(new Set(item.models.map(String).map((s) => s.trim()).filter(Boolean)))
          : []
        const effectiveApiKey = (item.apiKey || "").trim() || "local"

        const equivKey = localEndpointEquivalenceKey(normalizedUrl)
        const existing = equivKey
          ? visible.find(
              (a) =>
                localEndpointEquivalenceKey(a.credentials.baseUrl) === equivKey &&
                (auth.role === "admin"
                  ? isShared
                    ? !a.ownerUserId || a.ownerUserId === auth.userId
                    : a.ownerUserId === auth.userId
                  : a.ownerUserId === auth.userId)
            )
          : undefined

        if (existing) {
          await accounts.updateAccount(existing.id, {
            credentials: { baseUrl: normalizedUrl, apiKey: effectiveApiKey },
            proxyMode: "direct",
            proxyId: null,
            tier: "free",
            enabled: true,
            ...(cleanModels.length > 0 ? { models: cleanModels } : {}),
          })
          const refreshed = await accounts.refreshAccountQuotaAndModels(existing.id).catch(() => null)
          updated.push(refreshed?.account || (await accounts.sanitize((await accounts.getById(existing.id))!)))
          continue
        }

        const created = await accounts.createAccount({
          ownerUserId,
          isShared,
          provider,
          authType: provider === "cliproxyapi" ? "relay" : "api_key",
          label,
          tier: "free",
          credentials: {
            baseUrl: normalizedUrl,
            apiKey: effectiveApiKey,
          },
          proxyMode: "direct",
          proxyId: null,
          models: cleanModels.length > 0 ? cleanModels : undefined,
          quota: {
            subscriptionName: `Local API · ${item.software || "OpenAI"}`,
            overallRemainingPct: 100,
            fiveHourRemainingPct: 100,
            weeklyRemainingPct: 100,
            source: "live_api",
          },
          enabled: true,
        })

        let finalSanitized = await accounts.sanitize(created)
        try {
          const refreshed = await accounts.refreshAccountQuotaAndModels(created.id)
          if (refreshed.account) finalSanitized = refreshed.account
        } catch {
          // keep initial discovered models if refresh probe fails
        }

        await database.addAuditLog({
          actorUserId: auth.userId,
          action: "account.connect_local",
          targetType: "account",
          targetId: created.id,
          details: { provider, label: created.label, baseUrl: normalizedUrl, models: finalSanitized.models.length },
          ipAddress: req.ip,
        })
        connected.push(finalSanitized)
      } catch (err) {
        errors.push(`${item.baseUrl}: ${err instanceof Error ? err.message : String(err)}`)
      }
    }

    return {
      ok: connected.length > 0 || updated.length > 0,
      connected,
      updated,
      errors,
    }
  })

  app.post("/api/accounts/import", { preHandler: authService.requireAuth }, async (req, reply) => {
    const auth = req.auth!
    if (auth.role !== "admin" && !auth.quotas.canAddOwnAccounts) {
      return reply.code(403).send({ error: { message: "Forbidden" } })
    }
    const body = (req.body || {}) as { payload?: unknown; isShared?: boolean }
    const isShared = auth.role === "admin" ? body.isShared !== false : false
    const ownerUserId = auth.role === "admin" && isShared ? null : auth.userId
    const res = await accounts.importBatchJson(body.payload ?? body, ownerUserId, isShared)
    return res
  })

  app.get("/api/accounts/export", { preHandler: authService.requireAuth }, async (req) => {
    const visible = (await accounts.listVisibleAccounts(req.auth!)).filter(
      (a) => req.auth!.role === "admin" || a.ownerUserId === req.auth!.userId
    )
    return {
      exportedAt: new Date().toISOString(),
      accounts: await Promise.all(visible.map((a) => sanitizeAccountForActor(a, req.auth!))),
    }
  })

  // OAuth Start / Complete / Server Callback
  app.post("/api/accounts/oauth/start", { preHandler: authService.requireAuth }, async (req, reply) => {
    const auth = req.auth!
    if (auth.role !== "admin" && !auth.quotas.canAddOwnAccounts) {
      return reply.code(403).send({ error: { message: "Your API key cannot add custom accounts" } })
    }
    const body = (req.body || {}) as Record<string, unknown>
    const proxyCheck = await validateProxyAssignment(body.proxyId, auth)
    if (!proxyCheck.ok) {
      return reply.code(proxyCheck.status).send({ error: { message: proxyCheck.message } })
    }
    try {
      const result = await oauth.startFlow({
        provider: String(body.provider || "antigravity") as ProviderId,
        userId: auth.userId,
        isShared: auth.role === "admin" ? body.isShared !== false : false,
        label: body.label ? String(body.label) : undefined,
        proxyMode: body.proxyMode ? (String(body.proxyMode) as never) : undefined,
        proxyId: proxyCheck.proxyId,
        proxyCountry: body.proxyCountry ? String(body.proxyCountry) : null,
        redirectUri: body.redirectUri ? String(body.redirectUri) : undefined,
        clientIdOverride: body.clientId ? String(body.clientId) : undefined,
        clientSecretOverride: body.clientSecret ? String(body.clientSecret) : undefined,
        preferPluginAuth: typeof body.preferPluginAuth === "boolean" ? body.preferPluginAuth : undefined,
      })
      return result
    } catch (err) {
      return reply.code(400).send({ error: { message: err instanceof Error ? err.message : String(err) } })
    }
  })

  app.post("/api/accounts/oauth/complete", { preHandler: authService.requireAuth }, async (req, reply) => {
    const auth = req.auth!
    if (auth.role !== "admin" && !auth.quotas.canAddOwnAccounts) {
      return reply.code(403).send({ error: { message: "Your API key cannot add custom accounts" } })
    }
    const body = (req.body || {}) as { state?: string; code?: string; callbackUrl?: string }
    let state = body.state || ""
    let code = body.code || ""
    if (body.callbackUrl) {
      try {
        const u = new URL(body.callbackUrl)
        code = code || u.searchParams.get("code") || ""
        state = state || u.searchParams.get("state") || ""
      } catch {
        // ignore
      }
    }
    if (!state || !code) {
      return reply.code(400).send({ error: { message: "Both state and authorization code are required" } })
    }
    try {
      return await oauth.completeFlow({
        state,
        code,
        actor: { userId: auth.userId, isAdmin: auth.role === "admin" },
      })
    } catch (err) {
      const msg = err instanceof Error ? err.message : String(err)
      return reply.code(msg.includes("Forbidden") ? 403 : 400).send({ error: { message: msg } })
    }
  })

  app.get("/api/accounts/oauth/callback", async (req, reply) => {
    const q = req.query as { code?: string; state?: string; error?: string }
    if (q.error || !q.code || !q.state) {
      const safeError = escapeHtml(q.error || "Missing code/state")
      return reply
        .type("text/html; charset=utf-8")
        .send(`<html><body style="font-family:sans-serif;background:#09090d;color:#fff;padding:40px"><h2>OAuth Error</h2><p>${safeError}</p></body></html>`)
    }
    try {
      await oauth.completeFlow({ state: q.state, code: q.code })
      return reply
        .type("text/html; charset=utf-8")
        .send(`<html><body style="font-family:sans-serif;background:#09090d;color:#fff;padding:40px"><h2>Account Connected to Lessgravity Engine!</h2><p>You can close this tab and return to Lessgravity.</p><script>setTimeout(()=>window.close(),1000)</script></body></html>`)
    } catch (err) {
      const safeMsg = escapeHtml(err instanceof Error ? err.message : String(err))
      return reply
        .code(400)
        .type("text/html; charset=utf-8")
        .send(`<html><body style="font-family:sans-serif;background:#09090d;color:#fff;padding:40px"><h2>Exchange Failed</h2><p>${safeMsg}</p></body></html>`)
    }
  })

  // GitHub Copilot 1-Click Device Flow
  app.post("/api/accounts/oauth/device/start", { preHandler: authService.requireAuth }, async (req, reply) => {
    const auth = req.auth!
    if (auth.role !== "admin" && !auth.quotas.canAddOwnAccounts) {
      return reply.code(403).send({ error: { message: "Your API key cannot add custom accounts" } })
    }
    const body = (req.body || {}) as {
      isShared?: boolean
      proxyMode?: "auto" | "direct" | "specific" | "pool"
      proxyId?: string | null
      proxyCountry?: string | null
    }
    const proxyCheck = await validateProxyAssignment(body.proxyId, auth)
    if (!proxyCheck.ok) {
      return reply.code(proxyCheck.status).send({ error: { message: proxyCheck.message } })
    }
    try {
      return await oauth.startCopilotDeviceFlow({
        userId: auth.userId,
        isShared: auth.role === "admin" ? body.isShared !== false : false,
        proxyMode: body.proxyMode,
        proxyId: proxyCheck.proxyId,
        proxyCountry: body.proxyCountry ?? null,
      })
    } catch (err) {
      return reply.code(400).send({ error: { message: err instanceof Error ? err.message : String(err) } })
    }
  })

  app.post("/api/accounts/oauth/device/poll", { preHandler: authService.requireAuth }, async (req, reply) => {
    const auth = req.auth!
    if (auth.role !== "admin" && !auth.quotas.canAddOwnAccounts) {
      return reply.code(403).send({ error: { message: "Your API key cannot add custom accounts" } })
    }
    const body = (req.body || {}) as { deviceCode?: string }
    if (!body.deviceCode) {
      return reply.code(400).send({ error: { message: "deviceCode is required" } })
    }
    try {
      return await oauth.pollCopilotDeviceFlow(body.deviceCode, {
        userId: auth.userId,
        isAdmin: auth.role === "admin",
      })
    } catch (err) {
      const msg = err instanceof Error ? err.message : String(err)
      return reply.code(msg.includes("Forbidden") ? 403 : 400).send({ error: { message: msg } })
    }
  })

  // ZCode (Z.ai) 1-Click Browser OAuth Polling Flow
  app.post("/api/accounts/oauth/zcode/start", { preHandler: authService.requireAuth }, async (req, reply) => {
    const auth = req.auth!
    if (auth.role !== "admin" && !auth.quotas.canAddOwnAccounts) {
      return reply.code(403).send({ error: { message: "Your API key cannot add custom accounts" } })
    }
    const body = (req.body || {}) as {
      isShared?: boolean
      zcodeProvider?: "zai" | "bigmodel"
      proxyMode?: "auto" | "direct" | "specific" | "pool"
      proxyId?: string | null
      proxyCountry?: string | null
    }
    const proxyCheck = await validateProxyAssignment(body.proxyId, auth)
    if (!proxyCheck.ok) {
      return reply.code(proxyCheck.status).send({ error: { message: proxyCheck.message } })
    }
    try {
      return await oauth.startZCodeOAuthFlow({
        userId: auth.userId,
        isShared: auth.role === "admin" ? body.isShared !== false : false,
        zcodeProvider: body.zcodeProvider,
        proxyMode: body.proxyMode,
        proxyId: proxyCheck.proxyId,
        proxyCountry: body.proxyCountry ?? null,
      })
    } catch (err) {
      return reply.code(400).send({ error: { message: err instanceof Error ? err.message : String(err) } })
    }
  })

  app.post("/api/accounts/oauth/zcode/poll", { preHandler: authService.requireAuth }, async (req, reply) => {
    const auth = req.auth!
    if (auth.role !== "admin" && !auth.quotas.canAddOwnAccounts) {
      return reply.code(403).send({ error: { message: "Your API key cannot add custom accounts" } })
    }
    const body = (req.body || {}) as { flowId?: string }
    if (!body.flowId) {
      return reply.code(400).send({ error: { message: "flowId is required" } })
    }
    try {
      return await oauth.pollZCodeOAuthFlow(body.flowId, {
        userId: auth.userId,
        isAdmin: auth.role === "admin",
      })
    } catch (err) {
      const msg = err instanceof Error ? err.message : String(err)
      return reply.code(msg.includes("Forbidden") ? 403 : 400).send({ error: { message: msg } })
    }
  })

  // --- Proxies, Subscriptions, sing-box, Bypass Rules & DoH ---
  app.get("/api/proxies", { preHandler: authService.requireAuth }, async (req) => {
    const auth = req.auth!
    if (auth.role !== "admin") {
      if (!auth.quotas.canManageOwnProxies) {
        return { proxies: [], subscriptions: [] }
      }
      const ownList = await proxies.listProxies(auth.userId, false)
      return {
        proxies: ownList.map((p) => proxies.sanitizeProxy(p)),
        subscriptions: [],
      }
    }
    const list = await proxies.listProxies(undefined, true)
    const subscriptions = await proxies.listSubscriptions()
    const subscriptionHwid = await proxies.getOrCreateSubscriptionHwid()
    return {
      proxies: list.map((p) => proxies.sanitizeProxy(p)),
      subscriptions,
      bypassRules: await proxies.listBypassRules(),
      singbox: proxies.singbox.getStatus(),
      subscriptionHwid,
    }
  })

  app.patch("/api/proxies/hwid", { preHandler: authService.requireAdmin }, async (req, reply) => {
    const body = (req.body || {}) as { hwid?: string; regenerate?: boolean }
    let nextHwid: string
    if (body.regenerate === true) {
      nextHwid = randomBytes(16).toString("hex")
    } else if (typeof body.hwid === "string") {
      const trimmed = body.hwid.trim()
      if (!trimmed || trimmed.length > 128 || /[\r\n\0]/.test(trimmed)) {
        return reply.code(400).send({
          error: { message: "Invalid HWID: must be a non-empty string (up to 128 chars) without control characters" },
        })
      }
      nextHwid = trimmed
    } else {
      return reply.code(400).send({
        error: { message: "Provide hwid (string) or regenerate: true" },
      })
    }
    await database.updateSettings({ subscriptionHwid: nextHwid })
    await database.addAuditLog({
      actorUserId: req.auth!.userId,
      action: "proxies.hwid_update",
      targetType: "server_settings",
      details: { regenerated: body.regenerate === true },
      ipAddress: req.ip,
    })
    return { subscriptionHwid: nextHwid }
  })

  app.post("/api/proxies", { preHandler: authService.requireAuth }, async (req, reply) => {
    const auth = req.auth!
    if (auth.role !== "admin" && !auth.quotas.canManageOwnProxies) {
      return reply.code(403).send({ error: { message: "Forbidden: cannot manage proxies" } })
    }
    const body = (req.body || {}) as {
      uri?: string
      uris?: string[]
      name?: string
      country?: string
      tags?: string[]
    }

    try {
      if (Array.isArray(body.uris) && body.uris.length > 0) {
        const added = []
        for (const u of body.uris) {
          if (!u.trim()) continue
          const created = await proxies.addProxy({
            uri: u.trim(),
            country: body.country,
            tags: body.tags,
            ownerUserId: auth.role === "admin" ? null : auth.userId,
          })
          added.push(proxies.sanitizeProxy(created))
        }
        return { imported: added.length, proxies: added }
      }
      if (!body.uri) {
        return reply.code(400).send({ error: { message: "Proxy URI is required" } })
      }
      const created = await proxies.addProxy({
        uri: body.uri,
        name: body.name,
        country: body.country,
        tags: body.tags,
        ownerUserId: auth.role === "admin" ? null : auth.userId,
      })
      return { proxy: proxies.sanitizeProxy(created) }
    } catch (err) {
      return reply.code(400).send({ error: { message: err instanceof Error ? err.message : String(err) } })
    }
  })

  app.patch("/api/proxies/:id", { preHandler: authService.requireAuth }, async (req, reply) => {
    if (req.auth!.role !== "admin" && !req.auth!.quotas.canManageOwnProxies) {
      return reply.code(403).send({ error: { message: "Forbidden: cannot manage proxies" } })
    }
    const { id } = req.params as { id: string }
    const existing = await proxies.getProxyById(id)
    if (!existing) return reply.code(404).send({ error: { message: "Proxy not found" } })
    if (req.auth!.role !== "admin" && existing.ownerUserId !== req.auth!.userId) {
      return reply.code(403).send({ error: { message: "Forbidden" } })
    }
    const updated = await proxies.updateProxy(id, (req.body || {}) as never)
    return { proxy: updated ? proxies.sanitizeProxy(updated) : null }
  })

  app.delete("/api/proxies/:id", { preHandler: authService.requireAuth }, async (req, reply) => {
    if (req.auth!.role !== "admin" && !req.auth!.quotas.canManageOwnProxies) {
      return reply.code(403).send({ error: { message: "Forbidden: cannot manage proxies" } })
    }
    const { id } = req.params as { id: string }
    const existing = await proxies.getProxyById(id)
    if (!existing) return reply.code(404).send({ error: { message: "Proxy not found" } })
    if (req.auth!.role !== "admin" && existing.ownerUserId !== req.auth!.userId) {
      return reply.code(403).send({ error: { message: "Forbidden" } })
    }
    await proxies.deleteProxy(id)
    return { ok: true }
  })

  app.post("/api/proxies/:id/probe", { preHandler: authService.requireAuth }, async (req, reply) => {
    const auth = req.auth!
    if (auth.role !== "admin" && !auth.quotas.canManageOwnProxies) {
      return reply.code(403).send({ error: { message: "Forbidden: cannot probe proxies" } })
    }
    const { id } = req.params as { id: string }
    const body = (req.body || {}) as { canaryUrl?: string }
    const proxyId = id === "direct" ? null : id

    if (proxyId === null) {
      if (auth.role !== "admin") {
        return reply.code(403).send({ error: { message: "Forbidden: cannot probe direct server egress" } })
      }
    } else {
      const existing = await proxies.getProxyById(proxyId)
      if (!existing) return reply.code(404).send({ error: { message: "Proxy not found" } })
      if (auth.role !== "admin" && existing.ownerUserId !== auth.userId) {
        return reply.code(403).send({ error: { message: "Forbidden" } })
      }
    }

    if (body.canaryUrl) {
      const check = validateProbeCanaryUrl(body.canaryUrl, auth.role === "admin")
      if (!check.ok) {
        return reply.code(400).send({ error: { message: check.message } })
      }
      const result = await proxies.probeProxyCanary(proxyId, check.url.toString())
      return { results: [{ domain: check.url.hostname, result }] }
    }

    const rules = (await proxies.listBypassRules()).filter((r) => r.enabled && r.canaryUrl)
    const results = []
    for (const r of rules.slice(0, 6)) {
      results.push({ domain: r.domainPattern, result: await proxies.probeProxyCanary(proxyId, r.canaryUrl) })
    }
    return { results }
  })

  app.post("/api/proxies/canary-sweep", { preHandler: authService.requireAdmin }, async () => {
    const results = await proxies.runCanarySweep()
    return { probed: results.length, results }
  })

  app.post("/api/proxy-subscriptions", { preHandler: authService.requireAdmin }, async (req, reply) => {
    const body = (req.body || {}) as { name?: string; url?: string; autoUpdateMinutes?: number }
    if (!body.url) return reply.code(400).send({ error: { message: "Subscription URL required" } })
    return await proxies.addSubscription({
      name: body.name || "Proxy Subscription",
      url: body.url,
      autoUpdateMinutes: body.autoUpdateMinutes,
    })
  })

  app.post("/api/proxy-subscriptions/:id/sync", { preHandler: authService.requireAdmin }, async (req) => {
    const { id } = req.params as { id: string }
    return await proxies.syncSubscription(id)
  })

  app.patch("/api/proxy-subscriptions/:id", { preHandler: authService.requireAdmin }, async (req, reply) => {
    const { id } = req.params as { id: string }
    const body = (req.body || {}) as { name?: string; autoUpdateMinutes?: number; enabled?: boolean }
    const updated = await proxies.updateSubscription(id, body)
    if (!updated) return reply.code(404).send({ error: { message: "Subscription not found" } })
    return { subscription: updated }
  })

  app.delete("/api/proxy-subscriptions/:id", { preHandler: authService.requireAdmin }, async (req) => {
    const { id } = req.params as { id: string }
    return { ok: await proxies.deleteSubscription(id) }
  })

  app.post("/api/bypass-rules", { preHandler: authService.requireAdmin }, async (req, reply) => {
    const body = (req.body || {}) as Record<string, unknown>
    if (!body.domainPattern || !body.service) {
      return reply.code(400).send({ error: { message: "domainPattern and service are required" } })
    }
    return { rule: await proxies.upsertBypassRule(body as never) }
  })

  app.delete("/api/bypass-rules/:id", { preHandler: authService.requireAdmin }, async (req) => {
    const { id } = req.params as { id: string }
    return { ok: await proxies.deleteBypassRule(id) }
  })

  app.post("/api/singbox/reload", { preHandler: authService.requireAdmin }, async () => {
    await proxies.syncSingbox()
    return { singbox: proxies.singbox.getStatus() }
  })

  app.post("/api/doh/test", { preHandler: authService.requireAdmin }, async (req) => {
    const body = (req.body || {}) as { hostname?: string }
    const settings = database.getSettings()
    return await proxies.doh.resolve(body.hostname || "api.anthropic.com", {
      dohServers: settings.dohServers,
      forceIpv4: settings.forceIpv4,
    })
  })

  // --- Model Router Center (Admins manage global/shared profiles; every user can manage personal profiles) ---
  app.get("/api/model-routes", { preHandler: authService.requireAuth }, async (req) => {
    return { routes: await router.listModelRoutes(req.auth!) }
  })

  app.post("/api/model-routes", { preHandler: authService.requireAuth }, async (req, reply) => {
    const body = (req.body || {}) as Record<string, unknown>
    const orch = body.orchestrator as { roles?: { worker?: { model?: string; fallbackModels?: string[] } } } | undefined
    const derivedTarget =
      (typeof body.targetModel === "string" && body.targetModel.trim()) ||
      (typeof orch?.roles?.worker?.model === "string" && orch.roles.worker.model.trim()) ||
      ""
    if (!body.name || !body.pattern || !derivedTarget) {
      return reply
        .code(400)
        .send({ error: { message: "name, pattern, and worker targetModel are required" } })
    }
    try {
      const payload = {
        ...body,
        targetModel: derivedTarget,
        fallbackModels: Array.isArray(body.fallbackModels)
          ? body.fallbackModels
          : Array.isArray(orch?.roles?.worker?.fallbackModels)
            ? orch.roles.worker.fallbackModels
            : [],
      }
      return { route: await router.upsertModelRoute(payload as never, req.auth!) }
    } catch (err) {
      const msg = err instanceof Error ? err.message : String(err)
      return reply.code(msg.includes("Forbidden") ? 403 : 400).send({ error: { message: msg } })
    }
  })

  app.delete("/api/model-routes/:id", { preHandler: authService.requireAuth }, async (req, reply) => {
    const { id } = req.params as { id: string }
    const res = await router.deleteModelRoute(id, req.auth!)
    if (res.forbidden) {
      return reply.code(403).send({ error: { message: "Cannot delete another user's model profile" } })
    }
    return { ok: res.ok }
  })

  // --- Monitor & Token Analytics ---
  app.get("/api/logs/requests", { preHandler: authService.requireAuth }, async (req) => {
    const q = req.query as { limit?: string }
    const limit = Math.min(500, Math.max(1, Number(q.limit || 100)))
    const rows =
      req.auth!.role === "admin"
        ? await database.query<Record<string, unknown>>(
            "SELECT * FROM request_logs ORDER BY timestamp DESC LIMIT ?",
            [limit]
          )
        : await database.query<Record<string, unknown>>(
            "SELECT * FROM request_logs WHERE user_id = ? ORDER BY timestamp DESC LIMIT ?",
            [req.auth!.userId, limit]
          )
    return {
      logs: rows.map((r) => {
        const parsed = parseEffortVariant(String(r.resolved_model || ""))
        return {
          ...r,
          base_model: parsed.baseId,
          effort: parsed.effort,
          display_model: cleanBaseDisplayName(parsed.baseId),
        }
      }),
    }
  })

  app.get("/api/stats/tokens", { preHandler: authService.requireAuth }, async (req) => {
    const auth = req.auth!
    const whereClause = auth.role === "admin" ? "" : "WHERE user_id = ?"
    const params = auth.role === "admin" ? [] : [auth.userId]

    // Lookup friendly display names from currently connected accounts
    const knownDisplayNames = new Map<string, string>()
    for (const acc of await accounts.listVisibleAccounts(auth)) {
      const dm = acc.quota.modelDisplayNames || {}
      for (const [k, v] of Object.entries(dm)) {
        const base = canonicalModelKey(parseEffortVariant(k).baseId)
        if (v && !knownDisplayNames.has(base)) {
          knownDisplayNames.set(base, cleanBaseDisplayName(base, v))
        }
      }
    }

    const rawByModel = await database.query<{
      model: string
      provider: string
      requests: number
      input_tokens: number
      output_tokens: number
      cached_tokens: number
      cost_usd: number
      total_latency_ms: number
    }>(
      `SELECT resolved_model as model, provider, COUNT(*) as requests,
        COALESCE(SUM(input_tokens), 0) as input_tokens,
        COALESCE(SUM(output_tokens), 0) as output_tokens,
        COALESCE(SUM(cached_tokens), 0) as cached_tokens,
        COALESCE(SUM(estimated_cost_usd), 0) as cost_usd,
        COALESCE(SUM(latency_ms), 0) as total_latency_ms
       FROM request_logs ${whereClause}
       GROUP BY resolved_model, provider`,
      params
    )

    // Collapse effort variants (e.g. gemini-4-neon-low + gemini-4-neon-medium -> gemini-4-neon)
    const collapsedMap = new Map<
      string,
      {
        model: string
        displayName: string
        provider: string
        requests: number
        input_tokens: number
        output_tokens: number
        cached_tokens: number
        cost_usd_exact: number
        total_latency_ms: number
        efforts: Set<string>
      }
    >()

    for (const r of rawByModel) {
      const parsed = parseEffortVariant(String(r.model || ""))
      const baseId = canonicalModelKey(parsed.baseId || String(r.model || "unknown")) || "unknown"
      const key = `${r.provider}::${baseId}`
      let agg = collapsedMap.get(key)
      if (!agg) {
        agg = {
          model: baseId,
          displayName: knownDisplayNames.get(baseId) || cleanBaseDisplayName(baseId),
          provider: r.provider,
          requests: 0,
          input_tokens: 0,
          output_tokens: 0,
          cached_tokens: 0,
          cost_usd_exact: 0,
          total_latency_ms: 0,
          efforts: new Set<string>(),
        }
        collapsedMap.set(key, agg)
      }
      agg.requests += Number(r.requests || 0)
      agg.input_tokens += Number(r.input_tokens || 0)
      agg.output_tokens += Number(r.output_tokens || 0)
      agg.cached_tokens += Number(r.cached_tokens || 0)
      agg.cost_usd_exact += Number(r.cost_usd || 0)
      agg.total_latency_ms += Number(r.total_latency_ms || 0)
      if (parsed.effort) agg.efforts.add(parsed.effort)
    }

    const byModel = Array.from(collapsedMap.values())
      .map((a) => ({
        model: a.model,
        displayName: a.displayName,
        provider: a.provider,
        requests: a.requests,
        input_tokens: a.input_tokens,
        output_tokens: a.output_tokens,
        cached_tokens: a.cached_tokens,
        cost_usd: Number(a.cost_usd_exact.toFixed(3)),
        cost_usd_exact: Number(a.cost_usd_exact.toFixed(6)),
        avg_latency_ms: Math.round(a.total_latency_ms / Math.max(1, a.requests)),
        efforts: Array.from(a.efforts),
      }))
      .sort(
        (a, b) =>
          b.cost_usd_exact - a.cost_usd_exact ||
          b.input_tokens + b.output_tokens - (a.input_tokens + a.output_tokens) ||
          b.requests - a.requests
      )
      .slice(0, 40)

    const rawByProvider = await database.query<{
      provider: string
      requests: number
      input_tokens: number
      output_tokens: number
      cached_tokens: number
      cost_usd: number
    }>(
      `SELECT provider, COUNT(*) as requests,
        COALESCE(SUM(input_tokens), 0) as input_tokens,
        COALESCE(SUM(output_tokens), 0) as output_tokens,
        COALESCE(SUM(cached_tokens), 0) as cached_tokens,
        COALESCE(SUM(estimated_cost_usd), 0) as cost_usd
       FROM request_logs ${whereClause}
       GROUP BY provider ORDER BY requests DESC`,
      params
    )

    const byProvider = rawByProvider.map((r) => {
      const exact = Number(r.cost_usd || 0)
      return {
        provider: r.provider,
        requests: Number(r.requests || 0),
        input_tokens: Number(r.input_tokens || 0),
        output_tokens: Number(r.output_tokens || 0),
        cached_tokens: Number(r.cached_tokens || 0),
        cost_usd: Number(exact.toFixed(3)),
        cost_usd_exact: Number(exact.toFixed(6)),
      }
    })

    return { byModel, byProvider }
  })

  app.delete("/api/logs/requests", { preHandler: authService.requireAdmin }, async (req) => {
    const q = (req.query || {}) as { provider?: string }
    const provider = q.provider?.trim() || ""
    const res = provider
      ? await database.execute("DELETE FROM request_logs WHERE provider = ?", [provider])
      : await database.execute("DELETE FROM request_logs")
    const deleted = Number(res.changes || 0)
    await accounts.reconcileBillingSpend(provider || undefined).catch(() => {})
    await database.addAuditLog({
      actorUserId: req.auth!.userId,
      action: "request_logs.clear",
      targetType: "request_logs",
      targetId: provider || "all",
      details: { deleted, provider: provider || null },
      ipAddress: req.ip,
    })
    return { ok: true, deleted }
  })

  app.get("/api/logs/audit", { preHandler: authService.requireAdmin }, async () => {
    const rows = await database.query("SELECT * FROM audit_logs ORDER BY timestamp DESC LIMIT 200")
    return { logs: rows }
  })

  const parseOptionalExpiresAt = (
    raw: unknown
  ): { ok: true; value: string | null } | { ok: false; message: string } => {
    if (raw === undefined || raw === null || raw === "") {
      return { ok: true, value: null }
    }
    if (typeof raw !== "string") {
      return { ok: false, message: "expiresAt must be an ISO date string or null" }
    }
    const trimmed = raw.trim()
    if (!trimmed) return { ok: true, value: null }
    const ms = Date.parse(trimmed)
    if (!Number.isFinite(ms)) {
      return { ok: false, message: "Invalid expiresAt date format" }
    }
    return { ok: true, value: new Date(ms).toISOString() }
  }

  // --- Admin: Users & Scoped User API Keys ---
  app.get("/api/users", { preHandler: authService.requireAdmin }, async () => {
    const users = await database.query<Record<string, unknown>>("SELECT * FROM users ORDER BY created_at ASC")
    const keys = await database.query<Record<string, unknown>>(
      "SELECT id, user_id, name, key_prefix, scopes_json, revoked, expires_at, last_used_at, created_at FROM api_keys ORDER BY created_at DESC"
    )
    const startOfMonth = new Date()
    startOfMonth.setUTCDate(1)
    startOfMonth.setUTCHours(0, 0, 0, 0)
    const monthlyRows = await database.query<{ user_id: string; total: number }>(
      `SELECT user_id, COALESCE(SUM(input_tokens + output_tokens), 0) as total
       FROM request_logs
       WHERE timestamp >= ?
       GROUP BY user_id`,
      [startOfMonth.toISOString()]
    )
    const monthlyUsageByUser = new Map<string, number>()
    for (const row of monthlyRows) {
      monthlyUsageByUser.set(String(row.user_id), Number(row.total || 0))
    }

    return {
      users: users.map((u) => {
        const uid = String(u.id)
        const onlinePcs = pcBridge
          .getClientsForUser(uid)
          .filter((c) => c.userId === uid)
        let parsedQuotas: unknown = {}
        try {
          parsedQuotas = JSON.parse(String(u.quotas_json || "{}"))
        } catch {
          parsedQuotas = {}
        }
        return {
          id: u.id,
          username: u.username,
          displayName: u.display_name,
          role: u.role,
          enabled: u.enabled === true || u.enabled === 1 || u.enabled === "1" || u.enabled === "true",
          quotas: normalizeUserQuotas(parsedQuotas),
          monthlyTokensUsed: monthlyUsageByUser.get(uid) || 0,
          notes: u.notes,
          createdAt: u.created_at,
          onlinePcs,
          apiKeys: keys
            .filter((k) => k.user_id === u.id)
            .map((k) => ({
              id: k.id,
              name: k.name,
              keyPrefix: k.key_prefix,
              scopes: JSON.parse(String(k.scopes_json || '["*"]')),
              revoked: Boolean(k.revoked),
              expiresAt: k.expires_at ? String(k.expires_at) : null,
              lastUsedAt: k.last_used_at,
              createdAt: k.created_at,
            })),
        }
      }),
    }
  })

  app.delete("/api/users/:id/pc-bridge/binding", { preHandler: authService.requireAdmin }, async (req, reply) => {
    const { id } = req.params as { id: string }
    const q = (req.query || {}) as { clientId?: string }
    const existing = await database.queryOne<{ id: string }>("SELECT id FROM users WHERE id = ?", [id])
    if (!existing) return reply.code(404).send({ error: { message: "User not found" } })
    const res = await pcBridge.disconnectUserPcBridge(id, q.clientId)
    await database.addAuditLog({
      actorUserId: req.auth!.userId,
      action: "admin.pc_bridge.disconnect",
      targetType: "user",
      targetId: id,
      details: {
        clientId: q.clientId || null,
        disconnected: res.disconnected,
        ...(res.previous ? { hostname: res.previous.hostname, machineId: res.previous.machineId } : {}),
      },
      ipAddress: req.ip,
    })
    return { ok: true, unbound: res.disconnected > 0, disconnected: res.disconnected, previous: res.previous }
  })

  app.post("/api/users", { preHandler: authService.requireAdmin }, async (req, reply) => {
    const body = (req.body || {}) as {
      username?: string
      displayName?: string
      role?: "admin" | "user"
      quotas?: Partial<UserQuotas>
      notes?: string
      createInitialKey?: boolean
      initialKeyName?: string
      initialKeyExpiresAt?: string | null
    }
    if (!body.username?.trim()) {
      return reply.code(400).send({ error: { message: "username is required" } })
    }
    const parsedInitialExp = parseOptionalExpiresAt(body.initialKeyExpiresAt)
    if (!parsedInitialExp.ok) {
      return reply.code(400).send({ error: { message: parsedInitialExp.message } })
    }
    const id = generateId("usr")
    const now = new Date().toISOString()
    const quotas: UserQuotas = normalizeUserQuotas({ ...DEFAULT_USER_QUOTAS, ...(body.quotas || {}) })

    try {
      await database.execute(
        `INSERT INTO users (id, username, display_name, role, enabled, quotas_json, notes, created_at, updated_at)
         VALUES (?, ?, ?, ?, 1, ?, ?, ?, ?)`,
        [
          id,
          body.username.trim(),
          body.displayName?.trim() || body.username.trim(),
          body.role === "admin" ? "admin" : "user",
          JSON.stringify(quotas),
          body.notes || "",
          now,
          now,
        ]
      )
    } catch (err) {
      return reply.code(409).send({ error: { message: err instanceof Error ? err.message : "Username exists" } })
    }

    let initialApiKey: { id: string; name: string; key: string; prefix: string; expiresAt: string | null } | null = null
    if (body.createInitialKey !== false) {
      const gen = generateUserApiKey()
      const keyId = generateId("key")
      const initialKeyName = body.initialKeyName?.trim() || generateDefaultApiKeyName()
      await database.execute(
        `INSERT INTO api_keys (id, user_id, name, key_prefix, key_hash, scopes_json, revoked, expires_at, created_at)
         VALUES (?, ?, ?, ?, ?, '["*"]', 0, ?, ?)`,
        [keyId, id, initialKeyName, gen.prefix, gen.hash, parsedInitialExp.value, now]
      )
      initialApiKey = {
        id: keyId,
        name: initialKeyName,
        key: gen.plaintext,
        prefix: gen.prefix,
        expiresAt: parsedInitialExp.value,
      }
    }

    await database.addAuditLog({
      actorUserId: req.auth!.userId,
      action: "user.create",
      targetType: "user",
      targetId: id,
      details: {
        username: body.username,
        role: body.role || "user",
        maxMonthlyTokens: quotas.maxMonthlyTokens,
        initialKeyExpiresAt: parsedInitialExp.value,
      },
      ipAddress: req.ip,
    })

    return {
      user: { id, username: body.username.trim(), displayName: body.displayName || body.username.trim(), role: body.role || "user", quotas },
      initialApiKey,
    }
  })

  app.patch("/api/users/:id", { preHandler: authService.requireAdmin }, async (req, reply) => {
    const { id } = req.params as { id: string }
    const existing = await database.queryOne<Record<string, unknown>>("SELECT * FROM users WHERE id = ?", [id])
    if (!existing) return reply.code(404).send({ error: { message: "User not found" } })
    const body = (req.body || {}) as {
      displayName?: string
      role?: "admin" | "user"
      enabled?: boolean
      quotas?: Partial<UserQuotas>
      notes?: string
    }
    const mergedQuotas = normalizeUserQuotas({
      ...DEFAULT_USER_QUOTAS,
      ...JSON.parse(String(existing.quotas_json || "{}")),
      ...(body.quotas || {}),
    })
    await database.execute(
      `UPDATE users SET display_name = ?, role = ?, enabled = ?, quotas_json = ?, notes = ?, updated_at = ? WHERE id = ?`,
      [
        String(body.displayName ?? existing.display_name ?? ""),
        id === "admin" ? "admin" : String(body.role ?? existing.role ?? "user"),
        id === "admin" ? 1 : body.enabled === undefined ? Number(existing.enabled ?? 1) : body.enabled ? 1 : 0,
        JSON.stringify(mergedQuotas),
        String(body.notes ?? existing.notes ?? ""),
        new Date().toISOString(),
        id,
      ]
    )
    return { ok: true, quotas: mergedQuotas }
  })

  app.delete("/api/users/:id", { preHandler: authService.requireAdmin }, async (req, reply) => {
    const { id } = req.params as { id: string }
    if (id === "admin") return reply.code(400).send({ error: { message: "Cannot delete built-in root admin" } })
    await database.execute("DELETE FROM users WHERE id = ?", [id])
    return { ok: true }
  })

  app.post("/api/users/:id/api-keys", { preHandler: authService.requireAdmin }, async (req, reply) => {
    const { id } = req.params as { id: string }
    const user = await database.queryOne<{ id: string }>("SELECT id FROM users WHERE id = ?", [id])
    if (!user) return reply.code(404).send({ error: { message: "User not found" } })
    const body = (req.body || {}) as { name?: string; scopes?: string[]; expiresAt?: string | null }
    const parsedExp = parseOptionalExpiresAt(body.expiresAt)
    if (!parsedExp.ok) {
      return reply.code(400).send({ error: { message: parsedExp.message } })
    }
    const gen = generateUserApiKey()
    const keyId = generateId("key")
    const keyName = body.name?.trim() || generateDefaultApiKeyName()
    const now = new Date().toISOString()

    await database.execute(
      `INSERT INTO api_keys (id, user_id, name, key_prefix, key_hash, scopes_json, revoked, expires_at, created_at)
       VALUES (?, ?, ?, ?, ?, ?, 0, ?, ?)`,
      [
        keyId,
        id,
        keyName,
        gen.prefix,
        gen.hash,
        JSON.stringify(body.scopes || ["*"]),
        parsedExp.value,
        now,
      ]
    )

    await database.addAuditLog({
      actorUserId: req.auth!.userId,
      action: "api_key.create",
      targetType: "api_key",
      targetId: keyId,
      details: { userId: id, name: keyName, prefix: gen.prefix, expiresAt: parsedExp.value },
      ipAddress: req.ip,
    })

    // Returned ONCE in plaintext on creation!
    return { id: keyId, name: keyName, key: gen.plaintext, prefix: gen.prefix, expiresAt: parsedExp.value }
  })

  app.patch("/api/api-keys/:keyId", { preHandler: authService.requireAdmin }, async (req, reply) => {
    const { keyId } = req.params as { keyId: string }
    const existing = await database.queryOne<Record<string, unknown>>(
      "SELECT id, name, expires_at FROM api_keys WHERE id = ?",
      [keyId]
    )
    if (!existing) return reply.code(404).send({ error: { message: "API key not found" } })
    const body = (req.body || {}) as { name?: string; expiresAt?: string | null }
    let nextExpiresAt: string | null = existing.expires_at ? String(existing.expires_at) : null
    if (body.expiresAt !== undefined) {
      const parsedExp = parseOptionalExpiresAt(body.expiresAt)
      if (!parsedExp.ok) {
        return reply.code(400).send({ error: { message: parsedExp.message } })
      }
      nextExpiresAt = parsedExp.value
    }
    const nextName =
      typeof body.name === "string" && body.name.trim()
        ? body.name.trim()
        : String(existing.name || generateDefaultApiKeyName())
    await database.execute("UPDATE api_keys SET name = ?, expires_at = ? WHERE id = ?", [
      nextName,
      nextExpiresAt,
      keyId,
    ])
    return { ok: true, id: keyId, name: nextName, expiresAt: nextExpiresAt }
  })

  app.delete("/api/api-keys/:keyId", { preHandler: authService.requireAdmin }, async (req) => {
    const { keyId } = req.params as { keyId: string }
    await database.execute("UPDATE api_keys SET revoked = 1 WHERE id = ?", [keyId])
    return { ok: true }
  })

  // --- Self-Service Personal API Keys (multiple named tokens per account, default 8-char UUID) ---
  app.get("/api/user/api-keys", { preHandler: authService.requireAuth }, async (req) => {
    const userId = req.auth!.userId
    const rows = await database.query<Record<string, unknown>>(
      "SELECT id, name, key_prefix, scopes_json, revoked, expires_at, last_used_at, created_at FROM api_keys WHERE user_id = ? ORDER BY created_at DESC",
      [userId]
    )
    return {
      currentApiKeyId: req.auth!.apiKeyId || null,
      isMasterAdmin: Boolean(req.auth!.isMasterAdmin),
      apiKeys: rows.map((k) => {
        let scopes: string[] = ["*"]
        try {
          scopes = JSON.parse(String(k.scopes_json || '["*"]'))
        } catch {
          scopes = ["*"]
        }
        return {
          id: String(k.id),
          name: String(k.name || ""),
          keyPrefix: String(k.key_prefix || ""),
          scopes,
          revoked: Boolean(k.revoked),
          expiresAt: k.expires_at ? String(k.expires_at) : null,
          lastUsedAt: k.last_used_at ? String(k.last_used_at) : null,
          createdAt: String(k.created_at || ""),
        }
      }),
    }
  })

  app.post("/api/user/api-keys", { preHandler: authService.requireAuth }, async (req, reply) => {
    const userId = req.auth!.userId
    const body = (req.body || {}) as { name?: string; scopes?: string[]; expiresAt?: string | null }
    const parsedExp = parseOptionalExpiresAt(body.expiresAt)
    if (!parsedExp.ok) {
      return reply.code(400).send({ error: { message: parsedExp.message } })
    }
    const gen = generateUserApiKey()
    const keyId = generateId("key")
    const keyName = body.name?.trim() || generateDefaultApiKeyName()
    const now = new Date().toISOString()

    await database.execute(
      `INSERT INTO api_keys (id, user_id, name, key_prefix, key_hash, scopes_json, revoked, expires_at, created_at)
       VALUES (?, ?, ?, ?, ?, ?, 0, ?, ?)`,
      [
        keyId,
        userId,
        keyName,
        gen.prefix,
        gen.hash,
        JSON.stringify(body.scopes || req.auth!.scopes || ["*"]),
        parsedExp.value,
        now,
      ]
    )

    await database.addAuditLog({
      actorUserId: userId,
      action: "api_key.create_self",
      targetType: "api_key",
      targetId: keyId,
      details: { userId, name: keyName, prefix: gen.prefix, expiresAt: parsedExp.value },
      ipAddress: req.ip,
    })

    return { id: keyId, name: keyName, key: gen.plaintext, prefix: gen.prefix, expiresAt: parsedExp.value }
  })

  app.patch("/api/user/api-keys/:keyId", { preHandler: authService.requireAuth }, async (req, reply) => {
    const { keyId } = req.params as { keyId: string }
    const existing = await database.queryOne<Record<string, unknown>>(
      "SELECT id, user_id, name, expires_at FROM api_keys WHERE id = ?",
      [keyId]
    )
    if (!existing) return reply.code(404).send({ error: { message: "API key not found" } })
    if (String(existing.user_id) !== req.auth!.userId && req.auth!.role !== "admin") {
      return reply.code(403).send({ error: { message: "Forbidden" } })
    }
    const body = (req.body || {}) as { name?: string; expiresAt?: string | null }
    let nextExpiresAt: string | null = existing.expires_at ? String(existing.expires_at) : null
    if (body.expiresAt !== undefined) {
      const parsedExp = parseOptionalExpiresAt(body.expiresAt)
      if (!parsedExp.ok) {
        return reply.code(400).send({ error: { message: parsedExp.message } })
      }
      nextExpiresAt = parsedExp.value
    }
    const nextName =
      typeof body.name === "string" && body.name.trim()
        ? body.name.trim()
        : String(existing.name || generateDefaultApiKeyName())
    await database.execute("UPDATE api_keys SET name = ?, expires_at = ? WHERE id = ?", [
      nextName,
      nextExpiresAt,
      keyId,
    ])
    return { ok: true, id: keyId, name: nextName, expiresAt: nextExpiresAt }
  })

  app.delete("/api/user/api-keys/:keyId", { preHandler: authService.requireAuth }, async (req, reply) => {
    const { keyId } = req.params as { keyId: string }
    const existing = await database.queryOne<{ id: string; user_id: string }>(
      "SELECT id, user_id FROM api_keys WHERE id = ?",
      [keyId]
    )
    if (!existing) return reply.code(404).send({ error: { message: "API key not found" } })
    if (String(existing.user_id) !== req.auth!.userId && req.auth!.role !== "admin") {
      return reply.code(403).send({ error: { message: "Forbidden" } })
    }
    await database.execute("UPDATE api_keys SET revoked = 1 WHERE id = ?", [keyId])
    return { ok: true }
  })

  // --- Per-User Personal Agent & Context Preferences (available to ALL authenticated users!) ---
  app.get("/api/user/preferences", { preHandler: authService.requireAuth }, async (req) => {
    const userId = req.auth!.userId
    const preferences = await database.getUserPreferences(userId)
    const effective = await database.getEffectiveAgentSettings(userId)
    const publicPreferences = preferences
    return { preferences: publicPreferences, effective }
  })

  app.patch("/api/user/preferences", { preHandler: authService.requireAuth }, async (req) => {
    const userId = req.auth!.userId
    const patch = (req.body || {}) as Partial<UserAgentPreferences>
    const preferences = await database.updateUserPreferences(userId, patch)
    const effective = await database.getEffectiveAgentSettings(userId)
    const publicPreferences = preferences
    bus.publish({
      type: "user.preferences.updated",
      userId,
      payload: { preferences: publicPreferences, effective },
    })
    return { preferences: publicPreferences, effective }
  })

  // --- Admin: Full Server Settings & Runtime Controls (no SSH needed!) ---
  app.get("/api/settings", { preHandler: authService.requireAuth }, async (req) => {
    if (req.auth!.role !== "admin") {
      return {
        settings: database.getPublicSettingsSnapshot(),
        canEdit: false,
      }
    }
    const settings = database.getSettings()
    return {
      settings,
      canEdit: true,
      database: database.getBackendInfo(),
      singbox: proxies.singbox.getStatus(),
    }
  })

  app.patch("/api/settings", { preHandler: authService.requireAdmin }, async (req) => {
    const patch = (req.body || {}) as Partial<ServerSettings>
    const updated = await database.updateSettings(patch)
    if (patch.dohServers) {
      proxies.doh.clearCache()
      await proxies.syncSingbox()
    }
    await database.addAuditLog({
      actorUserId: req.auth!.userId,
      action: "settings.update",
      targetType: "server_settings",
      details: patch as Record<string, unknown>,
      ipAddress: req.ip,
    })
    bus.publish({
      type: "settings.updated",
      userId: null,
      payload: { settings: updated },
    })
    if (
      patch.pluginUpdateCheckIntervalMin !== undefined ||
      patch.serverPluginAutoUpdate !== undefined
    ) {
      bus.publish({
        type: "plugins.updated",
        userId: null,
        payload: {
          action: "settings_changed",
          pluginUpdateCheckIntervalMin: updated.pluginUpdateCheckIntervalMin,
          serverPluginAutoUpdate: updated.serverPluginAutoUpdate,
        },
      })
    }
    return { settings: updated }
  })

  app.post("/api/admin/clear-cooldowns", { preHandler: authService.requireAdmin }, async () => {
    await database.execute(
      "UPDATE accounts SET cooldown_until = NULL, health_status = 'healthy', last_error = '' WHERE enabled = 1"
    )
    await database.execute(
      "UPDATE proxies SET cooldown_until = NULL, fail_count = 0, health_status = 'unchecked' WHERE enabled = 1"
    )
    proxies.doh.clearCache()
    return { ok: true }
  })

  // --- WebSocket: Authenticated Proxy TCP Tunnel for Desktop Embedded OAuth Browser (/ws/proxy-tunnel) ---
  app.get("/ws/proxy-tunnel", { websocket: true }, async (socket, req) => {
    const token = authService.extractToken(req)
    const auth = await authService.authenticateToken(token)
    if (!auth) {
      socket.close(4401, "Unauthorized")
      return
    }
    if (
      auth.gatewayOnly ||
      auth.scopes.includes("gateway_only") ||
      (auth.role !== "admin" && !auth.quotas.canManageOwnProxies)
    ) {
      socket.close(4403, "Forbidden: proxy tunnel permission required")
      return
    }

    const parsedUrl = new URL(req.url || "/ws/proxy-tunnel", "http://localhost")
    const hostParam = parsedUrl.searchParams.get("host") || ""
    const portParam = Number(parsedUrl.searchParams.get("port") || "443")
    const proxyModeRaw = parsedUrl.searchParams.get("proxyMode") || ""
    const proxyMode = (["auto", "direct", "specific", "pool"].includes(proxyModeRaw)
      ? proxyModeRaw
      : undefined) as "auto" | "direct" | "specific" | "pool" | undefined
    const proxyId = parsedUrl.searchParams.get("proxyId") || null
    const proxyCountry = parsedUrl.searchParams.get("proxyCountry") || null
    const preferGoogleClean =
      parsedUrl.searchParams.get("preferGoogleClean") === "1" ||
      parsedUrl.searchParams.get("preferGoogleClean") === "true"

    if (auth.role !== "admin") {
      if (proxyMode === "direct" || proxyId === "direct") {
        socket.close(4403, "Forbidden: direct server egress is admin-only")
        return
      }
      if (proxyId) {
        const ownedProxy = await proxies.getProxyById(proxyId)
        if (!ownedProxy || ownedProxy.ownerUserId !== auth.userId) {
          socket.close(4403, "Forbidden: proxy does not belong to current user")
          return
        }
      }
    }

    const targetCheck = validateTunnelTarget(hostParam, portParam)
    if (!targetCheck.ok) {
      socket.close(4403, targetCheck.reason || "Blocked target")
      return
    }

    let closed = false
    let upstream: import("node:net").Socket | null = null
    const pendingWrites: Buffer[] = []

    const toBuf = (data: unknown): Buffer => {
      if (Buffer.isBuffer(data)) return data
      if (data instanceof ArrayBuffer) return Buffer.from(data)
      if (Array.isArray(data)) return Buffer.concat(data.map((d) => (Buffer.isBuffer(d) ? d : Buffer.from(d))))
      if (ArrayBuffer.isView(data)) return Buffer.from(data.buffer, data.byteOffset, data.byteLength)
      return Buffer.from(String(data))
    }

    const closeAll = () => {
      if (closed) return
      closed = true
      pendingWrites.length = 0
      if (upstream && !upstream.destroyed) {
        upstream.destroy()
      }
      if (socket.readyState === 1 || socket.readyState === 0) {
        try {
          socket.close(1000)
        } catch {
          // ignore
        }
      }
    }

    socket.on("message", (raw: unknown, isBinary?: boolean) => {
      if (closed) return
      // Ignore any stray control text frames from client; only binary frames carry TCP payload
      if (isBinary === false) return
      const buf = toBuf(raw)
      if (buf.length === 0) return
      if (upstream && !upstream.destroyed) {
        upstream.write(buf)
      } else if (pendingWrites.length < 64) {
        pendingWrites.push(buf)
      }
    })
    socket.on("close", closeAll)
    socket.on("error", closeAll)

    try {
      const opened = await proxies.openTcpTunnel({
        host: targetCheck.host,
        port: targetCheck.port,
        proxyMode,
        proxyId,
        proxyCountry,
        ownerUserId: auth.userId,
        preferGoogleClean,
        timeoutMs: 15_000,
      })

      if (closed || socket.readyState !== 1) {
        opened.socket.destroy()
        return
      }

      upstream = opened.socket

      socket.send(
        JSON.stringify({
          type: "ready",
          mode: opened.route.mode,
          proxyId: opened.route.proxy?.id || null,
          proxyName: opened.route.proxy?.name || null,
          proxyCountry: opened.route.proxy?.country || null,
        })
      )

      if (opened.initialData.length > 0 && socket.readyState === 1) {
        socket.send(opened.initialData)
      }

      for (const chunk of pendingWrites) {
        if (!upstream.destroyed) upstream.write(chunk)
      }
      pendingWrites.length = 0

      upstream.on("data", (chunk: Buffer) => {
        if (closed || socket.readyState !== 1) {
          upstream?.destroy()
          return
        }
        socket.send(chunk)
      })
      upstream.on("end", () => {
        if (!closed && socket.readyState === 1) {
          try {
            socket.close(1000)
          } catch {
            // ignore
          }
        }
      })
      upstream.on("error", () => closeAll())
      upstream.on("close", () => closeAll())
    } catch (err) {
      const message = err instanceof Error ? err.message : String(err)
      if (!closed && socket.readyState === 1) {
        try {
          socket.send(JSON.stringify({ type: "error", message }))
          socket.close(1011, message.slice(0, 120))
        } catch {
          // ignore
        }
      }
      closeAll()
    }
  })
}
