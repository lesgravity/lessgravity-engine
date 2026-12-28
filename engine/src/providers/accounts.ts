import type { EngineDatabase } from "../db/database.js"
import type { EventBus } from "../events/bus.js"
import { GOOGLE_GEO_CACHE_KEY, type ProxyManager } from "../network/proxy-manager.js"
import type { PluginRuntimeHost } from "../plugins/runtime-host.js"
import type { InstalledPlugin } from "../plugins/types.js"
import type { AuthContext } from "../security/auth.js"
import type { CryptoVault } from "../security/crypto.js"
import { generateId } from "../security/crypto.js"
import {
  canonicalModelKey,
  getAntigravityHeaders,
  getAntigravityLoadCodeAssistBody,
  getCloudCodeCandidateBaseUrls,
  getGeminiCliLoadCodeAssistBody,
  isAntigravityNonChatModel,
  isGoogleCloudCodeAccount,
  mapAntigravityTierDisplayName,
  normalizeEffortToken,
  parseEffortVariant,
  refreshAntigravityHubVersionIfStale,
} from "./antigravity-client.js"
import { PROVIDER_META, TIER_RANK } from "./catalog.js"
import { isLocalOrLanUrl } from "./local-api-discovery.js"
import { parseCopilotUserQuota, type CopilotUserResponseRaw } from "./copilot-quota.js"
import { computeOverallQuotaPct, normalizeAccountQuotaState } from "./quota-utils.js"
import { pricingRegistry } from "./pricing.js"
import type {
  AccountBillingState,
  AccountCredentials,
  AccountHealthStatus,
  AccountQuotaState,
  AccountRateLimitSnapshot,
  AccountRecord,
  AccountTier,
  AuthType,
  ProviderId,
  QuotaGroup,
  QuotaWindowLimit,
} from "./types.js"

/**
 * `client_version` sent to the ChatGPT Codex backend. The backend FILTERS the model list by this version
 * (e.g. 0.99.0 -> only a hidden helper model, 0.200.0 -> the gpt-6.x family), so a deliberately high
 * value always returns every model the account is entitled to, no matter how new the models are.
 */
const CODEX_CLIENT_VERSION = "99.0.0"

function defaultSubscriptionName(acc: Pick<AccountRecord, "provider" | "tier" | "authType">): string {
  if (acc.authType === "api_key") return "API Key (PAYG)"
  if (acc.authType === "relay") return "Relay / Proxy"
  const t = acc.tier
  switch (acc.provider) {
    case "antigravity":
      return t === "ultra" ? "Google AI Ultra" : t === "free" ? "Google AI Free" : "Google AI Pro"
    case "claude":
      return t === "max" ? "Claude Max" : t === "team" ? "Claude Team" : t === "free" ? "Claude Free" : "Claude Pro"
    case "codex":
      return t === "pro" ? "ChatGPT Pro" : t === "team" ? "ChatGPT Team" : t === "free" ? "ChatGPT Free" : "ChatGPT Plus"
    case "copilot":
      return t === "free" ? "Copilot Free" : "Copilot Pro"
    case "zcode":
      return "ZCode Plan"
    case "gemini":
      return t === "ultra" ? "Google AI Ultra" : t === "pro" ? "Google AI Pro" : "Google Gemini"
    default:
      return t.toUpperCase()
  }
}

function parseAntigravityQuotaSummaryResponse(summaryJson: unknown): QuotaGroup[] {
  if (!summaryJson || typeof summaryJson !== "object") return []
  const root = summaryJson as Record<string, unknown>
  const nested =
    root.quotaSummary && typeof root.quotaSummary === "object"
      ? (root.quotaSummary as Record<string, unknown>)
      : null
  const rawGroups = Array.isArray(root.groups)
    ? root.groups
    : nested && Array.isArray(nested.groups)
      ? nested.groups
      : []

  const groups: QuotaGroup[] = []
  for (const item of rawGroups) {
    if (!item || typeof item !== "object") continue
    const g = item as Record<string, unknown>
    const displayName = String(g.displayName || g.groupId || g.id || "").trim()
    if (!displayName) continue
    const description = typeof g.description === "string" ? g.description.trim() : undefined
    const modelsMatch = description ? /^Models within this group:\s*(.+?)\.?$/i.exec(description) : null
    const models = modelsMatch
      ? modelsMatch[1]
          .split(",")
          .map((s) => s.trim())
          .filter(Boolean)
      : undefined

    const rawBuckets = Array.isArray(g.buckets) ? g.buckets : []
    const windows: QuotaWindowLimit[] = []
    for (const bItem of rawBuckets) {
      if (!bItem || typeof bItem !== "object") continue
      const b = bItem as Record<string, unknown>
      if (b.disabled === true) continue
      const remObj = b.remaining && typeof b.remaining === "object" ? (b.remaining as Record<string, unknown>) : null
      const fracRaw = remObj?.remainingFraction ?? b.remainingFraction
      const frac = typeof fracRaw === "number" ? fracRaw : Number(fracRaw)
      if (!Number.isFinite(frac) || frac < 0) continue
      const pct = Math.max(0, Math.min(100, Math.round(frac * 100)))
      const resetRaw = remObj?.resetTime ?? b.resetTime
      const resetAt = typeof resetRaw === "string" && resetRaw.trim() ? resetRaw.trim() : null
      const labelText = `${String(b.window || "")} ${String(b.bucketId || "")} ${String(b.displayName || "")}`.toLowerCase()
      const isWeekly = /week|7d|seven.?day/.test(labelText)
      const is5h = /\b5\s*-?\s*h|five.?hour|session/.test(labelText)
      const winId = isWeekly ? "weekly" : is5h ? "5h" : String(b.window || b.bucketId || `win_${windows.length}`)
      const label = isWeekly
        ? "Недельный лимит"
        : is5h
          ? "Лимит 5ч"
          : String(b.displayName || b.window || "Лимит").trim()
      if (windows.some((w) => w.id === winId)) continue
      windows.push({
        id: winId,
        label,
        remainingPct: pct,
        resetAt,
        unlimited: !resetAt && pct >= 100 && /unlimited/i.test(labelText),
      })
    }

    if (windows.length > 0) {
      // Order weekly first, then 5h (matching Antigravity's native Usage panel)
      windows.sort((a, b) => {
        const rank = (id: string) => (id === "weekly" ? 0 : id === "5h" ? 1 : 2)
        return rank(a.id) - rank(b.id)
      })
      const lower = displayName.toLowerCase()
      const id = lower.includes("argon")
        ? "gemini_4_argon"
        : lower.includes("claude") || lower.includes("gpt")
          ? "claude_gpt"
          : lower.includes("gemini")
            ? "gemini"
            : lower.replace(/[^a-z0-9]+/g, "_")
      groups.push({ id, displayName, description, models, windows })
    }
  }
  return groups
}

export interface AccountTokenLifecycleResult {
  status: "fresh" | "refreshed" | "permanent_revoked" | "transient_error" | "not_refreshable"
  account: AccountRecord | null
  error?: string
}

export type AccountUpdatePatch = Partial<{
  label: string
  email: string
  tier: AccountTier
  isShared: boolean
  ownerUserId: string | null
  credentials: Partial<AccountCredentials>
  proxyMode: AccountRecord["proxyMode"]
  proxyId: string | null
  resetStickyProxy: boolean
  monthlyBudgetUsd: number | null
  models: string[]
  quota: Partial<AccountQuotaState>
  healthStatus: AccountHealthStatus
  cooldownUntil: string | null
  priority: number
  weight: number
  enabled: boolean
  lastError: string
}>

export class AccountManager {
  private tokenRefresher: ((account: AccountRecord) => Promise<AccountRecord | null>) | null = null
  private tokenLifecycle:
    | ((account: AccountRecord, opts?: { minTtlMs?: number; force?: boolean }) => Promise<AccountTokenLifecycleResult>)
    | null = null
  private pluginRuntime: PluginRuntimeHost | null = null
  private readonly dirtyQuotaAccountIds = new Set<string>()
  private readonly refreshingQuotaIds = new Set<string>()
  private readonly revokedRefreshBackoff = new Map<string, { updatedAt: string; nextTryAt: number }>()
  private readonly providerPinLocks = new Map<ProviderId, Promise<void>>()
  private readonly inFlightRefreshes = new Map<
    string,
    Promise<{
      ok: boolean
      account: Awaited<ReturnType<AccountManager["sanitize"]>> | null
      discoveredModels: string[]
      statusCode: number
      latencyMs: number
      error?: string
    }>
  >()
  private activeQuotaTimer: ReturnType<typeof setInterval> | null = null
  private tokenKeepaliveRunning = false
  private tokenKeepaliveNextAt = 0
  /** Last full auto-refresh sweep over every account (ISO) — powers the "обновлено N минут назад" UI. */
  private quotaSweepLastAt: string | null = null
  private quotaSweepRunning = false
  private quotaSweepNextAt: number | null = null
  private quotaSweepIntervalMs = 300_000
  private quotaSweepEnabled = true

  constructor(
    private readonly database: EngineDatabase,
    private readonly vault: CryptoVault,
    private readonly proxies: ProxyManager,
    private readonly bus: EventBus
  ) {}

  private async withProviderPinLock<T>(provider: ProviderId, fn: () => Promise<T>): Promise<T> {
    const prev = this.providerPinLocks.get(provider) ?? Promise.resolve()
    let release!: () => void
    const current = new Promise<void>((resolve) => {
      release = resolve
    })
    const chained = prev.then(() => current)
    this.providerPinLocks.set(provider, chained)
    await prev
    try {
      return await fn()
    } finally {
      release()
      if (this.providerPinLocks.get(provider) === chained) {
        this.providerPinLocks.delete(provider)
      }
    }
  }

  setTokenRefresher(fn: (account: AccountRecord) => Promise<AccountRecord | null>): void {
    this.tokenRefresher = fn
  }

  setTokenLifecycle(
    fn: (account: AccountRecord, opts?: { minTtlMs?: number; force?: boolean }) => Promise<AccountTokenLifecycleResult>
  ): void {
    this.tokenLifecycle = fn
  }

  private async ensureFreshOAuthToken(
    account: AccountRecord,
    opts?: { minTtlMs?: number; force?: boolean }
  ): Promise<AccountTokenLifecycleResult> {
    if (!account.credentials.refreshToken) {
      return { status: "not_refreshable", account }
    }
    if (this.tokenLifecycle) {
      return this.tokenLifecycle(account, opts)
    }
    if (this.tokenRefresher) {
      const marginMs = opts?.minTtlMs ?? 5 * 60_000
      const expMs = account.credentials.expiresAt ? Date.parse(account.credentials.expiresAt) : NaN
      const needsRefresh =
        Boolean(opts?.force) ||
        !account.credentials.accessToken ||
        account.healthStatus === "expired_401" ||
        (Number.isFinite(expMs) && expMs <= Date.now() + marginMs)
      if (!needsRefresh) return { status: "fresh", account }
      try {
        const refreshed = await this.tokenRefresher(account)
        if (refreshed) return { status: "refreshed", account: refreshed }
        return { status: "transient_error", account: null, error: "Token refresh returned null" }
      } catch (err) {
        return {
          status: "transient_error",
          account: null,
          error: err instanceof Error ? err.message : String(err),
        }
      }
    }
    return { status: "not_refreshable", account }
  }

  setPluginRuntime(runtime: PluginRuntimeHost): void {
    this.pluginRuntime = runtime
  }

  /**
   * Proactively keeps OAuth access tokens fresh in the background (10-minute safety window before expiry,
   * matching Antigravity IDE's continuous token source) regardless of whether quota polling is enabled.
   */
  async maintainOAuthTokens(marginMs = 10 * 60_000): Promise<{ refreshedIds: string[]; failedIds: string[] }> {
    if (this.tokenKeepaliveRunning || (!this.tokenLifecycle && !this.tokenRefresher)) {
      return { refreshedIds: [], failedIds: [] }
    }
    this.tokenKeepaliveRunning = true
    const refreshedIds: string[] = []
    const failedIds: string[] = []
    try {
      const rows = await this.database.query<Record<string, unknown>>(
        "SELECT * FROM accounts WHERE enabled = 1 AND auth_type = 'oauth'"
      )
      const now = Date.now()
      for (const row of rows) {
        const acc = this.mapRow(row)
        if (!acc.credentials.refreshToken) continue
        if (this.isTosBanned(acc)) continue

        const backoff = this.revokedRefreshBackoff.get(acc.id)
        if (backoff) {
          if (backoff.updatedAt !== acc.updatedAt) {
            // Account was reconnected/edited — clear revoked backoff immediately!
            this.revokedRefreshBackoff.delete(acc.id)
          } else if (now < backoff.nextTryAt) {
            continue
          }
        }

        const expMs = acc.credentials.expiresAt ? Date.parse(acc.credentials.expiresAt) : NaN
        const needsProactiveRefresh =
          !acc.credentials.accessToken ||
          acc.healthStatus === "expired_401" ||
          (Number.isFinite(expMs) && expMs <= now + marginMs)
        if (!needsProactiveRefresh) continue

        try {
          const res = await this.ensureFreshOAuthToken(acc, { minTtlMs: marginMs })
          if (res.status === "refreshed" && res.account) {
            this.revokedRefreshBackoff.delete(acc.id)
            refreshedIds.push(acc.id)
          } else if (res.status === "permanent_revoked") {
            failedIds.push(acc.id)
            await this.markAccountIssue(
              acc.id,
              "expired_401",
              `Сессия отозвана провайдером (${res.error || "invalid_grant"}) — переподключите аккаунт`
            )
            const latestAfterMark = (await this.getById(acc.id)) || acc
            this.revokedRefreshBackoff.set(acc.id, {
              updatedAt: latestAfterMark.updatedAt,
              nextTryAt: Date.now() + 6 * 3600 * 1000,
            })
          } else if (res.status === "transient_error") {
            failedIds.push(acc.id)
          }
        } catch {
          failedIds.push(acc.id)
        }
      }
    } finally {
      this.tokenKeepaliveRunning = false
    }
    return { refreshedIds, failedIds }
  }

  /**
   * Background quota maintenance.
   *
   * Every `tickMs` it (1) refreshes quotas of accounts that just served traffic and (2) once per
   * configured interval re-reads the LIVE quota of every enabled account, so the quotas page never
   * shows stale numbers even when an account has been idle for days.
   */
  startActiveQuotaRefresher(
    tickMs = 30_000,
    getConfig?: () => { enabled: boolean; intervalMs: number }
  ): void {
    if (this.activeQuotaTimer) return
    this.activeQuotaTimer = setInterval(() => {
      this.runQuotaTick(getConfig).catch(() => {})
    }, tickMs)
    this.activeQuotaTimer.unref()
  }

  private async runQuotaTick(
    getConfig?: () => { enabled: boolean; intervalMs: number }
  ): Promise<void> {
    // Always keep OAuth tokens alive every 60s independent of quota polling settings!
    const tickNow = Date.now()
    if (tickNow >= this.tokenKeepaliveNextAt) {
      this.tokenKeepaliveNextAt = tickNow + 60_000
      try {
        await this.maintainOAuthTokens(10 * 60_000)
      } catch {
        // non-fatal
      }
    }
    try {
      await this.refreshDirtyAccountQuotas()
    } catch {
      // keep the sweep alive even if a single refresh breaks
    }
    if (!getConfig) return
    try {
      const cfg = getConfig()
      this.quotaSweepEnabled = cfg?.enabled !== false
      this.quotaSweepIntervalMs = Math.max(60_000, Number(cfg?.intervalMs) || 300_000)
    } catch {
      // keep last known config
    }
    if (!this.quotaSweepEnabled) {
      this.quotaSweepNextAt = null
      return
    }
    if (this.quotaSweepRunning) return
    const now = Date.now()
    if (this.quotaSweepNextAt === null) {
      // first tick after boot: sweep almost immediately (5s) so the UI starts with fresh data
      this.quotaSweepNextAt = now + 5_000
    }
    if (now < this.quotaSweepNextAt) return
    this.quotaSweepNextAt = now + this.quotaSweepIntervalMs
    await this.sweepAllQuotas(this.quotaSweepIntervalMs)
  }

  /**
   * Refreshes live quota + models for every enabled account whose reading is older than `staleMs`.
   * Sequential on purpose: provider quota APIs are rate-limited and this runs in the background.
   */
  async sweepAllQuotas(
    staleMs = this.quotaSweepIntervalMs
  ): Promise<{ refreshedIds: string[]; failedIds: string[]; skipped: number }> {
    if (this.quotaSweepRunning) return { refreshedIds: [], failedIds: [], skipped: 0 }
    this.quotaSweepRunning = true
    const refreshedIds: string[] = []
    const failedIds: string[] = []
    let skipped = 0
    try {
      const rows = await this.database.query<{ id: string; quota_json: string }>(
        "SELECT id, quota_json FROM accounts WHERE enabled = 1"
      )
      const threshold = Date.now() - Math.max(30_000, staleMs * 0.8)
      const stale = rows.filter((row) => {
        if (this.refreshingQuotaIds.has(row.id)) {
          skipped++
          return false
        }
        let lastChecked = 0
        try {
          const parsed = JSON.parse(String(row.quota_json || "{}")) as { lastCheckedAt?: string | null }
          lastChecked = parsed.lastCheckedAt ? new Date(parsed.lastCheckedAt).getTime() : 0
        } catch {
          lastChecked = 0
        }
        return !lastChecked || !Number.isFinite(lastChecked) || lastChecked < threshold
      })
      for (const row of stale) {
        this.refreshingQuotaIds.add(row.id)
        try {
          const res = await this.refreshAccountQuotaAndModels(row.id)
          if (res.ok) refreshedIds.push(row.id)
          else failedIds.push(row.id)
        } catch {
          failedIds.push(row.id)
        } finally {
          this.refreshingQuotaIds.delete(row.id)
        }
      }
      this.quotaSweepLastAt = new Date().toISOString()
    } finally {
      this.quotaSweepRunning = false
    }
    return { refreshedIds, failedIds, skipped }
  }

  getQuotaSweepStatus(): {
    enabled: boolean
    intervalMs: number
    running: boolean
    lastSweepAt: string | null
    nextSweepAt: string | null
  } {
    return {
      enabled: this.quotaSweepEnabled,
      intervalMs: this.quotaSweepIntervalMs,
      running: this.quotaSweepRunning,
      lastSweepAt: this.quotaSweepLastAt,
      nextSweepAt: this.quotaSweepNextAt ? new Date(this.quotaSweepNextAt).toISOString() : null,
    }
  }

  stopActiveQuotaRefresher(): void {
    if (this.activeQuotaTimer) {
      clearInterval(this.activeQuotaTimer)
      this.activeQuotaTimer = null
    }
  }

  getPendingQuotaRefreshIds(): string[] {
    return Array.from(this.dirtyQuotaAccountIds)
  }

  async refreshDirtyAccountQuotas(): Promise<{ refreshedIds: string[]; failedIds: string[] }> {
    if (this.dirtyQuotaAccountIds.size === 0) {
      return { refreshedIds: [], failedIds: [] }
    }
    const ids = Array.from(this.dirtyQuotaAccountIds)
    this.dirtyQuotaAccountIds.clear()
    const refreshedIds: string[] = []
    const failedIds: string[] = []

    for (const id of ids) {
      if (this.refreshingQuotaIds.has(id)) continue
      const acc = await this.getById(id)
      if (!acc || !acc.enabled) continue
      this.refreshingQuotaIds.add(id)
      try {
        const res = await this.refreshAccountQuotaAndModels(id)
        if (res.ok) {
          refreshedIds.push(id)
        } else {
          failedIds.push(id)
        }
      } catch {
        failedIds.push(id)
      } finally {
        this.refreshingQuotaIds.delete(id)
      }
    }
    return { refreshedIds, failedIds }
  }

  private readonly quotaRefreshListeners = new Set<(info: unknown) => void>()
  /** Memoizes decrypted AccountCredentials by `(id, credentials_enc)` — immune to raw SQL quota updates. */
  private readonly decryptedCredsCache = new Map<string, AccountCredentials>()

  private mapRow(row: Record<string, unknown>): AccountRecord {
    const id = String(row.id)
    const credsEnc = String(row.credentials_enc || "")
    const credCacheKey = `${id}:${credsEnc}`
    let credentials = this.decryptedCredsCache.get(credCacheKey)
    if (!credentials) {
      credentials = this.vault.decryptJson<AccountCredentials>(credsEnc, {})
      if (this.decryptedCredsCache.size >= 512) {
        const oldest = this.decryptedCredsCache.keys().next().value
        if (oldest) this.decryptedCredsCache.delete(oldest)
      }
      this.decryptedCredsCache.set(credCacheKey, credentials)
    }
    const quota = JSON.parse(String(row.quota_json || "{}")) as Partial<AccountQuotaState>
    const models = JSON.parse(String(row.models_json || "[]")) as string[]
    const provider = String(row.provider) as ProviderId
    if (quota.modelContextWindows && typeof quota.modelContextWindows === "object") {
      for (const [mId, ctx] of Object.entries(quota.modelContextWindows)) {
        if (typeof ctx === "number" && Number.isFinite(ctx) && ctx >= 1_024) {
          pricingRegistry.registerAccountModelContextWindow(provider, mId, ctx)
        }
      }
    }
    return {
      id: String(row.id),
      ownerUserId: row.owner_user_id ? String(row.owner_user_id) : null,
      isShared: Boolean(row.is_shared),
      provider,
      authType: String(row.auth_type) as AuthType,
      label: String(row.label),
      email: String(row.email || ""),
      tier: (String(row.tier || "pro") as AccountTier),
      credentials,
      proxyMode: String(row.proxy_mode || "auto") as AccountRecord["proxyMode"],
      proxyId: row.proxy_id ? String(row.proxy_id) : null,
      models,
      quota: normalizeAccountQuotaState({
        overallRemainingPct: quota.overallRemainingPct ?? 100,
        fiveHourRemainingPct: quota.fiveHourRemainingPct ?? quota.overallRemainingPct ?? 100,
        weeklyRemainingPct: quota.weeklyRemainingPct ?? 100,
        resetAt: quota.resetAt ?? null,
        subscriptionName: quota.subscriptionName,
        stickyProxyId: quota.stickyProxyId ?? null,
        stickyProxyName: quota.stickyProxyName ?? null,
        stickyExitIp: quota.stickyExitIp ?? null,
        stickyCountry: quota.stickyCountry ?? null,
        stickyCountryLocked: Boolean(quota.stickyCountryLocked),
        stickyResetAt: quota.stickyResetAt ?? null,
        avoidProxyIdAfterReset: quota.avoidProxyIdAfterReset ?? null,
        avoidProxyUntil: quota.avoidProxyUntil ?? null,
        groups: Array.isArray(quota.groups) ? quota.groups : undefined,
        billing: quota.billing,
        perModel: quota.perModel ?? {},
        modelDisplayNames: quota.modelDisplayNames,
        modelContextWindows: quota.modelContextWindows,
        modelEffortGroups: quota.modelEffortGroups,
        lastCheckedAt: quota.lastCheckedAt ?? null,
        source: quota.source ?? "estimated",
      }),
      healthStatus: String(row.health_status || "healthy") as AccountHealthStatus,
      cooldownUntil: row.cooldown_until ? String(row.cooldown_until) : null,
      priority: Number(row.priority ?? 50),
      weight: Number(row.weight ?? 100),
      enabled: row.enabled === true || row.enabled === 1 || row.enabled === "1" || row.enabled === "true",
      totalRequests: Number(row.total_requests || 0),
      totalTokens: Number(row.total_tokens || 0),
      lastUsedAt: row.last_used_at ? String(row.last_used_at) : null,
      lastError: String(row.last_error || ""),
      createdAt: String(row.created_at),
      updatedAt: String(row.updated_at),
    }
  }

  private async getAccountSpendStats(
    accountId: string,
    balanceCurrency = "USD"
  ): Promise<{
    spentUsd: number
    spent24hUsd: number
    spentNative: number
    spent24hNative: number
    requests24h: number
    tokens24h: number
  }> {
    const cur = (balanceCurrency || "USD").toUpperCase() === "RMB" ? "CNY" : (balanceCurrency || "USD").toUpperCase()
    const since24h = new Date(Date.now() - 24 * 3600 * 1000).toISOString()
    const totalRow = await this.database.queryOne<{
      spent_usd?: number
      native_exact?: number
      usd_to_conv?: number
    }>(
      `SELECT
        COALESCE(SUM(estimated_cost_usd), 0) as spent_usd,
        COALESCE(SUM(CASE WHEN cost_currency = ? AND cost_native > 0 THEN cost_native ELSE 0 END), 0) as native_exact,
        COALESCE(SUM(CASE WHEN cost_currency != ? OR cost_native <= 0 THEN estimated_cost_usd ELSE 0 END), 0) as usd_to_conv
       FROM request_logs WHERE account_id = ?`,
      [cur, cur, accountId]
    )
    const dayRow = await this.database.queryOne<{
      reqs?: number
      toks?: number
      spent_usd?: number
      native_exact?: number
      usd_to_conv?: number
    }>(
      `SELECT COUNT(*) as reqs,
        COALESCE(SUM(input_tokens + output_tokens), 0) as toks,
        COALESCE(SUM(estimated_cost_usd), 0) as spent_usd,
        COALESCE(SUM(CASE WHEN cost_currency = ? AND cost_native > 0 THEN cost_native ELSE 0 END), 0) as native_exact,
        COALESCE(SUM(CASE WHEN cost_currency != ? OR cost_native <= 0 THEN estimated_cost_usd ELSE 0 END), 0) as usd_to_conv
       FROM request_logs WHERE account_id = ? AND timestamp >= ?`,
      [cur, cur, accountId, since24h]
    )

    const spentNative =
      Number(totalRow?.native_exact || 0) +
      pricingRegistry.convertCurrency(Number(totalRow?.usd_to_conv || 0), "USD", cur)
    const spent24hNative =
      Number(dayRow?.native_exact || 0) +
      pricingRegistry.convertCurrency(Number(dayRow?.usd_to_conv || 0), "USD", cur)

    return {
      spentUsd: Number(Number(totalRow?.spent_usd || 0).toFixed(6)),
      spent24hUsd: Number(Number(dayRow?.spent_usd || 0).toFixed(6)),
      spentNative: Number(spentNative.toFixed(6)),
      spent24hNative: Number(spent24hNative.toFixed(6)),
      requests24h: Number(dayRow?.reqs || 0),
      tokens24h: Number(dayRow?.toks || 0),
    }
  }

  async sanitize(acc: AccountRecord) {
    const { credentials, ...rest } = acc
    const rawSecret = (credentials.apiKey || "").trim()
    const lowerSecret = rawSecret.toLowerCase()
    const isLocalBase = isLocalOrLanUrl(credentials.baseUrl)
    let secretHint: string
    if (
      isLocalBase &&
      !credentials.accessToken &&
      (!rawSecret || lowerSecret === "local" || lowerSecret === "not-needed" || lowerSecret === "none")
    ) {
      secretHint = "без ключа"
    } else if (rawSecret) {
      secretHint =
        rawSecret.length <= 8
          ? `${rawSecret.slice(0, 2)}***`
          : `${rawSecret.slice(0, 6)}...${rawSecret.slice(-4)}`
    } else if (credentials.accessToken) {
      secretHint = `oauth:${credentials.accessToken.slice(0, 6)}...`
    } else {
      secretHint = "none"
    }

    const isPayg = acc.authType === "api_key" || acc.authType === "relay"
    const balanceCurrency = acc.quota.billing?.balanceCurrency || "USD"
    const spend = await this.getAccountSpendStats(acc.id, balanceCurrency)
    const billing: AccountBillingState | undefined = isPayg
      ? {
          ...(acc.quota.billing || { mode: "payg" }),
          mode: "payg",
          balanceCurrency,
          spentUsd: spend.spentUsd,
          spent24hUsd: spend.spent24hUsd,
          spentNative: spend.spentNative,
          spent24hNative: spend.spent24hNative,
          requests24h: spend.requests24h,
          tokens24h: spend.tokens24h,
        }
      : acc.quota.billing

    return {
      ...rest,
      quota: {
        ...acc.quota,
        ...(billing ? { billing } : {}),
      },
      billing: billing || null,
      subscriptionName: acc.quota.subscriptionName || defaultSubscriptionName(acc),
      stickyProxyId: acc.quota.stickyProxyId || null,
      stickyProxyName: acc.quota.stickyProxyName || null,
      stickyExitIp: acc.quota.stickyExitIp || null,
      stickyCountry: acc.quota.stickyCountry || null,
      stickyCountryLocked: Boolean(acc.quota.stickyCountryLocked),
      credentialSummary: {
        hasApiKey: Boolean(credentials.apiKey),
        hasAccessToken: Boolean(credentials.accessToken),
        hasRefreshToken: Boolean(credentials.refreshToken),
        expiresAt: credentials.expiresAt || null,
        baseUrl: credentials.baseUrl || PROVIDER_META[acc.provider]?.defaultBaseUrl || "",
        projectId: credentials.projectId || "",
        secretHint,
      },
    }
  }

  async listVisibleAccounts(auth: AuthContext): Promise<AccountRecord[]> {
    let rows: Record<string, unknown>[]
    if (auth.role === "admin") {
      rows = await this.database.query<Record<string, unknown>>(
        "SELECT * FROM accounts ORDER BY priority DESC, created_at DESC"
      )
    } else if (auth.quotas.canUseSharedAccounts) {
      rows = await this.database.query<Record<string, unknown>>(
        "SELECT * FROM accounts WHERE (owner_user_id IS NULL AND is_shared = 1) OR owner_user_id = ? ORDER BY priority DESC, created_at DESC",
        [auth.userId]
      )
    } else {
      rows = await this.database.query<Record<string, unknown>>(
        "SELECT * FROM accounts WHERE owner_user_id = ? ORDER BY priority DESC, created_at DESC",
        [auth.userId]
      )
    }
    return rows.map((r) => this.mapRow(r))
  }

  async getById(id: string): Promise<AccountRecord | null> {
    const row = await this.database.queryOne<Record<string, unknown>>(
      "SELECT * FROM accounts WHERE id = ?",
      [id]
    )
    return row ? this.mapRow(row) : null
  }

  async createAccount(params: {
    id?: string
    ownerUserId: string | null
    isShared: boolean
    provider: ProviderId
    authType?: AuthType
    label: string
    email?: string
    tier?: AccountTier
    credentials: AccountCredentials
    proxyMode?: AccountRecord["proxyMode"]
    proxyId?: string | null
    models?: string[]
    quota?: Partial<AccountQuotaState>
    priority?: number
    weight?: number
    enabled?: boolean
  }): Promise<AccountRecord> {
    return this.withProviderPinLock(params.provider, async () => {
      const id = params.id?.trim() || generateId("acc")
      const now = new Date().toISOString()
      const meta = PROVIDER_META[params.provider]
      const defaultModels = params.models && params.models.length > 0 ? params.models : meta?.defaultModels || []
      const authType: AuthType =
        params.authType ||
        (params.credentials.accessToken || params.credentials.refreshToken
          ? "oauth"
          : params.provider === "cliproxyapi"
            ? "relay"
            : "api_key")

      const quota: AccountQuotaState = {
        overallRemainingPct: params.quota?.overallRemainingPct ?? 100,
        fiveHourRemainingPct: params.quota?.fiveHourRemainingPct ?? 100,
        weeklyRemainingPct: params.quota?.weeklyRemainingPct ?? 100,
        resetAt: params.quota?.resetAt ?? null,
        subscriptionName: params.quota?.subscriptionName,
        stickyProxyId: params.quota?.stickyProxyId ?? null,
        stickyProxyName: params.quota?.stickyProxyName ?? null,
        stickyExitIp: params.quota?.stickyExitIp ?? null,
        stickyCountry: params.quota?.stickyCountry ?? null,
        stickyCountryLocked: Boolean(params.quota?.stickyCountryLocked),
        groups: params.quota?.groups,
        perModel: params.quota?.perModel ?? {},
        modelDisplayNames: params.quota?.modelDisplayNames,
        modelContextWindows: params.quota?.modelContextWindows,
        modelEffortGroups: params.quota?.modelEffortGroups,
        lastCheckedAt: now,
        source: params.quota?.source ?? "estimated",
      }

      const nextEnabled = params.enabled !== false
      const nextProxyMode = params.proxyMode || "auto"
      const nextProxyId = params.proxyId ?? null
      const isLocalEndpoint = isLocalOrLanUrl(params.credentials.baseUrl)
      if (nextEnabled && !isLocalEndpoint) {
        const constraints = await this.getSameServiceIpConstraints(params.provider, id)
        if (nextProxyMode === "specific" && nextProxyId) {
          const targetExitIp = await this.proxies.getProxyKnownExitIpById(nextProxyId)
          if (
            constraints.usedProxyIds.includes(nextProxyId) ||
            (targetExitIp && constraints.blockedExitIps.includes(targetExitIp))
          ) {
            throw new Error(
              "Этот прокси (или его выходной IP) уже используется другим активным аккаунтом этого же провайдера. 1 IP не может обслуживать 2 аккаунта одного сервиса."
            )
          }
        }
        if (nextProxyMode !== "direct" && (quota.stickyProxyId || quota.stickyExitIp)) {
          const stickyExitIp =
            (quota.stickyExitIp && quota.stickyExitIp.trim()) ||
            (quota.stickyProxyId ? await this.proxies.getProxyKnownExitIpById(quota.stickyProxyId) : null)
          const stickyConflicted =
            (quota.stickyProxyId && constraints.usedProxyIds.includes(quota.stickyProxyId)) ||
            Boolean(stickyExitIp && constraints.blockedExitIps.includes(stickyExitIp))
          if (stickyConflicted) {
            quota.stickyProxyId = null
            quota.stickyProxyName = null
            quota.stickyExitIp = null
          }
        }
      }

      const isApiKey = authType === "api_key" || authType === "relay"
      const defaultPriority = isApiKey ? 20 : 50

      await this.database.execute(
        `INSERT INTO accounts (
          id, owner_user_id, is_shared, provider, auth_type, label, email, tier,
          credentials_enc, proxy_mode, proxy_id, models_json, quota_json, health_status,
          priority, weight, enabled, created_at, updated_at
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'healthy', ?, ?, ?, ?, ?)`,
        [
          id,
          params.ownerUserId,
          params.isShared ? 1 : 0,
          params.provider,
          authType,
          params.label,
          params.email || "",
          params.tier || (authType === "api_key" ? "payg" : "pro"),
          this.vault.encryptJson(params.credentials),
          nextProxyMode,
          nextProxyId,
          JSON.stringify(defaultModels),
          JSON.stringify(quota),
          params.priority ?? defaultPriority,
          params.weight ?? 100,
          nextEnabled ? 1 : 0,
          now,
          now,
        ]
      )

      const created = (await this.getById(id))!
      this.bus.publish({
        type: "account.updated",
        userId: created.ownerUserId,
        payload: { action: "created", account: await this.sanitize(created) },
      })
      return created
    })
  }

  async updateAccount(id: string, patch: AccountUpdatePatch): Promise<AccountRecord | null> {
    const initial = await this.getById(id)
    if (!initial) return null
    return this.withProviderPinLock(initial.provider, () => this.updateAccountCore(id, patch))
  }

  private async updateAccountCore(
    id: string,
    patch: AccountUpdatePatch
  ): Promise<AccountRecord | null> {
    const existing = await this.getById(id)
    if (!existing) return null

    const cleanCredPatch: Partial<AccountCredentials> = {}
    if (patch.credentials) {
      for (const [k, v] of Object.entries(patch.credentials)) {
        if (v !== undefined) {
          // Never wipe an existing API key / token if an edit form leaves a secret field blank
          if ((k === "apiKey" || k === "accessToken" || k === "refreshToken") && v === "") {
            continue
          }
          ;(cleanCredPatch as Record<string, unknown>)[k] = v
        }
      }
    }
    const mergedCreds =
      Object.keys(cleanCredPatch).length > 0
        ? { ...existing.credentials, ...cleanCredPatch }
        : existing.credentials

    const mergedQuota: AccountQuotaState = normalizeAccountQuotaState(
      patch.quota ? { ...existing.quota, ...patch.quota } : { ...existing.quota }
    )

    // Guard against stale quota-sync snapshots (captured BEFORE an explicit sticky reset)
    // resurrecting pre-reset `stickyProxyId` / `stickyCountry` fields!
    if (
      patch.quota &&
      !patch.resetStickyProxy &&
      existing.quota.stickyResetAt &&
      patch.quota.stickyResetAt !== existing.quota.stickyResetAt &&
      !patch.quota.stickyCountryLocked
    ) {
      mergedQuota.stickyProxyId = existing.quota.stickyProxyId ?? null
      mergedQuota.stickyProxyName = existing.quota.stickyProxyName ?? null
      mergedQuota.stickyExitIp = existing.quota.stickyExitIp ?? null
      mergedQuota.stickyCountry = existing.quota.stickyCountry ?? null
      mergedQuota.stickyCountryLocked = Boolean(existing.quota.stickyCountryLocked)
      mergedQuota.stickyResetAt = existing.quota.stickyResetAt
      mergedQuota.avoidProxyIdAfterReset = existing.quota.avoidProxyIdAfterReset ?? null
      mergedQuota.avoidProxyUntil = existing.quota.avoidProxyUntil ?? null
    }

    if (patch.monthlyBudgetUsd !== undefined) {
      mergedQuota.billing = {
        ...(mergedQuota.billing || { mode: "payg" }),
        mode: "payg",
        monthlyBudgetUsd:
          patch.monthlyBudgetUsd !== null && Number(patch.monthlyBudgetUsd) > 0
            ? Number(patch.monthlyBudgetUsd)
            : null,
      }
    }

    const nextProxyMode = patch.proxyMode ?? existing.proxyMode
    const nextProxyId = patch.proxyId === undefined ? existing.proxyId : patch.proxyId
    const nextEnabled = patch.enabled === undefined ? existing.enabled : Boolean(patch.enabled)
    let resetPreviousProxyId: string | null = null
    if (
      patch.resetStickyProxy ||
      nextProxyMode === "direct" ||
      (nextProxyMode === "specific" && nextProxyId && mergedQuota.stickyProxyId && mergedQuota.stickyProxyId !== nextProxyId)
    ) {
      resetPreviousProxyId = existing.quota.stickyProxyId || null
      mergedQuota.stickyProxyId = null
      mergedQuota.stickyProxyName = null
      mergedQuota.stickyExitIp = null
      if (patch.resetStickyProxy) {
        const resetNow = Date.now()
        mergedQuota.stickyResetAt = new Date(resetNow).toISOString()
        mergedQuota.avoidProxyIdAfterReset = resetPreviousProxyId
        mergedQuota.avoidProxyUntil = resetPreviousProxyId
          ? new Date(resetNow + 30 * 60_000).toISOString()
          : null
      }
      // When resetStickyProxy is explicitly requested, ALWAYS clear stickyCountry too unless
      // the caller simultaneously locked a NEW explicit country (`stickyCountryLocked: true`).
      const explicitNewCountryLock = Boolean(patch.quota?.stickyCountryLocked && patch.quota?.stickyCountry)
      if (!explicitNewCountryLock) {
        mergedQuota.stickyCountry = null
        mergedQuota.stickyCountryLocked = false
      }
    }
    if (patch.resetStickyProxy && resetPreviousProxyId) {
      this.proxies.cutProxyTunnels(resetPreviousProxyId)
      this.proxies.clearProxyProvenBoost(resetPreviousProxyId).catch(() => {})
    }

    const isLocalEndpoint = isLocalOrLanUrl(mergedCreds.baseUrl)
    if (nextEnabled && !isLocalEndpoint) {
      const constraints = await this.getSameServiceIpConstraints(existing.provider, existing.id)
      const proxySettingsChanged =
        patch.proxyMode !== undefined || patch.proxyId !== undefined || patch.enabled !== undefined
      if (proxySettingsChanged && nextProxyMode === "specific" && nextProxyId) {
        const targetExitIp = await this.proxies.getProxyKnownExitIpById(nextProxyId)
        if (
          constraints.usedProxyIds.includes(nextProxyId) ||
          (targetExitIp && constraints.blockedExitIps.includes(targetExitIp))
        ) {
          throw new Error(
            "Этот прокси (или его выходной IP) уже используется другим активным аккаунтом этого же провайдера. 1 IP не может обслуживать 2 аккаунта одного сервиса."
          )
        }
      }
      if (nextProxyMode !== "direct" && (mergedQuota.stickyProxyId || mergedQuota.stickyExitIp)) {
        const stickyExitIp =
          (mergedQuota.stickyExitIp && mergedQuota.stickyExitIp.trim()) ||
          (mergedQuota.stickyProxyId ? await this.proxies.getProxyKnownExitIpById(mergedQuota.stickyProxyId) : null)
        const stickyConflicted =
          (mergedQuota.stickyProxyId && constraints.usedProxyIds.includes(mergedQuota.stickyProxyId)) ||
          Boolean(stickyExitIp && constraints.blockedExitIps.includes(stickyExitIp))
        if (stickyConflicted) {
          mergedQuota.stickyProxyId = null
          mergedQuota.stickyProxyName = null
          mergedQuota.stickyExitIp = null
        }
      }
    }

    const nextOwnerUserId =
      patch.ownerUserId !== undefined ? patch.ownerUserId : existing.ownerUserId
    const now = new Date().toISOString()

    await this.database.execute(
      `UPDATE accounts SET
        label = ?, email = ?, tier = ?, is_shared = ?, owner_user_id = ?, credentials_enc = ?,
        proxy_mode = ?, proxy_id = ?, models_json = ?, quota_json = ?,
        health_status = ?, cooldown_until = ?, priority = ?, weight = ?,
        enabled = ?, last_error = ?, updated_at = ?
       WHERE id = ?`,
      [
        patch.label ?? existing.label,
        patch.email ?? existing.email,
        patch.tier ?? existing.tier,
        patch.isShared === undefined ? (existing.isShared ? 1 : 0) : patch.isShared ? 1 : 0,
        nextOwnerUserId,
        this.vault.encryptJson(mergedCreds),
        nextProxyMode,
        nextProxyId,
        JSON.stringify(patch.models ?? existing.models),
        JSON.stringify(mergedQuota),
        patch.healthStatus ?? existing.healthStatus,
        patch.cooldownUntil === undefined ? existing.cooldownUntil : patch.cooldownUntil,
        patch.priority ?? existing.priority,
        patch.weight ?? existing.weight,
        nextEnabled ? 1 : 0,
        patch.lastError ?? existing.lastError,
        now,
        id,
      ]
    )

    const updated = (await this.getById(id))!
    this.bus.publish({
      type: "account.updated",
      userId: updated.ownerUserId,
      payload: {
        action: "updated",
        accountId: updated.id,
        enabled: updated.enabled,
        account: await this.sanitize(updated),
      },
    })
    return updated
  }

  async deleteAccount(id: string): Promise<boolean> {
    const existing = await this.getById(id)
    if (!existing) return false

    // Sign out inside the provider plugin (e.g. agy --hub AuthLogout) when removing a plugin-managed account
    const providerPlugin = this.pluginRuntime?.findActiveProviderPluginForUserId(existing.ownerUserId, existing.provider)
    if (providerPlugin && this.pluginRuntime?.matchDeclaredRoute(providerPlugin, "POST", "/auth/logout")) {
      await this.pluginRuntime
        .invokeHttpRoute(
          providerPlugin,
          {
            method: "POST",
            path: "/auth/logout",
            query: {},
            headers: {},
            body: { accountId: existing.id },
            actor: null,
          },
          10_000
        )
        .catch(() => {})
    }

    await this.database.execute("DELETE FROM accounts WHERE id = ?", [id])
    for (const key of Array.from(this.decryptedCredsCache.keys())) {
      if (key.startsWith(`${id}:`)) this.decryptedCredsCache.delete(key)
    }
    this.bus.publish({
      type: "account.updated",
      userId: existing.ownerUserId,
      payload: { action: "deleted", accountId: id },
    })
    return true
  }

  async recordUsage(
    accountId: string,
    tokensUsed: number,
    modelId: string,
    costUsd = 0,
    rateLimit?: AccountRateLimitSnapshot,
    costNative?: number,
    costCurrency?: string
  ): Promise<void> {
    const initial = await this.getById(accountId)
    if (!initial) return
    await this.withProviderPinLock(initial.provider, async () => {
      const acc = await this.getById(accountId)
      if (!acc) return
      this.dirtyQuotaAccountIds.add(accountId)
      const now = new Date().toISOString()

      const quota: AccountQuotaState = { ...acc.quota }
      const isPayg = acc.authType === "api_key" || acc.authType === "relay"

      if (isPayg) {
        // API keys are billed per token (PAYG), NOT 5-hour subscription windows!
        const prevBilling: AccountBillingState = quota.billing || { mode: "payg" }
        const nativeCur = (prevBilling.balanceCurrency || costCurrency || "USD").toUpperCase()
        const deltaNative =
          typeof costNative === "number" && Number.isFinite(costNative) && costCurrency?.toUpperCase() === nativeCur
            ? Math.max(0, costNative)
            : pricingRegistry.convertCurrency(Math.max(0, costUsd), "USD", nativeCur)
        const nextBilling: AccountBillingState = {
          ...prevBilling,
          mode: "payg",
          spentUsd: Number(((prevBilling.spentUsd || 0) + Math.max(0, costUsd)).toFixed(6)),
          spentNative: Number(((prevBilling.spentNative || 0) + deltaNative).toFixed(6)),
          ...(rateLimit ? { rateLimit } : {}),
        }
        if (deltaNative > 0 && typeof prevBilling.balanceAmount === "number") {
          nextBilling.balanceAmount = Math.max(0, Number((prevBilling.balanceAmount - deltaNative).toFixed(4)))
        }
        quota.billing = nextBilling
      } else if (quota.source !== "live_api") {
        // Subscription fallback estimation when live upstream quota isn't polled on every request
        const drop = Math.max(0.1, Math.min(5, tokensUsed / 40_000))
        quota.fiveHourRemainingPct = Math.max(0, Number(((quota.fiveHourRemainingPct ?? 100) - drop).toFixed(1)))
        quota.overallRemainingPct = Math.max(0, Number(((quota.overallRemainingPct ?? 100) - drop * 0.6).toFixed(1)))
        quota.perModel = {
          ...(quota.perModel || {}),
          [modelId]: {
            remainingPct: Math.max(
              0,
              Number((((quota.perModel?.[modelId]?.remainingPct ?? 100) - drop)).toFixed(1))
            ),
            usedRequests: (quota.perModel?.[modelId]?.usedRequests || 0) + 1,
            usedTokens: (quota.perModel?.[modelId]?.usedTokens || 0) + tokensUsed,
            windowLabel: "5h",
          },
        }
      }

      await this.database.execute(
        `UPDATE accounts SET
          total_requests = total_requests + 1,
          total_tokens = total_tokens + ?,
          last_used_at = ?,
          health_status = CASE WHEN enabled = 1 AND health_status != 'disabled' THEN 'healthy' ELSE health_status END,
          last_error = CASE WHEN enabled = 1 THEN '' ELSE last_error END,
          quota_json = ?,
          updated_at = ?
         WHERE id = ?`,
        [tokensUsed, now, JSON.stringify(normalizeAccountQuotaState(quota)), now, accountId]
      )
    })
  }

  /**
   * Re-syncs cached `quota.billing.spentUsd` / `spentNative` on PAYG accounts from `request_logs`
   * (called after an admin clears request logs so budget guards & cards reflect the reset immediately).
   */
  async reconcileBillingSpend(provider?: string): Promise<number> {
    const rows = provider
      ? await this.database.query<Record<string, unknown>>(
          "SELECT * FROM accounts WHERE provider = ?",
          [provider]
        )
      : await this.database.query<Record<string, unknown>>("SELECT * FROM accounts")
    const now = new Date().toISOString()
    let updated = 0
    for (const row of rows) {
      const acc = this.mapRow(row)
      if (acc.authType !== "api_key" && acc.authType !== "relay") continue
      const cur = acc.quota.billing?.balanceCurrency || "USD"
      const spend = await this.getAccountSpendStats(acc.id, cur)
      const nextQuota: AccountQuotaState = {
        ...acc.quota,
        billing: {
          ...(acc.quota.billing || { mode: "payg" }),
          mode: "payg",
          balanceCurrency: cur,
          spentUsd: spend.spentUsd,
          spent24hUsd: spend.spent24hUsd,
          spentNative: spend.spentNative,
          spent24hNative: spend.spent24hNative,
          requests24h: spend.requests24h,
          tokens24h: spend.tokens24h,
        },
      }
      await this.database.execute(
        "UPDATE accounts SET quota_json = ?, updated_at = ? WHERE id = ?",
        [JSON.stringify(nextQuota), now, acc.id]
      )
      updated++
    }
    return updated
  }

  async markAccountIssue(
    accountId: string,
    status: AccountHealthStatus,
    errorMessage: string,
    cooldownSec?: number
  ): Promise<void> {
    if (status === "rate_limited") {
      this.dirtyQuotaAccountIds.add(accountId)
    }
    const now = new Date()
    const cooldownUntil = cooldownSec
      ? new Date(now.getTime() + cooldownSec * 1000).toISOString()
      : null
    await this.database.execute(
      `UPDATE accounts SET health_status = ?, cooldown_until = ?, last_error = ?, updated_at = ? WHERE id = ?`,
      [status, cooldownUntil, errorMessage.slice(0, 500), now.toISOString(), accountId]
    )

    const updated = await this.getById(accountId)
    if (updated) {
      this.bus.publish({
        type: "account.updated",
        userId: updated.ownerUserId,
        payload: { action: "health_changed", account: await this.sanitize(updated) },
      })
    }
  }

  /**
   * Immediately records a real 429 / quota-exhausted error against the specific model (and its effort
   * siblings) so the router & UI instantly see 0% quota + reset time and rotate to another account.
   * When `preserveQuota` is true (transient upstream capacity spike like `MODEL_CAPACITY_EXHAUSTED`),
   * applies only a brief soft cooldown WITHOUT wiping `remainingPct` or quota groups to 0%.
   */
  async markModelRateLimited(
    accountId: string,
    modelId: string,
    opts: {
      errorMessage: string
      cooldownSec: number
      resetAt?: string | null
      isAccountWide?: boolean
      preserveQuota?: boolean
    }
  ): Promise<void> {
    const acc = await this.getById(accountId)
    if (!acc) return
    this.dirtyQuotaAccountIds.add(accountId)

    const now = new Date()
    const preserveQuota = Boolean(opts.preserveQuota)
    const safeCooldown = preserveQuota
      ? Math.max(5, Math.min(opts.cooldownSec || 12, 30))
      : Math.max(15, Math.min(opts.cooldownSec || 120, 6 * 3600))
    const cooldownUntil = new Date(now.getTime() + safeCooldown * 1000).toISOString()
    const resetAt = opts.resetAt || cooldownUntil

    const quota: AccountQuotaState = { ...acc.quota }
    const nextPerModel = { ...(quota.perModel || {}) }
    const targetKeys = new Set<string>([modelId])

    // If the model belongs to an effort group (e.g. claude-opus-5-5-medium), cool down all sibling tiers of that base model
    const parsedTarget = parseEffortVariant(modelId)
    const targetCanon = canonicalModelKey(parsedTarget.baseId)
    for (const m of acc.models) {
      if (canonicalModelKey(parseEffortVariant(m).baseId) === targetCanon) {
        targetKeys.add(m)
      }
    }
    for (const [groupKey, variants] of Object.entries(quota.modelEffortGroups || {})) {
      if (canonicalModelKey(groupKey) === targetCanon) {
        targetKeys.add(groupKey)
        for (const memberId of Object.values(variants)) targetKeys.add(memberId)
      }
    }

    for (const k of targetKeys) {
      const existing = nextPerModel[k]
      nextPerModel[k] = preserveQuota
        ? {
            ...(existing || { remainingPct: acc.quota.overallRemainingPct ?? 50, resetAt: null }),
            cooldownUntil,
            lastError: opts.errorMessage.slice(0, 260),
          }
        : {
            ...(existing || {}),
            remainingPct: 0,
            resetAt,
            cooldownUntil,
            lastError: opts.errorMessage.slice(0, 260),
          }
    }
    quota.perModel = nextPerModel

    // Also reflect 0% on matching Antigravity/provider quota group windows when model-family exhausted
    if (!preserveQuota && Array.isArray(quota.groups) && quota.groups.length > 0) {
      const lowerModel = modelId.toLowerCase()
      const isPartner = lowerModel.startsWith("claude") || lowerModel.startsWith("gpt")
      const isGemini = lowerModel.startsWith("gemini")
      quota.groups = quota.groups.map((g) => {
        const gLower = `${g.id} ${g.displayName}`.toLowerCase()
        const matchesGroup =
          opts.isAccountWide ||
          (isPartner && (g.id === "claude_gpt" || gLower.includes("claude"))) ||
          (isGemini && (g.id === "gemini" || gLower.includes("gemini")))
        if (!matchesGroup) return g
        return {
          ...g,
          windows: g.windows.map((w) =>
            w.id === "5h" || opts.isAccountWide
              ? { ...w, remainingPct: 0, resetAt: resetAt || w.resetAt }
              : w
          ),
        }
      })
    }

    // Recompute overall remaining percentage if account-wide or if every tracked model is at 0%
    const activeModels = acc.models.filter((m) => m && m !== "*")
    const allModelsDepleted =
      !preserveQuota &&
      activeModels.length > 0 &&
      activeModels.every((m) => {
        const b = nextPerModel[m]
        return b && (b.remainingPct <= 0 || (b.cooldownUntil && Date.parse(b.cooldownUntil) > now.getTime()))
      })

    const markWholeAccount = !preserveQuota && Boolean(opts.isAccountWide || allModelsDepleted || activeModels.length <= 1)
    if (markWholeAccount) {
      quota.overallRemainingPct = 0
      quota.resetAt = resetAt
    }

    await this.database.execute(
      `UPDATE accounts SET
        health_status = ?,
        cooldown_until = ?,
        last_error = ?,
        quota_json = ?,
        updated_at = ?
       WHERE id = ?`,
      [
        markWholeAccount ? "rate_limited" : acc.healthStatus,
        markWholeAccount ? cooldownUntil : acc.cooldownUntil,
        opts.errorMessage.slice(0, 500),
        JSON.stringify(quota),
        now.toISOString(),
        accountId,
      ]
    )

    const updated = await this.getById(accountId)
    if (updated) {
      this.bus.publish({
        type: "account.updated",
        userId: updated.ownerUserId,
        payload: { action: "model_rate_limited", modelId, account: await this.sanitize(updated) },
      })
    }
  }

  /**
   * Marks a single model unavailable on an account (e.g. HTTP 404 / model_not_supported / policy disabled)
   * without breaking other working models on the same account, and triggers an async model list refresh.
   */
  async markModelUnavailable(accountId: string, modelId: string, errorMessage: string): Promise<void> {
    const acc = await this.getById(accountId)
    if (!acc) return
    const now = new Date()
    const cooldownUntil = new Date(now.getTime() + 10 * 60 * 1000).toISOString()
    const quota: AccountQuotaState = { ...acc.quota }
    quota.perModel = {
      ...(quota.perModel || {}),
      [modelId]: {
        ...(quota.perModel?.[modelId] || {}),
        remainingPct: 0,
        cooldownUntil,
        lastError: errorMessage.slice(0, 260),
      },
    }

    await this.database.execute(`UPDATE accounts SET quota_json = ?, updated_at = ? WHERE id = ?`, [
      JSON.stringify(quota),
      now.toISOString(),
      accountId,
    ])

    const updated = await this.getById(accountId)
    if (updated) {
      this.bus.publish({
        type: "account.updated",
        userId: updated.ownerUserId,
        payload: { action: "model_unavailable", modelId, account: await this.sanitize(updated) },
      })
    }
    this.dirtyQuotaAccountIds.add(accountId)
  }

  /**
   * Pin a successfully used proxy + country onto an account so IP changes are minimized.
   * Only writes to DB when the pinned proxy or country actually changes.
   */
  /**
   * True when the provider hard-blocked this account for a Terms-of-Service violation.
   * Such accounts must NOT be "auto-healed" to healthy by a successful metadata/quota refresh:
   * Google keeps `fetchAvailableModels` at 200 while `generateContent` stays 403 TOS_VIOLATION.
   */
  isTosBanned(acc: AccountRecord | null | undefined): boolean {
    if (!acc) return false
    if (acc.healthStatus !== "forbidden_403") return false
    if (
      !/TOS_VIOLATION|violation of terms|service has been disabled in this account|нарушение условий/i.test(
        acc.lastError || ""
      )
    ) {
      return false
    }
    // The ban expires together with its 24h lock: after that we allow one more health probe so a
    // ban that Google has lifted cannot keep the account disabled forever (a repeated 403 simply
    // re-arms a fresh 24h lock).
    if (acc.cooldownUntil && Date.parse(acc.cooldownUntil) <= Date.now()) return false
    return true
  }

  async pinStickyProxy(
    accountId: string,
    proxy: { id: string; name: string; country?: string; latencyMs?: number | null } | null | undefined,
    options?: { provenByModel?: boolean; startedAtMs?: number }
  ): Promise<void> {
    if (!proxy?.id) return
    const initial = await this.getById(accountId)
    if (!initial) return

    await this.withProviderPinLock(initial.provider, async () => {
      const acc = await this.getById(accountId)
      if (!acc || !acc.enabled || acc.proxyMode === "direct") return
      if (isLocalOrLanUrl(acc.credentials.baseUrl)) return

      // Guard against stale in-flight requests/quota probes that started BEFORE an explicit sticky reset:
      // never allow them to silently re-pin the pre-reset router!
      const resetAtMs = acc.quota.stickyResetAt ? Date.parse(acc.quota.stickyResetAt) : 0
      if (resetAtMs && options?.startedAtMs && options.startedAtMs < resetAtMs) {
        return
      }
      // If the user explicitly reset away from this exact proxy within the last 30m and the account
      // already moved to a different proxy, never revert back to the reset proxy while the new one lives!
      const avoidResetId =
        acc.quota.avoidProxyIdAfterReset &&
        acc.quota.avoidProxyUntil &&
        Date.parse(acc.quota.avoidProxyUntil) > Date.now()
          ? acc.quota.avoidProxyIdAfterReset
          : null

      const constraints = await this.getSameServiceIpConstraints(acc.provider, acc.id)
      const resolvedExitIp =
        (await this.proxies.getProxyKnownExitIpById(proxy.id)) ||
        (acc.quota.stickyProxyId === proxy.id ? acc.quota.stickyExitIp || null : null)

      // Strict 1-proxy / 1-exit-IP per provider: NEVER pin a proxy or exit IP already claimed by another active account!
      if (
        constraints.usedProxyIds.includes(proxy.id) ||
        (resolvedExitIp && constraints.blockedExitIps.includes(resolvedExitIp))
      ) {
        return
      }

      const isGoogleAcc = isGoogleCloudCodeAccount(acc)
      const isWesternGeoAcc =
        isGoogleAcc ||
        acc.provider === "claude" ||
        acc.provider === "anthropic" ||
        acc.provider === "openai" ||
        acc.provider === "codex" ||
        acc.provider === "copilot"
      const restrictedCountries = new Set(["RU", "BY", "CN", "HK", "MO", "IR", "KP", "SY", "CU"])

      // Hard stickiness: NEVER migrate the account away from an alive, non-conflicted pinned proxy
      // (even when `provenByModel` is true — prevents a newly pinned post-reset router from silently
      // reverting back to the previous router in the same country after any single transient hiccup!).
      let pinnedConflicted = false
      if (acc.quota.stickyProxyId && acc.quota.stickyProxyId !== proxy.id) {
        const existingStickyExitIp =
          (acc.quota.stickyExitIp && acc.quota.stickyExitIp.trim()) ||
          (await this.proxies.getProxyKnownExitIpById(acc.quota.stickyProxyId))
        pinnedConflicted =
          constraints.usedProxyIds.includes(acc.quota.stickyProxyId) ||
          Boolean(existingStickyExitIp && constraints.blockedExitIps.includes(existingStickyExitIp))

        if (!pinnedConflicted) {
          const row = await this.database.queryOne<{
            enabled: number
            country: string | null
            health_status: string
            latency_ms: number | null
            cooldown_until: string | null
            verified_domains_json: string | null
          }>("SELECT enabled, country, health_status, latency_ms, cooldown_until, verified_domains_json FROM proxies WHERE id = ?", [
            acc.quota.stickyProxyId,
          ])
          const pinnedCountry = (row?.country || "").trim().toUpperCase()
          const incomingCountryCheck = (proxy.country || "").trim().toUpperCase()
          const restrictedOrigin = Boolean(isWesternGeoAcc && pinnedCountry && restrictedCountries.has(pinnedCountry))
          let domainTransportFailed = false
          if (row?.verified_domains_json) {
            try {
              const vd = JSON.parse(row.verified_domains_json) as Record<
                string,
                { ok?: boolean; statusCode?: number; cooldownUntil?: string | null }
              >
              const nowMs = Date.now()
              if (isGoogleAcc) {
                for (const k of [GOOGLE_GEO_CACHE_KEY, "daily-cloudcode-pa.googleapis.com", "cloudcode-pa.googleapis.com"]) {
                  const entry = vd[k]
                  if (
                    entry &&
                    entry.ok === false &&
                    (entry.statusCode === 0 || (entry.statusCode ?? 0) >= 500) &&
                    entry.cooldownUntil &&
                    Date.parse(entry.cooldownUntil) > nowMs
                  ) {
                    domainTransportFailed = true
                  }
                }
              }
            } catch {
              // ignore
            }
          }
          const pinnedAlive =
            !!row &&
            row.enabled === 1 &&
            row.health_status !== "blocked" &&
            row.health_status !== "degraded" &&
            !restrictedOrigin &&
            !domainTransportFailed &&
            !(row.cooldown_until && Date.parse(row.cooldown_until) > Date.now())
          // Allow seamless re-pinning to a faster (lower-ping) healthy proxy STRICTLY within the SAME country!
          const pinnedLatency = row?.latency_ms != null ? Number(row.latency_ms) : null
          const incomingLatency =
            typeof proxy.latencyMs === "number" && Number.isFinite(proxy.latencyMs) && proxy.latencyMs > 0
              ? proxy.latencyMs
              : null
          const sameCountryFaster =
            Boolean(pinnedCountry && incomingCountryCheck && pinnedCountry === incomingCountryCheck) &&
            incomingLatency !== null &&
            (pinnedLatency === null || incomingLatency + 25 < pinnedLatency)
          if (pinnedAlive && !sameCountryFaster) {
            return
          }
          // Even if the newly pinned proxy had a brief hiccup, never bounce back to the exact proxy the user just reset!
          if (avoidResetId && proxy.id === avoidResetId && !restrictedOrigin && row && row.enabled === 1) {
            return
          }
        }
      }
      const lockedCountry =
        acc.quota.stickyCountryLocked && acc.quota.stickyCountry
          ? acc.quota.stickyCountry.trim().toUpperCase()
          : ""
      const existingCountry = (acc.quota.stickyCountry || "").trim().toUpperCase()
      const incomingCountry = (proxy.country || "").trim().toUpperCase()
      // NEVER pin a restricted-country proxy (e.g. RU/BY/CN) onto a Western geo-restricted AI account!
      if (isWesternGeoAcc && incomingCountry && restrictedCountries.has(incomingCountry)) {
        return
      }
      // NEVER overwrite a user-locked country with a proxy from a different country!
      if (lockedCountry && incomingCountry && incomingCountry !== lockedCountry) {
        return
      }
      // In "auto" ("🔒 1 страна · 1 прокси"), NEVER hop a pinned account out of its established
      // non-restricted stickyCountry (e.g. CH -> EE) while that country STILL has at least one live
      // (non-blocked/non-degraded) enabled proxy with a unique exit IP — EVEN when `provenByModel` is true!
      if (
        acc.proxyMode === "auto" &&
        acc.quota.stickyProxyId &&
        existingCountry &&
        !(isWesternGeoAcc && restrictedCountries.has(existingCountry)) &&
        incomingCountry &&
        incomingCountry !== existingCountry
      ) {
        if (!options?.provenByModel && !pinnedConflicted) {
          return
        }
        const avoidAutoRouters = this.database.getSettings().avoidAutoRouterProxies !== false
        const allAvailable = await this.proxies.listProxies(acc.ownerUserId, true)
        const usedIds = new Set(constraints.usedProxyIds)
        const blockedIps = new Set(constraints.blockedExitIps)
        const existingCountryHasLiveUniqueProxy = allAvailable.some((p) => {
          if (!p.enabled) return false
          if (p.healthStatus === "degraded" || p.healthStatus === "blocked") return false
          if (avoidAutoRouters && p.isAutoRouter) return false
          if ((p.country || "").trim().toUpperCase() !== existingCountry) return false
          const pExitTag = p.verifiedDomains?.["__exit__"]?.blockedReason
          const pExitIp = pExitTag && pExitTag.startsWith("ip:") ? pExitTag.slice(3).trim() : null
          if (pExitIp) return !blockedIps.has(pExitIp)
          return !usedIds.has(p.id)
        })
        if (existingCountryHasLiveUniqueProxy) {
          return
        }
      }
      const nextCountry =
        lockedCountry ||
        incomingCountry ||
        (isWesternGeoAcc && existingCountry && restrictedCountries.has(existingCountry) ? null : existingCountry || null)
      if (
        acc.quota.stickyProxyId === proxy.id &&
        acc.quota.stickyProxyName === proxy.name &&
        acc.quota.stickyCountry === nextCountry &&
        (acc.quota.stickyExitIp || null) === resolvedExitIp
      ) {
        return
      }
      await this.updateAccountCore(accountId, {
        quota: {
          stickyProxyId: proxy.id,
          stickyProxyName: proxy.name,
          stickyExitIp: resolvedExitIp,
          stickyCountry: nextCountry,
          stickyCountryLocked: Boolean(acc.quota.stickyCountryLocked),
          stickyResetAt: acc.quota.stickyResetAt ?? null,
          ...(avoidResetId && proxy.id !== avoidResetId
            ? { avoidProxyIdAfterReset: null, avoidProxyUntil: null }
            : {}),
        },
      })
    })
  }

  /**
   * Startup repair for strict 1-proxy / 1-exit-IP per provider isolation.
   * Clears duplicate `stickyProxyId` / `stickyExitIp` bindings among enabled accounts of the same provider
   * so previously colliding accounts automatically select fresh unique proxies.
   */
  async deduplicateSameServiceStickyProxies(): Promise<{ clearedCount: number }> {
    const rows = await this.database.query<Record<string, unknown>>(
      "SELECT * FROM accounts WHERE enabled = 1"
    )
    const byProvider = new Map<ProviderId, AccountRecord[]>()
    for (const row of rows) {
      const acc = this.mapRow(row)
      if (acc.provider === "custom_openai" || acc.provider === "custom_anthropic" || acc.provider === "cliproxyapi") {
        continue
      }
      if (isLocalOrLanUrl(acc.credentials.baseUrl)) continue
      const list = byProvider.get(acc.provider) || []
      list.push(acc)
      byProvider.set(acc.provider, list)
    }

    let clearedCount = 0
    const nowIso = new Date().toISOString()

    for (const [provider, accounts] of byProvider.entries()) {
      if (accounts.length <= 1) continue
      accounts.sort((a, b) => {
        const specA = a.proxyMode === "specific" && a.proxyId ? 0 : 1
        const specB = b.proxyMode === "specific" && b.proxyId ? 0 : 1
        if (specA !== specB) return specA - specB
        if (b.priority !== a.priority) return b.priority - a.priority
        const usedA = a.lastUsedAt ? Date.parse(a.lastUsedAt) || 0 : 0
        const usedB = b.lastUsedAt ? Date.parse(b.lastUsedAt) || 0 : 0
        if (usedB !== usedA) return usedB - usedA
        const createdA = a.createdAt ? Date.parse(a.createdAt) || 0 : 0
        const createdB = b.createdAt ? Date.parse(b.createdAt) || 0 : 0
        if (createdA !== createdB) return createdA - createdB
        return a.id.localeCompare(b.id)
      })

      const claimedProxyIds = new Set<string>()
      const claimedExitIps = new Set<string>()

      for (const acc of accounts) {
        if (acc.proxyMode === "direct") {
          const machineIp = this.proxies.getCachedMachineExitIp()
          if (machineIp) claimedExitIps.add(machineIp)
          continue
        }

        const boundProxyId = acc.proxyMode === "specific" ? acc.proxyId : acc.quota.stickyProxyId
        const stickyIpRaw = acc.quota.stickyExitIp?.trim() || null
        const resolvedIp = boundProxyId
          ? (await this.proxies.getProxyKnownExitIpById(boundProxyId)) || stickyIpRaw
          : stickyIpRaw

        if (!boundProxyId && !resolvedIp) continue

        const collides =
          Boolean(boundProxyId && claimedProxyIds.has(boundProxyId)) ||
          Boolean(resolvedIp && claimedExitIps.has(resolvedIp))

        if (collides) {
          if (acc.proxyMode === "specific") {
            console.warn(
              `[accounts] same-service specific proxy collision on provider=${provider} account=${acc.id} (${acc.label}) proxy=${boundProxyId || ""}${resolvedIp ? ` ip=${resolvedIp}` : ""}`
            )
            if (acc.quota.stickyProxyId || acc.quota.stickyProxyName || acc.quota.stickyExitIp) {
              const nextQuota: AccountQuotaState = {
                ...acc.quota,
                stickyProxyId: null,
                stickyProxyName: null,
                stickyExitIp: null,
              }
              await this.database.execute(
                "UPDATE accounts SET quota_json = ?, updated_at = ? WHERE id = ?",
                [JSON.stringify(nextQuota), nowIso, acc.id]
              )
              clearedCount++
            }
          } else {
            const nextQuota: AccountQuotaState = {
              ...acc.quota,
              stickyProxyId: null,
              stickyProxyName: null,
              stickyExitIp: null,
            }
            await this.database.execute(
              "UPDATE accounts SET quota_json = ?, updated_at = ? WHERE id = ?",
              [JSON.stringify(nextQuota), nowIso, acc.id]
            )
            clearedCount++
          }
          continue
        }

        if (boundProxyId) claimedProxyIds.add(boundProxyId)
        if (resolvedIp) claimedExitIps.add(resolvedIp)

        if (
          acc.proxyMode === "specific" &&
          acc.quota.stickyProxyId &&
          acc.quota.stickyProxyId !== boundProxyId &&
          claimedProxyIds.has(acc.quota.stickyProxyId)
        ) {
          const nextQuota: AccountQuotaState = {
            ...acc.quota,
            stickyProxyId: null,
            stickyProxyName: null,
            stickyExitIp: null,
          }
          await this.database.execute(
            "UPDATE accounts SET quota_json = ?, updated_at = ? WHERE id = ?",
            [JSON.stringify(nextQuota), nowIso, acc.id]
          )
          clearedCount++
        }
      }
    }

    return { clearedCount }
  }

  /**
   * Returns strict per-service exit IP isolation constraints from OTHER enabled accounts
   * of the EXACT SAME provider/resource.
   *
   * Policy:
   * - 1 external exit IP MAY serve multiple DIFFERENT providers simultaneously (e.g. codex + claude + antigravity).
   * - 1 external exit IP MUST NEVER serve 2+ accounts of the SAME provider (regardless of proxy ID!).
   */
  async getSameServiceIpConstraints(
    provider: ProviderId,
    excludeAccountId: string
  ): Promise<{ usedProxyIds: string[]; blockedExitIps: string[]; directUsed: boolean }> {
    // Local/custom OpenAI-compatible & relay endpoints are independent servers (Ollama, LM Studio,
    // llama.cpp, vLLM, etc.) — never apply cloud subscription 1-IP-per-service exclusivity to them!
    if (provider === "custom_openai" || provider === "custom_anthropic" || provider === "cliproxyapi") {
      return { usedProxyIds: [], blockedExitIps: [], directUsed: false }
    }
    const rows = await this.database.query<{
      id: string
      proxy_mode: string
      proxy_id: string | null
      quota_json: string
    }>(
      "SELECT id, proxy_mode, proxy_id, quota_json FROM accounts WHERE provider = ? AND enabled = 1 AND id != ?",
      [provider, excludeAccountId]
    )
    const usedProxyIds = new Set<string>()
    const blockedExitIps = new Set<string>()
    let directUsed = false
    for (const r of rows) {
      if (String(r.proxy_mode || "") === "direct") {
        directUsed = true
        const machineIp = this.proxies.getCachedMachineExitIp()
        if (machineIp) blockedExitIps.add(machineIp)
      }
      if (r.proxy_id) usedProxyIds.add(String(r.proxy_id))
      try {
        const q = JSON.parse(String(r.quota_json || "{}")) as Partial<AccountQuotaState>
        if (q.stickyProxyId) usedProxyIds.add(String(q.stickyProxyId))
        if (q.stickyExitIp && String(q.stickyExitIp).trim()) {
          blockedExitIps.add(String(q.stickyExitIp).trim())
        }
      } catch {
        // ignore
      }
    }
    for (const pid of usedProxyIds) {
      const ip = await this.proxies.getProxyKnownExitIpById(pid)
      if (ip) blockedExitIps.add(ip)
    }
    return {
      usedProxyIds: Array.from(usedProxyIds),
      blockedExitIps: Array.from(blockedExitIps),
      directUsed,
    }
  }

  /**
   * Smart Best Account Recommender (Antigravity-Manager inspired)
   */
  recommendBestAccount(accounts: AccountRecord[], provider?: ProviderId): AccountRecord | null {
    const now = Date.now()
    const eligible = accounts.filter((a) => {
      if (!a.enabled) return false
      if (provider && a.provider !== provider) return false
      if (a.healthStatus === "forbidden_403" || a.healthStatus === "disabled") return false
      if (a.cooldownUntil && new Date(a.cooldownUntil).getTime() > now) return false
      return true
    })
    if (eligible.length === 0) return null

    eligible.sort((a, b) => {
      const score = (acc: AccountRecord) => {
        const isPayg = acc.authType === "api_key" || acc.authType === "relay"
        const tierScore = (TIER_RANK[acc.tier] || 1) * 80
        const healthBonus = acc.healthStatus === "healthy" ? 250 : -150
        if (isPayg) {
          const billing = acc.quota.billing
          // Penalize API keys with known zero balance or exceeded budget cap
          const depleted =
            billing?.balanceAvailable === false ||
            (typeof billing?.balanceAmount === "number" && billing.balanceAmount <= 0)
          const overBudget =
            typeof billing?.monthlyBudgetUsd === "number" &&
            billing.monthlyBudgetUsd > 0 &&
            (billing.spentUsd || 0) >= billing.monthlyBudgetUsd
          const paygBase = depleted || overBudget ? -4000 : 350
          return paygBase + tierScore + healthBonus + acc.priority * 2
        }
        const quotaScore = (acc.quota.overallRemainingPct ?? 50) * 10
        return quotaScore + tierScore + healthBonus + acc.priority * 2
      }
      return score(b) - score(a)
    })

    return eligible[0]
  }

  /**
   * Discover REAL live models & real quota readings for an account through its configured proxy/bypass route!
   */
  async refreshAccountQuotaAndModels(accountId: string): Promise<{
    ok: boolean
    account: Awaited<ReturnType<AccountManager["sanitize"]>> | null
    discoveredModels: string[]
    statusCode: number
    latencyMs: number
    error?: string
  }> {
    const existing = this.inFlightRefreshes.get(accountId)
    if (existing) return existing
    const task = this.executeRefreshAccountQuotaAndModels(accountId).finally(() => {
      if (this.inFlightRefreshes.get(accountId) === task) {
        this.inFlightRefreshes.delete(accountId)
      }
    })
    this.inFlightRefreshes.set(accountId, task)
    return task
  }

  private async executeRefreshAccountQuotaAndModels(accountId: string): Promise<{
    ok: boolean
    account: Awaited<ReturnType<AccountManager["sanitize"]>> | null
    discoveredModels: string[]
    statusCode: number
    latencyMs: number
    error?: string
  }> {
    let acc = await this.getById(accountId)
    if (!acc) {
      return {
        ok: false,
        account: null,
        discoveredModels: [],
        statusCode: 404,
        latencyMs: 0,
        error: "Account not found",
      }
    }

    // Proactively refresh expired (or near-expiry within 5m) OAuth tokens before probing upstream
    if (acc.authType === "oauth" && acc.credentials.refreshToken) {
      try {
        const preRefresh = await this.ensureFreshOAuthToken(acc, { minTtlMs: 5 * 60_000 })
        if (preRefresh.account) acc = preRefresh.account
        else if (preRefresh.status === "permanent_revoked") {
          const msg = `Сессия отозвана провайдером (${preRefresh.error || "invalid_grant"}) — переподключите аккаунт`
          await this.markAccountIssue(acc.id, "expired_401", msg)
          return {
            ok: false,
            account: await this.sanitize((await this.getById(acc.id))!),
            discoveredModels: acc.models,
            statusCode: 401,
            latencyMs: 0,
            error: msg,
          }
        }
      } catch {
        // continue with existing token; 401 retry below may still catch it
      }
    }

    const meta = PROVIDER_META[acc.provider]
    const baseUrl = (acc.credentials.baseUrl || meta.defaultBaseUrl).replace(/\/+$/, "")
    const started = Date.now()
    const isLocalEndpoint = isLocalOrLanUrl(acc.credentials.baseUrl)
    const ipConstraints = isLocalEndpoint
      ? { usedProxyIds: [], blockedExitIps: [], directUsed: false }
      : await this.getSameServiceIpConstraints(acc.provider, acc.id)
    const proxyRouteOpts = {
      preferredProxyMode: isLocalEndpoint ? ("direct" as const) : acc.proxyMode,
      preferredProxyId: isLocalEndpoint ? null : acc.proxyId,
      stickyProxyId: isLocalEndpoint ? null : acc.quota.stickyProxyId,
      stickyCountry: isLocalEndpoint ? null : acc.quota.stickyCountry,
      strictCountry: isLocalEndpoint ? false : Boolean(acc.quota.stickyCountryLocked),
      avoidProxyIds: ipConstraints.usedProxyIds,
      blockedExitIps: ipConstraints.blockedExitIps,
      blockDirectForSameService: ipConstraints.directUsed,
      ownerUserId: acc.ownerUserId,
    }

    // 1) Rich live discovery for Google Cloud Code PA (Google Antigravity & Google Gemini OAuth)
    // - Plugin-managed Antigravity accounts sync via the active Antigravity plugin (`agy --hub`).
    // - Direct PKCE OAuth accounts (both `antigravity` and `gemini` OAuth without API key) sync directly
    //   against `daily-cloudcode-pa.googleapis.com` (with `cloudcode-pa.googleapis.com` failover) via ProxyManager.
    if (isGoogleCloudCodeAccount(acc)) {
      if (acc.provider === "antigravity") {
        const agPlugin = this.pluginRuntime?.findActiveProviderPluginForUserId(acc.ownerUserId, "antigravity") || null
        if (
          agPlugin &&
          this.pluginRuntime?.matchDeclaredRoute(agPlugin, "GET", "/account/sync") &&
          (acc.credentials.pluginManaged || (!acc.credentials.accessToken && !acc.credentials.refreshToken))
        ) {
          const pluginSync = await this.refreshAntigravityViaPlugin(acc, agPlugin, started)
          if (pluginSync.ok || (!acc.credentials.accessToken && !acc.credentials.refreshToken)) {
            return pluginSync
          }
        }
      }

      const isGeminiOnly = acc.provider === "gemini"
      const ccCandidates = getCloudCodeCandidateBaseUrls(acc.credentials.baseUrl)
      let activeCcBase = ccCandidates[0]
      await refreshAntigravityHubVersionIfStale()
      const makeAgHeaders = (desktop = false) => getAntigravityHeaders(acc!.credentials.accessToken || "", desktop)
      const postCloudCode = async (pathSuffix: string, bodyStr: string, timeoutMs: number, desktop = false) => {
        const orderedBases = [activeCcBase, ...ccCandidates.filter((u) => u !== activeCcBase)]
        let lastErr: unknown = null
        let lastRes: Awaited<ReturnType<ProxyManager["routedFetch"]>> | null = null
        for (let idx = 0; idx < orderedBases.length; idx++) {
          const candidateBase = orderedBases[idx]
          try {
            const res = await this.proxies.routedFetch(`${candidateBase}${pathSuffix}`, {
              method: "POST",
              headers: makeAgHeaders(desktop),
              body: bodyStr,
              timeoutMs,
              ...proxyRouteOpts,
            })
            if (res.response.status >= 500 && idx < orderedBases.length - 1) {
              await res.response.text().catch(() => "")
              lastRes = res
              continue
            }
            activeCcBase = candidateBase
            return res
          } catch (err) {
            lastErr = err
            const msgLower = err instanceof Error ? err.message.toLowerCase() : ""
            if (/уникальным выходным ip|уникальным ip|1 ip не может обслуживать|1 ip может обслуживать/i.test(msgLower)) {
              throw err
            }
          }
        }
        if (lastRes) return lastRes
        throw lastErr instanceof Error ? lastErr : new Error(String(lastErr || "Cloud Code PA unreachable"))
      }

      let projectId = acc.credentials.projectId || ""
      let tier: AccountTier = acc.tier
      let subscriptionName = acc.quota.subscriptionName || ""

      try {
        // Step 1a: Load Code Assist metadata (discovers projectId & EXACT subscription plan name).
        // Non-fatal if a slow proxy times out on `loadCodeAssist`: `fetchAvailableModels` & `retrieveUserQuotaSummary`
        // still succeed without `projectId`!
        try {
          let loadRes = await postCloudCode("/v1internal:loadCodeAssist", getAntigravityLoadCodeAssistBody(true), 15_000)
          if (loadRes.response.status === 401 && acc.credentials.refreshToken) {
            const refreshed = await this.ensureFreshOAuthToken(acc, { force: true })
            if (refreshed.account) {
              acc = refreshed.account
              loadRes = await postCloudCode("/v1internal:loadCodeAssist", getAntigravityLoadCodeAssistBody(true), 15_000)
            }
          }
          if (!loadRes.response.ok && loadRes.response.status !== 401 && loadRes.response.status !== 403) {
            const fallbackBody = isGeminiOnly ? getGeminiCliLoadCodeAssistBody() : getAntigravityLoadCodeAssistBody(false)
            loadRes = await postCloudCode("/v1internal:loadCodeAssist", fallbackBody, 12_000)
          }

          if (loadRes.response.ok) {
            const loadJson = (await loadRes.response.json()) as {
              cloudaicompanionProject?: string
              paidTier?: { id?: string; name?: string }
              currentTier?: { id?: string; name?: string }
              ineligibleTiers?: Array<{ reasonCode?: string }>
            }
            const locationIneligible = Array.isArray(loadJson.ineligibleTiers)
              ? loadJson.ineligibleTiers.some((t) => String(t?.reasonCode || "").toUpperCase() === "UNSUPPORTED_LOCATION")
              : false
            if (loadRes.route.proxy && !locationIneligible) {
              await this.pinStickyProxy(acc.id, loadRes.route.proxy)
              proxyRouteOpts.stickyProxyId = loadRes.route.proxy.id
              if (!acc.quota.stickyCountryLocked) {
                proxyRouteOpts.stickyCountry = loadRes.route.proxy.country || proxyRouteOpts.stickyCountry
              }
            }
            if (loadJson.cloudaicompanionProject) projectId = loadJson.cloudaicompanionProject
            const chosenTier = loadJson.paidTier?.id || loadJson.paidTier?.name ? loadJson.paidTier : loadJson.currentTier
            const mapped = mapAntigravityTierDisplayName(chosenTier?.name, chosenTier?.id)
            tier = mapped.tier
            subscriptionName = mapped.subscriptionName
          }
        } catch {
          // Non-fatal: proceed to fetchAvailableModels below
        }

        // Step 1b: Fetch live available models + display names + groupedModels + per-model quota!
        let fetchRes = await postCloudCode(
          "/v1internal:fetchAvailableModels",
          JSON.stringify(projectId ? { project: projectId } : {}),
          15_000
        )
        let cloudRefreshTransientErr: string | null = null
        if (fetchRes.response.status === 401 && acc.credentials.refreshToken) {
          const refreshed = await this.ensureFreshOAuthToken(acc, { force: true })
          if (refreshed.account) {
            acc = refreshed.account
            fetchRes = await postCloudCode(
              "/v1internal:fetchAvailableModels",
              JSON.stringify(projectId ? { project: projectId } : {}),
              15_000
            )
          } else if (refreshed.status === "transient_error") {
            cloudRefreshTransientErr = refreshed.error || "Временная ошибка обновления токена"
          }
        }
        if (fetchRes.response.ok && fetchRes.route.proxy) {
          await this.pinStickyProxy(acc.id, fetchRes.route.proxy)
          proxyRouteOpts.stickyProxyId = fetchRes.route.proxy.id
          if (!acc.quota.stickyCountryLocked) {
            proxyRouteOpts.stickyCountry = fetchRes.route.proxy.country || proxyRouteOpts.stickyCountry
          }
        }

        const bodyText = await fetchRes.response.text()
        const status = fetchRes.response.status
        if (status === 403) {
          const tosBody = /tos_violation|violation of terms|service has been disabled in this account/i.test(bodyText)
          if (tosBody) {
            const appeal = /https:\/\/forms\.gle\/[A-Za-z0-9_-]+/.exec(bodyText)?.[0]
            const msg = `Аккаунт заблокирован Google за нарушение условий (TOS_VIOLATION)${appeal ? ` | Апелляция: ${appeal}` : ""}`
            await this.markAccountIssue(acc.id, "forbidden_403", msg, 24 * 60 * 60)
            return { ok: false, account: await this.sanitize((await this.getById(acc.id))!), discoveredModels: acc.models, statusCode: 403, latencyMs: fetchRes.latencyMs, error: msg }
          }
          await this.markAccountIssue(acc.id, "forbidden_403", `HTTP 403 Forbidden: ${bodyText.slice(0, 180)}`, 1800)
          return { ok: false, account: await this.sanitize((await this.getById(acc.id))!), discoveredModels: acc.models, statusCode: 403, latencyMs: fetchRes.latencyMs, error: "HTTP 403 Forbidden" }
        }
        if (status === 401) {
          if (cloudRefreshTransientErr) {
            // Do NOT corrupt a valid OAuth account to `expired_401` when refresh failed due to a proxy/network blip
            return { ok: false, account: await this.sanitize((await this.getById(acc.id))!), discoveredModels: acc.models, statusCode: 502, latencyMs: fetchRes.latencyMs, error: cloudRefreshTransientErr }
          }
          await this.markAccountIssue(acc.id, "expired_401", "HTTP 401 Unauthorized / Token expired")
          return { ok: false, account: await this.sanitize((await this.getById(acc.id))!), discoveredModels: acc.models, statusCode: 401, latencyMs: fetchRes.latencyMs, error: "HTTP 401 Unauthorized" }
        }
        if (status === 429) {
          await this.markAccountIssue(acc.id, "rate_limited", "HTTP 429 Rate Limited", 120)
          return { ok: false, account: await this.sanitize((await this.getById(acc.id))!), discoveredModels: acc.models, statusCode: 429, latencyMs: fetchRes.latencyMs, error: "HTTP 429 Rate Limited" }
        }

        let discovered: string[] = [...acc.models]
        const perModelQuota: Record<
          string,
          { remainingPct: number; resetAt?: string | null; cooldownUntil?: string | null; lastError?: string; windowLabel?: string }
        > = {}
        const modelDisplayNames: Record<string, string> = {}
        const modelEffortGroups: Record<string, Record<string, string>> = {}
        let quotaSum = 0
        let quotaCount = 0

        if (fetchRes.response.ok) {
          try {
            const qJson = JSON.parse(bodyText) as {
              models?: Record<
                string,
                {
                  displayName?: string
                  modelProvider?: string
                  apiProvider?: string
                  isInternal?: boolean
                  disabled?: boolean
                  isDisabled?: boolean
                  deprecated?: boolean
                  status?: string
                  tagTitle?: string
                  quotaInfo?: { remainingFraction?: number; resetTime?: string }
                }
              >
              groupedModels?: Record<
                string,
                {
                  displayName?: string
                  supportedThinkingLevels?: Array<{ thinkingSuffix?: string }>
                }
              >
            }
            if (qJson.models && typeof qJson.models === "object") {
              const matchesProviderFilter = (mId: string, info?: { modelProvider?: string; apiProvider?: string }) => {
                if (!isGeminiOnly) return true
                if (mId.toLowerCase().startsWith("gemini")) return true
                if (info?.modelProvider === "MODEL_PROVIDER_GOOGLE") return true
                if (info?.apiProvider === "API_PROVIDER_GOOGLE_GEMINI") return true
                return false
              }

              const liveIds: string[] = []
              for (const [mId, info] of Object.entries(qJson.models)) {
                if (!matchesProviderFilter(mId, info)) continue
                const isDisabledFlag =
                  info?.disabled === true ||
                  info?.isDisabled === true ||
                  info?.deprecated === true ||
                  String(info?.status || "").toUpperCase() === "DISABLED" ||
                  String(info?.tagTitle || "").toLowerCase().includes("disabled")
                if (typeof info?.quotaInfo?.remainingFraction === "number" && !isDisabledFlag) {
                  const pct = Math.round(info.quotaInfo.remainingFraction * 100)
                  perModelQuota[mId] = {
                    remainingPct: pct,
                    resetAt: info.quotaInfo.resetTime || null,
                    windowLabel: "5h",
                  }
                  quotaSum += pct
                  quotaCount++
                }
                if (info?.isInternal === true || isDisabledFlag || isAntigravityNonChatModel(mId)) {
                  continue
                }
                liveIds.push(mId)
                if (info?.displayName) {
                  modelDisplayNames[mId] = info.displayName
                }
              }
              if (liveIds.length > 0) discovered = liveIds

              // Parse Google's native groupedModels effort tiers when provided
              if (qJson.groupedModels && typeof qJson.groupedModels === "object") {
                for (const [groupKey, groupInfo] of Object.entries(qJson.groupedModels)) {
                  if (isGeminiOnly && !groupKey.toLowerCase().startsWith("gemini")) continue
                  if (groupInfo?.displayName) modelDisplayNames[groupKey] = groupInfo.displayName
                  const levels = groupInfo?.supportedThinkingLevels
                  if (!Array.isArray(levels)) continue
                  const variants: Record<string, string> = {}
                  for (const lvl of levels) {
                    const suffix = lvl?.thinkingSuffix?.trim()
                    if (!suffix) continue
                    const effort = normalizeEffortToken(suffix)
                    const memberId = `${groupKey}-${suffix}`
                    if (effort && qJson.models[memberId]) {
                      variants[effort] = memberId
                    }
                  }
                  if (Object.keys(variants).length > 0) {
                    modelEffortGroups[groupKey] = variants
                  }
                }
              }
            }
          } catch {
            // non-JSON
          }
        }

        // Step 1c: Fetch multi-group & multi-window quota summary (Weekly + 5h for Gemini Models, Claude & GPT, Argon, etc.)
        let quotaGroups: QuotaGroup[] = []
        try {
          const sumRes = await postCloudCode(
            "/v1internal:retrieveUserQuotaSummary",
            JSON.stringify(projectId ? { project: projectId } : {}),
            10_000,
            false
          )
          if (sumRes.response.ok) {
            quotaGroups = parseAntigravityQuotaSummaryResponse(await sumRes.response.json())
          }
          // Desktop UA fallback if Hub UA omitted the Gemini Models group
          if (!quotaGroups.some((g) => g.id === "gemini" || g.displayName.toLowerCase().includes("gemini"))) {
            const deskRes = await postCloudCode(
              "/v1internal:retrieveUserQuotaSummary",
              JSON.stringify(projectId ? { project: projectId } : {}),
              10_000,
              true
            )
            if (deskRes.response.ok) {
              const deskGroups = parseAntigravityQuotaSummaryResponse(await deskRes.response.json())
              for (const dg of deskGroups) {
                if (!quotaGroups.some((g) => g.id === dg.id)) {
                  quotaGroups.push(dg)
                }
              }
            }
          }
          if (isGeminiOnly && quotaGroups.length > 0) {
            const geminiGroups = quotaGroups.filter(
              (g) => g.id === "gemini" || g.id === "gemini_4_argon" || g.displayName.toLowerCase().includes("gemini")
            )
            if (geminiGroups.length > 0) quotaGroups = geminiGroups
          }
        } catch {
          // non-fatal; synthesize from perModelQuota below
        }

        // Supplement 5h windows from perModelQuota if summary only returned weekly, or synthesize groups if empty
        const geminiPerModel = Object.entries(perModelQuota).filter(
          ([k]) => k.toLowerCase().startsWith("gemini") && !isAntigravityNonChatModel(k)
        )
        const partnerPerModel = Object.entries(perModelQuota).filter(
          ([k]) => k.toLowerCase().startsWith("claude") || k.toLowerCase().startsWith("gpt")
        )
        const minBucket = (entries: Array<[string, { remainingPct: number; resetAt?: string | null }]>) => {
          if (entries.length === 0) return null
          return entries.reduce((best, cur) => (cur[1].remainingPct < best[1].remainingPct ? cur : best))[1]
        }

        const gemini5h = minBucket(geminiPerModel)
        const partner5h = minBucket(partnerPerModel)

        if (quotaGroups.length > 0) {
          for (const g of quotaGroups) {
            if (!g.windows.some((w) => w.id === "5h")) {
              const fallback5h = g.id === "claude_gpt" ? partner5h : g.id === "gemini" ? gemini5h : null
              if (fallback5h) {
                g.windows.push({
                  id: "5h",
                  label: "Лимит 5ч",
                  remainingPct: fallback5h.remainingPct,
                  resetAt: fallback5h.resetAt || null,
                })
              }
            }
          }
        } else {
          if (gemini5h) {
            quotaGroups.push({
              id: "gemini",
              displayName: "Gemini Models",
              windows: [{ id: "5h", label: "Лимит 5ч", remainingPct: gemini5h.remainingPct, resetAt: gemini5h.resetAt || null }],
            })
          }
          if (partner5h) {
            quotaGroups.push({
              id: "claude_gpt",
              displayName: "Claude & GPT Models",
              windows: [{ id: "5h", label: "Лимит 5ч", remainingPct: partner5h.remainingPct, resetAt: partner5h.resetAt || null }],
            })
          }
        }

        const all5h = quotaGroups.flatMap((g) => g.windows.filter((w) => w.id === "5h"))
        const allWeekly = quotaGroups.flatMap((g) => g.windows.filter((w) => w.id === "weekly"))
        const allWins = quotaGroups.flatMap((g) => g.windows)
        const avg5h =
          all5h.length > 0
            ? Math.round(all5h.reduce((s, w) => s + w.remainingPct, 0) / all5h.length)
            : quotaCount > 0
              ? Math.round(quotaSum / quotaCount)
              : acc.quota.fiveHourRemainingPct ?? 100
        const avgWeekly =
          allWeekly.length > 0
            ? Math.round(allWeekly.reduce((s, w) => s + w.remainingPct, 0) / allWeekly.length)
            : acc.quota.weeklyRemainingPct ?? 100
        const overallPct = computeOverallQuotaPct(quotaGroups, avg5h)

        // Preserve active per-model rate-limit cooldowns if upstream didn't report a positive >0% quota
        const nowMs = Date.now()
        for (const [mKey, prevBucket] of Object.entries(acc.quota.perModel || {})) {
          const prevCdMs = prevBucket?.cooldownUntil ? Date.parse(prevBucket.cooldownUntil) : 0
          if (prevCdMs > nowMs) {
            const fresh = perModelQuota[mKey]
            if (!fresh || fresh.remainingPct <= 0) {
              perModelQuota[mKey] = {
                ...(fresh || prevBucket),
                remainingPct: 0,
                resetAt: fresh?.resetAt || prevBucket.resetAt || prevBucket.cooldownUntil,
                cooldownUntil: prevBucket.cooldownUntil,
                lastError: prevBucket.lastError,
              }
            }
          }
        }

        const stillInAccountCooldown =
          acc.healthStatus === "rate_limited" &&
          Boolean(acc.cooldownUntil && Date.parse(acc.cooldownUntil) > nowMs) &&
          overallPct <= 0

        const freshAgAcc = (await this.getById(acc.id)) || acc
        const tosBanned = this.isTosBanned(freshAgAcc)
        const updated = (await this.updateAccount(acc.id, {
          tier,
          credentials: projectId ? { projectId } : undefined,
          models: discovered,
          // A banned account stays banned: quota/metadata endpoints still answer 200,
          // but chat is blocked, so never flip it back to "healthy" here.
          healthStatus: tosBanned
            ? "forbidden_403"
            : fetchRes.response.ok
              ? stillInAccountCooldown
                ? "rate_limited"
                : "healthy"
              : "error",
          cooldownUntil: tosBanned
            ? freshAgAcc.cooldownUntil
            : fetchRes.response.ok
              ? stillInAccountCooldown
                ? acc.cooldownUntil
                : null
              : acc.cooldownUntil,
          lastError: tosBanned
            ? freshAgAcc.lastError
            : fetchRes.response.ok
              ? stillInAccountCooldown
                ? acc.lastError
                : ""
              : `HTTP ${status}: ${bodyText.slice(0, 160)}`,
          quota: {
            ...freshAgAcc.quota,
            subscriptionName: subscriptionName || freshAgAcc.quota.subscriptionName,
            overallRemainingPct: overallPct,
            fiveHourRemainingPct: avg5h,
            weeklyRemainingPct: avgWeekly,
            groups: quotaGroups.length > 0 ? quotaGroups : freshAgAcc.quota.groups,
            perModel: Object.keys(perModelQuota).length > 0 ? perModelQuota : freshAgAcc.quota.perModel,
            modelDisplayNames: Object.keys(modelDisplayNames).length > 0 ? modelDisplayNames : freshAgAcc.quota.modelDisplayNames,
            modelEffortGroups: Object.keys(modelEffortGroups).length > 0 ? modelEffortGroups : freshAgAcc.quota.modelEffortGroups,
            lastCheckedAt: new Date().toISOString(),
            source: quotaGroups.length > 0 || quotaCount > 0 ? "live_api" : freshAgAcc.quota.source,
          },
        }))!

        return {
          ok: fetchRes.response.ok,
          account: await this.sanitize(updated),
          discoveredModels: discovered,
          statusCode: status,
          latencyMs: Date.now() - started,
          error: fetchRes.response.ok ? undefined : `HTTP ${status}: ${bodyText.slice(0, 160)}`,
        }
      } catch (err) {
        const msg = err instanceof Error ? err.message : String(err)
        await this.markAccountIssue(acc.id, "error", msg)
        return { ok: false, account: await this.sanitize((await this.getById(acc.id))!), discoveredModels: acc.models, statusCode: 0, latencyMs: Date.now() - started, error: msg }
      }
    }

    // 1b) Rich live discovery for ZCode (Z.ai Start / Coding Plan via official /api/v1/zcode-plan/billing/balance)
    if (acc.provider === "zcode") {
      try {
        const token = acc.credentials.accessToken || acc.credentials.apiKey || ""
        const baseUrl = (acc.credentials.baseUrl || PROVIDER_META.zcode.defaultBaseUrl).replace(/\/+$/, "")
        const balRes = await this.proxies.routedFetch(
          "https://zcode.z.ai/api/v1/zcode-plan/billing/balance",
          {
            method: "GET",
            headers: {
              Authorization: `Bearer ${token}`,
              Accept: "application/json",
            },
            timeoutMs: 12_000,
            ...proxyRouteOpts,
          }
        )
        const bodyText = await balRes.response.text()
        const status = balRes.response.status
        if (status === 401) {
          await this.markAccountIssue(acc.id, "expired_401", "HTTP 401 Unauthorized (ZCode JWT expired)")
          return { ok: false, account: await this.sanitize((await this.getById(acc.id))!), discoveredModels: acc.models, statusCode: 401, latencyMs: balRes.latencyMs, error: "HTTP 401 Unauthorized" }
        }
        if (status === 403) {
          await this.markAccountIssue(acc.id, "forbidden_403", `HTTP 403 Forbidden: ${bodyText.slice(0, 160)}`, 1800)
          return { ok: false, account: await this.sanitize((await this.getById(acc.id))!), discoveredModels: acc.models, statusCode: 403, latencyMs: balRes.latencyMs, error: "HTTP 403 Forbidden" }
        }
        if (balRes.response.ok && balRes.route.proxy) {
          await this.pinStickyProxy(acc.id, balRes.route.proxy)
        }

        let discovered: string[] = [...acc.models]
        let subscriptionName = acc.quota.subscriptionName || "ZCode Plan"
        const windows: QuotaWindowLimit[] = []

        if (balRes.response.ok) {
          try {
            const zJson = JSON.parse(bodyText) as {
              code?: number
              data?: {
                server_time?: number
                plans?: Array<{
                  plan_id?: string
                  user_plan_id?: string
                  name?: string
                  status?: string
                  ends_at?: number
                }>
                balances?: Array<{
                  plan_id?: string
                  user_plan_id?: string
                  show_name?: string
                  meter?: string
                  unit_type?: string
                  capabilities?: string[]
                  remaining?: number
                  balance?: number
                  total?: number
                  limit?: number
                  used?: number
                  ends_at?: number
                }>
              }
            }
            const d = zJson.data
            const nowSec = typeof d?.server_time === "number" ? d.server_time : Date.now() / 1000
            const activePlans = (d?.plans || []).filter((p) => {
              const st = String(p.status || "").toLowerCase()
              if (st && st !== "active") return false
              if (typeof p.ends_at === "number" && p.ends_at > 0 && p.ends_at <= nowSec) return false
              return true
            })
            // Pick the BEST active plan (most remaining balance, then longest validity) instead of
            // blindly taking the first one — accounts often carry several overlapping plans.
            const planRemaining = new Map<string, number>()
            for (const b of d?.balances || []) {
              const key = b.user_plan_id || b.plan_id
              if (!key) continue
              const totalVal = typeof b.total === "number" ? b.total : typeof b.limit === "number" ? b.limit : 0
              const remVal =
                typeof b.remaining === "number"
                  ? b.remaining
                  : typeof b.balance === "number"
                    ? b.balance
                    : totalVal
              planRemaining.set(key, (planRemaining.get(key) || 0) + remVal)
            }
            const bestPlan = [...activePlans].sort((a, b) => {
              const ra = planRemaining.get(a.user_plan_id || a.plan_id || "") ?? -1
              const rb = planRemaining.get(b.user_plan_id || b.plan_id || "") ?? -1
              if (rb !== ra) return rb - ra
              return (b.ends_at || 0) - (a.ends_at || 0)
            })[0]
            if (bestPlan?.name) {
              subscriptionName = bestPlan.name.trim()
            }

            const activePlanIds = new Set(activePlans.map((p) => p.user_plan_id || p.plan_id).filter(Boolean))
            const activeBalances = (d?.balances || []).filter((b) => {
              if (activePlanIds.size === 0) return true
              const key = b.user_plan_id || b.plan_id
              return !key || activePlanIds.has(key)
            })

            const modelSet = new Set<string>()
            for (const b of activeBalances) {
              const capModels = (b.capabilities || [])
                .map((c) => c.trim())
                .filter((c) => c.toLowerCase().startsWith("model:"))
                .map((c) => c.slice(6).trim())
                .filter(Boolean)
              for (const m of capModels) modelSet.add(m)

              const totalVal = Number(b.total ?? b.limit ?? 0)
              const remVal = Number(b.remaining ?? b.balance ?? (totalVal > 0 && typeof b.used === "number" ? Math.max(0, totalVal - b.used) : 0))
              const usedVal = typeof b.used === "number" ? b.used : totalVal > 0 ? Math.max(0, totalVal - remVal) : 0
              if (totalVal > 0) {
                const pct = Math.max(0, Math.min(100, Math.round((remVal / totalVal) * 100)))
                windows.push({
                  id: `zcode_${windows.length}`,
                  label: b.show_name?.trim() || "Лимит ZCode",
                  remainingPct: pct,
                  resetAt: typeof b.ends_at === "number" && b.ends_at > 0 ? new Date(b.ends_at * 1000).toISOString() : null,
                  used: usedVal,
                  remaining: remVal,
                  limit: totalVal,
                  unit: b.unit_type || b.meter || undefined,
                })
              }
            }
            if (modelSet.size > 0) {
              discovered = Array.from(modelSet)
            }
          } catch {
            // non-JSON
          }
        }

        // If the balance payload didn't expose per-plan capabilities, discover the plan's model
        // allowlist. ZCode exposes an Anthropic-compatible endpoint, so try every plausible models
        // route, then fall back to probing known GLM ids with a 1-token request (Anthropic-style
        // proxies reject unknown models with HTTP 400 {"code":3006,"msg":"model not allowed"}).
        if (discovered.length === 0) {
          const modelEndpoints = [
            "https://zcode.z.ai/api/v1/zcode-plan/anthropic/v1/models",
            "https://zcode.z.ai/api/v1/zcode-plan/models",
            "https://zcode.z.ai/api/v1/models",
          ]
          for (const endpoint of modelEndpoints) {
            if (discovered.length > 0) break
            try {
              const mRes = await this.proxies.routedFetch(endpoint, {
                method: "GET",
                headers: { Authorization: `Bearer ${token}`, Accept: "application/json" },
                timeoutMs: 8_000,
                ...proxyRouteOpts,
              })
              if (!mRes.response.ok) continue
              const mj = (await mRes.response.json()) as Record<string, unknown>
              const rawList =
                (mj.data as unknown) ??
                (mj.models as unknown) ??
                (mj.result as unknown) ??
                mj
              const pick = (items: unknown): string[] =>
                Array.isArray(items)
                  ? items
                      .map((x) => {
                        if (typeof x === "string") return x
                        const o = x as Record<string, unknown>
                        return String(o?.id ?? o?.model ?? o?.name ?? "")
                      })
                      .filter((s) => Boolean(s))
                  : items && typeof items === "object"
                    ? Object.keys(items as Record<string, unknown>)
                    : []
              const ids = pick(rawList)
              if (ids.length > 0) discovered = Array.from(new Set(ids))
            } catch {
              // non-fatal
            }
          }

          // Last resort: probe candidate ids with a minimal request and keep the allowed ones.
          if (discovered.length === 0) {
            const candidates = PROVIDER_META.zcode.defaultModels || []
            const allowed: string[] = []
            for (const candidate of candidates.slice(0, 8)) {
              try {
                const probe = await this.proxies.routedFetch(`${baseUrl}/v1/messages`, {
                  method: "POST",
                  headers: {
                    Authorization: `Bearer ${token}`,
                    "Content-Type": "application/json",
                    "anthropic-version": "2023-06-01",
                  },
                  body: JSON.stringify({
                    model: candidate,
                    max_tokens: 1,
                    messages: [{ role: "user", content: "hi" }],
                  }),
                  timeoutMs: 15_000,
                  ...proxyRouteOpts,
                })
                const probeText = await probe.response.text()
                const notAllowed = probe.response.status === 400 && /model not allowed|"code"\s*:\s*3006/i.test(probeText)
                if (!notAllowed && probe.response.status < 500) allowed.push(candidate)
              } catch {
                // ignore probe failures
              }
            }
            if (allowed.length > 0) discovered = allowed
          }
        }

        const overallPct = computeOverallQuotaPct(
          windows.length > 0 ? [{ id: "zcode", displayName: subscriptionName, windows }] : [],
          100
        )

        const freshZAcc = (await this.getById(acc.id)) || acc
        const zBanned = this.isTosBanned(freshZAcc)
        const updated = (await this.updateAccount(acc.id, {
          models: discovered,
          healthStatus: zBanned ? "forbidden_403" : balRes.response.ok ? "healthy" : "error",
          cooldownUntil: zBanned ? freshZAcc.cooldownUntil : balRes.response.ok ? null : acc.cooldownUntil,
          lastError: zBanned ? freshZAcc.lastError : balRes.response.ok ? "" : `HTTP ${status}: ${bodyText.slice(0, 160)}`,
          quota: {
            ...freshZAcc.quota,
            subscriptionName,
            overallRemainingPct: overallPct,
            groups:
              windows.length > 0
                ? [{ id: "zcode", displayName: subscriptionName, windows }]
                : freshZAcc.quota.groups,
            lastCheckedAt: new Date().toISOString(),
            source: windows.length > 0 ? "live_api" : freshZAcc.quota.source,
          },
        }))!

        return {
          ok: balRes.response.ok,
          account: await this.sanitize(updated),
          discoveredModels: discovered,
          statusCode: status,
          latencyMs: Date.now() - started,
          error: balRes.response.ok ? undefined : `HTTP ${status}: ${bodyText.slice(0, 160)}`,
        }
      } catch (err) {
        const msg = err instanceof Error ? err.message : String(err)
        await this.markAccountIssue(acc.id, "error", msg)
        return { ok: false, account: await this.sanitize((await this.getById(acc.id))!), discoveredModels: acc.models, statusCode: 0, latencyMs: Date.now() - started, error: msg }
      }
    }

    const buildProbeRequest = (currentAcc: AccountRecord) => {
      const curBaseUrl = (currentAcc.credentials.baseUrl || meta.defaultBaseUrl).replace(/\/+$/, "")
      let url = `${curBaseUrl}/models`
      const hdrs: Record<string, string> = {
        Accept: "application/json",
        ...(currentAcc.credentials.customHeaders || {}),
      }

      if (currentAcc.provider === "anthropic" || currentAcc.provider === "claude" || currentAcc.provider === "custom_anthropic") {
        url = `${curBaseUrl}/v1/models`
        hdrs["anthropic-version"] = "2023-06-01"
        if (currentAcc.credentials.apiKey) hdrs["x-api-key"] = currentAcc.credentials.apiKey
        else if (currentAcc.credentials.accessToken) {
          hdrs.Authorization = `Bearer ${currentAcc.credentials.accessToken}`
          hdrs["anthropic-beta"] = "oauth-2025-04-20"
        }
      } else if (currentAcc.provider === "gemini") {
        url = currentAcc.credentials.apiKey
          ? `${curBaseUrl}/v1beta/models?key=${encodeURIComponent(currentAcc.credentials.apiKey)}`
          : `${curBaseUrl}/v1beta/models`
        if (!currentAcc.credentials.apiKey && currentAcc.credentials.accessToken) {
          hdrs.Authorization = `Bearer ${currentAcc.credentials.accessToken}`
        }
      } else if (currentAcc.provider === "codex") {
        // The ChatGPT Codex backend rejects /models without `client_version` (HTTP 400 "Field required")
        url = `${curBaseUrl}/models?client_version=${CODEX_CLIENT_VERSION}`
        const token = currentAcc.credentials.accessToken || currentAcc.credentials.apiKey || ""
        if (token) hdrs.Authorization = `Bearer ${token}`
        if (currentAcc.credentials.accountId) hdrs["ChatGPT-Account-Id"] = currentAcc.credentials.accountId
        hdrs["User-Agent"] = `codex-cli/${CODEX_CLIENT_VERSION}`
        hdrs.originator = "codex_cli_rs"
      } else if (currentAcc.provider === "copilot") {
        url = `${curBaseUrl}/models`
        if (currentAcc.credentials.accessToken) hdrs.Authorization = `Bearer ${currentAcc.credentials.accessToken}`
        hdrs["Editor-Version"] = "vscode/1.100.0"
        hdrs["Copilot-Integration-Id"] = "vscode-chat"
      } else {
        const token = currentAcc.credentials.apiKey || currentAcc.credentials.accessToken || ""
        if (token) hdrs.Authorization = `Bearer ${token}`
      }
      return { url, headers: hdrs }
    }

    try {
      let probeReq = buildProbeRequest(acc)
      let probeRes = await this.proxies.routedFetch(probeReq.url, {
        method: "GET",
        headers: probeReq.headers,
        timeoutMs: 12_000,
        ...proxyRouteOpts,
      })

      // Auto-refresh expired OAuth/Copilot JWT on 401 (or Copilot's 403 'forbidden: access denied' on expired JWT)
      let probeRefreshTransientErr: string | null = null
      if (
        (probeRes.response.status === 401 ||
          (acc.provider === "copilot" && probeRes.response.status === 403)) &&
        acc.credentials.refreshToken
      ) {
        const refreshed = await this.ensureFreshOAuthToken(acc, { force: true })
        if (refreshed.account) {
          acc = refreshed.account
          probeReq = buildProbeRequest(acc)
          probeRes = await this.proxies.routedFetch(probeReq.url, {
            method: "GET",
            headers: probeReq.headers,
            timeoutMs: 12_000,
            ...proxyRouteOpts,
          })
        } else if (refreshed.status === "transient_error") {
          probeRefreshTransientErr = refreshed.error || "Временная ошибка обновления токена"
        }
      }

      const { response, latencyMs } = probeRes
      if (response.ok && probeRes.route.proxy) {
        await this.pinStickyProxy(acc.id, probeRes.route.proxy)
      }

      const bodyText = await response.text()
      if (response.status === 403) {
        if (probeRefreshTransientErr && acc.provider === "copilot") {
          return {
            ok: false,
            account: await this.sanitize((await this.getById(acc.id))!),
            discoveredModels: acc.models,
            statusCode: 502,
            latencyMs,
            error: probeRefreshTransientErr,
          }
        }
        await this.markAccountIssue(acc.id, "forbidden_403", `HTTP 403 Forbidden: ${bodyText.slice(0, 180)}`, 1800)
        return {
          ok: false,
          account: await this.sanitize((await this.getById(acc.id))!),
          discoveredModels: acc.models,
          statusCode: 403,
          latencyMs,
          error: "HTTP 403 Forbidden (account permission anomaly or geo-block)",
        }
      }
      if (response.status === 401) {
        if (probeRefreshTransientErr) {
          return {
            ok: false,
            account: await this.sanitize((await this.getById(acc.id))!),
            discoveredModels: acc.models,
            statusCode: 502,
            latencyMs,
            error: probeRefreshTransientErr,
          }
        }
        await this.markAccountIssue(acc.id, "expired_401", "HTTP 401 Unauthorized / Token expired")
        return {
          ok: false,
          account: await this.sanitize((await this.getById(acc.id))!),
          discoveredModels: acc.models,
          statusCode: 401,
          latencyMs,
          error: "HTTP 401 Unauthorized (token expired or invalid API key)",
        }
      }
      if (response.status === 429) {
        await this.markAccountIssue(acc.id, "rate_limited", "HTTP 429 Rate Limited", 120)
        return {
          ok: false,
          account: await this.sanitize((await this.getById(acc.id))!),
          discoveredModels: acc.models,
          statusCode: 429,
          latencyMs,
          error: "HTTP 429 Rate Limited",
        }
      }

      let discovered: string[] = [...acc.models]
      const discoveredDisplayNames: Record<string, string> = {}
      const discoveredContextWindows: Record<string, number> = {}
      const discoveredBilling: Record<string, { premium: boolean; multiplier: number }> = {}
      const discoveredEffortGroups: Record<string, Record<string, string>> = {}
      const VALID_CODEX_EFFORTS = new Set(["minimal", "low", "medium", "high", "xhigh", "max"])
      const NON_CHAT_GENERIC_RE =
        /(?:^|\/|-|_)(?:text-embedding|embedding|embed|whisper|tts|dall-e|gpt-image|imagen|sora|veo|omni-moderation|moderation|realtime|transcribe|audio-preview|babbage|davinci)(?:$|[-_0-9])/i

      try {
        interface RawListedModel {
          id?: string
          slug?: string
          name?: string
          display_name?: string
          type?: string
          preview?: boolean
          model_picker_enabled?: boolean
          capabilities?: { type?: string }
          policy?: { state?: string }
          supported_endpoints?: string[]
          supportedGenerationMethods?: string[]
          billing?: { is_premium?: boolean; multiplier?: number; restricted_to?: string[] }
          context_length?: number
          max_model_len?: number
          max_context_length?: number
          n_ctx?: number
          inputTokenLimit?: number
          meta?: { n_ctx?: number; n_ctx_train?: number }
          /** ChatGPT Codex /models: `visibility: "hide"` entries are internal and not selectable */
          visibility?: string
          context_window?: number
          supported_reasoning_levels?: Array<{ effort?: string }>
          pricing?: {
            prompt?: string | number
            completion?: string | number
            input_cache_read?: string | number
            input_cache_write?: string | number
          }
        }
        const json = JSON.parse(bodyText) as {
          data?: RawListedModel[]
          models?: RawListedModel[]
        }

        const providerId = acc.provider
        if (Array.isArray(json.data)) {
          const filteredItems = json.data.filter((m) => {
            const id = (m.id || m.slug || "").trim()
            if (!id) return false

            // 1. Strict API metadata filtering for GitHub Copilot (zero hardcoded lists!)
            if (providerId === "copilot") {
              const capType = String(m.capabilities?.type || "").toLowerCase()
              if (capType && capType !== "chat") return false
              const policyState = String(m.policy?.state || "").toLowerCase()
              if (policyState && policyState !== "enabled") return false
              if (Array.isArray(m.supported_endpoints) && m.supported_endpoints.length > 0) {
                if (!m.supported_endpoints.includes("/chat/completions")) return false
              }
              // Skip internal preview-only agent/search helpers that have neither policy nor picker enabled
              if (m.preview === true && m.model_picker_enabled === false && !policyState) {
                return false
              }
              return true
            }

            // 2. Generic capability/type check when API provides it
            const rawType = String(m.capabilities?.type || m.type || "").toLowerCase()
            if (
              rawType &&
              rawType !== "model" &&
              rawType !== "chat" &&
              rawType !== "text" &&
              (rawType.includes("embed") ||
                rawType.includes("audio") ||
                rawType.includes("image") ||
                rawType.includes("decision") ||
                rawType.includes("moderation"))
            ) {
              return false
            }

            // 3. Skip obvious non-chat endpoints (embeddings, tts, whisper, dall-e, moderation) on OpenAI-compatible APIs
            if (
              providerId !== "openrouter" &&
              providerId !== "cliproxyapi" &&
              NON_CHAT_GENERIC_RE.test(id)
            ) {
              return false
            }
            return true
          })

          // Deduplicate dated snapshot aliases (e.g. gpt-4o-2024-11-20) when the base un-dated ID is also returned by the same API
          const rawIdSet = new Set(
            filteredItems.map((m) => (m.id || m.slug || "").trim()).filter(Boolean)
          )
          const cleanIds: string[] = []
          for (const m of filteredItems) {
            const id = (m.id || m.slug || "").trim()
            if (!id) continue
            if (acc.provider === "copilot") {
              const withoutDate = id
                .replace(/-\d{4}-\d{2}-\d{2}$/, "")
                .replace(/-\d{4}(?:-preview)?$/, "")
              if (withoutDate !== id && rawIdSet.has(withoutDate)) {
                continue
              }
            }
            cleanIds.push(id)
            const niceName = (m.display_name || m.name || "").trim()
            if (niceName && niceName.toLowerCase() !== id.toLowerCase()) {
              discoveredDisplayNames[id] = niceName
            }
            if (providerId === "copilot") {
              // Copilot reports per-model billing: premium models consume AI credits, free ones don't.
              discoveredBilling[id] = {
                premium: Boolean(m.billing?.is_premium),
                multiplier: typeof m.billing?.multiplier === "number" ? m.billing.multiplier : 1,
              }
            }
            // Capture real runtime context window from /v1/models (llama.cpp meta.n_ctx, vLLM max_model_len,
            // LM Studio / OpenRouter context_length, Gemini inputTokenLimit) even when pricing is absent!
            const rawCtx = Number(
              m.meta?.n_ctx ??
                m.n_ctx ??
                m.context_length ??
                m.max_model_len ??
                m.max_context_length ??
                m.inputTokenLimit ??
                m.context_window
            )
            if (Number.isFinite(rawCtx) && rawCtx >= 1_024) {
              const roundedCtx = Math.round(rawCtx)
              discoveredContextWindows[id] = roundedCtx
              pricingRegistry.registerAccountModelContextWindow(providerId, id, roundedCtx)
            }
            // Register live per-model API pricing & context window whenever the provider's /models returns it (e.g. OpenRouter)
            if (m.pricing && typeof m.pricing === "object") {
              const pIn = Number(m.pricing.prompt)
              const pOut = Number(m.pricing.completion)
              if (Number.isFinite(pIn) && Number.isFinite(pOut) && pIn >= 0 && pOut >= 0) {
                const pCacheRead = Number(m.pricing.input_cache_read)
                const pCacheWrite = Number(m.pricing.input_cache_write)
                const ctxLen = Number.isFinite(rawCtx) && rawCtx >= 4_096 ? rawCtx : Number(m.context_length)
                pricingRegistry.registerAccountModelPrice(providerId, id, {
                  inputPer1M: Number((pIn * 1_000_000).toFixed(6)),
                  outputPer1M: Number((pOut * 1_000_000).toFixed(6)),
                  ...(Number.isFinite(pCacheRead) && pCacheRead >= 0
                    ? { cacheReadPer1M: Number((pCacheRead * 1_000_000).toFixed(6)) }
                    : {}),
                  ...(Number.isFinite(pCacheWrite) && pCacheWrite >= 0
                    ? { cacheWritePer1M: Number((pCacheWrite * 1_000_000).toFixed(6)) }
                    : {}),
                  ...(Number.isFinite(ctxLen) && ctxLen >= 4_096 ? { contextWindow: Math.round(ctxLen) } : {}),
                })
              }
            }
          }
          if (cleanIds.length > 0) discovered = Array.from(new Set(cleanIds)).slice(0, 150)
        } else if (Array.isArray(json.models)) {
          const usable = json.models.filter(
            (m) =>
              (!Array.isArray(m.supportedGenerationMethods) ||
                m.supportedGenerationMethods.includes("generateContent")) &&
              String(m.visibility || "").toLowerCase() !== "hide"
          )
          const ids = usable
            .map((m) => (m.id || m.slug || m.name || "").replace(/^models\//, ""))
            .filter((id) => Boolean(id) && !NON_CHAT_GENERIC_RE.test(id))
          for (const m of usable) {
            const id = (m.id || m.slug || m.name || "").replace(/^models\//, "")
            if (!id || !ids.includes(id)) continue
            const niceName = (m.display_name || "").trim()
            if (niceName && niceName.toLowerCase() !== id.toLowerCase()) discoveredDisplayNames[id] = niceName
            const ctx = Number(m.context_window)
            if (Number.isFinite(ctx) && ctx >= 1_024) {
              discoveredContextWindows[id] = Math.round(ctx)
              pricingRegistry.registerAccountModelContextWindow(providerId, id, Math.round(ctx))
            }
            if (Array.isArray(m.supported_reasoning_levels) && m.supported_reasoning_levels.length > 0) {
              const variants: Record<string, string> = {}
              for (const lvl of m.supported_reasoning_levels) {
                const eff = String(lvl?.effort || "").trim().toLowerCase()
                if (VALID_CODEX_EFFORTS.has(eff)) variants[eff] = id
              }
              if (Object.keys(variants).length > 0) discoveredEffortGroups[id] = variants
            }
          }
          if (ids.length > 0) discovered = Array.from(new Set(ids)).slice(0, 150)
        }
      } catch {
        // non-JSON or empty
      }

      const extraQuotaPatch: Partial<AccountQuotaState> = {
        lastCheckedAt: new Date().toISOString(),
        ...(Object.keys(discoveredDisplayNames).length > 0
          ? { modelDisplayNames: { ...(acc.quota.modelDisplayNames || {}), ...discoveredDisplayNames } }
          : {}),
        ...(Object.keys(discoveredContextWindows).length > 0
          ? { modelContextWindows: { ...(acc.quota.modelContextWindows || {}), ...discoveredContextWindows } }
          : {}),
        ...(Object.keys(discoveredBilling).length > 0
          ? { modelBilling: { ...(acc.quota.modelBilling || {}), ...discoveredBilling } }
          : {}),
        ...(Object.keys(discoveredEffortGroups).length > 0
          ? { modelEffortGroups: { ...(acc.quota.modelEffortGroups || {}), ...discoveredEffortGroups } }
          : {}),
      }
      let nextTier: AccountTier = acc.tier

      // Enrich subscription name + multi-window limits for Claude, Codex/ChatGPT, and GitHub Copilot!
      if (acc.provider === "claude" && acc.credentials.accessToken) {
        try {
          const claudeHeaders = {
            Authorization: `Bearer ${acc.credentials.accessToken}`,
            Accept: "application/json",
            "anthropic-beta": "oauth-2025-04-20",
            "User-Agent": "claude-code/2.1.0",
          }
          const [profRes, usageRes] = await Promise.all([
            this.proxies.routedFetch("https://api.anthropic.com/api/oauth/profile", {
              method: "GET",
              headers: claudeHeaders,
              timeoutMs: 8_000,
              ...proxyRouteOpts,
            }),
            this.proxies.routedFetch("https://api.anthropic.com/api/oauth/usage", {
              method: "GET",
              headers: claudeHeaders,
              timeoutMs: 8_000,
              ...proxyRouteOpts,
            }),
          ])
          if (profRes.response.ok) {
            const prof = (await profRes.response.json()) as {
              account?: { has_claude_max?: boolean; has_claude_pro?: boolean; subscription_type?: string }
              organization?: { organization_type?: string; rate_limit_tier?: string }
            }
            const orgType = String(prof.organization?.organization_type || "").toLowerCase()
            const rateTier = String(prof.organization?.rate_limit_tier || "").toLowerCase()
            if (prof.account?.has_claude_max || orgType.includes("max") || rateTier.includes("max")) {
              nextTier = "max"
              extraQuotaPatch.subscriptionName = rateTier.includes("20x")
                ? "Claude Max (20x)"
                : rateTier.includes("5x")
                  ? "Claude Max (5x)"
                  : "Claude Max"
            } else if (orgType.includes("team")) {
              nextTier = "team"
              extraQuotaPatch.subscriptionName = "Claude Team"
            } else if (orgType.includes("enterprise")) {
              nextTier = "team"
              extraQuotaPatch.subscriptionName = "Claude Enterprise"
            } else if (prof.account?.has_claude_pro || orgType.includes("pro")) {
              nextTier = "pro"
              extraQuotaPatch.subscriptionName = "Claude Pro"
            } else {
              nextTier = "free"
              extraQuotaPatch.subscriptionName = "Claude Free"
            }
          }
          if (usageRes.response.ok) {
            const u = (await usageRes.response.json()) as {
              five_hour?: { utilization?: number; resets_at?: string | null } | null
              seven_day?: { utilization?: number; resets_at?: string | null } | null
              seven_day_sonnet?: { utilization?: number; resets_at?: string | null } | null
              seven_day_opus?: { utilization?: number; resets_at?: string | null } | null
            }
            const groups: QuotaGroup[] = []
            const mainWindows: QuotaWindowLimit[] = []
            if (u.seven_day && typeof u.seven_day.utilization === "number") {
              const rem = Math.max(0, Math.min(100, Math.round(100 - u.seven_day.utilization)))
              mainWindows.push({ id: "weekly", label: "Недельный лимит", remainingPct: rem, resetAt: u.seven_day.resets_at || null })
              extraQuotaPatch.weeklyRemainingPct = rem
            }
            if (u.five_hour && typeof u.five_hour.utilization === "number") {
              const rem = Math.max(0, Math.min(100, Math.round(100 - u.five_hour.utilization)))
              mainWindows.push({ id: "5h", label: "Лимит 5ч", remainingPct: rem, resetAt: u.five_hour.resets_at || null })
              extraQuotaPatch.fiveHourRemainingPct = rem
            }
            if (mainWindows.length > 0) {
              groups.push({ id: "claude_all", displayName: "Все модели Claude", windows: mainWindows })
            }
            if (u.seven_day_sonnet && typeof u.seven_day_sonnet.utilization === "number") {
              groups.push({
                id: "claude_sonnet",
                displayName: "Claude Sonnet",
                windows: [
                  {
                    id: "weekly",
                    label: "Недельный лимит",
                    remainingPct: Math.max(0, Math.min(100, Math.round(100 - u.seven_day_sonnet.utilization))),
                    resetAt: u.seven_day_sonnet.resets_at || null,
                  },
                ],
              })
            }
            if (u.seven_day_opus && typeof u.seven_day_opus.utilization === "number") {
              groups.push({
                id: "claude_opus",
                displayName: "Claude Opus",
                windows: [
                  {
                    id: "weekly",
                    label: "Недельный лимит",
                    remainingPct: Math.max(0, Math.min(100, Math.round(100 - u.seven_day_opus.utilization))),
                    resetAt: u.seven_day_opus.resets_at || null,
                  },
                ],
              })
            }
            if (groups.length > 0) {
              extraQuotaPatch.groups = groups
              extraQuotaPatch.overallRemainingPct = computeOverallQuotaPct(groups, 100)
              extraQuotaPatch.source = "live_api"
            }
          }
        } catch {
          // non-fatal
        }
      } else if (acc.provider === "codex" && acc.credentials.accessToken) {
        // Clear stale per-model "unavailable" errors for Codex models freshly confirmed by /models
        if (response.ok && discovered.length > 0 && acc.quota.perModel) {
          const cleanedPerModel: Record<string, import("./types.js").ModelQuotaBucket> = { ...acc.quota.perModel }
          let changed = false
          for (const mid of discovered) {
            const b = cleanedPerModel[mid]
            if (b?.lastError && /недоступн|unavailable|not supported|not_supported/i.test(b.lastError)) {
              delete cleanedPerModel[mid]
              changed = true
            }
          }
          if (changed) extraQuotaPatch.perModel = cleanedPerModel
        }
        try {
          const whamHeaders: Record<string, string> = {
            Authorization: `Bearer ${acc.credentials.accessToken}`,
            Accept: "application/json",
            "User-Agent": `codex-cli/${CODEX_CLIENT_VERSION}`,
          }
          if (acc.credentials.accountId) whamHeaders["ChatGPT-Account-Id"] = acc.credentials.accountId
          const whamRes = await this.proxies.routedFetch("https://chatgpt.com/backend-api/wham/usage", {
            method: "GET",
            headers: whamHeaders,
            timeoutMs: 8_000,
            ...proxyRouteOpts,
          })
          if (whamRes.response.ok) {
            const w = (await whamRes.response.json()) as {
              plan_type?: string
              rate_limit?: {
                primary_window?: { used_percent?: number; limit_window_seconds?: number; reset_at?: number } | null
                secondary_window?: { used_percent?: number; limit_window_seconds?: number; reset_at?: number } | null
              } | null
            }
            const pt = String(w.plan_type || "").toLowerCase()
            if (pt) {
              if (pt.includes("pro")) {
                nextTier = "pro"
                extraQuotaPatch.subscriptionName = "ChatGPT Pro"
              } else if (pt.includes("team")) {
                nextTier = "team"
                extraQuotaPatch.subscriptionName = "ChatGPT Team"
              } else if (pt.includes("enterprise")) {
                nextTier = "team"
                extraQuotaPatch.subscriptionName = "ChatGPT Enterprise"
              } else if (pt.includes("plus")) {
                nextTier = "plus"
                extraQuotaPatch.subscriptionName = "ChatGPT Plus"
              } else if (pt.includes("free")) {
                nextTier = "free"
                extraQuotaPatch.subscriptionName = "ChatGPT Free"
              }
            }
            const windows: QuotaWindowLimit[] = []
            const pushWin = (win: { used_percent?: number; limit_window_seconds?: number; reset_at?: number } | null | undefined) => {
              if (!win || typeof win.used_percent !== "number") return
              const rem = Math.max(0, Math.min(100, Math.round(100 - win.used_percent)))
              const secs = win.limit_window_seconds || 0
              const isWeekly = secs >= 86400 * 3
              const is5h = secs > 0 && secs <= 3600 * 8
              const label = isWeekly
                ? "Недельный лимит"
                : is5h
                  ? `Лимит ${Math.round(secs / 3600)}ч`
                  : "Основной лимит"
              const id = isWeekly ? "weekly" : is5h ? "5h" : `win_${windows.length}`
              const resetAt = typeof win.reset_at === "number" ? new Date(win.reset_at * 1000).toISOString() : null
              windows.push({ id, label, remainingPct: rem, resetAt })
              if (isWeekly) extraQuotaPatch.weeklyRemainingPct = rem
              if (is5h) extraQuotaPatch.fiveHourRemainingPct = rem
            }
            pushWin(w.rate_limit?.secondary_window)
            pushWin(w.rate_limit?.primary_window)
            if (windows.length > 0) {
              extraQuotaPatch.groups = [{ id: "codex", displayName: "ChatGPT / Codex", windows }]
              extraQuotaPatch.overallRemainingPct = computeOverallQuotaPct(
                [{ id: "codex", displayName: "ChatGPT / Codex", windows }],
                100
              )
              extraQuotaPatch.source = "live_api"
            }
          }
        } catch {
          // non-fatal
        }
      } else if (acc.provider === "copilot" && acc.credentials.refreshToken) {
        try {
          const ghToken = acc.credentials.refreshToken
          const makeCopilotUserHeaders = (scheme: "token" | "Bearer") => ({
            Authorization: `${scheme} ${ghToken}`,
            Accept: "application/json",
            "User-Agent": "GithubCopilot/1.250.0",
            "Editor-Version": "vscode/1.100.0",
            "Editor-Plugin-Version": "copilot-chat/0.25.0",
            "Copilot-Integration-Id": "vscode-chat",
            "X-GitHub-Api-Version": "2022-11-28",
          })
          let cpUserRes = await this.proxies.routedFetch("https://api.github.com/copilot_internal/user", {
            method: "GET",
            headers: makeCopilotUserHeaders("token"),
            timeoutMs: 8_000,
            ...proxyRouteOpts,
          })
          if (cpUserRes.response.status === 401 || cpUserRes.response.status === 403) {
            cpUserRes = await this.proxies.routedFetch("https://api.github.com/copilot_internal/user", {
              method: "GET",
              headers: makeCopilotUserHeaders("Bearer"),
              timeoutMs: 8_000,
              ...proxyRouteOpts,
            })
          }
          if (cpUserRes.response.ok) {
            const cu = (await cpUserRes.response.json()) as CopilotUserResponseRaw
            const parsed = parseCopilotUserQuota(cu)
            if (parsed.tier) nextTier = parsed.tier
            if (parsed.subscriptionName) extraQuotaPatch.subscriptionName = parsed.subscriptionName
            if (parsed.resetAt) extraQuotaPatch.resetAt = parsed.resetAt
            if (parsed.windows.length > 0) {
              extraQuotaPatch.groups = [{ id: "copilot", displayName: "GitHub Copilot", windows: parsed.windows }]
              if (parsed.overallRemainingPct !== null) {
                extraQuotaPatch.overallRemainingPct = parsed.overallRemainingPct
              }
              if (parsed.credits) {
                extraQuotaPatch.credits = parsed.credits
              }
              extraQuotaPatch.source = "live_api"

              // Reflect exhausted Copilot AI credits directly on per-model quota buckets so both UI & router
              // immediately mark premium credit-consuming models as 0% while keeping included base models usable.
              const billingMap = { ...(acc.quota.modelBilling || {}), ...discoveredBilling }
              const nextPerModel: Record<string, import("./types.js").ModelQuotaBucket> = {
                ...(acc.quota.perModel || {}),
              }
              for (const mid of discovered) {
                const isPrem = billingMap[mid]?.premium === true
                if (parsed.creditsExhausted && isPrem) {
                  nextPerModel[mid] = {
                    ...(nextPerModel[mid] || {}),
                    remainingPct: 0,
                    resetAt: parsed.resetAt,
                    windowLabel: "AI credits",
                  }
                } else if (parsed.credits && isPrem) {
                  const pct =
                    parsed.credits.limit > 0
                      ? Math.max(0, Math.min(100, Math.round((parsed.credits.remaining / parsed.credits.limit) * 100)))
                      : parsed.overallRemainingPct ?? 100
                  nextPerModel[mid] = {
                    ...(nextPerModel[mid] || {}),
                    remainingPct: pct,
                    resetAt: parsed.resetAt,
                    windowLabel: "AI credits",
                  }
                } else if (!isPrem) {
                  const chatWin = parsed.windows.find((w) => w.id === "chat")
                  nextPerModel[mid] = {
                    ...(nextPerModel[mid] || {}),
                    remainingPct: chatWin ? (chatWin.unlimited ? 100 : chatWin.remainingPct) : 100,
                    resetAt: chatWin?.resetAt ?? parsed.resetAt,
                    windowLabel: "included",
                  }
                }
              }
              extraQuotaPatch.perModel = nextPerModel
            }
          }
        } catch {
          // non-fatal
        }
      }

      // Real PAYG API balance lookup for API-key providers (DeepSeek, OpenRouter, Kimi/Moonshot)
      if (acc.authType === "api_key" || acc.authType === "relay") {
        const nextBilling: AccountBillingState = {
          ...(acc.quota.billing || { mode: "payg" }),
          mode: "payg",
          lastBalanceCheckedAt: new Date().toISOString(),
        }
        const apiKey = acc.credentials.apiKey || ""

        const prevSyncedBal = acc.quota.billing?.lastSyncedBalanceAmount
        const prevCur = (acc.quota.billing?.balanceCurrency || "").toUpperCase()
        const applySyncedBalance = (amount: number, currency: string) => {
          const normCur = currency.toUpperCase() === "RMB" ? "CNY" : currency.toUpperCase()
          nextBilling.balanceCurrency = normCur
          nextBilling.balanceAmount = amount
          nextBilling.balanceAvailable = amount > 0
          if (
            typeof prevSyncedBal === "number" &&
            Number.isFinite(prevSyncedBal) &&
            prevCur === normCur &&
            prevSyncedBal > amount
          ) {
            const observedDelta = Number((prevSyncedBal - amount).toFixed(6))
            nextBilling.apiObservedSpentNative = Number(
              ((nextBilling.apiObservedSpentNative || 0) + observedDelta).toFixed(6)
            )
          }
          nextBilling.lastSyncedBalanceAmount = amount
        }

        if (acc.provider === "deepseek" && apiKey) {
          try {
            const dsRoot = baseUrl.replace(/\/v1\/?$/, "")
            const balRes = await this.proxies.routedFetch(`${dsRoot}/user/balance`, {
              method: "GET",
              headers: { Authorization: `Bearer ${apiKey}`, Accept: "application/json" },
              timeoutMs: 8_000,
              ...proxyRouteOpts,
            })
            if (balRes.response.ok) {
              const bJson = (await balRes.response.json()) as {
                is_available?: boolean
                balance_infos?: Array<{
                  currency?: string
                  total_balance?: string | number
                  granted_balance?: string | number
                  topped_up_balance?: string | number
                }>
              }
              nextBilling.balanceAvailable = Boolean(bJson.is_available)
              const infos = Array.isArray(bJson.balance_infos) ? bJson.balance_infos : []
              // Prefer a currency with positive balance (USD first, then CNY/other), fallback to USD or first entry
              const chosen =
                infos.find(
                  (x) => String(x.currency || "").toUpperCase() === "USD" && Number(x.total_balance) > 0
                ) ||
                infos.find((x) => Number(x.total_balance) > 0) ||
                infos.find((x) => String(x.currency || "").toUpperCase() === "USD") ||
                infos[0]
              if (chosen) {
                const chosenCur = String(chosen.currency || "USD").toUpperCase()
                const total = Number(chosen.total_balance)
                const granted = Number(chosen.granted_balance)
                const topped = Number(chosen.topped_up_balance)
                if (Number.isFinite(total)) applySyncedBalance(total, chosenCur)
                else nextBilling.balanceCurrency = chosenCur
                if (Number.isFinite(granted)) nextBilling.grantedBalance = granted
                if (Number.isFinite(topped)) nextBilling.toppedUpBalance = topped
                extraQuotaPatch.source = "live_api"
              }
            }
          } catch {
            // non-fatal
          }
        } else if (acc.provider === "openrouter" && apiKey) {
          try {
            const orRoot = baseUrl.replace(/\/v1\/?$/, "")
            const credRes = await this.proxies.routedFetch(`${orRoot}/v1/credits`, {
              method: "GET",
              headers: { Authorization: `Bearer ${apiKey}`, Accept: "application/json" },
              timeoutMs: 8_000,
              ...proxyRouteOpts,
            })
            if (credRes.response.ok) {
              const cJson = (await credRes.response.json()) as {
                data?: { total_credits?: number; total_usage?: number }
              }
              const totalCredits = Number(cJson.data?.total_credits)
              const totalUsage = Number(cJson.data?.total_usage || 0)
              if (Number.isFinite(totalCredits)) {
                const rem = Math.max(0, Number((totalCredits - totalUsage).toFixed(4)))
                applySyncedBalance(rem, "USD")
                if (Number.isFinite(totalUsage) && totalUsage > 0) {
                  nextBilling.apiObservedSpentNative = Number(totalUsage.toFixed(6))
                }
                extraQuotaPatch.source = "live_api"
              }
            }
          } catch {
            // non-fatal
          }
        } else if (acc.provider === "kimi" && apiKey) {
          try {
            const balRes = await this.proxies.routedFetch(`${baseUrl}/users/me/balance`, {
              method: "GET",
              headers: { Authorization: `Bearer ${apiKey}`, Accept: "application/json" },
              timeoutMs: 8_000,
              ...proxyRouteOpts,
            })
            if (balRes.response.ok) {
              const kJson = (await balRes.response.json()) as {
                data?: { available_balance?: number; voucher_balance?: number; cash_balance?: number }
              }
              const avail = Number(kJson.data?.available_balance)
              if (Number.isFinite(avail)) {
                applySyncedBalance(avail, baseUrl.includes(".cn") ? "CNY" : "USD")
                if (Number.isFinite(Number(kJson.data?.voucher_balance))) {
                  nextBilling.grantedBalance = Number(kJson.data?.voucher_balance)
                }
                if (Number.isFinite(Number(kJson.data?.cash_balance))) {
                  nextBilling.toppedUpBalance = Number(kJson.data?.cash_balance)
                }
                extraQuotaPatch.source = "live_api"
              }
            }
          } catch {
            // non-fatal
          }
        }

        extraQuotaPatch.billing = nextBilling
      }

      // Preserve active 429 cooldown AND freshly pinned sticky proxy (never overwrite with stale acc.quota!)
      const freshAcc = (await this.getById(acc.id)) || acc
      const stillRateLimited =
        freshAcc.healthStatus === "rate_limited" &&
        Boolean(freshAcc.cooldownUntil && Date.parse(freshAcc.cooldownUntil) > Date.now())

      const updated = (await this.updateAccount(acc.id, {
        tier: nextTier,
        models: discovered,
        healthStatus: this.isTosBanned(freshAcc)
          ? "forbidden_403"
          : response.ok
            ? stillRateLimited
              ? "rate_limited"
              : "healthy"
            : "error",
        cooldownUntil: this.isTosBanned(freshAcc)
          ? freshAcc.cooldownUntil
          : response.ok
            ? stillRateLimited
              ? freshAcc.cooldownUntil
              : null
            : freshAcc.cooldownUntil,
        lastError: this.isTosBanned(freshAcc)
          ? freshAcc.lastError
          : response.ok
            ? stillRateLimited
              ? freshAcc.lastError
              : ""
            : `HTTP ${response.status}`,
        quota: {
          ...freshAcc.quota,
          ...extraQuotaPatch,
        },
      }))!

      return {
        ok: response.ok,
        account: await this.sanitize(updated),
        discoveredModels: discovered,
        statusCode: response.status,
        latencyMs,
        error: response.ok ? undefined : `HTTP ${response.status}: ${bodyText.slice(0, 160)}`,
      }
    } catch (err) {
      const msg = err instanceof Error ? err.message : String(err)
      await this.markAccountIssue(acc.id, "error", msg)
      return {
        ok: false,
        account: await this.sanitize((await this.getById(acc.id))!),
        discoveredModels: acc.models,
        statusCode: 0,
        latencyMs: Date.now() - started,
        error: msg,
      }
    }
  }

  /**
   * Synchronizes an Antigravity account's profile, tier, available models, and multi-window quotas
   * strictly through the active official Antigravity plugin (`agy --hub`), making ZERO direct HTTP calls
   * to `cloudcode-pa.googleapis.com`.
   */
  private async refreshAntigravityViaPlugin(
    acc: AccountRecord,
    plugin: InstalledPlugin,
    started: number
  ): Promise<{
    ok: boolean
    account: Awaited<ReturnType<AccountManager["sanitize"]>> | null
    discoveredModels: string[]
    statusCode: number
    latencyMs: number
    error?: string
  }> {
    try {
      let effectiveProxyUrl: string | undefined
      let resolvedProxy: { id: string; name: string; country?: string } | null = null
      if (acc.proxyMode !== "direct") {
        const ipConstraints = await this.getSameServiceIpConstraints(acc.provider, acc.id)
        const preRoute = await this.proxies
          .resolveGoogleCleanRoute({
            preferredProxyMode: acc.proxyMode,
            preferredProxyId: acc.proxyId,
            stickyProxyId: acc.quota.stickyProxyId,
            stickyCountry: acc.quota.stickyCountry,
            strictCountry: Boolean(acc.quota.stickyCountryLocked),
            avoidProxyIds: ipConstraints.usedProxyIds,
            blockedExitIps: ipConstraints.blockedExitIps,
            blockDirectForSameService: ipConstraints.directUsed,
            ownerUserId: acc.ownerUserId,
          })
          .catch(() => null)
        if (preRoute?.effectiveProxyUrl) effectiveProxyUrl = preRoute.effectiveProxyUrl
        if (preRoute?.proxy) {
          resolvedProxy = {
            id: preRoute.proxy.id,
            name: preRoute.proxy.name,
            country: preRoute.proxy.country || undefined,
          }
        }
      }

      const syncRes = await this.pluginRuntime!.invokeHttpRoute(
        plugin,
        {
          method: "GET",
          path: "/account/sync",
          query: { accountId: acc.id, ...(effectiveProxyUrl ? { proxyUrl: effectiveProxyUrl } : {}) },
          headers: {},
          body: undefined,
          actor: null,
        },
        35_000
      )
      const body = (syncRes.body && typeof syncRes.body === "object" ? syncRes.body : {}) as {
        ok?: boolean
        signedIn?: boolean
        authStatus?: {
          signedIn?: boolean
          email?: string | null
          userName?: string | null
          planName?: string | null
          projectId?: string | null
        }
        loadCodeAssist?: {
          cloudaicompanionProject?: string
          paidTier?: { id?: string; name?: string }
          currentTier?: { id?: string; name?: string }
        } | null
        availableModels?: {
          models?: Record<
            string,
            {
              displayName?: string
              isInternal?: boolean
              disabled?: boolean
              isDisabled?: boolean
              deprecated?: boolean
              status?: string
              tagTitle?: string
              quotaInfo?: { remainingFraction?: number; resetTime?: string }
            }
          >
          groupedModels?: Record<
            string,
            {
              displayName?: string
              supportedThinkingLevels?: Array<{ thinkingSuffix?: string }>
            }
          >
        } | null
        quotaSummary?: unknown
        cascadeModelConfigData?: {
          clientModelConfigs?: Array<{
            label?: string
            modelId?: string
            disabled?: boolean
            quotaInfo?: { remainingFraction?: number; resetTime?: string }
          }>
        } | null
      }

      if (syncRes.status >= 400 || !body.signedIn) {
        const msg =
          "Аккаунт не авторизован внутри официального плагина Antigravity (agy --hub). Войдите в этот аккаунт заново через «Добавить аккаунт → Antigravity»."
        await this.markAccountIssue(acc.id, "expired_401", msg)
        return {
          ok: false,
          account: await this.sanitize((await this.getById(acc.id))!),
          discoveredModels: acc.models,
          statusCode: 401,
          latencyMs: Date.now() - started,
          error: msg,
        }
      }

      const projectId =
        body.loadCodeAssist?.cloudaicompanionProject ||
        body.authStatus?.projectId ||
        acc.credentials.projectId ||
        ""
      let tier: AccountTier = acc.tier
      let subscriptionName = acc.quota.subscriptionName || body.authStatus?.planName || ""
      if (body.loadCodeAssist) {
        const chosenTier =
          body.loadCodeAssist.paidTier?.id || body.loadCodeAssist.paidTier?.name
            ? body.loadCodeAssist.paidTier
            : body.loadCodeAssist.currentTier
        if (chosenTier) {
          const mapped = mapAntigravityTierDisplayName(chosenTier.name, chosenTier.id)
          tier = mapped.tier
          subscriptionName = mapped.subscriptionName
        }
      }

      let discovered: string[] = [...acc.models]
      const perModelQuota: Record<
        string,
        { remainingPct: number; resetAt?: string | null; cooldownUntil?: string | null; lastError?: string; windowLabel?: string }
      > = {}
      const modelDisplayNames: Record<string, string> = {}
      const modelEffortGroups: Record<string, Record<string, string>> = {}
      let quotaSum = 0
      let quotaCount = 0

      const liveIds: string[] = []
      const seenLive = new Set<string>()
      const modelsMap = body.availableModels?.models
      if (modelsMap && typeof modelsMap === "object") {
        for (const [mId, info] of Object.entries(modelsMap)) {
          const isDisabledFlag =
            info?.disabled === true ||
            info?.isDisabled === true ||
            info?.deprecated === true ||
            String(info?.status || "").toUpperCase() === "DISABLED" ||
            String(info?.tagTitle || "").toLowerCase().includes("disabled")
          if (typeof info?.quotaInfo?.remainingFraction === "number" && !isDisabledFlag) {
            const pct = Math.round(info.quotaInfo.remainingFraction * 100)
            perModelQuota[mId] = {
              remainingPct: pct,
              resetAt: info.quotaInfo.resetTime || null,
              windowLabel: "5h",
            }
            quotaSum += pct
            quotaCount++
          }
          if (info?.isInternal === true || isDisabledFlag || isAntigravityNonChatModel(mId)) {
            continue
          }
          if (!seenLive.has(mId)) {
            seenLive.add(mId)
            liveIds.push(mId)
          }
          if (info?.displayName) modelDisplayNames[mId] = info.displayName
        }
      }

      for (const cfg of body.cascadeModelConfigData?.clientModelConfigs || []) {
        if (!cfg || cfg.disabled) continue
        const mId = String(cfg.modelId || "").trim()
        if (!mId || isAntigravityNonChatModel(mId)) continue
        if (!seenLive.has(mId)) {
          seenLive.add(mId)
          liveIds.push(mId)
        }
        if (cfg.label && !modelDisplayNames[mId]) modelDisplayNames[mId] = cfg.label
        if (typeof cfg.quotaInfo?.remainingFraction === "number" && !perModelQuota[mId]) {
          const pct = Math.round(cfg.quotaInfo.remainingFraction * 100)
          perModelQuota[mId] = {
            remainingPct: pct,
            resetAt: cfg.quotaInfo.resetTime || null,
            windowLabel: "5h",
          }
          quotaSum += pct
          quotaCount++
        }
      }

      if (liveIds.length > 0) discovered = liveIds

      const grouped = body.availableModels?.groupedModels
      if (grouped && typeof grouped === "object" && modelsMap) {
        for (const [groupKey, groupInfo] of Object.entries(grouped)) {
          if (groupInfo?.displayName) modelDisplayNames[groupKey] = groupInfo.displayName
          const levels = groupInfo?.supportedThinkingLevels
          if (!Array.isArray(levels)) continue
          const variants: Record<string, string> = {}
          for (const lvl of levels) {
            const suffix = lvl?.thinkingSuffix?.trim()
            if (!suffix) continue
            const effort = normalizeEffortToken(suffix)
            const memberId = `${groupKey}-${suffix}`
            if (effort && modelsMap[memberId]) variants[effort] = memberId
          }
          if (Object.keys(variants).length > 0) modelEffortGroups[groupKey] = variants
        }
      }

      const quotaGroups: QuotaGroup[] = body.quotaSummary ? parseAntigravityQuotaSummaryResponse(body.quotaSummary) : []
      const geminiPerModel = Object.entries(perModelQuota).filter(
        ([k]) => k.toLowerCase().startsWith("gemini") && !isAntigravityNonChatModel(k)
      )
      const partnerPerModel = Object.entries(perModelQuota).filter(
        ([k]) => k.toLowerCase().startsWith("claude") || k.toLowerCase().startsWith("gpt")
      )
      const minBucket = (entries: Array<[string, { remainingPct: number; resetAt?: string | null }]>) => {
        if (entries.length === 0) return null
        return entries.reduce((best, cur) => (cur[1].remainingPct < best[1].remainingPct ? cur : best))[1]
      }
      const gemini5h = minBucket(geminiPerModel)
      const partner5h = minBucket(partnerPerModel)
      if (quotaGroups.length > 0) {
        for (const g of quotaGroups) {
          if (!g.windows.some((w) => w.id === "5h")) {
            const fb = g.id === "claude_gpt" ? partner5h : g.id === "gemini" ? gemini5h : null
            if (fb) g.windows.push({ id: "5h", label: "Лимит 5ч", remainingPct: fb.remainingPct, resetAt: fb.resetAt || null })
          }
        }
      } else {
        if (gemini5h) {
          quotaGroups.push({
            id: "gemini",
            displayName: "Gemini Models",
            windows: [{ id: "5h", label: "Лимит 5ч", remainingPct: gemini5h.remainingPct, resetAt: gemini5h.resetAt || null }],
          })
        }
        if (partner5h) {
          quotaGroups.push({
            id: "claude_gpt",
            displayName: "Claude & GPT Models",
            windows: [{ id: "5h", label: "Лимит 5ч", remainingPct: partner5h.remainingPct, resetAt: partner5h.resetAt || null }],
          })
        }
      }

      const all5h = quotaGroups.flatMap((g) => g.windows.filter((w) => w.id === "5h"))
      const allWeekly = quotaGroups.flatMap((g) => g.windows.filter((w) => w.id === "weekly"))
      const allWins = quotaGroups.flatMap((g) => g.windows)
      const avg5h =
        all5h.length > 0
          ? Math.round(all5h.reduce((s, w) => s + w.remainingPct, 0) / all5h.length)
          : quotaCount > 0
            ? Math.round(quotaSum / quotaCount)
            : acc.quota.fiveHourRemainingPct ?? 100
      const avgWeekly =
        allWeekly.length > 0
          ? Math.round(allWeekly.reduce((s, w) => s + w.remainingPct, 0) / allWeekly.length)
          : acc.quota.weeklyRemainingPct ?? 100
      const overallPct = computeOverallQuotaPct(quotaGroups, avg5h)

      const freshAcc = (await this.getById(acc.id)) || acc
      const nextEmail = body.authStatus?.email?.trim() || freshAcc.email
      const updated = (await this.updateAccount(acc.id, {
        email: nextEmail,
        tier,
        credentials: {
          ...(projectId ? { projectId } : {}),
          pluginManaged: true,
        },
        models: discovered,
        healthStatus: "healthy",
        cooldownUntil: null,
        lastError: "",
        quota: {
          ...freshAcc.quota,
          subscriptionName: subscriptionName || freshAcc.quota.subscriptionName,
          overallRemainingPct: overallPct,
          fiveHourRemainingPct: avg5h,
          weeklyRemainingPct: avgWeekly,
          groups: quotaGroups.length > 0 ? quotaGroups : freshAcc.quota.groups,
          perModel: Object.keys(perModelQuota).length > 0 ? perModelQuota : freshAcc.quota.perModel,
          modelDisplayNames: Object.keys(modelDisplayNames).length > 0 ? modelDisplayNames : freshAcc.quota.modelDisplayNames,
          modelEffortGroups: Object.keys(modelEffortGroups).length > 0 ? modelEffortGroups : freshAcc.quota.modelEffortGroups,
          lastCheckedAt: new Date().toISOString(),
          source: quotaGroups.length > 0 || quotaCount > 0 ? "live_api" : freshAcc.quota.source,
        },
      }))!

      if (resolvedProxy && acc.proxyMode !== "direct") {
        await this.pinStickyProxy(acc.id, resolvedProxy)
      }
      const finalAcc = (await this.getById(acc.id)) || updated

      return {
        ok: true,
        account: await this.sanitize(finalAcc),
        discoveredModels: discovered,
        statusCode: 200,
        latencyMs: Date.now() - started,
      }
    } catch (err) {
      const msg = err instanceof Error ? err.message : String(err)
      await this.markAccountIssue(acc.id, "error", msg)
      return {
        ok: false,
        account: await this.sanitize((await this.getById(acc.id))!),
        discoveredModels: acc.models,
        statusCode: 502,
        latencyMs: Date.now() - started,
        error: msg,
      }
    }
  }

  /**
   * Batch import supporting:
   * - Lessgravity JSON array
   * - Antigravity-Manager exported account JSON (email, refresh_token, access_token, project_id)
   * - Claude Code credentials JSON (claudeAiOauth: { accessToken, refreshToken, expiresAt })
   * - Codex auth.json ({ tokens: { access_token, refresh_token, id_token, account_id } })
   */
  async importBatchJson(
    rawPayload: unknown,
    ownerUserId: string | null,
    isShared: boolean
  ): Promise<{ imported: number; errors: string[] }> {
    const errors: string[] = []
    let imported = 0

    const items: unknown[] = Array.isArray(rawPayload)
      ? rawPayload
      : typeof rawPayload === "object" && rawPayload !== null && "accounts" in rawPayload && Array.isArray((rawPayload as { accounts: unknown[] }).accounts)
        ? (rawPayload as { accounts: unknown[] }).accounts
        : [rawPayload]

    for (const item of items) {
      if (!item || typeof item !== "object") continue
      const obj = item as Record<string, unknown>
      try {
        // Detect Claude Code ~/.claude/.credentials.json format
        if (obj.claudeAiOauth && typeof obj.claudeAiOauth === "object") {
          const c = obj.claudeAiOauth as Record<string, unknown>
          await this.createAccount({
            ownerUserId,
            isShared,
            provider: "claude",
            authType: "oauth",
            label: String(obj.label || "Claude OAuth Imported"),
            email: String(obj.email || ""),
            tier: "max",
            credentials: {
              accessToken: String(c.accessToken || ""),
              refreshToken: String(c.refreshToken || ""),
              expiresAt: c.expiresAt ? new Date(Number(c.expiresAt)).toISOString() : undefined,
            },
          })
          imported++
          continue
        }

        // Detect Codex auth.json format
        if (obj.tokens && typeof obj.tokens === "object") {
          const t = obj.tokens as Record<string, unknown>
          await this.createAccount({
            ownerUserId,
            isShared,
            provider: "codex",
            authType: "oauth",
            label: String(obj.label || "OpenAI Codex Imported"),
            email: String(obj.email || ""),
            tier: "plus",
            credentials: {
              accessToken: String(t.access_token || ""),
              refreshToken: String(t.refresh_token || ""),
              idToken: String(t.id_token || ""),
              accountId: String(t.account_id || ""),
            },
          })
          imported++
          continue
        }

        // Detect Antigravity-Manager export format (refresh_token + email/project_id)
        const provider = (String(obj.provider || (obj.refresh_token ? "antigravity" : "custom_openai")) as ProviderId)
        const creds = (obj.credentials as AccountCredentials) || {
          apiKey: obj.apiKey ? String(obj.apiKey) : obj.api_key ? String(obj.api_key) : undefined,
          accessToken: obj.accessToken ? String(obj.accessToken) : obj.access_token ? String(obj.access_token) : undefined,
          refreshToken: obj.refreshToken ? String(obj.refreshToken) : obj.refresh_token ? String(obj.refresh_token) : undefined,
          baseUrl: obj.baseUrl ? String(obj.baseUrl) : obj.base_url ? String(obj.base_url) : undefined,
          projectId: obj.projectId ? String(obj.projectId) : obj.project_id ? String(obj.project_id) : undefined,
        }

        await this.createAccount({
          ownerUserId,
          isShared,
          provider,
          label: String(obj.label || obj.name || obj.email || `${provider}-imported`),
          email: String(obj.email || ""),
          tier: (String(obj.tier || "pro") as AccountTier),
          credentials: creds,
          models: Array.isArray(obj.models) ? obj.models.map(String) : undefined,
          proxyMode: (obj.proxyMode as AccountRecord["proxyMode"]) || "auto",
          proxyId: obj.proxyId ? String(obj.proxyId) : null,
        })
        imported++
      } catch (err) {
        errors.push(err instanceof Error ? err.message : String(err))
      }
    }

    return { imported, errors }
  }
}
