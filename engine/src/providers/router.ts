import { normalizeUserQuotas, type EngineDatabase } from "../db/database.js"
import type { EventBus } from "../events/bus.js"
import { RoutedTransportError, type ProxyManager, type ResolvedRoute } from "../network/proxy-manager.js"
import type { AuthContext } from "../security/auth.js"
import { generateId } from "../security/crypto.js"
import type { AccountManager } from "./accounts.js"
import {
  EmptyUpstreamResponseError,
  formatFriendlyFailureMessage,
  invokeUpstreamChat,
  parseUpstreamError,
  streamUpstreamChat,
  UpstreamHttpError,
  type ParsedUpstreamError,
} from "./adapters.js"
import {
  canonicalModelKey,
  cleanBaseDisplayName,
  EFFORT_ORDER,
  isAntigravityNonChatModel,
  isGoogleCloudCodeAccount,
  parseEffortVariant,
  pickDefaultEffort,
  sortEfforts,
} from "./antigravity-client.js"
import { findModelDef, isSubscriptionBilling, parseProviderModelRef, TIER_RANK } from "./catalog.js"
import type { OAuthManager } from "./oauth.js"
import { pricingRegistry, resolveEffectiveContextWindow } from "./pricing.js"
import {
  collectOrchestratorModels,
  normalizeOrchestrator,
  pickOrchestratorStage,
  type OrchestratorStage,
  type OrchestratorStageContext,
} from "./orchestrator.js"
import type {
  AccountRecord,
  CanonicalChatRequest,
  CanonicalChatResponse,
  CanonicalStreamChunk,
  CanonicalUsage,
  EffortLevel,
  OrchestratorSchema,
  ProviderId,
  UnifiedModelEntry,
} from "./types.js"

const NATIVE_REASONING_MODEL_RE =
  /^(?:gemini-(?:2\.5|3|4)|claude-(?:opus|sonnet)-(?:4|5)|o[134](?:-|$)|gpt-[56]|deepseek-(?:r1|reasoner)|glm-5)/i

/**
 * Given a base or explicit model ID and an optional desired EffortLevel, find the exact
 * upstream model ID supported by `acc` (or null if `acc` cannot serve this model).
 * Supports cross-provider canonical matching (e.g. "claude-opus-5.5" <-> "claude-opus-5-5-medium")
 * while always returning the exact upstream model ID expected by `acc`.
 */
function resolveAccountVariantModel(
  acc: AccountRecord,
  requestedModel: string,
  desiredEffort?: EffortLevel
): string | null {
  if (acc.models.length === 0) {
    // Plan-scoped providers must never behave as a wildcard: ZCode/Z.ai rejects arbitrary model
    // ids with HTTP 400 {"code":3006,"msg":"model not allowed"}, so an empty allowlist means
    // "not yet discovered" -> this account cannot serve an arbitrary requested model.
    if (acc.provider === "zcode") return null
    return requestedModel
  }
  if (acc.models.includes("*") || acc.provider === "openrouter" || acc.provider === "cliproxyapi") {
    return requestedModel
  }

  const modelSet = new Set(acc.models)
  const effortGroups = acc.quota.modelEffortGroups || {}
  const reqTrimmed = requestedModel.trim()
  const reqLower = reqTrimmed.toLowerCase()
  const reqCanon = canonicalModelKey(requestedModel)
  const reqParsed = parseEffortVariant(requestedModel)
  const reqBaseCanon = canonicalModelKey(reqParsed.baseId)
  const effectiveEffort = desiredEffort || reqParsed.effort || undefined
  // Compatibility key for sessions saved before canonicalModelKey stopped turning "4-35b" into "4.35b"
  const legacyParamKey = (id: string) =>
    canonicalModelKey(id).replace(/(?<!\d)(\d{1,2})\.(\d{1,2})(?=[bmkt](?:$|[-_:/\s]))/g, "$1-$2")
  const reqLegacyKey = legacyParamKey(requestedModel)

  // 1. Check declared groupedModels mapping first (e.g. Antigravity's native groupedModels)
  let declaredGroup = effortGroups[requestedModel]
  if (!declaredGroup) {
    for (const [groupKey, groupVariants] of Object.entries(effortGroups)) {
      const groupCanon = canonicalModelKey(groupKey)
      if (groupCanon === reqCanon || (reqParsed.effort && groupCanon === reqBaseCanon)) {
        declaredGroup = groupVariants
        break
      }
    }
  }
  if (declaredGroup && Object.keys(declaredGroup).length > 0) {
    if (effectiveEffort && declaredGroup[effectiveEffort] && modelSet.has(declaredGroup[effectiveEffort])) {
      return declaredGroup[effectiveEffort]
    }
    if (effectiveEffort) {
      const targetIdx = EFFORT_ORDER.indexOf(effectiveEffort)
      let bestEffort: EffortLevel | null = null
      let bestDist = Infinity
      for (const eff of Object.keys(declaredGroup) as EffortLevel[]) {
        if (!modelSet.has(declaredGroup[eff])) continue
        const dist = Math.abs(EFFORT_ORDER.indexOf(eff) - targetIdx)
        if (dist < bestDist) {
          bestDist = dist
          bestEffort = eff
        }
      }
      if (bestEffort && declaredGroup[bestEffort]) return declaredGroup[bestEffort]
    }
    const ordered = sortEfforts(Object.keys(declaredGroup) as EffortLevel[])
    const fallbackEff = pickDefaultEffort(ordered)
    if (fallbackEff && declaredGroup[fallbackEff] && modelSet.has(declaredGroup[fallbackEff])) {
      return declaredGroup[fallbackEff]
    }
  }

  // 2. Check suffix variants matching `requestedModel` (exact or canonical base ID)
  const variantsByEffort = new Map<EffortLevel, string>()
  let directCaseInsensitiveMatch: string | null = null
  let directCanonicalMatch: string | null = null
  let directLegacyMatch: string | null = null
  for (const m of acc.models) {
    const parsed = parseEffortVariant(m, modelSet)
    const mBaseCanon = canonicalModelKey(parsed.baseId)
    if (parsed.effort && (parsed.baseId === requestedModel || mBaseCanon === reqCanon || (reqParsed.effort && mBaseCanon === reqBaseCanon))) {
      variantsByEffort.set(parsed.effort, m)
    }
    if (!directCaseInsensitiveMatch && m.toLowerCase() === reqLower) {
      directCaseInsensitiveMatch = m
    }
    if (!directCanonicalMatch && (m === requestedModel || canonicalModelKey(m) === reqCanon || (reqParsed.effort && !parsed.effort && mBaseCanon === reqBaseCanon))) {
      directCanonicalMatch = m
    }
    if (!directLegacyMatch && legacyParamKey(m) === reqLegacyKey) {
      directLegacyMatch = m
    }
  }

  if (variantsByEffort.size > 0) {
    if (effectiveEffort && variantsByEffort.has(effectiveEffort)) {
      return variantsByEffort.get(effectiveEffort)!
    }
    // If requested effort isn't exact (e.g. user chose "max" on a model with "high"), pick closest effort!
    if (effectiveEffort) {
      const targetIdx = EFFORT_ORDER.indexOf(effectiveEffort)
      let bestEffort: EffortLevel | null = null
      let bestDist = Infinity
      for (const eff of variantsByEffort.keys()) {
        const dist = Math.abs(EFFORT_ORDER.indexOf(eff) - targetIdx)
        if (dist < bestDist) {
          bestDist = dist
          bestEffort = eff
        }
      }
      if (bestEffort) return variantsByEffort.get(bestEffort)!
    }
    // If bare base model also exists verbatim, prefer it when no effort was explicitly requested
    if (modelSet.has(requestedModel)) return requestedModel
    if (directCaseInsensitiveMatch && !effectiveEffort) return directCaseInsensitiveMatch
    if (directCanonicalMatch && !effectiveEffort) return directCanonicalMatch
    const defEff = pickDefaultEffort(sortEfforts(variantsByEffort.keys()))
    if (defEff && variantsByEffort.has(defEff)) return variantsByEffort.get(defEff)!
  }

  // 3. Exact, case-insensitive, canonical, or legacy-compat match (always returning exact upstream raw model ID)
  if (modelSet.has(requestedModel)) {
    return requestedModel
  }
  if (directCaseInsensitiveMatch) {
    return directCaseInsensitiveMatch
  }
  if (directCanonicalMatch) {
    return directCanonicalMatch
  }
  if (directLegacyMatch) {
    return directLegacyMatch
  }

  return null
}

export interface ModelRouteRule {
  id: string
  ownerUserId: string | null
  name: string
  pattern: string
  matchType: "exact" | "prefix" | "regex"
  targetModel: string
  targetProvider: string
  strategy: "highest_quota" | "tiered_priority" | "round_robin" | "lowest_latency"
  fallbackModels: string[]
  orchestrator: OrchestratorSchema
  isBackgroundDowngrade: boolean
  enabled: boolean
  priority: number
  createdAt: string
}

export class GatewayRouter {
  private rrCounter = 0
  private pluginRuntime: import("../plugins/runtime-host.js").PluginRuntimeHost | null = null
  /** Session-level KV prompt cache affinity: keeps multi-step sessions on the same healthy account to maintain 95%+ KV cache hits! */
  private readonly sessionAccountAffinity = new Map<string, { accountId: string; ts: number }>()
  private readonly activeAccountControllers = new Map<
    string,
    Set<{ controller: AbortController; markDisabled: () => void }>
  >()
  /** EWMA TTFT latency per account/model so `lowest_latency` routes cleanly to the fastest healthy upstream. */
  private readonly accountEwmaTtftMs = new Map<string, number>()
  private readonly lastProvenPinAt = new Map<string, number>()
  private readonly unifiedCatalogCache = new Map<string, { at: number; items: UnifiedModelEntry[] }>()
  private static readonly UNIFIED_CATALOG_TTL_MS = 5_000

  private recordAccountLatency(accountId: string, resolvedModel: string, latencyMs: number): void {
    if (!Number.isFinite(latencyMs) || latencyMs <= 0) return
    const updateKey = (k: string) => {
      const prev = this.accountEwmaTtftMs.get(k)
      this.accountEwmaTtftMs.set(k, prev === undefined ? latencyMs : Math.round(prev * 0.7 + latencyMs * 0.3))
    }
    updateKey(`${accountId}::${resolvedModel}`)
    updateKey(accountId)
  }

  private getCandidateLatencyMs(account: AccountRecord, resolvedModel: string): number {
    return (
      this.accountEwmaTtftMs.get(`${account.id}::${resolvedModel}`) ??
      this.accountEwmaTtftMs.get(account.id) ??
      2_500
    )
  }

  private async maybePinStickyProxy(
    account: AccountRecord,
    proxy: import("../network/proxy-manager.js").ProxyRecord,
    startedAtMs: number
  ): Promise<void> {
    const key = `${account.id}:${proxy.id}`
    const lastPin = this.lastProvenPinAt.get(key) || 0
    if (account.quota.stickyProxyId === proxy.id && Date.now() - lastPin < 10 * 60_000) {
      return
    }
    this.lastProvenPinAt.set(key, Date.now())
    await this.accounts.pinStickyProxy(account.id, proxy, {
      provenByModel: true,
      startedAtMs,
    })
  }

  private rememberSessionAccountAffinity(sessionId: string | undefined, modelId: string, accountId: string): void {
    if (!sessionId || !accountId) return
    const key = `${sessionId}::${canonicalModelKey(parseEffortVariant(modelId).baseId)}`
    this.sessionAccountAffinity.delete(key)
    this.sessionAccountAffinity.set(key, { accountId, ts: Date.now() })
    if (this.sessionAccountAffinity.size > 200) {
      const oldest = this.sessionAccountAffinity.keys().next().value
      if (oldest) this.sessionAccountAffinity.delete(oldest)
    }
  }

  private getSessionAccountAffinity(sessionId: string | undefined, modelId: string): string | null {
    if (!sessionId) return null
    const key = `${sessionId}::${canonicalModelKey(parseEffortVariant(modelId).baseId)}`
    const hit = this.sessionAccountAffinity.get(key)
    if (!hit) return null
    if (Date.now() - hit.ts > 45 * 60_000) {
      this.sessionAccountAffinity.delete(key)
      return null
    }
    return hit.accountId
  }

  private clearSessionAccountAffinity(
    sessionId: string | undefined,
    modelId: string,
    failedAccountId: string
  ): void {
    if (!sessionId || !failedAccountId) return
    const key = `${sessionId}::${canonicalModelKey(parseEffortVariant(modelId).baseId)}`
    const hit = this.sessionAccountAffinity.get(key)
    if (hit && hit.accountId === failedAccountId) {
      this.sessionAccountAffinity.delete(key)
    }
  }

  private clearSessionAccountAffinityForAccount(accountId: string): void {
    if (!accountId) return
    for (const [key, hit] of this.sessionAccountAffinity.entries()) {
      if (hit.accountId === accountId) {
        this.sessionAccountAffinity.delete(key)
      }
    }
  }

  private abortRequestsForAccount(accountId: string): void {
    if (!accountId) return
    const set = this.activeAccountControllers.get(accountId)
    if (!set || set.size === 0) return
    this.activeAccountControllers.delete(accountId)
    for (const entry of set) {
      entry.markDisabled()
      try {
        entry.controller.abort(new Error("Account disabled"))
      } catch {
        // ignore
      }
    }
  }

  private trackAccountRequest(
    accountId: string,
    parentSignal?: AbortSignal
  ): { signal: AbortSignal; wasDisabledAbort: () => boolean; release: () => void } {
    const controller = new AbortController()
    let disabledAborted = false
    const onParentAbort = () => {
      try {
        controller.abort(parentSignal?.reason)
      } catch {
        // ignore
      }
    }
    if (parentSignal) {
      if (parentSignal.aborted) {
        onParentAbort()
      } else {
        parentSignal.addEventListener("abort", onParentAbort, { once: true })
      }
    }
    const entry = {
      controller,
      markDisabled: () => {
        disabledAborted = true
      },
    }
    let set = this.activeAccountControllers.get(accountId)
    if (!set) {
      set = new Set()
      this.activeAccountControllers.set(accountId, set)
    }
    set.add(entry)
    const release = () => {
      if (parentSignal) {
        parentSignal.removeEventListener("abort", onParentAbort)
      }
      const bucket = this.activeAccountControllers.get(accountId)
      if (bucket) {
        bucket.delete(entry)
        if (bucket.size === 0) this.activeAccountControllers.delete(accountId)
      }
    }
    return {
      signal: controller.signal,
      wasDisabledAbort: () => disabledAborted,
      release,
    }
  }

  private async verifyUserCanExecute(auth: AuthContext): Promise<void> {
    if (auth.isMasterAdmin) return
    const userRow = await this.database.queryOne<{
      enabled: number | boolean | string
      quotas_json: string | null
    }>("SELECT enabled, quotas_json FROM users WHERE id = ?", [auth.userId])
    if (userRow) {
      const userEnabled =
        userRow.enabled === true || userRow.enabled === 1 || userRow.enabled === "1" || userRow.enabled === "true"
      if (!userEnabled) {
        throw new Error("User account is disabled")
      }
    }
    let quotas = normalizeUserQuotas(auth.quotas)
    if (userRow?.quotas_json) {
      try {
        quotas = normalizeUserQuotas(JSON.parse(userRow.quotas_json))
      } catch {
        // fallback to auth.quotas
      }
    }
    if (quotas.maxDailyTokens > 0) {
      const startOfDay = new Date()
      startOfDay.setUTCHours(0, 0, 0, 0)
      const dailyUsage = await this.database.queryOne<{ total: number }>(
        `SELECT COALESCE(SUM(input_tokens + output_tokens), 0) as total
         FROM request_logs
         WHERE user_id = ? AND timestamp >= ?`,
        [auth.userId, startOfDay.toISOString()]
      )
      const used = Number(dailyUsage?.total || 0)
      if (used >= quotas.maxDailyTokens) {
        throw new Error(`Daily token quota reached (${used}/${quotas.maxDailyTokens})`)
      }
    }
    if (quotas.maxMonthlyTokens > 0) {
      const startOfMonth = new Date()
      startOfMonth.setUTCDate(1)
      startOfMonth.setUTCHours(0, 0, 0, 0)
      const monthlyUsage = await this.database.queryOne<{ total: number }>(
        `SELECT COALESCE(SUM(input_tokens + output_tokens), 0) as total
         FROM request_logs
         WHERE user_id = ? AND timestamp >= ?`,
        [auth.userId, startOfMonth.toISOString()]
      )
      const used = Number(monthlyUsage?.total || 0)
      if (used >= quotas.maxMonthlyTokens) {
        throw new Error(`Monthly token quota reached (${used}/${quotas.maxMonthlyTokens})`)
      }
    }
  }

  constructor(
    private readonly database: EngineDatabase,
    private readonly accounts: AccountManager,
    private readonly oauth: OAuthManager,
    private readonly proxies: ProxyManager,
    private readonly bus: EventBus
  ) {
    this.bus?.subscribe?.((ev) => {
      if (ev.type === "account.updated" || ev.type === "routes.updated" || ev.type === "settings.updated") {
        this.unifiedCatalogCache.clear()
      }
      if (ev.type === "account.updated" && ev.payload && typeof ev.payload === "object") {
        const p = ev.payload as {
          action?: string
          accountId?: string
          enabled?: boolean
          account?: { id?: string; enabled?: boolean; healthStatus?: string }
        }
        const disabledOrDeleted =
          p.action === "deleted" ||
          p.enabled === false ||
          p.account?.enabled === false ||
          p.account?.healthStatus === "disabled"
        const targetId = p.accountId || p.account?.id
        if (disabledOrDeleted && targetId) {
          this.clearSessionAccountAffinityForAccount(targetId)
          this.abortRequestsForAccount(targetId)
        }
      }
    })
  }

  setPluginRuntime(host: import("../plugins/runtime-host.js").PluginRuntimeHost): void {
    this.pluginRuntime = host
  }

  async getAccountCostContext(
    accountId: string
  ): Promise<{ authType?: string; accountCurrency?: string; baseUrl?: string } | null> {
    const acc = await this.accounts.getById(accountId)
    if (!acc) return null
    return {
      authType: acc.authType,
      accountCurrency: acc.quota.billing?.balanceCurrency,
      baseUrl: acc.credentials.baseUrl,
    }
  }

  private mapRouteRow(r: Record<string, unknown>): ModelRouteRule {
    const targetModel = String(r.target_model)
    const fallbackModels: string[] = JSON.parse(String(r.fallback_models_json || "[]"))
    let rawOrch: unknown = undefined
    try {
      rawOrch = r.orchestrator_json ? JSON.parse(String(r.orchestrator_json)) : undefined
    } catch {
      rawOrch = undefined
    }
    const orchestrator = normalizeOrchestrator(rawOrch, { targetModel, fallbackModels })
    return {
      id: String(r.id),
      ownerUserId: r.owner_user_id ? String(r.owner_user_id) : null,
      name: String(r.name),
      pattern: String(r.pattern),
      matchType: String(r.match_type || "exact") as ModelRouteRule["matchType"],
      targetModel: orchestrator.roles.worker.model || targetModel,
      targetProvider: String(r.target_provider || ""),
      strategy: String(r.strategy || "highest_quota") as ModelRouteRule["strategy"],
      fallbackModels: orchestrator.roles.worker.fallbackModels || fallbackModels,
      orchestrator,
      isBackgroundDowngrade: Boolean(r.is_background_downgrade),
      enabled: Boolean(r.enabled),
      priority: Number(r.priority || 50),
      createdAt: String(r.created_at),
    }
  }

  async listModelRoutes(auth?: AuthContext): Promise<ModelRouteRule[]> {
    if (!auth) {
      const rows = await this.database.query<Record<string, unknown>>(
        "SELECT * FROM model_routes ORDER BY priority ASC, created_at ASC"
      )
      return rows.map((r) => this.mapRouteRow(r))
    }
    if (auth.role === "admin") {
      const rows = await this.database.query<Record<string, unknown>>(
        `SELECT * FROM model_routes
         ORDER BY CASE WHEN owner_user_id IS NULL THEN 0 WHEN owner_user_id = ? THEN 1 ELSE 2 END, priority ASC, created_at ASC`,
        [auth.userId]
      )
      return rows.map((r) => this.mapRouteRow(r))
    }
    const rows = await this.database.query<Record<string, unknown>>(
      `SELECT * FROM model_routes
       WHERE owner_user_id IS NULL OR owner_user_id = ?
       ORDER BY CASE WHEN owner_user_id = ? THEN 0 ELSE 1 END, priority ASC, created_at ASC`,
      [auth.userId, auth.userId]
    )
    return rows.map((r) => this.mapRouteRow(r))
  }

  async upsertModelRoute(
    rule: Partial<ModelRouteRule> & { name: string; pattern: string; targetModel: string; isShared?: boolean },
    auth?: AuthContext
  ): Promise<ModelRouteRule> {
    const id = rule.id || generateId("route")
    const now = new Date().toISOString()

    const existingRow = rule.id
      ? await this.database.queryOne<Record<string, unknown>>("SELECT * FROM model_routes WHERE id = ?", [rule.id])
      : undefined

    let ownerUserId: string | null = null
    if (existingRow) {
      const existingOwner = existingRow.owner_user_id ? String(existingRow.owner_user_id) : null
      if (auth && auth.role !== "admin" && existingOwner !== auth.userId) {
        throw new Error("Forbidden: cannot edit another user's or global model profile")
      }
      ownerUserId =
        auth?.role === "admin" && rule.isShared !== undefined
          ? rule.isShared
            ? null
            : auth.userId
          : existingOwner
    } else if (auth) {
      ownerUserId = auth.role === "admin" && rule.isShared !== false ? null : auth.userId
    }

    const orchestrator = normalizeOrchestrator(rule.orchestrator, {
      targetModel: rule.targetModel,
      fallbackModels: rule.fallbackModels || [],
    })
    const effectiveTargetModel = orchestrator.roles.worker.model || rule.targetModel
    const effectiveFallbackModels = orchestrator.roles.worker.fallbackModels || rule.fallbackModels || []

    await this.database.execute(
      `INSERT INTO model_routes (id, owner_user_id, name, pattern, match_type, target_model, target_provider, strategy, fallback_models_json, orchestrator_json, is_background_downgrade, enabled, priority, created_at)
       VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
       ON CONFLICT(id) DO UPDATE SET
         owner_user_id = excluded.owner_user_id,
         name = excluded.name,
         pattern = excluded.pattern,
         match_type = excluded.match_type,
         target_model = excluded.target_model,
         target_provider = excluded.target_provider,
         strategy = excluded.strategy,
         fallback_models_json = excluded.fallback_models_json,
         orchestrator_json = excluded.orchestrator_json,
         is_background_downgrade = excluded.is_background_downgrade,
         enabled = excluded.enabled,
         priority = excluded.priority`,
      [
        id,
        ownerUserId,
        rule.name,
        rule.pattern,
        rule.matchType || "exact",
        effectiveTargetModel,
        rule.targetProvider || "",
        rule.strategy || "highest_quota",
        JSON.stringify(effectiveFallbackModels),
        JSON.stringify(orchestrator),
        rule.isBackgroundDowngrade ? 1 : 0,
        rule.enabled === false ? 0 : 1,
        rule.priority ?? 50,
        now,
      ]
    )
    this.bus.publish({
      type: "routes.updated",
      userId: ownerUserId,
      payload: { action: "upsert", routeId: id },
    })
    const routes = await this.listModelRoutes(auth)
    return routes.find((r) => r.id === id)!
  }

  async deleteModelRoute(id: string, auth?: AuthContext): Promise<{ ok: boolean; forbidden?: boolean }> {
    const existingRow = await this.database.queryOne<{ owner_user_id?: string | null }>(
      "SELECT owner_user_id FROM model_routes WHERE id = ?",
      [id]
    )
    if (!existingRow) return { ok: false }
    const existingOwner = existingRow.owner_user_id ? String(existingRow.owner_user_id) : null
    if (auth && auth.role !== "admin" && existingOwner !== auth.userId) {
      return { ok: false, forbidden: true }
    }
    const res = await this.database.execute("DELETE FROM model_routes WHERE id = ?", [id])
    const ok = Number(res.changes) > 0
    if (ok) {
      this.bus.publish({
        type: "routes.updated",
        userId: existingOwner,
        payload: { action: "delete", routeId: id },
      })
    }
    return { ok }
  }

  /**
   * Unified Mixed Model List combining all subscriptions & API keys visible to the caller.
   * Effort-suffixed variants (e.g. model-low, model-medium, model-high, model-xhigh) are
   * collapsed into a single model entry with `availableEfforts` and `effortVariants`.
   */
  async getUnifiedModelCatalog(auth: AuthContext): Promise<UnifiedModelEntry[]> {
    const cacheKey = `${auth.userId}:${auth.role}:${auth.quotas.canUseSharedAccounts ? 1 : 0}:${(auth.quotas.allowedProviders || []).join(",")}:${(auth.quotas.allowedModels || []).join(",")}`
    const cached = this.unifiedCatalogCache.get(cacheKey)
    if (cached && Date.now() - cached.at < GatewayRouter.UNIFIED_CATALOG_TTL_MS) {
      return cached.items
    }
    const visibleAccounts = (await this.accounts.listVisibleAccounts(auth)).filter((a) => a.enabled)
    const now = Date.now()
    const byBaseModel = new Map<
      string,
      {
        providers: Set<ProviderId>
        readyAccounts: Set<string>
        totalAccounts: Set<string>
        quotaSum: number
        quotaSamples: number
        bestTier: AccountRecord["tier"]
        efforts: Set<EffortLevel>
        effortVariants: Record<string, string>
        rawModelIds: Set<string>
        preferredRawBaseId?: string
        upstreamDisplayName?: string
        hasDirectBase: boolean
      }
    >()

    for (const acc of visibleAccounts) {
      if (
        !auth.isMasterAdmin &&
        auth.quotas.allowedProviders.length > 0 &&
        !auth.quotas.allowedProviders.includes("*") &&
        !auth.quotas.allowedProviders.includes(acc.provider)
      ) {
        continue
      }

      const isReady =
        acc.healthStatus !== "forbidden_403" &&
        acc.healthStatus !== "disabled" &&
        (!acc.cooldownUntil || new Date(acc.cooldownUntil).getTime() <= now)

      const accModelSet = new Set(acc.models)
      const displayNames = acc.quota.modelDisplayNames || {}

      // Reverse map from native effort groups (Antigravity groupedModels & Codex supported_reasoning_levels)
      const declaredMemberMap = new Map<string, { baseId: string; effort: EffortLevel }>()
      const declaredMultiEfforts = new Map<string, EffortLevel[]>()
      for (const [groupKey, variants] of Object.entries(acc.quota.modelEffortGroups || {})) {
        for (const [eff, memberId] of Object.entries(variants)) {
          declaredMemberMap.set(memberId, { baseId: groupKey, effort: eff as EffortLevel })
          const list = declaredMultiEfforts.get(memberId) || []
          list.push(eff as EffortLevel)
          declaredMultiEfforts.set(memberId, list)
        }
      }

      for (const rawModelId of acc.models) {
        if (/(?:^|[-_])disabled(?:[-_]|$)/i.test(rawModelId)) {
          continue
        }
        if (isGoogleCloudCodeAccount(acc) && isAntigravityNonChatModel(rawModelId)) {
          continue
        }

        const declared = declaredMemberMap.get(rawModelId)
        const parsed = declared || parseEffortVariant(rawModelId, accModelSet)
        const rawBaseId = parsed.baseId
        const baseId = canonicalModelKey(rawBaseId) || rawBaseId

        // Skip models the upstream provider explicitly rejected as unavailable on this account's plan
        // (e.g. Copilot advertising `claude-haiku-4.5` that returns 400/404 model_not_supported).
        const preBucket = acc.quota.perModel?.[rawModelId] || acc.quota.perModel?.[baseId]
        if (
          preBucket?.lastError &&
          /недоступн|unavailable|not supported|not_supported/i.test(preBucket.lastError)
        ) {
          continue
        }

        if (
          !auth.isMasterAdmin &&
          auth.quotas.allowedModels.length > 0 &&
          !auth.quotas.allowedModels.includes("*") &&
          !auth.quotas.allowedModels.some(
            (pat) =>
              pat === rawModelId ||
              pat === rawBaseId ||
              pat === baseId ||
              canonicalModelKey(pat) === baseId ||
              (pat.endsWith("*") &&
                (rawModelId.startsWith(pat.slice(0, -1)) ||
                  rawBaseId.startsWith(pat.slice(0, -1)) ||
                  baseId.startsWith(pat.slice(0, -1))))
          )
        ) {
          continue
        }

        let agg = byBaseModel.get(baseId)
        if (!agg) {
          agg = {
            providers: new Set<ProviderId>(),
            readyAccounts: new Set<string>(),
            totalAccounts: new Set<string>(),
            quotaSum: 0,
            quotaSamples: 0,
            bestTier: acc.tier,
            efforts: new Set<EffortLevel>(),
            effortVariants: {},
            rawModelIds: new Set<string>(),
            hasDirectBase: false,
          }
          byBaseModel.set(baseId, agg)
        }

        agg.providers.add(acc.provider)
        agg.totalAccounts.add(acc.id)
        agg.rawModelIds.add(rawModelId)
        if (!agg.preferredRawBaseId && (acc.provider === "custom_openai" || rawBaseId.includes("/") || rawBaseId.includes(":"))) {
          agg.preferredRawBaseId = rawBaseId
        }

        const perModelBucket = acc.quota.perModel?.[rawModelId] || acc.quota.perModel?.[baseId]
        const modelCooldownActive = Boolean(
          perModelBucket?.cooldownUntil && Date.parse(perModelBucket.cooldownUntil) > now
        )
        const modelQuota = modelCooldownActive
          ? 0
          : typeof perModelBucket?.remainingPct === "number"
            ? perModelBucket.remainingPct
            : acc.quota.overallRemainingPct ?? 100
        if (isReady && !modelCooldownActive && modelQuota > 0) {
          agg.readyAccounts.add(acc.id)
        }
        agg.quotaSum += modelQuota
        agg.quotaSamples++

        if ((TIER_RANK[acc.tier] || 0) > (TIER_RANK[agg.bestTier] || 0)) {
          agg.bestTier = acc.tier
        }

        const multiEffs = declaredMultiEfforts.get(rawModelId)
        if (multiEffs && multiEffs.length > 0) {
          for (const eff of multiEffs) {
            agg.efforts.add(eff)
            if (!agg.effortVariants[eff]) {
              agg.effortVariants[eff] = rawModelId
            }
          }
          agg.hasDirectBase = true
        } else if (parsed.effort) {
          agg.efforts.add(parsed.effort)
          if (!agg.effortVariants[parsed.effort]) {
            agg.effortVariants[parsed.effort] = rawModelId
          }
        } else {
          agg.hasDirectBase = true
        }

        if (!agg.upstreamDisplayName) {
          const rawName = displayNames[rawBaseId] || displayNames[baseId] || displayNames[rawModelId]
          if (rawName) agg.upstreamDisplayName = rawName
        }
      }
    }

    const created = Math.floor(Date.now() / 1000)
    const entries: UnifiedModelEntry[] = []

    // Include dynamic "auto" virtual alias ONLY when at least one real live model exists
    if (byBaseModel.size > 0) {
      const visibleRoutes = (await this.listModelRoutes(auth)).filter((r) => r.enabled)

      const computeProfileMetrics = (rt: ModelRouteRule) => {
        const collected = collectOrchestratorModels(rt.orchestrator)
        const profileModels = Array.from(
          new Set(
            (collected.models.length > 0 ? collected.models : [rt.targetModel, ...(rt.fallbackModels || [])]).filter(
              Boolean
            )
          )
        )
        const orchestratorRoles = collected.nodeSummaries.slice(0, 8)
        const provSet = new Set<ProviderId>()
        const readyAccs = new Set<string>()
        const totalAccs = new Set<string>()
        const effortSet = new Set<EffortLevel>()
        let bestQuota = -1
        let supportsVision = false
        let supportsThinking = false
        for (const mid of profileModels) {
          const agg = byBaseModel.get(mid) || byBaseModel.get(canonicalModelKey(mid))
          if (agg) {
            for (const p of agg.providers) provSet.add(p)
            for (const a of agg.readyAccounts) readyAccs.add(a)
            for (const a of agg.totalAccounts) totalAccs.add(a)
            for (const e of agg.efforts) effortSet.add(e)
            if (agg.efforts.size === 0 && NATIVE_REASONING_MODEL_RE.test(mid)) {
              effortSet.add("low")
              effortSet.add("medium")
              effortSet.add("high")
            }
            const q = Math.round(agg.quotaSum / Math.max(1, agg.quotaSamples))
            if (q > bestQuota) bestQuota = q
            const def = findModelDef(mid)
            if (def?.supportsVision ?? /gemini|claude|gpt/i.test(mid)) supportsVision = true
            if (def?.supportsThinking || agg.efforts.size > 0 || /thinking|reasoner|r1|neon|carbon|opus|sonnet/i.test(mid)) {
              supportsThinking = true
            }
          }
        }
        let availableEfforts = sortEfforts(effortSet)
        if (availableEfforts.length === 0) {
          availableEfforts = ["low", "medium", "high"]
        }
        const defaultEffort = pickDefaultEffort(availableEfforts)
        const primaryProfileModel =
          rt.orchestrator.roles.worker?.model ||
          profileModels[0] ||
          rt.targetModel
        const profileContextWindow = primaryProfileModel
          ? resolveEffectiveContextWindow(primaryProfileModel)
          : 200_000
        return {
          profileModels,
          contextWindow: profileContextWindow,
          orchestratorMode: rt.orchestrator.mode,
          orchestratorRoles,
          providers:
            provSet.size > 0
              ? Array.from(provSet)
              : Array.from(new Set(visibleAccounts.map((a) => a.provider))),
          accountsReady:
            totalAccs.size > 0
              ? readyAccs.size
              : visibleAccounts.filter((a) => a.healthStatus === "healthy").length,
          accountsTotal: totalAccs.size > 0 ? totalAccs.size : visibleAccounts.length,
          avgQuotaPct:
            bestQuota >= 0
              ? bestQuota
              : Math.round(
                  visibleAccounts.reduce((s, a) => s + (a.quota.overallRemainingPct ?? 100), 0) /
                    Math.max(1, visibleAccounts.length)
                ),
          supportsVision,
          supportsThinking,
          availableEfforts,
          defaultEffort,
        }
      }

      const existingAuto = visibleRoutes.find((r) => r.matchType === "exact" && r.pattern === "auto")
      if (!byBaseModel.has("auto")) {
        const autoMetrics = existingAuto ? computeProfileMetrics(existingAuto) : null
        entries.push({
          id: "auto",
          object: "model",
          created,
          owned_by: "lessgravity-router",
          displayName: existingAuto ? existingAuto.name : "Auto (лучший доступный аккаунт)",
          family: "router",
          providers:
            autoMetrics?.providers || Array.from(new Set(visibleAccounts.map((a) => a.provider))),
          accountsReady:
            autoMetrics?.accountsReady ?? visibleAccounts.filter((a) => a.healthStatus === "healthy").length,
          accountsTotal: autoMetrics?.accountsTotal ?? visibleAccounts.length,
          avgQuotaPct:
            autoMetrics?.avgQuotaPct ??
            Math.round(
              visibleAccounts.reduce((s, a) => s + (a.quota.overallRemainingPct ?? 100), 0) /
                Math.max(1, visibleAccounts.length)
            ),
          bestTier: "ultra",
          contextWindow: autoMetrics?.contextWindow || 200_000,
          maxOutputTokens: 32_768,
          supportsTools: true,
          supportsVision: autoMetrics ? autoMetrics.supportsVision : true,
          supportsThinking: autoMetrics ? autoMetrics.supportsThinking : true,
          ...(existingAuto && autoMetrics
            ? {
                isProfile: true,
                isOrchestrator: true,
                orchestratorMode: autoMetrics.orchestratorMode,
                orchestratorRoles: autoMetrics.orchestratorRoles,
                profileModels: autoMetrics.profileModels,
                profileStrategy: existingAuto.strategy,
                ownerUserId: existingAuto.ownerUserId,
                availableEfforts: autoMetrics.availableEfforts,
                defaultEffort: autoMetrics.defaultEffort,
              }
            : {}),
          inputCostPer1M: 0,
          outputCostPer1M: 0,
        })
      }

      const exactRoutes = visibleRoutes.filter(
        (r) => r.matchType === "exact" && r.pattern !== "auto"
      )
      const seenPatterns = new Set<string>(["auto"])
      for (const rt of exactRoutes) {
        if (byBaseModel.has(rt.pattern) || seenPatterns.has(rt.pattern)) continue
        seenPatterns.add(rt.pattern)
        const metrics = computeProfileMetrics(rt)
        entries.push({
          id: rt.pattern,
          object: "model",
          created,
          owned_by: "lessgravity-router",
          displayName: rt.name,
          family: "router",
          providers: metrics.providers,
          accountsReady: metrics.accountsReady,
          accountsTotal: metrics.accountsTotal,
          avgQuotaPct: metrics.avgQuotaPct,
          bestTier: "ultra",
          contextWindow: metrics.contextWindow || 200_000,
          maxOutputTokens: 32_768,
          supportsTools: true,
          supportsVision: metrics.supportsVision,
          supportsThinking: metrics.supportsThinking,
          availableEfforts: metrics.availableEfforts,
          defaultEffort: metrics.defaultEffort,
          isProfile: true,
          isOrchestrator: true,
          orchestratorMode: metrics.orchestratorMode,
          orchestratorRoles: metrics.orchestratorRoles,
          profileModels: metrics.profileModels,
          profileStrategy: rt.strategy,
          ownerUserId: rt.ownerUserId,
          inputCostPer1M: 0,
          outputCostPer1M: 0,
        })
      }
    }

    // Drop redundant "-tiered" internal routing aliases when the clean base model already exists
    for (const baseId of Array.from(byBaseModel.keys())) {
      if (baseId.endsWith("-tiered") && byBaseModel.has(baseId.slice(0, -"-tiered".length))) {
        byBaseModel.delete(baseId)
      }
    }

    const builtModelEntries: UnifiedModelEntry[] = []
    for (const [baseId, agg] of byBaseModel.entries()) {
      const def = findModelDef(baseId)
      const providers = Array.from(agg.providers)
      let availableEfforts = sortEfforts(agg.efforts)
      if (availableEfforts.length === 0 && NATIVE_REASONING_MODEL_RE.test(baseId)) {
        availableEfforts = ["low", "medium", "high"]
      }
      const defaultEffort = pickDefaultEffort(availableEfforts)
      const supportsThinking =
        def?.supportsThinking ||
        availableEfforts.length > 0 ||
        /thinking|reasoner|r1|neon|carbon|opus|sonnet/i.test(baseId)

      const isCustomOnly = providers.length === 1 && providers[0] === "custom_openai"
      const catalogId = isCustomOnly && agg.preferredRawBaseId ? agg.preferredRawBaseId : baseId
      const displaySourceId = agg.preferredRawBaseId || baseId

      builtModelEntries.push({
        id: catalogId,
        object: "model",
        created,
        owned_by: providers.join("+"),
        displayName: def?.displayName || cleanBaseDisplayName(displaySourceId, agg.upstreamDisplayName),
        family: def?.family || providers[0] || "custom",
        providers,
        accountsReady: agg.readyAccounts.size,
        accountsTotal: agg.totalAccounts.size,
        avgQuotaPct: Math.round(agg.quotaSum / Math.max(1, agg.quotaSamples)),
        bestTier: agg.bestTier,
        contextWindow: resolveEffectiveContextWindow(
          catalogId,
          providers.length === 1 ? providers[0] : undefined
        ),
        maxOutputTokens: def?.maxOutputTokens || 32_768,
        supportsTools: def?.supportsTools ?? true,
        supportsVision: def?.supportsVision ?? /gemini|claude|gpt/i.test(baseId),
        supportsThinking,
        ...(availableEfforts.length > 0 ? { availableEfforts, defaultEffort } : {}),
        ...(Object.keys(agg.effortVariants).length > 0 ? { effortVariants: agg.effortVariants } : {}),
        rawModelIds: Array.from(agg.rawModelIds),
        inputCostPer1M: def?.inputCostPer1M ?? 0,
        outputCostPer1M: def?.outputCostPer1M ?? 0,
      })
    }

    // Final safety deduplication: merge any remaining entries that have the exact same displayName
    const mergedByDisplay = new Map<string, UnifiedModelEntry>()
    for (const entry of builtModelEntries) {
      const key = entry.displayName.trim().toLowerCase()
      const existing = mergedByDisplay.get(key)
      if (!existing) {
        mergedByDisplay.set(key, entry)
        continue
      }
      const preferNewId = entry.id.length < existing.id.length && !entry.id.includes("preview")
      const mergedProviders = Array.from(new Set([...existing.providers, ...entry.providers]))
      const mergedEfforts = sortEfforts([
        ...(existing.availableEfforts || []),
        ...(entry.availableEfforts || []),
      ])
      const mergedRaw = Array.from(new Set([...(existing.rawModelIds || []), ...(entry.rawModelIds || [])]))
      mergedByDisplay.set(key, {
        ...existing,
        id: preferNewId ? entry.id : existing.id,
        owned_by: mergedProviders.join("+"),
        providers: mergedProviders,
        accountsReady: Math.max(existing.accountsReady, entry.accountsReady),
        accountsTotal: Math.max(existing.accountsTotal, entry.accountsTotal),
        avgQuotaPct: Math.max(existing.avgQuotaPct, entry.avgQuotaPct),
        supportsThinking: existing.supportsThinking || entry.supportsThinking,
        supportsVision: existing.supportsVision || entry.supportsVision,
        ...(mergedEfforts.length > 0
          ? { availableEfforts: mergedEfforts, defaultEffort: pickDefaultEffort(mergedEfforts) }
          : {}),
        ...(existing.effortVariants || entry.effortVariants
          ? { effortVariants: { ...(entry.effortVariants || {}), ...(existing.effortVariants || {}) } }
          : {}),
        rawModelIds: mergedRaw,
      })
    }
    entries.push(...mergedByDisplay.values())

    const sorted = entries.sort((a, b) => {
      if (a.family === "router" && b.family !== "router") return -1
      if (b.family === "router" && a.family !== "router") return 1
      return b.avgQuotaPct - a.avgQuotaPct || a.id.localeCompare(b.id)
    })
    this.unifiedCatalogCache.set(cacheKey, { at: Date.now(), items: sorted })
    return sorted
  }

  async findMatchingRoute(auth: AuthContext, requestedModel: string): Promise<ModelRouteRule | null> {
    const routes = (await this.listModelRoutes(auth)).filter((r) => r.enabled)
    const probe = parseProviderModelRef(requestedModel).model
    for (const rule of routes) {
      if (rule.matchType === "exact" && rule.pattern === probe) return rule
      if (rule.matchType === "prefix" && probe.startsWith(rule.pattern)) return rule
      if (rule.matchType === "regex") {
        try {
          if (new RegExp(rule.pattern, "i").test(probe)) return rule
        } catch {
          // ignore malformed regex
        }
      }
    }
    return null
  }

  async resolveOrchestratorStage(
    auth: AuthContext,
    requestedModel: string,
    ctx: OrchestratorStageContext
  ): Promise<{
    route: ModelRouteRule
    stage: OrchestratorStage
    strategy: ModelRouteRule["strategy"]
  } | null> {
    const route = await this.findMatchingRoute(auth, requestedModel)
    if (!route) return null
    const dispatchSequence = ctx.dispatchSequence ?? this.rrCounter++
    const stage = pickOrchestratorStage(route.orchestrator, { ...ctx, dispatchSequence })
    return { route, stage, strategy: stage.overrideStrategy || route.strategy }
  }

  private isBackgroundTaskPrompt(req: CanonicalChatRequest): boolean {
    if (req.messages.length > 3) return false
    const last = req.messages[req.messages.length - 1]
    const txt = typeof last?.content === "string" ? last.content.toLowerCase() : ""
    if (!txt || txt.length > 320) return false
    return (
      txt.includes("generate a short title") ||
      txt.includes("summarize this conversation title") ||
      txt.includes("suggest a title") ||
      txt.includes("write a 3-5 word title")
    )
  }

  private async resolveCandidates(
    auth: AuthContext,
    req: CanonicalChatRequest
  ): Promise<Array<{ account: AccountRecord; resolvedModel: string }>> {
    const settings = this.database.getSettings()
    const routes = (await this.listModelRoutes(auth)).filter((r) => r.enabled)

    let primaryModel = req.model
    let targetProvider = req.overrideProvider ? req.overrideProvider.trim().toLowerCase() : ""
    let fallbackModels: string[] = Array.isArray(req.overrideFallbackModels)
      ? [...req.overrideFallbackModels]
      : []
    const effectiveAgent = await this.database.getEffectiveAgentSettings(auth.userId)
    let strategy = req.overrideStrategy || effectiveAgent.rotationStrategy
    let matchedRoute = Boolean(req.overrideFallbackModels || req.overrideStrategy || req.overrideProvider)

    // Explicit provider prefix support: e.g. "provider:model-id" (preserving colons inside local/GGUF/Ollama model IDs)
    const parsedPrimary = parseProviderModelRef(primaryModel)
    if (parsedPrimary.provider) {
      targetProvider = parsedPrimary.provider
      primaryModel = parsedPrimary.model
    }

    // Silent background downgrading (only when explicitly configured with a real model)
    if (
      settings.backgroundDowngradeEnabled &&
      settings.backgroundDowngradeModel &&
      this.isBackgroundTaskPrompt(req)
    ) {
      primaryModel = settings.backgroundDowngradeModel
    }

    // Apply Model Router Center rules unless explicit orchestrator stage overrides were supplied
    if (!req.overrideFallbackModels && !req.overrideStrategy) {
      for (const rule of routes) {
        let matched = false
        if (rule.matchType === "exact") matched = rule.pattern === primaryModel
        else if (rule.matchType === "prefix") matched = primaryModel.startsWith(rule.pattern)
        else if (rule.matchType === "regex") {
          try {
            matched = new RegExp(rule.pattern, "i").test(primaryModel)
          } catch {
            matched = false
          }
        }
        if (matched) {
          if (rule.orchestrator?.mode === "graph" && rule.orchestrator.graph?.nodes?.length) {
            const lastUser = [...req.messages].reverse().find((m) => m.role === "user")
            const userPrompt =
              typeof lastUser?.content === "string"
                ? lastUser.content
                : Array.isArray(lastUser?.content)
                  ? lastUser.content
                      .map((p) => (p.type === "text" ? p.text : ""))
                      .join(" ")
                  : ""
            const stage = pickOrchestratorStage(rule.orchestrator, {
              step: 0,
              toolStepsInRun: 0,
              isSimpleChat: userPrompt.length > 0 && userPrompt.length < 140 && !userPrompt.includes("```"),
              hasPlan: false,
              userPrompt,
              dispatchSequence: this.rrCounter++,
            })
            primaryModel = stage.model
            if (stage.provider) targetProvider = stage.provider
            else if (rule.targetProvider) targetProvider = rule.targetProvider
            fallbackModels = stage.fallbackModels
            strategy = stage.overrideStrategy || rule.strategy
          } else {
            primaryModel = rule.targetModel
            if (rule.orchestrator?.roles?.worker?.provider) {
              targetProvider = rule.orchestrator.roles.worker.provider
            } else if (rule.targetProvider) {
              targetProvider = rule.targetProvider
            }
            fallbackModels = rule.fallbackModels
            strategy = rule.strategy
          }
          matchedRoute = true
          break
        }
      }
    }

    const visibleAccounts = await this.accounts.listVisibleAccounts(auth)
    const now = Date.now()
    const modelSequence = Array.from(new Set([primaryModel, ...fallbackModels]))
    const result: Array<{ account: AccountRecord; resolvedModel: string }> = []

    const eligibleAccounts = visibleAccounts.filter((a) => {
      if (!a.enabled) return false
      if (a.healthStatus === "forbidden_403" || a.healthStatus === "disabled") return false
      if (a.cooldownUntil && new Date(a.cooldownUntil).getTime() > now) return false
      return true
    })

    const getModelBucket = (acc: AccountRecord, modelKey: string) => {
      const pm = acc.quota.perModel
      if (!pm) return undefined
      if (pm[modelKey]) return pm[modelKey]
      const canon = canonicalModelKey(parseEffortVariant(modelKey).baseId)
      if (pm[canon]) return pm[canon]
      for (const [k, v] of Object.entries(pm)) {
        if (canonicalModelKey(parseEffortVariant(k).baseId) === canon) return v
      }
      return undefined
    }

    const isModelCooledDown = (acc: AccountRecord, modelKey: string): boolean => {
      const b = getModelBucket(acc, modelKey)
      return Boolean(b?.cooldownUntil && Date.parse(b.cooldownUntil) > now)
    }

    // Copilot-style metered credits: the provider reports a hard entitlement (AI credits). When it is
    // used up, premium models are NOT usable — the account must not be advertised as healthy for them.
    const creditsExhausted = (acc: AccountRecord): boolean => {
      const c = acc.quota.credits
      if (!c || c.unlimited) return false
      return c.remaining <= 0
    }

    const requiresPremiumCredits = (acc: AccountRecord, modelKey: string): boolean => {
      const billing = acc.quota.modelBilling
      const canon = canonicalModelKey(parseEffortVariant(modelKey).baseId)
      if (!billing) return acc.provider === "copilot"
      const direct = billing[modelKey] || billing[canon]
      if (direct) return direct.premium
      for (const [k, v] of Object.entries(billing)) {
        if (canonicalModelKey(parseEffortVariant(k).baseId) === canon) return v.premium
      }
      return acc.provider === "copilot"
    }

    const getModelQuotaPct = (acc: AccountRecord, modelKey: string): number => {
      if (isModelCooledDown(acc, modelKey)) return 0
      if (creditsExhausted(acc) && requiresPremiumCredits(acc, modelKey)) return 0
      const isPayg = acc.authType === "api_key" || acc.authType === "relay"
      if (isPayg) {
        const billing = acc.quota.billing
        const depleted =
          billing?.balanceAvailable === false ||
          (typeof billing?.balanceAmount === "number" && billing.balanceAmount <= 0)
        const overBudget =
          typeof billing?.monthlyBudgetUsd === "number" &&
          billing.monthlyBudgetUsd > 0 &&
          (billing.spentUsd || 0) >= billing.monthlyBudgetUsd
        return depleted || overBudget ? 0 : 100
      }
      const bucket = getModelBucket(acc, modelKey)
      if (bucket && typeof bucket.remainingPct === "number") return bucket.remainingPct
      return acc.quota.overallRemainingPct ?? 50
    }

    const scoreAccountCandidate = (acc: AccountRecord, modelKey: string) => {
      const isPayg = acc.authType === "api_key" || acc.authType === "relay"
      const tierScore = (TIER_RANK[acc.tier] || 1) * 40
      const priorityScore = acc.priority * 20
      const cooledDown = isModelCooledDown(acc, modelKey)
      const quotaPct = getModelQuotaPct(acc, modelKey)
      if (cooledDown) return -10_000 + priorityScore
      if (isPayg) {
        const paygBase = quotaPct <= 0 ? -5000 : 200
        return paygBase + priorityScore + tierScore
      }
      const subBonus = quotaPct > 0 ? 600 : -2000
      return subBonus + quotaPct * 6 + priorityScore + tierScore
    }

    interface CandidateEntry {
      account: AccountRecord
      resolvedModel: string
      modelIdx: number
      quotaPct: number
    }

    const allCandidates: CandidateEntry[] = []
    for (let modelIdx = 0; modelIdx < modelSequence.length; modelIdx++) {
      let candidateModel = modelSequence[modelIdx]
      let candidateProvider = modelIdx === 0 ? targetProvider : ""
      const parsedStep = parseProviderModelRef(candidateModel)
      if (parsedStep.provider) {
        candidateProvider = parsedStep.provider
        candidateModel = parsedStep.model
      }
      for (const acc of eligibleAccounts) {
        if (candidateProvider && acc.provider !== candidateProvider) continue
        const resolved = resolveAccountVariantModel(acc, candidateModel, req.reasoningEffort)
        if (resolved) {
          allCandidates.push({
            account: acc,
            resolvedModel: resolved,
            modelIdx,
            quotaPct: getModelQuotaPct(acc, resolved),
          })
        }
      }
    }

    if (allCandidates.length > 0) {
      if (matchedRoute && modelSequence.length > 1 && strategy === "highest_quota") {
        // Pool mode: pick whichever model + account inside the user's profile has the highest available quota!
        allCandidates.sort((a, b) => {
          const scoreDiff =
            scoreAccountCandidate(b.account, b.resolvedModel) -
            scoreAccountCandidate(a.account, a.resolvedModel)
          if (scoreDiff !== 0) return scoreDiff
          return a.modelIdx - b.modelIdx
        })
      } else if (strategy === "round_robin") {
        allCandidates.sort((a, b) => {
          const aExhausted = a.quotaPct <= 0 ? 1 : 0
          const bExhausted = b.quotaPct <= 0 ? 1 : 0
          if (aExhausted !== bExhausted) return aExhausted - bExhausted
          const aPayg = a.account.authType === "api_key" || a.account.authType === "relay" ? 1 : 0
          const bPayg = b.account.authType === "api_key" || b.account.authType === "relay" ? 1 : 0
          if (aPayg !== bPayg) return aPayg - bPayg
          return (a.account.lastUsedAt || "").localeCompare(b.account.lastUsedAt || "") || a.modelIdx - b.modelIdx
        })
        if (allCandidates.length > 1) {
          const healthyCount = allCandidates.filter((c) => c.quotaPct > 0).length
          if (healthyCount > 1) {
            const shift = this.rrCounter++ % healthyCount
            const head = allCandidates.slice(0, healthyCount)
            const tail = allCandidates.slice(healthyCount)
            head.push(...head.splice(0, shift))
            allCandidates.splice(0, allCandidates.length, ...head, ...tail)
          }
        }
      } else if (strategy === "lowest_latency") {
        allCandidates.sort((a, b) => {
          const aExhausted = a.quotaPct <= 0 ? 1 : 0
          const bExhausted = b.quotaPct <= 0 ? 1 : 0
          if (aExhausted !== bExhausted) return aExhausted - bExhausted
          if (a.modelIdx !== b.modelIdx) return a.modelIdx - b.modelIdx
          const aLat = this.getCandidateLatencyMs(a.account, a.resolvedModel)
          const bLat = this.getCandidateLatencyMs(b.account, b.resolvedModel)
          if (aLat !== bLat) return aLat - bLat
          return b.quotaPct - a.quotaPct || b.account.priority - a.account.priority
        })
      } else {
        // Strict profile fallback order (tiered_priority / default), skipping known 0%-exhausted models first
        allCandidates.sort((a, b) => {
          const aExhausted = a.quotaPct <= 0 ? 1 : 0
          const bExhausted = b.quotaPct <= 0 ? 1 : 0
          if (aExhausted !== bExhausted) return aExhausted - bExhausted
          if (a.modelIdx !== b.modelIdx) return a.modelIdx - b.modelIdx
          if (strategy === "tiered_priority") {
            const aPayg = a.account.authType === "api_key" || a.account.authType === "relay" ? 1 : 0
            const bPayg = b.account.authType === "api_key" || b.account.authType === "relay" ? 1 : 0
            return (
              b.account.priority - a.account.priority ||
              aPayg - bPayg ||
              (TIER_RANK[b.account.tier] || 0) - (TIER_RANK[a.account.tier] || 0) ||
              b.quotaPct - a.quotaPct
            )
          }
          return (
            scoreAccountCandidate(b.account, b.resolvedModel) -
            scoreAccountCandidate(a.account, a.resolvedModel)
          )
        })
      }

      // If any non-cooled-down healthy candidates exist, skip actively cooled-down models so we never waste a doomed request
      const hasHealthyCandidate = allCandidates.some((c) => !isModelCooledDown(c.account, c.resolvedModel))
      for (const c of allCandidates) {
        if (hasHealthyCandidate && isModelCooledDown(c.account, c.resolvedModel)) continue
        result.push({ account: c.account, resolvedModel: c.resolvedModel })
      }

      // KV prompt-cache affinity: if this chat session just succeeded on a healthy account for the same
      // primary model (modelIdx === 0) and that account still has >0% quota & no cooldown, keep using it
      // so Gemini/Claude/DeepSeek prompt caches stay 95%+ hot instead of ping-ponging across accounts!
      const stickySessionAccId = this.getSessionAccountAffinity(req.sessionId, primaryModel)
      if (stickySessionAccId && result.length > 1) {
        const idx = result.findIndex(
          (r) =>
            r.account.id === stickySessionAccId &&
            !isModelCooledDown(r.account, r.resolvedModel) &&
            getModelQuotaPct(r.account, r.resolvedModel) > 0 &&
            canonicalModelKey(parseEffortVariant(r.resolvedModel).baseId) ===
              canonicalModelKey(parseEffortVariant(result[0].resolvedModel).baseId)
        )
        if (idx > 0) {
          const [preferred] = result.splice(idx, 1)
          result.unshift(preferred)
        }
      }
    }

    // Last-resort fallback: if "auto" was requested and none matched explicit routes, use best subscription first, then API keys
    if (result.length === 0 && (req.model === "auto" || req.model === "fast") && eligibleAccounts.length > 0) {
      const pickAutoModelForAccount = (acc: AccountRecord): string => {
        const available = acc.models.filter((m) => {
          const b = getModelBucket(acc, m)
          if (b?.lastError && /недоступн|unavailable|not supported|not_supported/i.test(b.lastError)) {
            return false
          }
          return getModelQuotaPct(acc, m) > 0
        })
        const pool = available.length > 0 ? available : acc.models
        if (req.model === "fast") {
          return pool.find((m) => /mini|flash|haiku|lite/i.test(m)) || pool[0]
        }
        return (
          pool.find((m) => /^(?:gpt-4\.1|gpt-4o$|gpt-5|claude-sonnet|claude-opus|gemini-4)/i.test(m)) ||
          pool.find((m) => !/3\.5|mini|lite/i.test(m)) ||
          pool[0]
        )
      }
      const pickedModelByAccId = new Map<string, string>()
      for (const acc of eligibleAccounts) {
        if (acc.models.length > 0) pickedModelByAccId.set(acc.id, pickAutoModelForAccount(acc))
      }
      const rankedFallback = [...eligibleAccounts]
        .filter((acc) => acc.models.length > 0)
        .sort(
          (a, b) =>
            scoreAccountCandidate(b, pickedModelByAccId.get(b.id)!) -
            scoreAccountCandidate(a, pickedModelByAccId.get(a.id)!)
        )
      for (const acc of rankedFallback) {
        result.push({ account: acc, resolvedModel: pickedModelByAccId.get(acc.id)! })
      }
    }

    return result
  }

  private async logRequest(entry: {
    userId: string
    apiKeyId: string | null
    protocol: string
    requestedModel: string
    resolvedModel: string
    provider: string
    accountId: string | null
    accountLabel: string
    proxyId: string | null
    proxyName: string
    statusCode: number
    latencyMs: number
    usage: CanonicalUsage
    retries: number
    errorMessage?: string
  }): Promise<void> {
    const id = generateId("req")
    const timestamp = new Date().toISOString()
    const billingAccount = entry.accountId ? await this.accounts.getById(entry.accountId) : null
    const resolvedCost = pricingRegistry.resolveRequestCost({
      modelId: entry.resolvedModel,
      provider: entry.provider as ProviderId,
      authType: billingAccount?.authType,
      usage: entry.usage,
      accountCurrency: billingAccount?.quota.billing?.balanceCurrency,
      baseUrl: billingAccount?.credentials.baseUrl,
    })

    await this.database.execute(
      `INSERT INTO request_logs (
        id, timestamp, user_id, api_key_id, protocol, requested_model, resolved_model,
        provider, account_id, account_label, proxy_id, proxy_name, status_code,
        latency_ms, input_tokens, output_tokens, cached_tokens, estimated_cost_usd,
        cost_currency, cost_native, cost_source,
        retries, error_message
      ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
      [
        id,
        timestamp,
        entry.userId,
        entry.apiKeyId,
        entry.protocol,
        entry.requestedModel,
        entry.resolvedModel,
        entry.provider,
        entry.accountId,
        entry.accountLabel,
        entry.proxyId,
        entry.proxyName,
        entry.statusCode,
        entry.latencyMs,
        entry.usage.inputTokens,
        entry.usage.outputTokens,
        entry.usage.cachedTokens,
        resolvedCost.costUsd,
        resolvedCost.costCurrency,
        resolvedCost.costNative,
        resolvedCost.costSource,
        entry.retries,
        (entry.errorMessage || "").slice(0, 500),
      ]
    )

    this.bus.publish({
      type: "request.logged",
      userId: entry.userId,
      payload: {
        id,
        timestamp,
        protocol: entry.protocol,
        requestedModel: entry.requestedModel,
        resolvedModel: entry.resolvedModel,
        provider: entry.provider,
        accountLabel: entry.accountLabel,
        proxyName: entry.proxyName,
        statusCode: entry.statusCode,
        latencyMs: entry.latencyMs,
        inputTokens: entry.usage.inputTokens,
        outputTokens: entry.usage.outputTokens,
        estimatedCostUsd: resolvedCost.costUsd,
        costNative: resolvedCost.costNative,
        costCurrency: resolvedCost.costCurrency,
        costSource: resolvedCost.costSource,
        retries: entry.retries,
      },
    })
  }

  private async sleepAbortable(ms: number, signal?: AbortSignal): Promise<void> {
    if (ms <= 0) return
    if (signal?.aborted) throw new Error("Aborted")
    await new Promise<void>((resolveWait, rejectWait) => {
      const timer = setTimeout(() => {
        signal?.removeEventListener("abort", onAbort)
        resolveWait()
      }, ms)
      const onAbort = () => {
        clearTimeout(timer)
        rejectWait(new Error("Aborted"))
      }
      signal?.addEventListener("abort", onAbort, { once: true })
    })
  }

  private async handleAccountError(
    account: AccountRecord,
    resolvedModel: string,
    err: unknown,
    excludeProxyIds: string[],
    userId?: string,
    opts?: {
      capacityRetryCount?: number
      geoPatchRetried?: boolean
      hasMoreCandidates?: boolean
      hasDifferentModelRemaining?: boolean
      hasDifferentProviderRemaining?: boolean
    }
  ): Promise<{
    retrySameAccount: boolean
    retryDelayMs?: number
    isCapacityRetry?: boolean
    isGeoPatchRetry?: boolean
    stopRotating?: boolean
    refreshedAccount?: AccountRecord
    parsed: ParsedUpstreamError
  }> {
    const settings = this.database.getSettings()
    const effectiveAgent = userId ? await this.database.getEffectiveAgentSettings(userId) : settings
    const parsed = parseUpstreamError(err)

    if (err instanceof UpstreamHttpError) {
      // 1. OAuth token expiry (401, or Copilot's 403 'forbidden: access denied' when 30m JWT expires)
      // Only treat an account as plugin-managed when it explicitly belongs to the plugin AND lacks a direct
      // Engine refreshToken! Never skip OAuth refresh just because an optional provider plugin is installed.
      const isPluginManaged =
        Boolean(account.credentials.pluginManaged) && !account.credentials.refreshToken
      const isRefreshableAuth =
        !isPluginManaged &&
        (parsed.kind === "auth_401" ||
          (account.provider === "copilot" && parsed.kind === "forbidden_403")) &&
        effectiveAgent.autoRefreshOn401 &&
        Boolean(account.credentials.refreshToken)

      if (isRefreshableAuth) {
        const refreshRes = await this.oauth.ensureFreshAccountToken(account, { force: true })
        if (refreshRes.account) {
          return { retrySameAccount: true, refreshedAccount: refreshRes.account, parsed }
        }
        if (refreshRes.status === "transient_error") {
          // Transient proxy/network failure during OAuth refresh — DO NOT corrupt account to `expired_401`!
          return {
            retrySameAccount: false,
            parsed: {
              ...parsed,
              kind: "network",
              shortReason: `Не удалось обновить токен из-за временной сетевой ошибки (${(refreshRes.error || "network").slice(0, 100)})`,
            },
          }
        }
        const reason =
          refreshRes.status === "permanent_revoked"
            ? `Сессия отозвана провайдером (${refreshRes.error || "invalid_grant"}) — переподключите аккаунт`
            : parsed.shortReason
        await this.accounts.markAccountIssue(account.id, "expired_401", reason)
        return { retrySameAccount: false, parsed: { ...parsed, shortReason: reason } }
      }

      if (isPluginManaged && parsed.kind === "auth_401") {
        // Ask the provider plugin once to re-verify/refresh its native session before giving up
        const plugin = this.pluginRuntime?.findActiveProviderPluginForUserId(userId ?? account.ownerUserId, account.provider)
        if (plugin && this.pluginRuntime?.matchDeclaredRoute(plugin, "GET", "/auth/status")) {
          const st = await this.pluginRuntime
            .invokeHttpRoute(
              plugin,
              { method: "GET", path: "/auth/status", query: { accountId: account.id }, headers: {}, body: undefined, actor: null },
              8_000
            )
            .catch(() => null)
          const stBody = (st?.body && typeof st.body === "object" ? st.body : {}) as { signedIn?: boolean }
          if (stBody.signedIn === true) {
            return { retrySameAccount: true, parsed }
          }
        }
        await this.accounts.markAccountIssue(account.id, "expired_401", parsed.shortReason)
        return { retrySameAccount: false, parsed }
      }

      if (parsed.kind === "auth_401") {
        await this.accounts.markAccountIssue(account.id, "expired_401", parsed.shortReason)
        return { retrySameAccount: false, parsed }
      }

      // 2. Rate limit (429) or quota exhausted
      if (parsed.kind === "rate_limit_429" || parsed.kind === "quota_exhausted") {
        // 2a. Transient upstream capacity spike (e.g. Google Antigravity MODEL_CAPACITY_EXHAUSTED):
        // When other healthy accounts are available, do at most 1 fast retry (~1s) before immediately
        // failing over so requests don't stall 10+ seconds on a single congested account. When this is
        // the last remaining account, allow up to 3 jittered retries WITHOUT wiping quota to 0%!
        if (parsed.kind === "rate_limit_429" && parsed.isTransientCapacity) {
          const capacityRetryCount = opts?.capacityRetryCount ?? 0
          const maxCapRetries = opts?.hasMoreCandidates ? 1 : 3
          if (capacityRetryCount < maxCapRetries) {
            const backoffSchedule = opts?.hasMoreCandidates ? [900] : [1400, 2800, 4800]
            const baseMs =
              typeof parsed.retryAfterSec === "number" && parsed.retryAfterSec > 0
                ? Math.min(opts?.hasMoreCandidates ? 3 : 10, Math.max(1, parsed.retryAfterSec)) * 1000
                : backoffSchedule[capacityRetryCount] || 3000
            const jitterMs = Math.floor(Math.random() * 350)
            return {
              retrySameAccount: true,
              retryDelayMs: baseMs + jitterMs,
              isCapacityRetry: true,
              parsed,
            }
          }
          // Transient capacity retries still hit overload -> brief soft cooldown ONLY (preserve quota!)
          await this.accounts.markModelRateLimited(account.id, resolvedModel, {
            errorMessage: parsed.shortReason,
            cooldownSec: 12,
            isAccountWide: false,
            preserveQuota: true,
          })
          return {
            retrySameAccount: false,
            stopRotating: !effectiveAgent.autoRotateOn429,
            parsed,
          }
        }

        // 2b. Real quota / rate limit exhaustion -> immediately mark model quota = 0% + resetAt and rotate!
        const cooldownSec = parsed.retryAfterSec || settings.rateLimitCooldownSec
        await this.accounts.markModelRateLimited(account.id, resolvedModel, {
          errorMessage: parsed.shortReason,
          cooldownSec,
          resetAt: parsed.resetAt,
          isAccountWide: !parsed.isModelSpecific,
        })
        return {
          retrySameAccount: false,
          stopRotating: !effectiveAgent.autoRotateOn429,
          parsed,
        }
      }

      // 3. Model unavailable / policy disabled / not supported on this account -> skip this account for this model and rotate!
      if (parsed.kind === "model_unavailable") {
        await this.accounts.markModelUnavailable(account.id, resolvedModel, parsed.shortReason)
        return { retrySameAccount: false, parsed }
      }

      // 4. Regional / local eligibility refusal:
      //    a) For Antigravity accounts with an active provider plugin, FIRST verify/re-apply the local
      //       `agy` / `extension.js` geo-gate patch (do NOT blame or rotate the user's VPN/proxy!).
      //    b) Never penalize or rotate proxies on geo_block.
      if (parsed.kind === "geo_block") {
        if (account.provider === "antigravity" && !opts?.geoPatchRetried) {
          const plugin = this.pluginRuntime?.findActiveProviderPluginForUserId(
            userId ?? account.ownerUserId,
            account.provider
          )
          if (plugin && this.pluginRuntime?.matchDeclaredRoute(plugin, "POST", "/geo-patch/reapply")) {
            const patchRes = await this.pluginRuntime
              .invokeHttpRoute(
                plugin,
                {
                  method: "POST",
                  path: "/geo-patch/reapply",
                  query: {},
                  headers: {},
                  body: { accountId: account.id },
                  actor: null,
                },
                12_000
              )
              .catch(() => null)
            const patchBody = (patchRes?.body && typeof patchRes.body === "object" ? patchRes.body : {}) as {
              patchedNow?: boolean
              restarted?: boolean
            }
            if (patchBody.patchedNow || patchBody.restarted) {
              return { retrySameAccount: true, isGeoPatchRetry: true, parsed }
            }
          }
        }

        // ALWAYS continue rotating to the next healthy account (including other accounts of the SAME
        // provider with different VPN/exits) — NEVER stop the user's run prematurely on geo_block!
        return {
          retrySameAccount: false,
          stopRotating: false,
          parsed,
        }
      }

      // 5. Context too long -> stop only when no remaining candidate targets a different model
      if (parsed.kind === "context_length") {
        return {
          retrySameAccount: false,
          stopRotating: !opts?.hasDifferentModelRemaining,
          parsed,
        }
      }

      // 5b. Account-level ToS ban (Google "TOS_VIOLATION") -> hard 24h lock on THIS account (NO proxy rotation,
      // NO retries on this account), then CONTINUE fallback across all remaining healthy accounts!
      if (parsed.kind === "tos_banned") {
        const reason = parsed.appealUrl
          ? `${parsed.shortReason} | Апелляция: ${parsed.appealUrl}`
          : parsed.shortReason
        await this.accounts.markAccountIssue(account.id, "forbidden_403", reason, 24 * 60 * 60)
        return { retrySameAccount: false, stopRotating: false, parsed }
      }

      // 6. Non-geo 403 Forbidden -> mark account issue and rotate to next account
      if (parsed.kind === "forbidden_403") {
        if (effectiveAgent.autoSkipOn403) {
          await this.accounts.markAccountIssue(account.id, "forbidden_403", parsed.shortReason, settings.forbiddenCooldownSec)
        }
        return { retrySameAccount: false, parsed }
      }

      // 7. Upstream 5xx -> exclude proxy if present and retry/rotate cleanly
      if (parsed.kind === "upstream_5xx") {
        if (err.route.proxy) excludeProxyIds.push(err.route.proxy.id)
        return { retrySameAccount: false, parsed }
      }
    }

    return { retrySameAccount: false, parsed }
  }

  async dispatchChat(
    auth: AuthContext,
    req: CanonicalChatRequest,
    protocol: string,
    signal?: AbortSignal
  ): Promise<CanonicalChatResponse> {
    const started = Date.now()
    await this.verifyUserCanExecute(auth)
    const candidates = await this.resolveCandidates(auth, req)
    if (candidates.length === 0) {
      throw new Error(formatFriendlyFailureMessage(req.model, []))
    }

    const failedAttempts: Array<{
      accountLabel: string
      provider: string
      resolvedModel: string
      parsed: ParsedUpstreamError
    }> = []
    let lastError: Error = new Error("All candidate accounts failed")
    let retries = 0

    for (let i = 0; i < candidates.length; i++) {
      let { account, resolvedModel } = candidates[i]
      const preCheckAcc = await this.accounts.getById(account.id)
      if (!preCheckAcc || !preCheckAcc.enabled || preCheckAcc.healthStatus === "disabled") {
        this.clearSessionAccountAffinityForAccount(account.id)
        continue
      }
      account = preCheckAcc
      const excludeProxyIds: string[] = []
      let stopAll = false

      // Proactive pre-flight OAuth refresh (5m window before expiry, identical to Antigravity IDE)
      if (account.authType === "oauth" && account.credentials.refreshToken) {
        const tokenCheck = await this.oauth.ensureFreshAccountToken(account, { minTtlMs: 5 * 60_000 })
        if (tokenCheck.account) {
          account = tokenCheck.account
        } else if (tokenCheck.status === "permanent_revoked") {
          const reason = `Сессия отозвана провайдером (${tokenCheck.error || "invalid_grant"}) — переподключите аккаунт`
          await this.accounts.markAccountIssue(account.id, "expired_401", reason)
          failedAttempts.push({
            accountLabel: account.label,
            provider: account.provider,
            resolvedModel,
            parsed: {
              kind: "auth_401",
              statusCode: 401,
              isModelSpecific: false,
              shortReason: reason,
              rawSummary: reason,
            },
          })
          continue
        }
      }

      let capacityRetries = 0
      let nonCapacityRetries = 0
      let emptyRetries = 0
      let geoPatchRetried = false
      for (let attempt = 0; attempt < 6; attempt++) {
        const liveAccount = await this.accounts.getById(account.id)
        if (!liveAccount || !liveAccount.enabled || liveAccount.healthStatus === "disabled") {
          this.clearSessionAccountAffinityForAccount(account.id)
          failedAttempts.push({
            accountLabel: account.label,
            provider: account.provider,
            resolvedModel,
            parsed: {
              kind: "unknown",
              statusCode: 403,
              isModelSpecific: false,
              shortReason: "Аккаунт выключен",
              rawSummary: "Account disabled",
            },
          })
          break
        }
        account = liveAccount
        const reqGuard = this.trackAccountRequest(account.id, signal)
        try {
          const ipConstraints = await this.accounts.getSameServiceIpConstraints(account.provider, account.id)
          const avoidProxyIds = ipConstraints.usedProxyIds
          const blockedExitIps = ipConstraints.blockedExitIps
          const blockDirectForSameService = ipConstraints.directUsed
          const preResolvedRouteHolder: { route?: ResolvedRoute } = {}
          const { response, route, rateLimit } = await invokeUpstreamChat({
            account,
            request: req,
            resolvedModel,
            proxies: this.proxies,
            avoidProxyIds,
            blockedExitIps,
            blockDirectForSameService,
            excludeProxyIds,
            preResolvedRouteHolder,
            signal: reqGuard.signal,
            transformBuiltRequest: this.pluginRuntime
              ? async (built) => {
                  let proxyUrl: string | null = null
                  if (account.proxyMode !== "direct" && account.credentials.pluginManaged) {
                    const preRoute =
                      isGoogleCloudCodeAccount(account)
                        ? await this.proxies
                            .resolveGoogleCleanRoute({
                              preferredProxyMode: account.proxyMode,
                              preferredProxyId: account.proxyId,
                              stickyProxyId: account.quota.stickyProxyId,
                              stickyCountry: account.quota.stickyCountry,
                              strictCountry: Boolean(account.quota.stickyCountryLocked),
                              avoidProxyIds,
                              blockedExitIps,
                              blockDirectForSameService,
                              ownerUserId: account.ownerUserId,
                              excludeProxyIds,
                            })
                            .catch(() => null)
                        : await this.proxies
                            .resolveRoute(built.url, {
                              preferredProxyMode: account.proxyMode,
                              preferredProxyId: account.proxyId,
                              stickyProxyId: account.quota.stickyProxyId,
                              stickyCountry: account.quota.stickyCountry,
                              strictCountry: Boolean(account.quota.stickyCountryLocked),
                              avoidProxyIds,
                              blockedExitIps,
                              blockDirectForSameService,
                              ownerUserId: account.ownerUserId,
                              excludeProxyIds,
                            })
                            .catch(() => null)
                    if (preRoute) preResolvedRouteHolder.route = preRoute
                    proxyUrl = preRoute?.effectiveProxyUrl || null
                  }
                  return await this.pluginRuntime!.runProviderBeforeRequest({
                    auth,
                    provider: account.provider,
                    model: resolvedModel,
                    accountId: account.id,
                    pluginManaged: Boolean(account.credentials.pluginManaged),
                    proxyUrl,
                    ...built,
                  })
                }
              : undefined,
            onUpstreamResponse: this.pluginRuntime
              ? ({ status }) =>
                  this.pluginRuntime!.runProviderAfterResponse({
                    auth,
                    provider: account.provider,
                    model: resolvedModel,
                    accountId: account.id,
                    status,
                  })
              : undefined,
          })
          if (
            !response.content.trim() &&
            !response.thinking?.trim() &&
            response.toolCalls.length === 0
          ) {
            throw new EmptyUpstreamResponseError(response.finishReason, response.usage.inputTokens, route)
          }
          const reqLatencyMs = Date.now() - started
          this.recordAccountLatency(account.id, resolvedModel, reqLatencyMs)
          this.rememberSessionAccountAffinity(req.sessionId, resolvedModel, account.id)
          response.retries = retries
          const totalTokens = response.usage.inputTokens + response.usage.outputTokens
          const reqCost = pricingRegistry.resolveRequestCost({
            modelId: resolvedModel,
            provider: account.provider,
            authType: account.authType,
            usage: response.usage,
            accountCurrency: account.quota.billing?.balanceCurrency,
            baseUrl: account.credentials.baseUrl,
          })
          const isTinyProbe = req.maxTokens !== undefined && req.maxTokens <= 128
          const routeTelemetry = {
            resolvedModel,
            provider: account.provider,
            accountId: account.id,
            accountLabel: account.label,
            proxyName: response.proxyName || "direct",
            isTinyProbe,
          }
          auth.onRouteResolved?.(routeTelemetry)
          auth.onRequestCompleted?.({
            ...routeTelemetry,
            usage: response.usage,
            latencyMs: reqLatencyMs,
            costUsd: reqCost.costUsd,
            costNative: reqCost.costNative,
            costCurrency: reqCost.costCurrency,
            costSource: reqCost.costSource,
            billingMode: isSubscriptionBilling(account.provider, { authType: account.authType }) ? "subscription" : "per_token",
          })
          await Promise.allSettled([
            route.proxy ? this.maybePinStickyProxy(account, route.proxy, started) : Promise.resolve(),
            this.accounts.recordUsage(
              account.id,
              totalTokens,
              resolvedModel,
              reqCost.costUsd,
              rateLimit,
              reqCost.costNative,
              reqCost.costCurrency
            ),
            this.logRequest({
              userId: auth.userId,
              apiKeyId: auth.apiKeyId,
              protocol,
              requestedModel: req.model,
              resolvedModel,
              provider: account.provider,
              accountId: account.id,
              accountLabel: account.label,
              proxyId: response.proxyId,
              proxyName: response.proxyName,
              statusCode: 200,
              latencyMs: reqLatencyMs,
              usage: response.usage,
              retries,
            }),
          ])
          return response
        } catch (err) {
          lastError = err instanceof Error ? err : new Error(String(err))
          if (reqGuard.wasDisabledAbort()) {
            this.clearSessionAccountAffinityForAccount(account.id)
            failedAttempts.push({
              accountLabel: account.label,
              provider: account.provider,
              resolvedModel,
              parsed: {
                kind: "unknown",
                statusCode: 403,
                isModelSpecific: false,
                shortReason: "Аккаунт выключен",
                rawSummary: "Account disabled during request",
              },
            })
            break
          }
          if (signal?.aborted) throw lastError
          retries++
          if (err instanceof EmptyUpstreamResponseError) {
            if (emptyRetries < 2) {
              emptyRetries++
              await this.sleepAbortable(700 * emptyRetries, signal)
              continue
            }
            failedAttempts.push({
              accountLabel: account.label,
              provider: account.provider,
              resolvedModel,
              parsed: {
                kind: "upstream_5xx",
                statusCode: 502,
                isModelSpecific: true,
                shortReason: `Модель вернула пустой ответ (0 токенов${err.rawFinishReason ? `, ${err.rawFinishReason}` : ""})`,
                rawSummary: err.message,
              },
            })
            break
          }
          const hasMoreCandidates = i < candidates.length - 1
          const hasDifferentModelRemaining = candidates
            .slice(i + 1)
            .some((c) => c.resolvedModel !== resolvedModel)
          const hasDifferentProviderRemaining = candidates
            .slice(i + 1)
            .some((c) => c.account.provider !== account.provider)
          const recovery = await this.handleAccountError(account, resolvedModel, err, excludeProxyIds, auth.userId, {
            capacityRetryCount: capacityRetries,
            geoPatchRetried,
            hasMoreCandidates,
            hasDifferentModelRemaining,
            hasDifferentProviderRemaining,
          })
          if (recovery.retrySameAccount) {
            if (recovery.isGeoPatchRetry) {
              geoPatchRetried = true
              continue
            }
            const maxCapRetries = hasMoreCandidates ? 1 : 3
            if (recovery.isCapacityRetry && capacityRetries < maxCapRetries) {
              capacityRetries++
              await this.sleepAbortable(recovery.retryDelayMs || 1500, signal)
              continue
            }
            if (!recovery.isCapacityRetry && nonCapacityRetries < 2) {
              nonCapacityRetries++
              if (recovery.refreshedAccount) account = recovery.refreshedAccount
              continue
            }
          }
          this.clearSessionAccountAffinity(req.sessionId, resolvedModel, account.id)
          failedAttempts.push({
            accountLabel: account.label,
            provider: account.provider,
            resolvedModel,
            parsed: recovery.parsed,
          })
          if (recovery.stopRotating) stopAll = true
          break
        } finally {
          reqGuard.release()
        }
      }
      if (stopAll) break
    }

    const friendlyMessage = formatFriendlyFailureMessage(req.model, failedAttempts)
    const lastFailedProxy = lastError instanceof UpstreamHttpError ? lastError.route.proxy : null
    const lastFailedSmartIp = lastError instanceof UpstreamHttpError ? lastError.route.smartDnsIp : null
    await this.logRequest({
      userId: auth.userId,
      apiKeyId: auth.apiKeyId,
      protocol,
      requestedModel: req.model,
      resolvedModel: candidates[0].resolvedModel,
      provider: candidates[0].account.provider,
      accountId: candidates[0].account.id,
      accountLabel: candidates[0].account.label,
      proxyId: lastFailedProxy?.id || null,
      proxyName: lastFailedProxy?.name || (lastFailedSmartIp ? `smart-dns:${lastFailedSmartIp}` : "none"),
      statusCode: lastError instanceof UpstreamHttpError ? lastError.statusCode : 502,
      latencyMs: Date.now() - started,
      usage: { inputTokens: 0, outputTokens: 0, cachedTokens: 0 },
      retries,
      errorMessage: friendlyMessage,
    })
    throw new Error(friendlyMessage)
  }

  async *dispatchChatStream(
    auth: AuthContext,
    req: CanonicalChatRequest,
    protocol: string,
    signal?: AbortSignal,
    onStage?: (stage: { phase: string; label: string; detail?: string }) => void
  ): AsyncGenerator<CanonicalStreamChunk, void, void> {
    const started = Date.now()
    await this.verifyUserCanExecute(auth)
    const candidates = await this.resolveCandidates(auth, req)
    if (candidates.length === 0) {
      throw new Error(formatFriendlyFailureMessage(req.model, []))
    }

    const failedAttempts: Array<{
      accountLabel: string
      provider: string
      resolvedModel: string
      parsed: ParsedUpstreamError
    }> = []
    let lastError: Error = new Error("All candidate accounts failed")
    let retries = 0

    for (let i = 0; i < candidates.length; i++) {
      let { account, resolvedModel } = candidates[i]
      const preCheckAcc = await this.accounts.getById(account.id)
      if (!preCheckAcc || !preCheckAcc.enabled || preCheckAcc.healthStatus === "disabled") {
        this.clearSessionAccountAffinityForAccount(account.id)
        continue
      }
      account = preCheckAcc
      const excludeProxyIds: string[] = []
      let emittedAny = false
      let stopAll = false

      // Proactive pre-flight OAuth refresh (5m safety window, matching Antigravity IDE)
      if (account.authType === "oauth" && account.credentials.refreshToken) {
        if (this.oauth.isTokenExpiringSoon(account, 5 * 60_000)) {
          onStage?.({
            phase: "waiting_api",
            label: `Обновление токена авторизации (${account.label})...`,
            detail: `${resolvedModel} · ${account.label}`,
          })
        }
        const tokenCheck = await this.oauth.ensureFreshAccountToken(account, { minTtlMs: 5 * 60_000 })
        if (tokenCheck.account) {
          account = tokenCheck.account
        } else if (tokenCheck.status === "permanent_revoked") {
          const reason = `Сессия отозвана провайдером (${tokenCheck.error || "invalid_grant"}) — переподключите аккаунт`
          await this.accounts.markAccountIssue(account.id, "expired_401", reason)
          failedAttempts.push({
            accountLabel: account.label,
            provider: account.provider,
            resolvedModel,
            parsed: {
              kind: "auth_401",
              statusCode: 401,
              isModelSpecific: false,
              shortReason: reason,
              rawSummary: reason,
            },
          })
          continue
        }
      }

      let capacityRetries = 0
      let nonCapacityRetries = 0
      let emptyRetries = 0
      let geoPatchRetried = false
      const hasMoreCandidates = i < candidates.length - 1
      const maxCapRetries = hasMoreCandidates ? 1 : 3
      for (let attempt = 0; attempt < 6; attempt++) {
        const attemptStarted = Date.now()
        const liveAccount = await this.accounts.getById(account.id)
        if (!liveAccount || !liveAccount.enabled || liveAccount.healthStatus === "disabled") {
          this.clearSessionAccountAffinityForAccount(account.id)
          failedAttempts.push({
            accountLabel: account.label,
            provider: account.provider,
            resolvedModel,
            parsed: {
              kind: "unknown",
              statusCode: 403,
              isModelSpecific: false,
              shortReason: "Аккаунт выключен",
              rawSummary: "Account disabled",
            },
          })
          break
        }
        account = liveAccount
        const reqGuard = this.trackAccountRequest(account.id, signal)
        try {
          const prevFail = failedAttempts[failedAttempts.length - 1]
          const prevIsSilentGeo = prevFail?.parsed.kind === "geo_block"
          onStage?.({
            phase:
              (i === 0 && attempt === 0) || (emptyRetries === 0 && capacityRetries === 0 && (!prevFail || prevIsSilentGeo))
                ? "waiting_api"
                : "retrying",
            label:
              i === 0 && attempt === 0
                ? "Ожидание ответа от API..."
                : emptyRetries > 0
                  ? `Модель вернула пустой ответ — повтор (${emptyRetries}/2)...`
                  : capacityRetries > 0
                    ? `Повтор запроса после перегрузки серверов модели (${capacityRetries}/${maxCapRetries})...`
                    : prevFail && !prevIsSilentGeo
                      ? `${prevFail.parsed.shortReason} — переключение на ${account.label}...`
                      : "Ожидание ответа от API...",
            detail: `${resolvedModel} · ${account.label}`,
          })
          const ipConstraints = await this.accounts.getSameServiceIpConstraints(account.provider, account.id)
          const avoidProxyIds = ipConstraints.usedProxyIds
          const blockedExitIps = ipConstraints.blockedExitIps
          const blockDirectForSameService = ipConstraints.directUsed
          const preResolvedRouteHolder: { route?: ResolvedRoute } = {}
          const gen = streamUpstreamChat({
            account,
            request: req,
            resolvedModel,
            proxies: this.proxies,
            avoidProxyIds,
            blockedExitIps,
            blockDirectForSameService,
            excludeProxyIds,
            preResolvedRouteHolder,
            signal: reqGuard.signal,
            transformBuiltRequest: this.pluginRuntime
              ? async (built) => {
                  let proxyUrl: string | null = null
                  if (account.proxyMode !== "direct" && account.credentials.pluginManaged) {
                    const preRoute =
                      isGoogleCloudCodeAccount(account)
                        ? await this.proxies
                            .resolveGoogleCleanRoute({
                              preferredProxyMode: account.proxyMode,
                              preferredProxyId: account.proxyId,
                              stickyProxyId: account.quota.stickyProxyId,
                              stickyCountry: account.quota.stickyCountry,
                              strictCountry: Boolean(account.quota.stickyCountryLocked),
                              avoidProxyIds,
                              blockedExitIps,
                              blockDirectForSameService,
                              ownerUserId: account.ownerUserId,
                              excludeProxyIds,
                            })
                            .catch(() => null)
                        : await this.proxies
                            .resolveRoute(built.url, {
                              preferredProxyMode: account.proxyMode,
                              preferredProxyId: account.proxyId,
                              stickyProxyId: account.quota.stickyProxyId,
                              stickyCountry: account.quota.stickyCountry,
                              strictCountry: Boolean(account.quota.stickyCountryLocked),
                              avoidProxyIds,
                              blockedExitIps,
                              blockDirectForSameService,
                              ownerUserId: account.ownerUserId,
                              excludeProxyIds,
                            })
                            .catch(() => null)
                    if (preRoute) preResolvedRouteHolder.route = preRoute
                    proxyUrl = preRoute?.effectiveProxyUrl || null
                  }
                  return await this.pluginRuntime!.runProviderBeforeRequest({
                    auth,
                    provider: account.provider,
                    model: resolvedModel,
                    accountId: account.id,
                    pluginManaged: Boolean(account.credentials.pluginManaged),
                    proxyUrl,
                    ...built,
                  })
                }
              : undefined,
            onUpstreamResponse: this.pluginRuntime
              ? ({ status }) =>
                  this.pluginRuntime!.runProviderAfterResponse({
                    auth,
                    provider: account.provider,
                    model: resolvedModel,
                    accountId: account.id,
                    status,
                  })
              : undefined,
          })

          let usage: CanonicalUsage = { inputTokens: 0, outputTokens: 0, cachedTokens: 0 }
          let proxyId: string | null = null
          let proxyName = "direct"
          let rateLimit: import("./types.js").AccountRateLimitSnapshot | undefined
          let rawFinishReason: string | undefined
          let routeRef: import("../network/proxy-manager.js").ResolvedRoute | undefined
          let firstTokenLatencyMs: number | null = null

          // Hold synthetic pre-output chunks (`meta`, `usage`, `done`) until real model output arrives.
          // If an upstream model emits a completely blank HTTP 200 (0 text, 0 thinking, 0 tool calls —
          // e.g. Gemini Cloud Code PA empty STOP / MALFORMED_FUNCTION_CALL), we catch it BEFORE flushing
          // any SSE bytes and transparently retry so OpenCode / Claude Code / Codex never exit prematurely!
          let pendingMeta: CanonicalStreamChunk | null = null
          let pendingUsage: CanonicalStreamChunk | null = null
          let pendingDone: CanonicalStreamChunk | null = null
          const gatewayToolAcc = new Map<number, { id: string; name: string; argsBuf: string }>()
          let gatewayToolsFlushed = false

          const flushGatewayToolCalls = () => {
            if (gatewayToolsFlushed || !auth.onGatewayToolCall || gatewayToolAcc.size === 0) return
            gatewayToolsFlushed = true
            for (const tc of gatewayToolAcc.values()) {
              if (!tc.id || !tc.name) continue
              let parsedArgs: Record<string, unknown> = {}
              try {
                const p = JSON.parse(tc.argsBuf || "{}")
                if (p && typeof p === "object" && !Array.isArray(p)) {
                  parsedArgs = p as Record<string, unknown>
                }
              } catch {
                parsedArgs = {}
              }
              try {
                auth.onGatewayToolCall({ id: tc.id, name: tc.name, args: parsedArgs })
              } catch {
                // non-fatal telemetry hook
              }
            }
          }

          const isTinyProbe = req.maxTokens !== undefined && req.maxTokens <= 128
          while (true) {
            const next = await gen.next()
            if (next.done) {
              usage = next.value.usage
              proxyId = next.value.route.proxy?.id || null
              proxyName =
                next.value.route.proxy?.name ||
                (next.value.route.smartDnsIp ? `smart-dns:${next.value.route.smartDnsIp}` : "direct")
              rateLimit = next.value.rateLimit
              rawFinishReason = next.value.rawFinishReason
              routeRef = next.value.route
              break
            }
            if (next.value.type === "meta") {
              proxyId = next.value.proxyId
              proxyName = next.value.proxyName
              pendingMeta = next.value
              auth.onRouteResolved?.({
                resolvedModel: next.value.resolvedModel || resolvedModel,
                provider: account.provider,
                accountId: account.id,
                accountLabel: account.label,
                proxyName: proxyName || "direct",
                isTinyProbe,
              })
              continue
            }
            if (next.value.type === "usage") {
              if (emittedAny) {
                yield next.value
              } else {
                pendingUsage = next.value
              }
              continue
            }
            if (next.value.type === "done") {
              if (emittedAny) {
                if (!isTinyProbe) flushGatewayToolCalls()
                yield next.value
              } else {
                pendingDone = next.value
              }
              continue
            }
            if (
              next.value.type === "text" ||
              next.value.type === "thinking" ||
              next.value.type === "tool_call_delta"
            ) {
              if (!emittedAny) {
                emittedAny = true
                firstTokenLatencyMs = Date.now() - attemptStarted
                if (pendingMeta) {
                  yield pendingMeta
                  pendingMeta = null
                }
                if (pendingUsage) {
                  yield pendingUsage
                  pendingUsage = null
                }
              }
              if (!isTinyProbe) {
                if (next.value.type === "thinking" && next.value.delta && auth.onGatewayThinkingDelta) {
                  try {
                    auth.onGatewayThinkingDelta(next.value.delta)
                  } catch {
                    // non-fatal
                  }
                } else if (next.value.type === "tool_call_delta" && auth.onGatewayToolCall) {
                  const idx = Number(next.value.index ?? 0)
                  const cur = gatewayToolAcc.get(idx) || { id: "", name: "", argsBuf: "" }
                  if (next.value.id) cur.id = next.value.id
                  if (next.value.name) cur.name = next.value.name
                  if (typeof next.value.argumentsDelta === "string") cur.argsBuf += next.value.argumentsDelta
                  gatewayToolAcc.set(idx, cur)
                }
              }
            }
            if (emittedAny) {
              yield next.value
            }
          }

          if (signal?.aborted || reqGuard.signal.aborted) {
            throw new Error("Request aborted")
          }
          if (!emittedAny) {
            throw new EmptyUpstreamResponseError(rawFinishReason, usage.inputTokens, routeRef)
          }
          if (!isTinyProbe) flushGatewayToolCalls()
          if (pendingDone) {
            yield pendingDone
            pendingDone = null
          }
          const ttftMs = firstTokenLatencyMs ?? (Date.now() - attemptStarted)
          this.recordAccountLatency(account.id, resolvedModel, ttftMs)
          this.rememberSessionAccountAffinity(req.sessionId, resolvedModel, account.id)

          const streamCost = pricingRegistry.resolveRequestCost({
            modelId: resolvedModel,
            provider: account.provider,
            authType: account.authType,
            usage,
            accountCurrency: account.quota.billing?.balanceCurrency,
            baseUrl: account.credentials.baseUrl,
          })
          auth.onRequestCompleted?.({
            resolvedModel,
            provider: account.provider,
            accountId: account.id,
            accountLabel: account.label,
            proxyName: proxyName || "direct",
            isTinyProbe,
            usage,
            latencyMs: Date.now() - attemptStarted,
            costUsd: streamCost.costUsd,
            costNative: streamCost.costNative,
            costCurrency: streamCost.costCurrency,
            costSource: streamCost.costSource,
            billingMode: isSubscriptionBilling(account.provider, { authType: account.authType }) ? "subscription" : "per_token",
          })
          // Record sticky pin, usage accounting, and TTFT telemetry concurrently so post-done overhead is 1 parallel batch.
          await Promise.allSettled([
            routeRef?.proxy
              ? this.maybePinStickyProxy(account, routeRef.proxy, attemptStarted)
              : Promise.resolve(),
            this.accounts.recordUsage(
              account.id,
              usage.inputTokens + usage.outputTokens,
              resolvedModel,
              streamCost.costUsd,
              rateLimit,
              streamCost.costNative,
              streamCost.costCurrency
            ),
            this.logRequest({
              userId: auth.userId,
              apiKeyId: auth.apiKeyId,
              protocol,
              requestedModel: req.model,
              resolvedModel,
              provider: account.provider,
              accountId: account.id,
              accountLabel: account.label,
              proxyId,
              proxyName,
              statusCode: 200,
              latencyMs: ttftMs,
              usage,
              retries,
            }),
          ])
          return
        } catch (err) {
          lastError = err instanceof Error ? err : new Error(String(err))
          if (reqGuard.wasDisabledAbort()) {
            this.clearSessionAccountAffinityForAccount(account.id)
            if (emittedAny) {
              throw new Error("Аккаунт выключен во время выполнения запроса")
            }
            failedAttempts.push({
              accountLabel: account.label,
              provider: account.provider,
              resolvedModel,
              parsed: {
                kind: "unknown",
                statusCode: 403,
                isModelSpecific: false,
                shortReason: "Аккаунт выключен",
                rawSummary: "Account disabled during request",
              },
            })
            break
          }
          if (signal?.aborted) throw lastError
          if (emittedAny) throw lastError
          retries++
          if (err instanceof EmptyUpstreamResponseError) {
            if (emptyRetries < 2) {
              emptyRetries++
              onStage?.({
                phase: "retrying",
                label: `Модель вернула пустой ответ — повтор (${emptyRetries}/2)...`,
                detail: `${resolvedModel} · ${account.label}`,
              })
              await this.sleepAbortable(700 * emptyRetries, signal)
              continue
            }
            failedAttempts.push({
              accountLabel: account.label,
              provider: account.provider,
              resolvedModel,
              parsed: {
                kind: "upstream_5xx",
                statusCode: 502,
                isModelSpecific: true,
                shortReason: `Модель вернула пустой ответ (0 токенов${err.rawFinishReason ? `, ${err.rawFinishReason}` : ""})`,
                rawSummary: err.message,
              },
            })
            break
          }
          // Transient mid-stream network/proxy disconnect or stall before any content was emitted ->
          // immediately exclude the stalled proxy & bench the stalled Smart-DNS IP, then retry fast!
          const msgLower = lastError.message.toLowerCase()
          const isTransientDrop =
            msgLower === "aborted" ||
            msgLower.includes("premature close") ||
            msgLower.includes("econnreset") ||
            msgLower.includes("socket hang up") ||
            msgLower.includes("other side closed") ||
            msgLower.includes("timeout") ||
            msgLower.includes("stalled") ||
            msgLower.includes("tunnel dead") ||
            msgLower.includes("ping failed")
          if (isTransientDrop && nonCapacityRetries < 2) {
            nonCapacityRetries++
            if (err instanceof RoutedTransportError) {
              if (err.route.smartDnsIp) {
                const fbHost =
                  account.provider === "antigravity" || account.provider === "gemini"
                    ? "daily-cloudcode-pa.googleapis.com"
                    : ""
                if (fbHost) {
                  const fbKey = err.route.carrierSni ? `${fbHost}@carrier:${err.route.carrierSni}` : fbHost
                  this.proxies.smartDns.feedback(fbKey, err.route.smartDnsIp, false, "transport_error")
                }
              }
              if (err.route.proxy) {
                this.proxies.cutProxyTunnels(err.route.proxy)
                if (!excludeProxyIds.includes(err.route.proxy.id)) {
                  excludeProxyIds.push(err.route.proxy.id)
                }
              }
            }
            onStage?.({
              phase: "retrying",
              label: `Переподключение по быстрому маршруту (${nonCapacityRetries}/2)...`,
              detail: `${resolvedModel} · ${account.label}`,
            })
            await this.sleepAbortable(350 * nonCapacityRetries, signal)
            continue
          }
          const hasDifferentModelRemaining = candidates
            .slice(i + 1)
            .some((c) => c.resolvedModel !== resolvedModel)
          const hasDifferentProviderRemaining = candidates
            .slice(i + 1)
            .some((c) => c.account.provider !== account.provider)
          const recovery = await this.handleAccountError(account, resolvedModel, err, excludeProxyIds, auth.userId, {
            capacityRetryCount: capacityRetries,
            geoPatchRetried,
            hasMoreCandidates,
            hasDifferentModelRemaining,
            hasDifferentProviderRemaining,
          })
          if (recovery.retrySameAccount) {
            if (recovery.isGeoPatchRetry) {
              geoPatchRetried = true
              continue
            }
            if (recovery.isCapacityRetry && capacityRetries < maxCapRetries) {
              capacityRetries++
              const waitSec = Math.max(1, Math.round((recovery.retryDelayMs || 1500) / 1000))
              onStage?.({
                phase: "retrying",
                label: `Серверы модели перегружены (capacity 429) — повтор ${capacityRetries}/${maxCapRetries} через ~${waitSec}с...`,
                detail: `${resolvedModel} · ${account.label}`,
              })
              await this.sleepAbortable(recovery.retryDelayMs || 1500, signal)
              continue
            }
            if (!recovery.isCapacityRetry && nonCapacityRetries < 2) {
              nonCapacityRetries++
              if (recovery.refreshedAccount) account = recovery.refreshedAccount
              continue
            }
          }
          this.clearSessionAccountAffinity(req.sessionId, resolvedModel, account.id)
          failedAttempts.push({
            accountLabel: account.label,
            provider: account.provider,
            resolvedModel,
            parsed: recovery.parsed,
          })
          if (recovery.stopRotating) stopAll = true
          break
        } finally {
          reqGuard.release()
        }
      }
      if (stopAll) break
    }

    const friendlyMessage = formatFriendlyFailureMessage(req.model, failedAttempts)
    const lastFailedProxy = lastError instanceof UpstreamHttpError ? lastError.route.proxy : null
    const lastFailedSmartIp = lastError instanceof UpstreamHttpError ? lastError.route.smartDnsIp : null
    await this.logRequest({
      userId: auth.userId,
      apiKeyId: auth.apiKeyId,
      protocol,
      requestedModel: req.model,
      resolvedModel: candidates[0].resolvedModel,
      provider: candidates[0].account.provider,
      accountId: candidates[0].account.id,
      accountLabel: candidates[0].account.label,
      proxyId: lastFailedProxy?.id || null,
      proxyName: lastFailedProxy?.name || (lastFailedSmartIp ? `smart-dns:${lastFailedSmartIp}` : "none"),
      statusCode: lastError instanceof UpstreamHttpError ? lastError.statusCode : 502,
      latencyMs: Date.now() - started,
      usage: { inputTokens: 0, outputTokens: 0, cachedTokens: 0 },
      retries,
      errorMessage: friendlyMessage,
    })
    throw new Error(friendlyMessage)
  }
}
