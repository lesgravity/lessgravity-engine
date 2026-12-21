import type { EngineDatabase } from "../db/database.js"
import { parseEffortVariant } from "./antigravity-client.js"
import { parseProviderModelRef, resolveContextWindow, resolveModelPricingPer1M } from "./catalog.js"
import type { CanonicalUsage, CostSource, ProviderId } from "./types.js"

/**
 * API-First Pricing & Multi-Currency FX Engine.
 *
 * Cost resolution hierarchy (highest precision first):
 *   1. Subscription accounts -> $0 marginal cost ("subscription").
 *   2. Direct upstream API response cost (e.g. OpenRouter `usage.cost`, xAI `cost_in_usd_ticks`,
 *      or any OpenAI-compatible relay returning `usage.cost`) -> ("api_response").
 *   3. Live API-discovered per-model pricing (provider `/models` pricing first, then OpenRouter's
 *      public live `/api/v1/models` pricing & context-window catalog cached in PostgreSQL) -> ("api_catalog").
 *   4. Accurate fallback rates with proper cache-read & cache-write discounts -> ("estimated").
 *
 * Currency handling:
 *   - Fetches live FX rates (USD -> CNY / RUB / EUR / GBP) cached in PostgreSQL for 12h with safe fallbacks.
 *   - Converts every request's cost into BOTH `costUsd` (for cross-account aggregation) AND
 *     `costNative` in the account's real billing currency (e.g. CNY for DeepSeek China accounts),
 *     so ¥5 CNY is NEVER displayed or booked as $5 USD!
 */

export interface LiveModelPriceEntry {
  /** USD per 1M prompt (uncached input) tokens */
  inputPer1M: number
  /** USD per 1M completion (output) tokens */
  outputPer1M: number
  /** USD per 1M cache-read tokens (if known) */
  cacheReadPer1M?: number
  /** USD per 1M cache-write tokens (if known) */
  cacheWritePer1M?: number
  /** Real context window reported by the provider API */
  contextWindow?: number
  source: "account_api" | "openrouter_catalog"
}

export interface FxRatesSnapshot {
  base: "USD"
  rates: Record<string, number>
  updatedAt: string
  source: "live_api" | "fallback"
}

export interface ResolvedRequestCost {
  costUsd: number
  costNative: number
  costCurrency: string
  costSource: CostSource
}

const DEFAULT_FX_RATES: Record<string, number> = {
  USD: 1,
  CNY: 7.25,
  RMB: 7.25,
  EUR: 0.92,
  RUB: 90.0,
  GBP: 0.79,
}

const CATALOG_CACHE_TTL_MS = 12 * 3600 * 1000
const FX_CACHE_TTL_MS = 12 * 3600 * 1000
const PRICING_SETTINGS_KEY = "pricing_catalog_v1"
const FX_SETTINGS_KEY = "fx_rates_v1"

function normalizePricingKey(raw: string): string {
  const parsedRef = parseProviderModelRef((raw || "").trim())
  const base = parseEffortVariant(parsedRef.model || (raw || "").trim()).baseId.toLowerCase()
  return base
    .replace(/:free$|:extended$|:thinking$/i, "")
    .replace(/-thinking$/i, "")
    .trim()
}

function stripVendorPrefix(id: string): string {
  const idx = id.indexOf("/")
  return idx >= 0 ? id.slice(idx + 1) : id
}

function normalizeDotHyphen(id: string): string {
  return id.replace(/(\d)\.(\d)/g, "$1-$2")
}

class PricingRegistry {
  private readonly accountRates = new Map<string, LiveModelPriceEntry>()
  private readonly accountContextWindows = new Map<string, number>()
  private readonly catalogRates = new Map<string, LiveModelPriceEntry>()
  private fx: FxRatesSnapshot = {
    base: "USD",
    rates: { ...DEFAULT_FX_RATES },
    updatedAt: new Date(0).toISOString(),
    source: "fallback",
  }
  private catalogUpdatedAt = 0
  private fxUpdatedAt = 0
  private database: EngineDatabase | null = null
  private refreshTimer: ReturnType<typeof setInterval> | null = null
  private catalogRefreshing = false
  private fxRefreshing = false

  async attachDatabase(database: EngineDatabase): Promise<void> {
    this.database = database
    await this.loadCachesFromDb()
  }

  startBackgroundRefresh(): void {
    if (this.refreshTimer) return
    // Kick off non-blocking refresh if caches are stale
    if (Date.now() - this.catalogUpdatedAt > CATALOG_CACHE_TTL_MS) {
      this.refreshOpenRouterCatalog().catch(() => {})
    }
    if (Date.now() - this.fxUpdatedAt > FX_CACHE_TTL_MS) {
      this.refreshFxRates().catch(() => {})
    }
    this.refreshTimer = setInterval(() => {
      if (Date.now() - this.catalogUpdatedAt > CATALOG_CACHE_TTL_MS) {
        this.refreshOpenRouterCatalog().catch(() => {})
      }
      if (Date.now() - this.fxUpdatedAt > FX_CACHE_TTL_MS) {
        this.refreshFxRates().catch(() => {})
      }
    }, 60 * 60 * 1000)
    if (typeof this.refreshTimer.unref === "function") this.refreshTimer.unref()
  }

  stopBackgroundRefresh(): void {
    if (this.refreshTimer) {
      clearInterval(this.refreshTimer)
      this.refreshTimer = null
    }
  }

  private async loadCachesFromDb(): Promise<void> {
    if (!this.database) return
    try {
      const catRow = await this.database.queryOne<{ value_json?: string; updated_at?: string }>(
        "SELECT value_json, updated_at FROM server_settings WHERE key = ?",
        [PRICING_SETTINGS_KEY]
      )
      if (catRow?.value_json) {
        const parsed = JSON.parse(catRow.value_json) as {
          updatedAt?: number
          models?: Record<string, LiveModelPriceEntry>
        }
        if (parsed.models && typeof parsed.models === "object") {
          for (const [k, v] of Object.entries(parsed.models)) {
            if (v && Number.isFinite(v.inputPer1M) && Number.isFinite(v.outputPer1M)) {
              this.catalogRates.set(k, v)
            }
          }
          this.catalogUpdatedAt = Number(parsed.updatedAt || 0)
        }
      }
    } catch {
      // ignore corrupt cache
    }
    try {
      const fxRow = await this.database.queryOne<{ value_json?: string }>(
        "SELECT value_json FROM server_settings WHERE key = ?",
        [FX_SETTINGS_KEY]
      )
      if (fxRow?.value_json) {
        const parsed = JSON.parse(fxRow.value_json) as FxRatesSnapshot
        if (parsed?.rates && typeof parsed.rates === "object") {
          this.fx = {
            base: "USD",
            rates: { ...DEFAULT_FX_RATES, ...parsed.rates, USD: 1 },
            updatedAt: parsed.updatedAt || new Date().toISOString(),
            source: parsed.source || "live_api",
          }
          this.fxUpdatedAt = Date.parse(this.fx.updatedAt) || 0
        }
      }
    } catch {
      // ignore corrupt cache
    }
  }

  private saveSetting(key: string, payload: unknown): void {
    if (!this.database) return
    const now = new Date().toISOString()
    this.database
      .execute(
        `INSERT INTO server_settings (key, value_json, updated_at)
         VALUES (?, ?, ?)
         ON CONFLICT (key) DO UPDATE SET value_json = excluded.value_json, updated_at = excluded.updated_at`,
        [key, JSON.stringify(payload), now]
      )
      .catch(() => {})
  }

  /** Register per-model pricing discovered directly from an account's `/models` API response. */
  registerAccountModelPrice(
    provider: ProviderId,
    modelId: string,
    entry: Omit<LiveModelPriceEntry, "source">
  ): void {
    if (!Number.isFinite(entry.inputPer1M) || !Number.isFinite(entry.outputPer1M)) return
    if (entry.inputPer1M < 0 || entry.outputPer1M < 0) return
    const norm = normalizePricingKey(modelId)
    if (!norm) return
    const record: LiveModelPriceEntry = { ...entry, source: "account_api" }
    this.accountRates.set(`${provider}::${norm}`, record)
    const stripped = stripVendorPrefix(norm)
    if (stripped !== norm) {
      this.accountRates.set(`${provider}::${stripped}`, record)
    }
    if (entry.contextWindow && entry.contextWindow >= 4_096) {
      this.registerAccountModelContextWindow(provider, modelId, entry.contextWindow)
    }
  }

  /**
   * Register a live model context window discovered directly from `/v1/models` (e.g. llama.cpp
   * `meta.n_ctx`, vLLM `max_model_len`, LM Studio / OpenRouter `context_length`) even when the
   * server does not publish pricing metadata.
   */
  registerAccountModelContextWindow(
    provider: ProviderId,
    modelId: string,
    contextWindow: number
  ): void {
    const ctx = Math.round(Number(contextWindow))
    if (!Number.isFinite(ctx) || ctx < 1_024) return
    const norm = normalizePricingKey(modelId)
    if (!norm) return
    const stripped = stripVendorPrefix(norm)
    const dashed = normalizeDotHyphen(stripped)
    this.accountContextWindows.set(`${provider}::${norm}`, ctx)
    this.accountContextWindows.set(`*::${norm}`, ctx)
    if (stripped !== norm) {
      this.accountContextWindows.set(`${provider}::${stripped}`, ctx)
      this.accountContextWindows.set(`*::${stripped}`, ctx)
    }
    if (dashed !== stripped) {
      this.accountContextWindows.set(`${provider}::${dashed}`, ctx)
      this.accountContextWindows.set(`*::${dashed}`, ctx)
    }
  }

  /** Pull live official model prices & context windows from OpenRouter's public `/api/v1/models` endpoint. */
  async refreshOpenRouterCatalog(fetcher: typeof fetch = fetch): Promise<number> {
    if (this.catalogRefreshing) return this.catalogRates.size
    this.catalogRefreshing = true
    try {
      const res = await fetcher("https://openrouter.ai/api/v1/models", {
        method: "GET",
        headers: { Accept: "application/json" },
        signal: AbortSignal.timeout(10_000),
      })
      if (!res.ok) return this.catalogRates.size
      const json = (await res.json()) as {
        data?: Array<{
          id?: string
          context_length?: number
          pricing?: {
            prompt?: string | number
            completion?: string | number
            input_cache_read?: string | number
            input_cache_write?: string | number
          }
        }>
      }
      const list = Array.isArray(json.data) ? json.data : []
      let added = 0
      const serialized: Record<string, LiveModelPriceEntry> = {}
      for (const m of list) {
        const rawId = typeof m.id === "string" ? m.id.trim() : ""
        if (!rawId || rawId.endsWith(":free")) continue
        const pIn = Number(m.pricing?.prompt)
        const pOut = Number(m.pricing?.completion)
        if (!Number.isFinite(pIn) || !Number.isFinite(pOut) || pIn < 0 || pOut < 0) continue
        const pCacheRead = Number(m.pricing?.input_cache_read)
        const pCacheWrite = Number(m.pricing?.input_cache_write)
        const ctx = Number(m.context_length)
        const entry: LiveModelPriceEntry = {
          inputPer1M: Number((pIn * 1_000_000).toFixed(6)),
          outputPer1M: Number((pOut * 1_000_000).toFixed(6)),
          ...(Number.isFinite(pCacheRead) && pCacheRead >= 0
            ? { cacheReadPer1M: Number((pCacheRead * 1_000_000).toFixed(6)) }
            : {}),
          ...(Number.isFinite(pCacheWrite) && pCacheWrite >= 0
            ? { cacheWritePer1M: Number((pCacheWrite * 1_000_000).toFixed(6)) }
            : {}),
          ...(Number.isFinite(ctx) && ctx >= 4_096 ? { contextWindow: Math.round(ctx) } : {}),
          source: "openrouter_catalog",
        }
        const normFull = normalizePricingKey(rawId)
        const normShort = stripVendorPrefix(normFull)
        const normDash = normalizeDotHyphen(normShort)
        this.catalogRates.set(normFull, entry)
        serialized[normFull] = entry
        if (!this.catalogRates.has(normShort)) {
          this.catalogRates.set(normShort, entry)
          serialized[normShort] = entry
        }
        if (normDash !== normShort && !this.catalogRates.has(normDash)) {
          this.catalogRates.set(normDash, entry)
          serialized[normDash] = entry
        }
        added++
      }
      if (added > 0) {
        this.catalogUpdatedAt = Date.now()
        this.saveSetting(PRICING_SETTINGS_KEY, { updatedAt: this.catalogUpdatedAt, models: serialized })
      }
      return added
    } catch {
      return this.catalogRates.size
    } finally {
      this.catalogRefreshing = false
    }
  }

  /** Pull live USD -> CNY / RUB / EUR / GBP exchange rates (no API key needed). */
  async refreshFxRates(fetcher: typeof fetch = fetch): Promise<FxRatesSnapshot> {
    if (this.fxRefreshing) return this.fx
    this.fxRefreshing = true
    try {
      const res = await fetcher("https://open.er-api.com/v6/latest/USD", {
        method: "GET",
        headers: { Accept: "application/json" },
        signal: AbortSignal.timeout(8_000),
      })
      if (!res.ok) return this.fx
      const json = (await res.json()) as {
        result?: string
        rates?: Record<string, number>
      }
      if (json.rates && typeof json.rates === "object") {
        const picked: Record<string, number> = { ...DEFAULT_FX_RATES }
        for (const cur of ["USD", "CNY", "EUR", "RUB", "GBP"]) {
          const val = Number(json.rates[cur])
          if (Number.isFinite(val) && val > 0) picked[cur] = Number(val.toFixed(4))
        }
        picked.USD = 1
        picked.RMB = picked.CNY
        this.fx = {
          base: "USD",
          rates: picked,
          updatedAt: new Date().toISOString(),
          source: "live_api",
        }
        this.fxUpdatedAt = Date.now()
        this.saveSetting(FX_SETTINGS_KEY, this.fx)
      }
      return this.fx
    } catch {
      return this.fx
    } finally {
      this.fxRefreshing = false
    }
  }

  setFxRatesForTest(rates: Record<string, number>): void {
    this.fx = {
      base: "USD",
      rates: { ...DEFAULT_FX_RATES, ...rates, USD: 1 },
      updatedAt: new Date().toISOString(),
      source: "live_api",
    }
  }

  getFxRates(): FxRatesSnapshot {
    return {
      ...this.fx,
      rates: { ...this.fx.rates },
    }
  }

  /** Convert an amount between any two supported currencies (e.g. CNY -> USD, USD -> RUB). */
  convertCurrency(amount: number, fromCurrency: string, toCurrency: string): number {
    if (!Number.isFinite(amount) || amount === 0) return 0
    const from = (fromCurrency || "USD").toUpperCase() === "RMB" ? "CNY" : (fromCurrency || "USD").toUpperCase()
    const to = (toCurrency || "USD").toUpperCase() === "RMB" ? "CNY" : (toCurrency || "USD").toUpperCase()
    if (from === to) return amount
    const fromRate = this.fx.rates[from] || 1
    const toRate = this.fx.rates[to] || 1
    const inUsd = amount / fromRate
    return inUsd * toRate
  }

  /** Lookup live API pricing (and real context window) for a model. */
  lookupLiveModelPrice(modelId: string, provider?: ProviderId): LiveModelPriceEntry | null {
    const norm = normalizePricingKey(modelId)
    if (!norm) return null
    const stripped = stripVendorPrefix(norm)
    const dashed = normalizeDotHyphen(stripped)

    if (provider) {
      const exactAcc =
        this.accountRates.get(`${provider}::${norm}`) ||
        this.accountRates.get(`${provider}::${stripped}`) ||
        this.accountRates.get(`${provider}::${dashed}`)
      if (exactAcc) return exactAcc
    }

    // Try vendor-prefixed catalog keys first for precision
    const vendorMap: Partial<Record<ProviderId, string>> = {
      deepseek: "deepseek",
      openai: "openai",
      codex: "openai",
      anthropic: "anthropic",
      claude: "anthropic",
      gemini: "google",
      antigravity: "google",
      xai: "x-ai",
      kimi: "moonshotai",
      glm: "z-ai",
      zcode: "z-ai",
    }
    const vendor = provider ? vendorMap[provider] : undefined
    const candidates = [
      norm,
      ...(vendor ? [`${vendor}/${stripped}`, `${vendor}/${dashed}`] : []),
      stripped,
      dashed,
    ]
    for (const key of candidates) {
      const found = this.catalogRates.get(key)
      if (found) return found
    }
    return null
  }

  /** Live API-discovered context window if available (falls back cleanly to catalog heuristic). */
  lookupLiveContextWindow(modelId: string, provider?: ProviderId): number | null {
    const norm = normalizePricingKey(modelId)
    if (norm) {
      const stripped = stripVendorPrefix(norm)
      const dashed = normalizeDotHyphen(stripped)
      if (provider) {
        const provHit =
          this.accountContextWindows.get(`${provider}::${norm}`) ??
          this.accountContextWindows.get(`${provider}::${stripped}`) ??
          this.accountContextWindows.get(`${provider}::${dashed}`)
        if (provHit && provHit >= 1_024) return provHit
      }
      const anyHit =
        this.accountContextWindows.get(`*::${norm}`) ??
        this.accountContextWindows.get(`*::${stripped}`) ??
        this.accountContextWindows.get(`*::${dashed}`)
      if (anyHit && anyHit >= 1_024) return anyHit
    }
    const found = this.lookupLiveModelPrice(modelId, provider)
    return found?.contextWindow && found.contextWindow >= 4_096 ? found.contextWindow : null
  }

  /**
   * Computes API-equivalent request cost in BOTH USD and the account's native billing currency
   * for ALL models regardless of whether the account is a subscription, PAYG API, or local/custom endpoint.
   *
   * Priority:
   *  1. Direct upstream reported cost (`usage.reportedCostUsd` / `usage.reportedCostNative`)
   *  2. Live API catalog (`account_api` / `openrouter_catalog`) with exact cache-read & cache-write rates
   *  3. Fallback per-model table with accurate cache-read discounts
   */
  resolveRequestCost(params: {
    modelId: string
    provider: ProviderId
    authType?: string | null
    usage: CanonicalUsage
    accountCurrency?: string | null
    baseUrl?: string | null
  }): ResolvedRequestCost {
    const currency = ((params.accountCurrency || "USD").toUpperCase() === "RMB"
      ? "CNY"
      : (params.accountCurrency || "USD").toUpperCase())

    const u = params.usage
    // 1. Direct exact cost reported by upstream API response (OpenRouter, xAI, compatible relays)
    if (typeof u.reportedCostNative === "number" && Number.isFinite(u.reportedCostNative) && u.reportedCostNative >= 0) {
      const repCur = (u.reportedCostCurrency || "USD").toUpperCase()
      const usd = this.convertCurrency(u.reportedCostNative, repCur, "USD")
      const native = repCur === currency ? u.reportedCostNative : this.convertCurrency(usd, "USD", currency)
      return {
        costUsd: Number(usd.toFixed(6)),
        costNative: Number(native.toFixed(6)),
        costCurrency: currency,
        costSource: "api_response",
      }
    }
    if (typeof u.reportedCostUsd === "number" && Number.isFinite(u.reportedCostUsd) && u.reportedCostUsd >= 0) {
      const usd = u.reportedCostUsd
      const native = this.convertCurrency(usd, "USD", currency)
      return {
        costUsd: Number(usd.toFixed(6)),
        costNative: Number(native.toFixed(6)),
        costCurrency: currency,
        costSource: "api_response",
      }
    }

    const safeIn = Math.max(0, Number(u.inputTokens) || 0)
    const safeOut = Math.max(0, Number(u.outputTokens) || 0)
    const safeCached = Math.max(0, Math.min(safeIn, Number(u.cachedTokens) || 0))
    const safeCacheWrite = Math.max(0, Math.min(safeIn - safeCached, Number(u.cacheWriteTokens) || 0))
    const uncachedIn = Math.max(0, safeIn - safeCached - safeCacheWrite)

    if (safeIn === 0 && safeOut === 0) {
      return { costUsd: 0, costNative: 0, costCurrency: currency, costSource: "estimated" }
    }

    // 2. Live API model pricing catalog (account /models pricing or OpenRouter live catalog)
    const live = this.lookupLiveModelPrice(params.modelId, params.provider)
    if (live) {
      const fallbackRate = resolveModelPricingPer1M(params.modelId, params.provider)
      const defaultCacheRatio =
        fallbackRate.cachedRatio ??
        (params.provider === "deepseek" || params.provider === "anthropic" || params.provider === "claude"
          ? 0.1
          : 0.25)
      const cacheReadRate = live.cacheReadPer1M ?? live.inputPer1M * defaultCacheRatio
      const cacheWriteRate = live.cacheWritePer1M ?? live.inputPer1M * 1.25

      let usd =
        (uncachedIn * live.inputPer1M +
          safeCached * cacheReadRate +
          safeCacheWrite * cacheWriteRate +
          safeOut * live.outputPer1M) /
        1_000_000

      // DeepSeek official off-peak 50% discount (UTC 16:30–00:30) when calling DeepSeek direct API
      if (params.provider === "deepseek" && isDeepSeekOffPeakUtc()) {
        usd *= 0.5
      }

      const native = this.convertCurrency(usd, "USD", currency)
      return {
        costUsd: Number(usd.toFixed(6)),
        costNative: Number(native.toFixed(6)),
        costCurrency: currency,
        costSource: "api_catalog",
      }
    }

    // 3. Fallback pricing table with accurate cache-read ratios (DeepSeek 10%, Claude 10%, OpenAI 50%/25%)
    const fallback = resolveModelPricingPer1M(params.modelId, params.provider)
    const cacheRatio =
      fallback.cachedRatio ??
      (params.provider === "deepseek" ? 0.1 : params.provider === "anthropic" ? 0.1 : 0.25)
    let usd =
      (uncachedIn * fallback.input +
        safeCached * fallback.input * cacheRatio +
        safeCacheWrite * fallback.input * 1.25 +
        safeOut * fallback.output) /
      1_000_000

    if (params.provider === "deepseek" && isDeepSeekOffPeakUtc()) {
      usd *= 0.5
    }

    const native = this.convertCurrency(usd, "USD", currency)
    return {
      costUsd: Number(usd.toFixed(6)),
      costNative: Number(native.toFixed(6)),
      costCurrency: currency,
      costSource: "estimated",
    }
  }
}

function isDeepSeekOffPeakUtc(now = new Date()): boolean {
  const mins = now.getUTCHours() * 60 + now.getUTCMinutes()
  // DeepSeek off-peak window: 16:30 UTC to 00:30 UTC
  return mins >= 16 * 60 + 30 || mins < 30
}

export const pricingRegistry = new PricingRegistry()

export function resolveEffectiveContextWindow(modelId?: string | null, provider?: ProviderId): number {
  const raw = (modelId || "").trim()
  if (raw && raw !== "auto") {
    const parsedRef = parseProviderModelRef(raw)
    const effectiveModel = parsedRef.model || raw
    const effectiveProvider = parsedRef.provider || provider
    const live = pricingRegistry.lookupLiveContextWindow(effectiveModel, effectiveProvider)
    if (live) return live
    return resolveContextWindow(effectiveModel, effectiveProvider)
  }
  return resolveContextWindow(modelId, provider)
}
