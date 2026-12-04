import type { AccountQuotaState, AccountTier, QuotaWindowLimit } from "./types.js"

/**
 * Pure parser for GitHub Copilot's `/copilot_internal/user` payload.
 *
 * Handles all known response formats returned across Free / Student / Pro / Pro+ / Business /
 * Enterprise plans (both modern `quota_snapshots` with AI Credits / premium_interactions and
 * legacy/free `monthly_quotas` + `limited_user_quotas`), without ever inverting exhausted `0/N`
 * pools into `N/N` or inflating included credits with paid overage budgets.
 */

export interface CopilotQuotaSnapshotRaw {
  percent_remaining?: number | null
  percent_used?: number | null
  unlimited?: boolean
  entitlement?: number | null
  remaining?: number | null
  quota_remaining?: number | null
  credits_remaining?: number | null
  credits_used?: number | null
  used?: number | null
  quota_used?: number | null
  consumed?: number | null
  overage_count?: number | null
  overage_entitlement?: number | null
  overage_permitted?: boolean
  has_quota?: boolean
  token_based_billing?: boolean
}

export interface CopilotUserResponseRaw {
  copilot_plan?: string
  access_type_sku?: string
  token_based_billing?: boolean
  quota_reset_date_utc?: string | null
  quota_reset_date?: string | null
  limited_user_reset_date?: string | null
  quota_snapshots?: Record<string, CopilotQuotaSnapshotRaw | null | undefined>
  monthly_quotas?: Record<string, number | null | undefined>
  limited_user_quotas?: Record<string, number | null | undefined>
}

export interface ParsedCopilotQuota {
  tier?: AccountTier
  subscriptionName?: string
  windows: QuotaWindowLimit[]
  overallRemainingPct: number | null
  credits?: NonNullable<AccountQuotaState["credits"]>
  creditsExhausted: boolean
  resetAt: string | null
}

function clampPct(v: number): number {
  if (!Number.isFinite(v)) return 0
  return Math.max(0, Math.min(100, Math.round(v)))
}

function firstFiniteNumber(values: Array<number | null | undefined>): number | undefined {
  for (const v of values) {
    if (typeof v === "number" && Number.isFinite(v)) return v
  }
  return undefined
}

function labelForKey(key: string, isCredits: boolean): string {
  const k = key.toLowerCase()
  if (k === "premium_interactions" || k === "ai_credits" || k === "credits") {
    return isCredits ? "AI кредиты" : "Premium запросы"
  }
  if (k === "chat") return "Чат"
  if (k === "completions") return "Автодополнение"
  return key
}

export function parseCopilotUserQuota(cu: CopilotUserResponseRaw): ParsedCopilotQuota {
  const plan = String(cu.copilot_plan || "").toLowerCase()
  const sku = String(cu.access_type_sku || "").toLowerCase()

  let tier: AccountTier | undefined
  let subscriptionName: string | undefined
  if (sku.includes("educational") || sku.includes("student")) {
    tier = "pro"
    subscriptionName = "Copilot Student"
  } else if (plan.includes("enterprise")) {
    tier = "team"
    subscriptionName = "Copilot Enterprise"
  } else if (plan.includes("business")) {
    tier = "team"
    subscriptionName = "Copilot Business"
  } else if (plan.includes("pro_plus") || plan.includes("pro+") || sku.includes("pro_plus")) {
    tier = "ultra"
    subscriptionName = "Copilot Pro+"
  } else if (plan.includes("free") || sku.includes("free")) {
    tier = "free"
    subscriptionName = "Copilot Free"
  } else if (plan.includes("individual") || plan.includes("pro")) {
    tier = "pro"
    subscriptionName = "Copilot Pro"
  }

  const resetAt = cu.quota_reset_date_utc || cu.quota_reset_date || cu.limited_user_reset_date || null
  const windows: QuotaWindowLimit[] = []
  let credits: NonNullable<AccountQuotaState["credits"]> | undefined
  const seenKeys = new Set<string>()

  // 1. Modern `quota_snapshots`
  if (cu.quota_snapshots && typeof cu.quota_snapshots === "object") {
    for (const [k, snap] of Object.entries(cu.quota_snapshots)) {
      if (!snap || typeof snap !== "object") continue
      seenKeys.add(k)

      const unlimited = Boolean(snap.unlimited)
      const entitlementRaw = firstFiniteNumber([snap.entitlement]) ?? 0
      const reportedRemaining = firstFiniteNumber([
        snap.quota_remaining,
        snap.remaining,
        snap.credits_remaining,
      ])
      const reportedUsed = firstFiniteNumber([
        snap.credits_used,
        snap.used,
        snap.quota_used,
        snap.consumed,
      ])
      const reportedPctRem = firstFiniteNumber([
        snap.percent_remaining,
        typeof snap.percent_used === "number" && Number.isFinite(snap.percent_used)
          ? 100 - snap.percent_used
          : undefined,
      ])
      const overageCount = firstFiniteNumber([snap.overage_count]) ?? 0
      const tokenBased = Boolean(snap.token_based_billing || cu.token_based_billing)
      const metered = !unlimited && (entitlementRaw > 0 || tokenBased || reportedRemaining !== undefined || reportedUsed !== undefined)
      const hasQuota = snap.has_quota !== false

      if (!unlimited && !metered && reportedPctRem === undefined) continue

      let remaining = 0
      let used = 0
      let limit = 0
      let remainingPct = 0

      if (unlimited) {
        remainingPct = 100
      } else {
        // Determine authoritative exhaustion signals first so we NEVER report 200/200 when exhausted!
        const explicitlyExhausted =
          !hasQuota ||
          overageCount > 0 ||
          (reportedRemaining !== undefined && reportedRemaining <= 0) ||
          (reportedPctRem !== undefined && reportedPctRem <= 0) ||
          (entitlementRaw > 0 && reportedUsed !== undefined && reportedUsed >= entitlementRaw)

        if (explicitlyExhausted) {
          remaining = 0
          limit = Math.max(entitlementRaw, reportedUsed ?? 0)
          const rawNegativeOver = reportedRemaining !== undefined && reportedRemaining < 0 ? Math.abs(reportedRemaining) : 0
          used = Math.max(limit, reportedUsed ?? limit + overageCount + rawNegativeOver)
          remainingPct = 0
        } else {
          // Derive remaining with strict priority:
          // 1) Explicit remaining field (cross-checked against entitlement - used when both exist)
          // 2) entitlement - reportedUsed
          // 3) entitlement * (percent_remaining / 100)  <-- CRITICAL: never default to 100% when percent_remaining is given!
          // 4) Fallback to entitlement only if no usage/percent signals exist at all
          if (reportedRemaining !== undefined) {
            remaining = Math.max(0, reportedRemaining)
            if (entitlementRaw > 0 && reportedUsed !== undefined) {
              const fromUsed = Math.max(0, entitlementRaw - reportedUsed)
              // If remaining contradicts explicit used (e.g. stale remaining == entitlement), trust the lower truthful bound
              if (reportedUsed > 0 && remaining === entitlementRaw) {
                remaining = fromUsed
              }
            }
          } else if (reportedUsed !== undefined && entitlementRaw > 0) {
            remaining = Math.max(0, entitlementRaw - reportedUsed)
          } else if (reportedPctRem !== undefined && entitlementRaw > 0) {
            remaining = Math.max(0, Math.round((entitlementRaw * clampPct(reportedPctRem)) / 100))
          } else {
            remaining = Math.max(0, entitlementRaw)
          }

          used =
            reportedUsed !== undefined
              ? Math.max(0, reportedUsed)
              : entitlementRaw > 0
                ? Math.max(0, entitlementRaw - remaining)
                : 0

          limit = metered ? Math.max(entitlementRaw, remaining + used, remaining) : 0

          if (reportedPctRem !== undefined && limit <= 0) {
            remainingPct = clampPct(reportedPctRem)
          } else if (limit > 0) {
            const calcPct = clampPct((remaining / limit) * 100)
            // If GitHub explicitly reports percent_remaining and remaining was derived, keep them consistent
            remainingPct =
              reportedPctRem !== undefined && Math.abs(calcPct - clampPct(reportedPctRem)) > 2 && reportedRemaining === undefined
                ? clampPct(reportedPctRem)
                : calcPct
          } else {
            remainingPct = 0
          }
        }
      }

      const isCreditsKey =
        k === "premium_interactions" || k === "ai_credits" || k === "credits"
      const unit = isCreditsKey && (tokenBased || entitlementRaw > 0) ? "AI credits" : undefined

      windows.push({
        id: k,
        label: labelForKey(k, Boolean(unit)),
        remainingPct,
        resetAt,
        unlimited,
        ...(metered && limit > 0
          ? {
              used: Math.round(used * 100) / 100,
              remaining: Math.round(remaining * 100) / 100,
              limit: Math.round(limit * 100) / 100,
              ...(unit ? { unit } : {}),
            }
          : {}),
      })

      if (isCreditsKey && metered && limit > 0) {
        // NEVER add paid overage_entitlement onto included remaining credits!
        credits = {
          unit: "AI credits",
          limit: Math.round(limit * 100) / 100,
          remaining: Math.round(remaining * 100) / 100,
          used: Math.round(used * 100) / 100,
          unlimited: false,
          resetAt,
        }
      }
    }
  }

  // 2. Fallback / supplement: Free & limited plans using `monthly_quotas` + `limited_user_quotas`
  if (cu.monthly_quotas && typeof cu.monthly_quotas === "object") {
    const remMap = cu.limited_user_quotas && typeof cu.limited_user_quotas === "object" ? cu.limited_user_quotas : {}
    for (const [k, rawLimit] of Object.entries(cu.monthly_quotas)) {
      if (seenKeys.has(k)) continue
      if (typeof rawLimit !== "number" || !Number.isFinite(rawLimit) || rawLimit <= 0) continue
      const remRaw = remMap[k]
      const remaining =
        typeof remRaw === "number" && Number.isFinite(remRaw) ? Math.max(0, remRaw) : 0
      const used = Math.max(0, rawLimit - remaining)
      const remainingPct = clampPct((remaining / rawLimit) * 100)
      const isCreditsKey = k === "premium_interactions" || k === "ai_credits" || k === "credits"
      const isPrimaryChatQuota = isCreditsKey || k === "chat"
      windows.push({
        id: k,
        label: labelForKey(k, isCreditsKey),
        remainingPct,
        resetAt,
        unlimited: false,
        used,
        remaining,
        limit: rawLimit,
        ...(isCreditsKey ? { unit: "AI credits" } : {}),
      })
      if (isPrimaryChatQuota && !credits) {
        credits = {
          unit: isCreditsKey ? "AI credits" : "chat requests",
          limit: rawLimit,
          remaining,
          used,
          unlimited: false,
          resetAt,
        }
      }
    }
  }

  let overallRemainingPct: number | null = null
  if (windows.length > 0) {
    const limitedWins = windows.filter((w) => !w.unlimited)
    const basis = limitedWins.length > 0 ? limitedWins : windows
    overallRemainingPct = Math.min(...basis.map((x) => x.remainingPct))
  }

  const creditsExhausted = Boolean(
    credits && !credits.unlimited && (credits.remaining <= 0 || (credits.limit > 0 && credits.used >= credits.limit))
  )

  return {
    tier,
    subscriptionName,
    windows,
    overallRemainingPct,
    credits,
    creditsExhausted,
    resetAt,
  }
}
