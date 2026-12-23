import type { AccountQuotaState, QuotaGroup, QuotaWindowLimit } from "./types.js"

/**
 * Remaining quota at or below this percentage is treated as EXHAUSTED everywhere
 * (stats, routing, UI). Providers often report 1% while upstream already rejects requests.
 */
export const EXHAUSTED_QUOTA_THRESHOLD_PCT = 1

export function normalizeRemainingPct(value: unknown): number {
  const n = typeof value === "number" && Number.isFinite(value) ? value : 100
  const clamped = Math.max(0, Math.min(100, n))
  return clamped <= EXHAUSTED_QUOTA_THRESHOLD_PCT ? 0 : clamped
}

function normalizeWindow(w: QuotaWindowLimit): QuotaWindowLimit {
  if (w.unlimited) return w
  const next = normalizeRemainingPct(w.remainingPct)
  return next === w.remainingPct ? w : { ...w, remainingPct: next }
}

/**
 * Effective usable percentage of ONE quota group.
 * When the group has both a 5-hour and a weekly window, the weaker of the two decides
 * (weekly 0% + 5h 100% => 0%); the 5h window stays the primary signal, weekly is a hard cap.
 */
export function effectiveGroupQuotaPct(group: QuotaGroup): number {
  const wins = (group.windows || []).filter((w) => !w.unlimited)
  if (wins.length === 0) return 100
  const five = wins.find((w) => w.id === "5h")
  const weekly = wins.find((w) => w.id === "weekly")
  if (five && weekly) {
    return Math.min(normalizeRemainingPct(five.remainingPct), normalizeRemainingPct(weekly.remainingPct))
  }
  const sum = wins.reduce((s, w) => s + normalizeRemainingPct(w.remainingPct), 0)
  return Math.round(sum / wins.length)
}

/**
 * Collapses all account windows into ONE percentage.
 * Groups that carry a 5-hour window are the primary signal (weekly-only sub-limits such as
 * per-model Sonnet/Opus caps never drag the account figure down); if no group has a 5h window,
 * every group counts.
 */
export function computeOverallQuotaPct(groups: QuotaGroup[] | undefined, fallbackPct = 100): number {
  const list = (groups || []).filter((g) => g && Array.isArray(g.windows) && g.windows.some((w) => !w.unlimited))
  if (list.length === 0) return normalizeRemainingPct(fallbackPct)
  const primary = list.filter((g) => g.windows.some((w) => w.id === "5h"))
  const basis = primary.length > 0 ? primary : list
  const sum = basis.reduce((s, g) => s + effectiveGroupQuotaPct(g), 0)
  return Math.round(sum / basis.length)
}

/**
 * Idempotent normalization applied on every read/write of an account's quota:
 *  - remaining <= 1% becomes 0% (exhausted) for windows, per-model buckets, 5h and weekly figures;
 *  - each model bucket is capped by the weekly window of the group it belongs to;
 *  - overall = min(stored overall, 5h/weekly-combined estimate) so `weekly 0% + 5h 100%` => 0%.
 */
export function normalizeAccountQuotaState(quota: AccountQuotaState): AccountQuotaState {
  const groups = Array.isArray(quota.groups)
    ? quota.groups.map((g) => ({ ...g, windows: (g.windows || []).map(normalizeWindow) }))
    : undefined

  let perModel = quota.perModel
  if (perModel && Object.keys(perModel).length > 0) {
    const next: NonNullable<AccountQuotaState["perModel"]> = {}
    for (const [key, bucket] of Object.entries(perModel)) {
      next[key] = { ...bucket, remainingPct: normalizeRemainingPct(bucket.remainingPct) }
    }
    if (groups) {
      for (const g of groups) {
        const weekly = g.windows.find((w) => w.id === "weekly" && !w.unlimited)
        if (!weekly || !Array.isArray(g.models)) continue
        const cap = weekly.remainingPct
        const wanted = new Set(g.models.map((m) => String(m).toLowerCase()))
        for (const key of Object.keys(next)) {
          if (wanted.has(key.toLowerCase()) && next[key].remainingPct > cap) {
            next[key] = { ...next[key], remainingPct: cap }
          }
        }
      }
    }
    perModel = next
  }

  const fiveHour =
    quota.fiveHourRemainingPct === undefined ? undefined : normalizeRemainingPct(quota.fiveHourRemainingPct)
  const weekly = quota.weeklyRemainingPct === undefined ? undefined : normalizeRemainingPct(quota.weeklyRemainingPct)

  let overall = normalizeRemainingPct(quota.overallRemainingPct)
  if (groups && groups.length > 0) {
    overall = Math.min(overall, computeOverallQuotaPct(groups, overall))
  } else if (fiveHour !== undefined && weekly !== undefined && quota.source === "live_api") {
    overall = Math.min(overall, fiveHour, weekly)
  }

  return {
    ...quota,
    overallRemainingPct: overall,
    ...(fiveHour !== undefined ? { fiveHourRemainingPct: fiveHour } : {}),
    ...(weekly !== undefined ? { weeklyRemainingPct: weekly } : {}),
    ...(groups ? { groups } : {}),
    ...(perModel ? { perModel } : {}),
  }
}
