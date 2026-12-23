import assert from "node:assert/strict"
import test from "node:test"
import {
  computeOverallQuotaPct,
  effectiveGroupQuotaPct,
  normalizeAccountQuotaState,
  normalizeRemainingPct,
} from "../src/providers/quota-utils.js"
import type { AccountQuotaState, QuotaGroup } from "../src/providers/types.js"

const win = (id: string, remainingPct: number) => ({ id, label: id, remainingPct })

test("quota: <=1% counts as exhausted", () => {
  assert.equal(normalizeRemainingPct(1), 0)
  assert.equal(normalizeRemainingPct(0.4), 0)
  assert.equal(normalizeRemainingPct(2), 2)
  assert.equal(normalizeRemainingPct(150), 100)
})

test("quota: weekly 0% + 5h 100% => 0%", () => {
  const g: QuotaGroup = { id: "g", displayName: "g", windows: [win("5h", 100), win("weekly", 0)] }
  assert.equal(effectiveGroupQuotaPct(g), 0)
  assert.equal(computeOverallQuotaPct([g]), 0)
})

test("quota: weekly-only sub-groups do not drag the 5h-based figure", () => {
  const main: QuotaGroup = { id: "m", displayName: "m", windows: [win("5h", 80), win("weekly", 90)] }
  const sonnet: QuotaGroup = { id: "s", displayName: "s", windows: [win("weekly", 0)] }
  assert.equal(computeOverallQuotaPct([main, sonnet]), 80)
  assert.equal(computeOverallQuotaPct([sonnet]), 0)
})

test("quota: normalization is idempotent, zeroes <=1% and keeps windows/models independent", () => {
  const q: AccountQuotaState = {
    overallRemainingPct: 100,
    resetAt: null,
    perModel: { "model-a": { remainingPct: 100 }, "model-b": { remainingPct: 1 } } as never,
    groups: [{ id: "g", displayName: "g", models: ["model-a", "model-b"], windows: [win("5h", 100), win("weekly", 30)] }],
    source: "live_api",
  } as AccountQuotaState
  const once = normalizeAccountQuotaState(q)
  assert.equal(once.overallRemainingPct, 30)
  assert.equal(once.perModel?.["model-a"].remainingPct, 100)
  assert.equal(once.groups?.[0].windows.find((w) => w.id === "5h")?.remainingPct, 100)
  assert.equal(once.perModel?.["model-b"].remainingPct, 0)
  assert.deepEqual(normalizeAccountQuotaState(once), once)
})

test("quota: live 5h/weekly figures without groups are combined", () => {
  const q = {
    overallRemainingPct: 100,
    fiveHourRemainingPct: 100,
    weeklyRemainingPct: 1,
    resetAt: null,
    source: "live_api",
  } as AccountQuotaState
  const n = normalizeAccountQuotaState(q)
  assert.equal(n.weeklyRemainingPct, 0)
  assert.equal(n.overallRemainingPct, 0)
})
