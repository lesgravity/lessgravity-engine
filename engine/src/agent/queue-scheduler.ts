import type { EngineDatabase } from "../db/database.js"
import type { EngineEvent, EventBus } from "../events/bus.js"
import type { AccountManager } from "../providers/accounts.js"
import type { QueuedSessionMessage } from "../providers/types.js"
import type { AuthService } from "../security/auth.js"
import type { PcBridgeHub } from "./pc-bridge.js"
import type { AgentSessionRunner } from "./runner.js"

interface ParsedCronField {
  any: boolean
  values: Set<number>
}

interface ParsedCron {
  minute: ParsedCronField
  hour: ParsedCronField
  dom: ParsedCronField
  month: ParsedCronField
  dow: ParsedCronField
}

function parseCronField(raw: string, min: number, max: number, normalizeDow = false): ParsedCronField {
  const s = raw.trim()
  if (!s) throw new Error("Empty cron field")
  if (s === "*") {
    const values = new Set<number>()
    for (let v = min; v <= max; v++) values.add(v)
    return { any: true, values }
  }
  const values = new Set<number>()
  for (const part of s.split(",")) {
    const p = part.trim()
    if (!p) throw new Error(`Invalid cron segment: "${part}"`)
    const [rangePart, stepPart] = p.split("/")
    const step = stepPart !== undefined ? Number(stepPart) : 1
    if (!Number.isInteger(step) || step <= 0) throw new Error(`Invalid cron step: "${p}"`)

    let start = min
    let end = max
    if (rangePart === "*") {
      start = min
      end = max
    } else if (rangePart.includes("-")) {
      const [aStr, bStr] = rangePart.split("-")
      start = Number(aStr)
      end = Number(bStr)
      if (!Number.isInteger(start) || !Number.isInteger(end) || start > end) {
        throw new Error(`Invalid cron range: "${p}"`)
      }
    } else {
      const single = Number(rangePart)
      if (!Number.isInteger(single)) throw new Error(`Invalid cron value: "${p}"`)
      start = single
      end = stepPart !== undefined ? max : single
    }

    for (let v = start; v <= end; v += step) {
      let norm = v
      if (normalizeDow && norm === 7) norm = 0
      if (norm < min || norm > max) throw new Error(`Cron value out of range [${min}-${max}]: ${v}`)
      values.add(norm)
    }
  }
  if (values.size === 0) throw new Error(`Empty cron field: "${raw}"`)
  return { any: false, values }
}

export function parseCronExpr(expr: string): ParsedCron {
  const parts = String(expr || "").trim().split(/\s+/)
  if (parts.length !== 5) {
    throw new Error("Cron expression must have 5 fields: minute hour day-of-month month day-of-week")
  }
  return {
    minute: parseCronField(parts[0], 0, 59),
    hour: parseCronField(parts[1], 0, 23),
    dom: parseCronField(parts[2], 1, 31),
    month: parseCronField(parts[3], 1, 12),
    dow: parseCronField(parts[4], 0, 7, true),
  }
}

export function computeNextCronDate(expr: string, fromDate: Date = new Date()): Date | null {
  const parsed = parseCronExpr(expr)
  // Start checking from the next whole minute
  const d = new Date(fromDate.getTime())
  d.setSeconds(0, 0)
  d.setMinutes(d.getMinutes() + 1)

  // Search up to 366 days ahead (~527,040 minutes max, fast-jumping months/days/hours)
  const limitTs = fromDate.getTime() + 366 * 24 * 60 * 60 * 1000
  while (d.getTime() <= limitTs) {
    if (!parsed.month.values.has(d.getMonth() + 1)) {
      d.setMonth(d.getMonth() + 1, 1)
      d.setHours(0, 0, 0, 0)
      continue
    }
    const domMatch = parsed.dom.values.has(d.getDate())
    const dowMatch = parsed.dow.values.has(d.getDay())
    const dayMatches =
      parsed.dom.any && parsed.dow.any
        ? true
        : parsed.dom.any
          ? dowMatch
          : parsed.dow.any
            ? domMatch
            : domMatch || dowMatch
    if (!dayMatches) {
      d.setDate(d.getDate() + 1)
      d.setHours(0, 0, 0, 0)
      continue
    }
    if (!parsed.hour.values.has(d.getHours())) {
      d.setHours(d.getHours() + 1, 0, 0, 0)
      continue
    }
    if (!parsed.minute.values.has(d.getMinutes())) {
      d.setMinutes(d.getMinutes() + 1, 0, 0)
      continue
    }
    return new Date(d.getTime())
  }
  return null
}

/**
 * Ultra-lightweight event & schedule evaluator for queued session messages with `.trigger`.
 * Maintains an in-memory set of sessionIds that currently hold armed triggers so idle systems
 * perform ZERO DB scans (RPi4-friendly), while reacting instantaneously to EventBus events
 * (`account.updated`, `pc_bridge.status`, `session.status`) plus a 15s clock tick for timers/cron.
 */
export class QueueTriggerScheduler {
  private readonly trackedSessions = new Set<string>()
  private readonly firingKeys = new Set<string>()
  private timer: ReturnType<typeof setInterval> | null = null
  private unsubBus: (() => void) | null = null
  private stopped = false

  constructor(
    private readonly database: EngineDatabase,
    private readonly bus: EventBus,
    private readonly sessions: AgentSessionRunner,
    private readonly accounts: AccountManager,
    private readonly pcBridge: PcBridgeHub,
    private readonly authService: AuthService
  ) {}

  async start(tickMs = 15_000): Promise<void> {
    this.stopped = false
    await this.hydrateTrackedSessions()

    this.unsubBus = this.bus.subscribe((event) => {
      void this.handleEvent(event)
    })

    if (tickMs > 0) {
      this.timer = setInterval(() => {
        void this.evaluateAll("tick")
      }, tickMs)
      this.timer.unref?.()
    }
  }

  stop(): void {
    this.stopped = true
    if (this.timer) {
      clearInterval(this.timer)
      this.timer = null
    }
    if (this.unsubBus) {
      this.unsubBus()
      this.unsubBus = null
    }
  }

  notifySessionQueueUpdated(sessionId: string, queue: QueuedSessionMessage[]): void {
    const hasTriggers = queue.some((q) => Boolean(q.trigger))
    if (hasTriggers) {
      this.trackedSessions.add(sessionId)
    } else {
      this.trackedSessions.delete(sessionId)
    }
  }

  private async hydrateTrackedSessions(): Promise<void> {
    try {
      const rows = await this.database.query<{ id: string; metadata_json: string }>(
        "SELECT id, metadata_json FROM sessions WHERE metadata_json LIKE '%\"trigger\"%'"
      )
      for (const r of rows) {
        try {
          const meta = JSON.parse(String(r.metadata_json || "{}")) as { queuedMessages?: QueuedSessionMessage[] }
          if (Array.isArray(meta.queuedMessages) && meta.queuedMessages.some((q) => Boolean(q?.trigger))) {
            this.trackedSessions.add(r.id)
          }
        } catch {
          // ignore malformed row
        }
      }
    } catch {
      // non-fatal
    }
  }

  private async handleEvent(event: EngineEvent): Promise<void> {
    if (this.stopped || this.trackedSessions.size === 0) return
    if (event.type === "account.updated") {
      await this.evaluateAll("quota_reset")
    } else if (event.type === "pc_bridge.status") {
      if (event.payload?.online === true) {
        await this.evaluateAll("pc_online")
      }
    } else if (event.type === "session.status") {
      const st = String(event.payload?.status || "")
      if (st === "idle") {
        await this.evaluateAll("session_idle")
      }
    }
  }

  async evaluateAll(reason: "tick" | "quota_reset" | "pc_online" | "session_idle" = "tick"): Promise<number> {
    if (this.stopped || this.trackedSessions.size === 0) return 0
    let firedCount = 0
    const snapshot = Array.from(this.trackedSessions)
    for (const sessionId of snapshot) {
      if (this.stopped) break
      const fired = await this.evaluateSession(sessionId, reason)
      if (fired) firedCount++
    }
    return firedCount
  }

  private async evaluateSession(
    sessionId: string,
    reason: "tick" | "quota_reset" | "pc_online" | "session_idle"
  ): Promise<boolean> {
    if (this.sessions.isSessionRunning(sessionId)) return false
    const session = await this.sessions.getSession(sessionId)
    if (!session) {
      this.trackedSessions.delete(sessionId)
      return false
    }
    const queue = await this.sessions.getQueuedMessages(sessionId)
    if (!queue.some((q) => Boolean(q.trigger))) {
      this.trackedSessions.delete(sessionId)
      return false
    }

    const auth = await this.authService.buildInternalAuthContextForUser(session.userId)
    if (!auth) return false

    const nowMs = Date.now()
    for (const item of queue) {
      const trig = item.trigger
      if (!trig || trig.paused || item.paused) continue
      const key = `${sessionId}:${item.id}`
      if (this.firingKeys.has(key)) continue

      // Fast-filter on targeted event wakes
      if (reason !== "tick" && trig.kind !== reason) {
        // Still allow delay/cron if a session just went idle and a timer was already overdue
        if (!(reason === "session_idle" && (trig.kind === "delay" || trig.kind === "cron"))) {
          continue
        }
      }

      const ready = await this.isTriggerReady(auth, session.model, item, nowMs)
      if (!ready) continue

      this.firingKeys.add(key)
      try {
        await this.sessions.fireTriggeredQueueItem(auth, sessionId, item.id)
        return true
      } catch {
        // leave item armed so next tick can retry if transient
      } finally {
        this.firingKeys.delete(key)
      }
    }
    return false
  }

  private async isTriggerReady(
    auth: import("../security/auth.js").AuthContext,
    sessionModel: string,
    item: QueuedSessionMessage,
    nowMs: number
  ): Promise<boolean> {
    const trig = item.trigger
    if (!trig || trig.paused) return false

    if (trig.kind === "delay" || trig.kind === "cron") {
      if (!trig.fireAt) return false
      const fireTs = Date.parse(trig.fireAt)
      return Number.isFinite(fireTs) && fireTs <= nowMs
    }

    if (trig.kind === "pc_online") {
      const onlineClients = this.pcBridge.getClientsForUser(auth.userId, {
        userId: auth.userId,
        isAdmin: auth.role === "admin",
      })
      if (onlineClients.length === 0) return false
      if (trig.pcId) {
        return onlineClients.some((c) => c.clientId === trig.pcId)
      }
      return true
    }

    if (trig.kind === "session_idle") {
      const targetId = trig.targetSessionId?.trim()
      if (!targetId) return false
      if (this.sessions.isSessionRunning(targetId)) return false
      const targetSess = await this.sessions.getSession(targetId)
      if (!targetSess) return true
      return targetSess.status !== "running" && targetSess.status !== "awaiting_pc_approval"
    }

    if (trig.kind === "quota_reset") {
      const minPct = Math.max(1, Math.min(100, Number(trig.minQuotaPct ?? 15)))
      const userAccounts = await this.accounts.listVisibleAccounts(auth)
      const enabled = userAccounts.filter((a) => a.enabled)
      const candidates = trig.accountId
        ? enabled.filter((a) => a.id === trig.accountId)
        : enabled.filter((a) => {
            const targetModel = (item.model || sessionModel || "").trim()
            if (!targetModel || targetModel === "auto") return true
            if (!Array.isArray(a.models) || a.models.length === 0) return true
            return a.models.some((m) => m === targetModel || m.includes(targetModel))
          })

      for (const acc of candidates) {
        const pct = Number(acc.quota?.overallRemainingPct ?? 100)
        const healthy = acc.healthStatus === "healthy"
        const cooldownCleared = !acc.cooldownUntil || Date.parse(acc.cooldownUntil) <= nowMs
        if (!healthy || !cooldownCleared) continue

        if (trig.waitForReset) {
          const baseResetTs = trig.baselineResetAt ? Date.parse(trig.baselineResetAt) : NaN
          const armedTs = trig.armedAt ? Date.parse(trig.armedAt) : 0
          const updatedTs = acc.updatedAt ? Date.parse(acc.updatedAt) : 0
          const basePct = typeof trig.baselineQuotaPct === "number" ? trig.baselineQuotaPct : null
          const resetPassed = Number.isFinite(baseResetTs) && nowMs >= baseResetTs
          const quotaIncreased = basePct !== null && pct > basePct + 2 && updatedTs > armedTs
          if (pct >= minPct && (resetPassed || quotaIncreased)) {
            return true
          }
        } else if (pct >= minPct) {
          return true
        }
      }
      return false
    }

    return false
  }
}
