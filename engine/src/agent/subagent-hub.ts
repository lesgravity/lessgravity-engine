import { existsSync, mkdirSync, readFileSync, writeFileSync } from "node:fs"
import { dirname, join } from "node:path"
import { generateId } from "../security/crypto.js"

export interface SubagentTranscriptEntry {
  index: number
  timestamp: string
  role: "user" | "assistant" | "tool" | "peer_message"
  content: string
  thinking?: string
  toolName?: string
  toolCallId?: string
  toolCalls?: Array<{ id: string; name: string; argumentsPreview: string; arguments?: string }>
  fromId?: string
  fromName?: string
  fromRole?: string
  peerMessageId?: string
}

export interface SubagentRunSummary {
  subagentId: string
  parentToolCallId?: string
  name: string
  role: string
  model: string
  requestedModel?: string
  toolPreset: string
  status: "running" | "completed" | "error"
  step: number
  maxSteps: number
  taskPreview: string
  summaryPreview?: string
  error?: string
  messageCount: number
  startedAt: string
  finishedAt?: string
}

export interface SubagentRunRecord {
  subagentId: string
  parentToolCallId?: string
  sessionId: string
  agentName: string
  role: string
  model: string
  requestedModel?: string
  toolPreset: string
  status: "running" | "completed" | "error"
  step: number
  maxSteps: number
  task: string
  startedAt: string
  finishedAt?: string
  summary?: string
  error?: string
  transcript: SubagentTranscriptEntry[]
}

export interface SubagentPeerMessage {
  id: string
  sessionId: string
  fromId: string
  fromName: string
  fromRole: string
  /** Target subagentId, agentName, or "all" (broadcast to all peers & parent). */
  to: string
  message: string
  timestamp: string
  readBy: string[]
}

interface SessionSubagentState {
  runs: Map<string, SubagentRunRecord>
  messages: SubagentPeerMessage[]
  storagePath?: string
  loadedFromDisk?: boolean
  messageWaiters: Set<(msg: SubagentPeerMessage) => void>
}

const MAX_RUNS_PER_SESSION = 250
const MAX_ENTRIES_PER_RUN = 2000
const MAX_MESSAGES_PER_SESSION = 500

function normKey(s: string): string {
  return String(s || "").trim().toLowerCase()
}

function truncate(text: string, maxChars: number): string {
  const s = String(text || "")
  if (s.length <= maxChars) return s
  return `${s.slice(0, maxChars)}\n... [truncated ${s.length - maxChars} chars]`
}

/**
 * Per-session collaboration hub for subagents:
 *  - Tracks live & historical subagent runs and full transcripts (persisted to `temp/<sessionId>/subagents/hub.json`)
 *  - Enables any subagent (or the parent agent) to read any sibling/previous subagent's chat (`readChat`)
 *  - Enables live peer-to-peer and broadcast messaging (`sendMessage`, `drainUnreadFor`, `waitForReply`)
 */
export class SubagentCollaborationHub {
  private readonly sessions = new Map<string, SessionSubagentState>()

  private getState(sessionId: string, storageDir?: string): SessionSubagentState {
    let st = this.sessions.get(sessionId)
    if (!st) {
      st = {
        runs: new Map(),
        messages: [],
        storagePath: storageDir ? join(storageDir, "subagents", "hub.json") : undefined,
        loadedFromDisk: false,
        messageWaiters: new Set(),
      }
      this.sessions.set(sessionId, st)
    } else if (storageDir && !st.storagePath) {
      st.storagePath = join(storageDir, "subagents", "hub.json")
    }

    if (st.storagePath && !st.loadedFromDisk) {
      st.loadedFromDisk = true
      this.hydrateFromDisk(st)
    }
    return st
  }

  private hydrateFromDisk(st: SessionSubagentState): void {
    if (!st.storagePath || !existsSync(st.storagePath)) return
    try {
      const raw = JSON.parse(readFileSync(st.storagePath, "utf8")) as {
        runs?: SubagentRunRecord[]
        messages?: SubagentPeerMessage[]
      }
      if (Array.isArray(raw.runs)) {
        for (const r of raw.runs) {
          if (!r?.subagentId || st.runs.has(r.subagentId)) continue
          // Any run that was persisted as "running" from a previous process is no longer live
          st.runs.set(r.subagentId, {
            ...r,
            status: r.status === "running" ? "completed" : r.status,
            transcript: Array.isArray(r.transcript) ? r.transcript : [],
          })
        }
      }
      if (Array.isArray(raw.messages)) {
        const existingIds = new Set(st.messages.map((m) => m.id))
        for (const m of raw.messages) {
          if (m?.id && !existingIds.has(m.id)) {
            st.messages.push({
              ...m,
              readBy: Array.isArray(m.readBy) ? m.readBy : [],
            })
          }
        }
      }
    } catch {
      // ignore corrupted disk snapshot
    }
  }

  private persist(st: SessionSubagentState): void {
    if (!st.storagePath) return
    try {
      mkdirSync(dirname(st.storagePath), { recursive: true })
      const runsArr = Array.from(st.runs.values()).slice(-MAX_RUNS_PER_SESSION)
      const msgsArr = st.messages.slice(-MAX_MESSAGES_PER_SESSION)
      writeFileSync(
        st.storagePath,
        JSON.stringify({ runs: runsArr, messages: msgsArr }, null, 2),
        "utf8"
      )
    } catch {
      // non-fatal
    }
  }

  clearSession(sessionId: string): void {
    const st = this.sessions.get(sessionId)
    if (st) {
      st.messageWaiters.clear()
      this.sessions.delete(sessionId)
    }
  }

  registerRun(
    params: {
      sessionId: string
      subagentId: string
      parentToolCallId?: string
      agentName: string
      role: string
      model: string
      requestedModel?: string
      toolPreset: string
      maxSteps: number
      task: string
    },
    storageDir?: string
  ): SubagentRunRecord {
    const st = this.getState(params.sessionId, storageDir)
    const record: SubagentRunRecord = {
      subagentId: params.subagentId,
      ...(params.parentToolCallId ? { parentToolCallId: params.parentToolCallId } : {}),
      sessionId: params.sessionId,
      agentName: params.agentName,
      role: params.role,
      model: params.model,
      requestedModel: params.requestedModel,
      toolPreset: params.toolPreset,
      status: "running",
      step: 0,
      maxSteps: params.maxSteps,
      task: truncate(params.task, 4000),
      startedAt: new Date().toISOString(),
      transcript: [
        {
          index: 1,
          timestamp: new Date().toISOString(),
          role: "user",
          content: truncate(params.task, 4000),
        },
      ],
    }
    st.runs.set(record.subagentId, record)
    if (st.runs.size > MAX_RUNS_PER_SESSION) {
      const oldestKey = st.runs.keys().next().value
      if (oldestKey) st.runs.delete(oldestKey)
    }
    this.persist(st)
    return record
  }

  updateRunProgress(
    sessionId: string,
    subagentId: string,
    patch: Partial<Pick<SubagentRunRecord, "step" | "model" | "status" | "summary" | "error" | "finishedAt">>
  ): void {
    const st = this.sessions.get(sessionId)
    const rec = st?.runs.get(subagentId)
    if (!st || !rec) return
    Object.assign(rec, patch)
    if (patch.status === "completed" || patch.status === "error") {
      rec.finishedAt = patch.finishedAt || new Date().toISOString()
    }
    this.persist(st)
  }

  appendTranscript(
    sessionId: string,
    subagentId: string,
    entry: Omit<SubagentTranscriptEntry, "index" | "timestamp">
  ): SubagentTranscriptEntry | null {
    const st = this.sessions.get(sessionId)
    const rec = st?.runs.get(subagentId)
    if (!st || !rec) return null
    const nextIdx = (rec.transcript[rec.transcript.length - 1]?.index || 0) + 1
    const created: SubagentTranscriptEntry = {
      index: nextIdx,
      timestamp: new Date().toISOString(),
      role: entry.role,
      content: truncate(entry.content, entry.role === "tool" ? 12000 : 24000),
      ...(entry.thinking && entry.thinking.trim() ? { thinking: truncate(entry.thinking, 12000) } : {}),
      ...(entry.toolName ? { toolName: entry.toolName } : {}),
      ...(entry.toolCallId ? { toolCallId: entry.toolCallId } : {}),
      ...(entry.toolCalls && entry.toolCalls.length > 0 ? { toolCalls: entry.toolCalls } : {}),
      ...(entry.fromId ? { fromId: entry.fromId } : {}),
      ...(entry.fromName ? { fromName: entry.fromName } : {}),
      ...(entry.fromRole ? { fromRole: entry.fromRole } : {}),
      ...(entry.peerMessageId ? { peerMessageId: entry.peerMessageId } : {}),
    }
    rec.transcript.push(created)
    if (rec.transcript.length > MAX_ENTRIES_PER_RUN) {
      // Keep the initial task + most recent turns
      rec.transcript = [rec.transcript[0], ...rec.transcript.slice(-(MAX_ENTRIES_PER_RUN - 1))]
    }
    this.persist(st)
    return created
  }

  listRuns(sessionId: string, storageDir?: string): SubagentRunSummary[] {
    const st = this.getState(sessionId, storageDir)
    return Array.from(st.runs.values())
      .slice()
      .reverse()
      .map((r) => ({
        subagentId: r.subagentId,
        ...(r.parentToolCallId ? { parentToolCallId: r.parentToolCallId } : {}),
        name: r.agentName,
        role: r.role,
        model: r.model,
        ...(r.requestedModel ? { requestedModel: r.requestedModel } : {}),
        toolPreset: r.toolPreset,
        status: r.status,
        step: r.step,
        maxSteps: r.maxSteps,
        taskPreview: r.task.slice(0, 180),
        ...(r.summary ? { summaryPreview: r.summary.slice(0, 240) } : {}),
        ...(r.error ? { error: r.error.slice(0, 500) } : {}),
        messageCount: r.transcript.length,
        startedAt: r.startedAt,
        ...(r.finishedAt ? { finishedAt: r.finishedAt } : {}),
      }))
  }

  /**
   * Non-mutating read of inter-agent peer messages for UI inspection (never marks `readBy`).
   */
  listPeerMessages(sessionId: string, storageDir?: string, subagentId?: string): SubagentPeerMessage[] {
    const st = this.getState(sessionId, storageDir)
    if (!subagentId) return st.messages.map((m) => ({ ...m, readBy: [...m.readBy] }))
    const rec = st.runs.get(subagentId)
    const targetName = rec?.agentName
    return st.messages
      .filter(
        (m) =>
          m.fromId === subagentId ||
          normKey(m.to) === normKey(subagentId) ||
          (targetName && (normKey(m.to) === normKey(targetName) || normKey(m.fromName) === normKey(targetName))) ||
          normKey(m.to) === "all" ||
          m.to === "*"
      )
      .map((m) => ({ ...m, readBy: [...m.readBy] }))
  }

  /**
   * Non-mutating detail lookup for UI inspection strictly within `sessionId`.
   */
  getRunDetail(
    sessionId: string,
    storageDir: string | undefined,
    subagentId: string
  ): { run: SubagentRunRecord; peerMessages: SubagentPeerMessage[] } | null {
    const st = this.getState(sessionId, storageDir)
    const rec = st.runs.get(subagentId)
    if (!rec) return null
    return {
      run: {
        ...rec,
        transcript: rec.transcript.map((e) => ({ ...e })),
      },
      peerMessages: this.listPeerMessages(sessionId, storageDir, subagentId),
    }
  }

  /**
   * Full-content search across all subagent runs in a session (metadata, task, summary, error,
   * full transcript content/thinking/tool calls, and related peer messages).
   */
  searchRuns(
    sessionId: string,
    query: string,
    storageDir?: string
  ): Array<{ subagentId: string; matchCount: number; snippet: string }> {
    const cleanQuery = String(query || "").trim()
    if (!cleanQuery) return []
    const needle = cleanQuery.toLowerCase()
    const st = this.getState(sessionId, storageDir)

    const extractSnippet = (raw: string, pos: number): string => {
      const flat = raw.replace(/\s+/g, " ")
      const idx = flat.toLowerCase().indexOf(needle)
      const at = idx >= 0 ? idx : Math.max(0, pos)
      const start = Math.max(0, at - 42)
      const end = Math.min(flat.length, at + needle.length + 78)
      return `${start > 0 ? "…" : ""}${flat.slice(start, end).trim()}${end < flat.length ? "…" : ""}`
    }

    const countIn = (raw: string | undefined): { count: number; firstIdx: number } => {
      if (!raw) return { count: 0, firstIdx: -1 }
      const lower = raw.toLowerCase()
      let idx = lower.indexOf(needle)
      if (idx < 0) return { count: 0, firstIdx: -1 }
      const firstIdx = idx
      let count = 0
      while (idx >= 0 && count < 999) {
        count++
        idx = lower.indexOf(needle, idx + needle.length)
      }
      return { count, firstIdx }
    }

    const results: Array<{ subagentId: string; matchCount: number; snippet: string }> = []
    for (const run of st.runs.values()) {
      let matchCount = 0
      let snippet = ""
      const scanField = (val: string | undefined) => {
        if (!val) return
        const hit = countIn(val)
        if (hit.count > 0) {
          matchCount += hit.count
          if (!snippet) {
            snippet = extractSnippet(val, hit.firstIdx)
          }
        }
      }

      scanField(run.role)
      scanField(run.agentName)
      scanField(run.model)
      scanField(run.toolPreset)
      scanField(run.task)
      scanField(run.summary)
      scanField(run.error)

      for (const entry of run.transcript) {
        scanField(entry.content)
        scanField(entry.thinking)
        scanField(entry.toolName)
        if (Array.isArray(entry.toolCalls)) {
          for (const tc of entry.toolCalls) {
            scanField(tc.name)
            scanField(tc.arguments || tc.argumentsPreview)
          }
        }
      }

      const nameKey = run.agentName.toLowerCase()
      for (const pm of st.messages) {
        if (
          pm.fromId === run.subagentId ||
          pm.to.toLowerCase() === run.subagentId.toLowerCase() ||
          pm.to.toLowerCase() === nameKey ||
          pm.fromName.toLowerCase() === nameKey
        ) {
          scanField(pm.message)
        }
      }

      if (matchCount > 0) {
        results.push({ subagentId: run.subagentId, matchCount, snippet })
      }
    }

    return results
  }

  /**
   * Resolves a target subagent by exact `subagentId`, exact `agentName` (latest matching run),
   * or case-insensitive role/name match.
   */
  resolveRun(sessionId: string, target: string, storageDir?: string): SubagentRunRecord | null {
    const st = this.getState(sessionId, storageDir)
    const raw = String(target || "").trim()
    if (!raw) return null
    const exact = st.runs.get(raw)
    if (exact) return exact

    const needle = normKey(raw)
    const allNewestFirst = Array.from(st.runs.values()).reverse()
    return (
      allNewestFirst.find((r) => normKey(r.agentName) === needle) ||
      allNewestFirst.find((r) => normKey(r.role) === needle) ||
      allNewestFirst.find((r) => normKey(r.agentName).includes(needle) || normKey(r.role).includes(needle)) ||
      null
    )
  }

  readChat(
    sessionId: string,
    target: string,
    opts?: { lastMessages?: number; offset?: number; includeToolOutputs?: boolean; storageDir?: string }
  ): {
    ok: boolean
    error?: string
    subagent?: {
      subagentId: string
      name: string
      role: string
      model: string
      status: string
      step: number
      maxSteps: number
      task: string
      summary?: string
      startedAt: string
      finishedAt?: string
    }
    totalMessages?: number
    returnedMessages?: number
    messages?: SubagentTranscriptEntry[]
  } {
    const rec = this.resolveRun(sessionId, target, opts?.storageDir)
    if (!rec) {
      const available = this.listRuns(sessionId, opts?.storageDir)
        .slice(0, 8)
        .map((r) => `${r.name} (${r.subagentId}, ${r.status})`)
      return {
        ok: false,
        error:
          available.length > 0
            ? `Subagent '${target}' not found. Available runs: ${available.join(", ")}`
            : `Subagent '${target}' not found (no subagent runs recorded in this session yet).`,
      }
    }

    const includeTools = opts?.includeToolOutputs !== false
    const filtered = includeTools
      ? rec.transcript
      : rec.transcript.filter((m) => m.role !== "tool")

    const limit = Math.max(1, Math.min(60, Math.round(opts?.lastMessages ?? 25)))
    let slice: SubagentTranscriptEntry[]
    if (typeof opts?.offset === "number" && Number.isFinite(opts.offset) && opts.offset >= 0) {
      const start = Math.floor(opts.offset)
      slice = filtered.slice(start, start + limit)
    } else {
      slice = filtered.slice(-limit)
    }

    return {
      ok: true,
      subagent: {
        subagentId: rec.subagentId,
        name: rec.agentName,
        role: rec.role,
        model: rec.model,
        status: rec.status,
        step: rec.step,
        maxSteps: rec.maxSteps,
        task: rec.task,
        ...(rec.summary ? { summary: rec.summary } : {}),
        startedAt: rec.startedAt,
        ...(rec.finishedAt ? { finishedAt: rec.finishedAt } : {}),
      },
      totalMessages: filtered.length,
      returnedMessages: slice.length,
      messages: slice,
    }
  }

  sendMessage(
    params: {
      sessionId: string
      fromId: string
      fromName: string
      fromRole: string
      to: string
      message: string
    },
    storageDir?: string
  ): {
    ok: boolean
    error?: string
    deliveredMessage?: SubagentPeerMessage
    resolvedTarget?: { subagentId: string; name: string; status: string } | "all"
  } {
    const text = String(params.message || "").trim()
    const rawTo = String(params.to || "").trim()
    if (!text) return { ok: false, error: "message is required" }
    if (!rawTo) return { ok: false, error: "to is required (subagentId, agent name, or 'all')" }

    const st = this.getState(params.sessionId, storageDir)
    let normalizedTo = rawTo
    let resolvedTarget: { subagentId: string; name: string; status: string } | "all" = "all"

    if (normKey(rawTo) === "all" || rawTo === "*") {
      normalizedTo = "all"
      resolvedTarget = "all"
    } else {
      const found = this.resolveRun(params.sessionId, rawTo, storageDir)
      if (found) {
        normalizedTo = found.subagentId
        resolvedTarget = { subagentId: found.subagentId, name: found.agentName, status: found.status }
      } else {
        // Still allow sending to a named peer (e.g. parent or a sibling starting up)
        normalizedTo = rawTo
        resolvedTarget = { subagentId: rawTo, name: rawTo, status: "unknown" }
      }
    }

    const msg: SubagentPeerMessage = {
      id: generateId("smsg"),
      sessionId: params.sessionId,
      fromId: params.fromId,
      fromName: params.fromName,
      fromRole: params.fromRole,
      to: normalizedTo,
      message: truncate(text, 4000),
      timestamp: new Date().toISOString(),
      readBy: [params.fromId],
    }

    st.messages.push(msg)
    if (st.messages.length > MAX_MESSAGES_PER_SESSION) {
      st.messages = st.messages.slice(-MAX_MESSAGES_PER_SESSION)
    }

    // Record in target's transcript immediately if it's a known run
    if (resolvedTarget !== "all" && st.runs.has(resolvedTarget.subagentId)) {
      this.appendTranscript(params.sessionId, resolvedTarget.subagentId, {
        role: "peer_message",
        content: `[From ${params.fromName} (${params.fromRole})]: ${msg.message}`,
        fromId: params.fromId,
        fromName: params.fromName,
        fromRole: params.fromRole,
        peerMessageId: msg.id,
      })
    }

    this.persist(st)

    for (const listener of Array.from(st.messageWaiters)) {
      try {
        listener(msg)
      } catch {
        // isolate waiter errors
      }
    }

    return { ok: true, deliveredMessage: msg, resolvedTarget }
  }

  private matchesRecipient(msg: SubagentPeerMessage, recipientId: string, recipientName?: string): boolean {
    if (msg.fromId === recipientId) return false
    const t = normKey(msg.to)
    if (t === "all" || t === "*") return true
    if (t === normKey(recipientId)) return true
    if (recipientName && t === normKey(recipientName)) return true
    return false
  }

  /**
   * Drains all unread messages addressed to `subagentId` / `agentName` or `"all"`
   * and marks them read by `subagentId`.
   */
  drainUnreadFor(sessionId: string, subagentId: string, agentName?: string): SubagentPeerMessage[] {
    const st = this.sessions.get(sessionId)
    if (!st) return []
    const rec = st.runs.get(subagentId)
    const unread: SubagentPeerMessage[] = []
    for (const msg of st.messages) {
      if (msg.readBy.includes(subagentId)) continue
      if (!this.matchesRecipient(msg, subagentId, agentName)) continue
      msg.readBy.push(subagentId)
      unread.push(msg)
      if (rec && !rec.transcript.some((e) => e.peerMessageId === msg.id)) {
        this.appendTranscript(sessionId, subagentId, {
          role: "peer_message",
          content: `[From ${msg.fromName} (${msg.fromRole})]: ${msg.message}`,
          fromId: msg.fromId,
          fromName: msg.fromName,
          fromRole: msg.fromRole,
          peerMessageId: msg.id,
        })
      }
    }
    if (unread.length > 0) {
      this.persist(st)
    }
    return unread
  }

  readMessages(
    sessionId: string,
    readerId: string,
    opts?: { readerName?: string; onlyUnread?: boolean; limit?: number; storageDir?: string }
  ): SubagentPeerMessage[] {
    const st = this.getState(sessionId, opts?.storageDir)
    const limit = Math.max(1, Math.min(50, Math.round(opts?.limit ?? 25)))
    const list = opts?.onlyUnread
      ? st.messages.filter(
          (m) =>
            !m.readBy.includes(readerId) &&
            (readerId === "parent" || this.matchesRecipient(m, readerId, opts?.readerName))
        )
      : st.messages
    const slice = list.slice(-limit)
    let changed = false
    for (const m of slice) {
      if (!m.readBy.includes(readerId)) {
        m.readBy.push(readerId)
        changed = true
      }
    }
    if (changed) this.persist(st)
    return slice
  }

  /**
   * Optionally waits up to `timeoutMs` for a reply from `expectedSenderIdOrName` (or any peer when `"all"`).
   */
  waitForReply(
    sessionId: string,
    waiterId: string,
    waiterName: string,
    expectedTarget: string,
    timeoutMs: number,
    signal?: AbortSignal
  ): Promise<SubagentPeerMessage | null> {
    const st = this.getState(sessionId)
    const clampedMs = Math.max(200, Math.min(15_000, timeoutMs))
    const targetNorm = normKey(expectedTarget)

    return new Promise((resolve) => {
      let settled = false
      const done = (msg: SubagentPeerMessage | null) => {
        if (settled) return
        settled = true
        clearTimeout(timer)
        st.messageWaiters.delete(onMsg)
        signal?.removeEventListener("abort", onAbort)
        resolve(msg)
      }
      const onAbort = () => done(null)
      const onMsg = (msg: SubagentPeerMessage) => {
        if (!this.matchesRecipient(msg, waiterId, waiterName)) return
        if (
          targetNorm !== "all" &&
          targetNorm !== "*" &&
          normKey(msg.fromId) !== targetNorm &&
          normKey(msg.fromName) !== targetNorm
        ) {
          return
        }
        if (!msg.readBy.includes(waiterId)) msg.readBy.push(waiterId)
        done(msg)
      }
      const timer = setTimeout(() => done(null), clampedMs)
      st.messageWaiters.add(onMsg)
      signal?.addEventListener("abort", onAbort, { once: true })
    })
  }

  /**
   * Imports subagent runs & peer messages into a session (persisting to `temp/subagents/hub.json`).
   * Used for external session import and Lessgravity session bundle restore/overwrite.
   */
  importRuns(
    sessionId: string,
    storageDir: string,
    runs: Array<Partial<SubagentRunRecord> & { name?: string }>,
    messages?: Array<Partial<SubagentPeerMessage>>,
    opts?: { replace?: boolean }
  ): number {
    const st = this.getState(sessionId, storageDir)
    st.storagePath = join(storageDir, "subagents", "hub.json")
    if (opts?.replace) {
      st.runs.clear()
      st.messages.length = 0
    }

    let importedCount = 0
    const now = new Date().toISOString()
    for (const rawRun of runs.slice(-MAX_RUNS_PER_SESSION)) {
      if (!rawRun || typeof rawRun !== "object") continue
      const subagentId =
        typeof rawRun.subagentId === "string" && rawRun.subagentId.trim()
          ? rawRun.subagentId.trim().slice(0, 80)
          : generateId("sub")
      const rawTranscript = Array.isArray(rawRun.transcript) ? rawRun.transcript : []
      const normalizedTranscript: SubagentTranscriptEntry[] = rawTranscript
        .slice(-MAX_ENTRIES_PER_RUN)
        .map((entry, idx) => {
          const role: SubagentTranscriptEntry["role"] =
            entry.role === "user" ||
            entry.role === "assistant" ||
            entry.role === "tool" ||
            entry.role === "peer_message"
              ? entry.role
              : "assistant"
          return {
            index: idx + 1,
            timestamp: typeof entry.timestamp === "string" && entry.timestamp ? entry.timestamp : rawRun.startedAt || now,
            role,
            content: truncate(String(entry.content || ""), role === "tool" ? 12_000 : 32_000),
            ...(typeof entry.thinking === "string" && entry.thinking.trim()
              ? { thinking: truncate(entry.thinking, 12_000) }
              : {}),
            ...(typeof entry.toolName === "string" && entry.toolName ? { toolName: entry.toolName } : {}),
            ...(Array.isArray(entry.toolCalls) && entry.toolCalls.length > 0
              ? { toolCalls: entry.toolCalls.slice(0, 40) }
              : {}),
            ...(typeof entry.fromId === "string" && entry.fromId ? { fromId: entry.fromId } : {}),
            ...(typeof entry.fromName === "string" && entry.fromName ? { fromName: entry.fromName } : {}),
            ...(typeof entry.fromRole === "string" && entry.fromRole ? { fromRole: entry.fromRole } : {}),
            ...(typeof entry.peerMessageId === "string" && entry.peerMessageId
              ? { peerMessageId: entry.peerMessageId }
              : {}),
          }
        })

      const stepCount =
        typeof rawRun.step === "number" && Number.isFinite(rawRun.step)
          ? rawRun.step
          : normalizedTranscript.length
      const maxSteps =
        typeof rawRun.maxSteps === "number" && rawRun.maxSteps > 0
          ? rawRun.maxSteps
          : Math.max(12, stepCount, normalizedTranscript.length)
      const agentName =
        (typeof rawRun.agentName === "string" && rawRun.agentName.trim()) ||
        (typeof rawRun.name === "string" && rawRun.name.trim()) ||
        (typeof rawRun.role === "string" && rawRun.role.trim()) ||
        "Subagent"
      const role =
        (typeof rawRun.role === "string" && rawRun.role.trim()) ||
        agentName

      const record: SubagentRunRecord = {
        subagentId,
        sessionId,
        agentName,
        role,
        model: typeof rawRun.model === "string" && rawRun.model.trim() ? rawRun.model.trim() : "auto",
        ...(typeof rawRun.requestedModel === "string" && rawRun.requestedModel.trim()
          ? { requestedModel: rawRun.requestedModel.trim() }
          : {}),
        toolPreset:
          typeof rawRun.toolPreset === "string" && rawRun.toolPreset.trim()
            ? rawRun.toolPreset.trim()
            : "full",
        status: rawRun.status === "error" ? "error" : "completed",
        step: stepCount,
        maxSteps,
        task: truncate(String(rawRun.task || normalizedTranscript[0]?.content || ""), 4000),
        startedAt: typeof rawRun.startedAt === "string" && rawRun.startedAt ? rawRun.startedAt : now,
        ...(typeof rawRun.finishedAt === "string" && rawRun.finishedAt
          ? { finishedAt: rawRun.finishedAt }
          : { finishedAt: typeof rawRun.startedAt === "string" && rawRun.startedAt ? rawRun.startedAt : now }),
        ...(typeof rawRun.summary === "string" && rawRun.summary.trim()
          ? { summary: truncate(rawRun.summary, 4000) }
          : {}),
        ...(typeof rawRun.error === "string" && rawRun.error.trim()
          ? { error: truncate(rawRun.error, 1500) }
          : {}),
        transcript: normalizedTranscript,
      }
      st.runs.set(record.subagentId, record)
      importedCount++
    }

    if (st.runs.size > MAX_RUNS_PER_SESSION) {
      const keys = Array.from(st.runs.keys())
      for (const oldKey of keys.slice(0, st.runs.size - MAX_RUNS_PER_SESSION)) {
        st.runs.delete(oldKey)
      }
    }

    if (Array.isArray(messages) && messages.length > 0) {
      const existingIds = new Set(st.messages.map((m) => m.id))
      for (const rawMsg of messages.slice(-MAX_MESSAGES_PER_SESSION)) {
        if (!rawMsg || typeof rawMsg !== "object" || !String(rawMsg.message || "").trim()) continue
        const id = typeof rawMsg.id === "string" && rawMsg.id.trim() ? rawMsg.id.trim() : generateId("pmsg")
        if (existingIds.has(id)) continue
        existingIds.add(id)
        st.messages.push({
          id,
          sessionId,
          fromId: String(rawMsg.fromId || "parent"),
          fromName: String(rawMsg.fromName || "Agent"),
          fromRole: String(rawMsg.fromRole || "Coordinator"),
          to: String(rawMsg.to || "all"),
          message: truncate(String(rawMsg.message || ""), 3000),
          timestamp: typeof rawMsg.timestamp === "string" && rawMsg.timestamp ? rawMsg.timestamp : now,
          readBy: Array.isArray(rawMsg.readBy) ? rawMsg.readBy.map(String) : ["parent"],
        })
      }
      if (st.messages.length > MAX_MESSAGES_PER_SESSION) {
        st.messages = st.messages.slice(-MAX_MESSAGES_PER_SESSION)
      }
    }

    this.persist(st)
    return importedCount
  }

  /**
   * Non-mutating deep export snapshot of all subagent runs and peer messages for bundle export.
   */
  exportSnapshot(
    sessionId: string,
    storageDir: string
  ): { runs: SubagentRunRecord[]; messages: SubagentPeerMessage[] } {
    const st = this.getState(sessionId, storageDir)
    return {
      runs: Array.from(st.runs.values()).map((r) => ({
        ...r,
        transcript: r.transcript.map((entry) => ({
          ...entry,
          ...(entry.toolCalls ? { toolCalls: entry.toolCalls.map((tc) => ({ ...tc })) } : {}),
        })),
      })),
      messages: st.messages.map((m) => ({
        ...m,
        readBy: [...m.readBy],
      })),
    }
  }

  /**
   * Prunes subagent runs and peer messages created after a conversation revert/edit cutoff.
   * When `cutoffIso` is `null` (reverted before any assistant turn), clears all runs & messages.
   */
  pruneAfterTimestamp(sessionId: string, storageDir: string, cutoffIso: string | null): boolean {
    const st = this.getState(sessionId, storageDir)
    let changed = false
    if (!cutoffIso) {
      if (st.runs.size > 0 || st.messages.length > 0) {
        st.runs.clear()
        st.messages = []
        changed = true
      }
    } else {
      const cutoffMs = Date.parse(cutoffIso)
      if (Number.isFinite(cutoffMs)) {
        for (const [id, run] of st.runs.entries()) {
          const startedMs = Date.parse(run.startedAt)
          if (Number.isFinite(startedMs) && startedMs > cutoffMs + 1000) {
            st.runs.delete(id)
            changed = true
          }
        }
        const prevLen = st.messages.length
        st.messages = st.messages.filter((m) => {
          const ts = Date.parse(m.timestamp)
          return !Number.isFinite(ts) || ts <= cutoffMs + 1000
        })
        if (st.messages.length !== prevLen) changed = true
      }
    }
    if (changed) {
      this.persist(st)
    }
    return changed
  }
}
