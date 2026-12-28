import type { EngineDatabase } from "../db/database.js"
import type { EventBus } from "../events/bus.js"
import type { HarnessId } from "../harnesses/types.js"
import type { PcPermissionMode } from "./pc-bridge.js"
import type { AuthContext } from "../security/auth.js"
import type {
  ProjectRecord,
  RequestClientContext,
  SessionMessageRecord,
  SessionRecord,
} from "./runner-types.js"

export type CrossSessionToolName =
  | "sessions_list"
  | "sessions_read"
  | "sessions_create"
  | "sessions_send_message"

export interface CrossSessionToolHost {
  database: EngineDatabase
  bus: EventBus
  activeRunIds: ReadonlyMap<string, string>
  crossSessionDepthByRunId: Map<string, number>
  getSession(id: string): Promise<SessionRecord | null>
  listSessions(auth: AuthContext): Promise<SessionRecord[]>
  listProjects(auth: AuthContext): Promise<ProjectRecord[]>
  listMessages(sessionId: string, afterSeq?: number): Promise<SessionMessageRecord[]>
  createSession(
    auth: AuthContext,
    input: {
      title?: string
      projectId?: string | null
      model?: string
      runtime?: HarnessId
      systemPrompt?: string
      permissionMode?: PcPermissionMode
    }
  ): Promise<SessionRecord>
  getLastClientContext(session: SessionRecord): RequestClientContext | null
  recordRequestClientContext(sessionId: string, rawCtx: RequestClientContext): Promise<void>
  enqueueUserMessage(
    auth: AuthContext,
    sessionId: string,
    input: {
      content: string
      model?: string
      permissionMode?: PcPermissionMode
      clientContext?: RequestClientContext
    }
  ): Promise<{
    queued: boolean
    runId?: string
    userMessage?: SessionMessageRecord
  }>
}

export interface CrossSessionWaitResult {
  completed: boolean
  timedOut: boolean
  status: string
  reply: string | null
  error: string | null
  latestSeq: number
}

export async function resolveAccessibleSessionBySelector(
  host: CrossSessionToolHost,
  auth: AuthContext,
  selector: string
): Promise<{ session: SessionRecord | null; error?: string }> {
  const clean = String(selector || "").trim()
  if (!clean) return { session: null, error: "session_id is required" }

  const direct = await host.getSession(clean)
  if (direct) {
    if (direct.userId !== auth.userId && auth.role !== "admin") {
      return { session: null, error: "Forbidden: target session belongs to another user" }
    }
    return { session: direct }
  }

  const visible = await host.listSessions(auth)
  const lower = clean.toLowerCase()
  const exact = visible.filter((s) => s.title.trim().toLowerCase() === lower)
  if (exact.length === 1) return { session: exact[0] }
  if (exact.length > 1) {
    return {
      session: null,
      error: `Multiple sessions match title '${clean}'. Specify exact session_id: ${exact
        .slice(0, 5)
        .map((s) => `${s.id} ("${s.title}")`)
        .join(", ")}`,
    }
  }

  const partial = visible.filter((s) => s.title.toLowerCase().includes(lower))
  if (partial.length === 1) return { session: partial[0] }
  if (partial.length > 1) {
    return {
      session: null,
      error: `Ambiguous session title '${clean}'. Matching sessions: ${partial
        .slice(0, 5)
        .map((s) => `${s.id} ("${s.title}")`)
        .join(", ")}`,
    }
  }
  return { session: null, error: `Session '${clean}' not found` }
}

export async function waitForCrossSessionReply(
  host: CrossSessionToolHost,
  targetSessionId: string,
  afterSeq: number,
  waitSec: number,
  signal?: AbortSignal
): Promise<CrossSessionWaitResult> {
  const timeoutMs = Math.max(1_000, Math.min(120_000, Math.round(waitSec * 1000)))
  const readLatestReply = async () => {
    const latestSession = await host.getSession(targetSessionId)
    const msgs = await host.listMessages(targetSessionId, afterSeq)
    const lastAssistant = [...msgs]
      .reverse()
      .find((m) => m.role === "assistant" && typeof m.content === "string" && m.content.trim().length > 0)
    const latestSeq = msgs.reduce((mx, m) => Math.max(mx, m.seq), afterSeq)
    return {
      status: latestSession?.status || "idle",
      reply: lastAssistant ? lastAssistant.content.slice(0, 12_000) : null,
      latestSeq,
    }
  }

  if (!host.activeRunIds.has(targetSessionId)) {
    const snap = await readLatestReply()
    if (snap.reply) {
      return {
        completed: true,
        timedOut: false,
        status: snap.status,
        reply: snap.reply,
        error: null,
        latestSeq: snap.latestSeq,
      }
    }
  }

  let statusError: string | null = null
  let settledStatus: string | null = null
  let timedOut = false

  await new Promise<void>((resolveWait) => {
    let done = false
    const finish = () => {
      if (done) return
      done = true
      clearTimeout(timer)
      unsub()
      signal?.removeEventListener("abort", onAbort)
      resolveWait()
    }
    const onAbort = () => {
      timedOut = true
      finish()
    }
    const timer = setTimeout(() => {
      timedOut = true
      finish()
    }, timeoutMs)
    const unsub = host.bus.subscribe((ev) => {
      if (ev.sessionId !== targetSessionId) return
      if (ev.type === "session.status") {
        const st = String(ev.payload?.status || "")
        if (st === "idle" || st === "error" || st === "awaiting_user_input" || st === "awaiting_pc_approval") {
          settledStatus = st
          if (st === "error" && typeof ev.payload?.error === "string") {
            statusError = ev.payload.error
          }
          finish()
        }
      }
    })
    if (signal?.aborted) {
      onAbort()
    } else {
      signal?.addEventListener("abort", onAbort, { once: true })
    }
  })

  const snap = await readLatestReply()
  const finalStatus = settledStatus || snap.status
  return {
    completed: !timedOut && (finalStatus === "idle" || finalStatus === "error"),
    timedOut,
    status: finalStatus,
    reply: snap.reply,
    error: statusError,
    latestSeq: snap.latestSeq,
  }
}

function recordCrossSessionDepth(map: Map<string, number>, runId: string, depth: number): void {
  map.set(runId, depth)
  if (map.size > 500) {
    const oldest = map.keys().next().value
    if (oldest) map.delete(oldest)
  }
}

export async function executeCrossSessionTool(
  host: CrossSessionToolHost,
  auth: AuthContext,
  currentSession: SessionRecord,
  runId: string,
  name: CrossSessionToolName,
  args: Record<string, unknown>,
  signal?: AbortSignal
): Promise<unknown> {
  if (name === "sessions_list") {
    const query = typeof args.query === "string" ? args.query.trim().toLowerCase() : ""
    const rawProject = typeof args.project_id === "string" ? args.project_id.trim() : ""
    const filterProjectId =
      rawProject === "current" ? currentSession.projectId || null : rawProject || undefined
    const statusFilter = typeof args.status === "string" ? args.status.trim() : "all"
    const limit = Math.max(1, Math.min(80, Math.floor(Number(args.limit) || 25)))

    const [allSessions, projects] = await Promise.all([host.listSessions(auth), host.listProjects(auth)])
    const projNameById = new Map(projects.map((p) => [p.id, p.name]))

    const filtered = allSessions.filter((s) => {
      if (filterProjectId !== undefined && (s.projectId || null) !== filterProjectId) return false
      if (statusFilter && statusFilter !== "all" && s.status !== statusFilter) return false
      if (query && !s.title.toLowerCase().includes(query) && !s.id.toLowerCase().includes(query)) {
        return false
      }
      return true
    })

    const page = filtered.slice(0, limit)
    const items = await Promise.all(
      page.map(async (s) => {
        const statsRow = await host.database.queryOne<{ cnt: number }>(
          "SELECT COUNT(*) AS cnt FROM session_messages WHERE session_id = ?",
          [s.id]
        )
        const lastRow = await host.database.queryOne<{ role: string; content: string; seq: number }>(
          "SELECT role, content, seq FROM session_messages WHERE session_id = ? AND role IN ('user', 'assistant') ORDER BY seq DESC LIMIT 1",
          [s.id]
        )
        return {
          id: s.id,
          title: s.title,
          isCurrent: s.id === currentSession.id,
          projectId: s.projectId,
          projectName: s.projectId ? projNameById.get(s.projectId) || null : null,
          status: s.status,
          model: s.model,
          runtime: s.runtime,
          messageCount: Number(statsRow?.cnt || 0),
          lastSeq: lastRow ? Number(lastRow.seq) : 0,
          lastMessageRole: lastRow?.role || null,
          lastMessagePreview: lastRow?.content
            ? String(lastRow.content).replace(/\s+/g, " ").trim().slice(0, 200)
            : null,
          updatedAt: s.updatedAt,
        }
      })
    )

    return {
      ok: true,
      currentSessionId: currentSession.id,
      totalMatched: filtered.length,
      sessions: items,
    }
  }

  if (name === "sessions_read") {
    const selector = String(args.session_id || "").trim()
    const resolved = await resolveAccessibleSessionBySelector(host, auth, selector)
    if (!resolved.session) {
      return { ok: false, error: resolved.error || "Session not found" }
    }
    const target = resolved.session
    const limit = Math.max(1, Math.min(60, Math.floor(Number(args.limit) || 20)))
    const includeTools = Boolean(args.include_tools)
    const beforeSeq =
      typeof args.before_seq === "number" && Number.isFinite(args.before_seq) && args.before_seq > 0
        ? Math.floor(args.before_seq)
        : null
    const afterSeq =
      typeof args.after_seq === "number" && Number.isFinite(args.after_seq) && args.after_seq > 0
        ? Math.floor(args.after_seq)
        : null

    const allMsgs = await host.listMessages(target.id)
    const roleFiltered = includeTools
      ? allMsgs
      : allMsgs.filter((m) => m.role === "user" || m.role === "assistant")
    const rangeFiltered = roleFiltered.filter((m) => {
      if (beforeSeq !== null && m.seq >= beforeSeq) return false
      if (afterSeq !== null && m.seq <= afterSeq) return false
      return true
    })

    const sliced = afterSeq !== null ? rangeFiltered.slice(0, limit) : rangeFiltered.slice(-limit)
    const hasMore = rangeFiltered.length > sliced.length

    return {
      ok: true,
      session: {
        id: target.id,
        title: target.title,
        projectId: target.projectId,
        status: target.status,
        model: target.model,
        runtime: target.runtime,
        updatedAt: target.updatedAt,
      },
      totalMessages: allMsgs.length,
      returnedCount: sliced.length,
      hasMore,
      messages: sliced.map((m) => ({
        seq: m.seq,
        role: m.role,
        model: m.model || undefined,
        createdAt: m.createdAt,
        ...(m.toolName ? { toolName: m.toolName } : {}),
        ...(m.toolCalls && m.toolCalls.length > 0 ? { toolCalls: m.toolCalls.map((tc) => tc.name) } : {}),
        content:
          m.role === "tool"
            ? m.content.slice(0, 1200) + (m.content.length > 1200 ? "… [truncated]" : "")
            : m.content.slice(0, 3500) + (m.content.length > 3500 ? "… [truncated]" : ""),
      })),
    }
  }

  if (name === "sessions_create") {
    const title = String(args.title || "").replace(/\s+/g, " ").trim().slice(0, 90)
    if (!title) return { ok: false, error: "title is required" }

    const rawProject = typeof args.project_id === "string" ? args.project_id.trim() : ""
    const projectId =
      rawProject === "current" ? currentSession.projectId : rawProject ? rawProject : null
    const model =
      typeof args.model === "string" && args.model.trim()
        ? args.model.trim()
        : currentSession.model || "auto"
    const runtime =
      typeof args.runtime === "string" && args.runtime.trim()
        ? (args.runtime.trim() as HarnessId)
        : "vanilla"
    const systemPrompt = typeof args.system_prompt === "string" ? args.system_prompt.slice(0, 12_000) : undefined
    const inheritedPerm =
      (currentSession.metadata?.permissionMode as PcPermissionMode | undefined) || undefined

    const created = await host.createSession(auth, {
      title,
      projectId,
      model,
      runtime,
      ...(systemPrompt !== undefined ? { systemPrompt } : {}),
      ...(inheritedPerm ? { permissionMode: inheritedPerm } : {}),
    })

    const originCtx = host.getLastClientContext(currentSession)
    if (originCtx) {
      await host.recordRequestClientContext(created.id, originCtx)
    }

    const initialMessage = typeof args.initial_message === "string" ? args.initial_message.trim() : ""
    const waitSec =
      typeof args.wait_for_reply_sec === "number" && Number.isFinite(args.wait_for_reply_sec)
        ? Math.max(0, Math.min(120, args.wait_for_reply_sec))
        : 0

    if (!initialMessage) {
      return {
        ok: true,
        session: {
          id: created.id,
          title: created.title,
          projectId: created.projectId,
          model: created.model,
          runtime: created.runtime,
          status: created.status,
        },
      }
    }

    const curDepth = host.crossSessionDepthByRunId.get(runId) || 0
    if (curDepth >= 3) {
      return {
        ok: true,
        session: { id: created.id, title: created.title, projectId: created.projectId, model: created.model },
        warning:
          "Cross-session auto-dispatch depth limit (3) reached; session created without auto-running initial_message.",
      }
    }

    const framedContent = `[Сообщение из чата «${currentSession.title}» (${currentSession.id})]\n\n${initialMessage}`
    const dispatched = await host.enqueueUserMessage(auth, created.id, {
      content: framedContent,
      model,
      ...(inheritedPerm ? { permissionMode: inheritedPerm } : {}),
      ...(originCtx ? { clientContext: originCtx } : {}),
    })
    if (dispatched.runId) {
      recordCrossSessionDepth(host.crossSessionDepthByRunId, dispatched.runId, curDepth + 1)
    }

    let waitResult: CrossSessionWaitResult | null = null
    if (waitSec > 0 && !dispatched.queued) {
      waitResult = await waitForCrossSessionReply(
        host,
        created.id,
        dispatched.userMessage?.seq || 0,
        waitSec,
        signal
      )
    }

    return {
      ok: true,
      session: {
        id: created.id,
        title: created.title,
        projectId: created.projectId,
        model: created.model,
        runtime: created.runtime,
      },
      dispatched: {
        queued: dispatched.queued,
        runId: dispatched.runId || null,
        userMessageSeq: dispatched.userMessage?.seq || null,
      },
      ...(waitResult ? { replyResult: waitResult } : {}),
    }
  }

  // sessions_send_message
  const selector = String(args.session_id || "").trim()
  const rawMsg = typeof args.message === "string" ? args.message.trim() : ""
  if (!rawMsg) return { ok: false, error: "message is required" }

  const resolved = await resolveAccessibleSessionBySelector(host, auth, selector)
  if (!resolved.session) {
    return { ok: false, error: resolved.error || "Session not found" }
  }
  const target = resolved.session
  if (target.id === currentSession.id) {
    return { ok: false, error: "Cannot send a cross-session message to the current session itself." }
  }

  const curDepth = host.crossSessionDepthByRunId.get(runId) || 0
  if (curDepth >= 3) {
    return {
      ok: false,
      error: "Cross-session relay depth limit (3) reached to prevent infinite chat-to-chat loops.",
    }
  }

  const targetLastSeqRow = await host.database.queryOne<{ max_seq: number }>(
    "SELECT COALESCE(MAX(seq), 0) AS max_seq FROM session_messages WHERE session_id = ?",
    [target.id]
  )
  const beforeSeq = Number(targetLastSeqRow?.max_seq || 0)

  const originCtx = host.getLastClientContext(target) || host.getLastClientContext(currentSession)
  const modelOverride =
    typeof args.model === "string" && args.model.trim() ? args.model.trim() : undefined
  const framedContent = `[Сообщение из чата «${currentSession.title}» (${currentSession.id})]\n\n${rawMsg}`

  const dispatched = await host.enqueueUserMessage(auth, target.id, {
    content: framedContent,
    ...(modelOverride ? { model: modelOverride } : {}),
    ...(originCtx ? { clientContext: originCtx } : {}),
  })
  if (dispatched.runId) {
    recordCrossSessionDepth(host.crossSessionDepthByRunId, dispatched.runId, curDepth + 1)
  }

  const waitSec =
    typeof args.wait_for_reply_sec === "number" && Number.isFinite(args.wait_for_reply_sec)
      ? Math.max(0, Math.min(120, args.wait_for_reply_sec))
      : 0

  let waitResult: CrossSessionWaitResult | null = null
  if (waitSec > 0) {
    waitResult = await waitForCrossSessionReply(
      host,
      target.id,
      dispatched.userMessage?.seq || beforeSeq,
      waitSec,
      signal
    )
  }

  return {
    ok: true,
    targetSession: {
      id: target.id,
      title: target.title,
      status: target.status,
    },
    queued: dispatched.queued,
    runId: dispatched.runId || null,
    userMessageSeq: dispatched.userMessage?.seq || null,
    ...(waitResult ? { replyResult: waitResult } : {}),
  }
}
