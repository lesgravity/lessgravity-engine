import { basename, extname } from "node:path"
import type { FastifyInstance, FastifyReply, FastifyRequest } from "fastify"
import type { PcBridgeHub } from "../agent/pc-bridge.js"
import type { AgentSessionRunner, SessionRecord } from "../agent/runner.js"
import type { SandboxManager } from "../agent/sandbox.js"
import type { EngineDatabase, ServerSettings } from "../db/database.js"
import type { EventBus } from "../events/bus.js"
import type { HarnessExecutionTarget, HarnessId } from "../harnesses/types.js"
import type { AuthService } from "../security/auth.js"

const RAW_FILE_MIME_TYPES: Record<string, string> = {
  ".png": "image/png",
  ".jpg": "image/jpeg",
  ".jpeg": "image/jpeg",
  ".gif": "image/gif",
  ".webp": "image/webp",
  ".svg": "image/svg+xml",
  ".ico": "image/x-icon",
  ".bmp": "image/bmp",
  ".avif": "image/avif",
  ".pdf": "application/pdf",
  ".mp3": "audio/mpeg",
  ".wav": "audio/wav",
  ".ogg": "audio/ogg",
  ".m4a": "audio/mp4",
  ".flac": "audio/flac",
  ".mp4": "video/mp4",
  ".webm": "video/webm",
  ".mov": "video/quicktime",
  ".md": "text/markdown; charset=utf-8",
  ".txt": "text/plain; charset=utf-8",
  ".json": "application/json; charset=utf-8",
  ".csv": "text/csv; charset=utf-8",
  ".html": "text/html; charset=utf-8",
  ".css": "text/css; charset=utf-8",
  ".js": "text/javascript; charset=utf-8",
  ".ts": "text/plain; charset=utf-8",
  ".xml": "application/xml; charset=utf-8",
  ".yaml": "text/yaml; charset=utf-8",
  ".yml": "text/yaml; charset=utf-8",
  ".zip": "application/zip",
}

function guessRawMimeType(filePath: string): string {
  const ext = extname(filePath).toLowerCase()
  return RAW_FILE_MIME_TYPES[ext] || "application/octet-stream"
}

export function registerSessionAndBridgeRoutes(
  app: FastifyInstance,
  deps: {
    authService: AuthService
    sessions: AgentSessionRunner
    sandbox: SandboxManager
    pcBridge: PcBridgeHub
    bus: EventBus
    database?: EngineDatabase
  }
): void {
  const { authService, sessions, sandbox, pcBridge, bus, database } = deps

  async function requireOwnedSession(
    req: FastifyRequest,
    reply: FastifyReply,
    id: string
  ): Promise<SessionRecord | null> {
    const session = await sessions.getSession(id)
    if (!session) {
      reply.code(404).send({ error: { message: "Session not found" } })
      return null
    }
    if (session.userId !== req.auth!.userId && req.auth!.role !== "admin") {
      reply.code(403).send({ error: { message: "Forbidden" } })
      return null
    }
    return session
  }

  // --- Prompt Enhancer (rewrites draft prompt using the user's selected model/orchestrator) ---
  app.post("/api/prompt/enhance", { preHandler: authService.requireAuth }, async (req, reply) => {
    const body = (req.body || {}) as {
      prompt?: string
      model?: string
      reasoningEffort?: "minimal" | "low" | "medium" | "high" | "xhigh" | "max"
      sessionId?: string
    }
    if (!body.prompt?.trim()) {
      return reply.code(400).send({ error: { message: "Prompt text is required" } })
    }
    try {
      return await sessions.enhancePrompt(req.auth!, {
        prompt: body.prompt,
        model: body.model,
        reasoningEffort: body.reasoningEffort,
        sessionId: body.sessionId,
      })
    } catch (err) {
      return reply.code(400).send({ error: { message: err instanceof Error ? err.message : String(err) } })
    }
  })

  // --- Projects (default folder + session grouping) ---
  app.get("/api/projects", { preHandler: authService.requireAuth }, async (req) => {
    return { projects: await sessions.listProjects(req.auth!) }
  })

  app.post("/api/projects", { preHandler: authService.requireAuth }, async (req, reply) => {
    const body = (req.body || {}) as {
      name?: string
      rootPath?: string
      description?: string
      defaultModel?: string
      defaultSystemPrompt?: string
      defaultPermissionMode?: "ask_always" | "ask_smart" | "full_access" | ""
    }
    if (!body.name?.trim()) {
      return reply.code(400).send({ error: { message: "Project name is required" } })
    }
    const project = await sessions.createProject(req.auth!, {
      name: body.name,
      rootPath: body.rootPath,
      description: body.description,
      defaultModel: body.defaultModel,
      defaultSystemPrompt: body.defaultSystemPrompt,
      defaultPermissionMode: body.defaultPermissionMode,
    })
    return { project }
  })

  app.patch("/api/projects/:id", { preHandler: authService.requireAuth }, async (req, reply) => {
    const { id } = req.params as { id: string }
    const existing = await sessions.getProject(id)
    if (!existing) return reply.code(404).send({ error: { message: "Project not found" } })
    if (existing.userId !== req.auth!.userId && req.auth!.role !== "admin") {
      return reply.code(403).send({ error: { message: "Forbidden" } })
    }
    const updated = await sessions.updateProject(id, (req.body || {}) as never)
    return { project: updated }
  })

  app.delete("/api/projects/:id", { preHandler: authService.requireAuth }, async (req, reply) => {
    const { id } = req.params as { id: string }
    const existing = await sessions.getProject(id)
    if (!existing) return reply.code(404).send({ error: { message: "Project not found" } })
    if (existing.userId !== req.auth!.userId && req.auth!.role !== "admin") {
      return reply.code(403).send({ error: { message: "Forbidden" } })
    }
    await sessions.deleteProject(id)
    return { ok: true }
  })

  // --- Persistent Server-Side Sessions ---
  app.get("/api/sessions", { preHandler: authService.requireAuth }, async (req) => {
    const q = (req.query || {}) as { limit?: string }
    const parsedLimit = q.limit !== undefined ? Number(q.limit) : undefined
    return {
      sessions: await sessions.listSessions(
        req.auth!,
        Number.isFinite(parsedLimit) && parsedLimit! > 0 ? parsedLimit : undefined
      ),
      projects: await sessions.listProjects(req.auth!),
      pcOnline: pcBridge.isPcOnlineForUser(req.auth!.userId, {
        userId: req.auth!.userId,
        isAdmin: req.auth!.role === "admin",
      }),
    }
  })

  app.post("/api/sessions", { preHandler: authService.requireAuth }, async (req, reply) => {
    const body = (req.body || {}) as {
      title?: string
      projectId?: string | null
      model?: string
      runtime?: HarnessId | "native"
      harnessTarget?: HarnessExecutionTarget
      systemPrompt?: string
      permissionMode?: "ask_always" | "ask_smart" | "full_access"
      reasoningEffort?: "minimal" | "low" | "medium" | "high" | "xhigh" | "max"
      workingDir?: string
      clientContext?: import("../agent/runner.js").RequestClientContext
      gitRepoUrl?: string
      gitBranch?: string
    }
    try {
      const session = await sessions.createSession(req.auth!, body)
      return { session }
    } catch (err) {
      const msg = err instanceof Error ? err.message : String(err)
      return reply.code(/Forbidden/i.test(msg) ? 403 : 400).send({ error: { message: msg } })
    }
  })

  // --- Global Full-Text Search across all visible sessions (⌘⇧F) ---
  app.get("/api/sessions/search", { preHandler: authService.requireAuth }, async (req) => {
    const q = (req.query || {}) as {
      q?: string
      sessionId?: string
      projectId?: string
      role?: "user" | "assistant" | "tool" | "all"
      limit?: string
    }
    return await sessions.searchAllSessions(req.auth!, {
      query: String(q.q || ""),
      sessionId: q.sessionId,
      projectId: q.projectId,
      role: q.role,
      limit: q.limit !== undefined ? Number(q.limit) : undefined,
    })
  })

  // --- Global Active Scheduled & Event-Triggered Automations ---
  app.get("/api/automations", { preHandler: authService.requireAuth }, async (req) => {
    return { automations: await sessions.listActiveAutomations(req.auth!) }
  })

  // --- Fork / Branch a session from any message seq ---
  app.post("/api/sessions/:id/fork", { preHandler: authService.requireAuth }, async (req, reply) => {
    const { id } = req.params as { id: string }
    const body = (req.body || {}) as { upToSeq?: number; title?: string }
    try {
      return await sessions.forkSession(req.auth!, id, {
        upToSeq: body.upToSeq,
        title: body.title,
      })
    } catch (err) {
      const msg = err instanceof Error ? err.message : String(err)
      return reply
        .code(msg.includes("Forbidden") ? 403 : msg.includes("not found") ? 404 : 400)
        .send({ error: { message: msg } })
    }
  })

  app.get("/api/sessions/:id", { preHandler: authService.requireAuth }, async (req, reply) => {
    const { id } = req.params as { id: string }
    const session = await requireOwnedSession(req, reply, id)
    if (!session) return
    const q = req.query as { afterSeq?: string; limit?: string; turns?: string }
    const parsedLimit = q.limit !== undefined ? Number(q.limit) : 0
    const parsedTurns = q.turns !== undefined ? Number(q.turns) : 0
    const usePagination =
      !q.afterSeq &&
      ((Number.isFinite(parsedTurns) && parsedTurns > 0) ||
        (Number.isFinite(parsedLimit) && parsedLimit > 0))

    let messages: Awaited<ReturnType<typeof sessions.listMessages>>
    let totalMessages: number
    let hasMoreMessages: boolean
    let hasNewerMessages = false
    let oldestSeq: number | null
    let newestSeq: number | null
    let usageSummary: { tokens: number; costUsd: number } | undefined
    let turnIndex: Awaited<ReturnType<typeof sessions.listSessionTurnIndex>>

    if (usePagination) {
      const [page, totals, idxList] = await Promise.all([
        sessions.listMessagesPage(id, {
          ...(Number.isFinite(parsedTurns) && parsedTurns > 0 ? { turns: parsedTurns } : {}),
          ...(Number.isFinite(parsedLimit) && parsedLimit > 0 ? { limit: parsedLimit } : {}),
        }),
        sessions.getSessionUsageTotals(id),
        sessions.listSessionTurnIndex(id),
      ])
      messages = page.messages
      totalMessages = page.totalMessages
      hasMoreMessages = page.hasMoreMessages
      hasNewerMessages = page.hasNewerMessages
      oldestSeq = page.oldestSeq
      newestSeq = page.newestSeq
      usageSummary = totals
      turnIndex = idxList
    } else {
      const [allMsgs, idxList] = await Promise.all([
        sessions.listMessages(id, Number(q.afterSeq || 0)),
        sessions.listSessionTurnIndex(id),
      ])
      messages = allMsgs
      totalMessages = messages.length
      hasMoreMessages = false
      hasNewerMessages = false
      oldestSeq = messages.length > 0 ? messages[0].seq : null
      newestSeq = messages.length > 0 ? messages[messages.length - 1].seq : null
      turnIndex = idxList
    }

    const pendingApprovals = (
      await pcBridge.listApprovals(req.auth!.userId, req.auth!.role === "admin", "pending")
    ).filter((a) => a.sessionId === id)
    const { project, rootPath } = await sessions.getResolvedProjectRoot(session)
    const tempDir = sessions.getSessionTempInfo(session)
    return {
      session,
      project,
      workingDir: rootPath,
      tempDir,
      context: await sessions.getContextStatus(
        req.auth!,
        session,
        hasMoreMessages ? undefined : messages,
        totalMessages
      ),
      messages,
      totalMessages,
      hasMoreMessages,
      hasNewerMessages,
      oldestSeq,
      newestSeq,
      turnIndex,
      ...(usageSummary ? { usageSummary } : {}),
      pendingApprovals,
      pendingQuestion: sessions.getPendingQuestion(id),
      liveRun: sessions.getLiveRunSnapshot(id),
      queue: await sessions.getQueuedMessages(id),
      terminals: sessions.terminals.listForSession(id, session.projectId),
      subagents: sessions.listSessionSubagents(session),
      pcOnline: pcBridge.isPcOnlineForUser(session.userId, {
        userId: req.auth!.userId,
        isAdmin: req.auth!.role === "admin",
      }),
    }
  })

  app.get("/api/sessions/:id/messages", { preHandler: authService.requireAuth }, async (req, reply) => {
    const { id } = req.params as { id: string }
    const session = await requireOwnedSession(req, reply, id)
    if (!session) return
    const q = req.query as {
      beforeSeq?: string
      afterSeq?: string
      limit?: string
      turns?: string
      downToSeq?: string
      aroundSeq?: string
      turnsBefore?: string
      turnsAfter?: string
    }
    const beforeSeq = q.beforeSeq !== undefined ? Number(q.beforeSeq) : undefined
    const afterSeq = q.afterSeq !== undefined ? Number(q.afterSeq) : undefined
    const limit = q.limit !== undefined ? Number(q.limit) : undefined
    const turns = q.turns !== undefined ? Number(q.turns) : undefined
    const downToSeq = q.downToSeq !== undefined ? Number(q.downToSeq) : undefined
    const aroundSeq = q.aroundSeq !== undefined ? Number(q.aroundSeq) : undefined
    const turnsBefore = q.turnsBefore !== undefined ? Number(q.turnsBefore) : undefined
    const turnsAfter = q.turnsAfter !== undefined ? Number(q.turnsAfter) : undefined
    return await sessions.listMessagesPage(id, {
      limit,
      turns,
      beforeSeq,
      afterSeq,
      downToSeq,
      aroundSeq,
      turnsBefore,
      turnsAfter,
    })
  })

  app.get("/api/sessions/:id/subagents", { preHandler: authService.requireAuth }, async (req, reply) => {
    const { id } = req.params as { id: string }
    const session = await requireOwnedSession(req, reply, id)
    if (!session) return
    return sessions.listSessionSubagents(session)
  })

  app.get("/api/sessions/:id/subagents/search", { preHandler: authService.requireAuth }, async (req, reply) => {
    const { id } = req.params as { id: string }
    const session = await requireOwnedSession(req, reply, id)
    if (!session) return
    const q = String((req.query as { q?: string } | undefined)?.q || "").trim()
    return sessions.searchSessionSubagents(session, q)
  })

  app.get("/api/sessions/:id/subagents/:subagentId", { preHandler: authService.requireAuth }, async (req, reply) => {
    const { id, subagentId } = req.params as { id: string; subagentId: string }
    const session = await requireOwnedSession(req, reply, id)
    if (!session) return
    const detail = sessions.getSessionSubagent(session, subagentId)
    if (!detail) {
      return reply.code(404).send({ error: { message: "Subagent run not found" } })
    }
    return detail
  })

  app.post("/api/sessions/:id/subagents/:subagentId/stop", { preHandler: authService.requireAuth }, async (req, reply) => {
    const { id, subagentId } = req.params as { id: string; subagentId: string }
    const session = await requireOwnedSession(req, reply, id)
    if (!session) return
    return sessions.stopSessionSubagent(session, subagentId)
  })

  app.patch("/api/sessions/:id", { preHandler: authService.requireAuth }, async (req, reply) => {
    const { id } = req.params as { id: string }
    const existing = await requireOwnedSession(req, reply, id)
    if (!existing) return
    const rawBody = (req.body || {}) as Record<string, unknown>
    const allowedPatch: Partial<{
      title: string
      projectId: string | null
      model: string
      runtime: HarnessId | "native"
      harnessTarget: HarnessExecutionTarget
      systemPrompt: string
      permissionMode: "ask_always" | "ask_smart" | "full_access"
      reasoningEffort: "minimal" | "low" | "medium" | "high" | "xhigh" | "max" | ""
      workingDir: string
      clientContext: import("../agent/runner.js").RequestClientContext
    }> = {}
    if (typeof rawBody.title === "string") allowedPatch.title = rawBody.title
    if (rawBody.projectId === null || typeof rawBody.projectId === "string") allowedPatch.projectId = rawBody.projectId
    if (typeof rawBody.model === "string") allowedPatch.model = rawBody.model
    if (typeof rawBody.runtime === "string") allowedPatch.runtime = rawBody.runtime as HarnessId | "native"
    if (rawBody.harnessTarget === "pc" || rawBody.harnessTarget === "sandbox") {
      allowedPatch.harnessTarget = rawBody.harnessTarget
    }
    if (typeof rawBody.systemPrompt === "string") allowedPatch.systemPrompt = rawBody.systemPrompt
    if (
      rawBody.permissionMode === "ask_always" ||
      rawBody.permissionMode === "ask_smart" ||
      rawBody.permissionMode === "full_access"
    ) {
      allowedPatch.permissionMode = rawBody.permissionMode
    }
    if (typeof rawBody.reasoningEffort === "string") {
      allowedPatch.reasoningEffort = rawBody.reasoningEffort as typeof allowedPatch.reasoningEffort
    }
    if (typeof rawBody.workingDir === "string") allowedPatch.workingDir = rawBody.workingDir
    if (rawBody.clientContext && typeof rawBody.clientContext === "object") {
      allowedPatch.clientContext = rawBody.clientContext as import("../agent/runner.js").RequestClientContext
    }

    let updated: SessionRecord | null
    try {
      updated = await sessions.updateSession(id, allowedPatch, req.auth!)
    } catch (err) {
      const msg = err instanceof Error ? err.message : String(err)
      return reply.code(/Forbidden/i.test(msg) ? 403 : 400).send({ error: { message: msg } })
    }
    if (!updated) return { session: updated }
    let context: Awaited<ReturnType<typeof sessions.getContextStatus>> | undefined
    try {
      context = await sessions.getContextStatus(req.auth!, updated)
      if (updated.model !== existing.model || updated.projectId !== existing.projectId) {
        bus.publish({
          type: "session.context",
          userId: updated.userId,
          sessionId: updated.id,
          payload: { context },
        })
      }
    } catch {
      // non-fatal
    }
    return { session: updated, ...(context ? { context } : {}) }
  })

  app.delete("/api/sessions/:id", { preHandler: authService.requireAuth }, async (req, reply) => {
    const { id } = req.params as { id: string }
    const existing = await requireOwnedSession(req, reply, id)
    if (!existing) return
    await sessions.deleteSession(id)
    return { ok: true }
  })

  app.post("/api/sessions/batch-delete", { preHandler: authService.requireAuth }, async (req, reply) => {
    const body = (req.body || {}) as { sessionIds?: string[] }
    if (!Array.isArray(body.sessionIds) || body.sessionIds.length === 0) {
      return reply.code(400).send({ error: { message: "sessionIds array is required" } })
    }
    return await sessions.batchDeleteSessions(req.auth!, body.sessionIds)
  })

  app.post("/api/sessions/batch-move", { preHandler: authService.requireAuth }, async (req, reply) => {
    const body = (req.body || {}) as { sessionIds?: string[]; projectId?: string | null }
    if (!Array.isArray(body.sessionIds) || body.sessionIds.length === 0) {
      return reply.code(400).send({ error: { message: "sessionIds array is required" } })
    }
    try {
      return await sessions.batchMoveSessions(req.auth!, body.sessionIds, body.projectId ?? null)
    } catch (err) {
      const msg = err instanceof Error ? err.message : String(err)
      return reply
        .code(msg.includes("Forbidden") ? 403 : msg.includes("not found") ? 404 : 400)
        .send({ error: { message: msg } })
    }
  })

  app.post("/api/sessions/:id/messages", { preHandler: authService.requireAuth }, async (req, reply) => {
    const { id } = req.params as { id: string }
    const body = (req.body || {}) as {
      content?: string
      attachments?: Array<{
        id: string
        name: string
        mimeType: string
        size: number
        kind: "image" | "text" | "binary"
        dataUrl?: string
        textContent?: string
      }>
      model?: string
      runtime?: HarnessId | "native"
      harnessTarget?: HarnessExecutionTarget
      permissionMode?: "ask_always" | "ask_smart" | "full_access"
      reasoningEffort?: "minimal" | "low" | "medium" | "high" | "xhigh" | "max"
      queue?: boolean
      trigger?: import("../providers/types.js").QueueMessageTrigger | null
      clientContext?: import("../agent/runner.js").RequestClientContext
    }
    const hasAttachments = Array.isArray(body.attachments) && body.attachments.length > 0
    if (!body.content?.trim() && !hasAttachments) {
      return reply.code(400).send({ error: { message: "Message content or attachments required" } })
    }
    if (body.runtime !== undefined || body.harnessTarget !== undefined) {
      const existing = await requireOwnedSession(req, reply, id)
      if (!existing) return
      const patch: Partial<{ runtime: HarnessId | "native"; harnessTarget: HarnessExecutionTarget }> = {}
      if (body.runtime !== undefined) patch.runtime = body.runtime
      if (body.harnessTarget === "pc" || body.harnessTarget === "sandbox") {
        patch.harnessTarget = body.harnessTarget
      }
      if (Object.keys(patch).length > 0 && existing.status !== "running" && body.queue !== true && !body.trigger) {
        await sessions.updateSession(id, patch)
      }
    }
    try {
      const res = await sessions.enqueueUserMessage(req.auth!, id, {
        content: body.content || "",
        attachments: body.attachments,
        model: body.model,
        permissionMode: body.permissionMode,
        reasoningEffort: body.reasoningEffort,
        queue: body.queue,
        trigger: body.trigger,
        clientContext: body.clientContext,
      })
      return res
    } catch (err) {
      return reply.code(400).send({ error: { message: err instanceof Error ? err.message : String(err) } })
    }
  })

  // --- Pull Message Queue (follow-ups queued while agent is running) ---
  app.get("/api/sessions/:id/queue", { preHandler: authService.requireAuth }, async (req, reply) => {
    const { id } = req.params as { id: string }
    const session = await requireOwnedSession(req, reply, id)
    if (!session) return
    return { queue: await sessions.getQueuedMessages(id) }
  })

  app.patch("/api/sessions/:id/queue/:itemId", { preHandler: authService.requireAuth }, async (req, reply) => {
    const { id, itemId } = req.params as { id: string; itemId: string }
    const body = (req.body || {}) as {
      content?: string
      model?: string
      permissionMode?: "ask_always" | "ask_smart" | "full_access"
      reasoningEffort?: "minimal" | "low" | "medium" | "high" | "xhigh" | "max"
      trigger?: import("../providers/types.js").QueueMessageTrigger | null
      paused?: boolean
    }
    try {
      return await sessions.editQueuedMessage(req.auth!, id, itemId, body)
    } catch (err) {
      const msg = err instanceof Error ? err.message : String(err)
      return reply
        .code(msg === "Forbidden" ? 403 : msg.includes("not found") ? 404 : 400)
        .send({ error: { message: msg } })
    }
  })

  app.delete("/api/sessions/:id/queue/:itemId", { preHandler: authService.requireAuth }, async (req, reply) => {
    const { id, itemId } = req.params as { id: string; itemId: string }
    try {
      return await sessions.deleteQueuedMessage(req.auth!, id, itemId)
    } catch (err) {
      const msg = err instanceof Error ? err.message : String(err)
      return reply
        .code(msg === "Forbidden" ? 403 : msg.includes("not found") ? 404 : 400)
        .send({ error: { message: msg } })
    }
  })

  app.post("/api/sessions/:id/queue/reorder", { preHandler: authService.requireAuth }, async (req, reply) => {
    const { id } = req.params as { id: string }
    const body = (req.body || {}) as { ids?: string[] }
    if (!Array.isArray(body.ids)) {
      return reply.code(400).send({ error: { message: "ids array is required" } })
    }
    try {
      return await sessions.reorderQueuedMessages(req.auth!, id, body.ids.map(String))
    } catch (err) {
      const msg = err instanceof Error ? err.message : String(err)
      return reply
        .code(msg === "Forbidden" ? 403 : msg.includes("not found") ? 404 : 400)
        .send({ error: { message: msg } })
    }
  })

  app.post("/api/sessions/:id/queue/run-next", { preHandler: authService.requireAuth }, async (req, reply) => {
    const { id } = req.params as { id: string }
    const body = (req.body || {}) as { itemId?: string; interruptCurrent?: boolean }
    try {
      return await sessions.runNextQueuedMessage(req.auth!, id, body)
    } catch (err) {
      const msg = err instanceof Error ? err.message : String(err)
      return reply
        .code(msg === "Forbidden" ? 403 : msg.includes("not found") ? 404 : 409)
        .send({ error: { message: msg } })
    }
  })

  app.post("/api/sessions/:id/stop", { preHandler: authService.requireAuth }, async (req, reply) => {
    const { id } = req.params as { id: string }
    const session = await requireOwnedSession(req, reply, id)
    if (!session) return
    // Force-release the session even if the AbortController is already gone (e.g. after a restart):
    // stopRun() always resets status -> idle and cancels pending PC approvals/RPCs.
    const stopped = await sessions.stopRun(id, { markInterrupted: true })
    return { stopped, sessionId: id, status: "idle" }
  })

  // --- Interactive Agent Questionnaire Answer (session_ask_user) ---
  app.post(
    "/api/sessions/:id/questions/:questionId/answer",
    { preHandler: authService.requireAuth },
    async (req, reply) => {
      const { id, questionId } = req.params as { id: string; questionId: string }
      const body = (req.body || {}) as {
        answers?: Record<string, string[]>
        customText?: Record<string, string>
        cancelled?: boolean
      }
      const res = await sessions.answerUserQuestion(req.auth!, id, questionId, {
        answers: body.answers && typeof body.answers === "object" ? body.answers : {},
        customText: body.customText && typeof body.customText === "object" ? body.customText : undefined,
        cancelled: Boolean(body.cancelled),
      })
      if (!res.ok) {
        return reply
          .code(res.error === "Forbidden" ? 403 : res.error === "Session not found" ? 404 : 409)
          .send({ error: { message: res.error || "Failed to answer question" } })
      }
      return { ok: true, questionId }
    }
  )

  // --- Context window: fill meter + manual compaction (auto-compaction runs inside the agent loop) ---
  app.get("/api/sessions/:id/usage", { preHandler: authService.requireAuth }, async (req, reply) => {
    const { id } = req.params as { id: string }
    const session = await requireOwnedSession(req, reply, id)
    if (!session) return
    try {
      const usage = await sessions.getSessionUsageStats(id)
      const context = await sessions.getContextStatus(req.auth!, session)
      return { usage, context }
    } catch (err) {
      return reply.code(400).send({ error: { message: err instanceof Error ? err.message : String(err) } })
    }
  })

  app.get("/api/sessions/:id/context", { preHandler: authService.requireAuth }, async (req, reply) => {
    const { id } = req.params as { id: string }
    const session = await requireOwnedSession(req, reply, id)
    if (!session) return
    return { context: await sessions.getContextStatus(req.auth!, session) }
  })

  app.post("/api/sessions/:id/context/compact", { preHandler: authService.requireAuth }, async (req, reply) => {
    const { id } = req.params as { id: string }
    const session = await requireOwnedSession(req, reply, id)
    if (!session) return
    const body = (req.body || {}) as { mode?: "manual" | "auto" }
    try {
      const res = await sessions.compactContext(req.auth!, id, { mode: body.mode === "auto" ? "auto" : "manual" })
      if (!res.ok) {
        return reply.code(409).send({ error: { message: res.error || "Не удалось сжать контекст" }, context: res.status })
      }
      return { ok: true, context: res.status, compaction: res.compaction }
    } catch (err) {
      return reply.code(400).send({ error: { message: err instanceof Error ? err.message : String(err) } })
    }
  })

  app.post("/api/sessions/:id/continue", { preHandler: authService.requireAuth }, async (req, reply) => {
    const { id } = req.params as { id: string }
    const body = (req.body || {}) as {
      model?: string
      runtime?: HarnessId | "native"
      harnessTarget?: HarnessExecutionTarget
      permissionMode?: "ask_always" | "ask_smart" | "full_access"
      reasoningEffort?: "minimal" | "low" | "medium" | "high" | "xhigh" | "max"
      clientContext?: import("../agent/runner.js").RequestClientContext
    }
    try {
      return await sessions.continueSession(req.auth!, id, {
        model: body.model,
        runtime: body.runtime,
        harnessTarget: body.harnessTarget,
        permissionMode: body.permissionMode,
        reasoningEffort: body.reasoningEffort,
        clientContext: body.clientContext,
      })
    } catch (err) {
      return reply.code(400).send({ error: { message: err instanceof Error ? err.message : String(err) } })
    }
  })

  app.post(
    "/api/sessions/:id/messages/:msgId/edit",
    { preHandler: authService.requireAuth },
    async (req, reply) => {
      const { id, msgId } = req.params as { id: string; msgId: string }
      const body = (req.body || {}) as {
        content?: string
        attachments?: Array<{
          id: string
          name: string
          mimeType: string
          size: number
          kind: "image" | "text" | "binary"
          dataUrl?: string
          textContent?: string
          savedPath?: string
        }>
        model?: string
        permissionMode?: "ask_always" | "ask_smart" | "full_access"
        reasoningEffort?: "minimal" | "low" | "medium" | "high" | "xhigh" | "max"
        revertFiles?: boolean
        clientContext?: import("../agent/runner.js").RequestClientContext
      }
      const hasAttachments = Array.isArray(body.attachments) && body.attachments.length > 0
      if (!body.content?.trim() && !hasAttachments) {
        return reply.code(400).send({ error: { message: "Edited content or attachments required" } })
      }
      try {
        return await sessions.editMessageAndRerun(req.auth!, id, msgId, {
          content: (body.content || "").trim(),
          ...(body.attachments !== undefined ? { attachments: body.attachments } : {}),
          model: body.model,
          permissionMode: body.permissionMode,
          reasoningEffort: body.reasoningEffort,
          revertFiles: body.revertFiles,
          clientContext: body.clientContext,
        })
      } catch (err) {
        return reply.code(400).send({ error: { message: err instanceof Error ? err.message : String(err) } })
      }
    }
  )

  app.delete(
    "/api/sessions/:id/messages/:msgId",
    { preHandler: authService.requireAuth },
    async (req, reply) => {
      const { id, msgId } = req.params as { id: string; msgId: string }
      const q = (req.query || {}) as { scope?: string }
      const scope = q.scope === "single" ? "single" : "turn"
      try {
        return await sessions.deleteMessage(req.auth!, id, msgId, { scope })
      } catch (err) {
        return reply.code(400).send({ error: { message: err instanceof Error ? err.message : String(err) } })
      }
    }
  )

  app.post(
    "/api/sessions/:id/messages/:msgId/revert",
    { preHandler: authService.requireAuth },
    async (req, reply) => {
      const { id, msgId } = req.params as { id: string; msgId: string }
      const body = (req.body || {}) as { removeTarget?: boolean; revertFiles?: boolean }
      try {
        return await sessions.revertToMessage(req.auth!, id, msgId, body)
      } catch (err) {
        return reply.code(400).send({ error: { message: err instanceof Error ? err.message : String(err) } })
      }
    }
  )

  app.post(
    "/api/sessions/:id/messages/:msgId/regenerate",
    { preHandler: authService.requireAuth },
    async (req, reply) => {
      const { id, msgId } = req.params as { id: string; msgId: string }
      const body = (req.body || {}) as {
        model?: string
        permissionMode?: "ask_always" | "ask_smart" | "full_access"
        reasoningEffort?: "minimal" | "low" | "medium" | "high" | "xhigh" | "max"
        revertFiles?: boolean
      }
      try {
        return await sessions.regenerateFromMessage(req.auth!, id, msgId, body)
      } catch (err) {
        return reply.code(400).send({ error: { message: err instanceof Error ? err.message : String(err) } })
      }
    }
  )

  const formatFileRouteError = (err: unknown): { code: number; message: string } => {
    const raw = err instanceof Error ? err.message : String(err)
    const isNotFound = /ENOENT|no such file|not found/i.test(raw)
    // Strip internal host filesystem paths (`/data/session-temp/...`, `/data/workspaces/...`) from UI errors
    const sanitized = raw
      .replace(/\/data\/(?:session-temp|workspaces)\/[^\s'"]+/g, (m) => m.split("/").slice(-2).join("/"))
      .replace(/ENOENT:\s*no such file or directory,?\s*(?:stat|open|lstat)?\s*/i, "File not found: ")
    return { code: isNotFound ? 404 : 400, message: sanitized }
  }

  app.get("/api/sessions/:id/files/raw", { preHandler: authService.requireAuth }, async (req, reply) => {
    const { id } = req.params as { id: string }
    const session = await requireOwnedSession(req, reply, id)
    if (!session) return
    const q = req.query as { path?: string; download?: string }
    if (!q.path?.trim()) {
      return reply.code(400).send({ error: { message: "Query parameter 'path' is required" } })
    }
    try {
      const res = await sessions.readSandboxOrTempRawFile(session, q.path)
      const mime = guessRawMimeType(res.path)
      const fileName = basename(res.path).replace(/["\r\n]/g, "_")
      const disposition = q.download === "1" || q.download === "true" ? "attachment" : "inline"
      reply.header("Content-Type", mime)
      reply.header("Content-Length", String(res.size))
      reply.header("Content-Disposition", `${disposition}; filename*=UTF-8''${encodeURIComponent(fileName)}`)
      reply.header("Cache-Control", "no-store")
      return reply.send(res.data)
    } catch (err) {
      const fErr = formatFileRouteError(err)
      return reply.code(fErr.code).send({ error: { message: fErr.message } })
    }
  })

  app.get("/api/sessions/:id/files", { preHandler: authService.requireAuth }, async (req, reply) => {
    const { id } = req.params as { id: string }
    const session = await requireOwnedSession(req, reply, id)
    if (!session) return
    const q = req.query as { path?: string }
    if (q.path) {
      try {
        return await sessions.readSandboxOrTempFile(session, q.path, req.auth)
      } catch (err) {
        const fErr = formatFileRouteError(err)
        return reply.code(fErr.code).send({ error: { message: fErr.message } })
      }
    }
    return await sessions.listSandboxWithTemp(session)
  })

  app.put("/api/sessions/:id/files", { preHandler: authService.requireAuth }, async (req, reply) => {
    const { id } = req.params as { id: string }
    const session = await requireOwnedSession(req, reply, id)
    if (!session) return
    const body = (req.body || {}) as { path?: string; content?: string }
    if (!body.path?.trim()) {
      return reply.code(400).send({ error: { message: "File path is required" } })
    }
    try {
      return await sessions.writeSandboxOrTempFile(session, body.path, String(body.content ?? ""))
    } catch (err) {
      return reply.code(400).send({ error: { message: err instanceof Error ? err.message : String(err) } })
    }
  })

  app.delete("/api/sessions/:id/files", { preHandler: authService.requireAuth }, async (req, reply) => {
    const { id } = req.params as { id: string }
    const session = await requireOwnedSession(req, reply, id)
    if (!session) return
    const q = req.query as { path?: string }
    if (!q.path?.trim()) {
      return reply.code(400).send({ error: { message: "Query parameter 'path' is required" } })
    }
    try {
      return await sessions.deleteFileEverywhere(session, q.path)
    } catch (err) {
      return reply.code(400).send({ error: { message: err instanceof Error ? err.message : String(err) } })
    }
  })

  app.get("/api/sessions/:id/followg", { preHandler: authService.requireAuth }, async (req, reply) => {
    const { id } = req.params as { id: string }
    const session = await requireOwnedSession(req, reply, id)
    if (!session) return
    return await sessions.getFollowgInfo(session)
  })

  app.post("/api/sessions/:id/followg/sync", { preHandler: authService.requireAuth }, async (req, reply) => {
    const { id } = req.params as { id: string }
    const session = await requireOwnedSession(req, reply, id)
    if (!session) return
    const body = (req.body || {}) as {
      clientContext?: import("../agent/runner.js").RequestClientContext
      pcId?: string
    }
    if (body.clientContext) {
      await sessions.setSessionClientContext(session.id, body.clientContext)
    }
    return await sessions.syncFollowgForSession(session.id, {
      manual: true,
      targetClientId: body.pcId || body.clientContext?.pcId,
    })
  })

  app.get("/api/sessions/:id/diff", { preHandler: authService.requireAuth }, async (req, reply) => {
    const { id } = req.params as { id: string }
    const session = await requireOwnedSession(req, reply, id)
    if (!session) return
    return sandbox.getGitDiff(session.sandboxPath)
  })

  // --- Export Complete Lessgravity Session Bundle (JSON) ---
  app.get("/api/sessions/:id/export", { preHandler: authService.requireAuth }, async (req, reply) => {
    const { id } = req.params as { id: string }
    const session = await requireOwnedSession(req, reply, id)
    if (!session) return
    return await sessions.exportSessionBundle(req.auth!, session)
  })

  // --- Import External Sessions & Projects from PC AI Apps (or Lessgravity JSON Bundles) ---
  app.post(
    "/api/import/sessions",
    { preHandler: authService.requireAuth, bodyLimit: 512 * 1024 * 1024 },
    async (req, reply) => {
      const body = (req.body || {}) as {
        items?: import("../agent/runner.js").RichExternalSessionImportItem[]
        overwriteExisting?: boolean
      }
      if (!Array.isArray(body.items) || body.items.length === 0) {
        return reply.code(400).send({ error: { message: "items array with at least one session is required" } })
      }
      try {
        return await sessions.importExternalSessions(req.auth!, body.items, {
          overwriteExisting: Boolean(body.overwriteExisting),
        })
      } catch (err) {
        return reply.code(400).send({ error: { message: err instanceof Error ? err.message : String(err) } })
      }
    }
  )

  app.post(
    "/api/import/sessions/:id/append",
    { preHandler: authService.requireAuth, bodyLimit: 512 * 1024 * 1024 },
    async (req, reply) => {
      const { id } = req.params as { id: string }
      const body = (req.body || {}) as {
        messages?: import("../agent/runner.js").RichExternalSessionImportItem["messages"]
        subagents?: import("../agent/runner.js").RichExternalSessionImportItem["subagents"]
        subagentMessages?: import("../agent/runner.js").RichExternalSessionImportItem["subagentMessages"]
        importedFiles?: import("../agent/runner.js").RichExternalSessionImportItem["importedFiles"]
        importedTempFiles?: import("../agent/runner.js").RichExternalSessionImportItem["importedTempFiles"]
      }
      try {
        return await sessions.appendImportedSessionData(req.auth!, id, body)
      } catch (err) {
        const msg = err instanceof Error ? err.message : String(err)
        return reply
          .code(msg.includes("Forbidden") ? 403 : msg.includes("not found") ? 404 : 400)
          .send({ error: { message: msg } })
      }
    }
  )

  // --- Session Persistent Terminals (sandbox jailed OR PC Bridge — shared across project sessions!) ---
  app.get("/api/sessions/:id/terminals", { preHandler: authService.requireAuth }, async (req, reply) => {
    const { id } = req.params as { id: string }
    const session = await requireOwnedSession(req, reply, id)
    if (!session) return
    return { terminals: sessions.terminals.listForSession(id, session.projectId) }
  })

  app.post("/api/sessions/:id/terminals", { preHandler: authService.requireAuth }, async (req, reply) => {
    const { id } = req.params as { id: string }
    const session = await requireOwnedSession(req, reply, id)
    if (!session) return
    const body = (req.body || {}) as {
      name?: string
      target?: "sandbox" | "pc" | "ssh"
      cwd?: string
      pcId?: string
      ssh?: {
        host: string
        user?: string
        port?: number
        via?: "auto" | "pc" | "server"
        identityFile?: string
        privateKey?: string
        password?: string
        jumpHost?: string
      }
    }
    const target = body.target === "ssh" ? "ssh" : body.target === "pc" ? "pc" : "sandbox"
    const auth = req.auth!
    if (target === "sandbox" && auth.role !== "admin" && !auth.quotas.canUseSandbox) {
      return reply.code(403).send({ error: { message: "Доступ к серверной песочнице ограничен вашей ролью" } })
    }
    if (target === "pc") {
      if (auth.role !== "admin" && !auth.quotas.canUsePcBridge) {
        return reply.code(403).send({ error: { message: "Доступ к PC Bridge ограничен вашей ролью" } })
      }
      if (database && !database.getSettings().allowPcBridge) {
        return reply.code(403).send({ error: { message: "PC Bridge отключён на этом сервере" } })
      }
    }
    if (target === "ssh") {
      if (!body.ssh?.host?.trim()) {
        return reply.code(400).send({ error: { message: "Укажите SSH-хост (например user@host или алиас из ~/.ssh/config)" } })
      }
      const reqVia = body.ssh.via === "pc" || body.ssh.via === "server" ? body.ssh.via : "auto"
      if (reqVia === "pc") {
        if (auth.role !== "admin" && !auth.quotas.canUsePcBridge) {
          return reply.code(403).send({ error: { message: "Доступ к PC Bridge ограничен вашей ролью" } })
        }
        if (database && !database.getSettings().allowPcBridge) {
          return reply.code(403).send({ error: { message: "PC Bridge отключён на этом сервере" } })
        }
      } else if (reqVia === "server" && auth.role !== "admin" && !auth.quotas.canUseSandbox) {
        return reply.code(403).send({ error: { message: "Доступ к серверным терминалам ограничен вашей ролью" } })
      }
      if (reqVia === "auto" && ((auth.role !== "admin" && !auth.quotas.canUsePcBridge) || (database && !database.getSettings().allowPcBridge))) {
        body.ssh = { ...body.ssh, via: "server" }
      }
    }
    try {
      const { rootPath } = await sessions.getResolvedProjectRoot(session, {
        targetClientId: body.pcId,
        actor: { userId: req.auth!.userId, isAdmin: req.auth!.role === "admin" },
      })
      const pcBridgeAllowed =
        (auth.role === "admin" || auth.quotas.canUsePcBridge) && (!database || database.getSettings().allowPcBridge)
      const serverSshAllowed = auth.role === "admin" || auth.quotas.canUseSandbox
      const terminal = await sessions.terminals.openTerminal({
        sessionId: id,
        projectId: session.projectId,
        userId: session.userId,
        actorUserId: req.auth!.userId,
        isAdmin: req.auth!.role === "admin",
        sandboxPath: session.sandboxPath,
        target,
        ssh: body.ssh,
        allowPcBridge: pcBridgeAllowed,
        allowServerSsh: serverSshAllowed,
        targetClientId: body.pcId,
        preferredClientId: sessions.getLastClientContext(session)?.pcId,
        name: body.name,
        cwd: body.cwd || (target === "pc" ? rootPath : undefined),
        permissionMode: "full_access", // explicitly triggered by user in UI
        reason:
          target === "ssh"
            ? `User opened SSH terminal (${body.ssh?.host}) from Lessgravity UI`
            : "User opened terminal from Lessgravity UI",
      })
      return { terminal }
    } catch (err) {
      return reply.code(400).send({ error: { message: err instanceof Error ? err.message : String(err) } })
    }
  })

  app.post("/api/sessions/:id/terminals/:tid/exec", { preHandler: authService.requireAuth }, async (req, reply) => {
    const { id, tid } = req.params as { id: string; tid: string }
    const session = await requireOwnedSession(req, reply, id)
    if (!session) return
    const body = (req.body || {}) as { command?: string; waitMs?: number }
    if (!body.command?.trim()) {
      return reply.code(400).send({ error: { message: "command is required" } })
    }
    try {
      return await sessions.terminals.execInTerminal({
        sessionId: id,
        projectId: session.projectId,
        userId: session.userId,
        actorUserId: req.auth!.userId,
        isAdmin: req.auth!.role === "admin",
        terminalId: tid,
        command: body.command,
        source: "user",
        waitMs: body.waitMs,
        permissionMode: "full_access", // user manually typed command in UI
        reason: "User ran terminal command from UI",
      })
    } catch (err) {
      return reply.code(400).send({ error: { message: err instanceof Error ? err.message : String(err) } })
    }
  })

  app.get("/api/sessions/:id/terminals/:tid/output", { preHandler: authService.requireAuth }, async (req, reply) => {
    const { id, tid } = req.params as { id: string; tid: string }
    const session = await requireOwnedSession(req, reply, id)
    if (!session) return
    const q = req.query as {
      fromOffset?: string
      maxLines?: string
      commandIndex?: string
      fromCommand?: string
      toCommand?: string
      lastCommands?: string
      order?: string
      includeRaw?: string
    }
    try {
      const parseOptionalNum = (v?: string): number | undefined => {
        if (v === undefined || v === "") return undefined
        const n = Number(v)
        return Number.isFinite(n) ? n : undefined
      }
      return await sessions.terminals.readTerminal({
        sessionId: id,
        projectId: session.projectId,
        userId: session.userId,
        actorUserId: req.auth!.userId,
        isAdmin: req.auth!.role === "admin",
        terminalId: tid,
        fromOffset: parseOptionalNum(q.fromOffset),
        maxLines: parseOptionalNum(q.maxLines) ?? 250,
        commandIndex: parseOptionalNum(q.commandIndex),
        fromCommand: parseOptionalNum(q.fromCommand),
        toCommand: parseOptionalNum(q.toCommand),
        lastCommands: parseOptionalNum(q.lastCommands),
        order: q.order === "desc" ? "desc" : q.order === "asc" ? "asc" : undefined,
        includeRaw: q.includeRaw === "1" || q.includeRaw === "true",
        permissionMode: "full_access",
      })
    } catch (err) {
      return reply.code(400).send({ error: { message: err instanceof Error ? err.message : String(err) } })
    }
  })

  app.post("/api/sessions/:id/terminals/:tid/write", { preHandler: authService.requireAuth }, async (req, reply) => {
    const { id, tid } = req.params as { id: string; tid: string }
    const session = await requireOwnedSession(req, reply, id)
    if (!session) return
    const body = (req.body || {}) as { input?: string; interrupt?: boolean }
    try {
      return await sessions.terminals.writeTerminal({
        sessionId: id,
        projectId: session.projectId,
        userId: session.userId,
        actorUserId: req.auth!.userId,
        isAdmin: req.auth!.role === "admin",
        terminalId: tid,
        input: body.input,
        interrupt: Boolean(body.interrupt),
        permissionMode: "full_access",
      })
    } catch (err) {
      return reply.code(400).send({ error: { message: err instanceof Error ? err.message : String(err) } })
    }
  })

  app.delete("/api/sessions/:id/terminals/:tid", { preHandler: authService.requireAuth }, async (req, reply) => {
    const { id, tid } = req.params as { id: string; tid: string }
    const session = await requireOwnedSession(req, reply, id)
    if (!session) return
    return await sessions.terminals.closeTerminal({
      sessionId: id,
      projectId: session.projectId,
      userId: session.userId,
      actorUserId: req.auth!.userId,
      isAdmin: req.auth!.role === "admin",
      terminalId: tid,
    })
  })

  // --- Multi-PC Bridge Status, Disconnect & Manual Per-Call Approvals ---
  app.get("/api/pc-bridge/status", { preHandler: authService.requireAuth }, async (req) => {
    const userId = req.auth!.userId
    const clients = pcBridge.getClientsForUser(userId)
    const allowPcBridge = database ? database.getSettings().allowPcBridge !== false : true
    return { online: clients.length > 0, clients, allowPcBridge }
  })

  app.delete("/api/pc-bridge/binding", { preHandler: authService.requireAuth }, async (req) => {
    const userId = req.auth!.userId
    const q = (req.query || {}) as { clientId?: string }
    const res = await pcBridge.disconnectUserPcBridge(userId, q.clientId)
    if (database && res.previous) {
      await database.addAuditLog({
        actorUserId: userId,
        action: "pc_bridge.disconnect",
        targetType: "user",
        targetId: userId,
        details: {
          clientId: q.clientId || null,
          disconnected: res.disconnected,
          hostname: res.previous.hostname,
          machineId: res.previous.machineId,
        },
        ipAddress: req.ip,
      })
    }
    return { ok: true, unbound: res.disconnected > 0, disconnected: res.disconnected, previous: res.previous }
  })

  app.get("/api/pc-approvals", { preHandler: authService.requireAuth }, async (req) => {
    const q = req.query as { status?: string }
    return {
      approvals: await pcBridge.listApprovals(req.auth!.userId, req.auth!.role === "admin", q.status),
    }
  })

  app.post("/api/pc-approvals/:id/decision", { preHandler: authService.requireAuth }, async (req, reply) => {
    const { id } = req.params as { id: string }
    const existing = await pcBridge.getApproval(id)
    if (!existing) return reply.code(404).send({ error: { message: "Approval request not found" } })
    if (existing.userId !== req.auth!.userId && req.auth!.role !== "admin") {
      return reply.code(403).send({ error: { message: "Forbidden" } })
    }
    const body = (req.body || {}) as {
      approved?: boolean
      editedArgs?: Record<string, unknown>
      reason?: string
    }
    const resolved = await pcBridge.resolveApprovalDecision({
      approvalId: id,
      approved: Boolean(body.approved),
      actorUserId: req.auth!.userId,
      editedArgs: body.editedArgs,
      reason: body.reason,
    })
    if (!resolved) {
      return reply.code(409).send({ error: { message: "Approval already resolved or expired" } })
    }
    return { approval: resolved }
  })

  // --- WebSocket: Live Event Sync (/ws/events) ---
  app.get("/ws/events", { websocket: true }, async (socket, req) => {
    try {
      req.socket?.setNoDelay?.(true)
    } catch {
      // ignore
    }
    const token = authService.extractToken(req)
    const auth = await authService.authenticateToken(token)
    if (!auth || (auth.scopes.includes("gateway_only") && !auth.scopes.includes("*"))) {
      socket.close(4401, "Unauthorized")
      return
    }

    socket.send(
      JSON.stringify({
        type: "connected",
        userId: auth.userId,
        role: auth.role,
        pcOnline: pcBridge.isPcOnlineForUser(auth.userId),
      })
    )

    const unsubscribe = bus.subscribe((event) => {
      if (socket.readyState !== 1) return
      const isAdmin = auth.role === "admin"
      const visible = isAdmin || event.userId === null || event.userId === undefined || event.userId === auth.userId
      if (!visible) return
      if (!isAdmin) {
        if (event.type === "proxy.updated" && (event.userId === null || event.userId === undefined)) {
          return
        }
        if (event.type === "settings.updated" && event.payload?.settings && typeof event.payload.settings === "object") {
          const s = event.payload.settings as ServerSettings
          socket.send(
            JSON.stringify({
              ...event,
              payload: {
                settings: database
                  ? database.getPublicSettingsSnapshot()
                  : {
                      serverName: s.serverName,
                      allowPcBridge: s.allowPcBridge,
                      allowUserServerPlugins: s.allowUserServerPlugins,
                      allowUserHarnesses: s.allowUserHarnesses,
                      subagentsEnabled: s.subagentsEnabled,
                      autoCompactEnabled: s.autoCompactEnabled,
                      autoCompactAtPct: s.autoCompactAtPct,
                      serverAutoUpdatePolicy: s.serverAutoUpdatePolicy,
                    },
              },
            })
          )
          return
        }
        if (event.type === "harnesses.updated" && event.payload && typeof event.payload === "object") {
          const rawP = event.payload as Record<string, unknown>
          if (rawP.settings && typeof rawP.settings === "object") {
            const { extraEnv: _env, customBinaryPath: _bin, ...safeSettings } = rawP.settings as Record<
              string,
              unknown
            >
            socket.send(JSON.stringify({ ...event, payload: { ...rawP, settings: safeSettings } }))
            return
          }
        }
        if (event.type === "account.updated" && (event.userId === null || event.userId === undefined)) {
          if (!auth.quotas.canUseSharedAccounts) return
          const rawAcc = event.payload?.account as Record<string, unknown> | undefined
          if (rawAcc && typeof rawAcc === "object") {
            const { email: _e, billing: _b, stickyExitIp: _ip, lastError: _le, ...safeAcc } = rawAcc
            if (safeAcc.credentialSummary && typeof safeAcc.credentialSummary === "object") {
              const cs = safeAcc.credentialSummary as Record<string, unknown>
              const { secretHint: _sh, baseUrl: _bu, projectId: _pid, ...safeCs } = cs
              safeAcc.credentialSummary = safeCs
            }
            socket.send(JSON.stringify({ ...event, payload: { ...event.payload, account: safeAcc } }))
            return
          }
        }
      }
      socket.send(JSON.stringify(event))
    })

    socket.on("close", () => {
      unsubscribe()
    })
  })

  // --- WebSocket: Local PC Bridge Reverse Tunnel (/ws/pc-bridge) ---
  app.get("/ws/pc-bridge", { websocket: true }, async (socket, req) => {
    // CRITICAL: Synchronously capture any frames that arrive while async PostgreSQL token auth is in flight!
    // On localhost, Desktop sends `{ type: "register" }` immediately on WS `open` — without buffering,
    // `ws` emits 'message' before `pcBridge.registerConnection()` attaches its listener and drops `register` forever!
    const earlyMessages: Buffer[] = []
    let closedEarly = false
    const onEarlyMessage = (raw: unknown) => {
      if (earlyMessages.length >= 32) return
      if (Buffer.isBuffer(raw)) earlyMessages.push(raw)
      else if (Array.isArray(raw)) earlyMessages.push(Buffer.concat(raw as Buffer[]))
      else if (raw instanceof ArrayBuffer) earlyMessages.push(Buffer.from(raw))
      else earlyMessages.push(Buffer.from(String(raw ?? ""), "utf8"))
    }
    const onEarlyClose = () => {
      closedEarly = true
    }
    socket.on("message", onEarlyMessage)
    socket.once("close", onEarlyClose)

    const token = authService.extractToken(req)
    const auth = await authService.authenticateToken(token)
    socket.off("message", onEarlyMessage)
    socket.off("close", onEarlyClose)

    if (closedEarly || socket.readyState !== 1) return

    if (
      !auth ||
      ((auth.gatewayOnly || auth.scopes.includes("gateway_only")) && !auth.scopes.includes("*")) ||
      !auth.quotas.canUsePcBridge
    ) {
      socket.close(4403, "Unauthorized or PC Bridge not permitted")
      return
    }
    const rawHost = String(req.headers["x-forwarded-host"] || req.headers.host || "").split(",")[0].trim()
    const rawProto = String(req.headers["x-forwarded-proto"] || "").split(",")[0].trim().toLowerCase()
    const proto = rawProto === "https" || rawProto === "wss" ? "https" : "http"
    const engineOrigin = rawHost ? `${proto}://${rawHost}` : null
    const q = (req.query || {}) as { serverUrl?: string }
    const headerServerUrl = req.headers["x-lessgravity-server-url"]
    const rawServerUrl =
      (typeof q.serverUrl === "string" && q.serverUrl.trim()) ||
      (typeof headerServerUrl === "string" && headerServerUrl.trim()) ||
      null
    pcBridge.registerConnection(auth.userId, socket, {
      engineOrigin,
      serverUrl: rawServerUrl,
      initialMessages: earlyMessages,
    })
  })
}
