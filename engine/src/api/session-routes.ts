import { basename, extname } from "node:path"
import type { FastifyInstance } from "fastify"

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
import type { PcBridgeHub } from "../agent/pc-bridge.js"
import type { AgentSessionRunner } from "../agent/runner.js"
import type { SandboxManager } from "../agent/sandbox.js"
import type { EventBus } from "../events/bus.js"
import type { AuthService } from "../security/auth.js"

export function registerSessionAndBridgeRoutes(
  app: FastifyInstance,
  deps: {
    authService: AuthService
    sessions: AgentSessionRunner
    sandbox: SandboxManager
    pcBridge: PcBridgeHub
    bus: EventBus
  }
): void {
  const { authService, sessions, sandbox, pcBridge, bus } = deps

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
    return {
      sessions: await sessions.listSessions(req.auth!),
      projects: await sessions.listProjects(req.auth!),
      pcOnline: pcBridge.isPcOnlineForUser(req.auth!.userId),
    }
  })

  app.post("/api/sessions", { preHandler: authService.requireAuth }, async (req) => {
    const body = (req.body || {}) as {
      title?: string
      projectId?: string | null
      model?: string
      systemPrompt?: string
      permissionMode?: "ask_always" | "ask_smart" | "full_access"
      reasoningEffort?: "minimal" | "low" | "medium" | "high" | "xhigh" | "max"
      workingDir?: string
      gitRepoUrl?: string
      gitBranch?: string
    }
    const session = await sessions.createSession(req.auth!, body)
    return { session }
  })

  app.get("/api/sessions/:id", { preHandler: authService.requireAuth }, async (req, reply) => {
    const { id } = req.params as { id: string }
    const session = await sessions.getSession(id)
    if (!session) return reply.code(404).send({ error: { message: "Session not found" } })
    if (session.userId !== req.auth!.userId && req.auth!.role !== "admin") {
      return reply.code(403).send({ error: { message: "Forbidden" } })
    }
    const q = req.query as { afterSeq?: string }
    const messages = await sessions.listMessages(id, Number(q.afterSeq || 0))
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
      context: await sessions.getContextStatus(req.auth!, session),
      messages,
      pendingApprovals,
      pendingQuestion: sessions.getPendingQuestion(id),
      queue: await sessions.getQueuedMessages(id),
      terminals: sessions.terminals.listForSession(id),
      pcOnline: pcBridge.isPcOnlineForUser(session.userId),
    }
  })

  app.patch("/api/sessions/:id", { preHandler: authService.requireAuth }, async (req, reply) => {
    const { id } = req.params as { id: string }
    const existing = await sessions.getSession(id)
    if (!existing) return reply.code(404).send({ error: { message: "Session not found" } })
    if (existing.userId !== req.auth!.userId && req.auth!.role !== "admin") {
      return reply.code(403).send({ error: { message: "Forbidden" } })
    }
    const updated = await sessions.updateSession(id, (req.body || {}) as never)
    return { session: updated }
  })

  app.delete("/api/sessions/:id", { preHandler: authService.requireAuth }, async (req, reply) => {
    const { id } = req.params as { id: string }
    const existing = await sessions.getSession(id)
    if (!existing) return reply.code(404).send({ error: { message: "Session not found" } })
    if (existing.userId !== req.auth!.userId && req.auth!.role !== "admin") {
      return reply.code(403).send({ error: { message: "Forbidden" } })
    }
    await sessions.deleteSession(id)
    return { ok: true }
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
      permissionMode?: "ask_always" | "ask_smart" | "full_access"
      reasoningEffort?: "minimal" | "low" | "medium" | "high" | "xhigh" | "max"
      queue?: boolean
      clientPlugins?: unknown[]
    }
    const hasAttachments = Array.isArray(body.attachments) && body.attachments.length > 0
    if (!body.content?.trim() && !hasAttachments) {
      return reply.code(400).send({ error: { message: "Message content or attachments required" } })
    }
    try {
      const res = await sessions.enqueueUserMessage(req.auth!, id, {
        content: body.content || "",
        attachments: body.attachments,
        model: body.model,
        permissionMode: body.permissionMode,
        reasoningEffort: body.reasoningEffort,
        queue: body.queue,
        clientPlugins: Array.isArray(body.clientPlugins) ? (body.clientPlugins as never) : undefined,
      })
      return res
    } catch (err) {
      return reply.code(400).send({ error: { message: err instanceof Error ? err.message : String(err) } })
    }
  })

  // --- Pull Message Queue (follow-ups queued while agent is running) ---
  app.get("/api/sessions/:id/queue", { preHandler: authService.requireAuth }, async (req, reply) => {
    const { id } = req.params as { id: string }
    const session = await sessions.getSession(id)
    if (!session) return reply.code(404).send({ error: { message: "Session not found" } })
    if (session.userId !== req.auth!.userId && req.auth!.role !== "admin") {
      return reply.code(403).send({ error: { message: "Forbidden" } })
    }
    return { queue: await sessions.getQueuedMessages(id) }
  })

  app.patch("/api/sessions/:id/queue/:itemId", { preHandler: authService.requireAuth }, async (req, reply) => {
    const { id, itemId } = req.params as { id: string; itemId: string }
    const body = (req.body || {}) as {
      content?: string
      model?: string
      permissionMode?: "ask_always" | "ask_smart" | "full_access"
      reasoningEffort?: "minimal" | "low" | "medium" | "high" | "xhigh" | "max"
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
    const session = await sessions.getSession(id)
    if (!session) return reply.code(404).send({ error: { message: "Session not found" } })
    if (session.userId !== req.auth!.userId && req.auth!.role !== "admin") {
      return reply.code(403).send({ error: { message: "Forbidden" } })
    }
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
    const session = await sessions.getSession(id)
    if (!session) return reply.code(404).send({ error: { message: "Session not found" } })
    if (session.userId !== req.auth!.userId && req.auth!.role !== "admin") {
      return reply.code(403).send({ error: { message: "Forbidden" } })
    }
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
    const session = await sessions.getSession(id)
    if (!session) return reply.code(404).send({ error: { message: "Session not found" } })
    if (session.userId !== req.auth!.userId && req.auth!.role !== "admin") {
      return reply.code(403).send({ error: { message: "Forbidden" } })
    }
    return { context: await sessions.getContextStatus(req.auth!, session) }
  })

  app.post("/api/sessions/:id/context/compact", { preHandler: authService.requireAuth }, async (req, reply) => {
    const { id } = req.params as { id: string }
    const session = await sessions.getSession(id)
    if (!session) return reply.code(404).send({ error: { message: "Session not found" } })
    if (session.userId !== req.auth!.userId && req.auth!.role !== "admin") {
      return reply.code(403).send({ error: { message: "Forbidden" } })
    }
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
      permissionMode?: "ask_always" | "ask_smart" | "full_access"
      reasoningEffort?: "minimal" | "low" | "medium" | "high" | "xhigh" | "max"
      clientPlugins?: unknown[]
    }
    try {
      return await sessions.continueSession(req.auth!, id, {
        model: body.model,
        permissionMode: body.permissionMode,
        reasoningEffort: body.reasoningEffort,
        clientPlugins: Array.isArray(body.clientPlugins) ? (body.clientPlugins as never) : undefined,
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
        model?: string
        permissionMode?: "ask_always" | "ask_smart" | "full_access"
        reasoningEffort?: "minimal" | "low" | "medium" | "high" | "xhigh" | "max"
        revertFiles?: boolean
      }
      if (!body.content?.trim()) {
        return reply.code(400).send({ error: { message: "Edited content is required" } })
      }
      try {
        return await sessions.editMessageAndRerun(req.auth!, id, msgId, {
          content: body.content.trim(),
          model: body.model,
          permissionMode: body.permissionMode,
          reasoningEffort: body.reasoningEffort,
          revertFiles: body.revertFiles,
        })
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

  app.get("/api/sessions/:id/files/raw", { preHandler: authService.requireAuth }, async (req, reply) => {
    const { id } = req.params as { id: string }
    const session = await sessions.getSession(id)
    if (!session) return reply.code(404).send({ error: { message: "Session not found" } })
    if (session.userId !== req.auth!.userId && req.auth!.role !== "admin") {
      return reply.code(403).send({ error: { message: "Forbidden" } })
    }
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
      return reply.code(400).send({ error: { message: err instanceof Error ? err.message : String(err) } })
    }
  })

  app.get("/api/sessions/:id/files", { preHandler: authService.requireAuth }, async (req, reply) => {
    const { id } = req.params as { id: string }
    const session = await sessions.getSession(id)
    if (!session) return reply.code(404).send({ error: { message: "Session not found" } })
    if (session.userId !== req.auth!.userId && req.auth!.role !== "admin") {
      return reply.code(403).send({ error: { message: "Forbidden" } })
    }
    const q = req.query as { path?: string }
    if (q.path) {
      try {
        return await sessions.readSandboxOrTempFile(session, q.path)
      } catch (err) {
        return reply.code(400).send({ error: { message: err instanceof Error ? err.message : String(err) } })
      }
    }
    return await sessions.listSandboxWithTemp(session)
  })

  app.put("/api/sessions/:id/files", { preHandler: authService.requireAuth }, async (req, reply) => {
    const { id } = req.params as { id: string }
    const session = await sessions.getSession(id)
    if (!session) return reply.code(404).send({ error: { message: "Session not found" } })
    if (session.userId !== req.auth!.userId && req.auth!.role !== "admin") {
      return reply.code(403).send({ error: { message: "Forbidden" } })
    }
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
    const session = await sessions.getSession(id)
    if (!session) return reply.code(404).send({ error: { message: "Session not found" } })
    if (session.userId !== req.auth!.userId && req.auth!.role !== "admin") {
      return reply.code(403).send({ error: { message: "Forbidden" } })
    }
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
    const session = await sessions.getSession(id)
    if (!session) return reply.code(404).send({ error: { message: "Session not found" } })
    if (session.userId !== req.auth!.userId && req.auth!.role !== "admin") {
      return reply.code(403).send({ error: { message: "Forbidden" } })
    }
    return await sessions.getFollowgInfo(session)
  })

  app.post("/api/sessions/:id/followg/sync", { preHandler: authService.requireAuth }, async (req, reply) => {
    const { id } = req.params as { id: string }
    const session = await sessions.getSession(id)
    if (!session) return reply.code(404).send({ error: { message: "Session not found" } })
    if (session.userId !== req.auth!.userId && req.auth!.role !== "admin") {
      return reply.code(403).send({ error: { message: "Forbidden" } })
    }
    return await sessions.syncFollowgForSession(session.id, { manual: true })
  })

  app.get("/api/sessions/:id/diff", { preHandler: authService.requireAuth }, async (req, reply) => {
    const { id } = req.params as { id: string }
    const session = await sessions.getSession(id)
    if (!session) return reply.code(404).send({ error: { message: "Session not found" } })
    if (session.userId !== req.auth!.userId && req.auth!.role !== "admin") {
      return reply.code(403).send({ error: { message: "Forbidden" } })
    }
    return sandbox.getGitDiff(session.sandboxPath)
  })

  // --- Import External Sessions & Projects from PC AI Apps ---
  app.post("/api/import/sessions", { preHandler: authService.requireAuth }, async (req, reply) => {
    const body = (req.body || {}) as {
      items?: Array<{
        externalKey: string
        sourceApp: string
        title: string
        projectName?: string
        projectRootPath?: string
        migratedAppDataDir?: string
        importedFiles?: Array<{ path: string; encoding?: "base64" | "utf8"; data: string }>
        model?: string
        createdAt?: string
        updatedAt?: string
        messages: Array<{
          role: "user" | "assistant" | "system" | "tool"
          content: string
          thinking?: string
          model?: string
          toolName?: string
          createdAt?: string
        }>
      }>
    }
    if (!Array.isArray(body.items) || body.items.length === 0) {
      return reply.code(400).send({ error: { message: "items array with at least one session is required" } })
    }
    try {
      return await sessions.importExternalSessions(req.auth!, body.items)
    } catch (err) {
      return reply.code(400).send({ error: { message: err instanceof Error ? err.message : String(err) } })
    }
  })

  // --- Session Persistent Terminals (sandbox jailed OR PC Bridge) ---
  app.get("/api/sessions/:id/terminals", { preHandler: authService.requireAuth }, async (req, reply) => {
    const { id } = req.params as { id: string }
    const session = await sessions.getSession(id)
    if (!session) return reply.code(404).send({ error: { message: "Session not found" } })
    if (session.userId !== req.auth!.userId && req.auth!.role !== "admin") {
      return reply.code(403).send({ error: { message: "Forbidden" } })
    }
    return { terminals: sessions.terminals.listForSession(id) }
  })

  app.post("/api/sessions/:id/terminals", { preHandler: authService.requireAuth }, async (req, reply) => {
    const { id } = req.params as { id: string }
    const session = await sessions.getSession(id)
    if (!session) return reply.code(404).send({ error: { message: "Session not found" } })
    if (session.userId !== req.auth!.userId && req.auth!.role !== "admin") {
      return reply.code(403).send({ error: { message: "Forbidden" } })
    }
    const body = (req.body || {}) as { name?: string; target?: "sandbox" | "pc"; cwd?: string }
    const target = body.target === "pc" ? "pc" : "sandbox"
    try {
      const { rootPath } = await sessions.getResolvedProjectRoot(session)
      const terminal = await sessions.terminals.openTerminal({
        sessionId: id,
        userId: session.userId,
        sandboxPath: session.sandboxPath,
        target,
        name: body.name,
        cwd: body.cwd || (target === "pc" ? rootPath : undefined),
        permissionMode: "full_access", // explicitly triggered by user in UI
        reason: "User opened terminal from Lessgravity UI",
      })
      return { terminal }
    } catch (err) {
      return reply.code(400).send({ error: { message: err instanceof Error ? err.message : String(err) } })
    }
  })

  app.post("/api/sessions/:id/terminals/:tid/exec", { preHandler: authService.requireAuth }, async (req, reply) => {
    const { id, tid } = req.params as { id: string; tid: string }
    const session = await sessions.getSession(id)
    if (!session) return reply.code(404).send({ error: { message: "Session not found" } })
    if (session.userId !== req.auth!.userId && req.auth!.role !== "admin") {
      return reply.code(403).send({ error: { message: "Forbidden" } })
    }
    const body = (req.body || {}) as { command?: string; waitMs?: number }
    if (!body.command?.trim()) {
      return reply.code(400).send({ error: { message: "command is required" } })
    }
    try {
      return await sessions.terminals.execInTerminal({
        sessionId: id,
        userId: session.userId,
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
    const session = await sessions.getSession(id)
    if (!session) return reply.code(404).send({ error: { message: "Session not found" } })
    if (session.userId !== req.auth!.userId && req.auth!.role !== "admin") {
      return reply.code(403).send({ error: { message: "Forbidden" } })
    }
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
        userId: session.userId,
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
    const session = await sessions.getSession(id)
    if (!session) return reply.code(404).send({ error: { message: "Session not found" } })
    if (session.userId !== req.auth!.userId && req.auth!.role !== "admin") {
      return reply.code(403).send({ error: { message: "Forbidden" } })
    }
    const body = (req.body || {}) as { input?: string; interrupt?: boolean }
    try {
      return await sessions.terminals.writeTerminal({
        sessionId: id,
        userId: session.userId,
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
    const session = await sessions.getSession(id)
    if (!session) return reply.code(404).send({ error: { message: "Session not found" } })
    if (session.userId !== req.auth!.userId && req.auth!.role !== "admin") {
      return reply.code(403).send({ error: { message: "Forbidden" } })
    }
    return await sessions.terminals.closeTerminal({
      sessionId: id,
      userId: session.userId,
      terminalId: tid,
    })
  })

  // --- Local PC Bridge Status & Manual Per-Call Approvals ---
  app.get("/api/pc-bridge/status", { preHandler: authService.requireAuth }, async (req) => {
    const clients = pcBridge.getClientsForUser(req.auth!.userId)
    return { online: clients.length > 0, clients }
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
    const token = authService.extractToken(req)
    const auth = await authService.authenticateToken(token)
    if (!auth) {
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
      const visible =
        auth.role === "admin" || event.userId === null || event.userId === undefined || event.userId === auth.userId
      if (!visible) return
      socket.send(JSON.stringify(event))
    })

    socket.on("close", () => {
      unsubscribe()
    })
  })

  // --- WebSocket: Local PC Bridge Reverse Tunnel (/ws/pc-bridge) ---
  app.get("/ws/pc-bridge", { websocket: true }, async (socket, req) => {
    const token = authService.extractToken(req)
    const auth = await authService.authenticateToken(token)
    if (!auth || !auth.quotas.canUsePcBridge) {
      socket.close(4403, "Unauthorized or PC Bridge not permitted")
      return
    }
    pcBridge.registerConnection(auth.userId, socket)
  })
}
