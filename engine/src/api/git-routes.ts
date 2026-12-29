import type { FastifyInstance, FastifyReply, FastifyRequest } from "fastify"
import type { PcBridgeHub } from "../agent/pc-bridge.js"
import type { AgentSessionRunner } from "../agent/runner.js"
import type { SessionGitManager } from "../agent/session-git.js"
import type { EngineDatabase } from "../db/database.js"
import type { AuthService } from "../security/auth.js"
import type { GitAuthService } from "../security/git-auth.js"
import { generateId } from "../security/crypto.js"

function isLoopbackIp(ip: string | undefined): boolean {
  const clean = String(ip || "").trim()
  return clean === "127.0.0.1" || clean === "::1" || clean === "::ffff:127.0.0.1"
}

export function registerGitRoutes(
  app: FastifyInstance,
  deps: {
    authService: AuthService
    gitAuth: GitAuthService
    database: EngineDatabase
    pcBridge?: PcBridgeHub
    sessions?: AgentSessionRunner
    sessionGit?: SessionGitManager
  }
): void {
  const { authService, gitAuth, database, pcBridge, sessions, sessionGit } = deps

  // Loopback-only internal Git askpass broker (called by /usr/local/bin/lg-git-askpass inside sandbox)
  app.post("/internal/git-auth", async (req, reply) => {
    const remoteIp = req.socket?.remoteAddress || req.ip
    if (!isLoopbackIp(remoteIp)) {
      return reply.code(403).type("text/plain").send("Forbidden")
    }
    const body = (req.body || {}) as { ticket?: string; prompt?: string; host?: string }
    const res = gitAuth.resolveInternalGitAuth({
      ticket: String(body.ticket || ""),
      prompt: String(body.prompt || ""),
      host: body.host ? String(body.host) : undefined,
    })
    if (!res.ok) {
      return reply.code(401).type("text/plain").send("")
    }
    return reply.code(200).type("text/plain").send(res.value)
  })

  app.get("/api/git/credentials", { preHandler: authService.requireAuth }, async (req) => {
    const auth = req.auth!
    const credentials = await gitAuth.listCredentials({
      userId: auth.userId,
      isAdmin: auth.role === "admin",
    })
    const settings = database.getSettings()
    return {
      credentials,
      allowSandboxGitAuth: settings.allowSandboxGitAuth !== false,
      canUseGitAuth: auth.quotas?.canUseGitAuth !== false,
    }
  })

  app.post("/api/git/credentials", { preHandler: authService.requireAuth }, async (req, reply) => {
    const auth = req.auth!
    const body = (req.body || {}) as {
      label?: string
      provider?: string
      host?: string
      username?: string
      token?: string
      authorName?: string
      authorEmail?: string
      defaultBranch?: string
      isShared?: boolean
      enabled?: boolean
    }
    try {
      const credential = await gitAuth.createCredential(
        { userId: auth.userId, isAdmin: auth.role === "admin" },
        {
          label: body.label,
          provider: body.provider,
          host: body.host,
          username: body.username,
          token: String(body.token || ""),
          authorName: body.authorName,
          authorEmail: body.authorEmail,
          defaultBranch: body.defaultBranch,
          isShared: body.isShared,
          enabled: body.enabled,
        }
      )
      await database.addAuditLog({
        actorUserId: auth.userId,
        action: "git.credential.create",
        targetType: "git_credential",
        targetId: credential.id,
        details: { host: credential.host, provider: credential.provider, isShared: credential.isShared },
        ipAddress: req.ip,
      })
      return { ok: true, credential }
    } catch (err) {
      return reply.code(400).send({ error: err instanceof Error ? err.message : String(err) })
    }
  })

  app.patch("/api/git/credentials/:id", { preHandler: authService.requireAuth }, async (req, reply) => {
    const auth = req.auth!
    const { id } = req.params as { id: string }
    const body = (req.body || {}) as {
      label?: string
      provider?: string
      host?: string
      username?: string
      token?: string
      authorName?: string
      authorEmail?: string
      defaultBranch?: string
      isShared?: boolean
      enabled?: boolean
    }
    try {
      const credential = await gitAuth.updateCredential(
        id,
        { userId: auth.userId, isAdmin: auth.role === "admin" },
        body
      )
      return { ok: true, credential }
    } catch (err) {
      const msg = err instanceof Error ? err.message : String(err)
      return reply.code(msg.includes("Forbidden") ? 403 : msg.includes("not found") ? 404 : 400).send({ error: msg })
    }
  })

  app.delete("/api/git/credentials/:id", { preHandler: authService.requireAuth }, async (req, reply) => {
    const auth = req.auth!
    const { id } = req.params as { id: string }
    try {
      const deleted = await gitAuth.deleteCredential(id, {
        userId: auth.userId,
        isAdmin: auth.role === "admin",
      })
      if (!deleted) return reply.code(404).send({ error: "Git credential not found" })
      await database.addAuditLog({
        actorUserId: auth.userId,
        action: "git.credential.delete",
        targetType: "git_credential",
        targetId: id,
        ipAddress: req.ip,
      })
      return { ok: true }
    } catch (err) {
      const msg = err instanceof Error ? err.message : String(err)
      return reply.code(msg.includes("Forbidden") ? 403 : 400).send({ error: msg })
    }
  })

  app.post("/api/git/credentials/detect-pc", { preHandler: authService.requireAuth }, async (req, reply) => {
    const auth = req.auth!
    if (!pcBridge) {
      return reply.code(400).send({ error: "PC Bridge is not enabled on this server" })
    }
    const body = (req.body || {}) as { pcId?: string; hosts?: string[] }
    const actor = { userId: auth.userId, isAdmin: auth.role === "admin" }
    if (!pcBridge.isPcOnlineForUser(auth.userId, actor)) {
      return reply.code(400).send({ error: "Нет подключённого ПК через PC Bridge" })
    }
    try {
      const rpc = await pcBridge.requestAndExecutePcTool({
        userId: auth.userId,
        actorUserId: auth.userId,
        isAdmin: auth.role === "admin",
        targetClientId: typeof body.pcId === "string" && body.pcId.trim() ? body.pcId.trim() : undefined,
        sessionId: "settings_git_import",
        runId: "settings_git_import",
        toolCallId: generateId("pcgit"),
        toolName: "pc_git_detect_credentials",
        args: {
          ...(Array.isArray(body.hosts) ? { hosts: body.hosts } : {}),
        },
        reason: "Импорт локальных Git-настроек и токенов с ПК в настройки песочницы",
        permissionMode: "full_access",
        timeoutMs: 25_000,
      })
      if (!rpc.ok) {
        return reply.code(400).send({ error: rpc.error || "Не удалось прочитать настройки Git с ПК" })
      }
      return { ok: true, ...(typeof rpc.data === "object" && rpc.data ? rpc.data : {}) }
    } catch (err) {
      return reply.code(400).send({ error: err instanceof Error ? err.message : String(err) })
    }
  })

  app.post("/api/git/credentials/:id/test", { preHandler: authService.requireAuth }, async (req, reply) => {
    const auth = req.auth!
    const { id } = req.params as { id: string }
    try {
      const result = await gitAuth.testCredential(id, {
        userId: auth.userId,
        isAdmin: auth.role === "admin",
      })
      return result
    } catch (err) {
      const msg = err instanceof Error ? err.message : String(err)
      return reply.code(msg.includes("Forbidden") ? 403 : msg.includes("not found") ? 404 : 400).send({ error: msg })
    }
  })

  // --- Serverless Multi-Repo Session Git Workspace & Diff Review API (works with or without PC Bridge!) ---
  if (sessions && sessionGit) {
    const requireSession = async (req: FastifyRequest, reply: FastifyReply, id: string) => {
      const sess = await sessions.getSession(id)
      if (!sess) {
        reply.code(404).send({ error: { message: "Session not found" } })
        return null
      }
      if (sess.userId !== req.auth!.userId && req.auth!.role !== "admin") {
        reply.code(403).send({ error: { message: "Forbidden" } })
        return null
      }
      return sess
    }

    app.get("/api/sessions/:id/git/repos", { preHandler: authService.requireAuth }, async (req, reply) => {
      const { id } = req.params as { id: string }
      const sess = await requireSession(req, reply, id)
      if (!sess) return
      try {
        const repos = await sessionGit.listRepos(sess, req.auth!)
        return { repos }
      } catch (err) {
        return reply.code(400).send({ error: { message: err instanceof Error ? err.message : String(err) } })
      }
    })

    app.post("/api/sessions/:id/git/repos", { preHandler: authService.requireAuth }, async (req, reply) => {
      const { id } = req.params as { id: string }
      const sess = await requireSession(req, reply, id)
      if (!sess) return
      const body = (req.body || {}) as {
        url?: string
        urls?: string[]
        localPath?: string
        name?: string
        mountPath?: string
        branch?: string
        credentialId?: string | null
      }
      try {
        return await sessionGit.attachMultipleRepos(sess, req.auth!, {
          url: body.url,
          urls: Array.isArray(body.urls) ? body.urls : undefined,
          localPath: body.localPath,
          name: body.name,
          mountPath: body.mountPath,
          branch: body.branch,
          credentialId: body.credentialId,
        })
      } catch (err) {
        return reply.code(400).send({ error: { message: err instanceof Error ? err.message : String(err) } })
      }
    })

    app.delete("/api/sessions/:id/git/repos/:repoId", { preHandler: authService.requireAuth }, async (req, reply) => {
      const { id, repoId } = req.params as { id: string; repoId: string }
      const sess = await requireSession(req, reply, id)
      if (!sess) return
      const q = (req.query || {}) as { deleteFiles?: string }
      try {
        return await sessionGit.detachRepo(sess, req.auth!, decodeURIComponent(repoId), q.deleteFiles === "1" || q.deleteFiles === "true")
      } catch (err) {
        return reply.code(400).send({ error: { message: err instanceof Error ? err.message : String(err) } })
      }
    })

    app.get("/api/sessions/:id/git/status", { preHandler: authService.requireAuth }, async (req, reply) => {
      const { id } = req.params as { id: string }
      const sess = await requireSession(req, reply, id)
      if (!sess) return
      const q = (req.query || {}) as { repo?: string }
      try {
        return await sessionGit.getStatus(sess, req.auth!, q.repo || ".")
      } catch (err) {
        return reply.code(400).send({ error: { message: err instanceof Error ? err.message : String(err) } })
      }
    })

    app.get("/api/sessions/:id/git/diff", { preHandler: authService.requireAuth }, async (req, reply) => {
      const { id } = req.params as { id: string }
      const sess = await requireSession(req, reply, id)
      if (!sess) return
      const q = (req.query || {}) as { repo?: string; path?: string; staged?: string }
      if (!q.path) return reply.code(400).send({ error: { message: "path query parameter is required" } })
      try {
        return await sessionGit.getDiff(sess, req.auth!, {
          mountPath: q.repo || ".",
          filePath: q.path,
          staged: q.staged === "1" || q.staged === "true",
        })
      } catch (err) {
        return reply.code(400).send({ error: { message: err instanceof Error ? err.message : String(err) } })
      }
    })

    app.post("/api/sessions/:id/git/stage", { preHandler: authService.requireAuth }, async (req, reply) => {
      const { id } = req.params as { id: string }
      const sess = await requireSession(req, reply, id)
      if (!sess) return
      const body = (req.body || {}) as { repo?: string; paths?: string[]; all?: boolean }
      try {
        return await sessionGit.stageFiles(sess, req.auth!, {
          mountPath: body.repo || ".",
          paths: body.paths,
          all: body.all,
        })
      } catch (err) {
        return reply.code(400).send({ error: { message: err instanceof Error ? err.message : String(err) } })
      }
    })

    app.post("/api/sessions/:id/git/unstage", { preHandler: authService.requireAuth }, async (req, reply) => {
      const { id } = req.params as { id: string }
      const sess = await requireSession(req, reply, id)
      if (!sess) return
      const body = (req.body || {}) as { repo?: string; paths?: string[]; all?: boolean }
      try {
        return await sessionGit.unstageFiles(sess, req.auth!, {
          mountPath: body.repo || ".",
          paths: body.paths,
          all: body.all,
        })
      } catch (err) {
        return reply.code(400).send({ error: { message: err instanceof Error ? err.message : String(err) } })
      }
    })

    app.post("/api/sessions/:id/git/discard", { preHandler: authService.requireAuth }, async (req, reply) => {
      const { id } = req.params as { id: string }
      const sess = await requireSession(req, reply, id)
      if (!sess) return
      const body = (req.body || {}) as { repo?: string; paths?: string[] }
      try {
        return await sessionGit.discardFiles(sess, req.auth!, {
          mountPath: body.repo || ".",
          paths: Array.isArray(body.paths) ? body.paths : [],
        })
      } catch (err) {
        return reply.code(400).send({ error: { message: err instanceof Error ? err.message : String(err) } })
      }
    })

    app.post("/api/sessions/:id/git/commit", { preHandler: authService.requireAuth }, async (req, reply) => {
      const { id } = req.params as { id: string }
      const sess = await requireSession(req, reply, id)
      if (!sess) return
      const body = (req.body || {}) as { repo?: string; message?: string; stageAll?: boolean; amend?: boolean }
      try {
        return await sessionGit.commit(sess, req.auth!, {
          mountPath: body.repo || ".",
          message: String(body.message || ""),
          stageAll: body.stageAll,
          amend: body.amend,
        })
      } catch (err) {
        return reply.code(400).send({ error: { message: err instanceof Error ? err.message : String(err) } })
      }
    })

    app.post("/api/sessions/:id/git/sync", { preHandler: authService.requireAuth }, async (req, reply) => {
      const { id } = req.params as { id: string }
      const sess = await requireSession(req, reply, id)
      if (!sess) return
      const body = (req.body || {}) as { repo?: string; action?: "fetch" | "pull" | "push" | "sync" }
      const action = body.action === "fetch" || body.action === "pull" || body.action === "push" ? body.action : "sync"
      try {
        return await sessionGit.syncRepo(sess, req.auth!, {
          mountPath: body.repo || ".",
          action,
        })
      } catch (err) {
        return reply.code(400).send({ error: { message: err instanceof Error ? err.message : String(err) } })
      }
    })

    app.post("/api/sessions/:id/git/checkout", { preHandler: authService.requireAuth }, async (req, reply) => {
      const { id } = req.params as { id: string }
      const sess = await requireSession(req, reply, id)
      if (!sess) return
      const body = (req.body || {}) as { repo?: string; branch?: string; create?: boolean }
      try {
        return await sessionGit.checkoutBranch(sess, req.auth!, {
          mountPath: body.repo || ".",
          branch: String(body.branch || ""),
          create: body.create,
        })
      } catch (err) {
        return reply.code(400).send({ error: { message: err instanceof Error ? err.message : String(err) } })
      }
    })

    app.post("/api/sessions/:id/git/generate-commit-message", { preHandler: authService.requireAuth }, async (req, reply) => {
      const { id } = req.params as { id: string }
      const sess = await requireSession(req, reply, id)
      if (!sess) return
      const body = (req.body || {}) as { repo?: string }
      try {
        return await sessionGit.generateCommitMessage(sess, req.auth!, {
          mountPath: body.repo || ".",
        })
      } catch (err) {
        return reply.code(400).send({ error: { message: err instanceof Error ? err.message : String(err) } })
      }
    })
  }
}
