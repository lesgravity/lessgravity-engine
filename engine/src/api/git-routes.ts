import type { FastifyInstance } from "fastify"
import type { EngineDatabase } from "../db/database.js"
import type { AuthService } from "../security/auth.js"
import type { GitAuthService } from "../security/git-auth.js"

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
  }
): void {
  const { authService, gitAuth, database } = deps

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
}
