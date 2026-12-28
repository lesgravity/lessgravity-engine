import type { FastifyInstance } from "fastify"
import type { PcBridgeHub } from "../agent/pc-bridge.js"
import type { AuthService } from "../security/auth.js"
import type { EngineEnv } from "../config/env.js"
import type { EngineDatabase } from "../db/database.js"
import type { PluginMcpRuntime } from "../plugins/mcp-client.js"
import type {
  CreateMcpServerInput,
  McpExecTarget,
  McpServerManager,
  UpdateMcpServerInput,
} from "../plugins/mcp-manager.js"

export function registerMcpRoutes(
  app: FastifyInstance,
  deps: {
    authService: AuthService
    mcpServers: McpServerManager
    mcpRuntime: PluginMcpRuntime
    pcBridge: PcBridgeHub
    database: EngineDatabase
    env: EngineEnv
  }
): void {
  const { authService, mcpServers, mcpRuntime, pcBridge, database, env } = deps

  app.get("/api/mcp-servers", { preHandler: authService.requireAuth }, async (req) => {
    const auth = req.auth!
    const list = await mcpServers.listForActor({
      userId: auth.userId,
      isAdmin: auth.role === "admin",
    })
    return {
      servers: list.map((s) => mcpServers.toPublic(s)),
      pcOnline: pcBridge.isPcOnlineForUser(auth.userId, {
        userId: auth.userId,
        isAdmin: auth.role === "admin",
      }),
    }
  })

  app.post("/api/mcp-servers", { preHandler: authService.requireAuth }, async (req, reply) => {
    const auth = req.auth!
    const body = (req.body || {}) as CreateMcpServerInput
    try {
      const created = await mcpServers.create(body, {
        userId: auth.userId,
        isAdmin: auth.role === "admin",
      })
      mcpRuntime.invalidateCache(`standalone:${created.id}`)
      mcpRuntime.invalidateCache(created.name)
      await database.addAuditLog({
        actorUserId: auth.userId,
        action: "mcp_server.create",
        targetType: "mcp_server",
        targetId: created.id,
        details: {
          name: created.name,
          transport: created.transport,
          target: created.target,
          isShared: created.isShared,
        },
        ipAddress: req.ip,
      })
      return { server: mcpServers.toPublic(created) }
    } catch (err) {
      return reply.code(400).send({ error: { message: err instanceof Error ? err.message : String(err) } })
    }
  })

  app.post("/api/mcp-servers/import-json", { preHandler: authService.requireAuth }, async (req, reply) => {
    const auth = req.auth!
    const body = (req.body || {}) as {
      json?: string
      target?: McpExecTarget
      isShared?: boolean
    }
    if (!body.json || typeof body.json !== "string" || !body.json.trim()) {
      return reply.code(400).send({ error: { message: "json string is required" } })
    }
    try {
      const imported = await mcpServers.importJson(
        body.json,
        {
          target: body.target === "pc" ? "pc" : "server",
          isShared: auth.role === "admin" ? Boolean(body.isShared) : false,
        },
        { userId: auth.userId, isAdmin: auth.role === "admin" }
      )
      mcpRuntime.invalidateCache()
      return {
        importedCount: imported.length,
        servers: imported.map((s) => mcpServers.toPublic(s)),
      }
    } catch (err) {
      return reply.code(400).send({ error: { message: err instanceof Error ? err.message : String(err) } })
    }
  })

  app.patch("/api/mcp-servers/:id", { preHandler: authService.requireAuth }, async (req, reply) => {
    const auth = req.auth!
    const { id } = req.params as { id: string }
    const body = (req.body || {}) as UpdateMcpServerInput
    try {
      const updated = await mcpServers.update(id, body, {
        userId: auth.userId,
        isAdmin: auth.role === "admin",
      })
      mcpRuntime.invalidateCache(`standalone:${updated.id}`)
      mcpRuntime.invalidateCache(updated.name)
      return { server: mcpServers.toPublic(updated) }
    } catch (err) {
      const msg = err instanceof Error ? err.message : String(err)
      return reply.code(/Access denied/i.test(msg) ? 403 : /not found/i.test(msg) ? 404 : 400).send({
        error: { message: msg },
      })
    }
  })

  app.delete("/api/mcp-servers/:id", { preHandler: authService.requireAuth }, async (req, reply) => {
    const auth = req.auth!
    const { id } = req.params as { id: string }
    try {
      const deleted = await mcpServers.delete(id, {
        userId: auth.userId,
        isAdmin: auth.role === "admin",
      })
      if (!deleted) return reply.code(404).send({ error: { message: "MCP server not found" } })
      mcpRuntime.invalidateCache(`standalone:${id}`)
      return { ok: true, id }
    } catch (err) {
      const msg = err instanceof Error ? err.message : String(err)
      return reply.code(/Access denied/i.test(msg) ? 403 : 400).send({ error: { message: msg } })
    }
  })

  app.post("/api/mcp-servers/:id/test", { preHandler: authService.requireAuth }, async (req, reply) => {
    const auth = req.auth!
    const { id } = req.params as { id: string }
    const rec = await mcpServers.getById(id)
    if (!rec) return reply.code(404).send({ error: { message: "MCP server not found" } })
    if (auth.role !== "admin" && !rec.isShared && rec.ownerUserId !== auth.userId) {
      return reply.code(403).send({ error: { message: "Access denied" } })
    }
    const srv = mcpServers.toPluginMcpServer(rec)
    const pcCtx =
      rec.transport === "stdio" && rec.target === "pc"
        ? {
            pcBridge,
            userId: auth.userId,
            actorUserId: auth.userId,
            isAdmin: auth.role === "admin",
            permissionMode: "full_access" as const,
          }
        : undefined
    if (rec.transport === "stdio" && rec.target === "pc") {
      if (!pcBridge.isPcOnlineForUser(auth.userId, { userId: auth.userId, isAdmin: auth.role === "admin" })) {
        return {
          ok: false,
          latencyMs: 0,
          tools: [],
          error: "PC Bridge офлайн — подключите Lessgravity Desktop, чтобы проверить локальный PC MCP-сервер.",
        }
      }
    }
    mcpRuntime.invalidateCache(`standalone:${rec.id}`)
    const result = await mcpRuntime.testServer(srv, {}, env.sandboxRoot, undefined, pcCtx)
    return result
  })
}
