import type { FastifyInstance } from "fastify"
import type { EngineDatabase } from "../db/database.js"
import type { PluginManager } from "../plugins/manager.js"
import type { PluginImportBundle, PluginSkill } from "../plugins/types.js"
import { slugifyPluginName } from "../plugins/parser.js"
import type { AuthService } from "../security/auth.js"

export function registerPluginRoutes(
  app: FastifyInstance,
  deps: {
    authService: AuthService
    plugins: PluginManager
    database: EngineDatabase
  }
): void {
  const { authService, plugins, database } = deps

  app.get("/api/plugins", { preHandler: authService.requireAuth }, async (req) => {
    const list = await plugins.listVisiblePlugins(req.auth!)
    const activeSkills = list
      .filter((p) => p.enabled)
      .flatMap((p) =>
        p.skills
          .filter((s) => s.enabled)
          .map((s) => ({
            pluginId: p.id,
            pluginSlug: p.slug,
            pluginName: p.name,
            ...s,
          }))
      )
    return { plugins: list, activeSkills }
  })

  app.post("/api/plugins", { preHandler: authService.requireAuth }, async (req, reply) => {
    const auth = req.auth!
    const body = (req.body || {}) as PluginImportBundle
    if (!body.name && !(body.files && Object.keys(body.files).length > 0)) {
      return reply.code(400).send({ error: { message: "Plugin name or files map is required" } })
    }
    const isShared = auth.role === "admin" ? body.isShared !== false : false
    const userId = auth.role === "admin" && isShared ? null : auth.userId
    try {
      const plugin = await plugins.installPlugin(body, {
        userId,
        isShared,
        source: body.source || "local",
        sourceUrl: body.sourceUrl || "",
      })
      await database.addAuditLog({
        actorUserId: auth.userId,
        action: "plugin.install",
        targetType: "plugin",
        targetId: plugin.id,
        details: { slug: plugin.slug, format: plugin.format, source: plugin.source },
        ipAddress: req.ip,
      })
      return { plugin }
    } catch (err) {
      return reply.code(400).send({ error: { message: err instanceof Error ? err.message : String(err) } })
    }
  })

  app.post("/api/plugins/import-github", { preHandler: authService.requireAuth }, async (req, reply) => {
    const auth = req.auth!
    const body = (req.body || {}) as { repoUrl?: string; ref?: string; isShared?: boolean }
    if (!body.repoUrl?.trim()) {
      return reply.code(400).send({ error: { message: "repoUrl is required" } })
    }
    const isShared = auth.role === "admin" ? body.isShared !== false : false
    const userId = auth.role === "admin" && isShared ? null : auth.userId
    try {
      const plugin = await plugins.importFromGitHub(body.repoUrl, {
        userId,
        isShared,
        ref: body.ref,
      })
      await database.addAuditLog({
        actorUserId: auth.userId,
        action: "plugin.import_github",
        targetType: "plugin",
        targetId: plugin.id,
        details: { repoUrl: body.repoUrl, slug: plugin.slug },
        ipAddress: req.ip,
      })
      return { plugin }
    } catch (err) {
      return reply.code(400).send({ error: { message: err instanceof Error ? err.message : String(err) } })
    }
  })

  app.get("/api/plugins/github-search", { preHandler: authService.requireAuth }, async (req) => {
    const queryObj = (req.query || {}) as {
      q?: string
      page?: string
      sort?: "stars" | "updated" | "forks" | "relevance"
      perPage?: string
    }
    const q = queryObj.q || ""
    const page = Number(queryObj.page || 1) || 1
    const perPage = queryObj.perPage ? Number(queryObj.perPage) : undefined
    try {
      return await plugins.searchGitHubPlugins(q, { page, sort: queryObj.sort, perPage })
    } catch (err) {
      return {
        results: [],
        page,
        hasMore: false,
        totalCount: 0,
        sort: queryObj.sort || "stars",
        error: err instanceof Error ? err.message : String(err),
      }
    }
  })

  app.patch("/api/plugins/:id", { preHandler: authService.requireAuth }, async (req, reply) => {
    const { id } = req.params as { id: string }
    const existing = await plugins.getById(id)
    if (!existing) return reply.code(404).send({ error: { message: "Plugin not found" } })
    if (req.auth!.role !== "admin" && existing.ownerUserId !== req.auth!.userId) {
      return reply.code(403).send({ error: { message: "Cannot edit another user's or shared plugin" } })
    }
    const updated = await plugins.updatePlugin(id, (req.body || {}) as never)
    return { plugin: updated }
  })

  app.post("/api/plugins/:id/skills", { preHandler: authService.requireAuth }, async (req, reply) => {
    const { id } = req.params as { id: string }
    const existing = await plugins.getById(id)
    if (!existing) return reply.code(404).send({ error: { message: "Plugin not found" } })
    if (req.auth!.role !== "admin" && existing.ownerUserId !== req.auth!.userId) {
      return reply.code(403).send({ error: { message: "Forbidden" } })
    }
    const body = (req.body || {}) as Partial<PluginSkill>
    if (!body.name?.trim() || !body.content?.trim()) {
      return reply.code(400).send({ error: { message: "Skill name and content are required" } })
    }
    const skill: PluginSkill = {
      id: slugifyPluginName(body.id || body.name),
      name: body.name.trim(),
      description: (body.description || body.name).trim(),
      content: body.content,
      command: body.command?.trim() || undefined,
      tags: Array.isArray(body.tags) ? body.tags.map(String) : undefined,
      enabled: body.enabled !== false,
    }
    const nextSkills = [...existing.skills.filter((s) => s.id !== skill.id), skill]
    const updated = await plugins.updatePlugin(id, { skills: nextSkills })
    return { plugin: updated, skill }
  })

  app.delete("/api/plugins/:id", { preHandler: authService.requireAuth }, async (req, reply) => {
    const { id } = req.params as { id: string }
    const existing = await plugins.getById(id)
    if (!existing) return reply.code(404).send({ error: { message: "Plugin not found" } })
    if (req.auth!.role !== "admin" && existing.ownerUserId !== req.auth!.userId) {
      return reply.code(403).send({ error: { message: "Forbidden" } })
    }
    await plugins.deletePlugin(id)
    await database.addAuditLog({
      actorUserId: req.auth!.userId,
      action: "plugin.delete",
      targetType: "plugin",
      targetId: id,
      details: { slug: existing.slug },
      ipAddress: req.ip,
    })
    return { ok: true }
  })
}
