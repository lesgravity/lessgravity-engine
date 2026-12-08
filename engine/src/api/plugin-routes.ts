import type { FastifyInstance } from "fastify"
import type { EngineDatabase } from "../db/database.js"
import type { PluginManager } from "../plugins/manager.js"
import { slugifyPluginName } from "../plugins/parser.js"
import type { PluginRuntimeHost } from "../plugins/runtime-host.js"
import type { InstalledPlugin, PluginImportBundle, PluginSkill } from "../plugins/types.js"
import type { AuthService } from "../security/auth.js"

function resolveInstallOwnership(
  auth: { userId: string; role: "admin" | "user" },
  requestedScope?: "user" | "global",
  requestedIsShared?: boolean
): { userId: string | null; isShared: boolean } {
  if (auth.role !== "admin") {
    return { userId: auth.userId, isShared: false }
  }
  if (requestedScope === "user") {
    return { userId: auth.userId, isShared: false }
  }
  if (requestedScope === "global") {
    return { userId: null, isShared: true }
  }
  const isShared = requestedIsShared !== false
  return { userId: isShared ? null : auth.userId, isShared }
}

function stripHeavyFiles(plugin: InstalledPlugin, includeFiles: boolean): InstalledPlugin {
  if (includeFiles || !plugin.files) return plugin
  const { files: _files, ...rest } = plugin
  return rest
}

export function registerPluginRoutes(
  app: FastifyInstance,
  deps: {
    authService: AuthService
    plugins: PluginManager
    pluginRuntime?: PluginRuntimeHost
    database: EngineDatabase
  }
): void {
  const { authService, plugins, pluginRuntime, database } = deps

  app.get("/api/plugins", { preHandler: authService.requireAuth }, async (req) => {
    const query = (req.query || {}) as { includeFiles?: string }
    const includeFiles = query.includeFiles === "1" || query.includeFiles === "true"
    const list = await plugins.listVisiblePlugins(req.auth!)
    const activeSkills = list
      .filter((p) => p.enabled && p.userEnabledOverride !== false)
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
    return {
      plugins: list.map((p) => stripHeavyFiles(p, includeFiles)),
      activeSkills,
    }
  })

  app.post("/api/plugins", { preHandler: authService.requireAuth }, async (req, reply) => {
    const auth = req.auth!
    const body = (req.body || {}) as PluginImportBundle
    if (!body.name && !(body.files && Object.keys(body.files).length > 0)) {
      return reply.code(400).send({ error: { message: "Plugin name or files map is required" } })
    }
    const { userId, isShared } = resolveInstallOwnership(auth, body.scope, body.isShared)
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
        details: {
          slug: plugin.slug,
          format: plugin.format,
          source: plugin.source,
          scope: plugin.scope,
          runtime: plugin.runtime,
        },
        ipAddress: req.ip,
      })
      return { plugin: stripHeavyFiles(plugin, false) }
    } catch (err) {
      return reply.code(400).send({ error: { message: err instanceof Error ? err.message : String(err) } })
    }
  })

  app.post("/api/plugins/import-github", { preHandler: authService.requireAuth }, async (req, reply) => {
    const auth = req.auth!
    const body = (req.body || {}) as {
      repoUrl?: string
      ref?: string
      scope?: "user" | "global"
      isShared?: boolean
    }
    if (!body.repoUrl?.trim()) {
      return reply.code(400).send({ error: { message: "repoUrl is required" } })
    }
    const { userId, isShared } = resolveInstallOwnership(auth, body.scope, body.isShared)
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
        details: { repoUrl: body.repoUrl, slug: plugin.slug, scope: plugin.scope, runtime: plugin.runtime },
        ipAddress: req.ip,
      })
      return { plugin: stripHeavyFiles(plugin, false) }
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

  app.post("/api/plugins/check-updates", { preHandler: authService.requireAuth }, async (req) => {
    return await plugins.checkAllVisibleUpdates(req.auth!)
  })

  app.post("/api/plugins/update-all", { preHandler: authService.requireAuth }, async (req) => {
    const body = (req.body || {}) as { checkFirst?: boolean }
    const result = await plugins.updateAllEditablePlugins(req.auth!, { checkFirst: Boolean(body.checkFirst) })
    await database.addAuditLog({
      actorUserId: req.auth!.userId,
      action: "plugin.update_all",
      targetType: "plugin",
      details: { updatedCount: result.updatedCount, failedCount: result.failedCount },
      ipAddress: req.ip,
    })
    return result
  })

  app.post("/api/plugins/:id/check-update", { preHandler: authService.requireAuth }, async (req, reply) => {
    const { id } = req.params as { id: string }
    const existing = await plugins.getById(id)
    if (!existing) return reply.code(404).send({ error: { message: "Plugin not found" } })
    const canSee =
      existing.scope === "global" ||
      existing.ownerUserId === req.auth!.userId ||
      req.auth!.role === "admin"
    if (!canSee) return reply.code(403).send({ error: { message: "Forbidden" } })
    return await plugins.checkPluginUpdate(id)
  })

  app.post("/api/plugins/:id/update", { preHandler: authService.requireAuth }, async (req, reply) => {
    const { id } = req.params as { id: string }
    const existing = await plugins.getById(id)
    if (!existing) return reply.code(404).send({ error: { message: "Plugin not found" } })
    if (req.auth!.role !== "admin" && existing.ownerUserId !== req.auth!.userId) {
      return reply.code(403).send({ error: { message: "Cannot update another user's or shared plugin" } })
    }
    try {
      const result = await plugins.updatePluginFromSource(id)
      await database.addAuditLog({
        actorUserId: req.auth!.userId,
        action: "plugin.update",
        targetType: "plugin",
        targetId: id,
        details: {
          slug: existing.slug,
          previousVersion: result.previousVersion,
          newVersion: result.newVersion,
        },
        ipAddress: req.ip,
      })
      return { ...result, plugin: stripHeavyFiles(result.plugin, false) }
    } catch (err) {
      return reply.code(400).send({ error: { message: err instanceof Error ? err.message : String(err) } })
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
    return { plugin: updated ? stripHeavyFiles(updated, false) : null }
  })

  /**
   * Per-user personal settings & opt-in/out override for global server plugins
   * (e.g. each user sets their own Telegram Chat ID on a global Telegram Bot plugin).
   */
  app.patch("/api/plugins/:id/user-settings", { preHandler: authService.requireAuth }, async (req, reply) => {
    const { id } = req.params as { id: string }
    const existing = await plugins.getById(id)
    if (!existing) return reply.code(404).send({ error: { message: "Plugin not found" } })
    const canSee =
      existing.scope === "global" ||
      existing.ownerUserId === req.auth!.userId ||
      req.auth!.role === "admin"
    if (!canSee) {
      return reply.code(403).send({ error: { message: "Forbidden" } })
    }
    const body = (req.body || {}) as {
      enabledOverride?: boolean | null
      settingsValues?: Record<string, unknown>
    }
    const saved = await plugins.setUserPluginSettings(id, req.auth!.userId, body)
    return { ok: true, ...saved }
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
    return { plugin: updated ? stripHeavyFiles(updated, false) : null, skill }
  })

  // --- Server Runtime Lifecycle Controls (start / stop / restart / logs) ---
  app.get("/api/plugins/:id/runtime", { preHandler: authService.requireAuth }, async (req, reply) => {
    const { id } = req.params as { id: string }
    const existing = await plugins.getById(id)
    if (!existing) return reply.code(404).send({ error: { message: "Plugin not found" } })
    const canSee =
      existing.scope === "global" ||
      existing.ownerUserId === req.auth!.userId ||
      req.auth!.role === "admin"
    if (!canSee) return reply.code(403).send({ error: { message: "Forbidden" } })
    const status = pluginRuntime ? pluginRuntime.getStatusForPlugin(existing) : { state: "idle", restarts: 0 }
    const canReadLogs = req.auth!.role === "admin" || existing.ownerUserId === req.auth!.userId
    return {
      status,
      logs: canReadLogs && pluginRuntime ? pluginRuntime.getLogs(id) : [],
    }
  })

  app.post("/api/plugins/:id/runtime/:action", { preHandler: authService.requireAuth }, async (req, reply) => {
    const { id, action } = req.params as { id: string; action: string }
    const existing = await plugins.getById(id)
    if (!existing) return reply.code(404).send({ error: { message: "Plugin not found" } })
    if (req.auth!.role !== "admin" && existing.ownerUserId !== req.auth!.userId) {
      return reply.code(403).send({ error: { message: "Forbidden" } })
    }
    if (!pluginRuntime) {
      return reply.code(503).send({ error: { message: "Plugin runtime host unavailable" } })
    }
    if (action === "start" || action === "restart") {
      const status = await pluginRuntime.startPlugin(existing)
      return { ok: true, status }
    }
    if (action === "stop") {
      await pluginRuntime.stopPlugin(id)
      return { ok: true, status: pluginRuntime.getStatusForPlugin(existing) }
    }
    return reply.code(400).send({ error: { message: `Unsupported runtime action: ${action}` } })
  })

  // --- Declarative Plugin UI Actions (called from Settings -> Plugin panel) ---
  app.post("/api/plugins/:id/action", { preHandler: authService.requireAuth }, async (req, reply) => {
    const { id } = req.params as { id: string }
    const existing = await plugins.getById(id)
    if (!existing) return reply.code(404).send({ error: { message: "Plugin not found" } })
    const canUse =
      existing.scope === "global" ||
      existing.ownerUserId === req.auth!.userId ||
      req.auth!.role === "admin"
    if (!canUse) return reply.code(403).send({ error: { message: "Forbidden" } })
    if (!pluginRuntime) {
      return reply.code(503).send({ error: { message: "Plugin runtime host unavailable" } })
    }
    const body = (req.body || {}) as { actionId?: string; payload?: Record<string, unknown> }
    if (!body.actionId?.trim()) {
      return reply.code(400).send({ error: { message: "actionId is required" } })
    }
    try {
      const result = await pluginRuntime.invokeAction(existing, body.actionId.trim(), body.payload || {}, req.auth!)
      return { ok: true, result }
    } catch (err) {
      return reply.code(400).send({ error: { message: err instanceof Error ? err.message : String(err) } })
    }
  })

  // --- Custom Plugin HTTP Routes & Webhooks (`/api/plugins/ext/:pluginId/*`) ---
  app.all("/api/plugins/ext/:pluginId/*", async (req, reply) => {
    const params = req.params as { pluginId: string; "*": string }
    const existing = await plugins.getById(params.pluginId)
    if (!existing || !existing.enabled) {
      return reply.code(404).send({ error: { message: "Plugin not found or disabled" } })
    }
    if (!pluginRuntime) {
      return reply.code(503).send({ error: { message: "Plugin runtime host unavailable" } })
    }
    const subPath = `/${params["*"] || ""}`
    const declared = pluginRuntime.matchDeclaredRoute(existing, req.method, subPath)
    if (!declared) {
      return reply.code(404).send({ error: { message: `Plugin route not declared: ${req.method} ${subPath}` } })
    }

    let actor: { userId: string; username: string; role: string } | null = null
    if (declared.auth !== "public") {
      const token = authService.extractToken(req)
      const auth = await authService.authenticateToken(token)
      if (!auth) {
        return reply.code(401).send({ error: { message: "Authentication required" } })
      }
      if (declared.auth === "admin" && auth.role !== "admin") {
        return reply.code(403).send({ error: { message: "Admin role required" } })
      }
      if (existing.scope === "user" && existing.ownerUserId !== auth.userId && auth.role !== "admin") {
        return reply.code(403).send({ error: { message: "Forbidden" } })
      }
      actor = { userId: auth.userId, username: auth.username, role: auth.role }
    }

    try {
      const res = await pluginRuntime.invokeHttpRoute(existing, {
        method: req.method,
        path: subPath,
        query: (req.query as Record<string, unknown>) || {},
        headers: req.headers as Record<string, string | string[] | undefined>,
        body: req.body,
        actor,
      })
      if (res.headers) {
        for (const [k, v] of Object.entries(res.headers)) {
          if (k.toLowerCase() !== "transfer-encoding") reply.header(k, v)
        }
      }
      return reply.code(res.status).send(res.body)
    } catch (err) {
      return reply.code(502).send({ error: { message: err instanceof Error ? err.message : String(err) } })
    }
  })

  // --- Provider-Owned Auth Delegation (`/api/providers/:provider/auth/*`) ---
  // Keeps authentication state strictly inside the provider plugin (e.g. lessgravity-antigravity-fix);
  // Lessgravity simply calls the plugin and returns its response.
  app.all("/api/providers/:provider/auth/*", { preHandler: authService.requireAuth }, async (req, reply) => {
    if (!pluginRuntime) {
      return reply.code(503).send({ error: { message: "Plugin runtime host unavailable" } })
    }
    const params = req.params as { provider: string; "*": string }
    const plugin = pluginRuntime.findActiveProviderPlugin(req.auth!, params.provider)
    if (!plugin) {
      return reply.code(404).send({
        error: { message: `No active plugin registered for provider '${params.provider}'` },
      })
    }
    const subPath = `/auth/${params["*"] || ""}`.replace(/\/+$/, "") || "/auth/status"
    const declared = pluginRuntime.matchDeclaredRoute(plugin, req.method, subPath)
    if (!declared) {
      return reply.code(404).send({
        error: { message: `Provider plugin '${plugin.slug}' does not expose ${req.method} ${subPath}` },
      })
    }
    try {
      const res = await pluginRuntime.invokeHttpRoute(plugin, {
        method: req.method,
        path: subPath,
        query: (req.query as Record<string, unknown>) || {},
        headers: req.headers as Record<string, string | string[] | undefined>,
        body: req.body,
        actor: {
          userId: req.auth!.userId,
          username: req.auth!.username,
          role: req.auth!.role,
        },
      })
      if (res.headers) {
        for (const [k, v] of Object.entries(res.headers)) {
          if (k.toLowerCase() !== "transfer-encoding") reply.header(k, v)
        }
      }
      return reply.code(res.status).send(res.body)
    } catch (err) {
      return reply.code(502).send({ error: { message: err instanceof Error ? err.message : String(err) } })
    }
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
