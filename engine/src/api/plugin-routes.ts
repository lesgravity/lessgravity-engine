import type { FastifyInstance, FastifyReply, FastifyRequest } from "fastify"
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

function sanitizePluginForActor(
  plugin: InstalledPlugin,
  auth: { userId: string; role: "admin" | "user" },
  includeFiles: boolean
): InstalledPlugin {
  const isOwnerOrAdmin = auth.role === "admin" || plugin.ownerUserId === auth.userId
  const allowFiles = includeFiles && isOwnerOrAdmin
  const base = allowFiles || !plugin.files ? plugin : (({ files: _files, ...rest }) => rest)(plugin)
  if (isOwnerOrAdmin) return base
  const safeMcp = Array.isArray(base.mcpServers)
    ? base.mcpServers.map(({ env: _env, headers: _hdrs, ...restMcp }) => restMcp)
    : undefined
  const safeRuntimeStatus = base.runtimeStatus
    ? (({ logsTail: _lt, pid: _pid, ...restSt }) => restSt)(base.runtimeStatus)
    : undefined
  return {
    ...base,
    settingsValues: {},
    ...(safeRuntimeStatus ? { runtimeStatus: safeRuntimeStatus } : {}),
    ...(safeMcp ? { mcpServers: safeMcp } : {}),
  }
}

/** Required plugins (manifest.required) can only be disabled / removed after an explicit risk confirmation. */
function requiredRiskBlock(
  plugin: InstalledPlugin,
  confirmed: boolean,
  action: "disable" | "delete"
): { error: { message: string; code: string; warning: string; pluginName: string } } | null {
  if (!plugin.manifest?.required || confirmed) return null
  const warning =
    plugin.manifest.riskWarning ||
    `Плагин «${plugin.name}» обязателен для работы системы. Его ${action === "delete" ? "удаление" : "отключение"} может сделать работу небезопасной.`
  return {
    error: {
      message: warning,
      code: "PLUGIN_REQUIRED_CONFIRM",
      warning,
      pluginName: plugin.name,
    },
  }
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

  const requirePluginAccess = async (
    req: FastifyRequest,
    reply: FastifyReply,
    pluginId: string,
    requireWrite: boolean,
    forbiddenMessage = "Forbidden"
  ): Promise<InstalledPlugin | null> => {
    const existing = await plugins.getById(pluginId)
    if (!existing) {
      reply.code(404).send({ error: { message: "Plugin not found" } })
      return null
    }
    const auth = req.auth!
    const allowed = requireWrite
      ? auth.role === "admin" || existing.ownerUserId === auth.userId
      : existing.scope === "global" || existing.ownerUserId === auth.userId || auth.role === "admin"
    if (!allowed) {
      reply.code(403).send({ error: { message: forbiddenMessage } })
      return null
    }
    return existing
  }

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
      plugins: list.map((p) => sanitizePluginForActor(p, req.auth!, includeFiles)),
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
        actorRole: auth.role,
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
      return { plugin: sanitizePluginForActor(plugin, auth, false) }
    } catch (err) {
      const msg = err instanceof Error ? err.message : String(err)
      return reply.code(/allowUserServerPlugins|отключены администратором/i.test(msg) ? 403 : 400).send({
        error: { message: msg },
      })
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
        actorRole: auth.role,
      })
      await database.addAuditLog({
        actorUserId: auth.userId,
        action: "plugin.import_github",
        targetType: "plugin",
        targetId: plugin.id,
        details: { repoUrl: body.repoUrl, slug: plugin.slug, scope: plugin.scope, runtime: plugin.runtime },
        ipAddress: req.ip,
      })
      return { plugin: sanitizePluginForActor(plugin, auth, false) }
    } catch (err) {
      const msg = err instanceof Error ? err.message : String(err)
      return reply.code(/allowUserServerPlugins|отключены администратором/i.test(msg) ? 403 : 400).send({
        error: { message: msg },
      })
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
    const existing = await requirePluginAccess(req, reply, id, false)
    if (!existing) return reply
    return await plugins.checkPluginUpdate(id)
  })

  app.post("/api/plugins/:id/update", { preHandler: authService.requireAuth }, async (req, reply) => {
    const { id } = req.params as { id: string }
    const existing = await requirePluginAccess(req, reply, id, true, "Cannot update another user's or shared plugin")
    if (!existing) return reply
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
      return { ...result, plugin: sanitizePluginForActor(result.plugin, req.auth!, false) }
    } catch (err) {
      return reply.code(400).send({ error: { message: err instanceof Error ? err.message : String(err) } })
    }
  })

  app.patch("/api/plugins/:id", { preHandler: authService.requireAuth }, async (req, reply) => {
    const { id } = req.params as { id: string }
    const existing = await requirePluginAccess(req, reply, id, true, "Cannot edit another user's or shared plugin")
    if (!existing) return reply
    const patchBody = (req.body || {}) as { enabled?: boolean; confirmRisk?: boolean }
    if (patchBody.enabled === false && existing.enabled) {
      const block = requiredRiskBlock(existing, patchBody.confirmRisk === true, "disable")
      if (block) return reply.code(409).send(block)
    }
    const { confirmRisk: _confirm, ...patchRest } = patchBody
    const updated = await plugins.updatePlugin(id, patchRest as never)
    return { plugin: updated ? sanitizePluginForActor(updated, req.auth!, false) : null }
  })

  /**
   * Per-user personal settings & opt-in/out override for global server plugins
   * (e.g. each user sets their own Telegram Chat ID on a global Telegram Bot plugin).
   */
  app.patch("/api/plugins/:id/user-settings", { preHandler: authService.requireAuth }, async (req, reply) => {
    const { id } = req.params as { id: string }
    const existing = await requirePluginAccess(req, reply, id, false)
    if (!existing) return reply
    const body = (req.body || {}) as {
      enabledOverride?: boolean | null
      settingsValues?: Record<string, unknown>
      confirmRisk?: boolean
    }
    if (body.enabledOverride === false) {
      const block = requiredRiskBlock(existing, body.confirmRisk === true, "disable")
      if (block) return reply.code(409).send(block)
    }
    const saved = await plugins.setUserPluginSettings(id, req.auth!.userId, body)
    return { ok: true, ...saved }
  })

  app.post("/api/plugins/:id/skills", { preHandler: authService.requireAuth }, async (req, reply) => {
    const { id } = req.params as { id: string }
    const existing = await requirePluginAccess(req, reply, id, true)
    if (!existing) return reply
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
    return { plugin: updated ? sanitizePluginForActor(updated, req.auth!, false) : null, skill }
  })

  // --- Server Runtime Lifecycle Controls (start / stop / restart / logs) ---
  app.get("/api/plugins/:id/runtime", { preHandler: authService.requireAuth }, async (req, reply) => {
    const { id } = req.params as { id: string }
    const existing = await requirePluginAccess(req, reply, id, false)
    if (!existing) return reply
    const rawStatus = pluginRuntime ? pluginRuntime.getStatusForPlugin(existing) : { state: "idle", restarts: 0 }
    const canReadLogs = req.auth!.role === "admin" || existing.ownerUserId === req.auth!.userId
    const status = canReadLogs
      ? rawStatus
      : (({ logsTail: _lt, pid: _pid, ...rest }) => rest)(rawStatus as unknown as Record<string, unknown>)
    return {
      status,
      logs: canReadLogs && pluginRuntime ? pluginRuntime.getLogs(id) : [],
    }
  })

  app.post("/api/plugins/:id/runtime/:action", { preHandler: authService.requireAuth }, async (req, reply) => {
    const { id, action } = req.params as { id: string; action: string }
    const existing = await requirePluginAccess(req, reply, id, true)
    if (!existing) return reply
    if (
      req.auth!.role !== "admin" &&
      (existing.runtime === "server" || existing.runtime === "cross-platform") &&
      !database.getSettings().allowUserServerPlugins
    ) {
      return reply.code(403).send({
        error: { message: "Серверные плагины отключены администратором (allowUserServerPlugins=false)" },
      })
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
    const existing = await requirePluginAccess(req, reply, id, false)
    if (!existing) return reply
    if (!pluginRuntime) {
      return reply.code(503).send({ error: { message: "Plugin runtime host unavailable" } })
    }
    const body = (req.body || {}) as { actionId?: string; payload?: Record<string, unknown> }
    if (!body.actionId?.trim()) {
      return reply.code(400).send({ error: { message: "actionId is required" } })
    }
    const actionId = body.actionId.trim()
    const actionDef = existing.manifest.ui?.actions?.find((a) => a.id === actionId) as
      | { id: string; scope?: string }
      | undefined
    const isWriteOwner = req.auth!.role === "admin" || existing.ownerUserId === req.auth!.userId
    if (!isWriteOwner && actionDef?.scope !== "user") {
      return reply.code(403).send({ error: { message: "Forbidden: insufficient rights for plugin action" } })
    }
    try {
      const result = await pluginRuntime.invokeAction(existing, actionId, body.payload || {}, req.auth!)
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
      if ((auth.gatewayOnly || auth.scopes.includes("gateway_only")) && !auth.scopes.includes("*")) {
        return reply.code(403).send({ error: { message: "Forbidden for ephemeral gateway token" } })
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
  // Keeps authentication state strictly inside the provider plugin (e.g. antigravity-fix);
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
    if (declared.auth === "admin" && req.auth!.role !== "admin") {
      return reply.code(403).send({ error: { message: "Admin role required" } })
    }
    if (declared.auth !== "public" && req.auth!.role !== "admin" && !req.auth!.quotas.canAddOwnAccounts) {
      return reply.code(403).send({ error: { message: "Добавление собственных аккаунтов ограничено вашей ролью" } })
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
    const existing = await requirePluginAccess(req, reply, id, true)
    if (!existing) return reply
    const block = requiredRiskBlock(existing, (req.query as { confirmRisk?: string })?.confirmRisk === "1", "delete")
    if (block) return reply.code(409).send(block)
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
