import type { FastifyInstance } from "fastify"
import type { EngineDatabase } from "../db/database.js"
import {
  DEFAULT_LESSGRAVITY_HARNESS_PLUGIN_SLUG,
  getHarnessCatalogEntry,
} from "../harnesses/catalog.js"
import type { HarnessManager } from "../harnesses/manager.js"
import {
  isExternalHarnessId,
  isHarnessId,
  type ExternalHarnessId,
  type HarnessUserSettings,
  type PcHarnessAvailability,
} from "../harnesses/types.js"
import type { GitHubSearchSort } from "../plugins/github-meta.js"
import type { AuthContext, AuthService } from "../security/auth.js"

export interface HarnessRoutesDeps {
  harnesses: HarnessManager
  authService: AuthService
  database?: EngineDatabase
  pcBridge?: {
    checkPcHarnesses?: (
      userId: string,
      opts?: { force?: boolean }
    ) => Promise<Record<string, PcHarnessAvailability>>
    uninstallPcHarness?: (
      userId: string,
      harnessId: string,
      npmPackage: string
    ) => Promise<{ ok: boolean; output?: string; error?: string }>
  }
}

function isAdminAuth(auth: AuthContext): boolean {
  return auth.role === "admin"
}

function sanitizeHarnessSettingsForNonAdmin(settings?: HarnessUserSettings): Partial<HarnessUserSettings> | undefined {
  if (!settings) return undefined
  const { extraEnv: _env, customBinaryPath: _bin, extraArgs: _args, ...safe } = settings
  return safe
}

export function registerHarnessRoutes(app: FastifyInstance, deps: HarnessRoutesDeps): void {
  const { harnesses, authService, database, pcBridge } = deps

  app.get("/api/harnesses", { preHandler: authService.requireAuth }, async (req) => {
    let pcHarnesses: Record<string, PcHarnessAvailability> | undefined
    if (pcBridge?.checkPcHarnesses) {
      try {
        pcHarnesses = await Promise.race([
          pcBridge.checkPcHarnesses(req.auth!.userId),
          new Promise<undefined>((res) => setTimeout(() => res(undefined), 3_500)),
        ])
      } catch {
        pcHarnesses = undefined
      }
    }
    let list = await harnesses.listHarnesses({ pcHarnesses })
    const toEnsure: ExternalHarnessId[] = []
    for (const h of list) {
      if (!isExternalHarnessId(h.id)) continue
      const settings = harnesses.getHarnessSettings(h.id)
      const isInstalledAnywhere =
        h.installed || Boolean(pcHarnesses?.[h.id]?.installed && !settings.hiddenOnPc)
      if (!isInstalledAnywhere) continue
      if (settings.defaultPluginDismissed === true || settings.autoAttachDefaultPlugin === false) {
        continue
      }
      const hasDefault = h.plugins.some(
        (p) =>
          p.isDefaultPlugin ||
          p.slug === DEFAULT_LESSGRAVITY_HARNESS_PLUGIN_SLUG ||
          /lesgravity\/lessgravity-harness-plugin/i.test(p.sourceUrl || "")
      )
      if (!hasDefault) {
        toEnsure.push(h.id)
      }
    }
    if (toEnsure.length > 0 && req.auth!.role === "admin") {
      await Promise.race([
        Promise.allSettled(
          toEnsure.map((id) => harnesses.ensureDefaultLessgravityPlugin(id, { allowPcOnly: true }))
        ),
        new Promise<void>((res) => setTimeout(res, 4_000)),
      ])
      list = await harnesses.listHarnesses({ pcHarnesses })
    }
    if (req.auth!.role !== "admin") {
      return {
        harnesses: list.map((h) => ({
          ...h,
          binaryPath: null,
          settings: sanitizeHarnessSettingsForNonAdmin(h.settings) as HarnessUserSettings | undefined,
          plugins: h.plugins.map((p) => ({ ...p, installPath: "" })),
        })),
      }
    }
    return { harnesses: list }
  })

  app.get("/api/harnesses/:id/settings", { preHandler: authService.requireAuth }, async (req, reply) => {
    const { id } = req.params as { id: string }
    if (!isExternalHarnessId(id)) {
      return reply.code(400).send({
        error: {
          message:
            id === "vanilla"
              ? "Для встроенной оболочки Vanilla отдельные настройки CLI не требуются"
              : `Неизвестная оболочка: ${id}`,
        },
      })
    }
    const raw = harnesses.getHarnessSettings(id)
    return {
      harnessId: id,
      settings: req.auth!.role === "admin" ? raw : sanitizeHarnessSettingsForNonAdmin(raw),
    }
  })

  app.patch("/api/harnesses/:id/settings", { preHandler: authService.requireAuth }, async (req, reply) => {
    const auth = req.auth!
    if (!isAdminAuth(auth)) {
      return reply.code(403).send({
        error: { message: "Изменение серверных настроек оболочек доступно только администратору" },
      })
    }
    const { id } = req.params as { id: string }
    if (!isExternalHarnessId(id)) {
      return reply.code(400).send({
        error: {
          message:
            id === "vanilla"
              ? "Для встроенной оболочки Vanilla отдельные настройки CLI не требуются"
              : `Неизвестная оболочка: ${id}`,
        },
      })
    }
    const patch = (req.body || {}) as Partial<HarnessUserSettings>
    try {
      const harness = await harnesses.updateHarnessSettings(id, patch)
      if (database) {
        await database.addAuditLog({
          actorUserId: auth.userId,
          action: "harness.settings_update",
          targetType: "harness",
          targetId: id,
          details: patch as Record<string, unknown>,
          ipAddress: req.ip,
        })
      }
      return { harness, settings: harness.settings }
    } catch (err) {
      return reply.code(400).send({
        error: { message: err instanceof Error ? err.message : String(err) },
      })
    }
  })

  app.post("/api/harnesses/check-updates", { preHandler: authService.requireAuth }, async (req, reply) => {
    if (!isAdminAuth(req.auth!)) {
      return reply.code(403).send({ error: { message: "Доступно только администратору" } })
    }
    const list = await harnesses.checkHarnessUpdates()
    return { harnesses: list }
  })

  app.post("/api/harnesses/:id/install", { preHandler: authService.requireAuth }, async (req, reply) => {
    const auth = req.auth!
    if (!isAdminAuth(auth)) {
      return reply.code(403).send({
        error: { message: "Установка оболочек на сервере доступна только администратору" },
      })
    }
    const { id } = req.params as { id: string }
    if (!isHarnessId(id)) {
      return reply.code(400).send({ error: { message: `Неизвестная оболочка: ${id}` } })
    }
    if (id === "vanilla") {
      return reply.code(400).send({
        error: { message: "Vanilla — встроенная оболочка Lessgravity, установка не требуется" },
      })
    }

    const body = (req.body || {}) as { version?: string }
    try {
      const harness = await harnesses.installHarness(id, body.version)
      if (database) {
        await database.addAuditLog({
          actorUserId: auth.userId,
          action: "harness.install",
          targetType: "harness",
          targetId: id,
          details: { version: harness.installedVersion },
          ipAddress: req.ip,
        })
      }
      return { harness }
    } catch (err) {
      return reply.code(400).send({
        error: { message: err instanceof Error ? err.message : String(err) },
      })
    }
  })

  app.post("/api/harnesses/:id/update", { preHandler: authService.requireAuth }, async (req, reply) => {
    const auth = req.auth!
    if (!isAdminAuth(auth)) {
      return reply.code(403).send({
        error: { message: "Обновление оболочек доступно только администратору" },
      })
    }
    const { id } = req.params as { id: string }
    if (!isExternalHarnessId(id)) {
      return reply.code(400).send({
        error: { message: id === "vanilla" ? "Vanilla обновляется вместе с движком" : `Неизвестная оболочка: ${id}` },
      })
    }
    try {
      const harness = await harnesses.updateHarness(id)
      if (database) {
        await database.addAuditLog({
          actorUserId: auth.userId,
          action: "harness.update",
          targetType: "harness",
          targetId: id,
          details: { version: harness.installedVersion },
          ipAddress: req.ip,
        })
      }
      return { harness }
    } catch (err) {
      return reply.code(400).send({
        error: { message: err instanceof Error ? err.message : String(err) },
      })
    }
  })

  app.delete("/api/harnesses/:id", { preHandler: authService.requireAuth }, async (req, reply) => {
    const auth = req.auth!
    const query = (req.query || {}) as { scope?: string }
    const rawScopeEarly = typeof query.scope === "string" ? query.scope.trim().toLowerCase() : ""
    const allowUserPcUninstall =
      rawScopeEarly === "pc" &&
      Boolean(database?.getSettings().allowUserHarnesses) &&
      auth.quotas.canUsePcBridge
    if (!isAdminAuth(auth) && !allowUserPcUninstall) {
      return reply.code(403).send({
        error: { message: "Управление и удаление оболочек на сервере доступно только администратору" },
      })
    }
    const { id } = req.params as { id: string }
    if (!isHarnessId(id)) {
      return reply.code(400).send({ error: { message: `Неизвестная оболочка: ${id}` } })
    }
    if (id === "vanilla") {
      return reply.code(400).send({
        error: { message: "Встроенную оболочку Vanilla (Lessgravity) нельзя удалить" },
      })
    }

    const rawScope = rawScopeEarly
    if (rawScope && !["engine", "pc", "all", "hide_pc"].includes(rawScope)) {
      return reply.code(400).send({
        error: { message: `Недопустимый параметр scope: ${rawScope}. Допустимо: engine, pc, all, hide_pc` },
      })
    }

    let scope: "engine" | "pc" | "all" | "hide_pc"
    if (rawScope) {
      scope = rawScope as "engine" | "pc" | "all" | "hide_pc"
    } else {
      const installedOnEngine = await harnesses.isHarnessInstalled(id)
      if (installedOnEngine) {
        scope = "engine"
      } else {
        let pcAvailable = false
        if (pcBridge?.checkPcHarnesses) {
          try {
            const pcMap = await Promise.race([
              pcBridge.checkPcHarnesses(auth.userId),
              new Promise<undefined>((res) => setTimeout(() => res(undefined), 3_000)),
            ])
            if (pcMap?.[id]?.installed) pcAvailable = true
          } catch {
            // ignore
          }
        }
        scope = pcAvailable ? "pc" : "engine"
      }
    }

    try {
      if (scope === "hide_pc") {
        await harnesses.updateHarnessSettings(id, { hiddenOnPc: true })
        if (database) {
          await database.addAuditLog({
            actorUserId: auth.userId,
            action: "harness.uninstall",
            targetType: "harness",
            targetId: id,
            details: { scope: "hide_pc" },
            ipAddress: req.ip,
          })
        }
        return { ok: true, scope: "hide_pc" }
      }

      if (scope === "engine" || scope === "all") {
        await harnesses.uninstallHarness(id)
      }

      let pcResult: { ok: boolean; output?: string; error?: string } | undefined
      if (scope === "pc" || scope === "all") {
        if (!pcBridge?.uninstallPcHarness) {
          if (scope === "pc") {
            return reply.code(400).send({
              error: { message: "PC Bridge недоступен для удаления оболочки на ПК" },
            })
          }
        } else {
          const entry = getHarnessCatalogEntry(id)
          pcResult = await pcBridge.uninstallPcHarness(auth.userId, id, entry.npmPackage || "")
          if (!pcResult.ok && scope === "pc") {
            return reply.code(400).send({
              error: { message: pcResult.error || "Не удалось удалить оболочку на ПК" },
              pcResult,
            })
          }
        }
      }

      if (database) {
        await database.addAuditLog({
          actorUserId: auth.userId,
          action: "harness.uninstall",
          targetType: "harness",
          targetId: id,
          details: { scope, ...(pcResult ? { pcOk: pcResult.ok } : {}) },
          ipAddress: req.ip,
        })
      }
      return { ok: true, scope, ...(pcResult ? { pcResult } : {}) }
    } catch (err) {
      return reply.code(400).send({
        error: { message: err instanceof Error ? err.message : String(err) },
      })
    }
  })

  app.get("/api/harnesses/:id/plugins/search", { preHandler: authService.requireAuth }, async (req, reply) => {
    const { id } = req.params as { id: string }
    if (!isHarnessId(id)) {
      return reply.code(400).send({ error: { message: `Неизвестная оболочка: ${id}` } })
    }
    const queryObj = (req.query || {}) as {
      q?: string
      page?: string
      sort?: string
    }
    const q = queryObj.q || ""
    const page = Math.max(1, Number(queryObj.page || 1) || 1)
    const rawSort = String(queryObj.sort || "stars").toLowerCase()
    const sort: GitHubSearchSort =
      rawSort === "updated" || rawSort === "forks" || rawSort === "best-match"
        ? rawSort
        : rawSort === "relevance"
          ? "best-match"
          : "stars"

    try {
      const res = await harnesses.searchHarnessPlugins(id, q, page, sort)
      return {
        items: res.items,
        results: res.items,
        hasMore: res.hasMore,
        ...(res.rateLimited ? { rateLimited: true } : {}),
        page,
        sort,
      }
    } catch (err) {
      return {
        items: [],
        results: [],
        hasMore: false,
        page,
        sort,
        error: err instanceof Error ? err.message : String(err),
      }
    }
  })

  app.post(
    "/api/harnesses/:id/plugins/install-default",
    { preHandler: authService.requireAuth },
    async (req, reply) => {
      const auth = req.auth!
      if (!isAdminAuth(auth)) {
        return reply.code(403).send({
          error: { message: "Установка плагинов оболочек доступна только администратору" },
        })
      }
      const { id } = req.params as { id: string }
      if (!isExternalHarnessId(id)) {
        return reply.code(400).send({
          error: {
            message:
              id === "vanilla"
                ? "Для Vanilla базовые возможности уже встроены"
                : `Неизвестная оболочка: ${id}`,
          },
        })
      }
      try {
        let allowPcOnly = false
        if (!(await harnesses.isHarnessInstalled(id)) && pcBridge?.checkPcHarnesses) {
          try {
            const pcMap = await Promise.race([
              pcBridge.checkPcHarnesses(auth.userId),
              new Promise<undefined>((res) => setTimeout(() => res(undefined), 3_000)),
            ])
            if (pcMap?.[id]?.installed) allowPcOnly = true
          } catch {
            // ignore
          }
        }
        const plugin = await harnesses.installDefaultLessgravityPlugin(id, { allowPcOnly })
        if (database) {
          await database.addAuditLog({
            actorUserId: auth.userId,
            action: "harness.plugin_install_default",
            targetType: "harness_plugin",
            targetId: plugin.id,
            details: { harnessId: id, slug: plugin.slug },
            ipAddress: req.ip,
          })
        }
        return { plugin }
      } catch (err) {
        return reply.code(400).send({
          error: { message: err instanceof Error ? err.message : String(err) },
        })
      }
    }
  )

  app.post(
    "/api/harnesses/:id/plugins/import-github",
    { preHandler: authService.requireAuth },
    async (req, reply) => {
      const auth = req.auth!
      if (!isAdminAuth(auth)) {
        return reply.code(403).send({
          error: { message: "Установка плагинов оболочек доступна только администратору" },
        })
      }
      const { id } = req.params as { id: string }
      if (!isExternalHarnessId(id)) {
        return reply.code(400).send({
          error: {
            message:
              id === "vanilla"
                ? "Для Vanilla используйте /api/plugins/import-github"
                : `Неизвестная оболочка: ${id}`,
          },
        })
      }

      const body = (req.body || {}) as { repoUrl?: string; ref?: string }
      if (!body.repoUrl?.trim()) {
        return reply.code(400).send({ error: { message: "repoUrl is required" } })
      }
      try {
        let allowPcOnly = false
        if (!(await harnesses.isHarnessInstalled(id)) && pcBridge?.checkPcHarnesses) {
          try {
            const pcMap = await Promise.race([
              pcBridge.checkPcHarnesses(auth.userId),
              new Promise<undefined>((res) => setTimeout(() => res(undefined), 3_000)),
            ])
            if (pcMap?.[id]?.installed) allowPcOnly = true
          } catch {
            // ignore
          }
        }
        const plugin = await harnesses.installHarnessPlugin(id, {
          repoUrl: body.repoUrl.trim(),
          ref: body.ref?.trim() || undefined,
          allowPcOnly,
        })
        if (database) {
          await database.addAuditLog({
            actorUserId: auth.userId,
            action: "harness.plugin_install",
            targetType: "harness_plugin",
            targetId: plugin.id,
            details: { harnessId: id, slug: plugin.slug, repoUrl: body.repoUrl },
            ipAddress: req.ip,
          })
        }
        return { plugin }
      } catch (err) {
        return reply.code(400).send({
          error: { message: err instanceof Error ? err.message : String(err) },
        })
      }
    }
  )

  app.get(
    "/api/harnesses/:id/plugins/:pluginId/details",
    { preHandler: authService.requireAuth },
    async (req, reply) => {
      const { id, pluginId } = req.params as { id: string; pluginId: string }
      if (!isExternalHarnessId(id)) {
        return reply.code(400).send({ error: { message: `Неизвестная оболочка: ${id}` } })
      }
      try {
        const details = await harnesses.getHarnessPluginDetails(id, pluginId)
        if (req.auth!.role !== "admin") {
          return {
            ...details,
            plugin: { ...details.plugin, installPath: "" },
            configContent: null,
          }
        }
        return details
      } catch (err) {
        const msg = err instanceof Error ? err.message : String(err)
        const status = /не найден/i.test(msg) ? 404 : 400
        return reply.code(status).send({ error: { message: msg } })
      }
    }
  )

  app.patch(
    "/api/harnesses/:id/plugins/:pluginId/config",
    { preHandler: authService.requireAuth },
    async (req, reply) => {
      const auth = req.auth!
      if (!isAdminAuth(auth)) {
        return reply.code(403).send({ error: { message: "Forbidden" } })
      }
      const { id, pluginId } = req.params as { id: string; pluginId: string }
      if (!isExternalHarnessId(id)) {
        return reply.code(400).send({ error: { message: `Неизвестная оболочка: ${id}` } })
      }
      const body = (req.body || {}) as { configContent?: string; configFilePath?: string }
      if (typeof body.configContent !== "string") {
        return reply.code(400).send({ error: { message: "configContent (string) is required" } })
      }
      try {
        return await harnesses.updateHarnessPluginConfig(id, pluginId, body.configContent, body.configFilePath)
      } catch (err) {
        const msg = err instanceof Error ? err.message : String(err)
        const status = /не найден/i.test(msg) ? 404 : 400
        return reply.code(status).send({ error: { message: msg } })
      }
    }
  )

  app.patch(
    "/api/harnesses/:id/plugins/:pluginId",
    { preHandler: authService.requireAuth },
    async (req, reply) => {
      const auth = req.auth!
      if (!isAdminAuth(auth)) {
        return reply.code(403).send({ error: { message: "Forbidden" } })
      }
      const { id, pluginId } = req.params as { id: string; pluginId: string }
      if (!isExternalHarnessId(id)) {
        return reply.code(400).send({ error: { message: `Неизвестная оболочка: ${id}` } })
      }
      const body = (req.body || {}) as { enabled?: boolean }
      if (typeof body.enabled !== "boolean") {
        return reply.code(400).send({ error: { message: "enabled (boolean) is required" } })
      }
      try {
        const plugin = await harnesses.toggleHarnessPlugin(id, pluginId, body.enabled)
        return { plugin }
      } catch (err) {
        const msg = err instanceof Error ? err.message : String(err)
        const status = /не найден/i.test(msg) ? 404 : 400
        return reply.code(status).send({ error: { message: msg } })
      }
    }
  )

  app.post(
    "/api/harnesses/:id/plugins/:pluginId/update",
    { preHandler: authService.requireAuth },
    async (req, reply) => {
      const auth = req.auth!
      if (!isAdminAuth(auth)) {
        return reply.code(403).send({ error: { message: "Forbidden" } })
      }
      const { id, pluginId } = req.params as { id: string; pluginId: string }
      if (!isExternalHarnessId(id)) {
        return reply.code(400).send({ error: { message: `Неизвестная оболочка: ${id}` } })
      }
      try {
        const plugin = await harnesses.updateHarnessPlugin(id, pluginId)
        if (database) {
          await database.addAuditLog({
            actorUserId: auth.userId,
            action: "harness.plugin_update",
            targetType: "harness_plugin",
            targetId: plugin.id,
            details: { harnessId: id, slug: plugin.slug, version: plugin.version },
            ipAddress: req.ip,
          })
        }
        return { plugin }
      } catch (err) {
        const msg = err instanceof Error ? err.message : String(err)
        const status = /не найден/i.test(msg) ? 404 : 400
        return reply.code(status).send({ error: { message: msg } })
      }
    }
  )

  app.delete(
    "/api/harnesses/:id/plugins/:pluginId",
    { preHandler: authService.requireAuth },
    async (req, reply) => {
      const auth = req.auth!
      if (!isAdminAuth(auth)) {
        return reply.code(403).send({ error: { message: "Forbidden" } })
      }
      const { id, pluginId } = req.params as { id: string; pluginId: string }
      if (!isExternalHarnessId(id)) {
        return reply.code(400).send({ error: { message: `Неизвестная оболочка: ${id}` } })
      }
      try {
        const deleted = await harnesses.deleteHarnessPlugin(id, pluginId)
        if (!deleted) {
          return reply.code(404).send({ error: { message: "Плагин оболочки не найден" } })
        }
        if (database) {
          await database.addAuditLog({
            actorUserId: auth.userId,
            action: "harness.plugin_delete",
            targetType: "harness_plugin",
            targetId: pluginId,
            details: { harnessId: id },
            ipAddress: req.ip,
          })
        }
        return { ok: true }
      } catch (err) {
        return reply.code(400).send({
          error: { message: err instanceof Error ? err.message : String(err) },
        })
      }
    }
  )
}
