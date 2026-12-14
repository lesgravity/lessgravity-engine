import type { FastifyInstance } from "fastify"
import type { EngineDatabase } from "../db/database.js"
import type { HarnessManager } from "../harnesses/manager.js"
import {
  isExternalHarnessId,
  isHarnessId,
  type PcHarnessAvailability,
} from "../harnesses/types.js"
import type { GitHubSearchSort } from "../plugins/github-meta.js"
import type { AuthContext, AuthService } from "../security/auth.js"

export interface HarnessRoutesDeps {
  harnesses: HarnessManager
  authService: AuthService
  database?: EngineDatabase
  pcBridge?: {
    checkPcHarnesses?: (userId: string) => Promise<Record<string, PcHarnessAvailability>>
  }
}

function canManageHarnesses(auth: AuthContext): boolean {
  return auth.role === "admin" || Boolean(auth.quotas?.canUseSandbox)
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
    const list = await harnesses.listHarnesses({ pcHarnesses })
    return { harnesses: list }
  })

  app.post("/api/harnesses/check-updates", { preHandler: authService.requireAuth }, async () => {
    const list = await harnesses.checkHarnessUpdates()
    return { harnesses: list }
  })

  app.post("/api/harnesses/:id/install", { preHandler: authService.requireAuth }, async (req, reply) => {
    const auth = req.auth!
    if (!canManageHarnesses(auth)) {
      return reply.code(403).send({
        error: { message: "Недостаточно прав для установки оболочек на сервере" },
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
    if (!canManageHarnesses(auth)) {
      return reply.code(403).send({
        error: { message: "Недостаточно прав для обновления оболочек" },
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
    if (!canManageHarnesses(auth)) {
      return reply.code(403).send({
        error: { message: "Недостаточно прав для удаления оболочек" },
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
    try {
      await harnesses.uninstallHarness(id)
      if (database) {
        await database.addAuditLog({
          actorUserId: auth.userId,
          action: "harness.uninstall",
          targetType: "harness",
          targetId: id,
          details: {},
          ipAddress: req.ip,
        })
      }
      return { ok: true }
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
    "/api/harnesses/:id/plugins/import-github",
    { preHandler: authService.requireAuth },
    async (req, reply) => {
      const auth = req.auth!
      if (!canManageHarnesses(auth)) {
        return reply.code(403).send({
          error: { message: "Недостаточно прав для установки плагинов оболочек" },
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
        return await harnesses.getHarnessPluginDetails(id, pluginId)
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
      if (!canManageHarnesses(auth)) {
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
      if (!canManageHarnesses(auth)) {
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
      if (!canManageHarnesses(auth)) {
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
      if (!canManageHarnesses(auth)) {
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
