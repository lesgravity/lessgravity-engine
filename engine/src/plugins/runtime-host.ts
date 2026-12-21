import { spawn, execFile, type ChildProcess } from "node:child_process"
import { createHash } from "node:crypto"
import { existsSync, mkdirSync, rmSync, writeFileSync } from "node:fs"
import { dirname, join, resolve } from "node:path"
import { promisify } from "node:util"
import type { PcBridgeHub } from "../agent/pc-bridge.js"
import type { AgentSessionRunner } from "../agent/runner.js"
import { assertSafePublicUrl } from "../agent/web-tools.js"
import type { EngineEnv } from "../config/env.js"
import { DEFAULT_USER_QUOTAS, type EngineDatabase } from "../db/database.js"
import type { EngineEvent, EventBus } from "../events/bus.js"
import type { GatewayRouter } from "../providers/router.js"
import type { AuthContext } from "../security/auth.js"
import { generateId } from "../security/crypto.js"
import type {
  InstalledPlugin,
  PluginPermission,
  PluginRouteDef,
  PluginRuntimeLogEntry,
  PluginRuntimeStatus,
} from "./types.js"

const execFileAsync = promisify(execFile)

/**
 * Pure ESM worker bootstrap executed in a sanitized Node.js child process.
 * Zero TypeScript / tsx dependency so it runs identically in dev, tests, and Docker production.
 */
const WORKER_BOOTSTRAP_SOURCE = `
import { pathToFileURL } from "node:url"

let pluginModule = null
let pluginCtx = null
const pendingHostRpcs = new Map()
let rpcSeq = 0

function callHost(method, params) {
  return new Promise((resolve, reject) => {
    const id = "w_" + (++rpcSeq)
    const timer = setTimeout(() => {
      pendingHostRpcs.delete(id)
      reject(new Error("Host RPC timeout: " + method))
    }, 30000)
    pendingHostRpcs.set(id, { resolve, reject, timer })
    if (typeof process.send === "function") {
      process.send({ kind: "rpc_req", id, method, params })
    } else {
      clearTimeout(timer)
      pendingHostRpcs.delete(id)
      reject(new Error("IPC channel unavailable"))
    }
  })
}

function createSdkContext(meta) {
  const log = (level, message) => {
    if (typeof process.send === "function") {
      process.send({
        kind: "log",
        level: level === "warn" || level === "error" ? level : "info",
        message: typeof message === "string" ? message : JSON.stringify(message),
      })
    }
  }
  return {
    plugin: meta,
    log,
    info: (m) => log("info", m),
    warn: (m) => log("warn", m),
    error: (m) => log("error", m),
    settings: {
      get: () => callHost("settings.get", {}),
      getForUser: (userId) => callHost("settings.getForUser", { userId }),
    },
    storage: {
      get: (key) => callHost("storage.get", { key }),
      set: (key, value) => callHost("storage.set", { key, value }),
      delete: (key) => callHost("storage.delete", { key }),
      list: (prefix) => callHost("storage.list", { prefix: prefix || "" }),
    },
    sessions: {
      list: (userId) => callHost("sessions.list", { userId }),
      create: (opts) => callHost("sessions.create", opts || {}),
      getMessages: (sessionId, afterSeq) => callHost("sessions.getMessages", { sessionId, afterSeq: afterSeq || 0 }),
      sendMessage: (sessionId, opts) => callHost("sessions.sendMessage", { sessionId, ...(opts || {}) }),
      resolveApproval: (approvalId, approve) => callHost("sessions.resolveApproval", { approvalId, approve: Boolean(approve) }),
    },
    models: {
      list: (userId) => callHost("models.list", { userId }),
    },
    assets: {
      download: (opts) => callHost("assets.download", opts || {}),
    },
  }
}

function sendRes(id, ok, result, error) {
  if (typeof process.send === "function") {
    process.send({ kind: "rpc_res", id, ok, result, error })
  }
}

process.on("message", async (msg) => {
  if (!msg || typeof msg !== "object") return

  if (msg.kind === "rpc_res" && msg.id) {
    const waiter = pendingHostRpcs.get(msg.id)
    if (!waiter) return
    pendingHostRpcs.delete(msg.id)
    clearTimeout(waiter.timer)
    if (msg.ok) waiter.resolve(msg.result)
    else waiter.reject(new Error(msg.error || "Host RPC failed"))
    return
  }

  if (msg.kind !== "host_req" || !msg.id) return
  const { id, method, params } = msg
  try {
    if (method === "init") {
      pluginCtx = createSdkContext(params.meta)
      const modUrl = pathToFileURL(params.entryAbs).href + "?v=" + Date.now()
      const imported = await import(modUrl)
      pluginModule = imported.default && typeof imported.default === "object" ? imported.default : imported
      if (typeof pluginModule.onStart === "function") {
        await pluginModule.onStart(pluginCtx)
      }
      sendRes(id, true, { ready: true })
      return
    }
    if (method === "stop") {
      if (pluginModule && typeof pluginModule.onStop === "function") {
        await pluginModule.onStop(pluginCtx)
      }
      sendRes(id, true, { stopped: true })
      setTimeout(() => process.exit(0), 20)
      return
    }
    if (method === "event") {
      if (pluginModule && typeof pluginModule.onEvent === "function") {
        await pluginModule.onEvent(params.event, pluginCtx)
      }
      sendRes(id, true, { ok: true })
      return
    }
    if (method === "action") {
      if (!pluginModule || typeof pluginModule.onAction !== "function") {
        sendRes(id, false, null, "Plugin does not implement onAction()")
        return
      }
      const res = await pluginModule.onAction(params.actionId, params.payload || {}, pluginCtx)
      sendRes(id, true, res ?? { ok: true })
      return
    }
    if (method === "http_request") {
      if (!pluginModule || typeof pluginModule.onHttpRequest !== "function") {
        sendRes(id, false, null, "Plugin does not implement onHttpRequest()")
        return
      }
      const res = await pluginModule.onHttpRequest(params.request, pluginCtx)
      sendRes(id, true, res ?? { status: 200, body: { ok: true } })
      return
    }
    if (method === "provider_before_request") {
      const fn =
        (pluginModule?.provider && typeof pluginModule.provider.beforeRequest === "function"
          ? pluginModule.provider.beforeRequest
          : null) ||
        (typeof pluginModule?.beforeProviderRequest === "function" ? pluginModule.beforeProviderRequest : null)
      if (!fn) {
        sendRes(id, true, null)
        return
      }
      const res = await fn(params.requestContext, pluginCtx)
      sendRes(id, true, res ?? null)
      return
    }
    if (method === "provider_after_response") {
      const fn =
        (pluginModule?.provider && typeof pluginModule.provider.afterResponse === "function"
          ? pluginModule.provider.afterResponse
          : null) ||
        (typeof pluginModule?.afterProviderResponse === "function" ? pluginModule.afterProviderResponse : null)
      if (!fn) {
        sendRes(id, true, null)
        return
      }
      const res = await fn(params.responseContext, pluginCtx)
      sendRes(id, true, res ?? null)
      return
    }
    sendRes(id, false, null, "Unknown worker method: " + method)
  } catch (err) {
    sendRes(id, false, null, err instanceof Error ? err.message : String(err))
  }
})

process.on("uncaughtException", (err) => {
  if (typeof process.send === "function") {
    process.send({ kind: "log", level: "error", message: "Uncaught exception: " + (err?.stack || err) })
  }
  setTimeout(() => process.exit(1), 25)
})

process.on("unhandledRejection", (reason) => {
  if (typeof process.send === "function") {
    process.send({ kind: "log", level: "error", message: "Unhandled rejection: " + String(reason) })
  }
})
`

interface WorkerWaiter {
  resolve: (val: unknown) => void
  reject: (err: Error) => void
  timer: ReturnType<typeof setTimeout>
}

interface ManagedPluginWorker {
  plugin: InstalledPlugin
  child: ChildProcess | null
  status: PluginRuntimeStatus
  logs: PluginRuntimeLogEntry[]
  pendingRpcs: Map<string, WorkerWaiter>
  restartTimer: ReturnType<typeof setTimeout> | null
  stopping: boolean
  codeHash: string
  dataDir: string
  assetsDir: string
}

export interface PluginRuntimeHostDeps {
  env: EngineEnv
  database: EngineDatabase
  bus: EventBus
  getSessions: () => AgentSessionRunner | null
  getRouter: () => GatewayRouter | null
  getPcBridge: () => PcBridgeHub | null
  getPluginById: (id: string) => Promise<InstalledPlugin | null>
  getUserPluginSettings: (pluginId: string, userId: string) => Promise<Record<string, unknown>>
}

function computePluginFingerprint(plugin: InstalledPlugin): string {
  const h = createHash("sha256")
  h.update(plugin.version)
  h.update(plugin.runtime)
  h.update(JSON.stringify(plugin.manifest.engine || {}))
  h.update(JSON.stringify(plugin.permissions || []))
  h.update(JSON.stringify(plugin.settingsValues || {}))
  h.update(JSON.stringify(plugin.files || {}))
  return h.digest("hex")
}

function isRunnableServerPlugin(plugin: InstalledPlugin): boolean {
  if (!plugin.enabled) return false
  if (plugin.runtime !== "server" && plugin.runtime !== "cross-platform") return false
  const entry = plugin.manifest.engine?.entry
  if (!entry) return false
  return Boolean(plugin.files && typeof plugin.files[entry] === "string")
}

export class PluginRuntimeHost {
  private readonly workers = new Map<string, ManagedPluginWorker>()
  private readonly runtimeRoot: string
  private readonly bootstrapPath: string
  private busUnsub: (() => void) | null = null
  private rpcSeq = 0
  private closed = false

  constructor(private readonly deps: PluginRuntimeHostDeps) {
    this.runtimeRoot = resolve(deps.env.dataDir, "plugins")
    const rtDir = join(this.runtimeRoot, "_runtime")
    mkdirSync(rtDir, { recursive: true })
    this.bootstrapPath = join(rtDir, "worker-bootstrap.mjs")
    writeFileSync(this.bootstrapPath, WORKER_BOOTSTRAP_SOURCE, "utf8")

    this.busUnsub = this.deps.bus.subscribe((event) => {
      this.forwardEventToWorkers(event)
    })
  }

  private pushLog(worker: ManagedPluginWorker, level: "info" | "warn" | "error", message: string): void {
    const clean = String(message || "").trim().slice(0, 1200)
    if (!clean) return
    worker.logs.push({ ts: new Date().toISOString(), level, message: clean })
    if (worker.logs.length > 100) {
      worker.logs.splice(0, worker.logs.length - 100)
    }
    worker.status.logsTail = worker.logs.slice(-30)
  }

  private hasPermission(plugin: InstalledPlugin, perm: PluginPermission): boolean {
    return Array.isArray(plugin.permissions) && plugin.permissions.includes(perm)
  }

  private async resolveAuthForUser(userId: string): Promise<AuthContext | null> {
    const row = await this.deps.database.queryOne<{
      id: string
      username: string
      display_name: string
      role: string
      enabled: number
      quotas_json: string
    }>("SELECT id, username, display_name, role, enabled, quotas_json FROM users WHERE id = ?", [userId])
    if (!row || !row.enabled) return null
    let quotas = DEFAULT_USER_QUOTAS
    try {
      quotas = { ...DEFAULT_USER_QUOTAS, ...JSON.parse(row.quotas_json || "{}") }
    } catch {
      // default quotas
    }
    return {
      userId: row.id,
      username: row.username,
      displayName: row.display_name || row.username,
      role: row.role === "admin" ? "admin" : "user",
      isMasterAdmin: row.id === "admin",
      apiKeyId: null,
      scopes: ["*"],
      quotas,
    }
  }

  private resolveEffectiveUserId(plugin: InstalledPlugin, requestedUserId?: string): string {
    // CRITICAL SECURITY INVARIANT:
    // A "user"-scoped plugin ("Для себя") is HARD-LOCKED to its ownerUserId!
    // Even if worker code attempts to pass another userId, host ALWAYS overrides it.
    if (plugin.scope === "user" && plugin.ownerUserId) {
      return plugin.ownerUserId
    }
    if (requestedUserId && typeof requestedUserId === "string" && requestedUserId.trim()) {
      return requestedUserId.trim()
    }
    return plugin.ownerUserId || "admin"
  }

  private getStorageScopeKey(plugin: InstalledPlugin): string {
    return plugin.scope === "user" && plugin.ownerUserId ? plugin.ownerUserId : "__global__"
  }

  private async handleWorkerHostRpc(
    worker: ManagedPluginWorker,
    method: string,
    params: Record<string, unknown>
  ): Promise<unknown> {
    const plugin = worker.plugin

    if (method === "settings.get") {
      return { ...(plugin.settingsValues || {}) }
    }
    if (method === "settings.getForUser") {
      const targetUid = this.resolveEffectiveUserId(plugin, typeof params.userId === "string" ? params.userId : undefined)
      const userOverrides = await this.deps.getUserPluginSettings(plugin.id, targetUid)
      return { ...(plugin.settingsValues || {}), ...userOverrides }
    }

    if (method.startsWith("storage.")) {
      if (!this.hasPermission(plugin, "storage:kv")) {
        throw new Error("Permission denied: plugin must declare 'storage:kv'")
      }
      const scopeKey = this.getStorageScopeKey(plugin)
      if (method === "storage.get") {
        const key = String(params.key || "").trim()
        if (!key) return null
        const row = await this.deps.database.queryOne<{ value_json: string }>(
          "SELECT value_json FROM plugin_kv_storage WHERE plugin_id = ? AND scope_user_id = ? AND key = ?",
          [plugin.id, scopeKey, key]
        )
        if (!row) return null
        try {
          return JSON.parse(row.value_json)
        } catch {
          return row.value_json
        }
      }
      if (method === "storage.set") {
        const key = String(params.key || "").trim().slice(0, 180)
        if (!key) throw new Error("storage key is required")
        const serialized = JSON.stringify(params.value ?? null)
        if (Buffer.byteLength(serialized, "utf8") > 256 * 1024) {
          throw new Error("storage value exceeds 256KB limit")
        }
        const now = new Date().toISOString()
        await this.deps.database.execute(
          `INSERT INTO plugin_kv_storage (plugin_id, scope_user_id, key, value_json, updated_at)
           VALUES (?, ?, ?, ?, ?)
           ON CONFLICT (plugin_id, scope_user_id, key)
           DO UPDATE SET value_json = EXCLUDED.value_json, updated_at = EXCLUDED.updated_at`,
          [plugin.id, scopeKey, key, serialized, now]
        )
        return { ok: true }
      }
      if (method === "storage.delete") {
        const key = String(params.key || "").trim()
        if (!key) return { ok: false }
        await this.deps.database.execute(
          "DELETE FROM plugin_kv_storage WHERE plugin_id = ? AND scope_user_id = ? AND key = ?",
          [plugin.id, scopeKey, key]
        )
        return { ok: true }
      }
      if (method === "storage.list") {
        const prefix = String(params.prefix || "")
        const rows = await this.deps.database.query<{ key: string; value_json: string }>(
          "SELECT key, value_json FROM plugin_kv_storage WHERE plugin_id = ? AND scope_user_id = ? ORDER BY key ASC LIMIT 200",
          [plugin.id, scopeKey]
        )
        return rows
          .filter((r) => !prefix || r.key.startsWith(prefix))
          .map((r) => {
            let value: unknown = r.value_json
            try {
              value = JSON.parse(r.value_json)
            } catch {
              // keep raw
            }
            return { key: r.key, value }
          })
      }
    }

    if (method.startsWith("sessions.")) {
      const sessions = this.deps.getSessions()
      if (!sessions) throw new Error("Sessions subsystem unavailable")

      if (method === "sessions.list") {
        if (!this.hasPermission(plugin, "sessions:read")) {
          throw new Error("Permission denied: plugin must declare 'sessions:read'")
        }
        const uid = this.resolveEffectiveUserId(plugin, typeof params.userId === "string" ? params.userId : undefined)
        const auth = await this.resolveAuthForUser(uid)
        if (!auth) throw new Error("Target user not found or disabled")
        const list = await sessions.listSessions(auth)
        return list.map((s) => ({
          id: s.id,
          userId: s.userId,
          projectId: s.projectId,
          title: s.title,
          model: s.model,
          status: s.status,
          updatedAt: s.updatedAt,
        }))
      }

      if (method === "sessions.create") {
        if (!this.hasPermission(plugin, "sessions:write")) {
          throw new Error("Permission denied: plugin must declare 'sessions:write'")
        }
        const uid = this.resolveEffectiveUserId(plugin, typeof params.userId === "string" ? params.userId : undefined)
        const auth = await this.resolveAuthForUser(uid)
        if (!auth) throw new Error("Target user not found or disabled")
        const created = await sessions.createSession(auth, {
          title: typeof params.title === "string" ? params.title : undefined,
          model: typeof params.model === "string" ? params.model : undefined,
          projectId: typeof params.projectId === "string" ? params.projectId : undefined,
          systemPrompt: typeof params.systemPrompt === "string" ? params.systemPrompt : undefined,
        })
        return {
          id: created.id,
          userId: created.userId,
          title: created.title,
          model: created.model,
          status: created.status,
        }
      }

      if (method === "sessions.getMessages") {
        if (!this.hasPermission(plugin, "sessions:read")) {
          throw new Error("Permission denied: plugin must declare 'sessions:read'")
        }
        const sessionId = String(params.sessionId || "").trim()
        const sess = await sessions.getSession(sessionId)
        if (!sess) throw new Error("Session not found")
        if (plugin.scope === "user" && plugin.ownerUserId && sess.userId !== plugin.ownerUserId) {
          throw new Error("Forbidden: personal plugin cannot access another user's session")
        }
        const afterSeq = Number(params.afterSeq || 0) || 0
        const msgs = await sessions.listMessages(sessionId, afterSeq)
        return msgs.slice(-80).map((m) => ({
          id: m.id,
          seq: m.seq,
          role: m.role,
          content: m.content,
          model: m.model,
          createdAt: m.createdAt,
        }))
      }

      if (method === "sessions.sendMessage") {
        if (!this.hasPermission(plugin, "messages:send")) {
          throw new Error("Permission denied: plugin must declare 'messages:send'")
        }
        const sessionId = String(params.sessionId || "").trim()
        const content = String(params.content || "").trim()
        if (!sessionId || !content) throw new Error("sessionId and content are required")
        const sess = await sessions.getSession(sessionId)
        if (!sess) throw new Error("Session not found")
        if (plugin.scope === "user" && plugin.ownerUserId && sess.userId !== plugin.ownerUserId) {
          throw new Error("Forbidden: personal plugin cannot message another user's session")
        }
        const auth = await this.resolveAuthForUser(sess.userId)
        if (!auth) throw new Error("Session owner not found or disabled")
        return await sessions.enqueueUserMessage(auth, sessionId, {
          content,
          model: typeof params.model === "string" ? params.model : undefined,
          queue: params.queue === true,
        })
      }

      if (method === "sessions.resolveApproval") {
        if (!this.hasPermission(plugin, "sessions:write")) {
          throw new Error("Permission denied: plugin must declare 'sessions:write'")
        }
        const pcBridge = this.deps.getPcBridge()
        if (!pcBridge) throw new Error("PC Bridge unavailable")
        const approvalId = String(params.approvalId || "").trim()
        const approval = await pcBridge.getApproval(approvalId)
        if (!approval) throw new Error("Approval request not found")
        if (plugin.scope === "user" && plugin.ownerUserId && approval.userId !== plugin.ownerUserId) {
          throw new Error("Forbidden: personal plugin cannot resolve another user's approval")
        }
        const ok = await pcBridge.resolveApprovalDecision({
          approvalId,
          approved: Boolean(params.approve),
          actorUserId: approval.userId,
          reason: `Resolved by plugin:${plugin.slug}`,
        })
        return { ok }
      }
    }

    if (method === "models.list") {
      if (!this.hasPermission(plugin, "models:read")) {
        throw new Error("Permission denied: plugin must declare 'models:read'")
      }
      const router = this.deps.getRouter()
      if (!router) throw new Error("Router unavailable")
      const uid = this.resolveEffectiveUserId(plugin, typeof params.userId === "string" ? params.userId : undefined)
      const auth = await this.resolveAuthForUser(uid)
      if (!auth) throw new Error("User not found")
      const models = await router.getUnifiedModelCatalog(auth)
      return models.map((m) => ({
        id: m.id,
        providers: m.providers,
        provider: m.providers[0] || m.owned_by,
        displayName: m.displayName,
      }))
    }

    if (method === "assets.download") {
      if (!this.hasPermission(plugin, "network:outbound")) {
        throw new Error("Permission denied: plugin must declare 'network:outbound'")
      }
      const url = String(params.url || "").trim()
      if (!/^https?:\/\//i.test(url)) throw new Error("Asset URL must be http(s)")
      if (process.env.LESSGRAVITY_PLUGIN_ALLOW_LOCAL_ASSETS !== "1") {
        await assertSafePublicUrl(url)
      }
      const rawName = String(params.filename || url.split("/").pop()?.split("?")[0] || "asset.bin")
      const safeName = rawName.replace(/[^a-zA-Z0-9._-]+/g, "_").slice(0, 120) || "asset.bin"
      mkdirSync(worker.assetsDir, { recursive: true })
      const destPath = join(worker.assetsDir, safeName)

      const res = await fetch(url, { signal: AbortSignal.timeout(60_000) })
      if (!res.ok) throw new Error(`Asset download failed: HTTP ${res.status}`)
      const buf = Buffer.from(await res.arrayBuffer())
      if (buf.byteLength > 100 * 1024 * 1024) {
        throw new Error("Asset exceeds 100MB safety limit")
      }
      const digest = createHash("sha256").update(buf).digest("hex")
      const expectedSha = typeof params.sha256 === "string" ? params.sha256.trim().toLowerCase() : ""
      if (expectedSha && digest !== expectedSha) {
        throw new Error(`SHA-256 mismatch: expected ${expectedSha}, got ${digest}`)
      }
      writeFileSync(destPath, buf)

      let extractedDir: string | null = null
      if (params.extract === true || /\.(vsix|zip)$/i.test(safeName)) {
        extractedDir = join(worker.assetsDir, `${safeName.replace(/\.(vsix|zip)$/i, "")}_extracted`)
        rmSync(extractedDir, { recursive: true, force: true })
        mkdirSync(extractedDir, { recursive: true })
        try {
          await execFileAsync("unzip", ["-oq", destPath, "-d", extractedDir], { timeout: 30_000 })
        } catch (err) {
          this.pushLog(
            worker,
            "warn",
            `Asset saved at ${destPath}, extract skipped: ${err instanceof Error ? err.message : String(err)}`
          )
          extractedDir = null
        }
      }
      return { path: destPath, extractedDir, sizeBytes: buf.byteLength, sha256: digest }
    }

    throw new Error(`Unsupported host SDK method: ${method}`)
  }

  private callWorkerRpc(
    worker: ManagedPluginWorker,
    method: string,
    params: Record<string, unknown>,
    timeoutMs = 15_000
  ): Promise<unknown> {
    const child = worker.child
    if (!child || !child.connected || child.killed) {
      return Promise.reject(new Error(`Plugin worker '${worker.plugin.slug}' is not running`))
    }
    return new Promise((resolvePromise, rejectPromise) => {
      const id = `h_${++this.rpcSeq}_${generateId("r").slice(-4)}`
      const timer = setTimeout(() => {
        worker.pendingRpcs.delete(id)
        rejectPromise(new Error(`Plugin '${worker.plugin.slug}' RPC '${method}' timed out (${timeoutMs}ms)`))
      }, timeoutMs)
      worker.pendingRpcs.set(id, { resolve: resolvePromise, reject: rejectPromise, timer })
      try {
        child.send({ kind: "host_req", id, method, params })
      } catch (err) {
        clearTimeout(timer)
        worker.pendingRpcs.delete(id)
        rejectPromise(err instanceof Error ? err : new Error(String(err)))
      }
    })
  }

  private rejectAllPending(worker: ManagedPluginWorker, reason: string): void {
    for (const [id, waiter] of worker.pendingRpcs.entries()) {
      clearTimeout(waiter.timer)
      waiter.reject(new Error(reason))
      worker.pendingRpcs.delete(id)
    }
  }

  private materializePluginCode(plugin: InstalledPlugin): {
    dataDir: string
    codeDir: string
    assetsDir: string
    entryAbs: string
  } {
    const pluginDir = join(this.runtimeRoot, plugin.id.replace(/[^a-zA-Z0-9_-]/g, "_"))
    const codeDir = join(pluginDir, "code")
    const assetsDir = join(pluginDir, "assets")
    const dataDir = join(pluginDir, "data")
    rmSync(codeDir, { recursive: true, force: true })
    mkdirSync(codeDir, { recursive: true })
    mkdirSync(assetsDir, { recursive: true })
    mkdirSync(dataDir, { recursive: true })

    for (const [relPath, content] of Object.entries(plugin.files || {})) {
      const clean = relPath.replace(/\\/g, "/").replace(/^\.?\//, "")
      if (!clean || clean.includes("..") || clean.startsWith("/")) continue
      const target = resolve(codeDir, clean)
      if (!target.startsWith(codeDir + "/") && target !== codeDir) continue
      mkdirSync(dirname(target), { recursive: true })
      writeFileSync(target, content, "utf8")
    }

    const entryRel = String(plugin.manifest.engine?.entry || "").replace(/\\/g, "/").replace(/^\.?\//, "")
    const entryAbs = resolve(codeDir, entryRel)
    if (!entryAbs.startsWith(codeDir + "/") || !existsSync(entryAbs)) {
      throw new Error(`Plugin server entry '${entryRel}' not found in bundle`)
    }
    return { dataDir, codeDir, assetsDir, entryAbs }
  }

  async startPlugin(plugin: InstalledPlugin): Promise<PluginRuntimeStatus> {
    if (this.closed) {
      return { state: "stopped", restarts: 0 }
    }
    if (!isRunnableServerPlugin(plugin)) {
      return this.getStatusForPlugin(plugin)
    }
    // Check server policy for regular-user server plugins
    if (
      plugin.scope === "user" &&
      this.deps.database.getSettings().allowUserServerPlugins === false
    ) {
      const existing = this.workers.get(plugin.id)
      if (existing) await this.stopPlugin(plugin.id)
      return {
        state: "disabled",
        lastError: "Запуск персональных серверных сервисов отключён настройками сервера",
        restarts: 0,
      }
    }

    const existing = this.workers.get(plugin.id)
    if (existing) {
      await this.stopPlugin(plugin.id)
    }

    const { dataDir, assetsDir, entryAbs } = this.materializePluginCode(plugin)
    const worker: ManagedPluginWorker = {
      plugin,
      child: null,
      status: {
        state: "starting",
        restarts: existing ? existing.status.restarts : 0,
        logsTail: existing ? existing.logs.slice(-30) : [],
      },
      logs: existing ? existing.logs : [],
      pendingRpcs: new Map(),
      restartTimer: null,
      stopping: false,
      codeHash: computePluginFingerprint(plugin),
      dataDir,
      assetsDir,
    }
    this.workers.set(plugin.id, worker)

    // Strictly sanitized child environment — ZERO host secrets!
    const sanitizedEnv: NodeJS.ProcessEnv = {
      PATH: process.env.PATH || "/usr/local/bin:/usr/bin:/bin",
      HOME: dataDir,
      TMPDIR: dataDir,
      NODE_ENV: process.env.NODE_ENV || "production",
      PLUGIN_ID: plugin.id,
      PLUGIN_SLUG: plugin.slug,
      PLUGIN_SCOPE: plugin.scope,
      PLUGIN_DATA_DIR: dataDir,
      PLUGIN_ASSETS_DIR: assetsDir,
    }

    const workerHeapMb = Math.max(48, Number(process.env.PLUGIN_MAX_OLD_SPACE_MB || 96) || 96)
    const child = spawn(process.execPath, [`--max-old-space-size=${workerHeapMb}`, "--optimize-for-size", this.bootstrapPath], {
      cwd: dataDir,
      env: sanitizedEnv,
      stdio: ["ignore", "pipe", "pipe", "ipc"],
    })
    worker.child = child
    worker.status.pid = child.pid

    child.stdout?.on("data", (chunk: Buffer) => {
      for (const line of chunk.toString("utf8").split(/\r?\n/)) {
        if (line.trim()) this.pushLog(worker, "info", line)
      }
    })
    child.stderr?.on("data", (chunk: Buffer) => {
      for (const line of chunk.toString("utf8").split(/\r?\n/)) {
        if (line.trim()) this.pushLog(worker, "error", line)
      }
    })

    child.on("message", (raw: unknown) => {
      if (!raw || typeof raw !== "object") return
      const msg = raw as Record<string, unknown>
      if (msg.kind === "log") {
        const lvl = msg.level === "warn" || msg.level === "error" ? msg.level : "info"
        this.pushLog(worker, lvl, String(msg.message || ""))
        return
      }
      if (msg.kind === "rpc_res" && typeof msg.id === "string") {
        const waiter = worker.pendingRpcs.get(msg.id)
        if (!waiter) return
        worker.pendingRpcs.delete(msg.id)
        clearTimeout(waiter.timer)
        if (msg.ok) waiter.resolve(msg.result)
        else waiter.reject(new Error(String(msg.error || "Worker RPC error")))
        return
      }
      if (msg.kind === "rpc_req" && typeof msg.id === "string" && typeof msg.method === "string") {
        const reqId = msg.id
        const reqMethod = msg.method
        const reqParams = (msg.params && typeof msg.params === "object" ? msg.params : {}) as Record<string, unknown>
        this.handleWorkerHostRpc(worker, reqMethod, reqParams)
          .then((result) => {
            if (child.connected) child.send({ kind: "rpc_res", id: reqId, ok: true, result })
          })
          .catch((err) => {
            if (child.connected) {
              child.send({
                kind: "rpc_res",
                id: reqId,
                ok: false,
                error: err instanceof Error ? err.message : String(err),
              })
            }
          })
      }
    })

    child.on("exit", (code, signal) => {
      this.rejectAllPending(worker, `Plugin worker exited (code=${code}, signal=${signal})`)
      worker.child = null
      worker.status.pid = undefined
      if (worker.stopping || this.closed) {
        worker.status.state = "stopped"
        return
      }
      worker.status.state = "error"
      worker.status.lastError = `Worker exited unexpectedly (code=${code ?? "null"}, signal=${signal ?? "none"})`
      this.pushLog(worker, "error", worker.status.lastError)

      const svc = plugin.manifest.engine?.service
      const maxRestarts = svc?.maxRestarts ?? 5
      if (svc?.restartOnCrash !== false && worker.status.restarts < maxRestarts) {
        worker.status.restarts += 1
        const delayMs = Math.min(30_000, 1000 * Math.pow(2, worker.status.restarts - 1))
        this.pushLog(worker, "warn", `Auto-restarting in ${delayMs}ms (attempt ${worker.status.restarts}/${maxRestarts})`)
        worker.restartTimer = setTimeout(() => {
          this.deps
            .getPluginById(plugin.id)
            .then((fresh) => {
              if (fresh && isRunnableServerPlugin(fresh) && !this.closed) {
                return this.startPlugin(fresh)
              }
            })
            .catch(() => {})
        }, delayMs)
      }
    })

    try {
      await this.callWorkerRpc(
        worker,
        "init",
        {
          entryAbs,
          meta: {
            id: plugin.id,
            slug: plugin.slug,
            name: plugin.name,
            version: plugin.version,
            scope: plugin.scope,
            ownerUserId: plugin.ownerUserId,
            runtime: plugin.runtime,
            permissions: plugin.permissions,
            dataDir,
            assetsDir,
          },
        },
        15_000
      )
      worker.status.state = "running"
      worker.status.startedAt = new Date().toISOString()
      worker.status.lastError = undefined
      this.pushLog(worker, "info", `Started server worker (scope=${plugin.scope})`)
    } catch (err) {
      worker.status.state = "error"
      worker.status.lastError = err instanceof Error ? err.message : String(err)
      this.pushLog(worker, "error", `Failed to start: ${worker.status.lastError}`)
      worker.stopping = true
      try {
        child.kill("SIGKILL")
      } catch {
        // ignore
      }
      worker.child = null
    }

    return this.getStatusForPlugin(plugin)
  }

  async stopPlugin(pluginId: string): Promise<void> {
    const worker = this.workers.get(pluginId)
    if (!worker) return
    worker.stopping = true
    if (worker.restartTimer) {
      clearTimeout(worker.restartTimer)
      worker.restartTimer = null
    }
    const child = worker.child
    if (child && !child.killed) {
      try {
        if (child.connected) {
          await this.callWorkerRpc(worker, "stop", {}, 3000).catch(() => {})
        }
      } finally {
        try {
          child.kill("SIGKILL")
        } catch {
          // ignore
        }
      }
    }
    this.rejectAllPending(worker, "Plugin stopped")
    worker.child = null
    worker.status.pid = undefined
    worker.status.state = "stopped"
  }

  async syncPlugin(plugin: InstalledPlugin): Promise<PluginRuntimeStatus> {
    if (!isRunnableServerPlugin(plugin)) {
      if (this.workers.has(plugin.id)) {
        await this.stopPlugin(plugin.id)
      }
      return this.getStatusForPlugin(plugin)
    }

    const autoStart = plugin.manifest.engine?.service?.autoStart !== false
    const existing = this.workers.get(plugin.id)
    const nextHash = computePluginFingerprint(plugin)
    if (existing && existing.status.state === "running" && existing.codeHash === nextHash) {
      existing.plugin = plugin
      return this.getStatusForPlugin(plugin)
    }
    if (!autoStart && !existing) {
      return this.getStatusForPlugin(plugin)
    }
    return await this.startPlugin(plugin)
  }

  async removePlugin(pluginId: string): Promise<void> {
    await this.stopPlugin(pluginId)
    this.workers.delete(pluginId)
    const pluginDir = join(this.runtimeRoot, pluginId.replace(/[^a-zA-Z0-9_-]/g, "_"))
    rmSync(pluginDir, { recursive: true, force: true })
  }

  async startAllEnabled(plugins: InstalledPlugin[]): Promise<void> {
    for (const p of plugins) {
      if (!isRunnableServerPlugin(p)) continue
      if (p.manifest.engine?.service?.autoStart === false) continue
      await this.startPlugin(p).catch(() => {})
    }
  }

  getStatusForPlugin(plugin: InstalledPlugin): PluginRuntimeStatus {
    const existing = this.workers.get(plugin.id)
    if (existing) {
      return {
        ...existing.status,
        logsTail: existing.logs.slice(-30),
      }
    }
    if (!plugin.enabled) return { state: "disabled", restarts: 0 }
    if (plugin.runtime === "sandbox" || plugin.runtime === "desktop") {
      return { state: "idle", restarts: 0 }
    }
    if (!plugin.manifest.engine?.entry) {
      return { state: "idle", restarts: 0 }
    }
    return { state: "stopped", restarts: 0 }
  }

  getLogs(pluginId: string): PluginRuntimeLogEntry[] {
    return this.workers.get(pluginId)?.logs.slice(-100) || []
  }

  private forwardEventToWorkers(event: EngineEvent): void {
    if (this.closed) return
    for (const worker of this.workers.values()) {
      if (worker.status.state !== "running" || !worker.child?.connected) continue
      const plugin = worker.plugin
      if (!this.hasPermission(plugin, "events:subscribe")) continue
      const subscribed = plugin.manifest.engine?.events || []
      if (subscribed.length === 0) continue
      const matchesType = subscribed.includes("*") || subscribed.includes(event.type)
      if (!matchesType) continue
      // Scope isolation: personal plugins ONLY ever receive their owner's events!
      if (plugin.scope === "user" && plugin.ownerUserId) {
        if (!event.userId || event.userId !== plugin.ownerUserId) continue
      }
      this.callWorkerRpc(worker, "event", { event }, 5000).catch((err) => {
        this.pushLog(worker, "warn", `Event handler error (${event.type}): ${err instanceof Error ? err.message : String(err)}`)
      })
    }
  }

  async invokeAction(
    plugin: InstalledPlugin,
    actionId: string,
    payload: Record<string, unknown>,
    actor: AuthContext
  ): Promise<unknown> {
    let worker = this.workers.get(plugin.id)
    if (!worker || worker.status.state !== "running") {
      if (isRunnableServerPlugin(plugin)) {
        await this.startPlugin(plugin)
        worker = this.workers.get(plugin.id)
      }
    }
    if (!worker || worker.status.state !== "running") {
      throw new Error(`Серверный рантайм плагина «${plugin.name}» не запущен`)
    }
    return await this.callWorkerRpc(
      worker,
      "action",
      {
        actionId,
        payload: {
          ...payload,
          _actor: { userId: actor.userId, username: actor.username, role: actor.role },
        },
      },
      25_000
    )
  }

  matchDeclaredRoute(plugin: InstalledPlugin, method: string, subPath: string): PluginRouteDef | null {
    const routes = plugin.manifest.engine?.routes || []
    const normPath = subPath.startsWith("/") ? subPath : `/${subPath}`
    const upperMethod = method.toUpperCase()
    for (const r of routes) {
      if (r.method !== "ALL" && r.method !== upperMethod) continue
      if (r.path === normPath || r.path === "*" || (r.path.endsWith("/*") && normPath.startsWith(r.path.slice(0, -1)))) {
        return r
      }
    }
    return null
  }

  async invokeHttpRoute(
    plugin: InstalledPlugin,
    request: {
      method: string
      path: string
      query: Record<string, unknown>
      headers: Record<string, string | string[] | undefined>
      body: unknown
      actor: { userId: string; username: string; role: string } | null
    },
    timeoutMs = 30_000
  ): Promise<{ status: number; headers?: Record<string, string>; body: unknown }> {
    let worker = this.workers.get(plugin.id)
    if (!worker || worker.status.state !== "running") {
      if (isRunnableServerPlugin(plugin)) {
        await this.startPlugin(plugin)
        worker = this.workers.get(plugin.id)
      }
    }
    if (!worker || worker.status.state !== "running") {
      return { status: 503, body: { error: { message: `Plugin '${plugin.slug}' runtime is not running` } } }
    }
    // Strip authorization / cookie headers before handing to plugin worker for defense in depth
    const safeHeaders: Record<string, string> = {}
    for (const [k, v] of Object.entries(request.headers || {})) {
      const lower = k.toLowerCase()
      if (lower === "authorization" || lower === "cookie" || lower === "x-api-key") continue
      safeHeaders[lower] = Array.isArray(v) ? v.join(", ") : String(v ?? "")
    }
    const res = (await this.callWorkerRpc(
      worker,
      "http_request",
      { request: { ...request, headers: safeHeaders } },
      timeoutMs
    )) as { status?: number; headers?: Record<string, string>; body?: unknown } | null
    return {
      status: typeof res?.status === "number" ? res.status : 200,
      headers: res?.headers,
      body: res?.body ?? { ok: true },
    }
  }

  /**
   * Executes matching `providerMiddleware.beforeRequest` plugins for an outgoing LLM API call.
   * Scope enforcement:
   *  - Global plugins (`scope === "global"`) apply to all users.
   *  - Personal plugins (`scope === "user"`) ONLY apply when `auth.userId === plugin.ownerUserId`!
   */
  async runProviderBeforeRequest(params: {
    auth: AuthContext
    provider: string
    model: string
    accountId: string
    pluginManaged?: boolean
    proxyUrl?: string | null
    url: string
    headers: Record<string, string>
    body: string
  }): Promise<{ url: string; headers: Record<string, string>; body: string }> {
    let current = {
      url: params.url,
      headers: { ...params.headers },
      body: params.body,
    }
    const providerLower = params.provider.toLowerCase()

    for (const worker of this.workers.values()) {
      if (worker.status.state !== "running" || !worker.child?.connected) continue
      const plugin = worker.plugin
      if (!this.hasPermission(plugin, "providers:intercept")) continue
      const pm = plugin.manifest.engine?.providerMiddleware
      if (!pm) continue
      if (!pm.providers.includes("*") && !pm.providers.includes(providerLower)) continue
      if (plugin.scope === "user" && plugin.ownerUserId !== params.auth.userId) continue

      try {
        const patched = (await this.callWorkerRpc(
          worker,
          "provider_before_request",
          {
            requestContext: {
              provider: params.provider,
              model: params.model,
              accountId: params.accountId,
              pluginManaged: Boolean(params.pluginManaged),
              proxyUrl: params.proxyUrl || undefined,
              userId: params.auth.userId,
              url: current.url,
              headers: current.headers,
              body: current.body,
            },
          },
          3000
        )) as {
          url?: string
          headers?: Record<string, string | null>
          replaceHeaders?: boolean
          body?: string
        } | null

        if (patched && typeof patched === "object") {
          if (typeof patched.url === "string" && /^https?:\/\//i.test(patched.url)) {
            current.url = patched.url
          }
          if (patched.headers && typeof patched.headers === "object") {
            const baseHeaders: Record<string, string> = patched.replaceHeaders ? {} : { ...current.headers }
            for (const [hk, hv] of Object.entries(patched.headers)) {
              if (hv === null || hv === undefined) {
                delete baseHeaders[hk]
              } else {
                baseHeaders[hk] = String(hv)
              }
            }
            current.headers = baseHeaders
          }
          if (typeof patched.body === "string") {
            current.body = patched.body
          }
        }
      } catch (err) {
        const reason = err instanceof Error ? err.message : String(err)
        this.pushLog(worker, "error", `provider.beforeRequest blocked (${params.provider}): ${reason}`)
        // FAIL-CLOSED: When a provider middleware plugin explicitly handles a specific provider
        // (e.g. `antigravity`), NEVER silently fall back to direct upstream requests!
        if (!pm.providers.includes("*")) {
          throw new Error(`Плагин «${plugin.name}» заблокировал прямой запрос (${params.provider}): ${reason}`)
        }
      }
    }
    return current
  }

  async runProviderAfterResponse(params: {
    auth: AuthContext
    provider: string
    model: string
    accountId: string
    status: number
  }): Promise<void> {
    const providerLower = params.provider.toLowerCase()
    for (const worker of this.workers.values()) {
      if (worker.status.state !== "running" || !worker.child?.connected) continue
      const plugin = worker.plugin
      if (!this.hasPermission(plugin, "providers:intercept")) continue
      const pm = plugin.manifest.engine?.providerMiddleware
      if (!pm) continue
      if (!pm.providers.includes("*") && !pm.providers.includes(providerLower)) continue
      if (plugin.scope === "user" && plugin.ownerUserId !== params.auth.userId) continue
      this.callWorkerRpc(
        worker,
        "provider_after_response",
        {
          responseContext: {
            provider: params.provider,
            model: params.model,
            accountId: params.accountId,
            userId: params.auth.userId,
            status: params.status,
          },
        },
        2500
      ).catch(() => {})
    }
  }

  /**
   * Locates the active server plugin handling a given provider (prefers user's personal
   * plugin over global plugin when both are running).
   */
  findActiveProviderPlugin(auth: AuthContext, provider: string): InstalledPlugin | null {
    return this.findActiveProviderPluginForUserId(auth.userId, provider)
  }

  findActiveProviderPluginForUserId(userId: string | null | undefined, provider: string): InstalledPlugin | null {
    const providerLower = provider.trim().toLowerCase()
    let globalMatch: InstalledPlugin | null = null
    for (const worker of this.workers.values()) {
      if (worker.status.state !== "running" || !worker.child?.connected) continue
      const plugin = worker.plugin
      const pm = plugin.manifest.engine?.providerMiddleware
      if (!pm) continue
      if (!pm.providers.includes("*") && !pm.providers.includes(providerLower)) continue
      if (plugin.scope === "user") {
        if (userId && plugin.ownerUserId === userId) return plugin
        continue
      }
      if (!globalMatch) globalMatch = plugin
    }
    return globalMatch
  }

  async shutdownAll(): Promise<void> {
    this.closed = true
    if (this.busUnsub) {
      this.busUnsub()
      this.busUnsub = null
    }
    await Promise.all(Array.from(this.workers.keys()).map((id) => this.stopPlugin(id).catch(() => {})))
    this.workers.clear()
  }
}
