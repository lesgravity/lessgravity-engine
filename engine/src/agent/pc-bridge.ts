import type { WebSocket } from "ws"
import type { EngineDatabase } from "../db/database.js"
import type { EventBus } from "../events/bus.js"
import type { PcHarnessExecSpec as BasePcHarnessExecSpec } from "../harnesses/adapter.js"
import type { PcHarnessAvailability } from "../harnesses/types.js"
import { generateId } from "../security/crypto.js"

/** Snapshot of one connected PC Bridge computer (no persistent per-account binding exists). */
export interface PcClientSnapshot {
  machineId: string
  hostname: string
  platform: string
  arch: string
  boundAt: string
  lastSeenAt: string
}

export interface PcHarnessExecSpec extends BasePcHarnessExecSpec {
  envUnset?: string[]
  defaultPluginRepo?: string
}

export interface ConnectedPcClient {
  clientId: string
  userId: string
  hostname: string
  platform: string
  arch: string
  homeDir: string
  appDataDir: string
  capabilities: string[]
  engineOrigin?: string | null
  serverUrl?: string | null
  connectedAt: string
  lastHeartbeatAt: string
  socket: WebSocket
}

function normalizeVerifiedServerUrl(raw: unknown): string | null {
  if (typeof raw !== "string") return null
  const trimmed = raw.trim().replace(/\/+$/, "")
  if (!trimmed || /[\s\r\n\0]/.test(trimmed)) return null
  try {
    const parsed = new URL(trimmed)
    if (parsed.protocol !== "http:" && parsed.protocol !== "https:") return null
    if (!parsed.hostname || parsed.username || parsed.password) return null
    const cleanPath = parsed.pathname.replace(/\/+$/, "")
    return `${parsed.origin}${cleanPath}`
  } catch {
    return null
  }
}

export interface PcBridgeScannedLocalApi {
  id: string
  software: string
  name: string
  host: string
  port: number
  baseUrl: string
  displayUrl: string
  provider: string
  models: string[]
  modelCount: number
  latencyMs: number
  requiresAuth: boolean
  processName?: string
  source?: string
}

export interface PcBridgeLocalApiScanResult {
  connected: boolean
  servers: PcBridgeScannedLocalApi[]
  listeningPorts: number[]
  lanIps: string[]
  hostname?: string
  platform?: string
}

export type PcPermissionMode = "ask_always" | "ask_smart" | "full_access"

const READONLY_PC_TOOLS = new Set([
  "pc_list_devices",
  "pc_list_dir",
  "pc_read_file",
  "pc_read_files",
  "pc_file_outline",
  "pc_grep",
  "pc_glob",
  "pc_terminal_read",
  "pc_terminal_close",
  "pc_git_detect_credentials",
])
// Only per-session AppData temp mirroring and strictly project-scoped read-only sync scans
// are auto-approved; PC writes/deletes via followg MUST respect session permissionMode!
const ISOLATED_TEMP_TOOLS = new Set([
  "session_temp_list",
  "session_temp_read",
  "session_temp_read_raw",
  "session_temp_write",
  "session_temp_delete",
  "session_temp_prune_orphans",
  "followg_stat_read",
  "followg_scan_tree",
])

const DESTRUCTIVE_CMD_RE =
  /(rm\s|sudo\b|chmod\b|chown\b|mkfs\b|dd\s|shutdown\b|reboot\b|halt\b|curl[^\n]*\|\s*(?:ba)?sh|wget[^\n]*\|\s*(?:ba)?sh|>\s*\/dev\/|killall\b)/i

/**
 * Returns true ONLY for read-only HTTP GET/HEAD probes targeting loopback (`localhost`, `127.0.0.1`, `[::1]`).
 * External URLs or mutating methods (POST/PUT/DELETE/PATCH) require manual approval in `ask_smart`.
 */
export function isSafeLocalHttpProbe(args: Record<string, unknown>): boolean {
  const method = String(args.method || "GET").trim().toUpperCase()
  if (method !== "GET" && method !== "HEAD") return false
  const rawUrl = String(args.url || "").trim()
  if (!rawUrl) return false
  try {
    const parsed = new URL(rawUrl)
    if (parsed.protocol !== "http:" && parsed.protocol !== "https:") return false
    const host = parsed.hostname.toLowerCase()
    return host === "localhost" || host === "127.0.0.1" || host === "::1" || host === "[::1]"
  } catch {
    return false
  }
}

export interface PcApprovalRecord {
  id: string
  sessionId: string
  runId: string
  toolCallId: string
  userId: string
  clientId: string
  pcHostname?: string
  toolName: string
  args: Record<string, unknown>
  reason: string
  riskLevel: "low" | "medium" | "high"
  status: "pending" | "approved" | "denied" | "expired" | "offline"
  decisionBy: string
  editedArgs: Record<string, unknown> | null
  result: unknown
  createdAt: string
  resolvedAt: string | null
}

interface PendingDecisionWaiter {
  resolve: (decision: { approved: boolean; editedArgs?: Record<string, unknown>; reason?: string }) => void
  timer: ReturnType<typeof setTimeout>
  sessionId: string
}

interface PendingRpcWaiter {
  resolve: (result: { ok: boolean; data: unknown; error?: string }) => void
  timer: ReturnType<typeof setTimeout>
  sessionId: string
  socket?: WebSocket
}

interface PendingHarnessStream {
  runId: string
  socket: WebSocket
  onStdoutLine: (line: string) => void
  onStderrLine: (line: string) => void
  resolve: (res: { exitCode: number; stderr: string }) => void
  reject: (err: Error) => void
  stderrBuf: string
}

/**
 * Local PC Bridge Hub with Mandatory Per-Call Manual Approval Gate.
 * Tracks which users currently have an ONLINE PC connected via reverse WebSocket,
 * notifies agents in real time, and NEVER executes any local PC tool without explicit
 * manual user confirmation for that specific call!
 */
export class PcBridgeHub {
  private readonly clients = new Map<string, ConnectedPcClient>() // key = clientId
  private readonly decisionWaiters = new Map<string, PendingDecisionWaiter>() // key = approvalId
  private readonly rpcWaiters = new Map<string, PendingRpcWaiter>() // key = requestId
  private readonly harnessStreams = new Map<string, PendingHarnessStream>() // key = runId
  private readonly harnessCheckCache = new Map<
    string,
    { harnesses: Record<string, PcHarnessAvailability>; expiresAt: number }
  >()
  private readonly harnessCheckInflight = new Map<string, Promise<Record<string, PcHarnessAvailability>>>()
  private readonly registerLocks = new Map<string, Promise<void>>()

  constructor(
    private readonly database: EngineDatabase,
    private readonly bus: EventBus
  ) {}

  private withUserRegisterLock(userId: string, fn: () => Promise<void>): Promise<void> {
    const prev = this.registerLocks.get(userId) || Promise.resolve()
    const next = prev.catch(() => {}).then(fn)
    const tracked = next.finally(() => {
      if (this.registerLocks.get(userId) === tracked) {
        this.registerLocks.delete(userId)
      }
    })
    this.registerLocks.set(userId, tracked)
    return tracked
  }

  /**
   * Disconnects either a specific PC (`clientId`) or all connected PC Bridge sockets for `userId`.
   * Multi-PC Bridge allows any number of computers to connect under one account simultaneously,
   * so disconnecting a PC does NOT block other PCs or prevent future reconnects.
   */
  async disconnectUserPcBridge(
    userId: string,
    clientId?: string
  ): Promise<{ disconnected: number; previous: PcClientSnapshot | null }> {
    let result: { disconnected: number; previous: PcClientSnapshot | null } = {
      disconnected: 0,
      previous: null,
    }
    const cleanTarget = (clientId || "").trim()
    await this.withUserRegisterLock(userId, async () => {
      let disconnected = 0
      let previous: PcClientSnapshot | null = null
      for (const [key, client] of Array.from(this.clients.entries())) {
        if (client.userId !== userId) continue
        if (cleanTarget && client.clientId !== cleanTarget && client.hostname.toLowerCase() !== cleanTarget.toLowerCase()) {
          continue
        }
        if (!previous) {
          previous = {
            machineId: client.clientId,
            hostname: client.hostname,
            platform: client.platform,
            arch: client.arch,
            boundAt: client.connectedAt,
            lastSeenAt: client.lastHeartbeatAt,
          }
        }
        this.clients.delete(key)
        disconnected++
        try {
          if (client.socket.readyState === 1) {
            client.socket.send(
              JSON.stringify({
                type: "unbound",
                code: "PC_BRIDGE_UNBOUND",
                message: "Подключение PC Bridge на этом ПК было отключено.",
              })
            )
            client.socket.close(4410, "PC Bridge disconnected")
          }
        } catch {
          // ignore
        }
      }
      this.invalidateHarnessCache(userId)
      const remaining = this.getClientsForUser(userId)
      this.bus.publish({
        type: "pc_bridge.status",
        userId,
        payload: {
          online: remaining.length > 0,
          clients: remaining,
          disconnectedClientId: cleanTarget || previous?.machineId || null,
        },
      })
      result = { disconnected, previous }
    })
    return result
  }

  registerConnection(
    userId: string,
    socket: WebSocket,
    meta?: { engineOrigin?: string | null; serverUrl?: string | null; initialMessages?: Buffer[] }
  ): void {
    let registeredClientId: string | null = null
    let registeredClientKey: string | null = null
    let socketClosed = false

    const processFrame = (raw: Buffer | string | ArrayBuffer | Buffer[]) => {
      try {
        const text = Buffer.isBuffer(raw)
          ? raw.toString("utf8")
          : typeof raw === "string"
            ? raw
            : Array.isArray(raw)
              ? Buffer.concat(raw).toString("utf8")
              : Buffer.from(raw).toString("utf8")
        const msg = JSON.parse(text) as Record<string, unknown>
        if (msg.type === "register") {
          const clientId = String(msg.clientId || generateId("pc")).trim()
          const hostname = String(msg.hostname || "Unknown PC")
          const platform = String(msg.platform || "unknown")
          const arch = String(msg.arch || "")
          const homeDir = String(msg.homeDir || "")
          const appDataDir = String(msg.appDataDir || "")
          const capabilities = Array.isArray(msg.capabilities) ? msg.capabilities.map(String) : []
          const verifiedServerUrl =
            normalizeVerifiedServerUrl(msg.serverUrl) ?? normalizeVerifiedServerUrl(meta?.serverUrl)

          if (socketClosed || socket.readyState !== 1) return

          if (!this.database.getSettings().allowPcBridge) {
            try {
              socket.send(
                JSON.stringify({
                  type: "rejected",
                  code: "PC_BRIDGE_DISABLED",
                  message: "PC Bridge отключён администратором на сервере.",
                })
              )
              socket.close(4403, "PC Bridge disabled on server")
            } catch {
              // ignore
            }
            return
          }

          const now = new Date().toISOString()

          // Multi-PC Bridge: any number of distinct computers may connect simultaneously under
          // the same user account. Reconnecting the SAME `clientId` replaces only its stale socket
          // without disturbing other online PCs on this account!
          registeredClientId = clientId
          registeredClientKey = `${userId}:${clientId}`
          const existingSamePc = this.clients.get(registeredClientKey)
          if (existingSamePc && existingSamePc.socket !== socket) {
            this.clients.delete(registeredClientKey)
            try {
              existingSamePc.socket.close(4000, "Replaced by newer connection from the same PC")
            } catch {
              // ignore
            }
          }

          const client: ConnectedPcClient = {
            clientId,
            userId,
            hostname,
            platform,
            arch,
            homeDir,
            appDataDir,
            capabilities,
            engineOrigin: meta?.engineOrigin || null,
            serverUrl: verifiedServerUrl,
            connectedAt: now,
            lastHeartbeatAt: now,
            socket,
          }
          this.clients.set(registeredClientKey, client)
          this.invalidateHarnessCache(userId)
          const onlineClients = this.getClientsForUser(userId)
          try {
            if (socket.readyState === 1) {
              socket.send(
                JSON.stringify({
                  type: "registered",
                  clientId,
                  userId,
                  clients: onlineClients,
                  serverTime: now,
                })
              )
            }
          } catch {
            // ignore send failure
          }
          this.bus.publish({
            type: "pc_bridge.status",
            userId,
            payload: {
              online: onlineClients.length > 0,
              client: this.serializeClient(client),
              clients: onlineClients,
            },
          })
          return
        }

        if (msg.type === "heartbeat") {
          if (!registeredClientId) {
            // Self-heal: client missed registration ACK or server restarted — ask it to re-register immediately!
            try {
              if (socket.readyState === 1) {
                socket.send(JSON.stringify({ type: "re_register" }))
              }
            } catch {
              // ignore
            }
            return
          }
          const c = this.clients.get(registeredClientKey || registeredClientId)
          if (c) c.lastHeartbeatAt = new Date().toISOString()
          try {
            if (socket.readyState === 1) {
              socket.send(
                JSON.stringify({
                  type: "heartbeat_ack",
                  timestamp: typeof msg.timestamp === "number" ? msg.timestamp : Date.now(),
                })
              )
            }
          } catch {
            // ignore
          }
          return
        }

        if (msg.type === "harness_stream" && msg.runId) {
          const stream = this.harnessStreams.get(String(msg.runId))
          if (stream && stream.socket === socket) {
            const line = typeof msg.line === "string" ? msg.line : ""
            if (msg.stream === "stderr") {
              if (stream.stderrBuf.length < 32_000) {
                stream.stderrBuf += (stream.stderrBuf ? "\n" : "") + line
              }
              stream.onStderrLine(line)
            } else {
              stream.onStdoutLine(line)
            }
          }
          return
        }

        if (msg.type === "harness_done" && msg.runId) {
          const runId = String(msg.runId)
          const stream = this.harnessStreams.get(runId)
          if (stream && stream.socket === socket) {
            this.harnessStreams.delete(runId)
            const exitCode = typeof msg.exitCode === "number" ? msg.exitCode : msg.error ? 1 : 0
            if (msg.error && !stream.stderrBuf) {
              stream.stderrBuf = String(msg.error)
            }
            stream.resolve({ exitCode, stderr: stream.stderrBuf })
          }
          return
        }

        if (msg.type === "tool_result" && (msg.requestId || msg.reqId)) {
          const reqId = String(msg.requestId || msg.reqId)
          const waiter = this.rpcWaiters.get(reqId)
          if (waiter && (!waiter.socket || waiter.socket === socket)) {
            clearTimeout(waiter.timer)
            this.rpcWaiters.delete(reqId)
            waiter.resolve({
              ok: Boolean(msg.ok),
              data: msg.data,
              error: msg.error ? String(msg.error) : undefined,
            })
          }
        }
      } catch {
        // ignore malformed frame
      }
    }

    socket.on("message", (raw) => processFrame(raw))

    if (meta?.initialMessages && meta.initialMessages.length > 0) {
      for (const buffered of meta.initialMessages) {
        processFrame(buffered)
      }
    }

    socket.on("close", () => {
      socketClosed = true
      // Fail any in-flight RPCs targeting this disconnected PC immediately instead of hanging 60s
      for (const [reqId, waiter] of Array.from(this.rpcWaiters.entries())) {
        if (waiter.socket !== socket) continue
        clearTimeout(waiter.timer)
        this.rpcWaiters.delete(reqId)
        try {
          waiter.resolve({
            ok: false,
            data: null,
            error:
              "PC Bridge disconnected while tool was executing. Continue writing/editing/testing code inside `/workspace` via `sandbox_*` and `terminal_exec(target='sandbox')`; tracked `.followg` changes in `/workspace` will auto-sync back to the PC once PC Bridge reconnects.",
          })
        } catch {
          // already settled
        }
      }
      for (const [runId, stream] of Array.from(this.harnessStreams.entries())) {
        if (stream.socket !== socket) continue
        this.harnessStreams.delete(runId)
        try {
          stream.reject(new Error("PC Bridge disconnected while harness was running."))
        } catch {
          // already settled
        }
      }
      if (registeredClientKey) {
        const current = this.clients.get(registeredClientKey)
        if (current && current.socket === socket) {
          this.clients.delete(registeredClientKey)
        }
        this.invalidateHarnessCache(userId)
        const remaining = this.getClientsForUser(userId)
        this.bus.publish({
          type: "pc_bridge.status",
          userId,
          payload: {
            online: remaining.length > 0,
            clients: remaining,
            disconnectedClientId: registeredClientId,
          },
        })
      }
    })
  }

  private serializeClient(c: ConnectedPcClient) {
    return {
      clientId: c.clientId,
      userId: c.userId,
      hostname: c.hostname,
      platform: c.platform,
      arch: c.arch,
      homeDir: c.homeDir,
      appDataDir: c.appDataDir,
      capabilities: c.capabilities,
      ...(c.serverUrl ? { serverUrl: c.serverUrl } : {}),
      connectedAt: c.connectedAt,
      lastHeartbeatAt: c.lastHeartbeatAt,
    }
  }

  private isClientAlive(c: ConnectedPcClient): boolean {
    if (c.socket.readyState !== 1) return false
    const lastBeat = Date.parse(c.lastHeartbeatAt || c.connectedAt)
    if (Number.isFinite(lastBeat) && Date.now() - lastBeat > 120_000) {
      return false
    }
    return true
  }

  getClientsForUser(userId: string, actor?: { userId?: string; isAdmin?: boolean }) {
    const actorOwn: ReturnType<PcBridgeHub["serializeClient"]>[] = []
    const ownerOwn: ReturnType<PcBridgeHub["serializeClient"]>[] = []
    const other: ReturnType<PcBridgeHub["serializeClient"]>[] = []
    const allowAdminFallback = userId === "admin" || Boolean(actor?.isAdmin)
    for (const c of this.clients.values()) {
      if (!this.isClientAlive(c)) continue
      if (actor?.userId && c.userId === actor.userId && actor.userId !== userId && actor.isAdmin) {
        actorOwn.push(this.serializeClient(c))
      } else if (c.userId === userId) {
        ownerOwn.push(this.serializeClient(c))
      } else if (allowAdminFallback) {
        other.push(this.serializeClient(c))
      }
    }
    // Acting admin's own PC or session owner's PC ALWAYS comes first
    return [...actorOwn, ...ownerOwn, ...other]
  }

  isPcOnlineForUser(userId: string, actor?: { userId?: string; isAdmin?: boolean }): boolean {
    return this.getClientsForUser(userId, actor).length > 0
  }

  private getAccessibleRawClients(
    userId: string,
    actor?: { userId?: string; isAdmin?: boolean },
    requireCapability?: string
  ): ConnectedPcClient[] {
    const actorOwn: ConnectedPcClient[] = []
    const ownerOwn: ConnectedPcClient[] = []
    const other: ConnectedPcClient[] = []
    const allowAdminFallback = userId === "admin" || Boolean(actor?.isAdmin)
    for (const c of this.clients.values()) {
      if (!this.isClientAlive(c)) continue
      if (requireCapability && !c.capabilities.includes(requireCapability)) continue
      if (actor?.userId && c.userId === actor.userId && actor.userId !== userId && actor.isAdmin) {
        actorOwn.push(c)
      } else if (c.userId === userId) {
        ownerOwn.push(c)
      } else if (allowAdminFallback) {
        other.push(c)
      }
    }
    const sortRecent = (arr: ConnectedPcClient[]) =>
      arr.sort((a, b) => (b.lastHeartbeatAt || b.connectedAt).localeCompare(a.lastHeartbeatAt || a.connectedAt))
    return [...sortRecent(actorOwn), ...sortRecent(ownerOwn), ...sortRecent(other)]
  }

  private matchClientBySelector(list: ConnectedPcClient[], selector: string): ConnectedPcClient | null {
    const clean = selector.trim()
    if (!clean) return null
    const lower = clean.toLowerCase()
    return (
      list.find((c) => c.clientId === clean) ||
      list.find((c) => c.clientId.toLowerCase() === lower) ||
      list.find((c) => c.hostname.toLowerCase() === lower) ||
      list.find((c) => c.hostname.toLowerCase().replace(/\.local$/i, "") === lower.replace(/\.local$/i, "")) ||
      null
    )
  }

  /**
   * Resolves the target PC Bridge client for a user:
   * - If `targetClientId` is explicitly specified (by `clientId` or `hostname`), strictly matches
   *   that PC and returns an actionable error listing online PCs if it is offline (NEVER silently
   *   executes on the wrong computer!).
   * - Otherwise prefers `preferredClientId` (e.g. the PC that sent the current prompt) if online,
   *   falling back to the most recently active online PC for the user.
   */
  resolveClientForUser(
    userId: string,
    opts?: {
      actor?: { userId?: string; isAdmin?: boolean }
      targetClientId?: string
      preferredClientId?: string
      requireCapability?: string
    }
  ): { client: ConnectedPcClient | null; error?: string } {
    const candidates = this.getAccessibleRawClients(userId, opts?.actor, opts?.requireCapability)
    const explicit = (opts?.targetClientId || "").trim()
    if (explicit) {
      const matched = this.matchClientBySelector(candidates, explicit)
      if (matched) return { client: matched }
      if (candidates.length === 0) {
        return {
          client: null,
          error: `Requested PC '${explicit}' is offline (no PCs are currently connected via PC Bridge). Continue working inside the server sandbox.`,
        }
      }
      const listStr = candidates.map((c) => `${c.hostname} (pc_id="${c.clientId}", ${c.platform}/${c.arch})`).join(", ")
      return {
        client: null,
        error: `Requested PC '${explicit}' is currently OFFLINE or not found. Online PCs available on this account: ${listStr}.`,
      }
    }

    const preferred = (opts?.preferredClientId || "").trim()
    if (preferred) {
      const prefMatch = this.matchClientBySelector(candidates, preferred)
      if (prefMatch) return { client: prefMatch }
    }
    return { client: candidates[0] || null }
  }

  getClientSummaryBySelector(
    userId: string,
    opts?: {
      actor?: { userId?: string; isAdmin?: boolean }
      targetClientId?: string
      preferredClientId?: string
    }
  ) {
    const { client } = this.resolveClientForUser(userId, opts)
    return client ? this.serializeClient(client) : null
  }

  private getActiveClientForUser(
    userId: string,
    actor?: { userId?: string; isAdmin?: boolean },
    targetClientId?: string,
    preferredClientId?: string
  ): ConnectedPcClient | null {
    return this.resolveClientForUser(userId, { actor, targetClientId, preferredClientId }).client
  }

  getEngineOriginForUser(
    userId: string,
    actor?: { userId?: string; isAdmin?: boolean },
    preferredClientId?: string
  ): string | null {
    const client = this.getActiveClientForUser(userId, actor, undefined, preferredClientId)
    if (!client) return null
    return client.serverUrl || client.engineOrigin?.replace(/\/+$/, "") || null
  }

  private getHarnessClientForUser(
    userId: string,
    actor?: { userId?: string; isAdmin?: boolean },
    preferredClientId?: string
  ): ConnectedPcClient | null {
    return this.resolveClientForUser(userId, {
      actor,
      preferredClientId,
      requireCapability: "harness_exec",
    }).client
  }

  invalidateHarnessCache(userId?: string): void {
    if (!userId) {
      this.harnessCheckCache.clear()
      return
    }
    for (const key of Array.from(this.harnessCheckCache.keys())) {
      if (key.startsWith(`${userId}::`)) {
        this.harnessCheckCache.delete(key)
      }
    }
  }

  async checkPcHarnesses(
    userId: string,
    opts?: { force?: boolean }
  ): Promise<Record<string, PcHarnessAvailability>> {
    const targetClient = this.getHarnessClientForUser(userId)
    if (!targetClient) return {}

    const cacheKey = `${userId}::${targetClient.clientId}`
    const cached = this.harnessCheckCache.get(cacheKey)
    const now = Date.now()
    if (!opts?.force && cached) {
      if (cached.expiresAt > now) {
        return cached.harnesses
      }
      // Stale-while-revalidate (up to 30m): return the last known PC harness snapshot in 0ms
      // and refresh asynchronously in the background so `GET /api/harnesses` never stalls 700-1000ms!
      if (now - cached.expiresAt < 25 * 60_000) {
        if (!this.harnessCheckInflight.has(cacheKey)) {
          this.checkPcHarnesses(userId, { force: true }).catch(() => {})
        }
        return cached.harnesses
      }
    }
    if (!opts?.force) {
      const inflight = this.harnessCheckInflight.get(cacheKey)
      if (inflight) return inflight
    }

    const reqId = generateId("pcharness")
    const runCheck = (async (): Promise<Record<string, PcHarnessAvailability>> => {
      const rpcResult = await new Promise<{ ok: boolean; data: unknown; error?: string }>((resolveRpc) => {
        let settled = false
        const settle = (res: { ok: boolean; data: unknown; error?: string }) => {
          if (settled) return
          settled = true
          clearTimeout(timer)
          this.rpcWaiters.delete(reqId)
          resolveRpc(res)
        }
        const timer = setTimeout(() => {
          settle({ ok: false, data: null, error: "PC Bridge harness_check timed out (4s)" })
        }, 4000)

        this.rpcWaiters.set(reqId, {
          resolve: settle,
          timer,
          sessionId: "",
          socket: targetClient.socket,
        })

        try {
          targetClient.socket.send(
            JSON.stringify({
              type: "harness_check",
              requestId: reqId,
              reqId,
            })
          )
        } catch (err) {
          settle({ ok: false, data: null, error: err instanceof Error ? err.message : String(err) })
        }
      })

      if (!rpcResult.ok || !rpcResult.data || typeof rpcResult.data !== "object") return {}
      const payload = rpcResult.data as { harnesses?: Record<string, PcHarnessAvailability> }
      const harnesses =
        payload.harnesses && typeof payload.harnesses === "object" ? payload.harnesses : {}
      this.harnessCheckCache.set(cacheKey, {
        harnesses,
        expiresAt: Date.now() + 5 * 60_000,
      })
      return harnesses
    })()

    this.harnessCheckInflight.set(cacheKey, runCheck)
    try {
      return await runCheck
    } finally {
      this.harnessCheckInflight.delete(cacheKey)
    }
  }

  async runHarnessOnPc(
    userId: string,
    runId: string,
    spec: PcHarnessExecSpec,
    signal?: AbortSignal
  ): Promise<{ exitCode: number; stderr: string }> {
    const targetClient = this.getHarnessClientForUser(userId)
    if (!targetClient) {
      throw new Error("PC Bridge не подключён или не поддерживает запуск харнессов (обновите Lessgravity Desktop).")
    }

    const reqId = generateId("pcharnessrun")
    return new Promise<{ exitCode: number; stderr: string }>((resolveRun, rejectRun) => {
      let settled = false
      const finish = (fn: () => void) => {
        if (settled) return
        settled = true
        this.harnessStreams.delete(runId)
        signal?.removeEventListener("abort", onAbort)
        fn()
      }
      const onAbort = () => {
        this.cancelHarnessOnPc(userId, runId)
        finish(() => resolveRun({ exitCode: 130, stderr: "Aborted" }))
      }
      if (signal?.aborted) {
        onAbort()
        return
      }
      signal?.addEventListener("abort", onAbort, { once: true })

      this.harnessStreams.set(runId, {
        runId,
        socket: targetClient.socket,
        onStdoutLine: spec.onStdoutLine,
        onStderrLine: spec.onStderrLine,
        resolve: (res) => finish(() => resolveRun(res)),
        reject: (err) => finish(() => rejectRun(err)),
        stderrBuf: "",
      })

      try {
        const envUnset = Array.isArray(spec.envUnset)
          ? spec.envUnset.map((k) => String(k || "").trim()).filter(Boolean)
          : undefined
        const defaultPluginRepo =
          typeof spec.defaultPluginRepo === "string" && spec.defaultPluginRepo.trim()
            ? spec.defaultPluginRepo.trim()
            : undefined
        targetClient.socket.send(
          JSON.stringify({
            type: "harness_run",
            requestId: reqId,
            reqId,
            runId,
            harnessId: spec.harnessId,
            command: spec.command,
            args: spec.args,
            env: spec.env,
            ...(envUnset && envUnset.length > 0 ? { envUnset } : {}),
            ...(defaultPluginRepo ? { defaultPluginRepo } : {}),
            cwd: spec.cwd,
          })
        )
      } catch (err) {
        finish(() => rejectRun(err instanceof Error ? err : new Error(String(err))))
      }
    })
  }

  cancelHarnessOnPc(userId: string, runId: string): void {
    const targetClient = this.getHarnessClientForUser(userId)
    if (!targetClient || targetClient.socket.readyState !== 1) return
    try {
      targetClient.socket.send(JSON.stringify({ type: "harness_cancel", runId }))
    } catch {
      // ignore send errors on closing socket
    }
  }

  async uninstallPcHarness(
    userId: string,
    harnessId: string,
    npmPackage: string
  ): Promise<{ ok: boolean; output?: string; error?: string }> {
    const targetClient = this.getHarnessClientForUser(userId)
    if (!targetClient) {
      return {
        ok: false,
        error: "PC Bridge не подключён или не поддерживает управление оболочками (обновите Lessgravity Desktop).",
      }
    }

    const reqId = generateId("pcharnessuninst")
    const rpcResult = await new Promise<{ ok: boolean; data: unknown; error?: string }>((resolveRpc) => {
      let settled = false
      const settle = (res: { ok: boolean; data: unknown; error?: string }) => {
        if (settled) return
        settled = true
        clearTimeout(timer)
        this.rpcWaiters.delete(reqId)
        resolveRpc(res)
      }
      const timer = setTimeout(() => {
        settle({ ok: false, data: null, error: "PC Bridge harness_uninstall timed out (90s)" })
      }, 90_000)

      this.rpcWaiters.set(reqId, {
        resolve: settle,
        timer,
        sessionId: "",
        socket: targetClient.socket,
      })

      try {
        targetClient.socket.send(
          JSON.stringify({
            type: "harness_uninstall",
            requestId: reqId,
            reqId,
            harnessId,
            npmPackage,
          })
        )
      } catch (err) {
        settle({ ok: false, data: null, error: err instanceof Error ? err.message : String(err) })
      }
    })

    this.invalidateHarnessCache(userId)
    const dataObj =
      rpcResult.data && typeof rpcResult.data === "object"
        ? (rpcResult.data as Record<string, unknown>)
        : null
    const output =
      typeof dataObj?.output === "string"
        ? dataObj.output
        : typeof rpcResult.data === "string"
          ? rpcResult.data
          : undefined

    if (!rpcResult.ok) {
      return {
        ok: false,
        ...(output ? { output } : {}),
        error:
          rpcResult.error ||
          (typeof dataObj?.error === "string" ? dataObj.error : "Не удалось удалить оболочку на ПК"),
      }
    }
    return {
      ok: true,
      ...(output ? { output } : {}),
    }
  }

  /**
   * Read-only RPC to discover locally running AI API servers and listening ports on the user's connected Desktop PC.
   * Enforces strict `c.userId === userId` ownership and checks the `"scan_local_apis"` capability.
   */
  async scanLocalApisOnPc(
    userId: string,
    opts?: { extraPorts?: number[]; extraUrls?: string[]; timeoutMs?: number }
  ): Promise<PcBridgeLocalApiScanResult | null> {
    let targetClient: ConnectedPcClient | null = null
    for (const c of this.clients.values()) {
      if (
        c.userId === userId &&
        c.socket.readyState === 1 &&
        c.capabilities.includes("scan_local_apis")
      ) {
        targetClient = c
        break
      }
    }
    if (!targetClient) return null

    const reqId = generateId("pcscan")
    const rpcResult = await new Promise<{ ok: boolean; data: unknown; error?: string }>((resolveRpc) => {
      let settled = false
      const settle = (res: { ok: boolean; data: unknown; error?: string }) => {
        if (settled) return
        settled = true
        clearTimeout(timer)
        this.rpcWaiters.delete(reqId)
        resolveRpc(res)
      }
      const timer = setTimeout(() => {
        settle({ ok: false, data: null, error: "PC Bridge local API scan timed out (5s)" })
      }, 5000)

      this.rpcWaiters.set(reqId, {
        resolve: settle,
        timer,
        sessionId: "",
        socket: targetClient!.socket,
      })

      try {
        targetClient!.socket.send(
          JSON.stringify({
            type: "scan_local_apis",
            requestId: reqId,
            reqId,
            ...(opts?.extraPorts?.length ? { extraPorts: opts.extraPorts } : {}),
            ...(opts?.extraUrls?.length ? { extraUrls: opts.extraUrls } : {}),
            ...(typeof opts?.timeoutMs === "number" ? { timeoutMs: opts.timeoutMs } : {}),
          })
        )
      } catch (err) {
        settle({
          ok: false,
          data: null,
          error: err instanceof Error ? err.message : String(err),
        })
      }
    })

    if (!rpcResult.ok || !rpcResult.data || typeof rpcResult.data !== "object") {
      return {
        connected: true,
        servers: [],
        listeningPorts: [],
        lanIps: [],
        hostname: targetClient.hostname,
        platform: targetClient.platform,
      }
    }

    const payload = rpcResult.data as Record<string, unknown>
    const rawServers = Array.isArray(payload.servers) ? payload.servers : []
    const servers: PcBridgeScannedLocalApi[] = []
    for (const item of rawServers) {
      if (!item || typeof item !== "object") continue
      const s = item as Record<string, unknown>
      const port = Math.round(Number(s.port))
      const baseUrl = String(s.baseUrl || "").trim()
      if (!Number.isFinite(port) || port < 1 || port > 65535 || !baseUrl) continue
      const models = Array.isArray(s.models)
        ? Array.from(new Set(s.models.map(String).map((m) => m.trim()).filter(Boolean)))
        : []
      servers.push({
        id: String(s.id || `pc:${port}`),
        software: String(s.software || "openai_compat"),
        name: String(s.name || `Local API (:${port})`),
        host: String(s.host || "127.0.0.1"),
        port,
        baseUrl,
        displayUrl: String(s.displayUrl || baseUrl),
        provider: String(s.provider || "custom_openai"),
        models,
        modelCount: models.length,
        latencyMs: Math.max(1, Number(s.latencyMs) || 1),
        requiresAuth: Boolean(s.requiresAuth),
        ...(typeof s.processName === "string" && s.processName.trim()
          ? { processName: s.processName.trim() }
          : {}),
        ...(typeof s.source === "string" ? { source: s.source } : {}),
      })
    }

    const listeningPorts = Array.isArray(payload.listeningPorts)
      ? Array.from(
          new Set(
            payload.listeningPorts
              .map((p) => Math.round(Number(p)))
              .filter((p) => Number.isFinite(p) && p >= 1 && p <= 65535)
          )
        )
      : []

    const lanIps = Array.isArray(payload.lanIps)
      ? Array.from(
          new Set(
            payload.lanIps
              .map((ip) => String(ip || "").trim())
              .filter((ip) => /^\d{1,3}(?:\.\d{1,3}){3}$/.test(ip))
          )
        )
      : []

    return {
      connected: true,
      servers,
      listeningPorts,
      lanIps,
      hostname: typeof payload.hostname === "string" ? payload.hostname : targetClient.hostname,
      platform: typeof payload.platform === "string" ? payload.platform : targetClient.platform,
    }
  }

  private mapApprovalRow(row: Record<string, unknown>): PcApprovalRecord {
    const cid = String(row.client_id || "")
    const uid = String(row.user_id)
    const live = cid ? this.clients.get(`${uid}:${cid}`) : undefined
    return {
      id: String(row.id),
      sessionId: String(row.session_id),
      runId: String(row.run_id),
      toolCallId: String(row.tool_call_id),
      userId: uid,
      clientId: cid,
      ...(live ? { pcHostname: live.hostname } : {}),
      toolName: String(row.tool_name),
      args: JSON.parse(String(row.args_json || "{}")),
      reason: String(row.reason || ""),
      riskLevel: String(row.risk_level || "medium") as PcApprovalRecord["riskLevel"],
      status: String(row.status || "pending") as PcApprovalRecord["status"],
      decisionBy: String(row.decision_by || ""),
      editedArgs: row.edited_args_json ? JSON.parse(String(row.edited_args_json)) : null,
      result: row.result_json ? JSON.parse(String(row.result_json)) : null,
      createdAt: String(row.created_at),
      resolvedAt: row.resolved_at ? String(row.resolved_at) : null,
    }
  }

  async listApprovals(userId: string, isAdmin: boolean, status?: string): Promise<PcApprovalRecord[]> {
    let sql = "SELECT * FROM pc_approval_requests WHERE 1=1"
    const args: unknown[] = []
    if (!isAdmin) {
      sql += " AND user_id = ?"
      args.push(userId)
    }
    if (status) {
      sql += " AND status = ?"
      args.push(status)
    }
    sql += " ORDER BY created_at DESC LIMIT 100"
    const rows = await this.database.query<Record<string, unknown>>(sql, args)
    return rows.map((r) => this.mapApprovalRow(r))
  }

  async getApproval(id: string): Promise<PcApprovalRecord | null> {
    const row = await this.database.queryOne<Record<string, unknown>>(
      "SELECT * FROM pc_approval_requests WHERE id = ?",
      [id]
    )
    return row ? this.mapApprovalRow(row) : null
  }

  assessRisk(toolName: string, args: Record<string, unknown>): "low" | "medium" | "high" {
    if (toolName === "pc_run_command" || toolName === "pc_terminal_exec" || toolName === "pc_terminal_write") {
      const cmd = String(args.command ?? args.input ?? "")
      if (DESTRUCTIVE_CMD_RE.test(cmd)) {
        return "high"
      }
      return "medium"
    }
    if (toolName === "pc_delete_file" || toolName === "followg_delete_file") {
      return "high"
    }
    if (toolName === "pc_http_probe") {
      const method = String(args.method || "GET").trim().toUpperCase()
      if (isSafeLocalHttpProbe(args)) return "low"
      if (method === "DELETE") return "high"
      return "medium"
    }
    if (READONLY_PC_TOOLS.has(toolName) || ISOLATED_TEMP_TOOLS.has(toolName)) {
      return "low"
    }
    return "medium"
  }

  /**
   * Requests manual user approval for ONE specific PC tool call, waits for user decision,
   * then executes ONLY if approved and PC is still connected!
   * Per-session AppData temp tools (`session_temp_*`) are strictly jailed to Lessgravity's
   * isolated AppData temp folder and auto-approved without cluttering the user's approval queue.
   */
  async requestAndExecutePcTool(params: {
    userId: string
    actorUserId?: string
    isAdmin?: boolean
    targetClientId?: string
    preferredClientId?: string
    sessionId: string
    runId: string
    toolCallId: string
    toolName: string
    args: Record<string, unknown>
    reason: string
    permissionMode?: PcPermissionMode
    signal?: AbortSignal
    timeoutMs?: number
  }): Promise<{ ok: boolean; status: string; data?: unknown; error?: string; pcClientId?: string; pcHostname?: string }> {
    const settings = this.database.getSettings()
    if (!settings.allowPcBridge) {
      return { ok: false, status: "disabled", error: "Local PC Bridge is disabled in server settings." }
    }
    if (params.signal?.aborted) {
      return { ok: false, status: "cancelled", error: "Cancelled by user (stop) before execution." }
    }

    const resolvedInitial = this.resolveClientForUser(params.userId, {
      actor: { userId: params.actorUserId, isAdmin: params.isAdmin },
      targetClientId: params.targetClientId,
      preferredClientId: params.preferredClientId,
    })
    const client = resolvedInitial.client
    if (!client) {
      return {
        ok: false,
        status: "pc_offline",
        error:
          resolvedInitial.error ||
          "User's PC is currently OFFLINE. Continue coding, editing, and testing inside the server sandbox (`/workspace` via `sandbox_*` and `terminal_exec(target='sandbox')`); tracked `.followg` changes will auto-sync back to the PC when PC Bridge reconnects.",
      }
    }
    const pinnedClientId = client.clientId
    const pinnedHostname = client.hostname

    const mode: PcPermissionMode = params.permissionMode || "ask_always"
    const approvalId = generateId("pcap")
    const now = new Date().toISOString()
    const riskLevel = this.assessRisk(params.toolName, params.args)

    const isSafeReadonlyForSmart =
      READONLY_PC_TOOLS.has(params.toolName) ||
      (params.toolName === "pc_http_probe" && isSafeLocalHttpProbe(params.args))

    const autoApproveByPolicy =
      ISOLATED_TEMP_TOOLS.has(params.toolName) ||
      mode === "full_access" ||
      (mode === "ask_smart" && isSafeReadonlyForSmart && riskLevel !== "high")

    if (autoApproveByPolicy) {
      await this.database.execute(
        `INSERT INTO pc_approval_requests (
          id, session_id, run_id, tool_call_id, user_id, client_id, tool_name,
          args_json, reason, risk_level, status, decision_by, created_at, resolved_at
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'approved', ?, ?, ?)`,
        [
          approvalId,
          params.sessionId,
          params.runId,
          params.toolCallId,
          params.userId,
          client.clientId,
          params.toolName,
          JSON.stringify(params.args),
          params.reason,
          riskLevel,
          `policy:${mode}`,
          now,
          now,
        ]
      )
    } else {
      await this.database.execute(
        `INSERT INTO pc_approval_requests (
          id, session_id, run_id, tool_call_id, user_id, client_id, tool_name,
          args_json, reason, risk_level, status, created_at
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'pending', ?)`,
        [
          approvalId,
          params.sessionId,
          params.runId,
          params.toolCallId,
          params.userId,
          client.clientId,
          params.toolName,
          JSON.stringify(params.args),
          params.reason,
          riskLevel,
          now,
        ]
      )

      const approvalRecord = (await this.getApproval(approvalId))!
      this.bus.publish({
        type: "pc_approval.requested",
        userId: params.userId,
        sessionId: params.sessionId,
        payload: { approval: approvalRecord },
      })
      this.bus.publish({
        type: "session.stage",
        userId: params.userId,
        sessionId: params.sessionId,
        payload: {
          runId: params.runId,
          phase: "awaiting_approval",
          label: "Ожидает подтверждения доступа к ПК...",
          detail: params.toolName,
        },
      })

      const timeoutMs = Math.max(30, settings.pcApprovalTimeoutSec) * 1000
      const decision = await new Promise<{
        approved: boolean
        editedArgs?: Record<string, unknown>
        reason?: string
      }>((resolveDecision) => {
        let settled = false
        const settle = (d: { approved: boolean; editedArgs?: Record<string, unknown>; reason?: string }) => {
          if (settled) return
          settled = true
          params.signal?.removeEventListener("abort", onAbort)
          resolveDecision(d)
        }
        const onAbort = () => {
          // User pressed "Остановить": free the gate instantly instead of waiting for the approval timeout
          this.resolveApprovalDecision({
            approvalId,
            approved: false,
            actorUserId: params.userId,
            reason: "Cancelled by user (stop).",
          }).catch(() => {})
          settle({ approved: false, reason: "Cancelled by user (stop)." })
        }
        const timer = setTimeout(() => {
          this.decisionWaiters.delete(approvalId)
          this.database
            .execute("UPDATE pc_approval_requests SET status = 'expired', resolved_at = ? WHERE id = ?", [
              new Date().toISOString(),
              approvalId,
            ])
            .catch(() => {})
          this.bus.publish({
            type: "pc_approval.resolved",
            userId: params.userId,
            sessionId: params.sessionId,
            payload: { approvalId, status: "expired" },
          })
          settle({ approved: false, reason: "Approval timed out while waiting for user." })
        }, timeoutMs)

        this.decisionWaiters.set(approvalId, { resolve: settle, timer, sessionId: params.sessionId })
        if (params.signal) params.signal.addEventListener("abort", onAbort, { once: true })
      })

      if (!decision.approved) {
        return {
          ok: false,
          status: "denied",
          error: decision.reason || "User manually denied this PC access request.",
        }
      }
      this.bus.publish({
        type: "session.stage",
        userId: params.userId,
        sessionId: params.sessionId,
        payload: {
          runId: params.runId,
          phase: "tool_running",
          label: "Выполняется действие на ПК...",
          detail: params.toolName,
        },
      })
    }

    // After manual approval, ALWAYS execute on the EXACT same PC that was approved (`pinnedClientId`)!
    const activeClient = this.resolveClientForUser(params.userId, {
      actor: { userId: params.actorUserId, isAdmin: params.isAdmin },
      targetClientId: pinnedClientId,
    }).client
    if (!activeClient) {
      await this.database.execute("UPDATE pc_approval_requests SET status = 'offline', resolved_at = ? WHERE id = ?", [
        new Date().toISOString(),
        approvalId,
      ])
      return {
        ok: false,
        status: "pc_offline",
        pcClientId: pinnedClientId,
        pcHostname: pinnedHostname,
        error: `PC '${pinnedHostname}' disconnected after approval before execution could complete.`,
      }
    }

    const resolvedRecord = await this.getApproval(approvalId)
    const finalArgs = resolvedRecord?.editedArgs || params.args
    const requestId = generateId("pcrpc")

    const rpcTimeoutMs = Math.max(15_000, Math.min(300_000, Number(params.timeoutMs || 60_000)))
    const rpcResult = await new Promise<{ ok: boolean; data: unknown; error?: string }>((resolveRpc) => {
      let settled = false
      const timer = setTimeout(() => {
        this.rpcWaiters.delete(requestId)
        try {
          activeClient.socket.send(JSON.stringify({ type: "cancel_tool", requestId }))
        } catch {
          // PC already gone
        }
        settle({
          ok: false,
          data: null,
          error: `PC Bridge RPC execution timed out (${Math.round(rpcTimeoutMs / 1000)}s)`,
        })
      }, rpcTimeoutMs)

      const settle = (result: { ok: boolean; data: unknown; error?: string }) => {
        if (settled) return
        settled = true
        clearTimeout(timer)
        if (params.signal) params.signal.removeEventListener("abort", onAbort)
        resolveRpc(result)
      }

      const onAbort = () => {
        this.rpcWaiters.delete(requestId)
        try {
          activeClient.socket.send(JSON.stringify({ type: "cancel_tool", requestId }))
        } catch {
          // PC already gone
        }
        settle({ ok: false, data: null, error: "Cancelled by user (stop)." })
      }

      this.rpcWaiters.set(requestId, { resolve: settle, timer, sessionId: params.sessionId, socket: activeClient.socket })
      if (params.signal) params.signal.addEventListener("abort", onAbort, { once: true })
      activeClient.socket.send(
        JSON.stringify({
          type: "execute_tool",
          requestId,
          approvalId,
          toolName: params.toolName,
          args: finalArgs,
        })
      )
    })

    // Store compact audit summary (<= 2KB) instead of multi-MB tool stdout/files — full outputs already live in session_messages!
    const compactAuditResult = (() => {
      try {
        const raw = JSON.stringify(rpcResult)
        if (raw.length <= 2_048) return raw
        return JSON.stringify({
          ok: rpcResult.ok,
          error: rpcResult.error ? String(rpcResult.error).slice(0, 500) : undefined,
          truncated: true,
          originalBytes: raw.length,
        })
      } catch {
        return JSON.stringify({ ok: rpcResult.ok, truncated: true })
      }
    })()
    await this.database.execute("UPDATE pc_approval_requests SET result_json = ? WHERE id = ?", [
      compactAuditResult,
      approvalId,
    ])

    return {
      ok: rpcResult.ok,
      status: rpcResult.ok ? "executed" : "error",
      data: rpcResult.data,
      error: rpcResult.error,
      pcClientId: pinnedClientId,
      pcHostname: pinnedHostname,
    }
  }

  /**
   * Executes a session Git RPC (`pc_git_discover` / `pc_git_exec`) directly on the user's connected PC
   * so the Git inspector and session repo discovery work seamlessly with local multi-repo projects.
   */
  async executeSessionGitRpc(
    userId: string,
    toolName: "pc_git_discover" | "pc_git_exec",
    args: Record<string, unknown>,
    opts?: { actorUserId?: string; isAdmin?: boolean; sessionId?: string; timeoutMs?: number }
  ): Promise<{ ok: boolean; data?: unknown; error?: string }> {
    if (!this.database.getSettings().allowPcBridge) {
      return { ok: false, error: "PC Bridge disabled" }
    }
    const client = this.getActiveClientForUser(userId, {
      userId: opts?.actorUserId,
      isAdmin: opts?.isAdmin,
    })
    if (!client) return { ok: false, error: "PC offline" }
    const requestId = generateId("pcrpc")
    const timeoutMs = Math.max(3_000, Math.min(120_000, Number(opts?.timeoutMs || 25_000)))
    return await new Promise((resolve) => {
      const timer = setTimeout(() => {
        this.rpcWaiters.delete(requestId)
        resolve({ ok: false, error: "PC Git RPC timed out" })
      }, timeoutMs)
      this.rpcWaiters.set(requestId, {
        resolve: (res) => {
          clearTimeout(timer)
          resolve({ ok: res.ok, data: res.data, error: res.error })
        },
        timer,
        sessionId: opts?.sessionId || "system",
        socket: client.socket,
      })
      try {
        client.socket.send(
          JSON.stringify({
            type: "execute_tool",
            requestId,
            approvalId: "git",
            toolName,
            args,
          })
        )
      } catch (err) {
        clearTimeout(timer)
        this.rpcWaiters.delete(requestId)
        resolve({ ok: false, error: err instanceof Error ? err.message : String(err) })
      }
    })
  }

  /**
   * Executes an internal AppData temp maintenance tool (`session_temp_prune_orphans` /
   * `session_temp_delete`) directly on the user's connected PC without writing a
   * `pc_approval_requests` row (avoids foreign-key errors when no live sessionId exists).
   */
  async executeInternalMaintenanceTool(
    userId: string,
    toolName: "session_temp_prune_orphans" | "session_temp_delete",
    args: Record<string, unknown>,
    opts?: { actorUserId?: string; isAdmin?: boolean; timeoutMs?: number }
  ): Promise<{ ok: boolean; data?: unknown; error?: string }> {
    if (!this.database.getSettings().allowPcBridge) {
      return { ok: false, error: "PC Bridge disabled" }
    }
    const client = this.getActiveClientForUser(userId, {
      userId: opts?.actorUserId,
      isAdmin: opts?.isAdmin,
    })
    if (!client) return { ok: false, error: "PC offline" }
    const requestId = generateId("pcrpc")
    const timeoutMs = Math.max(3_000, Math.min(30_000, Number(opts?.timeoutMs || 10_000)))
    return await new Promise((resolve) => {
      const timer = setTimeout(() => {
        this.rpcWaiters.delete(requestId)
        resolve({ ok: false, error: "Maintenance RPC timed out" })
      }, timeoutMs)
      this.rpcWaiters.set(requestId, {
        resolve: (res) => {
          clearTimeout(timer)
          resolve({ ok: res.ok, data: res.data, error: res.error })
        },
        timer,
        sessionId: "system",
        socket: client.socket,
      })
      try {
        client.socket.send(
          JSON.stringify({
            type: "execute_tool",
            requestId,
            approvalId: "maint",
            toolName,
            args,
          })
        )
      } catch (err) {
        clearTimeout(timer)
        this.rpcWaiters.delete(requestId)
        resolve({ ok: false, error: err instanceof Error ? err.message : String(err) })
      }
    })
  }

  /**
   * Cancels everything this session is waiting on at the PC bridge: pending approval gates and
   * in-flight RPC executions (the PC is asked to kill the running process). Called on stop.
   */
  cancelPendingForSession(sessionId: string, reason = "stopped"): number {
    let cancelled = 0
    for (const [approvalId, waiter] of Array.from(this.decisionWaiters.entries())) {
      if (waiter.sessionId !== sessionId) continue
      clearTimeout(waiter.timer)
      this.getApproval(approvalId)
        .then((rec) => {
          if (rec && rec.status === "pending") {
            return this.resolveApprovalDecision({
              approvalId,
              approved: false,
              actorUserId: rec.userId,
              reason: `Cancelled: ${reason}`,
            })
          }
          return null
        })
        .catch(() => {})
      this.decisionWaiters.delete(approvalId)
      try {
        waiter.resolve({ approved: false, reason: `Cancelled: ${reason}` })
      } catch {
        // already settled
      }
      cancelled++
    }
    for (const [requestId, waiter] of Array.from(this.rpcWaiters.entries())) {
      if (waiter.sessionId !== sessionId) continue
      try {
        waiter.socket?.send(JSON.stringify({ type: "cancel_tool", requestId }))
      } catch {
        // PC already gone
      }
      clearTimeout(waiter.timer)
      this.rpcWaiters.delete(requestId)
      try {
        waiter.resolve({ ok: false, data: null, error: `Cancelled: ${reason}` })
      } catch {
        // already settled
      }
      cancelled++
    }
    return cancelled
  }

  async resolveApprovalDecision(params: {
    approvalId: string
    approved: boolean
    actorUserId: string
    editedArgs?: Record<string, unknown>
    reason?: string
  }): Promise<PcApprovalRecord | null> {
    const existing = await this.getApproval(params.approvalId)
    if (!existing || existing.status !== "pending") return null

    const newStatus = params.approved ? "approved" : "denied"
    const now = new Date().toISOString()

    await this.database.execute(
      `UPDATE pc_approval_requests
       SET status = ?, decision_by = ?, edited_args_json = ?, resolved_at = ?
       WHERE id = ?`,
      [
        newStatus,
        params.actorUserId,
        params.editedArgs ? JSON.stringify(params.editedArgs) : null,
        now,
        params.approvalId,
      ]
    )

    const waiter = this.decisionWaiters.get(params.approvalId)
    if (waiter) {
      clearTimeout(waiter.timer)
      this.decisionWaiters.delete(params.approvalId)
      waiter.resolve({
        approved: params.approved,
        editedArgs: params.editedArgs,
        reason: params.reason,
      })
    }

    const updated = (await this.getApproval(params.approvalId))!
    this.bus.publish({
      type: "pc_approval.resolved",
      userId: updated.userId,
      sessionId: updated.sessionId,
      payload: { approval: updated, status: newStatus },
    })
    return updated
  }
}
