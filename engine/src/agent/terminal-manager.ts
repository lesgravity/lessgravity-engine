import { execFile, spawn, spawnSync, type ChildProcess } from "node:child_process"
import { chmodSync, existsSync, mkdirSync, mkdtempSync, realpathSync, rmSync, writeFileSync } from "node:fs"
import { tmpdir } from "node:os"
import { join, resolve } from "node:path"
import type { EngineDatabase } from "../db/database.js"
import type { EventBus } from "../events/bus.js"
import { generateId } from "../security/crypto.js"
import type { PcBridgeHub, PcPermissionMode } from "./pc-bridge.js"
import {
  buildJailedBashPreamble,
  buildJailedTerminalSpawn,
  compactTerminalOutput,
  computeSandboxSubdirDepth,
  resolveStrictSandboxPath,
  validateSandboxCommand,
  type SandboxIsolationMode,
} from "./sandbox-jail.js"

export type TerminalTarget = "sandbox" | "pc" | "ssh"
export type TerminalStatus = "idle" | "running" | "closed"
export type TerminalCommandSource = "agent" | "user"

export interface SshTerminalConfig {
  /** Hostname, IP, ~/.ssh/config alias, or `user@host[:port]` */
  host: string
  user?: string
  port?: number
  /** Where to originate the SSH connection: 'pc' (user's PC Bridge with local ~/.ssh & VPN), 'server' (Engine host), or 'auto' */
  via?: "auto" | "pc" | "server"
  /** Path to an existing private key file (e.g. ~/.ssh/id_ed25519 on PC) */
  identityFile?: string
  /** Optional inline PEM private key (ephemeral 0600 file, deleted after handshake/close) */
  privateKey?: string
  /** Optional SSH password (passed via ephemeral SSH_ASKPASS, never in CLI args or logs) */
  password?: string
  /** Optional bastion / jump host (-J) */
  jumpHost?: string
}

export interface NormalizedSshConfig {
  host: string
  user?: string
  port?: number
  via: "auto" | "pc" | "server"
  identityFile?: string
  privateKey?: string
  password?: string
  jumpHost?: string
  displayTarget: string
}

export function normalizeSshConfig(raw: SshTerminalConfig): NormalizedSshConfig {
  let hostStr = String(raw?.host || "").trim()
  if (!hostStr) {
    throw new Error("SSH host is required (e.g. user@host or ~/.ssh/config alias)")
  }
  hostStr = hostStr.replace(/^ssh:\/\//i, "").replace(/\/+$/, "")
  let user = typeof raw.user === "string" ? raw.user.trim() : ""
  let port: number | undefined =
    typeof raw.port === "number" && Number.isFinite(raw.port) && raw.port > 0
      ? Math.round(raw.port)
      : undefined

  // Parse optional embedded `user@host`
  const atIdx = hostStr.lastIndexOf("@")
  if (atIdx > 0) {
    if (!user) user = hostStr.slice(0, atIdx).trim()
    hostStr = hostStr.slice(atIdx + 1).trim()
  }

  // Parse optional embedded `:port` (supports bracketed IPv6 `[::1]:2222` or `host:2222`)
  const bracketPort = /^\[([^\]]+)\]:(\d+)$/.exec(hostStr)
  if (bracketPort) {
    hostStr = bracketPort[1].trim()
    if (!port) port = Number.parseInt(bracketPort[2], 10)
  } else {
    const colonCount = (hostStr.match(/:/g) || []).length
    if (colonCount === 1) {
      const m = /^([^:]+):(\d+)$/.exec(hostStr)
      if (m) {
        hostStr = m[1].trim()
        if (!port) port = Number.parseInt(m[2], 10)
      }
    }
  }

  if (!hostStr || hostStr.startsWith("-") || /[\s\0"'`$;|&<>\\]/.test(hostStr)) {
    throw new Error(`Invalid SSH host: "${raw.host}"`)
  }
  if (user && (user.startsWith("-") || /[\s\0"'`$;|&<>\\]/.test(user))) {
    throw new Error(`Invalid SSH username: "${user}"`)
  }
  if (port !== undefined && (!Number.isInteger(port) || port < 1 || port > 65535)) {
    throw new Error(`Invalid SSH port: "${raw.port}" (must be 1..65535)`)
  }
  const jumpHost = typeof raw.jumpHost === "string" ? raw.jumpHost.trim() : ""
  if (jumpHost && (jumpHost.startsWith("-") || /[\s\0"'`$;|&<>\\]/.test(jumpHost))) {
    throw new Error(`Invalid SSH jump host: "${jumpHost}"`)
  }
  const identityFile = typeof raw.identityFile === "string" ? raw.identityFile.trim() : ""
  if (identityFile && /[\0\r\n]/.test(identityFile)) {
    throw new Error("Invalid SSH identity file path")
  }
  const privateKey = typeof raw.privateKey === "string" && raw.privateKey.trim() ? raw.privateKey : undefined
  const password = typeof raw.password === "string" && raw.password.length > 0 ? raw.password : undefined
  const via: "auto" | "pc" | "server" =
    raw.via === "pc" || raw.via === "server" ? raw.via : "auto"
  const displayTarget = `${user ? `${user}@` : ""}${hostStr}${port && port !== 22 ? `:${port}` : ""}`

  return {
    host: hostStr,
    ...(user ? { user } : {}),
    ...(port !== undefined ? { port } : {}),
    via,
    ...(identityFile ? { identityFile } : {}),
    ...(privateKey ? { privateKey } : {}),
    ...(password ? { password } : {}),
    ...(jumpHost ? { jumpHost } : {}),
    displayTarget,
  }
}

const REMOTE_SSH_SHELL_CMD =
  "export TERM=xterm-256color COLORTERM=truecolor CLICOLOR=1 CLICOLOR_FORCE=1 FORCE_COLOR=1 NPM_CONFIG_COLOR=always PY_COLORS=1; if command -v bash >/dev/null 2>&1; then exec bash --noprofile --norc; else exec sh; fi"

export interface TerminalCommandEntry {
  index: number
  command: string
  source: TerminalCommandSource
  cwdBefore: string
  cwdAfter: string
  startedAt: string
  finishedAt: string | null
  durationMs: number | null
  exitCode: number | null
  status: "running" | "done" | "error" | "blocked" | "interrupted"
  output: string
  rawOutput?: string
}

export interface TerminalInfo {
  id: string
  sessionId: string
  projectId?: string | null
  name: string
  target: TerminalTarget
  cwd: string
  status: TerminalStatus
  isolationMode: SandboxIsolationMode | "pc_bridge" | "ssh_server" | "ssh_pc"
  pcClientId?: string
  pcHostname?: string
  sshTarget?: string
  sshVia?: "pc" | "server"
  lastCommand: string
  lastExitCode: number | null
  commandCount: number
  bufferLength: number
  createdAt: string
  updatedAt: string
}

interface InternalCommandRecord extends TerminalCommandEntry {
  rawOutput: string
  bufferStartOffset: number
}

interface SandboxTerminalState {
  info: TerminalInfo
  scopeKey: string
  userId: string
  workspaceReal: string
  visibleRoot: string
  child: ChildProcess | null
  ephemeralTempDir?: string | null
  buffer: string
  /** Cursor tracking what the agent has already read so incremental reads never repeat old output. */
  lastReadCursor: number
  /** Structured command history (1-based monotonic index). */
  commands: InternalCommandRecord[]
  nextCommandIndex: number
  /** Active sentinel waiter if a command is currently executing. */
  activeSentinel: {
    token: string
    startOffset: number
    commandEntry: InternalCommandRecord
    resolve: (res: { exitCode: number; cwd: string }) => void
  } | null
  completionWaiters: Set<() => void>
}

interface PcTerminalRecord {
  info: TerminalInfo
  scopeKey: string
  userId: string
  actorUserId?: string
  isAdmin?: boolean
  pcClientId?: string
  pcHostname?: string
  sshReconnect?: Omit<NormalizedSshConfig, "password" | "privateKey">
  remoteTerminalId: string
  lastReadCursor: number
  cachedOutput: string
  commands: InternalCommandRecord[]
  nextCommandIndex: number
}

const MAX_BUFFER_CHARS = 256_000
const MAX_COMMAND_HISTORY = 200
const MAX_COMMAND_RAW_CHARS = 48_000

/**
 * Manages multiple persistent interactive terminals per session:
 * - `sandbox`: strictly jailed inside the session's server sandbox workspace (`bwrap` or restricted bash).
 * - `pc`: delegated via PC Bridge to any path on the user's PC (respecting session `permissionMode`).
 *
 * Optimizes LLM token usage by keeping shell state (`cwd`, env, venvs) alive across commands,
 * returning ANSI-stripped / progress-collapsed output, and supporting incremental delta reads.
 */
export class TerminalManager {
  private readonly sandboxTerminals = new Map<string, SandboxTerminalState>() // key = terminalId
  private readonly pcTerminals = new Map<string, PcTerminalRecord>() // key = terminalId
  private readonly pcBackgroundWatchers = new Map<string, ReturnType<typeof setTimeout>>()
  /** Per-terminal mutex so concurrent SSH file tool calls serialize cleanly over one live SSH channel. */
  private readonly silentLocks = new Map<string, Promise<void>>()
  private sandboxEnvProvider:
    | ((params: { sessionId: string; userId: string; isAdmin?: boolean }) => Record<string, string> | undefined)
    | null = null
  private outputRedactor: ((userId: string, text: string) => string) | null = null

  constructor(
    private readonly database: EngineDatabase,
    private readonly pcBridge: PcBridgeHub,
    private readonly bus: EventBus
  ) {}

  setSandboxGitHooks(hooks: {
    getEnv: (params: { sessionId: string; userId: string; isAdmin?: boolean }) => Record<string, string> | undefined
    redact: (userId: string, text: string) => string
  }): void {
    this.sandboxEnvProvider = hooks.getEnv
    this.outputRedactor = hooks.redact
  }

  private redact(userId: string, text: string): string {
    if (!text || !this.outputRedactor) return text
    return this.outputRedactor(userId, text)
  }

  static resolveScopeKey(sessionId: string, projectId?: string | null): string {
    const cleanProj = typeof projectId === "string" ? projectId.trim() : ""
    return cleanProj ? `proj:${cleanProj}` : sessionId
  }

  private matchesScope(recordScopeKey: string, sessionId: string, projectId?: string | null): boolean {
    const target = TerminalManager.resolveScopeKey(sessionId, projectId)
    return recordScopeKey === target || recordScopeKey === sessionId
  }

  findReusableTerminal(
    sessionId: string,
    target: TerminalTarget,
    preferredPcId?: string,
    projectId?: string | null,
    sshTarget?: string,
    sshVia?: "pc" | "server"
  ): TerminalInfo | null {
    const cleanPc = (preferredPcId || "").trim().toLowerCase()
    const cleanSsh = (sshTarget || "").trim().toLowerCase()
    const list = this.listForSession(sessionId, projectId).filter((t) => {
      if (t.target !== target || t.status === "closed") return false
      if (target === "pc" && cleanPc) {
        const idMatch = (t.pcClientId || "").toLowerCase() === cleanPc
        const hostMatch = (t.pcHostname || "").toLowerCase() === cleanPc
        return idMatch || hostMatch
      }
      if (target === "ssh") {
        if (sshVia && t.sshVia && t.sshVia !== sshVia) return false
        if (!cleanSsh) return true
        return (t.sshTarget || "").toLowerCase() === cleanSsh
      }
      return true
    })
    return list.find((t) => t.status === "idle") || null
  }

  listForSession(sessionId: string, projectId?: string | null): TerminalInfo[] {
    const out: TerminalInfo[] = []
    for (const st of this.sandboxTerminals.values()) {
      if (this.matchesScope(st.scopeKey, sessionId, projectId)) out.push({ ...st.info })
    }
    for (const pc of this.pcTerminals.values()) {
      if (this.matchesScope(pc.scopeKey, sessionId, projectId)) out.push({ ...pc.info })
    }
    return out.sort((a, b) => a.createdAt.localeCompare(b.createdAt))
  }

  getInfo(sessionId: string, terminalId: string, projectId?: string | null): TerminalInfo | null {
    const sb = this.sandboxTerminals.get(terminalId)
    if (sb && this.matchesScope(sb.scopeKey, sessionId, projectId)) return { ...sb.info }
    const pc = this.pcTerminals.get(terminalId)
    if (pc && this.matchesScope(pc.scopeKey, sessionId, projectId)) return { ...pc.info }
    return null
  }

  /**
   * Resolve an active persistent SSH terminal by its `terminalId`, `sshTarget` (e.g. `user@host`),
   * or tab `name` (e.g. `ssh:host`).
   */
  resolveSshTerminal(sessionId: string, idOrTarget: string, projectId?: string | null): TerminalInfo | null {
    const clean = (idOrTarget || "").trim()
    if (!clean) return null
    const direct = this.getInfo(sessionId, clean, projectId)
    if (direct && direct.target === "ssh" && direct.status !== "closed") return direct
    const lower = clean.toLowerCase()
    const list = this.listForSession(sessionId, projectId).filter(
      (t) => t.target === "ssh" && t.status !== "closed"
    )
    return (
      list.find((t) => (t.sshTarget || "").toLowerCase() === lower) ||
      list.find((t) => t.name.toLowerCase() === lower) ||
      list.find((t) => (t.sshTarget || "").toLowerCase().includes(lower)) ||
      null
    )
  }

  /**
   * Execute an internal helper command silently over an already-open persistent terminal (SSH)
   * without polluting the interactive TerminalPanel command history or truncating raw stdout.
   * Serializes concurrent calls on the same terminal via a lightweight per-terminal mutex.
   */
  async execSilentInTerminal(params: {
    sessionId: string
    projectId?: string | null
    userId: string
    actorUserId?: string
    isAdmin?: boolean
    terminalId: string
    command: string
    waitMs?: number
    permissionMode?: PcPermissionMode
    reason?: string
    signal?: AbortSignal
  }): Promise<{ ok: boolean; exitCode: number | null; cwd: string; output: string; error?: string }> {
    const prevLock = this.silentLocks.get(params.terminalId) || Promise.resolve()
    let releaseLock!: () => void
    const nextLock = new Promise<void>((r) => {
      releaseLock = r
    })
    const chained = prevLock.then(() => nextLock)
    this.silentLocks.set(params.terminalId, chained)
    await prevLock

    try {
      const waitMs = Math.max(1000, Math.min(180_000, Number(params.waitMs || 30_000)))

      const pcTerm = this.pcTerminals.get(params.terminalId)
      if (pcTerm && this.matchesScope(pcTerm.scopeKey, params.sessionId, params.projectId)) {
        if (pcTerm.info.status === "closed") {
          return { ok: false, exitCode: 1, cwd: pcTerm.info.cwd, output: "", error: `SSH terminal '${params.terminalId}' is closed` }
        }
        let rpc = await this.pcBridge.requestAndExecutePcTool({
          userId: params.userId,
          actorUserId: params.actorUserId ?? pcTerm.actorUserId,
          isAdmin: params.isAdmin ?? pcTerm.isAdmin,
          targetClientId: pcTerm.pcClientId,
          sessionId: params.sessionId,
          runId: "ssh_fs",
          toolCallId: generateId("sshfs"),
          toolName: "pc_terminal_exec",
          args: {
            terminalId: pcTerm.remoteTerminalId,
            command: params.command,
            waitMs,
          },
          reason: params.reason || `SSH file operation on '${pcTerm.info.sshTarget || pcTerm.info.name}'`,
          permissionMode: params.permissionMode || "ask_always",
          signal: params.signal,
          timeoutMs: Math.max(60_000, waitMs + 15_000),
        })
        if (!rpc.ok && /not found or closed/i.test(rpc.error || "") && pcTerm.sshReconnect) {
          const reopen = await this.pcBridge.requestAndExecutePcTool({
            userId: params.userId,
            actorUserId: params.actorUserId ?? pcTerm.actorUserId,
            isAdmin: params.isAdmin ?? pcTerm.isAdmin,
            targetClientId: pcTerm.pcClientId,
            sessionId: params.sessionId,
            runId: "ssh_fs",
            toolCallId: generateId("sshreopen"),
            toolName: "pc_terminal_open",
            args: {
              terminalId: pcTerm.remoteTerminalId,
              cwd: pcTerm.info.cwd || "",
              ssh: pcTerm.sshReconnect,
            },
            reason: `Reconnect SSH terminal '${pcTerm.info.sshTarget || pcTerm.info.name}'`,
            permissionMode: "full_access",
            signal: params.signal,
          })
          if (reopen.ok) {
            const reopenData = (reopen.data || {}) as { terminalId?: string; cwd?: string }
            if (reopenData.terminalId) pcTerm.remoteTerminalId = reopenData.terminalId
            if (reopenData.cwd) pcTerm.info.cwd = reopenData.cwd
            rpc = await this.pcBridge.requestAndExecutePcTool({
              userId: params.userId,
              actorUserId: params.actorUserId ?? pcTerm.actorUserId,
              isAdmin: params.isAdmin ?? pcTerm.isAdmin,
              targetClientId: pcTerm.pcClientId,
              sessionId: params.sessionId,
              runId: "ssh_fs",
              toolCallId: generateId("sshfs"),
              toolName: "pc_terminal_exec",
              args: {
                terminalId: pcTerm.remoteTerminalId,
                command: params.command,
                waitMs,
              },
              reason: params.reason || `SSH file operation on '${pcTerm.info.sshTarget || pcTerm.info.name}'`,
              permissionMode: params.permissionMode || "ask_always",
              signal: params.signal,
              timeoutMs: Math.max(60_000, waitMs + 15_000),
            })
          }
        }
        if (!rpc.ok) {
          return {
            ok: false,
            exitCode: 1,
            cwd: pcTerm.info.cwd,
            output: "",
            error: rpc.error || "SSH file operation failed via PC Bridge",
          }
        }
        const d = (rpc.data || {}) as { exitCode?: number | null; cwd?: string; output?: string; status?: TerminalStatus }
        if (d.cwd) pcTerm.info.cwd = d.cwd
        if (d.status && d.status !== "running") pcTerm.info.status = d.status
        return {
          ok: true,
          exitCode: d.exitCode ?? 0,
          cwd: d.cwd || pcTerm.info.cwd,
          output: String(d.output || ""),
        }
      }

      const sb = this.sandboxTerminals.get(params.terminalId)
      if (!sb || !this.matchesScope(sb.scopeKey, params.sessionId, params.projectId)) {
        return { ok: false, exitCode: 1, cwd: "~", output: "", error: `SSH terminal not found: ${params.terminalId}` }
      }
      if (!sb.child || !sb.child.stdin?.writable || sb.info.status === "closed") {
        return { ok: false, exitCode: 1, cwd: sb.info.cwd, output: "", error: `SSH terminal '${params.terminalId}' is closed` }
      }
      if (sb.activeSentinel) {
        return {
          ok: false,
          exitCode: 1,
          cwd: sb.info.cwd,
          output: "",
          error: `SSH terminal '${sb.info.name}' is busy running an interactive command.`,
        }
      }

      const prevBufLen = sb.buffer.length
      const sentinelToken = `__LG_SSHFS_${generateId("f")}__`
      const silentEntry: InternalCommandRecord = {
        index: 0,
        command: "",
        source: "agent",
        cwdBefore: sb.info.cwd,
        cwdAfter: sb.info.cwd,
        startedAt: new Date().toISOString(),
        finishedAt: null,
        durationMs: null,
        exitCode: null,
        status: "running",
        output: "",
        rawOutput: "",
        bufferStartOffset: prevBufLen,
      }
      const sentinel = {
        token: sentinelToken,
        startOffset: prevBufLen,
        commandEntry: silentEntry,
        resolve: (_res: { exitCode: number; cwd: string }) => {},
      }

      const res = await new Promise<{ finished: boolean; exitCode: number | null; cwd: string }>((resolveWait) => {
        let settled = false
        const finish = (r: { finished: boolean; exitCode: number | null; cwd: string }) => {
          if (settled) return
          settled = true
          clearTimeout(timer)
          params.signal?.removeEventListener("abort", onAbort)
          resolveWait(r)
        }
        const onAbort = () => {
          if (sb.activeSentinel === sentinel) sb.activeSentinel = null
          try {
            if (sb.child?.stdin?.writable) sb.child.stdin.write("\x03")
          } catch {
            // ignore
          }
          finish({ finished: false, exitCode: 130, cwd: sb.info.cwd })
        }
        if (params.signal?.aborted) {
          onAbort()
          return
        }
        params.signal?.addEventListener("abort", onAbort, { once: true })
        const timer = setTimeout(() => {
          if (sb.activeSentinel === sentinel) sb.activeSentinel = null
          finish({ finished: false, exitCode: null, cwd: sb.info.cwd })
        }, waitMs)
        sentinel.resolve = ({ exitCode, cwd }) => finish({ finished: true, exitCode, cwd })
        sb.activeSentinel = sentinel
        sb.child!.stdin!.write(
          `${params.command}\n__lg_ec=$?\nprintf '%s:%d:%s\\n' '${sentinelToken}' "$__lg_ec" "$(pwd -P)"\n`
        )
      })

      const rawOutput = sb.buffer.slice(Math.max(0, sentinel.startOffset))
      // Roll back the terminal's visible buffer so silent SSH file ops leave the user's terminal spotless
      sb.buffer = sb.buffer.slice(0, Math.min(prevBufLen, sentinel.startOffset))
      sb.info.bufferLength = sb.buffer.length
      sb.lastReadCursor = Math.min(sb.lastReadCursor, sb.buffer.length)

      if (!res.finished) {
        return {
          ok: false,
          exitCode: res.exitCode,
          cwd: res.cwd,
          output: rawOutput,
          error: "SSH file operation timed out",
        }
      }
      return {
        ok: true,
        exitCode: res.exitCode ?? 0,
        cwd: res.cwd,
        output: rawOutput,
      }
    } finally {
      releaseLock()
      if (this.silentLocks.get(params.terminalId) === chained) {
        this.silentLocks.delete(params.terminalId)
      }
    }
  }

  private notifySandboxCompletion(state: SandboxTerminalState): void {
    if (state.completionWaiters.size === 0) return
    const waiters = Array.from(state.completionWaiters)
    state.completionWaiters.clear()
    for (const notify of waiters) {
      try {
        notify()
      } catch {
        // ignore
      }
    }
  }

  private countActiveForSession(sessionId: string, projectId?: string | null): number {
    return this.listForSession(sessionId, projectId).filter((t) => t.status !== "closed").length
  }

  private emitUpdate(
    userId: string,
    sessionId: string,
    action: string,
    terminal: TerminalInfo,
    projectId?: string | null
  ): void {
    const effectiveProjectId = projectId !== undefined ? projectId : terminal.projectId ?? null
    this.bus.publish({
      type: "session.terminal",
      userId,
      sessionId,
      payload: {
        action,
        terminal,
        terminals: this.listForSession(sessionId, effectiveProjectId),
        ...(effectiveProjectId ? { projectId: effectiveProjectId } : {}),
      },
    })
  }

  async openTerminal(params: {
    sessionId: string
    projectId?: string | null
    userId: string
    actorUserId?: string
    isAdmin?: boolean
    sandboxPath: string
    target: TerminalTarget
    targetClientId?: string
    preferredClientId?: string
    ssh?: SshTerminalConfig
    allowPcBridge?: boolean
    allowServerSsh?: boolean
    name?: string
    cwd?: string
    runId?: string
    toolCallId?: string
    permissionMode?: PcPermissionMode
    reason?: string
    signal?: AbortSignal
  }): Promise<TerminalInfo> {
    const scopeKey = TerminalManager.resolveScopeKey(params.sessionId, params.projectId)
    const settings = this.database.getSettings()
    const rawLimit = settings.maxTerminalsPerSession
    const limit =
      typeof rawLimit === "number" && Number.isFinite(rawLimit)
        ? Math.max(0, Math.round(rawLimit))
        : 8
    if (limit > 0 && this.countActiveForSession(params.sessionId, params.projectId) >= limit) {
      throw new Error(
        `Достигнут лимит активных терминалов (${limit}). Закройте ненужный терминал через terminal_close.`
      )
    }

    const terminalId = generateId("term")
    const now = new Date().toISOString()
    const existingCount = this.listForSession(params.sessionId, params.projectId).length

    if (params.target === "ssh") {
      if (!params.ssh) {
        throw new Error("SSH configuration (host) is required when target='ssh'")
      }
      const sshCfg = normalizeSshConfig(params.ssh)
      const pcAllowed = params.allowPcBridge !== false && settings.allowPcBridge !== false
      const serverAllowed = params.allowServerSsh !== false
      const pcAvailable =
        pcAllowed &&
        this.pcBridge.isPcOnlineForUser(params.userId, {
          userId: params.actorUserId || params.userId,
          isAdmin: Boolean(params.isAdmin),
        })
      let resolvedVia: "pc" | "server" =
        sshCfg.via === "pc"
          ? "pc"
          : sshCfg.via === "server"
            ? "server"
            : pcAvailable
              ? "pc"
              : "server"
      if (resolvedVia === "pc" && !pcAvailable) {
        if (sshCfg.via === "pc") {
          throw new Error(
            "PC Bridge is offline or disabled. Pass ssh_via='server' (or 'auto') to connect directly from the Engine server without PC Bridge."
          )
        }
        resolvedVia = "server"
      }
      if (resolvedVia === "server" && !serverAllowed) {
        throw new Error("Direct server SSH access is disabled for your user API key.")
      }
      const defaultSshName = `ssh:${sshCfg.host}`.slice(0, 48)
      const cleanName = (params.name || "").trim().slice(0, 48) || defaultSshName

      let pcAttemptError = ""
      if (resolvedVia === "pc") {
        const rpc = await this.pcBridge.requestAndExecutePcTool({
          userId: params.userId,
          actorUserId: params.actorUserId,
          isAdmin: params.isAdmin,
          targetClientId: params.targetClientId,
          preferredClientId: params.preferredClientId,
          sessionId: params.sessionId,
          runId: params.runId || "terminal",
          toolCallId: params.toolCallId || generateId("sshterm"),
          toolName: "pc_terminal_open",
          args: {
            terminalId,
            name: cleanName,
            cwd: params.cwd || "",
            ssh: {
              host: sshCfg.host,
              ...(sshCfg.user ? { user: sshCfg.user } : {}),
              ...(sshCfg.port !== undefined ? { port: sshCfg.port } : {}),
              ...(sshCfg.identityFile ? { identityFile: sshCfg.identityFile } : {}),
              ...(sshCfg.privateKey ? { privateKey: sshCfg.privateKey } : {}),
              ...(sshCfg.password ? { password: sshCfg.password } : {}),
              ...(sshCfg.jumpHost ? { jumpHost: sshCfg.jumpHost } : {}),
            },
          },
          reason:
            params.reason ||
            `Open persistent SSH connection '${sshCfg.displayTarget}' via PC Bridge`,
          permissionMode: params.permissionMode || "ask_always",
          signal: params.signal,
          timeoutMs: 35_000,
        })
        if (rpc.ok) {
          const data = (rpc.data || {}) as { terminalId?: string; cwd?: string }
          const info: TerminalInfo = {
            id: terminalId,
            sessionId: params.sessionId,
            ...(params.projectId ? { projectId: params.projectId } : {}),
            name: cleanName,
            target: "ssh",
            cwd: String(data.cwd || params.cwd || "~"),
            status: "idle",
            isolationMode: "ssh_pc",
            ...(rpc.pcClientId ? { pcClientId: rpc.pcClientId } : {}),
            ...(rpc.pcHostname ? { pcHostname: rpc.pcHostname } : {}),
            sshTarget: sshCfg.displayTarget,
            sshVia: "pc",
            lastCommand: "",
            lastExitCode: null,
            commandCount: 0,
            bufferLength: 0,
            createdAt: now,
            updatedAt: now,
          }
          const { password: _pw, privateKey: _pk, ...safeReconnect } = sshCfg
          this.pcTerminals.set(terminalId, {
            info,
            scopeKey,
            userId: params.userId,
            actorUserId: params.actorUserId,
            isAdmin: params.isAdmin,
            pcClientId: rpc.pcClientId,
            pcHostname: rpc.pcHostname,
            sshReconnect: safeReconnect,
            remoteTerminalId: String(data.terminalId || terminalId),
            lastReadCursor: 0,
            cachedOutput: "",
            commands: [],
            nextCommandIndex: 1,
          })
          this.emitUpdate(params.userId, params.sessionId, "opened", info, params.projectId)
          return { ...info }
        }

        pcAttemptError = rpc.error || `Failed to open SSH connection to ${sshCfg.displayTarget} via PC`
        const canFallbackToServer =
          sshCfg.via === "auto" &&
          serverAllowed &&
          !params.signal?.aborted &&
          !/rejected|denied by user|отклон|permission denied \(.*password|too many authentication failures/i.test(
            pcAttemptError
          )
        if (!canFallbackToServer) {
          throw new Error(pcAttemptError)
        }
        // Auto fallback: PC route failed (e.g. DNS/Local Network/VPN/offline) -> try direct Engine server SSH!
        resolvedVia = "server"
      }

      // Server-side persistent SSH connection (spawned directly by Engine)
      let ephemeralTempDir: string | null = null
      const sshArgs: string[] = [
        "-T",
        "-o",
        "StrictHostKeyChecking=accept-new",
        "-o",
        "ServerAliveInterval=30",
        "-o",
        "ServerAliveCountMax=3",
        "-o",
        "ConnectTimeout=15",
        "-o",
        "ControlMaster=no",
      ]
      const spawnEnv: NodeJS.ProcessEnv = {
        ...process.env,
        TERM: "xterm-256color",
        COLORTERM: "truecolor",
        CLICOLOR: "1",
        CLICOLOR_FORCE: "1",
        FORCE_COLOR: "1",
      }
      delete spawnEnv.NO_COLOR

      const ensureTempDir = (): string => {
        if (!ephemeralTempDir) {
          ephemeralTempDir = mkdtempSync(join(tmpdir(), "lg-ssh-"))
          try {
            chmodSync(ephemeralTempDir, 0o700)
          } catch {
            // ignore on non-POSIX
          }
        }
        return ephemeralTempDir
      }

      const cleanupEphemeral = () => {
        if (!ephemeralTempDir) return
        const dir = ephemeralTempDir
        ephemeralTempDir = null
        try {
          rmSync(dir, { recursive: true, force: true })
        } catch {
          // ignore
        }
      }

      try {
        if (sshCfg.password) {
          const dir = ensureTempDir()
          const isWin = process.platform === "win32"
          const askpassPath = join(dir, isWin ? "askpass.cmd" : "askpass.sh")
          writeFileSync(
            askpassPath,
            isWin ? "@echo off\r\necho %LG_SSH_PASS%\r\n" : "#!/bin/sh\nprintf '%s\\n' \"$LG_SSH_PASS\"\n",
            { mode: 0o700 }
          )
          if (!isWin) chmodSync(askpassPath, 0o700)
          spawnEnv.SSH_ASKPASS = askpassPath
          spawnEnv.SSH_ASKPASS_REQUIRE = "force"
          spawnEnv.DISPLAY = spawnEnv.DISPLAY || "lg:0"
          spawnEnv.LG_SSH_PASS = sshCfg.password
        } else {
          sshArgs.push("-o", "BatchMode=yes")
        }

        if (sshCfg.port !== undefined) {
          sshArgs.push("-p", String(sshCfg.port))
        }
        if (sshCfg.privateKey) {
          const dir = ensureTempDir()
          const keyPath = join(dir, "id_key")
          const normalizedKey = sshCfg.privateKey.endsWith("\n") ? sshCfg.privateKey : `${sshCfg.privateKey}\n`
          writeFileSync(keyPath, normalizedKey, { mode: 0o600 })
          try {
            chmodSync(keyPath, 0o600)
          } catch {
            // ignore
          }
          sshArgs.push("-i", keyPath, "-o", "IdentitiesOnly=yes")
        } else if (sshCfg.identityFile) {
          sshArgs.push("-i", sshCfg.identityFile)
        }
        if (sshCfg.jumpHost) {
          sshArgs.push("-J", sshCfg.jumpHost)
        }
        sshArgs.push(sshCfg.user ? `${sshCfg.user}@${sshCfg.host}` : sshCfg.host)
        sshArgs.push(REMOTE_SSH_SHELL_CMD)

        const isWin = process.platform === "win32"
        const child = spawn("ssh", sshArgs, {
          detached: !isWin,
          stdio: ["pipe", "pipe", "pipe"],
          env: spawnEnv,
        })

        const info: TerminalInfo = {
          id: terminalId,
          sessionId: params.sessionId,
          ...(params.projectId ? { projectId: params.projectId } : {}),
          name: cleanName,
          target: "ssh",
          cwd: params.cwd?.trim() || "~",
          status: "idle",
          isolationMode: "ssh_server",
          sshTarget: sshCfg.displayTarget,
          sshVia: "server",
          lastCommand: "",
          lastExitCode: null,
          commandCount: 0,
          bufferLength: 0,
          createdAt: now,
          updatedAt: now,
        }

        const state: SandboxTerminalState = {
          info,
          scopeKey,
          userId: params.userId,
          workspaceReal: params.sandboxPath,
          visibleRoot: "/",
          child,
          ephemeralTempDir,
          buffer: "",
          lastReadCursor: 0,
          commands: [],
          nextCommandIndex: 1,
          activeSentinel: null,
          completionWaiters: new Set(),
        }
        this.sandboxTerminals.set(terminalId, state)

        let startupErrText = ""
        const appendOutput = (chunk: Buffer) => {
          const text = chunk.toString("utf8")
          if (!state.info.commandCount && state.activeSentinel?.commandEntry.index === 0) {
            startupErrText = `${startupErrText}${text}`.slice(-4000)
          }
          state.buffer += text
          const activeBufCap = state.activeSentinel ? 6 * 1024 * 1024 : MAX_BUFFER_CHARS
          if (state.buffer.length > activeBufCap) {
            const trim = state.buffer.length - activeBufCap
            state.buffer = state.buffer.slice(trim)
            state.lastReadCursor = Math.max(0, state.lastReadCursor - trim)
            if (state.activeSentinel) {
              state.activeSentinel.startOffset = Math.max(0, state.activeSentinel.startOffset - trim)
            }
          }
          state.info.bufferLength = state.buffer.length
          state.info.updatedAt = new Date().toISOString()

          if (state.activeSentinel) {
            const markerRe = new RegExp(
              `${state.activeSentinel.token}:(-?\\d+):([^\\r\\n]*)\\r?\\n`
            )
            const sliceFrom = state.buffer.slice(state.activeSentinel.startOffset)
            const match = markerRe.exec(sliceFrom)
            if (match) {
              const exitCode = Number(match[1])
              const nextCwd = match[2].trim() || state.info.cwd
              const beforeMarker = state.buffer.slice(0, state.activeSentinel.startOffset + match.index)
              const afterMarker = state.buffer.slice(state.activeSentinel.startOffset + match.index + match[0].length)
              state.buffer = beforeMarker + afterMarker
              state.info.bufferLength = state.buffer.length
              state.info.cwd = nextCwd
              state.info.lastExitCode = Number.isFinite(exitCode) ? exitCode : 0
              state.info.status = "idle"
              const waiter = state.activeSentinel
              state.activeSentinel = null

              const finalRaw = state.buffer
                .slice(Math.max(0, waiter.startOffset), beforeMarker.length)
                .slice(-MAX_COMMAND_RAW_CHARS)
              const entry = waiter.commandEntry
              if (entry.index > 0) {
                entry.rawOutput = finalRaw
                entry.output = compactTerminalOutput(finalRaw)
                entry.cwdAfter = nextCwd
                entry.exitCode = state.info.lastExitCode
                entry.finishedAt = new Date().toISOString()
                entry.durationMs = Math.max(0, Date.parse(entry.finishedAt) - Date.parse(entry.startedAt))
                entry.status = state.info.lastExitCode === 0 ? "done" : "error"
              }
              waiter.resolve({ exitCode: state.info.lastExitCode, cwd: nextCwd })
              if (entry.index > 0) {
                this.emitUpdate(state.userId, state.info.sessionId, "idle", { ...state.info }, state.info.projectId)
              }
              this.notifySandboxCompletion(state)
            } else if (state.activeSentinel.commandEntry.index > 0) {
              const liveRaw = sliceFrom.slice(-MAX_COMMAND_RAW_CHARS)
              state.activeSentinel.commandEntry.rawOutput = liveRaw
              state.activeSentinel.commandEntry.output = compactTerminalOutput(liveRaw)
            }
          }
        }

        let initSettled = false
        let rejectInitFn: ((err: Error) => void) | null = null

        child.stdout?.on("data", appendOutput)
        child.stderr?.on("data", appendOutput)
        child.stdin?.on("error", () => {})
        child.on("close", (code) => {
          state.child = null
          state.info.status = "closed"
          state.info.lastExitCode = typeof code === "number" ? code : state.info.lastExitCode
          state.info.updatedAt = new Date().toISOString()
          cleanupEphemeral()
          state.ephemeralTempDir = null
          if (!initSettled && rejectInitFn) {
            initSettled = true
            this.sandboxTerminals.delete(terminalId)
            const detail = compactTerminalOutput(startupErrText, { maxChars: 600 }).trim()
            rejectInitFn(
              new Error(
                detail
                  ? `SSH connection to ${sshCfg.displayTarget} failed: ${detail}`
                  : `SSH connection to ${sshCfg.displayTarget} closed (exit ${code ?? "unknown"})`
              )
            )
            return
          }
          if (state.activeSentinel) {
            const w = state.activeSentinel
            state.activeSentinel = null
            w.resolve({ exitCode: state.info.lastExitCode ?? 1, cwd: state.info.cwd })
          }
          this.notifySandboxCompletion(state)
          this.emitUpdate(params.userId, params.sessionId, "closed", { ...state.info }, params.projectId)
        })
        child.on("error", (err) => {
          state.buffer += `\n[ssh error: ${err.message}]\n`
          state.info.status = "closed"
          state.info.updatedAt = new Date().toISOString()
          cleanupEphemeral()
          state.ephemeralTempDir = null
          if (!initSettled && rejectInitFn) {
            initSettled = true
            this.sandboxTerminals.delete(terminalId)
            rejectInitFn(new Error(`Failed to spawn ssh: ${err.message}`))
            return
          }
          if (state.activeSentinel) {
            const w = state.activeSentinel
            state.activeSentinel = null
            w.resolve({ exitCode: 1, cwd: state.info.cwd })
          }
          this.notifySandboxCompletion(state)
        })

        // Verify live SSH handshake & detect initial remote working directory
        const initToken = `__LG_SSHINIT_${generateId("s")}__`
        const safeInitCd = params.cwd?.trim()
          ? `cd -- '${params.cwd.trim().replace(/'/g, "'\\''")}' 2>/dev/null || true\n`
          : ""
        await new Promise<void>((resolveInit, rejectInit) => {
          rejectInitFn = rejectInit
          const timer = setTimeout(() => {
            if (initSettled) return
            initSettled = true
            this.killSandboxTerminal(state)
            this.sandboxTerminals.delete(terminalId)
            cleanupEphemeral()
            const detail = compactTerminalOutput(startupErrText, { maxChars: 600 }).trim()
            rejectInit(
              new Error(
                detail
                  ? `SSH connection to ${sshCfg.displayTarget} timed out: ${detail}`
                  : `SSH connection to ${sshCfg.displayTarget} timed out (20s)`
              )
            )
          }, 20_000)

          const initEntry: InternalCommandRecord = {
            index: 0,
            command: "",
            source: "agent",
            cwdBefore: info.cwd,
            cwdAfter: info.cwd,
            startedAt: now,
            finishedAt: null,
            durationMs: null,
            exitCode: null,
            status: "running",
            output: "",
            rawOutput: "",
            bufferStartOffset: 0,
          }
          state.activeSentinel = {
            token: initToken,
            startOffset: 0,
            commandEntry: initEntry,
            resolve: ({ cwd }) => {
              if (initSettled) return
              initSettled = true
              clearTimeout(timer)
              state.info.cwd = cwd || state.info.cwd
              state.buffer = ""
              state.lastReadCursor = 0
              state.info.bufferLength = 0
              cleanupEphemeral()
              state.ephemeralTempDir = null
              resolveInit()
            },
          }
          child.stdin!.write(`${safeInitCd}printf '%s:%d:%s\\n' '${initToken}' 0 "$(pwd -P)"\n`)
        })

        this.emitUpdate(params.userId, params.sessionId, "opened", { ...state.info }, params.projectId)
        return { ...state.info }
      } catch (err) {
        cleanupEphemeral()
        if (pcAttemptError) {
          const srvMsg = err instanceof Error ? err.message : String(err)
          throw new Error(`${srvMsg} (PC Bridge attempt also failed: ${pcAttemptError})`)
        }
        throw err
      }
    }

    const cleanName = (params.name || "").trim().slice(0, 48) || `${params.target}-${existingCount + 1}`

    if (params.target === "pc") {
      const rpc = await this.pcBridge.requestAndExecutePcTool({
        userId: params.userId,
        actorUserId: params.actorUserId,
        isAdmin: params.isAdmin,
        targetClientId: params.targetClientId,
        preferredClientId: params.preferredClientId,
        sessionId: params.sessionId,
        runId: params.runId || "terminal",
        toolCallId: params.toolCallId || generateId("pcterm"),
        toolName: "pc_terminal_open",
        args: {
          terminalId,
          name: cleanName,
          cwd: params.cwd || "",
        },
        reason: params.reason || `Open persistent terminal '${cleanName}' on PC${params.cwd ? ` in ${params.cwd}` : ""}`,
        permissionMode: params.permissionMode || "ask_always",
        signal: params.signal,
      })
      if (!rpc.ok) {
        throw new Error(rpc.error || "Failed to open terminal on PC")
      }
      const data = (rpc.data || {}) as { terminalId?: string; cwd?: string }
      const info: TerminalInfo = {
        id: terminalId,
        sessionId: params.sessionId,
        ...(params.projectId ? { projectId: params.projectId } : {}),
        name: cleanName,
        target: "pc",
        cwd: String(data.cwd || params.cwd || "~"),
        status: "idle",
        isolationMode: "pc_bridge",
        ...(rpc.pcClientId ? { pcClientId: rpc.pcClientId } : {}),
        ...(rpc.pcHostname ? { pcHostname: rpc.pcHostname } : {}),
        lastCommand: "",
        lastExitCode: null,
        commandCount: 0,
        bufferLength: 0,
        createdAt: now,
        updatedAt: now,
      }
      this.pcTerminals.set(terminalId, {
        info,
        scopeKey,
        userId: params.userId,
        actorUserId: params.actorUserId,
        isAdmin: params.isAdmin,
        pcClientId: rpc.pcClientId,
        pcHostname: rpc.pcHostname,
        remoteTerminalId: String(data.terminalId || terminalId),
        lastReadCursor: 0,
        cachedOutput: "",
        commands: [],
        nextCommandIndex: 1,
      })
      this.emitUpdate(params.userId, params.sessionId, "opened", info, params.projectId)
      return { ...info }
    }

    // Target === "sandbox": strictly jailed inside session's sandboxPath
    mkdirSync(params.sandboxPath, { recursive: true })
    const workspaceReal = realpathSync(params.sandboxPath)
    let initialSubDir = ""
    if (params.cwd && params.cwd.trim() && params.cwd.trim() !== ".") {
      const safeSub = resolveStrictSandboxPath(workspaceReal, params.cwd.trim())
      if (!existsSync(safeSub)) {
        mkdirSync(safeSub, { recursive: true })
      }
      initialSubDir = safeSub.slice(workspaceReal.length).replace(/^[/\\]+/, "")
    }

    const extraGitEnv = this.sandboxEnvProvider?.({
      sessionId: params.sessionId,
      userId: params.actorUserId || params.userId,
      isAdmin: params.isAdmin,
    })
    const plan = buildJailedTerminalSpawn(workspaceReal, {
      strictIsolation: settings.sandboxStrictIsolation !== false,
      extraEnv: extraGitEnv,
    })

    const isWin = process.platform === "win32"
    const child = spawn(plan.command, plan.args, {
      cwd: plan.cwd,
      detached: !isWin,
      stdio: ["pipe", "pipe", "pipe"],
      env: plan.env,
      ...(plan.uid !== undefined ? { uid: plan.uid, gid: plan.gid } : {}),
    })

    const initialCwd = initialSubDir
      ? resolve(plan.visibleWorkspaceDir, initialSubDir)
      : plan.visibleWorkspaceDir

    const info: TerminalInfo = {
      id: terminalId,
      sessionId: params.sessionId,
      ...(params.projectId ? { projectId: params.projectId } : {}),
      name: cleanName,
      target: "sandbox",
      cwd: initialCwd,
      status: "idle",
      isolationMode: plan.mode,
      lastCommand: "",
      lastExitCode: null,
      commandCount: 0,
      bufferLength: 0,
      createdAt: now,
      updatedAt: now,
    }

    const state: SandboxTerminalState = {
      info,
      scopeKey,
      userId: params.userId,
      workspaceReal,
      visibleRoot: plan.visibleWorkspaceDir,
      child,
      buffer: "",
      lastReadCursor: 0,
      commands: [],
      nextCommandIndex: 1,
      activeSentinel: null,
      completionWaiters: new Set(),
    }
    this.sandboxTerminals.set(terminalId, state)

    const appendOutput = (chunk: Buffer) => {
      const text = chunk.toString("utf8")
      state.buffer += text
      if (state.buffer.length > MAX_BUFFER_CHARS) {
        const trim = state.buffer.length - MAX_BUFFER_CHARS
        state.buffer = state.buffer.slice(trim)
        state.lastReadCursor = Math.max(0, state.lastReadCursor - trim)
        if (state.activeSentinel) {
          state.activeSentinel.startOffset = Math.max(0, state.activeSentinel.startOffset - trim)
        }
      }
      state.info.bufferLength = state.buffer.length
      state.info.updatedAt = new Date().toISOString()

      // Live-update active command entry output while running
      if (state.activeSentinel) {
        const markerRe = new RegExp(
          `${state.activeSentinel.token}:(-?\\d+):([^\\r\\n]*)\\r?\\n`
        )
        const sliceFrom = state.buffer.slice(state.activeSentinel.startOffset)
        const match = markerRe.exec(sliceFrom)
        if (match) {
          const exitCode = Number(match[1])
          const nextCwd = match[2].trim() || state.info.cwd
          // Strip internal sentinel line from buffer cleanly
          const beforeMarker = state.buffer.slice(0, state.activeSentinel.startOffset + match.index)
          const afterMarker = state.buffer.slice(state.activeSentinel.startOffset + match.index + match[0].length)
          state.buffer = beforeMarker + afterMarker
          state.info.bufferLength = state.buffer.length
          state.info.cwd = nextCwd
          state.info.lastExitCode = Number.isFinite(exitCode) ? exitCode : 0
          state.info.status = "idle"
          const waiter = state.activeSentinel
          state.activeSentinel = null

          const finalRaw = state.buffer
            .slice(Math.max(0, waiter.startOffset), beforeMarker.length)
            .slice(-MAX_COMMAND_RAW_CHARS)
          const entry = waiter.commandEntry
          if (entry.index > 0) {
            entry.rawOutput = finalRaw
            entry.output = compactTerminalOutput(finalRaw)
            entry.cwdAfter = nextCwd
            entry.exitCode = state.info.lastExitCode
            entry.finishedAt = new Date().toISOString()
            entry.durationMs = Math.max(0, Date.parse(entry.finishedAt) - Date.parse(entry.startedAt))
            entry.status = state.info.lastExitCode === 0 ? "done" : "error"
          }
          waiter.resolve({ exitCode: state.info.lastExitCode, cwd: nextCwd })
          if (entry.index > 0) {
            this.emitUpdate(state.userId, state.info.sessionId, "idle", { ...state.info }, state.info.projectId)
          }
          this.notifySandboxCompletion(state)
        } else if (state.activeSentinel.commandEntry.index > 0) {
          const liveRaw = sliceFrom.slice(-MAX_COMMAND_RAW_CHARS)
          state.activeSentinel.commandEntry.rawOutput = liveRaw
          state.activeSentinel.commandEntry.output = compactTerminalOutput(liveRaw)
        }
      }
    }

    child.stdout?.on("data", appendOutput)
    child.stderr?.on("data", appendOutput)
    // Shell may die between commands: async EPIPE on stdin must never crash the engine process
    child.stdin?.on("error", () => {})
    child.on("close", (code) => {
      state.child = null
      state.info.status = "closed"
      state.info.lastExitCode = typeof code === "number" ? code : state.info.lastExitCode
      state.info.updatedAt = new Date().toISOString()
      if (state.activeSentinel) {
        const w = state.activeSentinel
        state.activeSentinel = null
        w.resolve({ exitCode: state.info.lastExitCode ?? 1, cwd: state.info.cwd })
      }
      this.notifySandboxCompletion(state)
      this.emitUpdate(params.userId, params.sessionId, "closed", { ...state.info })
    })
    child.on("error", (err) => {
      state.buffer += `\n[terminal error: ${err.message}]\n`
      state.info.status = "closed"
      state.info.updatedAt = new Date().toISOString()
      if (state.activeSentinel) {
        const w = state.activeSentinel
        state.activeSentinel = null
        w.resolve({ exitCode: 1, cwd: state.info.cwd })
      }
      this.notifySandboxCompletion(state)
    })

    // Initialize jailed cd/pushd preamble inside the bash terminal silently
    if (!isWin && child.stdin?.writable) {
      const initToken = `__LG_INIT_${generateId("i")}__`
      const preamble = buildJailedBashPreamble(plan.visibleWorkspaceDir, {
        isolatedUid: plan.mode === "bwrap" || plan.mode === "uid_jail",
      })
      const cdInit = initialSubDir
        ? `cd -- '${initialSubDir.replace(/'/g, "'\\''")}'`
        : ""
      await new Promise<void>((resolveInit) => {
        const timer = setTimeout(() => {
          state.activeSentinel = null
          resolveInit()
        }, 3000)
        const initEntry: InternalCommandRecord = {
          index: 0,
          command: "",
          source: "agent",
          cwdBefore: initialCwd,
          cwdAfter: initialCwd,
          startedAt: now,
          finishedAt: null,
          durationMs: null,
          exitCode: null,
          status: "running",
          output: "",
          rawOutput: "",
          bufferStartOffset: 0,
        }
        state.activeSentinel = {
          token: initToken,
          startOffset: 0,
          commandEntry: initEntry,
          resolve: () => {
            clearTimeout(timer)
            // Clear any startup chatter so initial terminal buffer is spotless
            state.buffer = ""
            state.lastReadCursor = 0
            state.info.bufferLength = 0
            resolveInit()
          },
        }
        child.stdin!.write(`${preamble}\n${cdInit}\nprintf '%s:%d:%s\\n' '${initToken}' 0 "$(pwd -P)"\n`)
      })
    }

    this.emitUpdate(params.userId, params.sessionId, "opened", { ...state.info })
    return { ...state.info }
  }

  private pushCommandRecord(
    list: InternalCommandRecord[],
    info: TerminalInfo,
    entry: InternalCommandRecord
  ): void {
    list.push(entry)
    if (list.length > MAX_COMMAND_HISTORY) {
      list.splice(0, list.length - MAX_COMMAND_HISTORY)
    }
    info.commandCount = entry.index
  }

  private serializeCommands(
    entries: InternalCommandRecord[],
    opts: { includeRaw?: boolean }
  ): TerminalCommandEntry[] {
    return entries.map((e) => ({
      index: e.index,
      command: e.command,
      source: e.source,
      cwdBefore: e.cwdBefore,
      cwdAfter: e.cwdAfter,
      startedAt: e.startedAt,
      finishedAt: e.finishedAt,
      durationMs: e.durationMs,
      exitCode: e.exitCode,
      status: e.status,
      output: e.output,
      ...(opts.includeRaw ? { rawOutput: e.rawOutput } : {}),
    }))
  }

  private selectCommands(
    all: InternalCommandRecord[],
    opts: {
      commandIndex?: number
      fromCommand?: number
      toCommand?: number
      lastCommands?: number
      order?: "asc" | "desc"
    }
  ): InternalCommandRecord[] {
    if (all.length === 0) return []
    let selected = all
    if (typeof opts.commandIndex === "number" && Number.isFinite(opts.commandIndex) && opts.commandIndex !== 0) {
      const idx = Math.trunc(opts.commandIndex)
      if (idx > 0) {
        const found = all.find((c) => c.index === idx)
        selected = found ? [found] : []
      } else {
        // Negative index: -1 = latest command, -2 = second latest, etc.
        const pos = all.length + idx
        selected = pos >= 0 && pos < all.length ? [all[pos]] : []
      }
    } else if (typeof opts.lastCommands === "number" && Number.isFinite(opts.lastCommands) && opts.lastCommands > 0) {
      const n = Math.min(50, Math.max(1, Math.trunc(opts.lastCommands)))
      selected = all.slice(-n)
    } else if (opts.fromCommand !== undefined || opts.toCommand !== undefined) {
      const resolveBound = (v: number | undefined, fallback: number): number => {
        if (v === undefined || !Number.isFinite(v) || v === 0) return fallback
        const t = Math.trunc(v)
        if (t > 0) return t
        const pos = all.length + t
        return pos >= 0 && pos < all.length ? all[pos].index : fallback
      }
      const lo = resolveBound(opts.fromCommand, all[0].index)
      const hi = resolveBound(opts.toCommand, all[all.length - 1].index)
      const minIdx = Math.min(lo, hi)
      const maxIdx = Math.max(lo, hi)
      selected = all.filter((c) => c.index >= minIdx && c.index <= maxIdx)
    }

    const ordered = opts.order === "desc" ? [...selected].reverse() : [...selected]
    return ordered
  }

  private formatCommandsForAgent(
    commands: InternalCommandRecord[],
    opts: {
      maxLines: number
      maxChars?: number
      filterPattern?: string
      filterCaseInsensitive?: boolean
      headLines?: number
      tailLines?: number
    }
  ): string {
    if (commands.length === 0) return ""
    const perCmdChars = Math.max(2000, Math.floor((opts.maxChars || 14_000) / Math.max(1, Math.min(commands.length, 4))))
    const blocks = commands.map((c) => {
      const ec = c.exitCode !== null ? `exit=${c.exitCode}` : c.status
      const dur = c.durationMs !== null ? ` ${c.durationMs}ms` : ""
      const header = `[#${c.index} ${c.source} | ${ec}${dur}] $ ${c.command}`
      const sourceText = c.rawOutput || c.output
      const body = sourceText
        ? compactTerminalOutput(sourceText, {
            maxLines: opts.maxLines,
            maxChars: perCmdChars,
            filterPattern: opts.filterPattern,
            filterCaseInsensitive: opts.filterCaseInsensitive,
            headLines: opts.headLines,
            tailLines: opts.tailLines,
          })
        : "(no output)"
      return `${header}\n${body}`
    })
    return blocks.join("\n\n")
  }

  async execInTerminal(params: {
    sessionId: string
    projectId?: string | null
    userId: string
    actorUserId?: string
    isAdmin?: boolean
    terminalId: string
    command: string
    source?: TerminalCommandSource
    background?: boolean
    waitMs?: number
    maxChars?: number
    filterPattern?: string
    caseInsensitive?: boolean
    headLines?: number
    tailLines?: number
    runId?: string
    toolCallId?: string
    permissionMode?: PcPermissionMode
    reason?: string
    signal?: AbortSignal
  }): Promise<{
    ok: boolean
    terminalId: string
    target: TerminalTarget
    status: TerminalStatus
    commandIndex: number
    totalCommands: number
    command: string
    exitCode: number | null
    durationMs: number | null
    cwd: string
    output: string
    offset: number
    truncated?: boolean
    error?: string
  }> {
    const settings = this.database.getSettings()
    const compact = settings.terminalCompactOutput !== false
    // Token-efficient LLM return budget: default 12KB (up to 32KB on explicit request), while full rawOutput stays in memory for UI & terminal_read!
    const configuredMax = Math.max(4000, Math.min(32_000, (settings.sandboxMaxOutputKb || 128) * 256))
    const maxChars =
      typeof params.maxChars === "number" && Number.isFinite(params.maxChars)
        ? Math.max(1000, Math.min(32_000, Math.floor(params.maxChars)))
        : Math.min(12_000, configuredMax)
    const compactOpts = {
      maxChars,
      filterPattern: params.filterPattern,
      filterCaseInsensitive: params.caseInsensitive,
      headLines: params.headLines,
      tailLines: params.tailLines,
    }
    const waitMs = params.background
      ? 350
      : Math.max(300, Math.min(180_000, Number(params.waitMs || 15_000)))
    const source: TerminalCommandSource = params.source || "agent"

    // 1. PC Terminal via PC Bridge
    const pcTerm = this.pcTerminals.get(params.terminalId)
    if (pcTerm && this.matchesScope(pcTerm.scopeKey, params.sessionId, params.projectId)) {
      if (pcTerm.info.status === "closed") {
        throw new Error(`Terminal '${params.terminalId}' is closed`)
      }
      const startedAt = new Date().toISOString()
      const cmdEntry: InternalCommandRecord = {
        index: pcTerm.nextCommandIndex++,
        command: params.command,
        source,
        cwdBefore: pcTerm.info.cwd,
        cwdAfter: pcTerm.info.cwd,
        startedAt,
        finishedAt: null,
        durationMs: null,
        exitCode: null,
        status: "running",
        output: "",
        rawOutput: "",
        bufferStartOffset: pcTerm.cachedOutput.length,
      }
      this.pushCommandRecord(pcTerm.commands, pcTerm.info, cmdEntry)
      pcTerm.info.status = "running"
      pcTerm.info.lastCommand = params.command
      pcTerm.info.updatedAt = startedAt
      this.emitUpdate(params.userId, params.sessionId, "running", { ...pcTerm.info })

      let rpc = await this.pcBridge.requestAndExecutePcTool({
        userId: params.userId,
        actorUserId: params.actorUserId ?? pcTerm.actorUserId,
        isAdmin: params.isAdmin ?? pcTerm.isAdmin,
        targetClientId: pcTerm.pcClientId,
        sessionId: params.sessionId,
        runId: params.runId || "terminal",
        toolCallId: params.toolCallId || generateId("pcexec"),
        toolName: "pc_terminal_exec",
        args: {
          terminalId: pcTerm.remoteTerminalId,
          command: params.command,
          waitMs,
        },
        reason: params.reason || `Run '${params.command.slice(0, 100)}' in PC terminal '${pcTerm.info.name}'`,
        permissionMode: params.permissionMode || "ask_always",
        signal: params.signal,
        timeoutMs: Math.max(60_000, waitMs + 15_000),
      })

      // Self-heal stale remote PC terminal (e.g. Desktop app restarted while session kept running):
      // transparently reopen the remote PTY in the same cwd and retry once; if reopen fails, mark closed!
      if (!rpc.ok && /not found or closed/i.test(rpc.error || "")) {
        const reopen = await this.pcBridge.requestAndExecutePcTool({
          userId: params.userId,
          actorUserId: params.actorUserId ?? pcTerm.actorUserId,
          isAdmin: params.isAdmin ?? pcTerm.isAdmin,
          targetClientId: pcTerm.pcClientId,
          sessionId: params.sessionId,
          runId: params.runId || "terminal",
          toolCallId: generateId("pcreopen"),
          toolName: "pc_terminal_open",
          args: {
            terminalId: pcTerm.remoteTerminalId,
            cwd: pcTerm.info.cwd || "",
            ...(pcTerm.sshReconnect ? { ssh: pcTerm.sshReconnect } : {}),
          },
          reason: `Reopen PC terminal '${pcTerm.info.name}' after Desktop reconnect`,
          permissionMode: "full_access",
          signal: params.signal,
        })
        if (reopen.ok) {
          const reopenData = (reopen.data || {}) as { terminalId?: string; cwd?: string }
          if (reopenData.terminalId) pcTerm.remoteTerminalId = reopenData.terminalId
          if (reopenData.cwd) pcTerm.info.cwd = reopenData.cwd
          pcTerm.lastReadCursor = 0
          rpc = await this.pcBridge.requestAndExecutePcTool({
            userId: params.userId,
            actorUserId: params.actorUserId ?? pcTerm.actorUserId,
            isAdmin: params.isAdmin ?? pcTerm.isAdmin,
            targetClientId: pcTerm.pcClientId,
            sessionId: params.sessionId,
            runId: params.runId || "terminal",
            toolCallId: params.toolCallId || generateId("pcexec"),
            toolName: "pc_terminal_exec",
            args: {
              terminalId: pcTerm.remoteTerminalId,
              command: params.command,
              waitMs,
            },
            reason: params.reason || `Run '${params.command.slice(0, 100)}' in PC terminal '${pcTerm.info.name}'`,
            permissionMode: params.permissionMode || "ask_always",
            signal: params.signal,
            timeoutMs: Math.max(60_000, waitMs + 15_000),
          })
        } else {
          pcTerm.info.status = "closed"
          this.pcTerminals.delete(params.terminalId)
        }
      }

      if (!rpc.ok) {
        const finishedAt = new Date().toISOString()
        const errText = rpc.error || "PC terminal command failed"
        cmdEntry.finishedAt = finishedAt
        cmdEntry.durationMs = Math.max(0, Date.parse(finishedAt) - Date.parse(startedAt))
        cmdEntry.status = "error"
        cmdEntry.output = errText
        cmdEntry.rawOutput = errText
        const isDead = /not found or closed/i.test(errText)
        pcTerm.info.status = isDead ? "closed" : "idle"
        if (isDead) {
          this.pcTerminals.delete(params.terminalId)
        }
        this.emitUpdate(params.userId, params.sessionId, pcTerm.info.status, { ...pcTerm.info })
        return {
          ok: false,
          terminalId: params.terminalId,
          target: pcTerm.info.target,
          status: pcTerm.info.status,
          commandIndex: cmdEntry.index,
          totalCommands: pcTerm.info.commandCount,
          command: params.command,
          exitCode: null,
          durationMs: cmdEntry.durationMs,
          cwd: pcTerm.info.cwd,
          output: errText,
          offset: pcTerm.lastReadCursor,
          error: errText,
        }
      }

      const d = (rpc.data || {}) as {
        status?: TerminalStatus
        exitCode?: number | null
        cwd?: string
        output?: string
        offset?: number
      }
      const rawOut = String(d.output || "")
      const out = compact || params.filterPattern || params.headLines || params.tailLines
        ? compactTerminalOutput(rawOut, compactOpts)
        : rawOut.slice(-maxChars)
      const finishedAt = new Date().toISOString()
      pcTerm.info.status = d.status || "idle"
      pcTerm.info.lastExitCode = d.exitCode ?? null
      if (d.cwd) pcTerm.info.cwd = d.cwd
      if (typeof d.offset === "number") pcTerm.lastReadCursor = d.offset
      if (rawOut) {
        pcTerm.cachedOutput = `${pcTerm.cachedOutput}${rawOut}`.slice(-MAX_BUFFER_CHARS)
        pcTerm.info.bufferLength = pcTerm.cachedOutput.length
      }
      cmdEntry.rawOutput = rawOut.slice(-MAX_COMMAND_RAW_CHARS)
      cmdEntry.output = out
      cmdEntry.cwdAfter = pcTerm.info.cwd
      cmdEntry.exitCode = pcTerm.info.lastExitCode
      if (pcTerm.info.status !== "running") {
        cmdEntry.finishedAt = finishedAt
        cmdEntry.durationMs = Math.max(0, Date.parse(finishedAt) - Date.parse(startedAt))
        cmdEntry.status = pcTerm.info.lastExitCode === 0 ? "done" : "error"
        this.stopPcBackgroundWatch(params.terminalId)
      } else {
        this.startPcBackgroundWatch(pcTerm, {
          sessionId: params.sessionId,
          projectId: params.projectId,
          userId: params.userId,
          actorUserId: params.actorUserId ?? pcTerm.actorUserId,
          isAdmin: params.isAdmin ?? pcTerm.isAdmin,
        })
      }
      pcTerm.info.updatedAt = finishedAt
      this.emitUpdate(params.userId, params.sessionId, pcTerm.info.status, { ...pcTerm.info })
      return {
        ok: true,
        terminalId: params.terminalId,
        target: pcTerm.info.target,
        status: pcTerm.info.status,
        commandIndex: cmdEntry.index,
        totalCommands: pcTerm.info.commandCount,
        command: params.command,
        exitCode: pcTerm.info.lastExitCode,
        durationMs: cmdEntry.durationMs,
        cwd: pcTerm.info.cwd,
        output: out,
        offset: pcTerm.lastReadCursor,
      }
    }

    // 2. Sandbox Jailed Terminal
    const sb = this.sandboxTerminals.get(params.terminalId)
    if (!sb || !this.matchesScope(sb.scopeKey, params.sessionId, params.projectId)) {
      throw new Error(`Terminal not found: ${params.terminalId}`)
    }
    if (!sb.child || !sb.child.stdin?.writable || sb.info.status === "closed") {
      throw new Error(`Terminal '${params.terminalId}' is closed`)
    }
    if (sb.activeSentinel) {
      throw new Error(
        `Terminal '${sb.info.name}' is currently busy running a command. Use terminal_read to inspect output, terminal_write (interrupt=true) to stop it, or open another terminal.`
      )
    }

    const startedAt = new Date().toISOString()
    if (sb.info.target === "sandbox" && settings.sandboxStrictIsolation !== false) {
      const currentDepth = computeSandboxSubdirDepth(sb.visibleRoot, sb.info.cwd)
      const check = validateSandboxCommand(params.command, sb.workspaceReal, {
        currentSubdirDepth: currentDepth,
        insideBwrap: sb.visibleRoot === "/workspace",
      })
      if (!check.allowed) {
        const reason = check.reason || "Command blocked by sandbox isolation"
        const blockedEntry: InternalCommandRecord = {
          index: sb.nextCommandIndex++,
          command: params.command,
          source,
          cwdBefore: sb.info.cwd,
          cwdAfter: sb.info.cwd,
          startedAt,
          finishedAt: startedAt,
          durationMs: 0,
          exitCode: 126,
          status: "blocked",
          output: reason,
          rawOutput: `\x1b[31m${reason}\x1b[0m`,
          bufferStartOffset: sb.buffer.length,
        }
        this.pushCommandRecord(sb.commands, sb.info, blockedEntry)
        sb.info.lastCommand = params.command
        sb.info.lastExitCode = 126
        sb.info.updatedAt = startedAt
        this.emitUpdate(params.userId, params.sessionId, "blocked", { ...sb.info })
        return {
          ok: false,
          terminalId: params.terminalId,
          target: "sandbox",
          status: sb.info.status,
          commandIndex: blockedEntry.index,
          totalCommands: sb.info.commandCount,
          command: params.command,
          exitCode: 126,
          durationMs: 0,
          cwd: sb.info.cwd,
          output: reason,
          offset: sb.buffer.length,
          error: reason,
        }
      }
    }

    const cmdEntry: InternalCommandRecord = {
      index: sb.nextCommandIndex++,
      command: params.command,
      source,
      cwdBefore: sb.info.cwd,
      cwdAfter: sb.info.cwd,
      startedAt,
      finishedAt: null,
      durationMs: null,
      exitCode: null,
      status: "running",
      output: "",
      rawOutput: "",
      bufferStartOffset: sb.buffer.length,
    }
    this.pushCommandRecord(sb.commands, sb.info, cmdEntry)

    const sentinel: {
      token: string
      startOffset: number
      commandEntry: InternalCommandRecord
      resolve: (res: { exitCode: number; cwd: string }) => void
    } = {
      token: `__LG_DONE_${generateId("cmd")}__`,
      startOffset: sb.buffer.length,
      commandEntry: cmdEntry,
      resolve: () => {},
    }
    const token = sentinel.token
    sb.info.status = "running"
    sb.info.lastCommand = params.command
    sb.info.updatedAt = startedAt
    this.emitUpdate(params.userId, params.sessionId, "running", { ...sb.info })

    const completed = await new Promise<{ finished: boolean; exitCode: number | null; cwd: string }>((resolveWait) => {
      let settled = false
      const done = (res: { finished: boolean; exitCode: number | null; cwd: string }) => {
        if (settled) return
        settled = true
        clearTimeout(timer)
        params.signal?.removeEventListener("abort", onAbort)
        resolveWait(res)
      }

      const onAbort = () => {
        this.interruptChild(sb)
        cmdEntry.status = "interrupted"
        cmdEntry.exitCode = 130
        cmdEntry.finishedAt = new Date().toISOString()
        cmdEntry.durationMs = Math.max(0, Date.parse(cmdEntry.finishedAt) - Date.parse(startedAt))
        done({ finished: false, exitCode: 130, cwd: sb.info.cwd })
      }
      if (params.signal?.aborted) {
        onAbort()
        return
      }
      params.signal?.addEventListener("abort", onAbort, { once: true })

      const timer = setTimeout(() => {
        // Long-running command (dev server, watcher, etc.): keep running in background & return current output!
        done({ finished: false, exitCode: null, cwd: sb.info.cwd })
      }, waitMs)

      sentinel.resolve = ({ exitCode, cwd }) => {
        done({ finished: true, exitCode, cwd })
      }
      sb.activeSentinel = sentinel

      // Run command in current shell (so `cd`, `export`, `source .venv/bin/activate` persist!)
      // then emit sentinel with exit code and physical cwd.
      const payload =
        process.platform === "win32"
          ? `${params.command}\r\necho ${token}:%ERRORLEVEL%:%CD%\r\n`
          : `${params.command}\n__lg_ec=$?\nprintf '%s:%d:%s\\n' '${token}' "$__lg_ec" "$(pwd -P)"\n`
      sb.child!.stdin!.write(payload)
    })

    // Read from `sentinel.startOffset` (which adjusts automatically if buffer trimmed past 256 KB!)
    const rawDelta = this.redact(params.actorUserId || params.userId, sb.buffer.slice(Math.max(0, sentinel.startOffset)))
    sb.lastReadCursor = sb.buffer.length
    const formatted =
      compact || params.filterPattern || params.headLines || params.tailLines
        ? compactTerminalOutput(rawDelta, compactOpts)
        : rawDelta.slice(-maxChars)
    if (!completed.finished) {
      cmdEntry.rawOutput = rawDelta.slice(-MAX_COMMAND_RAW_CHARS)
      cmdEntry.output = formatted
    } else if (!cmdEntry.output && formatted) {
      cmdEntry.output = formatted
    }
    this.emitUpdate(params.userId, params.sessionId, sb.info.status, { ...sb.info })

    return {
      ok: true,
      terminalId: params.terminalId,
      target: sb.info.target,
      status: completed.finished ? "idle" : sb.info.status,
      commandIndex: cmdEntry.index,
      totalCommands: sb.info.commandCount,
      command: params.command,
      exitCode: completed.exitCode,
      durationMs: cmdEntry.durationMs,
      cwd: completed.cwd,
      output: formatted,
      offset: sb.lastReadCursor,
      ...(rawDelta.length > formatted.length + 256 ? { truncated: true } : {}),
    }
  }

  async readTerminal(params: {
    sessionId: string
    projectId?: string | null
    userId: string
    actorUserId?: string
    isAdmin?: boolean
    terminalId: string
    fromOffset?: number
    maxLines?: number
    maxChars?: number
    filterPattern?: string
    caseInsensitive?: boolean
    headLines?: number
    tailLines?: number
    commandIndex?: number
    fromCommand?: number
    toCommand?: number
    lastCommands?: number
    order?: "asc" | "desc"
    includeRaw?: boolean
    permissionMode?: PcPermissionMode
    signal?: AbortSignal
  }): Promise<{
    ok: boolean
    terminalId: string
    target: TerminalTarget
    status: TerminalStatus
    cwd: string
    output: string
    offset: number
    hasMore: boolean
    totalCommands: number
    commands: TerminalCommandEntry[]
  }> {
    const settings = this.database.getSettings()
    const compact = settings.terminalCompactOutput !== false
    const maxLines = Math.max(10, Math.min(400, Number(params.maxLines || 160)))
    const maxChars =
      typeof params.maxChars === "number" && Number.isFinite(params.maxChars)
        ? Math.max(1000, Math.min(32_000, Math.floor(params.maxChars)))
        : 14_000
    const compactOpts = {
      maxLines,
      maxChars,
      filterPattern: params.filterPattern,
      filterCaseInsensitive: params.caseInsensitive,
      headLines: params.headLines,
      tailLines: params.tailLines,
    }
    const useCommandIndexMode =
      params.commandIndex !== undefined ||
      params.fromCommand !== undefined ||
      params.toCommand !== undefined ||
      params.lastCommands !== undefined ||
      params.order !== undefined

    const pcTerm = this.pcTerminals.get(params.terminalId)
    if (pcTerm && this.matchesScope(pcTerm.scopeKey, params.sessionId, params.projectId)) {
      const lastCmd = pcTerm.commands.length > 0 ? pcTerm.commands[pcTerm.commands.length - 1] : null
      const shouldPollPcLive = !useCommandIndexMode || pcTerm.info.status === "running" || lastCmd?.status === "running"
      let rawOut = ""

      if (shouldPollPcLive) {
        const fromOffset = useCommandIndexMode
          ? pcTerm.lastReadCursor
          : params.fromOffset !== undefined
            ? Math.max(0, params.fromOffset)
            : pcTerm.lastReadCursor
        const rpc = await this.pcBridge.requestAndExecutePcTool({
          userId: params.userId,
          actorUserId: params.actorUserId ?? pcTerm.actorUserId,
          isAdmin: params.isAdmin ?? pcTerm.isAdmin,
          targetClientId: pcTerm.pcClientId,
          sessionId: params.sessionId,
          runId: "terminal",
          toolCallId: generateId("pcrd"),
          toolName: "pc_terminal_read",
          args: { terminalId: pcTerm.remoteTerminalId, fromOffset },
          reason: `Read output from PC terminal '${pcTerm.info.name}'`,
          permissionMode: params.permissionMode || "ask_smart",
          signal: params.signal,
        })
        if (!rpc.ok) {
          if (!useCommandIndexMode) {
            throw new Error(rpc.error || "Failed to read PC terminal output")
          }
        } else {
          const d = (rpc.data || {}) as {
            status?: TerminalStatus
            cwd?: string
            output?: string
            activeOutput?: string
            offset?: number
          }
          rawOut = String(d.output || "")
          if (d.status) pcTerm.info.status = d.status
          if (d.cwd) pcTerm.info.cwd = d.cwd
          if (typeof d.offset === "number") {
            pcTerm.lastReadCursor = d.offset
            pcTerm.info.bufferLength = Math.max(pcTerm.info.bufferLength, d.offset)
          }
          if (lastCmd && lastCmd.status === "running") {
            if (typeof d.activeOutput === "string") {
              // Authoritative slice from command's startOffset on PC — never duplicates on fromOffset=0 UI polls!
              lastCmd.rawOutput = d.activeOutput.slice(-MAX_COMMAND_RAW_CHARS)
              lastCmd.output = compact ? compactTerminalOutput(lastCmd.rawOutput, { maxLines }) : lastCmd.rawOutput
            } else if (rawOut && fromOffset > 0) {
              lastCmd.rawOutput = `${lastCmd.rawOutput}${rawOut}`.slice(-MAX_COMMAND_RAW_CHARS)
              lastCmd.output = compact ? compactTerminalOutput(lastCmd.rawOutput, { maxLines }) : lastCmd.rawOutput
            }
            if (d.status && d.status !== "running") {
              lastCmd.status = d.status === "closed" ? "error" : "done"
              lastCmd.finishedAt = new Date().toISOString()
              lastCmd.cwdAfter = pcTerm.info.cwd
            }
          }
        }
      }

      if (useCommandIndexMode) {
        const selected = this.selectCommands(pcTerm.commands, params)
        return {
          ok: true,
          terminalId: params.terminalId,
          target: "pc",
          status: pcTerm.info.status,
          cwd: pcTerm.info.cwd,
          output: this.formatCommandsForAgent(selected, compactOpts),
          offset: pcTerm.lastReadCursor,
          hasMore: false,
          totalCommands: pcTerm.info.commandCount,
          commands: this.serializeCommands(selected, { includeRaw: params.includeRaw }),
        }
      }

      return {
        ok: true,
        terminalId: params.terminalId,
        target: pcTerm.info.target,
        status: pcTerm.info.status,
        cwd: pcTerm.info.cwd,
        output: params.includeRaw
          ? rawOut
          : compact || params.filterPattern || params.headLines || params.tailLines
            ? compactTerminalOutput(rawOut, compactOpts)
            : rawOut,
        offset: pcTerm.lastReadCursor,
        hasMore: false,
        totalCommands: pcTerm.info.commandCount,
        // For UI (`includeRaw: true`) ALWAYS return the full structured command history so entered
        // commands, prompts, exit codes & colors are shown identically for both PC and Sandbox terminals.
        // For agent incremental `from_offset` streaming reads (`!includeRaw`), omit history to save tokens.
        commands: params.includeRaw
          ? this.serializeCommands(pcTerm.commands, { includeRaw: true })
          : params.fromOffset !== undefined
            ? []
            : this.serializeCommands(pcTerm.commands.slice(-5), { includeRaw: false }),
      }
    }

    const sb = this.sandboxTerminals.get(params.terminalId)
    if (!sb || !this.matchesScope(sb.scopeKey, params.sessionId, params.projectId)) {
      throw new Error(`Terminal not found: ${params.terminalId}`)
    }
    if (useCommandIndexMode) {
      const selected = this.selectCommands(sb.commands, params)
      return {
        ok: true,
        terminalId: params.terminalId,
        target: sb.info.target,
        status: sb.info.status,
        cwd: sb.info.cwd,
        output: this.formatCommandsForAgent(selected, compactOpts),
        offset: sb.buffer.length,
        hasMore: false,
        totalCommands: sb.info.commandCount,
        commands: this.serializeCommands(selected, { includeRaw: params.includeRaw }),
      }
    }

    const cursor = params.fromOffset !== undefined ? Math.max(0, params.fromOffset) : sb.lastReadCursor
    const delta = sb.buffer.slice(cursor)
    sb.lastReadCursor = sb.buffer.length
    return {
      ok: true,
      terminalId: params.terminalId,
      target: "sandbox",
      status: sb.info.status,
      cwd: sb.info.cwd,
      output: params.includeRaw
        ? delta
        : compact || params.filterPattern || params.headLines || params.tailLines
          ? compactTerminalOutput(delta, compactOpts)
          : delta,
      offset: sb.lastReadCursor,
      hasMore: false,
      totalCommands: sb.info.commandCount,
      commands: this.serializeCommands(sb.commands, { includeRaw: params.includeRaw }),
    }
  }

  async writeTerminal(params: {
    sessionId: string
    projectId?: string | null
    userId: string
    actorUserId?: string
    isAdmin?: boolean
    terminalId: string
    input?: string
    interrupt?: boolean
    permissionMode?: PcPermissionMode
    signal?: AbortSignal
  }): Promise<{ ok: boolean; terminalId: string; status: TerminalStatus }> {
    const pcTerm = this.pcTerminals.get(params.terminalId)
    if (pcTerm && this.matchesScope(pcTerm.scopeKey, params.sessionId, params.projectId)) {
      const rpc = await this.pcBridge.requestAndExecutePcTool({
        userId: params.userId,
        actorUserId: params.actorUserId ?? pcTerm.actorUserId,
        isAdmin: params.isAdmin ?? pcTerm.isAdmin,
        targetClientId: pcTerm.pcClientId,
        sessionId: params.sessionId,
        runId: "terminal",
        toolCallId: generateId("pcwr"),
        toolName: "pc_terminal_write",
        args: {
          terminalId: pcTerm.remoteTerminalId,
          input: params.input || "",
          interrupt: Boolean(params.interrupt),
        },
        reason: params.interrupt
          ? `Send Ctrl+C to PC terminal '${pcTerm.info.name}'`
          : `Send stdin to PC terminal '${pcTerm.info.name}'`,
        permissionMode: params.permissionMode || "ask_always",
        signal: params.signal,
      })
      if (!rpc.ok) throw new Error(rpc.error || "Failed to write to PC terminal")
      if (params.interrupt) pcTerm.info.status = "idle"
      this.emitUpdate(params.userId, params.sessionId, "input", { ...pcTerm.info })
      return { ok: true, terminalId: params.terminalId, status: pcTerm.info.status }
    }

    const sb = this.sandboxTerminals.get(params.terminalId)
    if (!sb || !this.matchesScope(sb.scopeKey, params.sessionId, params.projectId)) {
      throw new Error(`Terminal not found: ${params.terminalId}`)
    }
    if (!sb.child || sb.info.status === "closed") {
      throw new Error(`Terminal '${params.terminalId}' is closed`)
    }
    if (params.interrupt) {
      if (sb.info.target === "ssh") {
        // Sending SIGINT to local `ssh -T` kills the SSH session itself; send ETX (\x03) over stdin instead
        try {
          if (sb.child.stdin?.writable) sb.child.stdin.write("\x03")
        } catch {
          // ignore
        }
      } else {
        this.interruptChild(sb)
      }
      if (sb.activeSentinel) {
        const w = sb.activeSentinel
        sb.activeSentinel = null
        if (w.commandEntry.index > 0) {
          w.commandEntry.status = "interrupted"
          w.commandEntry.exitCode = 130
          w.commandEntry.finishedAt = new Date().toISOString()
          w.commandEntry.durationMs = Math.max(
            0,
            Date.parse(w.commandEntry.finishedAt) - Date.parse(w.commandEntry.startedAt)
          )
        }
        w.resolve({ exitCode: 130, cwd: sb.info.cwd })
      }
      sb.info.status = "idle"
      this.notifySandboxCompletion(sb)
    } else if (typeof params.input === "string" && sb.child.stdin?.writable) {
      const settings = this.database.getSettings()
      if (sb.info.target === "sandbox" && settings.sandboxStrictIsolation !== false && params.input.trim()) {
        const currentDepth = computeSandboxSubdirDepth(sb.visibleRoot, sb.info.cwd)
        const check = validateSandboxCommand(params.input, sb.workspaceReal, {
          currentSubdirDepth: currentDepth,
          insideBwrap: sb.visibleRoot === "/workspace",
        })
        if (!check.allowed) {
          throw new Error(check.reason || "Input blocked by sandbox isolation")
        }
      }
      sb.child.stdin.write(params.input)
    }
    sb.info.updatedAt = new Date().toISOString()
    this.emitUpdate(params.userId, params.sessionId, "input", { ...sb.info })
    return { ok: true, terminalId: params.terminalId, status: sb.info.status }
  }

  private stopPcBackgroundWatch(terminalId: string): void {
    const existing = this.pcBackgroundWatchers.get(terminalId)
    if (existing) {
      clearTimeout(existing)
      this.pcBackgroundWatchers.delete(terminalId)
    }
  }

  private startPcBackgroundWatch(
    pcTerm: PcTerminalRecord,
    ctx: {
      sessionId: string
      projectId?: string | null
      userId: string
      actorUserId?: string
      isAdmin?: boolean
    }
  ): void {
    const termId = pcTerm.info.id
    this.stopPcBackgroundWatch(termId)
    const startedAtMs = Date.now()
    const maxWatchMs = 20 * 60 * 1000
    let delayMs = 1500
    let consecutiveErrors = 0

    const tick = async () => {
      this.pcBackgroundWatchers.delete(termId)
      const current = this.pcTerminals.get(termId)
      if (!current || current.info.status !== "running") return
      if (Date.now() - startedAtMs > maxWatchMs) return
      try {
        await this.readTerminal({
          sessionId: ctx.sessionId,
          projectId: ctx.projectId,
          userId: ctx.userId,
          actorUserId: ctx.actorUserId,
          isAdmin: ctx.isAdmin,
          terminalId: termId,
          fromOffset: current.lastReadCursor,
          permissionMode: "full_access",
        })
        consecutiveErrors = 0
      } catch {
        consecutiveErrors++
        if (consecutiveErrors >= 5) return
      }
      const after = this.pcTerminals.get(termId)
      if (!after || after.info.status !== "running") return
      delayMs = Math.min(4000, Math.round(delayMs * 1.25))
      const timer = setTimeout(() => {
        tick().catch(() => {})
      }, delayMs)
      timer.unref?.()
      this.pcBackgroundWatchers.set(termId, timer)
    }

    const timer = setTimeout(() => {
      tick().catch(() => {})
    }, delayMs)
    timer.unref?.()
    this.pcBackgroundWatchers.set(termId, timer)
  }

  async closeTerminal(params: {
    sessionId: string
    projectId?: string | null
    userId: string
    actorUserId?: string
    isAdmin?: boolean
    terminalId: string
  }): Promise<{ ok: boolean; terminalId: string }> {
    this.stopPcBackgroundWatch(params.terminalId)
    const pcTerm = this.pcTerminals.get(params.terminalId)
    if (pcTerm && this.matchesScope(pcTerm.scopeKey, params.sessionId, params.projectId)) {
      this.pcTerminals.delete(params.terminalId)
      try {
        await this.pcBridge.requestAndExecutePcTool({
          userId: params.userId,
          actorUserId: params.actorUserId ?? pcTerm.actorUserId,
          isAdmin: params.isAdmin ?? pcTerm.isAdmin,
          targetClientId: pcTerm.pcClientId,
          sessionId: params.sessionId,
          runId: "terminal",
          toolCallId: generateId("pccl"),
          toolName: "pc_terminal_close",
          args: { terminalId: pcTerm.remoteTerminalId },
          reason: `Close PC terminal '${pcTerm.info.name}'`,
          permissionMode: "full_access",
        })
      } catch {
        // non-fatal if PC offline
      }
      pcTerm.info.status = "closed"
      this.emitUpdate(params.userId, params.sessionId, "closed", { ...pcTerm.info })
      return { ok: true, terminalId: params.terminalId }
    }

    const sb = this.sandboxTerminals.get(params.terminalId)
    if (!sb || !this.matchesScope(sb.scopeKey, params.sessionId, params.projectId)) {
      return { ok: false, terminalId: params.terminalId }
    }
    this.killSandboxTerminal(sb)
    this.sandboxTerminals.delete(params.terminalId)
    sb.info.status = "closed"
    this.emitUpdate(params.userId, params.sessionId, "closed", { ...sb.info })
    return { ok: true, terminalId: params.terminalId }
  }

  async closeAllForSession(sessionId: string, userId?: string, projectId?: string | null): Promise<void> {
    const list = this.listForSession(sessionId, projectId)
    for (const t of list) {
      await this.closeTerminal({
        sessionId,
        projectId,
        userId: userId || this.sandboxTerminals.get(t.id)?.userId || this.pcTerminals.get(t.id)?.userId || "admin",
        terminalId: t.id,
      }).catch(() => {})
    }
  }

  async closeAllForProject(projectId: string, userId?: string): Promise<void> {
    if (!projectId) return
    const scopeKey = TerminalManager.resolveScopeKey("", projectId)
    const ids: Array<{ id: string; sessionId: string; userId: string }> = []
    for (const [id, st] of this.sandboxTerminals.entries()) {
      if (st.scopeKey === scopeKey) ids.push({ id, sessionId: st.info.sessionId, userId: st.userId })
    }
    for (const [id, pc] of this.pcTerminals.entries()) {
      if (pc.scopeKey === scopeKey) ids.push({ id, sessionId: pc.info.sessionId, userId: pc.userId })
    }
    for (const item of ids) {
      await this.closeTerminal({
        sessionId: item.sessionId,
        projectId,
        userId: userId || item.userId || "admin",
        terminalId: item.id,
      }).catch(() => {})
    }
  }

  shutdownAll(): void {
    for (const sb of this.sandboxTerminals.values()) {
      this.killSandboxTerminal(sb)
    }
    this.sandboxTerminals.clear()
    this.pcTerminals.clear()
  }

  private interruptChild(sb: SandboxTerminalState): void {
    const child = sb.child
    if (!child) return
    try {
      if (process.platform !== "win32" && typeof child.pid === "number") {
        const pid = child.pid
        // Non-blocking child-tree interrupt so busy event loops never stall on pkill
        execFile("pkill", ["-INT", "-P", String(pid)], { timeout: 1000 }, (err) => {
          if (err) {
            try {
              process.kill(-pid, "SIGINT")
            } catch {
              // ignore
            }
          }
        })
      } else {
        child.kill("SIGINT")
      }
    } catch {
      try {
        child.kill("SIGINT")
      } catch {
        // ignore
      }
    }
  }

  async waitForTerminals(params: {
    sessionId: string
    projectId?: string | null
    userId: string
    actorUserId?: string
    isAdmin?: boolean
    terminalIds: string[]
    mode?: "any" | "all"
    timeoutMs?: number
    maxChars?: number
    tailLines?: number
    filterPattern?: string
    caseInsensitive?: boolean
    permissionMode?: PcPermissionMode
    signal?: AbortSignal
  }): Promise<{
    ok: boolean
    mode: "any" | "all"
    timedOut: boolean
    aborted?: boolean
    waitedMs: number
    completedIds: string[]
    stillRunningIds: string[]
    missingIds: string[]
    results: Array<{
      terminalId: string
      name: string
      target: TerminalTarget
      status: TerminalStatus
      command: string
      commandIndex: number
      exitCode: number | null
      durationMs: number | null
      cwd: string
      output: string
      offset: number
    }>
  }> {
    const startedAt = Date.now()
    const mode: "any" | "all" = params.mode === "all" ? "all" : "any"
    const timeoutMs = Math.max(1_000, Math.min(600_000, Number(params.timeoutMs || 60_000)))
    const maxChars =
      typeof params.maxChars === "number" && Number.isFinite(params.maxChars)
        ? Math.max(1000, Math.min(32_000, Math.floor(params.maxChars)))
        : 10_000
    const compactOpts = {
      maxChars,
      tailLines: params.tailLines,
      filterPattern: params.filterPattern,
      filterCaseInsensitive: params.caseInsensitive,
    }
    const uniqueIds = Array.from(
      new Set(params.terminalIds.map((item) => String(item || "").trim()).filter(Boolean))
    )
    const missingIds: string[] = []
    const validIds: string[] = []
    for (const termId of uniqueIds) {
      const info = this.getInfo(params.sessionId, termId, params.projectId)
      if (!info) missingIds.push(termId)
      else validIds.push(termId)
    }

    const isRunning = (termId: string): boolean => {
      const sb = this.sandboxTerminals.get(termId)
      if (sb && this.matchesScope(sb.scopeKey, params.sessionId, params.projectId)) {
        return sb.info.status === "running" || Boolean(sb.activeSentinel)
      }
      const pc = this.pcTerminals.get(termId)
      if (pc && this.matchesScope(pc.scopeKey, params.sessionId, params.projectId)) {
        return pc.info.status === "running"
      }
      return false
    }

    const pollPcTerminal = async (termId: string): Promise<void> => {
      const pc = this.pcTerminals.get(termId)
      if (!pc || !this.matchesScope(pc.scopeKey, params.sessionId, params.projectId)) return
      if (pc.info.status !== "running") return
      try {
        await this.readTerminal({
          sessionId: params.sessionId,
          projectId: params.projectId,
          userId: params.userId,
          actorUserId: params.actorUserId,
          isAdmin: params.isAdmin,
          terminalId: termId,
          fromOffset: pc.lastReadCursor,
          permissionMode: params.permissionMode || "ask_smart",
          signal: params.signal,
        })
      } catch {
        // transient PC read error while waiting; retry on next poll tick
      }
    }

    const checkConditionMet = (): boolean => {
      if (validIds.length === 0) return true
      const doneCount = validIds.filter((termId) => !isRunning(termId)).length
      return mode === "all" ? doneCount === validIds.length : doneCount > 0
    }

    // Immediate PC poll if any target is currently marked running on PC
    const pcTargetIds = validIds.filter((termId) => this.pcTerminals.has(termId))
    if (pcTargetIds.length > 0 && !checkConditionMet()) {
      await Promise.all(pcTargetIds.map((termId) => pollPcTerminal(termId)))
    }

    let timedOut = false
    let aborted = false
    if (!checkConditionMet()) {
      await new Promise<void>((resolveWait) => {
        let settled = false
        let pcPollTimer: ReturnType<typeof setTimeout> | null = null
        let pcPollDelay = 600
        const unsubscribers: Array<() => void> = []

        const finish = (opts?: { timedOut?: boolean; aborted?: boolean }) => {
          if (settled) return
          settled = true
          clearTimeout(deadlineTimer)
          if (pcPollTimer) clearTimeout(pcPollTimer)
          params.signal?.removeEventListener("abort", onAbort)
          for (const unsub of unsubscribers) unsub()
          if (opts?.timedOut) timedOut = true
          if (opts?.aborted) aborted = true
          resolveWait()
        }

        const onStateChange = () => {
          if (checkConditionMet()) {
            finish()
          }
        }

        const onAbort = () => finish({ aborted: true })
        if (params.signal?.aborted) {
          onAbort()
          return
        }
        params.signal?.addEventListener("abort", onAbort, { once: true })

        const deadlineTimer = setTimeout(() => finish({ timedOut: true }), timeoutMs)

        for (const termId of validIds) {
          const sb = this.sandboxTerminals.get(termId)
          if (sb && this.matchesScope(sb.scopeKey, params.sessionId, params.projectId)) {
            sb.completionWaiters.add(onStateChange)
            unsubscribers.push(() => sb.completionWaiters.delete(onStateChange))
          }
        }

        const schedulePcPoll = () => {
          if (settled) return
          const runningPcIds = pcTargetIds.filter((termId) => isRunning(termId))
          if (runningPcIds.length === 0) {
            onStateChange()
            return
          }
          pcPollTimer = setTimeout(async () => {
            if (settled) return
            await Promise.all(runningPcIds.map((termId) => pollPcTerminal(termId)))
            if (checkConditionMet()) {
              finish()
              return
            }
            pcPollDelay = Math.min(1500, pcPollDelay + 150)
            schedulePcPoll()
          }, pcPollDelay)
        }
        if (pcTargetIds.length > 0) {
          schedulePcPoll()
        }
      })
    }

    const completedIds: string[] = []
    const stillRunningIds: string[] = []
    const results: Array<{
      terminalId: string
      name: string
      target: TerminalTarget
      status: TerminalStatus
      command: string
      commandIndex: number
      exitCode: number | null
      durationMs: number | null
      cwd: string
      output: string
      offset: number
    }> = []

    for (const termId of validIds) {
      const runningNow = isRunning(termId)
      if (runningNow) stillRunningIds.push(termId)
      else completedIds.push(termId)

      const sb = this.sandboxTerminals.get(termId)
      if (sb && this.matchesScope(sb.scopeKey, params.sessionId, params.projectId)) {
        const lastCmd = sb.commands.length > 0 ? sb.commands[sb.commands.length - 1] : null
        const rawOut = lastCmd
          ? this.redact(params.actorUserId || params.userId, lastCmd.rawOutput || lastCmd.output || "")
          : ""
        sb.lastReadCursor = sb.buffer.length
        results.push({
          terminalId: termId,
          name: sb.info.name,
          target: sb.info.target,
          status: sb.info.status,
          command: lastCmd?.command || sb.info.lastCommand || "",
          commandIndex: lastCmd?.index || sb.info.commandCount,
          exitCode: lastCmd ? lastCmd.exitCode : sb.info.lastExitCode,
          durationMs: lastCmd?.durationMs ?? null,
          cwd: sb.info.cwd,
          output: compactTerminalOutput(rawOut, compactOpts),
          offset: sb.lastReadCursor,
        })
        continue
      }

      const pc = this.pcTerminals.get(termId)
      if (pc && this.matchesScope(pc.scopeKey, params.sessionId, params.projectId)) {
        const lastCmd = pc.commands.length > 0 ? pc.commands[pc.commands.length - 1] : null
        const rawOut = lastCmd
          ? this.redact(params.actorUserId || params.userId, lastCmd.rawOutput || lastCmd.output || "")
          : ""
        results.push({
          terminalId: termId,
          name: pc.info.name,
          target: pc.info.target,
          status: pc.info.status,
          command: lastCmd?.command || pc.info.lastCommand || "",
          commandIndex: lastCmd?.index || pc.info.commandCount,
          exitCode: lastCmd ? lastCmd.exitCode : pc.info.lastExitCode,
          durationMs: lastCmd?.durationMs ?? null,
          cwd: pc.info.cwd,
          output: compactTerminalOutput(rawOut, compactOpts),
          offset: pc.lastReadCursor,
        })
      }
    }

    return {
      ok: true,
      mode,
      timedOut,
      ...(aborted ? { aborted: true } : {}),
      waitedMs: Date.now() - startedAt,
      completedIds,
      stillRunningIds,
      missingIds,
      results,
    }
  }

  private killSandboxTerminal(sb: SandboxTerminalState): void {
    const child = sb.child
    sb.child = null
    if (sb.ephemeralTempDir) {
      try {
        rmSync(sb.ephemeralTempDir, { recursive: true, force: true })
      } catch {
        // ignore
      }
      sb.ephemeralTempDir = null
    }
    if (sb.activeSentinel) {
      const w = sb.activeSentinel
      sb.activeSentinel = null
      w.resolve({ exitCode: 130, cwd: sb.info.cwd })
    }
    this.notifySandboxCompletion(sb)
    if (!child) return
    try {
      if (process.platform !== "win32" && typeof child.pid === "number") {
        process.kill(-child.pid, "SIGTERM")
      } else {
        child.kill("SIGTERM")
      }
    } catch {
      try {
        child.kill("SIGKILL")
      } catch {
        // ignore
      }
    }
  }
}
