import { execFile, spawn, spawnSync, type ChildProcess } from "node:child_process"
import { existsSync, mkdirSync, realpathSync } from "node:fs"
import { resolve } from "node:path"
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

export type TerminalTarget = "sandbox" | "pc"
export type TerminalStatus = "idle" | "running" | "closed"
export type TerminalCommandSource = "agent" | "user"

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
  isolationMode: SandboxIsolationMode | "pc_bridge"
  pcClientId?: string
  pcHostname?: string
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
}

interface PcTerminalRecord {
  info: TerminalInfo
  scopeKey: string
  userId: string
  actorUserId?: string
  isAdmin?: boolean
  pcClientId?: string
  pcHostname?: string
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
    projectId?: string | null
  ): TerminalInfo | null {
    const cleanPc = (preferredPcId || "").trim().toLowerCase()
    const list = this.listForSession(sessionId, projectId).filter((t) => {
      if (t.target !== target || t.status === "closed") return false
      if (target === "pc" && cleanPc) {
        const idMatch = (t.pcClientId || "").toLowerCase() === cleanPc
        const hostMatch = (t.pcHostname || "").toLowerCase() === cleanPc
        return idMatch || hostMatch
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
    const waitMs = Math.max(300, Math.min(180_000, Number(params.waitMs || 15_000)))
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
          args: { terminalId: pcTerm.remoteTerminalId, cwd: pcTerm.info.cwd || "" },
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
          target: "pc",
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
      }
      pcTerm.info.updatedAt = finishedAt
      this.emitUpdate(params.userId, params.sessionId, pcTerm.info.status, { ...pcTerm.info })
      return {
        ok: true,
        terminalId: params.terminalId,
        target: "pc",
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
    if (settings.sandboxStrictIsolation !== false) {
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
      target: "sandbox",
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
            offset?: number
          }
          rawOut = String(d.output || "")
          if (d.status) pcTerm.info.status = d.status
          if (d.cwd) pcTerm.info.cwd = d.cwd
          if (typeof d.offset === "number") pcTerm.lastReadCursor = d.offset
          if (lastCmd && lastCmd.status === "running") {
            if (rawOut) {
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
        target: "pc",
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
        // Avoid dumping entire command history (70KB+) on incremental `from_offset` streaming reads
        commands:
          params.fromOffset !== undefined
            ? []
            : this.serializeCommands(pcTerm.commands.slice(-5), { includeRaw: params.includeRaw }),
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
        target: "sandbox",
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
      this.interruptChild(sb)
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
    } else if (typeof params.input === "string" && sb.child.stdin?.writable) {
      const settings = this.database.getSettings()
      if (settings.sandboxStrictIsolation !== false && params.input.trim()) {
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

  async closeTerminal(params: {
    sessionId: string
    projectId?: string | null
    userId: string
    actorUserId?: string
    isAdmin?: boolean
    terminalId: string
  }): Promise<{ ok: boolean; terminalId: string }> {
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

  private killSandboxTerminal(sb: SandboxTerminalState): void {
    const child = sb.child
    sb.child = null
    if (sb.activeSentinel) {
      const w = sb.activeSentinel
      sb.activeSentinel = null
      w.resolve({ exitCode: 130, cwd: sb.info.cwd })
    }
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
