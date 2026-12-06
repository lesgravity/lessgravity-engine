import { spawn, spawnSync, type ChildProcess } from "node:child_process"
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
  resolveStrictSandboxPath,
  validateSandboxCommand,
} from "./sandbox-jail.js"

export type TerminalTarget = "sandbox" | "pc"
export type TerminalStatus = "idle" | "running" | "closed"

export interface TerminalInfo {
  id: string
  sessionId: string
  name: string
  target: TerminalTarget
  cwd: string
  status: TerminalStatus
  isolationMode: "bwrap" | "restricted_shell" | "pc_bridge"
  lastCommand: string
  lastExitCode: number | null
  bufferLength: number
  createdAt: string
  updatedAt: string
}

interface SandboxTerminalState {
  info: TerminalInfo
  userId: string
  workspaceReal: string
  visibleRoot: string
  child: ChildProcess | null
  buffer: string
  /** Cursor tracking what the agent has already read so incremental reads never repeat old output. */
  lastReadCursor: number
  /** Active sentinel waiter if a command is currently executing. */
  activeSentinel: {
    token: string
    startOffset: number
    resolve: (res: { exitCode: number; cwd: string }) => void
  } | null
}

interface PcTerminalRecord {
  info: TerminalInfo
  userId: string
  remoteTerminalId: string
  lastReadCursor: number
  cachedOutput: string
}

const MAX_BUFFER_CHARS = 256_000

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

  constructor(
    private readonly database: EngineDatabase,
    private readonly pcBridge: PcBridgeHub,
    private readonly bus: EventBus
  ) {}

  listForSession(sessionId: string): TerminalInfo[] {
    const out: TerminalInfo[] = []
    for (const st of this.sandboxTerminals.values()) {
      if (st.info.sessionId === sessionId) out.push({ ...st.info })
    }
    for (const pc of this.pcTerminals.values()) {
      if (pc.info.sessionId === sessionId) out.push({ ...pc.info })
    }
    return out.sort((a, b) => a.createdAt.localeCompare(b.createdAt))
  }

  getInfo(sessionId: string, terminalId: string): TerminalInfo | null {
    const sb = this.sandboxTerminals.get(terminalId)
    if (sb && sb.info.sessionId === sessionId) return { ...sb.info }
    const pc = this.pcTerminals.get(terminalId)
    if (pc && pc.info.sessionId === sessionId) return { ...pc.info }
    return null
  }

  private countActiveForSession(sessionId: string): number {
    return this.listForSession(sessionId).filter((t) => t.status !== "closed").length
  }

  private emitUpdate(userId: string, sessionId: string, action: string, terminal: TerminalInfo): void {
    this.bus.publish({
      type: "session.terminal",
      userId,
      sessionId,
      payload: {
        action,
        terminal,
        terminals: this.listForSession(sessionId),
      },
    })
  }

  async openTerminal(params: {
    sessionId: string
    userId: string
    sandboxPath: string
    target: TerminalTarget
    name?: string
    cwd?: string
    runId?: string
    toolCallId?: string
    permissionMode?: PcPermissionMode
    reason?: string
    signal?: AbortSignal
  }): Promise<TerminalInfo> {
    const settings = this.database.getSettings()
    const limit = Math.max(1, Math.min(20, Number(settings.maxTerminalsPerSession || 8)))
    if (this.countActiveForSession(params.sessionId) >= limit) {
      throw new Error(
        `Достигнут лимит активных терминалов в сессии (${limit}). Закройте ненужный терминал через terminal_close.`
      )
    }

    const terminalId = generateId("term")
    const now = new Date().toISOString()
    const existingCount = this.listForSession(params.sessionId).length
    const cleanName = (params.name || "").trim().slice(0, 48) || `${params.target}-${existingCount + 1}`

    if (params.target === "pc") {
      const rpc = await this.pcBridge.requestAndExecutePcTool({
        userId: params.userId,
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
        name: cleanName,
        target: "pc",
        cwd: String(data.cwd || params.cwd || "~"),
        status: "idle",
        isolationMode: "pc_bridge",
        lastCommand: "",
        lastExitCode: null,
        bufferLength: 0,
        createdAt: now,
        updatedAt: now,
      }
      this.pcTerminals.set(terminalId, {
        info,
        userId: params.userId,
        remoteTerminalId: String(data.terminalId || terminalId),
        lastReadCursor: 0,
        cachedOutput: "",
      })
      this.emitUpdate(params.userId, params.sessionId, "opened", info)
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

    const plan = buildJailedTerminalSpawn(workspaceReal, {
      strictIsolation: settings.sandboxStrictIsolation !== false,
    })

    const isWin = process.platform === "win32"
    const child = spawn(plan.command, plan.args, {
      cwd: plan.cwd,
      detached: !isWin,
      stdio: ["pipe", "pipe", "pipe"],
      env: plan.env,
    })

    const initialCwd = initialSubDir
      ? resolve(plan.visibleWorkspaceDir, initialSubDir)
      : plan.visibleWorkspaceDir

    const info: TerminalInfo = {
      id: terminalId,
      sessionId: params.sessionId,
      name: cleanName,
      target: "sandbox",
      cwd: initialCwd,
      status: "idle",
      isolationMode: plan.mode,
      lastCommand: "",
      lastExitCode: null,
      bufferLength: 0,
      createdAt: now,
      updatedAt: now,
    }

    const state: SandboxTerminalState = {
      info,
      userId: params.userId,
      workspaceReal,
      visibleRoot: plan.visibleWorkspaceDir,
      child,
      buffer: "",
      lastReadCursor: 0,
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

      // Detect sentinel completion marker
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
          waiter.resolve({ exitCode: state.info.lastExitCode, cwd: nextCwd })
        }
      }
    }

    child.stdout?.on("data", appendOutput)
    child.stderr?.on("data", appendOutput)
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
      const preamble = buildJailedBashPreamble(plan.visibleWorkspaceDir)
      const cdInit = initialSubDir
        ? `cd -- '${initialSubDir.replace(/'/g, "'\\''")}'`
        : ""
      await new Promise<void>((resolveInit) => {
        const timer = setTimeout(() => {
          state.activeSentinel = null
          resolveInit()
        }, 3000)
        state.activeSentinel = {
          token: initToken,
          startOffset: 0,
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

  async execInTerminal(params: {
    sessionId: string
    userId: string
    terminalId: string
    command: string
    waitMs?: number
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
    exitCode: number | null
    cwd: string
    output: string
    offset: number
    truncated?: boolean
    error?: string
  }> {
    const settings = this.database.getSettings()
    const compact = settings.terminalCompactOutput !== false
    const maxChars = Math.max(4000, Math.min(64_000, (settings.sandboxMaxOutputKb || 128) * 512))
    const waitMs = Math.max(300, Math.min(180_000, Number(params.waitMs || 15_000)))

    // 1. PC Terminal via PC Bridge
    const pcTerm = this.pcTerminals.get(params.terminalId)
    if (pcTerm && pcTerm.info.sessionId === params.sessionId) {
      if (pcTerm.info.status === "closed") {
        throw new Error(`Terminal '${params.terminalId}' is closed`)
      }
      pcTerm.info.status = "running"
      pcTerm.info.lastCommand = params.command
      pcTerm.info.updatedAt = new Date().toISOString()
      this.emitUpdate(params.userId, params.sessionId, "running", { ...pcTerm.info })

      const rpc = await this.pcBridge.requestAndExecutePcTool({
        userId: params.userId,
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

      if (!rpc.ok) {
        pcTerm.info.status = "idle"
        this.emitUpdate(params.userId, params.sessionId, "idle", { ...pcTerm.info })
        return {
          ok: false,
          terminalId: params.terminalId,
          target: "pc",
          status: pcTerm.info.status,
          exitCode: null,
          cwd: pcTerm.info.cwd,
          output: "",
          offset: pcTerm.lastReadCursor,
          error: rpc.error || "PC terminal command failed",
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
      const out = compact ? compactTerminalOutput(rawOut, { maxChars }) : rawOut.slice(-maxChars)
      pcTerm.info.status = d.status || "idle"
      pcTerm.info.lastExitCode = d.exitCode ?? null
      if (d.cwd) pcTerm.info.cwd = d.cwd
      if (typeof d.offset === "number") pcTerm.lastReadCursor = d.offset
      if (rawOut) {
        pcTerm.cachedOutput = `${pcTerm.cachedOutput}${rawOut}`.slice(-MAX_BUFFER_CHARS)
        pcTerm.info.bufferLength = pcTerm.cachedOutput.length
      }
      pcTerm.info.updatedAt = new Date().toISOString()
      this.emitUpdate(params.userId, params.sessionId, pcTerm.info.status, { ...pcTerm.info })
      return {
        ok: true,
        terminalId: params.terminalId,
        target: "pc",
        status: pcTerm.info.status,
        exitCode: pcTerm.info.lastExitCode,
        cwd: pcTerm.info.cwd,
        output: out,
        offset: pcTerm.lastReadCursor,
      }
    }

    // 2. Sandbox Jailed Terminal
    const sb = this.sandboxTerminals.get(params.terminalId)
    if (!sb || sb.info.sessionId !== params.sessionId) {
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

    if (settings.sandboxStrictIsolation !== false) {
      const check = validateSandboxCommand(params.command, sb.workspaceReal)
      if (!check.allowed) {
        return {
          ok: false,
          terminalId: params.terminalId,
          target: "sandbox",
          status: sb.info.status,
          exitCode: 126,
          cwd: sb.info.cwd,
          output: "",
          offset: sb.buffer.length,
          error: check.reason || "Command blocked by sandbox isolation",
        }
      }
    }

    const sentinel: {
      token: string
      startOffset: number
      resolve: (res: { exitCode: number; cwd: string }) => void
    } = {
      token: `__LG_DONE_${generateId("cmd")}__`,
      startOffset: sb.buffer.length,
      resolve: () => {},
    }
    const token = sentinel.token
    sb.info.status = "running"
    sb.info.lastCommand = params.command
    sb.info.updatedAt = new Date().toISOString()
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
    const rawDelta = sb.buffer.slice(Math.max(0, sentinel.startOffset))
    sb.lastReadCursor = sb.buffer.length
    const formatted = compact ? compactTerminalOutput(rawDelta, { maxChars }) : rawDelta.slice(-maxChars)
    this.emitUpdate(params.userId, params.sessionId, sb.info.status, { ...sb.info })

    return {
      ok: true,
      terminalId: params.terminalId,
      target: "sandbox",
      status: completed.finished ? "idle" : sb.info.status,
      exitCode: completed.exitCode,
      cwd: completed.cwd,
      output: formatted,
      offset: sb.lastReadCursor,
      ...(rawDelta.length > formatted.length + 256 ? { truncated: true } : {}),
    }
  }

  async readTerminal(params: {
    sessionId: string
    userId: string
    terminalId: string
    fromOffset?: number
    maxLines?: number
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
  }> {
    const settings = this.database.getSettings()
    const compact = settings.terminalCompactOutput !== false
    const maxLines = Math.max(20, Math.min(400, Number(params.maxLines || 160)))

    const pcTerm = this.pcTerminals.get(params.terminalId)
    if (pcTerm && pcTerm.info.sessionId === params.sessionId) {
      const fromOffset = params.fromOffset !== undefined ? Math.max(0, params.fromOffset) : pcTerm.lastReadCursor
      const rpc = await this.pcBridge.requestAndExecutePcTool({
        userId: params.userId,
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
        throw new Error(rpc.error || "Failed to read PC terminal output")
      }
      const d = (rpc.data || {}) as {
        status?: TerminalStatus
        cwd?: string
        output?: string
        offset?: number
      }
      const rawOut = String(d.output || "")
      if (d.status) pcTerm.info.status = d.status
      if (d.cwd) pcTerm.info.cwd = d.cwd
      if (typeof d.offset === "number") pcTerm.lastReadCursor = d.offset
      return {
        ok: true,
        terminalId: params.terminalId,
        target: "pc",
        status: pcTerm.info.status,
        cwd: pcTerm.info.cwd,
        output: compact ? compactTerminalOutput(rawOut, { maxLines }) : rawOut,
        offset: pcTerm.lastReadCursor,
        hasMore: false,
      }
    }

    const sb = this.sandboxTerminals.get(params.terminalId)
    if (!sb || sb.info.sessionId !== params.sessionId) {
      throw new Error(`Terminal not found: ${params.terminalId}`)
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
      output: compact ? compactTerminalOutput(delta, { maxLines }) : delta,
      offset: sb.lastReadCursor,
      hasMore: false,
    }
  }

  async writeTerminal(params: {
    sessionId: string
    userId: string
    terminalId: string
    input?: string
    interrupt?: boolean
    permissionMode?: PcPermissionMode
    signal?: AbortSignal
  }): Promise<{ ok: boolean; terminalId: string; status: TerminalStatus }> {
    const pcTerm = this.pcTerminals.get(params.terminalId)
    if (pcTerm && pcTerm.info.sessionId === params.sessionId) {
      const rpc = await this.pcBridge.requestAndExecutePcTool({
        userId: params.userId,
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
    if (!sb || sb.info.sessionId !== params.sessionId) {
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
        w.resolve({ exitCode: 130, cwd: sb.info.cwd })
      }
      sb.info.status = "idle"
    } else if (typeof params.input === "string" && sb.child.stdin?.writable) {
      const settings = this.database.getSettings()
      if (settings.sandboxStrictIsolation !== false && params.input.trim()) {
        const check = validateSandboxCommand(params.input, sb.workspaceReal)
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
    userId: string
    terminalId: string
  }): Promise<{ ok: boolean; terminalId: string }> {
    const pcTerm = this.pcTerminals.get(params.terminalId)
    if (pcTerm && pcTerm.info.sessionId === params.sessionId) {
      this.pcTerminals.delete(params.terminalId)
      try {
        await this.pcBridge.requestAndExecutePcTool({
          userId: params.userId,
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
    if (!sb || sb.info.sessionId !== params.sessionId) {
      return { ok: false, terminalId: params.terminalId }
    }
    this.killSandboxTerminal(sb)
    this.sandboxTerminals.delete(params.terminalId)
    sb.info.status = "closed"
    this.emitUpdate(params.userId, params.sessionId, "closed", { ...sb.info })
    return { ok: true, terminalId: params.terminalId }
  }

  async closeAllForSession(sessionId: string, userId?: string): Promise<void> {
    const list = this.listForSession(sessionId)
    for (const t of list) {
      await this.closeTerminal({
        sessionId,
        userId: userId || this.sandboxTerminals.get(t.id)?.userId || this.pcTerminals.get(t.id)?.userId || "admin",
        terminalId: t.id,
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
        // Prefer interrupting child processes of the shell so the persistent bash itself stays alive
        // even without a PTY; fall back to process group SIGINT if pkill is unavailable or found none.
        const res = spawnSync("pkill", ["-INT", "-P", String(child.pid)], { stdio: "ignore", timeout: 1000 })
        if (res.status !== 0) {
          process.kill(-child.pid, "SIGINT")
        }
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
