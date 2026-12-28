import { cpSync, existsSync, mkdirSync, readFileSync, statSync, writeFileSync } from "node:fs"
import { dirname, join } from "node:path"
import type { EngineDatabase } from "../db/database.js"
import type { EventBus } from "../events/bus.js"
import { executeHarnessTurn } from "../harnesses/adapter.js"
import type { HarnessManager } from "../harnesses/manager.js"
import {
  normalizeHarnessId,
  type ExternalHarnessId,
  type HarnessExecutionTarget,
  type HarnessId,
} from "../harnesses/types.js"
import { executePluginHooks } from "../plugins/hooks-runner.js"
import type { PluginManager } from "../plugins/manager.js"
import { PluginMcpRuntime } from "../plugins/mcp-client.js"
import type { McpServerManager } from "../plugins/mcp-manager.js"
import type { InstalledPlugin } from "../plugins/types.js"
import { canonicalModelKey, parseEffortVariant } from "../providers/antigravity-client.js"
import { isSubscriptionBilling, parseProviderModelRef } from "../providers/catalog.js"
import { looksLikeSimpleChat, type OrchestratorStage } from "../providers/orchestrator.js"
import { pricingRegistry, resolveEffectiveContextWindow } from "../providers/pricing.js"
import type { GatewayRouter } from "../providers/router.js"
import type {
  AgentQuestionAnswer,
  AgentQuestionItem,
  AgentQuestionPrompt,
  CanonicalChatRequest,
  CanonicalMessage,
  CanonicalToolCall,
  CanonicalToolDefinition,
  ChatAttachment,
  CustomSubagentDef,
  EffortLevel,
  OrchestratorRoleId,
  ProviderId,
  QueuedSessionMessage,
  QueueMessageTrigger,
  SessionForkMeta,
  SessionGitRepoBinding,
  SessionPlan,
  SessionPlanStep,
  SessionPlanStepStatus,
  SubagentToolPreset,
} from "../providers/types.js"
import type {
  AuthContext,
  AuthService,
  EphemeralRequestCompletedInfo,
  EphemeralRouteResolvedInfo,
} from "../security/auth.js"
import { generateId } from "../security/crypto.js"
import type { GitAuthService } from "../security/git-auth.js"
import {
  buildSummarizerMessages,
  buildTranscript,
  computeAutoCompactThresholdTokens,
  CONTEXT_COMPACT_DEFAULTS,
  estimateMessagesTokens,
  estimateTokens,
  extractiveDigest,
  renderCompactionDocument,
  renderCompactionSystemMessage,
  sanitizeKeptMessages,
  selectCompactionBoundary,
  summaryBudget,
  trimForPrompt,
  trimToolResultCacheStable,
  trimToolResultForPrompt,
  type CompactionRecord,
} from "./context.js"
import {
  addFileToFollowgText,
  detectSensitivePcPath,
  FOLLOWG_FILENAME,
  isDirectoryLikeLine,
  isPcPathWithinRoot,
  mapPcPathToSandboxPath,
  parseFollowgContent,
  removeFileFromFollowgText,
  type FollowgEntry,
  type FollowgSyncSummary,
  type FollowgTrackState,
} from "./followg.js"
import {
  addPatternsToIgnoregText,
  DEFAULT_IGNOREG_CONTENT,
  IGNOREG_FILENAME,
  IgnoregMatcher,
} from "./ignoreg.js"
import type { SmartReadOptions } from "./file-tools-core.js"
import type { PcBridgeHub, PcPermissionMode } from "./pc-bridge.js"
import { computeNextCronDate, type QueueTriggerScheduler } from "./queue-scheduler.js"
import { getVisibleSandboxWorkspace, resolveStrictSandboxPath, runJailedHarnessProcess } from "./sandbox-jail.js"
import type { SandboxFileChange, SandboxFileEntry, SandboxManager } from "./sandbox.js"
import {
  sshApplyPatch,
  sshDeleteFile,
  sshEditFile,
  sshFileOutline,
  sshGitCommand,
  sshGlob,
  sshGrep,
  sshListDir,
  sshReadFile,
  sshReadFilesBatch,
  sshReadRemoteBytes,
  sshWriteFile,
  sshWriteRemoteBytes,
  type SshExecContext,
} from "./ssh-file-ops.js"
import { normalizeSshConfig, type SshTerminalConfig, type TerminalManager } from "./terminal-manager.js"
import {
  compactToolDefinitionsForLocalModel,
  CROSS_SESSION_TOOLS,
  DELEGATION_TOOLS,
  describeToolStage,
  FOLLOWG_SYNC_TOOLS,
  LIGHT_CHAT_TOOLS,
  parseToolArgumentsSafely,
  PC_BRIDGE_TOOLS,
  SANDBOX_TOOLS,
  SESSION_TEMP_TOOLS,
  SUBAGENT_COLLAB_TOOLS,
  TERMINAL_TOOLS,
  WEB_TOOLS,
} from "./tools.js"
import {
  SubagentCollaborationHub,
  type SubagentPeerMessage,
  type SubagentRunRecord,
  type SubagentRunSummary,
} from "./subagent-hub.js"
import { webFetchUrl, webSearchQuery } from "./web-tools.js"

function safeJsonParse<T>(raw: unknown, fallback: T): T {
  if (typeof raw !== "string" || !raw.trim()) return fallback
  try {
    return JSON.parse(raw) as T
  } catch {
    return fallback
  }
}

function unescapePartialJsonString(raw: string): string {
  return raw
    .replace(/\\n/g, " ")
    .replace(/\\r/g, "")
    .replace(/\\t/g, " ")
    .replace(/\\"/g, '"')
    .replace(/\\\\/g, "\\")
    .trim()
}

function formatStreamingToolStats(chars: number, lines: number): string {
  const parts: string[] = []
  if (lines >= 2) parts.push(`${lines} стр`)
  if (chars >= 1024) parts.push(`${(chars / 1024).toFixed(1)} КБ`)
  else if (chars >= 80) parts.push(`${chars} Б`)
  return parts.join(" · ")
}

/**
 * Extracts live target metadata (file path / command / query), model intent (`reason`),
 * live streaming body preview (`contentPreview` / `rawPreview`), and written volume
 * from an incomplete, still-streaming JSON tool_call argument buffer.
 */
export function extractStreamingToolPreview(rawArgs: string): {
  targetPreview: string
  reasonPreview: string
  contentPreview: string
  rawPreview: string
  previewArgs: Record<string, string>
  argsChars: number
  lineCount: number
} {
  const argsChars = rawArgs.length
  const lineMatches = rawArgs.match(/\\n/g)
  const lineCount = lineMatches ? lineMatches.length : 0
  const previewArgs: Record<string, string> = {}
  const keys = ["path", "file_path", "filename", "ssh_host", "command", "pattern", "query", "url", "title"] as const
  let targetPreview = ""
  // Scan head (first 4KB) where path/command/target keys normally appear to keep streaming O(1)
  const head = rawArgs.length > 4096 ? rawArgs.slice(0, 4096) : rawArgs
  const tail = rawArgs.length > 4096 ? rawArgs.slice(-4096) : rawArgs
  for (const key of keys) {
    const re = new RegExp(`"${key}"\\s*:\\s*"((?:\\\\.|[^"\\\\]){1,220})"`)
    const m = re.exec(head)
    if (m && m[1]) {
      const val = unescapePartialJsonString(m[1])
      if (val) {
        previewArgs[key] = val
        if (!targetPreview) targetPreview = val
      }
    }
  }

  // Extract model's stated intent (`reason` / `reasoning` / `explanation` / `description`) from head or tail
  let reasonPreview = ""
  const reasonKeys = ["reason", "reasoning", "explanation", "intent", "description"] as const
  for (const key of reasonKeys) {
    const re = new RegExp(`"${key}"\\s*:\\s*"((?:\\\\.|[^"\\\\]){1,320})(?:"|$)`)
    const m = re.exec(head) || (tail !== head ? re.exec(tail) : null)
    if (m && m[1]) {
      const val = unescapePartialJsonString(m[1]).trim()
      if (val) {
        previewArgs[key] = val
        if (!reasonPreview) reasonPreview = val
        break
      }
    }
  }

  // Extract live streaming body (code/content/command/patch) even before the closing quote arrives!
  let contentPreview = ""
  const bodyKeys = ["content", "new_text", "patch", "command", "cmd", "code", "script", "text", "message"] as const
  for (const key of bodyKeys) {
    const markerRe = new RegExp(`"${key}"\\s*:\\s*"`)
    const markerMatch = markerRe.exec(rawArgs)
    if (markerMatch) {
      const startIdx = markerMatch.index + markerMatch[0].length
      // Walk up to the closing unescaped quote (or end of streaming buffer)
      let slice = rawArgs.slice(startIdx)
      // Bound scan window for huge 60KB+ payloads: keep the last 2400 raw chars for O(1) rendering
      if (slice.length > 2400) {
        // Check if string already closed before the end
        let endPos = -1
        for (let i = 0; i < slice.length; i++) {
          const ch = slice.charCodeAt(i)
          if (ch === 92) {
            i++
            continue
          }
          if (ch === 34) {
            endPos = i
            break
          }
        }
        if (endPos >= 0) {
          slice = slice.slice(Math.max(0, endPos - 1800), endPos)
        } else {
          slice = slice.slice(-1800)
          // Avoid splitting a leading backslash escape sequence
          if (slice.startsWith("\\")) slice = slice.slice(1)
        }
      } else {
        let endPos = -1
        for (let i = 0; i < slice.length; i++) {
          const ch = slice.charCodeAt(i)
          if (ch === 92) {
            i++
            continue
          }
          if (ch === 34) {
            endPos = i
            break
          }
        }
        if (endPos >= 0) slice = slice.slice(0, endPos)
      }
      const unescaped = unescapePartialJsonString(slice)
      if (unescaped.trim()) {
        contentPreview = unescaped.length > 1000 ? unescaped.slice(-1000) : unescaped
        break
      }
    }
  }

  // Fallback raw stream buffer when model output isn't recognized as a known field yet
  let rawPreview = ""
  if (!contentPreview && rawArgs.trim()) {
    const trimmedRaw = rawArgs.length > 800 ? rawArgs.slice(-800) : rawArgs
    rawPreview = unescapePartialJsonString(trimmedRaw).trim()
  }

  return { targetPreview, reasonPreview, contentPreview, rawPreview, previewArgs, argsChars, lineCount }
}

const PC_INTENT_RE =
  /(?:^|[\s"'`(])(?:\/Applications\/|\/Users\/|\/Library\/|\/Volumes\/|\/tmp\/|~\/|[a-zA-Z]:\\)|(?:\.app\b|\.asar\b|\.exe\b|\.dmg\b|\bпк\b|компьютер|локальн|диск|папк|finder|explorer|macos|mac\s+os|windows|desktop|приложени[еяюй])/i

const SANDBOX_HOST_CWD_RE =
  /^\/(?:Applications|Users|Library|System|tmp|var|etc|home|Volumes|private|root|opt|data|app)(?:\/|$)/i

/**
 * Decides whether `pc_*` tools should be attached to a session step.
 * Sticky across the entire session history for local models so KV prompt caches (llama.cpp/Ollama)
 * never get invalidated mid-session when a follow-up prompt omits explicit host-path keywords!
 */
export function shouldAttachPcToolsForSession(params: {
  pcOnline: boolean
  isLocalModel: boolean
  hasProjectOrWorkingDir: boolean
  messages: Array<{
    role: string
    content?: string | null
    toolName?: string | null
    toolCalls?: CanonicalToolCall[] | null
  }>
}): boolean {
  if (!params.pcOnline) return false
  if (!params.isLocalModel) return true
  if (params.hasProjectOrWorkingDir) return true

  for (const m of params.messages) {
    if (m.role === "user" && typeof m.content === "string" && PC_INTENT_RE.test(m.content)) {
      return true
    }
    if (m.toolName && m.toolName.startsWith("pc_")) {
      return true
    }
    if (Array.isArray(m.toolCalls)) {
      for (const tc of m.toolCalls) {
        if (tc.name.startsWith("pc_")) return true
        if (tc.name === "terminal_open" && /"target"\s*:\s*"pc"/i.test(tc.arguments || "")) {
          return true
        }
      }
    }
  }
  return false
}

export interface RequestClientContext {
  clientType: "desktop" | "web" | "mobile_web" | "api"
  pcId?: string
  pcHostname?: string
  pcPlatform?: string
  pcArch?: string
  /** Per-PC local folder setting for this session/project (`""` = app personal memory / session sandbox). */
  localWorkingDir?: string
  sentAt?: string
}

export function normalizeRequestClientContext(raw: unknown): RequestClientContext | undefined {
  if (!raw || typeof raw !== "object") return undefined
  const r = raw as Record<string, unknown>
  const rawType = String(r.clientType || "").trim()
  const clientType: RequestClientContext["clientType"] =
    rawType === "desktop" || rawType === "web" || rawType === "mobile_web" || rawType === "api"
      ? rawType
      : "web"
  const pcId = typeof r.pcId === "string" && r.pcId.trim() ? r.pcId.trim().slice(0, 120) : undefined
  const pcHostname =
    typeof r.pcHostname === "string" && r.pcHostname.trim() ? r.pcHostname.trim().slice(0, 160) : undefined
  const pcPlatform =
    typeof r.pcPlatform === "string" && r.pcPlatform.trim() ? r.pcPlatform.trim().slice(0, 40) : undefined
  const pcArch = typeof r.pcArch === "string" && r.pcArch.trim() ? r.pcArch.trim().slice(0, 40) : undefined
  const localWorkingDir =
    typeof r.localWorkingDir === "string" ? r.localWorkingDir.trim().slice(0, 1024) : undefined
  return {
    clientType,
    ...(pcId ? { pcId } : {}),
    ...(pcHostname ? { pcHostname } : {}),
    ...(pcPlatform ? { pcPlatform } : {}),
    ...(pcArch ? { pcArch } : {}),
    ...(localWorkingDir !== undefined ? { localWorkingDir } : {}),
    sentAt: typeof r.sentAt === "string" && r.sentAt.trim() ? r.sentAt : new Date().toISOString(),
  }
}

function isPathCompatibleWithPlatform(rootPath: string, platform?: string): boolean {
  const clean = (rootPath || "").trim()
  if (!clean) return false
  const plat = (platform || "").toLowerCase()
  if (!plat) return true
  const isWindowsPath = /^[a-zA-Z]:[\\/]/.test(clean) || clean.startsWith("\\\\")
  const isPosixPath = clean.startsWith("/")
  if (plat === "win32") return !isPosixPath
  return !isWindowsPath
}

export interface ProjectRecord {
  id: string
  userId: string
  name: string
  rootPath: string
  description: string
  defaultModel: string
  defaultSystemPrompt: string
  defaultPermissionMode: PcPermissionMode | ""
  createdAt: string
  updatedAt: string
}

export interface SessionRecord {
  id: string
  userId: string
  projectId: string | null
  title: string
  model: string
  runtime: HarnessId
  systemPrompt: string
  sandboxPath: string
  gitRepoUrl: string
  gitBranch: string
  status: "idle" | "running" | "awaiting_pc_approval" | "awaiting_user_input" | "paused" | "error" | "archived"
  activeRunId: string | null
  metadata: Record<string, unknown>
  createdAt: string
  updatedAt: string
}

export interface SessionMessageRecord {
  id: string
  sessionId: string
  seq: number
  role: "system" | "user" | "assistant" | "tool"
  content: string
  thinking: string
  toolCalls: CanonicalToolCall[] | null
  toolCallId: string | null
  toolName: string | null
  model: string
  accountId: string
  usage: Record<string, unknown>
  attachments: ChatAttachment[]
  createdAt: string
}

/**
 * Live context-window snapshot for a session (rendered by the UI meter and used by auto-compaction).
 */
export interface SessionContextStatus {
  sessionId: string
  model: string
  limitTokens: number
  usedTokens: number
  percent: number
  systemTokens: number
  summaryTokens: number
  historyTokens: number
  lastRequestInputTokens: number | null
  messagesTotal: number
  messagesInPrompt: number
  compactedMessages: number
  autoCompactEnabled: boolean
  autoCompactAtPct: number
  canCompact: boolean
  compaction: CompactionRecord | null
  compactionsCount: number
  updatedAt: string
}

export interface RichExternalSessionImportItem {
  externalKey: string
  sourceApp: string
  title: string
  projectName?: string
  projectRootPath?: string
  migratedAppDataDir?: string
  importedFiles?: Array<{ path: string; encoding?: "base64" | "utf8"; data: string }>
  importedTempFiles?: Array<{ path: string; encoding?: "base64" | "utf8"; data: string }>
  model?: string
  runtime?: string
  harnessSessionId?: string
  systemPrompt?: string
  gitRepoUrl?: string
  gitBranch?: string
  reasoningEffort?: string
  permissionMode?: PcPermissionMode
  plan?: SessionPlan | null
  customSubagents?: CustomSubagentDef[]
  subagents?: Array<Partial<SubagentRunRecord> & { name?: string }>
  subagentMessages?: Array<Partial<SubagentPeerMessage>>
  createdAt?: string
  updatedAt?: string
  messages: Array<{
    role: "user" | "assistant" | "system" | "tool"
    content: string
    thinking?: string
    toolCalls?: CanonicalToolCall[] | null
    toolCallId?: string | null
    toolName?: string | null
    model?: string
    usage?: Record<string, unknown>
    attachments?: ChatAttachment[]
    createdAt?: string
  }>
}

export interface SessionBundleExportPayload {
  format: "lessgravity-session-v1"
  exportedAt: string
  item: RichExternalSessionImportItem
}

export interface SessionLiveToolSnapshot {
  toolCallId: string
  name: string
  args: Record<string, unknown>
  status: "preparing" | "running" | "done" | "error"
  resultRaw?: string | null
  streamingChars?: number
  streamingLines?: number
  targetPreview?: string
  reasonPreview?: string
  contentPreview?: string
  rawPreview?: string
}

export interface SessionLiveRunSnapshot {
  runId: string
  startedAt: number
  stage: {
    phase: string
    label: string
    detail?: string
    resolvedModel?: string
    startedAt: number
  } | null
  streamingThinking: string
  streamingText: string
  liveTools: SessionLiveToolSnapshot[]
  liveMetrics: {
    inputTokens: number
    outputTokens: number
    cachedTokens: number
    costUsd: number
    llmSteps: number
    accountLabel?: string
  } | null
}

export class AgentSessionRunner {
  private readonly activeAbortControllers = new Map<string, AbortController>()
  /** sessionId -> runId of the run that currently owns the session (guards stale runs from clobbering state) */
  private readonly activeRunIds = new Map<string, string>()
  /** sessionId -> live in-progress streaming snapshot so client restarts / reloads never lose thinking or active tool progress! */
  private readonly liveRunStates = new Map<
    string,
    {
      runId: string
      startedAt: number
      stage: SessionLiveRunSnapshot["stage"]
      streamingThinking: string
      streamingText: string
      liveTools: Map<string, SessionLiveToolSnapshot>
      liveMetrics: SessionLiveRunSnapshot["liveMetrics"]
    }
  >()
  private readonly syncingSessions = new Set<string>()
  private readonly subagentHub = new SubagentCollaborationHub()
  /** `${sessionId}:${subagentId}` -> AbortController for stopping an individual running subagent */
  private readonly activeSubagentAborts = new Map<string, AbortController>()
  /** sessionId -> last time a live context snapshot was published to the UI. */
  private readonly contextPublishAt = new Map<string, number>()
  /** sessionId -> live MCP tool hook registered by an active external harness run */
  private readonly activeHarnessMcpHooks = new Map<
    string,
    {
      onStart: (toolName: string, args: Record<string, unknown>) => void
      onEnd: (toolName: string, result: unknown, isError: boolean) => void
    }
  >()
  /** sessionId -> active interactive agent questionnaire waiting on user response */
  private readonly pendingQuestions = new Map<
    string,
    {
      prompt: AgentQuestionPrompt
      resolve: (answer: AgentQuestionAnswer) => void
    }
  >()
  /** Runtime MCP client manager for plugin & standalone MCP servers (Streamable HTTP, Server Stdio, PC Bridge Stdio). */
  private readonly mcpRuntime = new PluginMcpRuntime()
  private mcpServers: McpServerManager | null = null
  /** Optional external harness dependencies wired at server boot (keeps Vanilla tests zero-config). */
  private harnessDeps: {
    harnesses: HarnessManager
    authService: AuthService
    enginePort: number
    dataDir: string
  } | null = null
  /** Optional encrypted Git PAT broker wired at server boot. */
  private gitAuth: GitAuthService | null = null
  private sessionGit: import("./session-git.js").SessionGitManager | null = null
  private queueScheduler: QueueTriggerScheduler | null = null
  /** Short TTL cache of whether a candidate project root directory actually exists on a specific PC Bridge client. */
  private readonly pcRootExistsCache = new Map<string, { exists: boolean; expiresAt: number }>()
  private readonly pcRootRefreshInFlight = new Set<string>()
  /** sessionId -> background CoW checkpoint creation promise so revert/diff never races with Step 0. */
  private readonly pendingCheckpoints = new Map<string, Promise<void>>()
  /** runId -> cross-session relay depth to prevent infinite chat-A <-> chat-B ping-pong loops. */
  private readonly crossSessionDepthByRunId = new Map<string, number>()

  private isParallelSafeTool(toolName: string, permMode: PcPermissionMode): boolean {
    if (
      toolName === "sandbox_read_file" ||
      toolName === "sandbox_read_files" ||
      toolName === "sandbox_file_outline" ||
      toolName === "sandbox_list_files" ||
      toolName === "sandbox_search_files" ||
      toolName === "sandbox_grep" ||
      toolName === "sandbox_glob" ||
      toolName === "session_git_repos" ||
      toolName === "sandbox_git_status" ||
      toolName === "sandbox_git_diff" ||
      toolName === "sandbox_git_log" ||
      toolName === "session_temp_read" ||
      toolName === "session_temp_list" ||
      toolName === "followg_project_inspect" ||
      toolName === "skill_load" ||
      toolName === "terminal_list" ||
      toolName === "terminal_read" ||
      toolName === "subagent_list" ||
      toolName === "subagent_read_chat" ||
      toolName === "subagent_read_messages" ||
      toolName === "sessions_list" ||
      toolName === "sessions_read" ||
      toolName === "web_search" ||
      toolName === "web_fetch"
    ) {
      return true
    }
    if (
      permMode !== "ask_always" &&
      (toolName === "pc_read_file" ||
        toolName === "pc_read_files" ||
        toolName === "pc_file_outline" ||
        toolName === "pc_list_dir" ||
        toolName === "pc_grep" ||
        toolName === "pc_glob")
    ) {
      return true
    }
    return false
  }

  private scheduleCheckpointInBackground(
    sessionId: string,
    sandboxPath: string,
    checkpointId: string
  ): void {
    const p = this.sandbox
      .createCheckpointAsync(sandboxPath, checkpointId)
      .then(() => {})
      .catch(() => {})
      .finally(() => {
        if (this.pendingCheckpoints.get(sessionId) === p) {
          this.pendingCheckpoints.delete(sessionId)
        }
      })
    this.pendingCheckpoints.set(sessionId, p)
  }

  private async awaitPendingCheckpoint(sessionId: string): Promise<void> {
    const pending = this.pendingCheckpoints.get(sessionId)
    if (pending) {
      await pending.catch(() => {})
    }
  }

  private async ensureTurnCheckpointReady(
    session: SessionRecord,
    checkpointId: string | undefined
  ): Promise<void> {
    await this.awaitPendingCheckpoint(session.id)
    if (checkpointId && !this.sandbox.hasCheckpoint(session.sandboxPath, checkpointId)) {
      await this.sandbox.createCheckpointAsync(session.sandboxPath, checkpointId).catch(() => {})
    }
  }

  private async computeTurnFileChanges(
    session: SessionRecord,
    checkpointId: string | undefined
  ): Promise<{
    fileChanges: SandboxFileChange[]
    totalChangedFiles: number
    fileChangesTruncated?: boolean
  } | null> {
    if (!checkpointId) return null
    await this.awaitPendingCheckpoint(session.id)
    const diff = await this.sandbox
      .diffWorkspaceAgainstCheckpointAsync(session.sandboxPath, checkpointId)
      .catch(() => null)
    if (!diff || !diff.available) return null
    const MAX_STORED_FILE_CHANGES = 400
    const truncated = diff.truncated || diff.changes.length > MAX_STORED_FILE_CHANGES
    return {
      fileChanges: diff.changes.slice(0, MAX_STORED_FILE_CHANGES),
      totalChangedFiles: diff.totalChanged,
      ...(truncated ? { fileChangesTruncated: true } : {}),
    }
  }

  constructor(
    private readonly database: EngineDatabase,
    private readonly router: GatewayRouter,
    private readonly sandbox: SandboxManager,
    private readonly pcBridge: PcBridgeHub,
    private readonly bus: EventBus,
    readonly terminals: TerminalManager,
    private readonly plugins?: PluginManager
  ) {
    // Automatically sync tracked .followg files (and pending deletions) and prune stale PC temp dirs on reconnect!
    this.bus.subscribe((event) => {
      if (event.type === "pc_bridge.status") {
        // Invalidate cached root checks on PC connect/disconnect so cross-PC fallback stays instant & fresh
        this.pcRootExistsCache.clear()
        if (event.payload?.online === true && event.userId) {
          this.syncFollowgForUser(event.userId).catch(() => {})
          this.prunePcOrphanTempForUser(event.userId).catch(() => {})
        }
        return
      }
      this.captureLiveRunEvent(event)
    })

    // Orphan reaper: never let a session stay "running" while nothing is actually running here.
    const reaper = setInterval(() => {
      this.reapOrphanedRuns().catch(() => {})
    }, 60_000)
    if (typeof reaper.unref === "function") reaper.unref()
  }

  setGitAuth(gitAuth: GitAuthService): void {
    this.gitAuth = gitAuth
  }

  setSessionGit(sessionGit: import("./session-git.js").SessionGitManager): void {
    this.sessionGit = sessionGit
  }

  setQueueScheduler(scheduler: QueueTriggerScheduler): void {
    this.queueScheduler = scheduler
  }

  setMcpServers(mcpServers: McpServerManager): void {
    this.mcpServers = mcpServers
  }

  getMcpRuntime(): PluginMcpRuntime {
    return this.mcpRuntime
  }

  isSessionRunning(sessionId: string): boolean {
    return this.activeRunIds.has(sessionId)
  }

  getLiveRunSnapshot(sessionId: string): SessionLiveRunSnapshot | null {
    const state = this.liveRunStates.get(sessionId)
    if (!state) return null
    if (!this.activeRunIds.has(sessionId)) {
      this.liveRunStates.delete(sessionId)
      return null
    }
    return {
      runId: state.runId,
      startedAt: state.startedAt,
      stage: state.stage ? { ...state.stage } : null,
      streamingThinking: state.streamingThinking,
      streamingText: state.streamingText,
      liveTools: Array.from(state.liveTools.values()).map((t) => ({ ...t })),
      liveMetrics: state.liveMetrics ? { ...state.liveMetrics } : null,
    }
  }

  private ensureLiveRunState(sessionId: string, runId?: string) {
    let state = this.liveRunStates.get(sessionId)
    const activeRunId = runId || this.activeRunIds.get(sessionId)
    if (!activeRunId) return null
    if (!state || (runId && state.runId !== runId)) {
      state = {
        runId: activeRunId,
        startedAt: Date.now(),
        stage: null,
        streamingThinking: "",
        streamingText: "",
        liveTools: new Map(),
        liveMetrics: null,
      }
      this.liveRunStates.set(sessionId, state)
    }
    return state
  }

  private captureLiveRunEvent(event: {
    type: string
    sessionId?: string
    payload?: Record<string, unknown>
  }): void {
    const sid = event.sessionId
    if (!sid) return
    const p = event.payload || {}
    const eventRunId = typeof p.runId === "string" ? p.runId : undefined

    if (event.type === "session.status") {
      const st = String(p.status || "")
      if (st === "idle" || st === "error") {
        this.liveRunStates.delete(sid)
      }
      return
    }

    if (!this.activeRunIds.has(sid)) return
    const state = this.ensureLiveRunState(sid, eventRunId)
    if (!state) return
    if (eventRunId && state.runId !== eventRunId) return

    const MAX_LIVE_BUF_CHARS = 65_536
    if (event.type === "session.stage") {
      const rawMetrics = p.liveMetrics as SessionLiveRunSnapshot["liveMetrics"] | undefined
      if (rawMetrics && typeof rawMetrics === "object") {
        state.liveMetrics = {
          inputTokens: Number(rawMetrics.inputTokens || 0),
          outputTokens: Number(rawMetrics.outputTokens || 0),
          cachedTokens: Number(rawMetrics.cachedTokens || 0),
          costUsd: Number(rawMetrics.costUsd || 0),
          llmSteps: Number(rawMetrics.llmSteps || 0),
          ...(typeof rawMetrics.accountLabel === "string" ? { accountLabel: rawMetrics.accountLabel } : {}),
        }
      }
      if (p.metricsOnly === true) return
      const phase = String(p.phase || "working")
      if (phase === "retrying") {
        state.streamingThinking = ""
        state.streamingText = ""
      }
      const label = String(p.label || "")
      const detail = typeof p.detail === "string" && p.detail.trim() ? p.detail.trim() : undefined
      const resolvedModel =
        typeof p.resolvedModel === "string" && p.resolvedModel.trim()
          ? p.resolvedModel.trim()
          : state.stage?.resolvedModel
      const keepStartedAt = state.stage && state.stage.phase === phase ? state.stage.startedAt : Date.now()
      state.stage = { phase, label, detail, resolvedModel, startedAt: keepStartedAt }
    } else if (event.type === "session.delta_reset") {
      state.streamingThinking = ""
      state.streamingText = ""
    } else if (event.type === "session.thinking") {
      const delta = typeof p.delta === "string" ? p.delta : ""
      if (delta) {
        state.streamingThinking += delta
        if (state.streamingThinking.length > MAX_LIVE_BUF_CHARS) {
          state.streamingThinking = state.streamingThinking.slice(-MAX_LIVE_BUF_CHARS)
        }
      }
    } else if (event.type === "session.delta") {
      const delta = typeof p.delta === "string" ? p.delta : ""
      if (delta) {
        state.streamingText += delta
        if (state.streamingText.length > MAX_LIVE_BUF_CHARS) {
          state.streamingText = state.streamingText.slice(-MAX_LIVE_BUF_CHARS)
        }
      }
    } else if (event.type === "session.tool_call") {
      const tcId = String(p.toolCallId || "")
      if (!tcId) return
      const existing = state.liveTools.get(tcId)
      const isPreparing = p.phase === "preparing"
      const incomingArgs = p.args && typeof p.args === "object" ? (p.args as Record<string, unknown>) : {}
      const mergedArgs =
        Object.keys(incomingArgs).length > 0
          ? isPreparing && existing?.args
            ? { ...existing.args, ...incomingArgs }
            : incomingArgs
          : existing?.args || {}
      const nextStatus: SessionLiveToolSnapshot["status"] =
        existing?.status === "done" || existing?.status === "error"
          ? existing.status
          : isPreparing && existing?.status !== "running"
            ? "preparing"
            : "running"
      state.liveTools.set(tcId, {
        toolCallId: tcId,
        name: String(p.name || existing?.name || "tool"),
        args: mergedArgs,
        status: nextStatus,
        ...(typeof p.streamingChars === "number"
          ? { streamingChars: p.streamingChars }
          : existing?.streamingChars !== undefined
            ? { streamingChars: existing.streamingChars }
            : {}),
        ...(typeof p.streamingLines === "number"
          ? { streamingLines: p.streamingLines }
          : existing?.streamingLines !== undefined
            ? { streamingLines: existing.streamingLines }
            : {}),
        ...(typeof p.targetPreview === "string" && p.targetPreview.trim()
          ? { targetPreview: p.targetPreview.trim() }
          : existing?.targetPreview
            ? { targetPreview: existing.targetPreview }
            : {}),
        ...(typeof p.reasonPreview === "string" && p.reasonPreview.trim()
          ? { reasonPreview: p.reasonPreview.trim() }
          : existing?.reasonPreview
            ? { reasonPreview: existing.reasonPreview }
            : {}),
        ...(typeof p.contentPreview === "string" && p.contentPreview.trim()
          ? { contentPreview: p.contentPreview }
          : existing?.contentPreview
            ? { contentPreview: existing.contentPreview }
            : {}),
        ...(typeof p.rawPreview === "string" && p.rawPreview.trim()
          ? { rawPreview: p.rawPreview }
          : existing?.rawPreview
            ? { rawPreview: existing.rawPreview }
            : {}),
        ...(existing?.resultRaw !== undefined ? { resultRaw: existing.resultRaw } : {}),
      })
    } else if (event.type === "session.tool_result") {
      const tcId = String(p.toolCallId || "")
      if (!tcId) return
      const existing = state.liveTools.get(tcId)
      const rawRes = p.result
      const resultRaw =
        typeof rawRes === "string" ? rawRes : rawRes !== undefined ? JSON.stringify(rawRes) : null
      state.liveTools.set(tcId, {
        toolCallId: tcId,
        name: String(p.name || existing?.name || "tool"),
        args: existing?.args || {},
        status: p.isError ? "error" : "done",
        resultRaw,
      })
    } else if (event.type === "session.message") {
      const msg = p.message as { role?: string; toolCallId?: string | null } | undefined
      if (msg?.role === "assistant") {
        state.streamingThinking = ""
        state.streamingText = ""
        for (const [k, t] of state.liveTools.entries()) {
          if (t.status === "preparing") state.liveTools.delete(k)
        }
      } else if (msg?.role === "tool" && msg.toolCallId) {
        state.liveTools.delete(msg.toolCallId)
      }
    }
  }

  private pcActor(auth?: AuthContext): { userId?: string; isAdmin?: boolean } | undefined {
    if (!auth) return undefined
    return { userId: auth.userId, isAdmin: auth.role === "admin" }
  }

  private buildSandboxGitEnvFor(auth: AuthContext): Record<string, string> | undefined {
    if (!this.gitAuth) return undefined
    return this.gitAuth.buildSandboxGitEnv({
      userId: auth.userId,
      isAdmin: auth.role === "admin",
      canUseGitAuth: auth.quotas?.canUseGitAuth !== false,
      port: this.harnessDeps?.enginePort,
    })
  }

  private redactGitSecrets(text: string): string {
    return this.gitAuth ? this.gitAuth.redactSecrets(text) : text
  }

  /** Boot-time orphan directory cleanup across `/data/workspaces` and `/data/session-temp`. */
  async pruneOrphanDirsOnBoot(): Promise<{
    removedWorkspaces: number
    removedTempDirs: number
    removedNestedSessionDirs: number
  }> {
    const [sessRows, projRows] = await Promise.all([
      this.database.query<{ id: string }>("SELECT id FROM sessions"),
      this.database.query<{ id: string }>("SELECT id FROM projects"),
    ])
    const validSessions = new Set(sessRows.map((r) => String(r.id)))
    const validProjects = new Set(projRows.map((r) => String(r.id)))
    return this.sandbox.pruneOrphanTempAndWorkspaceDirs(validSessions, validProjects)
  }

  /** Best-effort cleanup of stale PC AppData `session-temp` folders for deleted sessions/projects. */
  private async prunePcOrphanTempForUser(userId: string): Promise<void> {
    const clients = this.pcBridge.getClientsForUser(userId)
    if (!clients.some((c) => c.capabilities.includes("session_temp_prune_orphans"))) return
    const [sessRows, projRows] = await Promise.all([
      this.database.query<{ id: string; project_id: string | null }>("SELECT id, project_id FROM sessions"),
      this.database.query<{ id: string }>("SELECT id FROM projects"),
    ])
    if (sessRows.length === 0 && projRows.length === 0) return
    const validScopeKeys = new Set<string>()
    const validSessionIds = new Set<string>()
    for (const p of projRows) {
      validScopeKeys.add(this.sandbox.projectScopeKey(String(p.id)))
    }
    for (const s of sessRows) {
      const sid = String(s.id)
      validSessionIds.add(sid)
      if (!s.project_id) validScopeKeys.add(sid)
    }
    await this.pcBridge.executeInternalMaintenanceTool(
      userId,
      "session_temp_prune_orphans",
      {
        validScopeKeys: Array.from(validScopeKeys),
        validSessionIds: Array.from(validSessionIds),
        retireLegacyProjectRoots: true,
      },
      { timeoutMs: 12_000 }
    )
  }

  setHarnessDeps(deps: {
    harnesses: HarnessManager
    authService: AuthService
    enginePort: number
    dataDir: string
  }): void {
    this.harnessDeps = deps
  }

  private mapProjectRow(row: Record<string, unknown>): ProjectRecord {
    return {
      id: String(row.id),
      userId: String(row.user_id),
      name: String(row.name),
      rootPath: String(row.root_path || ""),
      description: String(row.description || ""),
      defaultModel: String(row.default_model || ""),
      defaultSystemPrompt: String(row.default_system_prompt || ""),
      defaultPermissionMode: String(row.default_permission_mode || "") as ProjectRecord["defaultPermissionMode"],
      createdAt: String(row.created_at),
      updatedAt: String(row.updated_at),
    }
  }

  async listProjects(auth: AuthContext): Promise<ProjectRecord[]> {
    const rows =
      auth.role === "admin"
        ? await this.database.query<Record<string, unknown>>("SELECT * FROM projects ORDER BY updated_at DESC LIMIT 200")
        : await this.database.query<Record<string, unknown>>(
            "SELECT * FROM projects WHERE user_id = ? ORDER BY updated_at DESC LIMIT 200",
            [auth.userId]
          )
    return rows.map((r) => this.mapProjectRow(r))
  }

  async getProject(id: string): Promise<ProjectRecord | null> {
    const row = await this.database.queryOne<Record<string, unknown>>(
      "SELECT * FROM projects WHERE id = ?",
      [id]
    )
    return row ? this.mapProjectRow(row) : null
  }

  async createProject(
    auth: AuthContext,
    params: {
      name: string
      rootPath?: string
      description?: string
      defaultModel?: string
      defaultSystemPrompt?: string
      defaultPermissionMode?: PcPermissionMode | ""
    }
  ): Promise<ProjectRecord> {
    const id = generateId("proj")
    const now = new Date().toISOString()
    await this.database.execute(
      `INSERT INTO projects (
        id, user_id, name, root_path, description, default_model, default_system_prompt, default_permission_mode, created_at, updated_at
      ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
      [
        id,
        auth.userId,
        params.name.trim() || "Новый проект",
        (params.rootPath || "").trim(),
        (params.description || "").trim(),
        (params.defaultModel || "").trim(),
        params.defaultSystemPrompt || "",
        params.defaultPermissionMode || "",
        now,
        now,
      ]
    )
    return (await this.getProject(id))!
  }

  async updateProject(
    id: string,
    patch: Partial<{
      name: string
      rootPath: string
      pcId: string
      localFolder: string | null
      description: string
      defaultModel: string
      defaultSystemPrompt: string
      defaultPermissionMode: PcPermissionMode | ""
    }>
  ): Promise<ProjectRecord | null> {
    const existing = await this.getProject(id)
    if (!existing) return null
    const now = new Date().toISOString()
    const cleanPcId = typeof patch.pcId === "string" ? patch.pcId.trim() : ""
    const hasLocalFolder = typeof patch.localFolder === "string"
    const nextLocalFolder = hasLocalFolder ? patch.localFolder!.trim() : undefined
    const nextRootPath =
      patch.rootPath !== undefined
        ? patch.rootPath.trim()
        : nextLocalFolder !== undefined
          ? nextLocalFolder
          : existing.rootPath

    await this.database.execute(
      `UPDATE projects SET
        name = ?, root_path = ?, description = ?, default_model = ?,
        default_system_prompt = ?, default_permission_mode = ?, updated_at = ?
       WHERE id = ?`,
      [
        patch.name !== undefined ? patch.name.trim() || existing.name : existing.name,
        nextRootPath,
        patch.description !== undefined ? patch.description.trim() : existing.description,
        patch.defaultModel !== undefined ? patch.defaultModel.trim() : existing.defaultModel,
        patch.defaultSystemPrompt !== undefined ? patch.defaultSystemPrompt : existing.defaultSystemPrompt,
        patch.defaultPermissionMode !== undefined ? patch.defaultPermissionMode : existing.defaultPermissionMode,
        now,
        id,
      ]
    )

    // Propagate updated project folder to sessions in this project on the same PC so Files/Git/Terminals
    // and running agents immediately see the new folder without waiting for a new message.
    if ((cleanPcId && nextLocalFolder !== undefined) || nextRootPath !== existing.rootPath) {
      const attached = await this.database.query<{ id: string; metadata_json: string | null }>(
        "SELECT id, metadata_json FROM sessions WHERE project_id = ?",
        [id]
      )
      for (const row of attached) {
        let meta: Record<string, unknown> = {}
        try {
          meta = row.metadata_json ? (JSON.parse(row.metadata_json) as Record<string, unknown>) : {}
        } catch {
          meta = {}
        }
        let changed = false
        if (cleanPcId && nextLocalFolder !== undefined) {
          const prevMap =
            meta.pcLocalDirs && typeof meta.pcLocalDirs === "object" && !Array.isArray(meta.pcLocalDirs)
              ? { ...(meta.pcLocalDirs as Record<string, string>) }
              : {}
          const curForPc = prevMap[cleanPcId]
          if (curForPc === undefined || curForPc === "" || curForPc === existing.rootPath) {
            prevMap[cleanPcId] = nextLocalFolder
            meta.pcLocalDirs = prevMap
            changed = true
          }
          const lastCtx =
            meta.lastClientContext && typeof meta.lastClientContext === "object"
              ? ({ ...(meta.lastClientContext as Record<string, unknown>) } as Record<string, unknown>)
              : null
          if (lastCtx && lastCtx.pcId === cleanPcId) {
            const curCtxDir = typeof lastCtx.localWorkingDir === "string" ? lastCtx.localWorkingDir.trim() : ""
            if (!curCtxDir || curCtxDir === existing.rootPath) {
              lastCtx.localWorkingDir = nextLocalFolder
              meta.lastClientContext = lastCtx
              changed = true
            }
          }
        }
        if (nextRootPath !== existing.rootPath) {
          const curWd = typeof meta.workingDir === "string" ? meta.workingDir.trim() : ""
          if (!curWd || curWd === existing.rootPath) {
            if (nextRootPath) meta.workingDir = nextRootPath
            else delete meta.workingDir
            changed = true
          }
        }
        if (changed) {
          await this.database.execute("UPDATE sessions SET metadata_json = ?, updated_at = ? WHERE id = ?", [
            JSON.stringify(meta),
            now,
            row.id,
          ])
        }
      }
      this.pcRootExistsCache.clear()
    }
    return (await this.getProject(id))!
  }

  async deleteProject(id: string): Promise<boolean> {
    const existing = await this.getProject(id)
    await this.terminals.closeAllForProject(id, existing?.userId).catch(() => {})
    const attached = await this.database.query<{ id: string; sandbox_path: string }>(
      "SELECT id, sandbox_path FROM sessions WHERE project_id = ?",
      [id]
    )
    await this.database.execute("UPDATE sessions SET project_id = NULL WHERE project_id = ?", [id])
    for (const row of attached) {
      this.sandbox.moveSessionPersonalTemp(row.id, id, null)
      const migrated = this.sandbox.migrateStandaloneSessionSandbox(row.id, row.sandbox_path)
      if (migrated.migrated) {
        await this.database.execute("UPDATE sessions SET sandbox_path = ? WHERE id = ?", [
          migrated.sandboxPath,
          row.id,
        ])
      }
    }
    const res = await this.database.execute("DELETE FROM projects WHERE id = ?", [id])
    this.sandbox.cleanupProjectDirs(id)
    if (existing && this.pcBridge.isPcOnlineForUser(existing.userId, { userId: existing.userId, isAdmin: true })) {
      this.pcBridge
        .executeInternalMaintenanceTool(
          existing.userId,
          "session_temp_delete",
          { sessionId: this.sandbox.projectScopeKey(id), filename: "" },
          { actorUserId: existing.userId, isAdmin: true, timeoutMs: 8_000 }
        )
        .catch(() => {})
    }
    return Number(res.changes) > 0
  }

  /**
   * Detects internal/ephemeral workspace paths created by external AI tools (e.g. ZCode
   * `~/.zcode/workspace/draft-*` or `default`, Antigravity scratch, Claude/Codex internal dirs,
   * OS temp dirs, server `/data/workspaces`, or bare home dir) that are NOT real user projects.
   */
  isEphemeralOrAppWorkspacePath(rawPath: string | null | undefined): boolean {
    const clean = String(rawPath || "").trim().replace(/\\/g, "/").replace(/\/+$/, "")
    if (!clean) return true
    const lower = clean.toLowerCase()
    if (lower === "/" || lower === "~" || /^[a-z]:$/i.test(lower)) return true
    // Bare home directory (/Users/name, /home/name, C:/Users/name)
    if (/^(?:[a-z]:)?\/(?:users|home)\/[^/]+$/i.test(clean)) return true
    // App-internal scratch/draft/default workspaces
    if (
      /\/(?:\.zcode|\.antigravity|\.cursor|\.codex|\.claude)\//i.test(lower) ||
      /\/\.gemini\/antigravity\/(?:brain|scratch|tmp)\b/i.test(lower) ||
      /\/workspace\/(?:default|draft-[a-z0-9_-]+|untitled(?:-\d+)?|scratch(?:-[a-z0-9_-]+)?)$/i.test(lower) ||
      /^\/(?:private\/)?(?:tmp|var\/tmp|var\/folders|data\/workspaces)(?:\/|$)/i.test(lower) ||
      /\/appdata\/local\/temp(?:\/|$)/i.test(lower)
    ) {
      return true
    }
    return false
  }

  /**
   * Startup cleanup migration:
   * 1) Removes fake auto-imported projects whose rootPath is an ephemeral AI app workspace (`draft-*`, `default`, `~/.zcode/workspace/...`)
   *    and moves their sessions back to standalone ("Общие сессии").
   * 2) Gives standalone sessions (`project_id IS NULL`) that still point to a stale `/data/workspaces/proj_*` folder
   *    their own clean `/data/workspaces/sess_<id>` folder (copying any files safely), and strips stale `~/.zcode/workspace/...` workingDir.
   */
  async cleanupFakeImportedProjectsAndOrphanSandboxes(): Promise<{
    fakeProjectsRemoved: number
    sessionsDetached: number
    sandboxesMigrated: number
    workingDirsCleaned: number
  }> {
    let fakeProjectsRemoved = 0
    let sessionsDetached = 0
    let sandboxesMigrated = 0
    let workingDirsCleaned = 0

    try {
      const projects = await this.database.query<{ id: string; name: string; root_path: string; description: string }>(
        "SELECT id, name, root_path, description FROM projects"
      )
      for (const proj of projects) {
        const rootPath = String(proj.root_path || "").trim()
        const isFakeName = /^(?:default|draft-[a-f0-9-]{6,})$/i.test(String(proj.name || "").trim())
        const isFakeRoot = Boolean(rootPath) && this.isEphemeralOrAppWorkspacePath(rootPath)
        const isAutoImported = String(proj.description || "").startsWith("Импортировано из ")
        if (isFakeRoot || (isFakeName && isAutoImported)) {
          const attached = await this.database.query<{ id: string }>(
            "SELECT id FROM sessions WHERE project_id = ?",
            [proj.id]
          )
          await this.database.execute("UPDATE sessions SET project_id = NULL WHERE project_id = ?", [proj.id])
          await this.database.execute("DELETE FROM projects WHERE id = ?", [proj.id])
          fakeProjectsRemoved++
          sessionsDetached += attached.length
        }
      }

      const standalone = await this.database.query<{
        id: string
        sandbox_path: string
        metadata_json: string | null
      }>("SELECT id, sandbox_path, metadata_json FROM sessions WHERE project_id IS NULL OR project_id = ''")

      for (const row of standalone) {
        const currentSb = String(row.sandbox_path || "")
        if (/[/\\]proj_[^/\\]+$/i.test(currentSb)) {
          const res = this.sandbox.migrateStandaloneSessionSandbox(row.id, currentSb)
          if (res.migrated) {
            await this.database.execute("UPDATE sessions SET sandbox_path = ? WHERE id = ?", [
              res.sandboxPath,
              row.id,
            ])
            sandboxesMigrated++
          }
        }
        if (row.metadata_json) {
          try {
            const meta = JSON.parse(row.metadata_json) as Record<string, unknown>
            const wd = typeof meta.workingDir === "string" ? meta.workingDir.trim() : ""
            if (wd && this.isEphemeralOrAppWorkspacePath(wd)) {
              delete meta.workingDir
              await this.database.execute("UPDATE sessions SET metadata_json = ? WHERE id = ?", [
                JSON.stringify(meta),
                row.id,
              ])
              workingDirsCleaned++
            }
          } catch {
            // ignore malformed metadata
          }
        }
      }
    } catch {
      // non-fatal boot migration
    }

    return { fakeProjectsRemoved, sessionsDetached, sandboxesMigrated, workingDirsCleaned }
  }

  getActiveRunCount(): number {
    return this.activeRunIds.size
  }

  async getRuntimeTelemetry(userId?: string): Promise<{
    engine: string
    activeRuns: number
    pendingQuestions: number
    queuedMessages: number
    autoCompactEnabled: boolean
    autoCompactAtPct: number
  }> {
    const settings = this.database.getSettings()
    let queuedMessages = 0
    let activeRuns = this.activeRunIds.size
    let pendingQuestions = this.pendingQuestions.size
    try {
      if (userId) {
        const ownedRows = await this.database.query<{ id: string; metadata_json?: string }>(
          "SELECT id, metadata_json FROM sessions WHERE user_id = ?",
          [userId]
        )
        const ownedIds = new Set(ownedRows.map((r) => String(r.id)))
        activeRuns = 0
        for (const sid of this.activeRunIds.keys()) {
          if (ownedIds.has(sid)) activeRuns++
        }
        pendingQuestions = 0
        for (const sid of this.pendingQuestions.keys()) {
          if (ownedIds.has(sid)) pendingQuestions++
        }
        for (const r of ownedRows) {
          try {
            const m = JSON.parse(String(r.metadata_json || "{}")) as { queuedMessages?: unknown[] }
            if (Array.isArray(m.queuedMessages)) queuedMessages += m.queuedMessages.length
          } catch {
            // ignore malformed metadata
          }
        }
      } else {
        const rows = await this.database.query<{ metadata_json?: string }>(
          "SELECT metadata_json FROM sessions WHERE metadata_json LIKE '%queuedMessages%'"
        )
        for (const r of rows) {
          try {
            const m = JSON.parse(String(r.metadata_json || "{}")) as { queuedMessages?: unknown[] }
            if (Array.isArray(m.queuedMessages)) queuedMessages += m.queuedMessages.length
          } catch {
            // ignore malformed metadata
          }
        }
      }
    } catch {
      // ignore
    }
    return {
      engine: "lessgravity-native",
      activeRuns,
      pendingQuestions,
      queuedMessages,
      autoCompactEnabled: settings.autoCompactEnabled,
      autoCompactAtPct: settings.autoCompactAtPct,
    }
  }

  getPendingQuestion(sessionId: string): AgentQuestionPrompt | null {
    return this.pendingQuestions.get(sessionId)?.prompt || null
  }

  async answerUserQuestion(
    auth: AuthContext,
    sessionId: string,
    questionId: string,
    answer: AgentQuestionAnswer
  ): Promise<{ ok: boolean; error?: string }> {
    const session = await this.getSession(sessionId)
    if (!session) return { ok: false, error: "Session not found" }
    if (session.userId !== auth.userId && auth.role !== "admin") {
      return { ok: false, error: "Forbidden" }
    }
    const entry = this.pendingQuestions.get(sessionId)
    if (!entry || entry.prompt.id !== questionId) {
      return { ok: false, error: "Question already answered or expired" }
    }
    this.pendingQuestions.delete(sessionId)
    this.bus.publish({
      type: "session.question_resolved",
      userId: session.userId,
      sessionId,
      payload: { questionId, cancelled: Boolean(answer.cancelled) },
    })
    entry.resolve(answer)
    return { ok: true }
  }

  private mapSessionRow(row: Record<string, unknown>): SessionRecord {
    return {
      id: String(row.id),
      userId: String(row.user_id),
      projectId: row.project_id ? String(row.project_id) : null,
      title: String(row.title),
      model: String(row.model || "auto"),
      runtime: normalizeHarnessId(row.runtime ? String(row.runtime) : "vanilla"),
      systemPrompt: String(row.system_prompt || ""),
      sandboxPath: String(row.sandbox_path),
      gitRepoUrl: String(row.git_repo_url || ""),
      gitBranch: String(row.git_branch || ""),
      status: String(row.status || "idle") as SessionRecord["status"],
      activeRunId: row.active_run_id ? String(row.active_run_id) : null,
      metadata: safeJsonParse<Record<string, unknown>>(row.metadata_json, {}),
      createdAt: String(row.created_at),
      updatedAt: String(row.updated_at),
    }
  }

  private mapMessageRow(row: Record<string, unknown>): SessionMessageRecord {
    const rawAtt = typeof row.attachments_json === "string" ? row.attachments_json : ""
    const parsedAttachments =
      !rawAtt || rawAtt === "[]" ? [] : safeJsonParse<unknown>(rawAtt, [])
    const attachments: ChatAttachment[] = Array.isArray(parsedAttachments)
      ? (parsedAttachments as ChatAttachment[])
      : []
    const rawTools = typeof row.tool_calls_json === "string" ? row.tool_calls_json : ""
    const parsedTools =
      !rawTools || rawTools === "null" || rawTools === "[]"
        ? null
        : safeJsonParse<CanonicalToolCall[] | null>(rawTools, null)
    const rawUsage = typeof row.usage_json === "string" ? row.usage_json : ""
    const parsedUsage =
      !rawUsage || rawUsage === "{}" ? {} : safeJsonParse<Record<string, unknown>>(rawUsage, {})
    return {
      id: String(row.id),
      sessionId: String(row.session_id),
      seq: Number(row.seq),
      role: String(row.role) as SessionMessageRecord["role"],
      content: String(row.content || ""),
      thinking: String(row.thinking || ""),
      toolCalls: Array.isArray(parsedTools) ? parsedTools : null,
      toolCallId: row.tool_call_id ? String(row.tool_call_id) : null,
      toolName: row.tool_name ? String(row.tool_name) : null,
      model: String(row.model || ""),
      accountId: String(row.account_id || ""),
      usage: parsedUsage,
      attachments,
      createdAt: String(row.created_at),
    }
  }

  async listSessions(auth: AuthContext, limit = 200): Promise<SessionRecord[]> {
    const safeLimit = Math.max(1, Math.min(2000, Math.floor(Number(limit) || 200)))
    const rows =
      auth.role === "admin"
        ? await this.database.query<Record<string, unknown>>(
            `SELECT * FROM sessions ORDER BY updated_at DESC LIMIT ${safeLimit}`
          )
        : await this.database.query<Record<string, unknown>>(
            `SELECT * FROM sessions WHERE user_id = ? ORDER BY updated_at DESC LIMIT ${safeLimit}`,
            [auth.userId]
          )
    return rows.map((r) => this.mapSessionRow(r))
  }

  async getSession(id: string): Promise<SessionRecord | null> {
    const row = await this.database.queryOne<Record<string, unknown>>(
      "SELECT * FROM sessions WHERE id = ?",
      [id]
    )
    return row ? this.mapSessionRow(row) : null
  }

  async createSession(
    auth: AuthContext,
    params: {
      title?: string
      projectId?: string | null
      model?: string
      runtime?: HarnessId | "native"
      harnessTarget?: HarnessExecutionTarget
      systemPrompt?: string
      permissionMode?: PcPermissionMode
      reasoningEffort?: EffortLevel
      workingDir?: string
      clientContext?: RequestClientContext
      gitRepoUrl?: string
      gitBranch?: string
    }
  ): Promise<SessionRecord> {
    const id = generateId("sess")
    const now = new Date().toISOString()

    const project = params.projectId ? await this.getProject(params.projectId) : null
    if (params.projectId && (!project || (project.userId !== auth.userId && auth.role !== "admin"))) {
      throw new Error("Forbidden: project not accessible")
    }
    const resolvedProjectId = project ? project.id : null
    this.sandbox.setSessionScope(id, resolvedProjectId)
    // Sessions of the same project share ONE sandbox workspace (and one temp/ folder).
    const sandboxPath = project
      ? this.sandbox.ensureProjectWorkspace(project.id)
      : this.sandbox.ensureSessionWorkspace(id)
    const resolvedModel = params.model || project?.defaultModel || "auto"
    const resolvedRuntime: HarnessId = normalizeHarnessId(params.runtime)
    const resolvedSystemPrompt =
      params.systemPrompt !== undefined ? params.systemPrompt : project?.defaultSystemPrompt || ""
    const initialMeta: Record<string, unknown> = {}
    if (params.permissionMode || project?.defaultPermissionMode) {
      initialMeta.permissionMode = params.permissionMode || project?.defaultPermissionMode
    }
    if (params.reasoningEffort) {
      initialMeta.reasoningEffort = params.reasoningEffort
    }
    if (params.harnessTarget === "pc" || params.harnessTarget === "sandbox") {
      initialMeta.harnessTarget = params.harnessTarget
    }
    const sandboxInstanceId = generateId("sbx")
    try {
      writeFileSync(join(sandboxPath, ".lg_sandbox_marker"), sandboxInstanceId, "utf8")
    } catch {
      // non-fatal
    }
    initialMeta.sandboxInstanceId = sandboxInstanceId
    const normClientCtx = normalizeRequestClientContext(params.clientContext)
    if (normClientCtx) {
      initialMeta.lastClientContext = normClientCtx
      if (normClientCtx.pcId && normClientCtx.localWorkingDir !== undefined) {
        initialMeta.pcLocalDirs = { [normClientCtx.pcId]: normClientCtx.localWorkingDir.trim() }
      }
    }
    if (params.workingDir?.trim()) {
      initialMeta.workingDir = params.workingDir.trim()
    } else if (normClientCtx?.localWorkingDir?.trim()) {
      initialMeta.workingDir = normClientCtx.localWorkingDir.trim()
    } else if (project?.rootPath) {
      initialMeta.workingDir = project.rootPath
    }

    const defaultTitle = `Сессия №${await this.getNextSessionNumber(auth.userId)}`
    const explicitTitle = params.title?.trim()
    const resolvedTitle =
      explicitTitle && explicitTitle !== "New Session" && explicitTitle !== "Новая сессия"
        ? explicitTitle
        : defaultTitle

    await this.database.execute(
      `INSERT INTO sessions (
        id, user_id, project_id, title, model, runtime, system_prompt, sandbox_path,
        git_repo_url, git_branch, status, metadata_json, created_at, updated_at
      ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'idle', ?, ?, ?)`,
      [
        id,
        auth.userId,
        resolvedProjectId,
        resolvedTitle,
        resolvedModel,
        resolvedRuntime,
        resolvedSystemPrompt,
        sandboxPath,
        params.gitRepoUrl || "",
        params.gitBranch || "",
        JSON.stringify(initialMeta),
        now,
        now,
      ]
    )

    const session = (await this.getSession(id))!
    this.bus.publish({
      type: "session.updated",
      userId: auth.userId,
      sessionId: id,
      payload: { session },
    })

    // Auto-sync project context in background when a session is opened inside a Project
    if (resolvedProjectId && (project?.rootPath || initialMeta.workingDir || normClientCtx?.localWorkingDir)) {
      this.maybeAutoSyncProjectSession(id).catch(() => {})
    }
    return session
  }

  private async getNextSessionNumber(userId: string): Promise<number> {
    const rows = await this.database.query<{ title?: string }>(
      "SELECT title FROM sessions WHERE user_id = ?",
      [userId]
    )
    let maxNum = 0
    for (const r of rows) {
      const m = /^Сессия\s*№\s*(\d+)$/i.exec(String(r.title || "").trim())
      if (m) maxNum = Math.max(maxNum, Number(m[1]))
    }
    return Math.max(maxNum, rows.length) + 1
  }

  async updateSession(
    id: string,
    patch: Partial<{
      title: string
      projectId: string | null
      model: string
      runtime: HarnessId | "native"
      harnessTarget: HarnessExecutionTarget
      systemPrompt: string
      status: SessionRecord["status"]
      permissionMode: PcPermissionMode
      reasoningEffort: EffortLevel | ""
      workingDir: string
      clientContext?: RequestClientContext
    }>,
    actorAuth?: AuthContext
  ): Promise<SessionRecord | null> {
    const existing = await this.getSession(id)
    if (!existing) return null
    const now = new Date().toISOString()
    const nextMeta: Record<string, unknown> = { ...existing.metadata }
    const nextRuntime: HarnessId =
      patch.runtime !== undefined ? normalizeHarnessId(patch.runtime) : existing.runtime
    if (nextRuntime !== existing.runtime) {
      // Switching harness starts a fresh native harness session thread cleanly.
      delete nextMeta.harnessSessionId
    }
    if (patch.harnessTarget === "pc" || patch.harnessTarget === "sandbox") {
      if (nextMeta.harnessTarget !== patch.harnessTarget) {
        delete nextMeta.harnessSessionId
      }
      nextMeta.harnessTarget = patch.harnessTarget
    }
    if (patch.permissionMode) nextMeta.permissionMode = patch.permissionMode
    if (patch.reasoningEffort !== undefined) {
      if (patch.reasoningEffort) nextMeta.reasoningEffort = patch.reasoningEffort
      else delete nextMeta.reasoningEffort
    }
    if (patch.workingDir !== undefined) {
      const cleaned = patch.workingDir.trim()
      if (cleaned) nextMeta.workingDir = cleaned
      else delete nextMeta.workingDir
    }
    const normClientCtx = normalizeRequestClientContext(patch.clientContext)
    if (normClientCtx) {
      nextMeta.lastClientContext = normClientCtx
      if (normClientCtx.pcId && normClientCtx.localWorkingDir !== undefined) {
        const prevMap =
          nextMeta.pcLocalDirs &&
          typeof nextMeta.pcLocalDirs === "object" &&
          !Array.isArray(nextMeta.pcLocalDirs)
            ? { ...(nextMeta.pcLocalDirs as Record<string, string>) }
            : {}
        prevMap[normClientCtx.pcId] = normClientCtx.localWorkingDir.trim()
        nextMeta.pcLocalDirs = prevMap
        this.pcRootExistsCache.clear()
      }
    }
    let nextProjectId = existing.projectId
    if (patch.projectId !== undefined) {
      if (patch.projectId) {
        const proj = await this.getProject(patch.projectId)
        const ownerCheckId = actorAuth?.userId || existing.userId
        const isAdminActor = actorAuth?.role === "admin"
        if (!proj || (!isAdminActor && proj.userId !== ownerCheckId)) {
          throw new Error("Forbidden: project not accessible")
        }
        nextProjectId = proj.id
        // When moving a session to a project without an explicit workingDir override, adopt project rootPath
        if (proj?.rootPath && patch.workingDir === undefined && !nextMeta.workingDir) {
          nextMeta.workingDir = proj.rootPath
        }
      } else {
        nextProjectId = null
      }
    }
    await this.database.execute(
      `UPDATE sessions SET project_id = ?, title = ?, model = ?, runtime = ?, system_prompt = ?, status = ?, metadata_json = ?, updated_at = ? WHERE id = ?`,
      [
        nextProjectId,
        patch.title !== undefined ? patch.title.trim() || existing.title : existing.title,
        patch.model ?? existing.model,
        nextRuntime,
        patch.systemPrompt ?? existing.systemPrompt,
        patch.status ?? existing.status,
        JSON.stringify(nextMeta),
        now,
        id,
      ]
    )
    // Sessions that join/leave a project switch to the shared project workspace (or back to their own)
    // and move their personal temp directory cleanly so no orphaned subfolders remain.
    if (nextProjectId !== existing.projectId) {
      this.sandbox.moveSessionPersonalTemp(id, existing.projectId, nextProjectId)
      this.sandbox.setSessionScope(id, nextProjectId)
      const nextSandboxPath = nextProjectId
        ? this.sandbox.ensureProjectWorkspace(nextProjectId)
        : this.sandbox.ensureSessionWorkspace(id)
      await this.database.execute("UPDATE sessions SET sandbox_path = ? WHERE id = ?", [nextSandboxPath, id])
    }
    const updated = (await this.getSession(id))!
    this.bus.publish({
      type: "session.updated",
      userId: updated.userId,
      sessionId: id,
      payload: { session: updated },
    })
    return updated
  }

  async deleteSession(id: string): Promise<boolean> {
    const existing = await this.getSession(id)
    await this.stopRun(id)
    // For project sessions, terminals are shared across the entire project sandbox —
    // only close project terminals when deleting the LAST remaining session in that project!
    if (!existing?.projectId) {
      await this.terminals.closeAllForSession(id, existing?.userId)
    } else {
      const siblings = await this.database.query<{ cnt: number }>(
        "SELECT COUNT(*) AS cnt FROM sessions WHERE project_id = ? AND id != ?",
        [existing.projectId, id]
      )
      if (Number(siblings[0]?.cnt || 0) === 0) {
        await this.terminals.closeAllForProject(existing.projectId, existing.userId)
      }
    }
    this.subagentHub.clearSession(id)
    this.sandbox.cleanupSessionTemp(id, existing?.projectId)
    if (!existing?.projectId) {
      this.sandbox.cleanupStandaloneWorkspace(id)
    }
    this.sandbox.forgetScopeCache(id)
    if (existing && this.canUsePcCapability(existing, "session_temp_delete")) {
      const pcScope = existing.projectId ? this.sandbox.projectScopeKey(existing.projectId) : id
      const pcTarget = existing.projectId ? id.replace(/[^a-zA-Z0-9_-]/g, "_") : ""
      this.callPcSyncTool(
        existing,
        "session_temp_delete",
        { sessionId: pcScope, filename: pcTarget },
        `Cleanup deleted session temp/${id}`,
        "sdel"
      ).catch(() => {})
    }
    const res = await this.database.execute("DELETE FROM sessions WHERE id = ?", [id])
    return Number(res.changes) > 0
  }

  async batchDeleteSessions(
    auth: AuthContext,
    rawIds: string[]
  ): Promise<{ deletedCount: number; deletedIds: string[] }> {
    const ids = Array.from(
      new Set((Array.isArray(rawIds) ? rawIds : []).map((x) => String(x || "").trim()).filter(Boolean))
    ).slice(0, 500)
    const deletedIds: string[] = []
    for (const id of ids) {
      const existing = await this.getSession(id)
      if (!existing) continue
      if (existing.userId !== auth.userId && auth.role !== "admin") continue
      const ok = await this.deleteSession(id)
      if (ok) deletedIds.push(id)
    }
    if (deletedIds.length > 0) {
      this.bus.publish({
        type: "session.updated",
        userId: auth.userId,
        payload: { action: "batch_deleted", deletedIds },
      })
    }
    return { deletedCount: deletedIds.length, deletedIds }
  }

  async batchMoveSessions(
    auth: AuthContext,
    rawIds: string[],
    targetProjectId: string | null
  ): Promise<{ movedCount: number; movedIds: string[]; projectId: string | null }> {
    const cleanProjectId =
      typeof targetProjectId === "string" && targetProjectId.trim() ? targetProjectId.trim() : null
    let targetProject: ProjectRecord | null = null
    if (cleanProjectId) {
      targetProject = await this.getProject(cleanProjectId)
      if (!targetProject) throw new Error("Target project not found")
      if (targetProject.userId !== auth.userId && auth.role !== "admin") {
        throw new Error("Forbidden: target project belongs to another user")
      }
    }

    const ids = Array.from(
      new Set((Array.isArray(rawIds) ? rawIds : []).map((x) => String(x || "").trim()).filter(Boolean))
    ).slice(0, 500)

    const movedIds: string[] = []
    for (const id of ids) {
      const existing = await this.getSession(id)
      if (!existing) continue
      if (existing.userId !== auth.userId && auth.role !== "admin") continue
      const oldProj = existing.projectId ? await this.getProject(existing.projectId) : null
      const curWorkingDir =
        typeof existing.metadata?.workingDir === "string" ? existing.metadata.workingDir.trim() : ""
      const patch: Parameters<AgentSessionRunner["updateSession"]>[1] = {
        projectId: cleanProjectId,
      }
      if (targetProject?.rootPath) {
        patch.workingDir = targetProject.rootPath
      } else if (!cleanProjectId && oldProj?.rootPath && curWorkingDir === oldProj.rootPath) {
        patch.workingDir = ""
      }
      const updated = await this.updateSession(id, patch, auth)
      if (updated) movedIds.push(id)
    }

    return {
      movedCount: movedIds.length,
      movedIds,
      projectId: cleanProjectId,
    }
  }

  listSessionSubagents(session: SessionRecord): {
    runs: SubagentRunSummary[]
    peerMessages: SubagentPeerMessage[]
    customSubagents: CustomSubagentDef[]
  } {
    const storageDir = this.sandbox.getSessionPersonalTempDir(session.id)
    return {
      runs: this.subagentHub.listRuns(session.id, storageDir),
      peerMessages: this.subagentHub.listPeerMessages(session.id, storageDir),
      customSubagents: this.extractCustomSubagents(session),
    }
  }

  getSessionSubagent(
    session: SessionRecord,
    subagentId: string
  ): { run: SubagentRunRecord; peerMessages: SubagentPeerMessage[] } | null {
    const storageDir = this.sandbox.getSessionPersonalTempDir(session.id)
    return this.subagentHub.getRunDetail(session.id, storageDir, subagentId)
  }

  stopSessionSubagent(session: SessionRecord, subagentId: string): { stopped: boolean } {
    const key = `${session.id}:${subagentId}`
    const ctrl = this.activeSubagentAborts.get(key)
    const storageDir = this.sandbox.getSessionPersonalTempDir(session.id)
    const detail = this.subagentHub.getRunDetail(session.id, storageDir, subagentId)
    if (ctrl) {
      try {
        ctrl.abort()
      } catch {
        // ignore
      }
      this.activeSubagentAborts.delete(key)
      return { stopped: true }
    }
    if (detail?.run && detail.run.status === "running") {
      this.subagentHub.updateRunProgress(session.id, subagentId, {
        status: "error",
        error: "Остановлено пользователем",
      })
      this.bus.publish({
        type: "session.subagent",
        userId: session.userId,
        sessionId: session.id,
        payload: {
          subagentId,
          agent: detail.run.agentName,
          role: detail.run.role,
          model: detail.run.model,
          status: "error",
          step: detail.run.step,
          maxSteps: detail.run.maxSteps,
          error: "Остановлено пользователем",
        },
      })
      return { stopped: true }
    }
    return { stopped: false }
  }

  /**
   * Returns the resolved per-session AppData temp folder path (PC AppData when PC Bridge is connected,
   * otherwise server AppData fallback). Created lazily only when the agent writes a temp file.
   */
  getSessionTempInfo(
    session: SessionRecord,
    actor?: { userId?: string; isAdmin?: boolean }
  ): { path: string; location: "pc_appdata" | "server_appdata" } {
    const clients = this.pcBridge.getClientsForUser(session.userId, actor)
    const withAppData = clients.find((c) => Boolean(c.appDataDir))
    const prefix = this.sandbox.personalTempPrefix(session.id).replace(/\/$/, "")
    if (withAppData) {
      const safeId = this.sandbox.getSessionScopeKey(session.id)
      const sepChar = withAppData.platform === "win32" ? "\\" : "/"
      const base = withAppData.appDataDir.replace(/[\\/]+$/, "")
      const tail = prefix ? `${sepChar}${prefix.replace(/\//g, sepChar)}` : ""
      return {
        path: `${base}${sepChar}session-temp${sepChar}${safeId}${tail}`,
        location: "pc_appdata",
      }
    }
    return {
      path: this.sandbox.getSessionPersonalTempDir(session.id),
      location: "server_appdata",
    }
  }

  getLastClientContext(session: SessionRecord): RequestClientContext | null {
    const raw = session.metadata?.lastClientContext
    return normalizeRequestClientContext(raw) || null
  }

  async setSessionClientContext(sessionId: string, rawCtx: RequestClientContext): Promise<void> {
    const clean = normalizeRequestClientContext(rawCtx)
    if (clean) {
      await this.recordRequestClientContext(sessionId, clean)
    }
  }

  private async recordRequestClientContext(
    sessionId: string,
    clientContext?: RequestClientContext
  ): Promise<void> {
    if (!clientContext) return
    const sess = await this.getSession(sessionId)
    if (!sess) return
    const patch: Record<string, unknown> = {
      lastClientContext: {
        ...clientContext,
        sentAt: new Date().toISOString(),
      },
    }
    // Remember each PC's own local working directory separately (never overwrites another PC's path!)
    if (clientContext.pcId && clientContext.localWorkingDir !== undefined) {
      const prevMap =
        sess.metadata?.pcLocalDirs &&
        typeof sess.metadata.pcLocalDirs === "object" &&
        !Array.isArray(sess.metadata.pcLocalDirs)
          ? { ...(sess.metadata.pcLocalDirs as Record<string, string>) }
          : {}
      prevMap[clientContext.pcId] = clientContext.localWorkingDir.trim()
      patch.pcLocalDirs = prevMap
    }
    await this.patchSessionMetadata(sessionId, patch)
  }

  async getResolvedProjectRoot(
    session: SessionRecord,
    opts?: { targetClientId?: string; actor?: { userId?: string; isAdmin?: boolean } }
  ): Promise<{ project: ProjectRecord | null; rootPath: string; targetClientId?: string; pcHostname?: string }> {
    const project = session.projectId ? await this.getProject(session.projectId) : null
    const lastCtx = this.getLastClientContext(session)
    const resolvedClient = this.pcBridge.getClientSummaryBySelector(session.userId, {
      actor: opts?.actor,
      targetClientId: opts?.targetClientId,
      preferredClientId: lastCtx?.pcId,
    })

    const pcLocalDirs =
      session.metadata?.pcLocalDirs &&
      typeof session.metadata.pcLocalDirs === "object" &&
      !Array.isArray(session.metadata.pcLocalDirs)
        ? (session.metadata.pcLocalDirs as Record<string, string>)
        : null

    if (resolvedClient) {
      // 1. Strict per-PC local folder setting (empty string "" explicitly means app personal memory / session folder!)
      if (pcLocalDirs && Object.prototype.hasOwnProperty.call(pcLocalDirs, resolvedClient.clientId)) {
        return {
          project,
          rootPath: String(pcLocalDirs[resolvedClient.clientId] || "").trim(),
          targetClientId: resolvedClient.clientId,
          pcHostname: resolvedClient.hostname,
        }
      }
      if (lastCtx?.pcId === resolvedClient.clientId && lastCtx.localWorkingDir !== undefined) {
        return {
          project,
          rootPath: lastCtx.localWorkingDir.trim(),
          targetClientId: resolvedClient.clientId,
          pcHostname: resolvedClient.hostname,
        }
      }
      // 2. Backwards-compatible fallback to legacy session.workingDir / project.rootPath ONLY if OS-compatible
      const legacyDir =
        (typeof session.metadata?.workingDir === "string" ? session.metadata.workingDir.trim() : "") ||
        project?.rootPath ||
        ""
      return {
        project,
        rootPath: legacyDir && isPathCompatibleWithPlatform(legacyDir, resolvedClient.platform) ? legacyDir : "",
        targetClientId: resolvedClient.clientId,
        pcHostname: resolvedClient.hostname,
      }
    }

    const customDir = typeof session.metadata?.workingDir === "string" ? session.metadata.workingDir.trim() : ""
    return {
      project,
      rootPath: customDir || project?.rootPath || "",
    }
  }

  /**
   * Verifies (with a 20s cache) whether `rootPath` actually exists as a directory on the target PC.
   * If the path does NOT exist on another PC, callers gracefully stay inside the session's own
   * sandbox folder instead of failing or deleting synced sandbox files!
   */
  private async verifyRootExistsOnPc(
    session: SessionRecord,
    rootPath: string,
    opts?: { targetClientId?: string; preferredClientId?: string; actor?: { userId?: string; isAdmin?: boolean } }
  ): Promise<{ exists: boolean; clientId?: string; hostname?: string; reason?: string }> {
    const cleanRoot = (rootPath || "").trim()
    if (!cleanRoot) return { exists: false, reason: "no_local_folder" }
    const lastCtx = this.getLastClientContext(session)
    const client = this.pcBridge.getClientSummaryBySelector(session.userId, {
      actor: opts?.actor,
      targetClientId: opts?.targetClientId,
      preferredClientId: opts?.preferredClientId || lastCtx?.pcId,
    })
    if (!client) return { exists: false, reason: "pc_offline" }
    if (!isPathCompatibleWithPlatform(cleanRoot, client.platform)) {
      return { exists: false, clientId: client.clientId, hostname: client.hostname, reason: "incompatible_os_path" }
    }
    const cacheKey = `${client.clientId}::${cleanRoot}`
    const now = Date.now()
    const cached = this.pcRootExistsCache.get(cacheKey)
    if (cached && cached.expiresAt > now) {
      return {
        exists: cached.exists,
        clientId: client.clientId,
        hostname: client.hostname,
        ...(cached.exists ? {} : { reason: "root_missing_on_pc" }),
      }
    }
    const fetchAndCacheRoot = async (): Promise<boolean> => {
      const rpc = await this.pcBridge.requestAndExecutePcTool({
        userId: session.userId,
        actorUserId: opts?.actor?.userId,
        isAdmin: opts?.actor?.isAdmin,
        targetClientId: client.clientId,
        sessionId: session.id,
        runId: session.activeRunId || "sync",
        toolCallId: generateId("fgroot"),
        toolName: "followg_stat_read",
        args: { path: cleanRoot, projectRoot: cleanRoot },
        reason: `Check project folder existence on ${client.hostname}: ${cleanRoot}`,
        permissionMode: "full_access",
        timeoutMs: 2_500,
      })
      const data = (rpc.ok && rpc.data && typeof rpc.data === "object" ? rpc.data : null) as {
        exists?: boolean
        isDir?: boolean
      } | null
      const exists = Boolean(data?.exists && data?.isDir)
      this.pcRootExistsCache.set(cacheKey, { exists, expiresAt: Date.now() + 120_000 })
      return exists
    }
    // Stale-while-revalidate: serve stale cache for up to 10 minutes and refresh asynchronously
    if (cached && cached.expiresAt + 8 * 60_000 > now) {
      if (!this.pcRootRefreshInFlight.has(cacheKey)) {
        this.pcRootRefreshInFlight.add(cacheKey)
        fetchAndCacheRoot()
          .catch(() => {})
          .finally(() => {
            this.pcRootRefreshInFlight.delete(cacheKey)
          })
      }
      return {
        exists: cached.exists,
        clientId: client.clientId,
        hostname: client.hostname,
        ...(cached.exists ? {} : { reason: "root_missing_on_pc" }),
      }
    }
    const exists = await fetchAndCacheRoot()
    return {
      exists,
      clientId: client.clientId,
      hostname: client.hostname,
      ...(exists ? {} : { reason: "root_missing_on_pc" }),
    }
  }

  // --- Unified Session Temp Folder (Server AppData <-> PC AppData) & .followg File Sync ---

  private canUsePcCapability(
    session: SessionRecord,
    capability: string,
    actor?: { userId?: string; isAdmin?: boolean }
  ): boolean {
    if (!this.database.getSettings().allowPcBridge) return false
    const clients = this.pcBridge.getClientsForUser(session.userId, actor)
    return clients.some(
      (c) =>
        c.capabilities.includes(capability) ||
        (capability.startsWith("session_temp_") && Boolean(c.appDataDir))
    )
  }

  private async callPcSyncTool(
    session: SessionRecord,
    toolName: string,
    args: Record<string, unknown>,
    reason: string,
    idPrefix = "pcsync",
    opts?: { initiatedBy?: "user" | "agent"; signal?: AbortSignal; targetClientId?: string; preferredClientId?: string }
  ) {
    const lastCtx = this.getLastClientContext(session)
    const preferredClientId = opts?.preferredClientId || lastCtx?.pcId
    const { rootPath } = await this.getResolvedProjectRoot(session, {
      targetClientId: opts?.targetClientId,
    })
    const isFollowgTool = toolName.startsWith("followg_")
    const isFollowgMutation = toolName === "followg_write_file" || toolName === "followg_delete_file"

    // Defense-in-depth: block sensitive host credential/shell dotfiles and paths outside PROJECT_ROOT_PATH
    if (isFollowgTool && typeof args.path === "string" && args.path.trim()) {
      const targetPath = args.path.trim()
      const sensitive = detectSensitivePcPath(targetPath)
      if (sensitive) {
        return {
          ok: false,
          status: "blocked",
          error: `Blocked sensitive PC path (${sensitive}): ${targetPath}`,
        }
      }
      if (rootPath && !isPcPathWithinRoot(targetPath, rootPath)) {
        return {
          ok: false,
          status: "blocked",
          error: `Blocked PC sync path outside project root (${rootPath}): ${targetPath}`,
        }
      }
    }

    const enrichedArgs =
      isFollowgTool && rootPath && !args.projectRoot ? { ...args, projectRoot: rootPath } : args
    const sessionPermMode = (session.metadata?.permissionMode as PcPermissionMode | undefined) || "ask_always"
    // Agent-triggered PC writes/deletes through `.followg` MUST respect session permissionMode!
    const effectiveMode: PcPermissionMode =
      isFollowgMutation && opts?.initiatedBy === "agent" ? sessionPermMode : "full_access"

    return this.pcBridge.requestAndExecutePcTool({
      userId: session.userId,
      targetClientId: opts?.targetClientId,
      preferredClientId,
      sessionId: session.id,
      runId: session.activeRunId || "sync",
      toolCallId: generateId(idPrefix),
      toolName,
      args: enrichedArgs,
      reason,
      permissionMode: effectiveMode,
      signal: opts?.signal,
    })
  }

  private getSharedFollowgStateFile(session: SessionRecord): string | null {
    if (!session.projectId || !session.sandboxPath) return null
    return join(session.sandboxPath, ".lg_followg_state.json")
  }

  private getFollowgState(session: SessionRecord): Record<string, FollowgTrackState> {
    const sharedFile = this.getSharedFollowgStateFile(session)
    if (sharedFile && existsSync(sharedFile)) {
      try {
        const parsed = JSON.parse(readFileSync(sharedFile, "utf8"))
        if (parsed && typeof parsed === "object" && !Array.isArray(parsed)) {
          return { ...(parsed as Record<string, FollowgTrackState>) }
        }
      } catch {
        // fallback to session metadata
      }
    }
    const raw = session.metadata?.followgState
    if (raw && typeof raw === "object" && !Array.isArray(raw)) {
      return { ...(raw as Record<string, FollowgTrackState>) }
    }
    return {}
  }

  private async saveFollowgState(
    session: SessionRecord,
    state: Record<string, FollowgTrackState>
  ): Promise<void> {
    const sharedFile = this.getSharedFollowgStateFile(session)
    if (sharedFile) {
      try {
        mkdirSync(session.sandboxPath, { recursive: true })
        writeFileSync(sharedFile, JSON.stringify(state, null, 2), "utf8")
      } catch {
        // non-fatal
      }
    }
    await this.patchSessionMetadata(session.id, { followgState: state })
  }

  /**
   * PC bridge mirrors the project-wide temp folder. Personal agent files are addressed inside it as
   * `<sessionId>/<file>`, which keeps temp/<sessionId>/ layout identical on PC and on the server.
   */
  private pcTempArgs(
    session: SessionRecord,
    filename: string,
    opts?: { rootRelative?: boolean }
  ): { sessionId: string; filename: string } {
    const scope = this.sandbox.getSessionScopeKey(session.id)
    const clean = (filename || "").replace(/^[/\\]+/, "").replace(/\\/g, "/")
    const prefix = this.sandbox.personalTempPrefix(session.id)
    if (opts?.rootRelative) return { sessionId: scope, filename: clean }
    if (this.sandbox.isSharedTempName(clean)) return { sessionId: scope, filename: clean }
    // Already addressed from the temp root (e.g. "<sessionId>/MEMORY.md", "sess_.../x", "context/x.md").
    if (prefix && clean.startsWith(prefix)) return { sessionId: scope, filename: clean }
    if (/^sess_[a-zA-Z0-9_-]+(\/|$)/.test(clean)) return { sessionId: scope, filename: clean }
    if (/^(context|pc-files|stray|sync|trash)(\/|$)/.test(clean)) return { sessionId: scope, filename: clean }
    return { sessionId: scope, filename: `${prefix}${clean}` }
  }

  async writeTempFileMirrored(
    session: SessionRecord,
    filename: string,
    content: string,
    opts?: { skipAutoSync?: boolean; initiatedBy?: "user" | "agent"; signal?: AbortSignal; rootRelative?: boolean }
  ): Promise<{
    ok: true
    path: string
    location: "pc_appdata" | "server_appdata"
    bytes: number
    created: boolean
    addedLines: number
    removedLines: number
    sync?: FollowgSyncSummary
  }> {
    const cleanName = filename.replace(/^[/\\]+/, "").replace(/\\/g, "/")
    // Always persist to server session-temp so .followg & scratch files stay available even when PC is offline
    const serverRes = this.sandbox.writeSessionTempFile(session.id, cleanName, content, {
      rootRelative: opts?.rootRelative,
    })
    let location: "pc_appdata" | "server_appdata" = "server_appdata"

    if (this.canUsePcCapability(session, "session_temp_write")) {
      const pcRes = await this.callPcSyncTool(
        session,
        "session_temp_write",
        { ...this.pcTempArgs(session, cleanName, { rootRelative: opts?.rootRelative }), content },
        `Mirror temp/${cleanName}`,
        "tmpw",
        { signal: opts?.signal }
      )
      if (pcRes.ok) location = "pc_appdata"
    }

    let sync: FollowgSyncSummary | undefined
    if (!opts?.skipAutoSync && cleanName === FOLLOWG_FILENAME) {
      sync = await this.syncFollowgForSession(session.id, {
        initiatedBy: opts?.initiatedBy,
        signal: opts?.signal,
      })
    }

    // Report the path as it is shown in the explorer (temp/<sessionId>/… for personal files).
    const personalPrefix = this.sandbox.personalTempPrefix(session.id)
    const shownPath =
      !opts?.rootRelative &&
      personalPrefix &&
      !cleanName.startsWith(personalPrefix) &&
      !/^sess_[a-zA-Z0-9_-]+(\/|$)/.test(cleanName) &&
      !this.sandbox.isSharedTempName(cleanName) &&
      !/^(context|pc-files|stray|sync|trash)(\/|$)/.test(cleanName)
        ? `${personalPrefix}${serverRes.path}`
        : serverRes.path

    return {
      ok: true,
      path: shownPath,
      location,
      bytes: serverRes.bytes,
      created: serverRes.created,
      addedLines: serverRes.addedLines,
      removedLines: serverRes.removedLines,
      ...(sync ? { sync } : {}),
    }
  }

  async readTempFileUnified(
    session: SessionRecord,
    filename: string,
    opts?: { rootRelative?: boolean } & SmartReadOptions
  ): Promise<{
    path: string
    content: string
    size: number
    location: "pc_appdata" | "server_appdata"
    mode?: SmartReadOptions extends never ? never : "range" | "ranges" | "head" | "tail" | "pattern" | "binary" | "media"
    media?: { mimeType: string; dataUrl: string }
    totalLines?: number
    startLine?: number
    endLine?: number
    matchCount?: number
    truncated?: boolean
    hasMore?: boolean
    isBinary?: boolean
    minifiedHint?: string
  }> {
    let cleanName = filename.replace(/\\/g, "/").replace(/^(?:\.\/|\/workspace\/|\/)+/, "")
    if (cleanName.startsWith("temp/")) cleanName = cleanName.slice(5)
    const hasSmartOpts = Boolean(
      opts &&
        (opts.startLine !== undefined ||
          opts.endLine !== undefined ||
          opts.headLines !== undefined ||
          opts.tailLines !== undefined ||
          (Array.isArray(opts.ranges) && opts.ranges.length > 0) ||
          Boolean(opts.pattern) ||
          opts.colStart !== undefined ||
          opts.colEnd !== undefined ||
          opts.maxLineChars !== undefined ||
          opts.maxChars !== undefined ||
          opts.numbered === true)
    )

    // 1. Check authoritative server session-temp copy FIRST so stale PC AppData files NEVER
    // overwrite newer server/imported files (and never fall back from personal MEMORY.md to root).
    let serverCopy: ReturnType<SandboxManager["readSessionTempFile"]> | null = null
    let serverMtimeMs = 0
    try {
      serverCopy = this.sandbox.readSessionTempFile(session.id, cleanName, opts)
      try {
        serverMtimeMs = statSync(serverCopy.fullPath).mtimeMs
      } catch {
        serverMtimeMs = 0
      }
    } catch {
      serverCopy = null
    }

    // For shared sync configs (`.followg` / `.ignoreg`), also check PC if online & newer so manual PC edits reflect immediately.
    const isSharedSyncConfig =
      cleanName === FOLLOWG_FILENAME || cleanName === IGNOREG_FILENAME
    if (
      !hasSmartOpts &&
      (!serverCopy || isSharedSyncConfig) &&
      this.canUsePcCapability(session, "session_temp_read")
    ) {
      const primaryArgs = this.pcTempArgs(session, cleanName, opts)
      const pcRes = await this.callPcSyncTool(
        session,
        "session_temp_read",
        primaryArgs,
        `Read temp/${primaryArgs.filename}`,
        "tmpr"
      )
      if (pcRes.ok && pcRes.data && typeof pcRes.data === "object") {
        const d = pcRes.data as { path?: string; content?: string; size?: number; mtimeMs?: number; truncated?: boolean }
        const pcMtimeMs = typeof d.mtimeMs === "number" ? d.mtimeMs : 0
        const pcIsNewer = !serverCopy || (pcMtimeMs > serverMtimeMs + 1000 && !d.truncated)
        if (typeof d.content === "string" && pcIsNewer) {
          if (!d.truncated) {
            try {
              this.sandbox.writeSessionTempFile(session.id, primaryArgs.filename, d.content, {
                rootRelative: true,
              })
            } catch {
              // non-fatal
            }
          }
          return {
            path: primaryArgs.filename === cleanName ? cleanName : d.path || cleanName,
            content: d.content,
            size: typeof d.size === "number" ? d.size : Buffer.byteLength(d.content, "utf8"),
            location: "pc_appdata",
            ...(d.truncated ? { truncated: true, hasMore: true } : {}),
          }
        }
      }
    }

    if (!serverCopy) {
      throw new Error(`Session temp file not found: ${cleanName}`)
    }
    return {
      path: serverCopy.path,
      content: serverCopy.content,
      size: serverCopy.size,
      location: "server_appdata",
      ...(serverCopy.mode ? { mode: serverCopy.mode } : {}),
      ...(serverCopy.media ? { media: serverCopy.media } : {}),
      ...(serverCopy.totalLines !== undefined ? { totalLines: serverCopy.totalLines } : {}),
      ...(serverCopy.startLine !== undefined ? { startLine: serverCopy.startLine } : {}),
      ...(serverCopy.endLine !== undefined ? { endLine: serverCopy.endLine } : {}),
      ...(serverCopy.matchCount !== undefined ? { matchCount: serverCopy.matchCount } : {}),
      ...(serverCopy.truncated !== undefined ? { truncated: serverCopy.truncated } : {}),
      ...(serverCopy.hasMore !== undefined ? { hasMore: serverCopy.hasMore } : {}),
      ...(serverCopy.isBinary !== undefined ? { isBinary: serverCopy.isBinary } : {}),
      ...(serverCopy.minifiedHint ? { minifiedHint: serverCopy.minifiedHint } : {}),
    }
  }

  async listTempFilesUnified(session: SessionRecord): Promise<{
    location: "pc_appdata" | "server_appdata"
    dir: string
    exists: boolean
    files: SandboxFileEntry[]
  }> {
    const serverList = this.sandbox.listSessionTempFiles(session.id)
    const byPath = new Map<string, SandboxFileEntry>()
    for (const f of serverList.files) {
      byPath.set(f.path.replace(/\\/g, "/"), { ...f, path: f.path.replace(/\\/g, "/") })
    }

    let location: "pc_appdata" | "server_appdata" = "server_appdata"
    let dir = serverList.dir
    let exists = serverList.exists

    if (this.canUsePcCapability(session, "session_temp_list")) {
      const pcRes = await this.callPcSyncTool(
        session,
        "session_temp_list",
        { sessionId: this.sandbox.getSessionScopeKey(session.id) },
        "List session temp folder",
        "tmpl"
      )
      if (pcRes.ok && pcRes.data && typeof pcRes.data === "object") {
        const d = pcRes.data as { dir?: string; exists?: boolean; files?: SandboxFileEntry[] }
        location = "pc_appdata"
        if (d.dir) dir = d.dir
        if (d.exists) exists = true
        const retiredProjectRoots = new Set(["MEMORY.md", "PLAN.md", "NOTES.md"])
        for (const f of d.files || []) {
          const norm = f.path.replace(/\\/g, "/")
          if (!norm) continue
          // Never re-introduce retired legacy project-root notes from stale PC AppData!
          if (session.projectId && retiredProjectRoots.has(norm) && !byPath.has(norm)) {
            continue
          }
          // Prefer authoritative server entry size/type if already present on server
          if (!byPath.has(norm)) {
            byPath.set(norm, { ...f, path: norm })
          }
        }
      }
    }

    // Filter out deleted `sess_*` sibling subfolders inside a project scope so dead sessions never ghost in Explorer
    let validSiblingSessionDirs: Set<string> | null = null
    if (session.projectId) {
      try {
        const liveRows = await this.database.query<{ id: string }>(
          "SELECT id FROM sessions WHERE project_id = ?",
          [session.projectId]
        )
        validSiblingSessionDirs = new Set(
          liveRows.map((r) => String(r.id).replace(/[^a-zA-Z0-9_-]/g, "_"))
        )
        validSiblingSessionDirs.add(session.id.replace(/[^a-zA-Z0-9_-]/g, "_"))
      } catch {
        validSiblingSessionDirs = null
      }
    }

    const files = Array.from(byPath.values())
      .filter((entry) => {
        if (!validSiblingSessionDirs) return true
        const m = /^(sess_[a-zA-Z0-9_-]+)(?:\/|$)/.exec(entry.path)
        if (!m) return true
        return validSiblingSessionDirs.has(m[1])
      })
      .sort((a, b) => {
        if (a.path === FOLLOWG_FILENAME) return -1
        if (b.path === FOLLOWG_FILENAME) return 1
        return a.path.localeCompare(b.path)
      })
    return { location, dir, exists: exists || files.length > 0, files }
  }

  async deleteTempFileEverywhere(
    session: SessionRecord,
    filename: string,
    opts?: { rootRelative?: boolean }
  ): Promise<{ ok: true; deleted: boolean; path: string }> {
    const cleanName = filename.replace(/^[/\\]+/, "").replace(/\\/g, "/")
    const srv = this.sandbox.deleteSessionTempFile(session.id, cleanName, opts)
    let deleted = srv.deleted
    if (this.canUsePcCapability(session, "session_temp_delete")) {
      const pcRes = await this.callPcSyncTool(
        session,
        "session_temp_delete",
        { ...this.pcTempArgs(session, cleanName, opts) },
        `Delete temp/${cleanName} everywhere`,
        "tmpd"
      )
      if (pcRes.ok && pcRes.data && typeof pcRes.data === "object" && (pcRes.data as { deleted?: boolean }).deleted) {
        deleted = true
      }
    }
    return { ok: true, deleted, path: cleanName }
  }

  private async readFollowgRaw(session: SessionRecord): Promise<string> {
    try {
      const f = await this.readTempFileUnified(session, FOLLOWG_FILENAME)
      return f.content
    } catch {
      return ""
    }
  }

  async getFollowgInfo(session: SessionRecord): Promise<{
    exists: boolean
    raw: string
    entries: Array<FollowgEntry & { synced: boolean; lastSyncedAt?: string; pendingDelete?: boolean }>
    pcOnline: boolean
  }> {
    const raw = await this.readFollowgRaw(session)
    const { rootPath } = await this.getResolvedProjectRoot(session)
    const { entries } = parseFollowgContent(raw, rootPath)
    const state = this.getFollowgState(session)
    return {
      exists: raw.trim().length > 0 || entries.length > 0,
      raw,
      entries: entries.map((e) => {
        const st = state[e.sandboxPath]
        return {
          ...e,
          synced: Boolean(st?.lastHash && !st.pendingDelete),
          lastSyncedAt: st?.syncedAt,
          pendingDelete: st?.pendingDelete,
        }
      }),
      pcOnline: this.pcBridge.isPcOnlineForUser(session.userId),
    }
  }

  private async readIgnoregRaw(session: SessionRecord): Promise<string> {
    try {
      const res = await this.readTempFileUnified(session, IGNOREG_FILENAME)
      return res.content
    } catch {
      return ""
    }
  }

  private async getIgnoregMatcher(session: SessionRecord, extraRaw?: string): Promise<IgnoregMatcher> {
    const tempRaw = await this.readIgnoregRaw(session)
    return new IgnoregMatcher([tempRaw || DEFAULT_IGNOREG_CONTENT, extraRaw])
  }

  async patchSessionMetadata(sessionId: string, patch: Record<string, unknown>): Promise<void> {
    const sess = await this.getSession(sessionId)
    if (!sess) return
    const nextMeta = { ...sess.metadata, ...patch }
    const now = new Date().toISOString()
    await this.database.execute("UPDATE sessions SET metadata_json = ?, updated_at = ? WHERE id = ?", [
      JSON.stringify(nextMeta),
      now,
      sessionId,
    ])
  }

  /**
   * Verifies whether the session's sandbox directory is still the same intact workspace
   * (protecting against accidental mass deletion on PC if a container/volume was reset).
   */
  private async verifyOrStampSandboxMarker(session: SessionRecord): Promise<boolean> {
    const markerFile = join(session.sandboxPath, ".lg_sandbox_marker")
    const expectedId =
      typeof session.metadata?.sandboxInstanceId === "string"
        ? session.metadata.sandboxInstanceId
        : ""
    if (existsSync(markerFile)) {
      try {
        const diskId = readFileSync(markerFile, "utf8").trim()
        if (expectedId && diskId === expectedId) return true
        if (!expectedId && diskId) {
          await this.patchSessionMetadata(session.id, { sandboxInstanceId: diskId })
          return true
        }
      } catch {
        // fall through
      }
    }
    // Marker missing or mismatched -> re-stamp and signal sandbox was recreated/uninitialized!
    const nextId = expectedId || generateId("sbx")
    try {
      writeFileSync(markerFile, nextId, "utf8")
      if (!expectedId) await this.patchSessionMetadata(session.id, { sandboxInstanceId: nextId })
    } catch {
      // non-fatal
    }
    return false
  }

  private async readTempFileLocalFirst(session: SessionRecord, filename: string): Promise<string> {
    try {
      const local = this.sandbox.readSessionTempFile(session.id, filename)
      if (typeof local.content === "string") return local.content
    } catch {
      // fall back to unified PC read when not yet mirrored locally
    }
    try {
      const res = await this.readTempFileUnified(session, filename)
      return res.content
    } catch {
      return ""
    }
  }

  private async syncSingleTrackedFile(
    session: SessionRecord,
    sandboxPath: string,
    pcPath: string,
    direction?: "to_pc" | "from_pc",
    knownContent?: string,
    opts?: { initiatedBy?: "user" | "agent"; signal?: AbortSignal }
  ): Promise<void> {
    if (!pcPath) return
    const pcOnline = this.canUsePcCapability(session, "followg_stat_read")
    const state = this.getFollowgState(session)
    const now = new Date().toISOString()

    if (direction === "to_pc") {
      const sb = this.sandbox.statAndReadFile(session.sandboxPath, sandboxPath)
      if (!sb.exists || sb.isDir || sb.tooLarge || typeof sb.content !== "string") return
      if (!pcOnline) {
        // CRITICAL: keep prior synced `lastHash` & `pcMtimeMs` intact and flag `dirtyInSandbox: true`
        // so that when PC Bridge reconnects, this offline sandbox edit ALWAYS pushes to PC instead of being overwritten!
        const prev = state[sandboxPath]
        state[sandboxPath] = {
          sandboxPath,
          pcPath,
          lastHash: prev?.lastHash || "",
          sandboxMtimeMs: sb.mtimeMs || Date.now(),
          pcMtimeMs: prev?.pcMtimeMs || 0,
          syncedAt: prev?.syncedAt || now,
          dirtyInSandbox: true,
        }
        await this.saveFollowgState(session, state)
        return
      }
      // Cross-PC safety: if the target PC does not have this project folder, work inside session sandbox cleanly!
      const { rootPath } = await this.getResolvedProjectRoot(session)
      if (rootPath) {
        const rootCheck = await this.verifyRootExistsOnPc(session, rootPath)
        if (!rootCheck.exists) return
      } else {
        return
      }
      const wr = await this.callPcSyncTool(
        session,
        "followg_write_file",
        { path: pcPath, content: sb.content },
        `Sync ${sandboxPath} -> PC`,
        "fgwr",
        opts
      )
      if (wr.ok) {
        const wrData = (wr.data || {}) as { mtimeMs?: number; sha256?: string }
        state[sandboxPath] = {
          sandboxPath,
          pcPath,
          lastHash: wrData.sha256 || sb.sha256 || "",
          sandboxMtimeMs: sb.mtimeMs || Date.now(),
          pcMtimeMs: wrData.mtimeMs || Date.now(),
          syncedAt: now,
          dirtyInSandbox: false,
        }
        await this.saveFollowgState(session, state)
      }
      return
    }

    // direction === "from_pc": hydrate single file into sandbox with zero full-repo scan
    if (typeof knownContent === "string") {
      this.sandbox.writeFile(session.sandboxPath, sandboxPath, knownContent)
      const afterSb = this.sandbox.statAndReadFile(session.sandboxPath, sandboxPath)
      state[sandboxPath] = {
        sandboxPath,
        pcPath,
        lastHash: afterSb.sha256 || "",
        sandboxMtimeMs: afterSb.mtimeMs || Date.now(),
        pcMtimeMs: Date.now(),
        syncedAt: now,
        dirtyInSandbox: false,
      }
      await this.saveFollowgState(session, state)
      return
    }

    if (!pcOnline) return
    const pcRpc = await this.callPcSyncTool(
      session,
      "followg_stat_read",
      { path: pcPath },
      `Sync ${pcPath} -> sandbox`,
      "fgst"
    )
    if (!pcRpc.ok || !pcRpc.data || typeof pcRpc.data !== "object") return
    const pc = pcRpc.data as { exists?: boolean; isDir?: boolean; tooLarge?: boolean; mtimeMs?: number; sha256?: string; content?: string }
    if (!pc.exists || pc.isDir || pc.tooLarge || typeof pc.content !== "string") return
    this.sandbox.writeFile(session.sandboxPath, sandboxPath, pc.content)
    const afterSb = this.sandbox.statAndReadFile(session.sandboxPath, sandboxPath)
    state[sandboxPath] = {
      sandboxPath,
      pcPath,
      lastHash: pc.sha256 || afterSb.sha256 || "",
      sandboxMtimeMs: afterSb.mtimeMs || Date.now(),
      pcMtimeMs: pc.mtimeMs || Date.now(),
      syncedAt: now,
      dirtyInSandbox: false,
    }
    await this.saveFollowgState(session, state)
  }

  async trackFileInFollowg(
    session: SessionRecord,
    sandboxPath: string,
    pcPath: string,
    opts?: {
      syncNow?: boolean
      direction?: "to_pc" | "from_pc"
      knownContent?: string
      initiatedBy?: "user" | "agent"
      signal?: AbortSignal
    }
  ): Promise<boolean> {
    if (isDirectoryLikeLine(sandboxPath) || (pcPath && isDirectoryLikeLine(pcPath))) {
      return false
    }
    if (pcPath && detectSensitivePcPath(pcPath)) {
      return false
    }
    // Never track files inside temp/ itself
    const normSb = sandboxPath.replace(/\\/g, "/").replace(/^\/+/, "")
    if (normSb === "temp" || normSb.startsWith("temp/")) return false

    // Fast local-first .ignoreg check (avoids blocking PC Bridge roundtrips on every edit!)
    const ignoregRaw = await this.readTempFileLocalFirst(session, IGNOREG_FILENAME)
    const ignoreg = new IgnoregMatcher([ignoregRaw || DEFAULT_IGNOREG_CONTENT])
    if (ignoreg.isIgnored(normSb, false)) return false

    // Double check on disk that sandboxPath is not a directory
    try {
      const sbStat = this.sandbox.statAndReadFile(session.sandboxPath, normSb)
      if (sbStat.exists && sbStat.isDir) return false
    } catch {
      return false
    }

    const { rootPath } = await this.getResolvedProjectRoot(session)
    if (rootPath && pcPath && !isPcPathWithinRoot(pcPath, rootPath)) {
      return false
    }
    const existingRaw = await this.readTempFileLocalFirst(session, FOLLOWG_FILENAME)
    const { content, added } = addFileToFollowgText(existingRaw, normSb, pcPath, rootPath)
    if (added) {
      await this.writeTempFileMirrored(session, FOLLOWG_FILENAME, content, { skipAutoSync: true })
    }
    if (opts?.syncNow !== false) {
      if (opts?.direction && pcPath) {
        await this.syncSingleTrackedFile(session, normSb, pcPath, opts.direction, opts.knownContent, {
          initiatedBy: opts.initiatedBy,
          signal: opts.signal,
        })
      } else {
        await this.syncFollowgForSession(session.id, {
          initiatedBy: opts?.initiatedBy,
          signal: opts?.signal,
        })
      }
    }
    return added
  }

  async inspectProjectOnPc(
    session: SessionRecord,
    opts?: { subPath?: string; maxDepth?: number; maxFiles?: number }
  ): Promise<{
    ok: boolean
    error?: string
    rootPath?: string
    files: Array<{ relPath: string; pcPath: string; size: number; mtimeMs: number }>
    dirs: Array<{ relPath: string; fileCount: number; totalBytes: number }>
    ignoredCount: number
    truncated: boolean
    projectIgnoreg?: string
  }> {
    const { rootPath } = await this.getResolvedProjectRoot(session)
    if (!rootPath) {
      return {
        ok: false,
        error: "Эта сессия не привязана к папке проекта на ПК.",
        files: [],
        dirs: [],
        ignoredCount: 0,
        truncated: false,
      }
    }
    if (!this.canUsePcCapability(session, "followg_scan_tree")) {
      return {
        ok: false,
        error: "ПК не подключён или Desktop-клиент нужно обновить для сканирования дерева.",
        files: [],
        dirs: [],
        ignoredCount: 0,
        truncated: false,
      }
    }
    const ignoreg = await this.getIgnoregMatcher(session)
    const target = opts?.subPath?.trim() || "."
    const rpc = await this.callPcSyncTool(
      session,
      "followg_scan_tree",
      {
        rootPath,
        targetPaths: [target],
        ignorePatterns: ignoreg.getRawPatterns(),
        maxDepth: opts?.maxDepth ?? 5,
        maxFiles: opts?.maxFiles ?? 350,
      },
      `Inspect project tree: ${target}`,
      "fgsc"
    )
    if (!rpc.ok || !rpc.data || typeof rpc.data !== "object") {
      return {
        ok: false,
        error: rpc.error || "Failed to scan project tree on PC",
        files: [],
        dirs: [],
        ignoredCount: 0,
        truncated: false,
      }
    }
    const d = rpc.data as {
      ok?: boolean
      error?: string
      rootPath?: string
      files?: Array<{ relPath: string; pcPath: string; size: number; mtimeMs: number }>
      dirs?: Array<{ relPath: string; fileCount: number; totalBytes: number }>
      ignoredCount?: number
      truncated?: boolean
      projectIgnoreg?: string
    }
    return {
      ok: d.ok !== false,
      error: d.error,
      rootPath: d.rootPath || rootPath,
      files: d.files || [],
      dirs: d.dirs || [],
      ignoredCount: Number(d.ignoredCount || 0),
      truncated: Boolean(d.truncated),
      projectIgnoreg: d.projectIgnoreg,
    }
  }

  async syncPathsIntoFollowg(
    session: SessionRecord,
    rawPaths: string[],
    opts?: { maxFiles?: number }
  ): Promise<{
    ok: boolean
    error?: string
    addedFiles: string[]
    alreadyTracked: number
    ignoredCount: number
    truncated: boolean
    sync?: FollowgSyncSummary
  }> {
    const cleanPaths = rawPaths.map((p) => String(p || "").trim()).filter(Boolean)
    if (cleanPaths.length === 0) {
      return { ok: false, error: "Укажите хотя бы один путь к файлу или папке.", addedFiles: [], alreadyTracked: 0, ignoredCount: 0, truncated: false }
    }
    const { rootPath } = await this.getResolvedProjectRoot(session)
    if (!rootPath && cleanPaths.some((p) => !p.startsWith("/") && !/^[a-zA-Z]:[\\/]/.test(p))) {
      return {
        ok: false,
        error: "Для относительных путей сессия должна быть привязана к папке проекта на ПК.",
        addedFiles: [],
        alreadyTracked: 0,
        ignoredCount: 0,
        truncated: false,
      }
    }
    if (!this.canUsePcCapability(session, "followg_scan_tree")) {
      return {
        ok: false,
        error: "ПК не подключён (PC Bridge offline).",
        addedFiles: [],
        alreadyTracked: 0,
        ignoredCount: 0,
        truncated: false,
      }
    }

    const ignoreg = await this.getIgnoregMatcher(session)
    const maxFiles = Math.min(250, Math.max(1, Number(opts?.maxFiles || 80)))
    const rpc = await this.callPcSyncTool(
      session,
      "followg_scan_tree",
      {
        rootPath: rootPath || "/",
        targetPaths: cleanPaths,
        ignorePatterns: ignoreg.getRawPatterns(),
        maxDepth: 8,
        maxFiles,
      },
      `Index & sync paths: ${cleanPaths.slice(0, 3).join(", ")}`,
      "fgix"
    )
    if (!rpc.ok || !rpc.data || typeof rpc.data !== "object") {
      return {
        ok: false,
        error: rpc.error || "PC scan failed",
        addedFiles: [],
        alreadyTracked: 0,
        ignoredCount: 0,
        truncated: false,
      }
    }

    const d = rpc.data as {
      files?: Array<{ relPath: string; pcPath: string; size: number }>
      ignoredCount?: number
      truncated?: boolean
    }
    let rawFollowg = await this.readFollowgRaw(session)
    const addedFiles: string[] = []
    let alreadyTracked = 0

    for (const f of d.files || []) {
      const sbPath = mapPcPathToSandboxPath(f.pcPath, rootPath)
      const res = addFileToFollowgText(rawFollowg, sbPath, f.pcPath, rootPath)
      if (res.added) {
        rawFollowg = res.content
        addedFiles.push(sbPath)
      } else {
        alreadyTracked++
      }
    }

    if (addedFiles.length > 0) {
      await this.writeTempFileMirrored(session, FOLLOWG_FILENAME, rawFollowg, { skipAutoSync: true })
    }
    const sync = await this.syncFollowgForSession(session.id)
    return {
      ok: true,
      addedFiles,
      alreadyTracked,
      ignoredCount: Number(d.ignoredCount || 0),
      truncated: Boolean(d.truncated),
      sync,
    }
  }

  async addIgnorePatterns(
    session: SessionRecord,
    patterns: string[],
    pruneFollowg = true
  ): Promise<{ ok: true; added: string[]; prunedFromFollowg: string[] }> {
    const existingRaw = (await this.readIgnoregRaw(session)) || DEFAULT_IGNOREG_CONTENT
    const { content, added } = addPatternsToIgnoregText(existingRaw, patterns)
    if (added.length > 0 || !(await this.readIgnoregRaw(session))) {
      await this.writeTempFileMirrored(session, IGNOREG_FILENAME, content, { skipAutoSync: true })
    }

    const prunedFromFollowg: string[] = []
    if (pruneFollowg) {
      const matcher = new IgnoregMatcher([content])
      const { rootPath } = await this.getResolvedProjectRoot(session)
      let rawFollowg = await this.readFollowgRaw(session)
      const { entries } = parseFollowgContent(rawFollowg, rootPath)
      let dirty = false
      for (const e of entries) {
        if (matcher.isIgnored(e.sandboxPath, false)) {
          const rem = removeFileFromFollowgText(rawFollowg, { sandboxPath: e.sandboxPath, pcPath: e.pcPath }, rootPath)
          if (rem.removed) {
            rawFollowg = rem.content
            dirty = true
            prunedFromFollowg.push(e.sandboxPath)
          }
        }
      }
      if (dirty) {
        await this.writeTempFileMirrored(session, FOLLOWG_FILENAME, rawFollowg, { skipAutoSync: true })
      }
    }

    this.bus.publish({
      type: "session.updated",
      userId: session.userId,
      sessionId: session.id,
      payload: { action: "ignoreg_updated" },
    })
    return { ok: true, added, prunedFromFollowg }
  }

  /**
   * Smart automatic sync when a session belongs to a Project with a root folder on PC:
   * - Seeds `temp/.ignoreg` with safe defaults (plus any project-root `.ignoreg`).
   * - Small/clean projects (<= 60 eligible text files & <= 4 MB) are auto-indexed & synced in full.
   * - Large projects auto-sync root manifests/docs only and save a compact folder map for the AI
   *   so the AI collaborates via `followg_ignore_add` + `followg_sync_paths` without pulling junk!
   */
  async maybeAutoSyncProjectSession(sessionId: string): Promise<void> {
    const session = await this.getSession(sessionId)
    if (!session || !session.projectId) return
    if (session.metadata?.projectAutoSynced) return
    const { rootPath } = await this.getResolvedProjectRoot(session)
    if (!rootPath) return
    if (!this.canUsePcCapability(session, "followg_scan_tree")) return

    // Seed default temp/.ignoreg if missing
    const existingIgnore = await this.readIgnoregRaw(session)
    const scan = await this.inspectProjectOnPc(session, { maxDepth: 6, maxFiles: 250 })
    if (!scan.ok) return

    if (!existingIgnore) {
      const mergedIgnore = scan.projectIgnoreg?.trim()
        ? `${DEFAULT_IGNOREG_CONTENT}\n# Из .ignoreg проекта\n${scan.projectIgnoreg.trim()}\n`
        : DEFAULT_IGNOREG_CONTENT
      await this.writeTempFileMirrored(session, IGNOREG_FILENAME, mergedIgnore, { skipAutoSync: true })
    }

    // Clean sandbox mode (Option A): NEVER silently mirror PC project files into `/workspace`!
    // Only seed `temp/.ignoreg` and record a compact folder overview for the AI prompt.
    // Files enter `/workspace` only when created/edited in sandbox, cloned via Git, or explicitly synced via `followg_sync_paths` / `.followg`.
    const dirSummaryLines = scan.dirs
      .slice(0, 35)
      .map((d) => `  - ${d.relPath}/ (${d.fileCount} files, ${Math.round(d.totalBytes / 1024)} KB)`)
    const projectTreeSummary = [
      `Total eligible files scanned: ${scan.files.length}${scan.truncated ? "+" : ""} (ignored: ${scan.ignoredCount})`,
      "Sandbox sync mode: ON_DEMAND (clean sandbox — edits made in `/workspace` auto-sync to PC when online/reconnected; use `followg_sync_paths` or Git attach for explicit offline copies)",
      ...(dirSummaryLines.length > 0 ? ["Directories:", ...dirSummaryLines] : []),
    ].join("\n")

    await this.patchSessionMetadata(session.id, {
      projectAutoSynced: true,
      projectTreeSummary,
    })
  }

  async syncFollowgForUser(userId: string): Promise<void> {
    const rows = await this.database.query<Record<string, unknown>>(
      "SELECT * FROM sessions WHERE user_id = ? ORDER BY updated_at DESC LIMIT 40",
      [userId]
    )
    // Deduplicate by shared project scope so a multi-session project syncs once cleanly on reconnect!
    const seenScopes = new Set<string>()
    for (const row of rows) {
      const sess = this.mapSessionRow(row)
      const scopeKey = sess.projectId ? `proj:${sess.projectId}` : sess.id
      if (seenScopes.has(scopeKey)) continue
      seenScopes.add(scopeKey)
      const state = this.getFollowgState(sess)
      const hasPending = Object.values(state).some((s) => s.pendingDelete || s.dirtyInSandbox)
      const tempList = this.sandbox.listSessionTempFiles(sess.id)
      const hasFollowg = tempList.files.some((f) => f.path === FOLLOWG_FILENAME)
      if (hasFollowg || hasPending) {
        await this.syncFollowgForSession(sess.id).catch(() => {})
      }
    }
  }

  /**
   * Bidirectional file-only sync driven by `temp/.followg`.
   * - Directories are strictly ignored.
   * - If a previously synced file is deleted on EITHER side, it is deleted everywhere and removed from `.followg`.
   */
  async syncFollowgForSession(
    sessionId: string,
    opts?: { manual?: boolean; initiatedBy?: "user" | "agent"; signal?: AbortSignal; targetClientId?: string }
  ): Promise<FollowgSyncSummary> {
    const emptySummary: FollowgSyncSummary = {
      ok: true,
      pcOnline: false,
      entries: [],
      syncedToPc: [],
      syncedToSandbox: [],
      deletedEverywhere: [],
      pendingDeletes: [],
      skipped: [],
    }
    if (this.syncingSessions.has(sessionId)) return emptySummary
    const session = await this.getSession(sessionId)
    if (!session) return emptySummary

    this.syncingSessions.add(sessionId)
    let emittedStart = false
    try {
      const pcOnline = this.canUsePcCapability(session, "followg_stat_read")
      const { rootPath, targetClientId } = await this.getResolvedProjectRoot(session, {
        targetClientId: opts?.targetClientId,
      })

      // Cross-PC missing-path safety: if the active PC has NO local folder configured (empty = app personal memory)
      // OR the configured root path does NOT exist on that PC, NEVER treat sandbox files as deleted on PC!
      // Stay cleanly inside the session's own folder (sandbox + session temp).
      if (pcOnline) {
        if (!rootPath) {
          return {
            ...emptySummary,
            ok: true,
            pcOnline: true,
            skipped: [{ line: "(session-folder)", reason: "no_local_folder_using_session_memory" }],
          }
        }
        const rootCheck = await this.verifyRootExistsOnPc(session, rootPath, {
          targetClientId: opts?.targetClientId || targetClientId,
        })
        if (!rootCheck.exists) {
          return {
            ...emptySummary,
            ok: true,
            pcOnline: true,
            skipped: [{ line: rootPath, reason: "root_missing_on_pc_using_session_folder" }],
          }
        }
      }
      const state = this.getFollowgState(session)
      const ignoreg = await this.getIgnoregMatcher(session)
      const sandboxIntact = await this.verifyOrStampSandboxMarker(session)
      let rawFollowg = await this.readFollowgRaw(session)
      let followgDirty = false

      const syncedToPc: string[] = []
      const syncedToSandbox: string[] = []
      const deletedEverywhere: string[] = []
      const pendingDeletes: string[] = []

      const pendingCount = Object.values(state).filter((s) => s.pendingDelete).length
      const { entries: parsedEntries, skipped } = parseFollowgContent(rawFollowg, rootPath)
      // Enforce .ignoreg: skip ignored paths cleanly (never push/pull/delete them)
      const entries: FollowgEntry[] = []
      for (const e of parsedEntries) {
        if (ignoreg.isIgnored(e.sandboxPath, false)) {
          skipped.push({ line: e.rawLine, reason: "ignored_by_ignoreg" })
        } else {
          entries.push(e)
        }
      }

      // Mass-vanish protection: if sandbox directory was reset/wiped (e.g. volume migration),
      // re-hydrate from PC instead of interpreting missing sandbox files as deletions!
      let prevSyncedCount = 0
      let missingInSandboxCount = 0
      for (const e of entries) {
        const prev = state[e.sandboxPath]
        if (prev?.lastHash && prev.sandboxMtimeMs > 0) {
          prevSyncedCount++
          const sbCheck = this.sandbox.statAndReadFile(session.sandboxPath, e.sandboxPath)
          if (!sbCheck.exists) missingInSandboxCount++
        }
      }
      const allowPassivePcDeletion =
        sandboxIntact && !(prevSyncedCount >= 2 && missingInSandboxCount === prevSyncedCount)

      const totalWork = pendingCount + entries.length
      if (pcOnline && totalWork > 0) {
        emittedStart = true
        this.bus.publish({
          type: "followg.sync_start",
          userId: session.userId,
          sessionId: session.id,
          payload: {
            sessionTitle: session.title,
            count: totalWork,
            manual: Boolean(opts?.manual),
          },
        })
      }

      // 1. Flush pending deletions queued while PC was offline
      for (const [key, st] of Object.entries(state)) {
        if (!st.pendingDelete) continue
        if (!pcOnline) {
          pendingDeletes.push(st.sandboxPath)
          continue
        }
        if (st.pcPath) {
          await this.callPcSyncTool(
            session,
            "followg_delete_file",
            { path: st.pcPath },
            `Delete removed tracked file on PC: ${st.pcPath}`,
            "fgdel"
          )
        }
        deletedEverywhere.push(st.sandboxPath)
        delete state[key]
      }

      // Pre-fetch PC file stats concurrently in batches of 8 instead of 1-by-1 sequential roundtrips
      const prefetchedPcStats = new Map<string, Awaited<ReturnType<AgentSessionRunner["callPcSyncTool"]>>>()
      if (pcOnline) {
        const pcTargets = entries.filter((e) => Boolean(e.pcPath))
        const BATCH_SIZE = 8
        for (let b = 0; b < pcTargets.length; b += BATCH_SIZE) {
          const chunk = pcTargets.slice(b, b + BATCH_SIZE)
          await Promise.all(
            chunk.map(async (entry) => {
              const res = await this.callPcSyncTool(
                session,
                "followg_stat_read",
                { path: entry.pcPath },
                `Inspect tracked file: ${entry.pcPath}`,
                "fgst"
              )
              prefetchedPcStats.set(entry.sandboxPath, res)
            })
          )
        }
      }

      const activeEntries: FollowgEntry[] = []

      for (const entry of entries) {
        const sb = this.sandbox.statAndReadFile(session.sandboxPath, entry.sandboxPath)
        if (sb.exists && sb.isDir) {
          skipped.push({ line: entry.rawLine, reason: "directory_ignored" })
          continue
        }
        if (!entry.pcPath) {
          activeEntries.push(entry)
          skipped.push({ line: entry.rawLine, reason: "no_project_root_for_relative_path" })
          continue
        }
        if (!pcOnline) {
          activeEntries.push(entry)
          if (sb.exists && sb.sha256 && !state[entry.sandboxPath]) {
            state[entry.sandboxPath] = {
              sandboxPath: entry.sandboxPath,
              pcPath: entry.pcPath,
              lastHash: sb.sha256,
              sandboxMtimeMs: sb.mtimeMs || Date.now(),
              pcMtimeMs: 0,
              syncedAt: new Date().toISOString(),
            }
          }
          continue
        }

        const pcRpc =
          prefetchedPcStats.get(entry.sandboxPath) ||
          (await this.callPcSyncTool(
            session,
            "followg_stat_read",
            { path: entry.pcPath },
            `Inspect tracked file: ${entry.pcPath}`,
            "fgst"
          ))
        if (!pcRpc.ok || !pcRpc.data || typeof pcRpc.data !== "object") {
          activeEntries.push(entry)
          skipped.push({ line: entry.rawLine, reason: pcRpc.error || "pc_read_failed" })
          continue
        }
        const pc = pcRpc.data as {
          exists: boolean
          isDir: boolean
          size?: number
          mtimeMs?: number
          sha256?: string
          content?: string
          tooLarge?: boolean
        }

        if (pc.exists && pc.isDir) {
          skipped.push({ line: entry.rawLine, reason: "directory_ignored" })
          continue
        }
        if (sb.tooLarge || pc.tooLarge) {
          activeEntries.push(entry)
          skipped.push({ line: entry.rawLine, reason: "file_too_large" })
          continue
        }

        const prev = state[entry.sandboxPath]
        const now = new Date().toISOString()

        // Case A: Exists on BOTH sides
        if (sb.exists && pc.exists && sb.sha256 && pc.sha256) {
          if (sb.sha256 === pc.sha256) {
            state[entry.sandboxPath] = {
              sandboxPath: entry.sandboxPath,
              pcPath: entry.pcPath,
              lastHash: sb.sha256,
              sandboxMtimeMs: sb.mtimeMs || Date.now(),
              pcMtimeMs: pc.mtimeMs || Date.now(),
              syncedAt: now,
            }
            activeEntries.push(entry)
          } else {
            const sbChanged = Boolean(prev?.dirtyInSandbox) || !prev || !prev.lastHash || sb.sha256 !== prev.lastHash
            const pcChanged = !prev || !prev.lastHash || pc.sha256 !== prev.lastHash
            let pushToPc = false
            if (prev?.dirtyInSandbox && (!pcChanged || (sb.mtimeMs || 0) >= (pc.mtimeMs || 0))) pushToPc = true
            else if (sbChanged && !pcChanged) pushToPc = true
            else if (!sbChanged && pcChanged) pushToPc = false
            else pushToPc = (sb.mtimeMs || 0) >= (pc.mtimeMs || 0)

            if (pushToPc && typeof sb.content === "string") {
              const wr = await this.callPcSyncTool(
                session,
                "followg_write_file",
                { path: entry.pcPath, content: sb.content },
                `Sync ${entry.sandboxPath} -> PC`,
                "fgwr",
                { initiatedBy: opts?.initiatedBy, signal: opts?.signal }
              )
              if (wr.ok) {
                const wrData = (wr.data || {}) as { mtimeMs?: number; sha256?: string }
                state[entry.sandboxPath] = {
                  sandboxPath: entry.sandboxPath,
                  pcPath: entry.pcPath,
                  lastHash: wrData.sha256 || sb.sha256,
                  sandboxMtimeMs: sb.mtimeMs || Date.now(),
                  pcMtimeMs: wrData.mtimeMs || Date.now(),
                  syncedAt: now,
                  dirtyInSandbox: false,
                }
                syncedToPc.push(entry.sandboxPath)
              }
            } else if (!pushToPc && typeof pc.content === "string") {
              this.sandbox.writeFile(session.sandboxPath, entry.sandboxPath, pc.content)
              const afterSb = this.sandbox.statAndReadFile(session.sandboxPath, entry.sandboxPath)
              state[entry.sandboxPath] = {
                sandboxPath: entry.sandboxPath,
                pcPath: entry.pcPath,
                lastHash: pc.sha256,
                sandboxMtimeMs: afterSb.mtimeMs || Date.now(),
                pcMtimeMs: pc.mtimeMs || Date.now(),
                syncedAt: now,
                dirtyInSandbox: false,
              }
              syncedToSandbox.push(entry.sandboxPath)
            }
            activeEntries.push(entry)
          }
          continue
        }

        // Case B: Exists ONLY in Sandbox
        if (sb.exists && !pc.exists) {
          if (!prev?.dirtyInSandbox && prev?.lastHash && prev.pcMtimeMs > 0) {
            // Previously existed on PC -> deleted on PC -> DELETE EVERYWHERE!
            try {
              this.sandbox.deleteFile(session.sandboxPath, entry.sandboxPath)
            } catch {
              // ignore
            }
            delete state[entry.sandboxPath]
            const rem = removeFileFromFollowgText(rawFollowg, { sandboxPath: entry.sandboxPath, pcPath: entry.pcPath }, rootPath)
            if (rem.removed) {
              rawFollowg = rem.content
              followgDirty = true
            }
            deletedEverywhere.push(entry.sandboxPath)
          } else if (typeof sb.content === "string") {
            // New (or offline-edited) sandbox file -> push to PC
            const wr = await this.callPcSyncTool(
              session,
              "followg_write_file",
              { path: entry.pcPath, content: sb.content },
              `Create tracked file on PC: ${entry.pcPath}`,
              "fgwr",
              { initiatedBy: opts?.initiatedBy, signal: opts?.signal }
            )
            if (wr.ok) {
              const wrData = (wr.data || {}) as { mtimeMs?: number; sha256?: string }
              state[entry.sandboxPath] = {
                sandboxPath: entry.sandboxPath,
                pcPath: entry.pcPath,
                lastHash: wrData.sha256 || sb.sha256 || "",
                sandboxMtimeMs: sb.mtimeMs || Date.now(),
                pcMtimeMs: wrData.mtimeMs || Date.now(),
                syncedAt: now,
                dirtyInSandbox: false,
              }
              syncedToPc.push(entry.sandboxPath)
            }
            activeEntries.push(entry)
          }
          continue
        }

        // Case C: Exists ONLY on PC
        if (!sb.exists && pc.exists) {
          if (prev?.lastHash && prev.sandboxMtimeMs > 0 && allowPassivePcDeletion) {
            // Previously existed in an intact sandbox -> explicitly deleted in sandbox -> DELETE EVERYWHERE!
            await this.callPcSyncTool(
              session,
              "followg_delete_file",
              { path: entry.pcPath },
              `Delete removed tracked file on PC: ${entry.pcPath}`,
              "fgdel",
              { initiatedBy: opts?.initiatedBy, signal: opts?.signal }
            )
            delete state[entry.sandboxPath]
            const rem = removeFileFromFollowgText(rawFollowg, { sandboxPath: entry.sandboxPath, pcPath: entry.pcPath }, rootPath)
            if (rem.removed) {
              rawFollowg = rem.content
              followgDirty = true
            }
            deletedEverywhere.push(entry.sandboxPath)
          } else if (typeof pc.content === "string") {
            // Tracked PC file needed by agent -> pull into sandbox
            this.sandbox.writeFile(session.sandboxPath, entry.sandboxPath, pc.content)
            const afterSb = this.sandbox.statAndReadFile(session.sandboxPath, entry.sandboxPath)
            state[entry.sandboxPath] = {
              sandboxPath: entry.sandboxPath,
              pcPath: entry.pcPath,
              lastHash: pc.sha256 || afterSb.sha256 || "",
              sandboxMtimeMs: afterSb.mtimeMs || Date.now(),
              pcMtimeMs: pc.mtimeMs || Date.now(),
              syncedAt: now,
            }
            syncedToSandbox.push(entry.sandboxPath)
            activeEntries.push(entry)
          }
          continue
        }

        // Case D: Missing on BOTH sides -> clean up stale entry
        delete state[entry.sandboxPath]
        const rem = removeFileFromFollowgText(rawFollowg, { sandboxPath: entry.sandboxPath, pcPath: entry.pcPath }, rootPath)
        if (rem.removed) {
          rawFollowg = rem.content
          followgDirty = true
        }
        deletedEverywhere.push(entry.sandboxPath)
      }

      if (followgDirty) {
        await this.writeTempFileMirrored(session, FOLLOWG_FILENAME, rawFollowg, { skipAutoSync: true })
      }
      await this.saveFollowgState(session, state)

      if (syncedToPc.length > 0 || syncedToSandbox.length > 0 || deletedEverywhere.length > 0) {
        this.bus.publish({
          type: "session.updated",
          userId: session.userId,
          sessionId: session.id,
          payload: {
            action: "followg_synced",
            ...(session.projectId ? { projectId: session.projectId } : {}),
          },
        })
      }

      if (
        emittedStart ||
        opts?.manual ||
        syncedToPc.length > 0 ||
        syncedToSandbox.length > 0 ||
        deletedEverywhere.length > 0
      ) {
        this.bus.publish({
          type: "followg.synced",
          userId: session.userId,
          sessionId: session.id,
          payload: {
            sessionTitle: session.title,
            ...(session.projectId ? { projectId: session.projectId } : {}),
            pcOnline,
            manual: Boolean(opts?.manual),
            syncedToPc,
            syncedToSandbox,
            deletedEverywhere,
            pendingDeletes,
            skippedCount: skipped.length,
          },
        })
      }

      return {
        ok: true,
        pcOnline,
        entries: activeEntries,
        syncedToPc,
        syncedToSandbox,
        deletedEverywhere,
        pendingDeletes,
        skipped,
      }
    } finally {
      this.syncingSessions.delete(sessionId)
    }
  }

  /**
   * Deletes a file from EVERYWHERE:
   * - If `temp/...`: deletes from both Server AppData & PC AppData temp folder.
   * - Otherwise: deletes from Sandbox, deletes from PC if tracked in `.followg` (or queues pendingDelete when PC offline), and removes from `.followg`.
   */
  async deleteFileEverywhere(
    session: SessionRecord,
    rawPath: string,
    opts?: { pcPathOverride?: string; initiatedBy?: "user" | "agent"; signal?: AbortSignal }
  ): Promise<{ ok: true; deletedSandbox: boolean; deletedPc: boolean; pendingPcDelete: boolean; path: string }> {
    const requested = rawPath.replace(/\\/g, "/").replace(/^\/+/, "")
    if (requested === "temp") {
      throw new Error("Cannot delete temp directory itself; delete individual files/folders inside temp/")
    }
    // `temp/pc-files/...` & `temp/stray/...` are backed by real sandbox paths.
    const clean = this.physicalSandboxPath(requested) || requested
    if (clean.startsWith("temp/")) {
      const res = await this.deleteTempFileEverywhere(session, clean.slice(5), { rootRelative: true })
      // Also clean up any legacy physical `<sandboxPath>/temp/<rel>` ghost entry if present
      let deletedLegacyPhysical = false
      try {
        const phys = this.sandbox.deleteEntry(session.sandboxPath, clean)
        deletedLegacyPhysical = phys.deleted
      } catch {
        // non-fatal
      }
      this.bus.publish({
        type: "session.updated",
        userId: session.userId,
        sessionId: session.id,
        payload: { action: "file_deleted", path: requested },
      })
      return {
        ok: true,
        deletedSandbox: res.deleted || deletedLegacyPhysical,
        deletedPc: res.deleted,
        pendingPcDelete: false,
        path: requested,
      }
    }

    let deletedSandbox = false
    let deletedDir = false
    try {
      const delRes = this.sandbox.deleteEntry(session.sandboxPath, clean)
      deletedSandbox = delRes.deleted
      deletedDir = delRes.wasDir
    } catch {
      // missing path / root guard — nothing to delete in the sandbox
    }

    const { rootPath } = await this.getResolvedProjectRoot(session)
    const rawFollowg = await this.readFollowgRaw(session)
    const { entries } = parseFollowgContent(rawFollowg, rootPath)
    const state = this.getFollowgState(session)

    // Folder deletion: drop every tracked child from .followg and from the PC, then finish.
    if (deletedDir) {
      const prefix = `${clean}/`
      const children = entries.filter((e) => e.sandboxPath === clean || e.sandboxPath.startsWith(prefix))
      let raw = rawFollowg
      let deletedPc = false
      for (const child of children) {
        try {
          if (this.canUsePcCapability(session, "followg_delete_file")) {
            const pcRes = await this.callPcSyncTool(
              session,
              "followg_delete_file",
              { path: child.pcPath },
              `Delete tracked file everywhere: ${child.pcPath}`,
              "fgdel",
              { initiatedBy: opts?.initiatedBy, signal: opts?.signal }
            )
            if (pcRes.ok) deletedPc = true
          }
        } catch {
          // PC offline / approval denied — the sandbox copy is already gone
        }
        delete state[child.sandboxPath]
        const rem = removeFileFromFollowgText(
          raw,
          { sandboxPath: child.sandboxPath, pcPath: child.pcPath },
          rootPath
        )
        if (rem.removed) raw = rem.content
      }
      if (children.length > 0) {
        await this.saveFollowgState(session, state)
        if (raw !== rawFollowg) {
          await this.writeTempFileMirrored(session, FOLLOWG_FILENAME, raw, { skipAutoSync: true })
        }
      }
      this.bus.publish({
        type: "session.updated",
        userId: session.userId,
        sessionId: session.id,
        payload: { action: "file_deleted", path: requested },
      })
      return { ok: true, deletedSandbox, deletedPc, pendingPcDelete: false, path: requested }
    }

    const matchedEntry = entries.find(
      (e) => e.sandboxPath === clean || (opts?.pcPathOverride && e.pcPath && e.pcPath.replace(/\\/g, "/") === opts.pcPathOverride.replace(/\\/g, "/"))
    )
    const matchedState = state[clean]
    const pcPath = opts?.pcPathOverride || matchedEntry?.pcPath || matchedState?.pcPath || ""

    let deletedPc = false
    let pendingPcDelete = false

    if (pcPath) {
      if (this.canUsePcCapability(session, "followg_delete_file")) {
        const pcRes = await this.callPcSyncTool(
          session,
          "followg_delete_file",
          { path: pcPath },
          `Delete tracked file everywhere: ${pcPath}`,
          "fgdel",
          { initiatedBy: opts?.initiatedBy, signal: opts?.signal }
        )
        if (pcRes.ok && pcRes.data && typeof pcRes.data === "object" && (pcRes.data as { deleted?: boolean }).deleted) {
          deletedPc = true
        }
        delete state[clean]
      } else {
        // PC is offline: remember to delete this file on PC as soon as it reconnects
        state[clean] = {
          sandboxPath: clean,
          pcPath,
          lastHash: matchedState?.lastHash || "deleted",
          sandboxMtimeMs: 0,
          pcMtimeMs: matchedState?.pcMtimeMs || Date.now(),
          syncedAt: new Date().toISOString(),
          pendingDelete: true,
        }
        pendingPcDelete = true
      }
      await this.saveFollowgState(session, state)
    }

    if (rawFollowg) {
      const rem = removeFileFromFollowgText(rawFollowg, { sandboxPath: clean, pcPath: pcPath || undefined }, rootPath)
      if (rem.removed) {
        await this.writeTempFileMirrored(session, FOLLOWG_FILENAME, rem.content, { skipAutoSync: true })
      }
    }

    this.bus.publish({
      type: "session.updated",
      userId: session.userId,
      sessionId: session.id,
      payload: { action: "file_deleted", path: requested },
    })

    return { ok: true, deletedSandbox, deletedPc, pendingPcDelete, path: requested }
  }

  async listSandboxWithTemp(session: SessionRecord): Promise<{
    files: Array<SandboxFileEntry & { source: "sandbox" | "temp"; tracked?: boolean; pcPath?: string }>
    followg: {
      exists: boolean
      entries: Array<FollowgEntry & { synced: boolean; lastSyncedAt?: string; pendingDelete?: boolean }>
      pcOnline: boolean
    }
  }> {
    const tempInfo = await this.listTempFilesUnified(session)
    const followg = await this.getFollowgInfo(session)
    const trackedMap = new Map<string, FollowgEntry>()
    for (const e of followg.entries) {
      trackedMap.set(e.sandboxPath, e)
    }

    const out: Array<SandboxFileEntry & { source: "sandbox" | "temp"; tracked?: boolean; pcPath?: string }> = [
      { path: "temp", type: "dir", size: 0, source: "temp" },
      ...tempInfo.files.map((f) => ({
        path: `temp/${f.path}`,
        type: f.type,
        size: f.size,
        source: "temp" as const,
      })),
    ]

    const seen = new Set(out.map((f) => f.path))

    for (const f of this.sandbox.listFiles(session.sandboxPath)) {
      const norm = f.path.replace(/\\/g, "/")
      // NEVER let a legacy physical `<workspace>/temp/...` directory leak into virtual `temp/` Explorer entries!
      if (norm === "temp" || norm.startsWith("temp/")) continue
      const tracked = f.type === "file" ? trackedMap.get(norm) : undefined
      // Engine scratch paths (pc-files/, stray tmp-*) are exposed INSIDE temp/, never at the root.
      const visible = this.virtualSandboxPath(norm)
      if (seen.has(visible)) continue
      seen.add(visible)
      out.push({
        ...f,
        path: visible,
        source: "sandbox",
        ...(tracked ? { tracked: true, pcPath: tracked.pcPath } : {}),
      })
    }

    return { files: out, followg }
  }

  private async tryReadFileFromPcBridge(
    session: SessionRecord,
    rawPath: string,
    auth?: AuthContext
  ): Promise<{ path: string; content: string; size: number; source: "pc"; pcPath: string } | null> {
    const settings = this.database.getSettings()
    if (!settings.allowPcBridge) return null
    if (auth && auth.quotas && !auth.quotas.canUsePcBridge) return null
    const actor = (auth ? this.pcActor(auth) : undefined) ?? { userId: session.userId, isAdmin: false }
    if (!this.pcBridge.isPcOnlineForUser(session.userId, actor)) return null

    const cleanRaw = String(rawPath || "")
      .trim()
      .replace(/^file:\/\//i, "")
      .replace(/#L\d+(?:-L?\d+)?$/i, "")
      .replace(/\\/g, "/")
    const cleanRel = cleanRaw.replace(/^\/workspace\//, "").replace(/^\/+/, "")
    const { rootPath, targetClientId } = await this.getResolvedProjectRoot(session, { actor })
    const trackedMap = this.getFollowgState(session)

    const candidates: Array<{ path: string; projectRoot: string }> = []
    const seen = new Set<string>()
    const addCand = (candPath: string, projRoot: string) => {
      const p = candPath.trim()
      if (!p || seen.has(p) || detectSensitivePcPath(p)) return
      seen.add(p)
      candidates.push({ path: p, projectRoot: projRoot })
    }

    const tracked = trackedMap[cleanRel]
    if (tracked?.pcPath) {
      addCand(tracked.pcPath, rootPath || dirname(tracked.pcPath))
    }

    // Restore leading slash if a Unix host path arrived with leading `/` stripped (e.g. "Users/artem/...")
    const maybeUnixHost =
      !cleanRaw.startsWith("/") &&
      /^(?:Users|home|Applications|Volumes|private|opt|var|tmp)\//.test(cleanRaw)
        ? `/${cleanRaw}`
        : cleanRaw
    const isHostAbs =
      (maybeUnixHost.startsWith("/") && !maybeUnixHost.startsWith("/workspace/")) ||
      /^[a-zA-Z]:\//.test(maybeUnixHost)

    const parentRoot = rootPath ? dirname(rootPath.replace(/[\\/]+$/, "")) : ""
    const hasUsableParent =
      Boolean(parentRoot) && parentRoot !== rootPath && parentRoot !== "/" && parentRoot.length > 3

    if (isHostAbs) {
      if (rootPath && isPcPathWithinRoot(maybeUnixHost, rootPath)) {
        addCand(maybeUnixHost, rootPath)
      } else if (hasUsableParent && isPcPathWithinRoot(maybeUnixHost, parentRoot)) {
        addCand(maybeUnixHost, parentRoot)
      } else {
        addCand(maybeUnixHost, dirname(maybeUnixHost))
      }
    }

    if (rootPath && cleanRel && !cleanRel.startsWith("temp/")) {
      addCand(join(rootPath, cleanRel), rootPath)
      if (hasUsableParent) {
        addCand(join(parentRoot, cleanRel), parentRoot)
      }
    }

    for (const cand of candidates.slice(0, 4)) {
      try {
        const rpc = await this.pcBridge.requestAndExecutePcTool({
          userId: session.userId,
          actorUserId: actor.userId,
          isAdmin: actor.isAdmin,
          targetClientId,
          sessionId: session.id,
          runId: session.activeRunId || "ui_preview",
          toolCallId: generateId("uipc"),
          toolName: "followg_stat_read",
          args: { path: cand.path, projectRoot: cand.projectRoot },
          reason: `Preview file from PC: ${cand.path}`,
          permissionMode: "full_access",
          timeoutMs: 6_000,
        })
        const data = (rpc.ok && rpc.data && typeof rpc.data === "object" ? rpc.data : null) as {
          exists?: boolean
          isDir?: boolean
          path?: string
          content?: string
          size?: number
        } | null
        if (data?.exists && !data.isDir && typeof data.content === "string") {
          return {
            path: cleanRel || cand.path,
            content: data.content,
            size: Number(data.size ?? Buffer.byteLength(data.content, "utf8")),
            source: "pc",
            pcPath: String(data.path || cand.path),
          }
        }
      } catch {
        // try next candidate
      }
    }
    return null
  }

  async readSandboxOrTempFile(
    session: SessionRecord,
    rawPath: string,
    auth?: AuthContext
  ): Promise<{ path: string; content: string; size: number; source: "sandbox" | "temp" | "pc"; pcPath?: string }> {
    const clean = rawPath.replace(/\\/g, "/").replace(/^\/+/, "")
    const physical = this.physicalSandboxPath(clean)
    if (physical) {
      const sb = this.sandbox.readFile(session.sandboxPath, physical)
      return { path: clean, content: sb.content, size: sb.size, source: "sandbox" }
    }
    if (clean.startsWith("temp/")) {
      const res = await this.readTempFileUnified(session, clean.slice(5), { rootRelative: true })
      return { path: `temp/${res.path}`, content: res.content, size: res.size, source: "temp" }
    }
    try {
      const res = this.sandbox.readFile(session.sandboxPath, clean)
      return { ...res, source: "sandbox" }
    } catch (sbErr) {
      const pcHit = await this.tryReadFileFromPcBridge(session, rawPath, auth).catch(() => null)
      if (pcHit) return pcHit
      throw sbErr
    }
  }

  async readSandboxOrTempRawFile(
    session: SessionRecord,
    rawPath: string,
    maxBytes = 25 * 1024 * 1024
  ): Promise<{ path: string; data: Buffer; size: number; source: "sandbox" | "temp" }> {
    const clean = rawPath.replace(/\\/g, "/").replace(/^\/+/, "")
    const physical = this.physicalSandboxPath(clean)
    if (physical) {
      const sb = this.sandbox.readRawFile(session.sandboxPath, physical, maxBytes)
      return { path: clean, data: sb.data, size: sb.size, source: "sandbox" }
    }
    if (clean.startsWith("temp/")) {
      const rel = clean.slice(5)
      try {
        const res = this.sandbox.readSessionTempRawFile(session.id, rel, maxBytes, { rootRelative: true })
        return { path: `temp/${res.path}`, data: res.data, size: res.size, source: "temp" }
      } catch {
        // Try binary read from PC AppData first (images, PDFs, archives), then text fallback
        if (this.canUsePcCapability(session, "session_temp_read_raw")) {
          const pcRes = await this.callPcSyncTool(
            session,
            "session_temp_read_raw",
            { ...this.pcTempArgs(session, rel, { rootRelative: true }), maxBytes },
            `Read raw temp/${rel}`,
            "tmprb"
          )
          if (pcRes.ok && pcRes.data && typeof pcRes.data === "object") {
            const d = pcRes.data as { path?: string; dataBase64?: string; size?: number }
            if (typeof d.dataBase64 === "string") {
              const buf = Buffer.from(d.dataBase64, "base64")
              return { path: `temp/${d.path || rel}`, data: buf, size: buf.byteLength, source: "temp" }
            }
          }
        }
        const txt = await this.readTempFileUnified(session, rel, { rootRelative: true })
        const buf = Buffer.from(txt.content, "utf8")
        return { path: `temp/${txt.path}`, data: buf, size: buf.byteLength, source: "temp" }
      }
    }
    const res = this.sandbox.readRawFile(session.sandboxPath, clean, maxBytes)
    return { ...res, source: "sandbox" }
  }

  /**
   * Explorer-visible path → physical sandbox path. Everything the engine creates for itself must be
   * visible INSIDE temp/ (the single scratch area), so `temp/pc-files/...` is backed by
   * `pc-files/...` (tracked files that live outside the project root on the PC) and
   * `temp/stray/...` by a legacy `tmp-*` artifact some run left in the workspace root.
   */
  private physicalSandboxPath(virtualPath: string): string | null {
    const clean = (virtualPath || "").replace(/\\/g, "/").replace(/^\/+/, "")
    if (clean === "temp/pc-files") return "pc-files"
    if (clean.startsWith("temp/pc-files/")) return clean.slice("temp/".length)
    if (clean.startsWith("temp/stray/")) return clean.slice("temp/stray/".length)
    return null
  }

  /** Inverse of physicalSandboxPath(): never shows engine scratch files outside temp/. */
  private virtualSandboxPath(physicalPath: string): string {
    const clean = (physicalPath || "").replace(/\\/g, "/").replace(/^\/+/, "")
    if (clean === "pc-files" || clean.startsWith("pc-files/")) return `temp/${clean}`
    if (!clean.includes("/") && /^tmp[-_]/i.test(clean)) return `temp/stray/${clean}`
    return clean
  }

  async writeSandboxOrTempFile(
    session: SessionRecord,
    rawPath: string,
    content: string
  ): Promise<{ ok: true; path: string; bytes: number; sync?: FollowgSyncSummary }> {
    const clean = rawPath.replace(/\\/g, "/").replace(/^\/+/, "")
    const physical = this.physicalSandboxPath(clean)
    if (physical) {
      const res = this.sandbox.writeFile(session.sandboxPath, physical, content)
      return { ok: true, path: clean, bytes: res.bytes }
    }
    if (clean.startsWith("temp/")) {
      const res = await this.writeTempFileMirrored(session, clean.slice(5), content, { rootRelative: true })
      return { ok: true, path: `temp/${res.path}`, bytes: res.bytes, ...(res.sync ? { sync: res.sync } : {}) }
    }
    const res = this.sandbox.writeFile(session.sandboxPath, clean, content)
    const { rootPath } = await this.getResolvedProjectRoot(session)
    let sync: FollowgSyncSummary | undefined
    if (rootPath) {
      await this.trackFileInFollowg(session, res.path, join(rootPath, res.path), { syncNow: false })
      sync = await this.syncFollowgForSession(session.id)
    }
    return { ok: true, path: res.path, bytes: res.bytes, ...(sync ? { sync } : {}) }
  }

  async listMessages(sessionId: string, afterSeq = 0): Promise<SessionMessageRecord[]> {
    const rows = await this.database.query<Record<string, unknown>>(
      "SELECT * FROM session_messages WHERE session_id = ? AND seq > ? ORDER BY seq ASC",
      [sessionId, afterSeq]
    )
    return rows.map((r) => this.mapMessageRow(r))
  }

  /**
   * Low-memory/low-latency loader for active uncompacted messages (`seq > compaction.upToSeq`).
   * Avoids deserializing 15,000+ historical messages (~18MB JSON) on every single tool step!
   */
  private async listActiveContextMessages(session: SessionRecord): Promise<{
    messages: SessionMessageRecord[]
    totalMessages: number
    coveredMessages: number
    maxSeq: number
    compactionValid: boolean
  }> {
    const meta = await this.database.queryOne<{ total: number; max_seq: number }>(
      "SELECT COUNT(*) AS total, COALESCE(MAX(seq), 0) AS max_seq FROM session_messages WHERE session_id = ?",
      [session.id]
    )
    const totalMessages = Number(meta?.total || 0)
    const maxSeq = Number(meta?.max_seq || 0)
    const compaction = this.readCompaction(session)
    if (compaction && compaction.upToSeq > 0 && compaction.upToSeq <= maxSeq) {
      const coveredRow = await this.database.queryOne<{ cnt: number }>(
        "SELECT COUNT(*) AS cnt FROM session_messages WHERE session_id = ? AND seq <= ?",
        [session.id, compaction.upToSeq]
      )
      const active = await this.listMessages(session.id, compaction.upToSeq)
      return {
        messages: active,
        totalMessages,
        coveredMessages: Number(coveredRow?.cnt || 0),
        maxSeq,
        compactionValid: true,
      }
    }
    const all = await this.listMessages(session.id, 0)
    return {
      messages: all,
      totalMessages: all.length,
      coveredMessages: 0,
      maxSeq,
      compactionValid: false,
    }
  }

  /**
   * Lightweight index of every user prompt in a session (id, seq, preview, createdAt)
   * powering the right-side message navigator / hover scrubber even when older turns are paginated.
   */
  async listSessionTurnIndex(sessionId: string): Promise<
    Array<{ id: string; seq: number; index: number; preview: string; createdAt: string }>
  > {
    const rows = await this.database.query<{
      id: string
      seq: number
      content: string | null
      created_at: string
    }>(
      `SELECT id, seq, LEFT(COALESCE(content, ''), 160) AS content, created_at
       FROM session_messages
       WHERE session_id = ? AND role = 'user'
       ORDER BY seq ASC`,
      [sessionId]
    )
    return rows.map((r, idx) => ({
      id: String(r.id),
      seq: Number(r.seq),
      index: idx + 1,
      preview: String(r.content || "")
        .replace(/\s+/g, " ")
        .trim()
        .slice(0, 120),
      createdAt: String(r.created_at || ""),
    }))
  }

  /**
   * Loads a bounded window of messages for fast rendering of large chats (thousands of turns).
   * Supports:
   * - `turns`: loads the latest `N` user requests (plus all their assistant/tool messages) so opening
   *   or scrolling up in heavy tool-call sessions always loads multiple user exchanges, not just 1!
   * - `downToSeq`: loads all messages from `downToSeq` up to `beforeSeq` (for direct jumps from the
   *   right-side message navigator).
   * - `limit`: raw row count mode (backwards-compatible), snapping start backwards onto a `user` boundary.
   */
  async listMessagesPage(
    sessionId: string,
    opts: { limit?: number; turns?: number; beforeSeq?: number; downToSeq?: number } = {}
  ): Promise<{
    messages: SessionMessageRecord[]
    totalMessages: number
    hasMoreMessages: boolean
    oldestSeq: number | null
  }> {
    const countRow = await this.database.queryOne<{ cnt: number }>(
      "SELECT COUNT(*) AS cnt FROM session_messages WHERE session_id = ?",
      [sessionId]
    )
    const totalMessages = Number(countRow?.cnt || 0)
    if (totalMessages === 0) {
      return { messages: [], totalMessages: 0, hasMoreMessages: false, oldestSeq: null }
    }

    const beforeSeq =
      typeof opts.beforeSeq === "number" && Number.isFinite(opts.beforeSeq) && opts.beforeSeq > 0
        ? Math.floor(opts.beforeSeq)
        : null
    const downToSeq =
      typeof opts.downToSeq === "number" && Number.isFinite(opts.downToSeq) && opts.downToSeq > 0
        ? Math.floor(opts.downToSeq)
        : null
    const requestedTurns =
      typeof opts.turns === "number" && Number.isFinite(opts.turns) && opts.turns > 0
        ? Math.max(1, Math.min(40, Math.floor(opts.turns)))
        : null

    let rows: Array<Record<string, unknown>>
    if (downToSeq !== null) {
      // Fetch newest rows first down toward `downToSeq`, then reverse so the loaded slice is ALWAYS
      // 100% contiguous with `beforeSeq` (never leaving an unreachable middle gap in huge sessions!).
      const descRows = beforeSeq
        ? await this.database.query<Record<string, unknown>>(
            `SELECT * FROM session_messages
             WHERE session_id = ? AND seq >= ? AND seq < ?
             ORDER BY seq DESC
             LIMIT 2000`,
            [sessionId, downToSeq, beforeSeq]
          )
        : await this.database.query<Record<string, unknown>>(
            `SELECT * FROM session_messages
             WHERE session_id = ? AND seq >= ?
             ORDER BY seq DESC
             LIMIT 2000`,
            [sessionId, downToSeq]
          )
      rows = descRows.reverse()
    } else if (requestedTurns !== null) {
      // Find the seq of the Nth most recent user prompt below `beforeSeq`
      const userSeqRows = beforeSeq
        ? await this.database.query<{ seq: number }>(
            `SELECT seq FROM session_messages
             WHERE session_id = ? AND seq < ? AND role = 'user'
             ORDER BY seq DESC
             LIMIT ?`,
            [sessionId, beforeSeq, requestedTurns]
          )
        : await this.database.query<{ seq: number }>(
            `SELECT seq FROM session_messages
             WHERE session_id = ? AND role = 'user'
             ORDER BY seq DESC
             LIMIT ?`,
            [sessionId, requestedTurns]
          )

      if (userSeqRows.length > 0) {
        // Pick the earliest user turn in this batch that keeps total rows within a fast cap (~900 rows),
        // ALWAYS guaranteeing at least 2 turns when available (or 1 if a single turn exceeds 1800 rows).
        const MAX_TURN_BATCH_ROWS = 900
        let chosenStartSeq = Number(userSeqRows[userSeqRows.length - 1].seq)
        const cntCheck = beforeSeq
          ? await this.database.queryOne<{ cnt: number }>(
              "SELECT COUNT(*) AS cnt FROM session_messages WHERE session_id = ? AND seq >= ? AND seq < ?",
              [sessionId, chosenStartSeq, beforeSeq]
            )
          : await this.database.queryOne<{ cnt: number }>(
              "SELECT COUNT(*) AS cnt FROM session_messages WHERE session_id = ? AND seq >= ?",
              [sessionId, chosenStartSeq]
            )
        if (Number(cntCheck?.cnt || 0) > MAX_TURN_BATCH_ROWS && userSeqRows.length > 2) {
          // Binary/step shrink from oldest back toward newer turns while keeping >= 2 user turns
          for (let idx = userSeqRows.length - 2; idx >= 1; idx--) {
            const candSeq = Number(userSeqRows[idx].seq)
            const cRow = beforeSeq
              ? await this.database.queryOne<{ cnt: number }>(
                  "SELECT COUNT(*) AS cnt FROM session_messages WHERE session_id = ? AND seq >= ? AND seq < ?",
                  [sessionId, candSeq, beforeSeq]
                )
              : await this.database.queryOne<{ cnt: number }>(
                  "SELECT COUNT(*) AS cnt FROM session_messages WHERE session_id = ? AND seq >= ?",
                  [sessionId, candSeq]
                )
            chosenStartSeq = candSeq
            if (Number(cRow?.cnt || 0) <= MAX_TURN_BATCH_ROWS) break
          }
        }
        rows = beforeSeq
          ? await this.database.query<Record<string, unknown>>(
              `SELECT * FROM session_messages
               WHERE session_id = ? AND seq >= ? AND seq < ?
               ORDER BY seq ASC
               LIMIT 2500`,
              [sessionId, chosenStartSeq, beforeSeq]
            )
          : await this.database.query<Record<string, unknown>>(
              `SELECT * FROM session_messages
               WHERE session_id = ? AND seq >= ?
               ORDER BY seq ASC
               LIMIT 2500`,
              [sessionId, chosenStartSeq]
            )
      } else {
        // Session has no earlier `user` rows (e.g. leading system/assistant rows) — fetch up to 160 rows
        rows = beforeSeq
          ? await this.database.query<Record<string, unknown>>(
              `SELECT * FROM (
                 SELECT * FROM session_messages
                 WHERE session_id = ? AND seq < ?
                 ORDER BY seq DESC
                 LIMIT 160
               ) sub ORDER BY seq ASC`,
              [sessionId, beforeSeq]
            )
          : await this.database.query<Record<string, unknown>>(
              `SELECT * FROM (
                 SELECT * FROM session_messages
                 WHERE session_id = ?
                 ORDER BY seq DESC
                 LIMIT 160
               ) sub ORDER BY seq ASC`,
              [sessionId]
            )
      }
    } else {
      const limit = Math.max(10, Math.min(1000, Math.round(Number(opts.limit) || 160)))
      rows = beforeSeq
        ? await this.database.query<Record<string, unknown>>(
            `SELECT * FROM (
               SELECT * FROM session_messages
               WHERE session_id = ? AND seq < ?
               ORDER BY seq DESC
               LIMIT ?
             ) sub ORDER BY seq ASC`,
            [sessionId, beforeSeq, limit]
          )
        : await this.database.query<Record<string, unknown>>(
            `SELECT * FROM (
               SELECT * FROM session_messages
               WHERE session_id = ?
               ORDER BY seq DESC
               LIMIT ?
             ) sub ORDER BY seq ASC`,
            [sessionId, limit]
          )
    }

    let messages = rows.map((r) => this.mapMessageRow(r))
    if (
      requestedTurns === null &&
      downToSeq === null &&
      messages.length > 0 &&
      messages[0].role !== "user" &&
      messages[0].seq > 1
    ) {
      // Snap cleanly back to the nearest preceding user message (within 30 rows) so the first rendered turn is whole
      const boundary = await this.database.queryOne<{ seq: number }>(
        `SELECT seq FROM session_messages
         WHERE session_id = ? AND seq < ? AND seq >= ? AND role = 'user'
         ORDER BY seq DESC LIMIT 1`,
        [sessionId, messages[0].seq, Math.max(1, messages[0].seq - 30)]
      )
      if (boundary && Number(boundary.seq) > 0 && Number(boundary.seq) < messages[0].seq) {
        const prefixRows = await this.database.query<Record<string, unknown>>(
          "SELECT * FROM session_messages WHERE session_id = ? AND seq >= ? AND seq < ? ORDER BY seq ASC",
          [sessionId, Number(boundary.seq), messages[0].seq]
        )
        messages = [...prefixRows.map((r) => this.mapMessageRow(r)), ...messages]
      }
    }

    const oldestSeq = messages.length > 0 ? messages[0].seq : null
    let hasMoreMessages = false
    if (oldestSeq !== null && oldestSeq > 1) {
      const olderRow = await this.database.queryOne<{ cnt: number }>(
        "SELECT COUNT(*) AS cnt FROM session_messages WHERE session_id = ? AND seq < ?",
        [sessionId, oldestSeq]
      )
      hasMoreMessages = Number(olderRow?.cnt || 0) > 0
    }
    return { messages, totalMessages, hasMoreMessages, oldestSeq }
  }

  /**
   * Lightweight aggregate of session token & cost totals reading ONLY `usage_json` (skipping large content/attachments).
   */
  async getSessionUsageTotals(sessionId: string): Promise<{ tokens: number; costUsd: number }> {
    const rows = await this.database.query<{ model: string | null; usage_json: string | null }>(
      "SELECT model, usage_json FROM session_messages WHERE session_id = ? AND role = 'assistant' AND usage_json IS NOT NULL AND usage_json != '{}'",
      [sessionId]
    )
    let tokens = 0
    let costUsd = 0
    for (const r of rows) {
      if (!r.usage_json) continue
      try {
        const u = JSON.parse(r.usage_json) as Record<string, unknown>
        const inTok = Math.max(Number(u.inputTokens || 0), Number(u.cachedTokens || 0))
        const outTok = Number(u.outputTokens || 0)
        const cachedTok = Math.min(Number(u.cachedTokens || 0), inTok)
        tokens += inTok + outTok
        let c = Number(u.costUsd || 0)
        if (c <= 0 && (inTok > 0 || outTok > 0)) {
          const modelId = String(r.model || u.model || "")
          const prov = (typeof u.provider === "string" && u.provider ? u.provider : this.inferProviderName(modelId, "")) || "openai"
          c = pricingRegistry.resolveRequestCost({
            modelId,
            provider: prov as ProviderId,
            usage: { inputTokens: inTok, outputTokens: outTok, cachedTokens: cachedTok },
          }).costUsd
        }
        costUsd += c
      } catch {
        // skip malformed usage json
      }
    }
    return { tokens, costUsd }
  }

  /**
   * Aggregated "spent resources" view for a session: tokens, estimated cost, models/providers,
   * tool activity, latency and timing. Built from the per-message usage stored in session_messages.
   */
  async getSessionUsageStats(sessionId: string): Promise<{
    sessionId: string
    title: string
    model: string
    runtime: string
    status: string
    createdAt: string
    updatedAt: string
    firstActivityAt: string | null
    lastActivityAt: string | null
    durationMs: number
    messages: { total: number; user: number; assistant: number; tool: number }
    tokens: { input: number; output: number; cached: number; total: number }
    cost: {
      usd: number
      subscription: boolean
      mixedSubscription: boolean
      subscriptionSteps: number
      paidSteps: number
    }
    steps: number
    toolCalls: { total: number; byTool: Array<{ name: string; count: number }> }
    models: Array<{ model: string; steps: number; inputTokens: number; outputTokens: number; costUsd: number }>
    providers: Array<{ provider: string; steps: number; costUsd: number }>
    accounts: Array<{ accountId: string; label: string; steps: number }>
    latency: { avgMs: number; maxMs: number; lastMs: number }
    lastStep: {
      model: string
      provider: string
      latencyMs: number
      inputTokens: number
      outputTokens: number
      cachedTokens: number
      costUsd: number
      at: string
    } | null
  }> {
    const session = await this.getSession(sessionId)
    if (!session) throw new Error("Session not found")
    const rows = await this.database.query<{
      role: string
      model: string | null
      account_id: string | null
      tool_call_id: string | null
      tool_name: string | null
      tool_calls_json: string | null
      usage_json: string | null
      created_at: string
    }>(
      "SELECT role, model, account_id, tool_call_id, tool_name, tool_calls_json, usage_json, created_at FROM session_messages WHERE session_id = ? ORDER BY seq ASC",
      [sessionId]
    )

    let user = 0
    let assistant = 0
    let tool = 0
    let totalToolCallCount = 0
    let inputTokens = 0
    let outputTokens = 0
    let cachedTokens = 0
    let costUsd = 0
    let subscriptionSteps = 0
    let paidSteps = 0
    let steps = 0
    let totalLatency = 0
    let latencySamples = 0
    let maxLatency = 0
    let lastLatency = 0
    const toolCounter = new Map<string, number>()
    const countedToolCallIds = new Set<string>()
    const modelAgg = new Map<string, { steps: number; inputTokens: number; outputTokens: number; costUsd: number }>()
    const providerAgg = new Map<string, { steps: number; costUsd: number }>()
    const accountAgg = new Map<string, { label: string; provider: string; steps: number }>()
    let lastStep: Awaited<ReturnType<AgentSessionRunner["getSessionUsageStats"]>>["lastStep"] = null
    let firstActivityAt: string | null = null
    let lastActivityAt: string | null = null
    let activeDurationMs = 0
    let prevActiveTs = 0

    const importedMeta = session.metadata?.importedFrom as { sourceApp?: string } | undefined
    const fallbackImportedProvider = this.inferProviderName(
      session.model || "",
      importedMeta?.sourceApp || ""
    )

    for (const row of rows) {
      if (!firstActivityAt) firstActivityAt = row.created_at
      lastActivityAt = row.created_at
      const rowTs = Date.parse(row.created_at)
      if (Number.isFinite(rowTs) && rowTs > 0) {
        if (prevActiveTs > 0) {
          const gap = rowTs - prevActiveTs
          if (gap > 0 && gap <= 15 * 60_000) {
            activeDurationMs += gap
          }
        }
        prevActiveTs = rowTs
      }

      if (row.role === "user") user++
      else if (row.role === "tool") {
        tool++
        const tcId = String(row.tool_call_id || "").trim()
        if (!tcId || !countedToolCallIds.has(tcId)) {
          totalToolCallCount++
          const name = String(row.tool_name || "tool")
          toolCounter.set(name, (toolCounter.get(name) || 0) + 1)
        }
      } else if (row.role === "assistant") {
        assistant++
      }

      if (row.role !== "assistant") continue

      if (row.tool_calls_json) {
        const tcs = safeJsonParse<CanonicalToolCall[]>(row.tool_calls_json, [])
        if (Array.isArray(tcs)) {
          for (const tc of tcs) {
            if (!tc || typeof tc !== "object" || !tc.name) continue
            const tcId = String(tc.id || "").trim()
            if (tcId) countedToolCallIds.add(tcId)
            totalToolCallCount++
            const name = String(tc.name || "tool")
            toolCounter.set(name, (toolCounter.get(name) || 0) + 1)
          }
        }
      }

      let usage: Record<string, unknown> = {}
      try {
        usage = JSON.parse(String(row.usage_json || "{}")) as Record<string, unknown>
      } catch {
        usage = {}
      }
      const num = (key: string): number => {
        const v = usage[key]
        return typeof v === "number" && Number.isFinite(v) ? v : 0
      }
      const rawInTok = num("inputTokens")
      const outTok = num("outputTokens")
      const rawCachedTok = num("cachedTokens")
      // External harness intermediate tool-carrier rows hold zero tokens/latency — skip counting them as LLM steps
      if (usage.harnessToolCarrier === true && rawInTok === 0 && outTok === 0) {
        continue
      }
      const inTok = Math.max(rawInTok, rawCachedTok)
      const cachedTok = Math.min(rawCachedTok, inTok)
      const modelKey = String(row.model || usage.model || session.model || "unknown")
      const providerKey =
        (typeof usage.provider === "string" && usage.provider.trim() && usage.provider !== "unknown"
          ? usage.provider.trim()
          : this.inferProviderName(modelKey, importedMeta?.sourceApp || "")) || "unknown"
      let stepCost = num("costUsd")
      if (stepCost <= 0 && (inTok > 0 || outTok > 0)) {
        stepCost = pricingRegistry.resolveRequestCost({
          modelId: modelKey,
          provider: (providerKey !== "unknown" ? providerKey : "openai") as ProviderId,
          usage: { inputTokens: inTok, outputTokens: outTok, cachedTokens: cachedTok },
        }).costUsd
      }
      const hasMultiLatency = typeof usage.avgLatencyMs === "number" && usage.avgLatencyMs > 0
      const stepCount =
        typeof usage.llmCalls === "number" && Number.isFinite(usage.llmCalls) && usage.llmCalls > 0
          ? Math.round(usage.llmCalls)
          : 1
      const latency = hasMultiLatency
        ? num("avgLatencyMs")
        : num("latencyMs") || num("turnDurationMs") || num("durationMs")
      const isSubStep =
        usage.billingMode === "subscription" ||
        (usage.billingMode !== "per_token" && Boolean(importedMeta?.sourceApp))
      if (isSubStep) {
        subscriptionSteps += stepCount
      } else if (stepCost > 0) {
        paidSteps += stepCount
      }
      if (inTok > 0 || outTok > 0 || String(row.model || "")) steps += stepCount
      inputTokens += inTok
      outputTokens += outTok
      cachedTokens += cachedTok
      costUsd += stepCost
      if (hasMultiLatency) {
        const samples =
          typeof usage.latencySamples === "number" && Number.isFinite(usage.latencySamples) && usage.latencySamples > 0
            ? Math.round(usage.latencySamples)
            : stepCount
        const avgMs = num("avgLatencyMs")
        totalLatency += avgMs * samples
        latencySamples += samples
        maxLatency = Math.max(maxLatency, num("maxLatencyMs") || avgMs)
        lastLatency = num("lastLatencyMs") || avgMs
      } else if (latency > 0) {
        totalLatency += latency
        latencySamples++
        maxLatency = Math.max(maxLatency, latency)
        lastLatency = latency
      }
      const m = modelAgg.get(modelKey) || { steps: 0, inputTokens: 0, outputTokens: 0, costUsd: 0 }
      m.steps += stepCount
      m.inputTokens += inTok
      m.outputTokens += outTok
      m.costUsd += stepCost
      modelAgg.set(modelKey, m)

      const p = providerAgg.get(providerKey) || { steps: 0, costUsd: 0 }
      p.steps += stepCount
      p.costUsd += stepCost
      providerAgg.set(providerKey, p)

      const accountId = String(row.account_id || "").trim()
      const accountLabel = typeof usage.accountLabel === "string" ? usage.accountLabel.trim() : ""
      if (accountId || accountLabel) {
        const key = accountId || `label:${accountLabel}`
        const a = accountAgg.get(key) || {
          label: accountLabel || accountId,
          provider: providerKey !== "unknown" ? providerKey : "",
          steps: 0,
        }
        a.steps += stepCount
        if (accountLabel) a.label = accountLabel
        if (providerKey !== "unknown" && !a.provider) a.provider = providerKey
        accountAgg.set(key, a)
      }

      lastStep = {
        model: modelKey,
        provider: providerKey,
        latencyMs: hasMultiLatency ? num("lastLatencyMs") || latency : latency,
        inputTokens: inTok,
        outputTokens: outTok,
        cachedTokens: cachedTok,
        costUsd: stepCost,
        at: row.created_at,
      }
    }

    if (providerAgg.size === 0 && fallbackImportedProvider) {
      providerAgg.set(fallbackImportedProvider, { steps: Math.max(1, steps), costUsd })
    }

    // Disambiguate distinct accounts that share the exact same display name (e.g. re-added "Артём")
    const rawAccounts = Array.from(accountAgg.entries())
      .map(([accountId, v]) => ({ accountId, label: v.label, provider: v.provider, steps: v.steps }))
      .sort((a, b) => b.steps - a.steps)
    const labelCounts = new Map<string, number>()
    for (const a of rawAccounts) {
      const norm = a.label.trim().toLowerCase()
      labelCounts.set(norm, (labelCounts.get(norm) || 0) + 1)
    }
    const disambiguatedAccounts = rawAccounts.slice(0, 8).map((a) => {
      const dupCount = labelCounts.get(a.label.trim().toLowerCase()) || 0
      if (dupCount > 1 && a.accountId && !a.accountId.startsWith("label:")) {
        const shortId = a.accountId.replace(/^acc_/, "").slice(0, 4)
        return { accountId: a.accountId, label: `${a.label} (#${shortId})`, steps: a.steps }
      }
      return { accountId: a.accountId, label: a.label, steps: a.steps }
    })

    const isPureSubscription = subscriptionSteps > 0 && paidSteps === 0
    const isMixedSubscription = subscriptionSteps > 0 && paidSteps > 0

    const first = firstActivityAt ? new Date(firstActivityAt).getTime() : 0
    const last = lastActivityAt ? new Date(lastActivityAt).getTime() : 0
    const fallbackSpanMs = first && last ? Math.max(0, last - first) : 0
    const durationMs =
      activeDurationMs > 0
        ? activeDurationMs
        : latencySamples > 0
          ? totalLatency
          : fallbackSpanMs

    return {
      sessionId,
      title: session.title,
      model: session.model,
      runtime: session.runtime,
      status: session.status,
      createdAt: session.createdAt,
      updatedAt: session.updatedAt,
      firstActivityAt,
      lastActivityAt,
      durationMs,
      messages: { total: rows.length, user, assistant, tool },
      tokens: { input: inputTokens, output: outputTokens, cached: cachedTokens, total: inputTokens + outputTokens },
      cost: {
        usd: costUsd,
        subscription: isPureSubscription,
        mixedSubscription: isMixedSubscription,
        subscriptionSteps,
        paidSteps,
      },
      steps,
      toolCalls: {
        total: totalToolCallCount,
        byTool: Array.from(toolCounter.entries())
          .map(([name, count]) => ({ name, count }))
          .sort((a, b) => b.count - a.count)
          .slice(0, 12),
      },
      models: Array.from(modelAgg.entries())
        .map(([model, v]) => ({ model, ...v }))
        .sort((a, b) => b.steps - a.steps),
      providers: Array.from(providerAgg.entries())
        .map(([provider, v]) => ({ provider, ...v }))
        .sort((a, b) => b.steps - a.steps),
      accounts: disambiguatedAccounts,
      latency: {
        avgMs: latencySamples ? Math.round(totalLatency / latencySamples) : 0,
        maxMs: maxLatency,
        lastMs: lastLatency,
      },
      lastStep,
    }
  }

  private async appendMessage(params: {
    sessionId: string
    userId: string
    role: SessionMessageRecord["role"]
    content: string
    thinking?: string
    toolCalls?: CanonicalToolCall[] | null
    toolCallId?: string | null
    toolName?: string | null
    model?: string
    accountId?: string
    usage?: Record<string, unknown>
    attachments?: ChatAttachment[]
  }): Promise<SessionMessageRecord> {
    const seqRow = await this.database.queryOne<{ max_seq: number }>(
      "SELECT COALESCE(MAX(seq), 0) as max_seq FROM session_messages WHERE session_id = ?",
      [params.sessionId]
    )
    const seq = Number(seqRow?.max_seq || 0) + 1
    const id = generateId("msg")
    const now = new Date().toISOString()

    await this.database.execute(
      `INSERT INTO session_messages (
        id, session_id, seq, role, content, thinking, tool_calls_json,
        tool_call_id, tool_name, model, account_id, usage_json, attachments_json, created_at
      ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
      [
        id,
        params.sessionId,
        seq,
        params.role,
        params.content,
        params.thinking || "",
        params.toolCalls ? JSON.stringify(params.toolCalls) : null,
        params.toolCallId ?? null,
        params.toolName ?? null,
        params.model || "",
        params.accountId || "",
        JSON.stringify(params.usage || {}),
        JSON.stringify(params.attachments || []),
        now,
      ]
    )

    await this.database.execute("UPDATE sessions SET updated_at = ? WHERE id = ?", [now, params.sessionId])

    const msg = this.mapMessageRow(
      (await this.database.queryOne<Record<string, unknown>>("SELECT * FROM session_messages WHERE id = ?", [id]))!
    )
    this.bus.publish({
      type: "session.message",
      userId: params.userId,
      sessionId: params.sessionId,
      payload: { message: msg },
    })
    return msg
  }

  private async setSessionStatus(
    sessionId: string,
    userId: string,
    status: SessionRecord["status"],
    activeRunId: string | null,
    extra?: Record<string, unknown>
  ): Promise<void> {
    const now = new Date().toISOString()
    await this.database.execute(
      "UPDATE sessions SET status = ?, active_run_id = ?, updated_at = ? WHERE id = ?",
      [status, activeRunId, now, sessionId]
    )
    this.bus.publish({
      type: "session.status",
      userId,
      sessionId,
      payload: { status, activeRunId, ...(extra || {}) },
    })
  }

  /**
   * Stops the running agent run for a session.
   *
   * Must be bullet-proof: the UI "Остановить" button relies on it. Historically it only aborted the
   * AbortController — if the run was stuck inside a shell command (or the controller was already gone
   * after a container restart), the session stayed "running" forever and the chat became unusable.
   * Now we also cancel pending PC approvals/RPCs and always reset the session status to idle.
   */
  async stopRun(sessionId: string, opts?: { markInterrupted?: boolean }): Promise<boolean> {
    const controller = this.activeAbortControllers.get(sessionId)
    const wasRunning = Boolean(controller)
    const stoppedRunId = this.activeRunIds.get(sessionId) || null
    if (controller) {
      try {
        controller.abort()
      } catch {
        // already aborted
      }
      this.activeAbortControllers.delete(sessionId)
    }
    this.activeRunIds.delete(sessionId)
    this.liveRunStates.delete(sessionId)

    // Unblock any tool that is waiting on the local PC bridge (approval gate / RPC execution)
    try {
      await this.pcBridge.cancelPendingForSession(sessionId, "stopped")
    } catch {
      // non-fatal
    }

    // Cancel any interactive agent questionnaire waiting on user response
    const pendingQ = this.pendingQuestions.get(sessionId)
    if (pendingQ) {
      this.pendingQuestions.delete(sessionId)
      try {
        pendingQ.resolve({ answers: {}, cancelled: true })
      } catch {
        // ignore
      }
      const sessForEvent = await this.getSession(sessionId)
      this.bus.publish({
        type: "session.question_resolved",
        userId: sessForEvent?.userId || null,
        sessionId,
        payload: { questionId: pendingQ.prompt.id, cancelled: true },
      })
    }

    const session = await this.getSession(sessionId)
    if (!session) return wasRunning
    if (stoppedRunId) {
      this.pcBridge.cancelHarnessOnPc(session.userId, stoppedRunId)
    }

    const statusWasActive =
      session.status === "running" ||
      session.status === "awaiting_pc_approval" ||
      session.status === "awaiting_user_input"
    if (opts?.markInterrupted) {
      await this.patchSessionMetadata(sessionId, {
        interrupted: { reason: "stopped", at: new Date().toISOString() },
      })
    }
    if (wasRunning || statusWasActive) {
      await this.setSessionStatus(sessionId, session.userId, "idle", null, {
        reason: "stopped",
        sessionTitle: session.title,
      })
    }

    // Force-finalize: even if the loop is wedged inside a provider stream/socket that ignores abort,
    // the session must leave "running" state within a few seconds so the chat stays usable.
    if (stoppedRunId) {
      const forceTimer = setTimeout(() => {
        void (async () => {
          const activeRun = this.activeRunIds.get(sessionId)
          if (activeRun && activeRun !== stoppedRunId) return // a newer run took over — leave it alone
          const cur = await this.getSession(sessionId)
          if (cur && (cur.status === "running" || cur.status === "awaiting_pc_approval")) {
            this.activeAbortControllers.delete(sessionId)
            this.activeRunIds.delete(sessionId)
    this.liveRunStates.delete(sessionId)
            await this.setSessionStatus(sessionId, cur.userId, "idle", null, {
              reason: "stopped",
              forced: true,
              sessionTitle: cur.title,
            })
          }
        })().catch(() => {})
      }, 3000)
      if (typeof forceTimer.unref === "function") forceTimer.unref()
    }
    return wasRunning || statusWasActive
  }

  /**
   * Safety net: a session that says "running" while no run exists in this process is definitively
   * stale (hung tool, killed container mid-run, lost abort). Releasing it keeps the chat usable
   * instead of leaving the UI spinning forever with a dead Stop button.
   */
  private async reapOrphanedRuns(): Promise<void> {
    let rows: Record<string, unknown>[] = []
    try {
      rows = await this.database.query<Record<string, unknown>>(
        "SELECT id, user_id, title FROM sessions WHERE status IN ('running', 'awaiting_pc_approval', 'awaiting_user_input')"
      )
    } catch {
      return
    }
    for (const row of rows) {
      const id = String(row.id)
      if (this.activeRunIds.has(id)) continue
      await this.setSessionStatus(id, String(row.user_id), "idle", null, {
        reason: "stopped",
        orphaned: true,
        sessionTitle: String(row.title || ""),
      })
      console.log(`[sessions] released orphaned run for ${id} (no active run in this process)`)
    }
  }

  /**
   * On boot, any run that was in flight died with the previous process (container restart / crash).
   * Without this, those sessions stay "running" forever: the UI keeps spinning and the Stop button
   * silently does nothing (there is no AbortController to abort anymore).
   */
  async recoverInterruptedSessions(): Promise<number> {
    let rows: Record<string, unknown>[] = []
    try {
      rows = await this.database.query<Record<string, unknown>>(
        "SELECT * FROM sessions WHERE status IN ('running', 'awaiting_pc_approval', 'awaiting_user_input')"
      )
    } catch {
      return 0
    }
    const now = new Date().toISOString()
    for (const row of rows) {
      const sessionId = String(row.id)
      let meta: Record<string, unknown> = {}
      try {
        meta = JSON.parse(String(row.metadata_json || "{}")) as Record<string, unknown>
      } catch {
        meta = {}
      }
      await this.database.execute(
        "UPDATE sessions SET status = 'idle', active_run_id = NULL, metadata_json = ?, updated_at = ? WHERE id = ?",
        [
          JSON.stringify({
            ...meta,
            interrupted: { reason: "stopped", at: now, recoveredAfterRestart: true },
          }),
          now,
          sessionId,
        ]
      )
      this.bus.publish({
        type: "session.status",
        userId: String(row.user_id),
        sessionId,
        payload: {
          status: "idle",
          activeRunId: null,
          reason: "stopped",
          recoveredAfterRestart: true,
          sessionTitle: String(row.title || ""),
        },
      })
    }
    if (rows.length > 0) {
      console.log(`[sessions] recovered ${rows.length} run(s) interrupted by engine restart -> idle`)
    }
    return rows.length
  }

  private releaseRun(sessionId: string, runId: string): void {
    if (this.activeRunIds.get(sessionId) !== runId) return
    this.activeRunIds.delete(sessionId)
    this.liveRunStates.delete(sessionId)
    this.activeAbortControllers.delete(sessionId)
  }

  private isRunActive(sessionId: string, runId: string): boolean {
    return this.activeRunIds.get(sessionId) === runId
  }

  private async persistUploadedAttachments(
    sessionOrId: SessionRecord | string,
    raw?: ChatAttachment[],
    opts?: { mirrorToPc?: boolean }
  ): Promise<ChatAttachment[]> {
    if (!Array.isArray(raw) || raw.length === 0) return []
    const session = typeof sessionOrId === "string" ? await this.getSession(sessionOrId) : sessionOrId
    const sessionId = typeof sessionOrId === "string" ? sessionOrId : sessionOrId.id
    const personalPrefix = this.sandbox.personalTempPrefix(sessionId)
    const stored: ChatAttachment[] = []
    for (const item of raw.slice(0, 10)) {
      if (!item || typeof item.name !== "string") continue
      const safeBase =
        item.name
          .replace(/[\\/]+/g, "_")
          .replace(/[^\w.\-\u0400-\u04FF ]+/g, "_")
          .trim()
          .slice(0, 120) || "file"
      const attId = item.id || generateId("att")
      const mimeType = String(item.mimeType || "application/octet-stream").slice(0, 120)
      const kind: ChatAttachment["kind"] =
        item.kind === "image" || mimeType.startsWith("image/")
          ? "image"
          : item.kind === "text" || typeof item.textContent === "string"
            ? "text"
            : "binary"
      const relTempPath = `attachments/${attId.slice(-6)}_${safeBase}`
      let savedPath: string | undefined =
        typeof item.savedPath === "string" && item.savedPath.trim() ? item.savedPath.trim() : undefined

      // Deduplicate: if an imported attachment already points to a file saved in this session's
      // personal temp folder (e.g. `temp/attachments/media_...`), reuse it instead of writing a 2nd copy!
      let alreadyStoredOnDisk = false
      if (savedPath && savedPath.startsWith("temp/")) {
        const relWithoutTemp = savedPath.slice(5).replace(/^\/+/, "")
        const expectedPersonalPath =
          personalPrefix && !relWithoutTemp.startsWith(personalPrefix)
            ? `${personalPrefix}${relWithoutTemp}`
            : relWithoutTemp
        try {
          this.sandbox.readSessionTempRawFile(sessionId, expectedPersonalPath, 25 * 1024 * 1024, {
            rootRelative: true,
          })
          savedPath = `temp/${expectedPersonalPath}`
          alreadyStoredOnDisk = true
        } catch {
          alreadyStoredOnDisk = false
        }
      }

      if (!alreadyStoredOnDisk) {
        try {
          if (typeof item.textContent === "string") {
            const w = this.sandbox.writeSessionTempFile(sessionId, relTempPath, item.textContent)
            const shownRel =
              personalPrefix && !w.path.startsWith(personalPrefix) ? `${personalPrefix}${w.path}` : w.path
            savedPath = `temp/${shownRel}`
            // Also mirror text attachments to PC AppData so PC tools & "Show in Finder" find them seamlessly!
            if (opts?.mirrorToPc !== false && session && this.canUsePcCapability(session, "session_temp_write")) {
              this.callPcSyncTool(
                session,
                "session_temp_write",
                { ...this.pcTempArgs(session, relTempPath), content: item.textContent },
                `Mirror attachment temp/${shownRel}`,
                "attw"
              ).catch(() => {})
            }
          } else if (typeof item.dataUrl === "string" && item.dataUrl.startsWith("data:")) {
            const b64Idx = item.dataUrl.indexOf("base64,")
            if (b64Idx >= 0) {
              const buf = Buffer.from(item.dataUrl.slice(b64Idx + 7), "base64")
              if (buf.byteLength <= 20 * 1024 * 1024) {
                const w = this.sandbox.writeSessionTempBinary(sessionId, relTempPath, buf)
                const shownRel =
                  personalPrefix && !w.path.startsWith(personalPrefix) ? `${personalPrefix}${w.path}` : w.path
                savedPath = `temp/${shownRel}`
              }
            }
          }
        } catch {
          // non-fatal
        }
      }

      const isNativeMediaMime =
        kind === "image" ||
        mimeType === "application/pdf" ||
        mimeType.startsWith("audio/") ||
        mimeType.startsWith("video/")
      const inlineDataUrl =
        typeof item.dataUrl === "string" &&
        item.dataUrl.length <= 24 * 1024 * 1024 &&
        isNativeMediaMime
          ? item.dataUrl
          : undefined

      const inlineText =
        typeof item.textContent === "string"
          ? item.textContent.slice(0, 120_000)
          : undefined

      stored.push({
        id: attId,
        name: safeBase,
        mimeType,
        size: Number(item.size || inlineText?.length || 0),
        kind,
        ...(inlineDataUrl ? { dataUrl: inlineDataUrl } : {}),
        ...(inlineText !== undefined ? { textContent: inlineText } : {}),
        ...(savedPath ? { savedPath } : {}),
      })
    }
    return stored
  }

  private buildCanonicalMessageContent(
    m: SessionMessageRecord,
    opts?: { stripInlineMedia?: boolean; maxInlineMediaBytes?: number }
  ): CanonicalMessage["content"] {
    if (m.role !== "user" || !m.attachments || m.attachments.length === 0) {
      return m.content
    }
    const textBlocks: string[] = []
    if (m.content.trim()) textBlocks.push(m.content)

    const mediaParts: Array<{ type: "image_url"; url: string; mimeType?: string; name?: string }> = []
    for (const att of m.attachments) {
      const pathHint = att.savedPath
        ? `${att.savedPath} (читай/ищи через sandbox_read_file, sandbox_grep или session_temp_read по пути "${att.savedPath}")`
        : "temp"
      const isInlineMedia =
        att.kind === "image" ||
        att.mimeType === "application/pdf" ||
        att.mimeType.startsWith("audio/") ||
        att.mimeType.startsWith("video/")
      if (isInlineMedia && att.dataUrl) {
        const approxBytes = att.size || Math.round(att.dataUrl.length * 0.75)
        const shouldStrip =
          Boolean(opts?.stripInlineMedia) ||
          (typeof opts?.maxInlineMediaBytes === "number" && approxBytes > opts.maxInlineMediaBytes)
        if (shouldStrip) {
          const kb = Math.max(1, Math.round(approxBytes / 1024))
          textBlocks.push(
            `[Ранее прикреплённое изображение/файл: ${att.name} (${att.mimeType}, ~${kb} KB) — уже проанализировано в предыдущих шагах${att.savedPath ? `; оригинал сохранён в ${pathHint}` : ""}]`
          )
        } else {
          mediaParts.push({
            type: "image_url",
            url: att.dataUrl,
            mimeType: att.mimeType,
            name: att.name,
          })
          if (att.savedPath) {
            textBlocks.push(`[Прикреплённый файл: ${att.name} (${att.mimeType}), сохранён в ${pathHint}]`)
          }
        }
      } else if (typeof att.textContent === "string") {
        const header = `--- Прикреплённый файл: ${att.name}${att.savedPath ? ` (сохранён в ${pathHint})` : ""} ---`
        const body =
          att.textContent.length > 64_000
            ? `${att.textContent.slice(0, 64_000)}\n... [обрезано, полный файл в ${pathHint}]`
            : att.textContent
        textBlocks.push(`${header}\n${body}\n--- Конец файла: ${att.name} ---`)
      } else {
        textBlocks.push(
          `[Прикреплённый бинарный файл: ${att.name} (${att.mimeType}, ${att.size} байт)${att.savedPath ? `, сохранён в ${pathHint}` : ""}]`
        )
      }
    }

    const combinedText = textBlocks.join("\n\n")
    if (mediaParts.length === 0) {
      return combinedText
    }
    return [
      ...(combinedText ? [{ type: "text" as const, text: combinedText }] : []),
      ...mediaParts,
    ]
  }

  // --- Server-Backed Pull Message Queue (send follow-ups while the agent is busy) ---

  async getQueuedMessages(sessionId: string): Promise<QueuedSessionMessage[]> {
    const sess = await this.getSession(sessionId)
    if (!sess) return []
    const raw = sess.metadata?.queuedMessages
    if (!Array.isArray(raw)) return []
    return raw.filter(
      (item): item is QueuedSessionMessage =>
        Boolean(item) && typeof item === "object" && typeof (item as QueuedSessionMessage).id === "string"
    )
  }

  private async saveQueuedMessages(sessionId: string, queue: QueuedSessionMessage[]): Promise<QueuedSessionMessage[]> {
    const sess = await this.getSession(sessionId)
    if (!sess) return []
    const normalized = queue.slice(0, 50)
    await this.patchSessionMetadata(sessionId, { queuedMessages: normalized })
    this.queueScheduler?.notifySessionQueueUpdated(sessionId, normalized)
    this.bus.publish({
      type: "session.queue",
      userId: sess.userId,
      sessionId,
      payload: { queue: normalized },
    })
    return normalized
  }

  private normalizeQueueTrigger(raw: QueueMessageTrigger | null | undefined): QueueMessageTrigger | null {
    if (!raw || typeof raw !== "object") return null
    const kind = raw.kind
    if (
      kind !== "delay" &&
      kind !== "cron" &&
      kind !== "quota_reset" &&
      kind !== "pc_online" &&
      kind !== "session_idle"
    ) {
      throw new Error(`Unsupported queue trigger kind: "${String(kind)}"`)
    }
    const nowIso = new Date().toISOString()
    const base: QueueMessageTrigger = {
      kind,
      ...(raw.label ? { label: String(raw.label).trim().slice(0, 120) } : {}),
      paused: Boolean(raw.paused),
      armedAt: raw.armedAt || nowIso,
      lastFiredAt: raw.lastFiredAt ?? null,
      fireCount: Number(raw.fireCount || 0),
      notifyOnFire: raw.notifyOnFire !== false,
    }

    if (kind === "delay") {
      const fireTs = raw.fireAt ? Date.parse(raw.fireAt) : NaN
      if (!Number.isFinite(fireTs)) {
        throw new Error("Scheduled delay trigger requires a valid fireAt timestamp")
      }
      base.fireAt = new Date(fireTs).toISOString()
    } else if (kind === "cron") {
      const expr = String(raw.cronExpr || "").trim()
      const nextDate = computeNextCronDate(expr, new Date())
      if (!nextDate) {
        throw new Error(`Cron expression "${expr}" has no upcoming execution within 1 year`)
      }
      base.cronExpr = expr
      base.fireAt = nextDate.toISOString()
    } else if (kind === "quota_reset") {
      base.accountId = raw.accountId ? String(raw.accountId).trim() : null
      base.accountName = raw.accountName ? String(raw.accountName).trim().slice(0, 120) : null
      base.minQuotaPct = Math.max(1, Math.min(100, Math.round(Number(raw.minQuotaPct ?? 15))))
      base.waitForReset = Boolean(raw.waitForReset)
      base.baselineQuotaPct =
        typeof raw.baselineQuotaPct === "number" && Number.isFinite(raw.baselineQuotaPct)
          ? raw.baselineQuotaPct
          : null
      base.baselineResetAt = raw.baselineResetAt ? String(raw.baselineResetAt) : null
    } else if (kind === "pc_online") {
      base.pcId = raw.pcId ? String(raw.pcId).trim() : null
      base.pcName = raw.pcName ? String(raw.pcName).trim().slice(0, 120) : null
    } else if (kind === "session_idle") {
      const targetSid = String(raw.targetSessionId || "").trim()
      if (!targetSid) throw new Error("session_idle trigger requires targetSessionId")
      base.targetSessionId = targetSid
      base.targetSessionTitle = raw.targetSessionTitle ? String(raw.targetSessionTitle).trim().slice(0, 120) : null
    }
    return base
  }

  private async dispatchPromptImmediately(
    auth: AuthContext,
    session: SessionRecord,
    params: {
      content: string
      storedAttachments?: ChatAttachment[]
      model?: string
      permissionMode?: PcPermissionMode
      reasoningEffort?: EffortLevel
      clientContext?: RequestClientContext
    }
  ): Promise<{ runId: string; userMessage: SessionMessageRecord }> {
    const sessionId = session.id
    const sessionPatch: Parameters<AgentSessionRunner["updateSession"]>[1] = {}
    if (params.model && params.model !== session.model) {
      sessionPatch.model = params.model
    }
    if (params.permissionMode) {
      sessionPatch.permissionMode = params.permissionMode
    }
    if (params.reasoningEffort) {
      sessionPatch.reasoningEffort = params.reasoningEffort
    }
    if (Object.keys(sessionPatch).length > 0) {
      await this.updateSession(sessionId, sessionPatch)
    }
    if (params.clientContext) {
      await this.recordRequestClientContext(sessionId, params.clientContext)
    }

    const userUsage: Record<string, unknown> = {}
    if (params.clientContext) {
      userUsage.requestOrigin = {
        clientType: params.clientContext.clientType,
        ...(params.clientContext.pcId ? { pcId: params.clientContext.pcId } : {}),
        ...(params.clientContext.pcHostname ? { pcHostname: params.clientContext.pcHostname } : {}),
        ...(params.clientContext.pcPlatform ? { pcPlatform: params.clientContext.pcPlatform } : {}),
      }
    }

    const userMessage = await this.appendMessage({
      sessionId,
      userId: session.userId,
      role: "user",
      content: params.content,
      attachments: params.storedAttachments || [],
      ...(Object.keys(userUsage).length > 0 ? { usage: userUsage } : {}),
    })

    // Capture a pre-turn CoW sandbox checkpoint asynchronously so Step 0 API dispatch starts with zero I/O blocking!
    this.scheduleCheckpointInBackground(sessionId, session.sandboxPath, userMessage.id)

    await this.patchSessionMetadata(sessionId, { interrupted: null })

    // Launch asynchronously on the server — survives client disconnect / PC power-off!
    const runId = await this.launchBackgroundRun(auth, (await this.getSession(sessionId)) || session)
    return { runId, userMessage }
  }

  /**
   * Starts a server-side autonomous run that persists in PostgreSQL and keeps running
   * even if the user closes Lessgravity or shuts down their PC.
   * If a run is already active (or `params.queue === true`), appends the message to the
   * session's Pull Message queue instead of interrupting the active run!
   */
  async enqueueUserMessage(
    auth: AuthContext,
    sessionId: string,
    params: {
      content: string
      attachments?: ChatAttachment[]
      model?: string
      permissionMode?: PcPermissionMode
      reasoningEffort?: EffortLevel
      queue?: boolean
      trigger?: QueueMessageTrigger | null
      clientContext?: RequestClientContext
    }
  ): Promise<{
    queued: boolean
    runId?: string
    userMessage?: SessionMessageRecord
    queuedMessage?: QueuedSessionMessage
    queue: QueuedSessionMessage[]
  }> {
    const session = await this.getSession(sessionId)
    if (!session) throw new Error("Session not found")
    if (session.userId !== auth.userId && auth.role !== "admin") {
      throw new Error("Forbidden: session belongs to another user")
    }
    const cleanClientCtx = normalizeRequestClientContext(params.clientContext)
    if (cleanClientCtx) {
      await this.recordRequestClientContext(sessionId, cleanClientCtx)
    }

    const storedAttachments = await this.persistUploadedAttachments(session, params.attachments)
    const normalizedTrigger = this.normalizeQueueTrigger(params.trigger)
    const isBusy = this.activeRunIds.has(sessionId)

    if (isBusy || params.queue === true || normalizedTrigger !== null) {
      const now = new Date().toISOString()
      const queuedMessage: QueuedSessionMessage = {
        id: generateId("qmsg"),
        content: params.content,
        ...(storedAttachments.length > 0 ? { attachments: storedAttachments } : {}),
        ...(params.model ? { model: params.model } : {}),
        ...(params.permissionMode ? { permissionMode: params.permissionMode } : {}),
        ...(params.reasoningEffort ? { reasoningEffort: params.reasoningEffort } : {}),
        ...(normalizedTrigger ? { trigger: normalizedTrigger } : {}),
        createdAt: now,
        updatedAt: now,
      }
      const nextQueue = await this.saveQueuedMessages(sessionId, [
        ...(await this.getQueuedMessages(sessionId)),
        queuedMessage,
      ])
      return { queued: true, queuedMessage, queue: nextQueue }
    }

    const { runId, userMessage } = await this.dispatchPromptImmediately(auth, (await this.getSession(sessionId)) || session, {
      content: params.content,
      storedAttachments,
      model: params.model,
      permissionMode: params.permissionMode,
      reasoningEffort: params.reasoningEffort,
      clientContext: cleanClientCtx,
    })

    return { queued: false, runId, userMessage, queue: await this.getQueuedMessages(sessionId) }
  }

  async editQueuedMessage(
    auth: AuthContext,
    sessionId: string,
    itemId: string,
    patch: {
      content?: string
      model?: string
      permissionMode?: PcPermissionMode
      reasoningEffort?: EffortLevel
      trigger?: QueueMessageTrigger | null
      paused?: boolean
    }
  ): Promise<{ item: QueuedSessionMessage; queue: QueuedSessionMessage[] }> {
    const session = await this.getSession(sessionId)
    if (!session) throw new Error("Session not found")
    if (session.userId !== auth.userId && auth.role !== "admin") {
      throw new Error("Forbidden")
    }
    const queue = await this.getQueuedMessages(sessionId)
    const idx = queue.findIndex((q) => q.id === itemId)
    if (idx < 0) throw new Error("Queued message not found")

    const current = queue[idx]
    const nextContent = patch.content !== undefined ? patch.content : current.content
    if (!nextContent.trim() && !(current.attachments && current.attachments.length > 0)) {
      throw new Error("Queued message content cannot be empty")
    }
    const nextTrigger =
      patch.trigger === undefined
        ? current.trigger
        : patch.trigger === null
          ? null
          : this.normalizeQueueTrigger(patch.trigger)
    const nextPaused = patch.paused !== undefined ? Boolean(patch.paused) : Boolean(current.paused)
    const updated: QueuedSessionMessage = {
      ...current,
      content: nextContent,
      model: patch.model !== undefined ? patch.model : current.model,
      permissionMode: patch.permissionMode !== undefined ? patch.permissionMode : current.permissionMode,
      reasoningEffort: patch.reasoningEffort !== undefined ? patch.reasoningEffort : current.reasoningEffort,
      ...(nextTrigger ? { trigger: nextTrigger } : { trigger: undefined }),
      ...(nextPaused ? { paused: true } : { paused: undefined }),
      updatedAt: new Date().toISOString(),
    }
    if (!nextTrigger) delete updated.trigger
    if (!nextPaused) delete updated.paused
    const nextQueue = [...queue]
    nextQueue[idx] = updated
    const saved = await this.saveQueuedMessages(sessionId, nextQueue)
    return { item: updated, queue: saved }
  }

  async deleteQueuedMessage(
    auth: AuthContext,
    sessionId: string,
    itemId: string
  ): Promise<{ ok: true; queue: QueuedSessionMessage[] }> {
    const session = await this.getSession(sessionId)
    if (!session) throw new Error("Session not found")
    if (session.userId !== auth.userId && auth.role !== "admin") {
      throw new Error("Forbidden")
    }
    const queue = await this.getQueuedMessages(sessionId)
    const nextQueue = queue.filter((q) => q.id !== itemId)
    if (nextQueue.length === queue.length) {
      throw new Error("Queued message not found")
    }
    const saved = await this.saveQueuedMessages(sessionId, nextQueue)
    return { ok: true, queue: saved }
  }

  async reorderQueuedMessages(
    auth: AuthContext,
    sessionId: string,
    orderedIds: string[]
  ): Promise<{ queue: QueuedSessionMessage[] }> {
    const session = await this.getSession(sessionId)
    if (!session) throw new Error("Session not found")
    if (session.userId !== auth.userId && auth.role !== "admin") {
      throw new Error("Forbidden")
    }
    const queue = await this.getQueuedMessages(sessionId)
    const byId = new Map(queue.map((q) => [q.id, q]))
    const nextQueue: QueuedSessionMessage[] = []
    const seen = new Set<string>()
    for (const id of orderedIds) {
      const item = byId.get(id)
      if (item && !seen.has(id)) {
        nextQueue.push(item)
        seen.add(id)
      }
    }
    // Preserve any newly-added items that weren't in the drag snapshot
    for (const item of queue) {
      if (!seen.has(item.id)) nextQueue.push(item)
    }
    const saved = await this.saveQueuedMessages(sessionId, nextQueue)
    return { queue: saved }
  }

  async runNextQueuedMessage(
    auth: AuthContext,
    sessionId: string,
    opts?: { itemId?: string; interruptCurrent?: boolean; consume?: boolean }
  ): Promise<{ runId: string; userMessage: SessionMessageRecord; queue: QueuedSessionMessage[] }> {
    const session = await this.getSession(sessionId)
    if (!session) throw new Error("Session not found")
    if (session.userId !== auth.userId && auth.role !== "admin") {
      throw new Error("Forbidden")
    }
    if (this.activeRunIds.has(sessionId) && !opts?.interruptCurrent) {
      throw new Error("Агент ещё выполняет текущую задачу")
    }
    const queue = await this.getQueuedMessages(sessionId)
    if (queue.length === 0) {
      throw new Error("Очередь сообщений пуста")
    }
    const targetIdx = opts?.itemId
      ? queue.findIndex((q) => q.id === opts.itemId)
      : queue.findIndex((q) => !q.paused && !q.trigger)
    if (targetIdx < 0) {
      throw new Error(opts?.itemId ? "Queued message not found" : "Нет активных сообщений в очереди для запуска")
    }
    const target = queue[targetIdx]
    if (target.paused) {
      throw new Error("Сообщение сейчас на паузе / редактируется")
    }

    let nextQueue: QueuedSessionMessage[]
    if (target.trigger?.kind === "cron" && target.trigger.cronExpr && !opts?.consume) {
      const now = new Date()
      const nextFire = computeNextCronDate(target.trigger.cronExpr, now)
      nextQueue = queue.map((item, idx) =>
        idx !== targetIdx
          ? item
          : {
              ...item,
              trigger: {
                ...target.trigger!,
                lastFiredAt: now.toISOString(),
                fireCount: Number(target.trigger!.fireCount || 0) + 1,
                fireAt: nextFire ? nextFire.toISOString() : null,
              },
              updatedAt: now.toISOString(),
            }
      )
    } else {
      nextQueue = queue.filter((_, idx) => idx !== targetIdx)
    }
    const savedQueue = await this.saveQueuedMessages(sessionId, nextQueue)

    const { runId, userMessage } = await this.dispatchPromptImmediately(auth, (await this.getSession(sessionId)) || session, {
      content: target.content,
      storedAttachments: target.attachments,
      model: target.model,
      permissionMode: target.permissionMode,
      reasoningEffort: target.reasoningEffort,
    })
    return { runId, userMessage, queue: savedQueue }
  }

  /** Fires a queued item whose time/event trigger has satisfied its condition. */
  async fireTriggeredQueueItem(
    auth: AuthContext,
    sessionId: string,
    itemId: string
  ): Promise<{ runId: string; userMessage: SessionMessageRecord; queue: QueuedSessionMessage[] }> {
    const session = await this.getSession(sessionId)
    if (!session) throw new Error("Session not found")
    const queue = await this.getQueuedMessages(sessionId)
    const target = queue.find((q) => q.id === itemId)
    if (!target) throw new Error("Queued trigger item not found")

    const res = await this.runNextQueuedMessage(auth, sessionId, { itemId, consume: false })
    this.bus.publish({
      type: "automation.triggered",
      userId: session.userId,
      sessionId,
      payload: {
        sessionId,
        sessionTitle: session.title,
        itemId: target.id,
        triggerKind: target.trigger?.kind || "delay",
        triggerLabel: target.trigger?.label || "",
        promptPreview: target.content.replace(/\s+/g, " ").trim().slice(0, 140),
        runId: res.runId,
      },
    })
    return res
  }

  /** Lists all scheduled & event-triggered queued items across sessions visible to `auth`. */
  async listActiveAutomations(auth: AuthContext): Promise<
    Array<{
      sessionId: string
      sessionTitle: string
      projectId: string | null
      item: QueuedSessionMessage
    }>
  > {
    const sessions = await this.listSessions(auth, 500)
    const out: Array<{
      sessionId: string
      sessionTitle: string
      projectId: string | null
      item: QueuedSessionMessage
    }> = []
    for (const s of sessions) {
      const q = s.metadata?.queuedMessages
      if (!Array.isArray(q)) continue
      for (const item of q as QueuedSessionMessage[]) {
        if (item?.trigger) {
          out.push({
            sessionId: s.id,
            sessionTitle: s.title,
            projectId: s.projectId,
            item,
          })
        }
      }
    }
    return out
  }

  /** Full-text case-insensitive search across all sessions & messages visible to `auth` (⌘⇧F). */
  async searchAllSessions(
    auth: AuthContext,
    opts: {
      query: string
      sessionId?: string
      projectId?: string
      role?: "user" | "assistant" | "tool" | "all"
      limit?: number
    }
  ): Promise<{
    results: Array<{
      sessionId: string
      sessionTitle: string
      projectId: string | null
      projectName: string | null
      messageId: string | null
      seq: number | null
      role: "session" | "user" | "assistant" | "tool"
      toolName: string | null
      snippet: string
      matchStart: number
      matchLength: number
      createdAt: string
    }>
    total: number
  }> {
    const rawQuery = String(opts.query || "").trim()
    if (!rawQuery) return { results: [], total: 0 }
    const tokens = rawQuery
      .split(/\s+/)
      .map((t) => t.trim())
      .filter(Boolean)
      .slice(0, 6)
    if (tokens.length === 0) return { results: [], total: 0 }

    const limit = Math.max(1, Math.min(80, Math.floor(Number(opts.limit) || 40)))
    const escapeLike = (s: string) => s.replace(/[%_\\]/g, "\\$&")

    const projects = await this.listProjects(auth)
    const projNameById = new Map(projects.map((p) => [p.id, p.name]))

    const buildSnippet = (haystack: string): { snippet: string; matchStart: number; matchLength: number } => {
      const clean = haystack.replace(/\s+/g, " ").trim()
      const lower = clean.toLowerCase()
      const firstTok = tokens[0].toLowerCase()
      const idx = lower.indexOf(firstTok)
      if (idx < 0) {
        return { snippet: clean.slice(0, 180), matchStart: -1, matchLength: 0 }
      }
      const start = Math.max(0, idx - 60)
      const end = Math.min(clean.length, idx + firstTok.length + 110)
      const prefix = start > 0 ? "…" : ""
      const suffix = end < clean.length ? "…" : ""
      return {
        snippet: `${prefix}${clean.slice(start, end)}${suffix}`,
        matchStart: prefix.length + (idx - start),
        matchLength: firstTok.length,
      }
    }

    const results: Array<{
      sessionId: string
      sessionTitle: string
      projectId: string | null
      projectName: string | null
      messageId: string | null
      seq: number | null
      role: "session" | "user" | "assistant" | "tool"
      toolName: string | null
      snippet: string
      matchStart: number
      matchLength: number
      createdAt: string
    }> = []

    // 1. Search matching session titles first (when role === "all" or unset)
    if ((!opts.role || opts.role === "all") && !opts.sessionId) {
      const whereParts: string[] = []
      const params: unknown[] = []
      if (auth.role !== "admin") {
        whereParts.push("user_id = ?")
        params.push(auth.userId)
      }
      if (opts.projectId) {
        whereParts.push("project_id = ?")
        params.push(opts.projectId)
      }
      for (const tok of tokens) {
        whereParts.push("LOWER(title) LIKE LOWER(?) ESCAPE '\\'")
        params.push(`%${escapeLike(tok)}%`)
      }
      const titleLimit = Math.min(8, limit)
      const titleRows = await this.database.query<{
        id: string
        title: string
        project_id: string | null
        updated_at: string
      }>(
        `SELECT id, title, project_id, updated_at FROM sessions
         WHERE ${whereParts.join(" AND ")}
         ORDER BY updated_at DESC LIMIT ${titleLimit}`,
        params
      )
      for (const r of titleRows) {
        const sn = buildSnippet(r.title)
        results.push({
          sessionId: r.id,
          sessionTitle: r.title,
          projectId: r.project_id,
          projectName: r.project_id ? projNameById.get(r.project_id) || null : null,
          messageId: null,
          seq: null,
          role: "session",
          toolName: null,
          snippet: sn.snippet,
          matchStart: sn.matchStart,
          matchLength: sn.matchLength,
          createdAt: r.updated_at,
        })
      }
    }

    // 2. Search across session_messages (content, tool_name, tool_calls_json)
    const msgWhere: string[] = ["m.role IN ('user', 'assistant', 'tool')"]
    const msgParams: unknown[] = []
    if (auth.role !== "admin") {
      msgWhere.push("s.user_id = ?")
      msgParams.push(auth.userId)
    }
    if (opts.sessionId) {
      msgWhere.push("m.session_id = ?")
      msgParams.push(opts.sessionId)
    }
    if (opts.projectId) {
      msgWhere.push("s.project_id = ?")
      msgParams.push(opts.projectId)
    }
    if (opts.role && opts.role !== "all") {
      msgWhere.push("m.role = ?")
      msgParams.push(opts.role)
    }
    for (const tok of tokens) {
      const pattern = `%${escapeLike(tok)}%`
      msgWhere.push(
        "(LOWER(m.content) LIKE LOWER(?) ESCAPE '\\' OR LOWER(COALESCE(m.tool_name, '')) LIKE LOWER(?) ESCAPE '\\' OR LOWER(COALESCE(m.tool_calls_json, '')) LIKE LOWER(?) ESCAPE '\\')"
      )
      msgParams.push(pattern, pattern, pattern)
    }

    const remainingLimit = Math.max(0, limit - results.length)
    const msgRows =
      remainingLimit > 0
        ? await this.database.query<{
            id: string
            session_id: string
            seq: number
            role: string
            content: string
            tool_name: string | null
            tool_calls_json: string | null
            created_at: string
            session_title: string
            project_id: string | null
          }>(
            `SELECT m.id, m.session_id, m.seq, m.role, m.content, m.tool_name, m.tool_calls_json, m.created_at,
                    s.title AS session_title, s.project_id
             FROM session_messages m
             JOIN sessions s ON s.id = m.session_id
             WHERE ${msgWhere.join(" AND ")}
             ORDER BY m.created_at DESC, m.seq DESC
             LIMIT ${remainingLimit}`,
            msgParams
          )
        : []

    for (const r of msgRows) {
      const primaryText = r.content || ""
      const lowerTok = tokens[0].toLowerCase()
      const hay = primaryText.toLowerCase().includes(lowerTok)
        ? primaryText
        : [r.tool_name || "", r.tool_calls_json || "", primaryText].filter(Boolean).join(" ")
      const sn = buildSnippet(hay)
      results.push({
        sessionId: r.session_id,
        sessionTitle: r.session_title,
        projectId: r.project_id,
        projectName: r.project_id ? projNameById.get(r.project_id) || null : null,
        messageId: r.id,
        seq: Number(r.seq),
        role: (r.role === "user" || r.role === "assistant" || r.role === "tool" ? r.role : "assistant"),
        toolName: r.tool_name || null,
        snippet: sn.snippet,
        matchStart: sn.matchStart,
        matchLength: sn.matchLength,
        createdAt: r.created_at,
      })
    }

    return { results, total: results.length }
  }

  /**
   * Forks an existing session from any message (`upToSeq`) into a brand-new independent session
   * with an isolated copy of the workspace (restored from checkpoint if available) and copied history.
   */
  async forkSession(
    auth: AuthContext,
    sourceSessionId: string,
    opts?: { upToSeq?: number; title?: string }
  ): Promise<{ session: SessionRecord; copiedMessages: number; checkpointRestored: boolean }> {
    const source = await this.getSession(sourceSessionId)
    if (!source) throw new Error("Session not found")
    if (source.userId !== auth.userId && auth.role !== "admin") {
      throw new Error("Forbidden: session belongs to another user")
    }

    const allSourceMsgs = await this.listMessages(sourceSessionId)
    const maxSeq = allSourceMsgs.length > 0 ? allSourceMsgs[allSourceMsgs.length - 1].seq : 0
    const targetUpToSeq =
      typeof opts?.upToSeq === "number" && Number.isFinite(opts.upToSeq) && opts.upToSeq > 0
        ? Math.min(Math.floor(opts.upToSeq), maxSeq)
        : maxSeq

    const keptMsgs = allSourceMsgs.filter((m) => m.seq <= targetUpToSeq)
    const afterMsgs = allSourceMsgs.filter((m) => m.seq > targetUpToSeq)

    const newId = generateId("sess")
    const now = new Date().toISOString()
    // Fork always gets its own isolated workspace so diverging branches never overwrite each other's files
    this.sandbox.setSessionScope(newId, null)
    const newSandboxPath = this.sandbox.ensureSessionWorkspace(newId)

    let checkpointRestored = false
    try {
      if (existsSync(source.sandboxPath)) {
        cpSync(source.sandboxPath, newSandboxPath, {
          recursive: true,
          force: true,
          filter: (src) => !src.includes(".lg_checkpoints") && !src.endsWith(".lg_sandbox_marker"),
        })
      }
      // If forking from an earlier turn, restore from the pre-turn external checkpoint of the next user message!
      const nextUserAfterCut = afterMsgs.find((m) => m.role === "user")
      if (nextUserAfterCut && this.sandbox.hasCheckpoint(source.sandboxPath, nextUserAfterCut.id)) {
        const restored = this.sandbox.restoreCheckpointFromSource(
          source.sandboxPath,
          nextUserAfterCut.id,
          newSandboxPath
        )
        checkpointRestored = Boolean(restored.restored)
      }
    } catch {
      // non-fatal; fork still proceeds cleanly with whatever copied
    }

    const sandboxInstanceId = generateId("sbx")
    try {
      writeFileSync(join(newSandboxPath, ".lg_sandbox_marker"), sandboxInstanceId, "utf8")
    } catch {
      // non-fatal
    }

    const forkedFrom: SessionForkMeta = {
      sessionId: source.id,
      sessionTitle: source.title,
      upToSeq: targetUpToSeq,
      forkedAt: now,
    }

    const forkMeta: Record<string, unknown> = {
      sandboxInstanceId,
      forkedFrom,
    }
    for (const k of ["permissionMode", "reasoningEffort", "harnessTarget", "workingDir", "attachedRepos"] as const) {
      if (source.metadata?.[k] !== undefined) {
        forkMeta[k] = source.metadata[k]
      }
    }

    const defaultForkTitle = `${source.title} (fork)`
    const finalTitle = (opts?.title?.trim() || defaultForkTitle).slice(0, 140)

    await this.database.execute(
      `INSERT INTO sessions (
        id, user_id, project_id, title, model, runtime, system_prompt, sandbox_path,
        git_repo_url, git_branch, status, metadata_json, created_at, updated_at
      ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'idle', ?, ?, ?)`,
      [
        newId,
        source.userId,
        source.projectId,
        finalTitle,
        source.model,
        source.runtime,
        source.systemPrompt,
        newSandboxPath,
        source.gitRepoUrl || "",
        source.gitBranch || "",
        JSON.stringify(forkMeta),
        now,
        now,
      ]
    )

    // Copy messages up to targetUpToSeq preserving exact order & payloads
    let seqCounter = 0
    for (const m of keptMsgs) {
      seqCounter++
      await this.database.execute(
        `INSERT INTO session_messages (
          id, session_id, seq, role, content, thinking, tool_calls_json,
          tool_call_id, tool_name, model, account_id, usage_json, attachments_json, created_at
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
        [
          generateId("msg"),
          newId,
          seqCounter,
          m.role,
          m.content || "",
          m.thinking || "",
          m.toolCalls ? JSON.stringify(m.toolCalls) : null,
          m.toolCallId || null,
          m.toolName || null,
          m.model || "",
          m.accountId || "",
          JSON.stringify(m.usage || {}),
          JSON.stringify(m.attachments || []),
          m.createdAt || now,
        ]
      )
    }

    // Copy personal session temp notes (MEMORY.md / PLAN.md) if present
    try {
      const srcTemp = this.sandbox.getSessionPersonalTempDir(source.id)
      const dstTemp = this.sandbox.getSessionPersonalTempDir(newId)
      if (existsSync(srcTemp)) {
        cpSync(srcTemp, dstTemp, { recursive: true, force: true })
      }
    } catch {
      // non-fatal
    }

    const created = (await this.getSession(newId))!
    this.bus.publish({
      type: "session.updated",
      userId: created.userId,
      sessionId: created.id,
      payload: { session: created },
    })

    return { session: created, copiedMessages: seqCounter, checkpointRestored }
  }

  /**
   * Resumes an interrupted session (after an error, manual stop, or step limit)
   * without losing prior tool calls or completed work.
   */
  private isErrorAssistantMessage(msg: SessionMessageRecord, sessionHadError = false): boolean {
    if (msg.role !== "assistant") return false
    const u = (msg.usage || {}) as Record<string, unknown>
    if (u.isError === true || u.error === true) return true
    const text = (msg.content || "").trim()
    if (
      text.startsWith("Error during agent execution:") ||
      text.startsWith("Ошибка выполнения:") ||
      text.startsWith("API Error:") ||
      text.startsWith("Google Antigravity отклонил") ||
      /^(?:Claude Code|Codex|OpenCode|Gemini CLI)\s+завершил/i.test(text)
    ) {
      return true
    }
    if (
      sessionHadError &&
      (!msg.toolCalls || msg.toolCalls.length === 0) &&
      Number(u.inputTokens || 0) === 0 &&
      Number(u.outputTokens || 0) === 0
    ) {
      return true
    }
    return false
  }

  async continueSession(
    auth: AuthContext,
    sessionId: string,
    params?: {
      model?: string
      runtime?: HarnessId | "native"
      harnessTarget?: HarnessExecutionTarget
      permissionMode?: PcPermissionMode
      reasoningEffort?: EffortLevel
      clientContext?: RequestClientContext
    }
  ): Promise<{ runId: string; removedErrorMessages: number }> {
    const session = await this.getSession(sessionId)
    if (!session) throw new Error("Session not found")
    if (session.userId !== auth.userId && auth.role !== "admin") {
      throw new Error("Forbidden: session belongs to another user")
    }
    const cleanClientCtx = normalizeRequestClientContext(params?.clientContext)
    if (cleanClientCtx) {
      await this.recordRequestClientContext(sessionId, cleanClientCtx)
    }

    const sessionPatch: Parameters<AgentSessionRunner["updateSession"]>[1] = {}
    if (params?.model && params.model !== session.model) {
      sessionPatch.model = params.model
    }
    if (params?.runtime && normalizeHarnessId(params.runtime) !== normalizeHarnessId(session.runtime)) {
      sessionPatch.runtime = params.runtime
    }
    if (params?.harnessTarget) {
      sessionPatch.harnessTarget = params.harnessTarget
    }
    if (params?.permissionMode) {
      sessionPatch.permissionMode = params.permissionMode
    }
    if (params?.reasoningEffort) {
      sessionPatch.reasoningEffort = params.reasoningEffort
    }
    if (Object.keys(sessionPatch).length > 0) {
      await this.updateSession(sessionId, sessionPatch, auth)
    }

    // 1. Remove trailing synthetic error bubbles so the model resumes cleanly from the original turn
    const interruptedMeta = session.metadata?.interrupted as { reason?: string } | undefined
    const sessionHadError =
      session.status === "error" || interruptedMeta?.reason === "error"
    let msgs = await this.listMessages(sessionId)
    let removedErrorMessages = 0
    while (
      msgs.length > 0 &&
      this.isErrorAssistantMessage(msgs[msgs.length - 1], sessionHadError && removedErrorMessages === 0)
    ) {
      const errMsg = msgs.pop()!
      await this.database.execute("DELETE FROM session_messages WHERE id = ?", [errMsg.id])
      removedErrorMessages++
    }

    if (msgs.length === 0) {
      throw new Error("В сессии нет сообщений для продолжения")
    }

    // 2. Repair any assistant message whose toolCalls were interrupted before tool results were stored
    const lastAssistantWithToolsIdx = (() => {
      for (let i = msgs.length - 1; i >= 0; i--) {
        if (msgs[i].role === "assistant" && msgs[i].toolCalls && msgs[i].toolCalls!.length > 0) {
          return i
        }
        if (msgs[i].role === "user") break
      }
      return -1
    })()

    if (lastAssistantWithToolsIdx >= 0) {
      const assistantMsg = msgs[lastAssistantWithToolsIdx]
      const answeredIds = new Set(
        msgs
          .slice(lastAssistantWithToolsIdx + 1)
          .filter((m) => m.role === "tool" && m.toolCallId)
          .map((m) => m.toolCallId!)
      )
      for (const tc of assistantMsg.toolCalls || []) {
        if (!answeredIds.has(tc.id)) {
          await this.appendMessage({
            sessionId,
            userId: session.userId,
            role: "tool",
            content: JSON.stringify({
              ok: false,
              interrupted: true,
              message: "Previous run was interrupted before this tool completed; re-run it if still needed.",
            }),
            toolCallId: tc.id,
            toolName: tc.name,
          })
        }
      }
      msgs = await this.listMessages(sessionId)
    }

    // Never insert a fake visible user message into session_messages — resume directly in-place!
    await this.patchSessionMetadata(sessionId, { interrupted: null })
    this.bus.publish({
      type: "session.updated",
      userId: session.userId,
      sessionId,
      payload: { action: "edited" },
    })

    const runId = await this.launchBackgroundRun(
      auth,
      (await this.getSession(sessionId)) || session,
      { isResume: true }
    )
    return { runId, removedErrorMessages }
  }

  private isTransientStreamError(err: unknown): boolean {
    const msg = (err instanceof Error ? err.message : String(err || "")).toLowerCase()
    return (
      msg === "aborted" ||
      msg.includes("premature close") ||
      msg.includes("econnreset") ||
      msg.includes("econnrefused") ||
      msg.includes("etimedout") ||
      msg.includes("epipe") ||
      msg.includes("socket hang up") ||
      msg.includes("other side closed") ||
      msg.includes("fetch failed") ||
      msg.includes("terminated") ||
      msg.includes("upstream timeout") ||
      msg.includes("stalled") ||
      msg.includes("tunnel dead") ||
      msg.includes("ping failed") ||
      msg.includes("overloaded") ||
      msg.includes("capacity") ||
      msg.includes("bad gateway") ||
      msg.includes("service unavailable") ||
      msg.includes("gateway timeout") ||
      msg.includes("пустой ответ") ||
      msg.includes("empty upstream") ||
      /\b(?:429|502|503|504)\b/.test(msg)
    )
  }

  private isExhaustedRoutingRetryableError(err: unknown): boolean {
    const msg = (err instanceof Error ? err.message : String(err || "")).toLowerCase()
    return (
      msg.includes("отклонил регион") ||
      msg.includes("location is not supported") ||
      msg.includes("all proxy candidates failed")
    )
  }

  private async launchBackgroundRun(
    auth: AuthContext,
    session: SessionRecord,
    opts?: { isResume?: boolean }
  ): Promise<string> {
    const runId = generateId("run")
    await this.stopRun(session.id)
    const abortController = new AbortController()
    this.activeAbortControllers.set(session.id, abortController)
    this.activeRunIds.set(session.id, runId)
    this.liveRunStates.set(session.id, {
      runId,
      startedAt: Date.now(),
      stage: null,
      streamingThinking: "",
      streamingText: "",
      liveTools: new Map(),
      liveMetrics: null,
    })
    this.executeRun(auth, session.id, runId, abortController.signal, opts).catch(async (err) => {
      const latestSess = (await this.getSession(session.id)) || session
      const isCurrentRun = this.isRunActive(session.id, runId)
      this.releaseRun(session.id, runId)
      // A run that was superseded/stopped must never touch the session state of the newer run!
      if (!isCurrentRun) return
      // Clean user-initiated stop -> NEVER append a scary error bubble!
      if (abortController.signal.aborted) {
        await this.patchSessionMetadata(session.id, {
          interrupted: { reason: "stopped", at: new Date().toISOString() },
        })
        await this.setSessionStatus(session.id, session.userId, "idle", null, {
          reason: "stopped",
          sessionTitle: latestSess.title,
        })
        return
      }
      const rawMsg = err instanceof Error ? err.message : String(err)
      const msg = rawMsg.replace(/^API Error:\s*\d{3}\s+/i, "").trim() || rawMsg
      const displayMsg =
        /[А-Яа-яЁё]/.test(msg) ||
        /^(?:Google |Claude Code |Codex |OpenCode |Gemini )/i.test(msg)
          ? msg
          : `Ошибка выполнения: ${msg}`
      const latestUserForDiff = await this.database
        .queryOne<{ id: string }>(
          "SELECT id FROM session_messages WHERE session_id = ? AND role = 'user' ORDER BY seq DESC LIMIT 1",
          [session.id]
        )
        .catch(() => null)
      const errTurnDiff = await this.computeTurnFileChanges(latestSess, latestUserForDiff?.id).catch(() => null)
      await this.patchSessionMetadata(session.id, {
        interrupted: { reason: "error", error: msg, at: new Date().toISOString() },
      })
      await this.appendMessage({
        sessionId: session.id,
        userId: session.userId,
        role: "assistant",
        content: displayMsg,
        usage: {
          isError: true,
          error: true,
          ...(errTurnDiff ? { ...errTurnDiff, checkpointId: latestUserForDiff?.id } : {}),
        },
      })
      await this.setSessionStatus(session.id, session.userId, "error", null, {
        reason: "error",
        sessionTitle: latestSess.title,
        error: msg,
      })
    })
    return runId
  }

  /**
   * Edit a previous user message in-place, revert sandbox files to its pre-turn checkpoint,
   * truncate subsequent messages, and re-run the agent cleanly!
   */
  async editMessageAndRerun(
    auth: AuthContext,
    sessionId: string,
    messageId: string,
    params: {
      content: string
      attachments?: ChatAttachment[]
      model?: string
      permissionMode?: PcPermissionMode
      reasoningEffort?: EffortLevel
      revertFiles?: boolean
      clientContext?: RequestClientContext
    }
  ): Promise<{ runId: string; restoredFiles: number }> {
    const session = await this.getSession(sessionId)
    if (!session) throw new Error("Session not found")
    if (session.userId !== auth.userId && auth.role !== "admin") {
      throw new Error("Forbidden")
    }
    const cleanClientCtx = normalizeRequestClientContext(params.clientContext)
    if (cleanClientCtx) {
      await this.recordRequestClientContext(sessionId, cleanClientCtx)
    }
    const msgs = await this.listMessages(sessionId)
    const target = msgs.find((m) => m.id === messageId)
    if (!target || target.role !== "user") {
      throw new Error("User message not found")
    }

    await this.stopRun(sessionId)
    if (params.model) await this.updateSession(sessionId, { model: params.model })
    if (params.permissionMode) await this.updateSession(sessionId, { permissionMode: params.permissionMode })
    if (params.reasoningEffort) await this.updateSession(sessionId, { reasoningEffort: params.reasoningEffort })

    let restoredFiles = 0
    if (params.revertFiles !== false) {
      await this.awaitPendingCheckpoint(sessionId)
      restoredFiles = this.sandbox.restoreCheckpoint(session.sandboxPath, target.id).fileCount
    }

    // Preserve existing attachments by default, or merge/persist updated attachments cleanly
    let nextAttachments: ChatAttachment[] = target.attachments || []
    if (params.attachments !== undefined) {
      const existingById = new Map((target.attachments || []).map((a) => [a.id, a]))
      const keptExisting: ChatAttachment[] = []
      const newlyUploaded: ChatAttachment[] = []
      for (const att of params.attachments.slice(0, 10)) {
        const prev = existingById.get(att.id)
        if (prev && !att.textContent && !att.dataUrl) {
          keptExisting.push(prev)
        } else if (prev && att.savedPath && prev.savedPath === att.savedPath) {
          keptExisting.push(prev)
        } else {
          newlyUploaded.push(att)
        }
      }
      const persistedNew =
        newlyUploaded.length > 0 ? await this.persistUploadedAttachments(session, newlyUploaded) : []
      nextAttachments = [...keptExisting, ...persistedNew]
    }

    // Update user message content & attachments, and remove all messages strictly after it
    await this.database.execute("UPDATE session_messages SET content = ?, attachments_json = ? WHERE id = ?", [
      params.content,
      JSON.stringify(nextAttachments),
      target.id,
    ])
    await this.database.execute("DELETE FROM session_messages WHERE session_id = ? AND seq > ?", [
      sessionId,
      target.seq,
    ])
    await this.syncDerivedStateAfterHistoryMutation(auth, sessionId, target.seq - 1)

    // Re-capture checkpoint at the restored state for future edits
    this.scheduleCheckpointInBackground(sessionId, session.sandboxPath, target.id)

    this.bus.publish({
      type: "session.updated",
      userId: session.userId,
      sessionId,
      payload: { action: "edited", messageId: target.id },
    })

    const runId = await this.launchBackgroundRun(auth, (await this.getSession(sessionId))!)
    return { runId, restoredFiles }
  }

  /**
   * Revert sandbox files & conversation state back to a message (undoing agent edits & replies).
   */
  async revertToMessage(
    auth: AuthContext,
    sessionId: string,
    messageId: string,
    options?: { removeTarget?: boolean; revertFiles?: boolean }
  ): Promise<{ ok: true; restoredPrompt: string | null; restoredFiles: number; removedMessages: number }> {
    const session = await this.getSession(sessionId)
    if (!session) throw new Error("Session not found")
    if (session.userId !== auth.userId && auth.role !== "admin") {
      throw new Error("Forbidden")
    }
    const msgs = await this.listMessages(sessionId)
    const idx = msgs.findIndex((m) => m.id === messageId)
    if (idx < 0) throw new Error("Message not found")

    await this.stopRun(sessionId)

    // Find the user message that owns the checkpoint for this turn
    let checkpointMsg = msgs[idx]
    if (checkpointMsg.role !== "user") {
      for (let i = idx - 1; i >= 0; i--) {
        if (msgs[i].role === "user") {
          checkpointMsg = msgs[i]
          break
        }
      }
    }

    let restoredFiles = 0
    if (options?.revertFiles !== false && checkpointMsg.role === "user") {
      await this.awaitPendingCheckpoint(sessionId)
      restoredFiles = this.sandbox.restoreCheckpoint(session.sandboxPath, checkpointMsg.id).fileCount
    }

    const cutoffSeq = options?.removeTarget ? msgs[idx].seq : msgs[idx].seq + 1
    const del = await this.database.execute("DELETE FROM session_messages WHERE session_id = ? AND seq >= ?", [
      sessionId,
      cutoffSeq,
    ])
    await this.syncDerivedStateAfterHistoryMutation(auth, sessionId, cutoffSeq - 1)

    await this.setSessionStatus(sessionId, session.userId, "idle", null)
    this.bus.publish({
      type: "session.updated",
      userId: session.userId,
      sessionId,
      payload: { action: "reverted", messageId },
    })

    return {
      ok: true,
      restoredPrompt: options?.removeTarget && msgs[idx].role === "user" ? msgs[idx].content : null,
      restoredFiles,
      removedMessages: Number(del.changes || 0),
    }
  }

  /**
   * Delete ONLY a single message (for user messages: strictly that 1 row;
   * for assistant replies with scope="turn": only that single assistant turn's assistant/tool rows)
   * WITHOUT touching preceding/following messages and WITHOUT reverting sandbox files.
   */
  async deleteMessage(
    auth: AuthContext,
    sessionId: string,
    messageId: string,
    options?: { scope?: "single" | "turn" }
  ): Promise<{ ok: true; removedMessages: number; removedIds: string[] }> {
    const session = await this.getSession(sessionId)
    if (!session) throw new Error("Session not found")
    if (session.userId !== auth.userId && auth.role !== "admin") {
      throw new Error("Forbidden")
    }
    const msgs = await this.listMessages(sessionId)
    const idx = msgs.findIndex((m) => m.id === messageId)
    if (idx < 0) throw new Error("Message not found")

    if (this.isSessionRunning(sessionId)) {
      await this.stopRun(sessionId)
    }

    const target = msgs[idx]
    const scope = options?.scope === "single" ? "single" : "turn"
    const toRemove = new Set<string>()
    toRemove.add(target.id)

    if (target.role === "user") {
      // Strictly remove ONLY this single user message
    } else if (scope === "turn" && (target.role === "assistant" || target.role === "tool")) {
      // Find the boundaries of THIS single assistant turn only (stop at user messages or at a prior completed assistant reply)
      const isTurnTerminalAssistant = (m: (typeof msgs)[number]): boolean =>
        m.role === "assistant" && (!m.toolCalls || m.toolCalls.length === 0) && Boolean(m.content?.trim())

      let start = idx
      while (start > 0) {
        const prev = msgs[start - 1]
        if (prev.role === "user" || prev.role === "system") break
        if (isTurnTerminalAssistant(prev) && msgs[start]?.role !== "tool") break
        start -= 1
      }
      let end = idx
      while (end < msgs.length - 1) {
        const cur = msgs[end]
        const next = msgs[end + 1]
        if (next.role === "user" || next.role === "system") break
        if (isTurnTerminalAssistant(cur) && next.role !== "tool") break
        end += 1
      }
      for (let i = start; i <= end; i++) {
        toRemove.add(msgs[i].id)
      }
    } else if (target.role === "assistant" && target.toolCalls && target.toolCalls.length > 0) {
      // Single-row assistant delete: also drop orphaned tool results referencing this assistant's toolCalls
      const tcIds = new Set(target.toolCalls.map((tc) => tc.id).filter(Boolean))
      for (const m of msgs) {
        if (m.role === "tool" && m.toolCallId && tcIds.has(m.toolCallId)) {
          toRemove.add(m.id)
        }
      }
    }

    const removedIds = Array.from(toRemove)
    const placeholders = removedIds.map(() => "?").join(", ")
    const del = await this.database.execute(
      `DELETE FROM session_messages WHERE session_id = ? AND id IN (${placeholders})`,
      [sessionId, ...removedIds]
    )

    const remaining = await this.listMessages(sessionId)
    const maxRemainingSeq = remaining.reduce((mx, m) => Math.max(mx, m.seq), 0)
    const minRemovedSeq = msgs
      .filter((m) => toRemove.has(m.id))
      .reduce((mn, m) => Math.min(mn, m.seq), target.seq)
    const rawCompaction = (session.metadata?.compaction || null) as { upToSeq?: number } | null
    const compactedUpTo = typeof rawCompaction?.upToSeq === "number" ? rawCompaction.upToSeq : 0
    const boundSeq = compactedUpTo > 0 && minRemovedSeq <= compactedUpTo ? Math.max(0, minRemovedSeq - 1) : maxRemainingSeq

    await this.syncDerivedStateAfterHistoryMutation(auth, sessionId, boundSeq)
    await this.database.execute("UPDATE sessions SET updated_at = ? WHERE id = ?", [
      new Date().toISOString(),
      sessionId,
    ])

    this.bus.publish({
      type: "session.updated",
      userId: session.userId,
      sessionId,
      payload: {
        action: "deleted",
        messageId,
        removedIds,
        removedMessages: Number(del.changes || removedIds.length),
      },
    })

    return {
      ok: true,
      removedMessages: Number(del.changes || removedIds.length),
      removedIds,
    }
  }

  /**
   * Regenerate an assistant response from its preceding user prompt (reverting sandbox edits first!).
   */
  async regenerateFromMessage(
    auth: AuthContext,
    sessionId: string,
    messageId: string,
    params?: {
      model?: string
      permissionMode?: PcPermissionMode
      reasoningEffort?: EffortLevel
      revertFiles?: boolean
    }
  ): Promise<{ runId: string; restoredFiles: number }> {
    const session = await this.getSession(sessionId)
    if (!session) throw new Error("Session not found")
    if (session.userId !== auth.userId && auth.role !== "admin") {
      throw new Error("Forbidden")
    }
    const msgs = await this.listMessages(sessionId)
    const idx = msgs.findIndex((m) => m.id === messageId)
    if (idx < 0) throw new Error("Message not found")

    let userMsg = msgs[idx]
    if (userMsg.role !== "user") {
      for (let i = idx - 1; i >= 0; i--) {
        if (msgs[i].role === "user") {
          userMsg = msgs[i]
          break
        }
      }
    }
    if (userMsg.role !== "user") {
      throw new Error("No preceding user prompt found to regenerate")
    }

    return await this.editMessageAndRerun(auth, sessionId, userMsg.id, {
      content: userMsg.content,
      model: params?.model,
      permissionMode: params?.permissionMode,
      reasoningEffort: params?.reasoningEffort,
      revertFiles: params?.revertFiles,
    })
  }

  /**
   * Builds compact persistent memory context STRICTLY from THIS session's personal temp folder
   * (never picking other sessions' notes, never pulling `context/*` compaction transcripts, and
   * never duplicating `PLAN.md` which is already rendered in `CURRENT_EXECUTION_PLAN`).
   */
  private buildTempMemoryContext(session: SessionRecord): string {
    const tempList = this.sandbox.listSessionTempFiles(session.id)
    const personalPrefix = this.sandbox.personalTempPrefix(session.id)
    const ownMdFiles = tempList.files
      .filter((f) => {
        if (f.type !== "file" || !f.path.toLowerCase().endsWith(".md")) return false
        const norm = f.path.replace(/\\/g, "/").replace(/^\/+/, "")
        if (norm.startsWith("context/")) return false
        if (personalPrefix) {
          if (!norm.startsWith(personalPrefix)) return false
        }
        const relName = personalPrefix && norm.startsWith(personalPrefix) ? norm.slice(personalPrefix.length) : norm
        if (relName.toLowerCase() === "plan.md") return false
        return true
      })
      .map((f) => {
        const norm = f.path.replace(/\\/g, "/").replace(/^\/+/, "")
        const relName = personalPrefix && norm.startsWith(personalPrefix) ? norm.slice(personalPrefix.length) : norm
        return { ...f, relName }
      })

    if (ownMdFiles.length === 0) return ""

    const lines: string[] = [
      `EXISTING_MEMORY_NOTES_IN_TEMP: ${ownMdFiles.map((f) => `temp/${f.relName} (${f.size}B)`).join(", ")}`,
    ]
    const priorityNames = new Set(["memory.md", "notes.md", "architecture.md"])
    const ordered = [
      ...ownMdFiles.filter((f) => f.relName.toLowerCase() === "memory.md"),
      ...ownMdFiles.filter(
        (f) => f.relName.toLowerCase() !== "memory.md" && priorityNames.has(f.relName.toLowerCase())
      ),
      ...ownMdFiles.filter((f) => !priorityNames.has(f.relName.toLowerCase())),
    ]
    let budget = 3500
    for (const f of ordered.slice(0, 3)) {
      if (budget <= 200) break
      try {
        const res = this.sandbox.readSessionTempFile(session.id, f.relName)
        const body = res.content.trim()
        if (!body) continue
        const snippet =
          body.length > budget ? `${body.slice(0, budget)}\n... [truncated — read full via session_temp_read]` : body
        lines.push(`--- temp/${f.relName} ---\n${snippet}\n--- end temp/${f.relName} ---`)
        budget -= snippet.length
      } catch {
        // ignore unreadable note
      }
    }
    return lines.join("\n")
  }

  private extractSessionPlan(session: SessionRecord): SessionPlan | null {
    const raw = session.metadata?.plan
    if (!raw || typeof raw !== "object") return null
    const obj = raw as Record<string, unknown>
    if (!Array.isArray(obj.steps) || obj.steps.length === 0) return null
    return raw as SessionPlan
  }

  private formatPlanMarkdown(plan: SessionPlan): string {
    const iconFor = (st: SessionPlanStepStatus): string => {
      if (st === "done") return "[x]"
      if (st === "in_progress") return "[~]"
      if (st === "failed") return "[!]"
      if (st === "skipped") return "[-]"
      return "[ ]"
    }
    const done = plan.steps.filter((s) => s.status === "done").length
    const lines = [
      `# ${plan.title || "План выполнения"} (${done}/${plan.steps.length})`,
      "",
      ...plan.steps.map(
        (s, idx) =>
          `${idx + 1}. ${iconFor(s.status)} ${s.title}${s.detail ? ` — ${s.detail}` : ""}`
      ),
      "",
    ]
    return lines.join("\n")
  }

  private async isLocalOnlyModel(auth: AuthContext, modelRef: string): Promise<boolean> {
    try {
      const raw = String(modelRef || "").trim()
      if (!raw || raw === "auto") return false
      const parsed = parseProviderModelRef(raw)
      if (parsed.provider === "custom_openai") return true
      const catalog = await this.router.getUnifiedModelCatalog(auth)
      const normRaw = raw.toLowerCase()
      const normModel = parsed.model.toLowerCase()
      const hit = catalog.find(
        (m) =>
          m.id.toLowerCase() === normRaw ||
          m.id.toLowerCase() === normModel ||
          (m.displayName || "").toLowerCase() === normRaw ||
          (m.displayName || "").toLowerCase() === normModel ||
          (Array.isArray(m.rawModelIds) &&
            m.rawModelIds.some((rid) => rid.toLowerCase() === normRaw || rid.toLowerCase() === normModel))
      )
      if (!hit) return false
      return hit.providers.length === 1 && hit.providers[0] === "custom_openai"
    } catch {
      return false
    }
  }

  private buildActiveToolsForStep(params: {
    auth: AuthContext
    session: SessionRecord
    pcOnline: boolean
    isTrivialDirectChat: boolean
    isFastChatTurn: boolean
    isLocalModel: boolean
    wantsPcTools: boolean
    mcpDefinitions?: CanonicalToolDefinition[]
    hasPluginSkills?: boolean
  }): CanonicalToolDefinition[] {
    if (params.isTrivialDirectChat) return []
    if (params.isFastChatTurn) return [...LIGHT_CHAT_TOOLS]

    const tools: CanonicalToolDefinition[] = [
      ...SESSION_TEMP_TOOLS,
      ...CROSS_SESSION_TOOLS,
      ...WEB_TOOLS,
      ...(params.isLocalModel ? [] : DELEGATION_TOOLS),
    ]
    const hasTerminalTools = params.auth.quotas.canUseSandbox || params.pcOnline
    const filteredSandboxTools = hasTerminalTools
      ? SANDBOX_TOOLS.filter((t) => t.name !== "sandbox_run_command")
      : SANDBOX_TOOLS
    if (params.auth.quotas.canUseSandbox) tools.push(...filteredSandboxTools, ...TERMINAL_TOOLS)
    else if (params.pcOnline) tools.push(...TERMINAL_TOOLS)
    if (params.wantsPcTools) {
      if (params.session.projectId) tools.push(...FOLLOWG_SYNC_TOOLS)
      const filteredPcTools = hasTerminalTools
        ? PC_BRIDGE_TOOLS.filter((t) => t.name !== "pc_run_command")
        : PC_BRIDGE_TOOLS
      tools.push(...filteredPcTools)
    }
    if (params.mcpDefinitions && params.mcpDefinitions.length > 0) {
      tools.push(...params.mcpDefinitions)
    }

    if (params.isLocalModel) {
      return compactToolDefinitionsForLocalModel(tools, {
        hasPluginSkills: params.hasPluginSkills,
      })
    }
    return tools
  }

  /**
   * Auto-discovers repository instruction files (`AGENTS.md`, `CLAUDE.md`, `GEMINI.md`,
   * `.lessgravity/rules.md`) in the sandbox root (<= 6 KB total) so Vanilla inherits repo conventions
   * automatically just like Claude Code / Codex / OpenCode / Gemini CLI.
   */
  private readWorkspaceInstructionFiles(sandboxPath: string): string {
    const candidates = ["AGENTS.md", "CLAUDE.md", "GEMINI.md", ".lessgravity/rules.md"]
    const sections: string[] = []
    let remainingChars = 6000
    for (const rel of candidates) {
      if (remainingChars < 200) break
      try {
        const full = join(sandboxPath, rel)
        if (!existsSync(full)) continue
        const st = statSync(full)
        if (!st.isFile() || st.size === 0 || st.size > 64 * 1024) continue
        const text = readFileSync(full, "utf8").trim()
        if (!text) continue
        const slice = text.length > remainingChars ? `${text.slice(0, remainingChars)}\n...[truncated]` : text
        sections.push(`--- ${rel} ---\n${slice}`)
        remainingChars -= slice.length
      } catch {
        // ignore unreadable instruction file
      }
    }
    if (sections.length === 0) return ""
    return `WORKSPACE_INSTRUCTIONS:\n${sections.join("\n\n")}`
  }

  /**
   * Builds the volatile per-turn runtime reminder (PC online state, memory notes, execution plan,
   * active terminals, subagent runs, orchestrator role). Injected near the latest user turn rather
   * than inside `messages[0]` so cross-turn KV prompt caches stay hot on every provider!
   */
  private async buildDynamicRuntimeReminder(
    auth: AuthContext,
    session: SessionRecord,
    orchestratorStage?: OrchestratorStage | null,
    opts?: { isLocalModel?: boolean }
  ): Promise<string> {
    const settings = this.database.getSettings()
    const actor = this.pcActor(auth)
    const clients = this.pcBridge.getClientsForUser(session.userId, actor)
    const pcOnline = clients.length > 0 && settings.allowPcBridge && auth.quotas.canUsePcBridge
    const permMode = (session.metadata?.permissionMode as PcPermissionMode | undefined) || "ask_always"
    const permDesc =
      permMode === "full_access"
        ? "FULL ACCESS"
        : permMode === "ask_smart"
          ? "SMART APPROVAL (reads auto-run; writes/commands ask)"
          : "ALWAYS ASK"
    const lastCtx = this.getLastClientContext(session)
    const pcLocalDirs =
      session.metadata?.pcLocalDirs &&
      typeof session.metadata.pcLocalDirs === "object" &&
      !Array.isArray(session.metadata.pcLocalDirs)
        ? (session.metadata.pcLocalDirs as Record<string, string>)
        : {}

    const originLine = (() => {
      if (!lastCtx) return ""
      if (lastCtx.clientType === "desktop" && (lastCtx.pcHostname || lastCtx.pcId)) {
        const originOnline = Boolean(lastCtx.pcId && clients.some((c) => c.clientId === lastCtx.pcId))
        const dirInfo = lastCtx.localWorkingDir
          ? `local_folder="${lastCtx.localWorkingDir}"`
          : "local_folder=(none · app personal memory / session sandbox)"
        return `REQUEST_ORIGIN: Desktop PC "${lastCtx.pcHostname || lastCtx.pcId}"${lastCtx.pcId ? ` (pc_id="${lastCtx.pcId}")` : ""}${lastCtx.pcPlatform ? ` [${lastCtx.pcPlatform}/${lastCtx.pcArch || ""}]` : ""} · pc_bridge=${originOnline ? "ONLINE" : "OFFLINE"} · ${dirInfo}`
      }
      if (lastCtx.clientType === "mobile_web") {
        return "REQUEST_ORIGIN: Mobile Web Browser (no local PC on sender device)"
      }
      if (lastCtx.clientType === "web") {
        return "REQUEST_ORIGIN: Web Browser (no local PC on sender device)"
      }
      return ""
    })()

    const { rootPath: activePcRoot, targetClientId: defaultPcId } = await this.getResolvedProjectRoot(session, {
      actor,
    })
    let activePcRootExists = false
    if (pcOnline && activePcRoot) {
      const check = await this.verifyRootExistsOnPc(session, activePcRoot, {
        targetClientId: defaultPcId,
        actor,
      })
      activePcRootExists = check.exists
    }

    const pcLine = pcOnline
      ? [
          `USER_PCS: ${clients.length} ONLINE · policy=${permDesc}`,
          ...clients.map((c) => {
            const isOrigin = Boolean(lastCtx?.pcId && c.clientId === lastCtx.pcId)
            const isDefault = c.clientId === defaultPcId
            const localDir =
              Object.prototype.hasOwnProperty.call(pcLocalDirs, c.clientId)
                ? pcLocalDirs[c.clientId]
                : isOrigin && lastCtx?.localWorkingDir !== undefined
                  ? lastCtx.localWorkingDir
                  : undefined
            const folderTag =
              localDir === ""
                ? "folder=session_memory"
                : localDir
                  ? `folder="${localDir}"`
                  : ""
            const flags = [
              isOrigin ? "REQUEST_ORIGIN" : "",
              isDefault ? "default" : "",
              folderTag,
            ]
              .filter(Boolean)
              .join(", ")
            return `  - pc_id="${c.clientId}" · "${c.hostname}" (${c.platform}/${c.arch})${flags ? ` [${flags}]` : ""}`
          }),
          clients.length > 1
            ? "MULTI_PC_ROUTING: Pass `pc_id` (ID or hostname) to any `pc_*` tool or `terminal_open`/`terminal_exec(target='pc')` to choose a specific PC; omit `pc_id` to target the default/origin PC. Use `pc_list_devices` to refresh online PCs."
            : "",
          activePcRoot && activePcRootExists
            ? `ACTIVE_PC_PROJECT_DIR: ${activePcRoot}`
            : "ACTIVE_PC_PROJECT_DIR: (none on this PC — work inside the session's own folder `/workspace` & `temp/` unless the user asks for a specific PC path)",
        ]
          .filter(Boolean)
          .join("\n")
      : "USER_PC: OFFLINE (use server sandbox `/workspace` & `temp/`)"

    const activePlan = this.extractSessionPlan(session)
    const activeTerminals = this.terminals
      .listForSession(session.id, session.projectId)
      .filter((t) => t.status !== "closed")
    const customSubagents = this.extractCustomSubagents(session)
    const recentSubagentRuns = this.subagentHub
      .listRuns(session.id, this.sandbox.getSessionPersonalTempDir(session.id))
      .slice(0, 8)

    const blocks = [
      originLine,
      pcLine,
      !opts?.isLocalModel && activePlan ? `CURRENT_EXECUTION_PLAN:\n${this.formatPlanMarkdown(activePlan).trim()}` : "",
      recentSubagentRuns.length > 0
        ? `SESSION_SUBAGENT_RUNS:\n${recentSubagentRuns
            .map((r) => `  - ${r.name} (id=${r.subagentId}, role=${r.role}, model=${r.model}, status=${r.status}, msgs=${r.messageCount})`)
            .join("\n")}`
        : "",
      customSubagents.length > 0
        ? `SESSION_CUSTOM_SUBAGENTS:\n${customSubagents
            .map((sa) => `  - ${sa.name} (${sa.role}, preset=${sa.toolPreset}${sa.model ? `, model=${sa.model}` : ""}): ${sa.description || sa.systemPrompt.slice(0, 120)}`)
            .join("\n")}`
        : "",
      !opts?.isLocalModel && activeTerminals.length > 0
        ? `ACTIVE_TERMINALS:\n${activeTerminals
            .map((t) => `  - ${t.id} ("${t.name}", target=${t.target}${t.sshTarget ? `, ssh="${t.sshTarget}", via=${t.sshVia || "pc"}` : ""}${t.pcHostname ? `, pc="${t.pcHostname}"` : ""}, status=${t.status}, cwd=${t.cwd})`)
            .join("\n")}${
            activeTerminals.some((t) => t.target === "ssh")
              ? '\n  (SSH tip: pass `ssh_terminal_id="<id>"` to any file/git tool like `sandbox_read_file`/`pc_read_file`/`sandbox_edit_file`/`sandbox_grep`/`sandbox_glob`/`sandbox_list_files`/`sandbox_git_status` or use `terminal_ssh_transfer` to work directly on that SSH host without reconnecting.)'
              : ""
          }`
        : "",
      orchestratorStage
        ? `ORCHESTRATOR_ACTIVE_ROLE: ${orchestratorStage.role.toUpperCase()} (${orchestratorStage.roleLabel})\n${orchestratorStage.instruction}`
        : "",
    ].filter(Boolean)

    if (blocks.length === 0) return ""
    return `<runtime-context>\n${blocks.join("\n\n")}\n</runtime-context>`
  }

  private async buildStructuredSystemPrompt(
    auth: AuthContext,
    session: SessionRecord,
    _orchestratorStage?: OrchestratorStage | null,
    opts?: { compactFastChat?: boolean; isLocalModel?: boolean }
  ): Promise<{ fullText: string; staticBlock: string; dynamicBlock: string }> {
    const effectiveAgent = await this.database.getEffectiveAgentSettings(session.userId)
    const personalPrefix =
      effectiveAgent.customSystemPromptPrefix &&
      effectiveAgent.customSystemPromptPrefix !== effectiveAgent.globalSystemPromptPrefix
        ? effectiveAgent.customSystemPromptPrefix
        : ""
    const { project, rootPath } = await this.getResolvedProjectRoot(session)

    if (opts?.compactFastChat) {
      const fastParts = [
        effectiveAgent.globalSystemPromptPrefix,
        personalPrefix,
        project?.defaultSystemPrompt && project.defaultSystemPrompt !== session.systemPrompt
          ? project.defaultSystemPrompt
          : "",
        session.systemPrompt,
        "You are Lessgravity AI assistant. Reply naturally, clearly, and concisely in the user's language.",
      ].filter(Boolean)
      const fullText = fastParts.join("\n\n")
      return { fullText, staticBlock: fullText, dynamicBlock: "" }
    }

    const settings = this.database.getSettings()
    const tempInfo = this.getSessionTempInfo(session, this.pcActor(auth))
    const projectTreeSummary =
      typeof session.metadata?.projectTreeSummary === "string"
        ? session.metadata.projectTreeSummary
        : ""

    const visibleSandboxPath = getVisibleSandboxWorkspace(
      session.sandboxPath,
      settings.sandboxStrictIsolation !== false
    )

    const engineeringDiscipline = opts?.isLocalModel
      ? [
          "ENGINEERING_DISCIPLINE:",
          "1. Read minimally (`file_outline`/`grep`/line ranges) and edit surgically (`edit_file` or `apply_patch`).",
          "2. Run commands in 1 call via `terminal_exec(command=...)` (auto-reuses or opens a terminal) and inspect returned output + `exitCode` directly.",
          "3. Never repeat a failed path or dead `terminal_id`; read the error and adjust.",
          "4. Verify code runs cleanly, report observed output, and match the user's language.",
        ].join("\n")
      : [
          "ENGINEERING_DISCIPLINE:",
          "1. Explore minimally: use `file_outline`, `glob`, and `grep(output_mode='files'|'count', offset=...)` before full reads. Read targeted ranges (`start_line`/`end_line`, `ranges`, `pattern`) or batch up to 8 files via `read_files`. `sandbox_read_file` also renders workspace images & PDFs directly.",
          "2. Edit surgically & fast: prefer `edit_file` or `apply_patch` with SHORT minimal `old_text` anchors (2–5 unique lines) or `start_line`/`end_line` — NEVER copy hundreds of unchanged lines into `old_text`/`new_text` or pack 1000+ lines into a single huge tool-call turn (split large multi-file edits across smaller fast turns so progress streams immediately).",
          "3. Execute in 1 turn: call `terminal_exec(command=..., target='sandbox'|'pc'|'ssh')` directly — it automatically reuses an active terminal or opens one (no extra `terminal_open` turn needed), returning stdout/stderr and `exitCode` immediately. For remote SSH servers, choose `ssh_via='server'` (direct from Engine without PC Bridge), `ssh_via='pc'` (via PC Bridge for local ~/.ssh/VPN/LAN), or `ssh_via='auto'`, and pass `ssh_terminal_id` to any file/git tool to edit/read remote files over the same live connection.",
          "4. Parallelize & isolate: batch independent read/search calls in one turn; use `agent_delegate` / `agent_delegate_parallel` for heavy multi-file exploration or independent subtasks.",
          "5. Anti-thrashing & verification: if an edit or command fails twice identically, stop and diagnose root cause. Verify fixes with real commands/tests, report actual observed results, and match the user's language.",
        ].join("\n")

    const projectSection = rootPath
      ? [
          project ? `ACTIVE_PROJECT: ${project.name}${project.description ? ` — ${project.description}` : ""}` : "",
          `PROJECT_ROOT_PATH (on USER PC): ${rootPath}`,
          "TWO SEPARATE FILESYSTEMS: `sandbox_*` / `terminal_exec(target='sandbox')` run in isolated Linux `/workspace`; `pc_*` / `terminal_exec(target='pc')` run on the user's PC (`PROJECT_ROOT_PATH`). Never mix `/workspace` into `pc_*` or host paths into `sandbox_*`.",
          projectTreeSummary ? `PROJECT_TREE_OVERVIEW:\n${projectTreeSummary}` : "",
        ]
          .filter(Boolean)
          .join("\n")
      : [
          "ENVIRONMENTS (TWO SEPARATE MACHINES — NEVER MIX PATHS):",
          "- SANDBOX (default, Linux container `/workspace`): `sandbox_*`, `terminal_exec(target='sandbox')`. No host `/Users` or `/Applications`; create standalone code/scripts here.",
          "- USER PC (`pc_*`, `terminal_exec(target='pc')`): user's computer (`/Users`, `/Applications`, `~`). No `/workspace`. Use `pc_copy_to_sandbox` to copy files between them.",
        ].join("\n")

    const configuredGitHosts = this.gitAuth
      ? this.gitAuth.listConfiguredHostsSync(
          auth.userId,
          auth.role === "admin",
          auth.quotas?.canUseGitAuth !== false
        )
      : []
    const attachedReposRaw = Array.isArray(session.metadata?.attachedRepos)
      ? (session.metadata.attachedRepos as SessionGitRepoBinding[])
      : []
    let discoveredReposLine = ""
    if (this.sessionGit) {
      try {
        const reposList = await Promise.race([
          this.sessionGit.listRepos(session, auth),
          new Promise<null>((r) => setTimeout(() => r(null), 2_000)),
        ])
        if (Array.isArray(reposList) && reposList.length > 0) {
          discoveredReposLine = `GIT_REPOSITORIES (${reposList.length}): ${reposList
            .slice(0, 15)
            .map((r) => {
              const loc = r.target === "pc" ? `[pc] ${r.hostPath || r.mountPath}` : `[sandbox] ${r.mountPath === "." ? "/workspace" : `/workspace/${r.mountPath}`}`
              const dirty = r.dirtyCount > 0 ? `, ${r.dirtyCount} dirty` : ""
              return `${r.name} (${loc} @${r.branch || "HEAD"}${dirty})`
            })
            .join("; ")}`
        }
      } catch {
        // non-fatal
      }
    }
    const attachedReposLine =
      discoveredReposLine ||
      (attachedReposRaw.length > 0
        ? `ATTACHED_GIT_REPOS: ${attachedReposRaw
            .map((r) =>
              r.target === "pc"
                ? `[pc] ${r.hostPath || r.mountPath} (${r.name}${r.branch ? `@${r.branch}` : ""})`
                : `${r.mountPath === "." ? "/workspace" : `/workspace/${r.mountPath}`} (${r.name}${r.branch ? `@${r.branch}` : ""})`
            )
            .join(", ")}`
        : "")

    const staticWorkflowRules = opts?.isLocalModel
      ? [
          "LINKS: Always format file/folder references as clickable Markdown links: `[name](file:///abs/path)` for PC files/folders, `[name](sandbox:///rel/path)` for `/workspace` files/folders, `[label](https://...)` for URLs. Never leave file paths as plain text or bare backticks.",
          `SESSION_TEMP_DIR: ${tempInfo.path} (personal notes in temp/).`,
          ...(attachedReposLine ? [attachedReposLine] : []),
        ].join("\n")
      : [
          "PLAN & QUESTIONS: For multi-step tasks (3+ steps), use `session_update_plan` to track progress; skip it for trivial 1–2 step tasks. Use `session_ask_user` only for genuine ambiguity.",
          "LINKS IN RESPONSES (STRICT): Whenever you mention ANY file, folder, app bundle, or URL in your reply (including final summary), ALWAYS write a clickable Markdown link — NEVER bare text or plain `` `path` ``! Use `[name](file:///abs/path)` for PC files/folders/apps (e.g. `[Lessgravity.app](file:///Applications/Lessgravity.app)`), `[name](sandbox:///rel/path)` for `/workspace` sandbox files/folders, and `[label](https://...)` for web links.",
          "STRICT SANDBOX ISOLATION: Server tools access only your session workspace and `temp/`. Host `/data`, `/app`, `/etc`, `/root`, and other sessions are inaccessible.",
          `SESSION_TEMP_DIR: ${tempInfo.path} (Explorer 'temp/'). Personal notes via \`session_temp_*\` live in \`temp/<sessionId>/\`; only \`.followg\`/\`.ignoreg\` are project-shared.`,
          ...(configuredGitHosts.length > 0
            ? [`SANDBOX_GIT_AUTH_HOSTS: ${configuredGitHosts.join(", ")} (HTTPS git credentials configured in sandbox)`]
            : []),
          ...(attachedReposLine ? [attachedReposLine] : []),
        ].join("\n")

    const workspaceInstructions = this.readWorkspaceInstructionFiles(session.sandboxPath)
    const subagentCatalog = opts?.isLocalModel
      ? []
      : await this.getCompactAvailableModelsForSubagents(auth).catch(() => [])
    const pluginCtx = this.plugins
      ? await this.plugins.buildPromptContextForUser(auth).catch(() => ({ promptSection: "", skillCount: 0 }))
      : { promptSection: "", skillCount: 0 }

    const staticSubagentModels =
      subagentCatalog.length > 0
        ? `AVAILABLE_MODELS_FOR_SUBAGENTS (omit \`model\` in agent_delegate to inherit your current model):\n${subagentCatalog
            .map(
              (m) =>
                `  - ${m.id}${m.displayName && m.displayName !== m.id ? ` (${m.displayName})` : ""} [${m.providers.join("/")}]`
            )
            .join("\n")}`
        : ""

    const memoryContext = this.buildTempMemoryContext(session)
    const staticParts = [
      effectiveAgent.globalSystemPromptPrefix,
      personalPrefix,
      project?.defaultSystemPrompt && project.defaultSystemPrompt !== session.systemPrompt
        ? project.defaultSystemPrompt
        : "",
      session.systemPrompt,
      "You are an autonomous AI software engineering agent running on Lessgravity Engine.",
      engineeringDiscipline,
      staticWorkflowRules,
      projectSection,
      `SERVER_SANDBOX_WORKSPACE: ${visibleSandboxPath}`,
    ].filter(Boolean)

    const dynamicParts = [
      workspaceInstructions,
      pluginCtx.promptSection,
      staticSubagentModels,
      memoryContext,
    ].filter(Boolean)

    const staticBlock = staticParts.join("\n\n")
    const dynamicBlock = dynamicParts.join("\n\n")
    const fullText = [staticBlock, dynamicBlock].filter(Boolean).join("\n\n")
    return { fullText, staticBlock, dynamicBlock }
  }

  private async buildEnvironmentSystemPrompt(
    auth: AuthContext,
    session: SessionRecord,
    orchestratorStage?: OrchestratorStage | null,
    opts?: { compactFastChat?: boolean; isLocalModel?: boolean }
  ): Promise<string> {
    const structured = await this.buildStructuredSystemPrompt(auth, session, orchestratorStage, opts)
    return structured.fullText
  }

  private publishStage(
    userId: string,
    sessionId: string,
    runId: string,
    phase: string,
    label: string,
    detail?: string,
    resolvedModel?: string
  ): void {
    this.bus.publish({
      type: "session.stage",
      userId,
      sessionId,
      payload: {
        runId,
        phase,
        label,
        ...(detail ? { detail } : {}),
        ...(resolvedModel ? { resolvedModel } : {}),
      },
    })
  }

  // --- Context Window Management (fill meter + manual/automatic compaction into temp/context) ---

  private readCompaction(session: SessionRecord): CompactionRecord | null {
    const raw = session.metadata?.contextCompaction as CompactionRecord | undefined
    if (!raw || typeof raw !== "object") return null
    if (typeof raw.upToSeq !== "number" || typeof raw.summary !== "string") return null
    return raw
  }

  private readCompactionCount(session: SessionRecord): number {
    const raw = session.metadata?.contextCompactions
    return Array.isArray(raw) ? raw.length : this.readCompaction(session) ? 1 : 0
  }

  /** Invalidate any stored compaction covering messages that were reverted or edited away. */
  private async rollbackCompactionsAfterSeq(
    sessionId: string,
    maxValidSeq: number,
    opts?: { clearAll?: boolean }
  ): Promise<void> {
    const sess = await this.getSession(sessionId)
    if (!sess) return
    const current = this.readCompaction(sess)
    const rawHistory = Array.isArray(sess.metadata?.contextCompactions)
      ? (sess.metadata.contextCompactions as CompactionRecord[])
      : current
        ? [current]
        : []
    const shouldDrop = (c: CompactionRecord) => Boolean(opts?.clearAll) || c.upToSeq > maxValidSeq
    const dropped = rawHistory.filter(shouldDrop)
    if (dropped.length === 0 && (!current || !shouldDrop(current))) return

    const kept = rawHistory.filter((c) => !shouldDrop(c))
    const restored = kept.length > 0 ? kept[kept.length - 1] : null
    await this.patchSessionMetadata(sessionId, {
      contextCompaction: restored,
      contextCompactions: kept,
    })

    // Remove dead compaction summary/transcript artifacts from temp/context/
    const toDelete = new Set<string>()
    for (const c of dropped) {
      if (c.summaryPath) toDelete.add(c.summaryPath)
      if (c.transcriptPath) toDelete.add(c.transcriptPath)
    }
    if (current && shouldDrop(current)) {
      if (current.summaryPath) toDelete.add(current.summaryPath)
      if (current.transcriptPath) toDelete.add(current.transcriptPath)
    }
    for (const relPath of toDelete) {
      try {
        await this.deleteTempFileEverywhere(sess, relPath, { rootRelative: true })
      } catch {
        // non-fatal
      }
    }
  }

  /**
   * Synchronizes ALL derived session state after a revert, edit, or regenerate truncates history:
   *  - Always invalidates external `harnessSessionId` so OpenCode / Claude Code / Codex / Gemini CLI
   *    never resume deleted turns from their native local SQLite/JSONL storage.
   *  - Rolls back stale `contextCompaction` records & temp/context files beyond `maxValidSeq`.
   *  - When no assistant messages remain (e.g. reverted back to message #1), clears stale `plan`,
   *    `PLAN.md`, personal session temp markdown notes (keeping `.followg`/`.ignoreg`), and subagents.
   *  - Publishes fresh `session.context` (and `session.plan` if cleared) immediately to the UI.
   */
  private async syncDerivedStateAfterHistoryMutation(
    auth: AuthContext,
    sessionId: string,
    maxValidSeq: number
  ): Promise<void> {
    const survivingMessages = await this.listMessages(sessionId)
    const hasSurvivingAssistant = survivingMessages.some((m) => m.role === "assistant")
    const effectiveMaxSeq = survivingMessages.reduce((mx, m) => Math.max(mx, m.seq), 0)
    const boundSeq = Math.min(maxValidSeq, effectiveMaxSeq)

    await this.rollbackCompactionsAfterSeq(sessionId, boundSeq, {
      clearAll: !hasSurvivingAssistant || survivingMessages.length === 0,
    })

    const sess = await this.getSession(sessionId)
    if (!sess) return

    const metadataPatch: Record<string, unknown> = {
      // Force external CLI harnesses to start a fresh native session synchronized with surviving DB history
      harnessSessionId: null,
      interrupted: null,
    }
    let clearedPlan = false
    if (!hasSurvivingAssistant) {
      if (sess.metadata?.plan) {
        metadataPatch.plan = null
        clearedPlan = true
      }
      // Remove stale PLAN.md & personal memory markdown notes generated by deleted assistant turns
      // (strictly preserving user sync configs `.followg` / `.ignoreg` and workspace files)
      try {
        const tempList = this.sandbox.listSessionTempFiles(sessionId)
        const personalPrefix = this.sandbox.personalTempPrefix(sessionId)
        for (const f of tempList.files) {
          if (f.type !== "file") continue
          const norm = f.path.replace(/\\/g, "/").replace(/^\/+/, "")
          if (norm === ".followg" || norm === ".ignoreg" || norm.endsWith("/.followg") || norm.endsWith("/.ignoreg")) {
            continue
          }
          if (norm.startsWith("context/")) continue
          if (personalPrefix && !norm.startsWith(personalPrefix)) continue
          const relName =
            personalPrefix && norm.startsWith(personalPrefix) ? norm.slice(personalPrefix.length) : norm
          if (relName.toLowerCase().endsWith(".md")) {
            await this.deleteTempFileEverywhere(sess, relName)
          }
        }
      } catch {
        // non-fatal
      }
      try {
        const storageDir = this.sandbox.getSessionPersonalTempDir(sessionId)
        this.subagentHub.pruneAfterTimestamp(sessionId, storageDir, null)
      } catch {
        // non-fatal
      }
    } else {
      const lastSurviving = survivingMessages[survivingMessages.length - 1]
      if (lastSurviving?.createdAt) {
        try {
          const storageDir = this.sandbox.getSessionPersonalTempDir(sessionId)
          this.subagentHub.pruneAfterTimestamp(sessionId, storageDir, lastSurviving.createdAt)
        } catch {
          // non-fatal
        }
      }
    }

    await this.patchSessionMetadata(sessionId, metadataPatch)
    if (clearedPlan) {
      this.bus.publish({
        type: "session.plan",
        userId: sess.userId,
        sessionId,
        payload: { plan: null },
      })
    }

    try {
      const refreshed = await this.getSession(sessionId)
      if (refreshed) {
        const freshContext = await this.getContextStatus(auth, refreshed, survivingMessages)
        this.publishContextStatus(refreshed.userId, sessionId, freshContext)
      }
    } catch {
      // non-fatal
    }
  }

  /** Resolves the REAL model's context window (unwrapping orchestrators & 'auto' via live catalog). */
  private async resolveSessionContextWindow(
    auth: AuthContext,
    session: SessionRecord,
    messages: SessionMessageRecord[]
  ): Promise<number> {
    let modelId = session.model
    // Unwrap orchestrator to its worker model so we don't fall back to 200k for a 1M Gemini worker or 131k DeepSeek worker
    const orch = await this.router.resolveOrchestratorStage(auth, modelId, {
      step: 1,
      toolStepsInRun: 1,
      isSimpleChat: false,
      hasPlan: false,
    })
    const providerHint: ProviderId | undefined = (orch?.stage.provider as ProviderId | undefined) || undefined
    if (orch?.stage.model) {
      modelId = orch.stage.model
    } else if (!modelId || modelId === "auto") {
      const lastAsst = [...messages].reverse().find((m) => m.role === "assistant" && m.model)
      if (lastAsst?.model) modelId = lastAsst.model
    }
    const parsedRef = parseProviderModelRef(modelId)
    return resolveEffectiveContextWindow(parsedRef.model || modelId, parsedRef.provider || providerHint)
  }

  /**
   * Messages that actually go into the next prompt: everything covered by the last compaction
   * is replaced with a single summary system message, and orphaned tool calls/results are stripped.
   */
  private buildContextView(
    session: SessionRecord,
    messages: SessionMessageRecord[],
    opts?: { maxSeq?: number }
  ): { messages: SessionMessageRecord[]; summaryText: string | null; compaction: CompactionRecord | null } {
    const compaction = this.readCompaction(session)
    const maxMsgSeq = Math.max(
      opts?.maxSeq ?? 0,
      messages.reduce((mx, m) => Math.max(mx, m.seq), 0)
    )
    if (!compaction || maxMsgSeq <= 0) {
      return { messages: sanitizeKeptMessages(messages), summaryText: null, compaction: null }
    }
    // Defensive guard: never apply a compaction whose boundary lies past the surviving message history
    // (e.g., sessions reverted before this guard existed).
    if (compaction.upToSeq > maxMsgSeq) {
      return { messages: sanitizeKeptMessages(messages), summaryText: null, compaction: null }
    }
    const rest = messages.filter((m) => m.seq > compaction.upToSeq)
    const kept = sanitizeKeptMessages(rest)
    return { messages: kept, summaryText: renderCompactionSystemMessage(compaction), compaction }
  }

  private trimCanonicalContent(
    role: SessionMessageRecord["role"],
    content: CanonicalMessage["content"],
    opts?: {
      cacheStable?: boolean
      toolRecencyIndex?: number
      cacheStableToolResultChars?: number
      preserveMedia?: boolean
    }
  ): CanonicalMessage["content"] {
    if (typeof content !== "string") return content
    if (role === "tool") {
      if (opts?.cacheStable !== false) {
        return trimToolResultCacheStable(
          content,
          opts?.cacheStableToolResultChars || CONTEXT_COMPACT_DEFAULTS.cacheStableToolResultChars,
          "результат инструмента сокращён",
          { preserveMedia: opts?.preserveMedia }
        )
      }
      return trimToolResultForPrompt(content, opts?.toolRecencyIndex ?? 99, "результат инструмента сокращён")
    }
    return trimForPrompt(content, CONTEXT_COMPACT_DEFAULTS.maxMessageChars, "сообщение сокращено")
  }

  private toCanonicalHistory(
    messages: SessionMessageRecord[],
    opts?: { cacheStableToolResultChars?: number }
  ): CanonicalMessage[] {
    const sanitized = sanitizeKeptMessages(messages)
    // Determine each user message's distance from the latest user prompt (0 = current turn, 1 = previous turn, ...).
    // This index stays 100% FIXED across all tool steps of an agent run (preserving 98-99% KV cache hit!),
    // while preventing giant already-answered historical Retina PNGs (1-2 MB each) from being re-uploaded
    // uncompressed on every single step of a large chat!
    const userTurnPosByMsgIdx = new Map<number, number>()
    let totalUserTurns = 0
    let lastUserMsgIdx = -1
    for (let i = 0; i < sanitized.length; i++) {
      if (sanitized[i].role === "user") {
        userTurnPosByMsgIdx.set(i, totalUserTurns++)
        lastUserMsgIdx = i
      }
    }
    // Preserve inline multimodal payloads (`media.dataUrl`: images, PDFs, audio, video) on up to the 3
    // most recent media-bearing tool results in the CURRENT turn (capped at ~18 MB total base64 budget)
    // so Gemini can sequentially watch/listen to many clips without overflowing API request limits!
    const preserveMediaToolIndices = new Set<number>()
    let mediaInlineCharsBudget = 24 * 1024 * 1024 // ~18 MB binary
    let preservedMediaCount = 0
    for (let i = sanitized.length - 1; i > lastUserMsgIdx; i--) {
      const m = sanitized[i]
      if (m.role !== "tool" || typeof m.content !== "string") continue
      if (!m.content.includes('"dataUrl"')) continue
      if (preservedMediaCount >= 3) break
      const cost = m.content.length
      if (preservedMediaCount > 0 && cost > mediaInlineCharsBudget) continue
      preserveMediaToolIndices.add(i)
      mediaInlineCharsBudget = Math.max(0, mediaInlineCharsBudget - cost)
      preservedMediaCount++
    }
    // Cache-stable serialization: every tool message gets a FIXED deterministic cap (16KB cloud / 8KB local)
    // that NEVER mutates as newer steps append, preserving 85-95% KV prefix cache hits across multi-step runs!
    // Rolling auto-compaction cleanly summarizes older history once the window threshold is approached.
    const mapped: CanonicalMessage[] = sanitized.flatMap((m, idx) => {
      // Never feed a previously saved empty assistant message (0 text & 0 toolCalls) back into upstream
      // history, which can leave adjacent functionResponse + user turns ambiguously merged.
      if (
        m.role === "assistant" &&
        !String(m.content || "").trim() &&
        (!m.toolCalls || m.toolCalls.length === 0)
      ) {
        return []
      }
      let mediaOpts: { stripInlineMedia?: boolean; maxInlineMediaBytes?: number } | undefined
      if (m.role === "user" && m.attachments && m.attachments.length > 0) {
        const userPos = userTurnPosByMsgIdx.get(idx) ?? totalUserTurns - 1
        const turnsAgo = Math.max(0, totalUserTurns - 1 - userPos)
        if (turnsAgo >= 3) {
          mediaOpts = { stripInlineMedia: true }
        } else if (turnsAgo >= 1) {
          // Keep compact/compressed images from the last 1-2 turns inline, but strip heavy (>220KB)
          // already-answered Retina PNG screenshots or audio/video clips already analyzed in prior turns.
          mediaOpts = { maxInlineMediaBytes: 220_000 }
        }
      }
      return [
        {
          role: m.role,
          content: this.trimCanonicalContent(m.role, this.buildCanonicalMessageContent(m, mediaOpts), {
            cacheStable: true,
            cacheStableToolResultChars: opts?.cacheStableToolResultChars,
            preserveMedia: preserveMediaToolIndices.has(idx),
          }),
          thinking: m.thinking || undefined,
          thinkingSignature:
            typeof m.usage?.thinkingSignature === "string" && m.usage.thinkingSignature
              ? m.usage.thinkingSignature
              : undefined,
          toolCalls: m.toolCalls || undefined,
          toolCallId: m.toolCallId || undefined,
          toolName: m.toolName || undefined,
        },
      ]
    })
    // After a mid-turn compaction, the kept tail starts with an assistant step; prepend a compact
    // user continuation anchor so Anthropic / Gemini / OpenAI strict role alternation never fails.
    if (mapped.length > 0 && mapped[0].role !== "user") {
      mapped.unshift({
        role: "user",
        content: "[Контекст предыдущих шагов сжат в системную сводку — продолжай выполнение текущей задачи.]",
      })
    }
    return mapped
  }

  /** How full is the model context right now (tokens, %, what exactly is included). */
  async getContextStatus(
    auth: AuthContext,
    session: SessionRecord,
    preloaded?: SessionMessageRecord[],
    totalMessagesOverride?: number
  ): Promise<SessionContextStatus> {
    const orchForLocal = await this.router.resolveOrchestratorStage(auth, session.model, {
      step: 1,
      toolStepsInRun: 1,
      isSimpleChat: false,
      hasPlan: false,
    })
    const effectiveModelForLocal = orchForLocal?.stage.model || session.model
    const isLocalModel = await this.isLocalOnlyModel(auth, effectiveModelForLocal)
    const settings = this.database.getSettings()
    const pcOnline =
      this.pcBridge.isPcOnlineForUser(session.userId, this.pcActor(auth)) &&
      settings.allowPcBridge &&
      auth.quotas.canUsePcBridge
    const toolCapChars = isLocalModel ? 8_000 : CONTEXT_COMPACT_DEFAULTS.cacheStableToolResultChars

    // O(1)-memory SQL fast-path for huge uncompacted sessions (e.g. 15,000+ messages / 60+ MB):
    // avoids deserializing tens of megabytes of historical JSON into V8 heap on every UI open/poll!
    if (!preloaded) {
      const metaRow = await this.database.queryOne<{ total: number; max_seq: number }>(
        "SELECT COUNT(*) AS total, COALESCE(MAX(seq), 0) AS max_seq FROM session_messages WHERE session_id = ?",
        [session.id]
      )
      const totalAll = Number(metaRow?.total || 0)
      const maxSeqAll = Number(metaRow?.max_seq || 0)
      const rawCompaction = this.readCompaction(session)
      const compactionValid = Boolean(rawCompaction && rawCompaction.upToSeq > 0 && rawCompaction.upToSeq <= maxSeqAll)
      const afterSeq = compactionValid ? rawCompaction!.upToSeq : 0
      const activeStats = await this.database.queryOne<{ active_cnt: number; active_bytes: number }>(
        `SELECT COUNT(*) AS active_cnt,
                COALESCE(SUM(
                  octet_length(COALESCE(content, '')) +
                  octet_length(COALESCE(thinking, '')) +
                  octet_length(COALESCE(tool_calls_json, '')) +
                  octet_length(COALESCE(attachments_json, ''))
                ), 0) AS active_bytes
         FROM session_messages
         WHERE session_id = ? AND seq > ?`,
        [session.id, afterSeq]
      )
      const activeCnt = Number(activeStats?.active_cnt || 0)
      const activeBytes = Number(activeStats?.active_bytes || 0)

      if (activeCnt > 300 || activeBytes > 2_000_000) {
        const tailRows = await this.database.query<Record<string, unknown>>(
          `SELECT * FROM session_messages
           WHERE session_id = ? AND seq > ?
           ORDER BY seq DESC LIMIT 24`,
          [session.id, afterSeq]
        )
        const tailMessages = tailRows.reverse().map((r) => this.mapMessageRow(r))
        const wantsPcTools = shouldAttachPcToolsForSession({
          pcOnline,
          isLocalModel,
          hasProjectOrWorkingDir: Boolean(session.projectId || session.metadata?.workingDir),
          messages: tailMessages,
        })
        const activeTools = this.buildActiveToolsForStep({
          auth,
          session,
          pcOnline,
          isTrivialDirectChat: false,
          isFastChatTurn: false,
          isLocalModel,
          wantsPcTools,
          hasPluginSkills: false,
        })
        const toolSchemaTokens =
          activeTools.length > 0
            ? Math.round(estimateTokens(JSON.stringify(activeTools)) * 1.25) + 250
            : CONTEXT_COMPACT_DEFAULTS.toolSchemaOverheadTokens
        const systemTokens =
          estimateTokens(await this.buildEnvironmentSystemPrompt(auth, session, null, { isLocalModel })) +
          toolSchemaTokens
        const cappedSql = await this.database.queryOne<{ capped_bytes: number }>(
          `SELECT COALESCE(SUM(
              CASE
                WHEN role = 'tool' THEN LEAST(octet_length(COALESCE(content, '')), ?)
                ELSE LEAST(octet_length(COALESCE(content, '')), ?)
              END +
              LEAST(octet_length(COALESCE(thinking, '')), 8000) +
              LEAST(octet_length(COALESCE(tool_calls_json, '')), 8000)
            ), 0) AS capped_bytes
           FROM session_messages
           WHERE session_id = ? AND seq > ?`,
          [toolCapChars, CONTEXT_COMPACT_DEFAULTS.maxMessageChars, session.id, afterSeq]
        )
        const historyTokens = Math.round(Number(cappedSql?.capped_bytes || 0) / 3.4) + activeCnt * 12
        const summaryText = compactionValid ? renderCompactionSystemMessage(rawCompaction!) : null
        const summaryTokens = summaryText ? estimateTokens(summaryText) : 0
        const limitTokens = await this.resolveSessionContextWindow(auth, session, tailMessages)

        const lastReqRow = await this.database.queryOne<{ seq: number; usage_json: string }>(
          `SELECT seq, usage_json FROM session_messages
           WHERE session_id = ? AND seq > ? AND role = 'assistant'
             AND (usage_json LIKE '%contextInputTokens%' OR usage_json LIKE '%inputTokens%')
           ORDER BY seq DESC LIMIT 1`,
          [session.id, afterSeq]
        )
        let lastRequestInputTokens: number | null = null
        let usedTokens = systemTokens + historyTokens + summaryTokens
        if (lastReqRow?.usage_json) {
          const parsedLastUsage = safeJsonParse<Record<string, unknown>>(lastReqRow.usage_json, {})
          const rawIn = Number(parsedLastUsage.contextInputTokens || parsedLastUsage.inputTokens || 0)
          if (Number.isFinite(rawIn) && rawIn > 0) {
            lastRequestInputTokens = rawIn
            const deltaRows = await this.database.query<Record<string, unknown>>(
              `SELECT * FROM session_messages
               WHERE session_id = ? AND seq > ?
               ORDER BY seq DESC LIMIT 60`,
              [session.id, Number(lastReqRow.seq)]
            )
            const deltaMsgs = deltaRows.reverse().map((r) => this.mapMessageRow(r))
            const deltaTokens =
              deltaMsgs.length > 0
                ? estimateMessagesTokens(deltaMsgs, {
                    applyPromptCaps: true,
                    cacheStableToolResultChars: toolCapChars,
                  })
                : 0
            usedTokens = rawIn + deltaTokens
          }
        }

        const effectiveTotal =
          typeof totalMessagesOverride === "number" && totalMessagesOverride >= totalAll
            ? totalMessagesOverride
            : totalAll
        const coveredMessages = compactionValid ? Math.max(0, effectiveTotal - activeCnt) : 0
        const effectiveAgent = await this.database.getEffectiveAgentSettings(session.userId)
        return {
          sessionId: session.id,
          model: session.model,
          limitTokens,
          usedTokens,
          percent: Math.min(100, Math.round((usedTokens / Math.max(1, limitTokens)) * 1000) / 10),
          systemTokens,
          summaryTokens,
          historyTokens,
          lastRequestInputTokens,
          messagesTotal: effectiveTotal,
          messagesInPrompt: activeCnt,
          compactedMessages: coveredMessages,
          autoCompactEnabled: effectiveAgent.autoCompactEnabled,
          autoCompactAtPct: effectiveAgent.autoCompactAtPct,
          canCompact: activeCnt >= 4,
          compaction: compactionValid ? rawCompaction : null,
          compactionsCount: compactionValid ? this.readCompactionCount(session) : 0,
          updatedAt: new Date().toISOString(),
        }
      }
    }

    let messages: SessionMessageRecord[]
    let loadedTotal = 0
    let loadedCovered = 0
    let loadedMaxSeq = 0
    if (preloaded) {
      messages = preloaded
      loadedTotal = preloaded.length
      loadedMaxSeq = preloaded.reduce((mx, m) => Math.max(mx, m.seq), 0)
    } else {
      const active = await this.listActiveContextMessages(session)
      messages = active.messages
      loadedTotal = active.totalMessages
      loadedCovered = active.coveredMessages
      loadedMaxSeq = active.maxSeq
    }
    const view = this.buildContextView(session, messages, { maxSeq: loadedMaxSeq })
    const compaction = view.compaction
    const wantsPcTools = shouldAttachPcToolsForSession({
      pcOnline,
      isLocalModel,
      hasProjectOrWorkingDir: Boolean(session.projectId || session.metadata?.workingDir),
      messages,
    })
    const activeTools = this.buildActiveToolsForStep({
      auth,
      session,
      pcOnline,
      isTrivialDirectChat: false,
      isFastChatTurn: false,
      isLocalModel,
      wantsPcTools,
      hasPluginSkills: false,
    })
    const toolSchemaTokens =
      activeTools.length > 0
        ? Math.round(estimateTokens(JSON.stringify(activeTools)) * 1.25) + 250
        : CONTEXT_COMPACT_DEFAULTS.toolSchemaOverheadTokens
    const systemTokens =
      estimateTokens(await this.buildEnvironmentSystemPrompt(auth, session, null, { isLocalModel })) +
      toolSchemaTokens
    const historyTokens = estimateMessagesTokens(view.messages, {
      applyPromptCaps: true,
      cacheStableToolResultChars: toolCapChars,
    })
    const summaryTokens = view.summaryText ? estimateTokens(view.summaryText) : 0
    const limitTokens = await this.resolveSessionContextWindow(auth, session, messages)
    const estimatedUsedTokens = systemTokens + historyTokens + summaryTokens
    const lastRequest = [...view.messages]
      .reverse()
      .find(
        (m) =>
          m.role === "assistant" &&
          (Number((m.usage as Record<string, unknown> | undefined)?.contextInputTokens || 0) > 0 ||
            Number(m.usage?.inputTokens || 0) > 0)
      )
    const lastRequestInputTokens = lastRequest
      ? Number(
          (lastRequest.usage as Record<string, unknown> | undefined)?.contextInputTokens ||
            lastRequest.usage?.inputTokens ||
            0
        ) || null
      : null
    // Calibrate usedTokens using real upstream API prompt token count when available on the active
    // uncompacted history (adding any subsequent tool/user delta after that assistant step).
    let usedTokens = estimatedUsedTokens
    if (lastRequest && lastRequestInputTokens && lastRequestInputTokens > 0) {
      const afterLast = view.messages.filter((m) => m.seq > lastRequest.seq)
      const deltaTokens =
        afterLast.length > 0
          ? estimateMessagesTokens(afterLast, {
              applyPromptCaps: true,
              cacheStableToolResultChars: toolCapChars,
            })
          : 0
      const calibrated = lastRequestInputTokens + deltaTokens
      if (calibrated > 0) {
        usedTokens = calibrated
      }
    }
    const effectiveTotal =
      typeof totalMessagesOverride === "number" && totalMessagesOverride >= loadedTotal
        ? totalMessagesOverride
        : Math.max(loadedTotal, messages.length)
    const coveredMessages = compaction
      ? Math.max(
          loadedCovered,
          messages.filter((m) => m.seq <= compaction.upToSeq).length,
          Math.max(0, effectiveTotal - view.messages.length)
        )
      : 0
    // Check compaction eligibility strictly on UNCOMPACTED messages currently in prompt!
    const canCompact = Boolean(
      selectCompactionBoundary(view.messages, {
        limitTokens,
        keepRecentTokens: Math.max(2_000, Math.min(20_000, Math.round(limitTokens * 0.05))),
        minKeepMessages: 2,
        applyPromptCaps: true,
      })
    )

    const effectiveAgent = await this.database.getEffectiveAgentSettings(session.userId)
    return {
      sessionId: session.id,
      model: session.model,
      limitTokens,
      usedTokens,
      percent: Math.min(100, Math.round((usedTokens / Math.max(1, limitTokens)) * 1000) / 10),
      systemTokens,
      summaryTokens,
      historyTokens,
      lastRequestInputTokens,
      messagesTotal: effectiveTotal,
      messagesInPrompt: view.messages.length,
      compactedMessages: coveredMessages,
      autoCompactEnabled: effectiveAgent.autoCompactEnabled,
      autoCompactAtPct: effectiveAgent.autoCompactAtPct,
      canCompact,
      compaction: compaction || null,
      compactionsCount: compaction ? this.readCompactionCount(session) : 0,
      updatedAt: new Date().toISOString(),
    }
  }

  private publishContextStatus(userId: string, sessionId: string, status: SessionContextStatus): void {
    this.bus.publish({
      type: "session.context",
      userId,
      sessionId,
      payload: { context: status },
    })
  }

  /** Throttled live context snapshot: keeps the UI meter honest while avoiding redundant DB scans when parked. */
  private async maybePublishContextStatus(auth: AuthContext, sessionId: string, opts?: { force?: boolean }): Promise<void> {
    if (!opts?.force && this.pendingQuestions.has(sessionId)) return
    const now = Date.now()
    const last = this.contextPublishAt.get(sessionId) || 0
    if (!opts?.force && now - last < 10_000) return
    this.contextPublishAt.set(sessionId, now)
    try {
      const session = await this.getSession(sessionId)
      if (!session) return
      if (!opts?.force && (session.status === "awaiting_user_input" || session.status === "awaiting_pc_approval")) {
        return
      }
      this.publishContextStatus(session.userId, sessionId, await this.getContextStatus(auth, session))
    } catch {
      // non-fatal: the meter just stays on the previous numbers
    }
  }

  /** Model-written summary of the older part of the dialog (rolling merge with previous summary). */
  private async summarizeCompaction(
    auth: AuthContext,
    session: SessionRecord,
    covered: SessionMessageRecord[],
    transcript: string,
    signal?: AbortSignal,
    maxChars = 16_000,
    previousSummary?: string | null
  ): Promise<{ text: string; strategy: "llm" | "extractive" }> {
    const fallbackText = trimForPrompt(
      extractiveDigest(covered, previousSummary),
      maxChars,
      "дайджест сокращён"
    )
    try {
      const timeout = AbortSignal.timeout(180_000)
      const composite = signal ? AbortSignal.any([signal, timeout]) : timeout
      const res = await this.router.dispatchChat(
        auth,
        {
          model: session.model,
          messages: buildSummarizerMessages(transcript, maxChars, previousSummary),
          stream: false,
          maxTokens: Math.max(2_048, Math.min(8_192, Math.round(maxChars / 2))),
        },
        "context_compact",
        composite
      )
      const text = (res.content || "").trim()
      if (text.length >= 160) {
        return { text: trimForPrompt(text, maxChars, "сводка сокращена"), strategy: "llm" }
      }
      return { text: fallbackText, strategy: "extractive" }
    } catch {
      // Provider down / 403 / no accounts — never block compaction: use the offline digest instead.
      return { text: fallbackText, strategy: "extractive" }
    }
  }

  /**
   * Rolling incremental context compaction:
   * - Operates strictly on UNCOMPACTED messages (`seq > prevCompaction.upToSeq`) and merges with
   *   `prevCompaction.summary`, so 2nd/3rd compactions never forget recent work or hit empty gains.
   * - Supports mid-turn safe cuts so huge single-turn agent loops compact cleanly without HTTP 400.
   */
  async compactContext(
    auth: AuthContext,
    sessionId: string,
    opts?: { mode?: "manual" | "auto"; force?: boolean; signal?: AbortSignal }
  ): Promise<{ ok: boolean; status: SessionContextStatus; error?: string; compaction?: CompactionRecord }> {
    const session = await this.getSession(sessionId)
    if (!session) throw new Error("Session not found")
    const activeLoaded = await this.listActiveContextMessages(session)
    const allMessages = activeLoaded.messages
    const prevCompaction = this.readCompaction(session)
    const viewBefore = this.buildContextView(session, allMessages, { maxSeq: activeLoaded.maxSeq })
    const activeMessages = viewBefore.messages
    const limitTokens = await this.resolveSessionContextWindow(auth, session, allMessages)
    const statusBefore = await this.getContextStatus(auth, session, allMessages, activeLoaded.totalMessages)
    const beforeTotal = statusBefore.usedTokens

    // Pick a boundary over UNCOMPACTED messages that guarantees a real reduction in prompt size.
    // Respects the REAL model window (never artificially caps 1M windows at 200K!).
    const minGain = opts?.force
      ? Math.max(400, Math.round(beforeTotal * 0.05))
      : Math.max(1_000, Math.round(beforeTotal * 0.1))
    const shares = opts?.force
      ? [0.12, 0.05, 0.02, 0.01]
      : [CONTEXT_COMPACT_DEFAULTS.keepRecentShare, 0.12, 0.05, 0.02]
    const maxKeepCap = Math.max(CONTEXT_COMPACT_DEFAULTS.keepRecentMaxTokens, Math.round(limitTokens * 0.25))
    let boundary: ReturnType<typeof selectCompactionBoundary> = null
    for (const share of shares) {
      const candidate = selectCompactionBoundary(activeMessages, {
        limitTokens,
        keepRecentTokens: Math.max(1_500, Math.min(maxKeepCap, Math.round(limitTokens * share))),
        minKeepMessages: opts?.force ? 1 : share <= 0.05 ? 2 : CONTEXT_COMPACT_DEFAULTS.minKeepMessages,
        minCoveredMessages: 2,
        applyPromptCaps: true,
      })
      if (!candidate) continue
      const predicted =
        statusBefore.systemTokens + candidate.keepTokens + summaryBudget(candidate.coveredTokens).tokens
      boundary = candidate
      if (predicted <= beforeTotal - minGain) break
    }
    if (!boundary) {
      return { ok: false, status: statusBefore, error: "Сжимать пока нечего: история слишком короткая" }
    }

    const newlyCovered = activeMessages.slice(0, boundary.keepFromIndex)
    const keptMessages = sanitizeKeptMessages(activeMessages.slice(boundary.keepFromIndex))
    const transcriptForModel = buildTranscript(newlyCovered)
    const transcriptFull = buildTranscript(newlyCovered, {
      maxChars: 400_000,
      perMessageChars: 8_000,
      perToolChars: 3_000,
    })

    const budget = summaryBudget(boundary.coveredTokens + statusBefore.summaryTokens)
    let { text: summaryText, strategy } = await this.summarizeCompaction(
      auth,
      session,
      newlyCovered,
      transcriptForModel,
      opts?.signal,
      budget.chars,
      prevCompaction?.summary || null
    )
    summaryText = trimForPrompt(summaryText, budget.chars, "сводка сокращена")

    const keptTokens = estimateMessagesTokens(keptMessages, { applyPromptCaps: true })
    const summaryWrapperOverhead = 60
    const tokensBefore = statusBefore.historyTokens + statusBefore.summaryTokens
    let tokensAfter = keptTokens + estimateTokens(summaryText) + summaryWrapperOverhead

    // Hard invariant: compaction must NEVER grow the prompt. If the model-written summary is too
    // long, tighten via extractive digest; if even that does not reduce size, refuse cleanly.
    if (statusBefore.systemTokens + tokensAfter >= beforeTotal) {
      const tightChars = Math.max(500, Math.min(Math.round(budget.chars * 0.4), Math.round((beforeTotal - statusBefore.systemTokens - keptTokens - 200) * 1.5)))
      const digest = trimForPrompt(
        extractiveDigest(newlyCovered, prevCompaction?.summary || null),
        Math.max(400, tightChars),
        "дайджест сокращён"
      )
      const digestTokens = keptTokens + estimateTokens(digest) + summaryWrapperOverhead
      if (statusBefore.systemTokens + digestTokens < beforeTotal - Math.min(300, minGain / 2)) {
        summaryText = digest
        strategy = "extractive"
        tokensAfter = digestTokens
      } else {
        return {
          ok: false,
          status: statusBefore,
          error: `Сжатие не дало выигрыша: сейчас ${beforeTotal} токенов, после сжатия было бы ${
            statusBefore.systemTokens + tokensAfter
          }. Оставьте контекст как есть или сожмите позже, когда истории станет больше.`,
        }
      }
    }

    const stamp = new Date().toISOString().replace(/[:.]/g, "-")
    const summaryPath = `context/${stamp}-summary.md`
    const transcriptPath = `context/${stamp}-transcript.md`
    const upToSeq = newlyCovered[newlyCovered.length - 1]?.seq ?? prevCompaction?.upToSeq ?? 0
    const coveredCountRow = await this.database.queryOne<{ cnt: number }>(
      "SELECT COUNT(*) AS cnt FROM session_messages WHERE session_id = ? AND seq <= ?",
      [sessionId, upToSeq]
    )
    const totalCoveredCount = Number(coveredCountRow?.cnt || allMessages.filter((m) => m.seq <= upToSeq).length)
    const record: CompactionRecord = {
      upToSeq,
      coveredMessages: totalCoveredCount,
      tokensBefore,
      tokensAfter,
      limitTokens,
      model: session.model,
      mode: opts?.mode === "auto" ? "auto" : "manual",
      strategy,
      summary: summaryText.slice(0, CONTEXT_COMPACT_DEFAULTS.summaryMaxChars),
      summaryPath,
      transcriptPath,
      createdAt: new Date().toISOString(),
    }

    // Everything lands inside temp/context/ (mirrored to the PC temp folder when the PC is online).
    try {
      await this.writeTempFileMirrored(
        session,
        transcriptPath,
        `# Транскрипт сжатой части диалога — ${session.title}\n\nПокрыто сообщений: ${totalCoveredCount} (до seq #${upToSeq})\n\n${transcriptFull}\n`,
        { skipAutoSync: true }
      )
      await this.writeTempFileMirrored(session, summaryPath, renderCompactionDocument(record, session.id), {
        skipAutoSync: true,
      })
    } catch {
      // temp files are a convenience — the summary still lives in session metadata
    }

    const prevHistory = Array.isArray(session.metadata?.contextCompactions)
      ? (session.metadata?.contextCompactions as CompactionRecord[])
      : []
    await this.patchSessionMetadata(sessionId, {
      contextCompaction: record,
      contextCompactions: [...prevHistory, record].slice(-20),
      contextCompactFailedAt: null,
    })

    const fresh = (await this.getSession(sessionId)) || session
    const status = await this.getContextStatus(auth, fresh)
    this.publishContextStatus(fresh.userId, sessionId, status)
    this.bus.publish({
      type: "session.updated",
      userId: fresh.userId,
      sessionId,
      payload: { action: "context_compacted", session: fresh, context: status, compaction: record },
    })
    return { ok: true, status, compaction: record }
  }

  /**
   * Slim execution wrapper for non-Vanilla external harnesses (Claude Code, Codex CLI, OpenCode, Gemini CLI).
   * Delegates tools, context, skills, hooks, and plugins natively to the selected harness while reusing
   * Lessgravity's session persistence, live WebSocket UI bridge, scoped gateway auth, sandbox/PC target,
   * cancellation, and pull-message queue.
   */
  /**
   * Lists Lessgravity's native platform MCP tools exposed to external harnesses via `/v1/mcp`
   * (called by the default `lesgravity/lessgravity-harness-plugin` stdio bridge or native HTTP MCP).
   * Intentionally exposes ONLY Lessgravity-native capabilities (memory, execution plans, interactive UI
   * questions, subagent orchestration, PC project sync, persistent terminals, web tools) without
   * duplicating each harness's own native file/edit/shell tools.
   */
  async listHarnessMcpTools(
    auth: AuthContext,
    sessionId: string
  ): Promise<Array<{ name: string; description: string; inputSchema: Record<string, unknown> }>> {
    const session = await this.getSession(sessionId)
    if (!session) throw new Error("Session not found")
    if (session.userId !== auth.userId && auth.role !== "admin") {
      throw new Error("Forbidden")
    }
    const settings = this.database.getSettings()
    const pcOnline =
      this.pcBridge.isPcOnlineForUser(session.userId, this.pcActor(auth)) &&
      settings.allowPcBridge &&
      auth.quotas.canUsePcBridge

    const effectiveTarget: HarnessExecutionTarget =
      auth.ephemeralTarget ?? (session.metadata?.harnessTarget === "pc" ? "pc" : "sandbox")

    const defs: CanonicalToolDefinition[] = [
      ...SANDBOX_TOOLS.filter((t) => t.name === "session_git_repos" || t.name === "session_git_attach"),
      ...SESSION_TEMP_TOOLS,
      ...CROSS_SESSION_TOOLS,
      ...DELEGATION_TOOLS,
    ]
    if (pcOnline) {
      defs.push(...FOLLOWG_SYNC_TOOLS)
      // When a harness runs inside Engine's isolated Linux sandbox, expose PC_BRIDGE_TOOLS over MCP
      // so the harness can read/edit files and run commands on the user's PC through PC Bridge
      // without needing the harness binary installed on the user's PC at all!
      if (effectiveTarget === "sandbox") {
        defs.push(...PC_BRIDGE_TOOLS)
      }
    }
    const seen = new Set<string>()
    const out: Array<{ name: string; description: string; inputSchema: Record<string, unknown> }> = []
    for (const d of defs) {
      if (seen.has(d.name)) continue
      seen.add(d.name)
      out.push({
        name: d.name,
        description: d.description || "",
        inputSchema:
          d.parameters && typeof d.parameters === "object"
            ? d.parameters
            : { type: "object", properties: {} },
      })
    }
    return out
  }

  /**
   * Executes a Lessgravity platform MCP tool on behalf of an external harness session (`/v1/mcp`).
   */
  async callHarnessMcpTool(
    auth: AuthContext,
    sessionId: string,
    toolName: string,
    args: Record<string, unknown>,
    signal?: AbortSignal
  ): Promise<{ content: Array<{ type: "text"; text: string }>; isError?: boolean }> {
    const allowedTools = await this.listHarnessMcpTools(auth, sessionId)
    if (!allowedTools.some((t) => t.name === toolName)) {
      return {
        content: [
          {
            type: "text",
            text: JSON.stringify({ ok: false, error: `Tool '${toolName}' is not available on Lessgravity MCP` }),
          },
        ],
        isError: true,
      }
    }
    const session = await this.getSession(sessionId)
    if (!session) {
      return {
        content: [{ type: "text", text: JSON.stringify({ ok: false, error: "Session not found" }) }],
        isError: true,
      }
    }
    const runId = this.activeRunIds.get(sessionId) || generateId("mcp")
    const toolCallId = generateId("mcptc")
    const runSignal = this.activeAbortControllers.get(sessionId)?.signal
    const combinedSignal =
      signal && runSignal && signal !== runSignal && typeof AbortSignal.any === "function"
        ? AbortSignal.any([signal, runSignal])
        : signal ?? runSignal
    const mcpHook = this.activeHarnessMcpHooks.get(sessionId)
    const safeArgs = args && typeof args === "object" ? args : {}
    mcpHook?.onStart(toolName, safeArgs)
    try {
      const result = await this.executeToolCall(
        auth,
        session,
        runId,
        toolCallId,
        toolName,
        safeArgs,
        combinedSignal,
        { parentModel: session.model }
      )
      const isErr = Boolean(
        result && typeof result === "object" && (result as Record<string, unknown>).ok === false
      )
      mcpHook?.onEnd(toolName, result, isErr)
      const text = typeof result === "string" ? result : JSON.stringify(result, null, 2)
      return {
        content: [{ type: "text", text }],
        ...(isErr ? { isError: true } : {}),
      }
    } catch (err) {
      const errObj = {
        ok: false,
        error: err instanceof Error ? err.message : String(err),
      }
      mcpHook?.onEnd(toolName, errObj, true)
      return {
        content: [
          {
            type: "text",
            text: JSON.stringify(errObj),
          },
        ],
        isError: true,
      }
    }
  }

  private async executeExternalHarnessRun(
    auth: AuthContext,
    session: SessionRecord,
    harnessId: ExternalHarnessId,
    runId: string,
    signal: AbortSignal,
    opts?: { isResume?: boolean }
  ): Promise<void> {
    const sessionId = session.id
    const runStartedAt = Date.now()
    await this.setSessionStatus(sessionId, session.userId, "running", runId)
    this.publishStage(session.userId, sessionId, runId, "preparing", "Подготовка контекста...")

    if (!this.harnessDeps) {
      throw new Error("Подсистема харнессов не инициализирована на сервере Engine.")
    }
    const { harnesses, authService, enginePort, dataDir } = this.harnessDeps
    const harnessSettings = harnesses.getHarnessSettings(harnessId)
    const explicitSessionTarget: HarnessExecutionTarget | null =
      session.metadata?.harnessTarget === "pc" || session.metadata?.harnessTarget === "sandbox"
        ? session.metadata.harnessTarget
        : null
    const hasCustomSandboxBin = Boolean(
      harnessSettings.customBinaryPath && existsSync(harnessSettings.customBinaryPath)
    )
    const engineInstalled = (await harnesses.isHarnessInstalled(harnessId)) || hasCustomSandboxBin
    const pcOnline = this.pcBridge.isPcOnlineForUser(session.userId, this.pcActor(auth))

    let target: HarnessExecutionTarget
    if (explicitSessionTarget) {
      target = explicitSessionTarget
    } else if (harnessSettings.defaultTarget === "pc") {
      target = pcOnline ? "pc" : engineInstalled ? "sandbox" : "pc"
    } else if (harnessSettings.defaultTarget === "engine") {
      target = engineInstalled ? "sandbox" : pcOnline ? "pc" : "sandbox"
    } else {
      if (engineInstalled) {
        target = "sandbox"
      } else if (pcOnline && !harnessSettings.hiddenOnPc) {
        let pcHasHarness = false
        try {
          const pcMap = await Promise.race([
            this.pcBridge.checkPcHarnesses(session.userId),
            new Promise<undefined>((res) => setTimeout(() => res(undefined), 3_000)),
          ])
          if (pcMap?.[harnessId]?.installed) pcHasHarness = true
        } catch {
          // ignore
        }
        target = pcHasHarness ? "pc" : "sandbox"
      } else {
        target = "sandbox"
      }
    }

    let projectSyncedDuringRun = false
    if (target === "sandbox") {
      if (!engineInstalled) {
        throw new Error(
          `Харнесс «${harnessId}» не установлен на сервере Engine. Установите его в разделе «Плагины и Харнессы» или переключитесь на Vanilla.`
        )
      }
      // Sync linked project files into sandbox workspace before launching sandbox harness
      if (session.projectId && !session.metadata?.projectAutoSynced) {
        await this.maybeAutoSyncProjectSession(sessionId).catch(() => {})
        projectSyncedDuringRun = true
      }
    } else if (!pcOnline) {
      throw new Error(
        `Для запуска «${harnessId}» на ПК требуется активное подключение PC Bridge (Lessgravity Desktop).`
      )
    }

    const msgs = await this.listMessages(sessionId)
    const lastDbMsg = msgs[msgs.length - 1]
    const latestUserMsg = [...msgs].reverse().find((m) => m.role === "user")
    const turnCheckpointId = latestUserMsg?.id
    if (target === "sandbox" && turnCheckpointId) {
      if (projectSyncedDuringRun) {
        await this.awaitPendingCheckpoint(sessionId)
        await this.sandbox.createCheckpointAsync(session.sandboxPath, turnCheckpointId).catch(() => {})
      } else {
        await this.ensureTurnCheckpointReady(session, turnCheckpointId)
      }
    }
    const isResumingAfterAssistantOrTool = Boolean(opts?.isResume && lastDbMsg && lastDbMsg.role !== "user")
    const basePromptText = isResumingAfterAssistantOrTool
      ? "Продолжи выполнение предыдущей незавершённой задачи ровно с того места, где остановился."
      : latestUserMsg?.content?.trim() || "Продолжай выполнение текущей задачи."
    const { rootPath: pcRootPath } = await this.getResolvedProjectRoot(session)
    const permMode = (session.metadata?.permissionMode as PcPermissionMode | undefined) || "ask_smart"
    const previousHarnessSessionId =
      typeof session.metadata?.harnessSessionId === "string" && session.metadata.harnessSessionId.trim()
        ? session.metadata.harnessSessionId.trim()
        : null

    // Build effective prompt: preserve attachments note + compact surviving prior history when starting
    // a fresh native harness session (e.g. switching harness mid-session OR after reverting/editing history).
    const promptSegments: string[] = []
    if (!previousHarnessSessionId && latestUserMsg) {
      const priorMsgs = msgs
        .filter((m) => m.id !== latestUserMsg.id && (m.role === "user" || m.role === "assistant") && m.content.trim())
        .slice(-24)
      if (priorMsgs.length > 0) {
        const lines: string[] = []
        let remainingChars = 24_000
        for (const m of priorMsgs) {
          if (remainingChars <= 200) break
          const snippet = m.content.trim().slice(0, Math.min(2_000, remainingChars))
          lines.push(`${m.role === "user" ? "User" : "Assistant"}: ${snippet}`)
          remainingChars -= snippet.length
        }
        if (lines.length > 0) {
          promptSegments.push(`<prior_session_context>\n${lines.join("\n")}\n</prior_session_context>`)
        }
      }
    }
    promptSegments.push(basePromptText)
    if (latestUserMsg?.attachments && latestUserMsg.attachments.length > 0) {
      const attNotes = latestUserMsg.attachments.map(
        (a) =>
          `- ${a.name || "attachment"} (${a.mimeType || "file"}${a.size ? `, ${a.size}B` : ""}${
            a.savedPath ? `, файл: ${a.savedPath}` : ""
          })`
      )
      promptSegments.push(`[Прикреплённые вложения к сообщению:\n${attNotes.join("\n")}]`)
    }
    const promptText = promptSegments.join("\n\n")

    // Mint a strictly gateway-only ephemeral session token pinned to this session's model & effort
    // so Engine's unified Gateway Router authoritatively controls model/account/proxy routing & `/v1/mcp`!
    const sessionEffort =
      typeof session.metadata?.reasoningEffort === "string" && session.metadata.reasoningEffort.trim()
        ? session.metadata.reasoningEffort.trim()
        : undefined
    const routeState: {
      last: EphemeralRouteResolvedInfo | null
      main: EphemeralRouteResolvedInfo | null
    } = { last: null, main: null }
    let gatewayCostUsd = 0
    let gatewayCostNative = 0
    let gatewayCostCurrency = "USD"
    let gatewayCostSource: EphemeralRequestCompletedInfo["costSource"] | undefined
    let gatewayBillingMode: "subscription" | "per_token" | undefined
    let gatewayInTok = 0
    let gatewayOutTok = 0
    let gatewayCachedTok = 0
    let lastMainInputTokens = 0
    let gatewayApiCalls = 0
    let gatewayLatencySumMs = 0
    let gatewayLatencyMaxMs = 0
    let gatewayLatencyLastMs = 0
    let gatewayLatencySamples = 0

    let currentStreamPhase = ""
    let hasSeenToolResult = false
    let stepThinkingBuf = ""
    let stepTextBuf = ""
    let persistedStepNotesCount = 0
    let gatewayThinkingActiveForStep = false
    let persistChain: Promise<void> = Promise.resolve()
    const persistedToolCallIds = new Set<string>()
    const announcedToolCalls = new Map<string, { id: string; name: string; args: Record<string, unknown> }>()

    const getActiveResolvedModel = () =>
      (routeState.main || routeState.last)?.resolvedModel ||
      (session.model && session.model !== "auto" ? session.model : undefined)

    const formatHarnessToolStageLabel = (rawName: string): string => {
      const clean = String(rawName || "tool")
        .replace(/^mcp__lessgravity__/i, "")
        .replace(/^lessgravity[_:]/i, "")
      return `Выполняет: ${clean}`
    }

    const announceLiveToolCall = (call: { id: string; name: string; args: Record<string, unknown> }) => {
      if (!call.id) return
      const prev = announcedToolCalls.get(call.id)
      const mergedArgs =
        call.args && Object.keys(call.args).length > 0 ? call.args : prev?.args || {}
      const resolvedName = call.name || prev?.name || "tool"
      announcedToolCalls.set(call.id, { id: call.id, name: resolvedName, args: mergedArgs })
      currentStreamPhase = "tool"
      const activeModel = getActiveResolvedModel()
      this.publishStage(
        session.userId,
        sessionId,
        runId,
        "tool",
        formatHarnessToolStageLabel(resolvedName),
        activeModel,
        activeModel
      )
      this.bus.publish({
        type: "session.tool_call",
        userId: session.userId,
        sessionId,
        payload: { runId, toolCallId: call.id, name: resolvedName, args: mergedArgs },
      })
      // If the harness streamed intermediate narration text right before invoking this tool,
      // clear the live final-answer stream so it does NOT stay pinned at the bottom while tools execute!
      if (stepTextBuf.trim()) {
        this.bus.publish({
          type: "session.delta_reset",
          userId: session.userId,
          sessionId,
          payload: { runId, reason: "tool_transition" },
        })
      }
    }

    // OpenCode (`run --format json`) buffers `reasoning` and only emits `tool_use` AFTER a tool completes,
    // while preserving 100% identical Gateway `callID`s. Streaming thinking + tool_calls directly from Gateway
    // gives real-time live progress identical to Vanilla before OpenCode even flushes stdout!
    const enableGatewayLiveThinking = harnessId === "opencode" || harnessId === "codex" || harnessId === "gemini-cli"
    const enableGatewayLiveToolCalls = harnessId === "opencode"

    const minted = authService.mintEphemeralGatewayToken({
      userId: session.userId,
      sessionId,
      harnessId,
      executionTarget: target,
      ttlMs: 120 * 60 * 1000,
      sessionModel: session.model || "auto",
      sessionReasoningEffort: sessionEffort,
      enforceSessionModel: true,
      onStage: (stage) => {
        if (stage.phase === "waiting_api" || stage.phase === "retrying") {
          currentStreamPhase = stage.phase
        }
        const resolvedLabel =
          stage.phase === "waiting_api" && hasSeenToolResult
            ? "Анализ результатов, ожидание ответа от API..."
            : stage.label
        this.publishStage(
          session.userId,
          sessionId,
          runId,
          stage.phase,
          resolvedLabel,
          stage.detail,
          getActiveResolvedModel()
        )
      },
      onRouteResolved: (info) => {
        routeState.last = info
        if (!info.isTinyProbe) {
          routeState.main = info
          gatewayThinkingActiveForStep = false
          const detailParts = [info.resolvedModel, info.accountLabel].filter(Boolean)
          currentStreamPhase = "waiting_api"
          this.publishStage(
            session.userId,
            sessionId,
            runId,
            "waiting_api",
            hasSeenToolResult
              ? "Анализ результатов, ожидание ответа от API..."
              : "Ожидание ответа от API...",
            detailParts.join(" · "),
            info.resolvedModel
          )
        }
      },
      ...(enableGatewayLiveThinking
        ? {
            onGatewayThinkingDelta: (delta: string) => {
              if (!delta) return
              gatewayThinkingActiveForStep = true
              stepThinkingBuf += delta
              if (currentStreamPhase !== "thinking") {
                currentStreamPhase = "thinking"
                const activeModel = getActiveResolvedModel()
                this.publishStage(
                  session.userId,
                  sessionId,
                  runId,
                  "thinking",
                  "Модель размышляет...",
                  activeModel,
                  activeModel
                )
              }
              this.bus.publish({
                type: "session.thinking",
                userId: session.userId,
                sessionId,
                payload: { runId, delta },
              })
            },
          }
        : {}),
      ...(enableGatewayLiveToolCalls
        ? {
            onGatewayToolCall: (call: { id: string; name: string; args: Record<string, unknown> }) => {
              announceLiveToolCall(call)
            },
          }
        : {}),
      onRequestCompleted: (info) => {
        routeState.last = info
        if (!info.isTinyProbe) {
          routeState.main = info
          const reqIn = Number(info.usage?.inputTokens || 0)
          if (reqIn > 0) lastMainInputTokens = reqIn
        }
        gatewayInTok += Number(info.usage?.inputTokens || 0)
        gatewayOutTok += Number(info.usage?.outputTokens || 0)
        gatewayCachedTok += Number(info.usage?.cachedTokens || 0)
        if (!info.isTinyProbe) {
          gatewayApiCalls++
          if (typeof info.latencyMs === "number" && info.latencyMs > 0) {
            gatewayLatencySumMs += info.latencyMs
            gatewayLatencyMaxMs = Math.max(gatewayLatencyMaxMs, info.latencyMs)
            gatewayLatencyLastMs = info.latencyMs
            gatewayLatencySamples++
          }
        }
        if (info.costUsd > 0) gatewayCostUsd += info.costUsd
        if (info.costNative > 0) {
          gatewayCostNative += info.costNative
          gatewayCostCurrency = info.costCurrency || gatewayCostCurrency
        }
        if (info.costSource) gatewayCostSource = info.costSource
        if (info.billingMode === "per_token" || !gatewayBillingMode) {
          gatewayBillingMode = info.billingMode
        }
        // Broadcast real-time cumulative tokens/calls/cost to UI during long harness runs (Codex/Claude/OpenCode/Gemini CLI)
        // because incremental tool-carrier messages intentionally omit usage until the final assistant message!
        const liveIn = Math.max(gatewayInTok, gatewayCachedTok)
        this.bus.publish({
          type: "session.stage",
          userId: session.userId,
          sessionId,
          payload: {
            runId,
            metricsOnly: true,
            liveMetrics: {
              inputTokens: liveIn,
              outputTokens: gatewayOutTok,
              cachedTokens: Math.min(gatewayCachedTok, liveIn),
              costUsd: gatewayCostUsd,
              llmSteps: gatewayApiCalls,
              accountLabel: (routeState.main || routeState.last)?.accountLabel || "",
            },
          },
        })
      },
    })
    const localGateway = `http://127.0.0.1:${enginePort || 8787}`
    const gatewayBaseUrl =
      target === "pc"
        ? this.pcBridge.getEngineOriginForUser(session.userId, this.pcActor(auth)) || localGateway
        : localGateway

    // When running in Engine Sandbox while user's PC Bridge is online, inform the external harness
    // that it can access the user's local PC via Lessgravity's `pc_*` MCP tools!
    const settings = this.database.getSettings()
    const canBridgePcFromSandbox =
      target === "sandbox" &&
      pcOnline &&
      settings.allowPcBridge &&
      auth.quotas.canUsePcBridge
    let effectiveSystemPrompt = session.systemPrompt?.trim() || ""
    const sandboxGitHosts =
      target === "sandbox" && this.gitAuth
        ? this.gitAuth.listConfiguredHostsSync(
            auth.userId,
            auth.role === "admin",
            auth.quotas?.canUseGitAuth !== false
          )
        : []
    if (sandboxGitHosts.length > 0) {
      const gitLine = `SANDBOX_GIT_AUTH_HOSTS: ${sandboxGitHosts.join(", ")} (HTTPS git credentials configured in sandbox)`
      effectiveSystemPrompt = effectiveSystemPrompt ? `${effectiveSystemPrompt}\n\n${gitLine}` : gitLine
    }
    if (this.sessionGit) {
      try {
        const harnessRepos = await Promise.race([
          this.sessionGit.listRepos(session, auth),
          new Promise<null>((r) => setTimeout(() => r(null), 2_000)),
        ])
        if (Array.isArray(harnessRepos) && harnessRepos.length > 0) {
          const reposLine = `GIT_REPOSITORIES (${harnessRepos.length}): ${harnessRepos
            .slice(0, 15)
            .map((r) => {
              const loc = r.target === "pc" ? `[pc] ${r.hostPath || r.mountPath}` : `[sandbox] ${r.mountPath === "." ? "/workspace" : `/workspace/${r.mountPath}`}`
              return `${r.name} (${loc} @${r.branch || "HEAD"}${r.dirtyCount > 0 ? `, ${r.dirtyCount} dirty` : ""})`
            })
            .join("; ")}`
          effectiveSystemPrompt = effectiveSystemPrompt ? `${effectiveSystemPrompt}\n\n${reposLine}` : reposLine
        }
      } catch {
        // non-fatal
      }
    }
    if (canBridgePcFromSandbox) {
      const pcClient = this.pcBridge.getClientsForUser(session.userId, this.pcActor(auth))[0]
      const pcHintLines = [
        "[Lessgravity Sandbox + PC Bridge Context]",
        "You are executing inside the isolated Linux server sandbox (`/workspace`).",
        `The user's local PC is ONLINE via Lessgravity PC Bridge${pcClient?.platform ? ` (${pcClient.platform})` : ""}${pcClient?.homeDir ? `, home: ${pcClient.homeDir}` : ""}.`,
        ...(pcRootPath ? [`Active PC project root: ${pcRootPath}`] : []),
        `PC permission mode: ${permMode}.`,
        "To inspect, edit, or execute commands on the user's PC, ALWAYS use the `lessgravity` MCP tools (`pc_list_dir`, `pc_read_file`, `pc_read_files`, `pc_file_outline`, `pc_grep`, `pc_glob`, `pc_write_file`, `pc_edit_file`, `pc_apply_patch`, `pc_delete_file`, `pc_run_command`, `pc_copy_to_sandbox`, `terminal_open` with `target=\"pc\"`) — never search for host PC paths inside `/workspace`.",
      ]
      effectiveSystemPrompt = effectiveSystemPrompt
        ? `${effectiveSystemPrompt}\n\n${pcHintLines.join("\n")}`
        : pcHintLines.join("\n")
    }

    // Guard PC workingDir so Linux sandbox virtual paths (`/workspace`, `/data/workspaces/...`)
    // are never forwarded to the user's local PC harness process.
    const rawMetaWorkingDir =
      typeof session.metadata?.workingDir === "string" ? session.metadata.workingDir.trim() : ""
    const safePcWorkingDir =
      [pcRootPath, rawMetaWorkingDir].find(
        (candidate) =>
          Boolean(candidate) &&
          candidate !== "/workspace" &&
          !candidate.startsWith("/workspace/") &&
          !candidate.startsWith("/data/workspaces/")
      ) || null

    this.activeHarnessMcpHooks.set(sessionId, {
      onStart: (toolName, args) => {
        currentStreamPhase = "tool"
        const activeModel = getActiveResolvedModel()
        this.publishStage(
          session.userId,
          sessionId,
          runId,
          "tool",
          formatHarnessToolStageLabel(toolName),
          activeModel,
          activeModel
        )
        // If this tool was already announced live by Gateway SSE with its exact callID, enrich args if needed
        const cleanTarget = toolName.replace(/^mcp__lessgravity__/i, "").replace(/^lessgravity[_:]/i, "")
        for (const existing of announcedToolCalls.values()) {
          if (persistedToolCallIds.has(existing.id)) continue
          const existingClean = existing.name
            .replace(/^mcp__lessgravity__/i, "")
            .replace(/^lessgravity[_:]/i, "")
          if (existingClean === cleanTarget && Object.keys(existing.args || {}).length === 0 && Object.keys(args).length > 0) {
            announceLiveToolCall({ id: existing.id, name: existing.name, args })
            break
          }
        }
      },
      onEnd: () => {
        // Tool completion persistence is handled cleanly when harness emits `onToolResult` with exact callID
      },
    })

    let finishedNaturally = false
    try {
      const result = await executeHarnessTurn({
        harnessId,
        target,
        sessionId,
        runId,
        userId: session.userId,
        model: session.model || "auto",
        reasoningEffort:
          typeof session.metadata?.reasoningEffort === "string" ? session.metadata.reasoningEffort : null,
        prompt: promptText,
        systemPrompt: effectiveSystemPrompt || undefined,
        sandboxPath: session.sandboxPath,
        pcWorkingDir: safePcWorkingDir,
        permissionMode: permMode,
        harnessSessionId: previousHarnessSessionId,
        gatewayBaseUrl,
        gatewayToken: minted.token,
        signal,
        harnesses,
        spawnSandbox: (spec) => {
          const gitEnv = this.buildSandboxGitEnvFor(auth)
          return runJailedHarnessProcess(
            gitEnv ? { ...spec, env: { ...spec.env, ...gitEnv } } : spec,
            { dataDir }
          )
        },
        runOnPc: (spec) => this.pcBridge.runHarnessOnPc(session.userId, runId, spec, signal),
        onStage: (phase, label, detail) => {
          const activeModel = getActiveResolvedModel()
          // Keep richer gateway route detail ("model · account") when harness emits bare waiting_api
          const routeDetail =
            phase === "waiting_api" && !detail && (routeState.main || routeState.last)
              ? [(routeState.main || routeState.last)?.resolvedModel, (routeState.main || routeState.last)?.accountLabel]
                  .filter(Boolean)
                  .join(" · ")
              : detail || (phase === "thinking" || phase === "writing" ? activeModel : undefined)
          const normalizedLabel =
            phase === "waiting_api" && hasSeenToolResult
              ? "Анализ результатов, ожидание ответа от API..."
              : label
          this.publishStage(
            session.userId,
            sessionId,
            runId,
            phase,
            normalizedLabel,
            routeDetail,
            activeModel
          )
        },
        onThinkingDelta: (delta) => {
          // If Gateway already streamed live thinking deltas for this LLM step, skip duplicate buffered dumps
          if (gatewayThinkingActiveForStep) return
          if (delta) stepThinkingBuf += delta
          if (currentStreamPhase !== "thinking") {
            currentStreamPhase = "thinking"
            const activeModel = getActiveResolvedModel()
            this.publishStage(
              session.userId,
              sessionId,
              runId,
              "thinking",
              "Модель размышляет...",
              activeModel,
              activeModel
            )
          }
          this.bus.publish({
            type: "session.thinking",
            userId: session.userId,
            sessionId,
            payload: { runId, delta },
          })
        },
        onTextDelta: (delta) => {
          if (delta) stepTextBuf += delta
          if (currentStreamPhase !== "writing") {
            currentStreamPhase = "writing"
            const activeModel = getActiveResolvedModel()
            this.publishStage(
              session.userId,
              sessionId,
              runId,
              "writing",
              "Формирование ответа...",
              activeModel,
              activeModel
            )
          }
          this.bus.publish({
            type: "session.delta",
            userId: session.userId,
            sessionId,
            payload: { runId, delta },
          })
        },
        onToolCall: (call) => {
          announceLiveToolCall(call)
        },
        onToolResult: (res) => {
          hasSeenToolResult = true
          currentStreamPhase = "processing_tool"
          const activeModel = getActiveResolvedModel()
          this.publishStage(
            session.userId,
            sessionId,
            runId,
            "processing_tool",
            "Анализ результатов, ожидание ответа от API...",
            activeModel,
            activeModel
          )
          this.bus.publish({
            type: "session.tool_result",
            userId: session.userId,
            sessionId,
            payload: {
              runId,
              toolCallId: res.id,
              name: res.name,
              result: res.result,
              ...(res.isError ? { isError: true } : {}),
            },
          })

          // Incrementally persist each completed tool step right away (identical to Vanilla!) so:
          //  1) Every step appears live in «Ход действий» as soon as it finishes (never disappearing!)
          //  2) Completed steps survive Stop / page refresh / tab switches mid-run!
          if (res.id && !persistedToolCallIds.has(res.id)) {
            persistedToolCallIds.add(res.id)
            const resolvedRouteNow = routeState.main || routeState.last
            const stepModel = resolvedRouteNow?.resolvedModel || session.model
            const stepAccountId = resolvedRouteNow?.accountId || ""
            const callRec = announcedToolCalls.get(res.id)
            const stepToolName = res.name || callRec?.name || "tool"
            const stepToolArgs = callRec?.args || {}
            const thinkingForStep = stepThinkingBuf.trim()
            stepThinkingBuf = ""
            const noteForStep = stepTextBuf.trim()
            stepTextBuf = ""
            if (noteForStep) persistedStepNotesCount++
            const resultContent =
              typeof res.result === "string"
                ? res.result
                : JSON.stringify(res.result ?? { ok: true })
            persistChain = persistChain
              .then(async () => {
                await this.appendMessage({
                  sessionId,
                  userId: session.userId,
                  role: "assistant",
                  content: noteForStep,
                  thinking: thinkingForStep,
                  toolCalls: [
                    {
                      id: res.id,
                      name: stepToolName,
                      arguments: JSON.stringify(stepToolArgs),
                    },
                  ],
                  model: stepModel,
                  accountId: stepAccountId,
                  usage: {
                    ...(resolvedRouteNow?.provider ? { provider: resolvedRouteNow.provider } : {}),
                    ...(resolvedRouteNow?.accountLabel ? { accountLabel: resolvedRouteNow.accountLabel } : {}),
                    ...(sessionEffort ? { reasoningEffort: sessionEffort } : {}),
                    harnessId,
                    harnessTarget: target,
                    harnessToolCarrier: true,
                  },
                })
                await this.appendMessage({
                  sessionId,
                  userId: session.userId,
                  role: "tool",
                  content: resultContent,
                  toolCallId: res.id,
                  toolName: stepToolName,
                })
              })
              .catch(() => {})
          }
        },
      })

      // Ensure all incrementally persisted tool steps have flushed to DB before appending final reply
      await persistChain

      // Only persist native harnessSessionId AFTER a successful turn so a failed Turn 1
      // never poisons Turn 2 with a broken `--resume <id>`!
      const turnFailed = Boolean(result.error && result.exitCode !== 0 && !result.text.trim())
      if (!turnFailed && result.harnessSessionId && result.harnessSessionId !== previousHarnessSessionId) {
        await this.patchSessionMetadata(sessionId, { harnessSessionId: result.harnessSessionId })
      }

      if (!signal.aborted) {
        // On pure fatal error with no text, throw directly so `launchBackgroundRun` records ONE clean error bubble (no duplicates!)
        if (turnFailed) {
          throw new Error(result.error!)
        }

        const resolvedRoute = routeState.main || routeState.last
        const resolvedModelName = resolvedRoute?.resolvedModel || session.model
        const resolvedAccountId = resolvedRoute?.accountId || ""
        const totalDurationMs = Date.now() - runStartedAt
        const useGatewayTokens = gatewayInTok > 0 || gatewayOutTok > 0
        const resolvedInTok = useGatewayTokens
          ? gatewayInTok
          : Math.max(result.usage.inputTokens, result.usage.cachedTokens || 0)
        const resolvedOutTok = useGatewayTokens ? gatewayOutTok : result.usage.outputTokens
        const resolvedCachedTok = Math.min(
          useGatewayTokens ? gatewayCachedTok : result.usage.cachedTokens || 0,
          resolvedInTok
        )
        const avgGwLatency =
          gatewayLatencySamples > 0 ? Math.round(gatewayLatencySumMs / gatewayLatencySamples) : 0
        const turnDiff =
          target === "sandbox"
            ? await this.computeTurnFileChanges(session, turnCheckpointId)
            : null
        const effectiveUsage = {
          inputTokens: resolvedInTok,
          outputTokens: resolvedOutTok,
          cachedTokens: resolvedCachedTok,
          ...(lastMainInputTokens > 0 ? { contextInputTokens: lastMainInputTokens } : {}),
          ...(resolvedRoute?.provider ? { provider: resolvedRoute.provider } : {}),
          ...(resolvedRoute?.accountLabel ? { accountLabel: resolvedRoute.accountLabel } : {}),
          ...(resolvedRoute?.proxyName ? { proxyName: resolvedRoute.proxyName } : {}),
          ...(sessionEffort ? { reasoningEffort: sessionEffort } : {}),
          ...(gatewayCostUsd > 0 ? { costUsd: gatewayCostUsd } : {}),
          ...(gatewayCostNative > 0 ? { costNative: gatewayCostNative, costCurrency: gatewayCostCurrency } : {}),
          ...(gatewayCostSource ? { costSource: gatewayCostSource } : {}),
          ...(gatewayBillingMode ? { billingMode: gatewayBillingMode } : {}),
          ...(gatewayApiCalls > 0 ? { llmCalls: gatewayApiCalls } : {}),
          ...(avgGwLatency > 0
            ? {
                latencyMs: avgGwLatency,
                avgLatencyMs: avgGwLatency,
                maxLatencyMs: gatewayLatencyMaxMs,
                lastLatencyMs: gatewayLatencyLastMs,
                latencySamples: gatewayLatencySamples,
              }
            : {}),
          ...(turnDiff ? { ...turnDiff, checkpointId: turnCheckpointId } : {}),
          turnDurationMs: totalDurationMs,
          durationMs: totalDurationMs,
          harnessId,
          harnessTarget: target,
        }

        // Persist any leftover tool calls that didn't emit an incremental `onToolResult`
        const remainingToolCalls = result.toolCalls.filter((tc) => !persistedToolCallIds.has(tc.id))
        const mappedRemaining: CanonicalToolCall[] = remainingToolCalls.map((tc) => ({
          id: tc.id,
          name: tc.name,
          arguments: JSON.stringify(tc.args || {}),
        }))

        if (mappedRemaining.length > 0) {
          const thinkingForRemaining = stepThinkingBuf.trim() || (persistedToolCallIds.size === 0 ? result.thinking || "" : "")
          stepThinkingBuf = ""
          const noteForRemaining = stepTextBuf.trim()
          stepTextBuf = ""
          if (noteForRemaining) persistedStepNotesCount++
          // Do NOT duplicate tokens/cost/duration on the intermediate tool-call record (avoids 2x counts in timeline!)
          await this.appendMessage({
            sessionId,
            userId: session.userId,
            role: "assistant",
            content: noteForRemaining,
            thinking: thinkingForRemaining,
            toolCalls: mappedRemaining,
            model: resolvedModelName,
            accountId: resolvedAccountId,
            usage: {
              ...(resolvedRoute?.provider ? { provider: resolvedRoute.provider } : {}),
              ...(resolvedRoute?.accountLabel ? { accountLabel: resolvedRoute.accountLabel } : {}),
              ...(sessionEffort ? { reasoningEffort: sessionEffort } : {}),
              harnessId,
              harnessTarget: target,
              harnessToolCarrier: true,
            },
          })
          for (const tc of remainingToolCalls) {
            persistedToolCallIds.add(tc.id)
            await this.appendMessage({
              sessionId,
              userId: session.userId,
              role: "tool",
              content:
                typeof tc.result === "string"
                  ? tc.result
                  : JSON.stringify(tc.result ?? { ok: true }),
              toolCallId: tc.id,
              toolName: tc.name,
            })
          }
        }

        const totalPersistedTools = persistedToolCallIds.size
        const formattedErr = result.error
          ? /[А-Яа-яЁё]/.test(result.error) ||
            /^(?:Google |Claude Code |Codex |OpenCode |Gemini )/i.test(result.error.trim())
            ? result.error
            : `Ошибка выполнения: ${result.error}`
          : ""
        const trailingText = stepTextBuf.trim()
        const finalText =
          trailingText ||
          (persistedStepNotesCount === 0 ? result.text.trim() : "") ||
          formattedErr
        const isErrorOnlyReply = !trailingText && !(persistedStepNotesCount === 0 && result.text.trim()) && Boolean(formattedErr)
        const finalThinking =
          stepThinkingBuf.trim() || (totalPersistedTools === 0 ? result.thinking || "" : "")
        // Always append a final assistant message (even after tool-only runs) so the session
        // never ends on a trailing `tool` role that falsely triggers "Задача не была завершена".
        await this.appendMessage({
          sessionId,
          userId: session.userId,
          role: "assistant",
          content:
            finalText ||
            (totalPersistedTools > 0
              ? "(Выполнение завершено)"
              : "(Оболочка завершила выполнение без текстового ответа)"),
          thinking: finalThinking,
          model: resolvedModelName,
          accountId: resolvedAccountId,
          usage: {
            ...effectiveUsage,
            ...(isErrorOnlyReply ? { isError: true, error: true } : {}),
          },
        })

        finishedNaturally = true
      }
    } finally {
      await persistChain.catch(() => {})
      this.activeHarnessMcpHooks.delete(sessionId)
      minted.revoke()
    }

    await this.finalizeRunAndDrainQueue(auth, session, runId, signal, runStartedAt, finishedNaturally)
  }

  private async finalizeRunAndDrainQueue(
    auth: AuthContext,
    session: SessionRecord,
    runId: string,
    signal: AbortSignal,
    runStartedAt: number,
    finishedNaturally: boolean
  ): Promise<void> {
    const sessionId = session.id
    const stillActiveOwner = this.isRunActive(sessionId, runId)
    let nextQueuedItem: QueuedSessionMessage | null = null

    if (stillActiveOwner) {
      if (signal.aborted) {
        await this.patchSessionMetadata(sessionId, {
          interrupted: { reason: "stopped", at: new Date().toISOString() },
        })
      } else if (finishedNaturally) {
        await this.patchSessionMetadata(sessionId, { interrupted: null })
        const pendingQueue = await this.getQueuedMessages(sessionId)
        // ONLY auto-drain plain (non-triggered) & non-paused (not being edited) queued messages.
        const plainIdx = pendingQueue.findIndex((q) => !q.trigger && !q.paused)
        if (plainIdx >= 0) {
          nextQueuedItem = pendingQueue[plainIdx]
          const remaining = pendingQueue.filter((_, i) => i !== plainIdx)
          await this.saveQueuedMessages(sessionId, remaining)
        }
      }
      if (!nextQueuedItem) {
        const latestSess = (await this.getSession(sessionId)) || session
        await this.setSessionStatus(sessionId, session.userId, "idle", null, {
          reason: signal.aborted ? "stopped" : "completed",
          sessionTitle: latestSess.title,
          durationMs: Date.now() - runStartedAt,
        })
      }
    }
    try {
      const latest = (await this.getSession(sessionId)) || session
      this.publishContextStatus(session.userId, sessionId, await this.getContextStatus(auth, latest))
    } catch {
      // non-fatal
    }
    this.releaseRun(sessionId, runId)

    if (nextQueuedItem) {
      try {
        const latest = (await this.getSession(sessionId)) || session
        await this.dispatchPromptImmediately(auth, latest, {
          content: nextQueuedItem.content,
          storedAttachments: nextQueuedItem.attachments,
          model: nextQueuedItem.model,
          permissionMode: nextQueuedItem.permissionMode,
          reasoningEffort: nextQueuedItem.reasoningEffort,
        })
      } catch {
        const currentQueue = await this.getQueuedMessages(sessionId).catch(() => [])
        await this.saveQueuedMessages(sessionId, [nextQueuedItem, ...currentQueue]).catch(() => {})
        await this.setSessionStatus(sessionId, session.userId, "idle", null).catch(() => {})
      }
    }
  }

  private async executeRun(
    auth: AuthContext,
    sessionId: string,
    runId: string,
    signal: AbortSignal,
    opts?: { isResume?: boolean }
  ): Promise<void> {
    const session = await this.getSession(sessionId)
    if (!session) return

    // Always clear any prior interrupted banner as soon as a fresh run owns the session
    if (session.metadata?.interrupted) {
      await this.patchSessionMetadata(sessionId, { interrupted: null }).catch(() => {})
    }

    const activeRuntime = normalizeHarnessId(session.runtime)
    if (activeRuntime !== "vanilla") {
      const serverSettings = this.database.getSettings()
      if (auth.role !== "admin" && !serverSettings.allowUserHarnesses) {
        throw new Error(
          `Внешние харнессы («${activeRuntime}») отключены администратором для обычных пользователей. Переключитесь на Vanilla.`
        )
      }
      await this.executeExternalHarnessRun(auth, session, activeRuntime, runId, signal, opts)
      return
    }

    await this.setSessionStatus(sessionId, session.userId, "running", runId)
    this.publishStage(session.userId, sessionId, runId, "preparing", "Подготовка контекста...")
    // Non-blocking context snapshot + lightweight 12s heartbeat (never blocks Step 0 API dispatch!).
    this.maybePublishContextStatus(auth, sessionId, { force: true }).catch(() => {})
    const ctxHeartbeat = setInterval(() => {
      if (!this.isRunActive(sessionId, runId)) {
        clearInterval(ctxHeartbeat)
        return
      }
      this.maybePublishContextStatus(auth, sessionId).catch(() => {})
    }, 12_000)
    ;(ctxHeartbeat as unknown as { unref?: () => void }).unref?.()

    // If this session is inside a Project and hasn't auto-synced yet, sync clean project context first
    let projectSyncedDuringRun = false
    if (session.projectId && !session.metadata?.projectAutoSynced) {
      await this.maybeAutoSyncProjectSession(sessionId).catch(() => {})
      projectSyncedDuringRun = true
    }

    const settings = this.database.getSettings()

    // Active native Lessgravity plugins + MCP tool discovery for this run (cached 60s inside mcpRuntime)
    const activePlugins = this.plugins
      ? await this.plugins.getActivePluginsForUser(auth).catch(() => [])
      : []
    const mcpPcCtx =
      auth.quotas.canUsePcBridge && settings.allowPcBridge !== false
        ? {
            pcBridge: this.pcBridge,
            userId: session.userId,
            actorUserId: auth.userId,
            isAdmin: auth.role === "admin",
            sessionId,
            runId,
            preferredClientId: this.getLastClientContext(session)?.pcId,
            permissionMode: (session.metadata?.permissionMode as PcPermissionMode | undefined) || "ask_always",
          }
        : undefined
    const standaloneMcp = this.mcpServers
      ? (await this.mcpServers.listActiveForUser(auth.userId).catch(() => [])).map((rec) => ({
          id: rec.id,
          name: rec.name,
          label: rec.label,
          server: this.mcpServers!.toPluginMcpServer(rec),
        }))
      : []
    const mcpDiscovered =
      standaloneMcp.length > 0 || activePlugins.some((p) => p.mcpServers && p.mcpServers.length > 0)
        ? await this.mcpRuntime
            .discoverTools(activePlugins, session.sandboxPath, signal, mcpPcCtx, standaloneMcp)
            .catch(() => ({
              definitions: [],
              lookup: new Map(),
            }))
        : { definitions: [], lookup: new Map() }

    const initialActive = await this.listActiveContextMessages(session)
    const initialMsgs = initialActive.messages
    const latestUserMsg = [...initialMsgs].reverse().find((m) => m.role === "user")
    const turnCheckpointId = latestUserMsg?.id
    if (projectSyncedDuringRun && turnCheckpointId) {
      this.scheduleCheckpointInBackground(sessionId, session.sandboxPath, turnCheckpointId)
    }
    const isSimpleChat = looksLikeSimpleChat(
      latestUserMsg?.content || "",
      Boolean(latestUserMsg?.attachments && latestUserMsg.attachments.length > 0)
    )

    // Fire SessionStart (on first user message) and UserPromptSubmit plugin hooks
    const hookPromptFeedback: string[] = []
    if (activePlugins.some((p) => p.hooks && p.hooks.length > 0)) {
      if (initialMsgs.filter((m) => m.role === "user").length <= 1) {
        const startOutcome = await executePluginHooks(activePlugins, {
          event: "SessionStart",
          sessionId,
          workspaceDir: session.sandboxPath,
          strictIsolation: settings.sandboxStrictIsolation !== false,
          signal,
        }).catch(() => ({ blocked: false, feedback: [] as string[] }))
        hookPromptFeedback.push(...startOutcome.feedback)
      }
      const promptOutcome = await executePluginHooks(activePlugins, {
        event: "UserPromptSubmit",
        sessionId,
        workspaceDir: session.sandboxPath,
        strictIsolation: settings.sandboxStrictIsolation !== false,
        userPrompt: latestUserMsg?.content || "",
        signal,
      }).catch(() => ({ blocked: false, feedback: [] as string[] }))
      hookPromptFeedback.push(...promptOutcome.feedback)
    }

    // Native Server-Side Autonomous Tool-Calling Loop (NO artificial step cap — runs until the task completes
    // naturally, user clicks Stop, or an unrecoverable error occurs; keeps doom-loop, truncation & empty recovery).
    const runStartedAt = Date.now()
    let finishedNaturally = false
    let toolStepsInRun = 0
    let plannerSteps = 0
    let reviewerSteps = 0
    let reviewedOnce = false
    let inReviewerPhase = false
    let forceRole: OrchestratorRoleId | undefined = undefined
    let graphStageIndex = 0
    const graphRunDispatchSeq = Math.floor(Date.now() / 1000) + Math.floor(Math.random() * 1000)
    const executedParallelStages = new Set<string>()
    let emptyRetries = 0
    let lengthContinues = 0
    let consecutiveToolErrors = 0
    let doomLoopNudges = 0
    const recentCallSignatures: string[] = []
    const appliedGlobRuleIds = new Set<string>()
    const pendingInternalNudges: string[] = [...hookPromptFeedback]
    const lastInitialMsg = initialMsgs[initialMsgs.length - 1]
    if (
      opts?.isResume &&
      lastInitialMsg &&
      lastInitialMsg.role === "assistant" &&
      (!lastInitialMsg.toolCalls || lastInitialMsg.toolCalls.length === 0)
    ) {
      // Ephemeral in-memory resume cue — NEVER persisted as a fake user bubble in session_messages!
      pendingInternalNudges.push(
        "Предыдущий запуск был остановлен до завершения. Продолжи выполнение задачи ровно с того места, где остановился, не повторяя уже сделанное."
      )
    }

    let consecutiveCompactFailures = 0
    // Prefix-cache stability: pin `messages[0]` (structured system prompt), `pcOnline`, `wantsPcTools`,
    // and `<runtime-context>` reminder across steps of the same run so intermediate tool/plan mutations
    // NEVER bust DeepSeek / Anthropic / OpenAI / Gemini KV prompt caches between req#1 and req#2+!
    const pinnedSystemPrompts = new Map<string, { fullText: string; staticBlock: string; dynamicBlock: string }>()
    let pinnedPcOnline: boolean | null = null
    let pinnedWantsPcTools: boolean | null = null
    let pinnedRuntimeReminder: string | null = null
    let lastStageRoleKey = ""
    let checkpointEnsuredForTurn = false
    // Incremental active-history & context-status cache within this run: seeded directly from
    // `initialActive` so Step 0 never re-reads 500+ PostgreSQL rows a second time!
    const initialCompactionSeq = this.readCompaction(session)?.upToSeq ?? 0
    let cachedRunHistory: { messages: SessionMessageRecord[]; maxSeq: number; compactionSeq: number } | null = {
      messages: [...initialActive.messages],
      maxSeq: initialActive.maxSeq,
      compactionSeq: initialActive.compactionValid ? initialCompactionSeq : 0,
    }
    let lastReportedInputTokens = 0
    let cachedLimitTokens = 0

    for (let step = 0; !signal.aborted; step++) {
      if (signal.aborted) break
      let currentSession = step === 0 ? session : await this.getSession(sessionId)
      if (!currentSession) break

      // Auto-compaction: respect user's personal agent & context preferences (falling back to server defaults).
      const effectiveAgent = await this.database.getEffectiveAgentSettings(currentSession.userId)
      if (effectiveAgent.autoCompactEnabled && consecutiveCompactFailures < 2) {
        if (cachedLimitTokens <= 0) {
          cachedLimitTokens = await this.resolveSessionContextWindow(auth, currentSession, initialActive.messages)
        }
        const fastThreshold = computeAutoCompactThresholdTokens(
          cachedLimitTokens,
          effectiveAgent.autoCompactAtPct
        )
        const quickStep0Tokens =
          step === 0 && initialActive.messages.length <= 40 && !initialActive.compactionValid
            ? estimateMessagesTokens(initialActive.messages, {
                applyPromptCaps: true,
                cacheStableToolResultChars: CONTEXT_COMPACT_DEFAULTS.cacheStableToolResultChars,
              }) + 16_000
            : 0
        const skipRedundantContextScan =
          (step === 0 && quickStep0Tokens > 0 && quickStep0Tokens < fastThreshold * 0.7) ||
          (step > 0 &&
            lastReportedInputTokens > 0 &&
            fastThreshold > 0 &&
            lastReportedInputTokens < fastThreshold - 32_000)
        if (!skipRedundantContextScan) {
          const preStatus = await this.getContextStatus(auth, currentSession)
          cachedLimitTokens = preStatus.limitTokens
          const autoThresholdTokens = computeAutoCompactThresholdTokens(
            preStatus.limitTokens,
            effectiveAgent.autoCompactAtPct
          )
          if (preStatus.usedTokens >= autoThresholdTokens && preStatus.canCompact) {
            this.publishStage(
              currentSession.userId,
              sessionId,
              runId,
              "compacting",
              `Контекст достиг ${preStatus.usedTokens.toLocaleString("ru-RU")} токенов — сжимаю историю...`,
              `${preStatus.usedTokens} / ${preStatus.limitTokens} токенов`
            )
            const compacted = await this.compactContext(auth, sessionId, { mode: "auto", signal }).catch(() => null)
            if (compacted?.ok) {
              consecutiveCompactFailures = 0
              currentSession = (await this.getSession(sessionId)) || currentSession
              pinnedSystemPrompts.clear()
              pinnedRuntimeReminder = null
              pinnedPcOnline = null
              pinnedWantsPcTools = null
              cachedRunHistory = null
              lastReportedInputTokens = 0
            } else {
              consecutiveCompactFailures++
            }
          }
        }
      }

      const stepStartedAt = Date.now()
      const livePcOnline =
        this.pcBridge.isPcOnlineForUser(currentSession.userId, this.pcActor(auth)) &&
        settings.allowPcBridge &&
        auth.quotas.canUsePcBridge
      if (pinnedPcOnline === null) {
        pinnedPcOnline = livePcOnline
      }
      const pcOnline = pinnedPcOnline

      const hasPlan = Boolean(this.extractSessionPlan(currentSession)?.steps?.length)
      const activeForceRole = inReviewerPhase ? "reviewer" : forceRole
      forceRole = undefined

      const orchResolved = await this.router.resolveOrchestratorStage(auth, currentSession.model, {
        step,
        toolStepsInRun,
        isSimpleChat,
        hasPlan,
        forceRole: activeForceRole,
        plannerSteps,
        reviewerSteps,
        userPrompt: latestUserMsg?.content || "",
        graphStageIndex,
        dispatchSequence: graphRunDispatchSeq,
      })
      const isGraphOrch = orchResolved?.route.orchestrator.mode === "graph"
      const isMultiRoleOrch = Boolean(
        orchResolved && orchResolved.route.orchestrator.mode !== "single_chain"
      )
      const activeStage = isMultiRoleOrch ? orchResolved!.stage : null
      const rolePrefix = activeStage ? `[${activeStage.roleLabel}] ` : ""
      if (activeStage?.role === "planner") plannerSteps++
      if (activeStage?.role === "reviewer") reviewerSteps++

      // Graph Parallel Fan-out + Synthesizer: if this graph stage defines parallel specialist branches,
      // execute them concurrently once before invoking the synthesizer block!
      if (
        isGraphOrch &&
        activeStage?.parallelBranches &&
        activeStage.parallelBranches.length >= 2 &&
        activeStage.nodeId &&
        !executedParallelStages.has(activeStage.nodeId)
      ) {
        executedParallelStages.add(activeStage.nodeId)
        this.publishStage(
          currentSession.userId,
          sessionId,
          runId,
          "waiting_api",
          `Параллельный запуск блоков (${activeStage.parallelBranches.map((b) => b.label).join(" + ")})...`
        )
        const branchOutputs = await Promise.all(
          activeStage.parallelBranches.map(async (branch) => {
            try {
              const bRes = await this.router.dispatchChat(
                auth,
                {
                  model: branch.model,
                  overrideProvider: branch.provider,
                  overrideFallbackModels: branch.fallbackModels,
                  reasoningEffort: branch.effort || (currentSession.metadata?.reasoningEffort as EffortLevel | undefined),
                  messages: [
                    { role: "system", content: branch.taskPrompt },
                    { role: "user", content: latestUserMsg?.content || "" },
                  ],
                  stream: false,
                  sessionId,
                },
                "agent_session",
                signal
              )
              return `### [${branch.label} · ${bRes.resolvedModel}]\n${(bRes.content || "").trim().slice(0, 6000)}`
            } catch (err) {
              return `### [${branch.label} · error]\nFailed: ${err instanceof Error ? err.message : String(err)}`
            }
          })
        )
        pendingInternalNudges.push(
          `[Orchestrator Parallel Branches Completed]\nSynthesize, cross-check, and combine these specialist block outputs into the best unified answer:\n\n${branchOutputs.join("\n\n")}`
        )
      }

      const targetModelForStep = orchResolved ? orchResolved.stage.model : currentSession.model
      const isLocalModel = await this.isLocalOnlyModel(auth, targetModelForStep)
      const curCompactionSeq = this.readCompaction(currentSession)?.upToSeq ?? 0
      let activeHistory: { messages: SessionMessageRecord[]; maxSeq: number }
      if (cachedRunHistory && cachedRunHistory.compactionSeq === curCompactionSeq) {
        // Incremental DB delta: load only the 1–3 new messages appended since last step (O(1) instead of 400+ rows!)
        const deltaMsgs = await this.listMessages(sessionId, cachedRunHistory.maxSeq)
        if (deltaMsgs.length > 0) {
          cachedRunHistory.messages.push(...deltaMsgs)
          cachedRunHistory.maxSeq = deltaMsgs[deltaMsgs.length - 1].seq
        }
        activeHistory = { messages: cachedRunHistory.messages, maxSeq: cachedRunHistory.maxSeq }
      } else {
        const fullActive = await this.listActiveContextMessages(currentSession)
        cachedRunHistory = {
          messages: fullActive.messages,
          maxSeq: fullActive.maxSeq,
          compactionSeq: fullActive.compactionValid ? curCompactionSeq : 0,
        }
        activeHistory = { messages: fullActive.messages, maxSeq: fullActive.maxSeq }
      }
      const history = activeHistory.messages
      // On trivial `fast` conversational turns (Step 0, single turn), use a compact conversational prompt (~100 tokens)
      // and ZERO heavy tool schemas so local LLMs (llama.cpp/Ollama/Qwen4) reply in ~0.5-2s instead of 60-120s
      // and never flip prompts/tools mid-conversation!
      const isTrivialDirectChat = isSimpleChat && !hasPlan && !activeStage && step === 0 && history.length <= 2
      const isFastChatTurn = activeStage?.role === "fast" || isTrivialDirectChat
      if (pinnedWantsPcTools === null) {
        pinnedWantsPcTools = shouldAttachPcToolsForSession({
          pcOnline,
          isLocalModel,
          hasProjectOrWorkingDir: Boolean(currentSession.projectId || currentSession.metadata?.workingDir),
          messages: history,
        })
      }
      const wantsPcTools = pinnedWantsPcTools
      const hasPluginSkills = activePlugins.some((p) => p.skills && p.skills.length > 0)
      const tools = this.buildActiveToolsForStep({
        auth,
        session: currentSession,
        pcOnline,
        isTrivialDirectChat,
        isFastChatTurn,
        isLocalModel,
        wantsPcTools,
        mcpDefinitions: mcpDiscovered.definitions,
        hasPluginSkills,
      })
      const toolResultCharCap = isLocalModel
        ? 8_000
        : CONTEXT_COMPACT_DEFAULTS.cacheStableToolResultChars

      const contextView = this.buildContextView(currentSession, history, { maxSeq: activeHistory.maxSeq })
      const promptCacheKey = `${isTrivialDirectChat ? "fast" : isLocalModel ? "local" : "full"}`
      let structuredSys = pinnedSystemPrompts.get(promptCacheKey)
      if (!structuredSys) {
        structuredSys = await this.buildStructuredSystemPrompt(auth, currentSession, activeStage, {
          compactFastChat: isTrivialDirectChat,
          isLocalModel,
        })
        pinnedSystemPrompts.set(promptCacheKey, structuredSys)
      }
      const historyCanonical = this.toCanonicalHistory(contextView.messages, {
        cacheStableToolResultChars: toolResultCharCap,
      })
      // Pin <runtime-context> on Step 0 (or after compaction) and attach it to the LAST `role: "user"` turn
      // across EVERY step of the run (even after assistant/tool turns!) so the KV prefix stays 100% identical!
      if (!isTrivialDirectChat && pinnedRuntimeReminder === null) {
        pinnedRuntimeReminder = await this.buildDynamicRuntimeReminder(auth, currentSession, activeStage, {
          isLocalModel,
        })
        lastStageRoleKey = activeStage ? `${activeStage.role}:${activeStage.roleLabel}` : ""
      } else if (!isTrivialDirectChat) {
        const curStageKey = activeStage ? `${activeStage.role}:${activeStage.roleLabel}` : ""
        if (curStageKey !== lastStageRoleKey && activeStage) {
          lastStageRoleKey = curStageKey
          pendingInternalNudges.push(
            `<runtime-delta>\nORCHESTRATOR_ACTIVE_ROLE: ${activeStage.role.toUpperCase()} (${activeStage.roleLabel})\n${activeStage.instruction}\n</runtime-delta>`
          )
        }
        if (livePcOnline !== pcOnline) {
          pendingInternalNudges.push(
            `<runtime-delta>\nUSER_PC_STATUS_CHANGED: ${livePcOnline ? "ONLINE" : "OFFLINE"}\n</runtime-delta>`
          )
        }
      }
      const runtimeReminder = isTrivialDirectChat ? "" : pinnedRuntimeReminder || ""
      if (runtimeReminder && historyCanonical.length > 0) {
        let lastUserIdx = -1
        for (let hi = historyCanonical.length - 1; hi >= 0; hi--) {
          if (historyCanonical[hi].role === "user") {
            lastUserIdx = hi
            break
          }
        }
        if (lastUserIdx >= 0) {
          const targetUserMsg = historyCanonical[lastUserIdx]
          if (typeof targetUserMsg.content === "string") {
            historyCanonical[lastUserIdx] = {
              ...targetUserMsg,
              content: `${targetUserMsg.content}\n\n${runtimeReminder}`,
            }
          } else if (Array.isArray(targetUserMsg.content)) {
            historyCanonical[lastUserIdx] = {
              ...targetUserMsg,
              content: [...targetUserMsg.content, { type: "text", text: `\n\n${runtimeReminder}` }],
            }
          }
        }
      }
      const systemBlocks: NonNullable<CanonicalChatRequest["systemBlocks"]> = [
        { type: "text", text: structuredSys.staticBlock, cacheControl: { type: "ephemeral", ttl: "1h" } },
        ...(structuredSys.dynamicBlock
          ? [{ type: "text" as const, text: structuredSys.dynamicBlock, cacheControl: { type: "ephemeral" as const } }]
          : []),
      ]
      const canonicalMessages: CanonicalMessage[] = [
        {
          role: "system",
          content: structuredSys.fullText,
        },
        ...(contextView.summaryText ? [{ role: "system" as const, content: contextView.summaryText }] : []),
        ...historyCanonical,
      ]
      // Always inject internal handoff / recovery / hook nudges as synthetic `role: "user"` messages
      // (NEVER trailing `role: "system"` after `assistant`, which breaks Anthropic thinking & Gemini!).
      if (pendingInternalNudges.length > 0) {
        canonicalMessages.push({
          role: "user",
          content: pendingInternalNudges.splice(0, pendingInternalNudges.length).join("\n\n"),
        })
      }

      let textAcc = ""
      let thinkingAcc = ""
      let thinkingSignatureAcc = ""
      let resolvedModel = orchResolved ? orchResolved.stage.model : currentSession.model
      let provider: ProviderId | "" = ""
      let accountId = ""
      let accountLabel = ""
      let proxyName = ""
      let usage = { inputTokens: 0, outputTokens: 0, cachedTokens: 0 }
      let lastFinishReason: "stop" | "tool_calls" | "length" = "stop"
      let lastRawFinishReason = ""
      const toolCallsByIdx = new Map<number, CanonicalToolCall>()

      const sessionEffort = currentSession.metadata?.reasoningEffort as EffortLevel | undefined
      const effectiveEffort = orchResolved?.stage.effort || sessionEffort
      const dispatchModel = orchResolved ? orchResolved.stage.model : currentSession.model
      const dispatchProvider = orchResolved?.stage.provider
      const dispatchFallbacks = orchResolved ? orchResolved.stage.fallbackModels : undefined
      const dispatchStrategy = orchResolved ? orchResolved.strategy : undefined

      const maxStreamRetries = 4
      let emergencyCompactRetries = 0
      for (let streamAttempt = 0; streamAttempt <= maxStreamRetries; streamAttempt++) {
        if (streamAttempt > 0) {
          // Clear any partial live text from the failed stream attempt so UI never duplicates text
          this.bus.publish({
            type: "session.delta_reset",
            userId: currentSession.userId,
            sessionId,
            payload: { runId, reason: "stream_retry" },
          })
        }
        textAcc = ""
        thinkingAcc = ""
        thinkingSignatureAcc = ""
        lastFinishReason = "stop"
        lastRawFinishReason = ""
        toolCallsByIdx.clear()
        let currentStreamPhase = ""
        this.publishStage(
          currentSession.userId,
          sessionId,
          runId,
          streamAttempt > 0 ? "retrying" : step > 0 ? "processing_tool" : "waiting_api",
          streamAttempt > 0
            ? `${rolePrefix}Обрыв потока, повторный запрос (${streamAttempt}/${maxStreamRetries})...`
            : activeStage?.role === "reviewer"
              ? `${rolePrefix}Проверка выполненной работы...`
              : step > 0
                ? `${rolePrefix}Анализ результатов, ожидание ответа от API...`
                : `${rolePrefix}Ожидание ответа от API...`
        )
        const isDeepThinkingEffort =
          effectiveEffort === "xhigh" || effectiveEffort === "max" || effectiveEffort === "high"
        const STREAM_STALL_MS = isLocalModel || isDeepThinkingEffort ? 240_000 : 120_000
        const stallCtrl = new AbortController()
        let stallTimer: ReturnType<typeof setTimeout> = setTimeout(() => stallCtrl.abort(), STREAM_STALL_MS)
        const bumpStall = () => {
          clearTimeout(stallTimer)
          stallTimer = setTimeout(() => stallCtrl.abort(), STREAM_STALL_MS)
        }
        const lastToolStreamEmitAt = new Map<number, number>()
        let lastPrepStageEmitAt = 0
        const streamSignal = AbortSignal.any([signal, stallCtrl.signal])
        try {
          for await (const chunk of this.router.dispatchChatStream(
            auth,
            {
              model: dispatchModel,
              messages: canonicalMessages,
              systemBlocks,
              tools: tools.length > 0 ? tools : undefined,
              reasoningEffort: effectiveEffort,
              overrideProvider: dispatchProvider,
              overrideFallbackModels: dispatchFallbacks,
              overrideStrategy: dispatchStrategy,
              stream: true,
              sessionId,
            },
            "agent_session",
            streamSignal,
            (stage) => {
              const lbl =
                stage.phase === "waiting_api" && step > 0
                  ? `${rolePrefix}Анализ результатов, ожидание ответа от API...`
                  : `${rolePrefix}${stage.label}`
              this.publishStage(currentSession.userId, sessionId, runId, stage.phase, lbl, stage.detail)
            }
          )) {
            bumpStall()
            if (chunk.type === "meta") {
              resolvedModel = chunk.resolvedModel
              provider = chunk.provider
              accountId = chunk.accountId
              accountLabel = chunk.accountLabel
              proxyName = chunk.proxyName
              this.publishStage(
                currentSession.userId,
                sessionId,
                runId,
                step > 0 ? "processing_tool" : "waiting_api",
                step > 0
                  ? `${rolePrefix}Анализ результатов, ожидание ответа от API...`
                  : `${rolePrefix}Ожидание ответа от API...`,
                [resolvedModel, accountLabel].filter(Boolean).join(" · ") || undefined,
                resolvedModel || undefined
              )
            } else if (chunk.type === "thinking") {
              if (currentStreamPhase !== "thinking") {
                currentStreamPhase = "thinking"
                this.publishStage(
                  currentSession.userId,
                  sessionId,
                  runId,
                  "thinking",
                  `${rolePrefix}Модель размышляет...`,
                  resolvedModel || undefined,
                  resolvedModel || undefined
                )
              }
              thinkingAcc += chunk.delta
              this.bus.publish({
                type: "session.thinking",
                userId: currentSession.userId,
                sessionId,
                payload: { runId, delta: chunk.delta },
              })
            } else if (chunk.type === "thinking_signature") {
              thinkingSignatureAcc = chunk.isDelta
                ? thinkingSignatureAcc + chunk.signature
                : chunk.signature
            } else if (chunk.type === "text") {
              if (currentStreamPhase !== "writing") {
                currentStreamPhase = "writing"
                this.publishStage(
                  currentSession.userId,
                  sessionId,
                  runId,
                  "writing",
                  `${rolePrefix}Формирование ответа...`,
                  resolvedModel || undefined,
                  resolvedModel || undefined
                )
              }
              textAcc += chunk.delta
              this.bus.publish({
                type: "session.delta",
                userId: currentSession.userId,
                sessionId,
                payload: { runId, delta: chunk.delta },
              })
            } else if (chunk.type === "tool_call_delta") {
              const prevEntry = toolCallsByIdx.get(chunk.index)
              const prevName = prevEntry?.name || ""
              const existing = prevEntry || {
                id: chunk.id || generateId("call"),
                name: chunk.name || "",
                arguments: "",
                thoughtSignature: chunk.thoughtSignature,
              }
              const isNewNamedTool = Boolean((chunk.name && !prevName) || (!prevEntry && existing.name))
              if (chunk.id) existing.id = chunk.id
              if (chunk.name) existing.name = chunk.name
              if (chunk.argumentsDelta) existing.arguments += chunk.argumentsDelta
              if (chunk.thoughtSignature) existing.thoughtSignature = chunk.thoughtSignature
              toolCallsByIdx.set(chunk.index, existing)

              const nowMs = Date.now()
              const lastToolEmit = lastToolStreamEmitAt.get(chunk.index) || 0
              const shouldEmitToolPreview =
                (Boolean(existing.name) || existing.arguments.length > 0) &&
                (isNewNamedTool || nowMs - lastToolEmit >= 220)
              const shouldEmitStage =
                currentStreamPhase !== "preparing_tool" ||
                isNewNamedTool ||
                nowMs - lastPrepStageEmitAt >= 320

              if (shouldEmitToolPreview || shouldEmitStage) {
                const preview = extractStreamingToolPreview(existing.arguments)
                if (shouldEmitToolPreview) {
                  lastToolStreamEmitAt.set(chunk.index, nowMs)
                  this.bus.publish({
                    type: "session.tool_call",
                    userId: currentSession.userId,
                    sessionId,
                    payload: {
                      runId,
                      toolCallId: existing.id,
                      name: existing.name || "preparing",
                      args: preview.previewArgs,
                      phase: "preparing",
                      streamingChars: preview.argsChars,
                      streamingLines: preview.lineCount,
                      ...(preview.targetPreview ? { targetPreview: preview.targetPreview } : {}),
                      ...(preview.reasonPreview ? { reasonPreview: preview.reasonPreview } : {}),
                      ...(preview.contentPreview ? { contentPreview: preview.contentPreview } : {}),
                      ...(preview.rawPreview ? { rawPreview: preview.rawPreview } : {}),
                    },
                  })
                }
                if (shouldEmitStage) {
                  currentStreamPhase = "preparing_tool"
                  lastPrepStageEmitAt = nowMs
                  const preparedCount = toolCallsByIdx.size
                  const label =
                    preparedCount > 1
                      ? `${rolePrefix}Подготовка действий (${preparedCount})...`
                      : `${rolePrefix}Подготовка действия...`
                  const shortTarget = preview.targetPreview
                    ? preview.targetPreview.split(/[\\/]/).filter(Boolean).slice(-1)[0] || preview.targetPreview
                    : ""
                  const statsStr = formatStreamingToolStats(preview.argsChars, preview.lineCount)
                  const detail = [
                    shortTarget || existing.name || chunk.name || "",
                    statsStr,
                    preview.reasonPreview ? preview.reasonPreview.slice(0, 70) : "",
                  ]
                    .filter(Boolean)
                    .join(" · ")
                  this.publishStage(
                    currentSession.userId,
                    sessionId,
                    runId,
                    "preparing_tool",
                    label,
                    detail || undefined,
                    resolvedModel || undefined
                  )
                }
              }
            } else if (chunk.type === "usage") {
              usage = chunk.usage
            } else if (chunk.type === "done") {
              lastFinishReason = chunk.finishReason
              if (chunk.rawFinishReason) lastRawFinishReason = chunk.rawFinishReason
            }
          }
          if (!signal.aborted && stallCtrl.signal.aborted) {
            throw new Error(
              `upstream timeout: provider stream stalled for ${Math.round(STREAM_STALL_MS / 1000)}s without data`
            )
          }
          break
        } catch (err) {
          if (signal.aborted) break
          const streamError = stallCtrl.signal.aborted
            ? new Error(
                `upstream timeout: provider stream stalled for ${Math.round(STREAM_STALL_MS / 1000)}s without data`
              )
            : err
          const canRetryStream =
            (streamAttempt < maxStreamRetries && this.isTransientStreamError(streamError)) ||
            (streamAttempt < 1 && this.isExhaustedRoutingRetryableError(streamError))
          if (canRetryStream) {
            const backoffMs = Math.min(8_000, 1_500 * (streamAttempt + 1))
            await new Promise<void>((resolve) => {
              const t = setTimeout(resolve, backoffMs)
              signal.addEventListener("abort", () => { clearTimeout(t); resolve() }, { once: true })
            })
            if (signal.aborted) break
            continue
          }
          // Emergency auto-compaction on upstream context_length overflow instead of failing the run!
          const errMsg = streamError instanceof Error ? streamError.message : String(streamError)
          const isCtxOverflow =
            /context_length|context length|maximum context|too many tokens|prompt is too long|exceeds.*context|превыш.*контекст/i.test(
              errMsg
            )
          if (isCtxOverflow && emergencyCompactRetries < 2) {
            emergencyCompactRetries++
            this.publishStage(
              currentSession.userId,
              sessionId,
              runId,
              "compacting",
              "Превышен лимит контекста — экстренное сжатие и повтор..."
            )
            const emergency = await this.compactContext(auth, sessionId, {
              mode: "auto",
              force: true,
              signal,
            }).catch(() => null)
            if (emergency?.ok) {
              consecutiveCompactFailures = 0
              pinnedSystemPrompts.clear()
              cachedRunHistory = null
              lastReportedInputTokens = 0
              const refreshedSess = (await this.getSession(sessionId)) || currentSession
              const refreshedActive = await this.listActiveContextMessages(refreshedSess)
              const refreshedView = this.buildContextView(refreshedSess, refreshedActive.messages, {
                maxSeq: refreshedActive.maxSeq,
              })
              const refreshedSysPrompt = await this.buildStructuredSystemPrompt(
                auth,
                refreshedSess,
                activeStage,
                {
                  isLocalModel,
                }
              )
              pinnedSystemPrompts.set(promptCacheKey, refreshedSysPrompt)
              pinnedRuntimeReminder = null
              systemBlocks.splice(
                0,
                systemBlocks.length,
                { type: "text", text: refreshedSysPrompt.staticBlock, cacheControl: { type: "ephemeral", ttl: "1h" } },
                ...(refreshedSysPrompt.dynamicBlock
                  ? [{ type: "text" as const, text: refreshedSysPrompt.dynamicBlock, cacheControl: { type: "ephemeral" as const } }]
                  : [])
              )
              canonicalMessages.splice(
                0,
                canonicalMessages.length,
                {
                  role: "system",
                  content: refreshedSysPrompt.fullText,
                },
                ...(refreshedView.summaryText
                  ? [{ role: "system" as const, content: refreshedView.summaryText }]
                  : []),
                ...this.toCanonicalHistory(refreshedView.messages, { cacheStableToolResultChars: toolResultCharCap })
              )
              // Ensure we get a fresh stream retry even if overflow happened on the final attempt!
              if (streamAttempt >= maxStreamRetries) {
                streamAttempt = maxStreamRetries - 1
              }
              continue
            }
          }
          throw streamError
        } finally {
          clearTimeout(stallTimer)
        }
      }
      if (signal.aborted) break

      const toolCalls = Array.from(toolCallsByIdx.values()).filter((t) => t.name)

      // Silent empty-response / premature-cutoff guard: retry up to 3 consecutive times on THIS step
      // instead of silently ending the run mid-work when an upstream stream closes with 0 text & 0 tool calls!
      if (!textAcc.trim() && toolCalls.length === 0) {
        if (emptyRetries < 3) {
          emptyRetries++
          this.bus.publish({
            type: "session.delta_reset",
            userId: currentSession.userId,
            sessionId,
            payload: { runId, reason: "empty_response_retry" },
          })
          this.publishStage(
            currentSession.userId,
            sessionId,
            runId,
            "retrying",
            `${rolePrefix}Модель завершила шаг без ответа — повтор (${emptyRetries}/3)...`,
            [resolvedModel, lastRawFinishReason].filter(Boolean).join(" · ") || undefined,
            resolvedModel || undefined
          )
          pendingInternalNudges.push(
            "[System Notice] Your previous turn produced no visible response or tool calls (possible stream interruption). Continue executing the task or provide a concise final answer to the user."
          )
          continue
        }
        throw new Error(
          `Модель завершила генерацию без текста и вызовов инструментов после 3 попыток${lastRawFinishReason ? ` (${lastRawFinishReason})` : ""}. Попробуйте повторить запрос или сжать контекст.`
        )
      }
      // Reset per-step empty retry counter as soon as a step succeeds with visible output or tool calls
      emptyRetries = 0

      if (usage.inputTokens > 0) {
        lastReportedInputTokens = usage.inputTokens
      }
      const stepLatencyMs = Date.now() - stepStartedAt
      const accountCostCtx = accountId ? await this.router.getAccountCostContext(accountId) : null
      const accountCurrency = accountCostCtx?.accountCurrency || "USD"
      const stepResolvedCost = provider
        ? pricingRegistry.resolveRequestCost({
            modelId: resolvedModel,
            provider,
            authType: accountCostCtx?.authType,
            usage,
            accountCurrency,
            baseUrl: accountCostCtx?.baseUrl,
          })
        : { costUsd: 0, costNative: 0, costCurrency: "USD", costSource: "estimated" as const }
      const stepCostUsd = stepResolvedCost.costUsd

      const shouldAdvanceGraphStage =
        toolCalls.length === 0 &&
        isGraphOrch &&
        typeof activeStage?.graphStageIndex === "number" &&
        typeof activeStage?.graphTotalStages === "number" &&
        activeStage.graphStageIndex + 1 < activeStage.graphTotalStages

      const shouldContinueToWorkerAfterPlanner =
        !shouldAdvanceGraphStage &&
        !isGraphOrch &&
        toolCalls.length === 0 &&
        activeStage?.role === "planner" &&
        (orchResolved?.route.orchestrator.mode === "always_pipeline" || !isSimpleChat)

      const shouldRunReviewerPass =
        !shouldAdvanceGraphStage &&
        !isGraphOrch &&
        toolCalls.length === 0 &&
        !shouldContinueToWorkerAfterPlanner &&
        Boolean(activeStage?.hasReviewer) &&
        !reviewedOnce &&
        !inReviewerPhase &&
        toolStepsInRun > 0 &&
        activeStage?.role !== "reviewer" &&
        activeStage?.role !== "fast"

      const shouldAutoContinueLength =
        toolCalls.length === 0 &&
        lastFinishReason === "length" &&
        !shouldAdvanceGraphStage &&
        !shouldContinueToWorkerAfterPlanner &&
        !shouldRunReviewerPass &&
        lengthContinues < 2

      const isFinalStepOfRun =
        toolCalls.length === 0 &&
        !shouldAdvanceGraphStage &&
        !shouldContinueToWorkerAfterPlanner &&
        !shouldRunReviewerPass &&
        !shouldAutoContinueLength

      const finalTurnDiff = isFinalStepOfRun
        ? await this.computeTurnFileChanges(currentSession, turnCheckpointId)
        : null

      await this.appendMessage({
        sessionId,
        userId: currentSession.userId,
        role: "assistant",
        content: textAcc,
        thinking: thinkingAcc,
        toolCalls: toolCalls.length > 0 ? toolCalls : null,
        model: resolvedModel,
        accountId,
        usage: {
          ...usage,
          latencyMs: stepLatencyMs,
          finishReason: lastFinishReason,
          billingMode:
            stepResolvedCost.costSource === "subscription" ||
            (provider && isSubscriptionBilling(provider, { authType: accountCostCtx?.authType }))
              ? "subscription"
              : "per_token",
          ...(isFinalStepOfRun ? { turnDurationMs: Date.now() - runStartedAt } : {}),
          ...(finalTurnDiff ? { ...finalTurnDiff, checkpointId: turnCheckpointId } : {}),
          ...(shouldRunReviewerPass || shouldAdvanceGraphStage ? { internalDraft: true } : {}),
          ...(thinkingSignatureAcc ? { thinkingSignature: thinkingSignatureAcc } : {}),
          ...(activeStage
            ? {
                orchestratorRole: activeStage.role,
                orchestratorRoleLabel: activeStage.roleLabel,
              }
            : {}),
          costUsd: stepCostUsd,
          costNative: stepResolvedCost.costNative,
          costCurrency: stepResolvedCost.costCurrency,
          costSource: stepResolvedCost.costSource,
          provider: provider || undefined,
          accountLabel: accountLabel || undefined,
          proxyName: proxyName || undefined,
        },
      })

      this.maybePublishContextStatus(auth, sessionId)

      if (shouldAdvanceGraphStage) {
        const fromLabel = activeStage?.roleLabel || `Stage ${graphStageIndex + 1}`
        const toLabel = activeStage?.nextGraphStageLabel || `Stage ${graphStageIndex + 2}`
        graphStageIndex++
        this.bus.publish({
          type: "session.delta_reset",
          userId: currentSession.userId,
          sessionId,
          payload: { runId, reason: "graph_stage_handoff" },
        })
        pendingInternalNudges.push(
          `[Handoff: ${fromLabel} → ${toLabel}] Continue from the previous block's output according to your assigned block instructions.`
        )
        continue
      }

      if (shouldContinueToWorkerAfterPlanner) {
        plannerSteps = 4 // exit planner stage cleanly so next step enters worker
        forceRole = "worker"
        pendingInternalNudges.push(
          "[Handoff: Planner → Worker] Now execute the plan step by step using tools, verify your changes, and report the final result."
        )
        continue
      }

      if (shouldRunReviewerPass) {
        reviewedOnce = true
        inReviewerPhase = true
        this.bus.publish({
          type: "session.delta_reset",
          userId: currentSession.userId,
          sessionId,
          payload: { runId, reason: "reviewer_handoff" },
        })
        pendingInternalNudges.push(
          "[Handoff: Worker → Reviewer] Critically verify the work completed in this turn (correctness, edge cases, missed requirements, typechecks/tests). Use tools to inspect or fix any real issues, update the plan if needed, then write the single concise final answer for the user."
        )
        continue
      }

      if (shouldAutoContinueLength) {
        lengthContinues++
        pendingInternalNudges.push(
          "[System Notice] Your previous message was cut off by max output tokens (finish_reason=length). Continue directly from where it ended without repeating earlier text."
        )
        continue
      }

      if (toolCalls.length === 0) {
        inReviewerPhase = false
        finishedNaturally = true
        break
      }

      toolStepsInRun += toolCalls.length

      // Parse tool arguments safely with deterministic repairs (fences, double-encoded JSON, raw newlines, trailing commas)
      // — never silently execute with `{}` on malformed/truncated JSON!
      const parsedCalls = toolCalls.map((tc) => {
        const res = parseToolArgumentsSafely(tc.name, tc.arguments)
        if (res.ok) {
          return { tc, args: res.args, parseError: null as string | null }
        }
        return { tc, args: {} as Record<string, unknown>, parseError: res.error }
      })

      // Segmented parallel execution: consecutive read-only calls run in parallel via Promise.all,
      // while mutating / approval-gated calls execute sequentially in exact order as barriers.
      const permMode = (currentSession.metadata?.permissionMode as PcPermissionMode | undefined) || "ask_always"

      type ParsedCallItem = (typeof parsedCalls)[number]
      const segments: Array<{ parallel: boolean; items: ParsedCallItem[] }> = []
      for (const item of parsedCalls) {
        const canPar = !item.parseError && this.isParallelSafeTool(item.tc.name, permMode)
        const lastSeg = segments[segments.length - 1]
        if (canPar && lastSeg && lastSeg.parallel) {
          lastSeg.items.push(item)
        } else {
          segments.push({ parallel: canPar, items: [item] })
        }
      }

      const runOneTool = async (item: ParsedCallItem): Promise<{ tc: CanonicalToolCall; toolResult: unknown; hadError: boolean }> => {
        const { tc, args, parseError } = item
        this.bus.publish({
          type: "session.tool_call",
          userId: currentSession.userId,
          sessionId,
          payload: { runId, toolCallId: tc.id, name: tc.name, args },
        })

        let toolResult: unknown
        let hadError = false
        if (parseError) {
          toolResult = { ok: false, error: parseError }
          hadError = true
        } else {
          if (!checkpointEnsuredForTurn && !this.isParallelSafeTool(tc.name, permMode)) {
            await this.ensureTurnCheckpointReady(currentSession, turnCheckpointId)
            checkpointEnsuredForTurn = true
          }
          // PreToolUse plugin hooks
          let blockedReason: string | null = null
          if (activePlugins.some((p) => p.hooks && p.hooks.length > 0)) {
            const preHook = await executePluginHooks(activePlugins, {
              event: "PreToolUse",
              sessionId,
              workspaceDir: currentSession.sandboxPath,
              strictIsolation: settings.sandboxStrictIsolation !== false,
              toolName: tc.name,
              toolArgs: args,
              signal,
            }).catch(() => ({ blocked: false, reason: undefined, feedback: [] as string[] }))
            if (preHook.blocked) {
              blockedReason = preHook.reason || "Blocked by PreToolUse plugin hook"
            }
          }

          if (blockedReason) {
            toolResult = { ok: false, blockedByHook: true, error: blockedReason }
            hadError = true
          } else {
            try {
              toolResult = await this.executeToolCall(
                auth,
                currentSession,
                runId,
                tc.id,
                tc.name,
                args,
                signal,
                {
                  activePlugins,
                  mcpLookup: mcpDiscovered.lookup,
                  appliedGlobRuleIds,
                  parentModel: resolvedModel || currentSession.model,
                }
              )
              if (
                toolResult &&
                typeof toolResult === "object" &&
                ((toolResult as { ok?: boolean }).ok === false ||
                  (toolResult as { exitCode?: number }).exitCode === 126)
              ) {
                hadError = true
              }
            } catch (err) {
              toolResult = { ok: false, error: err instanceof Error ? err.message : String(err) }
              hadError = true
            }

            // PostToolUse plugin hooks
            if (activePlugins.some((p) => p.hooks && p.hooks.length > 0)) {
              const postHook = await executePluginHooks(activePlugins, {
                event: "PostToolUse",
                sessionId,
                workspaceDir: currentSession.sandboxPath,
                strictIsolation: settings.sandboxStrictIsolation !== false,
                toolName: tc.name,
                toolArgs: args,
                toolResult,
                signal,
              }).catch(() => ({ blocked: false, feedback: [] as string[] }))
              if (postHook.feedback.length > 0 && toolResult && typeof toolResult === "object") {
                toolResult = { ...(toolResult as Record<string, unknown>), hookFeedback: postHook.feedback }
              }
            }
          }
        }

        // Cap live WebSocket `session.tool_result` preview payload while preserving lightweight inline
        // image previews (<= 650 KB) so the UI immediately renders what the model sees!
        const liveResultPreview = (() => {
          const MAX_LIVE_RESULT_CHARS = 24_000
          const MAX_LIVE_IMAGE_DATAURL_CHARS = 900_000 // ~650 KB raw image
          const sanitizeMediaObj = (raw: unknown): Record<string, unknown> => {
            const m = (raw && typeof raw === "object" ? raw : {}) as { mimeType?: string; dataUrl?: string }
            const mime = String(m.mimeType || "media")
            if (
              mime.startsWith("image/") &&
              typeof m.dataUrl === "string" &&
              m.dataUrl.startsWith("data:image/") &&
              m.dataUrl.length <= MAX_LIVE_IMAGE_DATAURL_CHARS
            ) {
              return { mimeType: mime, dataUrl: m.dataUrl, inline: true }
            }
            return { mimeType: mime, inline: true }
          }
          if (typeof toolResult === "string") {
            return toolResult.length > MAX_LIVE_RESULT_CHARS
              ? `${toolResult.slice(0, MAX_LIVE_RESULT_CHARS)}\n… [truncated live preview; full output persisted]`
              : toolResult
          }
          try {
            let previewObj: unknown = toolResult
            let hasKeptInlineImage = false
            if (toolResult && typeof toolResult === "object" && !Array.isArray(toolResult)) {
              const copy = { ...(toolResult as Record<string, unknown>) }
              if (copy.media && typeof copy.media === "object") {
                const sm = sanitizeMediaObj(copy.media)
                if (typeof sm.dataUrl === "string") hasKeptInlineImage = true
                copy.media = sm
              }
              if (copy.data && typeof copy.data === "object" && !Array.isArray(copy.data)) {
                const dCopy = { ...(copy.data as Record<string, unknown>) }
                if (dCopy.media && typeof dCopy.media === "object") {
                  const sm = sanitizeMediaObj(dCopy.media)
                  if (typeof sm.dataUrl === "string") hasKeptInlineImage = true
                  dCopy.media = sm
                }
                copy.data = dCopy
              }
              previewObj = copy
            }
            const serialized = JSON.stringify(previewObj)
            const cap = hasKeptInlineImage ? MAX_LIVE_IMAGE_DATAURL_CHARS + MAX_LIVE_RESULT_CHARS : MAX_LIVE_RESULT_CHARS
            if (serialized && serialized.length > cap) {
              return `${serialized.slice(0, MAX_LIVE_RESULT_CHARS)}…`
            }
            return previewObj
          } catch {
            // fall through
          }
          return toolResult
        })()

        this.bus.publish({
          type: "session.tool_result",
          userId: currentSession.userId,
          sessionId,
          payload: { runId, toolCallId: tc.id, name: tc.name, result: liveResultPreview, isError: hadError },
        })
        return { tc, toolResult, hadError }
      }

      const MAX_PARALLEL_TOOLS = 3
      let stepAllErrored = true
      for (const seg of segments) {
        if (signal.aborted) break
        if (seg.parallel && seg.items.length > 1) {
          // Bounded parallel worker pool (max 3 concurrent read-only tools) + progressive in-order
          // persistence so results stream cleanly without firing 5–10 tools in a chaotic 1s burst!
          const totalInSeg = seg.items.length
          const resultsByIdx = new Array<{ tc: CanonicalToolCall; toolResult: unknown; hadError: boolean } | undefined>(
            totalInSeg
          )
          let nextStartIdx = 0
          let nextPersistIdx = 0
          let completedCount = 0
          let persistChain = Promise.resolve()

          const flushReadyPersists = () => {
            persistChain = persistChain.then(async () => {
              while (nextPersistIdx < totalInSeg && resultsByIdx[nextPersistIdx]) {
                const entry = resultsByIdx[nextPersistIdx]!
                nextPersistIdx++
                if (!entry.hadError) stepAllErrored = false
                await this.appendMessage({
                  sessionId,
                  userId: currentSession.userId,
                  role: "tool",
                  content:
                    typeof entry.toolResult === "string"
                      ? entry.toolResult
                      : JSON.stringify(entry.toolResult),
                  toolCallId: entry.tc.id,
                  toolName: entry.tc.name,
                })
              }
            })
          }

          const worker = async () => {
            while (!signal.aborted) {
              const idx = nextStartIdx++
              if (idx >= totalInSeg) break
              const item = seg.items[idx]
              const toolStage = describeToolStage(item.tc.name, item.args)
              this.publishStage(
                currentSession.userId,
                sessionId,
                runId,
                "tool_running",
                totalInSeg > 1
                  ? `${toolStage.label} (${completedCount + 1}/${totalInSeg})`
                  : toolStage.label,
                toolStage.detail
              )
              const res = await runOneTool(item)
              resultsByIdx[idx] = res
              completedCount++
              flushReadyPersists()
            }
          }

          const workerCount = Math.min(MAX_PARALLEL_TOOLS, totalInSeg)
          await Promise.all(Array.from({ length: workerCount }, () => worker()))
          await persistChain
        } else {
          for (const item of seg.items) {
            if (signal.aborted) break
            const toolStage = describeToolStage(item.tc.name, item.args)
            this.publishStage(
              currentSession.userId,
              sessionId,
              runId,
              "tool_running",
              toolStage.label,
              toolStage.detail
            )
            const { tc, toolResult, hadError } = await runOneTool(item)
            if (!hadError) stepAllErrored = false
            await this.appendMessage({
              sessionId,
              userId: currentSession.userId,
              role: "tool",
              content: typeof toolResult === "string" ? toolResult : JSON.stringify(toolResult),
              toolCallId: tc.id,
              toolName: tc.name,
            })
          }
        }
      }

      this.maybePublishContextStatus(auth, sessionId).catch(() => {})
      this.publishStage(
        currentSession.userId,
        sessionId,
        runId,
        "processing_tool",
        "Обработка результатов..."
      )

      // Doom-loop & repeated-failure circuit breaker
      if (stepAllErrored) consecutiveToolErrors++
      else consecutiveToolErrors = 0

      for (const item of parsedCalls) {
        const sig = `${item.tc.name}:${JSON.stringify(item.args).slice(0, 200)}`
        recentCallSignatures.push(sig)
      }
      if (recentCallSignatures.length > 12) {
        recentCallSignatures.splice(0, recentCallSignatures.length - 12)
      }
      const latestSig = recentCallSignatures[recentCallSignatures.length - 1]
      const repeatCount = latestSig ? recentCallSignatures.filter((s) => s === latestSig).length : 0

      if (repeatCount >= 3 || consecutiveToolErrors >= 3) {
        doomLoopNudges++
        if (doomLoopNudges >= 3) {
          const stopNote =
            "Обнаружен повторяющийся цикл ошибок при выполнении инструментов — останавливаю попытки, чтобы не тратить квоту. Уточните задачу или исправьте блокер."
          const stopTurnDiff = await this.computeTurnFileChanges(currentSession, turnCheckpointId)
          await this.appendMessage({
            sessionId,
            userId: currentSession.userId,
            role: "assistant",
            content: stopNote,
            model: resolvedModel,
            usage: {
              turnDurationMs: Date.now() - runStartedAt,
              ...(stopTurnDiff ? { ...stopTurnDiff, checkpointId: turnCheckpointId } : {}),
            },
          })
          this.bus.publish({
            type: "session.delta",
            userId: currentSession.userId,
            sessionId,
            payload: { runId, delta: stopNote },
          })
          finishedNaturally = true
          break
        }
        consecutiveToolErrors = 0
        recentCallSignatures.length = 0
        pendingInternalNudges.push(
          "[System Circuit Breaker] You repeated identical tool calls or hit multiple consecutive tool failures. Stop repeating the same call — inspect the exact error/file range, switch strategy, or report the blocker clearly to the user."
        )
      }
    }

    // Fire SessionStop plugin hooks (best-effort)
    if (activePlugins.some((p) => p.hooks && p.hooks.length > 0)) {
      await executePluginHooks(activePlugins, {
        event: "SessionStop",
        sessionId,
        workspaceDir: session.sandboxPath,
        strictIsolation: settings.sandboxStrictIsolation !== false,
      }).catch(() => {})
    }

    await this.finalizeRunAndDrainQueue(auth, session, runId, signal, runStartedAt, finishedNaturally)
  }

  private async executeToolCall(
    auth: AuthContext,
    session: SessionRecord,
    runId: string,
    toolCallId: string,
    name: string,
    args: Record<string, unknown>,
    signal?: AbortSignal,
    runCtx?: {
      activePlugins?: InstalledPlugin[]
      mcpLookup?: Map<string, Parameters<PluginMcpRuntime["invokeTool"]>[0]>
      appliedGlobRuleIds?: Set<string>
      isSubagent?: boolean
      parentModel?: string
      subagentId?: string
      subagentName?: string
      subagentRole?: string
    }
  ): Promise<unknown> {
    const collectGlobRules = (touchedPath: string): string[] => {
      if (!this.plugins || !runCtx?.activePlugins?.length || !touchedPath) return []
      const hits = this.plugins.matchGlobRulesForFile(runCtx.activePlugins, touchedPath)
      const fresh: string[] = []
      for (const h of hits) {
        const key = `${h.pluginName}:${h.rule.id}`
        if (runCtx.appliedGlobRuleIds?.has(key)) continue
        runCtx.appliedGlobRuleIds?.add(key)
        fresh.push(`[${h.pluginName} / ${h.rule.title}]: ${h.rule.content.trim()}`)
      }
      return fresh
    }

    // 0a. Session metadata tools (AI can rename default 'Сессия №N' to a meaningful title)
    if (name === "session_git_repos") {
      if (!this.sessionGit) {
        return { ok: false, error: "Session Git manager is not available" }
      }
      const repos = await this.sessionGit.listRepos(session, auth)
      return { ok: true, count: repos.length, repos }
    }
    if (name === "session_git_attach") {
      if (!this.sessionGit) {
        return { ok: false, error: "Session Git manager is not available" }
      }
      const urls = Array.isArray(args.urls) ? args.urls.map((u) => String(u || "")).filter(Boolean) : undefined
      const url = typeof args.url === "string" ? args.url : undefined
      const localPath = typeof args.local_path === "string" ? args.local_path : undefined
      const mountPath = typeof args.mount_path === "string" ? args.mount_path : undefined
      const branch = typeof args.branch === "string" ? args.branch : undefined
      const res = await this.sessionGit.attachMultipleRepos(session, auth, {
        urls,
        url,
        localPath,
        mountPath,
        branch,
      })
      return { ok: true, attached: res.attachedRepos, totalRepos: res.repos.length, repos: res.repos }
    }

    if (name === "session_set_title") {
      const nextTitle = String(args.title || "").replace(/\s+/g, " ").trim().slice(0, 64)
      if (!nextTitle) return { ok: false, error: "title is required" }
      const updated = await this.updateSession(session.id, { title: nextTitle })
      return { ok: Boolean(updated), title: updated?.title || nextTitle }
    }

    // 0a-cross. Cross-session collaboration tools (list, read, create, send_message — strictly NO delete!)
    if (
      name === "sessions_list" ||
      name === "sessions_read" ||
      name === "sessions_create" ||
      name === "sessions_send_message"
    ) {
      return await this.executeCrossSessionTool(auth, session, runId, name, args, signal)
    }

    // 0a2. Live Execution Plan Tracker (stored in session.metadata.plan + mirrored to temp/PLAN.md + WS event)
    if (name === "session_update_plan") {
      const rawSteps = Array.isArray(args.steps) ? args.steps : []
      const validStatuses = new Set<SessionPlanStepStatus>([
        "pending",
        "in_progress",
        "done",
        "failed",
        "skipped",
      ])
      const steps: SessionPlanStep[] = rawSteps
        .slice(0, 20)
        .map((item, idx) => {
          const obj = item && typeof item === "object" ? (item as Record<string, unknown>) : {}
          const title = String(obj.title || "").replace(/\s+/g, " ").trim().slice(0, 140)
          const stRaw = String(obj.status || "pending") as SessionPlanStepStatus
          const status: SessionPlanStepStatus = validStatuses.has(stRaw) ? stRaw : "pending"
          const detail =
            typeof obj.detail === "string" && obj.detail.trim()
              ? obj.detail.replace(/\s+/g, " ").trim().slice(0, 220)
              : undefined
          const id =
            typeof obj.id === "string" && obj.id.trim() ? obj.id.trim().slice(0, 32) : String(idx + 1)
          return { id, title, status, ...(detail ? { detail } : {}) }
        })
        .filter((s) => s.title.length > 0)

      if (steps.length === 0) {
        return { ok: false, error: "At least one plan step with a non-empty title is required" }
      }

      const existingPlan = this.extractSessionPlan(session)
      const planTitle =
        typeof args.title === "string" && args.title.trim()
          ? args.title.replace(/\s+/g, " ").trim().slice(0, 90)
          : existingPlan?.title || "План выполнения"

      const plan: SessionPlan = {
        title: planTitle,
        steps,
        updatedAt: new Date().toISOString(),
      }

      await this.patchSessionMetadata(session.id, { plan })
      try {
        await this.writeTempFileMirrored(session, "PLAN.md", this.formatPlanMarkdown(plan))
      } catch {
        // non-fatal if temp mirror is unavailable
      }
      this.bus.publish({
        type: "session.plan",
        userId: session.userId,
        sessionId: session.id,
        payload: { plan },
      })
      return {
        ok: true,
        plan,
        completed: steps.filter((s) => s.status === "done").length,
        total: steps.length,
      }
    }

    // 0a3. Interactive Agent Questionnaire (pauses execution cleanly until the user picks choices)
    if (name === "session_ask_user") {
      const rawQuestions = Array.isArray(args.questions) ? args.questions : []
      const questions: AgentQuestionItem[] = rawQuestions
        .slice(0, 6)
        .map((q, qIdx) => {
          const obj = q && typeof q === "object" ? (q as Record<string, unknown>) : {}
          const text = String(obj.question || "").replace(/\s+/g, " ").trim().slice(0, 280)
          const rawOpts = Array.isArray(obj.options) ? obj.options : []
          const options = rawOpts
            .slice(0, 8)
            .map((o) => {
              if (typeof o === "string") return { label: o.trim().slice(0, 120) }
              const oo = o && typeof o === "object" ? (o as Record<string, unknown>) : {}
              const label = String(oo.label || "").trim().slice(0, 120)
              const description =
                typeof oo.description === "string" && oo.description.trim()
                  ? oo.description.trim().slice(0, 200)
                  : undefined
              return { label, ...(description ? { description } : {}) }
            })
            .filter((o) => o.label.length > 0)
          const id =
            typeof obj.id === "string" && obj.id.trim()
              ? obj.id.trim().slice(0, 40)
              : `q${qIdx + 1}`
          return {
            id,
            question: text,
            options,
            multiSelect: Boolean(obj.multiSelect),
            allowCustom: obj.allowCustom !== false,
          }
        })
        .filter((q) => q.question.length > 0 && q.options.length > 0)

      if (questions.length === 0) {
        return { ok: false, error: "At least one question with selectable options is required" }
      }

      const promptObj: AgentQuestionPrompt = {
        id: generateId("ask"),
        sessionId: session.id,
        runId,
        toolCallId,
        title:
          typeof args.title === "string" && args.title.trim()
            ? args.title.trim().slice(0, 100)
            : "Уточнение перед выполнением",
        questions,
        createdAt: new Date().toISOString(),
      }

      // Cancel any stale pending question for this session
      const prevPending = this.pendingQuestions.get(session.id)
      if (prevPending) {
        this.pendingQuestions.delete(session.id)
        try {
          prevPending.resolve({ answers: {}, cancelled: true })
        } catch {
          // ignore
        }
      }

      await this.setSessionStatus(session.id, session.userId, "awaiting_user_input", runId)
      this.publishStage(
        session.userId,
        session.id,
        runId,
        "awaiting_user_input",
        "Ожидание ответа пользователя...",
        promptObj.title
      )
      this.bus.publish({
        type: "session.question",
        userId: session.userId,
        sessionId: session.id,
        payload: { question: promptObj },
      })

      try {
        const answer = await new Promise<AgentQuestionAnswer>((resolve) => {
          const onAbort = () => {
            if (this.pendingQuestions.get(session.id)?.prompt.id === promptObj.id) {
              this.pendingQuestions.delete(session.id)
              resolve({ answers: {}, cancelled: true })
            }
          }
          if (signal?.aborted) {
            onAbort()
            return
          }
          signal?.addEventListener("abort", onAbort, { once: true })
          this.pendingQuestions.set(session.id, {
            prompt: promptObj,
            resolve: (ans) => {
              signal?.removeEventListener("abort", onAbort)
              resolve(ans)
            },
          })
        })

        if (answer.cancelled) {
          return { ok: false, cancelled: true, message: "Пользователь отменил или пропустил опрос." }
        }
        return {
          ok: true,
          questionId: promptObj.id,
          answers: answer.answers || {},
          customText: answer.customText || {},
        }
      } finally {
        if (this.isRunActive(session.id, runId) && !signal?.aborted) {
          await this.setSessionStatus(session.id, session.userId, "running", runId)
        }
      }
    }

    // 0b. Smart Followg / Ignoreg Sync Tools (directory indexing + .ignoreg management)
    if (name === "followg_project_inspect") {
      const res = await this.inspectProjectOnPc(session, {
        subPath: typeof args.path === "string" ? args.path : ".",
        maxDepth: typeof args.max_depth === "number" ? args.max_depth : 4,
      })
      return {
        ok: res.ok,
        error: res.error,
        rootPath: res.rootPath,
        totalFiles: res.files.length,
        ignoredCount: res.ignoredCount,
        truncated: res.truncated,
        dirs: res.dirs.slice(0, 50),
        sampleFiles: res.files.slice(0, 60).map((f) => ({ path: f.relPath, size: f.size })),
      }
    }
    if (name === "followg_sync_paths") {
      const paths = Array.isArray(args.paths) ? args.paths.map(String) : []
      const maxFiles = typeof args.max_files === "number" ? args.max_files : 80
      return await this.syncPathsIntoFollowg(session, paths, { maxFiles })
    }
    if (name === "followg_ignore_add") {
      const patterns = Array.isArray(args.patterns) ? args.patterns.map(String) : []
      const prune = args.prune_followg !== false
      return await this.addIgnorePatterns(session, patterns, prune)
    }

    // 0b2. Plugin Skill On-Demand Loader (Vanilla native Lessgravity skills)
    if (name === "skill_load") {
      if (!this.plugins) return { ok: false, error: "Plugin manager not initialized" }
      const skillName = String(args.skill || "").trim()
      return await this.plugins.loadSkillContent(auth, skillName)
    }

    // 0b3. Public Web Research Tools (SSRF-protected)
    if (name === "web_search") {
      return await webSearchQuery(String(args.query || ""), {
        maxResults: typeof args.max_results === "number" ? args.max_results : 6,
        signal,
      })
    }
    if (name === "web_fetch") {
      try {
        return await webFetchUrl(String(args.url || ""), {
          maxChars: typeof args.max_chars === "number" ? args.max_chars : 14_000,
          signal,
        })
      } catch (err) {
        return { ok: false, error: err instanceof Error ? err.message : String(err) }
      }
    }

    // 0b4. Dynamic Model-Created Subagents + Isolated Delegation (depth-capped at 1)
    if (name === "subagent_create") {
      if (runCtx?.isSubagent) {
        return { ok: false, error: "Subagents cannot create nested subagents (max depth = 1)." }
      }
      const settings = this.database.getSettings()
      if (!settings.subagentsEnabled) {
        return { ok: false, error: "Сабагенты отключены администратором в настройках сервера." }
      }
      const rawName = String(args.name || "").trim()
      const role = String(args.role || rawName).trim()
      const systemPrompt = String(args.system_prompt || "").trim()
      if (!rawName || !systemPrompt) {
        return { ok: false, error: "Both 'name' and 'system_prompt' are required." }
      }
      const slug = rawName
        .toLowerCase()
        .replace(/[^a-z0-9._-]+/g, "-")
        .replace(/^-+|-+$/g, "")
        .slice(0, 48) || generateId("sub")
      const rawPreset = String(args.tool_preset || "research").toLowerCase()
      const toolPreset: SubagentToolPreset = (
        ["read_only", "research", "coding", "full"].includes(rawPreset) ? rawPreset : "research"
      ) as SubagentToolPreset
      const effortRaw = typeof args.effort === "string" ? args.effort.trim().toLowerCase() : ""
      const effort = (
        ["minimal", "low", "medium", "high", "xhigh", "max"].includes(effortRaw) ? effortRaw : ""
      ) as EffortLevel | ""
      const created: CustomSubagentDef = {
        id: generateId("sa"),
        name: slug,
        role: role.slice(0, 80),
        description: typeof args.description === "string" ? args.description.trim().slice(0, 300) : "",
        systemPrompt: systemPrompt.slice(0, 8000),
        ...(typeof args.model === "string" && args.model.trim() ? { model: args.model.trim().slice(0, 140) } : {}),
        ...(effort ? { effort } : {}),
        toolPreset,
        ...(Array.isArray(args.allowed_tools)
          ? { allowedTools: args.allowed_tools.map(String).map((s) => s.trim()).filter(Boolean).slice(0, 40) }
          : {}),
        maxSteps:
          typeof args.max_steps === "number" && Number.isFinite(args.max_steps) && args.max_steps > 0
            ? Math.round(args.max_steps)
            : 0,
        createdAt: new Date().toISOString(),
      }
      const latestSess = (await this.getSession(session.id)) || session
      const existingList = this.extractCustomSubagents(latestSess)
      const nextList = [
        ...existingList.filter((s) => s.name.toLowerCase() !== slug.toLowerCase()),
        created,
      ].slice(-16)
      await this.patchSessionMetadata(session.id, { customSubagents: nextList })
      this.bus.publish({
        type: "session.updated",
        userId: session.userId,
        sessionId: session.id,
        payload: { action: "subagent_created", subagent: created },
      })
      return {
        ok: true,
        subagent: created,
        totalCustomSubagents: nextList.length,
        hint: `Invoke this subagent via agent_delegate(agent_name="${created.name}", task="...") or agent_delegate_parallel.`,
      }
    }

    if (name === "subagent_list") {
      const latestSess = (await this.getSession(session.id)) || session
      const custom = this.extractCustomSubagents(latestSess)
      const pluginAgents = (runCtx?.activePlugins || [])
        .filter((p) => p.enabled)
        .flatMap((p) =>
          p.agents.map((a) => ({
            ref: `${p.slug}:${a.id}`,
            name: a.name,
            plugin: p.name,
            description: a.description,
            model: a.model || null,
          }))
        )
      const subagentStorageDir = this.sandbox.getSessionPersonalTempDir(latestSess.id)
      const availableModels = await this.getCompactAvailableModelsForSubagents(auth).catch(() => [])
      const runs = this.subagentHub.listRuns(session.id, subagentStorageDir)
      return {
        ok: true,
        parentModel: runCtx?.parentModel || latestSess.model,
        availableModels,
        runs,
        customSubagents: custom,
        pluginSubagents: pluginAgents,
      }
    }

    if (name === "subagent_read_chat") {
      const target = String(args.subagent_id || args.agent_name || args.name || "").trim()
      if (!target) {
        return { ok: false, error: "subagent_id (or agent name) is required." }
      }
      const subagentStorageDir = this.sandbox.getSessionPersonalTempDir(session.id)
      return this.subagentHub.readChat(session.id, target, {
        lastMessages: typeof args.last_messages === "number" ? args.last_messages : undefined,
        offset: typeof args.offset === "number" ? args.offset : undefined,
        includeToolOutputs: args.include_tool_outputs !== false,
        storageDir: subagentStorageDir,
      })
    }

    if (name === "subagent_send_message") {
      const to = String(args.to || "").trim()
      const message = String(args.message || "").trim()
      if (!to || !message) {
        return { ok: false, error: "Both 'to' and 'message' are required." }
      }
      const fromId = runCtx?.subagentId || "parent"
      const fromName = runCtx?.subagentName || "coordinator"
      const fromRole = runCtx?.subagentRole || "Parent Agent"
      const subagentStorageDir = this.sandbox.getSessionPersonalTempDir(session.id)
      const sent = this.subagentHub.sendMessage(
        {
          sessionId: session.id,
          fromId,
          fromName,
          fromRole,
          to,
          message,
        },
        subagentStorageDir
      )
      if (!sent.ok || !sent.deliveredMessage) {
        return sent
      }
      this.bus.publish({
        type: "session.subagent",
        userId: session.userId,
        sessionId: session.id,
        payload: {
          runId,
          subagentId: fromId,
          agent: fromName,
          role: fromRole,
          status: "message",
          to: sent.deliveredMessage.to,
          messagePreview: sent.deliveredMessage.message.slice(0, 220),
          peerMessage: sent.deliveredMessage,
        },
      })
      const waitSec =
        typeof args.wait_for_reply_sec === "number" && Number.isFinite(args.wait_for_reply_sec)
          ? Math.max(0, Math.min(15, args.wait_for_reply_sec))
          : 0
      let reply = null
      if (waitSec > 0) {
        reply = await this.subagentHub.waitForReply(
          session.id,
          fromId,
          fromName,
          sent.deliveredMessage.to,
          waitSec * 1000,
          signal
        )
      }
      return {
        ok: true,
        messageId: sent.deliveredMessage.id,
        from: fromName,
        to: sent.deliveredMessage.to,
        target: sent.resolvedTarget,
        ...(reply
          ? {
              reply: {
                fromId: reply.fromId,
                fromName: reply.fromName,
                fromRole: reply.fromRole,
                message: reply.message,
                timestamp: reply.timestamp,
              },
            }
          : waitSec > 0
            ? { reply: null, note: `No reply received within ${waitSec}s; message remains queued in peer inbox.` }
            : {}),
      }
    }

    if (name === "subagent_read_messages") {
      const readerId = runCtx?.subagentId || "parent"
      const subagentStorageDir = this.sandbox.getSessionPersonalTempDir(session.id)
      const msgs = this.subagentHub.readMessages(session.id, readerId, {
        readerName: runCtx?.subagentName || "coordinator",
        onlyUnread: Boolean(args.only_unread),
        limit: typeof args.limit === "number" ? args.limit : 25,
        storageDir: subagentStorageDir,
      })
      return {
        ok: true,
        count: msgs.length,
        messages: msgs.map((m) => ({
          id: m.id,
          fromId: m.fromId,
          fromName: m.fromName,
          fromRole: m.fromRole,
          to: m.to,
          message: m.message,
          timestamp: m.timestamp,
        })),
      }
    }

    if (name === "agent_delegate") {
      if (runCtx?.isSubagent) {
        return { ok: false, error: "Nested subagent delegation is disabled (max depth = 1)." }
      }
      const settings = this.database.getSettings()
      if (!settings.subagentsEnabled) {
        return { ok: false, error: "Сабагенты отключены администратором в настройках сервера." }
      }
      const rawPreset = typeof args.tool_preset === "string" ? args.tool_preset.toLowerCase() : undefined
      const toolPreset =
        rawPreset && ["read_only", "research", "coding", "full"].includes(rawPreset)
          ? (rawPreset as SubagentToolPreset)
          : undefined
      return await this.runDelegatedSubagent(auth, session, runId, {
        task: String(args.task || ""),
        agentName: typeof args.agent_name === "string" ? args.agent_name : undefined,
        role: typeof args.role === "string" ? args.role : undefined,
        systemPrompt: typeof args.system_prompt === "string" ? args.system_prompt : undefined,
        model: typeof args.model === "string" ? args.model : undefined,
        parentModel: runCtx?.parentModel || session.model,
        effort: typeof args.effort === "string" ? (args.effort as EffortLevel) : undefined,
        toolPreset,
        allowedTools: Array.isArray(args.allowed_tools) ? args.allowed_tools.map(String) : undefined,
        readonly: toolPreset ? toolPreset === "read_only" || toolPreset === "research" : args.readonly !== false,
        contextFiles: Array.isArray(args.context_files) ? args.context_files.map(String) : undefined,
        maxSteps: typeof args.max_steps === "number" && args.max_steps > 0 ? args.max_steps : undefined,
        activePlugins: runCtx?.activePlugins || [],
        signal,
      })
    }

    if (name === "agent_delegate_parallel") {
      if (runCtx?.isSubagent) {
        return { ok: false, error: "Nested subagent delegation is disabled (max depth = 1)." }
      }
      const settings = this.database.getSettings()
      if (!settings.subagentsEnabled) {
        return { ok: false, error: "Сабагенты отключены администратором в настройках сервера." }
      }
      const rawTasks = Array.isArray(args.tasks) ? (args.tasks as Array<Record<string, unknown>>) : []
      if (rawTasks.length === 0) {
        return { ok: false, error: "tasks array with at least 1 subagent task object is required." }
      }
      const rawMax = settings.maxSubagentsPerTurn
      const maxPerTurn =
        typeof rawMax === "number" && Number.isFinite(rawMax)
          ? Math.max(0, Math.round(rawMax))
          : 5
      const sliced = maxPerTurn > 0 ? rawTasks.slice(0, maxPerTurn) : rawTasks
      const parentModel = runCtx?.parentModel || session.model
      // Pre-assign stable subagent IDs & roster so all parallel teammates know each other immediately!
      const prepared = sliced.map((item, idx) => {
        const subagentId = generateId("srun")
        const rawPreset = typeof item.tool_preset === "string" ? item.tool_preset.toLowerCase() : undefined
        const toolPreset =
          rawPreset && ["read_only", "research", "coding", "full"].includes(rawPreset)
            ? (rawPreset as SubagentToolPreset)
            : undefined
        const role = typeof item.role === "string" && item.role.trim() ? item.role.trim() : `Subagent #${idx + 1}`
        const agentName =
          typeof item.agent_name === "string" && item.agent_name.trim()
            ? item.agent_name.trim()
            : role.toLowerCase().replace(/[^a-z0-9-]+/g, "-") || `subagent-${idx + 1}`
        return { item, idx, subagentId, toolPreset, role, agentName }
      })
      const peerRoster = prepared.map((p) => ({
        subagentId: p.subagentId,
        name: p.agentName,
        role: p.role,
        taskPreview: String(p.item.task || "").trim().slice(0, 140),
      }))
      const results = await Promise.all(
        prepared.map((p) =>
          this.runDelegatedSubagent(auth, session, runId, {
            subagentId: p.subagentId,
            task: String(p.item.task || ""),
            agentName: typeof p.item.agent_name === "string" ? p.item.agent_name : undefined,
            role: p.role,
            systemPrompt: typeof p.item.system_prompt === "string" ? p.item.system_prompt : undefined,
            model: typeof p.item.model === "string" ? p.item.model : undefined,
            parentModel,
            effort: typeof p.item.effort === "string" ? (p.item.effort as EffortLevel) : undefined,
            toolPreset: p.toolPreset,
            allowedTools: Array.isArray(p.item.allowed_tools) ? p.item.allowed_tools.map(String) : undefined,
            readonly: p.toolPreset
              ? p.toolPreset === "read_only" || p.toolPreset === "research"
              : p.item.readonly !== false,
            contextFiles: Array.isArray(p.item.context_files) ? p.item.context_files.map(String) : undefined,
            maxSteps: typeof p.item.max_steps === "number" && p.item.max_steps > 0 ? p.item.max_steps : undefined,
            activePlugins: runCtx?.activePlugins || [],
            peerRoster,
            signal,
          })
        )
      )
      return {
        ok: results.every((r) => r.ok),
        count: results.length,
        succeeded: results.filter((r) => r.ok).length,
        results,
      }
    }

    // 0b5. Dynamic Plugin MCP Server Tools (`mcp__<server>__<tool>`)
    if (name.startsWith("mcp__")) {
      const mcpTool = runCtx?.mcpLookup?.get(name)
      if (!mcpTool) {
        return { ok: false, error: `MCP tool '${name}' is not registered in active plugins.` }
      }
      const permMode = (session.metadata?.permissionMode as PcPermissionMode | undefined) || "ask_always"
      const mcpUsesPc = mcpTool.server.target === "pc"
      if (mcpUsesPc && permMode !== "full_access") {
        await this.setSessionStatus(session.id, session.userId, "awaiting_pc_approval", runId)
      }
      try {
        const result = await this.mcpRuntime.invokeTool(
          mcpTool,
          args,
          session.sandboxPath,
          signal,
          mcpUsesPc
            ? {
                pcBridge: this.pcBridge,
                userId: session.userId,
                actorUserId: auth.userId,
                isAdmin: auth.role === "admin",
                sessionId: session.id,
                runId,
                preferredClientId: this.getLastClientContext(session)?.pcId,
                permissionMode: permMode,
              }
            : undefined
        )
        return { ok: true, server: mcpTool.serverName, tool: mcpTool.toolName, result }
      } catch (err) {
        return { ok: false, server: mcpTool.serverName, tool: mcpTool.toolName, error: err instanceof Error ? err.message : String(err) }
      } finally {
        if (mcpUsesPc && this.isRunActive(session.id, runId) && !signal?.aborted) {
          await this.setSessionStatus(session.id, session.userId, "running", runId)
        }
      }
    }

    // 0c. Persistent Multi-Terminal Tools (jailed server sandbox terminals OR local PC terminals via PC Bridge)
    if (name.startsWith("terminal_")) {
      const permMode = (session.metadata?.permissionMode as PcPermissionMode | undefined) || "ask_always"
      const listActiveTerminalsSummary = () =>
        this.terminals
          .listForSession(session.id, session.projectId)
          .filter((t) => t.status !== "closed")
          .map((t) => ({
            id: t.id,
            name: t.name,
            target: t.target,
            ...(t.sshTarget ? { sshTarget: t.sshTarget, sshVia: t.sshVia } : {}),
            status: t.status,
            cwd: t.cwd,
          }))

      const extractSshArgs = (): SshTerminalConfig | undefined => {
        const host = typeof args.ssh_host === "string" ? args.ssh_host.trim() : ""
        if (!host) return undefined
        return {
          host,
          ...(typeof args.ssh_user === "string" && args.ssh_user.trim() ? { user: args.ssh_user.trim() } : {}),
          ...(typeof args.ssh_port === "number" && Number.isFinite(args.ssh_port) ? { port: args.ssh_port } : {}),
          via: args.ssh_via === "pc" || args.ssh_via === "server" ? args.ssh_via : "auto",
          ...(typeof args.ssh_identity_file === "string" && args.ssh_identity_file.trim()
            ? { identityFile: args.ssh_identity_file.trim() }
            : {}),
          ...(typeof args.ssh_private_key === "string" && args.ssh_private_key.trim()
            ? { privateKey: args.ssh_private_key }
            : {}),
          ...(typeof args.ssh_password === "string" && args.ssh_password.length > 0
            ? { password: args.ssh_password }
            : {}),
          ...(typeof args.ssh_jump_host === "string" && args.ssh_jump_host.trim()
            ? { jumpHost: args.ssh_jump_host.trim() }
            : {}),
        }
      }

      switch (name) {
        case "terminal_list":
          return { ok: true, terminals: this.terminals.listForSession(session.id, session.projectId) }
        case "terminal_open": {
          const target: "sandbox" | "pc" | "ssh" =
            args.target === "ssh" || (typeof args.ssh_host === "string" && args.ssh_host.trim())
              ? "ssh"
              : args.target === "pc"
                ? "pc"
                : "sandbox"
          const explicitPcId = typeof args.pc_id === "string" && args.pc_id.trim() ? args.pc_id.trim() : undefined
          const lastCtx = this.getLastClientContext(session)
          if (target === "sandbox" && !auth.quotas.canUseSandbox) {
            return { ok: false, error: "Sandbox execution is disabled for your user API key." }
          }
          if (target === "pc" && !auth.quotas.canUsePcBridge) {
            return { ok: false, error: "PC Bridge access is disabled for your user API key." }
          }
          const sshCfg = target === "ssh" ? extractSshArgs() : undefined
          const pcBridgePermitted =
            auth.quotas.canUsePcBridge && this.database.getSettings().allowPcBridge !== false
          const serverSshPermitted = auth.quotas.canUseSandbox || auth.role === "admin"
          if (target === "ssh") {
            if (!sshCfg) {
              return { ok: false, error: "ssh_host is required when target='ssh' (e.g. user@host or ~/.ssh/config alias)" }
            }
            if (sshCfg.via === "pc" && !pcBridgePermitted) {
              return {
                ok: false,
                error:
                  "PC Bridge access is disabled. Use `ssh_via: 'server'` to connect directly from the Engine server without PC Bridge.",
              }
            }
            if (sshCfg.via === "server" && !serverSshPermitted) {
              return { ok: false, error: "Direct server SSH access is disabled for your user API key." }
            }
            if (!pcBridgePermitted && sshCfg.via === "auto") {
              sshCfg.via = "server"
            }
          }
          const usesPcBridge =
            target === "pc" ||
            (target === "ssh" &&
              (sshCfg?.via === "pc" ||
                (sshCfg?.via === "auto" &&
                  pcBridgePermitted &&
                  this.pcBridge.isPcOnlineForUser(session.userId, this.pcActor(auth)))))
          let resolvedCwd = typeof args.cwd === "string" ? args.cwd.trim() : ""
          if (target === "pc") {
            if (resolvedCwd === "/workspace" || resolvedCwd.startsWith("/workspace/")) {
              return {
                ok: false,
                error:
                  "'/workspace' is the isolated Linux server sandbox directory, NOT a path on the user's PC. Call `terminal_open` with `target: \"sandbox\"` (the default) to work inside '/workspace', or pass a real host path (e.g. '~', '/Users/...') for `target: \"pc\"`.",
                activeTerminals: listActiveTerminalsSummary(),
              }
            }
            const { rootPath } = await this.getResolvedProjectRoot(session, {
              targetClientId: explicitPcId,
              actor: this.pcActor(auth),
            })
            const rootCheck = rootPath
              ? await this.verifyRootExistsOnPc(session, rootPath, {
                  targetClientId: explicitPcId,
                  preferredClientId: lastCtx?.pcId,
                  actor: this.pcActor(auth),
                })
              : { exists: false }
            const usableRoot = rootCheck.exists ? rootPath : ""
            if (!resolvedCwd || resolvedCwd === ".") resolvedCwd = usableRoot
            else if (usableRoot && !resolvedCwd.startsWith("/") && !/^[a-zA-Z]:[\\/]/.test(resolvedCwd) && !resolvedCwd.startsWith("~")) {
              resolvedCwd = join(usableRoot, resolvedCwd)
            }
          } else if (
            target === "sandbox" &&
            resolvedCwd &&
            (SANDBOX_HOST_CWD_RE.test(resolvedCwd) ||
              resolvedCwd.startsWith("~") ||
              /^[a-zA-Z]:[\\/]/.test(resolvedCwd))
          ) {
            return {
              ok: false,
              error: `'${resolvedCwd}' is a host/PC path and does not exist inside the isolated Linux sandbox (only '/workspace' and relative subpaths exist in sandbox). Call \`terminal_open\` with \`target: "pc"\` (or reuse an active PC terminal below), or omit \`cwd\` / use '/workspace' for \`target: "sandbox"\`.`,
              activeTerminals: listActiveTerminalsSummary(),
            }
          }
          if (usesPcBridge && permMode !== "full_access") {
            await this.setSessionStatus(session.id, session.userId, "awaiting_pc_approval", runId)
          }
          try {
            const terminal = await this.terminals.openTerminal({
              sessionId: session.id,
              projectId: session.projectId,
              userId: session.userId,
              actorUserId: auth.userId,
              isAdmin: auth.role === "admin",
              sandboxPath: session.sandboxPath,
              target,
              ssh: sshCfg,
              allowPcBridge: pcBridgePermitted,
              allowServerSsh: serverSshPermitted,
              targetClientId: explicitPcId,
              preferredClientId: lastCtx?.pcId,
              name: typeof args.name === "string" ? args.name : undefined,
              cwd: resolvedCwd || undefined,
              runId,
              toolCallId,
              permissionMode: permMode,
              reason: typeof args.reason === "string" ? args.reason : undefined,
              signal,
            })
            return { ok: true, terminal }
          } finally {
            if (usesPcBridge && this.isRunActive(session.id, runId) && !signal?.aborted) {
              await this.setSessionStatus(session.id, session.userId, "running", runId)
            }
          }
        }
        case "terminal_exec": {
          let terminalId = String(args.terminal_id || "").trim()
          const command = String(args.command || "")
          const explicitPcId = typeof args.pc_id === "string" && args.pc_id.trim() ? args.pc_id.trim() : undefined
          const lastCtx = this.getLastClientContext(session)
          if (!command.trim()) {
            return { ok: false, error: "command is required" }
          }
          // 1-turn execution: if terminal_id is omitted, reuse an idle terminal of the requested target
          // (matching ssh_host for SSH terminals!) or auto-open a persistent terminal on the fly.
          let info = terminalId ? this.terminals.getInfo(session.id, terminalId, session.projectId) : null
          if (!terminalId) {
            const sshCfg = extractSshArgs()
            const desiredTarget: "sandbox" | "pc" | "ssh" =
              args.target === "ssh" || sshCfg
                ? "ssh"
                : args.target === "pc"
                  ? "pc"
                  : "sandbox"
            if (desiredTarget === "sandbox" && !auth.quotas.canUseSandbox) {
              return { ok: false, error: "Sandbox execution is disabled for your user API key." }
            }
            if (desiredTarget === "pc" && !auth.quotas.canUsePcBridge) {
              return { ok: false, error: "PC Bridge access is disabled for your user API key." }
            }
            const desiredSshTarget = sshCfg ? normalizeSshConfig(sshCfg).displayTarget : undefined
            const desiredSshVia: "pc" | "server" | undefined =
              sshCfg && sshCfg.via && sshCfg.via !== "auto" ? sshCfg.via : undefined
            const pcBridgePermitted =
              auth.quotas.canUsePcBridge && this.database.getSettings().allowPcBridge !== false
            const serverSshPermitted = auth.quotas.canUseSandbox || auth.role === "admin"
            const reusable = !args.cwd
              ? this.terminals.findReusableTerminal(
                  session.id,
                  desiredTarget,
                  desiredTarget === "pc" ? explicitPcId || lastCtx?.pcId : undefined,
                  session.projectId,
                  desiredSshTarget,
                  desiredSshVia
                )
              : null
            if (reusable) {
              terminalId = reusable.id
              info = reusable
            } else {
              if (desiredTarget === "ssh" && !sshCfg) {
                return {
                  ok: false,
                  error:
                    "No active SSH terminal found. Pass `ssh_host` (e.g. 'user@host') to open a persistent SSH connection or specify an active `terminal_id`.",
                  activeTerminals: listActiveTerminalsSummary(),
                }
              }
              if (desiredTarget === "ssh" && sshCfg) {
                if (sshCfg.via === "pc" && !pcBridgePermitted) {
                  return {
                    ok: false,
                    error:
                      "PC Bridge access is disabled. Use `ssh_via: 'server'` to connect directly from the Engine server without PC Bridge.",
                  }
                }
                if (sshCfg.via === "server" && !serverSshPermitted) {
                  return { ok: false, error: "Direct server SSH access is disabled for your user API key." }
                }
                if (!pcBridgePermitted && sshCfg.via === "auto") {
                  sshCfg.via = "server"
                }
              }
              let autoCwd = typeof args.cwd === "string" ? args.cwd.trim() : ""
              if (desiredTarget === "pc") {
                const { rootPath } = await this.getResolvedProjectRoot(session, {
                  targetClientId: explicitPcId,
                  actor: this.pcActor(auth),
                })
                const rootCheck = rootPath
                  ? await this.verifyRootExistsOnPc(session, rootPath, {
                      targetClientId: explicitPcId,
                      preferredClientId: lastCtx?.pcId,
                      actor: this.pcActor(auth),
                    })
                  : { exists: false }
                if (!autoCwd || autoCwd === ".") autoCwd = rootCheck.exists ? rootPath : ""
              }
              const autoUsesPc =
                desiredTarget === "pc" ||
                (desiredTarget === "ssh" &&
                  (sshCfg?.via === "pc" ||
                    (sshCfg?.via === "auto" &&
                      pcBridgePermitted &&
                      this.pcBridge.isPcOnlineForUser(session.userId, this.pcActor(auth)))))
              if (autoUsesPc && permMode !== "full_access") {
                await this.setSessionStatus(session.id, session.userId, "awaiting_pc_approval", runId)
              }
              const opened = await this.terminals.openTerminal({
                sessionId: session.id,
                projectId: session.projectId,
                userId: session.userId,
                actorUserId: auth.userId,
                isAdmin: auth.role === "admin",
                sandboxPath: session.sandboxPath,
                target: desiredTarget,
                ssh: sshCfg,
                allowPcBridge: pcBridgePermitted,
                allowServerSsh: serverSshPermitted,
                targetClientId: explicitPcId,
                preferredClientId: lastCtx?.pcId,
                name:
                  desiredTarget === "ssh"
                    ? undefined
                    : desiredTarget === "pc"
                      ? "pc-main"
                      : "main",
                cwd: autoCwd || undefined,
                runId,
                toolCallId,
                permissionMode: permMode,
                reason:
                  typeof args.reason === "string"
                    ? args.reason
                    : desiredTarget === "ssh" && desiredSshTarget
                      ? `Open persistent SSH connection to ${desiredSshTarget}`
                      : `Auto-open ${desiredTarget} terminal for command`,
                signal,
              })
              terminalId = opened.id
              info = opened
            }
          }
          if (!info || info.status === "closed") {
            return {
              ok: false,
              error: !info
                ? `Terminal '${terminalId}' is not active (it was closed or the server restarted). Reuse one of 'activeTerminals' below or omit terminal_id to auto-open a fresh terminal.`
                : `Terminal '${terminalId}' is closed. Reuse one of 'activeTerminals' below or omit terminal_id to auto-open a fresh terminal.`,
              activeTerminals: listActiveTerminalsSummary(),
            }
          }
          const infoUsesPc = info.target === "pc" || info.sshVia === "pc"
          if (infoUsesPc && permMode !== "full_access") {
            await this.setSessionStatus(session.id, session.userId, "awaiting_pc_approval", runId)
          }
          try {
            const execRes = await this.terminals.execInTerminal({
              sessionId: session.id,
              projectId: session.projectId,
              userId: session.userId,
              actorUserId: auth.userId,
              isAdmin: auth.role === "admin",
              terminalId,
              command,
              source: "agent",
              waitMs: typeof args.wait_ms === "number" ? args.wait_ms : undefined,
              maxChars: typeof args.max_chars === "number" ? args.max_chars : undefined,
              filterPattern: typeof args.filter_pattern === "string" ? args.filter_pattern : undefined,
              caseInsensitive: typeof args.case_insensitive === "boolean" ? args.case_insensitive : undefined,
              headLines: typeof args.head_lines === "number" ? args.head_lines : undefined,
              tailLines: typeof args.tail_lines === "number" ? args.tail_lines : undefined,
              runId,
              toolCallId,
              permissionMode: permMode,
              reason: typeof args.reason === "string" ? args.reason : undefined,
              signal,
            })
            if (
              execRes.target === "sandbox" &&
              execRes.ok === false &&
              execRes.exitCode === 126 &&
              /host path/i.test(execRes.error || "")
            ) {
              const activePcTerminals = listActiveTerminalsSummary().filter((t) => t.target === "pc")
              if (activePcTerminals.length > 0) {
                return { ...execRes, activePcTerminals }
              }
            } else if (
              execRes.target === "pc" &&
              execRes.exitCode !== 0 &&
              command.includes("/workspace") &&
              /no such file|read-only|permission denied|cannot create/i.test(execRes.output || "")
            ) {
              return {
                ...execRes,
                hint: "'/workspace' exists ONLY inside the isolated Linux server sandbox (use sandbox_* tools or terminal_exec(target='sandbox')), NOT on the user's PC.",
              }
            }
            return execRes
          } finally {
            if (infoUsesPc && this.isRunActive(session.id, runId) && !signal?.aborted) {
              await this.setSessionStatus(session.id, session.userId, "running", runId)
            }
          }
        }
        case "terminal_read": {
          const terminalId = String(args.terminal_id || "").trim()
          if (!terminalId) return { ok: false, error: "terminal_id is required" }
          const info = this.terminals.getInfo(session.id, terminalId, session.projectId)
          if (!info) {
            return {
              ok: false,
              error: `Terminal '${terminalId}' is not active (it was closed or the server restarted). Reuse one of 'activeTerminals' below or call 'terminal_open'.`,
              activeTerminals: listActiveTerminalsSummary(),
            }
          }
          const readUsesPc = info.target === "pc" || info.sshVia === "pc"
          if (readUsesPc && permMode === "ask_always") {
            await this.setSessionStatus(session.id, session.userId, "awaiting_pc_approval", runId)
          }
          try {
            return await this.terminals.readTerminal({
              sessionId: session.id,
              projectId: session.projectId,
              userId: session.userId,
              actorUserId: auth.userId,
              isAdmin: auth.role === "admin",
              terminalId,
              commandIndex: typeof args.command_index === "number" ? args.command_index : undefined,
              lastCommands: typeof args.last_commands === "number" ? args.last_commands : undefined,
              fromCommand: typeof args.from_command === "number" ? args.from_command : undefined,
              toCommand: typeof args.to_command === "number" ? args.to_command : undefined,
              order: args.order === "desc" ? "desc" : args.order === "asc" ? "asc" : undefined,
              filterPattern: typeof args.filter_pattern === "string" ? args.filter_pattern : undefined,
              caseInsensitive: typeof args.case_insensitive === "boolean" ? args.case_insensitive : undefined,
              headLines: typeof args.head_lines === "number" ? args.head_lines : undefined,
              tailLines: typeof args.tail_lines === "number" ? args.tail_lines : undefined,
              fromOffset: typeof args.from_offset === "number" ? args.from_offset : undefined,
              maxLines: typeof args.max_lines === "number" ? args.max_lines : undefined,
              maxChars: typeof args.max_chars === "number" ? args.max_chars : undefined,
              permissionMode: permMode,
              signal,
            })
          } finally {
            if (readUsesPc && permMode === "ask_always" && this.isRunActive(session.id, runId) && !signal?.aborted) {
              await this.setSessionStatus(session.id, session.userId, "running", runId)
            }
          }
        }
        case "terminal_write": {
          const terminalId = String(args.terminal_id || "").trim()
          if (!terminalId) return { ok: false, error: "terminal_id is required" }
          const info = this.terminals.getInfo(session.id, terminalId, session.projectId)
          if (!info || info.status === "closed") {
            return {
              ok: false,
              error: `Terminal '${terminalId}' is not active or already closed. Reuse one of 'activeTerminals' below or call 'terminal_open'.`,
              activeTerminals: listActiveTerminalsSummary(),
            }
          }
          const writeUsesPc = info.target === "pc" || info.sshVia === "pc"
          if (writeUsesPc && permMode !== "full_access") {
            await this.setSessionStatus(session.id, session.userId, "awaiting_pc_approval", runId)
          }
          try {
            return await this.terminals.writeTerminal({
              sessionId: session.id,
              projectId: session.projectId,
              userId: session.userId,
              actorUserId: auth.userId,
              isAdmin: auth.role === "admin",
              terminalId,
              input: typeof args.input === "string" ? args.input : undefined,
              interrupt: Boolean(args.interrupt),
              permissionMode: permMode,
              signal,
            })
          } finally {
            if (writeUsesPc && permMode !== "full_access" && this.isRunActive(session.id, runId) && !signal?.aborted) {
              await this.setSessionStatus(session.id, session.userId, "running", runId)
            }
          }
        }
        case "terminal_close": {
          const terminalId = String(args.terminal_id || "").trim()
          if (!terminalId) return { ok: false, error: "terminal_id is required" }
          return await this.terminals.closeTerminal({
            sessionId: session.id,
            projectId: session.projectId,
            userId: session.userId,
            actorUserId: auth.userId,
            isAdmin: auth.role === "admin",
            terminalId,
          })
        }
        case "terminal_ssh_transfer": {
          const sshTermRef = String(args.ssh_terminal_id || "").trim()
          const direction = args.direction === "download" ? "download" : args.direction === "upload" ? "upload" : ""
          const remotePath = String(args.remote_path || "").trim()
          const localPath = String(args.local_path || "").trim()
          const localTarget: "sandbox" | "pc" = args.local_target === "pc" ? "pc" : "sandbox"
          if (!sshTermRef || !direction || !remotePath || !localPath) {
            return { ok: false, error: "ssh_terminal_id, direction ('upload'|'download'), remote_path, and local_path are required" }
          }
          const sshTerm = this.terminals.resolveSshTerminal(session.id, sshTermRef, session.projectId)
          if (!sshTerm) {
            return {
              ok: false,
              error: `Active SSH terminal '${sshTermRef}' not found. Open one via terminal_open(target='ssh', ssh_host='...') first.`,
              activeTerminals: listActiveTerminalsSummary(),
            }
          }
          if (localTarget === "sandbox" && !auth.quotas.canUseSandbox) {
            return { ok: false, error: "Sandbox access is disabled for your user API key." }
          }
          if (localTarget === "pc" && !auth.quotas.canUsePcBridge) {
            return { ok: false, error: "PC Bridge access is disabled for your user API key." }
          }
          const explicitPcId = typeof args.pc_id === "string" && args.pc_id.trim() ? args.pc_id.trim() : undefined
          const lastCtx = this.getLastClientContext(session)
          const sshCtx: SshExecContext = {
            terminals: this.terminals,
            terminal: sshTerm,
            sessionId: session.id,
            projectId: session.projectId,
            userId: session.userId,
            actorUserId: auth.userId,
            isAdmin: auth.role === "admin",
            permissionMode: permMode,
            signal,
          }
          const usesPc = localTarget === "pc" || sshTerm.sshVia === "pc"
          if (usesPc && permMode !== "full_access") {
            await this.setSessionStatus(session.id, session.userId, "awaiting_pc_approval", runId)
          }
          try {
            if (direction === "upload") {
              let bytes: Buffer
              if (localTarget === "sandbox") {
                const absLocal = resolveStrictSandboxPath(session.sandboxPath, localPath)
                if (!existsSync(absLocal)) {
                  return { ok: false, target: "ssh", sshTarget: sshTerm.sshTarget, error: `Sandbox file not found: ${localPath}` }
                }
                bytes = readFileSync(absLocal)
              } else {
                const pcRes = await this.pcBridge.requestAndExecutePcTool({
                  userId: session.userId,
                  actorUserId: auth.userId,
                  isAdmin: auth.role === "admin",
                  targetClientId: explicitPcId,
                  preferredClientId: lastCtx?.pcId,
                  sessionId: session.id,
                  runId,
                  toolCallId,
                  toolName: "pc_copy_to_sandbox",
                  args: { path: localPath },
                  reason: typeof args.reason === "string" ? args.reason : `Read PC file '${localPath}' for SSH upload`,
                  permissionMode: permMode,
                  signal,
                })
                if (!pcRes.ok || !pcRes.data || typeof (pcRes.data as { content?: unknown }).content !== "string") {
                  return { ok: false, target: "ssh", sshTarget: sshTerm.sshTarget, error: pcRes.error || `Failed to read PC file: ${localPath}` }
                }
                bytes = Buffer.from((pcRes.data as { content: string }).content, "utf8")
              }
              const wrote = await sshWriteRemoteBytes(sshCtx, remotePath, bytes)
              if (!wrote.ok) {
                return { ok: false, target: "ssh", sshTarget: sshTerm.sshTarget, sshTerminalId: sshTerm.id, error: wrote.error }
              }
              return {
                ok: true,
                target: "ssh",
                sshTarget: sshTerm.sshTarget,
                sshTerminalId: sshTerm.id,
                direction: "upload",
                localTarget,
                localPath,
                remotePath: wrote.resolvedPath,
                bytes: wrote.bytes,
              }
            } else {
              // download: SSH -> sandbox or PC
              const fetched = await sshReadRemoteBytes(sshCtx, remotePath)
              if (!fetched.ok) {
                return { ok: false, target: "ssh", sshTarget: sshTerm.sshTarget, sshTerminalId: sshTerm.id, error: fetched.error }
              }
              if (localTarget === "sandbox") {
                const absLocal = resolveStrictSandboxPath(session.sandboxPath, localPath)
                mkdirSync(dirname(absLocal), { recursive: true })
                writeFileSync(absLocal, fetched.bytes)
                return {
                  ok: true,
                  target: "ssh",
                  sshTarget: sshTerm.sshTarget,
                  sshTerminalId: sshTerm.id,
                  direction: "download",
                  localTarget: "sandbox",
                  remotePath: fetched.resolvedPath,
                  localPath,
                  bytes: fetched.bytes.length,
                }
              } else {
                const pcRes = await this.pcBridge.requestAndExecutePcTool({
                  userId: session.userId,
                  actorUserId: auth.userId,
                  isAdmin: auth.role === "admin",
                  targetClientId: explicitPcId,
                  preferredClientId: lastCtx?.pcId,
                  sessionId: session.id,
                  runId,
                  toolCallId,
                  toolName: "pc_write_file",
                  args: { path: localPath, content: fetched.bytes.toString("utf8") },
                  reason: typeof args.reason === "string" ? args.reason : `Write downloaded SSH file to PC '${localPath}'`,
                  permissionMode: permMode,
                  signal,
                })
                if (!pcRes.ok) {
                  return { ok: false, target: "ssh", sshTarget: sshTerm.sshTarget, error: pcRes.error || `Failed to write PC file: ${localPath}` }
                }
                return {
                  ok: true,
                  target: "ssh",
                  sshTarget: sshTerm.sshTarget,
                  sshTerminalId: sshTerm.id,
                  direction: "download",
                  localTarget: "pc",
                  remotePath: fetched.resolvedPath,
                  localPath,
                  bytes: fetched.bytes.length,
                }
              }
            }
          } finally {
            if (usesPc && this.isRunActive(session.id, runId) && !signal?.aborted) {
              await this.setSessionStatus(session.id, session.userId, "running", runId)
            }
          }
        }
        default:
          return { ok: false, error: `Unknown terminal tool: ${name}` }
      }
    }

    // 0b. Unified Remote SSH File & Git Operations via `ssh_terminal_id` on ANY existing `sandbox_*` / `pc_*` file tool!
    if (
      typeof args.ssh_terminal_id === "string" &&
      args.ssh_terminal_id.trim() &&
      (name.startsWith("sandbox_") || name.startsWith("pc_"))
    ) {
      const sshRef = args.ssh_terminal_id.trim()
      const sshTerm = this.terminals.resolveSshTerminal(session.id, sshRef, session.projectId)
      if (!sshTerm) {
        const activeSsh = this.terminals
          .listForSession(session.id, session.projectId)
          .filter((t) => t.target === "ssh" && t.status !== "closed")
          .map((t) => ({ id: t.id, name: t.name, sshTarget: t.sshTarget, cwd: t.cwd }))
        return {
          ok: false,
          error: `Active SSH terminal '${sshRef}' not found. Open one via terminal_open(target='ssh', ssh_host='...') or pick from activeSshTerminals.`,
          activeSshTerminals: activeSsh,
        }
      }
      const permMode = (session.metadata?.permissionMode as PcPermissionMode | undefined) || "ask_always"
      const sshCtx: SshExecContext = {
        terminals: this.terminals,
        terminal: sshTerm,
        sessionId: session.id,
        projectId: session.projectId,
        userId: session.userId,
        actorUserId: auth.userId,
        isAdmin: auth.role === "admin",
        permissionMode: permMode,
        signal,
      }
      if (sshTerm.sshVia === "pc" && permMode !== "full_access") {
        await this.setSessionStatus(session.id, session.userId, "awaiting_pc_approval", runId)
      }
      try {
        switch (name) {
          case "sandbox_list_files":
          case "pc_list_dir":
            return await sshListDir(sshCtx, String(args.path || "."))
          case "sandbox_read_file":
          case "pc_read_file": {
            const rawRanges = Array.isArray(args.ranges)
              ? (args.ranges as Array<Record<string, unknown>>)
                  .filter((r) => r && typeof r === "object")
                  .map((r) => ({
                    startLine: Number(r.start_line ?? r.startLine ?? 1),
                    endLine: Number(r.end_line ?? r.endLine ?? 1),
                  }))
              : undefined
            return await sshReadFile(sshCtx, String(args.path || ""), {
              startLine: typeof args.start_line === "number" ? args.start_line : undefined,
              endLine: typeof args.end_line === "number" ? args.end_line : undefined,
              headLines: typeof args.head_lines === "number" ? args.head_lines : undefined,
              tailLines: typeof args.tail_lines === "number" ? args.tail_lines : undefined,
              ranges: rawRanges && rawRanges.length > 0 ? rawRanges : undefined,
              pattern: typeof args.pattern === "string" ? args.pattern : undefined,
              caseInsensitive: Boolean(args.case_insensitive),
              fixedStrings: Boolean(args.fixed_strings),
              contextLines: typeof args.context_lines === "number" ? args.context_lines : undefined,
              maxMatches: typeof args.max_matches === "number" ? args.max_matches : undefined,
              colStart: typeof args.col_start === "number" ? args.col_start : undefined,
              colEnd: typeof args.col_end === "number" ? args.col_end : undefined,
              maxLineChars: typeof args.max_line_chars === "number" ? args.max_line_chars : undefined,
              numbered: true,
            })
          }
          case "sandbox_read_files":
          case "pc_read_files": {
            const rawFiles = Array.isArray(args.files) ? (args.files as Array<Record<string, unknown>>) : []
            return await sshReadFilesBatch(
              sshCtx,
              rawFiles.map((f) => ({
                path: String(f?.path || ""),
                startLine: typeof f?.start_line === "number" ? f.start_line : undefined,
                endLine: typeof f?.end_line === "number" ? f.end_line : undefined,
                headLines: typeof f?.head_lines === "number" ? f.head_lines : undefined,
                tailLines: typeof f?.tail_lines === "number" ? f.tail_lines : undefined,
                pattern: typeof f?.pattern === "string" ? f.pattern : undefined,
                fixedStrings: Boolean(f?.fixed_strings),
                caseInsensitive: Boolean(f?.case_insensitive),
              })),
              typeof args.max_total_chars === "number" ? args.max_total_chars : undefined
            )
          }
          case "sandbox_file_outline":
          case "pc_file_outline":
            return await sshFileOutline(sshCtx, String(args.path || ""), {
              query: typeof args.query === "string" ? args.query : undefined,
              maxSymbols: typeof args.max_symbols === "number" ? args.max_symbols : undefined,
            })
          case "sandbox_write_file":
          case "pc_write_file":
            return await sshWriteFile(sshCtx, String(args.path || ""), String(args.content || ""))
          case "sandbox_edit_file":
          case "pc_edit_file":
            return await sshEditFile(sshCtx, String(args.path || ""), {
              oldText: typeof args.old_text === "string" ? args.old_text : undefined,
              newText: String(args.new_text ?? ""),
              replaceAll: Boolean(args.replace_all),
              startLine: typeof args.start_line === "number" ? args.start_line : undefined,
              endLine: typeof args.end_line === "number" ? args.end_line : undefined,
              insertAtLine: typeof args.insert_at_line === "number" ? args.insert_at_line : undefined,
              insertAfter: typeof args.insert_after === "string" ? args.insert_after : undefined,
              insertBefore: typeof args.insert_before === "string" ? args.insert_before : undefined,
              regex: Boolean(args.regex),
              caseInsensitive: Boolean(args.case_insensitive),
            })
          case "sandbox_apply_patch":
          case "pc_apply_patch": {
            const rawEdits = Array.isArray(args.edits) ? (args.edits as Array<Record<string, unknown>>) : undefined
            return await sshApplyPatch(sshCtx, {
              path: typeof args.path === "string" ? args.path : undefined,
              patch: typeof args.patch === "string" ? args.patch : undefined,
              edits: rawEdits?.map((e) => ({
                oldText: typeof e.old_text === "string" ? e.old_text : undefined,
                newText: String(e.new_text ?? ""),
                replaceAll: Boolean(e.replace_all),
                startLine: typeof e.start_line === "number" ? e.start_line : undefined,
                endLine: typeof e.end_line === "number" ? e.end_line : undefined,
                insertAtLine: typeof e.insert_at_line === "number" ? e.insert_at_line : undefined,
                insertAfter: typeof e.insert_after === "string" ? e.insert_after : undefined,
                insertBefore: typeof e.insert_before === "string" ? e.insert_before : undefined,
                regex: Boolean(e.regex),
                caseInsensitive: Boolean(e.case_insensitive),
              })),
            })
          }
          case "sandbox_grep":
          case "pc_grep":
            return await sshGrep(sshCtx, {
              pattern: String(args.pattern || ""),
              path: typeof args.path === "string" ? args.path : undefined,
              glob: typeof args.glob === "string" ? args.glob : undefined,
              excludeGlob: typeof args.exclude_glob === "string" ? args.exclude_glob : undefined,
              caseInsensitive: Boolean(args.case_insensitive),
              fixedStrings: Boolean(args.fixed_strings),
              contextLines: typeof args.context_lines === "number" ? args.context_lines : undefined,
              outputMode:
                args.output_mode === "files" || args.output_mode === "count" ? args.output_mode : "content",
              maxResults: typeof args.max_results === "number" ? args.max_results : undefined,
              offset: typeof args.offset === "number" ? args.offset : undefined,
            })
          case "sandbox_glob":
          case "pc_glob":
            return await sshGlob(sshCtx, {
              pattern: String(args.pattern || "*"),
              path: typeof args.path === "string" ? args.path : undefined,
              maxResults: typeof args.max_results === "number" ? args.max_results : undefined,
            })
          case "sandbox_delete_file":
            return await sshDeleteFile(sshCtx, String(args.path || ""), true)
          case "pc_delete_file":
            return await sshDeleteFile(sshCtx, String(args.path || ""), false)
          case "sandbox_git_status":
            return await sshGitCommand(sshCtx, "status", {
              repoPath: typeof args.repo_path === "string" ? args.repo_path : undefined,
            })
          case "sandbox_git_diff":
            return await sshGitCommand(sshCtx, "diff", {
              repoPath: typeof args.repo_path === "string" ? args.repo_path : undefined,
              path: typeof args.path === "string" ? args.path : undefined,
              staged: Boolean(args.staged),
            })
          case "sandbox_git_log":
            return await sshGitCommand(sshCtx, "log", {
              repoPath: typeof args.repo_path === "string" ? args.repo_path : undefined,
              path: typeof args.path === "string" ? args.path : undefined,
              limit: typeof args.limit === "number" ? args.limit : undefined,
            })
          case "pc_copy_to_sandbox": {
            if (!auth.quotas.canUseSandbox) {
              return { ok: false, error: "Sandbox access is disabled for your user API key." }
            }
            const fetched = await sshReadRemoteBytes(sshCtx, String(args.path || ""))
            if (!fetched.ok) {
              return { ok: false, target: "ssh", sshTarget: sshTerm.sshTarget, error: fetched.error }
            }
            const destRel = String(args.sandbox_dest || "").trim()
            if (!destRel) {
              return { ok: false, error: "sandbox_dest is required" }
            }
            const absDest = resolveStrictSandboxPath(session.sandboxPath, destRel)
            mkdirSync(dirname(absDest), { recursive: true })
            writeFileSync(absDest, fetched.bytes)
            return {
              ok: true,
              target: "ssh",
              sshTarget: sshTerm.sshTarget,
              sshTerminalId: sshTerm.id,
              copiedToSandbox: { path: destRel, bytes: fetched.bytes.length, fromRemote: fetched.resolvedPath },
            }
          }
          default:
            break
        }
      } finally {
        if (sshTerm.sshVia === "pc" && this.isRunActive(session.id, runId) && !signal?.aborted) {
          await this.setSessionStatus(session.id, session.userId, "running", runId)
        }
      }
    }

    // 0. Per-Session Temp Folder Tools (mirrored between Server AppData & PC AppData; visible as temp/ in Sandbox!)
    if (name.startsWith("session_temp_")) {
      switch (name) {
        case "session_temp_list":
          return { ok: true, ...(await this.listTempFilesUnified(session)) }
        case "session_temp_read":
          return {
            ok: true,
            ...(await this.readTempFileUnified(session, String(args.filename || ""), {
              startLine: typeof args.start_line === "number" ? args.start_line : undefined,
              endLine: typeof args.end_line === "number" ? args.end_line : undefined,
              headLines: typeof args.head_lines === "number" ? args.head_lines : undefined,
              tailLines: typeof args.tail_lines === "number" ? args.tail_lines : undefined,
              pattern: typeof args.pattern === "string" ? args.pattern : undefined,
              caseInsensitive: Boolean(args.case_insensitive),
              fixedStrings: Boolean(args.fixed_strings),
              contextLines: typeof args.context_lines === "number" ? args.context_lines : undefined,
              maxMatches: typeof args.max_matches === "number" ? args.max_matches : undefined,
              numbered:
                typeof args.start_line === "number" ||
                typeof args.end_line === "number" ||
                typeof args.head_lines === "number" ||
                typeof args.tail_lines === "number" ||
                Boolean(args.pattern),
            })),
          }
        case "session_temp_write":
          return await this.writeTempFileMirrored(session, String(args.filename || ""), String(args.content || ""), {
            initiatedBy: "agent",
            signal,
          })
        case "session_temp_delete":
          return await this.deleteTempFileEverywhere(session, String(args.filename || ""))
        default:
          return { ok: false, error: `Unknown session temp tool: ${name}` }
      }
    }

    // 1. Server Sandbox Tools (autonomous, works while PC is off; PC sync mutations respect session permissionMode)
    if (name.startsWith("sandbox_")) {
      if (!auth.quotas.canUseSandbox) {
        return { ok: false, error: "Sandbox execution is disabled for your user API key." }
      }
      const { rootPath } = await this.getResolvedProjectRoot(session)
      const isTempVirtualPath = (p: string): boolean => {
        const c = (p || "").replace(/\\/g, "/").replace(/^(?:\.\/|\/workspace\/|\/)+/, "")
        return c === "temp" || c.startsWith("temp/")
      }
      switch (name) {
        case "sandbox_list_files": {
          const rawDir = String(args.path || ".")
          if (isTempVirtualPath(rawDir)) {
            const sub = rawDir.replace(/\\/g, "/").replace(/^(?:\.\/|\/workspace\/|\/)+/, "").slice(4).replace(/^\/+/, "") || "."
            const rootDir = this.sandbox.getServerSessionTempDir(session.id)
            return { ok: true, files: existsSync(rootDir) ? this.sandbox.listFiles(rootDir, sub) : [] }
          }
          return { ok: true, files: this.sandbox.listFiles(session.sandboxPath, rawDir) }
        }
        case "sandbox_read_file": {
          const targetPath = String(args.path || "")
          const rawRanges = Array.isArray(args.ranges)
            ? (args.ranges as Array<Record<string, unknown>>)
                .filter((r) => r && typeof r === "object")
                .map((r) => ({
                  startLine: Number(r.start_line ?? r.startLine ?? 1),
                  endLine: Number(r.end_line ?? r.endLine ?? 1),
                }))
            : undefined
          const readOpts: SmartReadOptions = {
            startLine: typeof args.start_line === "number" ? args.start_line : undefined,
            endLine: typeof args.end_line === "number" ? args.end_line : undefined,
            headLines: typeof args.head_lines === "number" ? args.head_lines : undefined,
            tailLines: typeof args.tail_lines === "number" ? args.tail_lines : undefined,
            ranges: rawRanges && rawRanges.length > 0 ? rawRanges : undefined,
            pattern: typeof args.pattern === "string" ? args.pattern : undefined,
            caseInsensitive: Boolean(args.case_insensitive),
            fixedStrings: Boolean(args.fixed_strings),
            contextLines: typeof args.context_lines === "number" ? args.context_lines : undefined,
            maxMatches: typeof args.max_matches === "number" ? args.max_matches : undefined,
            colStart: typeof args.col_start === "number" ? args.col_start : undefined,
            colEnd: typeof args.col_end === "number" ? args.col_end : undefined,
            maxLineChars: typeof args.max_line_chars === "number" ? args.max_line_chars : undefined,
            numbered: true,
          }
          // Transparently resolve `temp/...` paths (uploaded attachments, PLAN.md, MEMORY.md) against session-temp!
          if (isTempVirtualPath(targetPath)) {
            const tempRes = await this.readTempFileUnified(session, targetPath, readOpts)
            return { ok: true, ...tempRes }
          }
          // Freshness check: if this file is tracked in .followg and PC is online, pull any newer PC edit first!
          const normPath = targetPath.replace(/\\/g, "/").replace(/^\/+/, "")
          const trackedState = this.getFollowgState(session)[normPath]
          if (trackedState?.pcPath && this.canUsePcCapability(session, "followg_stat_read")) {
            await this.refreshTrackedFileFromPcIfNewer(session, normPath, trackedState.pcPath, signal).catch(() => {})
          }
          const readRes = this.sandbox.readFile(session.sandboxPath, targetPath, readOpts)
          const globRules = collectGlobRules(readRes.path)
          return { ok: true, ...readRes, ...(globRules.length > 0 ? { appliedPluginRules: globRules } : {}) }
        }
        case "sandbox_read_files": {
          const rawFiles = Array.isArray(args.files) ? (args.files as Array<Record<string, unknown>>) : []
          const specs = rawFiles.map((f) => ({
            path: String(f?.path || ""),
            startLine: typeof f?.start_line === "number" ? f.start_line : undefined,
            endLine: typeof f?.end_line === "number" ? f.end_line : undefined,
            headLines: typeof f?.head_lines === "number" ? f.head_lines : undefined,
            tailLines: typeof f?.tail_lines === "number" ? f.tail_lines : undefined,
            pattern: typeof f?.pattern === "string" ? f.pattern : undefined,
            fixedStrings: Boolean(f?.fixed_strings),
            caseInsensitive: Boolean(f?.case_insensitive),
          }))
          const batch = this.sandbox.readFilesBatch(session.sandboxPath, specs, {
            maxTotalChars: typeof args.max_total_chars === "number" ? args.max_total_chars : undefined,
          })
          return { ok: true, ...batch }
        }
        case "sandbox_file_outline": {
          const targetPath = String(args.path || "")
          const outline = this.sandbox.getFileOutline(session.sandboxPath, targetPath, {
            query: typeof args.query === "string" ? args.query : undefined,
            maxSymbols: typeof args.max_symbols === "number" ? args.max_symbols : undefined,
          })
          return { ok: true, ...outline }
        }
        case "sandbox_write_file": {
          const targetPath = String(args.path || "")
          if (isTempVirtualPath(targetPath)) {
            const relTemp = targetPath.replace(/\\/g, "/").replace(/^(?:\.\/|\/workspace\/|\/)+/, "").replace(/^temp\/?/, "")
            return await this.writeTempFileMirrored(session, relTemp, String(args.content || ""), {
              initiatedBy: "agent",
              signal,
            })
          }
          const wr = this.sandbox.writeFile(session.sandboxPath, targetPath, String(args.content || ""))
          if (rootPath) {
            await this.trackFileInFollowg(session, wr.path, join(rootPath, wr.path), {
              direction: "to_pc",
              initiatedBy: "agent",
              signal,
            })
          }
          const globRules = collectGlobRules(wr.path)
          return { ok: true, ...wr, ...(globRules.length > 0 ? { appliedPluginRules: globRules } : {}) }
        }
        case "sandbox_edit_file": {
          const targetPath = String(args.path || "")
          if (isTempVirtualPath(targetPath)) {
            return {
              ok: false,
              error: `Path '${targetPath}' is inside virtual session temp/. Read it with session_temp_read and write updates via session_temp_write.`,
            }
          }
          const ed = this.sandbox.editFile(
            session.sandboxPath,
            targetPath,
            String(args.old_text ?? ""),
            String(args.new_text ?? ""),
            {
              replaceAll: Boolean(args.replace_all),
              startLine: typeof args.start_line === "number" ? args.start_line : undefined,
              endLine: typeof args.end_line === "number" ? args.end_line : undefined,
              insertAtLine: typeof args.insert_at_line === "number" ? args.insert_at_line : undefined,
              insertAfter: typeof args.insert_after === "string" ? args.insert_after : undefined,
              insertBefore: typeof args.insert_before === "string" ? args.insert_before : undefined,
              regex: Boolean(args.regex),
              caseInsensitive: Boolean(args.case_insensitive),
            }
          )
          if (rootPath) {
            await this.trackFileInFollowg(session, ed.path, join(rootPath, ed.path), {
              direction: "to_pc",
              initiatedBy: "agent",
              signal,
            })
          }
          const globRules = collectGlobRules(ed.path)
          return { ok: true, ...ed, ...(globRules.length > 0 ? { appliedPluginRules: globRules } : {}) }
        }
        case "sandbox_apply_patch": {
          if (typeof args.patch === "string" && args.patch.trim()) {
            const multi = this.sandbox.applyMultiFilePatch(session.sandboxPath, args.patch)
            if (rootPath) {
              for (const f of multi.appliedFiles) {
                if (f.action === "deleted") continue
                await this.trackFileInFollowg(session, f.path, join(rootPath, f.path), {
                  direction: "to_pc",
                  initiatedBy: "agent",
                  signal,
                })
              }
            }
            return { ok: true, ...multi }
          }
          const targetPath = String(args.path || "")
          if (isTempVirtualPath(targetPath)) {
            return {
              ok: false,
              error: `Path '${targetPath}' is inside virtual session temp/. Use session_temp_write instead.`,
            }
          }
          const rawEdits = Array.isArray(args.edits) ? args.edits : []
          const edits = rawEdits.map((e) => {
            const obj = e && typeof e === "object" ? (e as Record<string, unknown>) : {}
            return {
              oldText: obj.old_text !== undefined || obj.oldText !== undefined ? String(obj.old_text ?? obj.oldText ?? "") : undefined,
              newText: String(obj.new_text ?? obj.newText ?? ""),
              replaceAll: Boolean(obj.replace_all ?? obj.replaceAll),
              startLine: typeof obj.start_line === "number" ? obj.start_line : typeof obj.startLine === "number" ? obj.startLine : undefined,
              endLine: typeof obj.end_line === "number" ? obj.end_line : typeof obj.endLine === "number" ? obj.endLine : undefined,
              insertAtLine: typeof obj.insert_at_line === "number" ? obj.insert_at_line : typeof obj.insertAtLine === "number" ? obj.insertAtLine : undefined,
              insertAfter: typeof obj.insert_after === "string" ? obj.insert_after : typeof obj.insertAfter === "string" ? obj.insertAfter : undefined,
              insertBefore: typeof obj.insert_before === "string" ? obj.insert_before : typeof obj.insertBefore === "string" ? obj.insertBefore : undefined,
              regex: Boolean(obj.regex),
              caseInsensitive: Boolean(obj.case_insensitive ?? obj.caseInsensitive),
            }
          })
          const patched = this.sandbox.applyPatch(session.sandboxPath, targetPath, edits)
          if (rootPath) {
            await this.trackFileInFollowg(session, patched.path, join(rootPath, patched.path), {
              direction: "to_pc",
              initiatedBy: "agent",
              signal,
            })
          }
          const globRules = collectGlobRules(patched.path)
          return { ok: true, ...patched, ...(globRules.length > 0 ? { appliedPluginRules: globRules } : {}) }
        }
        case "sandbox_grep": {
          const grepPath = typeof args.path === "string" ? args.path : undefined
          const grepOpts = {
            pattern: String(args.pattern || ""),
            path: grepPath,
            glob: typeof args.glob === "string" ? args.glob : undefined,
            excludeGlob: typeof args.exclude_glob === "string" ? args.exclude_glob : undefined,
            caseInsensitive: Boolean(args.case_insensitive),
            fixedStrings: Boolean(args.fixed_strings),
            contextLines: typeof args.context_lines === "number" ? args.context_lines : undefined,
            outputMode: (
              args.output_mode === "files" || args.output_mode === "count" ? args.output_mode : "content"
            ) as "content" | "files" | "count",
            maxResults: typeof args.max_results === "number" ? args.max_results : undefined,
            maxLineChars: typeof args.max_line_chars === "number" ? args.max_line_chars : undefined,
            offset: typeof args.offset === "number" ? args.offset : undefined,
            multiline: Boolean(args.multiline),
          }
          if (grepPath && isTempVirtualPath(grepPath)) {
            return { ok: true, ...this.sandbox.grepSessionTempFiles(session.id, grepOpts) }
          }
          return {
            ok: true,
            ...(await this.sandbox.grepFilesAsync(session.sandboxPath, grepOpts)),
          }
        }
        case "sandbox_glob":
          return {
            ok: true,
            ...this.sandbox.globFiles(session.sandboxPath, {
              pattern: String(args.pattern || "**/*"),
              path: typeof args.path === "string" ? args.path : undefined,
              maxResults: typeof args.max_results === "number" ? args.max_results : undefined,
            }),
          }
        case "sandbox_git_status":
          return {
            ok: true,
            ...(await this.sandbox.getGitStatusAsync(
              session.sandboxPath,
              typeof args.repo_path === "string" ? args.repo_path : undefined
            )),
          }
        case "sandbox_git_diff":
          return {
            ok: true,
            ...(await this.sandbox.getGitDiffAsync(session.sandboxPath, {
              repoPath: typeof args.repo_path === "string" ? args.repo_path : undefined,
              path: typeof args.path === "string" ? args.path : undefined,
              staged: Boolean(args.staged),
            })),
          }
        case "sandbox_git_log":
          return {
            ok: true,
            ...(await this.sandbox.getGitLogAsync(session.sandboxPath, {
              repoPath: typeof args.repo_path === "string" ? args.repo_path : undefined,
              path: typeof args.path === "string" ? args.path : undefined,
              limit: typeof args.limit === "number" ? args.limit : undefined,
            })),
          }
        case "sandbox_delete_file":
          return await this.deleteFileEverywhere(session, String(args.path || ""), {
            initiatedBy: "agent",
            signal,
          })
        case "sandbox_search_files":
          return { ok: true, matches: this.sandbox.searchFiles(session.sandboxPath, String(args.query || "")) }
        case "sandbox_run_command": {
          const gitEnv = this.buildSandboxGitEnvFor(auth)
          const cmdRes = await this.sandbox.runCommand(
            session.sandboxPath,
            String(args.command || ""),
            typeof args.timeout_sec === "number" ? args.timeout_sec : undefined,
            signal,
            {
              extraEnv: gitEnv,
              cwd: typeof args.cwd === "string" ? args.cwd : undefined,
            }
          )
          return {
            ...cmdRes,
            stdout: this.redactGitSecrets(cmdRes.stdout),
            stderr: this.redactGitSecrets(cmdRes.stderr),
          }
        }
        default:
          return { ok: false, error: `Unknown sandbox tool: ${name}` }
      }
    }

    // 2. Local PC Bridge Tools — supports multi-PC routing via `pc_id` & respects session permissionMode
    if (name === "pc_list_devices") {
      if (!auth.quotas.canUsePcBridge) {
        return { ok: false, error: "PC Bridge access is disabled for your user API key." }
      }
      const lastCtx = this.getLastClientContext(session)
      const pcLocalDirs =
        session.metadata?.pcLocalDirs &&
        typeof session.metadata.pcLocalDirs === "object" &&
        !Array.isArray(session.metadata.pcLocalDirs)
          ? (session.metadata.pcLocalDirs as Record<string, string>)
          : {}
      const clients = this.pcBridge.getClientsForUser(session.userId, this.pcActor(auth))
      return {
        ok: true,
        requestOrigin: lastCtx || null,
        onlineCount: clients.length,
        devices: clients.map((c) => ({
          pc_id: c.clientId,
          hostname: c.hostname,
          platform: c.platform,
          arch: c.arch,
          isRequestOrigin: Boolean(lastCtx?.pcId && c.clientId === lastCtx.pcId),
          localWorkingDir: Object.prototype.hasOwnProperty.call(pcLocalDirs, c.clientId)
            ? pcLocalDirs[c.clientId]
            : null,
          connectedAt: c.connectedAt,
        })),
      }
    }

    if (name.startsWith("pc_")) {
      if (!auth.quotas.canUsePcBridge) {
        return { ok: false, error: "PC Bridge access is disabled for your user API key." }
      }
      const explicitPcId = typeof args.pc_id === "string" && args.pc_id.trim() ? args.pc_id.trim() : undefined
      const lastCtx = this.getLastClientContext(session)
      // Resolve relative paths / empty cwd cleanly against the target PC's own local project folder!
      const { rootPath: candidateRoot } = await this.getResolvedProjectRoot(session, {
        targetClientId: explicitPcId,
        actor: this.pcActor(auth),
      })
      const rootCheck = candidateRoot
        ? await this.verifyRootExistsOnPc(session, candidateRoot, {
            targetClientId: explicitPcId,
            preferredClientId: lastCtx?.pcId,
            actor: this.pcActor(auth),
          })
        : { exists: false }
      const rootPath = rootCheck.exists ? candidateRoot : ""
      const effectiveArgs: Record<string, unknown> = { ...args }
      delete effectiveArgs.pc_id
      // Catch accidental `/workspace` sandbox path passed to a PC tool immediately with an actionable redirect!
      const isSandboxWorkspacePath = (v: unknown): string | null => {
        if (typeof v !== "string") return null
        const trimmed = v.trim()
        return trimmed === "/workspace" || trimmed.startsWith("/workspace/") ? trimmed : null
      }
      const badWsPath =
        isSandboxWorkspacePath(effectiveArgs.path) ||
        isSandboxWorkspacePath(effectiveArgs.cwd) ||
        (name === "pc_read_files" && Array.isArray(effectiveArgs.files)
          ? (effectiveArgs.files as Array<Record<string, unknown>>)
              .map((f) => isSandboxWorkspacePath(f?.path))
              .find(Boolean) || null
          : null)
      if (badWsPath) {
        return {
          ok: false,
          error: `Path '${badWsPath}' belongs to the isolated Linux server SANDBOX ('/workspace'), NOT the user's PC. Use 'sandbox_*' tools (e.g. sandbox_read_file, sandbox_write_file, sandbox_list_files) or terminal_open(target='sandbox') instead.`,
        }
      }
      if (rootPath) {
        if (name === "pc_run_command" && !effectiveArgs.cwd) {
          effectiveArgs.cwd = rootPath
        }
        if (
          (name === "pc_list_dir" ||
            name === "pc_read_file" ||
            name === "pc_file_outline" ||
            name === "pc_write_file" ||
            name === "pc_edit_file" ||
            name === "pc_apply_patch" ||
            name === "pc_grep" ||
            name === "pc_glob" ||
            name === "pc_delete_file" ||
            name === "pc_copy_to_sandbox") &&
          typeof effectiveArgs.path === "string"
        ) {
          const p = effectiveArgs.path.trim()
          if (!p || p === ".") {
            effectiveArgs.path = rootPath
          } else if (!p.startsWith("/") && !/^[a-zA-Z]:[\\/]/.test(p) && !p.startsWith("~")) {
            effectiveArgs.path = join(rootPath, p)
          }
        } else if (name === "pc_read_files" && Array.isArray(effectiveArgs.files)) {
          effectiveArgs.files = (effectiveArgs.files as Array<Record<string, unknown>>).map((item) => {
            if (!item || typeof item !== "object" || typeof item.path !== "string") return item
            const p = item.path.trim()
            if (!p || p === ".") return { ...item, path: rootPath }
            if (!p.startsWith("/") && !/^[a-zA-Z]:[\\/]/.test(p) && !p.startsWith("~")) {
              return { ...item, path: join(rootPath, p) }
            }
            return item
          })
        } else if ((name === "pc_list_dir" || name === "pc_grep" || name === "pc_glob") && !effectiveArgs.path) {
          effectiveArgs.path = rootPath
        }
      }

      const permMode = (session.metadata?.permissionMode as PcPermissionMode | undefined) || "ask_always"
      const isSmartReadOnly =
        permMode === "ask_smart" &&
        (name === "pc_list_dir" ||
          name === "pc_read_file" ||
          name === "pc_read_files" ||
          name === "pc_file_outline" ||
          name === "pc_grep" ||
          name === "pc_glob" ||
          name === "pc_copy_to_sandbox" ||
          (name === "pc_http_probe" &&
            (!effectiveArgs.method || /^(?:GET|HEAD)$/i.test(String(effectiveArgs.method)))))
      if (permMode !== "full_access" && !isSmartReadOnly) {
        await this.setSessionStatus(session.id, session.userId, "awaiting_pc_approval", runId)
      }
      const rpcTimeoutMs =
        name === "pc_run_command" && typeof effectiveArgs.timeout_sec === "number"
          ? Math.max(60_000, Math.min(240_000, Math.round(effectiveArgs.timeout_sec * 1000) + 15_000))
          : undefined
      try {
        const res = await this.pcBridge.requestAndExecutePcTool({
          userId: session.userId,
          actorUserId: auth.userId,
          isAdmin: auth.role === "admin",
          targetClientId: explicitPcId,
          preferredClientId: lastCtx?.pcId,
          sessionId: session.id,
          runId,
          toolCallId,
          toolName: name,
          args: effectiveArgs,
          reason: String(effectiveArgs.reason || `Agent requested ${name}`),
          permissionMode: permMode,
          signal,
          timeoutMs: rpcTimeoutMs,
        })

        // Auto-track accessed/modified PC files (ONLY full raw files within project root) in temp/.followg
        if (res.ok && res.data && typeof res.data === "object") {
          const d = res.data as {
            path?: string
            content?: string
            rawContent?: string
            numbered?: boolean
            truncated?: boolean
            deleted?: boolean
          }
          const resolvedPcPath = d.path || (typeof effectiveArgs.path === "string" ? effectiveArgs.path : "")

          if (name === "pc_copy_to_sandbox" && typeof d.content === "string") {
            const dest = String(args.sandbox_dest || mapPcPathToSandboxPath(resolvedPcPath, rootPath))
            const written = this.sandbox.writeFile(session.sandboxPath, dest, d.content)
            if (resolvedPcPath) {
              await this.trackFileInFollowg(session, written.path, resolvedPcPath, {
                direction: "from_pc",
                knownContent: d.content,
                initiatedBy: "agent",
                signal,
              })
            }
            return { ok: true, copiedToSandbox: written }
          }

          if ((name === "pc_read_file" || name === "pc_write_file" || name === "pc_edit_file" || name === "pc_apply_patch") && resolvedPcPath) {
            const sbRel = mapPcPathToSandboxPath(resolvedPcPath, rootPath)
            // Option A (clean sandbox): NEVER auto-duplicate every PC read/edit into `/workspace` & `.followg`!
            // Only keep ALREADY-tracked `.followg` files fresh when edited on PC.
            if (name !== "pc_read_file") {
              const existingFollowgRaw = await this.readTempFileLocalFirst(session, FOLLOWG_FILENAME)
              const { entries: existingEntries } = parseFollowgContent(existingFollowgRaw, rootPath)
              const alreadyTracked = existingEntries.some((e) => e.sandboxPath === sbRel)
              if (alreadyTracked) {
                const fullRaw =
                  typeof d.rawContent === "string"
                    ? d.rawContent
                    : !d.numbered && !d.truncated && typeof d.content === "string"
                      ? d.content
                      : undefined
                await this.syncSingleTrackedFile(session, sbRel, resolvedPcPath, "from_pc", fullRaw, {
                  initiatedBy: "agent",
                  signal,
                })
              }
            }
            // CRITICAL TOKEN SAVER: strip internal `rawContent` before returning to the LLM!
            if (typeof d.rawContent === "string") {
              delete d.rawContent
            }
            const globRules = collectGlobRules(sbRel)
            if (globRules.length > 0) {
              return { ...res, appliedPluginRules: globRules }
            }
          }

          if (name === "pc_delete_file" && resolvedPcPath) {
            const sbRel = mapPcPathToSandboxPath(resolvedPcPath, rootPath)
            await this.deleteFileEverywhere(session, sbRel, {
              pcPathOverride: resolvedPcPath,
              initiatedBy: "agent",
              signal,
            })
          }
        }
        return res
      } finally {
        if (this.isRunActive(session.id, runId) && !signal?.aborted) {
          await this.setSessionStatus(session.id, session.userId, "running", runId)
        }
      }
    }

    return { ok: false, error: `Unknown tool: ${name}` }
  }

  /**
   * Lightweight single-file staleness check before `sandbox_read_file`: if the user edited a
   * `.followg`-tracked file on their PC since the last sync, pull the latest copy into sandbox first.
   */
  private async refreshTrackedFileFromPcIfNewer(
    session: SessionRecord,
    sandboxPath: string,
    pcPath: string,
    signal?: AbortSignal
  ): Promise<void> {
    const pcRpc = await this.callPcSyncTool(
      session,
      "followg_stat_read",
      { path: pcPath },
      `Check freshness of ${sandboxPath}`,
      "fgchk",
      { initiatedBy: "agent", signal }
    )
    if (!pcRpc.ok || !pcRpc.data || typeof pcRpc.data !== "object") return
    const pc = pcRpc.data as { exists?: boolean; isDir?: boolean; tooLarge?: boolean; sha256?: string; mtimeMs?: number; content?: string }
    if (!pc.exists || pc.isDir || pc.tooLarge || typeof pc.content !== "string") return
    const sb = this.sandbox.statAndReadFile(session.sandboxPath, sandboxPath)
    const state = this.getFollowgState(session)
    const prev = state[sandboxPath]
    // Pull only when PC hash changed since last sync AND sandbox wasn't modified locally
    const pcChanged = Boolean(pc.sha256 && (!prev?.lastHash || pc.sha256 !== prev.lastHash))
    const sbUnchanged = !sb.exists || !prev?.lastHash || sb.sha256 === prev.lastHash
    if (pcChanged && sbUnchanged) {
      this.sandbox.writeFile(session.sandboxPath, sandboxPath, pc.content)
      const afterSb = this.sandbox.statAndReadFile(session.sandboxPath, sandboxPath)
      state[sandboxPath] = {
        sandboxPath,
        pcPath,
        lastHash: pc.sha256 || afterSb.sha256 || "",
        sandboxMtimeMs: afterSb.mtimeMs || Date.now(),
        pcMtimeMs: pc.mtimeMs || Date.now(),
        syncedAt: new Date().toISOString(),
      }
      await this.saveFollowgState(session, state)
    }
  }

  private extractCustomSubagents(session: SessionRecord): CustomSubagentDef[] {
    const raw = session.metadata?.customSubagents
    if (!Array.isArray(raw)) return []
    return raw.filter(
      (item): item is CustomSubagentDef =>
        Boolean(item && typeof item === "object" && typeof (item as CustomSubagentDef).name === "string")
    )
  }

  /**
   * Returns a concise, live list of ready models available to the user for subagent delegation.
   */
  private async getCompactAvailableModelsForSubagents(auth: AuthContext): Promise<
    Array<{
      id: string
      displayName: string
      providers: string[]
      avgQuotaPct: number | null
    }>
  > {
    const catalog = await this.router.getUnifiedModelCatalog(auth)
    return catalog
      .filter((m) => m.accountsReady > 0 && m.id && m.id !== "auto")
      .slice(0, 24)
      .map((m) => ({
        id: m.id,
        displayName: m.displayName || m.id,
        providers: m.providers,
        avgQuotaPct: typeof m.avgQuotaPct === "number" ? Math.round(m.avgQuotaPct) : null,
      }))
  }

  /**
   * Resolves a subagent's requested model against the user's live available model catalog.
   * - If unspecified (or "inherit" / "self"), inherits the parent agent's own active model.
   * - Supports exact ID, `provider:model`, case-insensitive match, or displayName match.
   * - If an unavailable/typo model is requested, falls back gracefully to `parentModel` with a note.
   */
  private async resolveSubagentModelSelection(
    auth: AuthContext,
    requestedModel: string | undefined,
    parentModel: string
  ): Promise<{ effectiveModel: string; fallbackNote?: string }> {
    const raw = String(requestedModel || "").trim()
    if (!raw || /^(?:inherit|self|same|default|parent)$/i.test(raw)) {
      return { effectiveModel: parentModel }
    }
    if (raw === "auto") {
      return { effectiveModel: "auto" }
    }

    const catalog = await this.router.getUnifiedModelCatalog(auth).catch(() => [])
    if (catalog.length === 0) {
      return { effectiveModel: raw }
    }

    // Support explicit `provider:model` prefix while preserving colons inside local/GGUF/Ollama model IDs
    const parsedRef = parseProviderModelRef(raw)
    const explicitProvider = parsedRef.provider || ""
    const modelPart = parsedRef.model
    const needle = modelPart.toLowerCase()

    const matchEntry = (m: (typeof catalog)[number]): boolean => {
      if (explicitProvider && !m.providers.some((p) => p.toLowerCase() === explicitProvider)) {
        return false
      }
      if (m.id.toLowerCase() === needle) return true
      if ((m.displayName || "").toLowerCase() === needle) return true
      if (m.rawModelIds?.some((rawId) => rawId.toLowerCase() === needle)) return true
      if (m.effortVariants) {
        for (const variantId of Object.values(m.effortVariants)) {
          if (String(variantId || "").toLowerCase() === needle) return true
        }
      }
      return false
    }

    const readyHit = catalog.find((m) => m.accountsReady > 0 && matchEntry(m))
    if (readyHit) {
      return {
        effectiveModel: explicitProvider ? `${explicitProvider}:${readyHit.id}` : readyHit.id,
      }
    }

    const anyHit = catalog.find(matchEntry)
    if (anyHit) {
      return {
        effectiveModel: explicitProvider ? `${explicitProvider}:${anyHit.id}` : anyHit.id,
      }
    }

    // Check if an account supports wildcard models (e.g. openrouter / custom_openai / cliproxyapi)
    const hasWildcard = catalog.some((m) => m.providers.includes("openrouter") || m.providers.includes("cliproxyapi"))
    if (hasWildcard && explicitProvider) {
      return { effectiveModel: raw }
    }

    return {
      effectiveModel: parentModel,
      fallbackNote: `Requested model '${raw}' is not currently available; inherited parent model '${parentModel}'.`,
    }
  }

  /**
   * Runs a collaborating subagent loop (own clean context window, max 15 steps, depth=1) with
   * live model selection, peer chat inspection (`subagent_read_chat`), and live peer messaging
   * (`subagent_send_message` / `subagent_read_messages`).
   */
  private async runDelegatedSubagent(
    auth: AuthContext,
    session: SessionRecord,
    parentRunId: string,
    opts: {
      subagentId?: string
      task: string
      agentName?: string
      role?: string
      systemPrompt?: string
      model?: string
      parentModel?: string
      effort?: EffortLevel
      toolPreset?: SubagentToolPreset
      allowedTools?: string[]
      readonly: boolean
      contextFiles?: string[]
      maxSteps?: number
      activePlugins: InstalledPlugin[]
      peerRoster?: Array<{ subagentId: string; name: string; role: string; taskPreview: string }>
      signal?: AbortSignal
    }
  ): Promise<{
    ok: boolean
    subagentId: string
    agent: string
    role: string
    model: string
    modelFallbackNote?: string
    toolPreset: SubagentToolPreset
    steps: number
    durationMs: number
    report: string
    error?: string
  }> {
    const subagentId = opts.subagentId || generateId("srun")
    const startedAt = Date.now()
    const defaultParentModel = (opts.parentModel || session.model || "auto").trim() || "auto"
    const task = opts.task.trim()
    if (!task) {
      return {
        ok: false,
        subagentId,
        agent: "subagent",
        role: opts.role || "Subagent",
        model: opts.model || defaultParentModel,
        toolPreset: opts.toolPreset || "read_only",
        steps: 0,
        durationMs: 0,
        report: "",
        error: "task is required",
      }
    }

    const latestSess = (await this.getSession(session.id)) || session
    const customList = this.extractCustomSubagents(latestSess)
    const customHit = opts.agentName
      ? customList.find((s) => s.name.toLowerCase() === opts.agentName!.trim().toLowerCase()) || null
      : null
    const pluginAgentHit =
      !customHit && opts.agentName && this.plugins
        ? this.plugins.findActiveAgent(opts.activePlugins, opts.agentName)
        : null

    const effectivePreset: SubagentToolPreset =
      opts.toolPreset ||
      customHit?.toolPreset ||
      (opts.readonly ? "research" : "coding")
    const isReadonlyMode = effectivePreset === "read_only" || effectivePreset === "research"

    const agentLabel = customHit
      ? customHit.name
      : pluginAgentHit
        ? `${pluginAgentHit.plugin.name}:${pluginAgentHit.agent.name}`
        : opts.agentName || (opts.role ? opts.role.toLowerCase().replace(/[^a-z0-9-]+/g, "-") : isReadonlyMode ? "research-subagent" : "worker-subagent")
    const roleLabel =
      opts.role ||
      customHit?.role ||
      pluginAgentHit?.agent.name ||
      (isReadonlyMode ? "Research Subagent" : "Coding Subagent")

    const srvSettings = this.database.getSettings()
    if (!srvSettings.subagentsEnabled) {
      return {
        ok: false,
        subagentId,
        agent: opts.agentName || "subagent",
        role: opts.role || "Subagent",
        model: opts.model || defaultParentModel,
        toolPreset: opts.toolPreset || "read_only",
        steps: 0,
        durationMs: 0,
        report: "",
        error: "Сабагенты отключены администратором в настройках сервера.",
      }
    }
    // 0 = unlimited steps (subagents run until task finishes or cancelled) unless an explicit positive cap is configured
    const serverStepCap =
      typeof srvSettings.maxSubagentSteps === "number" && srvSettings.maxSubagentSteps > 0
        ? Math.round(srvSettings.maxSubagentSteps)
        : 0
    const requestedStepCap =
      typeof opts.maxSteps === "number" && opts.maxSteps > 0
        ? Math.round(opts.maxSteps)
        : typeof customHit?.maxSteps === "number" && customHit.maxSteps > 0
          ? Math.round(customHit.maxSteps)
          : 0
    const maxSteps =
      serverStepCap > 0 && requestedStepCap > 0
        ? Math.min(serverStepCap, requestedStepCap)
        : requestedStepCap > 0
          ? requestedStepCap
          : serverStepCap
    const explicitAllowed =
      opts.allowedTools && opts.allowedTools.length > 0
        ? new Set(opts.allowedTools.map((t) => t.toLowerCase()))
        : customHit?.allowedTools && customHit.allowedTools.length > 0
          ? new Set(customHit.allowedTools.map((t) => t.toLowerCase()))
          : pluginAgentHit?.agent.tools && pluginAgentHit.agent.tools.length > 0
            ? new Set(pluginAgentHit.agent.tools.map((t) => t.toLowerCase()))
            : null

    const collabToolNames = new Set(SUBAGENT_COLLAB_TOOLS.map((t) => t.name))
    const pcReadOnlyNames = new Set([
      "pc_list_dir",
      "pc_read_file",
      "pc_read_files",
      "pc_file_outline",
      "pc_grep",
      "pc_glob",
    ])
    const subPcOnline =
      this.pcBridge.isPcOnlineForUser(latestSess.userId, this.pcActor(auth)) &&
      srvSettings.allowPcBridge &&
      auth.quotas.canUsePcBridge
    const readOnlyFileTools = new Set([
      "sandbox_list_files",
      "sandbox_read_file",
      "sandbox_read_files",
      "sandbox_file_outline",
      "sandbox_grep",
      "sandbox_glob",
      "sandbox_search_files",
      "session_git_repos",
      "sandbox_git_status",
      "sandbox_git_diff",
      "sandbox_git_log",
      "session_temp_read",
      "session_temp_list",
      ...(subPcOnline ? pcReadOnlyNames : []),
      ...collabToolNames,
    ])
    const researchTools = new Set([...readOnlyFileTools, "web_search", "web_fetch"])
    const basePool: CanonicalToolDefinition[] = [
      ...SANDBOX_TOOLS,
      ...(effectivePreset === "coding" || effectivePreset === "full" ? TERMINAL_TOOLS : []),
      ...(subPcOnline ? PC_BRIDGE_TOOLS.filter((t) => pcReadOnlyNames.has(t.name)) : []),
      ...WEB_TOOLS,
      ...(effectivePreset === "full"
        ? SESSION_TEMP_TOOLS
        : SESSION_TEMP_TOOLS.filter((t) => t.name === "session_temp_read" || t.name === "session_temp_list")),
      ...SUBAGENT_COLLAB_TOOLS,
    ]
    const subTools = basePool.filter((t) => {
      if (effectivePreset === "read_only" && !readOnlyFileTools.has(t.name)) return false
      if (effectivePreset === "research" && !researchTools.has(t.name)) return false
      if (effectivePreset === "coding" && (t.name === "web_search" || t.name === "web_fetch")) return false
      // Keep collaboration tools enabled even when an explicit tool whitelist is set unless they aren't desired
      if (explicitAllowed && !collabToolNames.has(t.name) && !explicitAllowed.has(t.name.toLowerCase())) return false
      return true
    })

    const requestedModel = opts.model || customHit?.model || pluginAgentHit?.agent.model
    const modelSel = await this.resolveSubagentModelSelection(auth, requestedModel, defaultParentModel)
    const subModel = modelSel.effectiveModel
    const subEffort = opts.effort || (customHit?.effort || undefined)
    let resolvedSubModel = subModel
    let finalReport = ""
    let stepsDone = 0

    const tempDir = this.sandbox.getSessionPersonalTempDir(latestSess.id)
    this.subagentHub.registerRun(
      {
        sessionId: session.id,
        subagentId,
        agentName: agentLabel,
        role: roleLabel,
        model: subModel,
        requestedModel: requestedModel || undefined,
        toolPreset: effectivePreset,
        maxSteps,
        task,
      },
      tempDir
    )

    const subAbort = new AbortController()
    const abortKey = `${session.id}:${subagentId}`
    this.activeSubagentAborts.set(abortKey, subAbort)
    const onParentAbort = () => subAbort.abort()
    if (opts.signal) {
      if (opts.signal.aborted) subAbort.abort()
      else opts.signal.addEventListener("abort", onParentAbort, { once: true })
    }

    const teammates = (opts.peerRoster || []).filter((p) => p.subagentId !== subagentId)
    const existingOtherRuns = this.subagentHub
      .listRuns(session.id, tempDir)
      .filter((r) => r.subagentId !== subagentId && !teammates.some((t) => t.subagentId === r.subagentId))
      .slice(0, 6)

    const peerCollaborationSection = [
      `YOUR_IDENTITY: subagentId=${subagentId}, name="${agentLabel}", role="${roleLabel}", model="${subModel}"`,
      "TEAM_COLLABORATION: You can inspect other subagents' chats/findings via `subagent_read_chat(subagent_id=...)`, list all active/completed subagents via `subagent_list`, and coordinate in real time via `subagent_send_message(to=..., message=...)` or `subagent_read_messages`. Incoming peer messages are automatically delivered to you between steps.",
      teammates.length > 0
        ? `ACTIVE_PARALLEL_TEAMMATES:\n${teammates
            .map((p) => `  - ${p.name} (id=${p.subagentId}, role="${p.role}"): ${p.taskPreview}`)
            .join("\n")}`
        : "",
      existingOtherRuns.length > 0
        ? `PREVIOUS_SUBAGENT_CHATS_IN_SESSION:\n${existingOtherRuns
            .map((r) => `  - ${r.name} (id=${r.subagentId}, role="${r.role}", status=${r.status}): ${r.taskPreview}`)
            .join("\n")}`
        : "",
    ]
      .filter(Boolean)
      .join("\n")

    const subSystem = [
      opts.systemPrompt?.trim() ||
        customHit?.systemPrompt ||
        pluginAgentHit?.agent.systemPrompt ||
        `You are a focused specialist subagent (${roleLabel}) running inside Lessgravity Engine. Complete the assigned subtask thoroughly using the available tools, collaborate with teammates when helpful, and return a concise, high-signal report with exact file paths and line numbers.`,
      isReadonlyMode
        ? "MODE: READ-ONLY. Inspect, search, and analyze; do not modify files."
        : "MODE: WORKSPACE EXECUTION. Complete the focused edit/check cleanly inside the sandbox.",
      peerCollaborationSection,
      opts.contextFiles && opts.contextFiles.length > 0
        ? `PRIORITY_FILES_TO_INSPECT: ${opts.contextFiles.join(", ")}`
        : "",
    ]
      .filter(Boolean)
      .join("\n\n")

    const messages: CanonicalMessage[] = [
      { role: "system", content: subSystem },
      { role: "user", content: task },
    ]

    this.bus.publish({
      type: "session.subagent",
      userId: session.userId,
      sessionId: session.id,
      payload: {
        runId: parentRunId,
        subagentId,
        agent: agentLabel,
        role: roleLabel,
        model: subModel,
        toolPreset: effectivePreset,
        status: "started",
        step: 0,
        maxSteps,
        taskPreview: task.slice(0, 180),
      },
    })

    const emitTranscriptEntry = (entry: Omit<import("./subagent-hub.js").SubagentTranscriptEntry, "index" | "timestamp">) => {
      const created = this.subagentHub.appendTranscript(session.id, subagentId, entry)
      if (created) {
        this.bus.publish({
          type: "session.subagent",
          userId: session.userId,
          sessionId: session.id,
          payload: {
            runId: parentRunId,
            subagentId,
            agent: agentLabel,
            role: roleLabel,
            model: resolvedSubModel,
            status: "entry",
            step: stepsDone,
            entry: created,
          },
        })
      }
      return created
    }

    const injectIncomingPeerMessages = () => {
      const incoming = this.subagentHub.drainUnreadFor(session.id, subagentId, agentLabel)
      if (incoming.length === 0) return
      const formatted = incoming
        .map(
          (m) =>
            `[PEER MESSAGE from ${m.fromName} (${m.fromRole}, id=${m.fromId}, to=${m.to})]: ${m.message}`
        )
        .join("\n")
      messages.push({ role: "user", content: formatted })
    }

    try {
      for (let s = 0; maxSteps === 0 || s < maxSteps; s++) {
        if (subAbort.signal.aborted) {
          this.subagentHub.updateRunProgress(session.id, subagentId, {
            status: "error",
            step: stepsDone,
            model: resolvedSubModel,
            error: "Subagent cancelled",
          })
          this.bus.publish({
            type: "session.subagent",
            userId: session.userId,
            sessionId: session.id,
            payload: {
              runId: parentRunId,
              subagentId,
              agent: agentLabel,
              role: roleLabel,
              model: resolvedSubModel,
              toolPreset: effectivePreset,
              status: "error",
              step: stepsDone,
              maxSteps,
              error: "Subagent cancelled",
            },
          })
          return {
            ok: false,
            subagentId,
            agent: agentLabel,
            role: roleLabel,
            model: resolvedSubModel,
            ...(modelSel.fallbackNote ? { modelFallbackNote: modelSel.fallbackNote } : {}),
            toolPreset: effectivePreset,
            steps: stepsDone,
            durationMs: Date.now() - startedAt,
            report: finalReport,
            error: "Subagent cancelled",
          }
        }
        injectIncomingPeerMessages()
        stepsDone = s + 1
        this.subagentHub.updateRunProgress(session.id, subagentId, {
          step: stepsDone,
          model: resolvedSubModel,
        })
        this.publishStage(
          session.userId,
          session.id,
          parentRunId,
          "tool_running",
          `Субагент (${roleLabel} · ${resolvedSubModel}) · шаг ${stepsDone}/${maxSteps}...`
        )
        this.bus.publish({
          type: "session.subagent",
          userId: session.userId,
          sessionId: session.id,
          payload: {
            runId: parentRunId,
            subagentId,
            agent: agentLabel,
            role: roleLabel,
            model: resolvedSubModel,
            toolPreset: effectivePreset,
            status: "step",
            step: stepsDone,
            maxSteps,
          },
        })

        let resContent = ""
        let resThinking = ""
        let resThinkingSignature = ""
        let resResolvedModel: string | undefined
        const resToolCalls: CanonicalToolCall[] = []

        if (typeof this.router.dispatchChatStream === "function") {
          const byIdx = new Map<number, CanonicalToolCall>()
          let pendingText = ""
          let pendingThinking = ""
          let lastFlushAt = 0
          const flushDelta = (force = false) => {
            if (!pendingText && !pendingThinking) return
            const now = Date.now()
            if (!force && now - lastFlushAt < 80) return
            lastFlushAt = now
            const textDelta = pendingText
            const thinkingDelta = pendingThinking
            pendingText = ""
            pendingThinking = ""
            this.bus.publish({
              type: "session.subagent",
              userId: session.userId,
              sessionId: session.id,
              payload: {
                runId: parentRunId,
                subagentId,
                agent: agentLabel,
                role: roleLabel,
                model: resolvedSubModel,
                status: "delta",
                step: stepsDone,
                textDelta,
                thinkingDelta,
              },
            })
          }
          for await (const chunk of this.router.dispatchChatStream(
            auth,
            {
              model: subModel,
              reasoningEffort: subEffort,
              messages,
              tools: subTools.length > 0 ? subTools : undefined,
              stream: true,
              sessionId: session.id,
            },
            "agent_session",
            subAbort.signal
          )) {
            if (chunk.type === "meta") {
              if (chunk.resolvedModel) {
                resResolvedModel = chunk.resolvedModel
                if (chunk.resolvedModel !== resolvedSubModel) {
                  resolvedSubModel = chunk.resolvedModel
                  this.subagentHub.updateRunProgress(session.id, subagentId, { model: resolvedSubModel })
                }
              }
            } else if (chunk.type === "thinking") {
              resThinking += chunk.delta
              pendingThinking += chunk.delta
              flushDelta(false)
            } else if (chunk.type === "thinking_signature") {
              resThinkingSignature = chunk.isDelta
                ? resThinkingSignature + chunk.signature
                : chunk.signature
            } else if (chunk.type === "text") {
              resContent += chunk.delta
              pendingText += chunk.delta
              flushDelta(false)
            } else if (chunk.type === "tool_call_delta") {
              const existing = byIdx.get(chunk.index) || {
                id: chunk.id || generateId("call"),
                name: chunk.name || "",
                arguments: "",
                thoughtSignature: chunk.thoughtSignature,
              }
              if (chunk.id) existing.id = chunk.id
              if (chunk.name) existing.name = chunk.name
              if (chunk.argumentsDelta) existing.arguments += chunk.argumentsDelta
              if (chunk.thoughtSignature) existing.thoughtSignature = chunk.thoughtSignature
              byIdx.set(chunk.index, existing)
            }
          }
          flushDelta(true)
          for (const [, tc] of Array.from(byIdx.entries()).sort((a, b) => a[0] - b[0])) {
            if (tc.name) resToolCalls.push(tc)
          }
        } else {
          const res = await this.router.dispatchChat(
            auth,
            {
              model: subModel,
              reasoningEffort: subEffort,
              messages,
              tools: subTools.length > 0 ? subTools : undefined,
              stream: false,
              sessionId: session.id,
            },
            "agent_session",
            subAbort.signal
          )
          resContent = res.content || ""
          resThinking = res.thinking || ""
          resThinkingSignature = res.thinkingSignature || ""
          resResolvedModel = res.resolvedModel
          if (Array.isArray(res.toolCalls)) resToolCalls.push(...res.toolCalls)
        }

        if (resResolvedModel) {
          resolvedSubModel = resResolvedModel
          this.subagentHub.updateRunProgress(session.id, subagentId, { model: resolvedSubModel })
        }
        finalReport = resContent.trim()
        const calls = resToolCalls
        messages.push({
          role: "assistant",
          content: resContent,
          thinking: resThinking || undefined,
          thinkingSignature: resThinkingSignature || undefined,
          toolCalls: calls.length > 0 ? calls : undefined,
        })
        emitTranscriptEntry({
          role: "assistant",
          content: resContent,
          ...(resThinking.trim() ? { thinking: resThinking } : {}),
          toolCalls: calls.map((tc) => ({
            id: tc.id,
            name: tc.name,
            argumentsPreview: String(tc.arguments || "").slice(0, 300),
          })),
        })
        if (calls.length === 0) {
          // Check once if a teammate sent a message while we were generating; if so, give one chance to incorporate it!
          const latePeerMsgs = this.subagentHub.drainUnreadFor(session.id, subagentId, agentLabel)
          if (latePeerMsgs.length > 0 && s + 1 < maxSteps) {
            const formatted = latePeerMsgs
              .map(
                (m) =>
                  `[PEER MESSAGE from ${m.fromName} (${m.fromRole}, id=${m.fromId}, to=${m.to})]: ${m.message}`
              )
              .join("\n")
            messages.push({
              role: "user",
              content: `${formatted}\n\n(Incorporate or answer this teammate message if relevant, then finalize your report.)`,
            })
            continue
          }
          break
        }

        const subPermMode = (latestSess.metadata?.permissionMode as PcPermissionMode | undefined) || "ask_always"
        const runSubCall = async (tc: CanonicalToolCall): Promise<{ tc: CanonicalToolCall; trimmedOut: string }> => {
          const parsedRes = parseToolArgumentsSafely(tc.name, tc.arguments)
          if (!parsedRes.ok) {
            return { tc, trimmedOut: JSON.stringify({ ok: false, error: parsedRes.error }) }
          }
          const parsedArgs = parsedRes.args
          const allowed = subTools.some((t) => t.name === tc.name)
          let toolOut: unknown
          if (!allowed) {
            toolOut = { ok: false, error: `Tool '${tc.name}' is not permitted in this subagent.` }
          } else {
            try {
              toolOut = await this.executeToolCall(
                auth,
                session,
                parentRunId,
                tc.id,
                tc.name,
                parsedArgs,
                subAbort.signal,
                {
                  activePlugins: opts.activePlugins,
                  isSubagent: true,
                  parentModel: defaultParentModel,
                  subagentId,
                  subagentName: agentLabel,
                  subagentRole: roleLabel,
                }
              )
            } catch (err) {
              toolOut = { ok: false, error: err instanceof Error ? err.message : String(err) }
            }
          }
          const rawStr = typeof toolOut === "string" ? toolOut : JSON.stringify(toolOut)
          return { tc, trimmedOut: trimToolResultForPrompt(rawStr, 0) }
        }

        const subSegments: Array<{ parallel: boolean; calls: CanonicalToolCall[] }> = []
        for (const tc of calls) {
          const canPar = this.isParallelSafeTool(tc.name, subPermMode)
          const lastSeg = subSegments[subSegments.length - 1]
          if (canPar && lastSeg && lastSeg.parallel) {
            lastSeg.calls.push(tc)
          } else {
            subSegments.push({ parallel: canPar, calls: [tc] })
          }
        }

        for (const seg of subSegments) {
          if (subAbort.signal.aborted) break
          const results =
            seg.parallel && seg.calls.length > 1
              ? await Promise.all(seg.calls.map((tc) => runSubCall(tc)))
              : await (async () => {
                  const seqOut: Array<{ tc: CanonicalToolCall; trimmedOut: string }> = []
                  for (const tc of seg.calls) {
                    if (subAbort.signal.aborted) break
                    seqOut.push(await runSubCall(tc))
                  }
                  return seqOut
                })()
          for (const { tc, trimmedOut } of results) {
            messages.push({
              role: "tool",
              toolCallId: tc.id,
              toolName: tc.name,
              content: trimmedOut,
            })
            emitTranscriptEntry({
              role: "tool",
              toolName: tc.name,
              content: trimmedOut,
            })
          }
        }
      }
    } catch (err) {
      const msg = subAbort.signal.aborted
        ? "Остановлено пользователем"
        : err instanceof Error
          ? err.message
          : String(err)
      this.subagentHub.updateRunProgress(session.id, subagentId, {
        status: "error",
        step: stepsDone,
        model: resolvedSubModel,
        error: msg,
        summary: finalReport.slice(0, 1000) || undefined,
      })
      this.bus.publish({
        type: "session.subagent",
        userId: session.userId,
        sessionId: session.id,
        payload: {
          runId: parentRunId,
          subagentId,
          agent: agentLabel,
          role: roleLabel,
          model: resolvedSubModel,
          toolPreset: effectivePreset,
          status: "error",
          step: stepsDone,
          maxSteps,
          error: msg,
        },
      })
      return {
        ok: false,
        subagentId,
        agent: agentLabel,
        role: roleLabel,
        model: resolvedSubModel,
        ...(modelSel.fallbackNote ? { modelFallbackNote: modelSel.fallbackNote } : {}),
        toolPreset: effectivePreset,
        steps: stepsDone,
        durationMs: Date.now() - startedAt,
        report: finalReport,
        error: msg,
      }
    } finally {
      this.activeSubagentAborts.delete(abortKey)
      if (opts.signal) {
        opts.signal.removeEventListener("abort", onParentAbort)
      }
    }

    const reportText = finalReport.slice(0, 16_000) || "(subagent completed without text summary)"
    const durationMs = Date.now() - startedAt
    const finishedAt = new Date().toISOString()
    this.subagentHub.updateRunProgress(session.id, subagentId, {
      status: "completed",
      step: stepsDone,
      model: resolvedSubModel,
      summary: reportText.slice(0, 2000),
      finishedAt,
    })
    this.bus.publish({
      type: "session.subagent",
      userId: session.userId,
      sessionId: session.id,
      payload: {
        runId: parentRunId,
        subagentId,
        agent: agentLabel,
        role: roleLabel,
        model: resolvedSubModel,
        toolPreset: effectivePreset,
        status: "completed",
        step: stepsDone,
        maxSteps,
        durationMs,
        finishedAt,
        summary: reportText.slice(0, 2000),
        reportPreview: reportText.slice(0, 300),
      },
    })

    return {
      ok: true,
      subagentId,
      agent: agentLabel,
      role: roleLabel,
      model: resolvedSubModel,
      ...(modelSel.fallbackNote ? { modelFallbackNote: modelSel.fallbackNote } : {}),
      toolPreset: effectivePreset,
      steps: stepsDone,
      durationMs,
      report: reportText,
    }
  }

  async enhancePrompt(
    auth: AuthContext,
    params: {
      prompt: string
      model?: string
      reasoningEffort?: EffortLevel
      sessionId?: string
    }
  ): Promise<{
    enhancedPrompt: string
    model: string
    usage: { inputTokens: number; outputTokens: number; cachedTokens: number }
  }> {
    const rawPrompt = String(params.prompt || "").trim()
    if (!rawPrompt) {
      throw new Error("Prompt text is required")
    }

    const requestedModel = String(params.model || "auto").trim() || "auto"
    const matchedRoute = await this.router.findMatchingRoute(auth, requestedModel)

    let dispatchModel = requestedModel
    let overrideFallbackModels: string[] | undefined
    let overrideStrategy: "highest_quota" | "tiered_priority" | "round_robin" | "lowest_latency" | undefined
    // Always use the lowest available effort ("minimal" -> resolves to minimal or low on any model)
    // so prompt rewriting finishes in a few seconds instead of burning minutes on deep reasoning!
    const lowestEffort: EffortLevel = "minimal"

    if (matchedRoute) {
      const orch = matchedRoute.orchestrator
      const chosenRole =
        orch.mode !== "single_chain" && orch.roles.fast?.enabled
          ? orch.roles.fast
          : orch.mode !== "single_chain" && orch.roles.planner?.enabled
            ? orch.roles.planner
            : orch.roles.worker
      dispatchModel = chosenRole.model
      overrideFallbackModels = chosenRole.fallbackModels || []
      overrideStrategy = matchedRoute.strategy
    }

    let sessionContextHint = ""
    if (params.sessionId) {
      const sess = await this.getSession(params.sessionId)
      if (sess && (sess.userId === auth.userId || auth.role === "admin")) {
        const { project } = await this.getResolvedProjectRoot(sess)
        if (project) {
          sessionContextHint = `Active project context: ${project.name}${project.description ? ` (${project.description})` : ""}.`
        }
      }
    }

    const systemInstruction = [
      "You are a prompt-rewriting assistant for an AI coding & engineering agent.",
      "Rewrite the user's draft prompt into a clearer, well-structured, actionable prompt ready to be sent to the agent.",
      "STRICT RULES:",
      "1. Keep the EXACT same language as the user's draft (e.g. Russian stays Russian, English stays English).",
      "2. Preserve ALL technical details verbatim: file paths, code snippets, command outputs, error messages, URLs, identifiers, and explicit constraints.",
      "3. Clarify goals, edge cases, and expected deliverables concisely — do NOT bloat short prompts unnecessarily and do NOT invent unrelated requirements.",
      "4. NEVER answer or solve the user's task yourself. ONLY output the improved prompt text.",
      "5. STRICTLY PLAIN TEXT ONLY — FORBID ANY MARKUP OR FORMATTING: Do NOT use Markdown (**bold**, *italic*, __underline__, ~~strike~~, # headings, backticks `, fenced code blocks ```, > blockquotes, tables, [links](url)), HTML/XML tags (<b>, <br>, etc.), or decorative bullet symbols. Use only plain text paragraphs and simple numbered lines (1., 2., ...) if listing multiple tasks. No preamble, no quotes, no explanations.",
      sessionContextHint,
    ]
      .filter(Boolean)
      .join("\n")

    const controller = new AbortController()
    const timeoutId = setTimeout(() => controller.abort(new Error("Таймаут улучшения промпта (40с)")), 40_000)
    let response
    try {
      response = await this.router.dispatchChat(
        auth,
        {
          model: dispatchModel,
          messages: [
            { role: "system", content: systemInstruction },
            { role: "user", content: rawPrompt },
          ],
          reasoningEffort: lowestEffort,
          overrideFallbackModels,
          overrideStrategy,
          temperature: 0.3,
          maxTokens: 2048,
          stream: false,
        },
        "prompt_enhance",
        controller.signal
      )
    } finally {
      clearTimeout(timeoutId)
    }

    let cleaned = (response.content || "").trim()
    // Strip accidental outer ``` fences and common Markdown emphasis/heading wrappers while keeping plain text intact
    if (/^```(?:markdown|md|text|txt)?\r?\n[\s\S]*\r?\n```$/i.test(cleaned)) {
      cleaned = cleaned.replace(/^```(?:markdown|md|text|txt)?\r?\n/i, "").replace(/\r?\n```$/, "").trim()
    }
    cleaned = cleaned
      .replace(/^#{1,6}\s+/gm, "")
      .replace(/\*\*([^*\n]+)\*\*/g, "$1")
      .replace(/__([^_\n]+)__/g, "$1")
      .replace(/`([^`\n]+)`/g, "$1")
      .trim()
    if (!cleaned) cleaned = rawPrompt

    return {
      enhancedPrompt: cleaned,
      model: response.resolvedModel || dispatchModel,
      usage: response.usage,
    }
  }

  private normalizeSafeRelativeImportPath(rawPath: string): string | null {
    const clean = String(rawPath || "")
      .replace(/\\/g, "/")
      .replace(/^\/+/, "")
      .trim()
    if (!clean || clean.includes("\0")) return null
    const segments = clean.split("/").filter(Boolean)
    if (segments.length === 0 || segments.some((s) => s === "." || s === "..")) return null
    return segments.join("/")
  }

  private sanitizeImportedPlan(raw?: SessionPlan | null): SessionPlan | undefined {
    if (!raw || typeof raw !== "object" || !Array.isArray(raw.steps)) return undefined
    const validStatuses = new Set<SessionPlanStepStatus>([
      "pending",
      "in_progress",
      "done",
      "failed",
      "skipped",
    ])
    const steps: SessionPlanStep[] = raw.steps
      .slice(0, 40)
      .map((s, idx) => {
        const obj = s && typeof s === "object" ? (s as unknown as Record<string, unknown>) : {}
        const title = String(obj.title || "").replace(/\s+/g, " ").trim().slice(0, 180)
        const stRaw = String(obj.status || "pending") as SessionPlanStepStatus
        const status: SessionPlanStepStatus = validStatuses.has(stRaw) ? stRaw : "pending"
        const detail =
          typeof obj.detail === "string" && obj.detail.trim()
            ? obj.detail.replace(/\s+/g, " ").trim().slice(0, 240)
            : undefined
        const id =
          typeof obj.id === "string" && obj.id.trim() ? obj.id.trim().slice(0, 32) : String(idx + 1)
        return { id, title, status, ...(detail ? { detail } : {}) }
      })
      .filter((s) => s.title.length > 0)
    if (steps.length === 0) return undefined
    return {
      title: String(raw.title || "План выполнения").replace(/\s+/g, " ").trim().slice(0, 100) || "План выполнения",
      steps,
      updatedAt: typeof raw.updatedAt === "string" && raw.updatedAt ? raw.updatedAt : new Date().toISOString(),
    }
  }

  private sanitizeImportedCustomSubagents(raw?: CustomSubagentDef[] | null): CustomSubagentDef[] | undefined {
    if (!Array.isArray(raw) || raw.length === 0) return undefined
    const validPresets = new Set<SubagentToolPreset>(["read_only", "research", "coding", "full"])
    const out: CustomSubagentDef[] = []
    for (const item of raw.slice(0, 25)) {
      if (!item || typeof item !== "object" || typeof item.name !== "string" || !item.name.trim()) continue
      const preset = validPresets.has(item.toolPreset) ? item.toolPreset : "full"
      out.push({
        id: typeof item.id === "string" && item.id.trim() ? item.id.trim() : generateId("csub"),
        name: item.name.trim().slice(0, 64),
        role: String(item.role || item.name).trim().slice(0, 80),
        ...(typeof item.description === "string" && item.description.trim()
          ? { description: item.description.trim().slice(0, 240) }
          : {}),
        systemPrompt: String(item.systemPrompt || "").slice(0, 8000),
        ...(typeof item.model === "string" && item.model.trim() ? { model: item.model.trim() } : {}),
        ...(item.effort ? { effort: item.effort } : {}),
        toolPreset: preset,
        ...(Array.isArray(item.allowedTools) ? { allowedTools: item.allowedTools.map(String) } : {}),
        ...(typeof item.maxSteps === "number" && item.maxSteps > 0 ? { maxSteps: item.maxSteps } : {}),
        createdAt: typeof item.createdAt === "string" && item.createdAt ? item.createdAt : new Date().toISOString(),
      })
    }
    return out.length > 0 ? out : undefined
  }

  /**
   * Exports a full, self-contained Lessgravity session bundle including messages (with thinking,
   * tool calls/results, usage, attachments), execution plan, custom subagents, subagent runs/chats,
   * session-temp artifacts, and (for standalone sessions) workspace files.
   */
  async exportSessionBundle(_auth: AuthContext, session: SessionRecord): Promise<SessionBundleExportPayload> {
    const msgs = await this.listMessages(session.id)
    const { project, rootPath } = await this.getResolvedProjectRoot(session)
    const personalTempDir = this.sandbox.getSessionPersonalTempDir(session.id)
    const subagentSnap = this.subagentHub.exportSnapshot(session.id, personalTempDir)

    const MAX_BUNDLE_FILES = 80
    const MAX_FILE_BYTES = 5 * 1024 * 1024
    const MAX_TOTAL_BYTES = 15 * 1024 * 1024
    let remainingBytes = MAX_TOTAL_BYTES
    let remainingFiles = MAX_BUNDLE_FILES

    const importedTempFiles: Array<{ path: string; encoding: "base64"; data: string }> = []
    try {
      const tempList = this.sandbox.listSessionTempFiles(session.id)
      const personalPrefix = this.sandbox.personalTempPrefix(session.id)
      for (const entry of tempList.files) {
        if (remainingFiles <= 0 || remainingBytes <= 0) break
        if (entry.type !== "file") continue
        const rawRel = entry.path.replace(/\\/g, "/").replace(/^\/+/, "")
        let rel = rawRel
        if (personalPrefix) {
          if (!rawRel.startsWith(personalPrefix)) continue
          rel = rawRel.slice(personalPrefix.length)
        }
        if (!rel || rel === "subagents/hub.json" || rel.startsWith("subagents/hub.json")) continue
        try {
          const raw = this.sandbox.readSessionTempRawFile(session.id, rawRel, MAX_FILE_BYTES)
          if (raw.data.byteLength > remainingBytes) continue
          importedTempFiles.push({
            path: rel,
            encoding: "base64",
            data: raw.data.toString("base64"),
          })
          remainingBytes -= raw.data.byteLength
          remainingFiles--
        } catch {
          // skip unreadable or oversized temp file
        }
      }
    } catch {
      // non-fatal
    }

    const importedFiles: Array<{ path: string; encoding: "base64"; data: string }> = []
    if (!session.projectId && session.sandboxPath && existsSync(session.sandboxPath)) {
      try {
        const wsEntries = this.sandbox.listFiles(session.sandboxPath, ".", 5, 200)
        for (const entry of wsEntries) {
          if (remainingFiles <= 0 || remainingBytes <= 0) break
          if (entry.type !== "file") continue
          const rel = entry.path.replace(/\\/g, "/").replace(/^\/+/, "")
          if (!rel || rel.startsWith(".git/") || rel.startsWith(".lg_checkpoints/")) continue
          try {
            const raw = this.sandbox.readRawFile(session.sandboxPath, rel, MAX_FILE_BYTES)
            if (raw.data.byteLength > remainingBytes) continue
            importedFiles.push({
              path: rel,
              encoding: "base64",
              data: raw.data.toString("base64"),
            })
            remainingBytes -= raw.data.byteLength
            remainingFiles--
          } catch {
            // skip unreadable or oversized workspace file
          }
        }
      } catch {
        // non-fatal
      }
    }

    const meta = (session.metadata || {}) as Record<string, unknown>
    const imp = meta.importedFrom as { sourceApp?: string; externalKey?: string; migratedAppDataDir?: string } | undefined
    const reasoningEffort =
      typeof meta.reasoningEffort === "string" && meta.reasoningEffort.trim()
        ? meta.reasoningEffort.trim()
        : undefined
    const permissionMode =
      meta.permissionMode === "ask_always" ||
      meta.permissionMode === "ask_smart" ||
      meta.permissionMode === "full_access"
        ? meta.permissionMode
        : undefined
    const harnessSessionId =
      typeof meta.harnessSessionId === "string" && meta.harnessSessionId.trim()
        ? meta.harnessSessionId.trim()
        : undefined
    const plan = this.extractSessionPlan(session) || undefined
    const customSubagents = this.extractCustomSubagents(session)
    const isRealRoot = Boolean(rootPath) && !this.isEphemeralOrAppWorkspacePath(rootPath)

    return {
      format: "lessgravity-session-v1",
      exportedAt: new Date().toISOString(),
      item: {
        externalKey: imp?.externalKey ? String(imp.externalKey) : `lessgravity:${session.id}`,
        sourceApp: imp?.sourceApp ? String(imp.sourceApp) : "Lessgravity",
        title: session.title,
        ...(project?.name ? { projectName: project.name } : {}),
        ...(isRealRoot ? { projectRootPath: rootPath } : {}),
        ...(imp?.migratedAppDataDir ? { migratedAppDataDir: imp.migratedAppDataDir } : {}),
        model: session.model,
        runtime: normalizeHarnessId(session.runtime),
        ...(harnessSessionId ? { harnessSessionId } : {}),
        ...(session.systemPrompt ? { systemPrompt: session.systemPrompt } : {}),
        ...(session.gitRepoUrl ? { gitRepoUrl: session.gitRepoUrl } : {}),
        ...(session.gitBranch ? { gitBranch: session.gitBranch } : {}),
        ...(reasoningEffort ? { reasoningEffort } : {}),
        ...(permissionMode ? { permissionMode } : {}),
        ...(plan ? { plan } : {}),
        ...(customSubagents.length > 0 ? { customSubagents } : {}),
        ...(subagentSnap.runs.length > 0 ? { subagents: subagentSnap.runs } : {}),
        ...(subagentSnap.messages.length > 0 ? { subagentMessages: subagentSnap.messages } : {}),
        ...(importedFiles.length > 0 ? { importedFiles } : {}),
        ...(importedTempFiles.length > 0 ? { importedTempFiles } : {}),
        createdAt: session.createdAt,
        updatedAt: session.updatedAt,
        messages: msgs.map((m) => ({
          role: m.role,
          content: m.content,
          ...(m.thinking ? { thinking: m.thinking } : {}),
          ...(m.toolCalls && m.toolCalls.length > 0 ? { toolCalls: m.toolCalls } : {}),
          ...(m.toolCallId ? { toolCallId: m.toolCallId } : {}),
          ...(m.toolName ? { toolName: m.toolName } : {}),
          ...(m.model ? { model: m.model } : {}),
          ...(m.usage && Object.keys(m.usage).length > 0 ? { usage: m.usage } : {}),
          ...(m.attachments && m.attachments.length > 0 ? { attachments: m.attachments } : {}),
          createdAt: m.createdAt,
        })),
      },
    }
  }

  /**
   * Imports sessions & linked projects from external PC AI applications (Claude Code, Codex,
   * Antigravity, Gemini CLI, Copilot, ZCode, OpenCode) or native Lessgravity JSON bundles —
   * preserving messages, thinking, tool calls/results, token/cost usage, attachments, execution
   * plans, subagent transcripts, workspace files, and session-temp artifacts.
   */
  async importExternalSessions(
    auth: AuthContext,
    items: RichExternalSessionImportItem[],
    opts?: { overwriteExisting?: boolean }
  ): Promise<{
    importedSessions: number
    updatedSessions: number
    skippedDuplicates: number
    createdProjects: number
    importedMessages: number
    importedSubagents: number
    importedFiles: number
    sessionIds: string[]
  }> {
    const existingProjects = await this.listProjects(auth)
    const projectByRoot = new Map<string, ProjectRecord>()
    for (const p of existingProjects) {
      if (p.rootPath && !this.isEphemeralOrAppWorkspacePath(p.rootPath)) {
        projectByRoot.set(p.rootPath.replace(/[/\\]+$/, "").toLowerCase(), p)
      }
    }

    const existingSessions = await this.listSessions(auth, 2000)
    const existingByKey = new Map<string, SessionRecord>()
    for (const s of existingSessions) {
      const imp = s.metadata?.importedFrom as { externalKey?: string } | undefined
      if (imp?.externalKey) existingByKey.set(String(imp.externalKey), s)
    }

    let importedSessions = 0
    let updatedSessions = 0
    let skippedDuplicates = 0
    let createdProjects = 0
    let importedMessages = 0
    let importedSubagents = 0
    let importedFilesCount = 0
    const sessionIds: string[] = []

    for (const item of items.slice(0, 200)) {
      const extKey = String(item.externalKey || "").trim()
      const hasMsgs = Array.isArray(item.messages) && item.messages.length > 0
      const hasSubs = Array.isArray(item.subagents) && item.subagents.length > 0
      if (!extKey || (!hasMsgs && !hasSubs)) continue

      const existingSess = existingByKey.get(extKey)
      const isOverwrite = Boolean(existingSess && opts?.overwriteExisting)
      if (existingSess && !isOverwrite) {
        skippedDuplicates++
        continue
      }
      if (existingSess && existingSess.status === "running") {
        skippedDuplicates++
        continue
      }

      let projectId: string | null = existingSess?.projectId ?? null
      const rawRoot = (item.projectRootPath || "").trim().replace(/[/\\]+$/, "")
      const isRealProjectRoot = Boolean(rawRoot) && !this.isEphemeralOrAppWorkspacePath(rawRoot)
      const normRoot = isRealProjectRoot ? rawRoot : ""
      if (normRoot) {
        const lookupKey = normRoot.toLowerCase()
        let proj = projectByRoot.get(lookupKey)
        if (!proj) {
          const derivedName =
            (item.projectName || "").trim() ||
            normRoot.split(/[/\\]/).filter(Boolean).pop() ||
            "Импортированный проект"
          proj = await this.createProject(auth, {
            name: derivedName,
            rootPath: normRoot,
            description: `Импортировано из ${item.sourceApp}`,
          })
          projectByRoot.set(lookupKey, proj)
          createdProjects++
        }
        projectId = proj.id
      }

      const id = existingSess ? existingSess.id : generateId("sess")
      const createdAt = item.createdAt || existingSess?.createdAt || new Date().toISOString()
      const updatedAt = item.updatedAt || createdAt
      this.sandbox.setSessionScope(id, projectId)
      const sandboxPath = projectId
        ? this.sandbox.ensureProjectWorkspace(projectId)
        : this.sandbox.ensureSessionWorkspace(id)
      const title =
        (item.title || "").trim().slice(0, 96) ||
        existingSess?.title ||
        `${item.sourceApp} (${createdAt.slice(0, 10)})`
      const migratedDir = (item.migratedAppDataDir || "").trim()
      const runtime = item.runtime ? normalizeHarnessId(item.runtime) : "vanilla"
      const lastMsgModel = Array.isArray(item.messages)
        ? [...item.messages].reverse().find((m) => typeof m.model === "string" && m.model.trim())?.model
        : undefined
      const normSessionModel = this.normalizeImportedModelAndEffort(
        item.model?.trim() || lastMsgModel || existingSess?.model || "auto",
        item.reasoningEffort
      )
      const sanitizedPlan = this.sanitizeImportedPlan(item.plan)
      const sanitizedCustomSubs = this.sanitizeImportedCustomSubagents(item.customSubagents)
      const permMode: PcPermissionMode | undefined =
        item.permissionMode === "ask_always" ||
        item.permissionMode === "ask_smart" ||
        item.permissionMode === "full_access"
          ? item.permissionMode
          : undefined

      const metadata: Record<string, unknown> = {
        ...(existingSess?.metadata || {}),
        importedFrom: {
          sourceApp: item.sourceApp,
          externalKey: extKey,
          importedAt: new Date().toISOString(),
          ...(migratedDir ? { migratedAppDataDir: migratedDir } : {}),
        },
        ...(normRoot ? { workingDir: normRoot } : migratedDir ? { workingDir: migratedDir } : {}),
        ...(typeof item.harnessSessionId === "string" && item.harnessSessionId.trim()
          ? { harnessSessionId: item.harnessSessionId.trim() }
          : {}),
        ...(normSessionModel.effort ? { reasoningEffort: normSessionModel.effort } : {}),
        ...(permMode ? { permissionMode: permMode } : {}),
        ...(sanitizedPlan ? { plan: sanitizedPlan } : {}),
        ...(sanitizedCustomSubs ? { customSubagents: sanitizedCustomSubs } : {}),
      }
      // On re-import overwrite, wipe stale compaction/interrupted state and clear old personal temp files
      // so stale Dec-1 artifacts or broken compactions never haunt a freshly overwritten session!
      if (isOverwrite) {
        delete metadata.contextCompaction
        delete metadata.contextCompactions
        delete metadata.interrupted
        delete metadata.followgState
        if ("plan" in item && item.plan === null && "plan" in metadata) {
          delete metadata.plan
        }
        this.sandbox.clearSessionPersonalTemp(id)
      }

      if (existingSess) {
        await this.database.execute("DELETE FROM session_messages WHERE session_id = ?", [id])
        await this.database.execute(
          `UPDATE sessions
           SET project_id = ?, title = ?, model = ?, runtime = ?, system_prompt = ?,
               sandbox_path = ?, git_repo_url = ?, git_branch = ?, metadata_json = ?, updated_at = ?
           WHERE id = ?`,
          [
            projectId,
            title,
            normSessionModel.model || existingSess.model || "auto",
            runtime,
            typeof item.systemPrompt === "string" ? item.systemPrompt : existingSess.systemPrompt || "",
            sandboxPath,
            typeof item.gitRepoUrl === "string" ? item.gitRepoUrl : existingSess.gitRepoUrl || "",
            typeof item.gitBranch === "string" ? item.gitBranch : existingSess.gitBranch || "",
            JSON.stringify(metadata),
            updatedAt,
            id,
          ]
        )
      } else {
        await this.database.execute(
          `INSERT INTO sessions (
            id, user_id, project_id, title, model, runtime, system_prompt, sandbox_path,
            git_repo_url, git_branch, status, metadata_json, created_at, updated_at
          ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'idle', ?, ?, ?)`,
          [
            id,
            auth.userId,
            projectId,
            title,
            normSessionModel.model || "auto",
            runtime,
            typeof item.systemPrompt === "string" ? item.systemPrompt : "",
            sandboxPath,
            typeof item.gitRepoUrl === "string" ? item.gitRepoUrl : "",
            typeof item.gitBranch === "string" ? item.gitBranch : "",
            JSON.stringify(metadata),
            createdAt,
            updatedAt,
          ]
        )
      }

      if (sanitizedPlan) {
        try {
          this.sandbox.writeSessionTempFile(id, "PLAN.md", this.formatPlanMarkdown(sanitizedPlan))
        } catch {
          // non-fatal
        }
      }

      const personalTempDir = this.sandbox.getSessionPersonalTempDir(id)
      const hasSubagentsField = Array.isArray(item.subagents) || Array.isArray(item.subagentMessages)
      if (
        (Array.isArray(item.subagents) && item.subagents.length > 0) ||
        (isOverwrite && hasSubagentsField)
      ) {
        importedSubagents += this.subagentHub.importRuns(
          id,
          personalTempDir,
          Array.isArray(item.subagents) ? item.subagents : [],
          Array.isArray(item.subagentMessages) ? item.subagentMessages : [],
          { replace: isOverwrite }
        )
      }

      const written = await this.writeImportedFilesAndMessages(id, sandboxPath, {
        defaultCreatedAt: createdAt,
        defaultModel: normSessionModel.model || existingSess?.model || "auto",
        sourceApp: item.sourceApp,
        importedFiles: item.importedFiles,
        importedTempFiles: item.importedTempFiles,
        messages: item.messages,
        startSeq: 0,
        initialPromptTokens: 0,
      })
      importedFilesCount += written.importedFiles
      importedMessages += written.importedMessages

      if (isOverwrite) {
        updatedSessions++
      } else {
        existingByKey.set(extKey, (await this.getSession(id)) || existingSess!)
        importedSessions++
      }
      sessionIds.push(id)
    }

    if (importedSessions > 0 || updatedSessions > 0) {
      this.bus.publish({
        type: "session.updated",
        userId: auth.userId,
        payload: { action: "imported", importedSessions, updatedSessions, createdProjects },
      })
    }

    return {
      importedSessions,
      updatedSessions,
      skippedDuplicates,
      createdProjects,
      importedMessages,
      importedSubagents,
      importedFiles: importedFilesCount,
      sessionIds,
    }
  }

  /**
   * Normalizes imported external model IDs into Lessgravity's canonical base model + reasoningEffort pair
   * (e.g. `gemini-4-neon-xhigh` → `{ model: "gemini-4-neon", effort: "xhigh" }`,
   * `claude-sonnet-5-5-high` → `{ model: "claude-sonnet-5.5", effort: "high" }`).
   */
  private normalizeImportedModelAndEffort(
    rawModel: string | null | undefined,
    explicitEffort?: string | null
  ): { model: string; effort?: string } {
    const cleaned = String(rawModel || "").trim()
    const cleanExplicitEffort =
      typeof explicitEffort === "string" && explicitEffort.trim()
        ? explicitEffort.trim().toLowerCase()
        : undefined
    if (!cleaned || cleaned.toLowerCase() === "auto") {
      return {
        model: cleaned || "auto",
        ...(cleanExplicitEffort ? { effort: cleanExplicitEffort } : {}),
      }
    }
    const ref = parseProviderModelRef(cleaned)
    const unprefixed = ref.provider
      ? ref.model
      : cleaned.replace(/^(?:copilot|github-copilot|antigravity|google|vertex|anthropic|openai)\//i, "")
    let { baseId, effort } = parseEffortVariant(unprefixed)
    if (!effort && /-thinking$/i.test(baseId)) {
      baseId = baseId.replace(/-thinking$/i, "")
      effort = "high"
    }
    const canonical = canonicalModelKey(baseId) || baseId
    const finalEffort = cleanExplicitEffort || effort || undefined
    return { model: canonical, ...(finalEffort ? { effort: finalEffort } : {}) }
  }

  private inferProviderName(model: string, sourceApp = ""): string {
    const src = String(sourceApp || "").toLowerCase()
    const mdl = String(model || "").trim().toLowerCase()
    if (src.includes("antigravity")) return "antigravity"
    if (src.includes("copilot")) return "copilot"
    if (src.includes("zcode")) return "zcode"
    if (src.includes("codex")) return "codex"
    if (src.includes("opencode")) return "opencode"
    if (src.includes("gemini")) return "gemini"
    if (src.includes("claude")) return "claude"
    if (mdl.startsWith("gemini-")) return "gemini"
    if (mdl.startsWith("claude-")) return "claude"
    if (/^(?:gpt-|o[134](?:-|$)|codex)/.test(mdl)) return "openai"
    if (mdl.startsWith("glm-")) return "zcode"
    if (mdl.startsWith("deepseek")) return "deepseek"
    if (mdl.startsWith("kimi")) return "kimi"
    if (mdl.startsWith("grok")) return "xai"
    return ""
  }

  private normalizeImportedUsage(
    m: RichExternalSessionImportItem["messages"][number],
    role: SessionMessageRecord["role"],
    sourceApp: string,
    defaultModel: string,
    runningPromptTokens: number,
    prevMsgTs: number
  ): { usageObj: Record<string, unknown>; nextRunningPromptTokens: number; curTs: number } {
    const text = String(m.content || "")
    const think = String(m.thinking || "")
    const toolCallsStr =
      Array.isArray(m.toolCalls) && m.toolCalls.length > 0 ? JSON.stringify(m.toolCalls) : ""
    const curTs = m.createdAt ? Date.parse(m.createdAt) : 0
    const nextPromptTok =
      runningPromptTokens +
      Math.max(1, estimateTokens(text) + estimateTokens(think) + estimateTokens(toolCallsStr))

    if (role !== "assistant") {
      return { usageObj: {}, nextRunningPromptTokens: nextPromptTok, curTs }
    }

    const baseUsage =
      m.usage && typeof m.usage === "object" && !Array.isArray(m.usage) ? { ...m.usage } : {}
    const msgModel = String(m.model || baseUsage.model || defaultModel || "auto")
    const inferredProv = this.inferProviderName(msgModel, sourceApp)
    const provider =
      typeof baseUsage.provider === "string" && baseUsage.provider.trim() && baseUsage.provider !== "unknown"
        ? baseUsage.provider.trim()
        : inferredProv

    let inTok =
      typeof baseUsage.inputTokens === "number" && Number.isFinite(baseUsage.inputTokens)
        ? Math.max(0, Math.round(baseUsage.inputTokens))
        : 0
    let outTok =
      typeof baseUsage.outputTokens === "number" && Number.isFinite(baseUsage.outputTokens)
        ? Math.max(0, Math.round(baseUsage.outputTokens))
        : 0
    let cachedTok =
      typeof baseUsage.cachedTokens === "number" && Number.isFinite(baseUsage.cachedTokens)
        ? Math.max(0, Math.round(baseUsage.cachedTokens))
        : 0

    if (cachedTok > inTok) {
      inTok = inTok + cachedTok
    }

    let estimated = false
    if (inTok === 0 && outTok === 0) {
      outTok = Math.max(1, estimateTokens(text) + estimateTokens(think) + estimateTokens(toolCallsStr))
      inTok = Math.max(1, runningPromptTokens)
      estimated = true
    }

    let latencyMs =
      typeof baseUsage.latencyMs === "number" && Number.isFinite(baseUsage.latencyMs) && baseUsage.latencyMs > 0
        ? Math.round(baseUsage.latencyMs)
        : 0
    if (latencyMs === 0 && Number.isFinite(curTs) && curTs > 0 && Number.isFinite(prevMsgTs) && prevMsgTs > 0) {
      const gap = curTs - prevMsgTs
      if (gap > 0 && gap <= 10 * 60_000) {
        latencyMs = Math.round(gap)
      }
    }

    let costUsd =
      typeof baseUsage.costUsd === "number" && Number.isFinite(baseUsage.costUsd)
        ? baseUsage.costUsd
        : undefined
    let billingMode = typeof baseUsage.billingMode === "string" ? baseUsage.billingMode : ""

    if (costUsd === undefined || (costUsd <= 0 && (inTok > 0 || outTok > 0))) {
      const srcLower = String(sourceApp || "").toLowerCase()
      const isSubApp =
        srcLower.includes("antigravity") ||
        srcLower.includes("copilot") ||
        srcLower.includes("zcode") ||
        srcLower.includes("codex") ||
        srcLower.includes("claude") ||
        srcLower.includes("opencode") ||
        srcLower.includes("gemini")
      const resolved = pricingRegistry.resolveRequestCost({
        modelId: msgModel,
        provider: (provider || "openai") as ProviderId,
        authType: isSubApp ? "oauth" : "api_key",
        usage: { inputTokens: inTok, outputTokens: outTok, cachedTokens: cachedTok },
      })
      billingMode = billingMode || (isSubApp ? "subscription" : "per_token")
      costUsd = resolved.costUsd
    } else if (!billingMode) {
      billingMode = costUsd > 0 ? "per_token" : "subscription"
    }

    return {
      usageObj: {
        ...baseUsage,
        inputTokens: inTok,
        outputTokens: outTok,
        cachedTokens: Math.min(cachedTok, inTok),
        ...(latencyMs > 0 ? { latencyMs } : {}),
        ...(provider ? { provider } : {}),
        costUsd,
        billingMode,
        ...(estimated ? { estimated: true } : {}),
      },
      nextRunningPromptTokens: nextPromptTok,
      curTs,
    }
  }

  private async writeImportedFilesAndMessages(
    sessionId: string,
    sandboxPath: string,
    opts: {
      defaultCreatedAt: string
      defaultModel: string
      sourceApp: string
      importedFiles?: RichExternalSessionImportItem["importedFiles"]
      importedTempFiles?: RichExternalSessionImportItem["importedTempFiles"]
      messages?: RichExternalSessionImportItem["messages"]
      startSeq?: number
      initialPromptTokens?: number
    }
  ): Promise<{ importedMessages: number; importedFiles: number }> {
    let importedFilesCount = 0
    let importedMessages = 0

    if (Array.isArray(opts.importedFiles) && opts.importedFiles.length > 0) {
      const blockedImportRootDirs = new Set([
        ".zcode",
        ".claude",
        ".codex",
        ".cursor",
        ".antigravity",
        ".gemini",
        ".opencode",
        ".video_agent",
        ".idea",
        ".vscode",
        ".lg_tmp",
        "__macosx",
      ])
      for (const f of opts.importedFiles) {
        const cleanRel = this.normalizeSafeRelativeImportPath(f?.path || "")
        if (!cleanRel || typeof f.data !== "string") continue
        const firstSeg = cleanRel.split("/")[0]?.toLowerCase() || ""
        if (blockedImportRootDirs.has(firstSeg)) continue
        try {
          const buf =
            f.encoding === "utf8" ? Buffer.from(f.data, "utf8") : Buffer.from(f.data, "base64")
          if (buf.byteLength > 10 * 1024 * 1024) continue
          this.sandbox.writeBinaryFile(sandboxPath, cleanRel, buf)
          importedFilesCount++
        } catch {
          // skip unsafe or invalid path cleanly
        }
      }
    }

    if (Array.isArray(opts.importedTempFiles) && opts.importedTempFiles.length > 0) {
      for (const f of opts.importedTempFiles) {
        const rawPath = String(f?.path || "").replace(/\\/g, "/").replace(/^\/+/, "").replace(/^temp\//i, "")
        const cleanRel = this.normalizeSafeRelativeImportPath(rawPath)
        if (!cleanRel || cleanRel === "subagents/hub.json" || typeof f.data !== "string") continue
        try {
          const buf =
            f.encoding === "utf8" ? Buffer.from(f.data, "utf8") : Buffer.from(f.data, "base64")
          if (buf.byteLength > 10 * 1024 * 1024) continue
          this.sandbox.writeSessionTempPersonalBinary(sessionId, cleanRel, buf)
          importedFilesCount++
        } catch {
          // skip unsafe or invalid temp path cleanly
        }
      }
    }

    const rawMessages = Array.isArray(opts.messages) ? opts.messages : []
    if (rawMessages.length === 0) {
      return { importedMessages, importedFiles: importedFilesCount }
    }

    let seq = opts.startSeq ?? 0
    let runningPromptTokens = opts.initialPromptTokens ?? 0
    let prevMsgTs = 0

    const preparedRows: Array<unknown[]> = []
    for (const m of rawMessages) {
      const text = String(m.content || "")
      const think = String(m.thinking || "")
      const validToolCalls: CanonicalToolCall[] = Array.isArray(m.toolCalls)
        ? m.toolCalls
            .filter(
              (tc): tc is CanonicalToolCall =>
                Boolean(tc) &&
                typeof tc === "object" &&
                typeof tc.name === "string" &&
                tc.name.trim().length > 0
            )
            .map((tc, idx) => ({
              id: typeof tc.id === "string" && tc.id.trim() ? tc.id.trim() : generateId(`imp_${idx}`),
              name: tc.name.trim(),
              arguments:
                typeof tc.arguments === "string" ? tc.arguments : JSON.stringify(tc.arguments ?? {}),
              ...(typeof tc.thoughtSignature === "string" && tc.thoughtSignature
                ? { thoughtSignature: tc.thoughtSignature }
                : {}),
            }))
        : []
      const rawAttachments = Array.isArray(m.attachments)
        ? m.attachments.filter((att) => {
            if (!att || typeof att !== "object" || typeof att.name !== "string") return false
            const textBytes =
              typeof att.textContent === "string" ? Buffer.byteLength(att.textContent, "utf8") : 0
            const dataBytes =
              typeof att.dataUrl === "string" ? Math.floor((att.dataUrl.length * 3) / 4) : 0
            return textBytes <= 6 * 1024 * 1024 && dataBytes <= 6 * 1024 * 1024
          })
        : []
      const storedAttachments =
        rawAttachments.length > 0
          ? await this.persistUploadedAttachments(sessionId, rawAttachments, { mirrorToPc: false })
          : []

      if (
        !text.trim() &&
        !think.trim() &&
        validToolCalls.length === 0 &&
        storedAttachments.length === 0
      ) {
        continue
      }

      seq++
      const msgId = generateId("msg")
      const role = m.role === "assistant" || m.role === "system" || m.role === "tool" ? m.role : "user"
      const normMsgModel = m.model ? this.normalizeImportedModelAndEffort(m.model) : null
      const msgForUsage = normMsgModel
        ? {
            ...m,
            model: normMsgModel.model,
            usage: {
              ...(m.usage && typeof m.usage === "object" ? m.usage : {}),
              ...(normMsgModel.effort && !(m.usage as Record<string, unknown> | undefined)?.reasoningEffort
                ? { reasoningEffort: normMsgModel.effort }
                : {}),
            },
          }
        : m
      const enriched = this.normalizeImportedUsage(
        msgForUsage,
        role,
        opts.sourceApp,
        opts.defaultModel,
        runningPromptTokens,
        prevMsgTs
      )
      runningPromptTokens = enriched.nextRunningPromptTokens
      if (Number.isFinite(enriched.curTs) && enriched.curTs > 0) prevMsgTs = enriched.curTs

      preparedRows.push([
        msgId,
        sessionId,
        seq,
        role,
        text,
        think,
        validToolCalls.length > 0 ? JSON.stringify(validToolCalls) : null,
        m.toolCallId || null,
        m.toolName || null,
        normMsgModel ? normMsgModel.model : m.model || "",
        JSON.stringify(enriched.usageObj),
        JSON.stringify(storedAttachments),
        m.createdAt || opts.defaultCreatedAt,
      ])
    }

    const SQL_BATCH_SIZE = 200
    for (let i = 0; i < preparedRows.length; i += SQL_BATCH_SIZE) {
      const batch = preparedRows.slice(i, i + SQL_BATCH_SIZE)
      const placeholders = batch
        .map(() => "(?, ?, ?, ?, ?, ?, ?, ?, ?, ?, '', ?, ?, ?)")
        .join(", ")
      const flatParams: unknown[] = []
      for (const r of batch) flatParams.push(...r)
      await this.database.execute(
        `INSERT INTO session_messages (
          id, session_id, seq, role, content, thinking, tool_calls_json,
          tool_call_id, tool_name, model, account_id, usage_json, attachments_json, created_at
        ) VALUES ${placeholders}`,
        flatParams
      )
      importedMessages += batch.length
    }

    return { importedMessages, importedFiles: importedFilesCount }
  }

  /**
   * Appends additional chunked messages, subagents, or files onto an existing imported session
   * so arbitrarily large sessions (1000s of turns or dozens of MB of artifacts) import cleanly
   * without triggering HTTP 413 payload limits.
   */
  async appendImportedSessionData(
    auth: AuthContext,
    sessionId: string,
    chunk: {
      messages?: RichExternalSessionImportItem["messages"]
      subagents?: RichExternalSessionImportItem["subagents"]
      subagentMessages?: RichExternalSessionImportItem["subagentMessages"]
      importedFiles?: RichExternalSessionImportItem["importedFiles"]
      importedTempFiles?: RichExternalSessionImportItem["importedTempFiles"]
    }
  ): Promise<{ appendedMessages: number; appendedSubagents: number; appendedFiles: number }> {
    const session = await this.getSession(sessionId)
    if (!session) throw new Error("Session not found")
    if (session.userId !== auth.userId && auth.role !== "admin") {
      throw new Error("Forbidden")
    }

    const maxSeqRow = await this.database.queryOne<{ max_seq: number | null; bytes: number | null }>(
      `SELECT COALESCE(MAX(seq), 0) AS max_seq,
              COALESCE(SUM(octet_length(COALESCE(content, '')) + octet_length(COALESCE(thinking, ''))), 0) AS bytes
       FROM session_messages WHERE session_id = ?`,
      [sessionId]
    )
    const startSeq = Number(maxSeqRow?.max_seq || 0)
    const existingApproxTokens = Math.max(0, Math.round(Number(maxSeqRow?.bytes || 0) / 4))

    const importedMeta = session.metadata?.importedFrom as { sourceApp?: string } | undefined
    const res = await this.writeImportedFilesAndMessages(sessionId, session.sandboxPath, {
      defaultCreatedAt: session.createdAt,
      defaultModel: session.model,
      sourceApp: importedMeta?.sourceApp || "Lessgravity",
      importedFiles: chunk.importedFiles,
      importedTempFiles: chunk.importedTempFiles,
      messages: chunk.messages,
      startSeq,
      initialPromptTokens: existingApproxTokens,
    })

    let appendedSubagents = 0
    if (
      (Array.isArray(chunk.subagents) && chunk.subagents.length > 0) ||
      (Array.isArray(chunk.subagentMessages) && chunk.subagentMessages.length > 0)
    ) {
      const personalTempDir = this.sandbox.getSessionPersonalTempDir(sessionId)
      appendedSubagents = this.subagentHub.importRuns(
        sessionId,
        personalTempDir,
        Array.isArray(chunk.subagents) ? chunk.subagents : [],
        Array.isArray(chunk.subagentMessages) ? chunk.subagentMessages : [],
        { replace: false }
      )
    }

    if (res.importedMessages > 0 || appendedSubagents > 0) {
      this.bus.publish({
        type: "session.updated",
        userId: session.userId,
        sessionId,
        payload: { session },
      })
    }

    return {
      appendedMessages: res.importedMessages,
      appendedSubagents,
      appendedFiles: res.importedFiles,
    }
  }

  private async resolveAccessibleSessionBySelector(
    auth: AuthContext,
    selector: string
  ): Promise<{ session: SessionRecord | null; error?: string }> {
    const clean = String(selector || "").trim()
    if (!clean) return { session: null, error: "session_id is required" }

    const direct = await this.getSession(clean)
    if (direct) {
      if (direct.userId !== auth.userId && auth.role !== "admin") {
        return { session: null, error: "Forbidden: target session belongs to another user" }
      }
      return { session: direct }
    }

    const visible = await this.listSessions(auth)
    const lower = clean.toLowerCase()
    const exact = visible.filter((s) => s.title.trim().toLowerCase() === lower)
    if (exact.length === 1) return { session: exact[0] }
    if (exact.length > 1) {
      return {
        session: null,
        error: `Multiple sessions match title '${clean}'. Specify exact session_id: ${exact
          .slice(0, 5)
          .map((s) => `${s.id} ("${s.title}")`)
          .join(", ")}`,
      }
    }

    const partial = visible.filter((s) => s.title.toLowerCase().includes(lower))
    if (partial.length === 1) return { session: partial[0] }
    if (partial.length > 1) {
      return {
        session: null,
        error: `Ambiguous session title '${clean}'. Matching sessions: ${partial
          .slice(0, 5)
          .map((s) => `${s.id} ("${s.title}")`)
          .join(", ")}`,
      }
    }
    return { session: null, error: `Session '${clean}' not found` }
  }

  private async waitForCrossSessionReply(
    targetSessionId: string,
    afterSeq: number,
    waitSec: number,
    signal?: AbortSignal
  ): Promise<{
    completed: boolean
    timedOut: boolean
    status: string
    reply: string | null
    error: string | null
    latestSeq: number
  }> {
    const timeoutMs = Math.max(1_000, Math.min(120_000, Math.round(waitSec * 1000)))
    const readLatestReply = async () => {
      const latestSession = await this.getSession(targetSessionId)
      const msgs = await this.listMessages(targetSessionId, afterSeq)
      const lastAssistant = [...msgs]
        .reverse()
        .find((m) => m.role === "assistant" && typeof m.content === "string" && m.content.trim().length > 0)
      const latestSeq = msgs.reduce((mx, m) => Math.max(mx, m.seq), afterSeq)
      return {
        status: latestSession?.status || "idle",
        reply: lastAssistant ? lastAssistant.content.slice(0, 12_000) : null,
        latestSeq,
      }
    }

    // Fast path: if already idle and produced a reply after afterSeq
    if (!this.activeRunIds.has(targetSessionId)) {
      const snap = await readLatestReply()
      if (snap.reply) {
        return { completed: true, timedOut: false, status: snap.status, reply: snap.reply, error: null, latestSeq: snap.latestSeq }
      }
    }

    let statusError: string | null = null
    let settledStatus: string | null = null
    let timedOut = false

    await new Promise<void>((resolveWait) => {
      let done = false
      const finish = () => {
        if (done) return
        done = true
        clearTimeout(timer)
        unsub()
        signal?.removeEventListener("abort", onAbort)
        resolveWait()
      }
      const onAbort = () => {
        timedOut = true
        finish()
      }
      const timer = setTimeout(() => {
        timedOut = true
        finish()
      }, timeoutMs)
      const unsub = this.bus.subscribe((ev) => {
        if (ev.sessionId !== targetSessionId) return
        if (ev.type === "session.status") {
          const st = String(ev.payload?.status || "")
          if (st === "idle" || st === "error" || st === "awaiting_user_input" || st === "awaiting_pc_approval") {
            settledStatus = st
            if (st === "error" && typeof ev.payload?.error === "string") {
              statusError = ev.payload.error
            }
            finish()
          }
        }
      })
      if (signal?.aborted) {
        onAbort()
      } else {
        signal?.addEventListener("abort", onAbort, { once: true })
      }
    })

    const snap = await readLatestReply()
    const finalStatus = settledStatus || snap.status
    return {
      completed: !timedOut && (finalStatus === "idle" || finalStatus === "error"),
      timedOut,
      status: finalStatus,
      reply: snap.reply,
      error: statusError,
      latestSeq: snap.latestSeq,
    }
  }

  private async executeCrossSessionTool(
    auth: AuthContext,
    currentSession: SessionRecord,
    runId: string,
    name: "sessions_list" | "sessions_read" | "sessions_create" | "sessions_send_message",
    args: Record<string, unknown>,
    signal?: AbortSignal
  ): Promise<unknown> {
    if (name === "sessions_list") {
      const query = typeof args.query === "string" ? args.query.trim().toLowerCase() : ""
      const rawProject = typeof args.project_id === "string" ? args.project_id.trim() : ""
      const filterProjectId =
        rawProject === "current" ? currentSession.projectId || null : rawProject || undefined
      const statusFilter = typeof args.status === "string" ? args.status.trim() : "all"
      const limit = Math.max(1, Math.min(80, Math.floor(Number(args.limit) || 25)))

      const [allSessions, projects] = await Promise.all([
        this.listSessions(auth),
        this.listProjects(auth),
      ])
      const projNameById = new Map(projects.map((p) => [p.id, p.name]))

      const filtered = allSessions.filter((s) => {
        if (filterProjectId !== undefined && (s.projectId || null) !== filterProjectId) return false
        if (statusFilter && statusFilter !== "all" && s.status !== statusFilter) return false
        if (query && !s.title.toLowerCase().includes(query) && !s.id.toLowerCase().includes(query)) {
          return false
        }
        return true
      })

      const page = filtered.slice(0, limit)
      const items = await Promise.all(
        page.map(async (s) => {
          const statsRow = await this.database.queryOne<{ cnt: number }>(
            "SELECT COUNT(*) AS cnt FROM session_messages WHERE session_id = ?",
            [s.id]
          )
          const lastRow = await this.database.queryOne<{ role: string; content: string; seq: number }>(
            "SELECT role, content, seq FROM session_messages WHERE session_id = ? AND role IN ('user', 'assistant') ORDER BY seq DESC LIMIT 1",
            [s.id]
          )
          return {
            id: s.id,
            title: s.title,
            isCurrent: s.id === currentSession.id,
            projectId: s.projectId,
            projectName: s.projectId ? projNameById.get(s.projectId) || null : null,
            status: s.status,
            model: s.model,
            runtime: s.runtime,
            messageCount: Number(statsRow?.cnt || 0),
            lastSeq: lastRow ? Number(lastRow.seq) : 0,
            lastMessageRole: lastRow?.role || null,
            lastMessagePreview: lastRow?.content
              ? String(lastRow.content).replace(/\s+/g, " ").trim().slice(0, 200)
              : null,
            updatedAt: s.updatedAt,
          }
        })
      )

      return {
        ok: true,
        currentSessionId: currentSession.id,
        totalMatched: filtered.length,
        sessions: items,
      }
    }

    if (name === "sessions_read") {
      const selector = String(args.session_id || "").trim()
      const resolved = await this.resolveAccessibleSessionBySelector(auth, selector)
      if (!resolved.session) {
        return { ok: false, error: resolved.error || "Session not found" }
      }
      const target = resolved.session
      const limit = Math.max(1, Math.min(60, Math.floor(Number(args.limit) || 20)))
      const includeTools = Boolean(args.include_tools)
      const beforeSeq =
        typeof args.before_seq === "number" && Number.isFinite(args.before_seq) && args.before_seq > 0
          ? Math.floor(args.before_seq)
          : null
      const afterSeq =
        typeof args.after_seq === "number" && Number.isFinite(args.after_seq) && args.after_seq > 0
          ? Math.floor(args.after_seq)
          : null

      const allMsgs = await this.listMessages(target.id)
      const roleFiltered = includeTools
        ? allMsgs
        : allMsgs.filter((m) => m.role === "user" || m.role === "assistant")
      const rangeFiltered = roleFiltered.filter((m) => {
        if (beforeSeq !== null && m.seq >= beforeSeq) return false
        if (afterSeq !== null && m.seq <= afterSeq) return false
        return true
      })

      const sliced = afterSeq !== null ? rangeFiltered.slice(0, limit) : rangeFiltered.slice(-limit)
      const hasMore = rangeFiltered.length > sliced.length

      return {
        ok: true,
        session: {
          id: target.id,
          title: target.title,
          projectId: target.projectId,
          status: target.status,
          model: target.model,
          runtime: target.runtime,
          updatedAt: target.updatedAt,
        },
        totalMessages: allMsgs.length,
        returnedCount: sliced.length,
        hasMore,
        messages: sliced.map((m) => ({
          seq: m.seq,
          role: m.role,
          model: m.model || undefined,
          createdAt: m.createdAt,
          ...(m.toolName ? { toolName: m.toolName } : {}),
          ...(m.toolCalls && m.toolCalls.length > 0
            ? { toolCalls: m.toolCalls.map((tc) => tc.name) }
            : {}),
          content:
            m.role === "tool"
              ? m.content.slice(0, 1200) + (m.content.length > 1200 ? "… [truncated]" : "")
              : m.content.slice(0, 3500) + (m.content.length > 3500 ? "… [truncated]" : ""),
        })),
      }
    }

    if (name === "sessions_create") {
      const title = String(args.title || "").replace(/\s+/g, " ").trim().slice(0, 90)
      if (!title) return { ok: false, error: "title is required" }

      const rawProject = typeof args.project_id === "string" ? args.project_id.trim() : ""
      const projectId =
        rawProject === "current"
          ? currentSession.projectId
          : rawProject
            ? rawProject
            : null
      const model =
        typeof args.model === "string" && args.model.trim()
          ? args.model.trim()
          : currentSession.model || "auto"
      const runtime =
        typeof args.runtime === "string" && args.runtime.trim()
          ? (args.runtime.trim() as HarnessId)
          : "vanilla"
      const systemPrompt = typeof args.system_prompt === "string" ? args.system_prompt.slice(0, 12_000) : undefined
      const inheritedPerm =
        (currentSession.metadata?.permissionMode as PcPermissionMode | undefined) || undefined

      const created = await this.createSession(auth, {
        title,
        projectId,
        model,
        runtime,
        ...(systemPrompt !== undefined ? { systemPrompt } : {}),
        ...(inheritedPerm ? { permissionMode: inheritedPerm } : {}),
      })

      const originCtx = this.getLastClientContext(currentSession)
      if (originCtx) {
        await this.recordRequestClientContext(created.id, originCtx)
      }

      const initialMessage = typeof args.initial_message === "string" ? args.initial_message.trim() : ""
      const waitSec =
        typeof args.wait_for_reply_sec === "number" && Number.isFinite(args.wait_for_reply_sec)
          ? Math.max(0, Math.min(120, args.wait_for_reply_sec))
          : 0

      if (!initialMessage) {
        return {
          ok: true,
          session: {
            id: created.id,
            title: created.title,
            projectId: created.projectId,
            model: created.model,
            runtime: created.runtime,
            status: created.status,
          },
        }
      }

      const curDepth = this.crossSessionDepthByRunId.get(runId) || 0
      if (curDepth >= 3) {
        return {
          ok: true,
          session: { id: created.id, title: created.title, projectId: created.projectId, model: created.model },
          warning: "Cross-session auto-dispatch depth limit (3) reached; session created without auto-running initial_message.",
        }
      }

      const framedContent = `[Сообщение из чата «${currentSession.title}» (${currentSession.id})]\n\n${initialMessage}`
      const dispatched = await this.enqueueUserMessage(auth, created.id, {
        content: framedContent,
        model,
        ...(inheritedPerm ? { permissionMode: inheritedPerm } : {}),
        ...(originCtx ? { clientContext: originCtx } : {}),
      })
      if (dispatched.runId) {
        this.crossSessionDepthByRunId.set(dispatched.runId, curDepth + 1)
        if (this.crossSessionDepthByRunId.size > 500) {
          const oldest = this.crossSessionDepthByRunId.keys().next().value
          if (oldest) this.crossSessionDepthByRunId.delete(oldest)
        }
      }

      let waitResult: Awaited<ReturnType<AgentSessionRunner["waitForCrossSessionReply"]>> | null = null
      if (waitSec > 0 && !dispatched.queued) {
        waitResult = await this.waitForCrossSessionReply(
          created.id,
          dispatched.userMessage?.seq || 0,
          waitSec,
          signal
        )
      }

      return {
        ok: true,
        session: {
          id: created.id,
          title: created.title,
          projectId: created.projectId,
          model: created.model,
          runtime: created.runtime,
        },
        dispatched: {
          queued: dispatched.queued,
          runId: dispatched.runId || null,
          userMessageSeq: dispatched.userMessage?.seq || null,
        },
        ...(waitResult ? { replyResult: waitResult } : {}),
      }
    }

    // sessions_send_message
    const selector = String(args.session_id || "").trim()
    const rawMsg = typeof args.message === "string" ? args.message.trim() : ""
    if (!rawMsg) return { ok: false, error: "message is required" }

    const resolved = await this.resolveAccessibleSessionBySelector(auth, selector)
    if (!resolved.session) {
      return { ok: false, error: resolved.error || "Session not found" }
    }
    const target = resolved.session
    if (target.id === currentSession.id) {
      return { ok: false, error: "Cannot send a cross-session message to the current session itself." }
    }

    const curDepth = this.crossSessionDepthByRunId.get(runId) || 0
    if (curDepth >= 3) {
      return {
        ok: false,
        error: "Cross-session relay depth limit (3) reached to prevent infinite chat-to-chat loops.",
      }
    }

    const targetLastSeqRow = await this.database.queryOne<{ max_seq: number }>(
      "SELECT COALESCE(MAX(seq), 0) AS max_seq FROM session_messages WHERE session_id = ?",
      [target.id]
    )
    const beforeSeq = Number(targetLastSeqRow?.max_seq || 0)

    const originCtx = this.getLastClientContext(target) || this.getLastClientContext(currentSession)
    const modelOverride =
      typeof args.model === "string" && args.model.trim() ? args.model.trim() : undefined
    const framedContent = `[Сообщение из чата «${currentSession.title}» (${currentSession.id})]\n\n${rawMsg}`

    const dispatched = await this.enqueueUserMessage(auth, target.id, {
      content: framedContent,
      ...(modelOverride ? { model: modelOverride } : {}),
      ...(originCtx ? { clientContext: originCtx } : {}),
    })
    if (dispatched.runId) {
      this.crossSessionDepthByRunId.set(dispatched.runId, curDepth + 1)
      if (this.crossSessionDepthByRunId.size > 500) {
        const oldest = this.crossSessionDepthByRunId.keys().next().value
        if (oldest) this.crossSessionDepthByRunId.delete(oldest)
      }
    }

    const waitSec =
      typeof args.wait_for_reply_sec === "number" && Number.isFinite(args.wait_for_reply_sec)
        ? Math.max(0, Math.min(120, args.wait_for_reply_sec))
        : 0

    let waitResult: Awaited<ReturnType<AgentSessionRunner["waitForCrossSessionReply"]>> | null = null
    if (waitSec > 0) {
      waitResult = await this.waitForCrossSessionReply(
        target.id,
        dispatched.userMessage?.seq || beforeSeq,
        waitSec,
        signal
      )
    }

    return {
      ok: true,
      targetSession: {
        id: target.id,
        title: target.title,
        status: target.status,
      },
      queued: dispatched.queued,
      runId: dispatched.runId || null,
      userMessageSeq: dispatched.userMessage?.seq || null,
      ...(waitResult ? { replyResult: waitResult } : {}),
    }
  }
}
