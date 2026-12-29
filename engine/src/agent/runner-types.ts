import type { HarnessId } from "../harnesses/types.js"
import type {
  CanonicalToolCall,
  ChatAttachment,
  CustomSubagentDef,
  QueueMessageTrigger,
  SessionPlan,
  SessionPlanStepStatus,
} from "../providers/types.js"
import type { CompactionRecord } from "./context.js"
import type { PcPermissionMode } from "./pc-bridge.js"
import { computeNextCronDate } from "./queue-scheduler.js"
import type { SubagentPeerMessage, SubagentRunRecord } from "./subagent-hub.js"

export function safeJsonParse<T>(raw: unknown, fallback: T): T {
  if (typeof raw !== "string" || !raw.trim()) return fallback
  try {
    return JSON.parse(raw) as T
  } catch {
    return fallback
  }
}

export const PC_INTENT_RE =
  /(?:^|[\s"'`(])(?:\/Applications\/|\/Users\/|\/Library\/|\/Volumes\/|\/tmp\/|~\/|[a-zA-Z]:\\)|(?:\.app\b|\.asar\b|\.exe\b|\.dmg\b|\bпк\b|компьютер|локальн|диск|папк|finder|explorer|macos|mac\s+os|windows|desktop|приложени[еяюй])/i

export const SANDBOX_HOST_CWD_RE =
  /^\/(?:Applications|Users|Library|System|tmp|var|etc|home|Volumes|private|root|opt|data|app)(?:\/|$)/i

const ALWAYS_PARALLEL_SAFE_TOOLS: ReadonlySet<string> = new Set([
  "sandbox_read_file",
  "sandbox_read_files",
  "sandbox_file_outline",
  "sandbox_list_files",
  "sandbox_search_files",
  "sandbox_grep",
  "sandbox_glob",
  "session_git_repos",
  "sandbox_git_status",
  "sandbox_git_diff",
  "sandbox_git_log",
  "session_temp_read",
  "session_temp_list",
  "followg_project_inspect",
  "skill_load",
  "terminal_list",
  "terminal_read",
  "terminal_wait",
  "subagent_list",
  "subagent_read_chat",
  "subagent_read_messages",
  "sessions_list",
  "sessions_read",
  "web_search",
  "web_fetch",
])

const PC_READ_PARALLEL_SAFE_TOOLS: ReadonlySet<string> = new Set([
  "pc_read_file",
  "pc_read_files",
  "pc_file_outline",
  "pc_list_dir",
  "pc_grep",
  "pc_glob",
])

export function isParallelSafeTool(toolName: string, permMode: PcPermissionMode): boolean {
  if (ALWAYS_PARALLEL_SAFE_TOOLS.has(toolName)) return true
  if (permMode !== "ask_always" && PC_READ_PARALLEL_SAFE_TOOLS.has(toolName)) return true
  return false
}

/**
 * Decides whether `pc_*` tools should be attached to a session step.
 * Sticky across the entire session history for local models so KV prompt caches (llama.cpp/Ollama)
 * never get invalidated mid-session when a follow-up prompt omits explicit host-path keywords.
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

export function isPathCompatibleWithPlatform(rootPath: string, platform?: string): boolean {
  const clean = (rootPath || "").trim()
  if (!clean) return false
  const plat = (platform || "").toLowerCase()
  if (!plat) return true
  const isWindowsPath = /^[a-zA-Z]:[\\/]/.test(clean) || clean.startsWith("\\\\")
  const isPosixPath = clean.startsWith("/")
  if (plat === "win32") return !isPosixPath
  return !isWindowsPath
}

export function normalizeQueueTrigger(raw: QueueMessageTrigger | null | undefined): QueueMessageTrigger | null {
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

export function isTransientStreamError(err: unknown): boolean {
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

export function isExhaustedRoutingRetryableError(err: unknown): boolean {
  const msg = (err instanceof Error ? err.message : String(err || "")).toLowerCase()
  return (
    msg.includes("отклонил регион") ||
    msg.includes("location is not supported") ||
    msg.includes("all proxy candidates failed")
  )
}

export function formatPlanMarkdown(plan: SessionPlan): string {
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
      (s, idx) => `${idx + 1}. ${iconFor(s.status)} ${s.title}${s.detail ? ` — ${s.detail}` : ""}`
    ),
    "",
  ]
  return lines.join("\n")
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
