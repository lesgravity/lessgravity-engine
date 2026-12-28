import { existsSync } from "node:fs"
import type { EngineDatabase } from "../db/database.js"
import type { EventBus } from "../events/bus.js"
import { normalizeHarnessId } from "../harnesses/types.js"
import { canonicalModelKey, parseEffortVariant } from "../providers/antigravity-client.js"
import { parseProviderModelRef } from "../providers/catalog.js"
import { pricingRegistry } from "../providers/pricing.js"
import type {
  CanonicalToolCall,
  ChatAttachment,
  CustomSubagentDef,
  ProviderId,
  SessionPlan,
  SessionPlanStep,
  SessionPlanStepStatus,
  SubagentToolPreset,
} from "../providers/types.js"
import type { AuthContext } from "../security/auth.js"
import { generateId } from "../security/crypto.js"
import { estimateTokens } from "./context.js"
import type { PcPermissionMode } from "./pc-bridge.js"
import {
  formatPlanMarkdown,
  type ProjectRecord,
  type RichExternalSessionImportItem,
  type SessionBundleExportPayload,
  type SessionMessageRecord,
  type SessionRecord,
} from "./runner-types.js"
import type { SandboxManager } from "./sandbox.js"
import type { SubagentCollaborationHub } from "./subagent-hub.js"

export interface SessionTransferHost {
  database: EngineDatabase
  bus: EventBus
  sandbox: SandboxManager
  subagentHub: SubagentCollaborationHub
  listProjects(auth: AuthContext): Promise<ProjectRecord[]>
  createProject(
    auth: AuthContext,
    input: { name: string; rootPath?: string; description?: string }
  ): Promise<ProjectRecord>
  listSessions(auth: AuthContext, limit?: number): Promise<SessionRecord[]>
  getSession(id: string): Promise<SessionRecord | null>
  listMessages(sessionId: string, afterSeq?: number): Promise<SessionMessageRecord[]>
  getResolvedProjectRoot(session: SessionRecord): Promise<{ project: ProjectRecord | null; rootPath: string }>
  isEphemeralOrAppWorkspacePath(rawPath: string | null | undefined): boolean
  extractSessionPlan(session: SessionRecord): SessionPlan | null
  extractCustomSubagents(session: SessionRecord): CustomSubagentDef[]
  persistUploadedAttachments(
    sessionId: string,
    attachments: ChatAttachment[],
    opts?: { mirrorToPc?: boolean }
  ): Promise<ChatAttachment[]>
}

const VALID_PLAN_STATUSES = new Set<SessionPlanStepStatus>([
  "pending",
  "in_progress",
  "done",
  "failed",
  "skipped",
])

const VALID_SUBAGENT_PRESETS = new Set<SubagentToolPreset>(["read_only", "research", "coding", "full"])

const BLOCKED_IMPORT_ROOT_DIRS = new Set([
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

export function normalizeSafeRelativeImportPath(rawPath: string): string | null {
  const clean = String(rawPath || "")
    .replace(/\\/g, "/")
    .replace(/^\/+/, "")
    .trim()
  if (!clean || clean.includes("\0")) return null
  const segments = clean.split("/").filter(Boolean)
  if (segments.length === 0 || segments.some((seg) => seg === "." || seg === "..")) return null
  return segments.join("/")
}

export function sanitizeImportedPlan(raw?: SessionPlan | null): SessionPlan | undefined {
  if (!raw || typeof raw !== "object" || !Array.isArray(raw.steps)) return undefined
  const steps: SessionPlanStep[] = raw.steps
    .slice(0, 40)
    .map((step, idx) => {
      const obj = step && typeof step === "object" ? (step as unknown as Record<string, unknown>) : {}
      const title = String(obj.title || "").replace(/\s+/g, " ").trim().slice(0, 180)
      const stRaw = String(obj.status || "pending") as SessionPlanStepStatus
      const status: SessionPlanStepStatus = VALID_PLAN_STATUSES.has(stRaw) ? stRaw : "pending"
      const detail =
        typeof obj.detail === "string" && obj.detail.trim()
          ? obj.detail.replace(/\s+/g, " ").trim().slice(0, 240)
          : undefined
      const id =
        typeof obj.id === "string" && obj.id.trim() ? obj.id.trim().slice(0, 32) : String(idx + 1)
      return { id, title, status, ...(detail ? { detail } : {}) }
    })
    .filter((step) => step.title.length > 0)
  if (steps.length === 0) return undefined
  return {
    title: String(raw.title || "План выполнения").replace(/\s+/g, " ").trim().slice(0, 100) || "План выполнения",
    steps,
    updatedAt: typeof raw.updatedAt === "string" && raw.updatedAt ? raw.updatedAt : new Date().toISOString(),
  }
}

export function sanitizeImportedCustomSubagents(raw?: CustomSubagentDef[] | null): CustomSubagentDef[] | undefined {
  if (!Array.isArray(raw) || raw.length === 0) return undefined
  const out: CustomSubagentDef[] = []
  for (const item of raw.slice(0, 25)) {
    if (!item || typeof item !== "object" || typeof item.name !== "string" || !item.name.trim()) continue
    const preset = VALID_SUBAGENT_PRESETS.has(item.toolPreset) ? item.toolPreset : "full"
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

export function normalizeImportedModelAndEffort(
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

export function inferProviderName(model: string, sourceApp = ""): string {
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

function normalizeImportedUsage(
  message: RichExternalSessionImportItem["messages"][number],
  role: SessionMessageRecord["role"],
  sourceApp: string,
  defaultModel: string,
  runningPromptTokens: number,
  prevMsgTs: number
): { usageObj: Record<string, unknown>; nextRunningPromptTokens: number; curTs: number } {
  const text = String(message.content || "")
  const think = String(message.thinking || "")
  const toolCallsStr =
    Array.isArray(message.toolCalls) && message.toolCalls.length > 0 ? JSON.stringify(message.toolCalls) : ""
  const curTs = message.createdAt ? Date.parse(message.createdAt) : 0
  const nextPromptTok =
    runningPromptTokens +
    Math.max(1, estimateTokens(text) + estimateTokens(think) + estimateTokens(toolCallsStr))

  if (role !== "assistant") {
    return { usageObj: {}, nextRunningPromptTokens: nextPromptTok, curTs }
  }

  const baseUsage =
    message.usage && typeof message.usage === "object" && !Array.isArray(message.usage) ? { ...message.usage } : {}
  const msgModel = String(message.model || baseUsage.model || defaultModel || "auto")
  const inferredProv = inferProviderName(msgModel, sourceApp)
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
  const cachedTok =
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

async function writeImportedFilesAndMessages(
  host: SessionTransferHost,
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
    for (const fileEntry of opts.importedFiles) {
      const cleanRel = normalizeSafeRelativeImportPath(fileEntry?.path || "")
      if (!cleanRel || typeof fileEntry.data !== "string") continue
      const firstSeg = cleanRel.split("/")[0]?.toLowerCase() || ""
      if (BLOCKED_IMPORT_ROOT_DIRS.has(firstSeg)) continue
      try {
        const buf =
          fileEntry.encoding === "utf8" ? Buffer.from(fileEntry.data, "utf8") : Buffer.from(fileEntry.data, "base64")
        if (buf.byteLength > 10 * 1024 * 1024) continue
        host.sandbox.writeBinaryFile(sandboxPath, cleanRel, buf)
        importedFilesCount++
      } catch {
      }
    }
  }

  if (Array.isArray(opts.importedTempFiles) && opts.importedTempFiles.length > 0) {
    for (const fileEntry of opts.importedTempFiles) {
      const rawPath = String(fileEntry?.path || "").replace(/\\/g, "/").replace(/^\/+/, "").replace(/^temp\//i, "")
      const cleanRel = normalizeSafeRelativeImportPath(rawPath)
      if (!cleanRel || cleanRel === "subagents/hub.json" || typeof fileEntry.data !== "string") continue
      try {
        const buf =
          fileEntry.encoding === "utf8" ? Buffer.from(fileEntry.data, "utf8") : Buffer.from(fileEntry.data, "base64")
        if (buf.byteLength > 10 * 1024 * 1024) continue
        host.sandbox.writeSessionTempPersonalBinary(sessionId, cleanRel, buf)
        importedFilesCount++
      } catch {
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
  for (const msg of rawMessages) {
    const text = String(msg.content || "")
    const think = String(msg.thinking || "")
    const validToolCalls: CanonicalToolCall[] = Array.isArray(msg.toolCalls)
      ? msg.toolCalls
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
    const rawAttachments = Array.isArray(msg.attachments)
      ? msg.attachments.filter((att) => {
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
        ? await host.persistUploadedAttachments(sessionId, rawAttachments, { mirrorToPc: false })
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
    const role = msg.role === "assistant" || msg.role === "system" || msg.role === "tool" ? msg.role : "user"
    const normMsgModel = msg.model ? normalizeImportedModelAndEffort(msg.model) : null
    const msgForUsage = normMsgModel
      ? {
          ...msg,
          model: normMsgModel.model,
          usage: {
            ...(msg.usage && typeof msg.usage === "object" ? msg.usage : {}),
            ...(normMsgModel.effort && !(msg.usage as Record<string, unknown> | undefined)?.reasoningEffort
              ? { reasoningEffort: normMsgModel.effort }
              : {}),
          },
        }
      : msg
    const enriched = normalizeImportedUsage(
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
      msg.toolCallId || null,
      msg.toolName || null,
      normMsgModel ? normMsgModel.model : msg.model || "",
      JSON.stringify(enriched.usageObj),
      JSON.stringify(storedAttachments),
      msg.createdAt || opts.defaultCreatedAt,
    ])
  }

  const SQL_BATCH_SIZE = 200
  for (let idx = 0; idx < preparedRows.length; idx += SQL_BATCH_SIZE) {
    const batch = preparedRows.slice(idx, idx + SQL_BATCH_SIZE)
    const placeholders = batch
      .map(() => "(?, ?, ?, ?, ?, ?, ?, ?, ?, ?, '', ?, ?, ?)")
      .join(", ")
    const flatParams: unknown[] = []
    for (const row of batch) flatParams.push(...row)
    await host.database.execute(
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

export async function exportSessionBundle(
  host: SessionTransferHost,
  _auth: AuthContext,
  session: SessionRecord
): Promise<SessionBundleExportPayload> {
  const msgs = await host.listMessages(session.id)
  const { project, rootPath } = await host.getResolvedProjectRoot(session)
  const personalTempDir = host.sandbox.getSessionPersonalTempDir(session.id)
  const subagentSnap = host.subagentHub.exportSnapshot(session.id, personalTempDir)

  const MAX_BUNDLE_FILES = 80
  const MAX_FILE_BYTES = 5 * 1024 * 1024
  const MAX_TOTAL_BYTES = 15 * 1024 * 1024
  let remainingBytes = MAX_TOTAL_BYTES
  let remainingFiles = MAX_BUNDLE_FILES

  const importedTempFiles: Array<{ path: string; encoding: "base64"; data: string }> = []
  try {
    const tempList = host.sandbox.listSessionTempFiles(session.id)
    const personalPrefix = host.sandbox.personalTempPrefix(session.id)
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
        const raw = host.sandbox.readSessionTempRawFile(session.id, rawRel, MAX_FILE_BYTES)
        if (raw.data.byteLength > remainingBytes) continue
        importedTempFiles.push({
          path: rel,
          encoding: "base64",
          data: raw.data.toString("base64"),
        })
        remainingBytes -= raw.data.byteLength
        remainingFiles--
      } catch {
      }
    }
  } catch {
  }

  const importedFiles: Array<{ path: string; encoding: "base64"; data: string }> = []
  if (!session.projectId && session.sandboxPath && existsSync(session.sandboxPath)) {
    try {
      const wsEntries = host.sandbox.listFiles(session.sandboxPath, ".", 5, 200)
      for (const entry of wsEntries) {
        if (remainingFiles <= 0 || remainingBytes <= 0) break
        if (entry.type !== "file") continue
        const rel = entry.path.replace(/\\/g, "/").replace(/^\/+/, "")
        if (!rel || rel.startsWith(".git/") || rel.startsWith(".lg_checkpoints/")) continue
        try {
          const raw = host.sandbox.readRawFile(session.sandboxPath, rel, MAX_FILE_BYTES)
          if (raw.data.byteLength > remainingBytes) continue
          importedFiles.push({
            path: rel,
            encoding: "base64",
            data: raw.data.toString("base64"),
          })
          remainingBytes -= raw.data.byteLength
          remainingFiles--
        } catch {
        }
      }
    } catch {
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
  const plan = host.extractSessionPlan(session) || undefined
  const customSubagents = host.extractCustomSubagents(session)
  const isRealRoot = Boolean(rootPath) && !host.isEphemeralOrAppWorkspacePath(rootPath)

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
      messages: msgs.map((msg) => ({
        role: msg.role,
        content: msg.content,
        ...(msg.thinking ? { thinking: msg.thinking } : {}),
        ...(msg.toolCalls && msg.toolCalls.length > 0 ? { toolCalls: msg.toolCalls } : {}),
        ...(msg.toolCallId ? { toolCallId: msg.toolCallId } : {}),
        ...(msg.toolName ? { toolName: msg.toolName } : {}),
        ...(msg.model ? { model: msg.model } : {}),
        ...(msg.usage && Object.keys(msg.usage).length > 0 ? { usage: msg.usage } : {}),
        ...(msg.attachments && msg.attachments.length > 0 ? { attachments: msg.attachments } : {}),
        createdAt: msg.createdAt,
      })),
    },
  }
}

export async function importExternalSessions(
  host: SessionTransferHost,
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
  const existingProjects = await host.listProjects(auth)
  const projectByRoot = new Map<string, ProjectRecord>()
  for (const proj of existingProjects) {
    if (proj.rootPath && !host.isEphemeralOrAppWorkspacePath(proj.rootPath)) {
      projectByRoot.set(proj.rootPath.replace(/[/\\]+$/, "").toLowerCase(), proj)
    }
  }

  const existingSessions = await host.listSessions(auth, 2000)
  const existingByKey = new Map<string, SessionRecord>()
  for (const sess of existingSessions) {
    const imp = sess.metadata?.importedFrom as { externalKey?: string } | undefined
    if (imp?.externalKey) existingByKey.set(String(imp.externalKey), sess)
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
    const isRealProjectRoot = Boolean(rawRoot) && !host.isEphemeralOrAppWorkspacePath(rawRoot)
    const normRoot = isRealProjectRoot ? rawRoot : ""
    if (normRoot) {
      const lookupKey = normRoot.toLowerCase()
      let proj = projectByRoot.get(lookupKey)
      if (!proj) {
        const derivedName =
          (item.projectName || "").trim() ||
          normRoot.split(/[/\\]/).filter(Boolean).pop() ||
          "Импортированный проект"
        proj = await host.createProject(auth, {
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
    host.sandbox.setSessionScope(id, projectId)
    const sandboxPath = projectId
      ? host.sandbox.ensureProjectWorkspace(projectId)
      : host.sandbox.ensureSessionWorkspace(id)
    const title =
      (item.title || "").trim().slice(0, 96) ||
      existingSess?.title ||
      `${item.sourceApp} (${createdAt.slice(0, 10)})`
    const migratedDir = (item.migratedAppDataDir || "").trim()
    const runtime = item.runtime ? normalizeHarnessId(item.runtime) : "vanilla"
    const lastMsgModel = Array.isArray(item.messages)
      ? [...item.messages].reverse().find((msg) => typeof msg.model === "string" && msg.model.trim())?.model
      : undefined
    const normSessionModel = normalizeImportedModelAndEffort(
      item.model?.trim() || lastMsgModel || existingSess?.model || "auto",
      item.reasoningEffort
    )
    const sanitizedPlan = sanitizeImportedPlan(item.plan)
    const sanitizedCustomSubs = sanitizeImportedCustomSubagents(item.customSubagents)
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
    if (isOverwrite) {
      delete metadata.contextCompaction
      delete metadata.contextCompactions
      delete metadata.interrupted
      delete metadata.followgState
      if ("plan" in item && item.plan === null && "plan" in metadata) {
        delete metadata.plan
      }
      host.sandbox.clearSessionPersonalTemp(id)
    }

    if (existingSess) {
      await host.database.execute("DELETE FROM session_messages WHERE session_id = ?", [id])
      await host.database.execute(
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
      await host.database.execute(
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
        host.sandbox.writeSessionTempFile(id, "PLAN.md", formatPlanMarkdown(sanitizedPlan))
      } catch {
      }
    }

    const personalTempDir = host.sandbox.getSessionPersonalTempDir(id)
    const hasSubagentsField = Array.isArray(item.subagents) || Array.isArray(item.subagentMessages)
    if (
      (Array.isArray(item.subagents) && item.subagents.length > 0) ||
      (isOverwrite && hasSubagentsField)
    ) {
      importedSubagents += host.subagentHub.importRuns(
        id,
        personalTempDir,
        Array.isArray(item.subagents) ? item.subagents : [],
        Array.isArray(item.subagentMessages) ? item.subagentMessages : [],
        { replace: isOverwrite }
      )
    }

    const written = await writeImportedFilesAndMessages(host, id, sandboxPath, {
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
      const createdSess = await host.getSession(id)
      if (createdSess) existingByKey.set(extKey, createdSess)
      importedSessions++
    }
    sessionIds.push(id)
  }

  if (importedSessions > 0 || updatedSessions > 0) {
    host.bus.publish({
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

export async function appendImportedSessionData(
  host: SessionTransferHost,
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
  const session = await host.getSession(sessionId)
  if (!session) throw new Error("Session not found")
  if (session.userId !== auth.userId && auth.role !== "admin") {
    throw new Error("Forbidden")
  }

  const maxSeqRow = await host.database.queryOne<{ max_seq: number | null; bytes: number | null }>(
    `SELECT COALESCE(MAX(seq), 0) AS max_seq,
            COALESCE(SUM(octet_length(COALESCE(content, '')) + octet_length(COALESCE(thinking, ''))), 0) AS bytes
     FROM session_messages WHERE session_id = ?`,
    [sessionId]
  )
  const startSeq = Number(maxSeqRow?.max_seq || 0)
  const existingApproxTokens = Math.max(0, Math.round(Number(maxSeqRow?.bytes || 0) / 4))

  const importedMeta = session.metadata?.importedFrom as { sourceApp?: string } | undefined
  const res = await writeImportedFilesAndMessages(host, sessionId, session.sandboxPath, {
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
    const personalTempDir = host.sandbox.getSessionPersonalTempDir(sessionId)
    appendedSubagents = host.subagentHub.importRuns(
      sessionId,
      personalTempDir,
      Array.isArray(chunk.subagents) ? chunk.subagents : [],
      Array.isArray(chunk.subagentMessages) ? chunk.subagentMessages : [],
      { replace: false }
    )
  }

  if (res.importedMessages > 0 || appendedSubagents > 0) {
    host.bus.publish({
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
