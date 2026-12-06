import type {
  EffortLevel,
  OrchestratorMode,
  OrchestratorRoleConfig,
  OrchestratorRoleId,
  OrchestratorSchema,
} from "./types.js"

/**
 * Pure helpers for multi-role orchestrator schemas (Planner → Worker → Reviewer + Fast chat).
 * Kept free of DB / network so they are trivially testable and reusable by router & runner.
 */

export const ORCHESTRATOR_ROLE_LABELS: Record<OrchestratorRoleId, string> = {
  planner: "Планировщик",
  worker: "Исполнитель",
  reviewer: "Проверяющий",
  fast: "Быстрый чат",
}

export const DEFAULT_ROLE_INSTRUCTIONS: Record<OrchestratorRoleId, string> = {
  planner:
    "ROLE: PLANNER. Analyse the task, inspect only what is needed, then call session_update_plan with a concise 3–8 step plan. Do not implement large changes yourself in this step.",
  worker:
    "ROLE: WORKER. Execute the current plan step by step using tools, keep the plan statuses updated via session_update_plan, and verify results.",
  reviewer:
    "ROLE: REVIEWER. Critically verify the work done in this turn (correctness, missed requirements, broken code). Fix real problems with tools if needed, then give the final concise answer to the user.",
  fast: "ROLE: FAST CHAT. Answer briefly and directly; this is a simple conversational request.",
}

const EFFORTS: ReadonlySet<string> = new Set(["minimal", "low", "medium", "high", "xhigh", "max"])
const MODES: ReadonlySet<string> = new Set(["smart_stages", "always_pipeline", "single_chain"])

function normalizeRole(raw: unknown, forceEnabled = false): OrchestratorRoleConfig | undefined {
  if (!raw || typeof raw !== "object") return undefined
  const r = raw as Record<string, unknown>
  const model = typeof r.model === "string" ? r.model.trim() : ""
  if (!model) return undefined
  const effort = typeof r.effort === "string" && EFFORTS.has(r.effort) ? (r.effort as EffortLevel) : ""
  return {
    enabled: forceEnabled ? true : r.enabled !== false,
    model,
    fallbackModels: Array.isArray(r.fallbackModels)
      ? Array.from(new Set(r.fallbackModels.map(String).map((s) => s.trim()).filter((s) => s && s !== model)))
      : [],
    effort,
    instruction: typeof r.instruction === "string" ? r.instruction.trim().slice(0, 2000) : "",
  }
}

/**
 * Normalizes any stored/incoming JSON into a valid schema. Legacy flat profiles (no orchestrator_json)
 * become a single-chain orchestrator whose worker uses targetModel + fallbackModels.
 */
export function normalizeOrchestrator(
  raw: unknown,
  legacy: { targetModel: string; fallbackModels: string[] }
): OrchestratorSchema {
  const obj = raw && typeof raw === "object" ? (raw as Record<string, unknown>) : {}
  const rolesRaw = obj.roles && typeof obj.roles === "object" ? (obj.roles as Record<string, unknown>) : {}
  const worker = normalizeRole(rolesRaw.worker, true) || {
    enabled: true,
    model: legacy.targetModel,
    fallbackModels: legacy.fallbackModels.filter((m) => m && m !== legacy.targetModel),
    effort: "",
    instruction: "",
  }
  const planner = normalizeRole(rolesRaw.planner)
  const reviewer = normalizeRole(rolesRaw.reviewer)
  const fast = normalizeRole(rolesRaw.fast)
  const hasExtraRoles = Boolean(planner?.enabled || reviewer?.enabled || fast?.enabled)
  const modeRaw = typeof obj.mode === "string" && MODES.has(obj.mode) ? (obj.mode as OrchestratorMode) : null
  return {
    mode: modeRaw || (hasExtraRoles ? "smart_stages" : "single_chain"),
    description: typeof obj.description === "string" ? obj.description.slice(0, 400) : "",
    roles: {
      worker,
      ...(planner ? { planner } : {}),
      ...(reviewer ? { reviewer } : {}),
      ...(fast ? { fast } : {}),
    },
  }
}

/** Ordered list of enabled roles actually used by this schema (respecting mode). */
export function activeRoles(schema: OrchestratorSchema): Array<{ role: OrchestratorRoleId; cfg: OrchestratorRoleConfig }> {
  const out: Array<{ role: OrchestratorRoleId; cfg: OrchestratorRoleConfig }> = []
  const order: OrchestratorRoleId[] = ["fast", "planner", "worker", "reviewer"]
  for (const role of order) {
    const cfg = schema.roles[role]
    if (!cfg || !cfg.enabled) continue
    if (schema.mode === "single_chain" && role !== "worker") continue
    out.push({ role, cfg })
  }
  return out
}

export interface OrchestratorStageContext {
  /** 0-based LLM step index inside the current run */
  step: number
  /** whether the current run already executed tool calls */
  toolStepsInRun: number
  /** heuristic: the latest user prompt looks like trivial small-talk */
  isSimpleChat: boolean
  /** a plan already exists for this session */
  hasPlan: boolean
  /** explicitly force a role (e.g. reviewer verification pass) */
  forceRole?: OrchestratorRoleId
  /** steps already spent in the planner phase of this run */
  plannerSteps?: number
  /** steps already spent in the reviewer phase of this run */
  reviewerSteps?: number
}

export interface OrchestratorStage {
  role: OrchestratorRoleId
  roleLabel: string
  model: string
  fallbackModels: string[]
  effort?: EffortLevel
  instruction: string
  hasReviewer: boolean
}

function toStage(role: OrchestratorRoleId, cfg: OrchestratorRoleConfig, hasReviewer: boolean): OrchestratorStage {
  return {
    role,
    roleLabel: ORCHESTRATOR_ROLE_LABELS[role],
    model: cfg.model,
    fallbackModels: cfg.fallbackModels || [],
    ...(cfg.effort ? { effort: cfg.effort } : {}),
    instruction: cfg.instruction?.trim() || DEFAULT_ROLE_INSTRUCTIONS[role],
    hasReviewer,
  }
}

/** Chooses which role handles the next LLM step. */
export function pickOrchestratorStage(schema: OrchestratorSchema, ctx: OrchestratorStageContext): OrchestratorStage {
  const enabled = new Map(activeRoles(schema).map((r) => [r.role, r.cfg]))
  const hasReviewer = enabled.has("reviewer")
  const worker = schema.roles.worker

  if (ctx.forceRole && enabled.has(ctx.forceRole)) {
    if (ctx.forceRole === "reviewer" && (ctx.reviewerSteps ?? 0) >= 6) {
      return toStage("worker", worker, hasReviewer)
    }
    return toStage(ctx.forceRole, enabled.get(ctx.forceRole)!, hasReviewer)
  }
  if (schema.mode === "single_chain") return toStage("worker", worker, false)

  const fast = enabled.get("fast")
  if (fast && ctx.step === 0 && ctx.isSimpleChat) return toStage("fast", fast, hasReviewer)

  const planner = enabled.get("planner")
  const plannerSteps = ctx.plannerSteps ?? ctx.step
  const wantsPlanner =
    planner &&
    !ctx.hasPlan &&
    plannerSteps < 4 &&
    (schema.mode === "always_pipeline" || !ctx.isSimpleChat)
  if (wantsPlanner) return toStage("planner", planner!, hasReviewer)

  return toStage("worker", worker, hasReviewer)
}

/**
 * Conservative heuristic for routing trivial conversational greetings/small-talk to the `fast` role.
 * Never classifies file paths, code references, debugging/review/audit/search/status questions as simple chat.
 */
export function looksLikeSimpleChat(text: string, hasAttachments: boolean): boolean {
  if (hasAttachments) return false
  const t = text.trim()
  if (!t || t.length > 140 || t.includes("\n") || t.includes("```") || t.includes("`")) return false
  // File paths, extensions, CLI flags, URLs, or slash commands are never trivial small-talk
  if (/[\/\\]|\.[a-z0-9]{1,5}\b|--[a-z]/i.test(t)) return false
  return !/(код|скрипт|функци|исправ|почин|напиши|сделай|реализ|рефактор|файл|проект|тест|баг|ошибк|падает|упал|провер|почему|объясни|найди|покажи|аудит|ревью|статус|лог|кэш|токен|плагин|скилл|сервер|баз[ауы]|бд|терминал|сборк|деплой|deploy|code|script|fix|implement|refactor|file|project|test|bug|error|fail|crash|build|install|explain|why|check|review|audit|find|search|status|diff|git|docker|sql|api|auth|db|log|cache|token|plugin|skill|server|terminal|запусти|создай|добав|удали|настрой)/i.test(
    t
  )
}
