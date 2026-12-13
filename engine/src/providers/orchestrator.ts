import { parseProviderModelRef } from "./catalog.js"
import type {
  EffortLevel,
  OrchestratorConditionType,
  OrchestratorGraph,
  OrchestratorGraphEdge,
  OrchestratorGraphNode,
  OrchestratorLoadStrategy,
  OrchestratorMode,
  OrchestratorNodeKind,
  OrchestratorRoleConfig,
  OrchestratorRoleId,
  OrchestratorSchema,
} from "./types.js"

/**
 * Pure helpers for multi-role AND visual block-graph orchestrator schemas
 * (Simplified Roles + Visual Node-Graph with Load Balancing, Conditional Routing, Pipelines & Synthesizers).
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
const MODES: ReadonlySet<string> = new Set(["smart_stages", "always_pipeline", "single_chain", "graph"])
const NODE_KINDS: ReadonlySet<string> = new Set(["input", "router", "model", "balancer", "synthesizer"])
const LOAD_STRATEGIES: ReadonlySet<string> = new Set([
  "highest_quota",
  "tiered_priority",
  "round_robin",
  "weighted",
  "lowest_latency",
])
const CONDITIONS: ReadonlySet<string> = new Set([
  "always",
  "default",
  "simple_chat",
  "complex_task",
  "code",
  "keywords",
  "regex",
  "long_context",
  "on_error",
])

export function formatModelWithProvider(model: string, provider?: string): string {
  const cleanModel = String(model || "").trim()
  if (!cleanModel) return ""
  const cleanProvider = String(provider || "").trim().toLowerCase()
  if (!cleanProvider || parseProviderModelRef(cleanModel).provider) return cleanModel
  return `${cleanProvider}:${cleanModel}`
}

function normalizeRole(raw: unknown, forceEnabled = false): OrchestratorRoleConfig | undefined {
  if (!raw || typeof raw !== "object") return undefined
  const r = raw as Record<string, unknown>
  const model = typeof r.model === "string" ? r.model.trim() : ""
  if (!model) return undefined
  const effort = typeof r.effort === "string" && EFFORTS.has(r.effort) ? (r.effort as EffortLevel) : ""
  const provider = typeof r.provider === "string" ? r.provider.trim().toLowerCase().slice(0, 40) : ""
  const loadWeight =
    typeof r.loadWeight === "number" && Number.isFinite(r.loadWeight)
      ? Math.max(1, Math.min(100, Math.round(r.loadWeight)))
      : undefined
  return {
    enabled: forceEnabled ? true : r.enabled !== false,
    model,
    ...(provider ? { provider } : {}),
    fallbackModels: Array.isArray(r.fallbackModels)
      ? Array.from(new Set(r.fallbackModels.map(String).map((s) => s.trim()).filter((s) => s && s !== model)))
      : [],
    effort,
    instruction: typeof r.instruction === "string" ? r.instruction.trim().slice(0, 4000) : "",
    ...(loadWeight !== undefined ? { loadWeight } : {}),
  }
}

function normalizeGraph(raw: unknown): OrchestratorGraph | undefined {
  if (!raw || typeof raw !== "object") return undefined
  const g = raw as Record<string, unknown>
  if (!Array.isArray(g.nodes)) return undefined

  const nodes: OrchestratorGraphNode[] = []
  const seenIds = new Set<string>()
  for (const rawNode of g.nodes.slice(0, 48)) {
    if (!rawNode || typeof rawNode !== "object") continue
    const n = rawNode as Record<string, unknown>
    const id = typeof n.id === "string" ? n.id.trim().slice(0, 64) : ""
    const kind = typeof n.kind === "string" && NODE_KINDS.has(n.kind) ? (n.kind as OrchestratorNodeKind) : null
    if (!id || !kind || seenIds.has(id)) continue
    seenIds.add(id)

    const model = typeof n.model === "string" ? n.model.trim().slice(0, 140) : ""
    const provider = typeof n.provider === "string" ? n.provider.trim().toLowerCase().slice(0, 40) : ""
    const effort = typeof n.effort === "string" && EFFORTS.has(n.effort) ? (n.effort as EffortLevel) : ""
    const roleHint =
      typeof n.roleHint === "string" &&
      ["planner", "worker", "reviewer", "fast", "custom"].includes(n.roleHint)
        ? (n.roleHint as OrchestratorGraphNode["roleHint"])
        : undefined
    const conditionType =
      typeof n.conditionType === "string" && CONDITIONS.has(n.conditionType)
        ? (n.conditionType as OrchestratorConditionType)
        : undefined
    const balanceStrategy =
      typeof n.balanceStrategy === "string" && LOAD_STRATEGIES.has(n.balanceStrategy)
        ? (n.balanceStrategy as OrchestratorLoadStrategy)
        : undefined
    const fanOutMode =
      typeof n.fanOutMode === "string" &&
      ["select_one", "sequential_pipeline", "parallel_synthesize"].includes(n.fanOutMode)
        ? (n.fanOutMode as OrchestratorGraphNode["fanOutMode"])
        : undefined

    nodes.push({
      id,
      kind,
      label: typeof n.label === "string" && n.label.trim() ? n.label.trim().slice(0, 80) : id,
      x: typeof n.x === "number" && Number.isFinite(n.x) ? Math.round(n.x) : 0,
      y: typeof n.y === "number" && Number.isFinite(n.y) ? Math.round(n.y) : 0,
      ...(roleHint ? { roleHint } : {}),
      ...(model ? { model } : {}),
      ...(provider ? { provider } : {}),
      ...(Array.isArray(n.fallbackModels)
        ? {
            fallbackModels: Array.from(
              new Set(n.fallbackModels.map(String).map((s) => s.trim()).filter((s) => s && s !== model))
            ).slice(0, 10),
          }
        : {}),
      ...(effort ? { effort } : {}),
      ...(typeof n.taskPrompt === "string" && n.taskPrompt.trim()
        ? { taskPrompt: n.taskPrompt.trim().slice(0, 4000) }
        : {}),
      ...(typeof n.loadWeight === "number" && Number.isFinite(n.loadWeight)
        ? { loadWeight: Math.max(1, Math.min(100, Math.round(n.loadWeight))) }
        : {}),
      ...(conditionType ? { conditionType } : {}),
      ...(typeof n.conditionValue === "string" && n.conditionValue.trim()
        ? { conditionValue: n.conditionValue.trim().slice(0, 300) }
        : {}),
      ...(balanceStrategy ? { balanceStrategy } : {}),
      ...(fanOutMode ? { fanOutMode } : {}),
      ...(typeof n.maxSteps === "number" && Number.isFinite(n.maxSteps)
        ? { maxSteps: Math.max(1, Math.min(20, Math.round(n.maxSteps))) }
        : {}),
      enabled: n.enabled !== false,
    })
  }

  if (nodes.length === 0) return undefined

  const edges: OrchestratorGraphEdge[] = []
  const seenEdgeKeys = new Set<string>()
  const rawEdges = Array.isArray(g.edges) ? g.edges : []
  for (const rawEdge of rawEdges.slice(0, 120)) {
    if (!rawEdge || typeof rawEdge !== "object") continue
    const e = rawEdge as Record<string, unknown>
    const source = typeof e.source === "string" ? e.source.trim() : ""
    const target = typeof e.target === "string" ? e.target.trim() : ""
    if (!source || !target || source === target || !seenIds.has(source) || !seenIds.has(target)) continue
    const key = `${source}->${target}`
    if (seenEdgeKeys.has(key)) continue
    seenEdgeKeys.add(key)

    const id = typeof e.id === "string" && e.id.trim() ? e.id.trim().slice(0, 64) : `edge_${edges.length + 1}`
    const conditionType =
      typeof e.conditionType === "string" && CONDITIONS.has(e.conditionType)
        ? (e.conditionType as OrchestratorConditionType)
        : undefined
    edges.push({
      id,
      source,
      target,
      ...(typeof e.label === "string" && e.label.trim() ? { label: e.label.trim().slice(0, 60) } : {}),
      ...(conditionType ? { conditionType } : {}),
      ...(typeof e.conditionValue === "string" && e.conditionValue.trim()
        ? { conditionValue: e.conditionValue.trim().slice(0, 300) }
        : {}),
      ...(typeof e.weight === "number" && Number.isFinite(e.weight)
        ? { weight: Math.max(1, Math.min(100, Math.round(e.weight))) }
        : {}),
    })
  }

  return { nodes, edges }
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
  const graph = normalizeGraph(obj.graph)
  const firstGraphModelNode = graph?.nodes.find(
    (n) => n.enabled !== false && (n.kind === "model" || n.kind === "synthesizer") && n.model
  )
  const graphFallbackModels = graph
    ? Array.from(
        new Set(
          graph.nodes
            .filter((n) => n.enabled !== false && (n.kind === "model" || n.kind === "synthesizer") && n.model)
            .flatMap((n) => [formatModelWithProvider(n.model!, n.provider), ...(n.fallbackModels || [])])
            .filter(Boolean)
        )
      )
    : []

  const worker = normalizeRole(rolesRaw.worker, true) || {
    enabled: true,
    model: firstGraphModelNode?.model || legacy.targetModel,
    ...(firstGraphModelNode?.provider ? { provider: firstGraphModelNode.provider } : {}),
    fallbackModels:
      legacy.fallbackModels.length > 0
        ? legacy.fallbackModels.filter((m) => m && m !== (firstGraphModelNode?.model || legacy.targetModel))
        : graphFallbackModels.filter((m) => m !== firstGraphModelNode?.model),
    effort: firstGraphModelNode?.effort || "",
    instruction: firstGraphModelNode?.taskPrompt || "",
  }
  const planner = normalizeRole(rolesRaw.planner)
  const reviewer = normalizeRole(rolesRaw.reviewer)
  const fast = normalizeRole(rolesRaw.fast)
  const hasExtraRoles = Boolean(planner?.enabled || reviewer?.enabled || fast?.enabled)
  const modeRaw = typeof obj.mode === "string" && MODES.has(obj.mode) ? (obj.mode as OrchestratorMode) : null
  const mode: OrchestratorMode =
    modeRaw === "graph" && (!graph || !firstGraphModelNode)
      ? hasExtraRoles
        ? "smart_stages"
        : "single_chain"
      : modeRaw || (hasExtraRoles ? "smart_stages" : "single_chain")
  const uiMode: "simple" | "graph" =
    obj.uiMode === "graph" || mode === "graph" ? "graph" : "simple"
  const loadStrategy =
    typeof obj.loadStrategy === "string" && LOAD_STRATEGIES.has(obj.loadStrategy)
      ? (obj.loadStrategy as OrchestratorLoadStrategy)
      : undefined

  return {
    mode,
    uiMode,
    ...(loadStrategy ? { loadStrategy } : {}),
    description: typeof obj.description === "string" ? obj.description.slice(0, 400) : "",
    roles: {
      worker,
      ...(planner ? { planner } : {}),
      ...(reviewer ? { reviewer } : {}),
      ...(fast ? { fast } : {}),
    },
    ...(graph ? { graph } : {}),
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

/** Collects all models referenced by a schema (both simple roles and visual graph blocks). */
export function collectOrchestratorModels(schema: OrchestratorSchema): {
  models: string[]
  providers: string[]
  nodeSummaries: Array<{ role: OrchestratorRoleId; label: string; model: string; effort?: EffortLevel }>
} {
  const models: string[] = []
  const providers: string[] = []
  const nodeSummaries: Array<{ role: OrchestratorRoleId; label: string; model: string; effort?: EffortLevel }> = []

  const addModel = (m?: string, p?: string) => {
    const clean = String(m || "").trim()
    if (!clean) return
    const parsed = parseProviderModelRef(clean)
    const bare = parsed.model
    const prov = p || parsed.provider || ""
    if (bare && !models.includes(bare)) models.push(bare)
    if (prov && !providers.includes(prov)) providers.push(prov)
  }

  if (schema.mode === "graph" && schema.graph?.nodes?.length) {
    for (const node of schema.graph.nodes) {
      if (node.enabled === false) continue
      if (node.kind !== "model" && node.kind !== "synthesizer") continue
      if (!node.model) continue
      addModel(node.model, node.provider)
      for (const fb of node.fallbackModels || []) addModel(fb)
      const role: OrchestratorRoleId =
        node.roleHint && node.roleHint !== "custom"
          ? node.roleHint
          : node.kind === "synthesizer"
            ? "reviewer"
            : "worker"
      nodeSummaries.push({
        role,
        label: node.label || ORCHESTRATOR_ROLE_LABELS[role],
        model: node.model,
        ...(node.effort ? { effort: node.effort } : {}),
      })
    }
  } else {
    for (const { role, cfg } of activeRoles(schema)) {
      addModel(cfg.model, cfg.provider)
      for (const fb of cfg.fallbackModels || []) addModel(fb)
      nodeSummaries.push({
        role,
        label: ORCHESTRATOR_ROLE_LABELS[role],
        model: cfg.model,
        ...(cfg.effort ? { effort: cfg.effort } : {}),
      })
    }
  }

  return { models, providers, nodeSummaries }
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
  /** latest user prompt text (used by graph router conditions) */
  userPrompt?: string
  /** approximate prompt/context token count (for long_context routing) */
  estimatedTokens?: number
  /** 0-based active stage index when executing a multi-stage graph pipeline */
  graphStageIndex?: number
  /** monotonic request counter for deterministic weighted / round-robin load balancing */
  dispatchSequence?: number
}

export interface GraphParallelBranch {
  nodeId: string
  label: string
  model: string
  provider?: string
  fallbackModels: string[]
  effort?: EffortLevel
  taskPrompt: string
}

export interface OrchestratorStage {
  role: OrchestratorRoleId
  roleLabel: string
  model: string
  provider?: string
  fallbackModels: string[]
  effort?: EffortLevel
  instruction: string
  hasReviewer: boolean
  /** Set when executing a visual block-graph orchestrator */
  nodeId?: string
  graphStageIndex?: number
  graphTotalStages?: number
  nextGraphStageLabel?: string
  overrideStrategy?: "highest_quota" | "tiered_priority" | "round_robin" | "lowest_latency"
  /** When a graph balancer/router fans out in parallel into a synthesizer block */
  parallelBranches?: GraphParallelBranch[]
}

function toStage(role: OrchestratorRoleId, cfg: OrchestratorRoleConfig, hasReviewer: boolean): OrchestratorStage {
  return {
    role,
    roleLabel: ORCHESTRATOR_ROLE_LABELS[role],
    model: cfg.model,
    ...(cfg.provider ? { provider: cfg.provider } : {}),
    fallbackModels: cfg.fallbackModels || [],
    ...(cfg.effort ? { effort: cfg.effort } : {}),
    instruction: cfg.instruction?.trim() || DEFAULT_ROLE_INSTRUCTIONS[role],
    hasReviewer,
  }
}

function evaluateCondition(
  conditionType: OrchestratorConditionType | undefined,
  conditionValue: string | undefined,
  ctx: OrchestratorStageContext
): boolean {
  const prompt = String(ctx.userPrompt || "")
  const lower = prompt.toLowerCase()
  switch (conditionType || "always") {
    case "always":
    case "default":
      return true
    case "simple_chat":
      return ctx.isSimpleChat
    case "complex_task":
      return !ctx.isSimpleChat
    case "code":
      return /```|`[^`]+`|\.(ts|tsx|js|jsx|py|go|rs|java|cpp|sql|json|yaml|yml|sh|css|html)\b|\b(code|bug|fix|refactor|function|class|test|compile|build|docker|api|код|баг|исправ|файл|тест|скрипт|рефактор|сборк)\b/i.test(
        prompt
      )
    case "long_context": {
      const threshold = Number(conditionValue || 32000) || 32000
      return (ctx.estimatedTokens || 0) >= threshold || prompt.length >= 6000
    }
    case "keywords": {
      const kws = String(conditionValue || "")
        .split(/[,;\n|]+/)
        .map((s) => s.trim().toLowerCase())
        .filter(Boolean)
      if (kws.length === 0) return true
      return kws.some((k) => lower.includes(k))
    }
    case "regex": {
      if (!conditionValue) return true
      try {
        return new RegExp(conditionValue, "i").test(prompt)
      } catch {
        return false
      }
    }
    case "on_error":
      return false
  }
}

function selectWeightedIndex(weights: number[], seq: number): number {
  const safeWeights = weights.map((w) => Math.max(1, Math.min(100, Math.round(w || 1))))
  const total = safeWeights.reduce((a, b) => a + b, 0)
  if (total <= 0) return 0
  const slot = Math.abs(seq) % total
  let acc = 0
  for (let i = 0; i < safeWeights.length; i++) {
    acc += safeWeights[i]
    if (slot < acc) return i
  }
  return 0
}

function mapLoadStrategyToRouterStrategy(
  s?: OrchestratorLoadStrategy
): "highest_quota" | "tiered_priority" | "round_robin" | "lowest_latency" | undefined {
  if (!s) return undefined
  if (s === "weighted") return "tiered_priority"
  return s
}

/**
 * Resolves a visual block-graph orchestrator into an ordered list of executable stages.
 * Supports:
 *  - Conditional routing (`router` blocks with `simple_chat`, `code`, `keywords`, `regex`, `long_context`, `default`)
 *  - Load balancing (`balancer` blocks distributing requests across multiple models & providers via `weighted`, `round_robin`, `highest_quota`, `lowest_latency`, `tiered_priority`) with automatic sibling failover
 *  - Multi-stage sequential pipelines (`Model A -> Model B -> Model C`, each with its own task prompt & model)
 *  - Parallel fan-out + synthesis (`fanOutMode: "parallel_synthesize"` -> multiple models -> `synthesizer`)
 */
export function resolveGraphExecutionPlan(
  schema: OrchestratorSchema,
  ctx: OrchestratorStageContext
): OrchestratorStage[] {
  const graph = schema.graph
  if (!graph || graph.nodes.length === 0) return []

  const nodeMap = new Map<string, OrchestratorGraphNode>()
  for (const n of graph.nodes) {
    if (n.enabled !== false) nodeMap.set(n.id, n)
  }
  if (nodeMap.size === 0) return []

  const outgoing = new Map<string, OrchestratorGraphEdge[]>()
  const incomingCount = new Map<string, number>()
  for (const id of nodeMap.keys()) {
    outgoing.set(id, [])
    incomingCount.set(id, 0)
  }
  for (const edge of graph.edges) {
    if (!nodeMap.has(edge.source) || !nodeMap.has(edge.target)) continue
    outgoing.get(edge.source)!.push(edge)
    incomingCount.set(edge.target, (incomingCount.get(edge.target) || 0) + 1)
  }

  const startNode =
    Array.from(nodeMap.values()).find((n) => n.kind === "input") ||
    Array.from(nodeMap.values()).find((n) => (incomingCount.get(n.id) || 0) === 0) ||
    Array.from(nodeMap.values()).find((n) => n.kind === "model" && n.model)

  if (!startNode) return []

  const seq = ctx.dispatchSequence ?? 0
  const stages: OrchestratorStage[] = []
  const visited = new Set<string>()

  const nodeToStage = (
    node: OrchestratorGraphNode,
    extraFallbacks: string[] = [],
    overrideStrategy?: "highest_quota" | "tiered_priority" | "round_robin" | "lowest_latency",
    parallelBranches?: GraphParallelBranch[]
  ): OrchestratorStage => {
    const role: OrchestratorRoleId =
      node.roleHint && node.roleHint !== "custom"
        ? node.roleHint
        : node.kind === "synthesizer"
          ? "reviewer"
          : "worker"
    const primaryFormatted = formatModelWithProvider(node.model || schema.roles.worker.model, node.provider)
    const combinedFallbacks = Array.from(
      new Set([
        ...(node.fallbackModels || []),
        ...extraFallbacks,
      ])
    ).filter((m) => m && m !== node.model && m !== primaryFormatted)

    const defaultInstr =
      node.kind === "synthesizer"
        ? "ROLE: SYNTHESIZER. Combine the upstream specialist analyses/results into one accurate, verified, well-structured final response for the user."
        : DEFAULT_ROLE_INSTRUCTIONS[role]

    return {
      role,
      roleLabel: node.label || ORCHESTRATOR_ROLE_LABELS[role],
      model: node.model || schema.roles.worker.model,
      ...(node.provider ? { provider: node.provider } : {}),
      fallbackModels: combinedFallbacks,
      ...(node.effort ? { effort: node.effort } : {}),
      instruction: node.taskPrompt?.trim()
        ? `BLOCK: ${node.label}\n${node.taskPrompt.trim()}`
        : defaultInstr,
      hasReviewer: false,
      nodeId: node.id,
      ...(overrideStrategy ? { overrideStrategy } : {}),
      ...(parallelBranches && parallelBranches.length > 0 ? { parallelBranches } : {}),
    }
  }

  let current: OrchestratorGraphNode | undefined = startNode
  let hops = 0

  while (current && hops < 24) {
    hops++
    if (visited.has(current.id)) break
    visited.add(current.id)

    const outs = outgoing.get(current.id) || []

    if (current.kind === "input") {
      if (outs.length === 0) break
      if (outs.length === 1) {
        current = nodeMap.get(outs[0].target)
        continue
      }
      // Evaluate conditional edges from Input if present
      const nonDefault = outs.filter((e) => e.conditionType && e.conditionType !== "default" && e.conditionType !== "always")
      const matched = nonDefault.find((e) => evaluateCondition(e.conditionType, e.conditionValue, ctx))
      const fallbackEdge = outs.find((e) => !e.conditionType || e.conditionType === "default" || e.conditionType === "always") || outs[0]
      current = nodeMap.get((matched || fallbackEdge).target)
      continue
    }

    if (current.kind === "router") {
      if (outs.length === 0) break
      const specificEdges = outs.filter(
        (e) => e.conditionType && e.conditionType !== "default" && e.conditionType !== "always"
      )
      const matchedEdge = specificEdges.find((e) => evaluateCondition(e.conditionType, e.conditionValue, ctx))
      const defaultEdge =
        outs.find((e) => !e.conditionType || e.conditionType === "default" || e.conditionType === "always") ||
        outs[0]
      const chosen = matchedEdge || defaultEdge
      current = chosen ? nodeMap.get(chosen.target) : undefined
      continue
    }

    if (current.kind === "balancer") {
      const targetEntries = outs
        .map((edge) => ({ edge, node: nodeMap.get(edge.target) }))
        .filter((x): x is { edge: OrchestratorGraphEdge; node: OrchestratorGraphNode } => Boolean(x.node))
      if (targetEntries.length === 0) break

      const modelTargets = targetEntries.filter((x) => (x.node.kind === "model" || x.node.kind === "synthesizer") && x.node.model)
      if (modelTargets.length === 0) {
        current = targetEntries[0].node
        continue
      }

      // Parallel fan-out into a shared downstream synthesizer block!
      if (current.fanOutMode === "parallel_synthesize" && modelTargets.length >= 2) {
        let synthNode: OrchestratorGraphNode | undefined
        for (const t of modelTargets) {
          const nextEdges = outgoing.get(t.node.id) || []
          const hit = nextEdges
            .map((e) => nodeMap.get(e.target))
            .find((n) => n && (n.kind === "synthesizer" || n.kind === "model") && n.model)
          if (hit) {
            synthNode = hit
            break
          }
        }
        const branches: GraphParallelBranch[] = modelTargets.map((t) => ({
          nodeId: t.node.id,
          label: t.node.label,
          model: t.node.model!,
          ...(t.node.provider ? { provider: t.node.provider } : {}),
          fallbackModels: t.node.fallbackModels || [],
          ...(t.node.effort ? { effort: t.node.effort } : {}),
          taskPrompt:
            t.node.taskPrompt?.trim() ||
            `Act as specialist "${t.node.label}" and solve the user's request concisely from your perspective.`,
        }))

        if (synthNode) {
          stages.push(
            nodeToStage(
              synthNode,
              [],
              mapLoadStrategyToRouterStrategy(current.balanceStrategy),
              branches
            )
          )
          // Continue traversal after synthesizer if it connects further
          const afterSynth = (outgoing.get(synthNode.id) || [])[0]
          current = afterSynth ? nodeMap.get(afterSynth.target) : undefined
          continue
        }
      }

      // Sequential pipeline fan-out (run each connected model node in order)
      if (current.fanOutMode === "sequential_pipeline") {
        for (const t of modelTargets) {
          visited.add(t.node.id)
          stages.push(nodeToStage(t.node, [], mapLoadStrategyToRouterStrategy(current.balanceStrategy)))
        }
        // Check if last target leads to another node (e.g. synthesizer/reviewer)
        const lastOuts = outgoing.get(modelTargets[modelTargets.length - 1].node.id) || []
        current = lastOuts[0] ? nodeMap.get(lastOuts[0].target) : undefined
        continue
      }

      // Default: Load distribution (`select_one`) across connected models/services + automatic failover!
      const bStrategy = current.balanceStrategy || schema.loadStrategy || "weighted"
      let chosenIdx = 0
      if (bStrategy === "weighted") {
        const weights = modelTargets.map((t) => t.edge.weight ?? t.node.loadWeight ?? 50)
        chosenIdx = selectWeightedIndex(weights, seq)
      } else if (bStrategy === "round_robin") {
        chosenIdx = Math.abs(seq) % modelTargets.length
      } else {
        chosenIdx = 0
      }

      const ordered = [
        modelTargets[chosenIdx],
        ...modelTargets.filter((_, idx) => idx !== chosenIdx),
      ]
      const primary = ordered[0].node
      const siblingFallbacks = ordered
        .slice(1)
        .map((x) => formatModelWithProvider(x.node.model!, x.node.provider))
        .filter(Boolean)

      stages.push(
        nodeToStage(primary, siblingFallbacks, mapLoadStrategyToRouterStrategy(bStrategy))
      )
      // Follow outgoing edge from chosen primary node (or any sibling that leads to a shared downstream stage)
      const primaryOut = (outgoing.get(primary.id) || [])[0]
      const sharedOut = primaryOut || modelTargets.flatMap((t) => outgoing.get(t.node.id) || [])[0]
      current = sharedOut ? nodeMap.get(sharedOut.target) : undefined
      continue
    }

    if (current.kind === "model" || current.kind === "synthesizer") {
      if (current.model) {
        stages.push(nodeToStage(current))
      }
      if (outs.length === 0) break
      // Follow outgoing edges (if a model connects to an on_error fallback edge, attach it as fallback!)
      const errorEdges = outs.filter((e) => e.conditionType === "on_error")
      if (errorEdges.length > 0 && stages.length > 0) {
        const lastStage = stages[stages.length - 1]
        for (const ee of errorEdges) {
          const errNode = nodeMap.get(ee.target)
          if (errNode?.model) {
            const formatted = formatModelWithProvider(errNode.model, errNode.provider)
            if (formatted && !lastStage.fallbackModels.includes(formatted)) {
              lastStage.fallbackModels.push(formatted)
            }
          }
        }
      }
      const nextNormal = outs.filter((e) => e.conditionType !== "on_error")
      if (nextNormal.length === 0) break
      const matched =
        nextNormal.find(
          (e) =>
            e.conditionType &&
            e.conditionType !== "default" &&
            e.conditionType !== "always" &&
            evaluateCondition(e.conditionType, e.conditionValue, ctx)
        ) ||
        nextNormal.find((e) => !e.conditionType || e.conditionType === "default" || e.conditionType === "always") ||
        nextNormal[0]
      current = matched ? nodeMap.get(matched.target) : undefined
      continue
    }

    break
  }

  return stages.map((st, idx) => ({
    ...st,
    graphStageIndex: idx,
    graphTotalStages: stages.length,
    ...(stages[idx + 1] ? { nextGraphStageLabel: stages[idx + 1].roleLabel } : {}),
  }))
}

/** Chooses which role or graph block handles the next LLM step. */
export function pickOrchestratorStage(schema: OrchestratorSchema, ctx: OrchestratorStageContext): OrchestratorStage {
  if (schema.mode === "graph" && schema.graph?.nodes?.length) {
    const plan = resolveGraphExecutionPlan(schema, ctx)
    if (plan.length > 0) {
      const idx = Math.max(0, Math.min(plan.length - 1, ctx.graphStageIndex ?? 0))
      return plan[idx]
    }
  }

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
