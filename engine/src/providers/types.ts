export type ProviderId =
  | "antigravity"
  | "claude"
  | "codex"
  | "gemini"
  | "copilot"
  | "zcode"
  | "glm"
  | "openai"
  | "anthropic"
  | "deepseek"
  | "openrouter"
  | "xai"
  | "kimi"
  | "cliproxyapi"
  | "custom_openai"
  | "custom_anthropic"

export type AccountTier = "ultra" | "max" | "pro" | "plus" | "team" | "payg" | "free"
export type AuthType = "oauth" | "api_key" | "session_token" | "relay"
export type EffortLevel = "minimal" | "low" | "medium" | "high" | "xhigh" | "max"
export type OrchestratorRoleId = "planner" | "worker" | "reviewer" | "fast"
export type OrchestratorMode = "smart_stages" | "always_pipeline" | "single_chain" | "graph"
export type OrchestratorNodeKind = "input" | "router" | "model" | "balancer" | "synthesizer"
export type OrchestratorLoadStrategy =
  | "highest_quota"
  | "tiered_priority"
  | "round_robin"
  | "weighted"
  | "lowest_latency"
export type OrchestratorConditionType =
  | "always"
  | "default"
  | "simple_chat"
  | "complex_task"
  | "code"
  | "keywords"
  | "regex"
  | "long_context"
  | "on_error"

export interface OrchestratorRoleConfig {
  enabled: boolean
  model: string
  /** Optional provider/service lock (e.g. "antigravity", "claude", "openai", "deepseek"). */
  provider?: string
  fallbackModels?: string[]
  effort?: EffortLevel | ""
  instruction?: string
  /** Relative load weight (1-100) for weighted distribution. */
  loadWeight?: number
}

export interface OrchestratorGraphNode {
  id: string
  kind: OrchestratorNodeKind
  label: string
  x: number
  y: number
  roleHint?: OrchestratorRoleId | "custom"
  model?: string
  provider?: string
  fallbackModels?: string[]
  effort?: EffortLevel | ""
  taskPrompt?: string
  loadWeight?: number
  conditionType?: OrchestratorConditionType
  conditionValue?: string
  balanceStrategy?: OrchestratorLoadStrategy
  fanOutMode?: "select_one" | "sequential_pipeline" | "parallel_synthesize"
  maxSteps?: number
  enabled?: boolean
}

export interface OrchestratorGraphEdge {
  id: string
  source: string
  target: string
  label?: string
  conditionType?: OrchestratorConditionType
  conditionValue?: string
  weight?: number
}

export interface OrchestratorGraph {
  nodes: OrchestratorGraphNode[]
  edges: OrchestratorGraphEdge[]
}

export interface OrchestratorSchema {
  mode: OrchestratorMode
  uiMode?: "simple" | "graph"
  loadStrategy?: OrchestratorLoadStrategy
  description?: string
  roles: {
    planner?: OrchestratorRoleConfig
    worker: OrchestratorRoleConfig
    reviewer?: OrchestratorRoleConfig
    fast?: OrchestratorRoleConfig
  }
  graph?: OrchestratorGraph
}

export type SubagentToolPreset = "read_only" | "research" | "coding" | "full"

export interface CustomSubagentDef {
  id: string
  name: string
  role: string
  description?: string
  systemPrompt: string
  model?: string
  effort?: EffortLevel | ""
  toolPreset: SubagentToolPreset
  allowedTools?: string[]
  maxSteps?: number
  createdAt: string
}

export type SessionPlanStepStatus = "pending" | "in_progress" | "done" | "failed" | "skipped"

export interface SessionPlanStep {
  id: string
  title: string
  status: SessionPlanStepStatus
  detail?: string
}

export interface SessionPlan {
  title: string
  steps: SessionPlanStep[]
  updatedAt: string
}

export type QueueTriggerKind = "delay" | "cron" | "quota_reset" | "pc_online" | "session_idle"

export interface QueueMessageTrigger {
  kind: QueueTriggerKind
  label?: string
  paused?: boolean
  /** ISO UTC timestamp for next scheduled execution (`delay` or computed next `cron` tick). */
  fireAt?: string | null
  /** Standard 5-field cron expression (`min hour dom month dow`) for recurring schedules. */
  cronExpr?: string
  /** For `quota_reset`: specific accountId (null/empty = any enabled account for model). */
  accountId?: string | null
  accountName?: string | null
  /** Minimum remaining quota % required to fire (default 15). */
  minQuotaPct?: number
  /** Wait for an actual quota increase or resetAt passage when armed. */
  waitForReset?: boolean
  /** Captured at enqueue time to detect actual quota refresh/recovery. */
  armedAt?: string
  baselineQuotaPct?: number | null
  baselineResetAt?: string | null
  /** For `pc_online`: optional specific pcId (null = any online PC for user). */
  pcId?: string | null
  pcName?: string | null
  /** For `session_idle`: wait until targetSessionId becomes idle. */
  targetSessionId?: string | null
  targetSessionTitle?: string | null
  lastFiredAt?: string | null
  fireCount?: number
  notifyOnFire?: boolean
}

export interface QueuedSessionMessage {
  id: string
  content: string
  attachments?: ChatAttachment[]
  model?: string
  permissionMode?: "ask_always" | "ask_smart" | "full_access"
  reasoningEffort?: EffortLevel
  trigger?: QueueMessageTrigger | null
  /** Held out of active queue dispatch (e.g. while user is editing this message). */
  paused?: boolean
  createdAt: string
  updatedAt?: string
}

export interface SessionGitRepoBinding {
  id: string
  url: string
  name: string
  mountPath: string
  /** "sandbox" (default, inside /workspace) or "pc" (local Git repo on user's PC via PC Bridge). */
  target?: "sandbox" | "pc"
  /** Absolute host path on user's PC when `target === "pc"`. */
  hostPath?: string
  branch?: string
  credentialId?: string | null
  lastSyncedAt?: string | null
  lastCommitHash?: string | null
  addedAt: string
}

export interface SessionForkMeta {
  sessionId: string
  sessionTitle: string
  upToSeq: number
  forkedAt: string
}

export interface PromptTemplateRecord {
  id: string
  userId: string | null
  slug: string
  title: string
  description: string
  content: string
  category: string
  isShared: boolean
  isBuiltin?: boolean
  usageCount: number
  createdAt: string
  updatedAt: string
}

export interface AgentQuestionOption {
  label: string
  description?: string
}

export interface AgentQuestionItem {
  id: string
  question: string
  options: AgentQuestionOption[]
  multiSelect?: boolean
  allowCustom?: boolean
}

export interface AgentQuestionPrompt {
  id: string
  sessionId: string
  runId: string
  toolCallId: string
  title?: string
  questions: AgentQuestionItem[]
  createdAt: string
}

export interface AgentQuestionAnswer {
  answers: Record<string, string[]>
  customText?: Record<string, string>
  cancelled?: boolean
}
export type AccountHealthStatus =
  | "healthy"
  | "rate_limited"
  | "forbidden_403"
  | "expired_401"
  | "error"
  | "disabled"

export interface AccountCredentials {
  apiKey?: string
  accessToken?: string
  refreshToken?: string
  idToken?: string
  expiresAt?: string
  baseUrl?: string
  projectId?: string
  orgId?: string
  accountId?: string
  oauthClientId?: string
  oauthClientSecret?: string
  pluginManaged?: boolean
  customHeaders?: Record<string, string>
}

export interface ModelQuotaBucket {
  remainingPct: number
  usedRequests?: number
  limitRequests?: number
  usedTokens?: number
  limitTokens?: number
  resetAt?: string | null
  cooldownUntil?: string | null
  lastError?: string
  windowLabel?: string
}

export interface QuotaWindowLimit {
  id: string
  label: string
  remainingPct: number
  resetAt?: string | null
  unlimited?: boolean
  used?: number
  remaining?: number
  limit?: number
  unit?: string
}

export interface QuotaGroup {
  id: string
  displayName: string
  description?: string
  models?: string[]
  windows: QuotaWindowLimit[]
}

export interface AccountRateLimitSnapshot {
  requestsLimit?: number | null
  requestsRemaining?: number | null
  tokensLimit?: number | null
  tokensRemaining?: number | null
  resetAt?: string | null
  updatedAt?: string | null
}

export interface AccountBillingState {
  mode: "payg"
  balanceAvailable?: boolean
  balanceAmount?: number | null
  balanceCurrency?: string
  grantedBalance?: number | null
  toppedUpBalance?: number | null
  spentUsd?: number
  spent24hUsd?: number
  /** Spend denominated in the account's native billing currency (e.g. CNY for DeepSeek CN, USD for OpenRouter). */
  spentNative?: number
  spent24hNative?: number
  /** Real API-observed spend calibrated from balance drops on balance-reporting APIs. */
  apiObservedSpentNative?: number
  lastSyncedBalanceAmount?: number | null
  requests24h?: number
  tokens24h?: number
  monthlyBudgetUsd?: number | null
  rateLimit?: AccountRateLimitSnapshot
  lastBalanceCheckedAt?: string | null
}

export interface AccountQuotaState {
  overallRemainingPct: number
  fiveHourRemainingPct?: number
  weeklyRemainingPct?: number
  resetAt?: string | null
  subscriptionName?: string
  stickyProxyId?: string | null
  stickyProxyName?: string | null
  /** Last verified external exit IP associated with this account's sticky proxy (used for 1-IP-per-provider isolation). */
  stickyExitIp?: string | null
  stickyCountry?: string | null
  /** True when the user explicitly pinned this account to `stickyCountry` (never jump to other countries silently). */
  stickyCountryLocked?: boolean
  /** Timestamp of the most recent explicit sticky-proxy reset (blocks stale in-flight pins from re-attaching the old router). */
  stickyResetAt?: string | null
  /** Previous proxy ID softly avoided for 30m after an explicit reset so the account doesn't bounce right back to it. */
  avoidProxyIdAfterReset?: string | null
  avoidProxyUntil?: string | null
  groups?: QuotaGroup[]
  billing?: AccountBillingState
  perModel?: Record<string, ModelQuotaBucket>
  /** Copilot-style metered credits (AI credits): the real entitlement/usage reported by the provider. */
  credits?: {
    unit: string
    limit: number
    remaining: number
    used: number
    unlimited: boolean
    resetAt?: string | null
  }
  /** Per-model billing metadata discovered from the provider (Copilot: premium models cost credits). */
  modelBilling?: Record<string, { premium: boolean; multiplier: number }>
  modelDisplayNames?: Record<string, string>
  modelContextWindows?: Record<string, number>
  modelEffortGroups?: Record<string, Record<string, string>>
  lastCheckedAt?: string | null
  source?: "live_api" | "estimated" | "manual"
}

export interface AccountRecord {
  id: string
  ownerUserId: string | null
  isShared: boolean
  provider: ProviderId
  authType: AuthType
  label: string
  email: string
  tier: AccountTier
  credentials: AccountCredentials
  proxyMode: "auto" | "direct" | "specific" | "pool"
  proxyId: string | null
  models: string[]
  quota: AccountQuotaState
  healthStatus: AccountHealthStatus
  cooldownUntil: string | null
  priority: number
  weight: number
  enabled: boolean
  totalRequests: number
  totalTokens: number
  lastUsedAt: string | null
  lastError: string
  createdAt: string
  updatedAt: string
}

export interface ModelDefinition {
  id: string
  displayName: string
  provider: ProviderId
  upstreamModel: string
  family: string
  contextWindow: number
  maxOutputTokens: number
  supportsTools: boolean
  supportsVision: boolean
  supportsThinking: boolean
  inputCostPer1M: number
  outputCostPer1M: number
  aliases?: string[]
}

export interface UnifiedModelEntry {
  id: string
  object: "model"
  created: number
  owned_by: string
  displayName: string
  family: string
  providers: ProviderId[]
  accountsReady: number
  accountsTotal: number
  avgQuotaPct: number
  bestTier: AccountTier
  contextWindow: number
  maxOutputTokens: number
  supportsTools: boolean
  supportsVision: boolean
  supportsThinking: boolean
  availableEfforts?: EffortLevel[]
  defaultEffort?: EffortLevel
  effortVariants?: Record<string, string>
  rawModelIds?: string[]
  isProfile?: boolean
  isOrchestrator?: boolean
  orchestratorMode?: OrchestratorMode
  orchestratorRoles?: Array<{
    role: OrchestratorRoleId
    label: string
    model: string
    effort?: EffortLevel
  }>
  profileModels?: string[]
  profileStrategy?: string
  ownerUserId?: string | null
  inputCostPer1M: number
  outputCostPer1M: number
}

export interface ChatAttachment {
  id: string
  name: string
  mimeType: string
  size: number
  kind: "image" | "text" | "binary"
  dataUrl?: string
  textContent?: string
  savedPath?: string
}

export interface CanonicalToolDefinition {
  name: string
  description?: string
  parameters: Record<string, unknown>
}

export interface CanonicalToolCall {
  id: string
  name: string
  arguments: string
  thoughtSignature?: string
}

export interface CanonicalSystemBlock {
  type: "text"
  text: string
  cacheControl?: { type: "ephemeral"; ttl?: string }
}

export type CanonicalThinkingBlock =
  | { type: "thinking"; thinking: string; signature?: string }
  | { type: "redacted_thinking"; data: string }

export interface CanonicalMessage {
  role: "system" | "user" | "assistant" | "tool"
  content:
    | string
    | Array<
        | { type: "text"; text: string }
        | { type: "image_url"; url: string; mimeType?: string; name?: string }
      >
  thinking?: string
  thinkingSignature?: string
  redactedThinking?: string[]
  thinkingBlocks?: CanonicalThinkingBlock[]
  toolCalls?: CanonicalToolCall[]
  toolCallId?: string
  toolName?: string
  toolError?: boolean
}

export interface CanonicalChatRequest {
  model: string
  messages: CanonicalMessage[]
  systemBlocks?: CanonicalSystemBlock[]
  tools?: CanonicalToolDefinition[]
  toolChoice?: "auto" | "none" | "required" | { name: string }
  temperature?: number
  maxTokens?: number
  topP?: number
  stop?: string[]
  stream?: boolean
  thinkingBudget?: number
  thinkingMode?: "enabled" | "adaptive" | "disabled"
  reasoningEffort?: EffortLevel
  anthropicBeta?: string
  signal?: AbortSignal
  overrideFallbackModels?: string[]
  overrideProvider?: string
  overrideStrategy?: "highest_quota" | "tiered_priority" | "round_robin" | "lowest_latency"
  sessionId?: string
  metadata?: Record<string, unknown>
}

export type CostSource = "api_response" | "api_catalog" | "estimated" | "subscription"

export interface CanonicalUsage {
  inputTokens: number
  outputTokens: number
  cachedTokens: number
  cacheWriteTokens?: number
  /** Exact upstream-billed USD cost when reported directly by the provider API (e.g. OpenRouter, xAI). */
  reportedCostUsd?: number
  reportedCostCurrency?: string
  reportedCostNative?: number
}

export interface CanonicalChatResponse {
  id: string
  model: string
  resolvedModel: string
  provider: ProviderId
  accountId: string
  accountLabel: string
  proxyId: string | null
  proxyName: string
  content: string
  thinking?: string
  thinkingSignature?: string
  redactedThinking?: string[]
  thinkingBlocks?: CanonicalThinkingBlock[]
  toolCalls: CanonicalToolCall[]
  finishReason: "stop" | "tool_calls" | "length" | "error"
  usage: CanonicalUsage
  retries: number
  latencyMs: number
}

export type CanonicalStreamChunk =
  | {
      type: "meta"
      id: string
      model: string
      resolvedModel: string
      provider: ProviderId
      accountId: string
      accountLabel: string
      proxyId: string | null
      proxyName: string
    }
  | { type: "thinking"; delta: string; thinkingIndex?: number; redactedThinkingData?: string }
  | { type: "thinking_signature"; signature: string; isDelta?: boolean; thinkingIndex?: number }
  | { type: "text"; delta: string }
  | {
      type: "tool_call_delta"
      index: number
      id?: string
      name?: string
      argumentsDelta?: string
      thoughtSignature?: string
    }
  | { type: "usage"; usage: CanonicalUsage }
  | { type: "done"; finishReason: "stop" | "tool_calls" | "length"; rawFinishReason?: string }
