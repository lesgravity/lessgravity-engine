import { parseEffortVariant } from "./antigravity-client.js"
import type { AccountTier, ModelDefinition, ProviderId } from "./types.js"

export const TIER_RANK: Record<AccountTier, number> = {
  ultra: 7,
  max: 6,
  pro: 5,
  team: 4,
  plus: 3,
  payg: 2,
  free: 1,
}

/**
 * Intentionally empty — NO hardcoded or outdated fake models!
 * All models are discovered dynamically from the user's actually authenticated accounts.
 */
export const BUILTIN_MODEL_CATALOG: ModelDefinition[] = []

export interface ProviderMetadata {
  id: ProviderId
  name: string
  shortName: string
  category: "subscription" | "api" | "relay"
  authKind: "browser_oauth" | "device_oauth" | "api_key"
  supportsOAuth: boolean
  supportsApiKey: boolean
  oauthPort?: number
  oauthCallbackPath?: string
  keyPortalUrl?: string
  defaultBaseUrl: string
  defaultModels: string[]
  description: string
}

export const PROVIDER_META: Record<ProviderId, ProviderMetadata> = {
  antigravity: {
    id: "antigravity",
    name: "Google Antigravity",
    shortName: "Antigravity",
    category: "subscription",
    authKind: "browser_oauth",
    supportsOAuth: true,
    supportsApiKey: false,
    oauthPort: 51121,
    oauthCallbackPath: "/oauth-callback",
    defaultBaseUrl: "https://daily-cloudcode-pa.googleapis.com",
    defaultModels: [],
    description: "Вход через Google аккаунт (автоматически подтянет доступные модели и реальные квоты)",
  },
  claude: {
    id: "claude",
    name: "Claude (Pro / Max)",
    shortName: "Claude",
    category: "subscription",
    authKind: "browser_oauth",
    supportsOAuth: true,
    supportsApiKey: false,
    oauthPort: 54545,
    oauthCallbackPath: "/callback",
    defaultBaseUrl: "https://api.anthropic.com",
    defaultModels: [],
    description: "Вход через claude.ai в вашем браузере (подписка Claude Pro / Max)",
  },
  codex: {
    id: "codex",
    name: "ChatGPT / Codex (Plus / Pro)",
    shortName: "ChatGPT / Codex",
    category: "subscription",
    authKind: "browser_oauth",
    supportsOAuth: true,
    supportsApiKey: false,
    oauthPort: 1455,
    oauthCallbackPath: "/auth/callback",
    defaultBaseUrl: "https://chatgpt.com/backend-api/codex",
    defaultModels: [],
    description: "Вход через OpenAI / ChatGPT аккаунт в вашем браузере",
  },
  gemini: {
    id: "gemini",
    name: "Google Gemini",
    shortName: "Gemini",
    category: "subscription",
    authKind: "browser_oauth",
    supportsOAuth: true,
    supportsApiKey: true,
    oauthPort: 51121,
    oauthCallbackPath: "/oauth-callback",
    keyPortalUrl: "https://aistudio.google.com/apikey",
    defaultBaseUrl: "https://generativelanguage.googleapis.com",
    defaultModels: [],
    description: "Вход через Google браузер или API-ключ AI Studio",
  },
  copilot: {
    id: "copilot",
    name: "GitHub Copilot",
    shortName: "Copilot",
    category: "subscription",
    authKind: "device_oauth",
    supportsOAuth: true,
    supportsApiKey: false,
    keyPortalUrl: "https://github.com/login/device",
    defaultBaseUrl: "https://api.individual.githubcopilot.com",
    defaultModels: [],
    description: "Вход через GitHub в браузере (Device Flow — 1 клик)",
  },
  zcode: {
    id: "zcode",
    name: "ZCode (Z.ai)",
    shortName: "ZCode",
    category: "subscription",
    authKind: "device_oauth",
    supportsOAuth: true,
    supportsApiKey: false,
    defaultBaseUrl: "https://zcode.z.ai/api/v1/zcode-plan/anthropic",
    // Known ZCode (Z.ai coding plan) model ids, used as probe candidates when the plan's
    // model allowlist cannot be discovered from the balance/models endpoints.
    defaultModels: ["glm-5.3", "glm-5.3-air", "glm-4.6", "glm-4.5", "glm-4.5-air", "glm-4-plus"],
    description: "Вход через Z.ai / ZCode в браузере (Start / Coding Plan, GLM-5.3)",
  },
  glm: {
    id: "glm",
    name: "Zhipu GLM / Z.ai",
    shortName: "GLM",
    category: "api",
    authKind: "api_key",
    supportsOAuth: false,
    supportsApiKey: true,
    keyPortalUrl: "https://z.ai/manage-apikey/apikey-list",
    defaultBaseUrl: "https://api.z.ai/api/paas/v4",
    defaultModels: [],
    description: "Z.ai GLM Coding Plan / Zhipu BigModel API ключ",
  },
  openai: {
    id: "openai",
    name: "OpenAI API",
    shortName: "OpenAI API",
    category: "api",
    authKind: "api_key",
    supportsOAuth: false,
    supportsApiKey: true,
    keyPortalUrl: "https://platform.openai.com/api-keys",
    defaultBaseUrl: "https://api.openai.com/v1",
    defaultModels: [],
    description: "Оплаченные токены OpenAI Platform API",
  },
  anthropic: {
    id: "anthropic",
    name: "Anthropic API",
    shortName: "Anthropic API",
    category: "api",
    authKind: "api_key",
    supportsOAuth: false,
    supportsApiKey: true,
    keyPortalUrl: "https://console.anthropic.com/settings/keys",
    defaultBaseUrl: "https://api.anthropic.com",
    defaultModels: [],
    description: "Оплаченные токены Anthropic Console API",
  },
  deepseek: {
    id: "deepseek",
    name: "DeepSeek API",
    shortName: "DeepSeek",
    category: "api",
    authKind: "api_key",
    supportsOAuth: false,
    supportsApiKey: true,
    keyPortalUrl: "https://platform.deepseek.com/api_keys",
    defaultBaseUrl: "https://api.deepseek.com/v1",
    defaultModels: [],
    description: "DeepSeek Platform API ключ",
  },
  openrouter: {
    id: "openrouter",
    name: "OpenRouter",
    shortName: "OpenRouter",
    category: "api",
    authKind: "api_key",
    supportsOAuth: false,
    supportsApiKey: true,
    keyPortalUrl: "https://openrouter.ai/keys",
    defaultBaseUrl: "https://openrouter.ai/api/v1",
    defaultModels: [],
    description: "OpenRouter API ключ (подтягивает весь ваш доступный каталог)",
  },
  xai: {
    id: "xai",
    name: "xAI Grok",
    shortName: "xAI Grok",
    category: "api",
    authKind: "api_key",
    supportsOAuth: false,
    supportsApiKey: true,
    keyPortalUrl: "https://console.x.ai/",
    defaultBaseUrl: "https://api.x.ai/v1",
    defaultModels: [],
    description: "xAI Console API ключ (Grok)",
  },
  kimi: {
    id: "kimi",
    name: "Moonshot Kimi",
    shortName: "Kimi",
    category: "api",
    authKind: "api_key",
    supportsOAuth: false,
    supportsApiKey: true,
    keyPortalUrl: "https://platform.moonshot.ai/console/api-keys",
    defaultBaseUrl: "https://api.moonshot.ai/v1",
    defaultModels: [],
    description: "Kimi / Moonshot Open Platform API ключ",
  },
  cliproxyapi: {
    id: "cliproxyapi",
    name: "CLIProxyAPI Bridge",
    shortName: "CLIProxyAPI",
    category: "relay",
    authKind: "api_key",
    supportsOAuth: false,
    supportsApiKey: true,
    defaultBaseUrl: "http://127.0.0.1:8317/v1",
    defaultModels: [],
    description: "Подключение внешнего CLIProxyAPI релея",
  },
  custom_openai: {
    id: "custom_openai",
    name: "Custom OpenAI API",
    shortName: "Custom OpenAI",
    category: "relay",
    authKind: "api_key",
    supportsOAuth: false,
    supportsApiKey: true,
    defaultBaseUrl: "https://api.openai.com/v1",
    defaultModels: [],
    description: "Любой OpenAI-совместимый API (Ollama, vLLM, Groq, прокси-релей)",
  },
  custom_anthropic: {
    id: "custom_anthropic",
    name: "Custom Anthropic API",
    shortName: "Custom Claude",
    category: "relay",
    authKind: "api_key",
    supportsOAuth: false,
    supportsApiKey: true,
    defaultBaseUrl: "https://api.anthropic.com",
    defaultModels: [],
    description: "Любой Anthropic Messages-совместимый релей",
  },
}

export function isKnownProviderId(value: string): value is ProviderId {
  return Object.prototype.hasOwnProperty.call(PROVIDER_META, value.trim().toLowerCase())
}

export function parseProviderModelRef(raw: string): { provider: ProviderId | null; model: string } {
  const trimmed = raw.trim()
  const colonIdx = trimmed.indexOf(":")
  if (colonIdx > 0) {
    const candidate = trimmed.slice(0, colonIdx).trim().toLowerCase()
    const rest = trimmed.slice(colonIdx + 1).trim()
    if (rest && isKnownProviderId(candidate)) {
      return { provider: candidate as ProviderId, model: rest }
    }
  }
  return { provider: null, model: trimmed }
}

export function findModelDef(modelId: string, provider?: ProviderId): ModelDefinition | undefined {
  const normalized = modelId.trim()
  if (provider) {
    const exact = BUILTIN_MODEL_CATALOG.find(
      (m) =>
        m.provider === provider &&
        (m.id === normalized || m.upstreamModel === normalized || m.aliases?.includes(normalized))
    )
    if (exact) return exact
  }
  return BUILTIN_MODEL_CATALOG.find(
    (m) => m.id === normalized || m.upstreamModel === normalized || m.aliases?.includes(normalized)
  )
}

/**
 * Best-effort context window (in tokens) for a model id, used by the context-fill meter and
 * auto-compaction. Models are discovered dynamically, so this is pattern based with a safe default.
 */
const CONTEXT_WINDOW_PATTERNS: Array<{ re: RegExp; limit: number }> = [
  { re: /gemini/i, limit: 1_048_576 },
  { re: /gpt-4\.1/i, limit: 1_047_576 },
  { re: /claude/i, limit: 200_000 },
  { re: /(gpt-6|gpt-5|o3|o4)/i, limit: 400_000 },
  { re: /(gpt-4|gpt-oss|o1)/i, limit: 128_000 },
  { re: /(deepseek|glm|kimi|qwen|grok)/i, limit: 131_072 },
  { re: /(llama|mistral|mixtral)/i, limit: 131_072 },
]

export const DEFAULT_CONTEXT_WINDOW = 200_000

export function resolveContextWindow(modelId?: string | null, provider?: ProviderId): number {
  const raw = (modelId || "").trim()
  if (!raw || raw === "auto") return DEFAULT_CONTEXT_WINDOW
  const parsedRef = parseProviderModelRef(raw)
  const effectiveModel = parsedRef.model || raw
  const effectiveProvider = parsedRef.provider || provider
  const def = findModelDef(effectiveModel, effectiveProvider)
  if (def?.contextWindow && def.contextWindow > 0) return def.contextWindow
  const base = parseEffortVariant(effectiveModel).baseId.toLowerCase()
  for (const { re, limit } of CONTEXT_WINDOW_PATTERNS) {
    if (re.test(base)) return limit
  }
  return DEFAULT_CONTEXT_WINDOW
}

interface ModelRatePer1M {
  input: number
  output: number
  cachedRatio?: number
}

/**
 * Resolves realistic USD per-1M token pricing by normalized base model ID
 * (ignoring effort suffixes like -low/-medium/-high/-xhigh/-max/-thinking).
 * Does NOT register or expose any fake models in BUILTIN_MODEL_CATALOG.
 */
export function resolveModelPricingPer1M(modelId: string, provider?: ProviderId): ModelRatePer1M {
  const base = parseEffortVariant(modelId || "").baseId.toLowerCase().replace(/-thinking$/, "")

  // Gemini 4 family (including Helium / Hydrogen / Neon / Carbon / Argon)
  if (base.includes("gemini-4-argon") || base.includes("gemini-4-ultra")) return { input: 5.0, output: 25.0 }
  if (base.includes("gemini-4-carbon")) return { input: 3.0, output: 18.0 }
  if (base.includes("gemini-4-neon")) return { input: 2.0, output: 12.0 }
  if (base.includes("gemini-helium") || base.includes("gemini-4-helium")) return { input: 1.25, output: 10.0 }
  if (base.includes("gemini-4-hydrogen") || base.includes("gemini-4-flash")) return { input: 0.5, output: 3.0 }

  // Gemini 3 / 2.5 / 2.0 family
  if (base.includes("gemini") && base.includes("flash-lite")) return { input: 0.1, output: 0.4 }
  if (base.includes("gemini") && base.includes("flash")) return { input: 0.3, output: 2.5 }
  if (base.includes("gemini") && base.includes("pro")) return { input: 1.25, output: 10.0 }
  if (base.includes("gemini")) return { input: 1.0, output: 6.0 }

  // Claude family
  if (base.includes("claude-opus-4-0") || base.includes("claude-opus-4-1") || base.includes("claude-3-opus")) {
    return { input: 15.0, output: 75.0, cachedRatio: 0.1 }
  }
  if (base.includes("claude") && base.includes("opus")) return { input: 5.0, output: 25.0, cachedRatio: 0.1 }
  if (base.includes("claude") && base.includes("sonnet")) return { input: 3.0, output: 15.0, cachedRatio: 0.1 }
  if (base.includes("claude") && base.includes("haiku")) return { input: 1.0, output: 5.0, cachedRatio: 0.1 }
  if (base.includes("claude")) return { input: 3.0, output: 15.0, cachedRatio: 0.1 }

  // OpenAI / Codex / GPT family
  if (base.includes("gpt-oss")) return { input: 0.15, output: 0.6 }
  if (base.includes("gpt-6") && base.includes("pro")) return { input: 15.0, output: 60.0 }
  if (base.includes("gpt-6")) return { input: 2.0, output: 12.0 }
  if (base.includes("gpt-5") && base.includes("pro")) return { input: 15.0, output: 60.0 }
  if (base.includes("gpt-5") && (base.includes("mini") || base.includes("nano"))) return { input: 0.25, output: 2.0 }
  if (base.includes("gpt-5") || base.includes("gpt-6") || base.includes("codex")) return { input: 1.25, output: 10.0 }
  if (base.includes("gpt-4") && (base.includes("mini") || base.includes("nano"))) return { input: 0.4, output: 1.6 }
  if (base.includes("gpt-4")) return { input: 2.0, output: 8.0 }
  if (/\bo3-pro\b/.test(base)) return { input: 20.0, output: 80.0 }
  if (/\bo3\b/.test(base)) return { input: 2.0, output: 8.0 }
  if (/\bo4-mini\b/.test(base) || /\bo3-mini\b/.test(base)) return { input: 1.1, output: 4.4 }

  // DeepSeek (accurate cache-hit ratio ~0.1x of cache-miss input)
  if (base.includes("deepseek") && base.includes("v4-pro")) {
    return { input: 1.32, output: 3.96, cachedRatio: 0.035 }
  }
  if (base.includes("deepseek") && base.includes("flash")) {
    return { input: 0.3, output: 1.2, cachedRatio: 0.02 }
  }
  if (base.includes("deepseek") && (base.includes("reasoner") || base.includes("r1"))) {
    return { input: 0.55, output: 2.19, cachedRatio: 0.25 }
  }
  if (base.includes("deepseek")) return { input: 0.27, output: 1.1, cachedRatio: 0.1 }

  // GLM (Zhipu / Z.ai)
  if (base.includes("glm") && (base.includes("flash") || base.includes("air"))) return { input: 0.1, output: 0.3 }
  if (base.includes("glm")) return { input: 0.6, output: 2.2 }

  // xAI Grok
  if (base.includes("grok") && (base.includes("mini") || base.includes("fast"))) return { input: 0.3, output: 0.5 }
  if (base.includes("grok")) return { input: 3.0, output: 15.0 }

  // Qwen / Alibaba family
  if (base.includes("qwen") && (base.includes("coder") || base.includes("max") || base.includes("plus"))) {
    return { input: 0.8, output: 2.4 }
  }
  if (base.includes("qwen")) return { input: 0.3, output: 1.2 }

  // Kimi / Moonshot
  if (base.includes("kimi") || base.includes("moonshot")) return { input: 0.6, output: 2.5 }

  // Provider-level defaults so real tokens are never silently valued at $0
  if (provider === "anthropic" || provider === "claude") return { input: 3.0, output: 15.0 }
  if (provider === "openai" || provider === "codex") return { input: 1.5, output: 8.0 }
  if (provider === "deepseek") return { input: 0.27, output: 1.1, cachedRatio: 0.1 }
  if (provider === "glm" || provider === "zcode") return { input: 0.6, output: 2.2 }
  return { input: 1.0, output: 4.0 }
}

/**
 * Subscription-based providers (Copilot plans, Google Antigravity/AI Pro, ZCode plan, OAuth logins
 * of subscription tiers) are billed by the plan, not per token. Their marginal cost per request is
 * $0, so estimating API list prices for them wildly overstates "spent" (e.g. a $0.02 task on a
 * subscription showing $1.80). Only pay-per-token API keys/accounts should produce a cost.
 */
export function isSubscriptionBilling(
  provider?: ProviderId | null,
  opts?: { authType?: string | null }
): boolean {
  if (!provider) return false
  if (provider === "antigravity" || provider === "copilot" || provider === "zcode") return true
  const authType = (opts?.authType || "").toLowerCase()
  if (authType !== "oauth" && authType !== "device_oauth") return false
  const meta = PROVIDER_META[provider]
  if (!meta) return false
  return meta.category === "subscription" || provider === "claude" || provider === "codex" || provider === "gemini"
}

export function estimateCostUsd(
  modelId: string,
  provider: ProviderId,
  inputTokens: number,
  outputTokens: number,
  cachedTokens = 0,
  _billing: "per_token" | "subscription" = "per_token"
): number {
  void _billing
  const safeIn = Math.max(0, Number(inputTokens) || 0)
  const safeOut = Math.max(0, Number(outputTokens) || 0)
  const safeCached = Math.max(0, Math.min(safeIn, Number(cachedTokens) || 0))
  if (safeIn === 0 && safeOut === 0) return 0

  const def = findModelDef(modelId, provider)
  const fallbackRate = resolveModelPricingPer1M(modelId, provider)
  const rate: ModelRatePer1M = def
    ? {
        input: def.inputCostPer1M,
        output: def.outputCostPer1M,
        cachedRatio: fallbackRate.cachedRatio,
      }
    : fallbackRate

  const cachedRatio =
    rate.cachedRatio ??
    (provider === "deepseek" || provider === "anthropic" || provider === "claude" ? 0.1 : 0.25)
  const uncachedIn = safeIn - safeCached
  const raw =
    (uncachedIn / 1_000_000) * rate.input +
    (safeCached / 1_000_000) * rate.input * cachedRatio +
    (safeOut / 1_000_000) * rate.output

  return Number(raw.toFixed(6))
}
