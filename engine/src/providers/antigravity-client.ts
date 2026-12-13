import type { EffortLevel } from "./types.js"

/**
 * Modern Antigravity Hub client headers & model/effort helpers.
 * Cloud Code PA gates newer frontier models (e.g. Gemini 4 Neon/Carbon) and
 * multi-window quota summaries on client versions >= 2.23.0.
 */
const ANTIGRAVITY_FALLBACK_VERSION = "2.38.0"
export const DEFAULT_CLOUDCODE_BASE_URL = "https://daily-cloudcode-pa.googleapis.com"
export const FALLBACK_CLOUDCODE_BASE_URL = "https://cloudcode-pa.googleapis.com"
const ANTIGRAVITY_HUB_MANIFEST_URL =
  "https://antigravity-hub-auto-updater-974169037036.us-central1.run.app/manifest/latest-arm64-mac.yml"

export function isGoogleCloudCodeAccount(acc: {
  provider: string
  authType?: string
  credentials?: {
    apiKey?: string
    accessToken?: string
    refreshToken?: string
    pluginManaged?: boolean
  }
}): boolean {
  if (acc.provider === "antigravity") return true
  if (
    acc.provider === "gemini" &&
    !acc.credentials?.apiKey &&
    Boolean(acc.credentials?.accessToken || acc.credentials?.refreshToken || acc.authType === "oauth")
  ) {
    return true
  }
  return false
}

export function resolveCloudCodeBaseUrl(rawBaseUrl?: string | null): string {
  const trimmed = (rawBaseUrl || "").trim().replace(/\/+$/, "")
  if (!trimmed || trimmed.includes("generativelanguage.googleapis.com")) {
    return DEFAULT_CLOUDCODE_BASE_URL
  }
  return trimmed
}

export function getCloudCodeCandidateBaseUrls(rawBaseUrl?: string | null): string[] {
  const primary = resolveCloudCodeBaseUrl(rawBaseUrl)
  const urls = [primary]
  for (const cand of [DEFAULT_CLOUDCODE_BASE_URL, FALLBACK_CLOUDCODE_BASE_URL]) {
    if (!urls.includes(cand)) urls.push(cand)
  }
  return urls
}

export function getGeminiCliLoadCodeAssistBody(): string {
  return JSON.stringify({
    metadata: {
      ideType: "IDE_UNSPECIFIED",
      platform: "PLATFORM_UNSPECIFIED",
      pluginType: "GEMINI",
    },
  })
}

const KNOWN_HUB_CHANGELISTS: Record<string, string> = {
  "2.23.0": "998057262",
  "2.24.0": "1000335682",
  "2.29.0": "1013060670",
  "2.32.1": "1021296516",
  "2.32.2": "1022991777",
  "2.33.0": "1023160026",
  "2.34.0": "1026637980",
  "2.35.0": "1028447422",
  "2.35.1": "1029194470",
  "2.35.2": "1029311855",
}

let cachedVersion = ANTIGRAVITY_FALLBACK_VERSION
let cacheExpiryMs = 0
let versionRefreshInflight: Promise<string> | null = null

function parseSemver(v: string): [number, number, number] | null {
  const m = /^(\d+)\.(\d+)\.(\d+)$/.exec(v.trim())
  if (!m) return null
  return [Number(m[1]), Number(m[2]), Number(m[3])]
}

function cmpSemver(a: [number, number, number], b: [number, number, number]): number {
  for (let i = 0; i < 3; i++) {
    if (a[i] !== b[i]) return a[i] - b[i]
  }
  return 0
}

export async function refreshAntigravityHubVersionIfStale(): Promise<string> {
  const now = Date.now()
  if (now < cacheExpiryMs && cachedVersion) return cachedVersion
  if (versionRefreshInflight) return versionRefreshInflight

  versionRefreshInflight = (async () => {
    try {
      const res = await fetch(ANTIGRAVITY_HUB_MANIFEST_URL, {
        headers: { "User-Agent": "electron-builder", "Cache-Control": "no-cache" },
        signal: AbortSignal.timeout(5000),
      })
      if (res.ok) {
        const text = await res.text()
        const match = /^version:\s*([0-9]+\.[0-9]+\.[0-9]+)/m.exec(text)
        if (match?.[1]) {
          const fetched = parseSemver(match[1])
          const floor = parseSemver(ANTIGRAVITY_FALLBACK_VERSION)!
          if (fetched && cmpSemver(fetched, floor) >= 0) {
            cachedVersion = match[1]
          }
        }
      }
    } catch {
      // keep fallback
    } finally {
      cacheExpiryMs = Date.now() + 6 * 60 * 60 * 1000
      versionRefreshInflight = null
    }
    return cachedVersion
  })()

  return versionRefreshInflight
}

export function getAntigravityHubUserAgent(): string {
  const version = cachedVersion || ANTIGRAVITY_FALLBACK_VERSION
  const cl = KNOWN_HUB_CHANGELISTS[version]
  if (cl) {
    return `antigravity/hub/${version} (aidev_client; os_type=darwin; arch=arm64; cl=${cl})`
  }
  // If manifest advanced beyond our CL map, pair version cleanly without stale CL
  return `antigravity/hub/${version} (aidev_client; os_type=darwin; arch=arm64)`
}

export function getAntigravityDesktopUserAgent(): string {
  const version = cachedVersion || ANTIGRAVITY_FALLBACK_VERSION
  return `antigravity/${version} darwin/arm64`
}

export function getAntigravityHeaders(accessToken: string, desktopMode = false): Record<string, string> {
  return {
    Authorization: `Bearer ${accessToken}`,
    "Content-Type": "application/json",
    Accept: "application/json",
    "Accept-Encoding": "gzip",
    "User-Agent": desktopMode ? getAntigravityDesktopUserAgent() : getAntigravityHubUserAgent(),
  }
}

export function getAntigravityLoadCodeAssistBody(useNumericMetadata = true): string {
  if (useNumericMetadata) {
    return JSON.stringify({
      metadata: {
        ideType: 9, // ANTIGRAVITY
        platform: 2, // DARWIN_ARM64
        pluginType: 2, // GEMINI
      },
    })
  }
  return JSON.stringify({ metadata: { ideType: "ANTIGRAVITY" } })
}

export function mapAntigravityTierDisplayName(
  tierName?: string | null,
  tierId?: string | null
): { tier: "ultra" | "pro" | "free"; subscriptionName: string } {
  const rawName = (tierName || "").trim()
  const rawId = (tierId || "").trim().toLowerCase()
  const combined = `${rawName} ${rawId}`.toLowerCase()

  let tier: "ultra" | "pro" | "free" = "pro"
  if (combined.includes("ultra")) tier = "ultra"
  else if (combined.includes("free") || combined.includes("legacy")) tier = "free"
  else if (combined.includes("pro") || combined.includes("standard") || combined.includes("enterprise")) tier = "pro"

  if (rawName) {
    return { tier, subscriptionName: rawName }
  }
  if (rawId.includes("ultra")) return { tier: "ultra", subscriptionName: "Google AI Ultra" }
  if (rawId.includes("pro")) return { tier: "pro", subscriptionName: "Google AI Pro" }
  if (rawId.includes("enterprise")) return { tier: "pro", subscriptionName: "Google Code Assist Enterprise" }
  if (rawId.includes("standard")) return { tier: "pro", subscriptionName: "Google Code Assist Standard" }
  if (rawId.includes("free") || rawId.includes("legacy")) return { tier: "free", subscriptionName: "Google AI Free" }
  return { tier, subscriptionName: tier === "ultra" ? "Google AI Ultra" : tier === "free" ? "Google AI Free" : "Google AI Pro" }
}

const NON_CHAT_MODEL_IDS = new Set([
  "tab_flash_lite_preview",
  "tab_jump_flash_lite_preview",
  "gemini-3-pro-image-preview",
  "gemini-3-pro-image",
  "gemini-3.1-flash-image",
  "gemini-3.1-flash-tts-preview",
  "gemini-2.5-flash-preview-tts",
])

const NON_CHAT_PATTERN = /(?:^|[-_])(tab_jump|tab_flash|image|imagen|audio|tts|embedding|embed|video|veo|disabled)(?:[-_]|$)/i

export function isAntigravityNonChatModel(modelId: string): boolean {
  const lower = modelId.trim().toLowerCase()
  if (!lower) return true
  if (NON_CHAT_MODEL_IDS.has(lower)) return true
  return NON_CHAT_PATTERN.test(lower)
}

export const EFFORT_ORDER: EffortLevel[] = ["minimal", "low", "medium", "high", "xhigh", "max"]

const EFFORT_SUFFIX_REGEX = /-(extra-low|minimal|low|medium|high|xhigh|max)$/i

export function normalizeEffortToken(raw: string): EffortLevel | null {
  const s = raw.trim().toLowerCase()
  if (s === "minimal" || s === "extra-low" || s === "extralow") return "minimal"
  if (s === "low") return "low"
  if (s === "medium" || s === "med") return "medium"
  if (s === "high") return "high"
  if (s === "xhigh" || s === "extra-high" || s === "extrahigh") return "xhigh"
  if (s === "max") return "max"
  return null
}

/**
 * Splits a suffixed model ID like "claude-opus-5-5-high" or "gemini-4-neon-xhigh"
 * into { baseId: "claude-opus-5-5", effort: "high" }.
 */
export function parseEffortVariant(
  modelId: string,
  siblingModelIds?: ReadonlySet<string>
): { baseId: string; effort: EffortLevel | null } {
  const trimmed = modelId.trim()
  const match = EFFORT_SUFFIX_REGEX.exec(trimmed)
  if (match) {
    const effort = normalizeEffortToken(match[1])
    const baseId = trimmed.slice(0, match.index)
    if (baseId && effort) {
      return { baseId, effort }
    }
  }

  // Fold "-thinking" variant into its base model when the non-thinking base also exists
  if (trimmed.toLowerCase().endsWith("-thinking") && siblingModelIds) {
    const base = trimmed.slice(0, -"-thinking".length)
    if (base && siblingModelIds.has(base)) {
      return { baseId: base, effort: "high" }
    }
  }

  return { baseId: trimmed, effort: null }
}

export function sortEfforts(efforts: Iterable<EffortLevel>): EffortLevel[] {
  const set = new Set<EffortLevel>(efforts)
  return EFFORT_ORDER.filter((e) => set.has(e))
}

export function pickDefaultEffort(efforts: EffortLevel[]): EffortLevel | undefined {
  if (efforts.length === 0) return undefined
  if (efforts.includes("medium")) return "medium"
  if (efforts.includes("high")) return "high"
  return efforts[efforts.length - 1]
}

const DISPLAY_EFFORT_PAREN_RE =
  /\s*\((?:extra[\s-]?low|minimal|low|medium|med|high|xhigh|extra[\s-]?high|max|thinking)\)\s*$/i

export function cleanBaseDisplayName(baseId: string, rawUpstreamDisplayName?: string): string {
  if (rawUpstreamDisplayName?.trim()) {
    const cleaned = rawUpstreamDisplayName.trim().replace(DISPLAY_EFFORT_PAREN_RE, "").trim()
    // Guard against Google returning an alias displayName (e.g. "Gemini 3.5 Flash Lite" for "gemini-2.5-flash")
    const idVer = /\b(\d+(?:\.\d+)?)\b/.exec(
      baseId.replace(/(\d+)-(\d+)(?!\d)(?![bmkt](?:$|[-_:/\s]))/gi, "$1.$2")
    )?.[1]
    const nameVer = /\b(\d+(?:\.\d+)?)\b/.exec(cleaned)?.[1]
    if (cleaned && (!idVer || !nameVer || idVer === nameVer)) {
      return cleaned
    }
  }
  // Preserve HuggingFace / GGUF / Ollama namespaced or quantized IDs verbatim (e.g. "OpenUncensored/Qwen4-35B-A3B-Uncensored-GGUF:IQ3_XS", "llama3:8b")
  if (baseId.includes("/") || baseId.includes(":")) {
    return baseId
  }
  // Clean humanization for model IDs like "gemini-4-neon", "claude-opus-5-5", "gpt-oss-120b"
  return baseId
    .split("-")
    .map((part, idx, arr) => {
      const lower = part.toLowerCase()
      if (lower === "gpt") return "GPT"
      if (lower === "oss") return "OSS"
      if (lower === "glm") return "GLM"
      if (lower === "ai") return "AI"
      if (/^\d+$/.test(part) && idx > 0 && /^\d+$/.test(arr[idx - 1])) {
        return part
      }
      if (/^\d+b$/i.test(part)) return part.toUpperCase()
      return part.charAt(0).toUpperCase() + part.slice(1)
    })
    .join(" ")
    .replace(/(\d+)\s+(\d+)(?!\d)(?![bmkt](?:$|[-_:/\s]))/gi, "$1.$2")
}

/**
 * Canonical model key for cross-provider deduplication and routing.
 * Normalizes version separators between short numbers (e.g. "claude-opus-5-5" <-> "claude-opus-5.5")
 * while preserving ISO date suffixes such as "2024-11-20" and parameter/context size suffixes
 * such as "qwen4-35b", "llama-3-8b", "deepseek-v3-32k".
 */
export function canonicalModelKey(modelId: string): string {
  let lower = modelId.trim().toLowerCase()
  if (!lower) return ""
  if (lower === "gpt-4-o-preview") return "gpt-4o"
  lower = lower.replace(/-tiered$/, "")
  return lower.replace(/(?<!\d{4}-)(?<!\d)(\d{1,2})-(\d{1,2})(?!-\d{2}\b)(?!\d)(?![bmkt](?:$|[-_:/\s]))/g, "$1.$2")
}
