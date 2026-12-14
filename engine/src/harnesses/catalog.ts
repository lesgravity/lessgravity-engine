import type { HarnessCatalogEntry, HarnessId } from "./types.js"

/**
 * Default cross-harness integration plugin repository on GitHub.
 * Provides native manifests for all 4 external harnesses (Claude Code, Codex, OpenCode, Gemini CLI),
 * shared Agent Skills, and a zero-dep stdio MCP bridge into Lessgravity Engine's session-scoped `/v1/mcp`.
 */
export const DEFAULT_LESSGRAVITY_HARNESS_PLUGIN_REPO =
  "https://github.com/lesgravity/lessgravity-harness-plugin"
export const DEFAULT_LESSGRAVITY_HARNESS_PLUGIN_SLUG = "lesgravity-lessgravity-harness-plugin"

const VANILLA_BADGE_SVG = `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 64 64" fill="none"><defs><linearGradient id="lg" x1="0" y1="0" x2="64" y2="64" gradientUnits="userSpaceOnUse"><stop stop-color="#6366F1"/><stop offset="1" stop-color="#A855F7"/></linearGradient></defs><rect width="64" height="64" rx="16" fill="url(#lg)"/><path d="M22 18v24c0 2.2 1.8 4 4 4h18v-7H29V18h-7z" fill="#fff"/><circle cx="43" cy="23" r="5" fill="#E0E7FF"/></svg>`

const CLAUDE_FALLBACK_SVG = `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 64 64" fill="none"><rect width="64" height="64" rx="16" fill="#D97757"/><path d="M32 14l4.5 13.5L50 32l-13.5 4.5L32 50l-4.5-13.5L14 32l13.5-4.5L32 14z" fill="#FFF7ED"/></svg>`

const CODEX_FALLBACK_SVG = `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 64 64" fill="none"><rect width="64" height="64" rx="16" fill="#10A37F"/><path d="M24 22l-10 10 10 10M40 22l10 10-10 10M35 18l-6 28" stroke="#fff" stroke-width="4" stroke-linecap="round" stroke-linejoin="round"/></svg>`

const OPENCODE_FALLBACK_SVG = `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 64 64" fill="none"><rect width="64" height="64" rx="16" fill="#18181B"/><rect x="16" y="16" width="32" height="32" rx="8" stroke="#F4F4F5" stroke-width="4"/><rect x="26" y="26" width="12" height="12" rx="3" fill="#38BDF8"/></svg>`

const GEMINI_FALLBACK_SVG = `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 64 64" fill="none"><defs><linearGradient id="gm" x1="8" y1="8" x2="56" y2="56" gradientUnits="userSpaceOnUse"><stop stop-color="#4285F4"/><stop offset="0.5" stop-color="#9B72CB"/><stop offset="1" stop-color="#D96570"/></linearGradient></defs><rect width="64" height="64" rx="16" fill="url(#gm)"/><path d="M32 12c2.2 11.8 8.2 17.8 20 20-11.8 2.2-17.8 8.2-20 20-2.2-11.8-8.2-17.8-20-20 11.8-2.2 17.8-8.2 20-20z" fill="#fff"/></svg>`

function svgToDataUri(svg: string): string {
  return `data:image/svg+xml;utf8,${encodeURIComponent(svg)}`
}

/**
 * Canonical catalog of agent harnesses in Lessgravity.
 *
 * IMPORTANT: `vanilla` is the ONLY built-in default harness (always installed,
 * non-removable). All external harnesses are NOT pre-installed out of the box —
 * users install, update, and remove them on demand in the Plugins window.
 */
export const HARNESS_CATALOG: readonly HarnessCatalogEntry[] = [
  {
    id: "vanilla",
    name: "Vanilla (Lessgravity)",
    shortName: "Vanilla",
    description:
      "Встроенная базовая агентная оболочка Lessgravity с нативными плагинами (lessgravity-plugin.json), изолированной песочницей и PC Bridge.",
    builtin: true,
    npmPackage: null,
    binary: null,
    githubRepo: null,
    protocol: "native",
    gatewayEndpoint: null,
    iconUrl: svgToDataUri(VANILLA_BADGE_SVG),
    fallbackIconSvg: VANILLA_BADGE_SVG,
    nativePluginSubdir: null,
    nativeSearchQueries: ["topic:lessgravity-plugin", "lessgravity-plugin"],
    supportsPc: true,
    supportsSandbox: true,
  },
  {
    id: "claude-code",
    name: "Claude Code",
    shortName: "Claude Code",
    description:
      "Официальная агентная оболочка Anthropic с нативной поддержкой Claude-плагинов, скиллов, хуков и MCP.",
    builtin: false,
    npmPackage: "@anthropic-ai/claude-code",
    binary: "claude",
    githubRepo: "anthropics/claude-code",
    protocol: "anthropic",
    gatewayEndpoint: "/v1/messages",
    iconUrl: "https://avatars.githubusercontent.com/u/76263028?v=4",
    fallbackIconSvg: CLAUDE_FALLBACK_SVG,
    nativePluginSubdir: ".claude/plugins",
    nativeSearchQueries: ["topic:claude-code-plugin", "topic:claude-skills", "claude-code plugin"],
    supportsPc: true,
    supportsSandbox: true,
  },
  {
    id: "codex",
    name: "OpenAI Codex",
    shortName: "Codex",
    description:
      "Агентная CLI-оболочка OpenAI Codex с нативными скиллами, инструментами и контекстом.",
    builtin: false,
    npmPackage: "@openai/codex",
    binary: "codex",
    githubRepo: "openai/codex",
    protocol: "openai-responses",
    gatewayEndpoint: "/v1/responses",
    iconUrl: "https://avatars.githubusercontent.com/u/14957082?v=4",
    fallbackIconSvg: CODEX_FALLBACK_SVG,
    nativePluginSubdir: "skills",
    nativeSearchQueries: ["topic:codex-skills", "codex cli skill", "agent-skills codex"],
    supportsPc: true,
    supportsSandbox: true,
  },
  {
    id: "opencode",
    name: "OpenCode",
    shortName: "OpenCode",
    description:
      "Открытая агентная оболочка OpenCode с нативными плагинами, агентами и провайдер-агностичным API.",
    builtin: false,
    npmPackage: "opencode-ai",
    binary: "opencode",
    githubRepo: "anomalyco/opencode",
    protocol: "openai-chat",
    gatewayEndpoint: "/v1/chat/completions",
    iconUrl: "https://avatars.githubusercontent.com/u/197074471?v=4",
    fallbackIconSvg: OPENCODE_FALLBACK_SVG,
    nativePluginSubdir: "plugins",
    nativeSearchQueries: ["topic:opencode-plugin", "opencode plugin", "opencode skill"],
    supportsPc: true,
    supportsSandbox: true,
  },
  {
    id: "gemini-cli",
    name: "Gemini CLI",
    shortName: "Gemini CLI",
    description:
      "Официальная агентная CLI-оболочка Google Gemini с нативными расширениями (extensions) и MCP.",
    builtin: false,
    npmPackage: "@google/gemini-cli",
    binary: "gemini",
    githubRepo: "google-gemini/gemini-cli",
    protocol: "gemini",
    gatewayEndpoint: "/v1beta",
    iconUrl: "https://avatars.githubusercontent.com/u/161781182?v=4",
    fallbackIconSvg: GEMINI_FALLBACK_SVG,
    nativePluginSubdir: ".gemini/extensions",
    nativeSearchQueries: ["topic:gemini-cli-extension", "gemini-cli extension", "gemini cli plugin"],
    supportsPc: true,
    supportsSandbox: true,
  },
] as const

export const HARNESS_CATALOG_MAP: ReadonlyMap<HarnessId, HarnessCatalogEntry> = new Map(
  HARNESS_CATALOG.map((entry) => [entry.id, entry])
)

export function getHarnessCatalogEntry(id: HarnessId): HarnessCatalogEntry {
  return HARNESS_CATALOG_MAP.get(id) || HARNESS_CATALOG[0]
}
