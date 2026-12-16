/**
 * Core types for the Lessgravity Harness Platform.
 *
 * `vanilla` is the ONLY built-in default harness (always installed, non-removable).
 * External CLI harnesses (`claude-code`, `codex`, `opencode`, `gemini-cli`) are
 * optional catalog items installed/updated/removed on demand by the user.
 */

export type HarnessId = "vanilla" | "claude-code" | "codex" | "opencode" | "gemini-cli"

export type ExternalHarnessId = Exclude<HarnessId, "vanilla">

export type HarnessExecutionTarget = "sandbox" | "pc"

export type HarnessProtocol = "native" | "anthropic" | "openai-responses" | "openai-chat" | "gemini"

export type HarnessInstallStatus =
  | "not_installed"
  | "installing"
  | "installed"
  | "updating"
  | "error"

export const ALL_HARNESS_IDS: readonly HarnessId[] = [
  "vanilla",
  "claude-code",
  "codex",
  "opencode",
  "gemini-cli",
] as const

export const EXTERNAL_HARNESS_IDS: readonly ExternalHarnessId[] = [
  "claude-code",
  "codex",
  "opencode",
  "gemini-cli",
] as const

export interface HarnessCatalogEntry {
  id: HarnessId
  name: string
  shortName: string
  description: string
  builtin: boolean
  npmPackage: string | null
  binary: string | null
  githubRepo: string | null
  protocol: HarnessProtocol
  gatewayEndpoint: string | null
  iconUrl: string
  fallbackIconSvg: string
  nativePluginSubdir: string | null
  nativeSearchQueries: string[]
  supportsPc: boolean
  supportsSandbox: boolean
}

export interface HarnessNativePluginComponentsCount {
  skills: number
  commands: number
  hooks: number
  mcpServers: number
  agents: number
}

export interface HarnessNativePlugin {
  id: string
  harnessId: HarnessId
  slug: string
  name: string
  version: string
  description: string
  author: string
  iconUrl: string | null
  sourceUrl: string
  enabled: boolean
  installPath: string
  installedCommitSha: string | null
  latestVersion: string | null
  updateAvailable: boolean
  tags?: string[]
  components?: HarnessNativePluginComponentsCount
  isDefaultPlugin?: boolean
  createdAt: string
  updatedAt: string
}

export interface HarnessPluginDetails {
  plugin: HarnessNativePlugin
  tags: string[]
  components: {
    skills: string[]
    commands: string[]
    hooks: string[]
    mcpServers: string[]
    agents: string[]
  }
  files: string[]
  configFilePath: string | null
  configContent: string | null
  readmeExcerpt: string
}

export interface PcHarnessAvailability {
  installed: boolean
  version?: string | null
  binaryPath?: string | null
}

export interface HarnessUserSettings {
  defaultTarget?: "auto" | "pc" | "engine"
  autoAttachDefaultPlugin?: boolean
  defaultPluginDismissed?: boolean
  extraArgs?: string[]
  extraEnv?: Record<string, string>
  customBinaryPath?: string
  hiddenOnPc?: boolean
}

export interface HarnessRecord {
  id: HarnessId
  name: string
  shortName: string
  description: string
  iconUrl: string
  fallbackIconSvg: string
  githubRepo: string | null
  npmPackage: string | null
  protocol: HarnessProtocol
  builtin: boolean
  installed: boolean
  installStatus: HarnessInstallStatus
  installError: string | null
  installedVersion: string | null
  latestVersion: string | null
  updateAvailable: boolean
  binaryPath: string | null
  installProgress: number | null
  supportsPc: boolean
  supportsSandbox: boolean
  pcAvailable?: boolean
  pcVersion?: string | null
  settings?: HarnessUserSettings
  plugins: HarnessNativePlugin[]
}

export interface HarnessRuntimePaths {
  rootDir: string
  pkgDir: string
  homeDir: string
  binaryPath: string | null
}

const VALID_HARNESS_SET = new Set<string>(ALL_HARNESS_IDS)
const EXTERNAL_HARNESS_SET = new Set<string>(EXTERNAL_HARNESS_IDS)

export function isHarnessId(raw: unknown): raw is HarnessId {
  return typeof raw === "string" && VALID_HARNESS_SET.has(raw)
}

export function isExternalHarnessId(raw: unknown): raw is ExternalHarnessId {
  return typeof raw === "string" && EXTERNAL_HARNESS_SET.has(raw)
}

/**
 * Normalizes any persisted or user-supplied runtime/harness string to a valid `HarnessId`.
 * Maps `undefined`, `null`, `""`, `"native"`, `"vanilla"`, or unknown values to `"vanilla"`.
 */
export function normalizeHarnessId(raw?: string | null): HarnessId {
  const cleaned = String(raw || "").trim().toLowerCase()
  if (!cleaned || cleaned === "native" || cleaned === "vanilla") {
    return "vanilla"
  }
  if (EXTERNAL_HARNESS_SET.has(cleaned)) {
    return cleaned as ExternalHarnessId
  }
  return "vanilla"
}
