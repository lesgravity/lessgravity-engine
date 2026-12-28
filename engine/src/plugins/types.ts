/**
 * Universal Plugin Platform v2 Type System for Lessgravity.
 *
 * Cleanly separates THREE orthogonal dimensions:
 *  1. Installation Scope (`scope`: `"user"` = personal 24/7 on server / `"global"` = server-wide by Admin)
 *  2. Execution Runtime (`runtime`: `"sandbox"` | `"server"` | `"desktop"` | `"cross-platform"`)
 *  3. Declarative Capabilities & Permissions (`agent`, `service`, `provider`, `routes`, `events`, `desktop`, `ui`)
 *
 * Strictly manages native Lessgravity plugins (`lessgravity-plugin.json`).
 */

export type PluginFormat = "lessgravity"
export type PluginSource = "builtin" | "local" | "github" | "custom"

/**
 * WHERE the plugin executes — authored by the plugin developer in `lessgravity-plugin.json`.
 * - `sandbox`: isolated inside the user's agent sandbox (skills, rules, agents, hooks, MCP). Safe for any user, works 24/7 headless.
 * - `server`: runs as an isolated worker / middleware on the Lessgravity Engine server 24/7 (bots, channels, provider fixes, API routes).
 * - `desktop`: runs inside the Electron Desktop app (local VSIX/extension assets, native OS integrations, local sidecars).
 * - `cross-platform`: runs on BOTH Engine Server (24/7 headless core) AND Desktop App (optional local enhancements).
 */
export type PluginRuntimeTarget = "sandbox" | "server" | "desktop" | "cross-platform"

/**
 * WHO uses the installed plugin instance.
 * - `user` ("Для себя"): stored on server, scoped strictly to `ownerUserId`, works 24/7 without user's PC.
 * - `global` ("Для всех"): installed by Admin for all users on the server.
 */
export type PluginInstallScope = "user" | "global"

export type PluginCapability =
  | "agent"
  | "service"
  | "provider"
  | "routes"
  | "events"
  | "desktop"
  | "ui"

export type PluginPermission =
  | "sessions:read"
  | "sessions:write"
  | "messages:send"
  | "models:read"
  | "providers:intercept"
  | "events:subscribe"
  | "network:outbound"
  | "storage:kv"
  | "routes:register"
  | "desktop:assets"

export type PluginSettingFieldType =
  | "string"
  | "secret"
  | "number"
  | "boolean"
  | "select"
  | "textarea"
  | "string_array"

export interface PluginSettingOption {
  value: string
  label: string
}

/**
 * Declarative setting definition authored by a plugin itself.
 * The Settings window automatically renders a dedicated tab for each plugin
 * using its `settingsSchema` without any hardcoded UI per plugin!
 *
 * `scope`:
 *  - `"install"` (default): applies to the plugin installation (edited by owner or Admin for global plugins)
 *  - `"user"`: per-user personal setting even on a `"global"` server plugin (e.g. each user's Telegram Chat ID)
 */
export interface PluginSettingField {
  key: string
  label: string
  type: PluginSettingFieldType
  description?: string
  placeholder?: string
  default?: string | number | boolean | string[]
  required?: boolean
  min?: number
  max?: number
  step?: number
  options?: PluginSettingOption[]
  section?: string
  scope?: "install" | "user"
}

export interface PluginSkill {
  id: string
  name: string
  description: string
  content: string
  /** Optional trigger hints or slash command alias (e.g. "/review") */
  command?: string
  tags?: string[]
  allowedTools?: string[]
  sourcePath?: string
  enabled: boolean
}

export interface PluginRule {
  id: string
  title: string
  content: string
  globs?: string[]
  alwaysApply?: boolean
}

export interface PluginAgentDef {
  id: string
  name: string
  description: string
  systemPrompt: string
  model?: string
  tools?: string[]
}

export interface PluginMcpServer {
  name: string
  /** Where to execute stdio MCP commands: `"server"` (default, inside Engine) or `"pc"` (on user's Desktop PC via PC Bridge — e.g. DaVinci Resolve, Blender, Xcode). */
  target?: "server" | "pc"
  command?: string
  args?: string[]
  url?: string
  env?: Record<string, string>
  headers?: Record<string, string>
}

export interface PluginHookDef {
  event: "PreToolUse" | "PostToolUse" | "SessionStart" | "SessionStop" | "UserPromptSubmit" | string
  matcher?: string
  command?: string
  description?: string
}

export interface PluginRouteDef {
  method: "GET" | "POST" | "PUT" | "PATCH" | "DELETE" | "ALL"
  path: string
  /** Who may call `/api/plugins/ext/:pluginId<path>`: `"public"` (e.g. Telegram webhook), `"user"` (default), `"admin"`. */
  auth?: "public" | "user" | "admin"
  description?: string
}

export interface PluginProviderMiddlewareDef {
  /** Target provider IDs (e.g. `["antigravity"]`, or `["*"]` for all providers). */
  providers: string[]
  hooks?: Array<"beforeRequest" | "afterResponse" | "resolveHeaders">
}

export interface PluginEngineConfig {
  /** Relative path to ESM module in the plugin bundle (e.g. `"server/index.mjs"`). */
  entry?: string
  service?: {
    autoStart?: boolean
    restartOnCrash?: boolean
    maxRestarts?: number
  }
  /** EventBus event types forwarded to `onEvent(event, ctx)`. */
  events?: string[]
  /** Custom HTTP routes exposed under `/api/plugins/ext/:pluginId/*`. */
  routes?: PluginRouteDef[]
  /** AI provider request/response middleware hooks (e.g. custom headers/auth/transport fixes). */
  providerMiddleware?: PluginProviderMiddlewareDef
}

export interface PluginDesktopAssetDef {
  id: string
  label?: string
  /** Asset kind: VS Code `.vsix` extension, `.zip` archive, or standalone file/binary. */
  kind: "vsix" | "zip" | "binary" | "file"
  url: string
  filename?: string
  sha256?: string
  extract?: boolean
}

export interface PluginDesktopConfig {
  /** Optional desktop runtime module entry (e.g. `"desktop/index.mjs"`). */
  entry?: string
  /** Downloadable local assets (e.g. VS Code `.vsix` extension or helper sidecar). */
  assets?: PluginDesktopAssetDef[]
  /** Optional minimum Desktop client version (`MAJOR.MINOR`). */
  minClientVersion?: string
}

export interface PluginUiActionDef {
  id: string
  label: string
  description?: string
  variant?: "primary" | "secondary" | "danger"
  /** `"server"` triggers `onAction` in Engine worker; `"desktop"` triggers local asset/hook action in Electron. */
  target?: "server" | "desktop"
}

export interface PluginUiConfig {
  actions?: PluginUiActionDef[]
  statusBadge?: string
}

export interface PluginManifest {
  id?: string
  name: string
  version: string
  description: string
  author?: string | { name: string; email?: string; url?: string }
  homepage?: string
  repository?: string
  license?: string
  keywords?: string[]
  icon?: string
  /** Developer-declared execution environment (`sandbox` | `server` | `desktop` | `cross-platform`). */
  runtime?: PluginRuntimeTarget
  /** Allowed installation scopes (`["user", "global"]` by default). */
  allowedScopes?: PluginInstallScope[]
  /** Functional extension points provided by this plugin. */
  capabilities?: PluginCapability[]
  /** Explicit permissions requested by this plugin and enforced by host SDK. */
  permissions?: PluginPermission[]
  /** Server-side engine extension definition (background service, routes, events, provider middleware). */
  engine?: PluginEngineConfig
  /** Desktop-side extension definition (Electron assets, VSIX, sidecars). */
  desktop?: PluginDesktopConfig
  /** Declarative UI contributions (action buttons in Settings, status cards). */
  ui?: PluginUiConfig
  minEngineVersion?: string
  minClientVersion?: string
  /**
   * Required (critical) plugin: disabling / removing it makes a core feature unsafe or unusable.
   * The engine installs such plugins automatically and demands explicit confirmation to disable/remove them.
   */
  required?: boolean
  /** Human-readable danger text shown in the confirmation dialog when a required plugin is disabled/removed. */
  riskWarning?: string
  /** Declarative settings rendered in the Settings window's Plugins section */
  settingsSchema?: PluginSettingField[]
}

export interface PluginRuntimeLogEntry {
  ts: string
  level: "info" | "warn" | "error"
  message: string
}

export interface PluginRuntimeStatus {
  state: "idle" | "starting" | "running" | "stopped" | "error" | "disabled" | "unsupported"
  pid?: number
  startedAt?: string
  lastError?: string
  restarts: number
  logsTail?: PluginRuntimeLogEntry[]
}

export interface PluginUpdateMeta {
  latestVersion?: string | null
  updateAvailable?: boolean
  lastCheckedAt?: string | null
  lastUpdatedAt?: string | null
  lastUpdateError?: string | null
  latestRef?: string | null
  latestCommitSha?: string | null
  installedCommitSha?: string | null
  releaseNotes?: string | null
  releaseUrl?: string | null
}

export interface InstalledPlugin {
  id: string
  ownerUserId: string | null
  isShared: boolean
  /** Canonical installation scope: `"global"` when `isShared && !ownerUserId`, otherwise `"user"`. */
  scope: PluginInstallScope
  slug: string
  name: string
  version: string
  description: string
  author: string
  /** Resolved display icon URL (`https://...` or safe `data:image/...`), auto-fetched from repo or local bundle. */
  iconUrl?: string | null
  format: PluginFormat
  source: PluginSource
  sourceUrl: string
  enabled: boolean
  runtime: PluginRuntimeTarget
  capabilities: PluginCapability[]
  permissions: PluginPermission[]
  allowedScopes: PluginInstallScope[]
  manifest: PluginManifest
  skills: PluginSkill[]
  rules: PluginRule[]
  agents: PluginAgentDef[]
  mcpServers: PluginMcpServer[]
  hooks: PluginHookDef[]
  settingsSchema: PluginSettingField[]
  settingsValues: Record<string, unknown>
  /** Raw code/config bundle files stored for server/desktop runtime execution (stripped or metadata-only in list responses if huge). */
  files?: Record<string, string>
  /** Live server runtime worker status (attached dynamically on read). */
  runtimeStatus?: PluginRuntimeStatus
  /** Per-user personal setting values & toggle override for global plugins (attached dynamically per requesting user). */
  userSettingsValues?: Record<string, unknown>
  userEnabledOverride?: boolean | null
  /** Per-plugin auto-update preference: null/undefined = inherit global toggle, true = enabled, false = disabled. */
  autoUpdate?: boolean | null
  /** Effective auto-update state after combining global scope policy and per-plugin toggle. */
  effectiveAutoUpdate?: boolean
  /** Remote source update check metadata (GitHub releases / default branch version & SHA). */
  updateMeta?: PluginUpdateMeta
  /** Authorization hints computed for the current authenticated user. */
  canEdit?: boolean
  canDelete?: boolean
  createdAt: string
  updatedAt: string
}

export interface PluginImportBundle {
  /** Raw relative-path -> UTF-8 text map (e.g. "lessgravity-plugin.json", "server/index.mjs", "skills/foo/SKILL.md", "rules/style.md", ".mcp.json") */
  files?: Record<string, string>
  /** Or a pre-structured Lessgravity plugin payload */
  slug?: string
  name?: string
  version?: string
  description?: string
  author?: string
  iconUrl?: string | null
  format?: PluginFormat
  source?: PluginSource
  sourceUrl?: string
  /** Explicit installation scope (`"user"` = personal 24/7 on server, `"global"` = server-wide Admin only). */
  scope?: PluginInstallScope
  isShared?: boolean
  enabled?: boolean
  runtime?: PluginRuntimeTarget
  capabilities?: PluginCapability[]
  permissions?: PluginPermission[]
  allowedScopes?: PluginInstallScope[]
  manifest?: Partial<PluginManifest>
  skills?: Partial<PluginSkill>[]
  rules?: Partial<PluginRule>[]
  agents?: Partial<PluginAgentDef>[]
  mcpServers?: PluginMcpServer[]
  hooks?: PluginHookDef[]
  settingsSchema?: PluginSettingField[]
  settingsValues?: Record<string, unknown>
  autoUpdate?: boolean | null
  updateMeta?: PluginUpdateMeta
}
