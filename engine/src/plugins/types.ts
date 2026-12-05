/**
 * Universal Plugin & Skill Type System for Lessgravity.
 * Fully compatible with BOTH:
 *  - Native Lessgravity plugins (`lessgravity-plugin.json`)
 *  - Claude Code plugins & skills (`.claude-plugin/plugin.json`, `skills/<name>/SKILL.md`, `commands/<name>.md`, `agents/<name>.md`, `.mcp.json`, `hooks/hooks.json`)
 */

export type PluginFormat = "lessgravity" | "claude-code"
export type PluginSource = "builtin" | "local" | "claude-local" | "github" | "custom"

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
  /** Declarative settings rendered in the Settings window's Plugins section */
  settingsSchema?: PluginSettingField[]
  /** Optional raw Claude Code metadata preserved verbatim */
  claudeMetadata?: Record<string, unknown>
}

export interface InstalledPlugin {
  id: string
  ownerUserId: string | null
  isShared: boolean
  slug: string
  name: string
  version: string
  description: string
  author: string
  format: PluginFormat
  source: PluginSource
  sourceUrl: string
  enabled: boolean
  manifest: PluginManifest
  skills: PluginSkill[]
  rules: PluginRule[]
  agents: PluginAgentDef[]
  mcpServers: PluginMcpServer[]
  hooks: PluginHookDef[]
  settingsSchema: PluginSettingField[]
  settingsValues: Record<string, unknown>
  createdAt: string
  updatedAt: string
}

export interface PluginImportBundle {
  /** Raw relative-path -> UTF-8 text map (e.g. ".claude-plugin/plugin.json", "skills/foo/SKILL.md", ".mcp.json") */
  files?: Record<string, string>
  /** Or a pre-structured Lessgravity plugin payload */
  slug?: string
  name?: string
  version?: string
  description?: string
  author?: string
  format?: PluginFormat
  source?: PluginSource
  sourceUrl?: string
  isShared?: boolean
  enabled?: boolean
  manifest?: Partial<PluginManifest>
  skills?: Partial<PluginSkill>[]
  rules?: Partial<PluginRule>[]
  agents?: Partial<PluginAgentDef>[]
  mcpServers?: PluginMcpServer[]
  hooks?: PluginHookDef[]
  settingsSchema?: PluginSettingField[]
  settingsValues?: Record<string, unknown>
}
