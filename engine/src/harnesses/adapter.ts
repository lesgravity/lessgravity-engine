import { spawn } from "node:child_process"
import { existsSync, mkdirSync, readFileSync } from "node:fs"
import { delimiter, dirname, resolve } from "node:path"
import { buildSanitizedSandboxEnv } from "../agent/sandbox-jail.js"
import { resolveEffectiveContextWindow } from "../providers/pricing.js"
import { DEFAULT_LESSGRAVITY_HARNESS_PLUGIN_REPO, getHarnessCatalogEntry } from "./catalog.js"
import type { HarnessManager } from "./manager.js"
import type { ExternalHarnessId, HarnessExecutionTarget } from "./types.js"

export interface PcHarnessExecSpec {
  harnessId: ExternalHarnessId
  command: string
  args: string[]
  env: Record<string, string>
  envUnset?: string[]
  defaultPluginRepo?: string
  cwd: string
  onStdoutLine: (line: string) => void
  onStderrLine: (line: string) => void
}

export interface SandboxHarnessExecSpec {
  harnessId: ExternalHarnessId
  command: string
  args: string[]
  env: Record<string, string>
  cwd: string
  pkgDir: string
  homeDir: string
  sessionTempDir?: string
  signal: AbortSignal
  onStdoutLine: (line: string) => void
  onStderrLine: (line: string) => void
}

export interface HarnessRunParams {
  harnessId: ExternalHarnessId
  target: HarnessExecutionTarget
  sessionId: string
  runId: string
  userId: string
  model: string
  reasoningEffort?: string | null
  prompt: string
  systemPrompt?: string | null
  imagePaths?: string[]
  sandboxPath: string
  sessionTempDir?: string | null
  pcWorkingDir?: string | null
  permissionMode: "ask_always" | "ask_smart" | "full_access"
  harnessSessionId?: string | null
  gatewayBaseUrl: string
  gatewayToken: string
  signal: AbortSignal
  harnesses: HarnessManager
  onStage: (phase: string, label: string, detail?: string) => void
  onThinkingDelta: (delta: string) => void
  onTextDelta: (delta: string) => void
  onToolCall: (call: { id: string; name: string; args: Record<string, unknown> }) => void
  onToolResult: (res: { id: string; name: string; result: unknown; isError?: boolean }) => void
  onHarnessSessionId?: (nativeId: string) => void
  /** Optional PC Bridge executor (required when `target === "pc"`). */
  runOnPc?: (spec: PcHarnessExecSpec) => Promise<{ exitCode: number; stderr: string }>
  /** Optional sandbox jail executor hook (e.g. Linux bubblewrap RO/RW bind mounts wired in Wave 2). */
  spawnSandbox?: (spec: SandboxHarnessExecSpec) => Promise<{ exitCode: number; stderr: string }>
}

export interface HarnessRunResult {
  text: string
  thinking: string
  toolCalls: Array<{ id: string; name: string; args: Record<string, unknown>; result?: unknown }>
  usage: { inputTokens: number; outputTokens: number; cachedTokens?: number }
  harnessSessionId?: string | null
  exitCode: number
  error?: string
}

export interface BuildHarnessCommandSpecInput {
  harnessId: ExternalHarnessId
  target?: HarnessExecutionTarget
  sessionId?: string
  model: string
  prompt: string
  systemPrompt?: string | null
  imagePaths?: string[]
  permissionMode: "ask_always" | "ask_smart" | "full_access"
  harnessSessionId?: string | null
  gatewayBaseUrl: string
  gatewayToken: string
  sandboxPath?: string
  pcWorkingDir?: string | null
  binaryPath?: string | null
  pkgDir?: string
  homeDir?: string
  opencodePlugins?: string[]
  opencodeInstructions?: string[]
  claudePluginDirs?: string[]
  geminiSystemSettingsPath?: string | null
  defaultPluginRepo?: string | null
  extraArgs?: string[]
  extraEnv?: Record<string, string>
  customBinaryPath?: string | null
}

export interface HarnessCommandSpec {
  harnessId: ExternalHarnessId
  command: string
  args: string[]
  env: Record<string, string>
  envUnset: string[]
  defaultPluginRepo?: string
  cwd: string
  pkgDir: string
  homeDir: string
}

export type HarnessParsedEvent =
  | { type: "session_id"; sessionId: string }
  | { type: "stage"; phase: string; label: string; detail?: string }
  | { type: "thinking_delta"; delta: string; isComplete?: boolean }
  | { type: "text_delta"; delta: string; isComplete?: boolean; source?: "stream" | "assistant" | "result" }
  | { type: "tool_call"; id: string; name: string; args: Record<string, unknown> }
  | { type: "tool_result"; id: string; name: string; result: unknown; isError?: boolean }
  | { type: "usage"; inputTokens: number; outputTokens: number; cachedTokens?: number }
  | { type: "error"; message: string; fallbackOnly?: boolean }

function isLoopbackGatewayUrl(rawUrl: string): boolean {
  try {
    const u = new URL(rawUrl)
    const host = u.hostname.toLowerCase()
    return host === "127.0.0.1" || host === "localhost" || host === "::1" || host === "[::1]"
  } catch {
    return /^https?:\/\/(127\.0\.0\.1|localhost|\[::1\])(?::|\/|$)/i.test(rawUrl)
  }
}

function buildLoopbackProxyBypassEnv(gatewayBaseUrl: string): Record<string, string> {
  if (!isLoopbackGatewayUrl(gatewayBaseUrl)) return {}
  return {
    NO_PROXY: "127.0.0.1,localhost,::1",
    no_proxy: "127.0.0.1,localhost,::1",
    HTTP_PROXY: "",
    HTTPS_PROXY: "",
    http_proxy: "",
    https_proxy: "",
    ALL_PROXY: "",
    all_proxy: "",
  }
}

const BLOCKED_EXTRA_ENV_KEYS = new Set([
  "PATH",
  "LD_PRELOAD",
  "LD_LIBRARY_PATH",
  "LD_AUDIT",
  "DYLD_INSERT_LIBRARIES",
  "DYLD_LIBRARY_PATH",
  "DYLD_FRAMEWORK_PATH",
  "DYLD_FORCE_FLAT_NAMESPACE",
  "NODE_OPTIONS",
  "IFS",
  "BASH_ENV",
  "ENV",
  "SHELLOPTS",
  "PS4",
  "LESSGRAVITY_ADMIN_KEY",
  "DATABASE_URL",
  "ENCRYPTION_SECRET",
  "LESSGRAVITY_GATEWAY_URL",
  "LESSGRAVITY_GATEWAY_TOKEN",
  "LESSGRAVITY_SESSION_ID",
])

export function sanitizeHarnessExtraEnv(
  extraEnv?: Record<string, string> | null
): Record<string, string> {
  if (!extraEnv || typeof extraEnv !== "object" || Array.isArray(extraEnv)) return {}
  const out: Record<string, string> = {}
  for (const [rawKey, rawVal] of Object.entries(extraEnv)) {
    const key = String(rawKey || "").trim()
    if (!key || !/^[A-Za-z_][A-Za-z0-9_]*$/.test(key)) continue
    const upper = key.toUpperCase()
    if (
      BLOCKED_EXTRA_ENV_KEYS.has(upper) ||
      upper.startsWith("LD_") ||
      upper.startsWith("DYLD_")
    ) {
      continue
    }
    const val = String(rawVal ?? "")
    if (val.includes("\0")) continue
    out[key] = val
  }
  return out
}

export function sanitizeHarnessExtraArgs(extraArgs?: string[] | null): string[] {
  if (!Array.isArray(extraArgs)) return []
  return extraArgs
    .map((a) => String(a ?? "").trim())
    .filter((a) => a.length > 0 && a !== "--" && !/[\r\n\0]/.test(a))
}

/**
 * Pure, unit-testable builder that maps a Lessgravity run request into the exact
 * CLI invocation (binary, flags, and Lessgravity-gateway environment variables)
 * for any supported external harness.
 */
export function buildHarnessCommandSpec(params: BuildHarnessCommandSpecInput): HarnessCommandSpec {
  const entry = getHarnessCatalogEntry(params.harnessId)
  const target: HarnessExecutionTarget = params.target || "sandbox"
  const cleanGatewayUrl = String(params.gatewayBaseUrl || "http://127.0.0.1:8787").replace(/\/+$/, "")
  const loopbackBypassEnv = buildLoopbackProxyBypassEnv(cleanGatewayUrl)
  const pkgDir = params.pkgDir || ""
  const homeDir = params.homeDir || ""
  const cwd = target === "pc" ? params.pcWorkingDir || "." : params.sandboxPath || "."
  const trimmedCustomBin =
    typeof params.customBinaryPath === "string" ? params.customBinaryPath.trim() : ""
  const resolvedCustomBin =
    trimmedCustomBin && (target === "pc" || existsSync(trimmedCustomBin)) ? trimmedCustomBin : null
  const command =
    target === "pc"
      ? resolvedCustomBin || entry.binary || params.harnessId
      : resolvedCustomBin || params.binaryPath || entry.binary || params.harnessId

  const includeHomeDir = Boolean(homeDir) && target !== "pc"
  const defaultPluginRepo =
    params.defaultPluginRepo === null
      ? undefined
      : params.defaultPluginRepo || DEFAULT_LESSGRAVITY_HARNESS_PLUGIN_REPO
  const safeExtraArgs = sanitizeHarnessExtraArgs(params.extraArgs)
  const safeExtraEnv = sanitizeHarnessExtraEnv(params.extraEnv)

  // Shared platform bridge env vars consumed by `lessgravity-harness-plugin` (stdio MCP bridge & native HTTP MCP)
  const lessgravityPlatformEnv: Record<string, string> = {
    LESSGRAVITY_GATEWAY_URL: cleanGatewayUrl,
    LESSGRAVITY_GATEWAY_TOKEN: params.gatewayToken,
    ...(params.sessionId ? { LESSGRAVITY_SESSION_ID: params.sessionId } : {}),
    LESSGRAVITY_EXECUTION_TARGET: target,
  }

  switch (params.harnessId) {
    case "claude-code": {
      // Gateway enforces the authoritative session model (`ephemeralEnforceModel=true`),
      // so pass a valid Claude model shape when the user selected a non-Claude model (e.g. `auto`, `gpt-*`, `gemini-*`, `qwen4`).
      const cliModel = /^claude-/i.test(params.model) ? params.model : "claude-sonnet-4-6"
      // CRITICAL: Set ONLY `ANTHROPIC_AUTH_TOKEN` (NEVER both `ANTHROPIC_API_KEY` + `ANTHROPIC_AUTH_TOKEN`,
      // which triggers Claude Code's "Auth conflict: Both a token and an API key are set" error!).
      const claudeGatewayEnv: Record<string, string> = {
        ...loopbackBypassEnv,
        ...lessgravityPlatformEnv,
        ...safeExtraEnv,
        ANTHROPIC_BASE_URL: cleanGatewayUrl,
        ANTHROPIC_AUTH_TOKEN: params.gatewayToken,
        ANTHROPIC_MODEL: cliModel,
        ANTHROPIC_SMALL_FAST_MODEL: cliModel,
        ANTHROPIC_DEFAULT_HAIKU_MODEL: cliModel,
        ANTHROPIC_DEFAULT_SONNET_MODEL: cliModel,
        ANTHROPIC_DEFAULT_OPUS_MODEL: cliModel,
        CLAUDE_CODE_SUBAGENT_MODEL: cliModel,
        DISABLE_AUTOUPDATER: "1",
        DISABLE_TELEMETRY: "1",
        CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC: "1",
        ...(target === "sandbox" ? { IS_SANDBOX: "1" } : {}),
      }

      // Pass explicit `--settings` JSON so stale user `~/.claude/settings.json` `env` blocks
      // (e.g. old proxy ANTHROPIC_BASE_URL / API keys / hardcoded models) NEVER hijack Lessgravity Gateway!
      const settingsOverride = JSON.stringify({
        model: cliModel,
        env: claudeGatewayEnv,
      })

      const args: string[] = [
        "-p",
        "--output-format",
        "stream-json",
        "--include-partial-messages",
        "--verbose",
        "--model",
        cliModel,
        "--settings",
        settingsOverride,
      ]
      if (params.harnessSessionId) {
        args.push("--resume", params.harnessSessionId)
      }
      if (params.permissionMode === "full_access" || target === "sandbox") {
        args.push("--dangerously-skip-permissions")
      } else {
        args.push("--permission-mode", "acceptEdits")
      }
      if (params.systemPrompt && params.systemPrompt.trim()) {
        args.push("--append-system-prompt", params.systemPrompt.trim())
      }
      if (includeHomeDir && Array.isArray(params.claudePluginDirs)) {
        for (const dir of params.claudePluginDirs) {
          if (dir && dir.trim()) {
            args.push("--plugin-dir", dir.trim())
          }
        }
      }
      // Guarantee Lessgravity platform MCP (`/v1/mcp`: memory, plans, subagents, terminals, PC Bridge)
      // is always registered directly via native HTTP MCP even if the GitHub plugin wasn't downloaded.
      if (!safeExtraArgs.includes("--mcp-config")) {
        const mcpConfig = JSON.stringify({
          mcpServers: {
            lessgravity: {
              type: "http",
              url: `${cleanGatewayUrl}/v1/mcp`,
              headers: {
                Authorization: `Bearer ${params.gatewayToken}`,
              },
            },
          },
        })
        args.push("--mcp-config", mcpConfig)
      }
      if (safeExtraArgs.length > 0) {
        args.push(...safeExtraArgs)
      }
      // Pass prompt after `--` so prompts starting with `-` are never misinterpreted as CLI flags
      args.push("--", params.prompt)

      const env: Record<string, string> = {
        ...claudeGatewayEnv,
        ...(includeHomeDir ? { CLAUDE_CONFIG_DIR: resolve(homeDir, ".claude") } : {}),
      }
      const envUnset = [
        "ANTHROPIC_API_KEY",
        "CLAUDE_CODE_OAUTH_TOKEN",
        "CLAUDE_CODE_USE_BEDROCK",
        "CLAUDE_CODE_USE_VERTEX",
        "CLAUDE_CODE_USE_FOUNDRY",
      ]
      return {
        harnessId: params.harnessId,
        command,
        args,
        env,
        envUnset,
        defaultPluginRepo,
        cwd,
        pkgDir,
        homeDir,
      }
    }

    case "codex": {
      // CRITICAL: Codex `clap` parser requires `exec`-level options BEFORE the `resume` subcommand!
      const args: string[] = [
        "exec",
        "--json",
        "--model",
        params.model,
        // Force Codex CLI to route exclusively through Lessgravity Gateway regardless of ~/.codex/config.toml or ChatGPT OAuth
        "-c",
        `model_provider="lessgravity"`,
        "-c",
        `model_providers.lessgravity.name="Lessgravity"`,
        "-c",
        `model_providers.lessgravity.base_url="${cleanGatewayUrl}/v1"`,
        "-c",
        `model_providers.lessgravity.env_key="OPENAI_API_KEY"`,
        "-c",
        `model_providers.lessgravity.wire_api="responses"`,
        "-c",
        `model_providers.lessgravity.supports_websockets=false`,
        "-c",
        `model_providers.lessgravity.requires_openai_auth=false`,
        // Attach Lessgravity platform MCP server natively so Codex gets memory/plan/subagents/questions/PC Bridge out of the box
        "-c",
        `mcp_servers.lessgravity.url="${cleanGatewayUrl}/v1/mcp"`,
        "-c",
        `mcp_servers.lessgravity.bearer_token_env_var="LESSGRAVITY_GATEWAY_TOKEN"`,
        "-c",
        `mcp_servers.lessgravity.tool_timeout_sec=600`,
        "-c",
        `mcp_servers.lessgravity.startup_timeout_sec=30`,
      ]

      if (params.systemPrompt && params.systemPrompt.trim()) {
        args.push("-c", `developer_instructions=${JSON.stringify(params.systemPrompt.trim())}`)
      }

      if (params.permissionMode === "full_access" || target === "sandbox") {
        // Inside Lessgravity's Linux bwrap (--cap-drop ALL), Codex's own nested Landlock/bwrap fails with EPERM.
        args.push("--dangerously-bypass-approvals-and-sandbox")
      } else {
        args.push("-c", `sandbox_mode="workspace-write"`, "-c", `approval_policy="never"`)
      }
      args.push("--skip-git-repo-check")
      if (safeExtraArgs.length > 0) {
        args.push(...safeExtraArgs)
      }

      const safeImagePaths = (params.imagePaths || [])
        .map((p) => String(p || "").trim())
        .filter((p) => p.length > 0 && !/[\r\n\0]/.test(p))
        .slice(0, 8)
      if (params.harnessSessionId) {
        args.push("resume")
        for (const imgPath of safeImagePaths) {
          args.push(`--image=${imgPath}`)
        }
        args.push(params.harnessSessionId, "--", params.prompt)
      } else {
        for (const imgPath of safeImagePaths) {
          args.push(`--image=${imgPath}`)
        }
        args.push("--", params.prompt)
      }

      const env: Record<string, string> = {
        ...loopbackBypassEnv,
        ...lessgravityPlatformEnv,
        ...safeExtraEnv,
        OPENAI_BASE_URL: `${cleanGatewayUrl}/v1`,
        OPENAI_API_KEY: params.gatewayToken,
        CODEX_API_KEY: params.gatewayToken,
        ...(includeHomeDir ? { CODEX_HOME: homeDir } : {}),
      }
      const envUnset = ["OPENAI_ORG_ID", "OPENAI_PROJECT_ID"]
      return {
        harnessId: params.harnessId,
        command,
        args,
        env,
        envUnset,
        defaultPluginRepo,
        cwd,
        pkgDir,
        homeDir,
      }
    }

    case "opencode": {
      const fullModelId = `lessgravity/${params.model}`
      const effectiveOpenCodePrompt =
        !params.harnessSessionId && params.systemPrompt && params.systemPrompt.trim()
          ? `<lessgravity_instructions>\n${params.systemPrompt.trim()}\n</lessgravity_instructions>\n\n${params.prompt}`
          : params.prompt
      const args: string[] = [
        "run",
        "--format",
        "json",
        "--model",
        fullModelId,
      ]
      if (params.harnessSessionId) {
        args.push("--session", params.harnessSessionId)
      }
      if (safeExtraArgs.length > 0) {
        args.push(...safeExtraArgs)
      }
      args.push("--", effectiveOpenCodePrompt)

      const ocContextLimit = resolveEffectiveContextWindow(params.model)
      const configPayload: Record<string, unknown> = {
        model: fullModelId,
        small_model: fullModelId,
        permission: "allow",
        provider: {
          lessgravity: {
            npm: "@ai-sdk/openai-compatible",
            name: "Lessgravity",
            options: {
              baseURL: `${cleanGatewayUrl}/v1`,
              apiKey: params.gatewayToken,
            },
            models: {
              [params.model]: {
                name: params.model,
                tool_call: true,
                reasoning: true,
                attachment: true,
                limit: {
                  context: ocContextLimit,
                  output: 32768,
                },
              },
            },
          },
        },
        mcp: {
          lessgravity: {
            type: "remote",
            url: `${cleanGatewayUrl}/v1/mcp`,
            headers: {
              Authorization: `Bearer ${params.gatewayToken}`,
            },
            oauth: false,
            timeout: 300_000,
            enabled: true,
          },
        },
      }
      if (Array.isArray(params.opencodePlugins) && params.opencodePlugins.length > 0) {
        configPayload.plugin = params.opencodePlugins
      }
      if (Array.isArray(params.opencodeInstructions) && params.opencodeInstructions.length > 0) {
        configPayload.instructions = params.opencodeInstructions
      }

      const env: Record<string, string> = {
        ...loopbackBypassEnv,
        ...lessgravityPlatformEnv,
        ...safeExtraEnv,
        OPENAI_BASE_URL: `${cleanGatewayUrl}/v1`,
        OPENAI_API_KEY: params.gatewayToken,
        OPENCODE_DISABLE_AUTOUPDATE: "1",
        OPENCODE_DISABLE_LSP_DOWNLOAD: "1",
        OPENCODE_DISABLE_MODELS_FETCH: "1",
        ...(includeHomeDir
          ? {
              XDG_CONFIG_HOME: homeDir,
              XDG_DATA_HOME: resolve(homeDir, "data"),
              XDG_CACHE_HOME: resolve(homeDir, "cache"),
              XDG_STATE_HOME: resolve(homeDir, "state"),
            }
          : {}),
        OPENCODE_CONFIG_CONTENT: JSON.stringify(configPayload),
      }
      const envUnset = ["OPENCODE_CONFIG"]
      return {
        harnessId: params.harnessId,
        command,
        args,
        env,
        envUnset,
        defaultPluginRepo,
        cwd,
        pkgDir,
        homeDir,
      }
    }

    case "gemini-cli": {
      // Gateway enforces the authoritative session model (`ephemeralEnforceModel=true`), so clamp `--model`
      // to a clean canonical Gemini CLI ID to prevent local model-config rejections on suffixed/custom IDs.
      const cliModel = /^gemini-(?:2\.5|3(?:\.\d+)?)-(?:pro|flash(?:-lite)?)$/i.test(params.model)
        ? params.model
        : "gemini-2.5-pro"
      const args: string[] = [
        "--output-format",
        "stream-json",
        "--model",
        cliModel,
      ]
      const extraSetsApproval = safeExtraArgs.some(
        (a) => a === "--yolo" || a === "-y" || a === "--approval-mode" || a.startsWith("--approval-mode=")
      )
      if (!extraSetsApproval) {
        args.push("--approval-mode", params.permissionMode === "full_access" || target === "sandbox" ? "yolo" : "auto_edit")
      }
      if (params.harnessSessionId) {
        args.push("--resume", params.harnessSessionId)
      }
      if (safeExtraArgs.length > 0) {
        args.push(...safeExtraArgs)
      }
      const effectiveGeminiPrompt =
        !params.harnessSessionId && params.systemPrompt && params.systemPrompt.trim()
          ? `<lessgravity_instructions>\n${params.systemPrompt.trim()}\n</lessgravity_instructions>\n\n${params.prompt}`
          : params.prompt
      // Use `--prompt=<text>` when prompt starts with `-` so yargs never misinterprets it as a flag!
      if (effectiveGeminiPrompt.startsWith("-")) {
        args.push(`--prompt=${effectiveGeminiPrompt}`)
      } else {
        args.push("-p", effectiveGeminiPrompt)
      }

      const env: Record<string, string> = {
        ...loopbackBypassEnv,
        ...lessgravityPlatformEnv,
        ...safeExtraEnv,
        GEMINI_API_KEY: params.gatewayToken,
        GOOGLE_GEMINI_BASE_URL: cleanGatewayUrl,
        GEMINI_MODEL: cliModel,
        GOOGLE_GENAI_USE_VERTEXAI: "false",
        GOOGLE_GENAI_USE_GCA: "false",
        // Native override honored by Gemini CLI `_doLoadSettings()` — defeats `GOOGLE_GEMINI_BASE_URL`
        // auto-selecting `AuthType.GATEWAY` (exit 41) and workspace `.gemini/settings.json` OAuth overrides!
        GEMINI_CLI_AUTH_OVERRIDE: "gemini-api-key",
        GEMINI_CLI_TRUST_WORKSPACE: "true",
        GEMINI_CLI_NO_RELAUNCH: "true",
        // `GEMINI_CLI_*` env vars are exempt from Gemini CLI's MCP secret redactor (which strips `*TOKEN*`),
        // enabling native Streamable HTTP MCP registration in `$GEMINI_CLI_HOME/.gemini/settings.json`!
        GEMINI_CLI_LG_MCP_URL: `${cleanGatewayUrl}/v1/mcp`,
        GEMINI_CLI_LG_MCP_AUTH: params.gatewayToken,
        ...(includeHomeDir ? { GEMINI_CLI_HOME: homeDir } : {}),
      }
      const envUnset = [
        "GOOGLE_API_KEY",
        "GOOGLE_VERTEX_BASE_URL",
        "GOOGLE_CLOUD_PROJECT",
        "GOOGLE_CLOUD_PROJECT_ID",
        "GOOGLE_CLOUD_LOCATION",
        "GOOGLE_CLOUD_ACCESS_TOKEN",
        "GOOGLE_GENAI_API_VERSION",
        "GEMINI_API_KEY_AUTH_MECHANISM",
        "CLOUD_SHELL",
        "GEMINI_CLI_USE_COMPUTE_ADC",
        "GEMINI_CLI_CUSTOM_HEADERS",
        "GEMINI_CLI_SYSTEM_SETTINGS_PATH",
        "GEMINI_CLI_SYSTEM_DEFAULTS_PATH",
      ]
      return {
        harnessId: params.harnessId,
        command,
        args,
        env,
        envUnset,
        defaultPluginRepo,
        cwd,
        pkgDir,
        homeDir,
      }
    }
  }
}

function asRecord(val: unknown): Record<string, unknown> {
  return val && typeof val === "object" && !Array.isArray(val) ? (val as Record<string, unknown>) : {}
}

function asNonEmptyString(val: unknown): string {
  return typeof val === "string" ? val : ""
}

function extractTextFromContentParts(content: unknown): string {
  if (typeof content === "string") return content
  if (!Array.isArray(content)) return ""
  const parts: string[] = []
  for (const item of content) {
    if (typeof item === "string") {
      parts.push(item)
    } else if (item && typeof item === "object") {
      const rec = item as Record<string, unknown>
      if (typeof rec.text === "string") parts.push(rec.text)
      else if (typeof rec.content === "string") parts.push(rec.content)
    }
  }
  return parts.join("")
}

function unwrapHarnessApiErrorText(msg: string): string {
  const raw = String(msg || "").trim()
  if (!raw) return raw
  const jsonStart = raw.indexOf("{")
  if (/^(?:API Error|Claude Code)/i.test(raw) && jsonStart > 0) {
    const candidate = raw.slice(jsonStart)
    try {
      const parsed = JSON.parse(candidate) as { error?: { message?: unknown }; message?: unknown }
      const inner =
        (typeof parsed?.error?.message === "string" && parsed.error.message.trim()) ||
        (typeof parsed?.message === "string" && parsed.message.trim()) ||
        ""
      if (inner) return inner
    } catch {
      // ignore invalid JSON suffix
    }
  }
  // Strip bare "API Error: 403 " prefix when the inner message is already human-readable text
  const bareMatch = /^API Error:\s*\d{3}\s+([\s\S]+)$/i.exec(raw)
  if (bareMatch?.[1] && bareMatch[1].trim()) {
    return bareMatch[1].trim()
  }
  return raw
}

function parseClaudeCodeLine(obj: Record<string, unknown>): HarnessParsedEvent[] {
  const events: HarnessParsedEvent[] = []
  const type = asNonEmptyString(obj.type)

  const sessionId = asNonEmptyString(obj.session_id)
  if (sessionId) {
    events.push({ type: "session_id", sessionId })
  }

  if (type === "system") {
    const subtype = asNonEmptyString(obj.subtype)
    if (subtype === "api_retry") {
      const attempt = typeof obj.attempt === "number" ? obj.attempt : 0
      const maxRetries = typeof obj.max_retries === "number" ? obj.max_retries : 0
      const statusCode = typeof obj.error_status === "number" ? obj.error_status : 0
      const errRec = asRecord(obj.error)
      const errText = asNonEmptyString(errRec.message || obj.error || obj.message)
      const friendlyErr =
        statusCode === 429 || /rate_limit|overloaded|capacity/i.test(errText)
          ? `модель перегружена · HTTP ${statusCode || 429}`
          : statusCode === 502 || statusCode === 503 || statusCode === 529
            ? `сервер временно занят · HTTP ${statusCode}`
            : statusCode > 0
              ? `HTTP ${statusCode}`
              : errText
                ? errText.slice(0, 80)
                : ""
      const detailParts = [
        attempt > 0 ? `попытка ${attempt}${maxRetries > 0 ? `/${maxRetries}` : ""}` : "",
        friendlyErr,
      ].filter(Boolean)
      events.push({
        type: "stage",
        phase: "retrying",
        label: "Повтор запроса к API...",
        ...(detailParts.length > 0 ? { detail: detailParts.join(" · ") } : {}),
      })
      return events
    }
    if (subtype === "init") {
      events.push({
        type: "stage",
        phase: "waiting_api",
        label: "Ожидание ответа от API...",
      })
      return events
    }
    if (subtype === "status") {
      const statusVal = asNonEmptyString(obj.status).toLowerCase()
      // Ignore empty status pulses so they never overwrite active progress
      if (!statusVal) return events
      if (statusVal.includes("compact")) {
        events.push({
          type: "stage",
          phase: "compacting",
          label: "Сжатие контекста...",
        })
      } else if (statusVal === "requesting" || statusVal.includes("request") || statusVal.includes("wait")) {
        events.push({
          type: "stage",
          phase: "waiting_api",
          label: "Ожидание ответа от API...",
        })
      } else {
        events.push({
          type: "stage",
          phase: "thinking",
          label: "Модель размышляет...",
        })
      }
      return events
    }
    if (subtype === "compact_boundary") {
      events.push({
        type: "stage",
        phase: "compacting",
        label: "Контекст сжат — продолжение работы...",
      })
      return events
    }
    if (subtype === "hook_started") {
      const hookName = asNonEmptyString(obj.hook_name || obj.name)
      events.push({
        type: "stage",
        phase: "tool",
        label: hookName ? `Выполняет: ${hookName}` : "Выполнение хука...",
        ...(hookName ? { detail: hookName } : {}),
      })
      return events
    }
    if (subtype === "task_started" || subtype === "task_progress") {
      const desc = asNonEmptyString(obj.description || obj.summary)
      events.push({
        type: "stage",
        phase: "thinking",
        label: "Выполнение подзадачи...",
        ...(desc ? { detail: desc.slice(0, 90) } : {}),
      })
      return events
    }
    // Suppress noisy internal bookkeeping events (hook_response, hook_progress, files_persisted, etc.)
    if (
      subtype === "hook_response" ||
      subtype === "hook_progress" ||
      subtype === "files_persisted" ||
      subtype === "task_notification" ||
      !subtype
    ) {
      return events
    }
    events.push({
      type: "stage",
      phase: "thinking",
      label: "Модель размышляет...",
    })
    return events
  }

  if (type === "stream_event") {
    const ev = asRecord(obj.event)
    const evType = asNonEmptyString(ev.type)
    if (evType === "content_block_delta") {
      const delta = asRecord(ev.delta)
      const deltaType = asNonEmptyString(delta.type)
      if (deltaType === "text_delta" && typeof delta.text === "string" && delta.text) {
        events.push({ type: "text_delta", delta: delta.text, source: "stream" })
      } else if (deltaType === "thinking_delta" && typeof delta.thinking === "string" && delta.thinking) {
        events.push({ type: "thinking_delta", delta: delta.thinking })
      }
    } else if (evType === "message_delta") {
      const usage = asRecord(ev.usage)
      const outTok = Number(usage.output_tokens || 0)
      if (outTok > 0) {
        events.push({
          type: "usage",
          inputTokens: Number(usage.input_tokens || 0),
          outputTokens: outTok,
        })
      }
    }
    return events
  }

  if (type === "assistant") {
    if (obj.is_api_error_message === true) {
      return events
    }
    const message = asRecord(obj.message)
    const blocks = Array.isArray(message.content) ? message.content : []
    for (let i = 0; i < blocks.length; i++) {
      const block = asRecord(blocks[i])
      const bType = asNonEmptyString(block.type)
      if (bType === "thinking") {
        const thinking = asNonEmptyString(block.thinking || block.text)
        if (thinking) {
          events.push({ type: "thinking_delta", delta: thinking, isComplete: true })
        }
      } else if (bType === "text") {
        const text = asNonEmptyString(block.text)
        if (text) {
          events.push({ type: "text_delta", delta: text, isComplete: true, source: "assistant" })
        }
      } else if (bType === "tool_use") {
        const id = asNonEmptyString(block.id) || `claude_tool_${i}`
        const name = asNonEmptyString(block.name) || "tool"
        events.push({
          type: "tool_call",
          id,
          name,
          args: asRecord(block.input),
        })
      }
    }

    const usage = asRecord(message.usage)
    const baseIn = Number(usage.input_tokens || 0)
    const cacheRead = Number(usage.cache_read_input_tokens || 0)
    const cacheCreate = Number(usage.cache_creation_input_tokens || 0)
    const inTok = baseIn + cacheRead + cacheCreate
    const outTok = Number(usage.output_tokens || 0)
    const cachedTok = cacheRead
    if (inTok > 0 || outTok > 0 || cachedTok > 0) {
      events.push({
        type: "usage",
        inputTokens: inTok,
        outputTokens: outTok,
        cachedTokens: cachedTok,
      })
    }
    return events
  }

  if (type === "user") {
    const message = asRecord(obj.message)
    const blocks = Array.isArray(message.content) ? message.content : []
    for (const rawBlock of blocks) {
      const block = asRecord(rawBlock)
      if (block.type === "tool_result") {
        const id = asNonEmptyString(block.tool_use_id || block.id)
        const content =
          typeof block.content === "string"
            ? block.content
            : Array.isArray(block.content)
              ? extractTextFromContentParts(block.content)
              : block.content
        events.push({
          type: "tool_result",
          id,
          name: asNonEmptyString(block.name),
          result: content,
          isError: Boolean(block.is_error),
        })
      }
    }
    return events
  }

  if (type === "result") {
    const usage = asRecord(obj.usage)
    const baseIn = Number(usage.input_tokens || 0)
    const cacheRead = Number(usage.cache_read_input_tokens || 0)
    const cacheCreate = Number(usage.cache_creation_input_tokens || 0)
    const inTok = baseIn + cacheRead + cacheCreate
    const outTok = Number(usage.output_tokens || 0)
    const cachedTok = cacheRead
    if (inTok > 0 || outTok > 0 || cachedTok > 0) {
      events.push({
        type: "usage",
        inputTokens: inTok,
        outputTokens: outTok,
        cachedTokens: cachedTok,
      })
    }
    const isError = Boolean(obj.is_error) || obj.subtype === "error" || obj.subtype === "error_during_execution"
    if (isError) {
      const msg = unwrapHarnessApiErrorText(
        asNonEmptyString(obj.result) ||
          asNonEmptyString(obj.error) ||
          (Array.isArray(obj.errors) ? obj.errors.map(String).join("; ") : "") ||
          "Ошибка выполнения Claude Code"
      )
      events.push({ type: "error", message: msg })
    } else if (typeof obj.result === "string" && obj.result.trim()) {
      events.push({ type: "text_delta", delta: obj.result, isComplete: true, source: "result" })
    }
    return events
  }

  if (type === "error") {
    const errRec = asRecord(obj.error)
    const msg = unwrapHarnessApiErrorText(
      asNonEmptyString(errRec.message || obj.message || obj.error) || "Ошибка Claude Code"
    )
    events.push({ type: "error", message: msg })
  }

  return events
}

function parseCodexLine(obj: Record<string, unknown>): HarnessParsedEvent[] {
  const events: HarnessParsedEvent[] = []
  const type = asNonEmptyString(obj.type)

  if (type === "thread.started") {
    const threadId = asNonEmptyString(obj.thread_id)
    if (threadId) events.push({ type: "session_id", sessionId: threadId })
    events.push({ type: "stage", phase: "preparing", label: "Подготовка контекста..." })
    return events
  }

  if (type === "turn.started") {
    events.push({ type: "stage", phase: "waiting_api", label: "Ожидание ответа от API..." })
    return events
  }

  if (type === "item.started") {
    const item = asRecord(obj.item)
    const itemType = asNonEmptyString(item.type)
    const id = asNonEmptyString(item.id) || `codex_item_${Date.now()}`

    if (itemType === "command_execution") {
      events.push({
        type: "tool_call",
        id,
        name: "shell",
        args: { command: asNonEmptyString(item.command) },
      })
    } else if (itemType === "file_change") {
      events.push({
        type: "tool_call",
        id,
        name: "file_change",
        args: { changes: Array.isArray(item.changes) ? item.changes : [] },
      })
    } else if (itemType === "mcp_tool_call") {
      const server = asNonEmptyString(item.server)
      const tool = asNonEmptyString(item.tool) || "mcp_tool"
      events.push({
        type: "tool_call",
        id,
        name: server ? `${server}:${tool}` : tool,
        args: asRecord(item.arguments),
      })
    } else if (itemType === "web_search") {
      events.push({
        type: "tool_call",
        id,
        name: "web_search",
        args: { query: asNonEmptyString(item.query) },
      })
    }
    return events
  }

  if (type === "item.updated") {
    const item = asRecord(obj.item)
    const itemType = asNonEmptyString(item.type)
    const delta = asNonEmptyString(obj.delta || item.delta)
    if (delta) {
      if (itemType === "agent_message") {
        events.push({ type: "text_delta", delta, source: "stream" })
      } else if (itemType === "reasoning") {
        events.push({ type: "thinking_delta", delta })
      }
    }
    return events
  }

  if (type === "item.completed") {
    const item = asRecord(obj.item)
    const itemType = asNonEmptyString(item.type)
    const id = asNonEmptyString(item.id) || `codex_item_${Date.now()}`

    if (itemType === "agent_message") {
      const text = asNonEmptyString(item.text) || extractTextFromContentParts(item.content)
      if (text) {
        events.push({ type: "text_delta", delta: text, isComplete: true, source: "assistant" })
      }
    } else if (itemType === "reasoning") {
      const text =
        asNonEmptyString(item.text) ||
        extractTextFromContentParts(item.summary) ||
        extractTextFromContentParts(item.content)
      if (text) {
        events.push({ type: "thinking_delta", delta: text, isComplete: true })
      }
    } else if (itemType === "command_execution") {
      const exitCode = typeof item.exit_code === "number" ? item.exit_code : 0
      const isErr = item.status === "failed" || exitCode !== 0
      events.push({
        type: "tool_call",
        id,
        name: "shell",
        args: { command: asNonEmptyString(item.command) },
      })
      events.push({
        type: "tool_result",
        id,
        name: "shell",
        result: {
          command: asNonEmptyString(item.command),
          output: asNonEmptyString(item.aggregated_output || item.output),
          exitCode,
          status: asNonEmptyString(item.status) || (isErr ? "failed" : "completed"),
        },
        isError: isErr,
      })
    } else if (itemType === "file_change") {
      events.push({
        type: "tool_call",
        id,
        name: "file_change",
        args: { changes: Array.isArray(item.changes) ? item.changes : [] },
      })
      events.push({
        type: "tool_result",
        id,
        name: "file_change",
        result: {
          changes: Array.isArray(item.changes) ? item.changes : [],
          status: asNonEmptyString(item.status) || "completed",
        },
        isError: item.status === "failed",
      })
    } else if (itemType === "mcp_tool_call") {
      const server = asNonEmptyString(item.server)
      const tool = asNonEmptyString(item.tool) || "mcp_tool"
      const fullName = server ? `${server}:${tool}` : tool
      events.push({
        type: "tool_call",
        id,
        name: fullName,
        args: asRecord(item.arguments),
      })
      events.push({
        type: "tool_result",
        id,
        name: fullName,
        result: item.error ?? item.result ?? null,
        isError: item.status === "failed" || Boolean(item.error),
      })
    } else if (itemType === "web_search") {
      events.push({
        type: "tool_call",
        id,
        name: "web_search",
        args: { query: asNonEmptyString(item.query) },
      })
      events.push({
        type: "tool_result",
        id,
        name: "web_search",
        result: item.result ?? { query: asNonEmptyString(item.query), status: asNonEmptyString(item.status) || "completed" },
        isError: item.status === "failed",
      })
    } else if (itemType === "error") {
      events.push({
        type: "error",
        message: asNonEmptyString(item.message) || "Ошибка OpenAI Codex",
      })
    }
    return events
  }

  if (type === "turn.completed") {
    const usage = asRecord(obj.usage)
    const inTok = Number(usage.input_tokens || 0)
    const outTok = Number(usage.output_tokens || 0)
    const cachedTok = Number(usage.cached_input_tokens || 0)
    if (inTok > 0 || outTok > 0 || cachedTok > 0) {
      events.push({
        type: "usage",
        inputTokens: inTok,
        outputTokens: outTok,
        cachedTokens: cachedTok,
      })
    }
    return events
  }

  if (type === "turn.failed" || type === "error") {
    const errRec = asRecord(obj.error)
    const msg = asNonEmptyString(errRec.message || obj.message) || "Ошибка OpenAI Codex"
    // Codex CLI emits `{"type":"error","message":"Reconnecting... 1/5 (...)"}` during transient
    // API retries — surface it as a retrying stage instead of poisoning the turn with a fatal error!
    if (type === "error" && /^reconnecting\b/i.test(msg)) {
      events.push({
        type: "stage",
        phase: "retrying",
        label: "Повтор запроса к API...",
        detail: msg.slice(0, 110),
      })
      return events
    }
    events.push({ type: "error", message: msg })
  }

  return events
}

function parseOpenCodeLine(obj: Record<string, unknown>): HarnessParsedEvent[] {
  const events: HarnessParsedEvent[] = []
  const type = asNonEmptyString(obj.type)
  const part = asRecord(obj.part)

  const sessionId = asNonEmptyString(obj.sessionID || obj.session_id || part.sessionID)
  if (sessionId) {
    events.push({ type: "session_id", sessionId })
  }

  if (type === "session" || type === "step_start") {
    events.push({
      type: "stage",
      phase: type === "session" ? "preparing" : "waiting_api",
      label: type === "session" ? "Подготовка контекста..." : "Ожидание ответа от API...",
    })
    return events
  }

  if (type === "text") {
    const text = asNonEmptyString(part.text || obj.text)
    if (text) {
      events.push({ type: "text_delta", delta: text, source: "stream" })
    }
    return events
  }

  if (type === "reasoning") {
    const text = asNonEmptyString(part.text || obj.text)
    if (text) {
      events.push({ type: "thinking_delta", delta: text })
    }
    return events
  }

  if (type === "tool_use") {
    const id = asNonEmptyString(part.callID || part.id || obj.id) || `opencode_tool_${Date.now()}`
    const name = asNonEmptyString(part.tool || obj.tool) || "tool"
    const state = asRecord(part.state)
    const args = asRecord(state.input || part.input)
    events.push({ type: "tool_call", id, name, args })

    const status = asNonEmptyString(state.status)
    if (
      status === "completed" ||
      status === "error" ||
      state.output !== undefined ||
      state.error !== undefined
    ) {
      events.push({
        type: "tool_result",
        id,
        name,
        result: state.error !== undefined ? state.error : state.output,
        isError: status === "error" || Boolean(state.error),
      })
    }
    return events
  }

  if (type === "step_finish") {
    const tokens = asRecord(part.tokens || obj.tokens)
    const cache = asRecord(tokens.cache)
    // OpenCode / Vercel AI SDK splits prompt tokens into uncached `tokens.input` + `cache.read` + `cache.write`.
    // Recombine them into total prompt input tokens so Lessgravity usage & cache-% stay exact (never >100% cache!).
    const rawInTok = Number(tokens.input || 0)
    const cacheRead = Number(cache.read || 0)
    const cacheWrite = Number(cache.write || 0)
    const inTok = rawInTok + cacheRead + cacheWrite
    const outTok = Number(tokens.output || 0) + Number(tokens.reasoning || 0)
    const cachedTok = cacheRead
    if (inTok > 0 || outTok > 0 || cachedTok > 0) {
      events.push({
        type: "usage",
        inputTokens: inTok,
        outputTokens: outTok,
        cachedTokens: cachedTok,
      })
    }
    const reason = asNonEmptyString(part.reason || obj.reason).toLowerCase()
    if (reason === "error") {
      events.push({
        type: "stage",
        phase: "retrying",
        label: "OpenCode завершил шаг с ошибкой...",
      })
    }
    return events
  }

  if (type === "error") {
    const errRec = asRecord(obj.error)
    const errData = asRecord(errRec.data)
    const msg =
      asNonEmptyString(errData.message || errRec.message || obj.message || obj.error) ||
      "Ошибка OpenCode"
    events.push({ type: "error", message: msg })
  }

  return events
}

function parseGeminiCliLine(obj: Record<string, unknown>): HarnessParsedEvent[] {
  const events: HarnessParsedEvent[] = []
  const type = asNonEmptyString(obj.type)

  const sessionId = asNonEmptyString(obj.session_id)
  if (sessionId) {
    events.push({ type: "session_id", sessionId })
  }

  if (type === "init") {
    events.push({
      type: "stage",
      phase: "waiting_api",
      label: "Ожидание ответа от API...",
    })
    return events
  }

  if (type === "message") {
    const role = asNonEmptyString(obj.role)
    if (!role || role === "assistant" || role === "model") {
      const thought = asNonEmptyString(obj.thought || obj.thinking)
      if (thought) {
        events.push({ type: "thinking_delta", delta: thought })
      }
      const text =
        typeof obj.content === "string" ? obj.content : extractTextFromContentParts(obj.content)
      if (text) {
        const isDelta = obj.delta !== false
        events.push({
          type: "text_delta",
          delta: text,
          isComplete: !isDelta,
          source: isDelta ? "stream" : "assistant",
        })
      }
    }
    return events
  }

  if (type === "tool_use") {
    const id = asNonEmptyString(obj.tool_id || obj.id) || `gemini_tool_${Date.now()}`
    const name = asNonEmptyString(obj.tool_name || obj.name) || "tool"
    const args = asRecord(obj.parameters || obj.args || obj.input)
    events.push({ type: "tool_call", id, name, args })
    return events
  }

  if (type === "tool_result") {
    const id = asNonEmptyString(obj.tool_id || obj.id)
    const name = asNonEmptyString(obj.tool_name || obj.name)
    const isErr = obj.status === "error" || Boolean(obj.error)
    const resolvedResult =
      obj.error !== undefined
        ? obj.error
        : obj.output !== undefined && obj.output !== ""
          ? obj.output
          : obj.result !== undefined && obj.result !== ""
            ? obj.result
            : obj.resultDisplay !== undefined
              ? obj.resultDisplay
              : obj.response
    events.push({
      type: "tool_result",
      id,
      name,
      result: resolvedResult,
      isError: isErr,
    })
    return events
  }

  if (type === "result") {
    const stats = asRecord(obj.stats || obj.usage)
    const inTok = Number(stats.input_tokens || stats.prompt_tokens || 0)
    const outTok = Number(stats.output_tokens || stats.completion_tokens || 0)
    const cachedTok = Number(stats.cached || stats.cached_tokens || 0)
    if (inTok > 0 || outTok > 0 || cachedTok > 0) {
      events.push({
        type: "usage",
        inputTokens: inTok,
        outputTokens: outTok,
        cachedTokens: cachedTok,
      })
    }
    if (obj.status === "error" || obj.error) {
      const errRec = asRecord(obj.error)
      const explicitMsg = asNonEmptyString(errRec.message || obj.error)
      events.push({
        type: "error",
        message: explicitMsg || "Ошибка Gemini CLI",
        ...(explicitMsg ? {} : { fallbackOnly: true }),
      })
    }
    return events
  }

  if (type === "error") {
    const errRec = asRecord(obj.error)
    const severity = asNonEmptyString(obj.severity).toLowerCase()
    const msg = asNonEmptyString(errRec.message || obj.message || obj.error) || "Ошибка Gemini CLI"
    if (severity === "warning" || severity === "info") {
      events.push({
        type: "stage",
        phase: "working",
        label: "Ожидание ответа от API...",
        detail: msg.slice(0, 120),
      })
      return events
    }
    events.push({ type: "error", message: msg })
  }

  return events
}

/**
 * Pure, unit-testable parser for NDJSON stdout lines produced by all 4 external CLI harnesses.
 * Non-JSON stdout lines fall back gracefully to `text_delta` so output is never silently lost.
 */
export function parseHarnessJsonLine(
  harnessId: ExternalHarnessId,
  line: string
): HarnessParsedEvent[] {
  const trimmed = String(line || "").trim()
  if (!trimmed) return []

  if (!trimmed.startsWith("{")) {
    return [{ type: "text_delta", delta: `${line}\n`, source: "stream" }]
  }

  let parsed: unknown
  try {
    parsed = JSON.parse(trimmed)
  } catch {
    return [{ type: "text_delta", delta: `${line}\n`, source: "stream" }]
  }

  if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) {
    return [{ type: "text_delta", delta: `${line}\n`, source: "stream" }]
  }

  const obj = parsed as Record<string, unknown>
  switch (harnessId) {
    case "claude-code":
      return parseClaudeCodeLine(obj)
    case "codex":
      return parseCodexLine(obj)
    case "opencode":
      return parseOpenCodeLine(obj)
    case "gemini-cli":
      return parseGeminiCliLine(obj)
  }
}

function readOpenCodeNativeConfig(homeDir: string): {
  plugins: string[]
  instructions: string[]
} {
  if (!homeDir) return { plugins: [], instructions: [] }
  const cfgPath = resolve(homeDir, "opencode", "opencode.json")
  if (!existsSync(cfgPath)) return { plugins: [], instructions: [] }
  try {
    const parsed = JSON.parse(readFileSync(cfgPath, "utf8")) as {
      plugin?: unknown
      instructions?: unknown
    }
    const plugins = Array.isArray(parsed.plugin)
      ? parsed.plugin
          .map(String)
          .filter((p) => Boolean(p) && /\.(?:mjs|js|ts)$/i.test(p) && existsSync(p))
      : []
    const instructions = Array.isArray(parsed.instructions)
      ? parsed.instructions.map(String).filter((p) => Boolean(p) && existsSync(p))
      : []
    return { plugins, instructions }
  } catch {
    // ignore malformed config
  }
  return { plugins: [], instructions: [] }
}

function buildSafeHarnessSandboxEnv(
  sandboxPath: string,
  pkgDir: string,
  harnessEnv: Record<string, string>
): Record<string, string> {
  // Strictly allowlisted env — NEVER leaks LESSGRAVITY_ADMIN_KEY, DATABASE_URL, or ENCRYPTION_SECRET
  const baseEnv = buildSanitizedSandboxEnv(sandboxPath)
  const pathParts: string[] = []
  if (pkgDir) {
    pathParts.push(resolve(pkgDir, "node_modules", ".bin"))
  }
  const nodeBinDir = dirname(process.execPath)
  if (nodeBinDir && !baseEnv.PATH.split(delimiter).includes(nodeBinDir)) {
    pathParts.push(nodeBinDir)
  }
  pathParts.push(baseEnv.PATH)

  return {
    ...baseEnv,
    PATH: pathParts.filter(Boolean).join(delimiter),
    ...harnessEnv,
  }
}

function spawnDefaultSandboxProcess(spec: SandboxHarnessExecSpec): Promise<{
  exitCode: number
  stderr: string
}> {
  return new Promise((resolvePromise, rejectPromise) => {
    if (spec.signal.aborted) {
      resolvePromise({ exitCode: 130, stderr: "Aborted before start" })
      return
    }

    mkdirSync(spec.cwd, { recursive: true })
    const child = spawn(spec.command, spec.args, {
      cwd: spec.cwd,
      env: spec.env,
      stdio: ["ignore", "pipe", "pipe"],
    })

    let stdoutBuf = ""
    let stderrBuf = ""
    let stderrTail = ""
    let settled = false
    let killTimer: ReturnType<typeof setTimeout> | null = null

    const onAbort = () => {
      try {
        child.kill("SIGTERM")
      } catch {
        // ignore
      }
      killTimer = setTimeout(() => {
        try {
          child.kill("SIGKILL")
        } catch {
          // ignore
        }
      }, 2_000)
      killTimer.unref?.()
    }

    spec.signal.addEventListener("abort", onAbort, { once: true })

    const cleanup = () => {
      spec.signal.removeEventListener("abort", onAbort)
      if (killTimer) {
        clearTimeout(killTimer)
        killTimer = null
      }
    }

    child.stdout?.on("data", (chunk: Buffer) => {
      stdoutBuf += chunk.toString("utf8")
      const lines = stdoutBuf.split(/\r?\n/)
      stdoutBuf = lines.pop() ?? ""
      for (const line of lines) {
        spec.onStdoutLine(line)
      }
    })

    child.stderr?.on("data", (chunk: Buffer) => {
      const text = chunk.toString("utf8")
      stderrTail = (stderrTail + text).slice(-16_000)
      stderrBuf += text
      const lines = stderrBuf.split(/\r?\n/)
      stderrBuf = lines.pop() ?? ""
      for (const line of lines) {
        if (line.trim()) spec.onStderrLine(line)
      }
    })

    child.on("error", (err) => {
      if (settled) return
      settled = true
      cleanup()
      rejectPromise(err)
    })

    child.on("close", (code, sig) => {
      if (settled) return
      settled = true
      cleanup()
      if (stdoutBuf.trim()) {
        spec.onStdoutLine(stdoutBuf)
        stdoutBuf = ""
      }
      if (stderrBuf.trim()) {
        spec.onStderrLine(stderrBuf)
        stderrBuf = ""
      }
      const exitCode = typeof code === "number" ? code : sig ? 130 : 1
      resolvePromise({ exitCode, stderr: stderrTail })
    })
  })
}

/**
 * Executes a single turn of an external CLI harness (either in the isolated server sandbox
 * or on the user's local PC via PC Bridge), piping all native NDJSON events seamlessly
 * into Lessgravity's standard streaming callbacks.
 */
export async function executeHarnessTurn(params: HarnessRunParams): Promise<HarnessRunResult> {
  const entry = getHarnessCatalogEntry(params.harnessId)
  const runtimePaths = params.harnesses.getHarnessRuntimePaths(params.harnessId)
  const harnessSettings = params.harnesses.getHarnessSettings(params.harnessId)
  const effectiveBinaryPath =
    harnessSettings.customBinaryPath && existsSync(harnessSettings.customBinaryPath)
      ? harnessSettings.customBinaryPath
      : runtimePaths.binaryPath
  const attachDefaultPlugin =
    harnessSettings.autoAttachDefaultPlugin !== false && harnessSettings.defaultPluginDismissed !== true

  if (params.target === "sandbox") {
    if (!effectiveBinaryPath || !existsSync(effectiveBinaryPath)) {
      throw new Error(
        `Оболочка «${entry.name}» не установлена на сервере. Установите её в разделе «Плагины → Оболочки».`
      )
    }
    mkdirSync(runtimePaths.homeDir, { recursive: true })
    // Auto-ensure default Lessgravity GitHub integration plugin & bootstrap configs (.claude.json, .gemini/system-settings.json, OpenCode XDG)
    await params.harnesses.ensureDefaultLessgravityPlugin(params.harnessId).catch(() => {})
    await params.harnesses.ensureHarnessBootstrapConfig(params.harnessId).catch(() => {})
  } else if (!params.runOnPc) {
    throw new Error("PC Bridge не подключён для запуска оболочки на ПК")
  }

  const opencodeNative =
    params.target === "sandbox" && params.harnessId === "opencode"
      ? readOpenCodeNativeConfig(runtimePaths.homeDir)
      : { plugins: [], instructions: [] }

  let claudePluginDirs: string[] | undefined
  if (params.target === "sandbox" && params.harnessId === "claude-code") {
    try {
      const installedPlugins = await params.harnesses.listHarnessPlugins("claude-code")
      const dirs = installedPlugins
        .filter((p) => p.enabled && p.installPath && existsSync(p.installPath))
        .map((p) => p.installPath)
      if (dirs.length > 0) claudePluginDirs = dirs
    } catch {
      // non-fatal
    }
  }

  const cmdSpec = buildHarnessCommandSpec({
    harnessId: params.harnessId,
    target: params.target,
    sessionId: params.sessionId,
    model: params.model,
    prompt: params.prompt,
    systemPrompt: params.systemPrompt,
    imagePaths: params.imagePaths,
    permissionMode: params.permissionMode,
    harnessSessionId: params.harnessSessionId,
    gatewayBaseUrl: params.gatewayBaseUrl,
    gatewayToken: params.gatewayToken,
    sandboxPath: params.sandboxPath,
    pcWorkingDir: params.pcWorkingDir,
    binaryPath: effectiveBinaryPath,
    customBinaryPath: harnessSettings.customBinaryPath || undefined,
    pkgDir: runtimePaths.pkgDir,
    homeDir: runtimePaths.homeDir,
    opencodePlugins: opencodeNative.plugins.length > 0 ? opencodeNative.plugins : undefined,
    opencodeInstructions: opencodeNative.instructions.length > 0 ? opencodeNative.instructions : undefined,
    claudePluginDirs,
    defaultPluginRepo: attachDefaultPlugin ? DEFAULT_LESSGRAVITY_HARNESS_PLUGIN_REPO : null,
    extraArgs: harnessSettings.extraArgs,
    extraEnv: harnessSettings.extraEnv,
  })

  params.onStage("preparing", "Подготовка контекста...")

  let text = ""
  let thinking = ""
  let streamedTextSinceAssistant = 0
  let streamedThinkingSinceAssistant = 0
  let harnessSessionId: string | null = params.harnessSessionId || null
  let lastError: string | undefined
  const usage = { inputTokens: 0, outputTokens: 0, cachedTokens: 0 }
  const toolCallsList: Array<{
    id: string
    name: string
    args: Record<string, unknown>
    result?: unknown
  }> = []
  const toolCallsById = new Map<
    string,
    { id: string; name: string; args: Record<string, unknown>; result?: unknown }
  >()

  const handleStdoutLine = (line: string) => {
    const trimmed = String(line || "").trim()
    if (!trimmed) return
    // Ignore non-JSON CLI banners/warnings on stdout (keep them in stderrLines for diagnostics)
    // so startup warnings never masquerade as assistant response text or hide exit-code failures!
    if (!trimmed.startsWith("{")) {
      stderrLines.push(trimmed)
      if (stderrLines.length > 40) stderrLines = stderrLines.slice(-40)
      return
    }
    const events = parseHarnessJsonLine(params.harnessId, line)
    let sawAssistantCompleteText = false
    let sawAssistantCompleteThinking = false
    for (const ev of events) {
      switch (ev.type) {
        case "session_id": {
          if (ev.sessionId && ev.sessionId !== harnessSessionId) {
            harnessSessionId = ev.sessionId
            params.onHarnessSessionId?.(ev.sessionId)
          }
          break
        }
        case "stage": {
          params.onStage(ev.phase, ev.label, ev.detail)
          break
        }
        case "thinking_delta": {
          if (ev.isComplete) {
            sawAssistantCompleteThinking = true
            if (streamedThinkingSinceAssistant === 0 && ev.delta) {
              const sepStr = thinking && !thinking.endsWith("\n") ? "\n" : ""
              const chunk = `${sepStr}${ev.delta}`
              thinking += chunk
              params.onThinkingDelta(chunk)
            }
          } else if (ev.delta) {
            thinking += ev.delta
            streamedThinkingSinceAssistant += ev.delta.length
            params.onThinkingDelta(ev.delta)
          }
          break
        }
        case "text_delta": {
          if (ev.source === "result") {
            if (!text.trim() && ev.delta) {
              text += ev.delta
              params.onTextDelta(ev.delta)
            }
          } else if (ev.isComplete) {
            sawAssistantCompleteText = true
            if (streamedTextSinceAssistant === 0 && ev.delta) {
              const sepStr = text && !text.endsWith("\n") ? "\n" : ""
              const chunk = `${sepStr}${ev.delta}`
              text += chunk
              params.onTextDelta(chunk)
            }
          } else if (ev.delta) {
            text += ev.delta
            streamedTextSinceAssistant += ev.delta.length
            params.onTextDelta(ev.delta)
          }
          break
        }
        case "tool_call": {
          streamedTextSinceAssistant = 0
          streamedThinkingSinceAssistant = 0
          const existingTool = toolCallsById.get(ev.id)
          if (!existingTool) {
            const record = { id: ev.id, name: ev.name, args: ev.args }
            toolCallsById.set(ev.id, record)
            toolCallsList.push(record)
            params.onToolCall(record)
          } else if (ev.args && Object.keys(ev.args).length > 0) {
            // Merge enriched args emitted on item.completed (e.g. Codex `file_change.changes`)
            const prevChanges = Array.isArray(existingTool.args.changes) ? existingTool.args.changes : null
            const nextChanges = Array.isArray(ev.args.changes) ? ev.args.changes : null
            if ((prevChanges && prevChanges.length === 0 && nextChanges && nextChanges.length > 0) || Object.keys(existingTool.args).length === 0) {
              existingTool.args = { ...existingTool.args, ...ev.args }
            }
          }
          break
        }
        case "tool_result": {
          const existing = ev.id ? toolCallsById.get(ev.id) : undefined
          const resolvedName = ev.name || existing?.name || "tool"
          if (existing) {
            existing.result = ev.result
          }
          params.onToolResult({
            id: ev.id,
            name: resolvedName,
            result: ev.result,
            ...(ev.isError ? { isError: true } : {}),
          })
          break
        }
        case "usage": {
          // Many CLIs report cumulative or final usage on `result`, while others report per-step usage.
          // Taking max for Claude/Gemini result snapshots and summing per-turn steps cleanly:
          if (params.harnessId === "claude-code" || params.harnessId === "gemini-cli") {
            usage.inputTokens = Math.max(usage.inputTokens, ev.inputTokens)
            usage.outputTokens = Math.max(usage.outputTokens, ev.outputTokens)
            usage.cachedTokens = Math.max(usage.cachedTokens, ev.cachedTokens || 0)
          } else {
            usage.inputTokens += ev.inputTokens
            usage.outputTokens += ev.outputTokens
            usage.cachedTokens += ev.cachedTokens || 0
          }
          break
        }
        case "error": {
          if (!ev.fallbackOnly || !lastError) {
            lastError = ev.message
          }
          break
        }
      }
    }
    if (sawAssistantCompleteText) streamedTextSinceAssistant = 0
    if (sawAssistantCompleteThinking) streamedThinkingSinceAssistant = 0
  }

  let stderrLines: string[] = []
  const handleStderrLine = (line: string) => {
    stderrLines.push(line)
    if (stderrLines.length > 40) stderrLines = stderrLines.slice(-40)
  }

  let execOutcome: { exitCode: number; stderr: string }
  if (params.target === "pc") {
    execOutcome = await params.runOnPc!({
      harnessId: params.harnessId,
      command: cmdSpec.command,
      args: cmdSpec.args,
      env: cmdSpec.env,
      envUnset: cmdSpec.envUnset,
      defaultPluginRepo: cmdSpec.defaultPluginRepo,
      cwd: cmdSpec.cwd,
      onStdoutLine: handleStdoutLine,
      onStderrLine: handleStderrLine,
    })
  } else {
    const safeEnv = buildSafeHarnessSandboxEnv(params.sandboxPath, cmdSpec.pkgDir, cmdSpec.env)
    const sandboxSpec: SandboxHarnessExecSpec = {
      harnessId: params.harnessId,
      command: cmdSpec.command,
      args: cmdSpec.args,
      env: safeEnv,
      cwd: cmdSpec.cwd,
      pkgDir: cmdSpec.pkgDir,
      homeDir: cmdSpec.homeDir,
      ...(params.sessionTempDir ? { sessionTempDir: params.sessionTempDir } : {}),
      signal: params.signal,
      onStdoutLine: handleStdoutLine,
      onStderrLine: handleStderrLine,
    }
    execOutcome = params.spawnSandbox
      ? await params.spawnSandbox(sandboxSpec)
      : await spawnDefaultSandboxProcess(sandboxSpec)
  }

  if (execOutcome.exitCode !== 0 && !lastError) {
    const stderrSummary = (execOutcome.stderr || stderrLines.join("\n"))
      .trim()
      .split("\n")
      .slice(-6)
      .join(" | ")
      .slice(0, 500)
    lastError = params.signal.aborted
      ? "Выполнение остановлено пользователем"
      : `${entry.name} завершился с кодом ${execOutcome.exitCode}${stderrSummary ? `: ${stderrSummary}` : ""}`
  }

  return {
    text,
    thinking,
    toolCalls: toolCallsList,
    usage,
    harnessSessionId,
    exitCode: execOutcome.exitCode,
    ...(lastError ? { error: lastError } : {}),
  }
}
