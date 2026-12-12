import { spawn } from "node:child_process"
import { buildSandboxCommandPlan } from "../agent/sandbox-jail.js"
import type { InstalledPlugin, PluginHookDef } from "./types.js"

export interface HookExecutionContext {
  event: "PreToolUse" | "PostToolUse" | "SessionStart" | "SessionStop" | "UserPromptSubmit"
  sessionId: string
  workspaceDir: string
  strictIsolation?: boolean
  toolName?: string
  toolArgs?: Record<string, unknown>
  toolResult?: unknown
  userPrompt?: string
  signal?: AbortSignal
}

export interface HookOutcome {
  blocked: boolean
  reason?: string
  feedback: string[]
}

function hookMatches(hook: PluginHookDef, event: string, toolName?: string): boolean {
  if (!hook || !hook.command || !hook.command.trim()) return false
  if (String(hook.event || "").toLowerCase() !== event.toLowerCase()) return false
  const matcher = (hook.matcher || "").trim()
  if (!matcher || matcher === "*" || matcher === ".*") return true
  if (!toolName) return true
  try {
    return new RegExp(matcher, "i").test(toolName)
  } catch {
    return toolName.toLowerCase().includes(matcher.toLowerCase())
  }
}

async function runSingleHook(
  pluginName: string,
  hook: PluginHookDef,
  ctx: HookExecutionContext
): Promise<{ exitCode: number; stdout: string; stderr: string; timedOut: boolean }> {
  const command = String(hook.command || "").trim()
  if (!command) return { exitCode: 0, stdout: "", stderr: "", timedOut: false }

  let plan
  try {
    plan = buildSandboxCommandPlan(ctx.workspaceDir, command, {
      strictIsolation: ctx.strictIsolation !== false,
    })
  } catch (err) {
    return {
      exitCode: 126,
      stdout: "",
      stderr: `[hook ${pluginName}] ${err instanceof Error ? err.message : String(err)}`,
      timedOut: false,
    }
  }

  const stdinPayload = JSON.stringify({
    event: ctx.event,
    plugin: pluginName,
    sessionId: ctx.sessionId,
    ...(ctx.toolName ? { toolName: ctx.toolName, tool_name: ctx.toolName } : {}),
    ...(ctx.toolArgs ? { toolArgs: ctx.toolArgs, tool_input: ctx.toolArgs } : {}),
    ...(ctx.toolResult !== undefined ? { toolResult: ctx.toolResult, tool_response: ctx.toolResult } : {}),
    ...(ctx.userPrompt !== undefined ? { userPrompt: ctx.userPrompt } : {}),
  })

  return await new Promise((resolvePromise) => {
    let settled = false
    let stdout = ""
    let stderr = ""
    let timedOut = false

    const child = spawn(plan.command, plan.args, {
      cwd: plan.cwd,
      stdio: ["pipe", "pipe", "pipe"],
      env: {
        ...plan.env,
        LG_HOOK_EVENT: ctx.event,
        ...(ctx.toolName ? { LG_TOOL_NAME: ctx.toolName } : {}),
      },
      ...(plan.uid !== undefined ? { uid: plan.uid, gid: plan.gid } : {}),
    })

    const finish = (code: number) => {
      if (settled) return
      settled = true
      clearTimeout(timer)
      ctx.signal?.removeEventListener("abort", onAbort)
      resolvePromise({
        exitCode: code,
        stdout: stdout.trim().slice(0, 4000),
        stderr: stderr.trim().slice(0, 2000),
        timedOut,
      })
    }

    const onAbort = () => {
      try {
        child.kill("SIGTERM")
      } catch {
        // ignore
      }
      finish(130)
    }

    const timer = setTimeout(() => {
      timedOut = true
      try {
        child.kill("SIGKILL")
      } catch {
        // ignore
      }
      finish(124)
    }, 15_000)

    if (ctx.signal) ctx.signal.addEventListener("abort", onAbort, { once: true })
    child.stdout?.on("data", (d: Buffer) => {
      if (stdout.length < 8192) stdout += d.toString("utf8")
    })
    child.stderr?.on("data", (d: Buffer) => {
      if (stderr.length < 4096) stderr += d.toString("utf8")
    })
    child.on("error", (err) => {
      stderr += err.message
      finish(1)
    })
    child.on("close", (code) => finish(typeof code === "number" ? code : 1))

    // Hook commands like `echo '{...}'` often exit before reading stdin: the async EPIPE / ECONNRESET on
    // the stdin stream would otherwise surface as an uncaughtException and crash the whole engine process!
    child.stdin?.on("error", () => {
      // child closed stdin early — perfectly valid for hooks that ignore the JSON payload
    })
    try {
      child.stdin?.write(stdinPayload)
      child.stdin?.end()
    } catch {
      // ignore closed stdin
    }
  })
}

/**
 * Executes matching hooks from enabled plugins strictly inside the session sandbox.
 * Protocol (Claude Code compatible):
 * - For `PreToolUse`: exit code 2 OR JSON stdout `{ "decision": "block", "reason": "..." }` blocks the tool call.
 * - Any JSON `{ "feedback": "..." }` or concise stdout from `PostToolUse`/`UserPromptSubmit` is returned as feedback.
 */
export async function executePluginHooks(
  activePlugins: InstalledPlugin[],
  ctx: HookExecutionContext
): Promise<HookOutcome> {
  const feedback: string[] = []
  const candidates: Array<{ plugin: InstalledPlugin; hook: PluginHookDef }> = []

  for (const plugin of activePlugins) {
    if (!plugin.enabled || !Array.isArray(plugin.hooks)) continue
    for (const hook of plugin.hooks) {
      if (hookMatches(hook, ctx.event, ctx.toolName)) {
        candidates.push({ plugin, hook })
      }
    }
  }
  if (candidates.length === 0) return { blocked: false, feedback }

  for (const { plugin, hook } of candidates.slice(0, 8)) {
    const res = await runSingleHook(plugin.name, hook, ctx)
    let parsed: Record<string, unknown> | null = null
    if (res.stdout.startsWith("{")) {
      try {
        parsed = JSON.parse(res.stdout) as Record<string, unknown>
      } catch {
        parsed = null
      }
    }

    if (ctx.event === "PreToolUse") {
      const decision = String(parsed?.decision || "").toLowerCase()
      if (res.exitCode === 2 || decision === "block" || decision === "deny") {
        const reason =
          (typeof parsed?.reason === "string" && parsed.reason.trim()) ||
          res.stderr ||
          res.stdout ||
          `Blocked by plugin hook (${plugin.name})`
        return { blocked: true, reason, feedback }
      }
    }

    if (typeof parsed?.feedback === "string" && parsed.feedback.trim()) {
      feedback.push(`[Hook ${plugin.name}]: ${parsed.feedback.trim()}`)
    } else if (res.stdout && !parsed) {
      feedback.push(`[Hook ${plugin.name}]: ${res.stdout.slice(0, 1000)}`)
    } else if (res.exitCode !== 0 && res.stderr) {
      feedback.push(`[Hook ${plugin.name} warning]: ${res.stderr.slice(0, 500)}`)
    }
  }

  return { blocked: false, feedback }
}
