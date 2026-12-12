import { spawn } from "node:child_process"
import { buildSanitizedSandboxEnv } from "../agent/sandbox-jail.js"
import type { CanonicalToolDefinition } from "../providers/types.js"
import type { InstalledPlugin, PluginMcpServer } from "./types.js"

interface McpDiscoveredTool {
  qualifiedName: string
  pluginSlug: string
  pluginName: string
  serverName: string
  toolName: string
  server: PluginMcpServer
  settingsValues: Record<string, unknown>
  definition: CanonicalToolDefinition
}

function slugPart(raw: string): string {
  return String(raw || "mcp")
    .toLowerCase()
    .replace(/[^a-z0-9_]+/g, "_")
    .replace(/^_+|_+$/g, "")
    .slice(0, 28) || "mcp"
}

/**
 * Safely interpolates `${settingKey}` placeholders in MCP server URL/headers/env
 * using the plugin's `settingsValues` (including secret tokens) without ever exposing secrets to the LLM!
 */
function interpolatePluginSettings(template: string, values: Record<string, unknown>): string {
  return String(template || "").replace(/\$\{([a-zA-Z0-9_.-]+)\}/g, (_, key: string) => {
    const val = values[key]
    return val === undefined || val === null ? "" : String(val)
  })
}

async function callHttpMcpJsonRpc(
  server: PluginMcpServer,
  settingsValues: Record<string, unknown>,
  method: string,
  params: Record<string, unknown>,
  signal?: AbortSignal
): Promise<unknown> {
  const url = interpolatePluginSettings(server.url || "", settingsValues).trim()
  if (!url || !/^https?:\/\//i.test(url)) {
    throw new Error(`Invalid MCP HTTP URL for server '${server.name}'`)
  }
  const headers: Record<string, string> = {
    "Content-Type": "application/json",
    Accept: "application/json, text/event-stream",
    "User-Agent": "Lessgravity-MCP/2.5",
  }
  if (server.headers) {
    for (const [k, v] of Object.entries(server.headers)) {
      const resolved = interpolatePluginSettings(v, settingsValues)
      if (resolved) headers[k] = resolved
    }
  }

  const timeout = AbortSignal.timeout(20_000)
  const composite = signal ? AbortSignal.any([signal, timeout]) : timeout

  const res = await fetch(url, {
    method: "POST",
    headers,
    body: JSON.stringify({
      jsonrpc: "2.0",
      id: 1,
      method,
      params,
    }),
    signal: composite,
  })
  if (!res.ok) {
    const errText = (await res.text().catch(() => "")).slice(0, 300)
    throw new Error(`MCP server '${server.name}' HTTP ${res.status}: ${errText}`)
  }

  const contentType = (res.headers.get("content-type") || "").toLowerCase()
  const raw = await res.text()
  let payload: Record<string, unknown> | null = null
  if (contentType.includes("text/event-stream")) {
    const lines = raw.split(/\r?\n/)
    for (const line of lines) {
      if (!line.startsWith("data:")) continue
      const data = line.slice(5).trim()
      if (!data || data === "[DONE]") continue
      try {
        const parsed = JSON.parse(data) as Record<string, unknown>
        if (parsed.result !== undefined || parsed.error !== undefined) {
          payload = parsed
        }
      } catch {
        // ignore non-json SSE lines
      }
    }
  } else {
    payload = JSON.parse(raw) as Record<string, unknown>
  }

  if (!payload) throw new Error(`Empty JSON-RPC response from MCP server '${server.name}'`)
  if (payload.error) {
    const e = payload.error as { message?: string; code?: number }
    throw new Error(`MCP error (${e.code ?? -1}): ${e.message || JSON.stringify(e)}`)
  }
  return payload.result
}

async function callStdioMcpJsonRpc(
  server: PluginMcpServer,
  settingsValues: Record<string, unknown>,
  workspaceDir: string,
  method: string,
  params: Record<string, unknown>,
  signal?: AbortSignal
): Promise<unknown> {
  const command = String(server.command || "").trim()
  if (!command) throw new Error(`MCP stdio server '${server.name}' has no command`)
  const args = (server.args || []).map((a) => interpolatePluginSettings(a, settingsValues))
  const env: Record<string, string> = { ...buildSanitizedSandboxEnv(workspaceDir) }
  if (server.env) {
    for (const [k, v] of Object.entries(server.env)) {
      env[k] = interpolatePluginSettings(v, settingsValues)
    }
  }

  return await new Promise((resolvePromise, rejectPromise) => {
    let settled = false
    let stdoutBuf = ""
    let stderrBuf = ""
    const child = spawn(command, args, {
      cwd: workspaceDir,
      stdio: ["pipe", "pipe", "pipe"],
      env,
    })

    const finish = (err: Error | null, result?: unknown) => {
      if (settled) return
      settled = true
      clearTimeout(timer)
      signal?.removeEventListener("abort", onAbort)
      try {
        child.kill("SIGTERM")
      } catch {
        // ignore
      }
      if (err) rejectPromise(err)
      else resolvePromise(result)
    }

    const onAbort = () => finish(new Error("MCP call cancelled"))
    const timer = setTimeout(() => finish(new Error(`MCP stdio server '${server.name}' timed out (20s)`)), 20_000)
    if (signal) signal.addEventListener("abort", onAbort, { once: true })

    child.stdout?.on("data", (d: Buffer) => {
      stdoutBuf += d.toString("utf8")
      const lines = stdoutBuf.split(/\r?\n/)
      stdoutBuf = lines.pop() || ""
      for (const line of lines) {
        const t = line.trim()
        if (!t.startsWith("{")) continue
        try {
          const msg = JSON.parse(t) as { id?: number; result?: unknown; error?: { message?: string } }
          if (msg.id === 2) {
            if (msg.error) finish(new Error(msg.error.message || "MCP stdio error"))
            else finish(null, msg.result)
          }
        } catch {
          // ignore non-json log lines
        }
      }
    })
    child.stderr?.on("data", (d: Buffer) => {
      if (stderrBuf.length < 2048) stderrBuf += d.toString("utf8")
    })
    child.on("error", (err) => finish(err))
    // Server may exit before reading our JSON-RPC lines: swallow async EPIPE instead of crashing the engine
    child.stdin?.on("error", () => {})
    child.on("close", () => {
      if (!settled) {
        finish(new Error(`MCP stdio server '${server.name}' exited before replying${stderrBuf ? `: ${stderrBuf.trim()}` : ""}`))
      }
    })

    try {
      const initReq = JSON.stringify({
        jsonrpc: "2.0",
        id: 1,
        method: "initialize",
        params: {
          protocolVersion: "2024-11-05",
          capabilities: {},
          clientInfo: { name: "lessgravity-engine", version: "2.5" },
        },
      })
      const callReq = JSON.stringify({ jsonrpc: "2.0", id: 2, method, params })
      child.stdin?.write(`${initReq}\n${callReq}\n`)
    } catch (err) {
      finish(err instanceof Error ? err : new Error(String(err)))
    }
  })
}

async function rpcCall(
  server: PluginMcpServer,
  settingsValues: Record<string, unknown>,
  workspaceDir: string,
  method: string,
  params: Record<string, unknown>,
  signal?: AbortSignal
): Promise<unknown> {
  if (server.url) {
    return await callHttpMcpJsonRpc(server, settingsValues, method, params, signal)
  }
  return await callStdioMcpJsonRpc(server, settingsValues, workspaceDir, method, params, signal)
}

/**
 * Runtime MCP client for plugin-declared `.mcp.json` servers (Streamable HTTP & Stdio JSON-RPC 2.0).
 * Caches `tools/list` per server for 60s and exposes discovered tools under `mcp__<server>__<tool>`.
 */
export class PluginMcpRuntime {
  private readonly listCache = new Map<string, { at: number; tools: McpDiscoveredTool[] }>()

  async discoverTools(
    activePlugins: InstalledPlugin[],
    workspaceDir: string,
    signal?: AbortSignal
  ): Promise<{
    definitions: CanonicalToolDefinition[]
    lookup: Map<string, McpDiscoveredTool>
  }> {
    const lookup = new Map<string, McpDiscoveredTool>()
    const definitions: CanonicalToolDefinition[] = []

    const tasks: Array<Promise<McpDiscoveredTool[]>> = []
    for (const plugin of activePlugins) {
      if (!plugin.enabled || !Array.isArray(plugin.mcpServers)) continue
      for (const srv of plugin.mcpServers) {
        if (!srv || (!srv.url && !srv.command)) continue
        const cacheKey = `${plugin.id}:${srv.name}:${srv.url || srv.command}:${JSON.stringify(plugin.settingsValues || {})}`
        const cached = this.listCache.get(cacheKey)
        if (cached && Date.now() - cached.at < 60_000) {
          tasks.push(Promise.resolve(cached.tools))
          continue
        }
        tasks.push(
          rpcCall(srv, plugin.settingsValues || {}, workspaceDir, "tools/list", {}, signal)
            .then((res) => {
              const rawTools = Array.isArray((res as { tools?: unknown[] })?.tools)
                ? ((res as { tools: Array<Record<string, unknown>> }).tools)
                : []
              const discovered: McpDiscoveredTool[] = []
              for (const t of rawTools.slice(0, 24)) {
                const rawName = String(t.name || "").trim()
                if (!rawName) continue
                const qName = `mcp__${slugPart(srv.name)}__${slugPart(rawName)}`
                const inputSchema =
                  t.inputSchema && typeof t.inputSchema === "object"
                    ? (t.inputSchema as Record<string, unknown>)
                    : { type: "object", properties: {} }
                discovered.push({
                  qualifiedName: qName,
                  pluginSlug: plugin.slug,
                  pluginName: plugin.name,
                  serverName: srv.name,
                  toolName: rawName,
                  server: srv,
                  settingsValues: plugin.settingsValues || {},
                  definition: {
                    name: qName,
                    description: `[MCP ${plugin.name}/${srv.name}] ${String(t.description || rawName)}`.slice(0, 500),
                    parameters: inputSchema,
                  },
                })
              }
              this.listCache.set(cacheKey, { at: Date.now(), tools: discovered })
              return discovered
            })
            .catch(() => [])
        )
      }
    }

    const batches = await Promise.all(tasks)
    for (const batch of batches) {
      for (const item of batch) {
        if (lookup.has(item.qualifiedName)) continue
        lookup.set(item.qualifiedName, item)
        definitions.push(item.definition)
      }
    }
    return { definitions, lookup }
  }

  async invokeTool(
    tool: McpDiscoveredTool,
    args: Record<string, unknown>,
    workspaceDir: string,
    signal?: AbortSignal
  ): Promise<unknown> {
    const res = await rpcCall(
      tool.server,
      tool.settingsValues,
      workspaceDir,
      "tools/call",
      { name: tool.toolName, arguments: args || {} },
      signal
    )
    return res
  }
}
