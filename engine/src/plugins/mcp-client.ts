import { spawn, type ChildProcessWithoutNullStreams } from "node:child_process"
import { createHash } from "node:crypto"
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
  signal?: AbortSignal,
  timeoutMs = 20_000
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

  const timeout = AbortSignal.timeout(timeoutMs)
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

interface PooledStdioWorker {
  key: string
  serverName: string
  child: ChildProcessWithoutNullStreams
  initialized: boolean
  initPromise: Promise<void> | null
  nextId: number
  lastUsedAt: number
  idleTimer: ReturnType<typeof setTimeout> | null
  pending: Map<
    number,
    {
      resolve: (val: unknown) => void
      reject: (err: Error) => void
      timer: ReturnType<typeof setTimeout>
      cleanupAbort?: () => void
    }
  >
}

/**
 * Persistent stdio MCP JSON-RPC worker pool (5 min idle TTL): initializes each stdio MCP server once
 * and multiplexes `tools/list` / `tools/call` across calls with automatic respawn on exit/error.
 */
class StdioMcpPool {
  private readonly workers = new Map<string, PooledStdioWorker>()
  private static readonly IDLE_TTL_MS = 5 * 60_000

  private buildWorkerKey(
    server: PluginMcpServer,
    args: string[],
    env: Record<string, string>,
    workspaceDir: string
  ): string {
    const raw = JSON.stringify({
      cmd: server.command,
      args,
      cwd: workspaceDir,
      envKeys: Object.entries(server.env || {}).map(([k]) => [k, env[k] || ""]),
    })
    return createHash("sha256").update(raw).digest("hex").slice(0, 24)
  }

  private bumpIdleTimer(w: PooledStdioWorker): void {
    w.lastUsedAt = Date.now()
    if (w.idleTimer) clearTimeout(w.idleTimer)
    w.idleTimer = setTimeout(() => {
      if (w.pending.size === 0 && Date.now() - w.lastUsedAt >= StdioMcpPool.IDLE_TTL_MS) {
        this.disposeWorker(w.key, new Error("MCP stdio worker idle timeout"))
      }
    }, StdioMcpPool.IDLE_TTL_MS)
    w.idleTimer.unref?.()
  }

  private disposeWorker(key: string, err?: Error): void {
    const w = this.workers.get(key)
    if (!w) return
    this.workers.delete(key)
    if (w.idleTimer) {
      clearTimeout(w.idleTimer)
      w.idleTimer = null
    }
    for (const [reqId, p] of w.pending) {
      clearTimeout(p.timer)
      p.cleanupAbort?.()
      p.reject(err || new Error(`MCP stdio server '${w.serverName}' closed`))
      w.pending.delete(reqId)
    }
    try {
      w.child.kill("SIGTERM")
    } catch {
      // ignore
    }
  }

  private getOrSpawnWorker(
    server: PluginMcpServer,
    settingsValues: Record<string, unknown>,
    workspaceDir: string
  ): PooledStdioWorker {
    const command = String(server.command || "").trim()
    if (!command) throw new Error(`MCP stdio server '${server.name}' has no command`)
    const args = (server.args || []).map((a) => interpolatePluginSettings(a, settingsValues))
    const env: Record<string, string> = { ...buildSanitizedSandboxEnv(workspaceDir) }
    if (server.env) {
      for (const [k, v] of Object.entries(server.env)) {
        env[k] = interpolatePluginSettings(v, settingsValues)
      }
    }
    const key = this.buildWorkerKey(server, args, env, workspaceDir)
    const existing = this.workers.get(key)
    if (existing && !existing.child.killed && existing.child.exitCode === null) {
      this.bumpIdleTimer(existing)
      return existing
    }
    if (existing) this.disposeWorker(key)

    const child = spawn(command, args, {
      cwd: workspaceDir,
      stdio: ["pipe", "pipe", "pipe"],
      env,
    })

    const worker: PooledStdioWorker = {
      key,
      serverName: server.name,
      child,
      initialized: false,
      initPromise: null,
      nextId: 2,
      lastUsedAt: Date.now(),
      idleTimer: null,
      pending: new Map(),
    }

    let stdoutBuf = ""
    let stderrBuf = ""
    child.stdout.on("data", (d: Buffer) => {
      stdoutBuf += d.toString("utf8")
      const lines = stdoutBuf.split(/\r?\n/)
      stdoutBuf = lines.pop() || ""
      for (const line of lines) {
        const t = line.trim()
        if (!t.startsWith("{")) continue
        try {
          const msg = JSON.parse(t) as { id?: number; result?: unknown; error?: { message?: string } }
          if (typeof msg.id === "number") {
            const p = worker.pending.get(msg.id)
            if (p) {
              worker.pending.delete(msg.id)
              clearTimeout(p.timer)
              p.cleanupAbort?.()
              if (msg.error) p.reject(new Error(msg.error.message || "MCP stdio error"))
              else p.resolve(msg.result)
            }
          }
        } catch {
          // ignore non-json log lines
        }
      }
    })
    child.stderr.on("data", (d: Buffer) => {
      if (stderrBuf.length < 2048) stderrBuf += d.toString("utf8")
    })
    child.stdin.on("error", () => {})
    child.on("error", (err) => this.disposeWorker(key, err))
    child.on("close", () => {
      this.disposeWorker(
        key,
        new Error(
          `MCP stdio server '${server.name}' exited before replying${stderrBuf ? `: ${stderrBuf.trim()}` : ""}`
        )
      )
    })

    this.workers.set(key, worker)
    this.bumpIdleTimer(worker)
    return worker
  }

  private sendRequest(
    worker: PooledStdioWorker,
    id: number,
    method: string,
    params: Record<string, unknown>,
    timeoutMs: number,
    signal?: AbortSignal
  ): Promise<unknown> {
    return new Promise((resolvePromise, rejectPromise) => {
      if (signal?.aborted) {
        rejectPromise(new Error("MCP call cancelled"))
        return
      }
      const cleanupAbort = () => signal?.removeEventListener("abort", onAbort)
      const onAbort = () => {
        worker.pending.delete(id)
        clearTimeout(timer)
        cleanupAbort()
        rejectPromise(new Error("MCP call cancelled"))
      }
      const timer = setTimeout(() => {
        worker.pending.delete(id)
        cleanupAbort()
        rejectPromise(new Error(`MCP stdio server '${worker.serverName}' timed out (${Math.round(timeoutMs / 1000)}s)`))
      }, timeoutMs)
      if (signal) signal.addEventListener("abort", onAbort, { once: true })

      worker.pending.set(id, { resolve: resolvePromise, reject: rejectPromise, timer, cleanupAbort })
      try {
        const line = JSON.stringify({ jsonrpc: "2.0", id, method, params })
        worker.child.stdin.write(`${line}\n`)
      } catch (err) {
        worker.pending.delete(id)
        clearTimeout(timer)
        cleanupAbort()
        rejectPromise(err instanceof Error ? err : new Error(String(err)))
      }
    })
  }

  async call(
    server: PluginMcpServer,
    settingsValues: Record<string, unknown>,
    workspaceDir: string,
    method: string,
    params: Record<string, unknown>,
    signal?: AbortSignal,
    timeoutMs = 20_000
  ): Promise<unknown> {
    const worker = this.getOrSpawnWorker(server, settingsValues, workspaceDir)
    if (!worker.initialized) {
      if (!worker.initPromise) {
        worker.initPromise = this.sendRequest(
          worker,
          1,
          "initialize",
          {
            protocolVersion: "2024-11-05",
            capabilities: {},
            clientInfo: { name: "lessgravity-engine", version: "2.5" },
          },
          Math.min(timeoutMs, 10_000)
        )
          .then(() => {
            worker.initialized = true
          })
          .catch((err) => {
            this.disposeWorker(worker.key, err instanceof Error ? err : new Error(String(err)))
            throw err
          })
      }
      await worker.initPromise
    }
    const reqId = worker.nextId++
    this.bumpIdleTimer(worker)
    return await this.sendRequest(worker, reqId, method, params, timeoutMs, signal)
  }
}

const stdioPool = new StdioMcpPool()

async function rpcCall(
  server: PluginMcpServer,
  settingsValues: Record<string, unknown>,
  workspaceDir: string,
  method: string,
  params: Record<string, unknown>,
  signal?: AbortSignal,
  timeoutMs = 20_000
): Promise<unknown> {
  if (server.url) {
    return await callHttpMcpJsonRpc(server, settingsValues, method, params, signal, timeoutMs)
  }
  return await stdioPool.call(server, settingsValues, workspaceDir, method, params, signal, timeoutMs)
}

/**
 * Runtime MCP client for plugin-declared `.mcp.json` servers (Streamable HTTP & Stdio JSON-RPC 2.0).
 * Uses stale-while-revalidate `tools/list` caching (300s TTL, 3s cold discovery cap) + persistent stdio workers.
 */
export class PluginMcpRuntime {
  private readonly listCache = new Map<string, { at: number; tools: McpDiscoveredTool[] }>()
  private readonly refreshInflight = new Set<string>()
  private static readonly CACHE_TTL_MS = 300_000
  private static readonly DISCOVER_TIMEOUT_MS = 3_000

  private mapDiscoveredTools(
    plugin: InstalledPlugin,
    srv: PluginMcpServer,
    res: unknown
  ): McpDiscoveredTool[] {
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
    return discovered
  }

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
        if (cached) {
          if (Date.now() - cached.at >= PluginMcpRuntime.CACHE_TTL_MS && !this.refreshInflight.has(cacheKey)) {
            // Stale-while-revalidate: serve instantly and refresh in background!
            this.refreshInflight.add(cacheKey)
            rpcCall(
              srv,
              plugin.settingsValues || {},
              workspaceDir,
              "tools/list",
              {},
              undefined,
              PluginMcpRuntime.DISCOVER_TIMEOUT_MS
            )
              .then((res) => {
                this.listCache.set(cacheKey, {
                  at: Date.now(),
                  tools: this.mapDiscoveredTools(plugin, srv, res),
                })
              })
              .catch(() => {})
              .finally(() => this.refreshInflight.delete(cacheKey))
          }
          tasks.push(Promise.resolve(cached.tools))
          continue
        }
        tasks.push(
          rpcCall(
            srv,
            plugin.settingsValues || {},
            workspaceDir,
            "tools/list",
            {},
            signal,
            PluginMcpRuntime.DISCOVER_TIMEOUT_MS
          )
            .then((res) => {
              const discovered = this.mapDiscoveredTools(plugin, srv, res)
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
      signal,
      20_000
    )
    return res
  }
}
