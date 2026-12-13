import { execFile } from "node:child_process"
import { existsSync, readFileSync } from "node:fs"
import { readFile } from "node:fs/promises"
import { promisify } from "node:util"
import type { ProviderId } from "./types.js"

const execFileAsync = promisify(execFile)

export type LocalApiSoftware =
  | "ollama"
  | "lmstudio"
  | "llamacpp"
  | "vllm"
  | "jan"
  | "mlx"
  | "koboldcpp"
  | "textgen"
  | "localai"
  | "litellm"
  | "cliproxyapi"
  | "openai_compat"

export type LocalApiDiscoverySource = "engine" | "docker_host" | "pc_bridge" | "lan" | "electron"

export interface DiscoveredLocalApiServer {
  id: string
  software: LocalApiSoftware
  name: string
  host: string
  port: number
  /** Reachable OpenAI-compatible base URL for the Engine (e.g. `http://host.docker.internal:11434/v1`). */
  baseUrl: string
  /** Friendly local display URL (e.g. `http://127.0.0.1:11434/v1`). */
  displayUrl: string
  provider: ProviderId
  models: string[]
  modelCount: number
  latencyMs: number
  requiresAuth: boolean
  alreadyConnected: boolean
  existingAccountId?: string
  source?: LocalApiDiscoverySource
  reachableFromEngine?: boolean
  unreachableReason?: string
  processName?: string
}

export interface ListeningPortInfo {
  port: number
  processName?: string
  host?: string
}

export interface LocalPortProbeSpec {
  port: number
  defaultSoftware: LocalApiSoftware
  defaultName: string
  provider: ProviderId
  checkOllamaTags?: boolean
  checkLlamaProps?: boolean
  processName?: string
}

export const KNOWN_LOCAL_API_SPECS: LocalPortProbeSpec[] = [
  {
    port: 11434,
    defaultSoftware: "ollama",
    defaultName: "Ollama",
    provider: "custom_openai",
    checkOllamaTags: true,
  },
  {
    port: 1234,
    defaultSoftware: "lmstudio",
    defaultName: "LM Studio",
    provider: "custom_openai",
  },
  {
    port: 8080,
    defaultSoftware: "llamacpp",
    defaultName: "llama.cpp / LocalAI",
    provider: "custom_openai",
    checkLlamaProps: true,
  },
  {
    port: 8000,
    defaultSoftware: "vllm",
    defaultName: "vLLM",
    provider: "custom_openai",
  },
  {
    port: 1337,
    defaultSoftware: "jan",
    defaultName: "Jan",
    provider: "custom_openai",
  },
  {
    port: 11435,
    defaultSoftware: "mlx",
    defaultName: "MLX-LM",
    provider: "custom_openai",
  },
  {
    port: 5001,
    defaultSoftware: "koboldcpp",
    defaultName: "KoboldCPP",
    provider: "custom_openai",
  },
  {
    port: 5000,
    defaultSoftware: "textgen",
    defaultName: "Text Generation WebUI",
    provider: "custom_openai",
  },
  {
    port: 4000,
    defaultSoftware: "litellm",
    defaultName: "LiteLLM",
    provider: "custom_openai",
  },
  {
    port: 8317,
    defaultSoftware: "cliproxyapi",
    defaultName: "CLIProxyAPI",
    provider: "cliproxyapi",
  },
]

const KNOWN_SPEC_PORTS = new Set(KNOWN_LOCAL_API_SPECS.map((s) => s.port))

const NON_CHAT_LOCAL_MODEL_RE =
  /(?:^|[-_/:])(embed|embedding|bge-|e5-|nomic-embed|mxbai-embed|all-minilm|rerank|whisper|tts|moderation)(?:[-_/:]|$)/i

const KNOWN_AI_PROCESS_RE =
  /(?:llama|ollama|lmstudio|lm-studio|vllm|tabby|kobold|mlx|sglang|litellm|localai|jan|exo|whisper|text-gen|cliproxy|open-webui|tgi|triton|aphrodite|exllama|mistralrs)/i

const EXCLUDED_NON_AI_PORTS = new Set([
  5432, // PostgreSQL
  3306, // MySQL / MariaDB
  6379, // Redis
  27017, // MongoDB
  5173, // Vite dev server
  5174, // Vite dev server alt
  5353, // mDNS
  7000, // macOS AirPlay Receiver
])

const MAX_DYNAMIC_PORTS = 64
const PROBE_CONCURRENCY = 16

let cachedLinuxDockerGatewayIp: string | null | undefined

function formatHostForUrl(host: string): string {
  const clean = String(host || "").trim().replace(/^\[|\]$/g, "")
  return clean.includes(":") ? `[${clean}]` : clean
}

async function mapWithConcurrency<T, R>(
  items: T[],
  concurrency: number,
  worker: (item: T, index: number) => Promise<R>
): Promise<R[]> {
  if (items.length === 0) return []
  const results = new Array<R>(items.length)
  let nextIndex = 0
  const workers = Array.from({ length: Math.min(Math.max(1, concurrency), items.length) }, async () => {
    while (true) {
      const idx = nextIndex++
      if (idx >= items.length) break
      results[idx] = await worker(items[idx], idx)
    }
  })
  await Promise.all(workers)
  return results
}

/**
 * Returns true for loopback, Docker host alias (`host.docker.internal`), `.local` mDNS,
 * and private RFC1918 LAN IPv4 addresses so local API servers never route through VPN/proxies.
 */
export function isLocalOrLanUrl(rawUrl?: string | null): boolean {
  if (!rawUrl) return false
  try {
    const u = new URL(rawUrl)
    const h = u.hostname.toLowerCase().replace(/^\[|\]$/g, "")
    if (
      h === "127.0.0.1" ||
      h === "localhost" ||
      h === "::1" ||
      h === "0.0.0.0" ||
      h === "host.docker.internal" ||
      h === "gateway.docker.internal" ||
      h.endsWith(".local") ||
      h.endsWith(".lan")
    ) {
      return true
    }
    if (/^10\.\d{1,3}\.\d{1,3}\.\d{1,3}$/.test(h)) return true
    if (/^192\.168\.\d{1,3}\.\d{1,3}$/.test(h)) return true
    const m172 = /^172\.(\d{1,3})\.\d{1,3}\.\d{1,3}$/.exec(h)
    if (m172) {
      const second = Number(m172[1])
      if (second >= 16 && second <= 31) return true
    }
    return false
  } catch {
    return false
  }
}

export function isRunningInsideDocker(): boolean {
  try {
    if (existsSync("/.dockerenv")) return true
    if (existsSync("/proc/1/cgroup")) {
      const cg = readFileSync("/proc/1/cgroup", "utf8")
      if (/docker|containerd|kubepods|podman/i.test(cg)) return true
    }
  } catch {
    // non-Linux host
  }
  return false
}

/**
 * On Linux Docker containers where `host.docker.internal` may not be configured,
 * reads the container's default gateway IPv4 from `/proc/net/route` (typically 172.17.0.1).
 */
export function detectLinuxDockerGatewayIp(): string | null {
  if (cachedLinuxDockerGatewayIp !== undefined) return cachedLinuxDockerGatewayIp
  try {
    if (!existsSync("/proc/net/route")) {
      cachedLinuxDockerGatewayIp = null
      return null
    }
    const lines = readFileSync("/proc/net/route", "utf8").split(/\r?\n/).slice(1)
    for (const line of lines) {
      const cols = line.trim().split(/\s+/)
      if (cols.length >= 3 && cols[1] === "00000000" && /^[0-9a-fA-F]{8}$/.test(cols[2])) {
        const hex = cols[2]
        const octets = [
          parseInt(hex.slice(6, 8), 16),
          parseInt(hex.slice(4, 6), 16),
          parseInt(hex.slice(2, 4), 16),
          parseInt(hex.slice(0, 2), 16),
        ]
        if (octets.every((n) => Number.isFinite(n) && n >= 0 && n <= 255) && octets[0] !== 0) {
          cachedLinuxDockerGatewayIp = octets.join(".")
          return cachedLinuxDockerGatewayIp
        }
      }
    }
  } catch {
    // ignore
  }
  cachedLinuxDockerGatewayIp = null
  return null
}

/**
 * Normalizes a local API base URL so Ollama/LM Studio/vLLM/llama.cpp URLs always point cleanly at `/v1`
 * and so existing accounts can be matched across `127.0.0.1` <-> `localhost` <-> `host.docker.internal`.
 */
export function normalizeLocalOpenAiBaseUrl(rawUrl: string): string {
  let clean = String(rawUrl || "").trim().replace(/\/+$/, "")
  if (!/^https?:\/\//i.test(clean)) {
    clean = `http://${clean}`
  }
  const u = new URL(clean)
  let path = u.pathname.replace(/\/+$/, "")
  if (!path || path === "/") {
    path = "/v1"
  } else if (path.endsWith("/api/tags")) {
    path = "/v1"
  } else if (path.endsWith("/v1/models")) {
    path = "/v1"
  } else if (path.endsWith("/v1/chat/completions")) {
    path = "/v1"
  } else if (path.endsWith("/props")) {
    path = "/v1"
  }
  u.pathname = path
  u.search = ""
  u.hash = ""
  return u.toString().replace(/\/+$/, "")
}

export function localEndpointEquivalenceKey(rawUrl?: string | null): string | null {
  if (!rawUrl) return null
  try {
    const u = new URL(rawUrl)
    const h = u.hostname.toLowerCase().replace(/^\[|\]$/g, "")
    const port = u.port || (u.protocol === "https:" ? "443" : "80")
    const dockerGw = isRunningInsideDocker() ? detectLinuxDockerGatewayIp() : null
    const canonicalHost =
      h === "127.0.0.1" ||
      h === "localhost" ||
      h === "::1" ||
      h === "0.0.0.0" ||
      h === "host.docker.internal" ||
      h === "gateway.docker.internal" ||
      (dockerGw && h === dockerGw)
        ? "local"
        : h
    return `${canonicalHost}:${port}`
  } catch {
    return null
  }
}

function decodeProcNetIpv4(hex8: string): string | null {
  if (!/^[0-9a-fA-F]{8}$/.test(hex8)) return null
  const octets = [
    parseInt(hex8.slice(6, 8), 16),
    parseInt(hex8.slice(4, 6), 16),
    parseInt(hex8.slice(2, 4), 16),
    parseInt(hex8.slice(0, 2), 16),
  ]
  if (octets.some((n) => !Number.isFinite(n) || n < 0 || n > 255)) return null
  return octets.join(".")
}

function decodeProcNetIpv6(hex32: string): string | null {
  if (!/^[0-9a-fA-F]{32}$/.test(hex32)) return null
  const upper = hex32.toUpperCase()
  if (upper === "00000000000000000000000000000000") return "::"
  if (
    upper === "00000000000000000000000001000000" ||
    upper === "00000000000000000000000000000001"
  ) {
    return "::1"
  }
  // IPv4-mapped IPv6 (::ffff:a.b.c.d) in little-endian 32-bit words
  if (upper.startsWith("0000000000000000FFFF0000")) {
    return decodeProcNetIpv4(upper.slice(24, 32))
  }
  const groups: string[] = []
  for (let w = 0; w < 4; w++) {
    const word = upper.slice(w * 8, (w + 1) * 8)
    // Reverse bytes within each 32-bit little-endian word into two 16-bit hex groups
    const b0 = word.slice(6, 8)
    const b1 = word.slice(4, 6)
    const b2 = word.slice(2, 4)
    const b3 = word.slice(0, 2)
    groups.push(parseInt(b0 + b1, 16).toString(16))
    groups.push(parseInt(b2 + b3, 16).toString(16))
  }
  return groups.join(":")
}

function normalizeListeningHost(rawHost: string): string {
  const h = rawHost.trim().replace(/^\[|\]$/g, "")
  if (!h || h === "*" || h === "0.0.0.0") return "127.0.0.1"
  if (h === "::" || h === "::1") return "::1"
  if (h.toLowerCase() === "localhost") return "127.0.0.1"
  return h
}

function listeningHostPriority(host?: string): number {
  if (!host || host === "127.0.0.1") return 0
  if (host === "::1") return 1
  return 2
}

/**
 * Dynamically enumerates TCP LISTEN ports on the current OS (macOS `lsof`,
 * Linux `/proc/net/tcp` + `/proc/net/tcp6` + optional `ss`, Windows `netstat`).
 */
export async function enumerateLocalListeningPorts(opts?: {
  excludePorts?: number[]
  extraPorts?: number[]
}): Promise<ListeningPortInfo[]> {
  const excludeSet = new Set<number>()
  for (const p of opts?.excludePorts || []) {
    const n = Math.round(Number(p))
    if (Number.isFinite(n) && n >= 1 && n <= 65535) excludeSet.add(n)
  }
  const extraSet = new Set<number>()
  for (const p of opts?.extraPorts || []) {
    const n = Math.round(Number(p))
    if (Number.isFinite(n) && n >= 1 && n <= 65535) extraSet.add(n)
  }

  const byPort = new Map<number, ListeningPortInfo>()
  const recordEntry = (port: number, host?: string, processName?: string) => {
    if (!Number.isFinite(port) || port < 1 || port > 65535) return
    const cleanProc = processName?.replace(/\\x20/g, " ").trim() || undefined
    const normHost = host ? normalizeListeningHost(host) : undefined
    const prev = byPort.get(port)
    if (!prev) {
      byPort.set(port, {
        port,
        ...(cleanProc ? { processName: cleanProc } : {}),
        ...(normHost ? { host: normHost } : {}),
      })
      return
    }
    if (cleanProc && (!prev.processName || KNOWN_AI_PROCESS_RE.test(cleanProc))) {
      prev.processName = cleanProc
    }
    if (normHost && (!prev.host || listeningHostPriority(normHost) < listeningHostPriority(prev.host))) {
      prev.host = normHost
    }
  }

  if (process.platform === "darwin") {
    try {
      const { stdout } = await execFileAsync(
        "lsof",
        ["-nP", "-iTCP", "-sTCP:LISTEN", "-F", "pcn"],
        { timeout: 2500, maxBuffer: 2 * 1024 * 1024 }
      )
      let currentProcess: string | undefined
      for (const line of stdout.split(/\r?\n/)) {
        if (!line) continue
        const tag = line[0]
        const val = line.slice(1)
        if (tag === "p") {
          currentProcess = undefined
        } else if (tag === "c") {
          currentProcess = val.replace(/\\x20/g, " ").trim() || undefined
        } else if (tag === "n") {
          const localPart = val.split("->")[0].trim()
          const colonIdx = localPart.lastIndexOf(":")
          if (colonIdx <= 0) continue
          const port = Number(localPart.slice(colonIdx + 1))
          const rawHost = localPart.slice(0, colonIdx)
          recordEntry(port, rawHost, currentProcess)
        }
      }
    } catch {
      // lsof unavailable or timed out
    }
  } else if (process.platform === "linux") {
    // 1) Native /proc/net/tcp & /proc/net/tcp6 — works inside minimal Docker containers with zero external binaries
    const parseProcFile = async (path: string, isV6: boolean) => {
      try {
        const content = await readFile(path, "utf8")
        const lines = content.split(/\r?\n/).slice(1)
        for (const line of lines) {
          const cols = line.trim().split(/\s+/)
          if (cols.length < 4) continue
          if (cols[3].toUpperCase() !== "0A") continue // 0A == TCP_LISTEN
          const localParts = cols[1].split(":")
          if (localParts.length !== 2) continue
          const port = parseInt(localParts[1], 16)
          const decodedHost = isV6
            ? decodeProcNetIpv6(localParts[0])
            : decodeProcNetIpv4(localParts[0])
          recordEntry(port, decodedHost || undefined)
        }
      } catch {
        // /proc/net/tcp6 may not exist if IPv6 disabled
      }
    }
    await Promise.all([parseProcFile("/proc/net/tcp", false), parseProcFile("/proc/net/tcp6", true)])

    // 2) Best-effort `ss -tlnpH` to enrich process names when available
    try {
      const { stdout } = await execFileAsync("ss", ["-tlnpH"], {
        timeout: 1500,
        maxBuffer: 1024 * 1024,
      })
      for (const line of stdout.split(/\r?\n/)) {
        const trimmed = line.trim()
        if (!trimmed) continue
        const cols = trimmed.split(/\s+/)
        if (cols.length < 4) continue
        const localAddr = cols[3]
        const colonIdx = localAddr.lastIndexOf(":")
        if (colonIdx <= 0) continue
        const port = Number(localAddr.slice(colonIdx + 1))
        const rawHost = localAddr.slice(0, colonIdx).replace(/%[^/\]]+/, "")
        const procMatch = /users:\(\("([^"]+)"/.exec(trimmed)
        recordEntry(port, rawHost, procMatch?.[1])
      }
    } catch {
      // ss not installed or unprivileged — silent fallback
    }
  } else if (process.platform === "win32") {
    const pidPorts: Array<{ pid: string; port: number; host: string }> = []
    try {
      const { stdout } = await execFileAsync("netstat", ["-ano", "-p", "TCP"], {
        timeout: 2500,
        maxBuffer: 2 * 1024 * 1024,
      })
      for (const line of stdout.split(/\r?\n/)) {
        const trimmed = line.trim()
        if (!trimmed || !/^TCP\s+/i.test(trimmed)) continue
        const cols = trimmed.split(/\s+/)
        if (cols.length < 5) continue
        const state = cols[3]
        if (!/^(?:LISTENING|LISTEN|ПРОСЛУШИВАНИЕ)$/i.test(state)) continue
        const localAddr = cols[1]
        const colonIdx = localAddr.lastIndexOf(":")
        if (colonIdx <= 0) continue
        const port = Number(localAddr.slice(colonIdx + 1))
        const rawHost = localAddr.slice(0, colonIdx)
        const pid = cols[4]
        pidPorts.push({ pid, port, host: rawHost })
        recordEntry(port, rawHost)
      }
    } catch {
      // netstat failed
    }

    // Best-effort process-name enrichment on Windows via tasklist
    if (pidPorts.length > 0) {
      try {
        const { stdout } = await execFileAsync("tasklist", ["/FO", "CSV", "/NH"], {
          timeout: 1500,
          maxBuffer: 2 * 1024 * 1024,
        })
        const pidToName = new Map<string, string>()
        for (const line of stdout.split(/\r?\n/)) {
          const m = /^"([^"]+)","(\d+)"/.exec(line.trim())
          if (m) pidToName.set(m[2], m[1].replace(/\.exe$/i, ""))
        }
        for (const item of pidPorts) {
          const name = pidToName.get(item.pid)
          if (name) recordEntry(item.port, item.host, name)
        }
      } catch {
        // tasklist optional
      }
    }
  }

  const filtered: ListeningPortInfo[] = []
  for (const entry of byPort.values()) {
    const { port, processName } = entry
    if (excludeSet.has(port)) continue
    const isExplicit = extraSet.has(port)
    const isAiProc = Boolean(processName && KNOWN_AI_PROCESS_RE.test(processName))

    if (!isExplicit) {
      if (EXCLUDED_NON_AI_PORTS.has(port)) continue
      if (port < 1024) continue
      if (port >= 49152 && !isAiProc) continue
      // Skip macOS ControlCenter AirPlay daemon on port 5000 unless user explicitly requested it
      if (processName && /^ControlCenter$/i.test(processName)) continue
    }
    filtered.push(entry)
  }

  const priorityRank = (e: ListeningPortInfo): number => {
    if (e.processName && KNOWN_AI_PROCESS_RE.test(e.processName)) return 0
    if (KNOWN_SPEC_PORTS.has(e.port)) return 1
    if (extraSet.has(e.port)) return 2
    return 3
  }

  filtered.sort((a, b) => priorityRank(a) - priorityRank(b) || a.port - b.port)
  return filtered
}

function classifySoftwareFromProcessName(
  processName?: string
): { software: LocalApiSoftware; name: string } | null {
  if (!processName) return null
  const p = processName.toLowerCase()
  if (p.includes("ollama")) return { software: "ollama", name: "Ollama" }
  if (p.includes("llama")) return { software: "llamacpp", name: "llama.cpp" }
  if (p.includes("lmstudio") || p.includes("lm-studio")) return { software: "lmstudio", name: "LM Studio" }
  if (p.includes("vllm")) return { software: "vllm", name: "vLLM" }
  if (p.includes("mlx")) return { software: "mlx", name: "MLX-LM" }
  if (p.includes("kobold")) return { software: "koboldcpp", name: "KoboldCPP" }
  if (p.includes("litellm")) return { software: "litellm", name: "LiteLLM" }
  if (p.includes("localai")) return { software: "localai", name: "LocalAI" }
  if (p.includes("jan")) return { software: "jan", name: "Jan" }
  if (p.includes("cliproxy")) return { software: "cliproxyapi", name: "CLIProxyAPI" }
  if (p.includes("tabby")) return { software: "openai_compat", name: "TabbyAPI" }
  if (p.includes("sglang")) return { software: "openai_compat", name: "SGLang" }
  if (p.includes("text-gen")) return { software: "textgen", name: "Text Generation WebUI" }
  return null
}

function classifySoftwareFromHeadersAndBody(
  spec: LocalPortProbeSpec,
  headers: Headers,
  modelsJson: unknown,
  ollamaDetected: boolean,
  llamaPropsDetected: boolean
): { software: LocalApiSoftware; name: string } {
  const srv = (headers.get("server") || "").toLowerCase()
  const powered = (headers.get("x-powered-by") || "").toLowerCase()

  if (ollamaDetected || srv.includes("ollama")) {
    return { software: "ollama", name: "Ollama" }
  }
  if (llamaPropsDetected || srv.includes("llama.cpp")) {
    return { software: "llamacpp", name: "llama.cpp" }
  }
  if (srv.includes("uvicorn") || srv.includes("vllm")) {
    if (spec.port === 4000) return { software: "litellm", name: "LiteLLM" }
    return { software: "vllm", name: "vLLM" }
  }
  if (powered.includes("lm studio") || srv.includes("lm studio")) {
    return { software: "lmstudio", name: "LM Studio" }
  }
  if (modelsJson && typeof modelsJson === "object") {
    const data = (modelsJson as { data?: Array<{ owned_by?: string; id?: string }> }).data
    if (Array.isArray(data)) {
      const owners = data.map((d) => String(d?.owned_by || "").toLowerCase())
      if (owners.some((o) => o === "library" || o.includes("ollama"))) {
        return { software: "ollama", name: "Ollama" }
      }
      if (owners.some((o) => o.includes("organization_owner") || o.includes("lmstudio"))) {
        return { software: "lmstudio", name: "LM Studio" }
      }
      if (owners.some((o) => o.includes("llamacpp"))) {
        return { software: "llamacpp", name: "llama.cpp" }
      }
      if (owners.some((o) => o.includes("vllm"))) {
        return { software: "vllm", name: "vLLM" }
      }
      if (owners.some((o) => o.includes("localai"))) {
        return { software: "localai", name: "LocalAI" }
      }
      if (owners.some((o) => o.includes("mlx"))) {
        return { software: "mlx", name: "MLX-LM" }
      }
    }
  }
  const byProc = classifySoftwareFromProcessName(spec.processName)
  if (byProc) return byProc
  return { software: spec.defaultSoftware, name: spec.defaultName }
}

function extractModelsFromPayload(payload: unknown): string[] {
  if (!payload || typeof payload !== "object") return []
  const obj = payload as {
    data?: Array<{ id?: string; name?: string; model?: string; type?: string }>
    models?: Array<{ id?: string; name?: string; model?: string }>
  }
  const rawIds: string[] = []
  if (Array.isArray(obj.data)) {
    for (const item of obj.data) {
      const typeStr = String(item?.type || "").toLowerCase()
      if (typeStr && typeStr.includes("embed")) continue
      const id = String(item?.id || item?.name || item?.model || "").trim()
      if (id && !NON_CHAT_LOCAL_MODEL_RE.test(id)) rawIds.push(id)
    }
  }
  if (Array.isArray(obj.models)) {
    for (const item of obj.models) {
      const id = String(item?.name || item?.model || item?.id || "").trim()
      if (id && !NON_CHAT_LOCAL_MODEL_RE.test(id)) rawIds.push(id)
    }
  }
  return Array.from(new Set(rawIds)).slice(0, 120)
}

async function isLessgravityEngineOrigin(origin: string, timeoutMs: number): Promise<boolean> {
  try {
    const res = await fetch(`${origin}/health`, {
      method: "GET",
      headers: { Accept: "application/json" },
      signal: AbortSignal.timeout(Math.min(timeoutMs, 600)),
    })
    if ((res.headers.get("x-service") || "").toLowerCase() === "lessgravity-engine") {
      return true
    }
    if (!res.ok) return false
    const ct = (res.headers.get("content-type") || "").toLowerCase()
    if (!ct.includes("json")) return false
    const parsed = (await res.json().catch(() => null)) as Record<string, unknown> | null
    if (parsed && String(parsed.service || "").toLowerCase() === "lessgravity-engine") {
      return true
    }
  } catch {
    // ignore
  }
  return false
}

function resolveEngineDiscoverySource(host: string, dockerGw: string | null): LocalApiDiscoverySource {
  const clean = host.toLowerCase().replace(/^\[|\]$/g, "")
  if (
    clean === "host.docker.internal" ||
    clean === "gateway.docker.internal" ||
    (dockerGw && clean === dockerGw)
  ) {
    return "docker_host"
  }
  if (clean === "127.0.0.1" || clean === "localhost" || clean === "::1") {
    return "engine"
  }
  return "lan"
}

async function probeSingleLocalTarget(
  host: string,
  spec: LocalPortProbeSpec,
  timeoutMs: number,
  protocol: "http" | "https" = "http",
  customBasePath = "",
  dockerGw: string | null = null
): Promise<Omit<DiscoveredLocalApiServer, "alreadyConnected" | "existingAccountId"> | null> {
  const started = Date.now()
  const cleanHost = host.trim().replace(/^\[|\]$/g, "")
  const origin = `${protocol}://${formatHostForUrl(cleanHost)}:${spec.port}`
  const v1Prefix = customBasePath ? customBasePath.replace(/\/+$/, "") : "/v1"
  const modelsUrl = `${origin}${v1Prefix}/models`

  let models: string[] = []
  let requiresAuth = false
  let authBody = ""
  let ollamaDetected = false
  let llamaPropsDetected = false
  let modelsJson: unknown = null
  let respHeaders = new Headers()
  let reachableApi = false

  // 1) Try standard OpenAI-compatible `/v1/models`
  try {
    const res = await fetch(modelsUrl, {
      method: "GET",
      headers: { Accept: "application/json" },
      signal: AbortSignal.timeout(timeoutMs),
    })
    respHeaders = res.headers
    const ct = (res.headers.get("content-type") || "").toLowerCase()
    if ((res.headers.get("x-service") || "").toLowerCase() === "lessgravity-engine") {
      return null
    }
    if (res.status === 401 || res.status === 403) {
      // Only treat 401/403 as an AI API if response looks like JSON API error (not random web server!)
      const txt = await res.text().catch(() => "")
      // Fast self-exclusion for Lessgravity Engine's own auth error
      if (/lessgravity-engine|Master\s*\(\.env\)\s*or\s*User\s*API\s*key/i.test(txt)) {
        return null
      }
      if (ct.includes("json") || /api.?key|unauthorized|bearer|openai|litellm/i.test(txt)) {
        reachableApi = true
        requiresAuth = true
        authBody = txt
      }
    } else if (res.ok) {
      const txt = await res.text().catch(() => "")
      try {
        const parsed = JSON.parse(txt) as Record<string, unknown>
        if (String(parsed?.service || "").toLowerCase() === "lessgravity-engine") {
          return null
        }
        if (Array.isArray(parsed?.data) || parsed?.object === "list" || Array.isArray(parsed?.models)) {
          modelsJson = parsed
          models = extractModelsFromPayload(parsed)
          reachableApi = true
        }
      } catch {
        // non-JSON response (e.g. unrelated web app on port 8080/5000/8000) -> ignore!
      }
    }
  } catch {
    // connection refused or timeout
  }

  // 2) Ollama native `/api/tags` check (distinguishes Ollama cleanly & works even if `/v1/models` wasn't enabled)
  const shouldCheckOllama =
    spec.checkOllamaTags ||
    (!reachableApi && (spec.port === 11434 || Boolean(spec.processName && /ollama/i.test(spec.processName))))
  if (shouldCheckOllama && !((respHeaders.get("server") || "").toLowerCase().includes("llama.cpp"))) {
    try {
      const res = await fetch(`${origin}/api/tags`, {
        method: "GET",
        headers: { Accept: "application/json" },
        signal: AbortSignal.timeout(Math.min(timeoutMs, 900)),
      })
      if (res.ok) {
        const parsed = (await res.json().catch(() => null)) as { models?: Array<{ name?: string }> } | null
        if (parsed && Array.isArray(parsed.models)) {
          ollamaDetected = true
          reachableApi = true
          const tagModels = extractModelsFromPayload(parsed)
          if (tagModels.length > 0) {
            models = Array.from(new Set([...models, ...tagModels]))
          }
        }
      }
    } catch {
      // not Ollama
    }
  }

  if (!reachableApi) return null

  // 3) CRITICAL Self-Exclusion: NEVER discover Lessgravity Engine itself!
  if (await isLessgravityEngineOrigin(origin, timeoutMs)) {
    return null
  }

  // 3b) Guard against non-AI local apps with global 401/403 auth middleware on every URL
  if (requiresAuth) {
    const hasExplicitAiMarker =
      /api.?key|openai|litellm|llama\.cpp|ollama|vllm|lm.?studio|cliproxy/i.test(authBody) ||
      /llama|ollama|vllm|lm studio/i.test(respHeaders.get("server") || "") ||
      Boolean(spec.processName && KNOWN_AI_PROCESS_RE.test(spec.processName))
    if (!hasExplicitAiMarker) {
      try {
        const probe404 = await fetch(`${origin}/__lg_nonexistent_probe__`, {
          method: "GET",
          signal: AbortSignal.timeout(Math.min(timeoutMs, 500)),
        })
        if (probe404.status === 401 || probe404.status === 403) {
          return null
        }
      } catch {
        // ignore
      }
    }
  }

  // 4) llama.cpp `/props` fingerprint check when endpoint responded as an OpenAI-compat API
  const srvHdr = (respHeaders.get("server") || "").toLowerCase()
  const shouldCheckLlamaProps =
    !ollamaDetected &&
    !requiresAuth &&
    (spec.checkLlamaProps ||
      srvHdr.includes("llama") ||
      Boolean(spec.processName && /llama/i.test(spec.processName)) ||
      spec.defaultSoftware === "openai_compat")
  if (shouldCheckLlamaProps) {
    try {
      const res = await fetch(`${origin}/props`, {
        method: "GET",
        headers: { Accept: "application/json" },
        signal: AbortSignal.timeout(Math.min(timeoutMs, 500)),
      })
      if (res.ok) {
        const j = (await res.json().catch(() => null)) as Record<string, unknown> | null
        if (
          j &&
          ("default_generation_settings" in j ||
            "total_slots" in j ||
            "model_path" in j ||
            "model_alias" in j)
        ) {
          llamaPropsDetected = true
          const alias = typeof j.model_alias === "string" ? j.model_alias.trim() : ""
          if (models.length === 0 && alias && !NON_CHAT_LOCAL_MODEL_RE.test(alias)) {
            models = [alias]
          }
        }
      }
    } catch {
      // ignore
    }
  }

  const { software, name } = classifySoftwareFromHeadersAndBody(
    spec,
    respHeaders,
    modelsJson,
    ollamaDetected,
    llamaPropsDetected
  )
  const source = resolveEngineDiscoverySource(cleanHost, dockerGw)
  const baseUrl = `${origin}${v1Prefix}`
  const displayHost = source === "docker_host" ? "127.0.0.1" : cleanHost
  const displayUrl = `${protocol}://${formatHostForUrl(displayHost)}:${spec.port}${v1Prefix}`

  return {
    id: `${software}:${displayHost}:${spec.port}`,
    software,
    name,
    host: cleanHost,
    port: spec.port,
    baseUrl,
    displayUrl,
    provider: software === "cliproxyapi" ? "cliproxyapi" : spec.provider,
    models,
    modelCount: models.length,
    latencyMs: Math.max(1, Date.now() - started),
    requiresAuth,
    source,
    reachableFromEngine: true,
    ...(spec.processName ? { processName: spec.processName } : {}),
  }
}

export interface DiscoverLocalApiOptions {
  /** Extra URLs (e.g. custom port or LAN GPU box like `http://192.168.1.50:11434`). */
  extraUrls?: string[]
  /** Extra local ports to probe on detected local hosts. */
  extraPorts?: number[]
  /** Ports to exclude from scanning (e.g. Engine's own HTTP port & sing-box ports). */
  excludePorts?: number[]
  /** Extra hosts/LAN IPs (e.g. PC Bridge LAN IPs) to probe for discovered ports. */
  extraHosts?: string[]
  /** Existing account base URLs so already-connected custom ports are always probed & tagged. */
  existingAccountUrls?: string[]
  /** Existing accounts so already-connected servers are flagged cleanly. */
  existingAccounts?: Array<{ id: string; provider: string; baseUrl?: string | null }>
  /** Per-probe timeout in ms (default 1100ms). */
  timeoutMs?: number
  /** Override candidate hosts (mainly for deterministic tests). */
  hostsOverride?: string[]
  /** Override specs (mainly for deterministic tests). */
  specsOverride?: LocalPortProbeSpec[]
  /** Disable dynamic OS listening-port enumeration (defaults to true when specsOverride is given). */
  disablePortEnumeration?: boolean
}

/**
 * Rapidly scans local loopback / Docker-host / OS-listening / custom LAN ports in parallel for running
 * OpenAI-compatible & Ollama LLM servers (typically finishes in <1.5s).
 */
export async function discoverLocalApiServers(options: DiscoverLocalApiOptions = {}): Promise<{
  runningInDocker: boolean
  scannedHosts: string[]
  scannedPorts: number[]
  servers: DiscoveredLocalApiServer[]
}> {
  const runningInDocker = isRunningInsideDocker()
  const dockerGw = runningInDocker ? detectLinuxDockerGatewayIp() : null
  const timeoutMs = Math.max(300, Math.min(5000, Math.round(options.timeoutMs ?? 1100)))

  const excludeSet = new Set<number>()
  for (const rawPort of options.excludePorts || []) {
    const p = Math.round(Number(rawPort))
    if (Number.isFinite(p) && p >= 1 && p <= 65535) excludeSet.add(p)
  }

  const baseHosts: string[] = options.hostsOverride
    ? Array.from(new Set(options.hostsOverride))
    : runningInDocker
      ? Array.from(
          new Set([
            "host.docker.internal",
            "127.0.0.1",
            ...(dockerGw ? [dockerGw] : []),
          ])
        )
      : ["127.0.0.1"]

  const extraHosts = Array.from(
    new Set(
      (options.extraHosts || [])
        .map((h) => String(h || "").trim().replace(/^\[|\]$/g, ""))
        .filter((h) => Boolean(h) && isLocalOrLanUrl(`http://${formatHostForUrl(h)}:80`) && !baseHosts.includes(h))
    )
  )
  const hosts = Array.from(new Set([...baseHosts, ...extraHosts]))

  // Collect explicit extraPorts + ports from existing local accounts so custom connected ports are never missed
  const extraPortsSet = new Set<number>()
  const extraUrlsList: string[] = [...(options.extraUrls || [])]
  for (const rawPort of options.extraPorts || []) {
    const p = Math.round(Number(rawPort))
    if (Number.isFinite(p) && p >= 1 && p <= 65535 && !excludeSet.has(p)) {
      extraPortsSet.add(p)
    }
  }
  const accountUrls = [
    ...(options.existingAccountUrls || []),
    ...(options.existingAccounts || []).map((a) => a.baseUrl || "").filter(Boolean),
  ]
  for (const rawUrl of accountUrls) {
    if (!isLocalOrLanUrl(rawUrl)) continue
    try {
      const u = new URL(rawUrl)
      const p = Number(u.port || (u.protocol === "https:" ? 443 : 80))
      const h = u.hostname.toLowerCase().replace(/^\[|\]$/g, "")
      if (Number.isFinite(p) && p >= 1 && p <= 65535 && !excludeSet.has(p)) {
        if (
          h === "127.0.0.1" ||
          h === "localhost" ||
          h === "::1" ||
          h === "host.docker.internal" ||
          h === "gateway.docker.internal" ||
          (dockerGw && h === dockerGw)
        ) {
          extraPortsSet.add(p)
        } else {
          extraUrlsList.push(rawUrl)
        }
      }
    } catch {
      // ignore invalid account URL
    }
  }

  // Dynamic OS listening-port enumeration (disabled in deterministic tests using specsOverride)
  const shouldEnumerate = !options.disablePortEnumeration && !options.specsOverride
  const listeningEntries = shouldEnumerate
    ? await enumerateLocalListeningPorts({
        excludePorts: Array.from(excludeSet),
        extraPorts: Array.from(extraPortsSet),
      })
    : []

  const listeningByPort = new Map<number, ListeningPortInfo>()
  for (const entry of listeningEntries) {
    listeningByPort.set(entry.port, entry)
  }

  const baseSpecs: LocalPortProbeSpec[] = []
  const specByPort = new Map<number, LocalPortProbeSpec>()

  const addSpec = (spec: LocalPortProbeSpec) => {
    if (excludeSet.has(spec.port)) return
    const existing = specByPort.get(spec.port)
    if (existing) {
      if (spec.processName && !existing.processName) existing.processName = spec.processName
      if (spec.checkOllamaTags) existing.checkOllamaTags = true
      if (spec.checkLlamaProps) existing.checkLlamaProps = true
      return
    }
    specByPort.set(spec.port, spec)
    baseSpecs.push(spec)
  }

  if (options.specsOverride) {
    for (const s of options.specsOverride) addSpec({ ...s })
  } else {
    // 1) Known AI process listening ports FIRST (e.g. llama-server on :8044!)
    for (const entry of listeningEntries) {
      if (entry.processName && KNOWN_AI_PROCESS_RE.test(entry.processName)) {
        const known = KNOWN_LOCAL_API_SPECS.find((k) => k.port === entry.port)
        const byProc = classifySoftwareFromProcessName(entry.processName)
        addSpec({
          port: entry.port,
          defaultSoftware: known?.defaultSoftware || byProc?.software || "openai_compat",
          defaultName: known?.defaultName || byProc?.name || `Local API (:${entry.port})`,
          provider: known?.provider || (byProc?.software === "cliproxyapi" ? "cliproxyapi" : "custom_openai"),
          checkOllamaTags: known?.checkOllamaTags || /ollama/i.test(entry.processName),
          checkLlamaProps: known?.checkLlamaProps || /llama/i.test(entry.processName) || true,
          processName: entry.processName,
        })
      }
    }

    // 2) Known local AI specs (Ollama, LM Studio, llama.cpp, vLLM, etc.)
    for (const known of KNOWN_LOCAL_API_SPECS) {
      const listening = listeningByPort.get(known.port)
      addSpec({
        ...known,
        ...(listening?.processName ? { processName: listening.processName } : {}),
      })
    }

    // 3) Explicit extraPorts (including PC Bridge / Electron / existing account ports!)
    for (const p of extraPortsSet) {
      const listening = listeningByPort.get(p)
      const byProc = classifySoftwareFromProcessName(listening?.processName)
      addSpec({
        port: p,
        defaultSoftware: byProc?.software || "openai_compat",
        defaultName: byProc?.name || `Local API (:${p})`,
        provider: byProc?.software === "cliproxyapi" ? "cliproxyapi" : "custom_openai",
        checkOllamaTags: true,
        checkLlamaProps: true,
        ...(listening?.processName ? { processName: listening.processName } : {}),
      })
    }

    // 4) Remaining OS listening TCP ports (capped at MAX_DYNAMIC_PORTS)
    let dynamicAdded = 0
    for (const entry of listeningEntries) {
      if (specByPort.has(entry.port)) continue
      if (dynamicAdded >= MAX_DYNAMIC_PORTS) break
      dynamicAdded++
      addSpec({
        port: entry.port,
        defaultSoftware: "openai_compat",
        defaultName: `Local API (:${entry.port})`,
        provider: "custom_openai",
        checkOllamaTags: false,
        checkLlamaProps: true,
        ...(entry.processName ? { processName: entry.processName } : {}),
      })
    }
  }

  interface ProbeTask {
    host: string
    spec: LocalPortProbeSpec
    timeoutMs: number
    protocol: "http" | "https"
    customBasePath: string
  }

  const probeTasks: ProbeTask[] = []
  const seenProbeKeys = new Set<string>()
  const enqueueProbe = (task: ProbeTask) => {
    const key = `${task.protocol}://${formatHostForUrl(task.host)}:${task.spec.port}${task.customBasePath || "/v1"}`
    if (seenProbeKeys.has(key)) return
    seenProbeKeys.add(key)
    probeTasks.push(task)
  }

  for (const spec of baseSpecs) {
    for (const host of hosts) {
      enqueueProbe({ host, spec, timeoutMs, protocol: "http", customBasePath: "" })
    }
    // If OS listening enumeration found this port bound specifically to IPv6 loopback (::1) or a specific LAN IP
    const listening = listeningByPort.get(spec.port)
    if (listening?.host && !hosts.includes(listening.host)) {
      enqueueProbe({ host: listening.host, spec, timeoutMs, protocol: "http", customBasePath: "" })
    }
  }

  // Also ALWAYS probe any explicit custom URLs (e.g. `http://127.0.0.1:8044` or `http://192.168.1.50:8044`)
  for (const raw of extraUrlsList) {
    const trimmed = String(raw || "").trim()
    if (!trimmed) continue
    try {
      const normalized = normalizeLocalOpenAiBaseUrl(trimmed)
      const u = new URL(normalized)
      if (!isLocalOrLanUrl(normalized)) continue
      const port = Number(u.port || (u.protocol === "https:" ? 443 : 80))
      if (excludeSet.has(port)) continue
      const protocol = u.protocol === "https:" ? "https" : "http"
      const customPath = u.pathname || "/v1"
      const cleanHost = u.hostname.replace(/^\[|\]$/g, "")
      const probeHosts =
        runningInDocker && (cleanHost === "127.0.0.1" || cleanHost === "localhost" || cleanHost === "::1")
          ? Array.from(new Set(["host.docker.internal", cleanHost, ...(dockerGw ? [dockerGw] : [])]))
          : [cleanHost]
      const listening = listeningByPort.get(port)
      for (const h of probeHosts) {
        enqueueProbe({
          host: h,
          spec: {
            port,
            defaultSoftware: "openai_compat",
            defaultName: `Local API (${cleanHost}:${port})`,
            provider: "custom_openai",
            checkOllamaTags: true,
            checkLlamaProps: true,
            ...(listening?.processName ? { processName: listening.processName } : {}),
          },
          timeoutMs: Math.max(timeoutMs, 2000),
          protocol,
          customBasePath: customPath,
        })
      }
    } catch {
      // ignore invalid URL
    }
  }

  const rawResults = (
    await mapWithConcurrency(probeTasks, PROBE_CONCURRENCY, (task) =>
      probeSingleLocalTarget(
        task.host,
        task.spec,
        task.timeoutMs,
        task.protocol,
        task.customBasePath,
        dockerGw
      )
    )
  ).filter(
    (x): x is Omit<DiscoveredLocalApiServer, "alreadyConnected" | "existingAccountId"> => Boolean(x)
  )

  // Deduplicate equivalent endpoints (prefer `host.docker.internal` inside Docker, otherwise `127.0.0.1`)
  const byEquiv = new Map<string, Omit<DiscoveredLocalApiServer, "alreadyConnected" | "existingAccountId">>()
  const hostPriority = (h: string) => {
    const clean = h.toLowerCase().replace(/^\[|\]$/g, "")
    if (runningInDocker) {
      if (clean === "host.docker.internal") return 0
      if (dockerGw && clean === dockerGw) return 1
      if (clean === "127.0.0.1") return 2
      if (clean === "::1") return 3
      return 4
    }
    if (clean === "127.0.0.1") return 0
    if (clean === "::1") return 1
    return 2
  }

  for (const item of rawResults) {
    const key = localEndpointEquivalenceKey(item.baseUrl) || item.id
    const prev = byEquiv.get(key)
    if (!prev || hostPriority(item.host) < hostPriority(prev.host)) {
      if (prev) {
        if (!item.processName && prev.processName) item.processName = prev.processName
        if (prev.models.length > item.models.length) {
          item.models = Array.from(new Set([...item.models, ...prev.models]))
          item.modelCount = item.models.length
        }
      }
      byEquiv.set(key, item)
    } else {
      if (!prev.processName && item.processName) prev.processName = item.processName
      if (item.models.length > prev.models.length) {
        prev.models = Array.from(new Set([...prev.models, ...item.models]))
        prev.modelCount = prev.models.length
      }
    }
  }

  // Flag already-connected accounts
  const existingByKey = new Map<string, string>()
  for (const acc of options.existingAccounts || []) {
    const k = localEndpointEquivalenceKey(acc.baseUrl)
    if (k && !existingByKey.has(k)) {
      existingByKey.set(k, acc.id)
    }
  }

  const servers: DiscoveredLocalApiServer[] = Array.from(byEquiv.values())
    .map((s) => {
      const k = localEndpointEquivalenceKey(s.baseUrl)
      const existingAccountId = k ? existingByKey.get(k) : undefined
      return {
        ...s,
        alreadyConnected: Boolean(existingAccountId),
        ...(existingAccountId ? { existingAccountId } : {}),
      }
    })
    .sort(
      (a, b) =>
        Number(a.alreadyConnected) - Number(b.alreadyConnected) ||
        b.modelCount - a.modelCount ||
        a.port - b.port
    )

  return {
    runningInDocker,
    scannedHosts: hosts,
    scannedPorts: Array.from(specByPort.keys()).sort((a, b) => a - b),
    servers,
  }
}
