import { existsSync, readFileSync } from "node:fs"
import type { ProviderId } from "./types.js"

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
}

interface LocalPortProbeSpec {
  port: number
  defaultSoftware: LocalApiSoftware
  defaultName: string
  provider: ProviderId
  checkOllamaTags?: boolean
  checkLlamaProps?: boolean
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

const NON_CHAT_LOCAL_MODEL_RE = /(?:^|[-_/:])(embed|embedding|bge-|e5-|nomic-embed|mxbai-embed|all-minilm|rerank|whisper|tts|moderation)(?:[-_/:]|$)/i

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
function detectLinuxDockerGatewayIp(): string | null {
  try {
    if (!existsSync("/proc/net/route")) return null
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
          return octets.join(".")
        }
      }
    }
  } catch {
    // ignore
  }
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
    const canonicalHost =
      h === "127.0.0.1" || h === "localhost" || h === "::1" || h === "host.docker.internal"
        ? "local"
        : h
    return `${canonicalHost}:${port}`
  } catch {
    return null
  }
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

async function probeSingleLocalTarget(
  host: string,
  spec: LocalPortProbeSpec,
  timeoutMs: number,
  protocol: "http" | "https" = "http",
  customBasePath = ""
): Promise<Omit<DiscoveredLocalApiServer, "alreadyConnected" | "existingAccountId"> | null> {
  const started = Date.now()
  const origin = `${protocol}://${host}:${spec.port}`
  const v1Prefix = customBasePath ? customBasePath.replace(/\/+$/, "") : "/v1"
  const modelsUrl = `${origin}${v1Prefix}/models`

  let models: string[] = []
  let requiresAuth = false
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
    if (res.status === 401 || res.status === 403) {
      // Only treat 401/403 as an AI API if response looks like JSON API error (not random web server!)
      const txt = await res.text().catch(() => "")
      if (ct.includes("json") || /api.?key|unauthorized|bearer|openai|litellm/i.test(txt)) {
        reachableApi = true
        requiresAuth = true
      }
    } else if (res.ok) {
      const txt = await res.text().catch(() => "")
      try {
        const parsed = JSON.parse(txt) as Record<string, unknown>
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
  if (spec.checkOllamaTags || (!reachableApi && spec.port === 11434)) {
    try {
      const res = await fetch(`${origin}/api/tags`, {
        method: "GET",
        headers: { Accept: "application/json" },
        signal: AbortSignal.timeout(Math.min(timeoutMs, 1000)),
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

  // 3) llama.cpp `/props` fingerprint check when port 8080 responded as an OpenAI-compat API
  if (reachableApi && spec.checkLlamaProps) {
    try {
      const res = await fetch(`${origin}/props`, {
        method: "GET",
        signal: AbortSignal.timeout(500),
      })
      if (res.ok) {
        const j = (await res.json().catch(() => null)) as Record<string, unknown> | null
        if (j && ("default_generation_settings" in j || "total_slots" in j || "model_path" in j)) {
          llamaPropsDetected = true
        }
      }
    } catch {
      // ignore
    }
  }

  if (!reachableApi) return null

  const { software, name } = classifySoftwareFromHeadersAndBody(
    spec,
    respHeaders,
    modelsJson,
    ollamaDetected,
    llamaPropsDetected
  )
  const baseUrl = `${origin}${v1Prefix}`
  const displayHost = host === "host.docker.internal" ? "127.0.0.1" : host
  const displayUrl = `${protocol}://${displayHost}:${spec.port}${v1Prefix}`

  return {
    id: `${software}:${displayHost}:${spec.port}`,
    software,
    name,
    host,
    port: spec.port,
    baseUrl,
    displayUrl,
    provider: software === "cliproxyapi" ? "cliproxyapi" : spec.provider,
    models,
    modelCount: models.length,
    latencyMs: Math.max(1, Date.now() - started),
    requiresAuth,
  }
}

export interface DiscoverLocalApiOptions {
  /** Extra URLs (e.g. custom port or LAN GPU box like `http://192.168.1.50:11434`). */
  extraUrls?: string[]
  /** Extra local ports to probe on detected local hosts. */
  extraPorts?: number[]
  /** Existing accounts so already-connected servers are flagged cleanly. */
  existingAccounts?: Array<{ id: string; provider: string; baseUrl?: string | null }>
  /** Per-probe timeout in ms (default 1200ms). */
  timeoutMs?: number
  /** Override candidate hosts (mainly for deterministic tests). */
  hostsOverride?: string[]
  /** Override specs (mainly for deterministic tests). */
  specsOverride?: LocalPortProbeSpec[]
}

/**
 * Rapidly scans local loopback / Docker-host / custom LAN ports in parallel for running
 * OpenAI-compatible & Ollama LLM servers (typically finishes in <1.5s).
 */
export async function discoverLocalApiServers(options: DiscoverLocalApiOptions = {}): Promise<{
  runningInDocker: boolean
  scannedHosts: string[]
  scannedPorts: number[]
  servers: DiscoveredLocalApiServer[]
}> {
  const runningInDocker = isRunningInsideDocker()
  const timeoutMs = Math.max(300, Math.min(5000, Math.round(options.timeoutMs ?? 1200)))

  const hosts: string[] = options.hostsOverride
    ? Array.from(new Set(options.hostsOverride))
    : runningInDocker
      ? Array.from(
          new Set([
            "host.docker.internal",
            "127.0.0.1",
            ...(detectLinuxDockerGatewayIp() ? [detectLinuxDockerGatewayIp()!] : []),
          ])
        )
      : ["127.0.0.1"]

  const baseSpecs: LocalPortProbeSpec[] = [...(options.specsOverride || KNOWN_LOCAL_API_SPECS)]
  const knownPorts = new Set(baseSpecs.map((s) => s.port))
  for (const rawPort of options.extraPorts || []) {
    const p = Math.round(Number(rawPort))
    if (Number.isFinite(p) && p >= 1 && p <= 65535 && !knownPorts.has(p)) {
      knownPorts.add(p)
      baseSpecs.push({
        port: p,
        defaultSoftware: "openai_compat",
        defaultName: `Local API (:${p})`,
        provider: "custom_openai",
        checkOllamaTags: true,
      })
    }
  }

  const probePromises: Array<
    Promise<Omit<DiscoveredLocalApiServer, "alreadyConnected" | "existingAccountId"> | null>
  > = []

  for (const host of hosts) {
    for (const spec of baseSpecs) {
      probePromises.push(probeSingleLocalTarget(host, spec, timeoutMs))
    }
  }

  // Also probe any explicit custom URLs (e.g. user typed `http://192.168.1.50:11434` or `http://127.0.0.1:9090`)
  for (const raw of options.extraUrls || []) {
    const trimmed = String(raw || "").trim()
    if (!trimmed) continue
    try {
      const normalized = normalizeLocalOpenAiBaseUrl(trimmed)
      const u = new URL(normalized)
      if (!isLocalOrLanUrl(normalized)) continue
      const port = Number(u.port || (u.protocol === "https:" ? 443 : 80))
      const protocol = u.protocol === "https:" ? "https" : "http"
      const customPath = u.pathname || "/v1"
      const probeHosts =
        runningInDocker && (u.hostname === "127.0.0.1" || u.hostname === "localhost")
          ? ["host.docker.internal", u.hostname]
          : [u.hostname]
      for (const h of probeHosts) {
        probePromises.push(
          probeSingleLocalTarget(
            h,
            {
              port,
              defaultSoftware: "openai_compat",
              defaultName: `Local API (${u.hostname}:${port})`,
              provider: "custom_openai",
              checkOllamaTags: true,
              checkLlamaProps: true,
            },
            Math.max(timeoutMs, 2000),
            protocol,
            customPath
          )
        )
      }
    } catch {
      // ignore invalid URL
    }
  }

  const rawResults = (await Promise.all(probePromises)).filter(
    (x): x is Omit<DiscoveredLocalApiServer, "alreadyConnected" | "existingAccountId"> => Boolean(x)
  )

  // Deduplicate equivalent endpoints (prefer `host.docker.internal` inside Docker, otherwise `127.0.0.1`)
  const byEquiv = new Map<string, Omit<DiscoveredLocalApiServer, "alreadyConnected" | "existingAccountId">>()
  const hostPriority = (h: string) => {
    if (runningInDocker) {
      if (h === "host.docker.internal") return 0
      if (h === "127.0.0.1") return 2
      return 1
    }
    if (h === "127.0.0.1") return 0
    return 1
  }

  for (const item of rawResults) {
    const key = localEndpointEquivalenceKey(item.baseUrl) || item.id
    const prev = byEquiv.get(key)
    if (!prev || hostPriority(item.host) < hostPriority(prev.host)) {
      byEquiv.set(key, item)
    } else if (prev && item.models.length > prev.models.length) {
      prev.models = Array.from(new Set([...prev.models, ...item.models]))
      prev.modelCount = prev.models.length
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
    .sort((a, b) => Number(a.alreadyConnected) - Number(b.alreadyConnected) || b.modelCount - a.modelCount || a.port - b.port)

  return {
    runningInDocker,
    scannedHosts: hosts,
    scannedPorts: Array.from(knownPorts).sort((a, b) => a - b),
    servers,
  }
}
