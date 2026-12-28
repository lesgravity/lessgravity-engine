import { extractReadmeSummary, isGenericDescription } from "./github-meta.js"
import type {
  PluginAgentDef,
  PluginCapability,
  PluginDesktopAssetDef,
  PluginDesktopConfig,
  PluginEngineConfig,
  PluginFormat,
  PluginHookDef,
  PluginImportBundle,
  PluginInstallScope,
  PluginManifest,
  PluginMcpServer,
  PluginPermission,
  PluginRouteDef,
  PluginRule,
  PluginRuntimeTarget,
  PluginSettingField,
  PluginSkill,
  PluginUiActionDef,
  PluginUiConfig,
} from "./types.js"

const VALID_RUNTIMES = new Set<PluginRuntimeTarget>(["sandbox", "server", "desktop", "cross-platform"])
const VALID_SCOPES = new Set<PluginInstallScope>(["user", "global"])
const VALID_CAPABILITIES = new Set<PluginCapability>([
  "agent",
  "service",
  "provider",
  "routes",
  "events",
  "desktop",
  "ui",
])
const VALID_PERMISSIONS = new Set<PluginPermission>([
  "sessions:read",
  "sessions:write",
  "messages:send",
  "models:read",
  "providers:intercept",
  "events:subscribe",
  "network:outbound",
  "storage:kv",
  "routes:register",
  "desktop:assets",
])

const LOCAL_ICON_CANDIDATES = [
  "icon.svg",
  "icon.png",
  "logo.svg",
  "logo.png",
  "assets/icon.svg",
  "assets/icon.png",
  "assets/logo.svg",
  "assets/logo.png",
] as const

const SAFE_DATA_IMAGE_RE =
  /^data:image\/(?:png|jpeg|jpg|gif|webp|svg\+xml|x-icon|vnd\.microsoft\.icon)[;,]/i
const MAX_LOCAL_ICON_BYTES = 64 * 1024

function isSafeExternalIconUrl(raw: string): boolean {
  const trimmed = raw.trim()
  if (!trimmed || trimmed.length > MAX_LOCAL_ICON_BYTES * 2) return false
  if (SAFE_DATA_IMAGE_RE.test(trimmed)) return true
  if (/^https:\/\//i.test(trimmed)) {
    try {
      const parsed = new URL(trimmed)
      return parsed.protocol === "https:"
    } catch {
      return false
    }
  }
  return false
}

function localFileToIconDataUrl(relPath: string, content: string): string | null {
  if (!content || Buffer.byteLength(content, "utf8") > MAX_LOCAL_ICON_BYTES) return null
  const trimmed = content.trim()
  if (!trimmed) return null
  if (SAFE_DATA_IMAGE_RE.test(trimmed)) return trimmed

  const lower = relPath.toLowerCase()
  if (lower.endsWith(".svg")) {
    if (!/<svg[\s>]/i.test(trimmed)) return null
    if (/<script\b|javascript:/i.test(trimmed)) return null
    return `data:image/svg+xml;base64,${Buffer.from(trimmed, "utf8").toString("base64")}`
  }
  if (lower.endsWith(".png")) {
    const compact = trimmed.replace(/\s+/g, "")
    if (/^iVBORw0KGgo[A-Za-z0-9+/=]+$/.test(compact)) {
      return `data:image/png;base64,${compact}`
    }
    if (content.startsWith("\x89PNG\r\n\x1a\n")) {
      return `data:image/png;base64,${Buffer.from(content, "latin1").toString("base64")}`
    }
    return null
  }
  return null
}

function resolveLocalIconFromFiles(normFiles: Map<string, string>, manifestIconRaw?: string): string | null {
  const rawIcon = typeof manifestIconRaw === "string" ? manifestIconRaw.trim() : ""
  if (rawIcon && isSafeExternalIconUrl(rawIcon)) {
    return rawIcon
  }

  const lowerMap = new Map<string, { path: string; content: string }>()
  for (const [p, c] of normFiles.entries()) {
    lowerMap.set(p.toLowerCase(), { path: p, content: c })
  }

  if (rawIcon && !/^[a-zA-Z][a-zA-Z0-9+.-]*:/.test(rawIcon) && !rawIcon.includes("\0")) {
    const cleaned = rawIcon.replace(/\\/g, "/").replace(/^(?:\.\/|\/)+/, "").toLowerCase()
    const hit = lowerMap.get(cleaned)
    if (hit) {
      const dataUrl = localFileToIconDataUrl(hit.path, hit.content)
      if (dataUrl) return dataUrl
    }
  }

  for (const candidate of LOCAL_ICON_CANDIDATES) {
    const hit = lowerMap.get(candidate)
    if (!hit) continue
    const dataUrl = localFileToIconDataUrl(hit.path, hit.content)
    if (dataUrl) return dataUrl
  }
  return null
}

/**
 * Sanitizes relative bundle file paths and enforces safe per-file & total bundle size bounds.
 * Rejects path traversal (`..`), absolute paths, and null bytes.
 */
export function sanitizePluginFiles(files?: Record<string, string>): Record<string, string> {
  if (!files || typeof files !== "object") return {}
  const out: Record<string, string> = {}
  let totalBytes = 0
  const MAX_FILE_BYTES = 256 * 1024
  const MAX_TOTAL_BYTES = 2 * 1024 * 1024

  for (const [rawKey, val] of Object.entries(files)) {
    if (typeof val !== "string") continue
    const rawNorm = String(rawKey || "").replace(/\\/g, "/").trim()
    if (!rawNorm || rawNorm.includes("\0") || rawNorm.startsWith("/") || /^[a-zA-Z]:\//.test(rawNorm)) continue
    const clean = rawNorm.replace(/^\.\//, "")
    if (!clean) continue
    const segments = clean.split("/")
    if (segments.some((s) => !s || s === "." || s === "..")) continue
    const bytes = Buffer.byteLength(val, "utf8")
    if (bytes > MAX_FILE_BYTES) continue
    if (totalBytes + bytes > MAX_TOTAL_BYTES) break
    out[clean] = val
    totalBytes += bytes
  }
  return out
}

function normalizeEngineConfig(raw: unknown): PluginEngineConfig | undefined {
  if (!raw || typeof raw !== "object") return undefined
  const obj = raw as Record<string, unknown>
  const entry =
    typeof obj.entry === "string"
      ? obj.entry.replace(/\\/g, "/").replace(/^\.?\//, "").trim()
      : undefined
  const safeEntry =
    entry && !entry.includes("..") && !entry.startsWith("/") ? entry : undefined

  const rawSvc = obj.service && typeof obj.service === "object" ? (obj.service as Record<string, unknown>) : undefined
  const service = rawSvc
    ? {
        autoStart: rawSvc.autoStart !== false,
        restartOnCrash: rawSvc.restartOnCrash !== false,
        maxRestarts:
          typeof rawSvc.maxRestarts === "number" && Number.isFinite(rawSvc.maxRestarts)
            ? Math.max(0, Math.min(20, Math.round(rawSvc.maxRestarts)))
            : 5,
      }
    : undefined

  const events = Array.isArray(obj.events)
    ? obj.events.map((e) => String(e || "").trim()).filter(Boolean)
    : undefined

  const routes: PluginRouteDef[] | undefined = Array.isArray(obj.routes)
    ? (obj.routes as Array<Record<string, unknown>>)
        .map((r) => {
          const method = String(r?.method || "GET").toUpperCase() as PluginRouteDef["method"]
          const rawPath = String(r?.path || "").trim()
          const path = rawPath.startsWith("/") ? rawPath : rawPath ? `/${rawPath}` : ""
          const auth: "public" | "user" | "admin" =
            r?.auth === "public" || r?.auth === "admin" || r?.auth === "user" ? r.auth : "user"
          return {
            method: (["GET", "POST", "PUT", "PATCH", "DELETE", "ALL"].includes(method) ? method : "GET") as PluginRouteDef["method"],
            path,
            auth,
            description: typeof r?.description === "string" ? r.description : undefined,
          }
        })
        .filter((r) => Boolean(r.path))
    : undefined

  const rawPm =
    obj.providerMiddleware && typeof obj.providerMiddleware === "object"
      ? (obj.providerMiddleware as Record<string, unknown>)
      : undefined
  const providerMiddleware = rawPm
    ? {
        providers: Array.isArray(rawPm.providers)
          ? rawPm.providers.map((p) => String(p || "").trim().toLowerCase()).filter(Boolean)
          : ["*"],
        hooks: Array.isArray(rawPm.hooks)
          ? (rawPm.hooks as string[]).filter(
              (h): h is "beforeRequest" | "afterResponse" | "resolveHeaders" =>
                h === "beforeRequest" || h === "afterResponse" || h === "resolveHeaders"
            )
          : (["beforeRequest", "afterResponse"] as Array<"beforeRequest" | "afterResponse" | "resolveHeaders">),
      }
    : undefined

  if (!safeEntry && !service && !(events && events.length) && !(routes && routes.length) && !providerMiddleware) {
    return undefined
  }
  return {
    ...(safeEntry ? { entry: safeEntry } : {}),
    ...(service ? { service } : {}),
    ...(events && events.length ? { events } : {}),
    ...(routes && routes.length ? { routes } : {}),
    ...(providerMiddleware ? { providerMiddleware } : {}),
  }
}

function normalizeDesktopConfig(raw: unknown): PluginDesktopConfig | undefined {
  if (!raw || typeof raw !== "object") return undefined
  const obj = raw as Record<string, unknown>
  const entry =
    typeof obj.entry === "string"
      ? obj.entry.replace(/\\/g, "/").replace(/^\.?\//, "").trim()
      : undefined
  const safeEntry =
    entry && !entry.includes("..") && !entry.startsWith("/") ? entry : undefined
  const assets: PluginDesktopAssetDef[] | undefined = Array.isArray(obj.assets)
    ? (obj.assets as Array<Record<string, unknown>>)
        .map((a, idx): PluginDesktopAssetDef | null => {
          const url = String(a?.url || "").trim()
          if (!/^https?:\/\//i.test(url)) return null
          const rawKind = String(a?.kind || "file")
          const kind: PluginDesktopAssetDef["kind"] =
            rawKind === "vsix" || rawKind === "zip" || rawKind === "binary" ? rawKind : "file"
          return {
            id: slugifyPluginName(String(a?.id || `asset-${idx + 1}`)),
            label: typeof a?.label === "string" ? a.label : undefined,
            kind,
            url,
            filename: typeof a?.filename === "string" ? a.filename : undefined,
            sha256: typeof a?.sha256 === "string" ? a.sha256.trim().toLowerCase() : undefined,
            extract: a?.extract === true || kind === "vsix" || kind === "zip",
          }
        })
        .filter((x): x is PluginDesktopAssetDef => Boolean(x))
    : undefined
  const minClientVersion =
    typeof obj.minClientVersion === "string" ? obj.minClientVersion.trim() : undefined
  if (!safeEntry && !(assets && assets.length) && !minClientVersion) return undefined
  return {
    ...(safeEntry ? { entry: safeEntry } : {}),
    ...(assets && assets.length ? { assets } : {}),
    ...(minClientVersion ? { minClientVersion } : {}),
  }
}

function normalizeUiConfig(raw: unknown): PluginUiConfig | undefined {
  if (!raw || typeof raw !== "object") return undefined
  const obj = raw as Record<string, unknown>
  const actions: PluginUiActionDef[] | undefined = Array.isArray(obj.actions)
    ? (obj.actions as Array<Record<string, unknown>>)
        .map((a): PluginUiActionDef | null => {
          const id = String(a?.id || "").trim()
          const label = String(a?.label || id).trim()
          if (!id) return null
          const variant =
            a?.variant === "primary" || a?.variant === "danger" ? a.variant : "secondary"
          const target = a?.target === "desktop" ? "desktop" : "server"
          return {
            id,
            label,
            description: typeof a?.description === "string" ? a.description : undefined,
            variant,
            target,
          }
        })
        .filter((x): x is PluginUiActionDef => Boolean(x))
    : undefined
  const statusBadge = typeof obj.statusBadge === "string" ? obj.statusBadge.trim() : undefined
  if (!(actions && actions.length) && !statusBadge) return undefined
  return {
    ...(actions && actions.length ? { actions } : {}),
    ...(statusBadge ? { statusBadge } : {}),
  }
}

export function resolvePluginPlatformMeta(input: {
  rawRuntime?: unknown
  rawAllowedScopes?: unknown
  rawCapabilities?: unknown
  rawPermissions?: unknown
  engine?: PluginEngineConfig
  desktop?: PluginDesktopConfig
  ui?: PluginUiConfig
  hasAgentComponents: boolean
}): {
  runtime: PluginRuntimeTarget
  allowedScopes: PluginInstallScope[]
  capabilities: PluginCapability[]
  permissions: PluginPermission[]
} {
  const hasEngine = Boolean(input.engine)
  const hasDesktop = Boolean(input.desktop)

  let runtime: PluginRuntimeTarget = "sandbox"
  if (typeof input.rawRuntime === "string" && VALID_RUNTIMES.has(input.rawRuntime as PluginRuntimeTarget)) {
    runtime = input.rawRuntime as PluginRuntimeTarget
  } else if (hasEngine && hasDesktop) {
    runtime = "cross-platform"
  } else if (hasEngine) {
    runtime = "server"
  } else if (hasDesktop) {
    runtime = "desktop"
  }

  const allowedScopesRaw = Array.isArray(input.rawAllowedScopes)
    ? (input.rawAllowedScopes as string[]).filter((s): s is PluginInstallScope =>
        VALID_SCOPES.has(s as PluginInstallScope)
      )
    : []
  const allowedScopes: PluginInstallScope[] =
    allowedScopesRaw.length > 0 ? Array.from(new Set(allowedScopesRaw)) : ["user", "global"]

  const capSet = new Set<PluginCapability>()
  if (Array.isArray(input.rawCapabilities)) {
    for (const c of input.rawCapabilities) {
      if (VALID_CAPABILITIES.has(c as PluginCapability)) capSet.add(c as PluginCapability)
    }
  }
  if (input.hasAgentComponents) capSet.add("agent")
  if (input.engine?.service || (input.engine?.entry && !input.engine?.providerMiddleware && !input.engine?.routes)) {
    capSet.add("service")
  }
  if (input.engine?.providerMiddleware) capSet.add("provider")
  if (input.engine?.routes && input.engine.routes.length > 0) capSet.add("routes")
  if (input.engine?.events && input.engine.events.length > 0) capSet.add("events")
  if (hasDesktop || runtime === "desktop") capSet.add("desktop")
  if (input.ui) capSet.add("ui")
  if (capSet.size === 0) capSet.add("agent")

  const permSet = new Set<PluginPermission>()
  if (Array.isArray(input.rawPermissions)) {
    for (const p of input.rawPermissions) {
      if (VALID_PERMISSIONS.has(p as PluginPermission)) permSet.add(p as PluginPermission)
    }
  }
  // Auto-ensure minimal matching permissions for declared manifest capabilities
  if (input.engine?.providerMiddleware) permSet.add("providers:intercept")
  if (input.engine?.routes && input.engine.routes.length > 0) permSet.add("routes:register")
  if (input.engine?.events && input.engine.events.length > 0) permSet.add("events:subscribe")
  if (input.desktop?.assets && input.desktop.assets.length > 0) permSet.add("desktop:assets")

  return {
    runtime,
    allowedScopes,
    capabilities: Array.from(capSet),
    permissions: Array.from(permSet),
  }
}

/**
 * Lightweight, zero-dependency YAML frontmatter parser for native plugin `SKILL.md`,
 * `rules/*.md`, and `agents/*.md` files.
 */
export function parseMarkdownFrontmatter(raw: string): {
  frontmatter: Record<string, unknown>
  body: string
} {
  const normalized = String(raw || "").replace(/\r\n/g, "\n")
  if (!normalized.startsWith("---\n")) {
    return { frontmatter: {}, body: normalized.trim() }
  }
  const endIdx = normalized.indexOf("\n---", 4)
  if (endIdx < 0) {
    return { frontmatter: {}, body: normalized.trim() }
  }
  const fmBlock = normalized.slice(4, endIdx)
  const body = normalized.slice(endIdx + 4).replace(/^\s*\n/, "").trim()

  const fm: Record<string, unknown> = {}
  const lines = fmBlock.split("\n")
  let currentListKey: string | null = null
  let blockScalar: { key: string; folded: boolean; indent: number; lines: string[] } | null = null
  let currentMapKey: string | null = null

  const flushBlock = () => {
    if (!blockScalar) return
    const joined = blockScalar.folded
      ? blockScalar.lines
          .map((l) => l.trim())
          .join(" ")
          .replace(/\s+/g, " ")
          .trim()
      : blockScalar.lines.join("\n").trimEnd()
    fm[blockScalar.key] = joined
    blockScalar = null
  }

  const parseScalar = (valRaw: string): unknown => {
    if (valRaw.startsWith("[") && valRaw.endsWith("]")) {
      return valRaw
        .slice(1, -1)
        .split(",")
        .map((s) => s.trim().replace(/^["']|["']$/g, ""))
        .filter(Boolean)
    }
    if (valRaw === "true") return true
    if (valRaw === "false") return false
    if (/^-?\d+(?:\.\d+)?$/.test(valRaw)) return Number(valRaw)
    return valRaw.replace(/^["']|["']$/g, "")
  }

  for (const rawLine of lines) {
    if (blockScalar) {
      const indentMatch = /^(\s*)/.exec(rawLine)
      const indent = indentMatch ? indentMatch[1].length : 0
      if (rawLine.trim() === "") {
        blockScalar.lines.push("")
        continue
      }
      if (blockScalar.indent < 0 && indent > 0) {
        blockScalar.indent = indent
      }
      if (indent >= Math.max(1, blockScalar.indent)) {
        blockScalar.lines.push(rawLine.slice(Math.max(1, blockScalar.indent)))
        continue
      }
      flushBlock()
    }

    const trimmed = rawLine.trim()
    if (!trimmed || trimmed.startsWith("#")) continue
    const leadingSpaces = /^(\s*)/.exec(rawLine)?.[1].length || 0

    if (currentListKey && /^\s*-\s+/.test(rawLine)) {
      const item = rawLine.replace(/^\s*-\s+/, "").trim().replace(/^["']|["']$/g, "")
      const existing = fm[currentListKey]
      if (Array.isArray(existing)) existing.push(item)
      continue
    }

    // Nested map entry under an empty top-level key (e.g. `metadata:\n  author: foo`)
    if ((currentListKey || currentMapKey) && leadingSpaces >= 2 && trimmed.includes(":")) {
      const parentKey: string = currentMapKey || currentListKey!
      if (Array.isArray(fm[parentKey]) && (fm[parentKey] as unknown[]).length === 0) {
        fm[parentKey] = {}
      }
      currentListKey = null
      currentMapKey = parentKey
      const subColon = trimmed.indexOf(":")
      const subKey = trimmed.slice(0, subColon).trim()
      const subVal = trimmed.slice(subColon + 1).trim()
      if (subKey && fm[parentKey] && typeof fm[parentKey] === "object" && !Array.isArray(fm[parentKey])) {
        ;(fm[parentKey] as Record<string, unknown>)[subKey] = parseScalar(subVal)
      }
      continue
    }

    currentListKey = null
    currentMapKey = null
    const colon = trimmed.indexOf(":")
    if (colon <= 0) continue
    const key = trimmed.slice(0, colon).trim()
    const valRaw = trimmed.slice(colon + 1).trim()
    if (!valRaw) {
      fm[key] = []
      currentListKey = key
      continue
    }
    if (/^[|>][+-]?$/.test(valRaw)) {
      blockScalar = { key, folded: valRaw.startsWith(">"), indent: -1, lines: [] }
      continue
    }
    fm[key] = parseScalar(valRaw)
  }
  flushBlock()
  return { frontmatter: fm, body }
}

export function slugifyPluginName(raw: string): string {
  const base = String(raw || "")
    .toLowerCase()
    .replace(/[^a-z0-9_-]+/g, "-")
    .replace(/^-+|-+$/g, "")
    .slice(0, 48)
  return base || `plugin-${Date.now().toString(36)}`
}

function normalizeAuthor(author: unknown): string {
  if (!author) return ""
  if (typeof author === "string") return author.trim()
  if (typeof author === "object" && author !== null) {
    const a = author as { name?: string; email?: string }
    return [a.name, a.email ? `<${a.email}>` : ""].filter(Boolean).join(" ").trim()
  }
  return ""
}

function normalizeSettingFields(raw: unknown): PluginSettingField[] {
  if (!Array.isArray(raw)) return []
  const validTypes = new Set(["string", "secret", "number", "boolean", "select", "textarea", "string_array"])
  const out: PluginSettingField[] = []
  for (const item of raw) {
    if (!item || typeof item !== "object") continue
    const f = item as Record<string, unknown>
    const key = String(f.key || "").trim()
    const label = String(f.label || key).trim()
    const type = String(f.type || "string") as PluginSettingField["type"]
    if (!key || !validTypes.has(type)) continue
    out.push({
      key,
      label,
      type,
      description: typeof f.description === "string" ? f.description : undefined,
      placeholder: typeof f.placeholder === "string" ? f.placeholder : undefined,
      default: f.default as PluginSettingField["default"],
      required: Boolean(f.required),
      min: typeof f.min === "number" ? f.min : undefined,
      max: typeof f.max === "number" ? f.max : undefined,
      step: typeof f.step === "number" ? f.step : undefined,
      options: Array.isArray(f.options)
        ? (f.options as Array<Record<string, unknown>>)
            .map((o) => ({ value: String(o.value ?? ""), label: String(o.label ?? o.value ?? "") }))
            .filter((o) => o.value)
        : undefined,
      section: typeof f.section === "string" ? f.section : undefined,
      scope: f.scope === "user" ? "user" : "install",
    })
  }
  return out
}

export function dedupePluginItemsById<T extends { id: string; content?: string }>(items: T[]): T[] {
  const byId = new Map<string, T>()
  for (const item of items || []) {
    if (!item || !item.id) continue
    const key = String(item.id).toLowerCase()
    const existing = byId.get(key)
    if (!existing) {
      byId.set(key, item)
    } else if ((item.content?.length || 0) > (existing.content?.length || 0)) {
      byId.set(key, item)
    }
  }
  return Array.from(byId.values())
}

export function derivePluginDescription(params: {
  manifestDescription?: string | null
  name?: string
  slug?: string
  readmeContent?: string | null
  skills?: Array<{ id?: string; name?: string; description?: string }>
  rules?: Array<{ title?: string; content?: string }>
}): string {
  const direct = String(params.manifestDescription || "").trim()
  if (direct && !isGenericDescription(direct)) {
    return direct
  }

  const fromReadme = extractReadmeSummary(params.readmeContent || "")
  if (fromReadme && !isGenericDescription(fromReadme)) {
    return fromReadme
  }

  const skills = params.skills || []
  const normName = String(params.name || "").trim().toLowerCase()
  const normSlug = String(params.slug || "").trim().toLowerCase()
  const primarySkill =
    skills.find((s) => {
      const sn = String(s.name || "").trim().toLowerCase()
      const si = String(s.id || "").trim().toLowerCase()
      return Boolean(s.description?.trim()) && (sn === normName || si === normSlug || sn === normSlug)
    }) || skills.find((s) => Boolean(s.description?.trim()))

  if (primarySkill?.description?.trim()) {
    const d = primarySkill.description.trim()
    return d.length > 260 ? `${d.slice(0, 257).trimEnd()}...` : d
  }

  const rules = params.rules || []
  for (const r of rules) {
    const fromRule = extractReadmeSummary(r.content || "")
    if (fromRule) return fromRule
    if (r.title?.trim()) return r.title.trim()
  }

  if (skills.length > 0) {
    const names = skills
      .map((s) => s.name || s.id || "")
      .filter(Boolean)
      .slice(0, 4)
      .join(", ")
    if (names) {
      return `Скиллы: ${names}${skills.length > 4 ? ` и ещё ${skills.length - 4}` : ""}`
    }
  }
  return ""
}

export function buildDefaultSettingsValues(
  schema: PluginSettingField[],
  existing?: Record<string, unknown>
): Record<string, unknown> {
  const out: Record<string, unknown> = { ...(existing || {}) }
  for (const field of schema) {
    if (out[field.key] === undefined && field.default !== undefined) {
      out[field.key] = field.default
    }
  }
  return out
}

/**
 * Parses a native Lessgravity plugin directory/file map:
 *  - `lessgravity-plugin.json` (or fallback `plugin.json` / `package.json`)
 *  - Native Vanilla components: `skills/<name>/SKILL.md`, `rules/*.md`, `agents/*.md`,
 *    `.mcp.json` / `mcp.json`, `hooks/hooks.json`, `engine`, `desktop`, `ui`, `settingsSchema`
 */
export function parsePluginFiles(
  files: Record<string, string>,
  fallbackName?: string
): {
  slug: string
  name: string
  version: string
  description: string
  author: string
  iconUrl: string | null
  manifestHasExplicitName: boolean
  manifestHasExplicitVersion: boolean
  manifestDescription: string
  manifestAuthor: string
  readmeSummary: string
  format: PluginFormat
  runtime: PluginRuntimeTarget
  allowedScopes: PluginInstallScope[]
  capabilities: PluginCapability[]
  permissions: PluginPermission[]
  manifest: PluginManifest
  skills: PluginSkill[]
  rules: PluginRule[]
  agents: PluginAgentDef[]
  mcpServers: PluginMcpServer[]
  hooks: PluginHookDef[]
  settingsSchema: PluginSettingField[]
  files: Record<string, string>
} {
  // Normalize & sanitize all keys to safe relative forward-slash paths
  const cleanFiles = sanitizePluginFiles(files)
  const normFiles = new Map<string, string>(Object.entries(cleanFiles))

  const format: PluginFormat = "lessgravity"
  let rawManifest: Record<string, unknown> = {}
  let pkgManifest: Record<string, unknown> = {}

  const explicitLgManifestRaw = normFiles.get("lessgravity-plugin.json")
  const genericPluginManifestRaw = normFiles.get("plugin.json")
  const packageJsonRaw = normFiles.get("package.json")

  if (packageJsonRaw) {
    try {
      const parsedPkg = JSON.parse(packageJsonRaw)
      if (parsedPkg && typeof parsedPkg === "object" && !Array.isArray(parsedPkg)) {
        pkgManifest = parsedPkg as Record<string, unknown>
      }
    } catch {
      pkgManifest = {}
    }
  }

  if (explicitLgManifestRaw) {
    try {
      const parsed = JSON.parse(explicitLgManifestRaw)
      rawManifest = parsed && typeof parsed === "object" && !Array.isArray(parsed)
        ? (parsed as Record<string, unknown>)
        : {}
    } catch {
      rawManifest = {}
    }
  } else if (genericPluginManifestRaw) {
    try {
      const parsed = JSON.parse(genericPluginManifestRaw)
      rawManifest = parsed && typeof parsed === "object" && !Array.isArray(parsed)
        ? (parsed as Record<string, unknown>)
        : {}
    } catch {
      rawManifest = {}
    }
  } else if (packageJsonRaw) {
    rawManifest = pkgManifest
  }

  const skills: PluginSkill[] = []
  const rules: PluginRule[] = []
  const agents: PluginAgentDef[] = []
  const mcpServers: PluginMcpServer[] = []
  const hooks: PluginHookDef[] = []

  // 1. Parse native Vanilla skills/*/SKILL.md (and root SKILL.md), agents/*.md, rules/*.md
  for (const [path, content] of normFiles.entries()) {
    if (/(^|\/)SKILL\.md$/i.test(path)) {
      const { frontmatter, body } = parseMarkdownFrontmatter(content)
      const dirPart = path.includes("/") ? path.split("/").slice(-2, -1)[0] : ""
      const skillName = String(frontmatter.name || dirPart || fallbackName || "skill").trim()
      const desc =
        String(frontmatter.description || "").trim() ||
        body.split("\n").find((l) => l.trim() && !l.startsWith("#"))?.slice(0, 180) ||
        skillName
      const allowedTools = Array.isArray(frontmatter["allowed-tools"])
        ? (frontmatter["allowed-tools"] as string[])
        : typeof frontmatter["allowed-tools"] === "string"
          ? String(frontmatter["allowed-tools"])
              .split(",")
              .map((s) => s.trim())
              .filter(Boolean)
          : undefined
      skills.push({
        id: slugifyPluginName(skillName),
        name: skillName,
        description: desc,
        content: body || content,
        command: typeof frontmatter.command === "string" ? frontmatter.command : undefined,
        tags: Array.isArray(frontmatter.tags) ? (frontmatter.tags as string[]) : undefined,
        allowedTools,
        sourcePath: path,
        enabled: true,
      })
    } else if (/^agents\/[^/]+\.md$/i.test(path)) {
      const { frontmatter, body } = parseMarkdownFrontmatter(content)
      const baseName = path.replace(/^agents\//i, "").replace(/\.md$/i, "")
      const name = String(frontmatter.name || baseName).trim()
      agents.push({
        id: slugifyPluginName(name),
        name,
        description: String(frontmatter.description || `Agent ${name}`).trim(),
        systemPrompt: body || content,
        model: typeof frontmatter.model === "string" ? frontmatter.model : undefined,
        tools: Array.isArray(frontmatter.tools) ? (frontmatter.tools as string[]) : undefined,
      })
    } else if (/^rules\/[^/]+\.md$/i.test(path)) {
      const { frontmatter, body } = parseMarkdownFrontmatter(content)
      const title = String(frontmatter.title || path.replace(/^rules\//i, "").replace(/\.md$/i, "")).trim()
      rules.push({
        id: slugifyPluginName(title),
        title,
        content: body || content,
        globs: Array.isArray(frontmatter.globs) ? (frontmatter.globs as string[]) : undefined,
        alwaysApply: frontmatter.alwaysApply !== false,
      })
    }
  }

  // 2. Parse .mcp.json / mcp.json (if declared in native plugin)
  const mcpRaw = normFiles.get(".mcp.json") || normFiles.get("mcp.json")
  if (mcpRaw) {
    try {
      const parsed = JSON.parse(mcpRaw) as { mcpServers?: Record<string, Record<string, unknown>> }
      const map = parsed.mcpServers || (parsed as Record<string, Record<string, unknown>>)
      if (map && typeof map === "object") {
        for (const [srvName, cfg] of Object.entries(map)) {
          if (!cfg || typeof cfg !== "object") continue
          mcpServers.push({
            name: srvName,
            target: cfg.target === "pc" ? "pc" : cfg.target === "server" ? "server" : undefined,
            command: typeof cfg.command === "string" ? cfg.command : undefined,
            args: Array.isArray(cfg.args) ? cfg.args.map(String) : undefined,
            url: typeof cfg.url === "string" ? cfg.url : undefined,
            env: cfg.env && typeof cfg.env === "object" ? (cfg.env as Record<string, string>) : undefined,
            headers:
              cfg.headers && typeof cfg.headers === "object" ? (cfg.headers as Record<string, string>) : undefined,
          })
        }
      }
    } catch {
      // ignore malformed .mcp.json
    }
  }

  // 3. Parse hooks/hooks.json (if declared in native plugin)
  const hooksRaw = normFiles.get("hooks/hooks.json")
  if (hooksRaw) {
    try {
      const parsed = JSON.parse(hooksRaw) as { hooks?: Record<string, unknown[]> }
      const map = parsed.hooks || (parsed as Record<string, unknown[]>)
      if (map && typeof map === "object") {
        for (const [evName, entries] of Object.entries(map)) {
          if (!Array.isArray(entries)) continue
          for (const item of entries) {
            if (!item || typeof item !== "object") continue
            const h = item as Record<string, unknown>
            const innerHooks = Array.isArray(h.hooks) ? (h.hooks as Array<Record<string, unknown>>) : [h]
            for (const ih of innerHooks) {
              hooks.push({
                event: evName,
                matcher: typeof h.matcher === "string" ? h.matcher : undefined,
                command: typeof ih.command === "string" ? ih.command : undefined,
                description: typeof ih.description === "string" ? ih.description : undefined,
              })
            }
          }
        }
      }
    } catch {
      // ignore malformed hooks.json
    }
  }

  // 4. Merge manifest-declared inline skills / rules / settingsSchema
  const settingsSchema = normalizeSettingFields(rawManifest.settingsSchema)
  if (Array.isArray(rawManifest.skills)) {
    for (const s of rawManifest.skills as Array<Record<string, unknown>>) {
      if (!s?.name) continue
      const sid = slugifyPluginName(String(s.id || s.name))
      if (!skills.some((x) => x.id === sid)) {
        skills.push({
          id: sid,
          name: String(s.name),
          description: String(s.description || s.name),
          content: String(s.content || ""),
          command: typeof s.command === "string" ? s.command : undefined,
          tags: Array.isArray(s.tags) ? s.tags.map(String) : undefined,
          enabled: s.enabled !== false,
        })
      }
    }
  }
  if (Array.isArray(rawManifest.rules)) {
    for (const r of rawManifest.rules as Array<Record<string, unknown>>) {
      if (!r?.content) continue
      rules.push({
        id: slugifyPluginName(String(r.id || r.title || `rule-${rules.length + 1}`)),
        title: String(r.title || `Rule ${rules.length + 1}`),
        content: String(r.content),
        alwaysApply: r.alwaysApply !== false,
      })
    }
  }

  const uniqueSkills = dedupePluginItemsById(skills)
  const uniqueRules = dedupePluginItemsById(rules)
  const uniqueAgents = dedupePluginItemsById(agents)

  const manifestName = String(rawManifest.name || "").trim()
  const manifestHasExplicitName = Boolean(manifestName)
  const name =
    manifestName ||
    (uniqueSkills.length === 1 ? uniqueSkills[0].name : "") ||
    fallbackName ||
    "Untitled Plugin"

  const manifestVersion = String(rawManifest.version ?? "").trim()
  const pkgVersion = String(pkgManifest.version ?? "").trim()
  const manifestHasExplicitVersion = Boolean(manifestVersion || pkgVersion)
  const version = manifestVersion || pkgVersion || "1.0"

  const manifestAuthor = normalizeAuthor(rawManifest.author)
  const author = manifestAuthor || normalizeAuthor(pkgManifest.author)
  const slug = slugifyPluginName(String(rawManifest.id || rawManifest.slug || name))

  let readmeContent: string | null = null
  for (const [relPath, content] of normFiles.entries()) {
    if (/^readme\.md$/i.test(relPath)) {
      readmeContent = content
      break
    }
  }
  const manifestDescription = String(rawManifest.description || "").trim()
  const readmeSummary = extractReadmeSummary(readmeContent || "")
  const description = derivePluginDescription({
    manifestDescription,
    name,
    slug,
    readmeContent,
    skills: uniqueSkills,
    rules: uniqueRules,
  })

  const rawManifestIcon =
    typeof rawManifest.icon === "string"
      ? rawManifest.icon.trim()
      : typeof rawManifest.iconUrl === "string"
        ? rawManifest.iconUrl.trim()
        : undefined
  const iconUrl = resolveLocalIconFromFiles(normFiles, rawManifestIcon)

  const engineCfg = normalizeEngineConfig(rawManifest.engine)
  const desktopCfg = normalizeDesktopConfig(rawManifest.desktop)
  const uiCfg = normalizeUiConfig(rawManifest.ui)
  const hasAgentComponents =
    uniqueSkills.length > 0 ||
    uniqueRules.length > 0 ||
    uniqueAgents.length > 0 ||
    mcpServers.length > 0 ||
    hooks.length > 0
  const platformMeta = resolvePluginPlatformMeta({
    rawRuntime: rawManifest.runtime,
    rawAllowedScopes: rawManifest.allowedScopes,
    rawCapabilities: rawManifest.capabilities,
    rawPermissions: rawManifest.permissions,
    engine: engineCfg,
    desktop: desktopCfg,
    ui: uiCfg,
    hasAgentComponents,
  })

  const manifest: PluginManifest = {
    id: slug,
    name,
    version,
    description,
    author,
    homepage: typeof rawManifest.homepage === "string" ? rawManifest.homepage : undefined,
    repository: typeof rawManifest.repository === "string" ? rawManifest.repository : undefined,
    license: typeof rawManifest.license === "string" ? rawManifest.license : undefined,
    keywords: Array.isArray(rawManifest.keywords) ? rawManifest.keywords.map(String) : undefined,
    icon: iconUrl || undefined,
    runtime: platformMeta.runtime,
    allowedScopes: platformMeta.allowedScopes,
    capabilities: platformMeta.capabilities,
    permissions: platformMeta.permissions,
    ...(engineCfg ? { engine: engineCfg } : {}),
    ...(desktopCfg ? { desktop: desktopCfg } : {}),
    ...(uiCfg ? { ui: uiCfg } : {}),
    minEngineVersion: typeof rawManifest.minEngineVersion === "string" ? rawManifest.minEngineVersion : undefined,
    minClientVersion: typeof rawManifest.minClientVersion === "string" ? rawManifest.minClientVersion : undefined,
    ...(rawManifest.required === true ? { required: true } : {}),
    ...(typeof rawManifest.riskWarning === "string" && rawManifest.riskWarning.trim()
      ? { riskWarning: rawManifest.riskWarning.trim().slice(0, 600) }
      : {}),
    settingsSchema,
  }

  return {
    slug,
    name,
    version,
    description,
    author,
    iconUrl,
    manifestHasExplicitName,
    manifestHasExplicitVersion,
    manifestDescription,
    manifestAuthor,
    readmeSummary,
    format,
    runtime: platformMeta.runtime,
    allowedScopes: platformMeta.allowedScopes,
    capabilities: platformMeta.capabilities,
    permissions: platformMeta.permissions,
    manifest,
    skills: uniqueSkills,
    rules: uniqueRules,
    agents: uniqueAgents,
    mcpServers,
    hooks,
    settingsSchema,
    files: cleanFiles,
  }
}

export function normalizePluginImportBundle(bundle: PluginImportBundle) {
  if (bundle.files && Object.keys(bundle.files).length > 0) {
    const parsed = parsePluginFiles(bundle.files, bundle.name)
    const schema = bundle.settingsSchema?.length ? normalizeSettingFields(bundle.settingsSchema) : parsed.settingsSchema
    const mergedManifest: PluginManifest = { ...parsed.manifest, ...(bundle.manifest || {}) }
    const engineCfg = normalizeEngineConfig(mergedManifest.engine)
    const desktopCfg = normalizeDesktopConfig(mergedManifest.desktop)
    const uiCfg = normalizeUiConfig(mergedManifest.ui)
    const hasAgentComponents =
      parsed.skills.length > 0 ||
      parsed.rules.length > 0 ||
      parsed.agents.length > 0 ||
      parsed.mcpServers.length > 0 ||
      parsed.hooks.length > 0
    const platformMeta = resolvePluginPlatformMeta({
      rawRuntime: bundle.runtime ?? mergedManifest.runtime ?? parsed.runtime,
      rawAllowedScopes: bundle.allowedScopes ?? mergedManifest.allowedScopes ?? parsed.allowedScopes,
      rawCapabilities: bundle.capabilities ?? mergedManifest.capabilities ?? parsed.capabilities,
      rawPermissions: bundle.permissions ?? mergedManifest.permissions ?? parsed.permissions,
      engine: engineCfg,
      desktop: desktopCfg,
      ui: uiCfg,
      hasAgentComponents,
    })

    // Precedence: explicit manifest fields win over raw repo/folder fallback values
    const resolvedName = parsed.manifestHasExplicitName
      ? parsed.name
      : bundle.name?.trim() || parsed.name
    const resolvedVersion = parsed.manifestHasExplicitVersion
      ? parsed.version
      : bundle.version?.trim() || parsed.version
    const resolvedDescription =
      (parsed.manifestDescription && !isGenericDescription(parsed.manifestDescription)
        ? parsed.manifestDescription
        : "") ||
      (bundle.description?.trim() && !isGenericDescription(bundle.description)
        ? bundle.description.trim()
        : "") ||
      (parsed.readmeSummary && !isGenericDescription(parsed.readmeSummary)
        ? parsed.readmeSummary
        : "") ||
      parsed.description
    const resolvedAuthor = parsed.manifestAuthor || bundle.author?.trim() || parsed.author
    const resolvedIconUrl =
      (typeof bundle.iconUrl === "string" && isSafeExternalIconUrl(bundle.iconUrl)
        ? bundle.iconUrl.trim()
        : null) ||
      parsed.iconUrl ||
      (typeof mergedManifest.icon === "string" && isSafeExternalIconUrl(mergedManifest.icon)
        ? mergedManifest.icon.trim()
        : null) ||
      null

    return {
      slug: slugifyPluginName(bundle.slug || parsed.slug),
      name: resolvedName,
      version: resolvedVersion,
      description: resolvedDescription,
      author: resolvedAuthor,
      iconUrl: resolvedIconUrl,
      format: "lessgravity" as PluginFormat,
      runtime: platformMeta.runtime,
      allowedScopes: platformMeta.allowedScopes,
      capabilities: platformMeta.capabilities,
      permissions: platformMeta.permissions,
      manifest: {
        ...mergedManifest,
        name: resolvedName,
        version: resolvedVersion,
        description: resolvedDescription,
        author: resolvedAuthor,
        icon: resolvedIconUrl || undefined,
        runtime: platformMeta.runtime,
        allowedScopes: platformMeta.allowedScopes,
        capabilities: platformMeta.capabilities,
        permissions: platformMeta.permissions,
        ...(engineCfg ? { engine: engineCfg } : {}),
        ...(desktopCfg ? { desktop: desktopCfg } : {}),
        ...(uiCfg ? { ui: uiCfg } : {}),
      },
      skills: parsed.skills,
      rules: parsed.rules,
      agents: parsed.agents,
      mcpServers: parsed.mcpServers,
      hooks: parsed.hooks,
      settingsSchema: schema,
      settingsValues: buildDefaultSettingsValues(schema, bundle.settingsValues),
      files: parsed.files,
    }
  }

  const name = (bundle.name || bundle.manifest?.name || "Custom Plugin").trim()
  const slug = slugifyPluginName(bundle.slug || bundle.manifest?.id || name)
  const schema = normalizeSettingFields(bundle.settingsSchema || bundle.manifest?.settingsSchema || [])
  const skills: PluginSkill[] = (bundle.skills || []).map((s, idx) => ({
    id: slugifyPluginName(s.id || s.name || `skill-${idx + 1}`),
    name: String(s.name || `Skill ${idx + 1}`).trim(),
    description: String(s.description || "").trim(),
    content: String(s.content || ""),
    command: s.command,
    tags: s.tags,
    allowedTools: s.allowedTools,
    sourcePath: s.sourcePath,
    enabled: s.enabled !== false,
  }))
  const rules: PluginRule[] = (bundle.rules || []).map((r, idx) => ({
    id: slugifyPluginName(r.id || r.title || `rule-${idx + 1}`),
    title: String(r.title || `Rule ${idx + 1}`).trim(),
    content: String(r.content || ""),
    globs: r.globs,
    alwaysApply: r.alwaysApply !== false,
  }))
  const agents: PluginAgentDef[] = (bundle.agents || []).map((a, idx) => ({
    id: slugifyPluginName(a.id || a.name || `agent-${idx + 1}`),
    name: String(a.name || `Agent ${idx + 1}`).trim(),
    description: String(a.description || ""),
    systemPrompt: String(a.systemPrompt || ""),
    model: a.model,
    tools: a.tools,
  }))

  const engineCfg = normalizeEngineConfig(bundle.manifest?.engine)
  const desktopCfg = normalizeDesktopConfig(bundle.manifest?.desktop)
  const uiCfg = normalizeUiConfig(bundle.manifest?.ui)
  const hasAgentComponents =
    skills.length > 0 ||
    rules.length > 0 ||
    agents.length > 0 ||
    (bundle.mcpServers?.length || 0) > 0 ||
    (bundle.hooks?.length || 0) > 0
  const platformMeta = resolvePluginPlatformMeta({
    rawRuntime: bundle.runtime ?? bundle.manifest?.runtime,
    rawAllowedScopes: bundle.allowedScopes ?? bundle.manifest?.allowedScopes,
    rawCapabilities: bundle.capabilities ?? bundle.manifest?.capabilities,
    rawPermissions: bundle.permissions ?? bundle.manifest?.permissions,
    engine: engineCfg,
    desktop: desktopCfg,
    ui: uiCfg,
    hasAgentComponents,
  })

  const dedupedSkills = dedupePluginItemsById(skills)
  const dedupedRules = dedupePluginItemsById(rules)
  const dedupedAgents = dedupePluginItemsById(agents)
  const resolvedDescription = derivePluginDescription({
    manifestDescription: bundle.description || bundle.manifest?.description || "",
    name,
    slug,
    skills: dedupedSkills,
    rules: dedupedRules,
  })
  const resolvedIconUrl =
    (typeof bundle.iconUrl === "string" && isSafeExternalIconUrl(bundle.iconUrl)
      ? bundle.iconUrl.trim()
      : null) ||
    (typeof bundle.manifest?.icon === "string" && isSafeExternalIconUrl(bundle.manifest.icon)
      ? bundle.manifest.icon.trim()
      : null) ||
    null

  const manifest: PluginManifest = {
    id: slug,
    name,
    version: bundle.version || bundle.manifest?.version || "1.0",
    description: resolvedDescription,
    author: bundle.author || normalizeAuthor(bundle.manifest?.author),
    homepage: bundle.manifest?.homepage,
    repository: bundle.manifest?.repository,
    keywords: bundle.manifest?.keywords,
    icon: resolvedIconUrl || undefined,
    runtime: platformMeta.runtime,
    allowedScopes: platformMeta.allowedScopes,
    capabilities: platformMeta.capabilities,
    permissions: platformMeta.permissions,
    ...(engineCfg ? { engine: engineCfg } : {}),
    ...(desktopCfg ? { desktop: desktopCfg } : {}),
    ...(uiCfg ? { ui: uiCfg } : {}),
    minEngineVersion: bundle.manifest?.minEngineVersion,
    minClientVersion: bundle.manifest?.minClientVersion,
    settingsSchema: schema,
  }

  return {
    slug,
    name,
    version: manifest.version,
    description: manifest.description,
    author: typeof manifest.author === "string" ? manifest.author : normalizeAuthor(manifest.author),
    iconUrl: resolvedIconUrl,
    format: "lessgravity" as PluginFormat,
    runtime: platformMeta.runtime,
    allowedScopes: platformMeta.allowedScopes,
    capabilities: platformMeta.capabilities,
    permissions: platformMeta.permissions,
    manifest,
    skills: dedupedSkills,
    rules: dedupedRules,
    agents: dedupedAgents,
    mcpServers: bundle.mcpServers || [],
    hooks: bundle.hooks || [],
    settingsSchema: schema,
    settingsValues: buildDefaultSettingsValues(schema, bundle.settingsValues),
    files: {},
  }
}
