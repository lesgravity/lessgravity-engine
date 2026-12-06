import type {
  PluginAgentDef,
  PluginFormat,
  PluginHookDef,
  PluginImportBundle,
  PluginManifest,
  PluginMcpServer,
  PluginRule,
  PluginSettingField,
  PluginSkill,
} from "./types.js"

/**
 * Lightweight, zero-dependency YAML frontmatter parser for Claude Code `SKILL.md`,
 * `commands/*.md`, and `agents/*.md` files.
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
 * Parses a directory/file map from EITHER:
 *  - Claude Code plugin layout (`.claude-plugin/plugin.json`, `skills/<name>/SKILL.md`, `commands/*.md`, `agents/*.md`, `.mcp.json`, `hooks/hooks.json`, `CLAUDE.md`)
 *  - Lessgravity native plugin layout (`lessgravity-plugin.json`, `skills/*`, `rules/*`)
 *  - A single standalone `SKILL.md` file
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
  format: PluginFormat
  manifest: PluginManifest
  skills: PluginSkill[]
  rules: PluginRule[]
  agents: PluginAgentDef[]
  mcpServers: PluginMcpServer[]
  hooks: PluginHookDef[]
  settingsSchema: PluginSettingField[]
} {
  // Normalize all keys to forward-slash relative paths without leading "./"
  const normFiles = new Map<string, string>()
  for (const [k, v] of Object.entries(files || {})) {
    const clean = k.replace(/\\/g, "/").replace(/^\.?\//, "")
    if (clean && typeof v === "string") normFiles.set(clean, v)
  }

  let format: PluginFormat = "lessgravity"
  let rawManifest: Record<string, unknown> = {}

  const lgManifestRaw = normFiles.get("lessgravity-plugin.json") || normFiles.get("plugin.json")
  const claudeManifestRaw = normFiles.get(".claude-plugin/plugin.json")
  if (lgManifestRaw) {
    format = "lessgravity"
    try {
      rawManifest = JSON.parse(lgManifestRaw) as Record<string, unknown>
    } catch {
      rawManifest = {}
    }
  } else if (claudeManifestRaw) {
    format = "claude-code"
    try {
      rawManifest = JSON.parse(claudeManifestRaw) as Record<string, unknown>
    } catch {
      rawManifest = {}
    }
  } else {
    // Auto-detect Claude Code if SKILL.md / commands / .mcp.json / CLAUDE.md present
    for (const key of normFiles.keys()) {
      if (
        /(^|\/)SKILL\.md$/i.test(key) ||
        key.startsWith("commands/") ||
        key === ".mcp.json" ||
        key === "CLAUDE.md"
      ) {
        format = "claude-code"
        break
      }
    }
  }

  const skills: PluginSkill[] = []
  const rules: PluginRule[] = []
  const agents: PluginAgentDef[] = []
  const mcpServers: PluginMcpServer[] = []
  const hooks: PluginHookDef[] = []

  // 1. Parse skills/*/SKILL.md (and root SKILL.md) + Claude Code commands/*.md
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
    } else if (/^commands\/[^/]+\.md$/i.test(path)) {
      const { frontmatter, body } = parseMarkdownFrontmatter(content)
      const baseName = path.replace(/^commands\//i, "").replace(/\.md$/i, "")
      const name = String(frontmatter.name || baseName).trim()
      skills.push({
        id: slugifyPluginName(`cmd-${name}`),
        name,
        description: String(frontmatter.description || `Claude command /${baseName}`).trim(),
        content: body || content,
        command: `/${baseName}`,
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
    } else if (/^rules\/[^/]+\.md$/i.test(path) || path === "CLAUDE.md" || path === "AGENTS.md") {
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

  // 2. Parse .mcp.json (Claude Code & standard MCP config)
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

  // 3. Parse hooks/hooks.json (Claude Code hooks format)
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

  const name =
    String(rawManifest.name || "").trim() ||
    (uniqueSkills.length === 1 ? uniqueSkills[0].name : "") ||
    fallbackName ||
    "Untitled Plugin"
  const version = String(rawManifest.version || "1.0").trim()
  const description =
    String(rawManifest.description || "").trim() ||
    (uniqueSkills.length === 1 ? uniqueSkills[0].description : "") ||
    `${format === "claude-code" ? "Claude Code" : "Lessgravity"} plugin (${uniqueSkills.length} skills)`
  const author = normalizeAuthor(rawManifest.author)
  const slug = slugifyPluginName(String(rawManifest.id || rawManifest.slug || name))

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
    icon: typeof rawManifest.icon === "string" ? rawManifest.icon : undefined,
    settingsSchema,
    ...(format === "claude-code" ? { claudeMetadata: rawManifest } : {}),
  }

  return {
    slug,
    name,
    version,
    description,
    author,
    format,
    manifest,
    skills: uniqueSkills,
    rules: uniqueRules,
    agents: uniqueAgents,
    mcpServers,
    hooks,
    settingsSchema,
  }
}

export function normalizePluginImportBundle(bundle: PluginImportBundle) {
  if (bundle.files && Object.keys(bundle.files).length > 0) {
    const parsed = parsePluginFiles(bundle.files, bundle.name)
    const schema = bundle.settingsSchema?.length ? bundle.settingsSchema : parsed.settingsSchema
    return {
      slug: slugifyPluginName(bundle.slug || parsed.slug),
      name: bundle.name?.trim() || parsed.name,
      version: bundle.version?.trim() || parsed.version,
      description: bundle.description?.trim() || parsed.description,
      author: bundle.author?.trim() || parsed.author,
      format: bundle.format || parsed.format,
      manifest: { ...parsed.manifest, ...(bundle.manifest || {}) },
      skills: parsed.skills,
      rules: parsed.rules,
      agents: parsed.agents,
      mcpServers: parsed.mcpServers,
      hooks: parsed.hooks,
      settingsSchema: schema,
      settingsValues: buildDefaultSettingsValues(schema, bundle.settingsValues),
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

  const manifest: PluginManifest = {
    id: slug,
    name,
    version: bundle.version || bundle.manifest?.version || "1.0",
    description: bundle.description || bundle.manifest?.description || "",
    author: bundle.author || normalizeAuthor(bundle.manifest?.author),
    homepage: bundle.manifest?.homepage,
    repository: bundle.manifest?.repository,
    keywords: bundle.manifest?.keywords,
    icon: bundle.manifest?.icon,
    settingsSchema: schema,
  }

  return {
    slug,
    name,
    version: manifest.version,
    description: manifest.description,
    author: typeof manifest.author === "string" ? manifest.author : normalizeAuthor(manifest.author),
    format: bundle.format || "lessgravity",
    manifest,
    skills: dedupePluginItemsById(skills),
    rules: dedupePluginItemsById(rules),
    agents: dedupePluginItemsById(agents),
    mcpServers: bundle.mcpServers || [],
    hooks: bundle.hooks || [],
    settingsSchema: schema,
    settingsValues: buildDefaultSettingsValues(schema, bundle.settingsValues),
  }
}
