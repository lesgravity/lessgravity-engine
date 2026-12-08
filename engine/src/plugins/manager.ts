import type { EngineDatabase } from "../db/database.js"
import type { EventBus } from "../events/bus.js"
import type { AuthContext } from "../security/auth.js"
import { generateId } from "../security/crypto.js"
import {
  buildDefaultSettingsValues,
  dedupePluginItemsById,
  derivePluginDescription,
  isGenericPluginDescription,
  normalizePluginImportBundle,
  resolvePluginPlatformMeta,
  sanitizePluginFiles,
  slugifyPluginName,
} from "./parser.js"
import type { PluginRuntimeHost } from "./runtime-host.js"
import type {
  InstalledPlugin,
  PluginAgentDef,
  PluginCapability,
  PluginFormat,
  PluginHookDef,
  PluginImportBundle,
  PluginInstallScope,
  PluginManifest,
  PluginMcpServer,
  PluginPermission,
  PluginRule,
  PluginRuntimeTarget,
  PluginSettingField,
  PluginSkill,
  PluginSource,
  PluginUpdateMeta,
} from "./types.js"

function compareLooseVersions(a: string, b: string): number {
  const pa = String(a || "0")
    .trim()
    .replace(/^v/i, "")
    .split(/[.-]/)
    .map((s) => (/^\d+$/.test(s) ? Number(s) : s))
  const pb = String(b || "0")
    .trim()
    .replace(/^v/i, "")
    .split(/[.-]/)
    .map((s) => (/^\d+$/.test(s) ? Number(s) : s))
  const len = Math.max(pa.length, pb.length)
  for (let i = 0; i < len; i++) {
    const va = pa[i] ?? 0
    const vb = pb[i] ?? 0
    if (typeof va === "number" && typeof vb === "number") {
      if (va !== vb) return va > vb ? 1 : -1
    } else {
      const cmp = String(va).localeCompare(String(vb))
      if (cmp !== 0) return cmp > 0 ? 1 : -1
    }
  }
  return 0
}

export function parseGitHubRepoSpec(raw: string): { owner: string; repo: string } | null {
  const m = /(?:github\.com\/)?([a-zA-Z0-9_.-]+)\/([a-zA-Z0-9_.-]+?)(?:\.git)?(?:\/|$)/i.exec(
    String(raw || "").trim()
  )
  if (!m) return null
  return { owner: m[1], repo: m[2] }
}

function matchSimpleGlob(filePath: string, pattern: string): boolean {
  const norm = String(pattern || "").replace(/\\/g, "/").replace(/^\.?\//, "")
  if (!norm) return false
  let rx = "^"
  for (let i = 0; i < norm.length; i++) {
    const ch = norm[i]
    if (ch === "*" && norm[i + 1] === "*") {
      if (norm[i + 2] === "/") {
        rx += "(?:.*/)?"
        i += 2
      } else {
        rx += ".*"
        i += 1
      }
    } else if (ch === "*") {
      rx += "[^/]*"
    } else if (ch === "?") {
      rx += "[^/]"
    } else if (/[.+^$|()[\]{}\\]/.test(ch)) {
      rx += `\\${ch}`
    } else {
      rx += ch
    }
  }
  rx += "$"
  try {
    const re = new RegExp(rx, "i")
    return re.test(filePath) || (!norm.includes("/") && re.test(filePath.split("/").pop() || filePath))
  } catch {
    return false
  }
}

const BUILTIN_STARTER_PLUGINS: Array<PluginImportBundle & { slug: string; source: PluginSource }> = [
  {
    slug: "code-quality-guard",
    name: "Code Quality Guard",
    version: "2.0",
    description: "Универсальные инженерные правила: чистая архитектура, строгие проверки типов и ревью перед завершением задачи.",
    author: "Lessgravity",
    format: "lessgravity",
    source: "builtin",
    enabled: true,
    isShared: true,
    settingsSchema: [
      {
        key: "strictTypecheck",
        label: "Требовать проверку типов перед завершением",
        type: "boolean",
        default: true,
        description: "Напоминать агенту запускать typecheck/linter после правок кода.",
        section: "Проверки",
      },
      {
        key: "reviewDepth",
        label: "Глубина самопроверки",
        type: "select",
        default: "standard",
        options: [
          { value: "light", label: "Лёгкая (быстро)" },
          { value: "standard", label: "Стандартная" },
          { value: "strict", label: "Строгая (ревью edge-кейсов и тестов)" },
        ],
        section: "Проверки",
      },
      {
        key: "extraInstructions",
        label: "Дополнительные правила команды",
        type: "textarea",
        default: "",
        placeholder: "Например: всегда писать JSDoc для публичных API...",
        section: "Инструкции",
      },
    ],
    rules: [
      {
        id: "clean-architecture",
        title: "Clean Architecture & Verification",
        content:
          "Write modular, maintainable code without hardcoding or dead code. Before finishing code changes, verify typechecks and tests in a persistent terminal.",
        alwaysApply: true,
      },
    ],
    skills: [
      {
        id: "deep-code-review",
        name: "deep-code-review",
        command: "/review",
        description: "Провести глубокое код-ревью изменений (безопасность, edge-кейсы, производительность, тесты).",
        content: [
          "# Deep Code Review Skill",
          "1. Inspect git diff or recently modified files in the workspace.",
          "2. Check for security risks (injection, path traversal, leaked secrets), race conditions, error handling, and unused code.",
          "3. Verify edge cases and ensure unit/E2E tests cover modified behavior.",
          "4. Output concise, actionable findings ordered by severity with exact file paths and fixes.",
        ].join("\n"),
        tags: ["review", "quality"],
        enabled: true,
      },
    ],
  },
  {
    slug: "session-memory-notes",
    name: "Persistent Memory Notes",
    version: "2.0",
    description: "Скилл ведения структурированных заметок MEMORY.md в temp/ для экономии входных токенов на длинных сессиях (стиль Claude Code).",
    author: "Lessgravity",
    format: "claude-code",
    source: "builtin",
    enabled: true,
    isShared: true,
    settingsSchema: [
      {
        key: "autoSummarizeEveryTurns",
        label: "Частота обновления MEMORY.md (ходов)",
        type: "number",
        default: 5,
        min: 1,
        max: 30,
        description: "Рекомендуемое число шагов между обновлениями файла памяти.",
        section: "Память",
      },
      {
        key: "noteLanguage",
        label: "Язык заметок",
        type: "select",
        default: "auto",
        options: [
          { value: "auto", label: "Как язык пользователя" },
          { value: "ru", label: "Русский" },
          { value: "en", label: "English" },
        ],
        section: "Память",
      },
    ],
    skills: [
      {
        id: "memory-curator",
        name: "memory-curator",
        command: "/memory",
        description: "Систематизировать ключевые факты, пути файлов и решения проекта в temp/MEMORY.md.",
        content: [
          "# Memory Curator Skill",
          "Maintain a crisp `MEMORY.md` inside `session_temp_write` with sections:",
          "- Architecture & Entrypoints",
          "- Verified Commands (build, test, lint)",
          "- Key Decisions & Gotchas",
          "Keep it under 120 lines so future turns save input tokens.",
        ].join("\n"),
        tags: ["memory", "tokens"],
        enabled: true,
      },
    ],
  },
]

export class PluginManager {
  private runtimeHost: PluginRuntimeHost | null = null
  private autoUpdateTimer: ReturnType<typeof setInterval> | null = null
  private autoUpdateInitialTimer: ReturnType<typeof setTimeout> | null = null
  private autoUpdateRunning = false

  constructor(
    private readonly database: EngineDatabase,
    private readonly bus: EventBus
  ) {}

  attachRuntimeHost(host: PluginRuntimeHost): void {
    this.runtimeHost = host
  }

  getRuntimeHost(): PluginRuntimeHost | null {
    return this.runtimeHost
  }

  async seedBuiltins(): Promise<void> {
    const existing = await this.database.query<{ slug: string }>(
      "SELECT slug FROM installed_plugins WHERE source = 'builtin'"
    )
    const existingSlugs = new Set(existing.map((r) => r.slug))
    for (const starter of BUILTIN_STARTER_PLUGINS) {
      if (existingSlugs.has(starter.slug)) continue
      await this.installPlugin(starter, { userId: null, isShared: true, source: "builtin" })
    }
    // Repair legacy GitHub-imported Claude Code plugins mistakenly tagged as "lessgravity"
    await this.database
      .execute(
        `UPDATE installed_plugins
         SET format = 'claude-code'
         WHERE source = 'github'
           AND format = 'lessgravity'
           AND runtime = 'sandbox'
           AND manifest_json NOT LIKE '%"engine":%'
           AND manifest_json NOT LIKE '%"desktop":%'`
      )
      .catch(() => {})

    // Replace empty or generic placeholder descriptions ("Claude Code plugin (6 skills)", etc.)
    // with real descriptions derived from README.md, primary skill, or rules.
    const allRows = await this.database
      .query<{
        id: string
        slug: string
        name: string
        description: string
        skills_json: string
        rules_json: string
        files_json: string
      }>("SELECT id, slug, name, description, skills_json, rules_json, files_json FROM installed_plugins")
      .catch(() => [])
    for (const r of allRows) {
      if (!isGenericPluginDescription(r.description)) continue
      try {
        const skills = JSON.parse(r.skills_json || "[]") as PluginSkill[]
        const rules = JSON.parse(r.rules_json || "[]") as PluginRule[]
        const files = JSON.parse(r.files_json || "{}") as Record<string, string>
        const readmeKey = Object.keys(files).find((k) => /^readme\.md$/i.test(k))
        const better = derivePluginDescription({
          name: r.name,
          slug: r.slug,
          readmeContent: readmeKey ? files[readmeKey] : null,
          skills,
          rules,
        })
        if (better && better !== r.description) {
          await this.database.execute(
            "UPDATE installed_plugins SET description = ?, updated_at = ? WHERE id = ?",
            [better, new Date().toISOString(), r.id]
          )
        }
      } catch {
        // best-effort repair
      }
    }
  }

  private mapRow(row: Record<string, unknown>): InstalledPlugin {
    const parseJson = <T>(raw: unknown, fallback: T): T => {
      try {
        return raw ? (JSON.parse(String(raw)) as T) : fallback
      } catch {
        return fallback
      }
    }
    const manifest = parseJson<PluginManifest>(row.manifest_json, {
      name: String(row.name || ""),
      version: String(row.version || "1.0"),
      description: String(row.description || ""),
    })
    const settingsSchema = parseJson<PluginSettingField[]>(row.settings_schema_json, manifest.settingsSchema || [])
    const settingsValues = buildDefaultSettingsValues(
      settingsSchema,
      parseJson<Record<string, unknown>>(row.settings_values_json, {})
    )
    const skills = dedupePluginItemsById(parseJson<PluginSkill[]>(row.skills_json, []))
    const rules = dedupePluginItemsById(parseJson<PluginRule[]>(row.rules_json, []))
    const agents = dedupePluginItemsById(parseJson<PluginAgentDef[]>(row.agents_json, []))
    const mcpServers = parseJson<PluginMcpServer[]>(row.mcp_servers_json, [])
    const hooks = parseJson<PluginHookDef[]>(row.hooks_json, [])
    const files = sanitizePluginFiles(parseJson<Record<string, string>>(row.files_json, {}))

    const platformMeta = resolvePluginPlatformMeta({
      rawRuntime: row.runtime || manifest.runtime,
      rawAllowedScopes: manifest.allowedScopes,
      rawCapabilities: parseJson<PluginCapability[]>(row.capabilities_json, manifest.capabilities || []),
      rawPermissions: parseJson<PluginPermission[]>(row.permissions_json, manifest.permissions || []),
      engine: manifest.engine,
      desktop: manifest.desktop,
      ui: manifest.ui,
      hasAgentComponents:
        skills.length > 0 || rules.length > 0 || agents.length > 0 || mcpServers.length > 0 || hooks.length > 0,
    })

    const ownerUserId = row.owner_user_id ? String(row.owner_user_id) : null
    const isShared = Boolean(row.is_shared)
    const scope: PluginInstallScope = isShared && !ownerUserId ? "global" : "user"
    const autoUpdate: boolean | null =
      row.auto_update === null || row.auto_update === undefined ? null : Boolean(row.auto_update)
    const updateMeta = parseJson<PluginUpdateMeta>(row.update_meta_json, {})

    const mapped: InstalledPlugin = {
      id: String(row.id),
      ownerUserId,
      isShared,
      scope,
      slug: String(row.slug),
      name: String(row.name),
      version: String(row.version || "1.0"),
      description: String(row.description || ""),
      author: String(row.author || ""),
      format: (String(row.format || "lessgravity") as PluginFormat),
      source: (String(row.source || "local") as PluginSource),
      sourceUrl: String(row.source_url || ""),
      enabled: Boolean(row.enabled),
      autoUpdate,
      updateMeta,
      runtime: platformMeta.runtime,
      capabilities: platformMeta.capabilities,
      permissions: platformMeta.permissions,
      allowedScopes: platformMeta.allowedScopes,
      manifest: {
        ...manifest,
        runtime: platformMeta.runtime,
        capabilities: platformMeta.capabilities,
        permissions: platformMeta.permissions,
        allowedScopes: platformMeta.allowedScopes,
      },
      skills,
      rules,
      agents,
      mcpServers,
      hooks,
      settingsSchema,
      settingsValues,
      ...(Object.keys(files).length > 0 ? { files } : {}),
      createdAt: String(row.created_at),
      updatedAt: String(row.updated_at),
    }
    if (this.runtimeHost) {
      mapped.runtimeStatus = this.runtimeHost.getStatusForPlugin(mapped)
    }
    return mapped
  }

  async getUserPluginSettingsRow(
    pluginId: string,
    userId: string
  ): Promise<{ enabledOverride: boolean | null; settingsValues: Record<string, unknown> }> {
    const row = await this.database.queryOne<{
      enabled_override: number | null
      settings_values_json: string
    }>(
      "SELECT enabled_override, settings_values_json FROM plugin_user_settings WHERE plugin_id = ? AND user_id = ?",
      [pluginId, userId]
    )
    if (!row) return { enabledOverride: null, settingsValues: {} }
    let parsed: Record<string, unknown> = {}
    try {
      parsed = JSON.parse(row.settings_values_json || "{}") as Record<string, unknown>
    } catch {
      parsed = {}
    }
    return {
      enabledOverride: row.enabled_override === null || row.enabled_override === undefined ? null : Boolean(row.enabled_override),
      settingsValues: parsed,
    }
  }

  async getUserPluginSettings(pluginId: string, userId: string): Promise<Record<string, unknown>> {
    const res = await this.getUserPluginSettingsRow(pluginId, userId)
    return res.settingsValues
  }

  async setUserPluginSettings(
    pluginId: string,
    userId: string,
    patch: { enabledOverride?: boolean | null; settingsValues?: Record<string, unknown> }
  ): Promise<{ enabledOverride: boolean | null; settingsValues: Record<string, unknown> }> {
    const plugin = await this.getById(pluginId)
    if (!plugin) throw new Error("Plugin not found")
    const prev = await this.getUserPluginSettingsRow(pluginId, userId)

    // Only allow writing fields explicitly marked scope === "user" on shared global plugins (owner can edit anything)
    const userScopedKeys = new Set(
      plugin.settingsSchema.filter((f) => f.scope === "user").map((f) => f.key)
    )
    const mergedValues: Record<string, unknown> = { ...prev.settingsValues }
    if (patch.settingsValues && typeof patch.settingsValues === "object") {
      for (const [k, v] of Object.entries(patch.settingsValues)) {
        if (plugin.ownerUserId === userId || userScopedKeys.has(k)) {
          mergedValues[k] = v
        }
      }
    }
    const nextEnabledOverride =
      patch.enabledOverride === undefined ? prev.enabledOverride : patch.enabledOverride

    const now = new Date().toISOString()
    await this.database.execute(
      `INSERT INTO plugin_user_settings (plugin_id, user_id, enabled_override, settings_values_json, updated_at)
       VALUES (?, ?, ?, ?, ?)
       ON CONFLICT (plugin_id, user_id)
       DO UPDATE SET enabled_override = EXCLUDED.enabled_override,
                     settings_values_json = EXCLUDED.settings_values_json,
                     updated_at = EXCLUDED.updated_at`,
      [
        pluginId,
        userId,
        nextEnabledOverride === null ? null : nextEnabledOverride ? 1 : 0,
        JSON.stringify(mergedValues),
        now,
      ]
    )
    this.bus.publish({
      type: "plugins.updated",
      userId,
      payload: { action: "user_settings_updated", pluginId },
    })
    return { enabledOverride: nextEnabledOverride, settingsValues: mergedValues }
  }

  async listAllEnabledServerPlugins(): Promise<InstalledPlugin[]> {
    const rows = await this.database.query<Record<string, unknown>>(
      "SELECT * FROM installed_plugins WHERE enabled = 1 AND runtime IN ('server', 'cross-platform')"
    )
    return rows.map((r) => this.mapRow(r))
  }

  async listVisiblePlugins(auth: AuthContext): Promise<InstalledPlugin[]> {
    const rows =
      auth.role === "admin"
        ? await this.database.query<Record<string, unknown>>(
            `SELECT * FROM installed_plugins
             WHERE (owner_user_id IS NULL AND is_shared = 1) OR owner_user_id = ?
             ORDER BY CASE WHEN source = 'builtin' THEN 0 ELSE 1 END, created_at ASC`,
            [auth.userId]
          )
        : await this.database.query<Record<string, unknown>>(
            `SELECT * FROM installed_plugins
             WHERE (owner_user_id IS NULL AND is_shared = 1) OR owner_user_id = ?
             ORDER BY CASE WHEN source = 'builtin' THEN 0 ELSE 1 END, created_at ASC`,
            [auth.userId]
          )

    const userOverrideRows = await this.database.query<{
      plugin_id: string
      enabled_override: number | null
      settings_values_json: string
    }>(
      "SELECT plugin_id, enabled_override, settings_values_json FROM plugin_user_settings WHERE user_id = ?",
      [auth.userId]
    )
    const overrideMap = new Map<string, { enabledOverride: boolean | null; settingsValues: Record<string, unknown> }>()
    for (const r of userOverrideRows) {
      let vals: Record<string, unknown> = {}
      try {
        vals = JSON.parse(r.settings_values_json || "{}") as Record<string, unknown>
      } catch {
        vals = {}
      }
      overrideMap.set(r.plugin_id, {
        enabledOverride: r.enabled_override === null || r.enabled_override === undefined ? null : Boolean(r.enabled_override),
        settingsValues: vals,
      })
    }

    const srvSettings = this.database.getSettings()
    const userPrefs = await this.database.getUserPreferences(auth.userId)
    const serverAutoOn = srvSettings.serverPluginAutoUpdate !== false
    const userAutoOn = userPrefs.pluginAutoUpdate !== false

    return rows.map((r) => {
      const p = this.mapRow(r)
      const isOwner = Boolean(p.ownerUserId && p.ownerUserId === auth.userId)
      const canModify = auth.role === "admin" || isOwner
      p.canEdit = canModify
      p.canDelete = canModify && p.source !== "builtin"
      const scopeGlobalOn = p.scope === "global" ? serverAutoOn : userAutoOn
      p.effectiveAutoUpdate = scopeGlobalOn && p.autoUpdate !== false
      const ov = overrideMap.get(p.id)
      if (ov) {
        p.userEnabledOverride = ov.enabledOverride
        p.userSettingsValues = ov.settingsValues
      } else {
        p.userEnabledOverride = null
        p.userSettingsValues = {}
      }
      return p
    })
  }

  async getById(id: string): Promise<InstalledPlugin | null> {
    const row = await this.database.queryOne<Record<string, unknown>>(
      "SELECT * FROM installed_plugins WHERE id = ?",
      [id]
    )
    return row ? this.mapRow(row) : null
  }

  async installPlugin(
    bundle: PluginImportBundle,
    opts: { userId: string | null; isShared: boolean; source?: PluginSource; sourceUrl?: string }
  ): Promise<InstalledPlugin> {
    const norm = normalizePluginImportBundle(bundle)
    const now = new Date().toISOString()

    // Upsert if the same owner already installed a plugin with the same slug
    const existing = opts.userId
      ? await this.database.queryOne<Record<string, unknown>>(
          "SELECT * FROM installed_plugins WHERE slug = ? AND owner_user_id = ?",
          [norm.slug, opts.userId]
        )
      : await this.database.queryOne<Record<string, unknown>>(
          "SELECT * FROM installed_plugins WHERE slug = ? AND owner_user_id IS NULL",
          [norm.slug]
        )

    const id = existing ? String(existing.id) : generateId("plg")
    const prevSettings = existing
      ? (() => {
          try {
            return JSON.parse(String(existing.settings_values_json || "{}")) as Record<string, unknown>
          } catch {
            return {}
          }
        })()
      : {}
    const mergedSettings = buildDefaultSettingsValues(norm.settingsSchema, {
      ...prevSettings,
      ...norm.settingsValues,
    })

    const targetScope: PluginInstallScope = opts.isShared && !opts.userId ? "global" : "user"
    if (!norm.allowedScopes.includes(targetScope)) {
      throw new Error(
        targetScope === "user"
          ? `Плагин «${norm.name}» поддерживает только глобальную установку на сервер`
          : `Плагин «${norm.name}» поддерживает только персональную установку «Для себя»`
      )
    }

    const prevUpdateMeta: PluginUpdateMeta = existing
      ? (() => {
          try {
            return JSON.parse(String(existing.update_meta_json || "{}")) as PluginUpdateMeta
          } catch {
            return {}
          }
        })()
      : {}
    const nextUpdateMeta: PluginUpdateMeta = {
      ...prevUpdateMeta,
      ...(bundle.updateMeta || {}),
    }
    const nextAutoUpdate: number | null =
      bundle.autoUpdate !== undefined
        ? bundle.autoUpdate === null
          ? null
          : bundle.autoUpdate
            ? 1
            : 0
        : existing && existing.auto_update !== undefined && existing.auto_update !== null
          ? Number(existing.auto_update)
          : null

    if (existing) {
      const existingFiles = sanitizePluginFiles(
        (() => {
          try {
            return JSON.parse(String(existing.files_json || "{}")) as Record<string, string>
          } catch {
            return {}
          }
        })()
      )
      const nextFiles = Object.keys(norm.files).length > 0 ? norm.files : existingFiles
      const nextEnabled =
        bundle.enabled === undefined ? (existing.enabled ? 1 : 0) : bundle.enabled === false ? 0 : 1
      await this.database.execute(
        `UPDATE installed_plugins SET
          name = ?, version = ?, description = ?, author = ?, format = ?,
          source = ?, source_url = ?, enabled = ?, manifest_json = ?,
          skills_json = ?, rules_json = ?, agents_json = ?, mcp_servers_json = ?,
          hooks_json = ?, settings_schema_json = ?, settings_values_json = ?,
          runtime = ?, capabilities_json = ?, permissions_json = ?, files_json = ?,
          auto_update = ?, update_meta_json = ?, updated_at = ?
         WHERE id = ?`,
        [
          norm.name,
          norm.version,
          norm.description,
          norm.author,
          norm.format,
          opts.source || bundle.source || String(existing.source || "local"),
          opts.sourceUrl ?? bundle.sourceUrl ?? String(existing.source_url || ""),
          nextEnabled,
          JSON.stringify(norm.manifest),
          JSON.stringify(norm.skills),
          JSON.stringify(norm.rules),
          JSON.stringify(norm.agents),
          JSON.stringify(norm.mcpServers),
          JSON.stringify(norm.hooks),
          JSON.stringify(norm.settingsSchema),
          JSON.stringify(mergedSettings),
          norm.runtime,
          JSON.stringify(norm.capabilities),
          JSON.stringify(norm.permissions),
          JSON.stringify(nextFiles),
          nextAutoUpdate,
          JSON.stringify(nextUpdateMeta),
          now,
          id,
        ]
      )
    } else {
      await this.database.execute(
        `INSERT INTO installed_plugins (
          id, owner_user_id, is_shared, slug, name, version, description, author, format,
          source, source_url, enabled, manifest_json, skills_json, rules_json, agents_json,
          mcp_servers_json, hooks_json, settings_schema_json, settings_values_json,
          runtime, capabilities_json, permissions_json, files_json, auto_update, update_meta_json, created_at, updated_at
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
        [
          id,
          opts.userId,
          opts.isShared ? 1 : 0,
          norm.slug,
          norm.name,
          norm.version,
          norm.description,
          norm.author,
          norm.format,
          opts.source || bundle.source || "local",
          opts.sourceUrl || bundle.sourceUrl || "",
          bundle.enabled === false ? 0 : 1,
          JSON.stringify(norm.manifest),
          JSON.stringify(norm.skills),
          JSON.stringify(norm.rules),
          JSON.stringify(norm.agents),
          JSON.stringify(norm.mcpServers),
          JSON.stringify(norm.hooks),
          JSON.stringify(norm.settingsSchema),
          JSON.stringify(mergedSettings),
          norm.runtime,
          JSON.stringify(norm.capabilities),
          JSON.stringify(norm.permissions),
          JSON.stringify(norm.files),
          nextAutoUpdate,
          JSON.stringify(nextUpdateMeta),
          now,
          now,
        ]
      )
    }

    let saved = (await this.getById(id))!
    if (this.runtimeHost) {
      await this.runtimeHost.syncPlugin(saved).catch(() => {})
      saved = (await this.getById(id))!
    }
    this.bus.publish({
      type: "plugins.updated",
      userId: saved.ownerUserId,
      payload: { action: existing ? "updated" : "installed", pluginId: id },
    })
    return saved
  }

  async updatePlugin(
    id: string,
    patch: Partial<{
      name: string
      description: string
      enabled: boolean
      autoUpdate: boolean | null
      updateMeta: PluginUpdateMeta
      runtime: PluginRuntimeTarget
      capabilities: PluginCapability[]
      permissions: PluginPermission[]
      manifest: Partial<PluginManifest>
      files: Record<string, string>
      skills: PluginSkill[]
      rules: PluginRule[]
      agents: PluginAgentDef[]
      mcpServers: PluginMcpServer[]
      hooks: PluginHookDef[]
      settingsSchema: PluginSettingField[]
      settingsValues: Record<string, unknown>
    }>
  ): Promise<InstalledPlugin | null> {
    const existing = await this.getById(id)
    if (!existing) return null

    const nextSchema = patch.settingsSchema ?? existing.settingsSchema
    const nextValues =
      patch.settingsValues !== undefined
        ? buildDefaultSettingsValues(nextSchema, { ...existing.settingsValues, ...patch.settingsValues })
        : existing.settingsValues
    const nextManifest: PluginManifest = patch.manifest
      ? { ...existing.manifest, ...patch.manifest }
      : existing.manifest
    const nextRuntime = patch.runtime ?? nextManifest.runtime ?? existing.runtime
    const nextCapabilities = patch.capabilities ?? nextManifest.capabilities ?? existing.capabilities
    const nextPermissions = patch.permissions ?? nextManifest.permissions ?? existing.permissions
    nextManifest.runtime = nextRuntime
    nextManifest.capabilities = nextCapabilities
    nextManifest.permissions = nextPermissions
    const nextFiles =
      patch.files !== undefined ? sanitizePluginFiles(patch.files) : existing.files || {}
    const nextAutoUpdate: number | null =
      patch.autoUpdate === undefined
        ? existing.autoUpdate === null || existing.autoUpdate === undefined
          ? null
          : existing.autoUpdate
            ? 1
            : 0
        : patch.autoUpdate === null
          ? null
          : patch.autoUpdate
            ? 1
            : 0
    const nextUpdateMeta: PluginUpdateMeta =
      patch.updateMeta !== undefined
        ? { ...(existing.updateMeta || {}), ...patch.updateMeta }
        : existing.updateMeta || {}
    const now = new Date().toISOString()

    await this.database.execute(
      `UPDATE installed_plugins SET
        name = ?, description = ?, enabled = ?, auto_update = ?, update_meta_json = ?,
        manifest_json = ?, skills_json = ?, rules_json = ?,
        agents_json = ?, mcp_servers_json = ?, hooks_json = ?,
        settings_schema_json = ?, settings_values_json = ?,
        runtime = ?, capabilities_json = ?, permissions_json = ?, files_json = ?, updated_at = ?
       WHERE id = ?`,
      [
        patch.name !== undefined ? patch.name.trim() || existing.name : existing.name,
        patch.description !== undefined ? patch.description : existing.description,
        patch.enabled === undefined ? (existing.enabled ? 1 : 0) : patch.enabled ? 1 : 0,
        nextAutoUpdate,
        JSON.stringify(nextUpdateMeta),
        JSON.stringify(nextManifest),
        JSON.stringify(patch.skills ?? existing.skills),
        JSON.stringify(patch.rules ?? existing.rules),
        JSON.stringify(patch.agents ?? existing.agents),
        JSON.stringify(patch.mcpServers ?? existing.mcpServers),
        JSON.stringify(patch.hooks ?? existing.hooks),
        JSON.stringify(nextSchema),
        JSON.stringify(nextValues),
        nextRuntime,
        JSON.stringify(nextCapabilities),
        JSON.stringify(nextPermissions),
        JSON.stringify(nextFiles),
        now,
        id,
      ]
    )

    let updated = (await this.getById(id))!
    if (this.runtimeHost) {
      await this.runtimeHost.syncPlugin(updated).catch(() => {})
      updated = (await this.getById(id))!
    }
    this.bus.publish({
      type: "plugins.updated",
      userId: updated.ownerUserId,
      payload: { action: "updated", pluginId: id },
    })
    return updated
  }

  async deletePlugin(id: string): Promise<boolean> {
    const existing = await this.getById(id)
    if (!existing) return false
    if (this.runtimeHost) {
      await this.runtimeHost.removePlugin(id).catch(() => {})
    }
    const res = await this.database.execute("DELETE FROM installed_plugins WHERE id = ?", [id])
    const ok = Number(res.changes) > 0
    if (ok) {
      this.bus.publish({
        type: "plugins.updated",
        userId: existing.ownerUserId,
        payload: { action: "deleted", pluginId: id },
      })
    }
    return ok
  }

  private mergeWithClientPlugins(
    serverPlugins: InstalledPlugin[],
    extraLocalPlugins?: InstalledPlugin[]
  ): InstalledPlugin[] {
    const activeServer = serverPlugins
      .filter((p) => p.enabled && p.userEnabledOverride !== false)
      .map((p) => {
        if (p.userSettingsValues && Object.keys(p.userSettingsValues).length > 0) {
          return {
            ...p,
            settingsValues: { ...p.settingsValues, ...p.userSettingsValues },
          }
        }
        return p
      })
    if (!Array.isArray(extraLocalPlugins) || extraLocalPlugins.length === 0) {
      return activeServer
    }
    const bySlug = new Map<string, InstalledPlugin>()
    for (const p of activeServer) bySlug.set(p.slug, p)
    for (const lp of extraLocalPlugins) {
      if (!lp || !lp.enabled || !lp.slug) continue
      bySlug.set(lp.slug, {
        ...lp,
        skills: Array.isArray(lp.skills) ? lp.skills : [],
        rules: Array.isArray(lp.rules) ? lp.rules : [],
        agents: Array.isArray(lp.agents) ? lp.agents : [],
        mcpServers: Array.isArray(lp.mcpServers) ? lp.mcpServers : [],
        hooks: Array.isArray(lp.hooks) ? lp.hooks : [],
        settingsSchema: Array.isArray(lp.settingsSchema) ? lp.settingsSchema : [],
        settingsValues: lp.settingsValues && typeof lp.settingsValues === "object" ? lp.settingsValues : {},
      })
    }
    return Array.from(bySlug.values())
  }

  /**
   * Returns all currently enabled plugins (server-visible + ephemeral client-local PC plugins).
   */
  async getActivePluginsForUser(
    auth: AuthContext,
    extraLocalPlugins?: InstalledPlugin[]
  ): Promise<InstalledPlugin[]> {
    return this.mergeWithClientPlugins(await this.listVisiblePlugins(auth), extraLocalPlugins)
  }

  /**
   * Matches file-scoped plugin rules (`rule.globs`) against a touched file path.
   * Returns rules whose globs match `filePath` (so glob-scoped rules activate dynamically!).
   */
  matchGlobRulesForFile(
    activePlugins: InstalledPlugin[],
    filePath: string
  ): Array<{ pluginName: string; rule: PluginRule }> {
    const clean = String(filePath || "").replace(/\\/g, "/").replace(/^\.?\//, "")
    if (!clean) return []
    const hits: Array<{ pluginName: string; rule: PluginRule }> = []
    for (const p of activePlugins) {
      if (!p.enabled) continue
      for (const r of p.rules) {
        if (!Array.isArray(r.globs) || r.globs.length === 0) continue
        if (!r.content.trim()) continue
        const matched = r.globs.some((g) => matchSimpleGlob(clean, g))
        if (matched) {
          hits.push({ pluginName: p.name, rule: r })
        }
      }
    }
    return hits
  }

  /**
   * Looks up a specialized plugin subagent (`agents/*.md`) by id, slug:id, or name.
   */
  findActiveAgent(
    activePlugins: InstalledPlugin[],
    agentQuery: string
  ): { plugin: InstalledPlugin; agent: PluginAgentDef } | null {
    const q = String(agentQuery || "").trim().toLowerCase()
    if (!q) return null
    for (const p of activePlugins) {
      if (!p.enabled) continue
      for (const a of p.agents) {
        const fullRef = `${p.slug}:${a.id}`.toLowerCase()
        if (q === fullRef || q === a.id.toLowerCase() || q === a.name.toLowerCase()) {
          return { plugin: p, agent: a }
        }
      }
    }
    return null
  }

  /**
   * Builds a compact prompt section describing active plugin rules, non-secret plugin settings,
   * available skills (loaded lazily via `skill_load`), and specialized plugin subagents (`agent_delegate`).
   */
  async buildPromptContextForUser(
    auth: AuthContext,
    extraLocalPlugins?: InstalledPlugin[]
  ): Promise<{
    promptSection: string
    skillCount: number
  }> {
    const activePlugins = await this.getActivePluginsForUser(auth, extraLocalPlugins)
    if (activePlugins.length === 0) return { promptSection: "", skillCount: 0 }

    const ruleLines: string[] = []
    const skillLines: string[] = []
    const agentLines: string[] = []

    for (const p of activePlugins) {
      const cfg = p.settingsValues || {}
      const secretKeys = new Set(p.settingsSchema.filter((f) => f.type === "secret").map((f) => f.key))

      for (const r of p.rules) {
        // Glob-scoped rules with alwaysApply=false activate dynamically when matching files are touched!
        if (r.alwaysApply === false) continue
        if (Array.isArray(r.globs) && r.globs.length > 0 && r.alwaysApply !== true) continue
        if (r.content.trim()) {
          ruleLines.push(`- [${p.name} / ${r.title}]: ${r.content.trim()}`)
        }
      }

      // Universally expose non-secret, non-empty plugin settings (never hardcoding a single plugin slug!)
      if (typeof cfg.extraInstructions === "string" && cfg.extraInstructions.trim()) {
        ruleLines.push(`- [${p.name} — User Instructions]: ${cfg.extraInstructions.trim()}`)
      }
      const settingPairs: string[] = []
      for (const [k, v] of Object.entries(cfg)) {
        if (k === "extraInstructions" || secretKeys.has(k)) continue
        if (v === undefined || v === null || v === "") continue
        if (Array.isArray(v) && v.length === 0) continue
        const rendered = Array.isArray(v) ? v.join(", ") : String(v)
        settingPairs.push(`${k}=${rendered.slice(0, 120)}`)
      }
      if (settingPairs.length > 0) {
        ruleLines.push(`- [${p.name} Settings]: ${settingPairs.join(", ")}`)
      }

      for (const s of p.skills) {
        if (!s.enabled) continue
        const ref = `${p.slug}:${s.id}`
        const cmd = s.command ? ` (${s.command})` : ""
        skillLines.push(`- ${ref}${cmd}: ${s.description || s.name}`)
      }

      for (const a of p.agents) {
        const ref = `${p.slug}:${a.id}`
        agentLines.push(`- ${ref}: ${a.description || a.name}${a.model ? ` [model: ${a.model}]` : ""}`)
      }
    }

    const blocks: string[] = []
    if (ruleLines.length > 0) {
      blocks.push(`ACTIVE_PLUGIN_RULES:\n${ruleLines.join("\n")}`)
    }
    if (skillLines.length > 0) {
      blocks.push(
        `AVAILABLE_PLUGIN_SKILLS (call \`skill_load\` with skill="<plugin>:<skill>" when relevant):\n${skillLines.join("\n")}`
      )
    }
    if (agentLines.length > 0) {
      blocks.push(
        `AVAILABLE_PLUGIN_AGENTS (invoke via \`agent_delegate\` with agent_name="<plugin>:<agent>"):\n${agentLines.join("\n")}`
      )
    }

    return { promptSection: blocks.join("\n\n"), skillCount: skillLines.length }
  }

  async loadSkillContent(
    auth: AuthContext,
    skillQuery: string,
    extraLocalPlugins?: InstalledPlugin[]
  ): Promise<{ ok: boolean; plugin?: string; skill?: PluginSkill; settings?: Record<string, unknown>; error?: string }> {
    const q = String(skillQuery || "").trim().toLowerCase()
    if (!q) return { ok: false, error: "skill identifier is required" }

    const active = this.mergeWithClientPlugins(await this.listVisiblePlugins(auth), extraLocalPlugins)
    for (const p of active) {
      for (const s of p.skills) {
        if (!s.enabled) continue
        const fullRef = `${p.slug}:${s.id}`.toLowerCase()
        const cmdRef = (s.command || "").toLowerCase()
        if (q === fullRef || q === s.id.toLowerCase() || q === s.name.toLowerCase() || (cmdRef && q === cmdRef)) {
          // Strip secret-typed setting values before handing to LLM
          const safeSettings: Record<string, unknown> = {}
          const secretKeys = new Set(p.settingsSchema.filter((f) => f.type === "secret").map((f) => f.key))
          for (const [k, v] of Object.entries(p.settingsValues || {})) {
            if (!secretKeys.has(k)) safeSettings[k] = v
          }
          return { ok: true, plugin: p.name, skill: s, settings: safeSettings }
        }
      }
    }
    return { ok: false, error: `Skill '${skillQuery}' not found among enabled plugins.` }
  }

  /**
   * Imports a Lessgravity or Claude Code plugin directly from a GitHub repository URL
   * (e.g. `https://github.com/owner/repo` or `owner/repo`).
   */
  async importFromGitHub(
    repoInput: string,
    opts: { userId: string | null; isShared: boolean; ref?: string }
  ): Promise<InstalledPlugin> {
    const m = /(?:github\.com\/)?([a-zA-Z0-9_.-]+)\/([a-zA-Z0-9_.-]+?)(?:\.git)?(?:\/|$)/i.exec(repoInput.trim())
    if (!m) {
      throw new Error("Укажите корректный GitHub URL или формат owner/repo")
    }
    const owner = m[1]
    const repo = m[2]
    const ref = (opts.ref || "").trim() || "HEAD"

    const ghToken = process.env.GITHUB_TOKEN || process.env.GH_TOKEN || ""
    const ghHeaders: Record<string, string> = {
      Accept: "application/vnd.github+json",
      "User-Agent": "Lessgravity-Engine/2.5",
    }
    if (ghToken) ghHeaders.Authorization = `Bearer ${ghToken}`

    const treeUrl = `https://api.github.com/repos/${owner}/${repo}/git/trees/${encodeURIComponent(ref)}?recursive=1`
    const repoMetaUrl = `https://api.github.com/repos/${owner}/${repo}`
    const [treeRes, repoMeta] = await Promise.all([
      fetch(treeUrl, {
        headers: ghHeaders,
        signal: AbortSignal.timeout(15_000),
      }),
      fetch(repoMetaUrl, {
        headers: ghHeaders,
        signal: AbortSignal.timeout(8_000),
      })
        .then((r) => (r.ok ? (r.json() as Promise<{ description?: string | null; owner?: { login?: string } }>) : null))
        .catch(() => null),
    ])
    if (!treeRes.ok) {
      throw new Error(`Не удалось загрузить репозиторий ${owner}/${repo} с GitHub (HTTP ${treeRes.status})`)
    }
    const treeJson = (await treeRes.json()) as {
      sha?: string
      tree?: Array<{ path: string; type: string; size?: number }>
    }
    const entries = (treeJson.tree || []).filter((e) => e.type === "blob" && (e.size || 0) <= 256 * 1024)
    const wantedPaths = entries
      .map((e) => e.path)
      .filter(
        (p) =>
          p === "lessgravity-plugin.json" ||
          p === ".claude-plugin/plugin.json" ||
          p === "plugin.json" ||
          p === "package.json" ||
          p === ".mcp.json" ||
          p === "hooks/hooks.json" ||
          p === "CLAUDE.md" ||
          p === "AGENTS.md" ||
          /^readme\.md$/i.test(p) ||
          /(^|\/)SKILL\.md$/i.test(p) ||
          /^commands\/[^/]+\.md$/i.test(p) ||
          /^agents\/[^/]+\.md$/i.test(p) ||
          /^rules\/[^/]+\.md$/i.test(p) ||
          /^(?:server|desktop|scripts|src|lib)\/(?:[^/]+\/){0,3}[^/]+\.(?:mjs|cjs|js|json|sh)$/i.test(p)
      )
      .slice(0, 80)

    if (wantedPaths.length === 0) {
      throw new Error(
        `В репозитории ${owner}/${repo} не найдено манифестов Lessgravity (lessgravity-plugin.json) или Claude Code (.claude-plugin/plugin.json, SKILL.md)`
      )
    }

    const branch = ref === "HEAD" ? treeJson.sha || "main" : ref
    const files: Record<string, string> = {}
    await Promise.all(
      wantedPaths.map(async (relPath) => {
        const rawUrl = `https://raw.githubusercontent.com/${owner}/${repo}/${encodeURIComponent(branch)}/${relPath}`
        const r = await fetch(rawUrl, {
          headers: {
            "User-Agent": "Lessgravity-Engine/2.5",
            ...(ghToken ? { Authorization: `Bearer ${ghToken}` } : {}),
          },
          signal: AbortSignal.timeout(12_000),
        })
        if (r.ok) {
          files[relPath] = await r.text()
        }
      })
    )

    const nowIso = new Date().toISOString()
    return await this.installPlugin(
      {
        files,
        slug: slugifyPluginName(`${owner}-${repo}`),
        name: repo,
        description: repoMeta?.description?.trim() || undefined,
        author: repoMeta?.owner?.login || owner,
        source: "github",
        sourceUrl: `https://github.com/${owner}/${repo}`,
        updateMeta: {
          installedCommitSha: treeJson.sha || null,
          latestCommitSha: treeJson.sha || null,
          updateAvailable: false,
          lastCheckedAt: nowIso,
          lastUpdatedAt: nowIso,
          lastUpdateError: null,
        },
      },
      {
        userId: opts.userId,
        isShared: opts.isShared,
        source: "github",
        sourceUrl: `https://github.com/${owner}/${repo}`,
      }
    )
  }

  /**
   * Computes whether background auto-update is currently allowed for this plugin:
   *  - Per-plugin toggle `autoUpdate === false` always disables auto-update.
   *  - Global server toggle (`serverPluginAutoUpdate`) gates all `scope === "global"` plugins.
   *  - User personal toggle (`userPreferences.pluginAutoUpdate`) gates that user's `scope === "user"` plugins.
   */
  async isAutoUpdateEffective(plugin: InstalledPlugin): Promise<boolean> {
    if (plugin.autoUpdate === false) return false
    if (plugin.source !== "github" && !parseGitHubRepoSpec(plugin.sourceUrl)) return false
    if (plugin.scope === "global") {
      return this.database.getSettings().serverPluginAutoUpdate !== false
    }
    if (plugin.ownerUserId) {
      const prefs = await this.database.getUserPreferences(plugin.ownerUserId)
      return prefs.pluginAutoUpdate !== false
    }
    return true
  }

  /**
   * Checks a single plugin's remote GitHub repository (latest release + default branch manifest & tree SHA)
   * and persists `updateMeta` so the UI immediately shows available updates.
   */
  async checkPluginUpdate(id: string): Promise<{
    ok: boolean
    pluginId: string
    supported: boolean
    currentVersion: string
    latestVersion: string | null
    updateAvailable: boolean
    meta: PluginUpdateMeta
    error?: string
  }> {
    const plugin = await this.getById(id)
    if (!plugin) {
      throw new Error("Plugin not found")
    }
    const spec = plugin.source === "github" || plugin.sourceUrl.includes("github.com")
      ? parseGitHubRepoSpec(plugin.sourceUrl)
      : null
    if (!spec) {
      const meta: PluginUpdateMeta = {
        ...(plugin.updateMeta || {}),
        updateAvailable: false,
        lastCheckedAt: new Date().toISOString(),
        lastUpdateError: null,
      }
      return {
        ok: true,
        pluginId: plugin.id,
        supported: false,
        currentVersion: plugin.version,
        latestVersion: null,
        updateAvailable: false,
        meta,
      }
    }

    const ghToken = process.env.GITHUB_TOKEN || process.env.GH_TOKEN || ""
    const ghHeaders: Record<string, string> = {
      Accept: "application/vnd.github+json",
      "User-Agent": "Lessgravity-Engine/2.16",
    }
    if (ghToken) ghHeaders.Authorization = `Bearer ${ghToken}`

    const nowIso = new Date().toISOString()
    try {
      const [repoRes, relRes] = await Promise.all([
        fetch(`https://api.github.com/repos/${spec.owner}/${spec.repo}`, {
          headers: ghHeaders,
          signal: AbortSignal.timeout(10_000),
        }),
        fetch(`https://api.github.com/repos/${spec.owner}/${spec.repo}/releases/latest`, {
          headers: ghHeaders,
          signal: AbortSignal.timeout(8_000),
        }).catch(() => null),
      ])

      if (!repoRes.ok) {
        throw new Error(`GitHub API HTTP ${repoRes.status}`)
      }
      const repoJson = (await repoRes.json()) as { default_branch?: string }
      const defaultBranch = repoJson.default_branch || "main"

      let releaseVersion: string | null = null
      let releaseNotes: string | null = null
      let releaseUrl: string | null = null
      if (relRes && relRes.ok) {
        const relJson = (await relRes.json()) as {
          tag_name?: string
          body?: string
          html_url?: string
          draft?: boolean
          prerelease?: boolean
        }
        if (relJson.tag_name && !relJson.draft && !relJson.prerelease) {
          releaseVersion = relJson.tag_name.replace(/^v/i, "").trim()
          releaseNotes = (relJson.body || "").slice(0, 600) || null
          releaseUrl = relJson.html_url || null
        }
      }

      // Inspect latest commit / tree SHA and manifest version on default branch
      const treeRes = await fetch(
        `https://api.github.com/repos/${spec.owner}/${spec.repo}/git/trees/${encodeURIComponent(defaultBranch)}`,
        { headers: ghHeaders, signal: AbortSignal.timeout(10_000) }
      ).catch(() => null)
      let latestSha: string | null = null
      if (treeRes && treeRes.ok) {
        const tj = (await treeRes.json()) as { sha?: string }
        if (tj.sha) latestSha = tj.sha
      }

      let manifestVersion: string | null = null
      for (const candidate of ["lessgravity-plugin.json", ".claude-plugin/plugin.json", "plugin.json", "package.json"]) {
        const rawRes = await fetch(
          `https://raw.githubusercontent.com/${spec.owner}/${spec.repo}/${encodeURIComponent(defaultBranch)}/${candidate}`,
          {
            headers: {
              "User-Agent": "Lessgravity-Engine/2.16",
              ...(ghToken ? { Authorization: `Bearer ${ghToken}` } : {}),
            },
            signal: AbortSignal.timeout(7_000),
          }
        ).catch(() => null)
        if (rawRes && rawRes.ok) {
          try {
            const parsed = JSON.parse(await rawRes.text()) as { version?: string }
            if (parsed?.version && String(parsed.version).trim()) {
              manifestVersion = String(parsed.version).trim().replace(/^v/i, "")
              break
            }
          } catch {
            // try next manifest path
          }
        }
      }

      const latestVersion =
        manifestVersion && releaseVersion
          ? compareLooseVersions(manifestVersion, releaseVersion) >= 0
            ? manifestVersion
            : releaseVersion
          : manifestVersion || releaseVersion || plugin.version

      const versionNewer = Boolean(latestVersion && compareLooseVersions(latestVersion, plugin.version) > 0)
      const installedSha = plugin.updateMeta?.installedCommitSha || null
      const shaChanged = Boolean(latestSha && installedSha && latestSha !== installedSha)
      const updateAvailable = versionNewer || shaChanged

      const nextMeta: PluginUpdateMeta = {
        ...(plugin.updateMeta || {}),
        latestVersion,
        updateAvailable,
        lastCheckedAt: nowIso,
        lastUpdateError: null,
        latestRef: defaultBranch,
        latestCommitSha: latestSha,
        installedCommitSha: installedSha,
        releaseNotes,
        releaseUrl: releaseUrl || `https://github.com/${spec.owner}/${spec.repo}`,
      }

      await this.database.execute(
        "UPDATE installed_plugins SET update_meta_json = ?, updated_at = ? WHERE id = ?",
        [JSON.stringify(nextMeta), nowIso, plugin.id]
      )
      if (Boolean(plugin.updateMeta?.updateAvailable) !== updateAvailable) {
        this.bus.publish({
          type: "plugins.updated",
          userId: plugin.ownerUserId,
          payload: { action: "update_checked", pluginId: plugin.id, updateAvailable, latestVersion },
        })
      }

      return {
        ok: true,
        pluginId: plugin.id,
        supported: true,
        currentVersion: plugin.version,
        latestVersion,
        updateAvailable,
        meta: nextMeta,
      }
    } catch (err) {
      const msg = err instanceof Error ? err.message : String(err)
      const nextMeta: PluginUpdateMeta = {
        ...(plugin.updateMeta || {}),
        lastCheckedAt: nowIso,
        lastUpdateError: msg,
      }
      await this.database.execute(
        "UPDATE installed_plugins SET update_meta_json = ? WHERE id = ?",
        [JSON.stringify(nextMeta), plugin.id]
      )
      return {
        ok: false,
        pluginId: plugin.id,
        supported: true,
        currentVersion: plugin.version,
        latestVersion: plugin.updateMeta?.latestVersion || null,
        updateAvailable: Boolean(plugin.updateMeta?.updateAvailable),
        meta: nextMeta,
        error: msg,
      }
    }
  }

  /**
   * Manually (or automatically) updates an installed plugin from its remote GitHub source,
   * preserving `enabled`, `autoUpdate`, `settingsValues`, ownership, and restarting its runtime worker.
   */
  async updatePluginFromSource(id: string): Promise<{
    ok: boolean
    plugin: InstalledPlugin
    previousVersion: string
    newVersion: string
    updated: boolean
  }> {
    const existing = await this.getById(id)
    if (!existing) throw new Error("Plugin not found")
    const spec = parseGitHubRepoSpec(existing.sourceUrl)
    if (!spec) {
      throw new Error(`Плагин «${existing.name}» не привязан к GitHub-репозиторию и не может быть обновлён удалённо`)
    }
    const previousVersion = existing.version
    const refreshed = await this.importFromGitHub(`${spec.owner}/${spec.repo}`, {
      userId: existing.ownerUserId,
      isShared: existing.isShared,
    })
    // Preserve previous enabled & autoUpdate flags explicitly (importFromGitHub preserves settingsValues)
    const finalPlugin =
      refreshed.enabled !== existing.enabled || refreshed.autoUpdate !== existing.autoUpdate
        ? (await this.updatePlugin(refreshed.id, {
            enabled: existing.enabled,
            autoUpdate: existing.autoUpdate ?? null,
          })) || refreshed
        : refreshed

    this.bus.publish({
      type: "plugins.updated",
      userId: finalPlugin.ownerUserId,
      payload: {
        action: "plugin_updated",
        pluginId: finalPlugin.id,
        name: finalPlugin.name,
        previousVersion,
        newVersion: finalPlugin.version,
      },
    })
    return {
      ok: true,
      plugin: finalPlugin,
      previousVersion,
      newVersion: finalPlugin.version,
      updated:
        finalPlugin.version !== previousVersion ||
        (Boolean(finalPlugin.updateMeta?.installedCommitSha) &&
          finalPlugin.updateMeta?.installedCommitSha !== existing.updateMeta?.installedCommitSha),
    }
  }

  async checkAllVisibleUpdates(auth: AuthContext): Promise<{
    checked: number
    updatesAvailable: number
    results: Array<{
      pluginId: string
      name: string
      supported: boolean
      currentVersion: string
      latestVersion: string | null
      updateAvailable: boolean
      error?: string
    }>
  }> {
    const visible = await this.listVisiblePlugins(auth)
    const results: Array<{
      pluginId: string
      name: string
      supported: boolean
      currentVersion: string
      latestVersion: string | null
      updateAvailable: boolean
      error?: string
    }> = []
    for (const p of visible) {
      if (p.source === "builtin") continue
      const r = await this.checkPluginUpdate(p.id)
      results.push({
        pluginId: p.id,
        name: p.name,
        supported: r.supported,
        currentVersion: r.currentVersion,
        latestVersion: r.latestVersion,
        updateAvailable: r.updateAvailable,
        ...(r.error ? { error: r.error } : {}),
      })
    }
    return {
      checked: results.filter((r) => r.supported).length,
      updatesAvailable: results.filter((r) => r.updateAvailable).length,
      results,
    }
  }

  async updateAllEditablePlugins(
    auth: AuthContext,
    opts?: { checkFirst?: boolean }
  ): Promise<{
    updatedCount: number
    failedCount: number
    items: Array<{
      pluginId: string
      name: string
      ok: boolean
      previousVersion?: string
      newVersion?: string
      error?: string
    }>
  }> {
    if (opts?.checkFirst) {
      await this.checkAllVisibleUpdates(auth)
    }
    const visible = await this.listVisiblePlugins(auth)
    const candidates = visible.filter(
      (p) =>
        p.canEdit !== false &&
        (p.source === "github" || Boolean(parseGitHubRepoSpec(p.sourceUrl))) &&
        Boolean(p.updateMeta?.updateAvailable)
    )
    const items: Array<{
      pluginId: string
      name: string
      ok: boolean
      previousVersion?: string
      newVersion?: string
      error?: string
    }> = []
    for (const p of candidates) {
      try {
        const res = await this.updatePluginFromSource(p.id)
        items.push({
          pluginId: p.id,
          name: p.name,
          ok: true,
          previousVersion: res.previousVersion,
          newVersion: res.newVersion,
        })
      } catch (err) {
        items.push({
          pluginId: p.id,
          name: p.name,
          ok: false,
          error: err instanceof Error ? err.message : String(err),
        })
      }
    }
    return {
      updatedCount: items.filter((i) => i.ok).length,
      failedCount: items.filter((i) => !i.ok).length,
      items,
    }
  }

  /**
   * Executes one background pass across all GitHub-sourced plugins, checking updates and
   * automatically applying them ONLY when both global scope setting AND per-plugin toggle allow it.
   */
  async runAutoUpdatePass(): Promise<{
    checked: number
    autoUpdated: Array<{ pluginId: string; name: string; previousVersion: string; newVersion: string }>
  }> {
    if (this.autoUpdateRunning) return { checked: 0, autoUpdated: [] }
    this.autoUpdateRunning = true
    const autoUpdated: Array<{ pluginId: string; name: string; previousVersion: string; newVersion: string }> = []
    let checked = 0
    try {
      const rows = await this.database.query<Record<string, unknown>>(
        "SELECT * FROM installed_plugins WHERE source = 'github' OR source_url LIKE '%github.com%'"
      )
      for (const r of rows) {
        const plugin = this.mapRow(r)
        const check = await this.checkPluginUpdate(plugin.id).catch(() => null)
        if (!check || !check.supported) continue
        checked++
        if (!check.updateAvailable) continue
        const allowed = await this.isAutoUpdateEffective(plugin)
        if (!allowed) continue
        try {
          const applied = await this.updatePluginFromSource(plugin.id)
          autoUpdated.push({
            pluginId: plugin.id,
            name: applied.plugin.name,
            previousVersion: applied.previousVersion,
            newVersion: applied.newVersion,
          })
          this.bus.publish({
            type: "plugins.updated",
            userId: applied.plugin.ownerUserId,
            payload: {
              action: "auto_updated",
              pluginId: applied.plugin.id,
              name: applied.plugin.name,
              previousVersion: applied.previousVersion,
              newVersion: applied.newVersion,
            },
          })
        } catch {
          // non-fatal, logged on update_meta_json next pass
        }
      }
    } finally {
      this.autoUpdateRunning = false
    }
    return { checked, autoUpdated }
  }

  startAutoUpdateLoop(): void {
    this.stopAutoUpdateLoop()
    const getIntervalMs = () => {
      const min = Number(this.database.getSettings().pluginUpdateCheckIntervalMin || 60)
      return Math.max(15, Math.min(1440, min)) * 60_000
    }
    // Gentle first check 90s after boot, then periodic checks
    this.autoUpdateInitialTimer = setTimeout(() => {
      this.runAutoUpdatePass().catch(() => {})
    }, 90_000)
    this.autoUpdateInitialTimer.unref?.()
    this.autoUpdateTimer = setInterval(() => {
      this.runAutoUpdatePass().catch(() => {})
    }, getIntervalMs())
    this.autoUpdateTimer.unref?.()
  }

  stopAutoUpdateLoop(): void {
    if (this.autoUpdateInitialTimer) {
      clearTimeout(this.autoUpdateInitialTimer)
      this.autoUpdateInitialTimer = null
    }
    if (this.autoUpdateTimer) {
      clearInterval(this.autoUpdateTimer)
      this.autoUpdateTimer = null
    }
  }

  private readonly ghSearchCache = new Map<
    string,
    {
      at: number
      result: {
        results: Array<{
          fullName: string
          name: string
          description: string
          stars: number
          forks: number
          url: string
          topics: string[]
          updatedAt: string
          author: string
        }>
        page: number
        hasMore: boolean
        totalCount: number
        sort: "stars" | "updated" | "forks" | "relevance"
      }
    }
  >()

  private async runGitHubSearch(
    searchQuery: string,
    opts?: {
      perPage?: number
      page?: number
      sort?: "stars" | "updated" | "forks" | "relevance"
    }
  ): Promise<{
    items: Array<{
      fullName: string
      name: string
      description: string
      stars: number
      forks: number
      url: string
      topics: string[]
      updatedAt: string
      author: string
    }>
    totalCount: number
    rawCount: number
  }> {
    const perPage = Math.max(5, Math.min(30, Math.round(opts?.perPage ?? 15)))
    const page = Math.max(1, Math.min(15, Math.round(opts?.page ?? 1)))
    const sort = opts?.sort || "stars"
    const sortParams = sort === "relevance" ? "" : `&sort=${encodeURIComponent(sort)}&order=desc`
    const url = `https://api.github.com/search/repositories?q=${encodeURIComponent(searchQuery)}${sortParams}&per_page=${perPage}&page=${page}`
    const ghToken = process.env.GITHUB_TOKEN || process.env.GH_TOKEN || ""
    const headers: Record<string, string> = {
      Accept: "application/vnd.github+json",
      "User-Agent": "Lessgravity-Engine/2.4",
    }
    if (ghToken) headers.Authorization = `Bearer ${ghToken}`

    const res = await fetch(url, {
      headers,
      signal: AbortSignal.timeout(10_000),
    })
    if (!res.ok) return { items: [], totalCount: 0, rawCount: 0 }
    const json = (await res.json()) as {
      total_count?: number
      items?: Array<{
        full_name: string
        name: string
        description: string | null
        stargazers_count: number
        forks_count?: number
        html_url: string
        topics?: string[]
        updated_at: string
        owner?: { login?: string }
      }>
    }
    const rawItems = json.items || []
    return {
      totalCount: Number(json.total_count || 0),
      rawCount: rawItems.length,
      items: rawItems.map((item) => ({
        fullName: item.full_name,
        name: item.name,
        description: item.description || "",
        stars: item.stargazers_count || 0,
        forks: item.forks_count || 0,
        url: item.html_url,
        topics: item.topics || [],
        updatedAt: item.updated_at,
        author: item.owner?.login || "",
      })),
    }
  }

  private mergeAndRankGitHubHits<
    T extends { fullName: string; stars: number; forks: number; updatedAt: string; topics: string[] },
  >(
    batches: T[][],
    opts: { sort: "stars" | "updated" | "forks" | "relevance"; page: number; limit?: number }
  ): T[] {
    const seen = new Map<string, T>()
    if (opts.sort === "relevance") {
      // Interleave batches so each query contributes top-relevant hits cleanly
      const maxLen = batches.reduce((m, b) => Math.max(m, b.length), 0)
      for (let i = 0; i < maxLen; i++) {
        for (const list of batches) {
          const hit = list[i]
          if (!hit) continue
          const key = hit.fullName.toLowerCase()
          if (!seen.has(key)) seen.set(key, hit)
        }
      }
      return Array.from(seen.values()).slice(0, opts.limit ?? 30)
    }

    for (const list of batches) {
      for (const hit of list) {
        const key = hit.fullName.toLowerCase()
        if (!seen.has(key)) seen.set(key, hit)
      }
    }
    const hasLgTopic = (h: T) => h.topics.some((t) => t.toLowerCase() === "lessgravity-plugin")
    return Array.from(seen.values())
      .sort((a, b) => {
        if (opts.sort === "stars" && opts.page === 1) {
          const aLg = hasLgTopic(a) ? 1 : 0
          const bLg = hasLgTopic(b) ? 1 : 0
          if (aLg !== bLg) return bLg - aLg
        }
        if (opts.sort === "updated") {
          return (Date.parse(b.updatedAt) || 0) - (Date.parse(a.updatedAt) || 0)
        }
        if (opts.sort === "forks") {
          return (b.forks || 0) - (a.forks || 0) || b.stars - a.stars
        }
        return b.stars - a.stars
      })
      .slice(0, opts.limit ?? 30)
  }

  /**
   * GitHub marketplace discovery with sorting (`stars` | `updated` | `forks` | `relevance`)
   * and pagination (`page`, `hasMore`) without parenthesized OR syntax.
   */
  async searchGitHubPlugins(
    query: string,
    opts?: {
      page?: number
      sort?: "stars" | "updated" | "forks" | "relevance"
      perPage?: number
    }
  ): Promise<{
    results: Array<{
      fullName: string
      name: string
      description: string
      stars: number
      forks: number
      url: string
      topics: string[]
      updatedAt: string
      author: string
    }>
    page: number
    hasMore: boolean
    totalCount: number
    sort: "stars" | "updated" | "forks" | "relevance"
  }> {
    const q = String(query || "").trim()
    const rawSort = String(opts?.sort || "stars").toLowerCase()
    const sort: "stars" | "updated" | "forks" | "relevance" =
      rawSort === "updated" || rawSort === "forks" || rawSort === "relevance" ? rawSort : "stars"
    const page = Math.max(1, Math.min(15, Math.round(Number(opts?.page || 1) || 1)))
    const perPage = Math.max(8, Math.min(25, Math.round(Number(opts?.perPage || 15) || 15)))

    const cacheKey = `${q.toLowerCase()}|${sort}|${page}|${perPage}`
    const cached = this.ghSearchCache.get(cacheKey)
    if (cached && Date.now() - cached.at < 90_000) {
      return cached.result
    }

    const executeQueries = async (queries: string[], batchPerPage = perPage) => {
      const settled = await Promise.all(
        queries.map((subQ) => this.runGitHubSearch(subQ, { perPage: batchPerPage, page, sort }))
      )
      const items = this.mergeAndRankGitHubHits(
        settled.map((s) => s.items),
        { sort, page, limit: Math.max(24, batchPerPage * queries.length) }
      )
      const hasMore =
        page < 15 &&
        settled.some((s) => s.rawCount >= batchPerPage && page * batchPerPage < Math.min(s.totalCount, 1000))
      const totalCount = settled.reduce((sum, s) => sum + Math.min(s.totalCount, 1000), 0)
      return { items, hasMore, totalCount }
    }

    let outcome: {
      items: Array<{
        fullName: string
        name: string
        description: string
        stars: number
        forks: number
        url: string
        topics: string[]
        updatedAt: string
        author: string
      }>
      hasMore: boolean
      totalCount: number
    }

    if (!q) {
      outcome = await executeQueries(
        ["topic:lessgravity-plugin", "topic:claude-code-plugin", "topic:claude-skills", "topic:agent-skills"],
        12
      )
    } else if (/^[a-zA-Z0-9_.-]+\/[a-zA-Z0-9_.-]+$/.test(q)) {
      outcome = await executeQueries(
        page === 1
          ? [`repo:${q}`, `${q.replace("/", " ")} claude in:name,description`]
          : [`${q.replace("/", " ")} claude in:name,description`],
        12
      )
    } else {
      outcome = await executeQueries(
        [`${q} claude skill in:name,description`, `${q} claude plugin in:name,description`],
        perPage
      )
      if (outcome.items.length === 0 && page === 1) {
        outcome = await executeQueries(
          [`${q} agent skill in:name,description`, `${q} mcp in:name,description`],
          perPage
        )
      }
      if (outcome.items.length === 0 && page === 1) {
        outcome = await executeQueries([`${q} lessgravity in:name,description,readme`], perPage)
      }
    }

    const result = {
      results: outcome.items,
      page,
      hasMore: outcome.hasMore,
      totalCount: outcome.totalCount,
      sort,
    }
    this.ghSearchCache.set(cacheKey, { at: Date.now(), result })
    return result
  }
}
