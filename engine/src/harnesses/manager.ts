import { spawn } from "node:child_process"
import {
  cpSync,
  existsSync,
  mkdirSync,
  readdirSync,
  readFileSync,
  renameSync,
  rmSync,
  writeFileSync,
} from "node:fs"
import { dirname, relative, resolve, sep } from "node:path"
import type { EngineEnv } from "../config/env.js"
import type { EngineDatabase } from "../db/database.js"
import type { EngineEvent, EventBus } from "../events/bus.js"
import {
  extractReadmeSummary,
  fetchGitHubRawBuffer,
  fetchGitHubRepoMeta,
  fetchGitHubRepoTree,
  isGenericDescription,
  parseGitHubRepoSpec,
  rankPluginSearchResults,
  resolveRepoIconUrl,
  searchGitHubRepos,
  type GitHubSearchRepoItem,
  type GitHubSearchSort,
} from "../plugins/github-meta.js"
import { parseMarkdownFrontmatter, slugifyPluginName } from "../plugins/parser.js"
import { generateId } from "../security/crypto.js"
import {
  DEFAULT_LESSGRAVITY_HARNESS_PLUGIN_REPO,
  DEFAULT_LESSGRAVITY_HARNESS_PLUGIN_SLUG,
  getHarnessCatalogEntry,
  HARNESS_CATALOG,
} from "./catalog.js"
import {
  isExternalHarnessId,
  type ExternalHarnessId,
  type HarnessId,
  type HarnessInstallStatus,
  type HarnessNativePlugin,
  type HarnessPluginDetails,
  type HarnessRecord,
  type HarnessRuntimePaths,
  type HarnessUserSettings,
  type PcHarnessAvailability,
} from "./types.js"

/**
 * Canonical DDL for the Harness platform tables.
 * Exported so `EngineDatabase.migrate()` can declare the exact same schema,
 * and also executed idempotently inside `HarnessManager.initialize()` as defense-in-depth.
 */
export const HARNESS_TABLES_DDL = `
  CREATE TABLE IF NOT EXISTS installed_harnesses (
    id TEXT PRIMARY KEY,
    install_status TEXT NOT NULL DEFAULT 'not_installed',
    install_error TEXT DEFAULT '',
    installed_version TEXT DEFAULT '',
    latest_version TEXT DEFAULT '',
    update_available INTEGER NOT NULL DEFAULT 0,
    binary_path TEXT DEFAULT '',
    install_progress INTEGER,
    installed_at TEXT,
    updated_at TEXT NOT NULL
  );

  CREATE TABLE IF NOT EXISTS harness_plugins (
    id TEXT PRIMARY KEY,
    harness_id TEXT NOT NULL,
    slug TEXT NOT NULL,
    name TEXT NOT NULL,
    version TEXT NOT NULL DEFAULT '1.0',
    description TEXT NOT NULL DEFAULT '',
    author TEXT NOT NULL DEFAULT '',
    icon_url TEXT DEFAULT '',
    source_url TEXT NOT NULL DEFAULT '',
    enabled INTEGER NOT NULL DEFAULT 1,
    install_path TEXT NOT NULL DEFAULT '',
    installed_commit_sha TEXT DEFAULT '',
    latest_version TEXT DEFAULT '',
    update_available INTEGER NOT NULL DEFAULT 0,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    UNIQUE (harness_id, slug)
  );

  CREATE INDEX IF NOT EXISTS idx_harness_plugins_harness ON harness_plugins(harness_id, enabled);
`

const MAX_PLUGIN_FILES = 120
const MAX_PLUGIN_FILE_BYTES = 512 * 1024
const NPM_INSTALL_TIMEOUT_MS = 5 * 60 * 1000
const SAFE_VERSION_RE = /^[0-9a-zA-Z._+-]+$/

interface InstalledHarnessRow {
  id: string
  install_status: string
  install_error: string | null
  installed_version: string | null
  latest_version: string | null
  update_available: number | boolean
  binary_path: string | null
  install_progress: number | null
  installed_at: string | null
  updated_at: string
}

interface HarnessPluginRow {
  id: string
  harness_id: string
  slug: string
  name: string
  version: string
  description: string
  author: string
  icon_url: string | null
  source_url: string
  enabled: number | boolean
  install_path: string
  installed_commit_sha: string | null
  latest_version: string | null
  update_available: number | boolean
  created_at: string
  updated_at: string
}

function compareSemver(a: string, b: string): number {
  const parse = (v: string) =>
    String(v || "0")
      .trim()
      .replace(/^v/i, "")
      .split(/[.-]/)
      .map((seg) => (/^\d+$/.test(seg) ? Number(seg) : seg))
  const pa = parse(a)
  const pb = parse(b)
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

function moveDirSafe(src: string, dst: string): void {
  if (!existsSync(src)) return
  mkdirSync(dirname(dst), { recursive: true })
  if (existsSync(dst)) {
    rmSync(dst, { recursive: true, force: true })
  }
  try {
    renameSync(src, dst)
  } catch {
    cpSync(src, dst, { recursive: true, force: true })
    rmSync(src, { recursive: true, force: true })
  }
}

function isPathInsideDir(baseDir: string, candidate: string): boolean {
  const rel = relative(resolve(baseDir), resolve(candidate))
  return rel === "" || (!rel.startsWith("..") && !rel.startsWith(sep) && !rel.includes(`..${sep}`))
}

function normalizeAuthorField(raw: unknown): string {
  if (!raw) return ""
  if (typeof raw === "string") return raw.trim()
  if (typeof raw === "object" && raw !== null) {
    const obj = raw as { name?: unknown; email?: unknown }
    const name = typeof obj.name === "string" ? obj.name.trim() : ""
    const email = typeof obj.email === "string" ? obj.email.trim() : ""
    return [name, email ? `<${email}>` : ""].filter(Boolean).join(" ").trim()
  }
  return ""
}

function priorityScoreForPluginFile(relPath: string): number {
  const lower = relPath.toLowerCase()
  if (
    lower === ".claude-plugin/plugin.json" ||
    lower === "gemini-extension.json" ||
    lower === "plugin.json" ||
    lower === "package.json" ||
    lower === "opencode.json" ||
    lower === "skill.md" ||
    lower === "readme.md"
  ) {
    return 0
  }
  if (/(^|\/)(?:skill|claude|agents)\.md$/i.test(lower)) return 1
  if (/(?:icon|logo)\.(?:svg|png|webp|jpg|jpeg)$/i.test(lower)) return 2
  if (/\.(?:json|md|ts|js|mjs|cjs|sh|py|yaml|yml|toml)$/i.test(lower)) return 3
  return 4
}

export class HarnessManager {
  private readonly dataDir: string
  private readonly activeOps = new Map<HarnessId, Promise<HarnessRecord>>()
  private readonly defaultPluginOps = new Map<ExternalHarnessId, Promise<void>>()
  private readonly defaultPluginFailedAt = new Map<ExternalHarnessId, number>()
  private readonly pluginInspectCache = new Map<
    string,
    {
      expiresAt: number
      data: ReturnType<HarnessManager["inspectInstalledPluginDirUncached"]>
    }
  >()

  constructor(
    private readonly database: EngineDatabase,
    private readonly bus: EventBus,
    envOrDataDir: Pick<EngineEnv, "dataDir"> | string
  ) {
    this.dataDir = typeof envOrDataDir === "string" ? resolve(envOrDataDir) : resolve(envOrDataDir.dataDir)
  }

  private emitUpdated(payload: Record<string, unknown>, userId?: string | null): void {
    this.pluginInspectCache.clear()
    this.bus.publish({
      type: "harnesses.updated" as EngineEvent["type"],
      ...(userId !== undefined ? { userId } : {}),
      payload,
    })
  }

  /**
   * Ensures DB tables exist, cleans stale in-progress install states after crash/restart,
   * and verifies on-disk binaries of installed harnesses.
   */
  async initialize(): Promise<void> {
    await this.database.exec(HARNESS_TABLES_DDL)
    const now = new Date().toISOString()

    const rows = await this.database.query<InstalledHarnessRow>("SELECT * FROM installed_harnesses")
    for (const row of rows) {
      if (!isExternalHarnessId(row.id)) continue
      const paths = this.getHarnessRuntimePaths(row.id)
      const hasBinary = Boolean(paths.binaryPath && existsSync(paths.binaryPath))

      if (row.install_status === "installing" || row.install_status === "updating") {
        if (hasBinary) {
          const pkgVer = this.readInstalledPackageVersion(row.id)
          await this.database.execute(
            `UPDATE installed_harnesses
             SET install_status = 'installed',
                 install_error = '',
                 install_progress = 100,
                 binary_path = ?,
                 installed_version = ?,
                 updated_at = ?
             WHERE id = ?`,
            [paths.binaryPath || "", pkgVer || row.installed_version || "", now, row.id]
          )
        } else {
          await this.database.execute(
            `UPDATE installed_harnesses
             SET install_status = 'error',
                 install_error = 'Установка прервана при перезапуске сервера',
                 install_progress = NULL,
                 updated_at = ?
             WHERE id = ?`,
            [now, row.id]
          )
        }
        continue
      }

      if (row.install_status === "installed" && !hasBinary) {
        await this.database.execute(
          `UPDATE installed_harnesses
           SET install_status = 'not_installed',
               binary_path = '',
               install_progress = NULL,
               updated_at = ?
           WHERE id = ?`,
          [now, row.id]
        )
      } else if (row.install_status === "installed" && hasBinary && paths.binaryPath !== row.binary_path) {
        await this.database.execute(
          "UPDATE installed_harnesses SET binary_path = ?, updated_at = ? WHERE id = ?",
          [paths.binaryPath || "", now, row.id]
        )
      }
    }
  }

  getHarnessSettings(id: ExternalHarnessId): HarnessUserSettings {
    const all = this.database.getSettings().harnessSettings || {}
    const raw = all[id]
    if (!raw || typeof raw !== "object") {
      return {
        defaultTarget: "auto",
        autoAttachDefaultPlugin: true,
        defaultPluginDismissed: false,
        extraArgs: [],
        extraEnv: {},
        customBinaryPath: "",
        hiddenOnPc: false,
      }
    }
    return {
      defaultTarget:
        raw.defaultTarget === "pc" || raw.defaultTarget === "engine" || raw.defaultTarget === "auto"
          ? raw.defaultTarget
          : "auto",
      autoAttachDefaultPlugin: raw.autoAttachDefaultPlugin !== false,
      defaultPluginDismissed: Boolean(raw.defaultPluginDismissed),
      extraArgs: Array.isArray(raw.extraArgs)
        ? raw.extraArgs
            .map((s) => String(s ?? "").trim())
            .filter((s) => s.length > 0 && !/[\r\n\0]/.test(s))
        : [],
      extraEnv:
        raw.extraEnv && typeof raw.extraEnv === "object" && !Array.isArray(raw.extraEnv)
          ? Object.fromEntries(
              Object.entries(raw.extraEnv)
                .map(([k, v]) => [String(k || "").trim(), String(v ?? "")])
                .filter(([k, v]) => k.length > 0 && !/[\r\n\0]/.test(k) && !v.includes("\0"))
            )
          : {},
      customBinaryPath:
        typeof raw.customBinaryPath === "string" && !raw.customBinaryPath.includes("\0")
          ? raw.customBinaryPath.trim()
          : "",
      hiddenOnPc: Boolean(raw.hiddenOnPc),
    }
  }

  async updateHarnessSettings(
    id: ExternalHarnessId,
    patch: Partial<HarnessUserSettings>
  ): Promise<HarnessRecord> {
    if (!isExternalHarnessId(id)) {
      throw new Error(`Неподдерживаемая оболочка для настроек: ${id}`)
    }
    const prev = this.getHarnessSettings(id)
    const next: HarnessUserSettings = { ...prev }

    if (patch.defaultTarget !== undefined) {
      if (
        patch.defaultTarget === "auto" ||
        patch.defaultTarget === "pc" ||
        patch.defaultTarget === "engine"
      ) {
        next.defaultTarget = patch.defaultTarget
      } else {
        throw new Error(`Недопустимое значение defaultTarget: ${String(patch.defaultTarget)}`)
      }
    }
    if (typeof patch.autoAttachDefaultPlugin === "boolean") {
      next.autoAttachDefaultPlugin = patch.autoAttachDefaultPlugin
    }
    if (typeof patch.defaultPluginDismissed === "boolean") {
      next.defaultPluginDismissed = patch.defaultPluginDismissed
    }
    if (patch.extraArgs !== undefined) {
      if (!Array.isArray(patch.extraArgs)) {
        throw new Error("extraArgs должен быть массивом строк")
      }
      next.extraArgs = patch.extraArgs
        .map((s) => String(s ?? "").trim())
        .filter((s) => s.length > 0 && !/[\r\n\0]/.test(s))
        .slice(0, 64)
    }
    if (patch.extraEnv !== undefined) {
      if (!patch.extraEnv || typeof patch.extraEnv !== "object" || Array.isArray(patch.extraEnv)) {
        throw new Error("extraEnv должен быть объектом ключ-значение")
      }
      const cleanedEnv: Record<string, string> = {}
      for (const [rawKey, rawVal] of Object.entries(patch.extraEnv)) {
        const key = String(rawKey || "").trim()
        const val = String(rawVal ?? "")
        if (!key || !/^[A-Za-z_][A-Za-z0-9_]*$/.test(key) || val.includes("\0")) continue
        cleanedEnv[key] = val
      }
      next.extraEnv = cleanedEnv
    }
    if (patch.customBinaryPath !== undefined) {
      if (typeof patch.customBinaryPath !== "string") {
        throw new Error("customBinaryPath должен быть строкой")
      }
      const trimmed = patch.customBinaryPath.trim()
      if (trimmed.includes("\0") || /[\r\n]/.test(trimmed)) {
        throw new Error("Недопустимый customBinaryPath")
      }
      next.customBinaryPath = trimmed
    }
    if (typeof patch.hiddenOnPc === "boolean") {
      next.hiddenOnPc = patch.hiddenOnPc
    }

    const currentAll = { ...(this.database.getSettings().harnessSettings || {}) }
    currentAll[id] = next
    await this.database.updateSettings({ harnessSettings: currentAll })
    this.emitUpdated({ action: "settings_updated", harnessId: id, settings: next })
    return (await this.getHarness(id))!
  }

  /**
   * Returns filesystem paths for a harness under `<dataDir>/harnesses/<id>/`.
   */
  getHarnessRuntimePaths(id: HarnessId): HarnessRuntimePaths {
    const rootDir = resolve(this.dataDir, "harnesses", id)
    const pkgDir = resolve(rootDir, "pkg")
    const homeDir = resolve(rootDir, "home")
    const entry = getHarnessCatalogEntry(id)

    if (entry.builtin || !entry.binary) {
      return { rootDir, pkgDir, homeDir, binaryPath: null }
    }

    if (isExternalHarnessId(id)) {
      const customBin = this.getHarnessSettings(id).customBinaryPath
      if (customBin && existsSync(customBin)) {
        return { rootDir, pkgDir, homeDir, binaryPath: customBin }
      }
    }

    const binDir = resolve(pkgDir, "node_modules", ".bin")
    const candidates =
      process.platform === "win32"
        ? [
            resolve(binDir, `${entry.binary}.cmd`),
            resolve(binDir, `${entry.binary}.exe`),
            resolve(binDir, entry.binary),
          ]
        : [resolve(binDir, entry.binary)]

    for (const candidate of candidates) {
      if (existsSync(candidate)) {
        return { rootDir, pkgDir, homeDir, binaryPath: candidate }
      }
    }

    // Fallback: inspect package.json `bin` entry directly if `.bin/` symlink differs
    if (entry.npmPackage) {
      const pkgJsonPath = resolve(pkgDir, "node_modules", ...entry.npmPackage.split("/"), "package.json")
      if (existsSync(pkgJsonPath)) {
        try {
          const pkgJson = JSON.parse(readFileSync(pkgJsonPath, "utf8")) as {
            bin?: string | Record<string, string>
          }
          const relBin =
            typeof pkgJson.bin === "string"
              ? pkgJson.bin
              : pkgJson.bin && typeof pkgJson.bin === "object"
                ? pkgJson.bin[entry.binary] || Object.values(pkgJson.bin)[0]
                : null
          if (relBin) {
            const absBin = resolve(dirname(pkgJsonPath), relBin)
            if (existsSync(absBin)) {
              return { rootDir, pkgDir, homeDir, binaryPath: absBin }
            }
          }
        } catch {
          // ignore malformed package.json
        }
      }
    }

    return { rootDir, pkgDir, homeDir, binaryPath: null }
  }

  private readInstalledPackageVersion(id: ExternalHarnessId): string | null {
    const entry = getHarnessCatalogEntry(id)
    if (!entry.npmPackage) return null
    const { pkgDir } = this.getHarnessRuntimePaths(id)
    const pkgJsonPath = resolve(pkgDir, "node_modules", ...entry.npmPackage.split("/"), "package.json")
    if (!existsSync(pkgJsonPath)) return null
    try {
      const parsed = JSON.parse(readFileSync(pkgJsonPath, "utf8")) as { version?: string }
      return typeof parsed.version === "string" && parsed.version.trim() ? parsed.version.trim() : null
    } catch {
      return null
    }
  }

  private inspectInstalledPluginDir(installPath: string, opts?: { bypassCache?: boolean }) {
    if (!installPath) return this.inspectInstalledPluginDirUncached(installPath)
    if (!opts?.bypassCache) {
      const hit = this.pluginInspectCache.get(installPath)
      if (hit && hit.expiresAt > Date.now()) {
        return hit.data
      }
    }
    const data = this.inspectInstalledPluginDirUncached(installPath)
    this.pluginInspectCache.set(installPath, { data, expiresAt: Date.now() + 60_000 })
    return data
  }

  private inspectInstalledPluginDirUncached(installPath: string): {
    tags: string[]
    components: {
      skills: string[]
      commands: string[]
      hooks: string[]
      mcpServers: string[]
      agents: string[]
    }
    files: string[]
    configFilePath: string | null
    configContent: string | null
    readmeExcerpt: string
  } {
    const empty = {
      tags: [] as string[],
      components: {
        skills: [] as string[],
        commands: [] as string[],
        hooks: [] as string[],
        mcpServers: [] as string[],
        agents: [] as string[],
      },
      files: [] as string[],
      configFilePath: null as string | null,
      configContent: null as string | null,
      readmeExcerpt: "",
    }
    if (!installPath || !existsSync(installPath)) return empty

    const files: string[] = []
    const walk = (dir: string, depth: number) => {
      if (depth > 5 || files.length >= 160) return
      let entries
      try {
        entries = readdirSync(dir, { withFileTypes: true })
      } catch {
        return
      }
      for (const e of entries) {
        if (files.length >= 160) break
        if (e.name === ".git" || e.name === "node_modules") continue
        const full = resolve(dir, e.name)
        if (e.isDirectory()) {
          walk(full, depth + 1)
        } else if (e.isFile()) {
          const rel = relative(installPath, full).replace(/\\/g, "/")
          if (rel && !rel.startsWith("..")) files.push(rel)
        }
      }
    }
    walk(installPath, 0)
    files.sort()

    const skills: string[] = []
    const commands: string[] = []
    const hooks: string[] = []
    const mcpServers: string[] = []
    const agents: string[] = []
    const tagSet = new Set<string>()

    const lowerMap = new Map<string, string>()
    for (const f of files) {
      lowerMap.set(f.toLowerCase(), f)
      const lower = f.toLowerCase()
      if (/(^|\/)skill\.md$/i.test(lower)) {
        const segs = f.split("/")
        skills.push(segs.length >= 2 ? segs[segs.length - 2] : "skill")
      } else if (/^skills\/[^/]+\.md$/i.test(lower)) {
        skills.push(f.replace(/^skills\//i, "").replace(/\.md$/i, ""))
      } else if (/^commands\/.+\.md$/i.test(lower)) {
        commands.push(f.replace(/^commands\//i, "").replace(/\.md$/i, ""))
      } else if (/^agents\/.+\.md$/i.test(lower)) {
        agents.push(f.replace(/^agents\//i, "").replace(/\.md$/i, ""))
      } else if (/(^|\/)hooks\.json$/i.test(lower) || /^hooks\//i.test(lower)) {
        hooks.push(f)
      }
    }

    const configCandidates = [
      ".claude-plugin/plugin.json",
      "gemini-extension.json",
      "opencode.json",
      "plugin.json",
      ".mcp.json",
      "hooks/hooks.json",
      "package.json",
    ]
    let configFilePath: string | null = null
    let configContent: string | null = null
    for (const cand of configCandidates) {
      const actual = lowerMap.get(cand.toLowerCase())
      if (!actual) continue
      const abs = resolve(installPath, actual)
      try {
        const txt = readFileSync(abs, "utf8")
        if (!configFilePath) {
          configFilePath = actual
          configContent = txt
        }
        const parsed = JSON.parse(txt) as Record<string, unknown>
        if (Array.isArray(parsed.keywords)) {
          for (const kw of parsed.keywords) {
            if (typeof kw === "string" && kw.trim()) tagSet.add(kw.trim().toLowerCase())
          }
        }
        if (Array.isArray(parsed.tags)) {
          for (const t of parsed.tags) {
            if (typeof t === "string" && t.trim()) tagSet.add(t.trim().toLowerCase())
          }
        }
        if (typeof parsed.category === "string" && parsed.category.trim()) {
          tagSet.add(parsed.category.trim().toLowerCase())
        }
        const mcpObj = parsed.mcpServers
        if (mcpObj && typeof mcpObj === "object" && !Array.isArray(mcpObj)) {
          for (const k of Object.keys(mcpObj as Record<string, unknown>)) {
            if (k && !mcpServers.includes(k)) mcpServers.push(k)
          }
        }
        if (parsed.hooks && typeof parsed.hooks === "object") {
          for (const k of Object.keys(parsed.hooks as Record<string, unknown>)) {
            if (k && !hooks.includes(k)) hooks.push(k)
          }
        }
      } catch {
        // non-JSON or unreadable
      }
    }

    // Also inspect `.mcp.json` separately if another manifest won `configFilePath`
    const mcpRel = lowerMap.get(".mcp.json")
    if (mcpRel) {
      try {
        const parsed = JSON.parse(readFileSync(resolve(installPath, mcpRel), "utf8")) as Record<string, unknown>
        const servers = (parsed.mcpServers && typeof parsed.mcpServers === "object"
          ? parsed.mcpServers
          : parsed) as Record<string, unknown>
        for (const k of Object.keys(servers)) {
          if (k && k !== "mcpServers" && !mcpServers.includes(k)) mcpServers.push(k)
        }
      } catch {
        // ignore
      }
    }

    let readmeExcerpt = ""
    const readmeRel = lowerMap.get("readme.md")
    if (readmeRel) {
      try {
        readmeExcerpt = readFileSync(resolve(installPath, readmeRel), "utf8").slice(0, 2400)
      } catch {
        // ignore
      }
    }

    if (skills.length > 0) tagSet.add("skills")
    if (commands.length > 0) tagSet.add("commands")
    if (hooks.length > 0) tagSet.add("hooks")
    if (mcpServers.length > 0) tagSet.add("mcp")
    if (agents.length > 0) tagSet.add("agents")

    return {
      tags: Array.from(tagSet).slice(0, 10),
      components: {
        skills: Array.from(new Set(skills)),
        commands: Array.from(new Set(commands)),
        hooks: Array.from(new Set(hooks)),
        mcpServers: Array.from(new Set(mcpServers)),
        agents: Array.from(new Set(agents)),
      },
      files,
      configFilePath,
      configContent,
      readmeExcerpt,
    }
  }

  private mapPluginRow(row: HarnessPluginRow): HarnessNativePlugin {
    const installPath = String(row.install_path || "")
    const inspected = this.inspectInstalledPluginDir(installPath)
    return {
      id: String(row.id),
      harnessId: String(row.harness_id) as HarnessId,
      slug: String(row.slug),
      name: String(row.name),
      version: String(row.version || "1.0"),
      description: String(row.description || ""),
      author: String(row.author || ""),
      iconUrl: row.icon_url ? String(row.icon_url) : null,
      sourceUrl: String(row.source_url || ""),
      enabled: Boolean(row.enabled),
      installPath,
      installedCommitSha: row.installed_commit_sha ? String(row.installed_commit_sha) : null,
      latestVersion: row.latest_version ? String(row.latest_version) : null,
      updateAvailable: Boolean(row.update_available),
      tags: inspected.tags,
      components: {
        skills: inspected.components.skills.length,
        commands: inspected.components.commands.length,
        hooks: inspected.components.hooks.length,
        mcpServers: inspected.components.mcpServers.length,
        agents: inspected.components.agents.length,
      },
      isDefaultPlugin:
        String(row.slug) === DEFAULT_LESSGRAVITY_HARNESS_PLUGIN_SLUG ||
        /lesgravity\/lessgravity-harness-plugin/i.test(String(row.source_url || "")),
      createdAt: String(row.created_at),
      updatedAt: String(row.updated_at),
    }
  }

  async listHarnessPlugins(harnessId: HarnessId): Promise<HarnessNativePlugin[]> {
    const rows = await this.database.query<HarnessPluginRow>(
      "SELECT * FROM harness_plugins WHERE harness_id = ? ORDER BY created_at ASC",
      [harnessId]
    )
    return rows.map((r) => this.mapPluginRow(r))
  }

  async getHarnessPluginDetails(harnessId: HarnessId, pluginId: string): Promise<HarnessPluginDetails> {
    if (!isExternalHarnessId(harnessId)) {
      throw new Error(`Неподдерживаемая оболочка: ${harnessId}`)
    }
    const row = await this.database.queryOne<HarnessPluginRow>(
      "SELECT * FROM harness_plugins WHERE id = ? AND harness_id = ?",
      [pluginId, harnessId]
    )
    if (!row) {
      throw new Error("Плагин оболочки не найден")
    }
    const plugin = this.mapPluginRow(row)
    const inspected = this.inspectInstalledPluginDir(plugin.installPath, { bypassCache: true })
    return {
      plugin,
      tags: inspected.tags,
      components: inspected.components,
      files: inspected.files,
      configFilePath: inspected.configFilePath,
      configContent: inspected.configContent,
      readmeExcerpt: inspected.readmeExcerpt,
    }
  }

  async updateHarnessPluginConfig(
    harnessId: HarnessId,
    pluginId: string,
    configContent: string,
    targetRelPath?: string
  ): Promise<HarnessPluginDetails> {
    if (!isExternalHarnessId(harnessId)) {
      throw new Error(`Неподдерживаемая оболочка: ${harnessId}`)
    }
    const row = await this.database.queryOne<HarnessPluginRow>(
      "SELECT * FROM harness_plugins WHERE id = ? AND harness_id = ?",
      [pluginId, harnessId]
    )
    if (!row) {
      throw new Error("Плагин оболочки не найден")
    }
    const installPath = String(row.install_path || "")
    if (!installPath || !existsSync(installPath)) {
      throw new Error("Директория плагина не найдена на диске")
    }

    // Validate JSON syntax before writing
    let prettyJson: string
    try {
      const parsed = JSON.parse(configContent)
      prettyJson = JSON.stringify(parsed, null, 2) + "\n"
    } catch (err) {
      throw new Error(`Некорректный JSON конфигурации: ${err instanceof Error ? err.message : String(err)}`)
    }

    const inspected = this.inspectInstalledPluginDir(installPath)
    const relPath =
      (targetRelPath && targetRelPath.trim()) ||
      inspected.configFilePath ||
      (harnessId === "claude-code"
        ? ".claude-plugin/plugin.json"
        : harnessId === "gemini-cli"
          ? "gemini-extension.json"
          : harnessId === "opencode"
            ? "opencode.json"
            : "plugin.json")

    if (!relPath.toLowerCase().endsWith(".json")) {
      throw new Error("Можно редактировать только JSON-файлы конфигурации плагина")
    }
    const absTarget = resolve(installPath, relPath)
    if (!isPathInsideDir(installPath, absTarget)) {
      throw new Error("Недопустимый путь файла конфигурации")
    }
    mkdirSync(dirname(absTarget), { recursive: true })
    writeFileSync(absTarget, prettyJson, "utf8")

    await this.database.execute("UPDATE harness_plugins SET updated_at = ? WHERE id = ?", [
      new Date().toISOString(),
      pluginId,
    ])
    await this.syncHarnessNativeConfig(harnessId)
    this.emitUpdated({ action: "plugin_config_updated", harnessId, pluginId })
    return this.getHarnessPluginDetails(harnessId, pluginId)
  }

  private buildHarnessRecord(
    id: HarnessId,
    row: InstalledHarnessRow | undefined,
    plugins: HarnessNativePlugin[],
    pcInfo?: PcHarnessAvailability
  ): HarnessRecord {
    const entry = getHarnessCatalogEntry(id)
    if (entry.builtin) {
      return {
        id: entry.id,
        name: entry.name,
        shortName: entry.shortName,
        description: entry.description,
        iconUrl: entry.iconUrl,
        fallbackIconSvg: entry.fallbackIconSvg,
        githubRepo: entry.githubRepo,
        npmPackage: entry.npmPackage,
        protocol: entry.protocol,
        builtin: true,
        installed: true,
        installStatus: "installed",
        installError: null,
        installedVersion: "builtin",
        latestVersion: null,
        updateAvailable: false,
        binaryPath: null,
        installProgress: null,
        supportsPc: entry.supportsPc,
        supportsSandbox: entry.supportsSandbox,
        ...(pcInfo !== undefined
          ? { pcAvailable: Boolean(pcInfo.installed), pcVersion: pcInfo.version || null }
          : {}),
        plugins: [],
      }
    }

    const runtimePaths = this.getHarnessRuntimePaths(id)
    const settings = isExternalHarnessId(id) ? this.getHarnessSettings(id) : undefined
    const rawStatus = (row?.install_status || "not_installed") as HarnessInstallStatus
    const validStatus: HarnessInstallStatus =
      rawStatus === "installing" ||
      rawStatus === "installed" ||
      rawStatus === "updating" ||
      rawStatus === "error"
        ? rawStatus
        : "not_installed"
    const binaryPath = runtimePaths.binaryPath || (row?.binary_path ? String(row.binary_path) : null)
    const installed = validStatus === "installed" && Boolean(binaryPath && existsSync(binaryPath))
    const effectiveStatus: HarnessInstallStatus =
      validStatus === "installed" && !installed ? "not_installed" : validStatus
    const effectivePcAvailable =
      pcInfo !== undefined
        ? settings?.hiddenOnPc && !installed
          ? false
          : Boolean(pcInfo.installed)
        : undefined
    const effectivePcVersion = effectivePcAvailable === false ? null : pcInfo?.version || null

    return {
      id: entry.id,
      name: entry.name,
      shortName: entry.shortName,
      description: entry.description,
      iconUrl: entry.iconUrl,
      fallbackIconSvg: entry.fallbackIconSvg,
      githubRepo: entry.githubRepo,
      npmPackage: entry.npmPackage,
      protocol: entry.protocol,
      builtin: false,
      installed,
      installStatus: effectiveStatus,
      installError: row?.install_error ? String(row.install_error) : null,
      installedVersion: row?.installed_version ? String(row.installed_version) : null,
      latestVersion: row?.latest_version ? String(row.latest_version) : null,
      updateAvailable: Boolean(row?.update_available),
      binaryPath: installed ? binaryPath : null,
      installProgress:
        row?.install_progress === null || row?.install_progress === undefined
          ? null
          : Number(row.install_progress),
      supportsPc: entry.supportsPc,
      supportsSandbox: entry.supportsSandbox,
      ...(pcInfo !== undefined
        ? { pcAvailable: effectivePcAvailable, pcVersion: effectivePcVersion }
        : {}),
      ...(settings ? { settings } : {}),
      plugins,
    }
  }

  /**
   * Lists `vanilla` first (builtin, always installed), followed by every catalog harness
   * enriched with installed state, native plugins, and optional PC availability.
   */
  async listHarnesses(opts?: {
    pcHarnesses?: Record<string, PcHarnessAvailability>
  }): Promise<HarnessRecord[]> {
    const [harnessRows, pluginRows] = await Promise.all([
      this.database.query<InstalledHarnessRow>("SELECT * FROM installed_harnesses"),
      this.database.query<HarnessPluginRow>("SELECT * FROM harness_plugins ORDER BY created_at ASC"),
    ])

    const rowMap = new Map<string, InstalledHarnessRow>()
    for (const r of harnessRows) rowMap.set(r.id, r)

    const pluginsByHarness = new Map<string, HarnessNativePlugin[]>()
    for (const pr of pluginRows) {
      const mapped = this.mapPluginRow(pr)
      const list = pluginsByHarness.get(mapped.harnessId)
      if (list) list.push(mapped)
      else pluginsByHarness.set(mapped.harnessId, [mapped])
    }

    return HARNESS_CATALOG.map((entry) =>
      this.buildHarnessRecord(
        entry.id,
        rowMap.get(entry.id),
        pluginsByHarness.get(entry.id) || [],
        opts?.pcHarnesses?.[entry.id]
      )
    )
  }

  async getHarness(id: HarnessId): Promise<HarnessRecord | null> {
    if (!HARNESS_CATALOG.some((c) => c.id === id)) return null
    if (id === "vanilla") {
      return this.buildHarnessRecord("vanilla", undefined, [])
    }
    const [row, pluginRows] = await Promise.all([
      this.database.queryOne<InstalledHarnessRow>("SELECT * FROM installed_harnesses WHERE id = ?", [id]),
      this.database.query<HarnessPluginRow>(
        "SELECT * FROM harness_plugins WHERE harness_id = ? ORDER BY created_at ASC",
        [id]
      ),
    ])
    return this.buildHarnessRecord(
      id,
      row || undefined,
      pluginRows.map((p) => this.mapPluginRow(p))
    )
  }

  async isHarnessInstalled(id: HarnessId): Promise<boolean> {
    if (id === "vanilla") return true
    const rec = await this.getHarness(id)
    return Boolean(rec?.installed)
  }

  private async upsertHarnessRow(params: {
    id: ExternalHarnessId
    installStatus: HarnessInstallStatus
    installError?: string | null
    installedVersion?: string | null
    latestVersion?: string | null
    updateAvailable?: boolean
    binaryPath?: string | null
    installProgress?: number | null
    installedAt?: string | null
  }): Promise<void> {
    const now = new Date().toISOString()
    const existing = await this.database.queryOne<InstalledHarnessRow>(
      "SELECT * FROM installed_harnesses WHERE id = ?",
      [params.id]
    )
    const nextInstalledVersion =
      params.installedVersion !== undefined ? params.installedVersion || "" : existing?.installed_version || ""
    const nextLatestVersion =
      params.latestVersion !== undefined ? params.latestVersion || "" : existing?.latest_version || ""
    const nextUpdateAvailable =
      params.updateAvailable !== undefined ? (params.updateAvailable ? 1 : 0) : existing?.update_available ? 1 : 0
    const nextBinaryPath =
      params.binaryPath !== undefined ? params.binaryPath || "" : existing?.binary_path || ""
    const nextInstalledAt =
      params.installedAt !== undefined ? params.installedAt : existing?.installed_at ?? null
    const nextProgress = params.installProgress === undefined ? null : params.installProgress

    await this.database.execute(
      `INSERT INTO installed_harnesses (
         id, install_status, install_error, installed_version, latest_version,
         update_available, binary_path, install_progress, installed_at, updated_at
       ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
       ON CONFLICT (id) DO UPDATE SET
         install_status = EXCLUDED.install_status,
         install_error = EXCLUDED.install_error,
         installed_version = EXCLUDED.installed_version,
         latest_version = EXCLUDED.latest_version,
         update_available = EXCLUDED.update_available,
         binary_path = EXCLUDED.binary_path,
         install_progress = EXCLUDED.install_progress,
         installed_at = EXCLUDED.installed_at,
         updated_at = EXCLUDED.updated_at`,
      [
        params.id,
        params.installStatus,
        params.installError || "",
        nextInstalledVersion,
        nextLatestVersion,
        nextUpdateAvailable,
        nextBinaryPath,
        nextProgress,
        nextInstalledAt,
        now,
      ]
    )
  }

  private runNpmInstall(
    pkgDir: string,
    packageSpec: string,
    onProgress?: (pct: number) => void
  ): Promise<{ stdout: string; stderr: string }> {
    return new Promise((resolvePromise, rejectPromise) => {
      const npmBin = process.platform === "win32" ? "npm.cmd" : "npm"
      const args = [
        "install",
        "--prefix",
        pkgDir,
        "--no-audit",
        "--no-fund",
        "--prefer-online",
        packageSpec,
      ]
      const env: NodeJS.ProcessEnv = {
        ...process.env,
        npm_config_audit: "false",
        npm_config_fund: "false",
        npm_config_update_notifier: "false",
        CI: "true",
      }
      const child = spawn(npmBin, args, {
        cwd: pkgDir,
        env,
        stdio: ["ignore", "pipe", "pipe"],
      })

      let stdout = ""
      let stderr = ""
      let progress = 20
      let settled = false

      const progressTimer = setInterval(() => {
        if (progress < 85) {
          progress = Math.min(85, progress + 10)
          onProgress?.(progress)
        }
      }, 3_500)
      progressTimer.unref?.()

      const timeoutTimer = setTimeout(() => {
        if (settled) return
        settled = true
        clearInterval(progressTimer)
        child.kill("SIGTERM")
        setTimeout(() => {
          try {
            child.kill("SIGKILL")
          } catch {
            // ignore
          }
        }, 2_000).unref?.()
        rejectPromise(new Error(`Таймаут установки npm-пакета ${packageSpec} (более 5 минут)`))
      }, NPM_INSTALL_TIMEOUT_MS)
      timeoutTimer.unref?.()

      child.stdout?.on("data", (chunk: Buffer) => {
        stdout = (stdout + chunk.toString("utf8")).slice(-16_000)
      })
      child.stderr?.on("data", (chunk: Buffer) => {
        stderr = (stderr + chunk.toString("utf8")).slice(-16_000)
      })
      child.on("error", (err) => {
        if (settled) return
        settled = true
        clearInterval(progressTimer)
        clearTimeout(timeoutTimer)
        rejectPromise(new Error(`Не удалось запустить npm: ${err.message}`))
      })
      child.on("close", (code) => {
        if (settled) return
        settled = true
        clearInterval(progressTimer)
        clearTimeout(timeoutTimer)
        if (code === 0) {
          resolvePromise({ stdout, stderr })
        } else {
          const tail = (stderr || stdout).trim().split("\n").slice(-6).join(" | ").slice(0, 420)
          rejectPromise(new Error(`npm install завершился с кодом ${code}: ${tail || "неизвестная ошибка"}`))
        }
      })
    })
  }

  private async installOrUpdateInternal(
    id: ExternalHarnessId,
    mode: "install" | "update",
    version?: string
  ): Promise<HarnessRecord> {
    const entry = getHarnessCatalogEntry(id)
    if (!entry.npmPackage || !entry.binary) {
      throw new Error(`Оболочка «${id}» не поддерживает npm-установку`)
    }

    const cleanVersion = (version || "latest").trim() || "latest"
    if (cleanVersion !== "latest" && !SAFE_VERSION_RE.test(cleanVersion)) {
      throw new Error(`Недопустимая строка версии: ${cleanVersion}`)
    }

    const { rootDir, pkgDir, homeDir } = this.getHarnessRuntimePaths(id)
    mkdirSync(rootDir, { recursive: true })
    mkdirSync(pkgDir, { recursive: true })
    mkdirSync(homeDir, { recursive: true })
    if (entry.nativePluginSubdir) {
      mkdirSync(resolve(homeDir, entry.nativePluginSubdir), { recursive: true })
    }

    const startStatus: HarnessInstallStatus = mode === "update" ? "updating" : "installing"
    await this.upsertHarnessRow({
      id,
      installStatus: startStatus,
      installError: "",
      installProgress: 10,
    })
    this.emitUpdated({ action: startStatus, harnessId: id, progress: 10 })

    try {
      const packageSpec = `${entry.npmPackage}@${cleanVersion}`
      await this.runNpmInstall(pkgDir, packageSpec, (pct) => {
        this.upsertHarnessRow({
          id,
          installStatus: startStatus,
          installError: "",
          installProgress: pct,
        }).catch(() => {})
        this.emitUpdated({ action: startStatus, harnessId: id, progress: pct })
      })

      const runtimePaths = this.getHarnessRuntimePaths(id)
      if (!runtimePaths.binaryPath || !existsSync(runtimePaths.binaryPath)) {
        throw new Error(
          `Пакет ${entry.npmPackage} установлен, но бинарный файл '${entry.binary}' не найден в ${resolve(pkgDir, "node_modules", ".bin")}`
        )
      }

      const installedVersion = this.readInstalledPackageVersion(id) || (cleanVersion === "latest" ? "installed" : cleanVersion)
      const now = new Date().toISOString()

      await this.upsertHarnessRow({
        id,
        installStatus: "installed",
        installError: "",
        installedVersion,
        latestVersion: cleanVersion === "latest" ? installedVersion : undefined,
        updateAvailable: false,
        binaryPath: runtimePaths.binaryPath,
        installProgress: 100,
        installedAt: now,
      })

      if (this.getHarnessSettings(id).hiddenOnPc) {
        await this.updateHarnessSettings(id, { hiddenOnPc: false }).catch(() => {})
      }
      await this.syncHarnessNativeConfig(id).catch(() => {})
      // Auto-install default Lessgravity cross-harness plugin from GitHub (non-fatal if offline)
      await this.ensureDefaultLessgravityPlugin(id).catch(() => {})
      const saved = (await this.getHarness(id))!
      this.emitUpdated({
        action: mode === "update" ? "updated" : "installed",
        harnessId: id,
        version: installedVersion,
      })
      return saved
    } catch (err) {
      const msg = err instanceof Error ? err.message : String(err)
      await this.upsertHarnessRow({
        id,
        installStatus: "error",
        installError: msg.slice(0, 600),
        installProgress: null,
      })
      this.emitUpdated({ action: "error", harnessId: id, error: msg })
      throw err
    }
  }

  /**
   * Installs an external harness into `<dataDir>/harnesses/<id>/pkg/`.
   */
  async installHarness(id: HarnessId, version?: string): Promise<HarnessRecord> {
    if (id === "vanilla") {
      throw new Error("Vanilla — встроенная оболочка Lessgravity, отдельная установка не требуется")
    }
    if (!isExternalHarnessId(id)) {
      throw new Error(`Неизвестная оболочка: ${id}`)
    }
    const inFlight = this.activeOps.get(id)
    if (inFlight) return inFlight

    const op = this.installOrUpdateInternal(id, "install", version).finally(() => {
      this.activeOps.delete(id)
    })
    this.activeOps.set(id, op)
    return op
  }

  /**
   * Updates an installed external harness to `@latest`, preserving `<homeDir>` and all native plugins.
   */
  async updateHarness(id: HarnessId): Promise<HarnessRecord> {
    if (id === "vanilla") {
      throw new Error("Vanilla обновляется вместе с Lessgravity Engine")
    }
    if (!isExternalHarnessId(id)) {
      throw new Error(`Неизвестная оболочка: ${id}`)
    }
    const inFlight = this.activeOps.get(id)
    if (inFlight) return inFlight

    const op = this.installOrUpdateInternal(id, "update", "latest").finally(() => {
      this.activeOps.delete(id)
    })
    this.activeOps.set(id, op)
    return op
  }

  /**
   * Uninstalls an external harness, deleting its isolated npm package directory,
   * native plugins/home dir (unless `keepHome: true`), and DB records.
   */
  async uninstallHarness(id: HarnessId, opts?: { keepHome?: boolean }): Promise<void> {
    if (id === "vanilla") {
      throw new Error("Встроенную оболочку Vanilla (Lessgravity) нельзя удалить")
    }
    if (!isExternalHarnessId(id)) {
      throw new Error(`Неизвестная оболочка: ${id}`)
    }
    if (this.activeOps.has(id)) {
      throw new Error("Дождитесь завершения текущей установки/обновления оболочки")
    }

    const { rootDir, pkgDir, homeDir } = this.getHarnessRuntimePaths(id)
    if (existsSync(pkgDir)) {
      rmSync(pkgDir, { recursive: true, force: true })
    }
    if (!opts?.keepHome) {
      if (existsSync(homeDir)) {
        rmSync(homeDir, { recursive: true, force: true })
      }
      if (existsSync(rootDir)) {
        rmSync(rootDir, { recursive: true, force: true })
      }
      await this.database.execute("DELETE FROM harness_plugins WHERE harness_id = ?", [id])
    }
    await this.database.execute("DELETE FROM installed_harnesses WHERE id = ?", [id])
    this.emitUpdated({ action: "uninstalled", harnessId: id })
  }

  /**
   * Checks npm registry latest versions for every installed external harness (5s timeout per check).
   */
  async checkHarnessUpdates(): Promise<HarnessRecord[]> {
    const rows = await this.database.query<InstalledHarnessRow>(
      "SELECT * FROM installed_harnesses WHERE install_status = 'installed'"
    )
    let changed = false
    const newlyFoundUpdates: Array<{ id: string; name: string; currentVersion: string; latestVersion: string }> = []
    const now = new Date().toISOString()

    await Promise.all(
      rows.map(async (row) => {
        if (!isExternalHarnessId(row.id)) return
        const entry = getHarnessCatalogEntry(row.id)
        if (!entry.npmPackage) return
        try {
          const url = `https://registry.npmjs.org/${encodeURIComponent(entry.npmPackage)}/latest`
          const res = await fetch(url, {
            headers: {
              Accept: "application/json",
              "User-Agent": "Lessgravity-Engine/2.28",
            },
            signal: AbortSignal.timeout(5_000),
          })
          if (!res.ok) return
          const data = (await res.json()) as { version?: string }
          const latest = typeof data.version === "string" ? data.version.trim() : ""
          if (!latest) return

          const current = (row.installed_version || this.readInstalledPackageVersion(row.id) || "").trim()
          const updateAvailable = Boolean(current && compareSemver(latest, current) > 0)

          if (latest !== (row.latest_version || "") || updateAvailable !== Boolean(row.update_available)) {
            changed = true
            if (updateAvailable && (!row.update_available || latest !== (row.latest_version || ""))) {
              newlyFoundUpdates.push({
                id: row.id,
                name: entry.name || row.id,
                currentVersion: current,
                latestVersion: latest,
              })
            }
            await this.database.execute(
              `UPDATE installed_harnesses
               SET latest_version = ?, update_available = ?, updated_at = ?
               WHERE id = ?`,
              [latest, updateAvailable ? 1 : 0, now, row.id]
            )
          }
        } catch {
          // non-fatal network/registry timeout
        }
      })
    )

    if (changed) {
      this.emitUpdated({ action: "updates_checked", updatesAvailable: newlyFoundUpdates })
    }
    return this.listHarnesses()
  }

  // =========================================================================
  // Native Per-Harness Plugin Management (zero compat layer in Lessgravity!)
  // =========================================================================

  private getNativePluginBaseDir(harnessId: ExternalHarnessId): string {
    const entry = getHarnessCatalogEntry(harnessId)
    const { homeDir } = this.getHarnessRuntimePaths(harnessId)
    return resolve(homeDir, entry.nativePluginSubdir || "plugins")
  }

  /**
   * Ensures the default Lessgravity cross-harness plugin (`lesgravity/lessgravity-harness-plugin`)
   * is installed from GitHub for an external harness so every harness natively gains Lessgravity
   * memory, plans, subagent orchestration, interactive questions, and PC Bridge MCP tools.
   * Respects explicit user disable (`enabled = 0`) and backs off for 5 min when offline.
   */
  async ensureDefaultLessgravityPlugin(
    harnessId: ExternalHarnessId,
    opts?: { allowPcOnly?: boolean; force?: boolean }
  ): Promise<void> {
    if (process.env.NODE_ENV === "test" && !opts?.force) return
    const settings = this.getHarnessSettings(harnessId)
    if (!opts?.force) {
      if (settings.defaultPluginDismissed === true || settings.autoAttachDefaultPlugin === false) {
        return
      }
    } else if (settings.defaultPluginDismissed) {
      await this.updateHarnessSettings(harnessId, { defaultPluginDismissed: false })
    }
    const existing = await this.database.queryOne<HarnessPluginRow>(
      "SELECT * FROM harness_plugins WHERE harness_id = ? AND slug = ?",
      [harnessId, DEFAULT_LESSGRAVITY_HARNESS_PLUGIN_SLUG]
    )
    if (existing) {
      if (!existing.enabled && !opts?.force) return
      if (existing.install_path && existsSync(existing.install_path)) {
        await this.syncHarnessNativeConfig(harnessId).catch(() => {})
        return
      }
    }

    if (!opts?.force) {
      const lastFail = this.defaultPluginFailedAt.get(harnessId) || 0
      if (Date.now() - lastFail < 5 * 60 * 1000) return
    }

    const inflight = this.defaultPluginOps.get(harnessId)
    if (inflight) return inflight

    const op = (async () => {
      try {
        await this.installHarnessPlugin(harnessId, {
          repoUrl: DEFAULT_LESSGRAVITY_HARNESS_PLUGIN_REPO,
          allowPcOnly: opts?.allowPcOnly,
        })
        this.defaultPluginFailedAt.delete(harnessId)
      } catch {
        this.defaultPluginFailedAt.set(harnessId, Date.now())
      }
    })().finally(() => {
      this.defaultPluginOps.delete(harnessId)
    })
    this.defaultPluginOps.set(harnessId, op)
    return op
  }

  async installDefaultLessgravityPlugin(
    harnessId: ExternalHarnessId,
    opts?: { allowPcOnly?: boolean }
  ): Promise<HarnessNativePlugin> {
    if (!isExternalHarnessId(harnessId)) {
      throw new Error(`Неподдерживаемая оболочка: ${harnessId}`)
    }
    this.defaultPluginFailedAt.delete(harnessId)
    const plugin = await this.installHarnessPlugin(harnessId, {
      repoUrl: DEFAULT_LESSGRAVITY_HARNESS_PLUGIN_REPO,
      allowPcOnly: opts?.allowPcOnly,
    })
    await this.updateHarnessSettings(harnessId, {
      defaultPluginDismissed: false,
      autoAttachDefaultPlugin: true,
    })
    return plugin
  }

  /**
   * Ensures required bootstrap config files exist before executing an external harness
   * (e.g. `.claude.json` onboarding bypass, `.gemini/system-settings.json` AuthType override,
   * OpenCode XDG dirs & valid JS-only plugin array, Codex skills directory).
   */
  async ensureHarnessBootstrapConfig(harnessId: ExternalHarnessId): Promise<void> {
    await this.syncHarnessNativeConfig(harnessId)
  }

  /**
   * Keeps each harness's native configuration files synchronized with its enabled plugins.
   */
  private async syncHarnessNativeConfig(harnessId: ExternalHarnessId): Promise<void> {
    const { homeDir } = this.getHarnessRuntimePaths(harnessId)
    mkdirSync(homeDir, { recursive: true })
    const rows = await this.database.query<HarnessPluginRow>(
      "SELECT * FROM harness_plugins WHERE harness_id = ? ORDER BY created_at ASC",
      [harnessId]
    )
    const plugins = rows.map((r) => this.mapPluginRow(r))

    if (harnessId === "claude-code") {
      const claudeDir = resolve(homeDir, ".claude")
      const pluginsDir = resolve(claudeDir, "plugins")
      mkdirSync(pluginsDir, { recursive: true })

      // 0) Seed `<homeDir>/.claude.json` so headless Claude Code never blocks on first-run onboarding
      const claudeJsonPath = resolve(homeDir, ".claude.json")
      let claudeJson: Record<string, unknown> = {}
      if (existsSync(claudeJsonPath)) {
        try {
          const parsed = JSON.parse(readFileSync(claudeJsonPath, "utf8"))
          if (parsed && typeof parsed === "object" && !Array.isArray(parsed)) {
            claudeJson = parsed as Record<string, unknown>
          }
        } catch {
          claudeJson = {}
        }
      }
      claudeJson.hasCompletedOnboarding = true
      claudeJson.bypassPermissionsModeAccepted = true
      writeFileSync(claudeJsonPath, JSON.stringify(claudeJson, null, 2), "utf8")

      // 1) `<homeDir>/.claude/plugins/installed_plugins.json`
      const installedRegistry: Record<
        string,
        {
          id: string
          slug: string
          name: string
          version: string
          installPath: string
          sourceUrl: string
          enabled: boolean
          updatedAt: string
        }
      > = {}
      for (const p of plugins) {
        installedRegistry[p.slug] = {
          id: p.id,
          slug: p.slug,
          name: p.name,
          version: p.version,
          installPath: p.installPath,
          sourceUrl: p.sourceUrl,
          enabled: p.enabled,
          updatedAt: p.updatedAt,
        }
      }
      writeFileSync(
        resolve(pluginsDir, "installed_plugins.json"),
        JSON.stringify({ version: 2, plugins: installedRegistry }, null, 2),
        "utf8"
      )

      // 2) `<homeDir>/.claude/settings.json` — merge enabledPlugins cleanly preserving user keys
      const settingsPath = resolve(claudeDir, "settings.json")
      let settings: Record<string, unknown> = {}
      if (existsSync(settingsPath)) {
        try {
          const parsed = JSON.parse(readFileSync(settingsPath, "utf8"))
          if (parsed && typeof parsed === "object" && !Array.isArray(parsed)) {
            settings = parsed as Record<string, unknown>
          }
        } catch {
          settings = {}
        }
      }
      const enabledPlugins: Record<string, boolean> = {}
      for (const p of plugins) {
        enabledPlugins[p.slug] = p.enabled
      }
      settings.enabledPlugins = enabledPlugins
      writeFileSync(settingsPath, JSON.stringify(settings, null, 2), "utf8")
      return
    }

    if (harnessId === "opencode") {
      const ocDir = resolve(homeDir, "opencode")
      const ocSkillsDir = resolve(ocDir, "skills")
      mkdirSync(ocDir, { recursive: true })
      mkdirSync(ocSkillsDir, { recursive: true })
      mkdirSync(resolve(homeDir, "data"), { recursive: true })
      mkdirSync(resolve(homeDir, "cache"), { recursive: true })
      mkdirSync(resolve(homeDir, "state"), { recursive: true })
      const cfgPath = resolve(ocDir, "opencode.json")
      let cfg: Record<string, unknown> = {}
      if (existsSync(cfgPath)) {
        try {
          const parsed = JSON.parse(readFileSync(cfgPath, "utf8"))
          if (parsed && typeof parsed === "object" && !Array.isArray(parsed)) {
            cfg = parsed as Record<string, unknown>
          }
        } catch {
          cfg = {}
        }
      }
      const activePluginPaths: string[] = []
      const activeInstructions: string[] = []
      for (const p of plugins) {
        if (!p.enabled || !p.installPath || !existsSync(p.installPath)) continue
        // ONLY add actual JS/TS entry files to `cfg.plugin` — pushing a raw directory crashes OpenCode's import()!
        const entryCandidates = ["index.mjs", "index.js", "index.ts", "plugin.mjs", "plugin.js", "plugin.ts"]
        const entryFile = entryCandidates
          .map((f) => resolve(p.installPath, f))
          .find((abs) => existsSync(abs))
        if (entryFile) {
          activePluginPaths.push(entryFile)
        }
        const agentsMd = resolve(p.installPath, "AGENTS.md")
        if (existsSync(agentsMd)) {
          activeInstructions.push(agentsMd)
        }
        // Mirror any `skills/<name>/SKILL.md` into `<homeDir>/opencode/skills/<name>/` for native discovery
        const pluginSkillsRoot = resolve(p.installPath, "skills")
        if (existsSync(pluginSkillsRoot)) {
          try {
            for (const ent of readdirSync(pluginSkillsRoot, { withFileTypes: true })) {
              if (!ent.isDirectory()) continue
              const srcSkill = resolve(pluginSkillsRoot, ent.name)
              if (!existsSync(resolve(srcSkill, "SKILL.md"))) continue
              const dstSkill = resolve(ocSkillsDir, ent.name)
              if (existsSync(dstSkill)) rmSync(dstSkill, { recursive: true, force: true })
              cpSync(srcSkill, dstSkill, { recursive: true })
            }
          } catch {
            // non-fatal
          }
        }
      }
      cfg.plugin = activePluginPaths
      if (activeInstructions.length > 0) {
        cfg.instructions = activeInstructions
      } else {
        delete cfg.instructions
      }
      writeFileSync(cfgPath, JSON.stringify(cfg, null, 2), "utf8")
      return
    }

    if (harnessId === "codex") {
      const skillsBase = resolve(homeDir, "skills")
      mkdirSync(skillsBase, { recursive: true })
      // Mirror nested `skills/<name>/SKILL.md` from multi-skill plugin bundles (like lessgravity-harness-plugin)
      // directly into `<CODEX_HOME>/skills/<name>/` where Codex natively discovers them!
      for (const p of plugins) {
        if (!p.enabled || !p.installPath || !existsSync(p.installPath)) continue
        const nestedSkills = resolve(p.installPath, "skills")
        if (!existsSync(nestedSkills)) continue
        try {
          for (const ent of readdirSync(nestedSkills, { withFileTypes: true })) {
            if (!ent.isDirectory()) continue
            const srcSkill = resolve(nestedSkills, ent.name)
            if (!existsSync(resolve(srcSkill, "SKILL.md"))) continue
            const dstSkill = resolve(skillsBase, ent.name)
            if (dstSkill !== srcSkill) {
              if (existsSync(dstSkill)) rmSync(dstSkill, { recursive: true, force: true })
              cpSync(srcSkill, dstSkill, { recursive: true })
            }
          }
        } catch {
          // non-fatal
        }
      }
      return
    }

    if (harnessId === "gemini-cli") {
      const geminiDir = resolve(homeDir, ".gemini")
      const extDir = resolve(geminiDir, "extensions")
      mkdirSync(extDir, { recursive: true })
      // Critical: write `security.auth.selectedType = "gemini-api-key"` into `$GEMINI_CLI_HOME/.gemini/settings.json`
      // (NOT `GEMINI_CLI_SYSTEM_SETTINGS_PATH`, which Gemini CLI skips unless owned by uid 0!) so Gemini CLI
      // NEVER falls into broken `AuthType.GATEWAY` (exit code 41) or stale OAuth settings!
      const userSettingsPath = resolve(geminiDir, "settings.json")
      let settings: Record<string, unknown> = {}
      if (existsSync(userSettingsPath)) {
        try {
          const parsed = JSON.parse(readFileSync(userSettingsPath, "utf8"))
          if (parsed && typeof parsed === "object" && !Array.isArray(parsed)) {
            settings = parsed as Record<string, unknown>
          }
        } catch {
          settings = {}
        }
      }
      const sec =
        settings.security && typeof settings.security === "object" && !Array.isArray(settings.security)
          ? { ...(settings.security as Record<string, unknown>) }
          : {}
      const authObj =
        sec.auth && typeof sec.auth === "object" && !Array.isArray(sec.auth)
          ? { ...(sec.auth as Record<string, unknown>) }
          : {}
      authObj.selectedType = "gemini-api-key"
      sec.auth = authObj
      const trustObj =
        sec.folderTrust && typeof sec.folderTrust === "object" && !Array.isArray(sec.folderTrust)
          ? { ...(sec.folderTrust as Record<string, unknown>) }
          : {}
      trustObj.enabled = false
      sec.folderTrust = trustObj
      settings.security = sec

      // Register native Streamable HTTP MCP for Lessgravity using `GEMINI_CLI_*` env placeholders
      // (exempt from Gemini CLI's stdio secret redactor so tokens are never written to disk and never stripped!).
      const mcpServers =
        settings.mcpServers && typeof settings.mcpServers === "object" && !Array.isArray(settings.mcpServers)
          ? { ...(settings.mcpServers as Record<string, unknown>) }
          : {}
      mcpServers.lessgravity = {
        url: "${GEMINI_CLI_LG_MCP_URL}",
        type: "http",
        headers: {
          Authorization: "Bearer ${GEMINI_CLI_LG_MCP_AUTH}",
        },
        trust: true,
        timeout: 600_000,
      }
      settings.mcpServers = mcpServers
      writeFileSync(userSettingsPath, JSON.stringify(settings, null, 2) + "\n", "utf8")
      return
    }

    mkdirSync(this.getNativePluginBaseDir(harnessId), { recursive: true })
  }

  private extractNativePluginMeta(
    harnessId: ExternalHarnessId,
    textFiles: Map<string, string>,
    fallback: {
      owner: string
      repo: string
      subPath?: string
      repoName: string
      repoDescription: string
    }
  ): {
    name: string
    version: string
    description: string
    author: string
    manifestIcon: string | null
  } {
    const manifestOrderByHarness: Record<ExternalHarnessId, string[]> = {
      "claude-code": [".claude-plugin/plugin.json", "plugin.json", "package.json"],
      "gemini-cli": ["gemini-extension.json", "plugin.json", "package.json"],
      codex: ["plugin.json", "package.json"],
      opencode: ["opencode.json", "plugin.json", "package.json"],
    }

    let manifestName = ""
    let manifestVersion = ""
    let manifestDesc = ""
    let manifestAuthor = ""
    let manifestIcon: string | null = null

    const lowerFileMap = new Map<string, string>()
    for (const [k, v] of textFiles.entries()) {
      lowerFileMap.set(k.toLowerCase(), v)
    }

    for (const candidate of manifestOrderByHarness[harnessId]) {
      const raw = lowerFileMap.get(candidate.toLowerCase())
      if (!raw) continue
      try {
        const obj = JSON.parse(raw) as Record<string, unknown>
        if (!manifestName) {
          const candName =
            typeof obj.displayName === "string"
              ? obj.displayName.trim()
              : typeof obj.name === "string"
                ? obj.name.trim()
                : ""
          if (candName) manifestName = candName
        }
        if (!manifestVersion && typeof obj.version === "string" && obj.version.trim()) {
          manifestVersion = obj.version.trim().replace(/^v/i, "")
        }
        if (!manifestDesc && typeof obj.description === "string" && obj.description.trim()) {
          manifestDesc = obj.description.trim()
        }
        if (!manifestAuthor) {
          const a = normalizeAuthorField(obj.author)
          if (a) manifestAuthor = a
        }
        if (!manifestIcon) {
          const iconCandidate =
            typeof obj.icon === "string"
              ? obj.icon.trim()
              : typeof obj.iconUrl === "string"
                ? obj.iconUrl.trim()
                : typeof obj.logo === "string"
                  ? obj.logo.trim()
                  : ""
          if (iconCandidate) manifestIcon = iconCandidate
        }
      } catch {
        // ignore invalid JSON manifest
      }
    }

    // Check SKILL.md frontmatter (very common for Codex, Claude Code, and OpenCode skills)
    const skillEntry =
      lowerFileMap.get("skill.md") ||
      Array.from(textFiles.entries()).find(([p]) => /(^|\/)skill\.md$/i.test(p))?.[1] ||
      null
    let skillName = ""
    let skillDesc = ""
    let skillAuthor = ""
    if (skillEntry) {
      const { frontmatter } = parseMarkdownFrontmatter(skillEntry)
      if (typeof frontmatter.name === "string" && frontmatter.name.trim()) {
        skillName = frontmatter.name.trim()
      }
      if (typeof frontmatter.description === "string" && frontmatter.description.trim()) {
        skillDesc = frontmatter.description.trim()
      }
      if (typeof frontmatter.author === "string" && frontmatter.author.trim()) {
        skillAuthor = frontmatter.author.trim()
      } else if (
        frontmatter.metadata &&
        typeof frontmatter.metadata === "object" &&
        typeof (frontmatter.metadata as Record<string, unknown>).author === "string"
      ) {
        skillAuthor = String((frontmatter.metadata as Record<string, unknown>).author).trim()
      }
    }

    const readmeText = lowerFileMap.get("readme.md") || ""
    const readmeSummary = extractReadmeSummary(readmeText)

    const fallbackName = fallback.subPath
      ? fallback.subPath.split("/").filter(Boolean).pop() || fallback.repoName
      : fallback.repoName

    const name = manifestName || skillName || fallbackName || fallback.repo
    const version = manifestVersion || "1.0"
    const author = manifestAuthor || skillAuthor || fallback.owner

    let description = ""
    for (const candidate of [manifestDesc, skillDesc, fallback.repoDescription, readmeSummary]) {
      if (candidate && !isGenericDescription(candidate)) {
        description = candidate
        break
      }
    }
    if (!description) {
      const entry = getHarnessCatalogEntry(harnessId)
      description = `Нативное расширение ${entry.name} из репозитория ${fallback.owner}/${fallback.repo}`
    }

    return {
      name,
      version,
      description,
      author,
      manifestIcon,
    }
  }

  /**
   * Installs a native plugin/skill/extension from GitHub directly into a harness's isolated home directory.
   */
  async installHarnessPlugin(
    harnessId: HarnessId,
    input: { repoUrl: string; ref?: string; allowPcOnly?: boolean }
  ): Promise<HarnessNativePlugin> {
    if (harnessId === "vanilla") {
      throw new Error("Для оболочки Vanilla используйте встроенный менеджер плагинов (/api/plugins)")
    }
    if (!isExternalHarnessId(harnessId)) {
      throw new Error(`Неизвестная оболочка: ${harnessId}`)
    }
    const entry = getHarnessCatalogEntry(harnessId)
    if (!input.allowPcOnly && !(await this.isHarnessInstalled(harnessId))) {
      throw new Error(
        `Оболочка «${entry.name}» ещё не установлена. Сначала установите её в разделе «Оболочки».`
      )
    }

    const spec = parseGitHubRepoSpec(input.repoUrl)
    if (!spec) {
      throw new Error("Укажите корректный GitHub URL или формат owner/repo")
    }

    const repoMeta = await fetchGitHubRepoMeta(spec.owner, spec.repo)
    const targetRef = (input.ref || "").trim() || spec.ref || repoMeta?.defaultBranch || "HEAD"
    const tree = await fetchGitHubRepoTree(spec.owner, spec.repo, targetRef)
    if (tree.status !== 200) {
      throw new Error(
        `Не удалось загрузить репозиторий ${spec.owner}/${spec.repo} с GitHub (HTTP ${tree.status})`
      )
    }

    const subPrefix = spec.subPath ? `${spec.subPath.replace(/^\/+|\/+$/g, "")}/` : ""
    const allTreePaths = tree.entries.filter((e) => e.type === "blob").map((e) => e.path)

    const candidateEntries = tree.entries
      .filter((e) => {
        if (e.type !== "blob") return false
        if ((e.size || 0) > MAX_PLUGIN_FILE_BYTES) return false
        const normPath = e.path.replace(/\\/g, "/").replace(/^\/+/, "")
        if (!normPath || normPath.includes("\0")) return false
        if (subPrefix && !normPath.startsWith(subPrefix)) return false
        const relPath = subPrefix ? normPath.slice(subPrefix.length) : normPath
        const segs = relPath.split("/")
        if (segs.some((s) => !s || s === "." || s === ".." || s === ".git" || s === "node_modules")) {
          return false
        }
        return true
      })
      .map((e) => {
        const normPath = e.path.replace(/\\/g, "/").replace(/^\/+/, "")
        const relPath = subPrefix ? normPath.slice(subPrefix.length) : normPath
        return { repoPath: normPath, relPath, score: priorityScoreForPluginFile(relPath) }
      })
      .sort((a, b) => a.score - b.score || a.relPath.localeCompare(b.relPath))
      .slice(0, MAX_PLUGIN_FILES)

    if (candidateEntries.length === 0) {
      throw new Error(`В репозитории ${spec.owner}/${spec.repo} не найдено файлов для установки`)
    }

    const downloadBranch =
      targetRef === "HEAD" ? tree.sha || repoMeta?.defaultBranch || "main" : targetRef
    const iconBranch = repoMeta?.defaultBranch || (targetRef === "HEAD" ? "main" : targetRef)

    // Download files with bounded concurrency (8 at a time)
    const downloaded = new Map<string, Buffer>()
    const textFiles = new Map<string, string>()
    const CONCURRENCY = 8
    for (let i = 0; i < candidateEntries.length; i += CONCURRENCY) {
      const batch = candidateEntries.slice(i, i + CONCURRENCY)
      await Promise.all(
        batch.map(async (item) => {
          const buf = await fetchGitHubRawBuffer(spec.owner, spec.repo, downloadBranch, item.repoPath)
          if (!buf || buf.byteLength > MAX_PLUGIN_FILE_BYTES) return
          downloaded.set(item.relPath, buf)
          if (/\.(?:json|md|txt|yaml|yml|toml|ts|js|mjs|cjs|sh|py)$/i.test(item.relPath)) {
            textFiles.set(item.relPath, buf.toString("utf8"))
          }
        })
      )
    }

    if (downloaded.size === 0) {
      throw new Error(`Не удалось скачать файлы плагина из ${spec.owner}/${spec.repo}`)
    }

    const slug = slugifyPluginName(
      `${spec.owner}-${spec.repo}${spec.subPath ? `-${spec.subPath}` : ""}`
    )
    const activeBaseDir = this.getNativePluginBaseDir(harnessId)
    const disabledPath = resolve(activeBaseDir, ".disabled", slug)
    const installPath = resolve(activeBaseDir, slug)

    if (!isPathInsideDir(activeBaseDir, installPath)) {
      throw new Error("Некорректный путь установки плагина")
    }

    mkdirSync(activeBaseDir, { recursive: true })
    if (existsSync(disabledPath)) {
      rmSync(disabledPath, { recursive: true, force: true })
    }
    if (existsSync(installPath)) {
      rmSync(installPath, { recursive: true, force: true })
    }
    mkdirSync(installPath, { recursive: true })

    for (const [relPath, buf] of downloaded.entries()) {
      const targetFile = resolve(installPath, relPath)
      if (!isPathInsideDir(installPath, targetFile)) continue
      mkdirSync(dirname(targetFile), { recursive: true })
      writeFileSync(targetFile, buf)
    }

    const meta = this.extractNativePluginMeta(harnessId, textFiles, {
      owner: repoMeta?.owner || spec.owner,
      repo: repoMeta?.repo || spec.repo,
      subPath: spec.subPath,
      repoName: repoMeta?.name || spec.repo,
      repoDescription: repoMeta?.description || "",
    })

    const iconUrl = resolveRepoIconUrl({
      owner: repoMeta?.owner || spec.owner,
      repo: repoMeta?.repo || spec.repo,
      branch: iconBranch,
      manifestIcon: meta.manifestIcon,
      treePaths: allTreePaths,
      ownerAvatarUrl: repoMeta?.avatarUrl || null,
    })

    const sourceUrl = spec.subPath
      ? `https://github.com/${spec.owner}/${spec.repo}/tree/${iconBranch}/${spec.subPath}`
      : repoMeta?.htmlUrl || `https://github.com/${spec.owner}/${spec.repo}`

    const existing = await this.database.queryOne<HarnessPluginRow>(
      "SELECT * FROM harness_plugins WHERE harness_id = ? AND slug = ?",
      [harnessId, slug]
    )
    const id = existing ? existing.id : generateId("hplg")
    const now = new Date().toISOString()

    if (existing) {
      await this.database.execute(
        `UPDATE harness_plugins
         SET name = ?, version = ?, description = ?, author = ?, icon_url = ?,
             source_url = ?, enabled = 1, install_path = ?, installed_commit_sha = ?,
             latest_version = ?, update_available = 0, updated_at = ?
         WHERE id = ?`,
        [
          meta.name,
          meta.version,
          meta.description,
          meta.author,
          iconUrl || "",
          sourceUrl,
          installPath,
          tree.sha || "",
          meta.version,
          now,
          id,
        ]
      )
    } else {
      await this.database.execute(
        `INSERT INTO harness_plugins (
           id, harness_id, slug, name, version, description, author, icon_url,
           source_url, enabled, install_path, installed_commit_sha, latest_version,
           update_available, created_at, updated_at
         ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, 1, ?, ?, ?, 0, ?, ?)`,
        [
          id,
          harnessId,
          slug,
          meta.name,
          meta.version,
          meta.description,
          meta.author,
          iconUrl || "",
          sourceUrl,
          installPath,
          tree.sha || "",
          meta.version,
          now,
          now,
        ]
      )
    }

    if (
      (slug === DEFAULT_LESSGRAVITY_HARNESS_PLUGIN_SLUG ||
        /lesgravity\/lessgravity-harness-plugin/i.test(sourceUrl)) &&
      this.getHarnessSettings(harnessId).defaultPluginDismissed
    ) {
      await this.updateHarnessSettings(harnessId, { defaultPluginDismissed: false })
    }

    await this.syncHarnessNativeConfig(harnessId)
    const saved = await this.database.queryOne<HarnessPluginRow>(
      "SELECT * FROM harness_plugins WHERE id = ?",
      [id]
    )
    const plugin = this.mapPluginRow(saved!)
    this.emitUpdated({
      action: existing ? "plugin_updated" : "plugin_installed",
      harnessId,
      pluginId: plugin.id,
      slug: plugin.slug,
    })
    return plugin
  }

  /**
   * Enables or disables a native harness plugin by moving its folder between active and `.disabled/`
   * and resyncing native harness configuration.
   */
  async toggleHarnessPlugin(
    harnessId: HarnessId,
    pluginId: string,
    enabled: boolean
  ): Promise<HarnessNativePlugin> {
    if (!isExternalHarnessId(harnessId)) {
      throw new Error(`Неподдерживаемая оболочка для нативных плагинов: ${harnessId}`)
    }
    const existing = await this.database.queryOne<HarnessPluginRow>(
      "SELECT * FROM harness_plugins WHERE id = ? AND harness_id = ?",
      [pluginId, harnessId]
    )
    if (!existing) {
      throw new Error("Плагин оболочки не найден")
    }

    const activeBaseDir = this.getNativePluginBaseDir(harnessId)
    const activePath = resolve(activeBaseDir, existing.slug)
    const disabledPath = resolve(activeBaseDir, ".disabled", existing.slug)
    const targetPath = enabled ? activePath : disabledPath

    if (enabled && existsSync(disabledPath)) {
      moveDirSafe(disabledPath, activePath)
    } else if (!enabled && existsSync(activePath)) {
      moveDirSafe(activePath, disabledPath)
    }

    const now = new Date().toISOString()
    await this.database.execute(
      `UPDATE harness_plugins
       SET enabled = ?, install_path = ?, updated_at = ?
       WHERE id = ? AND harness_id = ?`,
      [enabled ? 1 : 0, targetPath, now, pluginId, harnessId]
    )

    await this.syncHarnessNativeConfig(harnessId)
    const updated = await this.database.queryOne<HarnessPluginRow>(
      "SELECT * FROM harness_plugins WHERE id = ?",
      [pluginId]
    )
    const plugin = this.mapPluginRow(updated!)
    this.emitUpdated({ action: "plugin_toggled", harnessId, pluginId, enabled })
    return plugin
  }

  /**
   * Re-fetches a native harness plugin from its GitHub source URL, preserving its `enabled` state.
   */
  async updateHarnessPlugin(harnessId: HarnessId, pluginId: string): Promise<HarnessNativePlugin> {
    if (!isExternalHarnessId(harnessId)) {
      throw new Error(`Неподдерживаемая оболочка: ${harnessId}`)
    }
    const existing = await this.database.queryOne<HarnessPluginRow>(
      "SELECT * FROM harness_plugins WHERE id = ? AND harness_id = ?",
      [pluginId, harnessId]
    )
    if (!existing) {
      throw new Error("Плагин оболочки не найден")
    }
    if (!existing.source_url) {
      throw new Error("У плагина не указан исходный GitHub URL для обновления")
    }

    const wasEnabled = Boolean(existing.enabled)
    const refreshed = await this.installHarnessPlugin(harnessId, {
      repoUrl: existing.source_url,
      allowPcOnly: true,
    })
    if (!wasEnabled) {
      return this.toggleHarnessPlugin(harnessId, refreshed.id, false)
    }
    return refreshed
  }

  /**
   * Deletes a native harness plugin from disk, updates native config, and deletes the DB record.
   * Allows deleting any plugin including the default Lessgravity plugin; deleting the default
   * plugin persists `defaultPluginDismissed: true` so it will not silently re-install on refresh.
   */
  async deleteHarnessPlugin(harnessId: HarnessId, pluginId: string): Promise<boolean> {
    if (!isExternalHarnessId(harnessId)) {
      throw new Error(`Неподдерживаемая оболочка: ${harnessId}`)
    }
    const existing = await this.database.queryOne<HarnessPluginRow>(
      "SELECT * FROM harness_plugins WHERE id = ? AND harness_id = ?",
      [pluginId, harnessId]
    )
    if (!existing) return false

    const isDefaultPlugin =
      String(existing.slug) === DEFAULT_LESSGRAVITY_HARNESS_PLUGIN_SLUG ||
      /lesgravity\/lessgravity-harness-plugin/i.test(String(existing.source_url || ""))

    const { homeDir } = this.getHarnessRuntimePaths(harnessId)
    const activeBaseDir = this.getNativePluginBaseDir(harnessId)
    const pathsToClean = [
      resolve(activeBaseDir, existing.slug),
      resolve(activeBaseDir, ".disabled", existing.slug),
      existing.install_path ? resolve(existing.install_path) : "",
    ].filter(Boolean)

    for (const p of pathsToClean) {
      if (isPathInsideDir(homeDir, p) && existsSync(p)) {
        rmSync(p, { recursive: true, force: true })
      }
    }

    const res = await this.database.execute(
      "DELETE FROM harness_plugins WHERE id = ? AND harness_id = ?",
      [pluginId, harnessId]
    )
    await this.syncHarnessNativeConfig(harnessId)
    if (res.changes > 0) {
      if (isDefaultPlugin) {
        await this.updateHarnessSettings(harnessId, { defaultPluginDismissed: true })
      }
      this.emitUpdated({ action: "plugin_deleted", harnessId, pluginId })
    }
    return res.changes > 0
  }

  /**
   * Searches GitHub for native plugins/extensions/skills tailored to a specific harness.
   */
  async searchHarnessPlugins(
    harnessId: HarnessId,
    query: string,
    page = 1,
    sort: GitHubSearchSort = "stars"
  ): Promise<{
    items: GitHubSearchRepoItem[]
    hasMore: boolean
    rateLimited?: boolean
  }> {
    const entry = getHarnessCatalogEntry(harnessId)
    const trimmed = String(query || "").trim()

    let queries: string[]
    let harnessKeywords: string[] = []
    let isDirectRepoLookup = false

    if (!trimmed) {
      queries = [...entry.nativeSearchQueries]
    } else {
      const repoSpec = parseGitHubRepoSpec(trimmed)
      if (repoSpec && (trimmed.includes("/") || trimmed.includes("github.com"))) {
        isDirectRepoLookup = true
        queries = [
          `repo:${repoSpec.owner}/${repoSpec.repo}`,
          `${repoSpec.owner} ${repoSpec.repo} in:name,description`,
        ]
      } else {
        const nameFallback = page === 1 ? [`${trimmed} in:name`] : []
        switch (harnessId) {
          case "claude-code":
            harnessKeywords = ["claude-code", "claude code", "claude-plugin", "claude"]
            queries = [
              `${trimmed} claude-code OR "claude code" in:name,description,topics`,
              `${trimmed} claude-code OR "claude code" in:name,description,topics,readme`,
              `${trimmed} claude plugin OR skill OR mcp in:name,description,topics`,
              ...nameFallback,
            ]
            break
          case "codex":
            harnessKeywords = ["codex", "openai-codex", "agent-skills", "codex-skills"]
            queries = [
              `${trimmed} codex in:name,description,topics`,
              `${trimmed} codex in:name,description,topics,readme`,
              `${trimmed} skill OR plugin OR agent-skills in:name,description,topics`,
              ...nameFallback,
            ]
            break
          case "opencode":
            harnessKeywords = ["opencode", "open-code"]
            queries = [
              `${trimmed} opencode in:name,description,topics`,
              `${trimmed} opencode in:name,description,topics,readme`,
              `${trimmed} plugin OR skill OR mcp in:name,description,topics`,
              ...nameFallback,
            ]
            break
          case "gemini-cli":
            harnessKeywords = ["gemini-cli", "gemini cli", "gemini-extension", "gemini"]
            queries = [
              `${trimmed} gemini-cli OR "gemini cli" in:name,description,topics`,
              `${trimmed} gemini-cli OR "gemini cli" in:name,description,topics,readme`,
              `${trimmed} gemini extension OR plugin OR skill in:name,description,topics`,
              ...nameFallback,
            ]
            break
          default:
            harnessKeywords = ["lessgravity", "lessgravity-plugin"]
            queries = [
              `${trimmed} lessgravity in:name,description,topics`,
              `${trimmed} lessgravity in:name,description,topics,readme`,
              `${trimmed} plugin OR skill OR mcp in:name,description,topics`,
              ...nameFallback,
            ]
            break
        }
      }
    }

    const searchRes = await searchGitHubRepos({
      queries,
      page,
      perPage: 15,
      sort,
    })

    if (!trimmed || isDirectRepoLookup) {
      return searchRes
    }

    return {
      ...searchRes,
      items: rankPluginSearchResults(searchRes.items, {
        query: trimmed,
        harnessKeywords,
        sort,
        page,
      }),
    }
  }
}
