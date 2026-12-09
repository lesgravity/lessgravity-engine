import { execFileSync, spawn, spawnSync } from "node:child_process"
import { createHash } from "node:crypto"
import {
  copyFileSync,
  existsSync,
  lstatSync,
  mkdirSync,
  readdirSync,
  readFileSync,
  realpathSync,
  rmSync,
  statSync,
  writeFileSync,
} from "node:fs"
import { dirname, relative, resolve, sep } from "node:path"
import type { EngineEnv } from "../config/env.js"
import type { EngineDatabase } from "../db/database.js"
import {
  applyFlexibleTextEdit,
  compileSearchRegex,
  extractFileOutlineOnDisk,
  extractMatchWindow,
  smartReadFileOnDisk,
  type FileOutlineResult,
  type FlexibleEditOptions,
  type SmartReadOptions,
  type SmartReadResult,
} from "./file-tools-core.js"
import {
  buildSandboxCommandPlan,
  compactTerminalOutput,
  isEscapingSymlink,
  prepareWorkspaceJailPermissions,
  resolveStrictSandboxPath,
  syncWorkspacePathOwnership,
} from "./sandbox-jail.js"

const PROJECT_SCOPE_PREFIX = "proj_"
const CHECKPOINT_SKIP_DIRS = new Set([
  ".git",
  "node_modules",
  ".lessgravity-checkpoints",
  ".lg_sandbox_marker",
  ".lg_tmp",
  "dist",
  "build",
  "release",
  ".next",
  ".nuxt",
  ".venv",
  "venv",
  "target",
  "coverage",
])

/**
 * Generates a compact unified-diff style preview of changed lines between `before` and `after`
 * so the agent can verify its edit immediately without re-reading the entire file.
 */
export function buildCompactUnifiedDiff(
  filePath: string,
  before: string,
  after: string,
  maxLines = 44
): string {
  if (before === after) return ""
  const a = before.split(/\r?\n/)
  const b = after.split(/\r?\n/)
  let start = 0
  while (start < a.length && start < b.length && a[start] === b[start]) start++
  let endA = a.length - 1
  let endB = b.length - 1
  while (endA >= start && endB >= start && a[endA] === b[endB]) {
    endA--
    endB--
  }
  const ctxStart = Math.max(0, start - 2)
  const ctxEndA = Math.min(a.length - 1, endA + 2)
  const ctxEndB = Math.min(b.length - 1, endB + 2)

  const out: string[] = [
    `--- a/${filePath}`,
    `+++ b/${filePath}`,
    `@@ -${ctxStart + 1},${Math.max(0, ctxEndA - ctxStart + 1)} +${ctxStart + 1},${Math.max(0, ctxEndB - ctxStart + 1)} @@`,
  ]
  for (let i = ctxStart; i < start; i++) out.push(` ${a[i]}`)
  for (let i = start; i <= endA; i++) out.push(`-${a[i]}`)
  for (let i = start; i <= endB; i++) out.push(`+${b[i]}`)
  for (let i = endA + 1; i <= ctxEndA; i++) out.push(` ${a[i]}`)
  if (out.length > maxLines) {
    return `${out.slice(0, maxLines).join("\n")}\n... (+${out.length - maxLines} diff lines)`
  }
  return out.join("\n")
}

/**
 * Finds line numbers (1-based) where `needle` starts inside `text`.
 */
function findOccurrenceLines(text: string, needle: string): number[] {
  const lines: number[] = []
  let idx = 0
  while (idx <= text.length) {
    const pos = text.indexOf(needle, idx)
    if (pos < 0) break
    let lineNo = 1
    for (let i = 0; i < pos; i++) {
      if (text.charCodeAt(i) === 10) lineNo++
    }
    lines.push(lineNo)
    idx = pos + Math.max(1, needle.length)
  }
  return lines
}

/**
 * Applies a single surgical replacement to `source` with strict safety:
 * - Rejects empty `oldText` (prevents `split("")` file corruption).
 * - Requires unique match unless `replaceAll` is true (lists line numbers on ambiguity).
 * - Falls back to CRLF-normalized exact match or unique line-trimmed match when raw exact fails.
 */
export function applySingleTextEdit(
  source: string,
  oldText: string,
  newText: string,
  relPath: string,
  opts?: { replaceAll?: boolean }
): { updated: string; replaced: number } {
  if (!oldText) {
    throw new Error(
      `old_text must be non-empty for ${relPath}. Use write_file to create or fully overwrite a file.`
    )
  }

  // 1. Exact match
  if (source.includes(oldText)) {
    const lineNos = findOccurrenceLines(source, oldText)
    if (lineNos.length > 1 && !opts?.replaceAll) {
      throw new Error(
        `Ambiguous edit in ${relPath}: found ${lineNos.length} occurrences of old_text (lines ${lineNos.slice(0, 8).join(", ")}${lineNos.length > 8 ? ", ..." : ""}). Include more surrounding lines or pass replace_all: true.`
      )
    }
    const updated = opts?.replaceAll ? source.split(oldText).join(newText) : source.replace(oldText, () => newText)
    return { updated, replaced: opts?.replaceAll ? lineNos.length : 1 }
  }

  // 2. CRLF/LF normalized match
  const hasCrlf = source.includes("\r\n")
  const normSource = source.replace(/\r\n/g, "\n")
  const normOld = oldText.replace(/\r\n/g, "\n")
  const normNew = newText.replace(/\r\n/g, "\n")
  if (normSource.includes(normOld)) {
    const lineNos = findOccurrenceLines(normSource, normOld)
    if (lineNos.length > 1 && !opts?.replaceAll) {
      throw new Error(
        `Ambiguous edit in ${relPath}: found ${lineNos.length} occurrences of old_text (lines ${lineNos.slice(0, 8).join(", ")}). Include more surrounding lines or pass replace_all: true.`
      )
    }
    const replacedNorm = opts?.replaceAll
      ? normSource.split(normOld).join(normNew)
      : normSource.replace(normOld, () => normNew)
    const restored = hasCrlf ? replacedNorm.replace(/\n/g, "\r\n") : replacedNorm
    return { updated: restored, replaced: opts?.replaceAll ? lineNos.length : 1 }
  }

  // 3. Unique line-trimmed fallback (handles minor indentation/trailing-space drift on multi-line blocks)
  const srcLines = normSource.split("\n")
  const oldLines = normOld.split("\n")
  if (oldLines.length >= 2) {
    const trimmedOld = oldLines.map((l) => l.trim())
    const matches: number[] = []
    for (let i = 0; i <= srcLines.length - oldLines.length; i++) {
      let ok = true
      for (let j = 0; j < oldLines.length; j++) {
        if (srcLines[i + j].trim() !== trimmedOld[j]) {
          ok = false
          break
        }
      }
      if (ok) matches.push(i)
    }
    if (matches.length === 1) {
      const startIdx = matches[0]
      const nextLines = [...srcLines.slice(0, startIdx), ...normNew.split("\n"), ...srcLines.slice(startIdx + oldLines.length)]
      const joined = nextLines.join(hasCrlf ? "\r\n" : "\n")
      return { updated: joined, replaced: 1 }
    }
    if (matches.length > 1 && !opts?.replaceAll) {
      throw new Error(
        `Ambiguous edit in ${relPath}: found ${matches.length} whitespace-trimmed matches at lines ${matches.map((m) => m + 1).join(", ")}. Provide exact indentation or more surrounding context.`
      )
    }
  }

  throw new Error(`Target snippet not found in ${relPath}. Re-read the relevant line range first to verify exact text.`)
}

function globPatternToRegex(pattern: string): RegExp {
  const norm = String(pattern || "*").replace(/\\/g, "/").replace(/^\.?\//, "")
  let out = "^"
  let i = 0
  while (i < norm.length) {
    const ch = norm[i]
    if (ch === "*" && norm[i + 1] === "*") {
      if (norm[i + 2] === "/") {
        out += "(?:.*/)?"
        i += 3
      } else {
        out += ".*"
        i += 2
      }
    } else if (ch === "*") {
      out += "[^/]*"
      i++
    } else if (ch === "?") {
      out += "[^/]"
      i++
    } else if (ch === "{") {
      const close = norm.indexOf("}", i + 1)
      if (close > i) {
        const alts = norm
          .slice(i + 1, close)
          .split(",")
          .map((s) => s.replace(/[.+^$|()[\]\\]/g, "\\$&"))
        out += `(?:${alts.join("|")})`
        i = close + 1
      } else {
        out += "\\{"
        i++
      }
    } else if (/[.+^$|()[\]\\]/.test(ch)) {
      out += `\\${ch}`
      i++
    } else {
      out += ch
      i++
    }
  }
  out += "$"
  return new RegExp(out, "i")
}

export function computeLineDiffStats(
  before: string | null,
  after: string | null
): { addedLines: number; removedLines: number } {
  if (before === null && after === null) return { addedLines: 0, removedLines: 0 }
  if (before === null) {
    return { addedLines: after ? after.split(/\r?\n/).length : 0, removedLines: 0 }
  }
  if (after === null) {
    return { addedLines: 0, removedLines: before ? before.split(/\r?\n/).length : 0 }
  }
  if (before === after) return { addedLines: 0, removedLines: 0 }

  const a = before.split(/\r?\n/)
  const b = after.split(/\r?\n/)
  let start = 0
  while (start < a.length && start < b.length && a[start] === b[start]) start++
  let endA = a.length - 1
  let endB = b.length - 1
  while (endA >= start && endB >= start && a[endA] === b[endB]) {
    endA--
    endB--
  }
  const midA = a.slice(start, endA + 1)
  const midB = b.slice(start, endB + 1)
  if (midA.length === 0) return { addedLines: midB.length, removedLines: 0 }
  if (midB.length === 0) return { addedLines: 0, removedLines: midA.length }

  // Exact LCS for typical edits (<= 350 changed lines), fast multiset fallback for huge rewrites
  if (midA.length * midB.length <= 120_000) {
    const m = midA.length
    const n = midB.length
    let prev = new Uint32Array(n + 1)
    let curr = new Uint32Array(n + 1)
    for (let i = 1; i <= m; i++) {
      for (let j = 1; j <= n; j++) {
        if (midA[i - 1] === midB[j - 1]) curr[j] = prev[j - 1] + 1
        else curr[j] = prev[j] >= curr[j - 1] ? prev[j] : curr[j - 1]
      }
      const tmp = prev
      prev = curr
      curr = tmp
      curr.fill(0)
    }
    const common = prev[n]
    return { addedLines: n - common, removedLines: m - common }
  }

  const freq = new Map<string, number>()
  for (const line of midA) freq.set(line, (freq.get(line) || 0) + 1)
  let common = 0
  for (const line of midB) {
    const c = freq.get(line) || 0
    if (c > 0) {
      common++
      freq.set(line, c - 1)
    }
  }
  return { addedLines: midB.length - common, removedLines: midA.length - common }
}

export interface SandboxFileEntry {
  path: string
  type: "file" | "dir"
  size: number
}

export class SandboxManager {
  private readonly scopeCache = new Map<string, string>()

  constructor(
    private readonly env: EngineEnv,
    private readonly database: EngineDatabase
  ) {}

  ensureSessionWorkspace(sessionId: string): string {
    const dir = resolve(this.env.sandboxRoot, this.scopeDirName(this.getSessionScopeKey(sessionId)))
    if (!dir.startsWith(this.env.sandboxRoot + sep) && dir !== this.env.sandboxRoot) {
      throw new Error("Invalid session workspace path")
    }
    mkdirSync(dir, { recursive: true })
    prepareWorkspaceJailPermissions(dir)
    return dir
  }

  /** Workspace for a project (all sessions of that project share it). */
  ensureProjectWorkspace(projectId: string): string {
    const dir = resolve(this.env.sandboxRoot, this.scopeDirName(this.projectScopeKey(projectId)))
    if (!dir.startsWith(this.env.sandboxRoot + sep) && dir !== this.env.sandboxRoot) {
      throw new Error("Invalid project workspace path")
    }
    mkdirSync(dir, { recursive: true })
    prepareWorkspaceJailPermissions(dir)
    return dir
  }

  isProjectScopeKey(scopeKey: string): boolean {
    return scopeKey.startsWith(PROJECT_SCOPE_PREFIX)
  }

  projectScopeKey(projectId: string): string {
    return `${PROJECT_SCOPE_PREFIX}${projectId}`
  }

  private scopeDirName(key: string): string {
    return key.replace(/[^a-zA-Z0-9_-]/g, "_")
  }

  /** Hydrate session -> project scope cache on startup from PostgreSQL. */
  async hydrateScopeCache(): Promise<void> {
    try {
      const rows = await this.database.query<{ id: string; project_id: string | null }>(
        "SELECT id, project_id FROM sessions"
      )
      for (const r of rows) {
        const safeSession = this.scopeDirName(r.id)
        const pid = typeof r.project_id === "string" ? r.project_id.trim() : ""
        this.scopeCache.set(safeSession, pid ? this.projectScopeKey(pid) : safeSession)
      }
    } catch {
      // ignore
    }
  }

  setSessionScope(sessionId: string, projectId: string | null | undefined): void {
    const safeSession = this.scopeDirName(sessionId)
    const pid = typeof projectId === "string" ? projectId.trim() : ""
    this.scopeCache.set(safeSession, pid ? this.projectScopeKey(pid) : safeSession)
  }

  /**
   * Stable workspace/temp scope for a session: sessions that live inside a Project share ONE
   * sandbox workspace and ONE temp folder (temp/ is common for the whole project), standalone
   * sessions keep their own private directory.
   */
  getSessionScopeKey(sessionId: string): string {
    const safeSession = this.scopeDirName(sessionId)
    return this.scopeCache.get(safeSession) || safeSession
  }

  forgetScopeCache(sessionId: string): void {
    this.scopeCache.delete(this.scopeDirName(sessionId))
  }

  /**
   * Returns the lazy server-side AppData temp directory for the session's scope
   * (shared by every session of the same project). NOT created on disk until written.
   */
  getServerSessionTempDir(sessionId: string): string {
    const root = resolve(this.env.dataDir, "session-temp")
    const dir = resolve(root, this.scopeDirName(this.getSessionScopeKey(sessionId)))
    if (!dir.startsWith(root + sep)) {
      throw new Error("Invalid session temp path")
    }
    return dir
  }

  /**
   * Temp file names that are SHARED by every session of a project (sync rules, not agent notes).
   * Everything else written through the session_temp_* tools belongs to the CURRENT session and
   * goes into its private folder, so two agents in one project never clobber each other's notes.
   */
  isSharedTempName(filename: string): boolean {
    const clean = (filename || "").replace(/^[/\\]+/, "").replace(/\\/g, "/")
    return (
      clean === ".followg" ||
      clean === ".ignoreg" ||
      clean.startsWith(".followg/") ||
      clean.startsWith(".ignoreg/") ||
      clean.startsWith("sync/")
    )
  }

  /**
   * Private per-session folder for the agent's own working files (PLAN.md, MEMORY.md, notes…).
   * Lives INSIDE the (possibly project-shared) temp folder as `temp/<sessionId>/`, so parallel
   * agents in the same project keep separate plans/memory.
   */
  getSessionPersonalTempDir(sessionId: string): string {
    const base = this.getServerSessionTempDir(sessionId)
    if (!this.isProjectScopeKey(this.getSessionScopeKey(sessionId))) return base
    const dir = resolve(base, this.scopeDirName(sessionId))
    if (!dir.startsWith(base + sep)) {
      throw new Error("Invalid session personal temp path")
    }
    return dir
  }

  /**
   * Relative prefix (inside the temp root) used to address personal files, e.g. `<sessionId>/`.
   * Empty for standalone sessions, whose temp folder is already private.
   */
  personalTempPrefix(sessionId: string): string {
    if (!this.isProjectScopeKey(this.getSessionScopeKey(sessionId))) return ""
    return `${this.scopeDirName(sessionId)}/`
  }

  /**
   * Migrates legacy per-session workspaces/temp folders of project sessions into the shared
   * project scope. Safe to run on every boot (no-op once migrated).
   */
  async migrateToProjectScopes(): Promise<{ sessionsMigrated: number; tempDirsMerged: number }> {
    let sessionsMigrated = 0
    let tempDirsMerged = 0
    let rows: Array<{ id: string; project_id: string | null; sandbox_path: string }> = []
    try {
      rows = await this.database.query<{ id: string; project_id: string | null; sandbox_path: string }>(
        "SELECT id, project_id, sandbox_path FROM sessions WHERE project_id IS NOT NULL AND project_id != ''"
      )
    } catch {
      return { sessionsMigrated, tempDirsMerged }
    }

    for (const row of rows) {
      const projectId = String(row.project_id || "").trim()
      if (!projectId) continue
      const desired = resolve(this.env.sandboxRoot, this.scopeDirName(this.projectScopeKey(projectId)))
      const current = String(row.sandbox_path || "")
      if (current === desired) {
        this.scopeCache.set(this.scopeDirName(row.id), this.projectScopeKey(projectId))
        continue
      }
      try {
        if (current && current !== desired && existsSync(current)) {
          this.mergeCopyDir(current, desired)
        } else {
          mkdirSync(desired, { recursive: true })
        }
        await this.database.execute("UPDATE sessions SET sandbox_path = ? WHERE id = ?", [desired, row.id])
        sessionsMigrated++
      } catch {
        // keep the session on its old workspace rather than failing the boot
      }
      const legacyTemp = resolve(this.env.dataDir, "session-temp", this.scopeDirName(row.id))
      if (existsSync(legacyTemp)) {
        try {
          this.mergeCopyDir(legacyTemp, resolve(this.env.dataDir, "session-temp", this.scopeDirName(this.projectScopeKey(projectId))))
          rmSync(legacyTemp, { recursive: true, force: true })
          tempDirsMerged++
        } catch {
          // ignore — files stay in the legacy folder
        }
      }
      this.scopeCache.set(this.scopeDirName(row.id), this.projectScopeKey(projectId))
    }
    return { sessionsMigrated, tempDirsMerged }
  }

  /**
   * One-time boot migration: gives every project session its own private temp folder
   * (temp/<sessionId>/) and seeds it with the project-level PLAN.md / MEMORY.md notes that used to
   * be shared, so parallel agents stop overwriting each other.
   */
  async migratePersonalTempFiles(): Promise<{ sessionsSeeded: number }> {
    let sessionsSeeded = 0
    let rows: Array<{ id: string; project_id: string | null }> = []
    try {
      rows = await this.database.query<{ id: string; project_id: string | null }>(
        "SELECT id, project_id FROM sessions WHERE project_id IS NOT NULL AND project_id != ''"
      )
    } catch {
      return { sessionsSeeded }
    }
    const SEEDS = ["PLAN.md", "MEMORY.md", "NOTES.md"]
    for (const row of rows) {
      try {
        const scopeDir = resolve(this.env.dataDir, "session-temp", this.scopeDirName(this.projectScopeKey(String(row.project_id))))
        const personalDir = resolve(scopeDir, this.scopeDirName(row.id))
        if (existsSync(personalDir)) continue
        const available = SEEDS.filter((name) => existsSync(resolve(scopeDir, name)))
        if (!available.length) continue
        mkdirSync(personalDir, { recursive: true })
        for (const name of available) {
          copyFileSync(resolve(scopeDir, name), resolve(personalDir, name))
        }
        sessionsSeeded++
      } catch {
        // ignore individual session failures
      }
    }
    return { sessionsSeeded }
  }

  /** Recursively copies missing/newer files from src into dst (never deletes anything). */
  private mergeCopyDir(src: string, dst: string): void {
    mkdirSync(dst, { recursive: true })
    for (const item of readdirSync(src, { withFileTypes: true })) {
      const from = resolve(src, item.name)
      const to = resolve(dst, item.name)
      if (item.isDirectory()) {
        this.mergeCopyDir(from, to)
        continue
      }
      const sharedConfigMerge =
        item.name === ".followg" || item.name === ".ignoreg" ? this.mergeLineLists(from, to) : false
      if (sharedConfigMerge) continue
      let shouldCopy = !existsSync(to)
      if (!shouldCopy) {
        try {
          shouldCopy = statSync(from).mtimeMs > statSync(to).mtimeMs
        } catch {
          shouldCopy = false
        }
      }
      if (shouldCopy) copyFileSync(from, to)
    }
  }

  /** Union-merges temp/.followg & temp/.ignoreg line lists when two sessions merge into one scope. */
  private mergeLineLists(from: string, to: string): boolean {
    try {
      if (!existsSync(to)) {
        copyFileSync(from, to)
        return true
      }
      const read = (p: string) =>
        readFileSync(p, "utf8")
          .split(/\r?\n/)
          .map((l) => l.trim())
          .filter(Boolean)
      const merged = Array.from(new Set([...read(to), ...read(from)]))
      writeFileSync(to, `${merged.join("\n")}\n`, "utf8")
      return true
    } catch {
      return false
    }
  }

  listSessionTempFiles(sessionId: string): { dir: string; exists: boolean; files: SandboxFileEntry[] } {
    // The explorer shows ONE temp/ root: .followg/.ignoreg, context/, pc-files/ and one folder per
    // session (temp/<sessionId>/…). Standalone sessions use that root as their private folder.
    const dir = this.getServerSessionTempDir(sessionId)
    if (!existsSync(dir)) return { dir, exists: false, files: [] }
    return { dir, exists: true, files: this.listFiles(dir, ".", 4) }
  }

  /**
   * Resolves where a temp path physically lives. Paths are addressed from the temp ROOT
   * (`context/x.md`, `<sessionId>/MEMORY.md`, `.followg`); bare names written by the agent belong to
   * the current session's private folder.
   */
  private tempDirForPath(sessionId: string, filename: string): { dir: string; rel: string } {
    const clean = (filename || "").replace(/^[/\\]+/, "").replace(/\\/g, "/")
    const root = this.getServerSessionTempDir(sessionId)
    const prefix = this.personalTempPrefix(sessionId)
    const rootScoped =
      (prefix && clean.startsWith(prefix)) ||
      (prefix && clean === prefix.replace(/\/$/, "")) ||
      this.isSharedTempName(clean) ||
      /^(context|pc-files|stray|sync|trash)(\/|$)/.test(clean)
    if (rootScoped) return { dir: root, rel: clean }
    return { dir: this.getSessionPersonalTempDir(sessionId), rel: clean }
  }

  readSessionTempFile(sessionId: string, filename: string): { path: string; fullPath: string; content: string; size: number } {
    const { dir, rel } = this.tempDirForPath(sessionId, filename)
    if (!existsSync(dir)) {
      throw new Error(`Session temp file not found: ${filename}`)
    }
    const res = this.readFile(dir, rel)
    return { ...res, fullPath: this.resolveSafePath(dir, rel) }
  }

  readSessionTempRawFile(
    sessionId: string,
    filename: string,
    maxBytes = 25 * 1024 * 1024
  ): { path: string; fullPath: string; data: Buffer; size: number } {
    const { dir, rel } = this.tempDirForPath(sessionId, filename)
    if (!existsSync(dir)) {
      throw new Error(`Session temp file not found: ${filename}`)
    }
    const res = this.readRawFile(dir, rel, maxBytes)
    return { ...res, fullPath: this.resolveSafePath(dir, rel) }
  }

  /**
   * Migrates a standalone session (`project_id = NULL`) off a stale/deleted `proj_*` workspace
   * onto its own private `/data/workspaces/sess_<id>` folder, copying any existing files safely.
   */
  migrateStandaloneSessionSandbox(sessionId: string, currentSandboxPath: string): {
    migrated: boolean
    sandboxPath: string
    filesCopied: number
  } {
    this.setSessionScope(sessionId, null)
    const desired = this.ensureSessionWorkspace(sessionId)
    const cur = String(currentSandboxPath || "").trim()
    if (!cur || cur === desired) {
      return { migrated: false, sandboxPath: desired, filesCopied: 0 }
    }
    let filesCopied = 0
    if (existsSync(cur)) {
      try {
        const beforeCount = this.listFiles(desired, ".", 6, 2000).filter((f) => f.type === "file").length
        this.mergeCopyDir(cur, desired)
        const afterCount = this.listFiles(desired, ".", 6, 2000).filter((f) => f.type === "file").length
        filesCopied = Math.max(0, afterCount - beforeCount)
        prepareWorkspaceJailPermissions(desired)
      } catch {
        // non-fatal; keep desired workspace clean
      }
    }
    return { migrated: true, sandboxPath: desired, filesCopied }
  }

  writeSessionTempFile(sessionId: string, filename: string, content: string): { path: string; fullPath: string; bytes: number } {
    const { dir, rel } = this.tempDirForPath(sessionId, filename)
    mkdirSync(dir, { recursive: true })
    const res = this.writeFile(dir, rel, content)
    return { ...res, fullPath: this.resolveSafePath(dir, rel) }
  }

  writeSessionTempBinary(sessionId: string, filename: string, data: Buffer): { path: string; fullPath: string; bytes: number } {
    const { dir, rel } = this.tempDirForPath(sessionId, filename)
    mkdirSync(dir, { recursive: true })
    const root = this.canonicalRoot(dir)
    const full = this.resolveSafePath(root, rel)
    mkdirSync(dirname(full), { recursive: true })
    writeFileSync(full, data)
    return { path: relative(root, full), fullPath: full, bytes: data.byteLength }
  }

  deleteSessionTempFile(sessionId: string, filename: string): { deleted: boolean; path: string } {
    const { dir, rel } = this.tempDirForPath(sessionId, filename)
    if (!existsSync(dir)) return { deleted: false, path: filename }
    const root = this.canonicalRoot(dir)
    const full = this.resolveSafePath(root, rel)
    if (!existsSync(full)) return { deleted: false, path: filename }
    rmSync(full, { recursive: true, force: true })
    return { deleted: true, path: relative(root, full) }
  }

  cleanupSessionTemp(sessionId: string): void {
    try {
      // The project temp root is shared by every session of that project — never wipe it here,
      // only the session's private folder (temp/<sessionId>/) with its plan/memory files.
      const scopeKey = this.getSessionScopeKey(sessionId)
      if (this.isProjectScopeKey(scopeKey)) {
        const personal = this.getSessionPersonalTempDir(sessionId)
        if (existsSync(personal)) rmSync(personal, { recursive: true, force: true })
        this.forgetScopeCache(sessionId)
        return
      }
      const dir = this.getServerSessionTempDir(sessionId)
      if (existsSync(dir)) {
        rmSync(dir, { recursive: true, force: true })
      }
      this.forgetScopeCache(sessionId)
    } catch {
      // non-fatal
    }
  }

  private resolveSafePath(workspaceDir: string, relPath: string): string {
    return resolveStrictSandboxPath(workspaceDir, relPath)
  }

  private canonicalRoot(workspaceDir: string): string {
    const abs = resolve(workspaceDir)
    try {
      return existsSync(abs) ? realpathSync(abs) : abs
    } catch {
      return abs
    }
  }

  listFiles(workspaceDir: string, subDir = ".", maxDepth = 4, maxEntries = 400): SandboxFileEntry[] {
    const root = this.canonicalRoot(workspaceDir)
    const startDir = this.resolveSafePath(root, subDir)
    if (!existsSync(startDir)) return []

    const entries: SandboxFileEntry[] = []
    const walk = (current: string, depth: number) => {
      if (depth > maxDepth || entries.length >= maxEntries) return
      let items
      try {
        items = readdirSync(current, { withFileTypes: true })
      } catch {
        return
      }
      for (const item of items) {
        if (
          item.name === ".git" ||
          item.name === "node_modules" ||
          item.name === ".lessgravity-checkpoints" ||
          item.name === ".lg_sandbox_marker" ||
          item.name === ".lg_tmp"
        ) {
          continue
        }
        const full = resolve(current, item.name)
        if (item.isSymbolicLink() && isEscapingSymlink(root, full)) {
          continue
        }
        const rel = relative(root, full).replace(/\\/g, "/")
        if (item.isDirectory()) {
          entries.push({ path: rel, type: "dir", size: 0 })
          walk(full, depth + 1)
        } else {
          let size = 0
          try {
            size = statSync(full).size
          } catch {
            // ignore
          }
          entries.push({ path: rel, type: "file", size })
        }
        if (entries.length >= maxEntries) break
      }
    }
    walk(startDir, 0)
    return entries
  }

  readFile(
    workspaceDir: string,
    relPath: string,
    opts?: SmartReadOptions
  ): {
    path: string
    content: string
    size: number
    mode?: SmartReadResult["mode"]
    totalLines?: number
    startLine?: number
    endLine?: number
    matchCount?: number
    truncated?: boolean
    hasMore?: boolean
    isBinary?: boolean
    minifiedHint?: string
  } {
    const root = this.canonicalRoot(workspaceDir)
    const full = this.resolveSafePath(root, relPath)
    const st = statSync(full)
    const rel = relative(root, full).replace(/\\/g, "/")
    const useSmart =
      opts !== undefined &&
      (opts.startLine !== undefined ||
        opts.endLine !== undefined ||
        opts.headLines !== undefined ||
        opts.tailLines !== undefined ||
        (Array.isArray(opts.ranges) && opts.ranges.length > 0) ||
        Boolean(opts.pattern) ||
        opts.colStart !== undefined ||
        opts.colEnd !== undefined ||
        opts.maxLineChars !== undefined ||
        opts.maxChars !== undefined ||
        opts.numbered === true)

    if (!useSmart) {
      const maxBytes = 512 * 1024
      if (st.size > maxBytes) {
        throw new Error(`File too large (${st.size} bytes, limit ${Math.round(maxBytes / 1024)}KB)`)
      }
      const raw = readFileSync(full, "utf8")
      return { path: rel, content: raw, size: st.size }
    }

    return smartReadFileOnDisk(full, rel, opts)
  }

  /**
   * Reads up to 8 sandbox files in a single tool call with a shared character budget,
   * eliminating redundant sequential read turns.
   */
  readFilesBatch(
    workspaceDir: string,
    files: Array<{ path: string } & SmartReadOptions>,
    opts?: { maxTotalChars?: number }
  ): {
    results: Array<
      | ({ ok: true } & SmartReadResult)
      | { ok: false; path: string; error: string }
    >
    truncated: boolean
  } {
    const list = Array.isArray(files) ? files.slice(0, 8) : []
    const totalBudget = Math.max(4_000, Math.min(36_000, Number(opts?.maxTotalChars || 24_000)))
    let remaining = totalBudget
    let truncated = files.length > 8
    const results: Array<({ ok: true } & SmartReadResult) | { ok: false; path: string; error: string }> = []

    for (let i = 0; i < list.length; i++) {
      const req = list[i]
      const targetPath = String(req?.path || "")
      if (!targetPath) {
        results.push({ ok: false, path: "", error: "Empty file path" })
        continue
      }
      if (remaining < 600) {
        truncated = true
        results.push({ ok: false, path: targetPath, error: "Batch character budget exhausted; read remaining files separately." })
        continue
      }
      const leftCount = Math.max(1, list.length - i)
      const perFileCap = Math.min(remaining, req.maxChars || Math.max(2_500, Math.floor((remaining / leftCount) * 1.35)))
      try {
        const root = this.canonicalRoot(workspaceDir)
        const full = this.resolveSafePath(root, targetPath)
        const rel = relative(root, full).replace(/\\/g, "/")
        const res = smartReadFileOnDisk(full, rel, {
          ...req,
          numbered: req.numbered !== false,
          maxChars: perFileCap,
        })
        remaining -= res.content.length
        results.push({ ok: true, ...res })
      } catch (err) {
        results.push({
          ok: false,
          path: targetPath,
          error: err instanceof Error ? err.message : String(err),
        })
      }
    }

    return { results, truncated }
  }

  /**
   * Zero-dependency structural symbol outline of a sandbox file (classes, functions, methods,
   * headings, JSON/YAML keys) using ~5% of the tokens of reading the full file.
   */
  getFileOutline(
    workspaceDir: string,
    relPath: string,
    opts?: { query?: string; maxSymbols?: number }
  ): FileOutlineResult {
    const root = this.canonicalRoot(workspaceDir)
    const full = this.resolveSafePath(root, relPath)
    const rel = relative(root, full).replace(/\\/g, "/")
    return extractFileOutlineOnDisk(full, rel, opts)
  }

  writeFile(
    workspaceDir: string,
    relPath: string,
    content: string
  ): { path: string; bytes: number; created: boolean; addedLines: number; removedLines: number } {
    const root = this.canonicalRoot(workspaceDir)
    const full = this.resolveSafePath(root, relPath)
    const existed = existsSync(full)
    let before: string | null = null
    if (existed) {
      try {
        before = readFileSync(full, "utf8")
      } catch {
        before = null
      }
    }
    mkdirSync(dirname(full), { recursive: true })
    writeFileSync(full, content, "utf8")
    syncWorkspacePathOwnership(root, full)
    const diff = computeLineDiffStats(before, content)
    return {
      path: relative(root, full),
      bytes: Buffer.byteLength(content, "utf8"),
      created: !existed,
      ...diff,
    }
  }

  editFile(
    workspaceDir: string,
    relPath: string,
    oldText: string,
    newText: string,
    opts?: Omit<FlexibleEditOptions, "oldText" | "newText">
  ): { path: string; replaced: number; created: false; addedLines: number; removedLines: number; diff: string } {
    const root = this.canonicalRoot(workspaceDir)
    const full = this.resolveSafePath(root, relPath)
    const rel = relative(root, full).replace(/\\/g, "/")
    const original = readFileSync(full, "utf8")
    const hasFlexibleOpts =
      opts !== undefined &&
      (opts.startLine !== undefined ||
        opts.endLine !== undefined ||
        opts.insertAtLine !== undefined ||
        Boolean(opts.insertAfter) ||
        Boolean(opts.insertBefore) ||
        Boolean(opts.regex))
    const { updated, replaced } = hasFlexibleOpts
      ? applyFlexibleTextEdit(original, rel, { ...opts, oldText, newText })
      : applySingleTextEdit(original, oldText, newText, rel, { replaceAll: opts?.replaceAll })
    writeFileSync(full, updated, "utf8")
    syncWorkspacePathOwnership(root, full)
    const stats = computeLineDiffStats(original, updated)
    const diff = buildCompactUnifiedDiff(rel, original, updated)
    return { path: rel, replaced, created: false, ...stats, diff }
  }

  /**
   * Atomically applies multiple surgical edits to a single file (all-or-nothing).
   */
  applyPatch(
    workspaceDir: string,
    relPath: string,
    edits: Array<FlexibleEditOptions>
  ): {
    path: string
    appliedEdits: number
    replaced: number
    addedLines: number
    removedLines: number
    diff: string
  } {
    if (!Array.isArray(edits) || edits.length === 0) {
      throw new Error("edits array must contain at least one edit item")
    }
    const root = this.canonicalRoot(workspaceDir)
    const full = this.resolveSafePath(root, relPath)
    const rel = relative(root, full).replace(/\\/g, "/")
    const original = readFileSync(full, "utf8")
    let current = original
    let totalReplaced = 0
    for (let i = 0; i < edits.length; i++) {
      const e = edits[i]
      try {
        const res = applyFlexibleTextEdit(current, rel, e)
        current = res.updated
        totalReplaced += res.replaced
      } catch (err) {
        const msg = err instanceof Error ? err.message : String(err)
        throw new Error(`Patch edit #${i + 1} failed (file unchanged): ${msg}`)
      }
    }
    writeFileSync(full, current, "utf8")
    syncWorkspacePathOwnership(root, full)
    const stats = computeLineDiffStats(original, current)
    const diff = buildCompactUnifiedDiff(rel, original, current)
    return { path: rel, appliedEdits: edits.length, replaced: totalReplaced, ...stats, diff }
  }

  /**
   * Deletes a file OR a whole folder (recursively). Refuses to delete the workspace root itself.
   */
  deleteEntry(
    workspaceDir: string,
    relPath: string
  ): { deleted: boolean; path: string; removedLines: number; wasDir: boolean } {
    const clean = (relPath || "").replace(/^\/+/, "")
    if (!clean || clean === "." || clean === "..") {
      throw new Error("Cannot delete the sandbox root directory")
    }
    const root = this.canonicalRoot(workspaceDir)
    const full = this.resolveSafePath(root, clean)
    if (full === root) {
      throw new Error("Cannot delete the sandbox root directory")
    }
    if (!existsSync(full)) {
      return { deleted: false, path: relative(root, full), removedLines: 0, wasDir: false }
    }
    const st = lstatSync(full)
    if (st.isSymbolicLink()) {
      rmSync(full, { force: true })
      return { deleted: true, path: relative(root, full), removedLines: 0, wasDir: false }
    }
    if (st.isDirectory()) {
      rmSync(full, { recursive: true, force: true })
      return { deleted: true, path: relative(root, full), removedLines: 0, wasDir: true }
    }
    let removedLines = 0
    try {
      if (st.size <= 512 * 1024) {
        removedLines = readFileSync(full, "utf8").split(/\r?\n/).length
      }
    } catch {
      // ignore
    }
    rmSync(full, { force: true })
    return { deleted: true, path: relative(root, full), removedLines, wasDir: false }
  }

  deleteFile(
    workspaceDir: string,
    relPath: string
  ): { deleted: boolean; path: string; removedLines: number } {
    const root = this.canonicalRoot(workspaceDir)
    const full = this.resolveSafePath(root, relPath)
    if (!existsSync(full)) {
      return { deleted: false, path: relative(root, full), removedLines: 0 }
    }
    const st = lstatSync(full)
    if (st.isSymbolicLink()) {
      rmSync(full, { force: true })
      return { deleted: true, path: relative(root, full), removedLines: 0 }
    }
    if (st.isDirectory()) {
      // Directories are deleted recursively — the explorer & agent tools allow deleting whole folders.
      const res = this.deleteEntry(root, relPath)
      return { deleted: res.deleted, path: res.path, removedLines: 0 }
    }
    let removedLines = 0
    try {
      if (st.size <= 512 * 1024) {
        removedLines = readFileSync(full, "utf8").split(/\r?\n/).length
      }
    } catch {
      // ignore
    }
    rmSync(full, { force: true })
    return { deleted: true, path: relative(root, full), removedLines }
  }

  readRawFile(
    workspaceDir: string,
    relPath: string,
    maxBytes = 25 * 1024 * 1024
  ): { path: string; data: Buffer; size: number } {
    const root = this.canonicalRoot(workspaceDir)
    const full = this.resolveSafePath(root, relPath)
    const st = statSync(full)
    if (st.isDirectory()) {
      throw new Error(`Path is a directory: ${relPath}`)
    }
    if (st.size > maxBytes) {
      throw new Error(`File too large (${st.size} bytes, limit ${Math.round(maxBytes / (1024 * 1024))}MB)`)
    }
    return {
      path: relative(root, full).replace(/\\/g, "/"),
      data: readFileSync(full),
      size: st.size,
    }
  }

  writeBinaryFile(
    workspaceDir: string,
    relPath: string,
    data: Buffer
  ): { path: string; bytes: number } {
    const root = this.canonicalRoot(workspaceDir)
    const full = this.resolveSafePath(root, relPath)
    mkdirSync(dirname(full), { recursive: true })
    writeFileSync(full, data)
    syncWorkspacePathOwnership(root, full)
    return { path: relative(root, full).replace(/\\/g, "/"), bytes: data.byteLength }
  }

  statAndReadFile(
    workspaceDir: string,
    relPath: string
  ): {
    exists: boolean
    isDir: boolean
    path: string
    fullPath: string
    size?: number
    mtimeMs?: number
    sha256?: string
    content?: string
    tooLarge?: boolean
  } {
    const root = this.canonicalRoot(workspaceDir)
    const full = this.resolveSafePath(root, relPath)
    const rel = relative(root, full).replace(/\\/g, "/")
    if (!existsSync(full)) {
      return { exists: false, isDir: false, path: rel, fullPath: full }
    }
    const st = statSync(full)
    if (st.isDirectory()) {
      return { exists: true, isDir: true, path: rel, fullPath: full }
    }
    if (st.size > 512 * 1024) {
      return { exists: true, isDir: false, path: rel, fullPath: full, size: st.size, mtimeMs: st.mtimeMs, tooLarge: true }
    }
    const buf = readFileSync(full)
    const sha256 = createHash("sha256").update(buf).digest("hex")
    return {
      exists: true,
      isDir: false,
      path: rel,
      fullPath: full,
      size: st.size,
      mtimeMs: st.mtimeMs,
      sha256,
      content: buf.toString("utf8"),
    }
  }

  /**
   * Fast file discovery by glob pattern (`**\/*.ts`, `src/**\/test*`) sorted by mtime DESC
   * with no 400-entry truncation cap.
   */
  globFiles(
    workspaceDir: string,
    opts: { pattern: string; path?: string; maxResults?: number }
  ): { files: Array<{ path: string; size: number; mtimeMs: number }>; truncated: boolean; totalMatched: number } {
    const root = this.canonicalRoot(workspaceDir)
    const startDir = this.resolveSafePath(root, opts.path || ".")
    if (!existsSync(startDir)) return { files: [], truncated: false, totalMatched: 0 }

    const maxResults = Math.max(1, Math.min(500, Number(opts.maxResults || 150)))
    const re = globPatternToRegex(opts.pattern || "**/*")
    const matched: Array<{ path: string; size: number; mtimeMs: number }> = []
    let visited = 0
    const MAX_VISIT = 25_000

    const walk = (dir: string, depth: number) => {
      if (depth > 16 || visited >= MAX_VISIT) return
      let items
      try {
        items = readdirSync(dir, { withFileTypes: true })
      } catch {
        return
      }
      for (const item of items) {
        if (visited >= MAX_VISIT) break
        if (
          item.name === ".git" ||
          item.name === "node_modules" ||
          item.name === ".lessgravity-checkpoints" ||
          item.name === ".lg_sandbox_marker" ||
          item.name === ".lg_tmp"
        ) {
          continue
        }
        const full = resolve(dir, item.name)
        if (item.isSymbolicLink() && isEscapingSymlink(root, full)) continue
        visited++
        if (item.isDirectory()) {
          walk(full, depth + 1)
        } else {
          const relFromRoot = relative(root, full).replace(/\\/g, "/")
          const relFromStart = relative(startDir, full).replace(/\\/g, "/")
          if (re.test(relFromStart) || re.test(relFromRoot) || re.test(item.name)) {
            let size = 0
            let mtimeMs = 0
            try {
              const st = statSync(full)
              size = st.size
              mtimeMs = st.mtimeMs
            } catch {
              // ignore
            }
            matched.push({ path: relFromRoot, size, mtimeMs })
          }
        }
      }
    }
    walk(startDir, 0)
    matched.sort((a, b) => b.mtimeMs - a.mtimeMs)
    return {
      files: matched.slice(0, maxResults),
      truncated: matched.length > maxResults || visited >= MAX_VISIT,
      totalMatched: matched.length,
    }
  }

  /**
   * Ripgrep-backed code search with pure-Node RegExp fallback (no 400-file cap!).
   * Supports regex, glob filter, case-insensitive, context lines, and `content`/`files`/`count` modes.
   */
  grepFiles(
    workspaceDir: string,
    opts: {
      pattern: string
      path?: string
      glob?: string
      excludeGlob?: string
      caseInsensitive?: boolean
      fixedStrings?: boolean
      contextLines?: number
      outputMode?: "content" | "files" | "count"
      maxResults?: number
      maxLineChars?: number
    }
  ): {
    engine: "rg" | "node"
    outputMode: "content" | "files" | "count"
    matches: Array<{ path: string; line?: number; text?: string; count?: number }>
    truncated: boolean
  } {
    const pattern = String(opts.pattern || "")
    if (!pattern) return { engine: "node", outputMode: opts.outputMode || "content", matches: [], truncated: false }
    const root = this.canonicalRoot(workspaceDir)
    const targetPath = this.resolveSafePath(root, opts.path || ".")
    if (!existsSync(targetPath)) {
      return { engine: "node", outputMode: opts.outputMode || "content", matches: [], truncated: false }
    }
    const outputMode = opts.outputMode || "content"
    const maxResults = Math.max(1, Math.min(300, Number(opts.maxResults || 120)))
    const ctxLines = Math.max(0, Math.min(5, Number(opts.contextLines || 0)))
    const maxLineChars = Math.max(80, Math.min(1000, Number(opts.maxLineChars || 260)))
    const targetStat = statSync(targetPath)
    const isSingleFile = targetStat.isFile()
    const matchRe = compileSearchRegex(pattern, {
      fixedStrings: Boolean(opts.fixedStrings),
      caseInsensitive: Boolean(opts.caseInsensitive),
    })

    const formatLineSnippet = (rawLine: string): string => {
      if (rawLine.length <= maxLineChars) return rawLine
      const m = matchRe.exec(rawLine)
      if (m) return extractMatchWindow(rawLine, m.index, m[0].length, maxLineChars)
      return `${rawLine.slice(0, maxLineChars)}… [+${rawLine.length - maxLineChars} chars]`
    }

    // 1. Try ripgrep (`rg`) when installed on the host/container
    const rgArgs: string[] = [
      "--no-heading",
      "--color=never",
      "--hidden",
      "--glob", "!.git/**",
      "--glob", "!node_modules/**",
      "--glob", "!.lessgravity-checkpoints/**",
      "--glob", "!.lg_tmp/**",
      "--max-filesize", isSingleFile ? "32M" : "2M",
    ]
    if (opts.caseInsensitive) rgArgs.push("-i")
    if (opts.fixedStrings) rgArgs.push("-F")
    if (opts.glob) rgArgs.push("--glob", opts.glob)
    if (opts.excludeGlob) {
      const cleanEx = opts.excludeGlob.startsWith("!") ? opts.excludeGlob : `!${opts.excludeGlob}`
      rgArgs.push("--glob", cleanEx)
    }
    if (outputMode === "files") rgArgs.push("-l")
    else if (outputMode === "count") rgArgs.push("-c")
    else {
      rgArgs.push("-n")
      if (ctxLines > 0) rgArgs.push("-C", String(ctxLines))
    }
    rgArgs.push("--", pattern, targetPath)

    const rg = spawnSync("rg", rgArgs, {
      cwd: root,
      encoding: "utf8",
      timeout: 10_000,
      maxBuffer: 4 * 1024 * 1024,
    })
    if (!rg.error && (rg.status === 0 || rg.status === 1)) {
      const rawLines = (rg.stdout || "").split(/\r?\n/).filter(Boolean)
      const matches: Array<{ path: string; line?: number; text?: string; count?: number }> = []
      for (const line of rawLines) {
        if (matches.length >= maxResults) break
        if (outputMode === "files") {
          const rel = relative(root, resolve(root, line)).replace(/\\/g, "/")
          matches.push({ path: rel })
        } else if (outputMode === "count") {
          const idx = line.lastIndexOf(":")
          if (idx > 0) {
            const rel = relative(root, resolve(root, line.slice(0, idx))).replace(/\\/g, "/")
            matches.push({ path: rel, count: Number(line.slice(idx + 1)) || 0 })
          }
        } else if (isSingleFile) {
          const m = /^(\d+)[:-](.*)$/.exec(line)
          if (m) {
            const rel = relative(root, targetPath).replace(/\\/g, "/")
            matches.push({ path: rel, line: Number(m[1]), text: formatLineSnippet(m[2]) })
          } else {
            const mWithPath = /^(.+?)[:-](\d+)[:-](.*)$/.exec(line)
            if (mWithPath) {
              const rel = relative(root, resolve(root, mWithPath[1])).replace(/\\/g, "/")
              matches.push({ path: rel, line: Number(mWithPath[2]), text: formatLineSnippet(mWithPath[3]) })
            }
          }
        } else {
          const m = /^(.+?)[:-](\d+)[:-](.*)$/.exec(line)
          if (m) {
            const rel = relative(root, resolve(root, m[1])).replace(/\\/g, "/")
            matches.push({ path: rel, line: Number(m[2]), text: formatLineSnippet(m[3]) })
          }
        }
      }
      return { engine: "rg", outputMode, matches, truncated: rawLines.length > maxResults }
    }

    // 2. Fast pure-Node fallback (no 400-file cap!)
    const regex = matchRe
    const globRe = opts.glob ? globPatternToRegex(opts.glob) : null
    const excludeRe = opts.excludeGlob ? globPatternToRegex(opts.excludeGlob.replace(/^!/, "")) : null
    const matches: Array<{ path: string; line?: number; text?: string; count?: number }> = []
    let truncated = false

    const filesToScan: string[] = []
    if (isSingleFile) {
      filesToScan.push(targetPath)
    } else {
      const walk = (dir: string, depth: number) => {
        if (depth > 16 || filesToScan.length >= 15_000) return
        let items
        try {
          items = readdirSync(dir, { withFileTypes: true })
        } catch {
          return
        }
        for (const item of items) {
          if (
            item.name === ".git" ||
            item.name === "node_modules" ||
            item.name === ".lessgravity-checkpoints" ||
            item.name === ".lg_sandbox_marker" ||
            item.name === ".lg_tmp"
          ) {
            continue
          }
          const full = resolve(dir, item.name)
          if (item.isSymbolicLink() && isEscapingSymlink(root, full)) continue
          if (item.isDirectory()) {
            walk(full, depth + 1)
          } else {
            const rel = relative(root, full).replace(/\\/g, "/")
            if (globRe && !globRe.test(rel) && !globRe.test(item.name)) continue
            if (excludeRe && (excludeRe.test(rel) || excludeRe.test(item.name))) continue
            filesToScan.push(full)
          }
        }
      }
      walk(targetPath, 0)
    }

    const maxFileSizeBytes = isSingleFile ? 16 * 1024 * 1024 : 2 * 1024 * 1024
    for (const full of filesToScan) {
      if (matches.length >= maxResults) {
        truncated = true
        break
      }
      try {
        const st = statSync(full)
        if (st.size > maxFileSizeBytes) continue
        const buf = readFileSync(full)
        // Skip binary files quickly (check NUL byte in first 2KB)
        if (buf.subarray(0, 2048).includes(0)) continue
        const lines = buf.toString("utf8").split(/\r?\n/)
        const rel = relative(root, full).replace(/\\/g, "/")
        if (outputMode === "files") {
          if (lines.some((l) => regex.test(l))) {
            matches.push({ path: rel })
          }
        } else if (outputMode === "count") {
          let count = 0
          for (const l of lines) if (regex.test(l)) count++
          if (count > 0) matches.push({ path: rel, count })
        } else {
          for (let i = 0; i < lines.length; i++) {
            if (!regex.test(lines[i])) continue
            if (ctxLines > 0) {
              const from = Math.max(0, i - ctxLines)
              const to = Math.min(lines.length - 1, i + ctxLines)
              const block = lines
                .slice(from, to + 1)
                .map((l, off) => `${from + off + 1}${from + off === i ? ":" : "-"} ${formatLineSnippet(l)}`)
                .join("\n")
              matches.push({ path: rel, line: i + 1, text: block })
            } else {
              matches.push({ path: rel, line: i + 1, text: formatLineSnippet(lines[i]) })
            }
            if (matches.length >= maxResults) {
              truncated = true
              break
            }
          }
        }
      } catch {
        // skip unreadable
      }
    }
    return { engine: "node", outputMode, matches, truncated }
  }

  searchFiles(workspaceDir: string, query: string): Array<{ path: string; line: number; text: string }> {
    const res = this.grepFiles(workspaceDir, {
      pattern: query,
      caseInsensitive: true,
      fixedStrings: true,
      outputMode: "content",
      maxResults: 100,
    })
    return res.matches.map((m) => ({
      path: m.path,
      line: m.line || 1,
      text: m.text || "",
    }))
  }

  /**
   * Runs a shell command inside the session sandbox workspace.
   *
   * CRITICAL: this used to be child_process.exec(), which had two nasty properties:
   *  1) it ignored the run's AbortSignal — so "Остановить" (stop) could not interrupt a running command;
   *  2) on timeout it SIGTERM'ed only the shell, so grandchildren (npm run dev, watchers, servers) kept
   *     the stdio pipes open and the promise NEVER resolved -> the session stayed "running" forever.
   *
   * Now we spawn the command in its own process group and kill the whole group on abort/timeout,
   * always resolving the promise (with an `aborted` flag) so the agent loop can unwind immediately.
   */
  async runCommand(
    workspaceDir: string,
    command: string,
    timeoutSecOverride?: number,
    signal?: AbortSignal
  ): Promise<{ exitCode: number; stdout: string; stderr: string; timedOut: boolean; aborted?: boolean }> {
    const settings = this.database.getSettings()
    const timeoutMs = Math.min(300, timeoutSecOverride || settings.sandboxCommandTimeoutSec) * 1000
    const maxBytes = Math.max(32, settings.sandboxMaxOutputKb) * 1024

    if (signal?.aborted) {
      return {
        exitCode: 130,
        stdout: "",
        stderr: "Command cancelled by user before start.",
        timedOut: false,
        aborted: true,
      }
    }

    const isWin = process.platform === "win32"
    let plan
    try {
      plan = buildSandboxCommandPlan(workspaceDir, command, {
        strictIsolation: settings.sandboxStrictIsolation !== false,
      })
    } catch (err) {
      return {
        exitCode: 126,
        stdout: "",
        stderr: err instanceof Error ? err.message : String(err),
        timedOut: false,
      }
    }

    return await new Promise((resolvePromise) => {
      let settled = false
      let stdout = ""
      let stderr = ""
      let stopReason: "timeout" | "abort" | null = null
      let timeoutTimer: ReturnType<typeof setTimeout> | null = null
      let killTimer: ReturnType<typeof setTimeout> | null = null

      const child = spawn(plan.command, plan.args, {
        cwd: plan.cwd,
        // detached => own process group, so we can reliably kill grandchildren (dev servers, watchers...)
        detached: !isWin,
        stdio: ["ignore", "pipe", "pipe"],
        env: plan.env,
        ...(plan.uid !== undefined ? { uid: plan.uid, gid: plan.gid } : {}),
      })

      const appendChunk = (prev: string, chunk: Buffer, cap: number): string =>
        prev.length >= cap ? prev : prev + chunk.toString("utf8").slice(0, cap - prev.length)

      child.stdout?.on("data", (d: Buffer) => {
        stdout = appendChunk(stdout, d, maxBytes)
      })
      child.stderr?.on("data", (d: Buffer) => {
        stderr = appendChunk(stderr, d, maxBytes)
      })

      const killTree = (sig: NodeJS.Signals) => {
        try {
          if (!isWin && typeof child.pid === "number") {
            process.kill(-child.pid, sig)
          } else {
            child.kill(sig)
          }
        } catch {
          try {
            child.kill(sig)
          } catch {
            // process already gone
          }
        }
      }

      const cleanup = () => {
        if (timeoutTimer) clearTimeout(timeoutTimer)
        if (killTimer) clearTimeout(killTimer)
        timeoutTimer = null
        killTimer = null
        signal?.removeEventListener("abort", onAbort)
      }

      const finish = (exitCode: number) => {
        if (settled) return
        settled = true
        cleanup()
        const note =
          stopReason === "abort"
            ? "\n[command stopped by user]"
            : stopReason === "timeout"
              ? `\n[command timed out after ${Math.round(timeoutMs / 1000)}s]`
              : ""
        const compact = settings.terminalCompactOutput !== false
        const finalStdout = compact
          ? compactTerminalOutput(stdout, { maxChars: maxBytes })
          : stdout.slice(0, maxBytes)
        const finalStderr = compact
          ? compactTerminalOutput(stderr + note, { maxChars: maxBytes })
          : (stderr + note).slice(0, maxBytes)
        resolvePromise({
          exitCode: stopReason === "timeout" ? 124 : stopReason === "abort" ? 130 : exitCode,
          stdout: finalStdout,
          stderr: finalStderr,
          timedOut: stopReason === "timeout",
          ...(stopReason === "abort" ? { aborted: true } : {}),
        })
      }

      const stop = (reason: "timeout" | "abort") => {
        if (settled || stopReason) return
        stopReason = reason
        killTree("SIGTERM")
        // Never let an unresponsive/daemonized grandchild hold the agent run hostage.
        killTimer = setTimeout(
          () => {
            killTree("SIGKILL")
            finish(reason === "timeout" ? 124 : 130)
          },
          reason === "abort" ? 400 : 1500
        )
      }

      function onAbort() {
        stop("abort")
      }

      child.on("error", (err) => {
        stderr = `${stderr}${stderr ? "\n" : ""}spawn error: ${err.message}`
        finish(1)
      })
      child.on("close", (code) => finish(typeof code === "number" ? code : 1))

      if (signal) signal.addEventListener("abort", onAbort, { once: true })
      timeoutTimer = setTimeout(() => stop("timeout"), timeoutMs)
      if (signal?.aborted) onAbort()
    })
  }

  getGitStatus(workspaceDir: string): { isGitRepo: boolean; branch: string; status: string } {
    if (!existsSync(resolve(workspaceDir, ".git"))) {
      return { isGitRepo: false, branch: "", status: "" }
    }
    try {
      const branch = execFileSync("git", ["rev-parse", "--abbrev-ref", "HEAD"], {
        cwd: workspaceDir,
        encoding: "utf8",
        timeout: 5000,
      }).trim()
      const status = execFileSync("git", ["status", "--short"], {
        cwd: workspaceDir,
        encoding: "utf8",
        timeout: 5000,
      })
      return { isGitRepo: true, branch, status }
    } catch {
      return { isGitRepo: true, branch: "", status: "" }
    }
  }

  getGitDiff(
    workspaceDir: string,
    opts?: { path?: string; staged?: boolean }
  ): { isGitRepo: boolean; status: string; diff: string } {
    if (!existsSync(resolve(workspaceDir, ".git"))) {
      return { isGitRepo: false, status: "", diff: "" }
    }
    try {
      const status = execFileSync("git", ["status", "--short"], { cwd: workspaceDir, encoding: "utf8", timeout: 5000 })
      const diffArgs = ["diff", "--stat", "-p"]
      if (opts?.staged) diffArgs.splice(1, 0, "--cached")
      if (opts?.path) {
        const safe = this.resolveSafePath(workspaceDir, opts.path)
        diffArgs.push("--", relative(this.canonicalRoot(workspaceDir), safe))
      }
      const diff = execFileSync("git", diffArgs, { cwd: workspaceDir, encoding: "utf8", timeout: 5000 }).slice(0, 128_000)
      return { isGitRepo: true, status, diff }
    } catch {
      return { isGitRepo: true, status: "", diff: "" }
    }
  }

  private getExternalCheckpointsRoot(workspaceDir: string): string {
    const root = this.canonicalRoot(workspaceDir)
    const scopeHash = createHash("sha1").update(root).digest("hex").slice(0, 16)
    return resolve(this.env.sandboxRoot, ".checkpoints", scopeHash)
  }

  private walkCheckpointFiles(workspaceDir: string, maxFiles = 5000): { files: string[]; truncated: boolean } {
    const root = this.canonicalRoot(workspaceDir)
    const files: string[] = []
    let truncated = false
    const walk = (dir: string, depth: number) => {
      if (depth > 14 || files.length >= maxFiles) {
        if (files.length >= maxFiles) truncated = true
        return
      }
      let items
      try {
        items = readdirSync(dir, { withFileTypes: true })
      } catch {
        return
      }
      for (const item of items) {
        if (CHECKPOINT_SKIP_DIRS.has(item.name)) continue
        const full = resolve(dir, item.name)
        if (item.isSymbolicLink() && isEscapingSymlink(root, full)) continue
        if (item.isDirectory()) {
          walk(full, depth + 1)
        } else {
          try {
            const st = statSync(full)
            if (st.size > 2 * 1024 * 1024) continue
          } catch {
            continue
          }
          files.push(relative(root, full).replace(/\\/g, "/"))
          if (files.length >= maxFiles) {
            truncated = true
            break
          }
        }
      }
    }
    walk(root, 0)
    return { files, truncated }
  }

  /**
   * Captures a snapshot of the sandbox workspace OUTSIDE the agent-writable workspace directory
   * (so shell commands / bwrap cannot tamper with checkpoints) and without the legacy 400-file cap.
   */
  createCheckpoint(workspaceDir: string, checkpointId: string): { fileCount: number } {
    const safeId = checkpointId.replace(/[^a-zA-Z0-9_-]/g, "_")
    const checkpointsRoot = this.getExternalCheckpointsRoot(workspaceDir)
    const targetDir = resolve(checkpointsRoot, safeId)
    mkdirSync(targetDir, { recursive: true })

    const { files, truncated } = this.walkCheckpointFiles(workspaceDir, 5000)
    const manifest: string[] = []
    for (const relPath of files) {
      try {
        const src = this.resolveSafePath(workspaceDir, relPath)
        const dst = resolve(targetDir, "files", relPath)
        mkdirSync(dirname(dst), { recursive: true })
        copyFileSync(src, dst)
        manifest.push(relPath)
      } catch {
        // ignore transient unreadable files
      }
    }
    writeFileSync(
      resolve(targetDir, "manifest.json"),
      JSON.stringify({ id: safeId, createdAt: new Date().toISOString(), files: manifest, truncated }),
      "utf8"
    )

    // Keep at most 25 checkpoints per workspace
    try {
      const dirs = readdirSync(checkpointsRoot)
        .map((name) => ({ name, mtime: statSync(resolve(checkpointsRoot, name)).mtimeMs }))
        .sort((a, b) => b.mtime - a.mtime)
      for (const old of dirs.slice(25)) {
        rmSync(resolve(checkpointsRoot, old.name), { recursive: true, force: true })
      }
    } catch {
      // ignore cleanup error
    }

    return { fileCount: manifest.length }
  }

  /**
   * Restores the sandbox workspace back to the exact state stored in `checkpointId`.
   * Preserves excluded build/dependency dirs and never wipes untracked files if a snapshot was truncated.
   */
  restoreCheckpoint(workspaceDir: string, checkpointId: string): { restored: boolean; fileCount: number } {
    const safeId = checkpointId.replace(/[^a-zA-Z0-9_-]/g, "_")
    const extTarget = resolve(this.getExternalCheckpointsRoot(workspaceDir), safeId)
    const legacyTarget = resolve(workspaceDir, ".lessgravity-checkpoints", safeId)
    const targetDir = existsSync(resolve(extTarget, "manifest.json")) ? extTarget : legacyTarget
    const manifestPath = resolve(targetDir, "manifest.json")
    if (!existsSync(manifestPath)) {
      return { restored: false, fileCount: 0 }
    }

    const manifest = JSON.parse(readFileSync(manifestPath, "utf8")) as { files?: string[]; truncated?: boolean }
    const savedFiles = Array.isArray(manifest.files) ? manifest.files : []
    const savedSet = new Set(savedFiles)

    // Only delete files created after the checkpoint (skipping preserved dirs and avoiding wiping if truncated!)
    if (!manifest.truncated) {
      const current = this.walkCheckpointFiles(workspaceDir, 10_000)
      for (const relPath of current.files) {
        if (!savedSet.has(relPath)) {
          try {
            const full = this.resolveSafePath(workspaceDir, relPath)
            rmSync(full, { force: true })
          } catch {
            // ignore
          }
        }
      }
    }

    // Copy saved snapshot files back
    let restoredCount = 0
    for (const relPath of savedFiles) {
      const src = resolve(targetDir, "files", relPath)
      if (!existsSync(src)) continue
      try {
        const dst = this.resolveSafePath(workspaceDir, relPath)
        mkdirSync(dirname(dst), { recursive: true })
        copyFileSync(src, dst)
        syncWorkspacePathOwnership(workspaceDir, dst)
        restoredCount++
      } catch {
        // ignore
      }
    }

    return { restored: true, fileCount: restoredCount }
  }
}
