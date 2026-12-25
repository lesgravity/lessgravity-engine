import { execFile, execFileSync, spawn, spawnSync } from "node:child_process"
import { createHash } from "node:crypto"
import {
  copyFileSync,
  cpSync,
  existsSync,
  lstatSync,
  mkdirSync,
  readdirSync,
  readFileSync,
  realpathSync,
  renameSync,
  rmdirSync,
  rmSync,
  statSync,
  writeFileSync,
} from "node:fs"
import {
  constants as fsConstants,
  copyFile as copyFileAsync,
  mkdir as mkdirAsync,
  readdir as readdirAsync,
  readFile as readFileAsync,
  rm as rmAsync,
  stat as statAsync,
  writeFile as writeFileAsync,
} from "node:fs/promises"
import { dirname, extname, relative, resolve, sep } from "node:path"
import { promisify } from "node:util"
import type { EngineEnv } from "../config/env.js"
import type { EngineDatabase } from "../db/database.js"

const execFileAsync = promisify(execFile)
import {
  applyFlexibleTextEdit,
  applyPatchHunksToText,
  compileSearchRegex,
  extractFileOutlineOnDisk,
  extractMatchWindow,
  parseMultiFilePatch,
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
const SKIP_SCAN_DIRS = new Set([
  ".git",
  "node_modules",
  ".lessgravity-checkpoints",
  ".lg_sandbox_marker",
  ".lg_followg_state.json",
  ".lg_git_repos.json",
  ".lg_tmp",
])
const SKIP_SEARCH_DIRS = new Set([
  ...SKIP_SCAN_DIRS,
  "temp",
  "dist",
  "build",
  ".next",
  ".nuxt",
  ".venv",
  "venv",
  "target",
  "__pycache__",
  "coverage",
  ".turbo",
  ".cache",
])
const CHECKPOINT_SKIP_DIRS = new Set([
  ".git",
  "node_modules",
  ".lessgravity-checkpoints",
  ".lg_sandbox_marker",
  ".lg_followg_state.json",
  ".lg_git_repos.json",
  ".lg_tmp",
  ".venv",
  "venv",
  "target",
  "__pycache__",
  ".turbo",
  ".cache",
  ".next",
  ".nuxt",
])

export interface SandboxFileChange {
  path: string
  action: "created" | "modified" | "deleted"
  addedLines: number
  removedLines: number
  isBinary?: boolean
}

const CHECKPOINT_SINGLE_FILE_LIMIT = 10 * 1024 * 1024
const CHECKPOINT_TOTAL_COPY_BUDGET = 150 * 1024 * 1024
const TEXT_DIFF_MAX_BYTES = 2 * 1024 * 1024
const MULTIMODAL_READ_EXTS = new Set([".png", ".jpg", ".jpeg", ".webp", ".gif", ".pdf"])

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

  const midA = a.slice(start, endA + 1)
  const midB = b.slice(start, endB + 1)
  const CONTEXT = 2

  // Compute multi-hunk unified diff when the modified span fits cleanly in DP LCS budget
  if (midA.length * midB.length <= 200_000) {
    const m = midA.length
    const n = midB.length
    const dp = new Int32Array((m + 1) * (n + 1))
    for (let i = m - 1; i >= 0; i--) {
      const row = i * (n + 1)
      const nextRow = (i + 1) * (n + 1)
      for (let j = n - 1; j >= 0; j--) {
        dp[row + j] =
          midA[i] === midB[j]
            ? dp[nextRow + j + 1] + 1
            : Math.max(dp[nextRow + j], dp[row + j + 1])
      }
    }

    type DiffOp = { kind: "=" | "-" | "+"; text: string; lineA: number; lineB: number }
    const ops: DiffOp[] = []
    for (let i = Math.max(0, start - CONTEXT); i < start; i++) {
      ops.push({ kind: "=", text: a[i], lineA: i, lineB: i })
    }
    let i = 0
    let j = 0
    while (i < m && j < n) {
      if (midA[i] === midB[j]) {
        ops.push({ kind: "=", text: midA[i], lineA: start + i, lineB: start + j })
        i++
        j++
      } else if (dp[(i + 1) * (n + 1) + j] >= dp[i * (n + 1) + j + 1]) {
        ops.push({ kind: "-", text: midA[i], lineA: start + i, lineB: start + j })
        i++
      } else {
        ops.push({ kind: "+", text: midB[j], lineA: start + i, lineB: start + j })
        j++
      }
    }
    while (i < m) {
      ops.push({ kind: "-", text: midA[i], lineA: start + i, lineB: start + j })
      i++
    }
    while (j < n) {
      ops.push({ kind: "+", text: midB[j], lineA: start + i, lineB: start + j })
      j++
    }
    const tailCtxEnd = Math.min(a.length - 1, endA + CONTEXT)
    for (let k = endA + 1; k <= tailCtxEnd; k++) {
      const bIdx = endB + 1 + (k - (endA + 1))
      ops.push({ kind: "=", text: a[k], lineA: k, lineB: bIdx })
    }

    // Group changes separated by > 4 unchanged lines into distinct unified hunks
    const changeIndices: number[] = []
    for (let idx = 0; idx < ops.length; idx++) {
      if (ops[idx].kind !== "=") changeIndices.push(idx)
    }
    if (changeIndices.length > 0) {
      const out: string[] = [`--- a/${filePath}`, `+++ b/${filePath}`]
      let grpStart = Math.max(0, changeIndices[0] - CONTEXT)
      let grpEnd = Math.min(ops.length - 1, changeIndices[0] + CONTEXT)

      const flushGroup = (sIdx: number, eIdx: number) => {
        const slice = ops.slice(sIdx, eIdx + 1)
        const aStart = slice[0].lineA + 1
        const bStart = slice[0].lineB + 1
        let aCount = 0
        let bCount = 0
        for (const op of slice) {
          if (op.kind === "=" || op.kind === "-") aCount++
          if (op.kind === "=" || op.kind === "+") bCount++
        }
        out.push(`@@ -${aStart},${aCount} +${bStart},${bCount} @@`)
        for (const op of slice) {
          out.push(`${op.kind === "=" ? " " : op.kind}${op.text}`)
        }
      }

      for (let c = 1; c < changeIndices.length; c++) {
        const nextIdx = changeIndices[c]
        if (nextIdx - CONTEXT <= grpEnd + 1) {
          grpEnd = Math.min(ops.length - 1, nextIdx + CONTEXT)
        } else {
          flushGroup(grpStart, grpEnd)
          grpStart = Math.max(0, nextIdx - CONTEXT)
          grpEnd = Math.min(ops.length - 1, nextIdx + CONTEXT)
        }
      }
      flushGroup(grpStart, grpEnd)

      if (out.length > maxLines) {
        return `${out.slice(0, maxLines).join("\n")}\n... (+${out.length - maxLines} diff lines)`
      }
      return out.join("\n")
    }
  }

  const ctxStart = Math.max(0, start - CONTEXT)
  const ctxEndA = Math.min(a.length - 1, endA + CONTEXT)
  const ctxEndB = Math.min(b.length - 1, endB + CONTEXT)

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

const countTextLines = (text: string): number => {
  if (!text) return 0
  const trimmed = text.endsWith("\r\n")
    ? text.slice(0, -2)
    : text.endsWith("\n")
      ? text.slice(0, -1)
      : text
  return trimmed ? trimmed.split(/\r?\n/).length : 0
}

export function computeLineDiffStats(
  before: string | null,
  after: string | null
): { addedLines: number; removedLines: number } {
  if (before === null && after === null) return { addedLines: 0, removedLines: 0 }
  if (before === null) {
    return { addedLines: countTextLines(after || ""), removedLines: 0 }
  }
  if (after === null) {
    return { addedLines: 0, removedLines: countTextLines(before) }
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
   * One-time boot cleanup: removes legacy physical `<workspace>/temp/` directories inside
   * `/data/workspaces/<scope>/` that collide with virtual `temp/` (`/data/session-temp/<scope>/`) and cause
   * ghost Explorer entries (`ENOENT` on `temp/.ignoreg`, etc.). Any newer real files are safely
   * merged into `/data/session-temp/<scope>/` before removing the physical folder.
   */
  cleanupLegacyWorkspaceTempDirs(): { cleanedWorkspaces: number; migratedFiles: number } {
    let cleanedWorkspaces = 0
    let migratedFiles = 0
    if (!existsSync(this.env.sandboxRoot)) return { cleanedWorkspaces, migratedFiles }
    let entries
    try {
      entries = readdirSync(this.env.sandboxRoot, { withFileTypes: true })
    } catch {
      return { cleanedWorkspaces, migratedFiles }
    }
    const tempRoot = resolve(this.env.dataDir, "session-temp")
    for (const entry of entries) {
      if (!entry.isDirectory() || entry.name.startsWith(".")) continue
      const wsTemp = resolve(this.env.sandboxRoot, entry.name, "temp")
      if (!existsSync(wsTemp)) continue
      try {
        const st = lstatSync(wsTemp)
        if (!st.isDirectory()) continue
        const targetTempDir = resolve(tempRoot, entry.name)
        // Migrate any non-empty legacy files into server session-temp only when missing/newer
        const beforeFiles = existsSync(targetTempDir)
          ? this.listFiles(targetTempDir, ".", 6, 2000).filter((f) => f.type === "file").length
          : 0
        try {
          this.mergeCopyDir(wsTemp, targetTempDir)
          const afterFiles = existsSync(targetTempDir)
            ? this.listFiles(targetTempDir, ".", 6, 2000).filter((f) => f.type === "file").length
            : 0
          migratedFiles += Math.max(0, afterFiles - beforeFiles)
        } catch {
          // ignore unreadable legacy entries
        }
        rmSync(wsTemp, { recursive: true, force: true })
        cleanedWorkspaces++
      } catch {
        // non-fatal
      }
    }
    return { cleanedWorkspaces, migratedFiles }
  }

  /**
   * One-time boot migration: gives every project session its own private temp folder
   * (temp/<sessionId>/) and seeds it with the project-level PLAN.md / MEMORY.md notes that used to
   * be shared, then retires the legacy root copies so new sessions never read stale root notes.
   */
  async migratePersonalTempFiles(): Promise<{ sessionsSeeded: number; legacyRootsRetired: number }> {
    let sessionsSeeded = 0
    let legacyRootsRetired = 0
    let rows: Array<{ id: string; project_id: string | null }> = []
    try {
      rows = await this.database.query<{ id: string; project_id: string | null }>(
        "SELECT id, project_id FROM sessions WHERE project_id IS NOT NULL AND project_id != ''"
      )
    } catch {
      return { sessionsSeeded, legacyRootsRetired }
    }
    const SEEDS = ["PLAN.md", "MEMORY.md", "NOTES.md"]
    const touchedProjects = new Set<string>()
    for (const row of rows) {
      try {
        const pid = String(row.project_id || "").trim()
        if (!pid) continue
        touchedProjects.add(pid)
        const scopeDir = resolve(this.env.dataDir, "session-temp", this.scopeDirName(this.projectScopeKey(pid)))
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
    // Retire legacy root PLAN.md / MEMORY.md / NOTES.md once migrated to per-session subfolders,
    // so Explorer and future sessions don't show or inherit stale project-root notes.
    for (const pid of touchedProjects) {
      try {
        const scopeDir = resolve(this.env.dataDir, "session-temp", this.scopeDirName(this.projectScopeKey(pid)))
        if (!existsSync(scopeDir)) continue
        const hasPersonalDir = readdirSync(scopeDir, { withFileTypes: true }).some(
          (d) => d.isDirectory() && d.name.startsWith("sess_")
        )
        if (!hasPersonalDir) continue
        for (const name of SEEDS) {
          const legacyFile = resolve(scopeDir, name)
          if (existsSync(legacyFile)) {
            rmSync(legacyFile, { force: true })
            legacyRootsRetired++
          }
        }
      } catch {
        // ignore
      }
    }
    return { sessionsSeeded, legacyRootsRetired }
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
    return { dir, exists: true, files: this.listFiles(dir, ".", 6, 2000) }
  }

  /**
   * Resolves where a temp path physically lives. Paths are addressed from the temp ROOT
   * (`context/x.md`, `<sessionId>/MEMORY.md`, `.followg`); bare names written by the agent belong to
   * the current session's private folder unless `rootRelative` is requested (e.g. from Explorer).
   */
  private tempDirForPath(
    sessionId: string,
    filename: string,
    rootRelative = false
  ): { dir: string; rel: string; root: string; personal: string } {
    let clean = (filename || "").replace(/\\/g, "/").replace(/^(?:\.\/|\/workspace\/|\/)+/, "")
    if (clean === "temp") clean = "."
    else if (clean.startsWith("temp/")) clean = clean.slice(5)
    const root = this.getServerSessionTempDir(sessionId)
    const personal = this.getSessionPersonalTempDir(sessionId)
    const prefix = this.personalTempPrefix(sessionId)
    const rootScoped =
      rootRelative ||
      (prefix && clean.startsWith(prefix)) ||
      (prefix && clean === prefix.replace(/\/$/, "")) ||
      /^sess_[a-zA-Z0-9_-]+(\/|$)/.test(clean) ||
      this.isSharedTempName(clean) ||
      /^(context|pc-files|stray|sync|trash)(\/|$)/.test(clean)
    if (rootScoped) return { dir: root, rel: clean, root, personal }
    return { dir: personal, rel: clean, root, personal }
  }

  readSessionTempFile(
    sessionId: string,
    filename: string,
    opts?: { rootRelative?: boolean } & SmartReadOptions
  ): {
    path: string
    fullPath: string
    content: string
    size: number
    mode?: SmartReadResult["mode"]
    media?: SmartReadResult["media"]
    totalLines?: number
    startLine?: number
    endLine?: number
    matchCount?: number
    truncated?: boolean
    hasMore?: boolean
    isBinary?: boolean
    minifiedHint?: string
  } {
    const { dir, rel } = this.tempDirForPath(
      sessionId,
      filename,
      Boolean(opts?.rootRelative)
    )
    if (!existsSync(dir)) {
      throw new Error(`Session temp file not found: ${filename}`)
    }
    const primaryFull = this.resolveSafePath(dir, rel)
    if (!existsSync(primaryFull)) {
      throw new Error(`Session temp file not found: ${filename}`)
    }
    const res = this.readFile(dir, rel, opts)
    return { ...res, fullPath: primaryFull }
  }

  grepSessionTempFiles(
    sessionId: string,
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
      offset?: number
      multiline?: boolean
    }
  ) {
    const targetSub = (opts.path || ".").replace(/\\/g, "/").replace(/^(?:\.\/|\/workspace\/|\/)+/, "")
    const stripped = targetSub === "temp" ? "." : targetSub.startsWith("temp/") ? targetSub.slice(5) : targetSub
    const { dir, rel, root } = this.tempDirForPath(sessionId, stripped || ".", stripped === "." || stripped === "")
    if (existsSync(dir)) {
      const candidate = this.resolveSafePath(dir, rel || ".")
      if (existsSync(candidate)) {
        return this.grepFiles(dir, { ...opts, path: rel || "." })
      }
    }
    if (dir !== root && existsSync(root)) {
      const rootCandidate = this.resolveSafePath(root, stripped || ".")
      if (existsSync(rootCandidate)) {
        return this.grepFiles(root, { ...opts, path: stripped || "." })
      }
    }
    return { engine: "node" as const, outputMode: opts.outputMode || ("content" as const), matches: [], truncated: false }
  }

  readSessionTempRawFile(
    sessionId: string,
    filename: string,
    maxBytes = 25 * 1024 * 1024,
    opts?: { rootRelative?: boolean }
  ): { path: string; fullPath: string; data: Buffer; size: number } {
    const { dir, rel } = this.tempDirForPath(
      sessionId,
      filename,
      Boolean(opts?.rootRelative)
    )
    if (!existsSync(dir)) {
      throw new Error(`Session temp file not found: ${filename}`)
    }
    const primaryFull = this.resolveSafePath(dir, rel)
    if (!existsSync(primaryFull)) {
      throw new Error(`Session temp file not found: ${filename}`)
    }
    const res = this.readRawFile(dir, rel, maxBytes)
    return { ...res, fullPath: primaryFull }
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

  writeSessionTempFile(
    sessionId: string,
    filename: string,
    content: string,
    opts?: { rootRelative?: boolean }
  ): { path: string; fullPath: string; bytes: number; created: boolean; addedLines: number; removedLines: number } {
    const { dir, rel } = this.tempDirForPath(sessionId, filename, Boolean(opts?.rootRelative))
    mkdirSync(dir, { recursive: true })
    const root = this.canonicalRoot(dir)
    const full = this.resolveSafePath(root, rel)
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
    const diff = computeLineDiffStats(before, content)
    return {
      path: relative(root, full).replace(/\\/g, "/"),
      fullPath: full,
      bytes: Buffer.byteLength(content, "utf8"),
      created: !existed,
      ...diff,
    }
  }

  writeSessionTempBinary(
    sessionId: string,
    filename: string,
    data: Buffer,
    opts?: { rootRelative?: boolean }
  ): { path: string; fullPath: string; bytes: number } {
    const { dir, rel } = this.tempDirForPath(sessionId, filename, Boolean(opts?.rootRelative))
    mkdirSync(dir, { recursive: true })
    const root = this.canonicalRoot(dir)
    const full = this.resolveSafePath(root, rel)
    mkdirSync(dirname(full), { recursive: true })
    writeFileSync(full, data)
    return { path: relative(root, full).replace(/\\/g, "/"), fullPath: full, bytes: data.byteLength }
  }

  /**
   * Always writes into the session's OWN personal temp directory (`temp/<sessionId>/` inside
   * a project, or `session-temp/<sessionId>/` for standalone) so imported bundles never clobber
   * shared project `.followg`/`.ignoreg` or sibling sessions' files.
   */
  writeSessionTempPersonalBinary(
    sessionId: string,
    filename: string,
    data: Buffer
  ): { path: string; fullPath: string; bytes: number } {
    let clean = (filename || "").replace(/\\/g, "/").replace(/^(?:\.\/|\/workspace\/|\/)+/, "")
    if (clean.startsWith("temp/")) clean = clean.slice(5)
    const prefix = this.personalTempPrefix(sessionId)
    if (prefix && clean.startsWith(prefix)) clean = clean.slice(prefix.length)
    const personal = this.getSessionPersonalTempDir(sessionId)
    mkdirSync(personal, { recursive: true })
    const root = this.canonicalRoot(personal)
    const full = this.resolveSafePath(root, clean)
    mkdirSync(dirname(full), { recursive: true })
    writeFileSync(full, data)
    return {
      path: `${prefix}${relative(root, full).replace(/\\/g, "/")}`,
      fullPath: full,
      bytes: data.byteLength,
    }
  }

  /** Clears ONLY this session's personal temp folder (used before overwrite re-import). */
  clearSessionPersonalTemp(sessionId: string): void {
    try {
      const personal = this.getSessionPersonalTempDir(sessionId)
      if (existsSync(personal)) {
        rmSync(personal, { recursive: true, force: true })
      }
    } catch {
      // non-fatal
    }
  }

  deleteSessionTempFile(
    sessionId: string,
    filename: string,
    opts?: { rootRelative?: boolean }
  ): { deleted: boolean; path: string } {
    const { dir, rel } = this.tempDirForPath(
      sessionId,
      filename,
      Boolean(opts?.rootRelative)
    )
    if (!existsSync(dir)) return { deleted: false, path: filename }
    const canon = this.canonicalRoot(dir)
    const full = this.resolveSafePath(canon, rel)
    if (existsSync(full)) {
      rmSync(full, { recursive: true, force: true })
      return { deleted: true, path: relative(canon, full).replace(/\\/g, "/") }
    }
    return { deleted: false, path: filename }
  }

  cleanupSessionTemp(sessionId: string, explicitProjectId?: string | null): void {
    try {
      const safeSess = this.scopeDirName(sessionId)
      const tempRoot = resolve(this.env.dataDir, "session-temp")
      const scopeKey = explicitProjectId
        ? this.projectScopeKey(explicitProjectId)
        : this.getSessionScopeKey(sessionId)

      if (this.isProjectScopeKey(scopeKey)) {
        const personal = resolve(tempRoot, this.scopeDirName(scopeKey), safeSess)
        if (personal.startsWith(tempRoot + sep) && existsSync(personal)) {
          rmSync(personal, { recursive: true, force: true })
        }
      }
      // Also clean standalone dir if present (handles sessions deleted after scope changes/cold cache)
      const standaloneDir = resolve(tempRoot, safeSess)
      if (standaloneDir.startsWith(tempRoot + sep) && existsSync(standaloneDir)) {
        rmSync(standaloneDir, { recursive: true, force: true })
      }
      this.forgetScopeCache(sessionId)
    } catch {
      // non-fatal
    }
  }

  /** Deletes a standalone session's private sandbox workspace (`/data/workspaces/sess_*`). */
  cleanupStandaloneWorkspace(sessionId: string): void {
    try {
      const safeSess = this.scopeDirName(sessionId)
      if (!safeSess || safeSess.startsWith(PROJECT_SCOPE_PREFIX)) return
      const dir = resolve(this.env.sandboxRoot, safeSess)
      if (dir.startsWith(this.env.sandboxRoot + sep) && existsSync(dir)) {
        const cpDir = this.getExternalCheckpointsRoot(dir)
        rmSync(dir, { recursive: true, force: true })
        if (existsSync(cpDir)) rmSync(cpDir, { recursive: true, force: true })
      }
    } catch {
      // non-fatal
    }
  }

  /** Deletes a deleted project's workspace, temp directory, and external checkpoints. */
  cleanupProjectDirs(projectId: string): void {
    try {
      const scopeDir = this.scopeDirName(this.projectScopeKey(projectId))
      const wsDir = resolve(this.env.sandboxRoot, scopeDir)
      if (wsDir.startsWith(this.env.sandboxRoot + sep) && existsSync(wsDir)) {
        const cpDir = this.getExternalCheckpointsRoot(wsDir)
        rmSync(wsDir, { recursive: true, force: true })
        if (existsSync(cpDir)) rmSync(cpDir, { recursive: true, force: true })
      }
      const tempRoot = resolve(this.env.dataDir, "session-temp")
      const tempDir = resolve(tempRoot, scopeDir)
      if (tempDir.startsWith(tempRoot + sep) && existsSync(tempDir)) {
        rmSync(tempDir, { recursive: true, force: true })
      }
    } catch {
      // non-fatal
    }
  }

  /** Moves a session's personal temp folder when the session changes `projectId`. */
  moveSessionPersonalTemp(
    sessionId: string,
    fromProjectId: string | null | undefined,
    toProjectId: string | null | undefined
  ): void {
    try {
      const fromPid = typeof fromProjectId === "string" ? fromProjectId.trim() : ""
      const toPid = typeof toProjectId === "string" ? toProjectId.trim() : ""
      if (fromPid === toPid) return
      const safeSess = this.scopeDirName(sessionId)
      const tempRoot = resolve(this.env.dataDir, "session-temp")
      const srcDir = fromPid
        ? resolve(tempRoot, this.scopeDirName(this.projectScopeKey(fromPid)), safeSess)
        : resolve(tempRoot, safeSess)
      const dstDir = toPid
        ? resolve(tempRoot, this.scopeDirName(this.projectScopeKey(toPid)), safeSess)
        : resolve(tempRoot, safeSess)
      if (!existsSync(srcDir) || srcDir === dstDir) return
      mkdirSync(dirname(dstDir), { recursive: true })
      if (!existsSync(dstDir)) {
        try {
          renameSync(srcDir, dstDir)
          return
        } catch {
          // fallback to merge+remove across filesystems
        }
      }
      this.mergeCopyDir(srcDir, dstDir)
      rmSync(srcDir, { recursive: true, force: true })
    } catch {
      // non-fatal
    }
  }

  /**
   * Garbage-collects orphaned `/data/workspaces/*` and `/data/session-temp/*` directories whose
   * owning sessions/projects no longer exist in PostgreSQL, including dead `sess_*` subfolders
   * inside active project temp dirs.
   */
  pruneOrphanTempAndWorkspaceDirs(
    validSessionIds: Set<string>,
    validProjectIds: Set<string>,
    opts?: { allowEmptyDb?: boolean }
  ): { removedWorkspaces: number; removedTempDirs: number; removedNestedSessionDirs: number } {
    let removedWorkspaces = 0
    let removedTempDirs = 0
    let removedNestedSessionDirs = 0
    if (!opts?.allowEmptyDb && validSessionIds.size === 0 && validProjectIds.size === 0) {
      return { removedWorkspaces, removedTempDirs, removedNestedSessionDirs }
    }
    const validSafeSessions = new Set(Array.from(validSessionIds, (id) => this.scopeDirName(id)))
    const validSafeProjectScopes = new Set(
      Array.from(validProjectIds, (pid) => this.scopeDirName(this.projectScopeKey(pid)))
    )

    const isKnownScopeDir = (name: string): boolean => {
      if (name.startsWith(PROJECT_SCOPE_PREFIX)) return validSafeProjectScopes.has(name)
      if (name.startsWith("sess_")) return validSafeSessions.has(name)
      return true // keep non-standard user/system dirs untouched
    }

    // 1. Prune orphaned workspaces
    if (existsSync(this.env.sandboxRoot)) {
      try {
        for (const item of readdirSync(this.env.sandboxRoot, { withFileTypes: true })) {
          if (!item.isDirectory() || item.name.startsWith(".")) continue
          if (isKnownScopeDir(item.name)) continue
          const full = resolve(this.env.sandboxRoot, item.name)
          try {
            const cpDir = this.getExternalCheckpointsRoot(full)
            rmSync(full, { recursive: true, force: true })
            if (existsSync(cpDir)) rmSync(cpDir, { recursive: true, force: true })
            removedWorkspaces++
          } catch {
            // ignore
          }
        }
      } catch {
        // ignore
      }
    }

    // 2. Prune orphaned session-temp dirs & stale nested `sess_*` subfolders inside active project temps
    const tempRoot = resolve(this.env.dataDir, "session-temp")
    if (existsSync(tempRoot)) {
      try {
        for (const item of readdirSync(tempRoot, { withFileTypes: true })) {
          if (!item.isDirectory() || item.name.startsWith(".")) continue
          const full = resolve(tempRoot, item.name)
          if (!isKnownScopeDir(item.name)) {
            try {
              rmSync(full, { recursive: true, force: true })
              removedTempDirs++
            } catch {
              // ignore
            }
            continue
          }
          if (item.name.startsWith(PROJECT_SCOPE_PREFIX)) {
            try {
              for (const child of readdirSync(full, { withFileTypes: true })) {
                if (!child.isDirectory() || !child.name.startsWith("sess_")) continue
                if (!validSafeSessions.has(child.name)) {
                  rmSync(resolve(full, child.name), { recursive: true, force: true })
                  removedNestedSessionDirs++
                }
              }
            } catch {
              // ignore
            }
          }
        }
      } catch {
        // ignore
      }
    }

    return { removedWorkspaces, removedTempDirs, removedNestedSessionDirs }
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
        if (SKIP_SCAN_DIRS.has(item.name)) {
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
    media?: SmartReadResult["media"]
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
    const isMediaExt = MULTIMODAL_READ_EXTS.has(extname(rel).toLowerCase())
    const useSmart =
      isMediaExt ||
      (opts !== undefined &&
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
          opts.numbered === true))

    if (!useSmart) {
      const maxBytes = 512 * 1024
      if (st.size > maxBytes) {
        // Gracefully return a clean numbered windowed preview for large text/log files (e.g. 1MB+ attachments)
        // instead of throwing a hard 512KB error!
        return smartReadFileOnDisk(full, rel, { headLines: 300, maxChars: 64_000, numbered: true })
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
    const { updated, replaced } = applyFlexibleTextEdit(original, rel, { ...opts, oldText, newText })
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
   * Atomically validates and applies a Codex-style `*** Begin Patch` multi-file patch
   * (Add / Update / Move / Delete across multiple files in a single all-or-nothing transaction).
   */
  applyMultiFilePatch(
    workspaceDir: string,
    rawPatch: string
  ): {
    appliedFiles: Array<{
      path: string
      action: "added" | "updated" | "moved" | "deleted"
      movedFrom?: string
      addedLines: number
      removedLines: number
      diff: string
    }>
    totalAddedLines: number
    totalRemovedLines: number
  } {
    const root = this.canonicalRoot(workspaceDir)
    const ops = parseMultiFilePatch(rawPatch)

    // Phase 1: Validate every file & compute all target contents in memory BEFORE touching disk
    type PreparedWrite =
      | { kind: "write"; rel: string; full: string; content: string; before: string | null; action: "added" | "updated" }
      | { kind: "move"; fromRel: string; fromFull: string; toRel: string; toFull: string; content: string; before: string }
      | { kind: "delete"; rel: string; full: string; before: string }
    const prepared: PreparedWrite[] = []
    const stagedText = new Map<string, string | null>()

    for (let i = 0; i < ops.length; i++) {
      const op = ops[i]
      const full = this.resolveSafePath(root, op.path)
      const rel = relative(root, full).replace(/\\/g, "/")
      if (!rel || rel === "." || rel === "..") {
        throw new Error(`Invalid patch path at op #${i + 1}: ${op.path}`)
      }
      if (op.kind === "add") {
        const content = op.content ?? ""
        const before = stagedText.has(rel)
          ? stagedText.get(rel)!
          : existsSync(full)
            ? readFileSync(full, "utf8")
            : null
        stagedText.set(rel, content)
        prepared.push({ kind: "write", rel, full, content, before, action: before === null ? "added" : "updated" })
      } else if (op.kind === "delete") {
        const current = stagedText.has(rel)
          ? stagedText.get(rel)
          : existsSync(full)
            ? readFileSync(full, "utf8")
            : null
        if (current === null || current === undefined) {
          throw new Error(`Patch delete failed (no files changed): ${rel} does not exist`)
        }
        stagedText.set(rel, null)
        prepared.push({ kind: "delete", rel, full, before: current })
      } else {
        const current = stagedText.has(rel)
          ? stagedText.get(rel)
          : existsSync(full)
            ? readFileSync(full, "utf8")
            : null
        if (current === null || current === undefined) {
          throw new Error(`Patch update failed (no files changed): ${rel} does not exist`)
        }
        const updated = op.hunks && op.hunks.length > 0 ? applyPatchHunksToText(current, rel, op.hunks) : current
        if (op.moveTo) {
          const toFull = this.resolveSafePath(root, op.moveTo)
          const toRel = relative(root, toFull).replace(/\\/g, "/")
          stagedText.set(rel, null)
          stagedText.set(toRel, updated)
          prepared.push({ kind: "move", fromRel: rel, fromFull: full, toRel, toFull, content: updated, before: current })
        } else {
          stagedText.set(rel, updated)
          prepared.push({ kind: "write", rel, full, content: updated, before: current, action: "updated" })
        }
      }
    }

    // Phase 2: Commit all validated mutations
    const appliedFiles: Array<{
      path: string
      action: "added" | "updated" | "moved" | "deleted"
      movedFrom?: string
      addedLines: number
      removedLines: number
      diff: string
    }> = []
    let totalAddedLines = 0
    let totalRemovedLines = 0

    for (const p of prepared) {
      if (p.kind === "write") {
        mkdirSync(dirname(p.full), { recursive: true })
        writeFileSync(p.full, p.content, "utf8")
        syncWorkspacePathOwnership(root, p.full)
        const stats = computeLineDiffStats(p.before, p.content)
        totalAddedLines += stats.addedLines
        totalRemovedLines += stats.removedLines
        appliedFiles.push({
          path: p.rel,
          action: p.action,
          ...stats,
          diff: p.before !== null ? buildCompactUnifiedDiff(p.rel, p.before, p.content, 28) : "",
        })
      } else if (p.kind === "move") {
        mkdirSync(dirname(p.toFull), { recursive: true })
        writeFileSync(p.toFull, p.content, "utf8")
        syncWorkspacePathOwnership(root, p.toFull)
        if (p.fromFull !== p.toFull && existsSync(p.fromFull)) {
          rmSync(p.fromFull, { force: true })
        }
        const stats = computeLineDiffStats(p.before, p.content)
        totalAddedLines += stats.addedLines
        totalRemovedLines += stats.removedLines
        appliedFiles.push({
          path: p.toRel,
          action: "moved",
          movedFrom: p.fromRel,
          ...stats,
          diff: buildCompactUnifiedDiff(p.toRel, p.before, p.content, 28),
        })
      } else {
        if (existsSync(p.full)) rmSync(p.full, { force: true })
        const stats = computeLineDiffStats(p.before, null)
        totalRemovedLines += stats.removedLines
        appliedFiles.push({
          path: p.rel,
          action: "deleted",
          ...stats,
          diff: "",
        })
      }
    }

    return { appliedFiles, totalAddedLines, totalRemovedLines }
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
        if (SKIP_SEARCH_DIRS.has(item.name)) {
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

  private prepareGrepExecution(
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
      offset?: number
      multiline?: boolean
    }
  ) {
    const pattern = String(opts.pattern || "")
    const outputMode = opts.outputMode || "content"
    if (!pattern) return null
    const root = this.canonicalRoot(workspaceDir)
    const targetPath = this.resolveSafePath(root, opts.path || ".")
    if (!existsSync(targetPath)) return null

    const maxResults = Math.max(1, Math.min(300, Number(opts.maxResults || 120)))
    const offset = Math.max(0, Math.min(5000, Math.floor(Number(opts.offset || 0))))
    const collectCap = offset + maxResults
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

    const rgArgs: string[] = [
      "--no-heading",
      "--color=never",
      "--hidden",
      "--glob", "!.git/**",
      "--glob", "!node_modules/**",
      "--glob", "!.lessgravity-checkpoints/**",
      "--glob", "!.lg_tmp/**",
      "--glob", "!temp/**",
      "--glob", "!dist/**",
      "--glob", "!build/**",
      "--glob", "!.next/**",
      "--glob", "!.nuxt/**",
      "--glob", "!.venv/**",
      "--glob", "!venv/**",
      "--glob", "!target/**",
      "--glob", "!__pycache__/**",
      "--glob", "!coverage/**",
      "--glob", "!.turbo/**",
      "--glob", "!.cache/**",
      "--max-filesize", isSingleFile ? "32M" : "2M",
    ]
    if (opts.caseInsensitive) rgArgs.push("-i")
    if (opts.fixedStrings) rgArgs.push("-F")
    if (opts.multiline) rgArgs.push("-U", "--multiline-dotall")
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

    const parseRgStdout = (stdout: string) => {
      const rawLines = (stdout || "").split(/\r?\n/).filter(Boolean)
      const allMatches: Array<{ path: string; line?: number; text?: string; count?: number }> = []
      for (const line of rawLines) {
        if (allMatches.length >= collectCap + 1) break
        if (outputMode === "files") {
          const rel = relative(root, resolve(root, line)).replace(/\\/g, "/")
          allMatches.push({ path: rel })
        } else if (outputMode === "count") {
          const idx = line.lastIndexOf(":")
          if (idx > 0) {
            const rel = relative(root, resolve(root, line.slice(0, idx))).replace(/\\/g, "/")
            allMatches.push({ path: rel, count: Number(line.slice(idx + 1)) || 0 })
          }
        } else if (isSingleFile) {
          const m = /^(\d+)[:-](.*)$/.exec(line)
          if (m) {
            const rel = relative(root, targetPath).replace(/\\/g, "/")
            allMatches.push({ path: rel, line: Number(m[1]), text: formatLineSnippet(m[2]) })
          } else {
            const mWithPath = /^(.+?)[:-](\d+)[:-](.*)$/.exec(line)
            if (mWithPath) {
              const rel = relative(root, resolve(root, mWithPath[1])).replace(/\\/g, "/")
              allMatches.push({ path: rel, line: Number(mWithPath[2]), text: formatLineSnippet(mWithPath[3]) })
            }
          }
        } else {
          const m = /^(.+?)[:-](\d+)[:-](.*)$/.exec(line)
          if (m) {
            const rel = relative(root, resolve(root, m[1])).replace(/\\/g, "/")
            allMatches.push({ path: rel, line: Number(m[2]), text: formatLineSnippet(m[3]) })
          }
        }
      }
      return {
        engine: "rg" as const,
        outputMode,
        matches: allMatches.slice(offset, offset + maxResults),
        truncated: allMatches.length > collectCap || rawLines.length > collectCap,
      }
    }

    const collectFilesForNodeFallback = () => {
      const globRe = opts.glob ? globPatternToRegex(opts.glob) : null
      const excludeRe = opts.excludeGlob ? globPatternToRegex(opts.excludeGlob.replace(/^!/, "")) : null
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
            if (SKIP_SEARCH_DIRS.has(item.name)) continue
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
      return filesToScan
    }

    const scanBufferIntoMatches = (
      full: string,
      buf: Buffer,
      matches: Array<{ path: string; line?: number; text?: string; count?: number }>
    ): boolean => {
      if (buf.subarray(0, 2048).includes(0)) return false
      const regex = opts.multiline
        ? new RegExp(
            opts.fixedStrings ? pattern.replace(/[.*+?^${}()|[\]\\]/g, "\\$&") : pattern,
            `gs${opts.caseInsensitive ? "i" : ""}`
          )
        : matchRe
      const text = buf.toString("utf8")
      const rel = relative(root, full).replace(/\\/g, "/")
      if (opts.multiline) {
        regex.lastIndex = 0
        if (outputMode === "files") {
          if (regex.test(text)) matches.push({ path: rel })
        } else if (outputMode === "count") {
          let count = 0
          while (regex.exec(text) !== null) {
            count++
            if (count > 5000) break
          }
          if (count > 0) matches.push({ path: rel, count })
        } else {
          let m: RegExpExecArray | null
          while ((m = regex.exec(text)) !== null) {
            const lineNum = text.slice(0, m.index).split(/\r?\n/).length
            matches.push({ path: rel, line: lineNum, text: m[0].slice(0, maxLineChars) })
            if (m[0].length === 0) regex.lastIndex++
            if (matches.length >= collectCap + 1) return true
          }
        }
        return matches.length >= collectCap + 1
      }
      const lines = text.split(/\r?\n/)
      if (outputMode === "files") {
        if (lines.some((l) => regex.test(l))) matches.push({ path: rel })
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
          if (matches.length >= collectCap + 1) return true
        }
      }
      return matches.length >= collectCap + 1
    }

    return {
      root,
      outputMode,
      maxResults,
      offset,
      collectCap,
      isSingleFile,
      rgArgs,
      parseRgStdout,
      collectFilesForNodeFallback,
      scanBufferIntoMatches,
    }
  }

  /**
   * Non-blocking async ripgrep-backed code search with async Node RegExp fallback so parallel
   * `sandbox_grep` tool calls never freeze the Node.js event loop.
   */
  async grepFilesAsync(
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
      offset?: number
      multiline?: boolean
    }
  ): Promise<{
    engine: "rg" | "node"
    outputMode: "content" | "files" | "count"
    matches: Array<{ path: string; line?: number; text?: string; count?: number }>
    truncated: boolean
  }> {
    const ctx = this.prepareGrepExecution(workspaceDir, opts)
    if (!ctx) return { engine: "node", outputMode: opts.outputMode || "content", matches: [], truncated: false }

    const rgResult = await new Promise<ReturnType<typeof ctx.parseRgStdout> | null>((resolveRg) => {
      let stdout = ""
      let settled = false
      const child = spawn("rg", ctx.rgArgs, { cwd: ctx.root, stdio: ["ignore", "pipe", "ignore"] })
      const timer = setTimeout(() => {
        if (settled) return
        settled = true
        try {
          child.kill("SIGKILL")
        } catch {
          // ignore
        }
        resolveRg(null)
      }, 10_000)
      child.stdout?.on("data", (d: Buffer) => {
        if (stdout.length < 4 * 1024 * 1024) stdout += d.toString("utf8")
      })
      child.on("error", () => {
        if (settled) return
        settled = true
        clearTimeout(timer)
        resolveRg(null)
      })
      child.on("close", (code) => {
        if (settled) return
        settled = true
        clearTimeout(timer)
        if (code === 0 || code === 1) resolveRg(ctx.parseRgStdout(stdout))
        else resolveRg(null)
      })
    })
    if (rgResult) return rgResult

    const filesToScan = ctx.collectFilesForNodeFallback()
    const matches: Array<{ path: string; line?: number; text?: string; count?: number }> = []
    let truncated = false
    const maxFileSizeBytes = ctx.isSingleFile ? 16 * 1024 * 1024 : 2 * 1024 * 1024
    for (const full of filesToScan) {
      if (matches.length >= ctx.collectCap + 1) {
        truncated = true
        break
      }
      try {
        const st = await statAsync(full)
        if (st.size > maxFileSizeBytes) continue
        const buf = await readFileAsync(full)
        if (ctx.scanBufferIntoMatches(full, buf, matches)) {
          truncated = true
          break
        }
      } catch {
        // skip unreadable
      }
    }
    return {
      engine: "node",
      outputMode: ctx.outputMode,
      matches: matches.slice(ctx.offset, ctx.offset + ctx.maxResults),
      truncated: truncated || matches.length > ctx.collectCap,
    }
  }

  /** Synchronous `grepFiles` preserved for any synchronous test/caller compatibility. */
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
      offset?: number
      multiline?: boolean
    }
  ): {
    engine: "rg" | "node"
    outputMode: "content" | "files" | "count"
    matches: Array<{ path: string; line?: number; text?: string; count?: number }>
    truncated: boolean
  } {
    const ctx = this.prepareGrepExecution(workspaceDir, opts)
    if (!ctx) return { engine: "node", outputMode: opts.outputMode || "content", matches: [], truncated: false }

    const rg = spawnSync("rg", ctx.rgArgs, {
      cwd: ctx.root,
      encoding: "utf8",
      timeout: 10_000,
      maxBuffer: 4 * 1024 * 1024,
    })
    if (!rg.error && (rg.status === 0 || rg.status === 1)) {
      return ctx.parseRgStdout(rg.stdout || "")
    }

    const filesToScan = ctx.collectFilesForNodeFallback()
    const matches: Array<{ path: string; line?: number; text?: string; count?: number }> = []
    let truncated = false
    const maxFileSizeBytes = ctx.isSingleFile ? 16 * 1024 * 1024 : 2 * 1024 * 1024
    for (const full of filesToScan) {
      if (matches.length >= ctx.collectCap + 1) {
        truncated = true
        break
      }
      try {
        const st = statSync(full)
        if (st.size > maxFileSizeBytes) continue
        const buf = readFileSync(full)
        if (ctx.scanBufferIntoMatches(full, buf, matches)) {
          truncated = true
          break
        }
      } catch {
        // skip unreadable
      }
    }
    return {
      engine: "node",
      outputMode: ctx.outputMode,
      matches: matches.slice(ctx.offset, ctx.offset + ctx.maxResults),
      truncated: truncated || matches.length > ctx.collectCap,
    }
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
    signal?: AbortSignal,
    opts?: { extraEnv?: Record<string, string>; cwd?: string }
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
    let effectiveCmd = command
    if (opts?.cwd && opts.cwd.trim() && opts.cwd.trim() !== ".") {
      const root = this.canonicalRoot(workspaceDir)
      const safeSub = this.resolveSafePath(root, opts.cwd.trim())
      const relSub = relative(root, safeSub).replace(/\\/g, "/")
      if (relSub && relSub !== ".") {
        const quotedSub = `'${relSub.replace(/'/g, "'\\''")}'`
        effectiveCmd = `cd ${quotedSub} && ${command}`
      }
    }
    let plan
    try {
      plan = buildSandboxCommandPlan(workspaceDir, effectiveCmd, {
        strictIsolation: settings.sandboxStrictIsolation !== false,
        extraEnv: opts?.extraEnv,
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

  private resolveGitRepoDir(workspaceDir: string, repoPath?: string): string {
    const root = this.canonicalRoot(workspaceDir)
    const dir = repoPath && repoPath.trim() && repoPath.trim() !== "." ? this.resolveSafePath(root, repoPath.trim()) : root
    return dir
  }

  private isInsideGitWorkTree(repoDir: string): boolean {
    if (!existsSync(repoDir)) return false
    if (existsSync(resolve(repoDir, ".git"))) return true
    try {
      const out = execFileSync("git", ["rev-parse", "--is-inside-work-tree"], {
        cwd: repoDir,
        encoding: "utf8",
        timeout: 3000,
        stdio: ["ignore", "pipe", "ignore"],
      }).trim()
      return out === "true"
    } catch {
      return false
    }
  }

  getGitStatus(workspaceDir: string, repoPath?: string): { isGitRepo: boolean; branch: string; status: string; remoteUrl?: string } {
    const repoDir = this.resolveGitRepoDir(workspaceDir, repoPath)
    if (!this.isInsideGitWorkTree(repoDir)) {
      return { isGitRepo: false, branch: "", status: "" }
    }
    try {
      const branch = execFileSync("git", ["rev-parse", "--abbrev-ref", "HEAD"], {
        cwd: repoDir,
        encoding: "utf8",
        timeout: 5000,
      }).trim()
      const status = execFileSync("git", ["status", "--short"], {
        cwd: repoDir,
        encoding: "utf8",
        timeout: 5000,
      })
      let remoteUrl = ""
      try {
        remoteUrl = execFileSync("git", ["remote", "get-url", "origin"], {
          cwd: repoDir,
          encoding: "utf8",
          timeout: 3000,
          stdio: ["ignore", "pipe", "ignore"],
        }).trim()
        // Never leak embedded credentials in remote URLs
        remoteUrl = remoteUrl.replace(/^(https?:\/\/)[^/@\s]+@/i, "$1")
      } catch {
        // no origin remote
      }
      return { isGitRepo: true, branch, status, ...(remoteUrl ? { remoteUrl } : {}) }
    } catch {
      return { isGitRepo: true, branch: "", status: "" }
    }
  }

  getGitDiff(
    workspaceDir: string,
    opts?: { repoPath?: string; path?: string; staged?: boolean }
  ): { isGitRepo: boolean; status: string; diff: string } {
    const repoDir = this.resolveGitRepoDir(workspaceDir, opts?.repoPath)
    if (!this.isInsideGitWorkTree(repoDir)) {
      return { isGitRepo: false, status: "", diff: "" }
    }
    try {
      const status = execFileSync("git", ["status", "--short"], { cwd: repoDir, encoding: "utf8", timeout: 5000 })
      const diffArgs = ["diff", "--stat", "-p"]
      if (opts?.staged) diffArgs.splice(1, 0, "--cached")
      if (opts?.path) {
        const safe = this.resolveSafePath(repoDir, opts.path)
        diffArgs.push("--", relative(this.canonicalRoot(repoDir), safe))
      }
      const diff = execFileSync("git", diffArgs, { cwd: repoDir, encoding: "utf8", timeout: 5000 }).slice(0, 128_000)
      return { isGitRepo: true, status, diff }
    } catch {
      return { isGitRepo: true, status: "", diff: "" }
    }
  }

  getGitLog(
    workspaceDir: string,
    opts?: { repoPath?: string; path?: string; limit?: number }
  ): { isGitRepo: boolean; branch: string; log: string } {
    const repoDir = this.resolveGitRepoDir(workspaceDir, opts?.repoPath)
    if (!this.isInsideGitWorkTree(repoDir)) {
      return { isGitRepo: false, branch: "", log: "" }
    }
    try {
      const branch = execFileSync("git", ["rev-parse", "--abbrev-ref", "HEAD"], {
        cwd: repoDir,
        encoding: "utf8",
        timeout: 3000,
      }).trim()
      const limit = Math.max(1, Math.min(100, Math.floor(Number(opts?.limit || 15))))
      const args = ["log", `-${limit}`, "--date=short", "--pretty=format:%h %ad %an | %s"]
      if (opts?.path) {
        const safe = this.resolveSafePath(repoDir, opts.path)
        args.push("--", relative(this.canonicalRoot(repoDir), safe))
      }
      const log = execFileSync("git", args, { cwd: repoDir, encoding: "utf8", timeout: 5000 }).slice(0, 64_000)
      return { isGitRepo: true, branch, log }
    } catch {
      return { isGitRepo: true, branch: "", log: "" }
    }
  }

  private async isInsideGitWorkTreeAsync(repoDir: string): Promise<boolean> {
    if (!existsSync(repoDir)) return false
    if (existsSync(resolve(repoDir, ".git"))) return true
    try {
      const { stdout } = await execFileAsync("git", ["rev-parse", "--is-inside-work-tree"], {
        cwd: repoDir,
        encoding: "utf8",
        timeout: 3000,
      })
      return stdout.trim() === "true"
    } catch {
      return false
    }
  }

  async getGitStatusAsync(
    workspaceDir: string,
    repoPath?: string
  ): Promise<{ isGitRepo: boolean; branch: string; status: string; remoteUrl?: string }> {
    const repoDir = this.resolveGitRepoDir(workspaceDir, repoPath)
    if (!(await this.isInsideGitWorkTreeAsync(repoDir))) {
      return { isGitRepo: false, branch: "", status: "" }
    }
    try {
      const [branchRes, statusRes, remoteRes] = await Promise.all([
        execFileAsync("git", ["rev-parse", "--abbrev-ref", "HEAD"], { cwd: repoDir, encoding: "utf8", timeout: 5000 }),
        execFileAsync("git", ["status", "--short"], { cwd: repoDir, encoding: "utf8", timeout: 5000 }),
        execFileAsync("git", ["remote", "get-url", "origin"], { cwd: repoDir, encoding: "utf8", timeout: 3000 }).catch(
          () => ({ stdout: "" })
        ),
      ])
      const branch = branchRes.stdout.trim()
      const status = statusRes.stdout
      const remoteUrl = remoteRes.stdout.trim().replace(/^(https?:\/\/)[^/@\s]+@/i, "$1")
      return { isGitRepo: true, branch, status, ...(remoteUrl ? { remoteUrl } : {}) }
    } catch {
      return { isGitRepo: true, branch: "", status: "" }
    }
  }

  async getGitDiffAsync(
    workspaceDir: string,
    opts?: { repoPath?: string; path?: string; staged?: boolean }
  ): Promise<{ isGitRepo: boolean; status: string; diff: string }> {
    const repoDir = this.resolveGitRepoDir(workspaceDir, opts?.repoPath)
    if (!(await this.isInsideGitWorkTreeAsync(repoDir))) {
      return { isGitRepo: false, status: "", diff: "" }
    }
    try {
      const diffArgs = ["diff", "--stat", "-p"]
      if (opts?.staged) diffArgs.splice(1, 0, "--cached")
      if (opts?.path) {
        const safe = this.resolveSafePath(repoDir, opts.path)
        diffArgs.push("--", relative(this.canonicalRoot(repoDir), safe))
      }
      const [statusRes, diffRes] = await Promise.all([
        execFileAsync("git", ["status", "--short"], { cwd: repoDir, encoding: "utf8", timeout: 5000 }),
        execFileAsync("git", diffArgs, { cwd: repoDir, encoding: "utf8", timeout: 5000, maxBuffer: 4 * 1024 * 1024 }),
      ])
      return { isGitRepo: true, status: statusRes.stdout, diff: diffRes.stdout.slice(0, 128_000) }
    } catch {
      return { isGitRepo: true, status: "", diff: "" }
    }
  }

  async getGitLogAsync(
    workspaceDir: string,
    opts?: { repoPath?: string; path?: string; limit?: number }
  ): Promise<{ isGitRepo: boolean; branch: string; log: string }> {
    const repoDir = this.resolveGitRepoDir(workspaceDir, opts?.repoPath)
    if (!(await this.isInsideGitWorkTreeAsync(repoDir))) {
      return { isGitRepo: false, branch: "", log: "" }
    }
    try {
      const limit = Math.max(1, Math.min(100, Math.floor(Number(opts?.limit || 15))))
      const args = ["log", `-${limit}`, "--date=short", "--pretty=format:%h %ad %an | %s"]
      if (opts?.path) {
        const safe = this.resolveSafePath(repoDir, opts.path)
        args.push("--", relative(this.canonicalRoot(repoDir), safe))
      }
      const [branchRes, logRes] = await Promise.all([
        execFileAsync("git", ["rev-parse", "--abbrev-ref", "HEAD"], { cwd: repoDir, encoding: "utf8", timeout: 3000 }),
        execFileAsync("git", args, { cwd: repoDir, encoding: "utf8", timeout: 5000 }),
      ])
      return { isGitRepo: true, branch: branchRes.stdout.trim(), log: logRes.stdout.slice(0, 64_000) }
    } catch {
      return { isGitRepo: true, branch: "", log: "" }
    }
  }

  private getExternalCheckpointsRoot(workspaceDir: string): string {
    const root = this.canonicalRoot(workspaceDir)
    const scopeHash = createHash("sha1").update(root).digest("hex").slice(0, 16)
    return resolve(this.env.sandboxRoot, ".checkpoints", scopeHash)
  }

  private resolveCheckpointDir(
    workspaceDir: string,
    checkpointId: string
  ): { safeId: string; targetDir: string; manifestPath: string } | null {
    const safeId = checkpointId.replace(/[^a-zA-Z0-9_-]/g, "_")
    if (!safeId) return null
    const extTarget = resolve(this.getExternalCheckpointsRoot(workspaceDir), safeId)
    const legacyTarget = resolve(workspaceDir, ".lessgravity-checkpoints", safeId)
    const extManifest = resolve(extTarget, "manifest.json")
    const legacyManifest = resolve(legacyTarget, "manifest.json")
    if (existsSync(extManifest)) {
      return { safeId, targetDir: extTarget, manifestPath: extManifest }
    }
    if (existsSync(legacyManifest)) {
      return { safeId, targetDir: legacyTarget, manifestPath: legacyManifest }
    }
    return null
  }

  hasCheckpoint(workspaceDir: string, checkpointId: string): boolean {
    return this.resolveCheckpointDir(workspaceDir, checkpointId) !== null
  }

  /** Copies a checkpoint from `sourceWorkspaceDir` and restores it into `targetWorkspaceDir` (used by session fork). */
  restoreCheckpointFromSource(
    sourceWorkspaceDir: string,
    checkpointId: string,
    targetWorkspaceDir: string
  ): { restored: boolean; fileCount: number } {
    const resolved = this.resolveCheckpointDir(sourceWorkspaceDir, checkpointId)
    if (!resolved) return { restored: false, fileCount: 0 }
    const targetCpRoot = this.getExternalCheckpointsRoot(targetWorkspaceDir)
    const targetCpDir = resolve(targetCpRoot, resolved.safeId)
    mkdirSync(targetCpRoot, { recursive: true })
    cpSync(resolved.targetDir, targetCpDir, { recursive: true, force: true })
    return this.restoreCheckpoint(targetWorkspaceDir, resolved.safeId)
  }

  private readonly lastCheckpointCache = new Map<string, { fingerprint: string; checkpointId: string }>()

  async createCheckpointAsync(workspaceDir: string, checkpointId: string): Promise<{ fileCount: number }> {
    const safeId = checkpointId.replace(/[^a-zA-Z0-9_-]/g, "_")
    const root = this.canonicalRoot(workspaceDir)
    const checkpointsRoot = this.getExternalCheckpointsRoot(workspaceDir)
    const targetDir = resolve(checkpointsRoot, safeId)
    await mkdirAsync(targetDir, { recursive: true })

    const { files, oversized, dirs, truncated } = this.walkCheckpointFiles(workspaceDir, 10_000)
    if (files.length === 0) {
      await writeFileAsync(
        resolve(targetDir, "manifest.json"),
        JSON.stringify({
          id: safeId,
          createdAt: new Date().toISOString(),
          files: [],
          oversized,
          dirs,
          truncated,
        }),
        "utf8"
      )
      return { fileCount: oversized.length }
    }

    const digest = createHash("sha1")
    for (const relPath of [...files].sort()) {
      try {
        const st = statSync(this.resolveSafePath(workspaceDir, relPath))
        digest.update(`F:${relPath}:${st.size}:${Math.trunc(st.mtimeMs)}\n`)
      } catch {
        digest.update(`M:${relPath}\n`)
      }
    }
    for (const entry of [...oversized].sort((a, b) => a.path.localeCompare(b.path))) {
      digest.update(`O:${entry.path}:${entry.size}:${Math.trunc(entry.mtimeMs)}\n`)
    }
    digest.update(`T:${truncated ? 1 : 0}`)
    const fingerprint = digest.digest("hex")
    const prev = this.lastCheckpointCache.get(root)
    const manifest: string[] = []

    const copyFromDir =
      prev && prev.fingerprint === fingerprint && existsSync(resolve(checkpointsRoot, prev.checkpointId, "manifest.json"))
        ? resolve(checkpointsRoot, prev.checkpointId, "files")
        : null

    const CONCURRENCY = 16
    for (let i = 0; i < files.length; i += CONCURRENCY) {
      const batch = files.slice(i, i + CONCURRENCY)
      await Promise.all(
        batch.map(async (relPath) => {
          try {
            const src = copyFromDir
              ? resolve(copyFromDir, relPath)
              : this.resolveSafePath(workspaceDir, relPath)
            const dst = resolve(targetDir, "files", relPath)
            await mkdirAsync(dirname(dst), { recursive: true })
            await copyFileAsync(src, dst, fsConstants.COPYFILE_FICLONE)
            manifest.push(relPath)
          } catch {
            // ignore transient unreadable files
          }
        })
      )
    }

    await writeFileAsync(
      resolve(targetDir, "manifest.json"),
      JSON.stringify({
        id: safeId,
        createdAt: new Date().toISOString(),
        files: manifest,
        oversized,
        dirs,
        truncated,
      }),
      "utf8"
    )
    this.lastCheckpointCache.set(root, { fingerprint, checkpointId: safeId })

    // Keep at most 25 checkpoints per workspace asynchronously
    readdirAsync(checkpointsRoot)
      .then(async (names) => {
        const entries = await Promise.all(
          names.map(async (name) => {
            try {
              const st = await statAsync(resolve(checkpointsRoot, name))
              return { name, mtime: st.mtimeMs }
            } catch {
              return null
            }
          })
        )
        const sorted = entries
          .filter((e): e is { name: string; mtime: number } => Boolean(e))
          .sort((a, b) => b.mtime - a.mtime)
        for (const old of sorted.slice(25)) {
          await rmAsync(resolve(checkpointsRoot, old.name), { recursive: true, force: true }).catch(() => {})
        }
      })
      .catch(() => {})

    return { fileCount: manifest.length + oversized.length }
  }

  private walkCheckpointFiles(
    workspaceDir: string,
    maxFiles = 10_000,
    maxCopyBytes = CHECKPOINT_TOTAL_COPY_BUDGET
  ): {
    files: string[]
    oversized: Array<{ path: string; size: number; mtimeMs: number }>
    dirs: string[]
    truncated: boolean
  } {
    const root = this.canonicalRoot(workspaceDir)
    const files: string[] = []
    const oversized: Array<{ path: string; size: number; mtimeMs: number }> = []
    const dirs: string[] = []
    let copiedBytes = 0
    let truncated = false
    const totalCount = () => files.length + oversized.length

    const walk = (dir: string, depth: number) => {
      if (depth > 14 || totalCount() >= maxFiles) {
        if (totalCount() >= maxFiles) truncated = true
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
        const rel = relative(root, full).replace(/\\/g, "/")
        if (item.isDirectory()) {
          if (rel) dirs.push(rel)
          walk(full, depth + 1)
        } else {
          try {
            const st = statSync(full)
            if (st.size <= CHECKPOINT_SINGLE_FILE_LIMIT && copiedBytes + st.size <= maxCopyBytes) {
              files.push(rel)
              copiedBytes += st.size
            } else {
              oversized.push({ path: rel, size: st.size, mtimeMs: Math.trunc(st.mtimeMs) })
            }
          } catch {
            continue
          }
          if (totalCount() >= maxFiles) {
            truncated = true
            break
          }
        }
      }
    }
    walk(root, 0)
    return { files, oversized, dirs, truncated }
  }

  /**
   * Captures a snapshot of the sandbox workspace OUTSIDE the agent-writable workspace directory
   * (so shell commands / bwrap cannot tamper with checkpoints) and without the legacy 400-file cap.
   */
  createCheckpoint(workspaceDir: string, checkpointId: string): { fileCount: number } {
    const safeId = checkpointId.replace(/[^a-zA-Z0-9_-]/g, "_")
    const root = this.canonicalRoot(workspaceDir)
    const checkpointsRoot = this.getExternalCheckpointsRoot(workspaceDir)
    const targetDir = resolve(checkpointsRoot, safeId)
    mkdirSync(targetDir, { recursive: true })

    const { files, oversized, dirs, truncated } = this.walkCheckpointFiles(workspaceDir, 10_000)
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
      JSON.stringify({
        id: safeId,
        createdAt: new Date().toISOString(),
        files: manifest,
        oversized,
        dirs,
        truncated,
      }),
      "utf8"
    )
    this.lastCheckpointCache.delete(root)

    // Keep at most 25 checkpoints per workspace
    try {
      const oldDirs = readdirSync(checkpointsRoot)
        .map((name) => ({ name, mtime: statSync(resolve(checkpointsRoot, name)).mtimeMs }))
        .sort((a, b) => b.mtime - a.mtime)
      for (const old of oldDirs.slice(25)) {
        rmSync(resolve(checkpointsRoot, old.name), { recursive: true, force: true })
      }
    } catch {
      // ignore cleanup error
    }

    return { fileCount: manifest.length + oversized.length }
  }

  /**
   * Computes an authoritative diff between the pre-turn checkpoint and the current workspace
   * across ALL text/binary files, multi-file patches, shell commands, scripts, and subagents.
   */
  async diffWorkspaceAgainstCheckpointAsync(
    workspaceDir: string,
    checkpointId: string
  ): Promise<{
    available: boolean
    changes: SandboxFileChange[]
    totalChanged: number
    truncated: boolean
  }> {
    const resolved = this.resolveCheckpointDir(workspaceDir, checkpointId)
    if (!resolved) {
      return { available: false, changes: [], totalChanged: 0, truncated: false }
    }
    let manifest: {
      files?: string[]
      oversized?: Array<{ path: string; size?: number; mtimeMs?: number }>
      truncated?: boolean
    }
    try {
      manifest = JSON.parse(await readFileAsync(resolved.manifestPath, "utf8"))
    } catch {
      return { available: false, changes: [], totalChanged: 0, truncated: false }
    }

    const savedFiles = Array.isArray(manifest.files) ? manifest.files : []
    const savedOversized = Array.isArray(manifest.oversized) ? manifest.oversized : []
    const savedFileSet = new Set(savedFiles)
    const savedOversizedMap = new Map(savedOversized.map((o) => [o.path, o]))

    const current = this.walkCheckpointFiles(workspaceDir, 15_000)
    const currentFileSet = new Set(current.files)
    const currentOversizedMap = new Map(current.oversized.map((o) => [o.path, o]))

    const allPaths = Array.from(
      new Set([
        ...savedFiles,
        ...savedOversizedMap.keys(),
        ...current.files,
        ...currentOversizedMap.keys(),
      ])
    ).sort((a, b) => a.localeCompare(b))

    const isBinaryBuffer = (buf: Buffer): boolean =>
      buf.length > TEXT_DIFF_MAX_BYTES || buf.subarray(0, 4096).includes(0)

    const changes: SandboxFileChange[] = []
    const CONCURRENCY = 16
    for (let i = 0; i < allPaths.length; i += CONCURRENCY) {
      const batch = allPaths.slice(i, i + CONCURRENCY)
      const batchRes = await Promise.all(
        batch.map(async (relPath): Promise<SandboxFileChange | null> => {
          const inBefore = savedFileSet.has(relPath) || savedOversizedMap.has(relPath)
          const inAfter = currentFileSet.has(relPath) || currentOversizedMap.has(relPath)

          if (!inBefore && inAfter) {
            if (currentOversizedMap.has(relPath)) {
              return { path: relPath, action: "created", addedLines: 0, removedLines: 0, isBinary: true }
            }
            try {
              const afterBuf = await readFileAsync(this.resolveSafePath(workspaceDir, relPath))
              if (isBinaryBuffer(afterBuf)) {
                return { path: relPath, action: "created", addedLines: 0, removedLines: 0, isBinary: true }
              }
              const stats = computeLineDiffStats(null, afterBuf.toString("utf8"))
              return { path: relPath, action: "created", ...stats }
            } catch {
              return null
            }
          }

          if (inBefore && !inAfter) {
            if (savedOversizedMap.has(relPath)) {
              return { path: relPath, action: "deleted", addedLines: 0, removedLines: 0, isBinary: true }
            }
            const snapPath = resolve(resolved.targetDir, "files", relPath)
            if (!existsSync(snapPath)) {
              return { path: relPath, action: "deleted", addedLines: 0, removedLines: 0 }
            }
            try {
              const beforeBuf = await readFileAsync(snapPath)
              if (isBinaryBuffer(beforeBuf)) {
                return { path: relPath, action: "deleted", addedLines: 0, removedLines: 0, isBinary: true }
              }
              const stats = computeLineDiffStats(beforeBuf.toString("utf8"), null)
              return { path: relPath, action: "deleted", ...stats }
            } catch {
              return null
            }
          }

          // Present both before and after
          const beforeOver = savedOversizedMap.get(relPath)
          const afterOver = currentOversizedMap.get(relPath)
          if (beforeOver || afterOver) {
            try {
              const beforeMeta = beforeOver
                ? { size: Number(beforeOver.size || 0), mtimeMs: Math.trunc(Number(beforeOver.mtimeMs || 0)) }
                : (() => {
                    const st = statSync(resolve(resolved.targetDir, "files", relPath))
                    return { size: st.size, mtimeMs: Math.trunc(st.mtimeMs) }
                  })()
              const afterMeta = afterOver
                ? { size: Number(afterOver.size || 0), mtimeMs: Math.trunc(Number(afterOver.mtimeMs || 0)) }
                : (() => {
                    const st = statSync(this.resolveSafePath(workspaceDir, relPath))
                    return { size: st.size, mtimeMs: Math.trunc(st.mtimeMs) }
                  })()
              if (beforeMeta.size !== afterMeta.size || beforeMeta.mtimeMs !== afterMeta.mtimeMs) {
                return { path: relPath, action: "modified", addedLines: 0, removedLines: 0, isBinary: true }
              }
            } catch {
              // ignore unreadable
            }
            return null
          }

          const snapPath = resolve(resolved.targetDir, "files", relPath)
          if (!existsSync(snapPath)) return null
          try {
            const [beforeBuf, afterBuf] = await Promise.all([
              readFileAsync(snapPath),
              readFileAsync(this.resolveSafePath(workspaceDir, relPath)),
            ])
            if (beforeBuf.equals(afterBuf)) return null
            if (isBinaryBuffer(beforeBuf) || isBinaryBuffer(afterBuf)) {
              return { path: relPath, action: "modified", addedLines: 0, removedLines: 0, isBinary: true }
            }
            const stats = computeLineDiffStats(beforeBuf.toString("utf8"), afterBuf.toString("utf8"))
            return { path: relPath, action: "modified", ...stats }
          } catch {
            return null
          }
        })
      )
      for (const item of batchRes) {
        if (item) changes.push(item)
      }
    }

    return {
      available: true,
      changes,
      totalChanged: changes.length,
      truncated: Boolean(manifest.truncated || current.truncated),
    }
  }

  /**
   * Restores the sandbox workspace back to the exact state stored in `checkpointId`.
   * Preserves excluded build/dependency dirs and never wipes untracked files if a snapshot was truncated.
   */
  restoreCheckpoint(workspaceDir: string, checkpointId: string): { restored: boolean; fileCount: number } {
    const resolved = this.resolveCheckpointDir(workspaceDir, checkpointId)
    if (!resolved) {
      return { restored: false, fileCount: 0 }
    }
    this.lastCheckpointCache.delete(this.canonicalRoot(workspaceDir))

    const manifest = JSON.parse(readFileSync(resolved.manifestPath, "utf8")) as {
      files?: string[]
      oversized?: Array<{ path: string }>
      dirs?: string[]
      truncated?: boolean
    }
    const savedFiles = Array.isArray(manifest.files) ? manifest.files : []
    const savedOversized = Array.isArray(manifest.oversized) ? manifest.oversized : []
    const knownPreTurnSet = new Set([
      ...savedFiles,
      ...savedOversized.map((o) => o.path),
    ])

    // Delete ALL files created after the checkpoint (including newly created oversized/binary files)
    // and clean up newly created empty subdirectories when snapshot wasn't truncated.
    if (!manifest.truncated) {
      const current = this.walkCheckpointFiles(workspaceDir, 20_000)
      for (const relPath of [...current.files, ...current.oversized.map((o) => o.path)]) {
        if (!knownPreTurnSet.has(relPath)) {
          try {
            const full = this.resolveSafePath(workspaceDir, relPath)
            rmSync(full, { force: true })
          } catch {
            // ignore
          }
        }
      }
      if (Array.isArray(manifest.dirs)) {
        const savedDirSet = new Set(manifest.dirs)
        const extraDirs = [...current.dirs]
          .filter((d) => !savedDirSet.has(d))
          .sort((a, b) => b.split("/").length - a.split("/").length)
        for (const relDir of extraDirs) {
          try {
            rmdirSync(this.resolveSafePath(workspaceDir, relDir))
          } catch {
            // ignore non-empty (e.g. contains CHECKPOINT_SKIP_DIRS or preserved files)
          }
        }
      }
    }

    // Copy saved snapshot files back
    let restoredCount = 0
    for (const relPath of savedFiles) {
      const src = resolve(resolved.targetDir, "files", relPath)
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
