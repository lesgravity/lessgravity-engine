import { execFileSync, spawn } from "node:child_process"
import { createHash } from "node:crypto"
import {
  copyFileSync,
  existsSync,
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
  buildSandboxCommandPlan,
  compactTerminalOutput,
  isEscapingSymlink,
  resolveStrictSandboxPath,
} from "./sandbox-jail.js"

const PROJECT_SCOPE_PREFIX = "proj_"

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
    return dir
  }

  /** Workspace for a project (all sessions of that project share it). */
  ensureProjectWorkspace(projectId: string): string {
    const dir = resolve(this.env.sandboxRoot, this.scopeDirName(this.projectScopeKey(projectId)))
    if (!dir.startsWith(this.env.sandboxRoot + sep) && dir !== this.env.sandboxRoot) {
      throw new Error("Invalid project workspace path")
    }
    mkdirSync(dir, { recursive: true })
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

  listFiles(workspaceDir: string, subDir = ".", maxDepth = 4): SandboxFileEntry[] {
    const root = this.canonicalRoot(workspaceDir)
    const startDir = this.resolveSafePath(root, subDir)
    if (!existsSync(startDir)) return []

    const entries: SandboxFileEntry[] = []
    const walk = (current: string, depth: number) => {
      if (depth > maxDepth || entries.length >= 400) return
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
        const rel = relative(root, full)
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
        if (entries.length >= 400) break
      }
    }
    walk(startDir, 0)
    return entries
  }

  readFile(workspaceDir: string, relPath: string): { path: string; content: string; size: number } {
    const root = this.canonicalRoot(workspaceDir)
    const full = this.resolveSafePath(root, relPath)
    const st = statSync(full)
    if (st.size > 512 * 1024) {
      throw new Error(`File too large (${st.size} bytes, limit 512KB)`)
    }
    return {
      path: relative(root, full),
      content: readFileSync(full, "utf8"),
      size: st.size,
    }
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
    newText: string
  ): { path: string; replaced: number; created: false; addedLines: number; removedLines: number } {
    const root = this.canonicalRoot(workspaceDir)
    const full = this.resolveSafePath(root, relPath)
    const original = readFileSync(full, "utf8")
    if (!original.includes(oldText)) {
      throw new Error(`Target snippet not found in ${relPath}`)
    }
    const updated = original.split(oldText).join(newText)
    const count = original.split(oldText).length - 1
    writeFileSync(full, updated, "utf8")
    const diff = computeLineDiffStats(original, updated)
    return { path: relative(root, full), replaced: count, created: false, ...diff }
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
    const st = statSync(full)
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
    const st = statSync(full)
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

  searchFiles(workspaceDir: string, query: string): Array<{ path: string; line: number; text: string }> {
    const files = this.listFiles(workspaceDir, ".", 5).filter((f) => f.type === "file" && f.size < 256 * 1024)
    const needle = query.toLowerCase()
    const matches: Array<{ path: string; line: number; text: string }> = []

    for (const f of files) {
      try {
        const lines = readFileSync(resolve(workspaceDir, f.path), "utf8").split(/\r?\n/)
        for (let i = 0; i < lines.length; i++) {
          if (lines[i].toLowerCase().includes(needle)) {
            matches.push({ path: f.path, line: i + 1, text: lines[i].slice(0, 240) })
            if (matches.length >= 100) return matches
          }
        }
      } catch {
        // skip binary/unreadable
      }
    }
    return matches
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

  getGitDiff(workspaceDir: string): { isGitRepo: boolean; status: string; diff: string } {
    if (!existsSync(resolve(workspaceDir, ".git"))) {
      return { isGitRepo: false, status: "", diff: "" }
    }
    try {
      const status = execFileSync("git", ["status", "--short"], { cwd: workspaceDir, encoding: "utf8", timeout: 5000 })
      const diff = execFileSync("git", ["diff", "--stat", "-p"], { cwd: workspaceDir, encoding: "utf8", timeout: 5000 }).slice(0, 128_000)
      return { isGitRepo: true, status, diff }
    } catch {
      return { isGitRepo: true, status: "", diff: "" }
    }
  }

  /**
   * Captures a lightweight snapshot of the sandbox workspace before a user turn so
   * "Отменить изменения" (Revert) can restore files cleanly even without git.
   */
  createCheckpoint(workspaceDir: string, checkpointId: string): { fileCount: number } {
    const safeId = checkpointId.replace(/[^a-zA-Z0-9_-]/g, "_")
    const checkpointsRoot = resolve(workspaceDir, ".lessgravity-checkpoints")
    const targetDir = resolve(checkpointsRoot, safeId)
    mkdirSync(targetDir, { recursive: true })

    const files = this.listFiles(workspaceDir, ".", 8).filter(
      (f) => f.type === "file" && f.size <= 2 * 1024 * 1024
    )
    const manifest: string[] = []
    for (const f of files) {
      try {
        const src = this.resolveSafePath(workspaceDir, f.path)
        const dst = resolve(targetDir, "files", f.path)
        mkdirSync(dirname(dst), { recursive: true })
        copyFileSync(src, dst)
        manifest.push(f.path)
      } catch {
        // ignore transient unreadable files
      }
    }
    writeFileSync(
      resolve(targetDir, "manifest.json"),
      JSON.stringify({ id: safeId, createdAt: new Date().toISOString(), files: manifest }),
      "utf8"
    )

    // Keep at most 30 checkpoints per session
    try {
      const dirs = readdirSync(checkpointsRoot)
        .map((name) => ({ name, mtime: statSync(resolve(checkpointsRoot, name)).mtimeMs }))
        .sort((a, b) => b.mtime - a.mtime)
      for (const old of dirs.slice(30)) {
        rmSync(resolve(checkpointsRoot, old.name), { recursive: true, force: true })
      }
    } catch {
      // ignore cleanup error
    }

    return { fileCount: manifest.length }
  }

  /**
   * Restores the sandbox workspace back to the exact state stored in `checkpointId`.
   */
  restoreCheckpoint(workspaceDir: string, checkpointId: string): { restored: boolean; fileCount: number } {
    const safeId = checkpointId.replace(/[^a-zA-Z0-9_-]/g, "_")
    const targetDir = resolve(workspaceDir, ".lessgravity-checkpoints", safeId)
    const manifestPath = resolve(targetDir, "manifest.json")
    if (!existsSync(manifestPath)) {
      return { restored: false, fileCount: 0 }
    }

    const manifest = JSON.parse(readFileSync(manifestPath, "utf8")) as { files?: string[] }
    const savedFiles = Array.isArray(manifest.files) ? manifest.files : []

    // Clear current user files (preserving .git, node_modules, .lessgravity-checkpoints, .lg_sandbox_marker, .lg_tmp)
    try {
      for (const entry of readdirSync(workspaceDir)) {
        if (
          entry === ".git" ||
          entry === "node_modules" ||
          entry === ".lessgravity-checkpoints" ||
          entry === ".lg_sandbox_marker" ||
          entry === ".lg_tmp"
        ) {
          continue
        }
        rmSync(resolve(workspaceDir, entry), { recursive: true, force: true })
      }
    } catch {
      // ignore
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
        restoredCount++
      } catch {
        // ignore
      }
    }

    return { restored: true, fileCount: restoredCount }
  }
}
