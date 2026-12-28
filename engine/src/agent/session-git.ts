import { execFile } from "node:child_process"
import { existsSync, mkdirSync, readdirSync, readFileSync, rmSync, statSync, writeFileSync, type Dirent } from "node:fs"
import { basename, dirname, join, relative, resolve, sep } from "node:path"
import { promisify } from "node:util"
import type { EventBus } from "../events/bus.js"
import type { GatewayRouter } from "../providers/router.js"
import type { SessionGitRepoBinding } from "../providers/types.js"
import type { AuthContext } from "../security/auth.js"
import { generateId } from "../security/crypto.js"
import type { GitAuthService } from "../security/git-auth.js"
import type { PcBridgeHub } from "./pc-bridge.js"
import type { AgentSessionRunner, SessionRecord } from "./runner.js"

const execFileAsync = promisify(execFile)

export interface SessionGitFileChange {
  path: string
  origPath?: string
  indexStatus: string
  worktreeStatus: string
  staged: boolean
  unstaged: boolean
  untracked: boolean
  conflicted: boolean
  statusLabel: "M" | "A" | "D" | "R" | "U" | "?"
  stagedAdditions?: number
  stagedDeletions?: number
  stagedBinary?: boolean
  unstagedAdditions?: number
  unstagedDeletions?: number
  unstagedBinary?: boolean
  additions?: number
  deletions?: number
  isBinary?: boolean
}

export interface SessionGitCommitEntry {
  hash: string
  shortHash: string
  subject: string
  author: string
  date: string
}

export interface SessionGitRepoSummary {
  id: string
  name: string
  mountPath: string
  target?: "sandbox" | "pc"
  hostPath?: string
  url: string
  credentialId?: string | null
  attached: boolean
  existsOnDisk: boolean
  branch: string
  detached: boolean
  ahead: number
  behind: number
  stagedCount: number
  unstagedCount: number
  untrackedCount: number
  dirtyCount: number
  lastSyncedAt?: string | null
  lastCommitHash?: string | null
}

export interface SessionGitStatusTotals {
  stagedAdditions: number
  stagedDeletions: number
  unstagedAdditions: number
  unstagedDeletions: number
  additions: number
  deletions: number
}

export interface SessionGitStatusDetail {
  repo: SessionGitRepoSummary
  files: SessionGitFileChange[]
  branches: string[]
  commits: SessionGitCommitEntry[]
  remoteUrl: string
  hasRemote: boolean
  totals?: SessionGitStatusTotals
}

export interface SessionGitDiffResponse {
  path: string
  staged: boolean
  diff: string
  isBinary: boolean
  truncated: boolean
  additions: number
  deletions: number
}

const MAX_DIFF_CHARS = 180_000
const GIT_TIMEOUT_MS = 90_000
const SKIP_SCAN_DIRS = new Set([
  "node_modules",
  ".git",
  ".next",
  "dist",
  "build",
  "out",
  ".cache",
  ".venv",
  "venv",
  "__pycache__",
  "target",
])

export function sanitizeGitRepoUrl(rawUrl: string): string {
  const trimmed = String(rawUrl || "").trim()
  if (!trimmed) throw new Error("Repository URL is required")
  if (trimmed.startsWith("-")) throw new Error("Invalid repository URL")

  const allowLocalFile = process.env.LESSGRAVITY_ALLOW_LOCAL_GIT_CLONE === "1"
  if (allowLocalFile && (trimmed.startsWith("file://") || trimmed.startsWith("/"))) {
    return trimmed
  }

  let parsed: URL
  try {
    parsed = new URL(trimmed)
  } catch {
    throw new Error("Repository URL must be a valid HTTPS or HTTP Git URL (e.g. https://github.com/owner/repo.git)")
  }
  if (parsed.protocol !== "https:" && parsed.protocol !== "http:") {
    throw new Error("Only https:// and http:// Git repository URLs are supported")
  }
  // Never store raw userinfo/tokens in remote URLs — authentication is handled via loopback askpass tickets.
  parsed.username = ""
  parsed.password = ""
  return parsed.toString()
}

export function inferRepoNameFromUrl(url: string): string {
  const clean = url.replace(/\/+$/, "").replace(/\.git$/i, "")
  const seg = clean.split("/").filter(Boolean).pop() || "repo"
  const safe = seg.replace(/[^a-zA-Z0-9._-]+/g, "-").replace(/^-+|-+$/g, "")
  return safe || "repo"
}

export function isPcMountPath(rawMount: string | undefined): boolean {
  return String(rawMount ?? "").trim().startsWith("pc:")
}

export function normalizePcHostPath(rawPath: string): string {
  const cleaned = String(rawPath || "").trim().replace(/^pc:/, "").trim()
  if (!cleaned) throw new Error("Local PC repository path is required")
  // Keep POSIX / Windows host path without trailing slash (except root "/")
  const trimmed = cleaned.length > 1 ? cleaned.replace(/[\\/]+$/, "") : cleaned
  return trimmed
}

export function toPcMountPath(hostPath: string): string {
  return `pc:${normalizePcHostPath(hostPath)}`
}

export function normalizeMountPath(rawMount: string | undefined, fallbackName: string): string {
  const rawTrimmed = String(rawMount ?? "").trim()
  if (rawTrimmed.startsWith("pc:")) {
    return toPcMountPath(rawTrimmed)
  }
  const raw = rawTrimmed.replace(/\\/g, "/")
  if (!raw || raw === "." || raw === "./" || raw === "/") return "."
  const stripped = raw.replace(/^\/+/, "").replace(/\/+$/, "")
  const parts = stripped.split("/").filter(Boolean)
  if (parts.length === 0) return "."
  for (const p of parts) {
    if (p === "." || p === ".." || p === ".git" || p.startsWith("-")) {
      throw new Error(`Invalid repository mount path: "${raw}"`)
    }
    if (/[\0<>:"|?*]/.test(p)) {
      throw new Error(`Invalid characters in mount path: "${raw}"`)
    }
  }
  return parts.join("/") || fallbackName
}

function validateBranchName(branch: string): string {
  const clean = String(branch || "").trim()
  if (!clean) throw new Error("Branch name is required")
  if (clean.startsWith("-") || /\s|\.\.|~|\^|:|\?|\*|\[|\\|\0/.test(clean) || clean.endsWith("/") || clean.endsWith(".lock")) {
    throw new Error(`Invalid Git branch name: "${clean}"`)
  }
  return clean
}

function validateRelativeFilePaths(paths: string[]): string[] {
  const out: string[] = []
  for (const raw of paths) {
    const clean = String(raw || "").trim().replace(/\\/g, "/").replace(/^\/+/, "")
    if (!clean || clean.startsWith("-")) continue
    const parts = clean.split("/")
    if (parts.some((p) => p === ".." || p === ".git")) {
      throw new Error(`Invalid file path: "${raw}"`)
    }
    out.push(clean)
  }
  return out
}

function stripUrlCredentials(rawUrl: string): string {
  const s = String(rawUrl || "").trim()
  if (!/^https?:\/\//i.test(s)) return s
  try {
    const u = new URL(s)
    u.username = ""
    u.password = ""
    return u.toString()
  } catch {
    return s
  }
}

export interface GitNumstatEntry {
  additions: number
  deletions: number
  isBinary: boolean
}

export function parseGitNumstatZ(raw: string): Map<string, GitNumstatEntry> {
  const map = new Map<string, GitNumstatEntry>()
  if (!raw) return map
  const parts = raw.split("\0")
  for (let i = 0; i < parts.length; i++) {
    const rec = parts[i]
    if (!rec) continue
    const t1 = rec.indexOf("\t")
    if (t1 < 0) continue
    const t2 = rec.indexOf("\t", t1 + 1)
    if (t2 < 0) continue
    const addStr = rec.slice(0, t1).trim()
    const delStr = rec.slice(t1 + 1, t2).trim()
    let filePath = rec.slice(t2 + 1)
    if (!filePath) {
      // Rename/copy format under `git diff --numstat -z`: "<add>\t<del>\t\0<oldPath>\0<newPath>\0"
      const oldPath = parts[i + 1] ?? ""
      const newPath = parts[i + 2] ?? ""
      i += 2
      filePath = newPath || oldPath
    }
    if (!filePath) continue
    const isBinary = addStr === "-" || delStr === "-"
    const additions = isBinary ? 0 : Math.max(0, Number.parseInt(addStr, 10) || 0)
    const deletions = isBinary ? 0 : Math.max(0, Number.parseInt(delStr, 10) || 0)
    map.set(filePath, { additions, deletions, isBinary })
  }
  return map
}

export class SessionGitManager {
  constructor(
    private readonly sessions: AgentSessionRunner,
    private readonly gitAuth: GitAuthService,
    private readonly router: GatewayRouter,
    private readonly bus: EventBus,
    private readonly pcBridge?: PcBridgeHub
  ) {}

  private resolveRepoDir(
    session: SessionRecord,
    mountPath: string
  ): { repoDir: string; normMount: string; target: "sandbox" | "pc" } {
    if (isPcMountPath(mountPath)) {
      const hostPath = normalizePcHostPath(mountPath)
      return { repoDir: hostPath, normMount: `pc:${hostPath}`, target: "pc" }
    }
    const sandboxRoot = resolve(session.sandboxPath)
    const normMount = normalizeMountPath(mountPath, "repo")
    const repoDir = normMount === "." ? sandboxRoot : resolve(sandboxRoot, normMount)
    if (repoDir !== sandboxRoot && !repoDir.startsWith(sandboxRoot + sep)) {
      throw new Error("Repository path escapes session sandbox")
    }
    return { repoDir, normMount, target: "sandbox" }
  }

  private getSharedBindingsFile(session: SessionRecord): string | null {
    if (!session.projectId || !session.sandboxPath) return null
    return join(session.sandboxPath, ".lg_git_repos.json")
  }

  private getAttachedBindings(session: SessionRecord): SessionGitRepoBinding[] {
    const sharedFile = this.getSharedBindingsFile(session)
    if (sharedFile && existsSync(sharedFile)) {
      try {
        const parsed = JSON.parse(readFileSync(sharedFile, "utf8"))
        if (Array.isArray(parsed)) {
          return parsed.filter(
            (r): r is SessionGitRepoBinding =>
              Boolean(r) && typeof r === "object" && typeof (r as SessionGitRepoBinding).mountPath === "string"
          )
        }
      } catch {
        // fallback to session metadata
      }
    }
    const raw = session.metadata?.attachedRepos
    if (!Array.isArray(raw)) return []
    return raw.filter(
      (r): r is SessionGitRepoBinding =>
        Boolean(r) && typeof r === "object" && typeof (r as SessionGitRepoBinding).mountPath === "string"
    )
  }

  private async saveAttachedBindings(session: SessionRecord, bindings: SessionGitRepoBinding[]): Promise<void> {
    const sharedFile = this.getSharedBindingsFile(session)
    if (sharedFile) {
      try {
        mkdirSync(dirname(sharedFile), { recursive: true })
        writeFileSync(sharedFile, JSON.stringify(bindings, null, 2), "utf8")
      } catch {
        // non-fatal
      }
    }
    await this.sessions.patchSessionMetadata(session.id, { attachedRepos: bindings })
  }

  private publishGitEvent(session: SessionRecord, payload: Record<string, unknown>): void {
    this.bus.publish({
      type: "session.git",
      userId: session.userId,
      sessionId: session.id,
      payload: {
        ...payload,
        ...(session.projectId ? { projectId: session.projectId } : {}),
      },
    })
  }

  private buildGitEnv(auth: AuthContext, credentialId?: string | null): NodeJS.ProcessEnv {
    const gitEnv = this.gitAuth.buildSandboxGitEnv({
      userId: auth.userId,
      isAdmin: auth.role === "admin",
      canUseGitAuth: auth.quotas?.canUseGitAuth !== false,
      preferredCredentialId: credentialId || undefined,
    })
    return {
      ...process.env,
      LC_ALL: "C",
      GIT_TERMINAL_PROMPT: "0",
      ...gitEnv,
      ...(gitEnv.GIT_AUTHOR_NAME ? {} : { GIT_AUTHOR_NAME: auth.displayName || auth.username || "Lessgravity" }),
      ...(gitEnv.GIT_COMMITTER_NAME ? {} : { GIT_COMMITTER_NAME: auth.displayName || auth.username || "Lessgravity" }),
      ...(gitEnv.GIT_AUTHOR_EMAIL
        ? {}
        : { GIT_AUTHOR_EMAIL: `${(auth.username || "user").replace(/[^a-zA-Z0-9._-]/g, "") || "user"}@lessgravity.local` }),
      ...(gitEnv.GIT_COMMITTER_EMAIL
        ? {}
        : { GIT_COMMITTER_EMAIL: `${(auth.username || "user").replace(/[^a-zA-Z0-9._-]/g, "") || "user"}@lessgravity.local` }),
    }
  }

  private async runGit(
    cwd: string,
    args: string[],
    auth: AuthContext,
    opts?: {
      credentialId?: string | null
      timeoutMs?: number
      target?: "sandbox" | "pc"
      session?: SessionRecord
      allowExitCode1?: boolean
    }
  ): Promise<{ stdout: string; stderr: string }> {
    if (opts?.target === "pc") {
      if (!this.pcBridge) {
        throw new Error("PC Bridge is not configured for local PC Git repositories")
      }
      const userId = opts.session?.userId || auth.userId
      const rpc = await this.pcBridge.executeSessionGitRpc(
        userId,
        "pc_git_exec",
        {
          cwd,
          args,
          timeoutMs: opts?.timeoutMs ?? GIT_TIMEOUT_MS,
        },
        {
          actorUserId: auth.userId,
          isAdmin: auth.role === "admin",
          sessionId: opts.session?.id,
          timeoutMs: (opts?.timeoutMs ?? GIT_TIMEOUT_MS) + 5_000,
        }
      )
      if (!rpc.ok) {
        throw new Error(this.gitAuth.redactSecrets(rpc.error || "PC Git command failed"))
      }
      const data = (rpc.data || {}) as { ok?: boolean; stdout?: string; stderr?: string; exitCode?: number }
      if (data.ok === false && !(opts?.allowExitCode1 && data.exitCode === 1)) {
        const rawMsg = [data.stderr, data.stdout].filter(Boolean).join("\n").trim()
        throw new Error(this.gitAuth.redactSecrets(rawMsg || "Git command failed on PC"))
      }
      return {
        stdout: this.gitAuth.redactSecrets(String(data.stdout ?? "")),
        stderr: this.gitAuth.redactSecrets(String(data.stderr ?? "")),
      }
    }

    const env = this.buildGitEnv(auth, opts?.credentialId)
    try {
      const res = await execFileAsync("git", ["-c", "safe.directory=*", ...args], {
        cwd,
        env,
        timeout: opts?.timeoutMs ?? GIT_TIMEOUT_MS,
        maxBuffer: 12 * 1024 * 1024,
      })
      return {
        stdout: this.gitAuth.redactSecrets(String(res.stdout ?? "")),
        stderr: this.gitAuth.redactSecrets(String(res.stderr ?? "")),
      }
    } catch (err) {
      const e = err as { stderr?: string; stdout?: string; message?: string; code?: number }
      if (opts?.allowExitCode1 && e.code === 1) {
        return {
          stdout: this.gitAuth.redactSecrets(String(e.stdout ?? "")),
          stderr: this.gitAuth.redactSecrets(String(e.stderr ?? "")),
        }
      }
      const rawMsg = [e.stderr, e.stdout, e.message].filter(Boolean).join("\n").trim()
      throw new Error(this.gitAuth.redactSecrets(rawMsg || "Git command failed"))
    }
  }

  private async discoverPcRepos(session: SessionRecord, auth: AuthContext): Promise<string[]> {
    if (!this.pcBridge) return []
    const isOnline = this.pcBridge.isPcOnlineForUser(session.userId, {
      userId: auth.userId,
      isAdmin: auth.role === "admin",
    })
    if (!isOnline) return []

    const roots = new Set<string>()
    const addRoot = (raw?: string | null) => {
      const clean = String(raw || "").trim()
      if (
        clean &&
        clean !== "/workspace" &&
        !clean.startsWith("/workspace/") &&
        !clean.startsWith("/data/workspaces/")
      ) {
        roots.add(clean)
      }
    }
    try {
      const resolved = await this.sessions.getResolvedProjectRoot(session, {
        actor: { userId: auth.userId, isAdmin: auth.role === "admin" },
      })
      addRoot(resolved.rootPath)
      addRoot(resolved.project?.rootPath)
    } catch {
      // fallback below
    }
    if (session.projectId) {
      try {
        const project = await this.sessions.getProject(session.projectId)
        addRoot(project?.rootPath)
      } catch {
        // ignore project lookup errors
      }
    }
    if (typeof session.metadata?.workingDir === "string") {
      addRoot(session.metadata.workingDir)
    }
    if (roots.size === 0) return []

    const rpc = await this.pcBridge
      .executeSessionGitRpc(
        session.userId,
        "pc_git_discover",
        { rootPaths: Array.from(roots), maxDepth: 2 },
        {
          actorUserId: auth.userId,
          isAdmin: auth.role === "admin",
          sessionId: session.id,
          timeoutMs: 8_000,
        }
      )
      .catch(() => ({ ok: false, data: null as unknown }))
    if (!rpc.ok || !rpc.data || typeof rpc.data !== "object") return []
    const repos = (rpc.data as { repos?: unknown }).repos
    if (!Array.isArray(repos)) return []
    return repos
      .map((p) => String(p || "").trim())
      .filter(Boolean)
      .map((p) => toPcMountPath(p))
  }

  private discoverDiskRepos(sandboxRoot: string): string[] {
    const found: string[] = []
    if (!existsSync(sandboxRoot)) return found

    const hasGit = (dir: string) => existsSync(join(dir, ".git"))
    if (hasGit(sandboxRoot)) found.push(".")

    const scanLevel = (dir: string, depth: number) => {
      if (depth > 2) return
      let entries: Dirent[]
      try {
        entries = readdirSync(dir, { withFileTypes: true })
      } catch {
        return
      }
      for (const entry of entries) {
        if (!entry.isDirectory()) continue
        const name = String(entry.name)
        if (SKIP_SCAN_DIRS.has(name) || name.startsWith(".lg_")) continue
        const full = join(dir, name)
        if (hasGit(full)) {
          const rel = relative(sandboxRoot, full).replace(/\\/g, "/")
          if (rel && !found.includes(rel)) found.push(rel)
        } else if (depth < 2) {
          scanLevel(full, depth + 1)
        }
      }
    }
    scanLevel(sandboxRoot, 1)
    return found
  }

  private async inspectRepoSummary(
    session: SessionRecord,
    auth: AuthContext,
    mountPath: string,
    binding?: SessionGitRepoBinding
  ): Promise<SessionGitRepoSummary> {
    const { repoDir, normMount, target } = this.resolveRepoDir(session, mountPath)
    const fallbackName =
      binding?.name ||
      (target === "pc"
        ? basename(repoDir) || "repo"
        : normMount === "."
          ? basename(session.title || "workspace") || "workspace"
          : basename(normMount))

    if (target === "sandbox") {
      const existsOnDisk = existsSync(join(repoDir, ".git"))
      if (!existsOnDisk) {
        return {
          id: binding?.id || `disc:${normMount}`,
          name: fallbackName,
          mountPath: normMount,
          target,
          url: binding?.url || "",
          credentialId: binding?.credentialId ?? null,
          attached: Boolean(binding),
          existsOnDisk: false,
          branch: binding?.branch || "",
          detached: false,
          ahead: 0,
          behind: 0,
          stagedCount: 0,
          unstagedCount: 0,
          untrackedCount: 0,
          dirtyCount: 0,
          lastSyncedAt: binding?.lastSyncedAt ?? null,
          lastCommitHash: binding?.lastCommitHash ?? null,
        }
      }
    }

    let existsOnDisk = target === "sandbox"
    let branch = ""
    let detached = false
    let ahead = 0
    let behind = 0
    let stagedCount = 0
    let unstagedCount = 0
    let untrackedCount = 0
    let remoteUrl = binding?.url || ""
    let headHash = binding?.lastCommitHash || null

    try {
      const st = await this.runGit(repoDir, ["status", "--porcelain=v2", "--branch"], auth, {
        credentialId: binding?.credentialId,
        timeoutMs: 12_000,
        target,
        session,
      })
      existsOnDisk = true
      for (const line of st.stdout.split(/\r?\n/)) {
        if (line.startsWith("# branch.head ")) {
          const b = line.slice("# branch.head ".length).trim()
          if (b === "(detached)") {
            detached = true
            branch = "HEAD"
          } else {
            branch = b
          }
        } else if (line.startsWith("# branch.oid ")) {
          const oid = line.slice("# branch.oid ".length).trim()
          if (oid && oid !== "(initial)") headHash = oid.slice(0, 8)
        } else if (line.startsWith("# branch.ab ")) {
          const m = /\+(\d+)\s+-(\d+)/.exec(line)
          if (m) {
            ahead = Number(m[1]) || 0
            behind = Number(m[2]) || 0
          }
        } else if (line.startsWith("1 ") || line.startsWith("2 ") || line.startsWith("u ")) {
          const xy = line.slice(2, 4)
          if (xy[0] && xy[0] !== ".") stagedCount++
          if (xy[1] && xy[1] !== ".") unstagedCount++
        } else if (line.startsWith("? ")) {
          untrackedCount++
        }
      }
    } catch {
      if (target === "pc") {
        existsOnDisk = false
      }
    }

    if (existsOnDisk && !remoteUrl) {
      try {
        const rem = await this.runGit(repoDir, ["remote", "get-url", "origin"], auth, {
          credentialId: binding?.credentialId,
          timeoutMs: 5_000,
          target,
          session,
        })
        remoteUrl = stripUrlCredentials(rem.stdout.trim())
      } catch {
        // local-only repo without origin
      }
    }

    return {
      id: binding?.id || `disc:${normMount}`,
      name: binding?.name || (target === "pc" ? fallbackName : remoteUrl ? inferRepoNameFromUrl(remoteUrl) : fallbackName),
      mountPath: normMount,
      target,
      ...(target === "pc" ? { hostPath: repoDir } : {}),
      url: remoteUrl,
      credentialId: binding?.credentialId ?? null,
      attached: Boolean(binding),
      existsOnDisk,
      branch: branch || binding?.branch || "main",
      detached,
      ahead,
      behind,
      stagedCount,
      unstagedCount,
      untrackedCount,
      dirtyCount: stagedCount + unstagedCount + untrackedCount,
      lastSyncedAt: binding?.lastSyncedAt ?? null,
      lastCommitHash: headHash,
    }
  }

  async listRepos(session: SessionRecord, auth: AuthContext): Promise<SessionGitRepoSummary[]> {
    const bindings = this.getAttachedBindings(session)
    const bindingByMount = new Map<string, SessionGitRepoBinding>()
    for (const b of bindings) {
      const norm = b.target === "pc" || isPcMountPath(b.mountPath)
        ? toPcMountPath(b.hostPath || b.mountPath)
        : normalizeMountPath(b.mountPath, b.name)
      bindingByMount.set(norm, b)
    }

    const discoveredSandbox = this.discoverDiskRepos(resolve(session.sandboxPath))
    const discoveredPc = await this.discoverPcRepos(session, auth)
    const allMounts = Array.from(new Set<string>([...bindingByMount.keys(), ...discoveredSandbox, ...discoveredPc]))

    // Inspect discovered repos with bounded concurrency (max 6) so multi-repo projects load quickly
    const summaries: SessionGitRepoSummary[] = []
    const BATCH = 6
    for (let i = 0; i < allMounts.length; i += BATCH) {
      const slice = allMounts.slice(i, i + BATCH)
      const part = await Promise.all(
        slice.map((mount) => this.inspectRepoSummary(session, auth, mount, bindingByMount.get(mount)))
      )
      summaries.push(...part)
    }
    summaries.sort((a, b) => {
      if (a.dirtyCount !== b.dirtyCount) return b.dirtyCount - a.dirtyCount
      if (a.mountPath === "." && b.mountPath !== ".") return -1
      if (b.mountPath === "." && a.mountPath !== ".") return 1
      return a.name.localeCompare(b.name)
    })
    return summaries
  }

  async attachLocalPcRepos(
    session: SessionRecord,
    auth: AuthContext,
    rawLocalPath: string
  ): Promise<{ repo: SessionGitRepoSummary; attachedRepos: SessionGitRepoSummary[]; repos: SessionGitRepoSummary[] }> {
    if (!this.pcBridge) {
      throw new Error("PC Bridge is not configured")
    }
    const cleanPath = normalizePcHostPath(rawLocalPath)
    const rpc = await this.pcBridge.executeSessionGitRpc(
      session.userId,
      "pc_git_discover",
      { rootPaths: [cleanPath], maxDepth: 2 },
      {
        actorUserId: auth.userId,
        isAdmin: auth.role === "admin",
        sessionId: session.id,
        timeoutMs: 12_000,
      }
    )
    if (!rpc.ok) {
      throw new Error(rpc.error || "PC Bridge is offline — cannot scan local folder")
    }
    const discoveredPaths = Array.isArray((rpc.data as { repos?: unknown } | undefined)?.repos)
      ? ((rpc.data as { repos: unknown[] }).repos.map((p) => String(p || "").trim()).filter(Boolean))
      : []
    if (discoveredPaths.length === 0) {
      throw new Error(`В папке "${cleanPath}" не найдено Git-репозиториев (.git)`)
    }

    const existingBindings = this.getAttachedBindings(session)
    const byMount = new Map<string, SessionGitRepoBinding>()
    for (const b of existingBindings) {
      const m = b.target === "pc" || isPcMountPath(b.mountPath)
        ? toPcMountPath(b.hostPath || b.mountPath)
        : normalizeMountPath(b.mountPath, b.name)
      byMount.set(m, b)
    }

    const now = new Date().toISOString()
    const attachedSummaries: SessionGitRepoSummary[] = []
    for (const hostDir of discoveredPaths) {
      const mountPath = toPcMountPath(hostDir)
      const existing = byMount.get(mountPath)
      const summary = await this.inspectRepoSummary(session, auth, mountPath, existing)
      const binding: SessionGitRepoBinding = {
        id: existing?.id || generateId("grepo"),
        url: summary.url || "",
        name: existing?.name || basename(hostDir) || summary.name,
        mountPath,
        target: "pc",
        hostPath: hostDir,
        branch: summary.branch,
        credentialId: null,
        lastSyncedAt: now,
        lastCommitHash: summary.lastCommitHash ?? null,
        addedAt: existing?.addedAt || now,
      }
      byMount.set(mountPath, binding)
      attachedSummaries.push({ ...summary, id: binding.id, attached: true })
    }

    await this.saveAttachedBindings(session, Array.from(byMount.values()))
    const updatedSession = (await this.sessions.getSession(session.id)) || session
    const repos = await this.listRepos(updatedSession, auth)
    this.publishGitEvent(session, { action: "attached", count: attachedSummaries.length, repos })
    return { repo: attachedSummaries[0], attachedRepos: attachedSummaries, repos }
  }

  async attachMultipleRepos(
    session: SessionRecord,
    auth: AuthContext,
    input: {
      urls?: string[]
      url?: string
      localPath?: string
      name?: string
      mountPath?: string
      branch?: string
      credentialId?: string | null
    }
  ): Promise<{ repo: SessionGitRepoSummary; attachedRepos: SessionGitRepoSummary[]; repos: SessionGitRepoSummary[] }> {
    if (input.localPath && input.localPath.trim()) {
      return await this.attachLocalPcRepos(session, auth, input.localPath.trim())
    }
    const rawUrls = [
      ...(Array.isArray(input.urls) ? input.urls : []),
      ...(typeof input.url === "string" ? input.url.split(/[\r\n,]+/) : []),
    ]
      .map((u) => u.trim())
      .filter(Boolean)
    const uniqueUrls = Array.from(new Set(rawUrls))
    if (uniqueUrls.length === 0) {
      throw new Error("Repository URL or local PC path is required")
    }
    if (uniqueUrls.length === 1) {
      const res = await this.attachRepo(session, auth, {
        url: uniqueUrls[0],
        name: input.name,
        mountPath: input.mountPath,
        branch: input.branch,
        credentialId: input.credentialId,
      })
      return { repo: res.repo, attachedRepos: [res.repo], repos: res.repos }
    }
    const attachedRepos: SessionGitRepoSummary[] = []
    let latestSession = session
    let latestRepos: SessionGitRepoSummary[] = []
    for (const u of uniqueUrls) {
      const res = await this.attachRepo(latestSession, auth, {
        url: u,
        branch: input.branch,
        credentialId: input.credentialId,
      })
      attachedRepos.push(res.repo)
      latestRepos = res.repos
      latestSession = (await this.sessions.getSession(session.id)) || latestSession
    }
    return { repo: attachedRepos[0], attachedRepos, repos: latestRepos }
  }

  async attachRepo(
    session: SessionRecord,
    auth: AuthContext,
    input: {
      url: string
      name?: string
      mountPath?: string
      branch?: string
      credentialId?: string | null
    }
  ): Promise<{ repo: SessionGitRepoSummary; repos: SessionGitRepoSummary[] }> {
    const cleanUrl = sanitizeGitRepoUrl(input.url)
    const inferredName = inferRepoNameFromUrl(cleanUrl)
    const name = String(input.name || "").trim().slice(0, 80) || inferredName
    const existingBindings = this.getAttachedBindings(session)

    // Choose smart default mount path:
    // - If user specified one, use it.
    // - If sandbox is empty and no repos attached yet, mount at `<name>` (or `.` if explicitly requested),
    //   making multi-repo sessions cleanly organized from the start!
    let requestedMount = input.mountPath?.trim()
    if (!requestedMount) {
      const existingMounts = new Set([
        ...existingBindings.map((b) => normalizeMountPath(b.mountPath, b.name)),
        ...this.discoverDiskRepos(resolve(session.sandboxPath)),
      ])
      const sandboxEntries = existsSync(session.sandboxPath)
        ? readdirSync(session.sandboxPath).filter((f) => !f.startsWith(".lg_") && f !== ".followg" && f !== ".ignoreg")
        : []
      if (existingMounts.size === 0 && sandboxEntries.length === 0) {
        requestedMount = "."
      } else {
        let cand = name
        let suffix = 2
        while (existingMounts.has(cand) || existsSync(join(session.sandboxPath, cand))) {
          cand = `${name}-${suffix++}`
        }
        requestedMount = cand
      }
    }

    const { repoDir, normMount } = this.resolveRepoDir(session, requestedMount)
    const branch = input.branch?.trim() ? validateBranchName(input.branch.trim()) : undefined

    if (existsSync(join(repoDir, ".git"))) {
      // Already a git repo at this mount path -> ensure origin & fetch cleanly
      try {
        await this.runGit(repoDir, ["remote", "set-url", "origin", cleanUrl], auth, {
          credentialId: input.credentialId,
        })
      } catch {
        await this.runGit(repoDir, ["remote", "add", "origin", cleanUrl], auth, {
          credentialId: input.credentialId,
        }).catch(() => {})
      }
      await this.runGit(repoDir, ["fetch", "--all", "--prune"], auth, {
        credentialId: input.credentialId,
      })
      if (branch) {
        await this.runGit(repoDir, ["checkout", branch], auth, {
          credentialId: input.credentialId,
        }).catch(async () => {
          await this.runGit(repoDir, ["checkout", "-B", branch, `origin/${branch}`], auth, {
            credentialId: input.credentialId,
          })
        })
      }
    } else if (normMount === ".") {
      // Cloning into existing sandbox root (which may contain .lg_sandbox_marker)
      mkdirSync(repoDir, { recursive: true })
      await this.runGit(repoDir, ["init"], auth, { credentialId: input.credentialId })
      await this.runGit(repoDir, ["remote", "add", "origin", cleanUrl], auth, {
        credentialId: input.credentialId,
      }).catch(async () => {
        await this.runGit(repoDir, ["remote", "set-url", "origin", cleanUrl], auth, {
          credentialId: input.credentialId,
        })
      })
      await this.runGit(repoDir, ["fetch", "--depth=100", "origin"], auth, {
        credentialId: input.credentialId,
      })
      let targetBranch = branch
      if (!targetBranch) {
        try {
          const sym = await this.runGit(repoDir, ["remote", "show", "origin"], auth, {
            credentialId: input.credentialId,
            timeoutMs: 20_000,
          })
          const m = /HEAD branch:\s*(\S+)/i.exec(sym.stdout)
          if (m?.[1] && m[1] !== "(unknown)") targetBranch = m[1]
        } catch {
          // detect from remote refs below
        }
      }
      if (!targetBranch) {
        const refs = await this.runGit(repoDir, ["branch", "-r"], auth, { credentialId: input.credentialId })
        const lines = refs.stdout
          .split(/\r?\n/)
          .map((l) => l.trim())
          .filter((l) => l.startsWith("origin/") && !l.includes("->"))
        const firstRef = lines.find((l) => l === "origin/main") || lines.find((l) => l === "origin/master") || lines[0]
        if (firstRef) targetBranch = firstRef.replace(/^origin\//, "")
      }
      if (targetBranch) {
        await this.runGit(repoDir, ["checkout", "-f", "-B", targetBranch, `origin/${targetBranch}`], auth, {
          credentialId: input.credentialId,
        })
      }
    } else {
      mkdirSync(dirname(repoDir), { recursive: true })
      if (existsSync(repoDir)) {
        const contents = readdirSync(repoDir)
        if (contents.length > 0) {
          throw new Error(`Target folder "${normMount}" already exists and is not empty`)
        }
      }
      const cloneArgs = ["clone", "--depth=100", ...(branch ? ["--branch", branch] : []), cleanUrl, repoDir]
      await this.runGit(session.sandboxPath, cloneArgs, auth, {
        credentialId: input.credentialId,
        timeoutMs: 180_000,
      })
      // If remote HEAD pointed to a nonexistent ref (e.g. bare repo with default HEAD=master when only main exists),
      // git clone leaves an unborn HEAD with an empty worktree — recover cleanly by checking out origin/main|master.
      const hasHead = await this.runGit(repoDir, ["rev-parse", "--verify", "HEAD"], auth, {
        credentialId: input.credentialId,
        timeoutMs: 5_000,
      }).then(
        () => true,
        () => false
      )
      if (!hasHead) {
        const refs = await this.runGit(repoDir, ["branch", "-r"], auth, {
          credentialId: input.credentialId,
          timeoutMs: 8_000,
        }).catch(() => ({ stdout: "" }))
        const lines = refs.stdout
          .split(/\r?\n/)
          .map((l) => l.trim())
          .filter((l) => l.startsWith("origin/") && !l.includes("->"))
        const fallbackRef = lines.find((l) => l === "origin/main") || lines.find((l) => l === "origin/master") || lines[0]
        if (fallbackRef) {
          const fbBranch = fallbackRef.replace(/^origin\//, "")
          await this.runGit(repoDir, ["checkout", "-f", "-B", fbBranch, fallbackRef], auth, {
            credentialId: input.credentialId,
            timeoutMs: 15_000,
          }).catch(() => {})
        }
      }
    }

    const now = new Date().toISOString()
    const summary = await this.inspectRepoSummary(session, auth, normMount, {
      id: generateId("grepo"),
      url: cleanUrl,
      name,
      mountPath: normMount,
      branch,
      credentialId: input.credentialId ?? null,
      lastSyncedAt: now,
      addedAt: now,
    })

    const nextBinding: SessionGitRepoBinding = {
      id: existingBindings.find((b) => normalizeMountPath(b.mountPath, b.name) === normMount)?.id || summary.id,
      url: cleanUrl,
      name,
      mountPath: normMount,
      branch: summary.branch || branch,
      credentialId: input.credentialId ?? null,
      lastSyncedAt: now,
      lastCommitHash: summary.lastCommitHash ?? null,
      addedAt: now,
    }
    const nextBindings = [
      ...existingBindings.filter((b) => normalizeMountPath(b.mountPath, b.name) !== normMount),
      nextBinding,
    ]
    await this.saveAttachedBindings(session, nextBindings)

    const updatedSession = (await this.sessions.getSession(session.id)) || session
    const repos = await this.listRepos(updatedSession, auth)
    this.publishGitEvent(session, { action: "attached", mountPath: normMount, repos })
    return { repo: { ...summary, id: nextBinding.id }, repos }
  }

  async detachRepo(
    session: SessionRecord,
    auth: AuthContext,
    repoIdOrMount: string,
    deleteFiles = false
  ): Promise<{ repos: SessionGitRepoSummary[] }> {
    const existingBindings = this.getAttachedBindings(session)
    const target = existingBindings.find((b) => b.id === repoIdOrMount || b.mountPath === repoIdOrMount)
    const mountToRemove = target ? normalizeMountPath(target.mountPath, target.name) : normalizeMountPath(repoIdOrMount, "repo")
    const nextBindings = existingBindings.filter(
      (b) => b.id !== repoIdOrMount && normalizeMountPath(b.mountPath, b.name) !== mountToRemove
    )
    await this.saveAttachedBindings(session, nextBindings)

    // Never delete files on user's PC when detaching a PC repo — only unlink the binding!
    if (deleteFiles && mountToRemove !== "." && !isPcMountPath(mountToRemove)) {
      const { repoDir } = this.resolveRepoDir(session, mountToRemove)
      if (existsSync(repoDir)) {
        rmSync(repoDir, { recursive: true, force: true })
      }
    }

    const updatedSession = (await this.sessions.getSession(session.id)) || session
    const repos = await this.listRepos(updatedSession, auth)
    this.publishGitEvent(session, { action: "detached", mountPath: mountToRemove, repos })
    return { repos }
  }

  private findBinding(session: SessionRecord, mountPath: string): SessionGitRepoBinding | undefined {
    const norm = normalizeMountPath(mountPath, "repo")
    return this.getAttachedBindings(session).find((b) => normalizeMountPath(b.mountPath, b.name) === norm)
  }

  async getStatus(session: SessionRecord, auth: AuthContext, mountPath = "."): Promise<SessionGitStatusDetail> {
    const binding = this.findBinding(session, mountPath)
    const { repoDir, normMount, target } = this.resolveRepoDir(session, mountPath)
    const summary = await this.inspectRepoSummary(session, auth, normMount, binding)
    if (!summary.existsOnDisk) {
      return { repo: summary, files: [], branches: [], commits: [], remoteUrl: summary.url, hasRemote: Boolean(summary.url) }
    }

    const st = await this.runGit(repoDir, ["status", "--porcelain=v1", "-uall"], auth, {
      credentialId: binding?.credentialId,
      timeoutMs: 15_000,
      target,
      session,
    })

    const files: SessionGitFileChange[] = []
    for (const rawLine of st.stdout.split(/\r?\n/)) {
      if (rawLine.length < 4) continue
      const x = rawLine[0]
      const y = rawLine[1]
      let pathPart = rawLine.slice(3).trim()
      let origPath: string | undefined
      if (pathPart.startsWith('"') && pathPart.endsWith('"')) {
        try {
          pathPart = JSON.parse(pathPart)
        } catch {
          pathPart = pathPart.slice(1, -1)
        }
      }
      if (pathPart.includes(" -> ")) {
        const [fromP, toP] = pathPart.split(" -> ")
        origPath = fromP.replace(/^"|"$/g, "")
        pathPart = toP.replace(/^"|"$/g, "")
      }
      if (
        !pathPart ||
        pathPart === ".lg_sandbox_marker" ||
        pathPart === ".lg_followg_state.json" ||
        pathPart === ".lg_git_repos.json"
      ) {
        continue
      }

      const untracked = x === "?" && y === "?"
      const conflicted = x === "U" || y === "U" || (x === "A" && y === "A") || (x === "D" && y === "D")
      const staged = !untracked && x !== " " && x !== "?"
      const unstaged = !untracked && y !== " " && y !== "?"
      const statusLabel: SessionGitFileChange["statusLabel"] = untracked
        ? "?"
        : conflicted
          ? "U"
          : x === "R" || y === "R"
            ? "R"
            : x === "D" || y === "D"
              ? "D"
              : x === "A" || y === "A"
                ? "A"
                : "M"
      files.push({
        path: pathPart,
        ...(origPath ? { origPath } : {}),
        indexStatus: x,
        worktreeStatus: y,
        staged,
        unstaged,
        untracked,
        conflicted,
        statusLabel,
      })
    }

    const hasStaged = files.some((f) => f.staged)
    const hasUnstagedTracked = files.some((f) => f.unstaged && !f.untracked)
    const untrackedFiles = files.filter((f) => f.untracked)

    const [branchesRes, logRes, stagedNumstatRes, unstagedNumstatRes] = await Promise.all([
      this.runGit(repoDir, ["branch", "--format=%(refname:short)"], auth, {
        credentialId: binding?.credentialId,
        timeoutMs: 8_000,
        target,
        session,
      }).catch(() => null),
      this.runGit(
        repoDir,
        ["log", "-n", "15", "--pretty=format:%H%x1f%h%x1f%s%x1f%an%x1f%aI"],
        auth,
        { credentialId: binding?.credentialId, timeoutMs: 8_000, target, session }
      ).catch(() => null),
      hasStaged
        ? this.runGit(repoDir, ["diff", "--cached", "--numstat", "-z"], auth, {
            credentialId: binding?.credentialId,
            timeoutMs: 10_000,
            target,
            session,
          }).catch(() => null)
        : Promise.resolve(null),
      hasUnstagedTracked
        ? this.runGit(repoDir, ["diff", "--numstat", "-z"], auth, {
            credentialId: binding?.credentialId,
            timeoutMs: 10_000,
            target,
            session,
          }).catch(() => null)
        : Promise.resolve(null),
    ])

    const stagedStats = parseGitNumstatZ(stagedNumstatRes?.stdout || "")
    const unstagedStats = parseGitNumstatZ(unstagedNumstatRes?.stdout || "")

    // Count line additions for untracked files (fast local read in sandbox; bounded parallel git --no-index on PC)
    const untrackedStats = new Map<string, GitNumstatEntry>()
    if (untrackedFiles.length > 0) {
      if (target === "sandbox") {
        const cap = Math.min(untrackedFiles.length, 40)
        for (let i = 0; i < cap; i++) {
          const fp = untrackedFiles[i].path
          try {
            const abs = resolve(repoDir, fp)
            if (abs !== repoDir && !abs.startsWith(repoDir + sep)) continue
            if (!existsSync(abs)) continue
            const stFile = statSync(abs)
            if (!stFile.isFile()) continue
            if (stFile.size > 512 * 1024) {
              untrackedStats.set(fp, { additions: 0, deletions: 0, isBinary: true })
              continue
            }
            const buf = readFileSync(abs)
            if (buf.includes(0)) {
              untrackedStats.set(fp, { additions: 0, deletions: 0, isBinary: true })
              continue
            }
            const text = buf.toString("utf8")
            const lines = text.length === 0 ? 0 : text.replace(/\r\n/g, "\n").replace(/\n$/, "").split("\n").length
            untrackedStats.set(fp, { additions: lines, deletions: 0, isBinary: false })
          } catch {
            // ignore unreadable untracked file
          }
        }
      } else {
        const cap = Math.min(untrackedFiles.length, 15)
        await Promise.all(
          untrackedFiles.slice(0, cap).map(async (uf) => {
            try {
              const r = await this.runGit(
                repoDir,
                ["diff", "--no-index", "--numstat", "-z", "--", "/dev/null", uf.path],
                auth,
                {
                  credentialId: binding?.credentialId,
                  timeoutMs: 4_000,
                  allowExitCode1: true,
                  target,
                  session,
                }
              )
              const parsed = parseGitNumstatZ(r.stdout)
              const first = parsed.get(uf.path) || parsed.values().next().value
              if (first) {
                untrackedStats.set(uf.path, first)
              }
            } catch {
              // ignore individual untracked failure
            }
          })
        )
      }
    }

    let totalStagedAdd = 0
    let totalStagedDel = 0
    let totalUnstagedAdd = 0
    let totalUnstagedDel = 0

    for (const f of files) {
      const stStat = f.staged ? stagedStats.get(f.path) : undefined
      const unStat = f.untracked
        ? untrackedStats.get(f.path)
        : f.unstaged
          ? unstagedStats.get(f.path)
          : undefined
      if (stStat) {
        f.stagedAdditions = stStat.additions
        f.stagedDeletions = stStat.deletions
        if (stStat.isBinary) f.stagedBinary = true
        totalStagedAdd += stStat.additions
        totalStagedDel += stStat.deletions
      }
      if (unStat) {
        f.unstagedAdditions = unStat.additions
        f.unstagedDeletions = unStat.deletions
        if (unStat.isBinary) f.unstagedBinary = true
        totalUnstagedAdd += unStat.additions
        totalUnstagedDel += unStat.deletions
      }
      if (stStat || unStat) {
        f.additions = (stStat?.additions || 0) + (unStat?.additions || 0)
        f.deletions = (stStat?.deletions || 0) + (unStat?.deletions || 0)
        if (stStat?.isBinary || unStat?.isBinary) f.isBinary = true
      }
    }

    const branches = branchesRes
      ? branchesRes.stdout
          .split(/\r?\n/)
          .map((b) => b.trim())
          .filter(Boolean)
      : summary.branch
        ? [summary.branch]
        : []

    const commits: SessionGitCommitEntry[] = []
    if (logRes) {
      for (const line of logRes.stdout.split(/\r?\n/)) {
        if (!line.trim()) continue
        const [hash, shortHash, subject, author, date] = line.split("\x1f")
        if (hash) commits.push({ hash, shortHash: shortHash || hash.slice(0, 7), subject: subject || "", author: author || "", date: date || "" })
      }
    }

    return {
      repo: summary,
      files,
      branches,
      commits,
      remoteUrl: summary.url,
      hasRemote: Boolean(summary.url),
      totals: {
        stagedAdditions: totalStagedAdd,
        stagedDeletions: totalStagedDel,
        unstagedAdditions: totalUnstagedAdd,
        unstagedDeletions: totalUnstagedDel,
        additions: totalStagedAdd + totalUnstagedAdd,
        deletions: totalStagedDel + totalUnstagedDel,
      },
    }
  }

  async getDiff(
    session: SessionRecord,
    auth: AuthContext,
    opts: { mountPath?: string; filePath: string; staged?: boolean }
  ): Promise<SessionGitDiffResponse> {
    const binding = this.findBinding(session, opts.mountPath || ".")
    const { repoDir, target } = this.resolveRepoDir(session, opts.mountPath || ".")
    const [safePath] = validateRelativeFilePaths([opts.filePath])
    if (!safePath) throw new Error("File path is required")

    const args = opts.staged
      ? ["diff", "--cached", "--unified=3", "--no-color", "--", safePath]
      : ["diff", "--unified=3", "--no-color", "--", safePath]
    const res = await this.runGit(repoDir, args, auth, {
      credentialId: binding?.credentialId,
      timeoutMs: 15_000,
      target,
      session,
    })
    let diff = res.stdout

    // Handle untracked new files cleanly by rendering a synthetic added-file unified diff
    if (!diff.trim() && !opts.staged) {
      if (target === "pc") {
        const untrackedRes = await this.runGit(
          repoDir,
          ["diff", "--no-index", "--unified=3", "--no-color", "--", "/dev/null", safePath],
          auth,
          { credentialId: binding?.credentialId, timeoutMs: 12_000, target, session, allowExitCode1: true }
        ).catch(() => ({ stdout: "", stderr: "" }))
        diff = untrackedRes.stdout
      } else {
        const fullFile = resolve(repoDir, safePath)
        if (fullFile.startsWith(repoDir + sep) && existsSync(fullFile)) {
          const st = statSync(fullFile)
          if (st.isFile()) {
            if (st.size > 1024 * 1024) {
              return { path: safePath, staged: false, diff: "", isBinary: true, truncated: true, additions: 0, deletions: 0 }
            }
            const buf = readFileSync(fullFile)
            if (buf.subarray(0, Math.min(4096, buf.length)).includes(0)) {
              return { path: safePath, staged: false, diff: "", isBinary: true, truncated: false, additions: 0, deletions: 0 }
            }
            const lines = buf.toString("utf8").split(/\r?\n/)
            diff = [
              `diff --git a/${safePath} b/${safePath}`,
              `new file mode 100644`,
              `--- /dev/null`,
              `+++ b/${safePath}`,
              `@@ -0,0 +1,${lines.length} @@`,
              ...lines.map((l) => `+${l}`),
            ].join("\n")
          }
        }
      }
    }

    const isBinary = /^Binary files .+ differ$/m.test(diff)
    let additions = 0
    let deletions = 0
    for (const line of diff.split(/\r?\n/)) {
      if (line.startsWith("+") && !line.startsWith("+++")) additions++
      else if (line.startsWith("-") && !line.startsWith("---")) deletions++
    }
    const truncated = diff.length > MAX_DIFF_CHARS
    if (truncated) diff = `${diff.slice(0, MAX_DIFF_CHARS)}\n... (diff truncated)`

    return { path: safePath, staged: Boolean(opts.staged), diff, isBinary, truncated, additions, deletions }
  }

  async stageFiles(
    session: SessionRecord,
    auth: AuthContext,
    opts: { mountPath?: string; paths?: string[]; all?: boolean }
  ): Promise<SessionGitStatusDetail> {
    const binding = this.findBinding(session, opts.mountPath || ".")
    const { repoDir, normMount, target } = this.resolveRepoDir(session, opts.mountPath || ".")
    const runOpts = { credentialId: binding?.credentialId, target, session }
    if (opts.all) {
      await this.runGit(repoDir, ["add", "-A"], auth, runOpts)
      if (target === "sandbox") {
        await this.runGit(
          repoDir,
          ["reset", "--", ".lg_sandbox_marker", ".lg_followg_state.json", ".lg_git_repos.json"],
          auth,
          runOpts
        ).catch(() => {})
      }
    } else {
      const safePaths = validateRelativeFilePaths(opts.paths || [])
      if (safePaths.length === 0) throw new Error("No valid file paths provided")
      await this.runGit(repoDir, ["add", "--", ...safePaths], auth, runOpts)
    }
    return await this.getStatus(session, auth, normMount)
  }

  async unstageFiles(
    session: SessionRecord,
    auth: AuthContext,
    opts: { mountPath?: string; paths?: string[]; all?: boolean }
  ): Promise<SessionGitStatusDetail> {
    const binding = this.findBinding(session, opts.mountPath || ".")
    const { repoDir, normMount, target } = this.resolveRepoDir(session, opts.mountPath || ".")
    const runOpts = { credentialId: binding?.credentialId, target, session }
    if (opts.all) {
      await this.runGit(repoDir, ["reset", "HEAD"], auth, runOpts).catch(async () => {
        await this.runGit(repoDir, ["rm", "--cached", "-r", "."], auth, runOpts).catch(() => {})
      })
    } else {
      const safePaths = validateRelativeFilePaths(opts.paths || [])
      if (safePaths.length === 0) throw new Error("No valid file paths provided")
      await this.runGit(repoDir, ["reset", "HEAD", "--", ...safePaths], auth, runOpts).catch(async () => {
        await this.runGit(repoDir, ["rm", "--cached", "--", ...safePaths], auth, runOpts)
      })
    }
    return await this.getStatus(session, auth, normMount)
  }

  async discardFiles(
    session: SessionRecord,
    auth: AuthContext,
    opts: { mountPath?: string; paths: string[] }
  ): Promise<SessionGitStatusDetail> {
    const binding = this.findBinding(session, opts.mountPath || ".")
    const { repoDir, normMount, target } = this.resolveRepoDir(session, opts.mountPath || ".")
    const safePaths = validateRelativeFilePaths(opts.paths || [])
    if (safePaths.length === 0) throw new Error("No valid file paths provided")

    const status = await this.getStatus(session, auth, normMount)
    const untrackedSet = new Set(status.files.filter((f) => f.untracked).map((f) => f.path))
    const trackedPaths = safePaths.filter((p) => !untrackedSet.has(p))
    const untrackedPaths = safePaths.filter((p) => untrackedSet.has(p))

    if (trackedPaths.length > 0) {
      await this.runGit(repoDir, ["checkout", "--", ...trackedPaths], auth, {
        credentialId: binding?.credentialId,
        target,
        session,
      })
    }
    if (untrackedPaths.length > 0) {
      if (target === "pc" && this.pcBridge) {
        await this.pcBridge.executeSessionGitRpc(
          session.userId,
          "pc_git_exec",
          { cwd: repoDir, deleteUntracked: untrackedPaths },
          { actorUserId: auth.userId, isAdmin: auth.role === "admin", sessionId: session.id }
        )
      } else {
        for (const up of untrackedPaths) {
          const full = resolve(repoDir, up)
          if (full.startsWith(repoDir + sep) && existsSync(full)) {
            rmSync(full, { recursive: true, force: true })
          }
        }
      }
    }
    return await this.getStatus(session, auth, normMount)
  }

  async commit(
    session: SessionRecord,
    auth: AuthContext,
    opts: { mountPath?: string; message: string; stageAll?: boolean; amend?: boolean }
  ): Promise<{ hash: string; status: SessionGitStatusDetail }> {
    const message = String(opts.message || "").trim()
    if (!message) throw new Error("Commit message is required")
    const binding = this.findBinding(session, opts.mountPath || ".")
    const { repoDir, normMount, target } = this.resolveRepoDir(session, opts.mountPath || ".")
    const runOpts = { credentialId: binding?.credentialId, target, session }

    if (opts.stageAll) {
      await this.runGit(repoDir, ["add", "-A"], auth, runOpts)
      if (target === "sandbox") {
        await this.runGit(
          repoDir,
          ["reset", "--", ".lg_sandbox_marker", ".lg_followg_state.json", ".lg_git_repos.json"],
          auth,
          runOpts
        ).catch(() => {})
      }
    }
    const args = ["commit", ...(opts.amend ? ["--amend"] : []), "-m", message]
    await this.runGit(repoDir, args, auth, runOpts)
    const rev = await this.runGit(repoDir, ["rev-parse", "--short", "HEAD"], auth, runOpts)
    const hash = rev.stdout.trim()
    const status = await this.getStatus(session, auth, normMount)
    this.publishGitEvent(session, { action: "commit", mountPath: normMount, hash })
    return { hash, status }
  }

  async syncRepo(
    session: SessionRecord,
    auth: AuthContext,
    opts: { mountPath?: string; action: "fetch" | "pull" | "push" | "sync" }
  ): Promise<{ output: string; status: SessionGitStatusDetail }> {
    const binding = this.findBinding(session, opts.mountPath || ".")
    const { repoDir, normMount, target } = this.resolveRepoDir(session, opts.mountPath || ".")
    const runOpts = { credentialId: binding?.credentialId, target, session }
    const outputs: string[] = []

    if (opts.action === "fetch") {
      const r = await this.runGit(repoDir, ["fetch", "--all", "--prune"], auth, runOpts)
      outputs.push(r.stdout || r.stderr || "Fetched")
    } else if (opts.action === "pull") {
      const r = await this.runGit(repoDir, ["pull", "--rebase", "--autostash"], auth, runOpts)
      outputs.push(r.stdout || r.stderr || "Pulled")
    } else if (opts.action === "push") {
      const curBranch = (
        await this.runGit(repoDir, ["rev-parse", "--abbrev-ref", "HEAD"], auth, runOpts)
      ).stdout.trim()
      const r = await this.runGit(repoDir, ["push", "-u", "origin", curBranch || "HEAD"], auth, runOpts)
      outputs.push(r.stdout || r.stderr || "Pushed")
    } else {
      // Full sync: pull --rebase --autostash, then push
      const pullRes = await this.runGit(repoDir, ["pull", "--rebase", "--autostash"], auth, runOpts)
      outputs.push(pullRes.stdout || pullRes.stderr)
      const curBranch = (
        await this.runGit(repoDir, ["rev-parse", "--abbrev-ref", "HEAD"], auth, runOpts)
      ).stdout.trim()
      const pushRes = await this.runGit(repoDir, ["push", "-u", "origin", curBranch || "HEAD"], auth, runOpts)
      outputs.push(pushRes.stdout || pushRes.stderr)
    }

    if (binding) {
      const now = new Date().toISOString()
      const updatedBindings = this.getAttachedBindings(session).map((b) =>
        b.id === binding.id ? { ...b, lastSyncedAt: now } : b
      )
      await this.saveAttachedBindings(session, updatedBindings)
    }

    const status = await this.getStatus(session, auth, normMount)
    this.publishGitEvent(session, { action: opts.action, mountPath: normMount })
    return { output: outputs.filter(Boolean).join("\n").trim(), status }
  }

  async checkoutBranch(
    session: SessionRecord,
    auth: AuthContext,
    opts: { mountPath?: string; branch: string; create?: boolean }
  ): Promise<SessionGitStatusDetail> {
    const branch = validateBranchName(opts.branch)
    const binding = this.findBinding(session, opts.mountPath || ".")
    const { repoDir, normMount, target } = this.resolveRepoDir(session, opts.mountPath || ".")
    const args = opts.create ? ["checkout", "-b", branch] : ["checkout", branch]
    await this.runGit(repoDir, args, auth, { credentialId: binding?.credentialId, target, session })
    if (binding) {
      const updatedBindings = this.getAttachedBindings(session).map((b) =>
        b.id === binding.id ? { ...b, branch } : b
      )
      await this.saveAttachedBindings(session, updatedBindings)
    }
    return await this.getStatus(session, auth, normMount)
  }

  async generateCommitMessage(
    session: SessionRecord,
    auth: AuthContext,
    opts: { mountPath?: string }
  ): Promise<{ message: string; source: "llm" | "heuristic" }> {
    const binding = this.findBinding(session, opts.mountPath || ".")
    const { repoDir, normMount, target } = this.resolveRepoDir(session, opts.mountPath || ".")
    const status = await this.getStatus(session, auth, normMount)
    if (status.files.length === 0) {
      throw new Error("No changes to commit")
    }

    const hasStaged = status.files.some((f) => f.staged)
    const diffRes = await this.runGit(
      repoDir,
      hasStaged ? ["diff", "--cached", "--stat", "-p", "--unified=2"] : ["diff", "--stat", "-p", "--unified=2"],
      auth,
      { credentialId: binding?.credentialId, timeoutMs: 12_000, target, session }
    ).catch(() => ({ stdout: "", stderr: "" }))

    const fileList = status.files
      .filter((f) => (hasStaged ? f.staged : true))
      .slice(0, 30)
      .map((f) => `${f.statusLabel} ${f.path}`)
      .join("\n")
    const diffSnippet = diffRes.stdout.slice(0, 9000)

    const fallbackMsg = (() => {
      const targetFiles = status.files.filter((f) => (hasStaged ? f.staged : true))
      const added = targetFiles.filter((f) => f.statusLabel === "A" || f.statusLabel === "?").length
      const deleted = targetFiles.filter((f) => f.statusLabel === "D").length
      const prefix = added > 0 && deleted === 0 && targetFiles.length === added ? "feat" : deleted === targetFiles.length ? "chore" : "fix"
      const names = targetFiles.slice(0, 3).map((f) => basename(f.path)).join(", ")
      const extra = targetFiles.length > 3 ? ` (+${targetFiles.length - 3} more)` : ""
      return `${prefix}: update ${names}${extra}`
    })()

    try {
      const resp = await this.router.dispatchChat(
        auth,
        {
          model: session.model || "auto",
          stream: false,
          maxTokens: 120,
          temperature: 0.2,
          messages: [
            {
              role: "system",
              content:
                "Write ONE concise Conventional Commit subject line (<=72 chars, e.g. 'feat: ...', 'fix: ...', 'refactor: ...') summarizing the git changes. Return ONLY the single commit message line with no quotes, markdown, or explanation.",
            },
            {
              role: "user",
              content: `Changed files:\n${fileList}\n\nDiff excerpt:\n${diffSnippet || "(untracked/new files)"}`,
            },
          ],
        },
        "git_commit_msg"
      )
      const cleaned = (resp.content || "")
        .replace(/^```[\w]*\s*|\s*```$/g, "")
        .replace(/^["'`]+|["'`]+$/g, "")
        .split(/\r?\n/)[0]
        ?.trim()
      if (cleaned && cleaned.length >= 6 && cleaned.length <= 120) {
        return { message: cleaned, source: "llm" }
      }
    } catch {
      // graceful heuristic fallback when no LLM account is active
    }

    return { message: fallbackMsg, source: "heuristic" }
  }
}
