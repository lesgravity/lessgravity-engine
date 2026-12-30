import { execFileSync, spawn } from "node:child_process"
import { createHash } from "node:crypto"
import {
  chmodSync,
  chownSync,
  existsSync,
  lchownSync,
  lstatSync,
  mkdirSync,
  readdirSync,
  readlinkSync,
  realpathSync,
  writeFileSync,
} from "node:fs"
import { dirname, isAbsolute, join, relative, resolve, sep } from "node:path"
import { StringDecoder } from "node:string_decoder"
import type { SandboxHarnessExecSpec } from "../harnesses/adapter.js"

export type SandboxIsolationMode = "bwrap" | "uid_jail" | "restricted_shell"

export interface SandboxJailPlan {
  mode: SandboxIsolationMode
  command: string
  args: string[]
  cwd: string
  env: Record<string, string>
  /** Virtual workspace path as seen inside the shell (`/workspace` for bwrap, real workspaceDir otherwise). */
  visibleWorkspaceDir: string
  /** Optional non-root Linux UID/GID to drop privileges to in child_process.spawn. */
  uid?: number
  gid?: number
}

export interface SandboxIsolationDiagnostics {
  platform: NodeJS.Platform
  effectiveMode: SandboxIsolationMode
  bwrapAvailable: boolean
  bwrapProcMode: "proc" | "ro-proc" | "tmpfs" | "none"
  bwrapUseUserNs: boolean
  bwrapError: string | null
  uidIsolationAvailable: boolean
  runningAsRoot: boolean
  kernelHardened: boolean
  failClosedEnforced: boolean
}

export interface CompactOutputOptions {
  maxLines?: number
  maxChars?: number
  /** Clamps each individual line (prevents a single minified JS line from exploding to 60KB!). Default 420. */
  maxLineChars?: number
  collapseRepeats?: boolean
  /** Optional regex/text filter to return ONLY matching lines (with match-centered clamping on long lines). */
  filterPattern?: string
  filterCaseInsensitive?: boolean
  headLines?: number
  tailLines?: number
}

interface BwrapProbeResult {
  available: boolean
  useUserNs: boolean
  procMode: "proc" | "ro-proc" | "tmpfs" | "none"
  error: string | null
}

let cachedBwrapProbe: BwrapProbeResult | null = null
const hardenedWorkspaces = new Set<string>()

/**
 * Strips ANSI escape sequences, resolves carriage-return (`\r`) progress-bar overwrites,
 * collapses consecutive duplicate lines, and applies smart head+tail truncation.
 * Cuts LLM token waste dramatically on build/test/install output!
 */
export function compactTerminalOutput(raw: string, opts?: CompactOutputOptions): string {
  if (!raw) return ""
  const maxLines = Math.max(10, opts?.maxLines ?? 180)
  const maxChars = Math.max(800, opts?.maxChars ?? 12_000)
  const maxLineChars = Math.max(100, Math.min(2000, opts?.maxLineChars ?? 420))
  const collapseRepeats = opts?.collapseRepeats !== false

  // 1. Strip ANSI CSI / OSC / single-char escape codes
  let text = raw
    // eslint-disable-next-line no-control-regex
    .replace(/\x1b\][^\x07\x1b]*(?:\x07|\x1b\\)/g, "")
    // eslint-disable-next-line no-control-regex
    .replace(/\x1b\[[0-?]*[ -/]*[@-~]/g, "")
    // eslint-disable-next-line no-control-regex
    .replace(/\x1b[@-Z\\-_]/g, "")
    .replace(/\r\n/g, "\n")

  // 2. Resolve `\r` progress overwrites per line (keep final frame after last \r)
  const rawLines = text.split("\n").map((line) => {
    if (!line.includes("\r")) return line
    const parts = line.split("\r").filter((p) => p.length > 0)
    return parts.length > 0 ? parts[parts.length - 1] : ""
  })

  // Optional regex/text line filter with match-centered windowing for minified lines
  let filteredLines = rawLines
  if (opts?.filterPattern && opts.filterPattern.trim()) {
    const pat = opts.filterPattern.trim()
    let re: RegExp
    try {
      re = new RegExp(pat, opts.filterCaseInsensitive !== false ? "i" : "")
    } catch {
      re = new RegExp(pat.replace(/[.*+?^${}()|[\]\\]/g, "\\$&"), opts.filterCaseInsensitive !== false ? "i" : "")
    }
    const matched: string[] = []
    for (const line of rawLines) {
      const m = re.exec(line)
      if (!m) continue
      if (line.length <= maxLineChars) {
        matched.push(line)
      } else {
        const half = Math.max(40, Math.floor((maxLineChars - Math.min(m[0].length, 80)) / 2))
        const start = Math.max(0, m.index - half)
        const end = Math.min(line.length, Math.max(m.index + Math.max(1, m[0].length) + half, start + maxLineChars))
        matched.push(
          `${start > 0 ? "…" : ""}${line.slice(start, end)}${end < line.length ? "…" : ""}  [col ${start + 1}..${end}/${line.length}]`
        )
      }
    }
    if (matched.length === 0) {
      return `[filter_pattern "${pat}" matched 0 of ${rawLines.length} lines]`
    }
    filteredLines = matched
  }

  // Clamp every individual line BEFORE collapsing/joining so 1 minified line NEVER explodes to 60KB!
  const clampedLines = filteredLines.map((line) => {
    const trimmed = line.replace(/\s+$/, "")
    if (trimmed.length <= maxLineChars) return trimmed
    return `${trimmed.slice(0, maxLineChars)}… [+${trimmed.length - maxLineChars} chars]`
  })

  // 3. Collapse consecutive identical lines and runs of >2 blank lines
  const compacted: string[] = []
  let blankRun = 0
  let i = 0
  while (i < clampedLines.length) {
    const line = clampedLines[i]
    if (!line) {
      blankRun++
      if (blankRun <= 1) compacted.push("")
      i++
      continue
    }
    blankRun = 0
    if (collapseRepeats) {
      let count = 1
      while (i + count < clampedLines.length && clampedLines[i + count] === line) {
        count++
      }
      if (count >= 3) {
        compacted.push(`${line}  [×${count}]`)
      } else {
        for (let k = 0; k < count; k++) compacted.push(line)
      }
      i += count
    } else {
      compacted.push(line)
      i++
    }
  }

  // Trim leading/trailing empty lines
  while (compacted.length > 0 && compacted[0] === "") compacted.shift()
  while (compacted.length > 0 && compacted[compacted.length - 1] === "") compacted.pop()

  // Optional explicit head_lines / tail_lines slice
  let linesOut = compacted
  if (typeof opts?.tailLines === "number" && opts.tailLines > 0 && linesOut.length > opts.tailLines) {
    const n = Math.min(maxLines, Math.floor(opts.tailLines))
    linesOut = [`... [${linesOut.length - n} earlier lines omitted] ...`, ...linesOut.slice(-n)]
  } else if (typeof opts?.headLines === "number" && opts.headLines > 0 && linesOut.length > opts.headLines) {
    const n = Math.min(maxLines, Math.floor(opts.headLines))
    linesOut = [...linesOut.slice(0, n), `... [${linesOut.length - n} later lines omitted] ...`]
  } else if (linesOut.length > maxLines) {
    // 4. Cap line count keeping head + tail (errors & summaries live at the tail!)
    const headCount = Math.floor(maxLines * 0.35)
    const tailCount = maxLines - headCount
    const omitted = linesOut.length - headCount - tailCount
    linesOut = [
      ...linesOut.slice(0, headCount),
      `... [${omitted} lines omitted for token efficiency] ...`,
      ...linesOut.slice(-tailCount),
    ]
  }

  text = linesOut.join("\n")
  if (text.length > maxChars) {
    const headChars = Math.floor(maxChars * 0.35)
    const tailChars = Math.max(200, maxChars - headChars - 64)
    const omittedChars = text.length - headChars - tailChars
    text = `${text.slice(0, headChars)}\n... [${omittedChars} chars omitted] ...\n${text.slice(-tailChars)}`
  }
  return text
}

/**
 * Builds bwrap mount args for system dirs. On merged-/usr distros (Debian/Ubuntu/GitHub runners)
 * `/bin`, `/sbin`, `/lib`, `/lib64` are SYMLINKS into `/usr`; `--ro-bind` of such a symlink leaves
 * `/bin/true` / `/bin/bash` missing inside the jail (`execvp /bin/true: No such file`), which silently
 * disabled bwrap. Recreate those entries as symlinks (`--symlink`) exactly like Flatpak does,
 * and `--ro-bind` real directories.
 */
function buildSystemMountArgs(paths: string[]): string[] {
  const args: string[] = []
  const symlinks: string[] = []
  for (const p of paths) {
    try {
      const st = lstatSync(p)
      if (st.isSymbolicLink()) {
        symlinks.push("--symlink", readlinkSync(p), p)
      } else {
        args.push("--ro-bind", p, p)
      }
    } catch {
      // path does not exist on this distro
    }
  }
  // Real directories (e.g. /usr) first, then symlinks that point into them
  return [...args, ...symlinks]
}

function isLinuxRoot(): boolean {
  return process.platform === "linux" && typeof process.getuid === "function" && process.getuid() === 0
}

/**
 * Computes a deterministic unprivileged Linux UID/GID in range [20000..49999] for a workspace path.
 * Each workspace gets its own UID so even without user namespaces, Linux DAC (`0700`) strictly
 * isolates workspaces from each other and from root-owned engine/data/docker resources.
 */
export function computeWorkspaceUidGid(workspaceReal: string): { uid: number; gid: number } {
  const hash = createHash("sha256").update(workspaceReal).digest()
  const num = hash.readUInt32BE(0)
  const id = 20000 + (num % 30000)
  return { uid: id, gid: id }
}

/**
 * Probes Linux `bubblewrap` (`bwrap`) with user/mount/PID/IPC/UTS namespaces.
 * Handles Docker's masked `/proc` by automatically falling back from `--proc /proc` to `--tmpfs /proc`,
 * and records the exact failure reason instead of silently swallowing it.
 */
function probeBubblewrap(): BwrapProbeResult {
  if (cachedBwrapProbe !== null) return cachedBwrapProbe
  if (process.platform !== "linux") {
    cachedBwrapProbe = {
      available: false,
      useUserNs: false,
      procMode: "none",
      error: `bwrap is Linux-only (current platform: ${process.platform})`,
    }
    return cachedBwrapProbe
  }

  const baseRo = buildSystemMountArgs(["/usr", "/bin", "/lib"])
  const roProcArgs = ["--ro-bind", "/proc", "/proc", ...(existsSync("/proc/1") ? ["--tmpfs", "/proc/1"] : [])]
  const probePlans: Array<{ useUserNs: boolean; procMode: "proc" | "ro-proc" | "tmpfs"; args: string[] }> = [
    {
      useUserNs: true,
      procMode: "proc",
      args: [
        "--unshare-user",
        "--uid",
        "1000",
        "--gid",
        "1000",
        "--unshare-pid",
        "--unshare-ipc",
        "--unshare-uts",
        "--die-with-parent",
        "--cap-drop",
        "ALL",
        ...baseRo,
        "--proc",
        "/proc",
        "--dev",
        "/dev",
        "--tmpfs",
        "/tmp",
        "--",
        "/bin/true",
      ],
    },
    {
      useUserNs: true,
      procMode: "ro-proc",
      args: [
        "--unshare-user",
        "--uid",
        "1000",
        "--gid",
        "1000",
        "--unshare-pid",
        "--unshare-ipc",
        "--unshare-uts",
        "--die-with-parent",
        "--cap-drop",
        "ALL",
        ...baseRo,
        ...roProcArgs,
        "--dev",
        "/dev",
        "--tmpfs",
        "/tmp",
        "--",
        "/bin/true",
      ],
    },
    {
      useUserNs: true,
      procMode: "tmpfs",
      args: [
        "--unshare-user",
        "--uid",
        "1000",
        "--gid",
        "1000",
        "--unshare-pid",
        "--unshare-ipc",
        "--unshare-uts",
        "--die-with-parent",
        "--cap-drop",
        "ALL",
        ...baseRo,
        "--tmpfs",
        "/proc",
        "--dev",
        "/dev",
        "--tmpfs",
        "/tmp",
        "--",
        "/bin/true",
      ],
    },
    {
      useUserNs: false,
      procMode: "proc",
      args: [
        "--unshare-pid",
        "--unshare-ipc",
        "--unshare-uts",
        "--die-with-parent",
        "--cap-drop",
        "ALL",
        ...baseRo,
        "--proc",
        "/proc",
        "--dev",
        "/dev",
        "--tmpfs",
        "/tmp",
        "--",
        "/bin/true",
      ],
    },
    {
      useUserNs: false,
      procMode: "ro-proc",
      args: [
        "--unshare-pid",
        "--unshare-ipc",
        "--unshare-uts",
        "--die-with-parent",
        "--cap-drop",
        "ALL",
        ...baseRo,
        ...roProcArgs,
        "--dev",
        "/dev",
        "--tmpfs",
        "/tmp",
        "--",
        "/bin/true",
      ],
    },
    {
      useUserNs: false,
      procMode: "tmpfs",
      args: [
        "--unshare-pid",
        "--unshare-ipc",
        "--unshare-uts",
        "--die-with-parent",
        "--cap-drop",
        "ALL",
        ...baseRo,
        "--tmpfs",
        "/proc",
        "--dev",
        "/dev",
        "--tmpfs",
        "/tmp",
        "--",
        "/bin/true",
      ],
    },
  ]

  const errors: string[] = []
  for (const plan of probePlans) {
    try {
      execFileSync("bwrap", plan.args, {
        stdio: ["ignore", "pipe", "pipe"],
        timeout: 3000,
        encoding: "utf8",
      })
      cachedBwrapProbe = {
        available: true,
        useUserNs: plan.useUserNs,
        procMode: plan.procMode,
        error: null,
      }
      return cachedBwrapProbe
    } catch (err) {
      const e = err as { stderr?: string | Buffer; message?: string }
      const stderrText =
        typeof e.stderr === "string"
          ? e.stderr.trim()
          : Buffer.isBuffer(e.stderr)
            ? e.stderr.toString("utf8").trim()
            : ""
      const msg = stderrText || e.message || String(err)
      errors.push(`${plan.useUserNs ? "userns" : "direct"}/${plan.procMode}: ${msg.split("\n")[0]}`)
    }
  }

  cachedBwrapProbe = {
    available: false,
    useUserNs: false,
    procMode: "none",
    error: errors[0] || "bwrap probe failed",
  }
  return cachedBwrapProbe
}

export function isBubblewrapAvailable(): boolean {
  return probeBubblewrap().available
}

export function getSandboxIsolationDiagnostics(): SandboxIsolationDiagnostics {
  const probe = probeBubblewrap()
  const runningAsRoot = isLinuxRoot()
  const uidIsolationAvailable = runningAsRoot
  const effectiveMode: SandboxIsolationMode = probe.available
    ? "bwrap"
    : uidIsolationAvailable
      ? "uid_jail"
      : "restricted_shell"
  const allowUnjailed =
    process.env.SANDBOX_ALLOW_UNJAILED === "true" || process.env.NODE_ENV === "test"
  return {
    platform: process.platform,
    effectiveMode,
    bwrapAvailable: probe.available,
    bwrapProcMode: probe.procMode,
    bwrapUseUserNs: probe.useUserNs,
    bwrapError: probe.error,
    uidIsolationAvailable,
    runningAsRoot,
    kernelHardened: effectiveMode === "bwrap" || effectiveMode === "uid_jail",
    failClosedEnforced: process.platform === "linux" && !allowUnjailed,
  }
}

/**
 * Ensures a workspace directory on Linux (when engine runs as root) is `0700` owned by its
 * deterministic unprivileged workspace UID/GID so no other workspace or unprivileged process
 * can read, list, or delete its files.
 */
export function prepareWorkspaceJailPermissions(workspaceDir: string): { uid: number; gid: number } | null {
  if (!isLinuxRoot()) return null
  mkdirSync(workspaceDir, { recursive: true })
  const workspaceReal = realpathSync(workspaceDir)
  const { uid, gid } = computeWorkspaceUidGid(workspaceReal)
  try {
    chownSync(workspaceReal, uid, gid)
    chmodSync(workspaceReal, 0o700)
  } catch {
    return null
  }

  // Ensure `.lg_tmp` inside the workspace is writable by the workspace UID
  const lgTmp = join(workspaceReal, ".lg_tmp")
  try {
    mkdirSync(lgTmp, { recursive: true })
    chownSync(lgTmp, uid, gid)
    chmodSync(lgTmp, 0o700)
  } catch {
    // ignore
  }

  // On first touch in this process, recursively align ownership of existing files/dirs inside workspace
  if (!hardenedWorkspaces.has(workspaceReal)) {
    hardenedWorkspaces.add(workspaceReal)
    const walkChown = (dir: string, depth: number) => {
      if (depth > 24) return
      let entries
      try {
        entries = readdirSync(dir, { withFileTypes: true })
      } catch {
        return
      }
      for (const entry of entries) {
        const full = join(dir, entry.name)
        try {
          const lst = lstatSync(full)
          if (lst.isSymbolicLink()) {
            // Never follow symlinks when changing ownership!
            if (!isEscapingSymlink(workspaceReal, full) && (lst.uid !== uid || lst.gid !== gid)) {
              try {
                lchownSync(full, uid, gid)
              } catch {
                // ignore
              }
            }
            continue
          }
          if (lst.uid !== uid || lst.gid !== gid) {
            chownSync(full, uid, gid)
          }
          if (lst.isDirectory()) {
            walkChown(full, depth + 1)
          }
        } catch {
          // ignore transient files
        }
      }
    }
    walkChown(workspaceReal, 0)
  }
  return { uid, gid }
}

/**
 * Aligns ownership of a file or directory created by the root engine process inside a workspace
 * so sandboxed non-root commands in that workspace can read/edit/delete it seamlessly.
 */
export function syncWorkspacePathOwnership(workspaceDir: string, targetPath: string): void {
  if (!isLinuxRoot()) return
  try {
    const workspaceReal = existsSync(workspaceDir) ? realpathSync(workspaceDir) : resolve(workspaceDir)
    const { uid, gid } = computeWorkspaceUidGid(workspaceReal)
    const rootPrefix = workspaceReal.endsWith(sep) ? workspaceReal : workspaceReal + sep
    let cur = resolve(targetPath)
    let hops = 0
    while (hops++ < 32 && (cur === workspaceReal || cur.startsWith(rootPrefix))) {
      if (existsSync(cur)) {
        const lst = lstatSync(cur)
        if (!lst.isSymbolicLink() && (lst.uid !== uid || lst.gid !== gid)) {
          chownSync(cur, uid, gid)
        }
      }
      if (cur === workspaceReal) break
      const parent = dirname(cur)
      if (parent === cur) break
      cur = parent
    }
  } catch {
    // non-fatal
  }
}

/**
 * Boot-time host hardening on Linux containers running as root:
 * - Sets `dataDir` and `sandboxRoot` to `0711` (`rwx--x--x`) so non-root sandbox UIDs can traverse
 *   into their own workspace by exact path while `ls ..` / `readdir('/data/workspaces')` gets `EACCES`.
 * - Locks sensitive engine paths (`/data/singbox`, `/data/plugins`, `/data/session-temp`,
 *   `/data/workspaces/.checkpoints`, root `/data/*` DB/config files, `/app`) to `0700`/`0600 root:root`.
 * - Hardens every existing workspace under `sandboxRoot` to `0700` owned by its unique workspace UID.
 */
export function hardenServerSandboxHost(dataDir: string, sandboxRoot: string): {
  hardened: boolean
  workspacesHardened: number
} {
  if (!isLinuxRoot()) {
    return { hardened: false, workspacesHardened: 0 }
  }
  let workspacesHardened = 0
  try {
    mkdirSync(dataDir, { recursive: true })
    mkdirSync(sandboxRoot, { recursive: true })
    const dataReal = realpathSync(dataDir)
    const sbReal = realpathSync(sandboxRoot)

    // Allow traversal only (not listing!) on parent directories of workspaces
    try {
      chmodSync(dataReal, 0o711)
    } catch {
      // ignore
    }
    try {
      chmodSync(sbReal, 0o711)
    } catch {
      // ignore
    }

    // Lock sensitive engine siblings inside dataDir to root-only (0700 / 0600)
    try {
      for (const entry of readdirSync(dataReal, { withFileTypes: true })) {
        const full = join(dataReal, entry.name)
        if (realpathSync(full) === sbReal) continue
        try {
          const lst = lstatSync(full)
          if (lst.isSymbolicLink()) continue
          chmodSync(full, lst.isDirectory() ? 0o700 : 0o600)
        } catch {
          // ignore
        }
      }
    } catch {
      // ignore
    }

    // Lock /app (engine code/dist/package.json) in Docker to root-only (sandbox binaries live in /usr & /bin)
    if (existsSync("/app/engine")) {
      try {
        const st = lstatSync("/app")
        if (st.uid === 0) chmodSync("/app", 0o700)
      } catch {
        // ignore
      }
    }

    // Lock checkpoints & harden every existing workspace directory
    try {
      for (const entry of readdirSync(sbReal, { withFileTypes: true })) {
        const full = join(sbReal, entry.name)
        if (entry.name.startsWith(".")) {
          try {
            chmodSync(full, entry.isDirectory() ? 0o700 : 0o600)
          } catch {
            // ignore
          }
          continue
        }
        if (entry.isDirectory()) {
          if (prepareWorkspaceJailPermissions(full)) {
            workspacesHardened++
          }
        }
      }
    } catch {
      // ignore
    }
    return { hardened: true, workspacesHardened }
  } catch {
    return { hardened: false, workspacesHardened }
  }
}

/**
 * Resolves a path strictly inside `workspaceDir`, defending against BOTH lexical `../` traversal
 * AND symlink escapes (where a symlink inside the workspace points outside `workspaceDir`).
 */
export function resolveStrictSandboxPath(
  workspaceDir: string,
  relPath: string,
  opts?: { allowInternalFiles?: boolean }
): string {
  if (typeof relPath !== "string") {
    throw new Error("Path must be a string")
  }
  if (relPath.includes("\0")) {
    throw new Error("Path contains null byte")
  }

  mkdirSync(workspaceDir, { recursive: true })
  const workspaceReal = realpathSync(workspaceDir)
  const rootPrefix = workspaceReal.endsWith(sep) ? workspaceReal : workspaceReal + sep

  // Strip leading slashes so agent-supplied "/src/app.ts" resolves relative to workspace root,
  // unless it already starts with the real workspace path itself.
  let cleaned = relPath.trim()
  if (cleaned === "" || cleaned === ".") {
    return workspaceReal
  }
  if (cleaned === workspaceReal || cleaned.startsWith(rootPrefix)) {
    cleaned = cleaned.slice(workspaceReal.length).replace(/^[/\\]+/, "")
  } else if (cleaned === "/workspace" || cleaned.startsWith("/workspace/")) {
    cleaned = cleaned.slice("/workspace".length).replace(/^[/\\]+/, "")
  } else if (
    /^\/(etc|proc|sys|dev|var|tmp|root|home|Users|Applications|Library|System|private|data|app|usr|bin|sbin|opt|boot|lib|lib64|mnt|media|run|Volumes)(\/|$)/i.test(
      cleaned
    )
  ) {
    throw new Error(
      `Access denied: host path blocked outside sandbox (${relPath}). This is the isolated Linux server sandbox (only '/workspace' and relative paths exist here). To access files on the user's computer, use pc_* tools or terminal_open(target='pc').`
    )
  } else if (isAbsolute(cleaned) && !cleaned.startsWith("/")) {
    throw new Error(`Absolute path blocked outside sandbox: ${relPath}`)
  } else {
    cleaned = cleaned.replace(/^\/+/, "")
  }

  // Block internal engine metadata files unless explicitly allowed
  const normRel = cleaned.replace(/\\/g, "/")
  if (
    !opts?.allowInternalFiles &&
    (normRel === ".lessgravity-checkpoints" ||
      normRel.startsWith(".lessgravity-checkpoints/") ||
      normRel === ".lg_sandbox_marker" ||
      normRel === ".lg_tmp" ||
      normRel.startsWith(".lg_tmp/"))
  ) {
    throw new Error(`Access to internal sandbox metadata is blocked: ${relPath}`)
  }

  const candidate = resolve(workspaceReal, cleaned)
  if (candidate !== workspaceReal && !candidate.startsWith(rootPrefix)) {
    throw new Error(`Path traversal blocked outside sandbox: ${relPath}`)
  }

  // Symlink escape guard: walk up to nearest existing ancestor and verify its realpath stays inside workspaceReal
  let probe = candidate
  while (!existsSync(probe)) {
    const parent = dirname(probe)
    if (parent === probe) break
    probe = parent
  }

  if (existsSync(probe)) {
    // Also check lstat in case `candidate` itself is a dangling symlink pointing outside!
    try {
      const lst = lstatSync(candidate)
      if (lst.isSymbolicLink()) {
        const resolvedLink = realpathSync(candidate)
        if (resolvedLink !== workspaceReal && !resolvedLink.startsWith(rootPrefix)) {
          throw new Error(`Symlink escape blocked outside sandbox: ${relPath}`)
        }
      }
    } catch (err) {
      if (err instanceof Error && err.message.includes("blocked outside sandbox")) {
        throw err
      }
      // ENOENT / dangling symlink -> check target via realpath on ancestor
      if (existsSync(candidate) === false) {
        try {
          const lst = lstatSync(candidate)
          if (lst.isSymbolicLink()) {
            throw new Error(`Dangling symlink blocked in sandbox: ${relPath}`)
          }
        } catch (inner) {
          if (inner instanceof Error && inner.message.includes("blocked")) throw inner
        }
      }
    }

    const probeReal = realpathSync(probe)
    if (probeReal !== workspaceReal && !probeReal.startsWith(rootPrefix)) {
      throw new Error(`Symlink escape blocked outside sandbox: ${relPath}`)
    }
  }

  return candidate
}

/**
 * Checks whether an existing directory/file entry is a symlink whose target escapes `workspaceDir`.
 */
export function isEscapingSymlink(workspaceDir: string, entryFullPath: string): boolean {
  try {
    const lst = lstatSync(entryFullPath)
    if (!lst.isSymbolicLink()) return false
    const workspaceReal = realpathSync(workspaceDir)
    const rootPrefix = workspaceReal.endsWith(sep) ? workspaceReal : workspaceReal + sep
    const targetReal = realpathSync(entryFullPath)
    return targetReal !== workspaceReal && !targetReal.startsWith(rootPrefix)
  } catch {
    // Dangling or unreadable symlink -> treat as unsafe
    return true
  }
}

/**
 * Strict environment allowlist for sandbox commands & terminals.
 * Guarantees server secrets (`LESSGRAVITY_ADMIN_KEY`, `DATABASE_URL`, `LESSGRAVITY_ENCRYPTION_SECRET`, etc.)
 * are NEVER visible to agent code running in the server sandbox.
 */
export function buildSanitizedSandboxEnv(
  workspaceDir: string,
  visibleWorkspaceDir?: string,
  opts?: { interactive?: boolean }
): Record<string, string> {
  const home = visibleWorkspaceDir || workspaceDir
  const tmpDir = visibleWorkspaceDir ? "/tmp" : resolve(workspaceDir, ".lg_tmp")
  if (!visibleWorkspaceDir) {
    try {
      mkdirSync(tmpDir, { recursive: true })
    } catch {
      // ignore
    }
  }
  const basePath =
    process.platform === "darwin"
      ? "/opt/homebrew/bin:/opt/homebrew/sbin:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"
      : "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"
  const interactiveColorEnv: Record<string, string> = opts?.interactive
    ? {
        TERM: "xterm-256color",
        COLORTERM: "truecolor",
        CLICOLOR: "1",
        CLICOLOR_FORCE: "1",
        FORCE_COLOR: "1",
        NPM_CONFIG_COLOR: "always",
        PY_COLORS: "1",
        CARGO_TERM_COLOR: "always",
        LS_COLORS:
          "di=1;36:ln=1;35:so=1;32:pi=33:ex=1;32:bd=34;46:cd=34;43:su=30;41:sg=30;46:tw=30;42:ow=30;43",
      }
    : {
        TERM: "dumb",
        NO_COLOR: "1",
      }
  return {
    PATH: basePath,
    HOME: home,
    PWD: home,
    TMPDIR: tmpDir,
    LANG: "C.UTF-8",
    LC_ALL: "C.UTF-8",
    ...interactiveColorEnv,
    LESSGRAVITY_SANDBOX: "1",
    SANDBOX_ROOT: home,
  }
}

/**
 * Allowed absolute path prefixes inside shell commands when running without kernel mount namespace.
 * Standard system runtimes/devices are allowed; server data (`/data`, `/app`), host `/Users`, `/home`,
 * `/etc/shadow`, `/proc`, `/var/run/docker.sock`, etc. are strictly blocked.
 */
const SAFE_SYSTEM_PATH_PREFIXES = [
  "/usr/",
  "/bin/",
  "/sbin/",
  "/lib/",
  "/lib64/",
  "/opt/homebrew/",
  "/dev/null",
  "/dev/stdout",
  "/dev/stderr",
  "/dev/stdin",
  "/dev/zero",
  "/dev/urandom",
  "/workspace",
]

const FORBIDDEN_HOST_PATH_PATTERNS: Array<{ re: RegExp; reason: string }> = [
  { re: /(?:^|[\s"'=:(;`])\/data(?:\/|$|[\s"'`;&|)])/i, reason: "access to server /data directory is forbidden" },
  { re: /(?:^|[\s"'=:(;`])\/app(?:\/|$|[\s"'`;&|)])/i, reason: "access to server /app directory is forbidden" },
  { re: /(?:^|[\s"'=:(;`])\/proc\/(?:1|self|\d+)\/(?:environ|cmdline|root|cwd|maps|mem)/i, reason: "reading host process secrets in /proc is forbidden" },
  { re: /(?:^|[\s"'=:(;`])\/etc\/(?:shadow|gshadow|passwd|sudoers|hosts\.allow|ssh)/i, reason: "access to sensitive /etc files is forbidden" },
  { re: /(?:^|[\s"'=:(;`\/])docker\.sock/i, reason: "access to Docker socket is forbidden" },
  { re: /(?:^|[\s"'=:(;`])\/root(?:\/|$|[\s"'`;&|)])/i, reason: "access to /root is forbidden" },
  { re: /(?:^|[\s"'=:(;`])~\/?\.(?:ssh|aws|kube|gnupg|claude|codex|gemini|npmrc|netrc|env)/i, reason: "access to host credential dotfiles is forbidden" },
  { re: /\bln\s+-[a-zA-Z]*s[a-zA-Z]*\s+[^\n]*?(?:\/|\.\.\/)/i, reason: "creating symlinks targeting paths outside sandbox is forbidden" },
  { re: /\b(?:builtin\s+(?:cd|pushd)|unset\s+(?:-f\s+)?(?:cd|pushd)|enable\s+-n\s+)/i, reason: "bypassing jailed shell builtins is forbidden" },
]

/**
 * Returns the workspace path visible to shell commands running inside the sandbox
 * (`/workspace` when Linux bubblewrap mount namespace is active, otherwise `workspaceReal`).
 */
export function getVisibleSandboxWorkspace(workspaceDir: string, strictIsolation = true): string {
  const workspaceReal = existsSync(workspaceDir) ? realpathSync(workspaceDir) : resolve(workspaceDir)
  if (strictIsolation && process.platform !== "win32" && isBubblewrapAvailable()) {
    return "/workspace"
  }
  return workspaceReal
}

/**
 * Checks whether any path-like token inside `cmd` traverses above `currentSubdirDepth`
 * via `..` segments (e.g., `..`, `../proj_xxx`, `a/../../b`), without false-positives on
 * git ranges (`HEAD..main`), brace ranges (`{1..10}`), or spread syntax (`...args`).
 */
function hasEscapingParentTraversal(cmd: string, currentSubdirDepth: number): boolean {
  const baseDepth = Math.max(0, currentSubdirDepth)
  const rawTokens = cmd.split(/[\s"'`(),;{}[\]<>|&]+/).filter(Boolean)
  for (const raw of rawTokens) {
    if (!raw.includes("..")) continue
    // Handle `--flag=../foo`, `KEY=../foo`, `-C../foo`
    const candidates = [raw]
    const eqIdx = raw.indexOf("=")
    if (eqIdx >= 0 && eqIdx < raw.length - 1) {
      candidates.push(raw.slice(eqIdx + 1))
    }
    const shortFlagMatch = /^-[a-zA-Z](\.\.(?:\/.*)?)$/.exec(raw)
    if (shortFlagMatch) {
      candidates.push(shortFlagMatch[1])
    }
    for (const tok of candidates) {
      const normalized = tok.replace(/\\/g, "/")
      const parts = normalized.split("/")
      let hasDotDotSegment = false
      let depth = baseDepth
      for (const seg of parts) {
        if (!seg || seg === ".") continue
        if (seg === "..") {
          hasDotDotSegment = true
          depth -= 1
          if (depth < 0) return true
        } else {
          depth += 1
        }
      }
      if (hasDotDotSegment && depth < 0) return true
    }
  }
  return false
}

/**
 * Validates a command string for sandbox escape attempts when strict isolation is enabled.
 * Returns `{ allowed: true }` or `{ allowed: false, reason }`.
 */
export function validateSandboxCommand(
  command: string,
  workspaceDir: string,
  opts?: { currentSubdirDepth?: number; insideBwrap?: boolean }
): { allowed: boolean; reason?: string } {
  const cmd = String(command || "")
  if (!cmd.trim()) return { allowed: true }

  const workspaceAbs = resolve(workspaceDir)
  const workspaceReal = existsSync(workspaceDir) ? realpathSync(workspaceDir) : workspaceAbs

  // Normalize references strictly inside `workspaceReal` or `workspaceAbs` (handles macOS /var -> /private/var
  // symlinks AND Docker `DATA_DIR=/data/workspaces/...`) BEFORE running host-path blocklists!
  let cmdWithoutSelfWs = cmd
  for (const wsCandidate of Array.from(new Set([workspaceReal, workspaceAbs]))) {
    const escapedWs = wsCandidate.replace(/[.*+?^${}()|[\]\\]/g, "\\$&")
    const selfWorkspaceRe = new RegExp(
      `${escapedWs}(?:\\/(?!\\.\\.\\b)[^\\s"'\\x60;&|)]*)?(?=$|[\\s"'\\x60;&|)])`,
      "g"
    )
    cmdWithoutSelfWs = cmdWithoutSelfWs.replace(selfWorkspaceRe, "/workspace")
  }

  // 1. Check explicit forbidden host/server secret targets
  for (const rule of FORBIDDEN_HOST_PATH_PATTERNS) {
    if (rule.re.test(cmdWithoutSelfWs)) {
      return { allowed: false, reason: `Sandbox isolation blocked command: ${rule.reason}` }
    }
  }

  // 2. Scan absolute paths referenced in the command (ignoring URLs like https://... and regexes)
  const strippedUrls = cmdWithoutSelfWs.replace(/[a-zA-Z][a-zA-Z0-9+.-]*:\/\/[^\s"'`)]+/g, " ")
  const absPathMatches = strippedUrls.match(/(?:^|[\s"'=:(;,])(\/[a-zA-Z0-9._~/@+-]+)/g) || []
  for (const rawMatch of absPathMatches) {
    const pathToken = rawMatch.replace(/^[\s"'=:(;,]+/, "")
    if (!pathToken.startsWith("/") || pathToken === "/") {
      // Bare `/` as argument (e.g., `ls /` or `cd /`)
      if (/(?:^|[\s;&|(])(?:ls|find|cd|cat|head|tail|grep|rg|tar|cp|mv|rm|chmod|chown|du|stat)\s+[^\n]*?(?:^|\s)\/(?:\s|$|[;&|)])/.test(strippedUrls)) {
        return { allowed: false, reason: "Sandbox isolation blocked accessing root directory '/'" }
      }
      continue
    }
    if (pathToken === workspaceReal || pathToken.startsWith(workspaceReal + "/")) {
      continue
    }
    if (SAFE_SYSTEM_PATH_PREFIXES.some((p) => pathToken === p || pathToken.startsWith(p))) {
      continue
    }
    if (
      opts?.insideBwrap &&
      (pathToken === "/tmp" || pathToken.startsWith("/tmp/")) &&
      !/^\/tmp\/host(?:\/|$)/i.test(pathToken)
    ) {
      // Inside Linux bubblewrap mountns `--tmpfs /tmp`, `/tmp` is private & ephemeral to the sandbox container,
      // but `cd /tmp` must still stay blocked so working-dir jail invariants hold uniformly.
      if (/(?:^|[\s;&|(])(?:cd|pushd)\s+(?:["']\/tmp(?:\/["']|["'])|\/tmp(?:\s|$|[;&|)]))/i.test(strippedUrls)) {
        return {
          allowed: false,
          reason:
            "Sandbox isolation blocked changing directory to '/tmp' outside sandbox workspace.",
        }
      }
      continue
    }
    // Block unknown host filesystem paths such as `/Users/...`, `/Applications/...`, `/home/...`, `/var/...`, `/tmp/host...`, `/etc/...`
    if (/^\/(?:Users|Applications|Library|System|home|var|etc|tmp|private|Volumes|mnt|srv|proc|sys|boot|root|data|app|opt)(?:\/|$)/i.test(pathToken)) {
      return {
        allowed: false,
        reason: `Sandbox isolation blocked host path '${pathToken}' outside sandbox workspace. This terminal runs inside the isolated Linux sandbox (only '/workspace' and relative paths exist here). To access files on the user's PC, use pc_* tools or terminal_open(target='pc'); for temporary files inside the sandbox, use './tmp' inside '/workspace'.`,
      }
    }
  }

  // 3. Block ANY `..` path traversal that climbs above the workspace root (including `ls ..`,
  //    `cat ../proj_*`, `rm -rf ../sess_*`, `python -c "os.listdir('..')"`, etc.)!
  if (hasEscapingParentTraversal(strippedUrls, opts?.currentSubdirDepth ?? 0)) {
    return {
      allowed: false,
      reason: "Sandbox isolation blocked accessing parent directory ('..') outside sandbox workspace",
    }
  }

  return { allowed: true }
}

/**
 * Generates a bash preamble that overrides `cd` and `pushd` so a shell session
 * (including persistent interactive terminals!) can NEVER leave `$SANDBOX_ROOT`.
 */
export function buildJailedBashPreamble(jailedRoot: string, opts?: { isolatedUid?: boolean }): string {
  const escaped = jailedRoot.replace(/'/g, "'\\''")
  return [
    `export SANDBOX_ROOT='${escaped}'`,
    `export HOME='${escaped}'`,
    `cd() {`,
    `  local target="\${1:-$SANDBOX_ROOT}"`,
    `  local resolved`,
    `  resolved="$(builtin cd -- "$target" 2>/dev/null && pwd -P)" || { echo "cd: no such directory: $target" >&2; return 1; }`,
    `  if [[ "$resolved" != "$SANDBOX_ROOT" && "$resolved" != "$SANDBOX_ROOT/"* ]]; then`,
    `    echo "Sandbox isolation: cannot leave workspace ($SANDBOX_ROOT)" >&2`,
    `    return 1`,
    `  fi`,
    `  builtin cd -- "$resolved"`,
    `}`,
    `pushd() { cd "$@"; }`,
    `ulimit -f 2097152 2>/dev/null || true`,
    // Only cap RLIMIT_NPROC when running under a dedicated isolated Linux UID/PID namespace;
    // on macOS / shared host UIDs, RLIMIT_NPROC counts ALL host user processes and breaks fork().
    ...(opts?.isolatedUid ? [`ulimit -u 256 2>/dev/null || true`] : []),
    `builtin cd -- "$SANDBOX_ROOT"`,
  ].join("\n")
}

function buildBwrapBaseArgs(
  workspaceReal: string,
  probe: BwrapProbeResult,
  interactive: boolean,
  extraEnv?: Record<string, string>
): string[] {
  const bwrapArgs: string[] = []
  if (probe.useUserNs) {
    bwrapArgs.push("--unshare-user", "--uid", "1000", "--gid", "1000")
  }
  bwrapArgs.push(
    "--unshare-pid",
    "--unshare-ipc",
    "--unshare-uts",
    "--die-with-parent",
    "--cap-drop",
    "ALL"
  )
  if (!interactive) {
    bwrapArgs.push("--new-session")
  }
  if (probe.procMode === "proc") {
    bwrapArgs.push("--proc", "/proc")
  } else if (probe.procMode === "ro-proc") {
    bwrapArgs.push("--ro-bind", "/proc", "/proc")
    if (existsSync("/proc/1")) {
      bwrapArgs.push("--tmpfs", "/proc/1")
    }
  } else {
    bwrapArgs.push("--tmpfs", "/proc")
  }
  bwrapArgs.push("--dev", "/dev", "--tmpfs", "/tmp")

  const roSystemDirs = [
    "/usr",
    "/bin",
    "/sbin",
    "/lib",
    "/lib64",
    "/etc/ssl",
    "/etc/ca-certificates",
    "/etc/alternatives",
    "/etc/resolv.conf",
    "/etc/hosts",
    "/etc/ld.so.cache",
    "/etc/ld.so.conf",
    "/etc/ld.so.conf.d",
    "/etc/nsswitch.conf",
    "/etc/mime.types",
  ]
  bwrapArgs.push(...buildSystemMountArgs(roSystemDirs))
  bwrapArgs.push(
    "--bind",
    workspaceReal,
    "/workspace",
    "--chdir",
    "/workspace",
    "--clearenv",
    "--setenv",
    "PATH",
    "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin",
    "--setenv",
    "HOME",
    "/workspace",
    "--setenv",
    "PWD",
    "/workspace",
    "--setenv",
    "TMPDIR",
    "/tmp",
    "--setenv",
    "LANG",
    "C.UTF-8",
    "--setenv",
    "LC_ALL",
    "C.UTF-8",
    "--setenv",
    "TERM",
    interactive ? "xterm-256color" : "dumb",
    ...(interactive
      ? [
          "--setenv",
          "COLORTERM",
          "truecolor",
          "--setenv",
          "CLICOLOR",
          "1",
          "--setenv",
          "CLICOLOR_FORCE",
          "1",
          "--setenv",
          "FORCE_COLOR",
          "1",
          "--setenv",
          "NPM_CONFIG_COLOR",
          "always",
          "--setenv",
          "PY_COLORS",
          "1",
          "--setenv",
          "CARGO_TERM_COLOR",
          "always",
          "--setenv",
          "LS_COLORS",
          "di=1;36:ln=1;35:so=1;32:pi=33:ex=1;32:bd=34;46:cd=34;43:su=30;41:sg=30;46:tw=30;42:ow=30;43",
        ]
      : ["--setenv", "NO_COLOR", "1"]),
    "--setenv",
    "LESSGRAVITY_SANDBOX",
    "1",
    "--setenv",
    "SANDBOX_ROOT",
    "/workspace"
  )
  if (extraEnv) {
    for (const [k, v] of Object.entries(extraEnv)) {
      if (!k || v === undefined || v === null) continue
      bwrapArgs.push("--setenv", k, String(v))
    }
  }
  return bwrapArgs
}

function assertLinuxKernelIsolationOrFailClosed(strict: boolean): void {
  if (!strict || process.platform !== "linux") return
  if (process.env.SANDBOX_ALLOW_UNJAILED === "true" || process.env.NODE_ENV === "test") return
  const diag = getSandboxIsolationDiagnostics()
  throw new Error(
    `Sandbox kernel isolation unavailable (${diag.bwrapError || "bwrap failed"} and uid_jail requires root). ` +
      `Enable security_opt: ["seccomp:unconfined"] in Docker Compose for bubblewrap isolation, ` +
      `or explicitly set SANDBOX_ALLOW_UNJAILED=true if you accept reduced isolation.`
  )
}

/**
 * Builds the concrete spawn plan for running a single command inside `workspaceDir`.
 * Priority:
 *  1) Linux `bubblewrap` mount+user+PID+IPC+UTS namespace (combined with per-workspace UID on root host)
 *  2) Linux kernel per-workspace unprivileged UID/GID (`0700` workspace + `0711` parent) DAC isolation
 *  3) Fail-closed on Linux if neither kernel layer is available (unless SANDBOX_ALLOW_UNJAILED=true);
 *     sanitized + `cd`-jailed bash on macOS/Windows local dev.
 */
export function buildSandboxCommandPlan(
  workspaceDir: string,
  command: string,
  opts?: { strictIsolation?: boolean; extraEnv?: Record<string, string> }
): SandboxJailPlan {
  mkdirSync(workspaceDir, { recursive: true })
  const workspaceReal = realpathSync(workspaceDir)
  const strict = opts?.strictIsolation !== false
  const extraEnv = opts?.extraEnv
  const uidGid = strict ? prepareWorkspaceJailPermissions(workspaceReal) : null
  const probe = strict ? probeBubblewrap() : null

  if (strict) {
    const check = validateSandboxCommand(command, workspaceReal, {
      insideBwrap: Boolean(probe?.available),
    })
    if (!check.allowed) {
      throw new Error(check.reason || "Command blocked by sandbox isolation")
    }
  }

  if (process.platform === "win32") {
    return {
      mode: "restricted_shell",
      command: process.env.ComSpec || "cmd.exe",
      args: ["/d", "/s", "/c", command],
      cwd: workspaceReal,
      env: { ...buildSanitizedSandboxEnv(workspaceReal), ...(extraEnv || {}) },
      visibleWorkspaceDir: workspaceReal,
    }
  }

  if (strict && probe?.available) {
    const bwrapArgs = [
      ...buildBwrapBaseArgs(workspaceReal, probe, false, extraEnv),
      "--",
      "/bin/bash",
      "-c",
      `${buildJailedBashPreamble("/workspace", { isolatedUid: true })}\n${command}`,
    ]
    return {
      mode: "bwrap",
      command: "bwrap",
      args: bwrapArgs,
      cwd: workspaceReal,
      env: { ...buildSanitizedSandboxEnv(workspaceReal, "/workspace"), ...(extraEnv || {}) },
      visibleWorkspaceDir: "/workspace",
      // When using userns, spawn bwrap itself under the workspace UID so host DAC + mountns both apply!
      ...(probe.useUserNs && uidGid ? { uid: uidGid.uid, gid: uidGid.gid } : {}),
    }
  }

  if (strict && uidGid) {
    const wrappedCmd = `${buildJailedBashPreamble(workspaceReal, { isolatedUid: true })}\n${command}`
    return {
      mode: "uid_jail",
      command: "/bin/bash",
      args: ["--noprofile", "--norc", "-c", wrappedCmd],
      cwd: workspaceReal,
      env: { ...buildSanitizedSandboxEnv(workspaceReal), ...(extraEnv || {}) },
      visibleWorkspaceDir: workspaceReal,
      uid: uidGid.uid,
      gid: uidGid.gid,
    }
  }

  assertLinuxKernelIsolationOrFailClosed(strict)

  // macOS local dev / explicit SANDBOX_ALLOW_UNJAILED: strict sanitized env + jailed cd/pushd bash
  const wrappedCmd = `${buildJailedBashPreamble(workspaceReal)}\n${command}`
  return {
    mode: "restricted_shell",
    command: "/bin/bash",
    args: ["--noprofile", "--norc", "-c", wrappedCmd],
    cwd: workspaceReal,
    env: { ...buildSanitizedSandboxEnv(workspaceReal), ...(extraEnv || {}) },
    visibleWorkspaceDir: workspaceReal,
  }
}

/**
 * Builds the spawn plan for a long-lived interactive jailed bash terminal inside `workspaceDir`.
 */
export function buildJailedTerminalSpawn(
  workspaceDir: string,
  opts?: { strictIsolation?: boolean; extraEnv?: Record<string, string> }
): SandboxJailPlan {
  mkdirSync(workspaceDir, { recursive: true })
  const workspaceReal = realpathSync(workspaceDir)
  const strict = opts?.strictIsolation !== false
  const extraEnv = opts?.extraEnv

  if (process.platform === "win32") {
    return {
      mode: "restricted_shell",
      command: process.env.ComSpec || "cmd.exe",
      args: ["/Q"],
      cwd: workspaceReal,
      env: { ...buildSanitizedSandboxEnv(workspaceReal, undefined, { interactive: true }), ...(extraEnv || {}) },
      visibleWorkspaceDir: workspaceReal,
    }
  }

  const uidGid = strict ? prepareWorkspaceJailPermissions(workspaceReal) : null
  const probe = strict ? probeBubblewrap() : null

  if (strict && probe?.available) {
    const bwrapArgs = [
      ...buildBwrapBaseArgs(workspaceReal, probe, true, extraEnv),
      "--",
      "/bin/bash",
      "--noprofile",
      "--norc",
    ]
    return {
      mode: "bwrap",
      command: "bwrap",
      args: bwrapArgs,
      cwd: workspaceReal,
      env: { ...buildSanitizedSandboxEnv(workspaceReal, "/workspace", { interactive: true }), ...(extraEnv || {}) },
      visibleWorkspaceDir: "/workspace",
      ...(probe.useUserNs && uidGid ? { uid: uidGid.uid, gid: uidGid.gid } : {}),
    }
  }

  if (strict && uidGid) {
    return {
      mode: "uid_jail",
      command: "/bin/bash",
      args: ["--noprofile", "--norc"],
      cwd: workspaceReal,
      env: { ...buildSanitizedSandboxEnv(workspaceReal, undefined, { interactive: true }), ...(extraEnv || {}) },
      visibleWorkspaceDir: workspaceReal,
      uid: uidGid.uid,
      gid: uidGid.gid,
    }
  }

  assertLinuxKernelIsolationOrFailClosed(strict)

  return {
    mode: "restricted_shell",
    command: "/bin/bash",
    args: ["--noprofile", "--norc"],
    cwd: workspaceReal,
    env: { ...buildSanitizedSandboxEnv(workspaceReal, undefined, { interactive: true }), ...(extraEnv || {}) },
    visibleWorkspaceDir: workspaceReal,
  }
}

/**
 * Helper to compute how many subdirectory levels deep `currentCwd` is inside `visibleRoot`.
 * Used by persistent terminals so `cat ../README.md` works inside `src/` while `cat ..` at root is blocked.
 */
export function computeSandboxSubdirDepth(visibleRoot: string, currentCwd: string): number {
  const rootNorm = resolve(visibleRoot)
  const cwdNorm = resolve(currentCwd || visibleRoot)
  if (cwdNorm === rootNorm) return 0
  const rel = relative(rootNorm, cwdNorm).replace(/\\/g, "/")
  if (!rel || rel === "." || rel.startsWith("..")) return 0
  return rel.split("/").filter(Boolean).length
}

function chmodHarnessTreeBestEffort(rootDir: string, maxDepth = 5): void {
  const walk = (dir: string, depth: number) => {
    try {
      chmodSync(dir, 0o777)
    } catch {
      // ignore
    }
    if (depth >= maxDepth) return
    let entries
    try {
      entries = readdirSync(dir, { withFileTypes: true })
    } catch {
      return
    }
    for (const ent of entries) {
      if (ent.isSymbolicLink()) continue
      const full = join(dir, ent.name)
      if (ent.isDirectory()) {
        walk(full, depth + 1)
      } else if (ent.isFile()) {
        try {
          const st = lstatSync(full)
          const isExec = (st.mode & 0o111) !== 0 || /\.(?:sh|mjs|cjs|js)$/i.test(ent.name)
          chmodSync(full, isExec ? 0o777 : 0o666)
        } catch {
          // ignore
        }
      }
    }
  }
  walk(rootDir, 0)
}

function ensureSyntheticHarnessPasswdFile(): string | null {
  try {
    const p = "/tmp/.lessgravity-harness-passwd"
    if (!existsSync(p)) {
      writeFileSync(
        p,
        "root:x:0:0:root:/root:/bin/sh\nsandbox:x:1000:1000:Lessgravity Sandbox:/workspace:/bin/sh\n",
        { mode: 0o644 }
      )
    }
    return p
  } catch {
    return null
  }
}

function rewritePathPrefix(value: string, fromDir: string, toDir: string): string {
  if (!value || !fromDir || !toDir || fromDir === toDir) return value
  if (value === fromDir) return toDir
  if (value.startsWith(`${fromDir}${sep}`)) {
    return `${toDir}${value.slice(fromDir.length)}`
  }
  return value
}

/**
 * Executes an installed external harness CLI inside the session workspace jail.
 * On Linux with bubblewrap: mounts `/workspace` (session workspace), mounts ONLY this
 * harness's `pkgDir` read-only and `homeDir` read-write (keeping `/data/pgdata`,
 * `/data/plugins`, `.admin.env`, `/app`, and all sibling workspaces invisible), passes
 * ONLY whitelisted harness gateway env vars, and drops all privileges.
 * Falls back cleanly to uid_jail (Linux) or sanitized `spawn` (macOS/Windows).
 */
export const SANDBOX_SESSION_TEMP_MOUNT = "/lg-temp"

function chmodReadOnlyTreeBestEffort(rootDir: string, maxDepth: number): void {
  if (maxDepth < 0 || !existsSync(rootDir)) return
  try {
    chmodSync(rootDir, 0o755)
  } catch {
    return
  }
  let entries: Array<{ name: string; isDirectory(): boolean; isFile(): boolean }> = []
  try {
    entries = readdirSync(rootDir, { withFileTypes: true })
  } catch {
    return
  }
  for (const entry of entries) {
    const full = join(rootDir, entry.name)
    try {
      if (entry.isDirectory()) {
        chmodReadOnlyTreeBestEffort(full, maxDepth - 1)
      } else if (entry.isFile()) {
        chmodSync(full, 0o644)
      }
    } catch {
      // best effort
    }
  }
}

export async function runJailedHarnessProcess(
  spec: SandboxHarnessExecSpec,
  opts: { dataDir: string }
): Promise<{ exitCode: number; stderr: string }> {
  mkdirSync(spec.cwd, { recursive: true })
  const workspaceReal = realpathSync(spec.cwd)
  const harnessesBaseRaw = resolve(opts.dataDir, "harnesses")
  const harnessesBase = existsSync(harnessesBaseRaw) ? realpathSync(harnessesBaseRaw) : harnessesBaseRaw
  const sessionTempBaseRaw = resolve(opts.dataDir, "session-temp")
  const sessionTempBase = existsSync(sessionTempBaseRaw) ? realpathSync(sessionTempBaseRaw) : sessionTempBaseRaw
  const pkgRaw = spec.pkgDir ? resolve(spec.pkgDir) : ""
  const homeRaw = spec.homeDir ? resolve(spec.homeDir) : ""
  const tempRaw = spec.sessionTempDir ? resolve(spec.sessionTempDir) : ""
  const pkgReal = pkgRaw && existsSync(pkgRaw) ? realpathSync(pkgRaw) : ""
  const homeReal = homeRaw ? (mkdirSync(homeRaw, { recursive: true }), realpathSync(homeRaw)) : ""
  const tempReal = tempRaw && existsSync(tempRaw) ? realpathSync(tempRaw) : ""

  const isUnderHarnessesRoot = (p: string) =>
    Boolean(p) && (p === harnessesBase || p.startsWith(`${harnessesBase}${sep}`))
  const isUnderSessionTempRoot = (p: string) =>
    Boolean(p) && (p === sessionTempBase || p.startsWith(`${sessionTempBase}${sep}`))

  // Normalize symlinked pkgDir / homeDir prefixes in command, args, and env so bwrap bind mounts always match!
  const normalizePathStr = (val: string): string => {
    let out = val
    if (pkgRaw && pkgReal) out = rewritePathPrefix(out, pkgRaw, pkgReal)
    if (homeRaw && homeReal) out = rewritePathPrefix(out, homeRaw, homeReal)
    return out
  }

  let spawnCommand = normalizePathStr(spec.command)
  let spawnArgs = spec.args.map((a) => normalizePathStr(a))
  let spawnCwd = workspaceReal
  let spawnEnv: Record<string, string> = {}
  for (const [k, v] of Object.entries(spec.env)) {
    spawnEnv[k] = typeof v === "string" ? normalizePathStr(v) : v
  }
  let spawnUid: number | undefined
  let spawnGid: number | undefined

  if (process.platform === "linux") {
    // Ensure unprivileged workspace UID can traverse `/data/harnesses/<id>/pkg` and read/write `home` & its config dirs.
    if (isLinuxRoot()) {
      try {
        if (existsSync(harnessesBase)) chmodSync(harnessesBase, 0o711)
        const harnessParent = pkgReal ? dirname(pkgReal) : homeReal ? dirname(homeReal) : ""
        if (harnessParent && isUnderHarnessesRoot(harnessParent)) chmodSync(harnessParent, 0o755)
        if (pkgReal && isUnderHarnessesRoot(pkgReal)) chmodSync(pkgReal, 0o755)
        if (homeReal && isUnderHarnessesRoot(homeReal)) {
          chmodHarnessTreeBestEffort(homeReal, 5)
        }
        if (tempReal && isUnderSessionTempRoot(tempReal)) {
          if (existsSync(sessionTempBase)) chmodSync(sessionTempBase, 0o711)
          chmodReadOnlyTreeBestEffort(tempReal, 3)
        }
      } catch {
        // non-fatal best effort
      }
    }

    const uidGid = prepareWorkspaceJailPermissions(workspaceReal)
    const probe = probeBubblewrap()
    if (probe.available) {
      const bwrapArgs = [...buildBwrapBaseArgs(workspaceReal, probe, false)]
      const syntheticPasswd = ensureSyntheticHarnessPasswdFile()
      if (syntheticPasswd) {
        bwrapArgs.push("--ro-bind", syntheticPasswd, "/etc/passwd")
      }
      if (pkgReal && isUnderHarnessesRoot(pkgReal)) {
        bwrapArgs.push("--ro-bind", pkgReal, pkgReal)
      }
      if (homeReal && isUnderHarnessesRoot(homeReal)) {
        bwrapArgs.push("--bind", homeReal, homeReal)
      }
      if (tempReal && isUnderSessionTempRoot(tempReal)) {
        bwrapArgs.push("--ro-bind", tempReal, SANDBOX_SESSION_TEMP_MOUNT)
      }
      // Inject ONLY the explicitly prepared harness env vars (never host secrets!),
      // keeping harness dotfiles in isolated `homeReal` (never polluting `/workspace`) while PWD stays `/workspace`.
      for (const [key, val] of Object.entries(spawnEnv)) {
        if (typeof val !== "string" || !/^[A-Za-z_][A-Za-z0-9_]*$/.test(key)) continue
        if (key === "HOME" || key === "PWD" || key === "TMPDIR") continue
        if (val === "" && /^(?:HTTP|HTTPS|ALL)_PROXY$/i.test(key)) {
          bwrapArgs.push("--unsetenv", key)
          continue
        }
        bwrapArgs.push("--setenv", key, val)
      }
      const virtualHome = homeReal && isUnderHarnessesRoot(homeReal) ? homeReal : "/workspace"
      bwrapArgs.push(
        "--setenv",
        "HOME",
        virtualHome,
        "--setenv",
        "USER",
        "sandbox",
        "--setenv",
        "LOGNAME",
        "sandbox",
        "--setenv",
        "PWD",
        "/workspace",
        "--setenv",
        "TMPDIR",
        "/tmp"
      )
      bwrapArgs.push("--", spawnCommand, ...spawnArgs)
      spawnCommand = "bwrap"
      spawnArgs = bwrapArgs
      spawnCwd = workspaceReal
      spawnEnv = buildSanitizedSandboxEnv(workspaceReal, virtualHome)
      if (probe.useUserNs && uidGid) {
        spawnUid = uidGid.uid
        spawnGid = uidGid.gid
      }
    } else if (uidGid) {
      spawnUid = uidGid.uid
      spawnGid = uidGid.gid
      if (homeReal && isUnderHarnessesRoot(homeReal)) {
        spawnEnv.HOME = homeReal
      }
      for (const key of Object.keys(spawnEnv)) {
        if (spawnEnv[key] === "" && /^(?:HTTP|HTTPS|ALL)_PROXY$/i.test(key)) {
          delete spawnEnv[key]
        }
      }
    }
  }

  return new Promise<{ exitCode: number; stderr: string }>((resolveRun, rejectRun) => {
    let settled = false
    const isWin = process.platform === "win32"
    const child = spawn(spawnCommand, spawnArgs, {
      cwd: spawnCwd,
      env: spawnEnv,
      shell: false,
      stdio: ["ignore", "pipe", "pipe"],
      detached: !isWin,
      ...(typeof spawnUid === "number" ? { uid: spawnUid, gid: spawnGid } : {}),
    })

    const outDec = new StringDecoder("utf8")
    const errDec = new StringDecoder("utf8")
    let outBuf = ""
    let errBuf = ""
    let stderrCollected = ""

    const flushLines = (buf: string, emit: (line: string) => void): string => {
      let rest = buf
      let nl = rest.indexOf("\n")
      while (nl !== -1) {
        const line = rest.slice(0, nl).replace(/\r$/, "")
        rest = rest.slice(nl + 1)
        if (line.length > 0) emit(line)
        nl = rest.indexOf("\n")
      }
      return rest
    }

    child.stdout?.on("data", (chunk: Buffer) => {
      outBuf = flushLines(outBuf + outDec.write(chunk), spec.onStdoutLine)
    })
    child.stderr?.on("data", (chunk: Buffer) => {
      const text = errDec.write(chunk)
      if (stderrCollected.length < 32_000) stderrCollected += text
      errBuf = flushLines(errBuf + text, spec.onStderrLine)
    })

    let killTimer: ReturnType<typeof setTimeout> | null = null
    const terminate = () => {
      try {
        if (!isWin && child.pid) process.kill(-child.pid, "SIGTERM")
        else child.kill("SIGTERM")
      } catch {
        // already exited
      }
      killTimer = setTimeout(() => {
        try {
          if (!isWin && child.pid) process.kill(-child.pid, "SIGKILL")
          else child.kill("SIGKILL")
        } catch {
          // ignore
        }
      }, 2000)
    }

    if (spec.signal.aborted) terminate()
    else spec.signal.addEventListener("abort", terminate, { once: true })

    const cleanup = () => {
      if (killTimer) clearTimeout(killTimer)
      spec.signal.removeEventListener("abort", terminate)
    }

    child.on("error", (err) => {
      if (settled) return
      settled = true
      cleanup()
      rejectRun(err)
    })

    child.on("close", (code) => {
      if (settled) return
      settled = true
      cleanup()
      const tailOut = (outBuf + outDec.end()).replace(/\r$/, "")
      if (tailOut.length > 0) spec.onStdoutLine(tailOut)
      const tailErr = (errBuf + errDec.end()).replace(/\r$/, "")
      if (tailErr.length > 0) {
        if (stderrCollected.length < 32_000) stderrCollected += tailErr
        spec.onStderrLine(tailErr)
      }
      resolveRun({ exitCode: typeof code === "number" ? code : 1, stderr: stderrCollected })
    })
  })
}
