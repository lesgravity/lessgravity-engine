import { execFileSync } from "node:child_process"
import { existsSync, lstatSync, mkdirSync, realpathSync } from "node:fs"
import { dirname, isAbsolute, resolve, sep } from "node:path"

export interface SandboxJailPlan {
  mode: "bwrap" | "restricted_shell"
  command: string
  args: string[]
  cwd: string
  env: Record<string, string>
  /** Virtual workspace path as seen inside the shell (`/workspace` for bwrap, real workspaceDir otherwise). */
  visibleWorkspaceDir: string
}

export interface CompactOutputOptions {
  maxLines?: number
  maxChars?: number
  collapseRepeats?: boolean
}

let cachedBwrapAvailable: boolean | null = null

/**
 * Strips ANSI escape sequences, resolves carriage-return (`\r`) progress-bar overwrites,
 * collapses consecutive duplicate lines, and applies smart head+tail truncation.
 * Cuts LLM token waste dramatically on build/test/install output!
 */
export function compactTerminalOutput(raw: string, opts?: CompactOutputOptions): string {
  if (!raw) return ""
  const maxLines = Math.max(20, opts?.maxLines ?? 220)
  const maxChars = Math.max(1000, opts?.maxChars ?? 16_000)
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

  // 3. Collapse consecutive identical lines and runs of >2 blank lines
  const compacted: string[] = []
  let blankRun = 0
  let i = 0
  while (i < rawLines.length) {
    const line = rawLines[i].replace(/\s+$/, "")
    if (!line) {
      blankRun++
      if (blankRun <= 1) compacted.push("")
      i++
      continue
    }
    blankRun = 0
    if (collapseRepeats) {
      let count = 1
      while (i + count < rawLines.length && rawLines[i + count].replace(/\s+$/, "") === line) {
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

  // 4. Cap line count keeping head + tail (errors & summaries live at the tail!)
  let linesOut = compacted
  if (linesOut.length > maxLines) {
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
    const tailChars = maxChars - headChars - 64
    const omittedChars = text.length - headChars - tailChars
    text = `${text.slice(0, headChars)}\n... [${omittedChars} chars omitted] ...\n${text.slice(-tailChars)}`
  }
  return text
}

/**
 * Probes once whether Linux `bubblewrap` (`bwrap`) can create an isolated mount namespace in this runtime.
 * In Docker with unprivileged user namespaces enabled, this gives true kernel-level filesystem isolation.
 */
export function isBubblewrapAvailable(): boolean {
  if (cachedBwrapAvailable !== null) return cachedBwrapAvailable
  if (process.platform !== "linux") {
    cachedBwrapAvailable = false
    return false
  }
  try {
    execFileSync("bwrap", ["--ro-bind", "/", "/", "--unshare-pid", "--die-with-parent", "--", "/bin/true"], {
      stdio: "ignore",
      timeout: 3000,
    })
    cachedBwrapAvailable = true
  } catch {
    cachedBwrapAvailable = false
  }
  return cachedBwrapAvailable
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
    /^\/(etc|proc|sys|dev|var|tmp|root|home|Users|private|data|app|usr|bin|sbin|opt|boot|lib|lib64|mnt|media|run|Volumes)(\/|$)/i.test(
      cleaned
    )
  ) {
    throw new Error(`Access denied: host path blocked outside sandbox (${relPath})`)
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
export function buildSanitizedSandboxEnv(workspaceDir: string, visibleWorkspaceDir?: string): Record<string, string> {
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
  return {
    PATH: basePath,
    HOME: home,
    PWD: home,
    TMPDIR: tmpDir,
    LANG: "C.UTF-8",
    LC_ALL: "C.UTF-8",
    TERM: "dumb",
    NO_COLOR: "1",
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
 * Validates a command string for sandbox escape attempts when strict isolation is enabled.
 * Returns `{ allowed: true }` or `{ allowed: false, reason }`.
 */
export function validateSandboxCommand(
  command: string,
  workspaceDir: string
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
    // Block unknown host filesystem paths such as `/Users/...`, `/home/...`, `/var/...`, `/tmp/host...`, `/etc/...`
    if (/^\/(?:Users|home|var|etc|tmp|private|Volumes|mnt|srv|proc|sys|boot|root|data|app|opt)(?:\/|$)/i.test(pathToken)) {
      return {
        allowed: false,
        reason: `Sandbox isolation blocked host path '${pathToken}' outside sandbox workspace`,
      }
    }
  }

  // 3. Block deep traversal targeting host/system roots (`../../../etc/...` or 3+ levels of `../`)
  if (/(?:^|[\s"'=:(;])(?:\.\.\/){3,}/.test(cmdWithoutSelfWs) || /\.\.\/[^\s"'`]*?(?:etc\/|proc\/|root\/|var\/|Users\/|home\/)/i.test(cmdWithoutSelfWs)) {
    return {
      allowed: false,
      reason: "Sandbox isolation blocked multi-level parent traversal outside sandbox",
    }
  }
  // Block bare `../` targeting sibling directories from workspace root via file commands
  if (/(?:^|[\s;&|(])(?:cat|head|tail|less|more|ls|find|cp|mv|rm|python3?|node|grep|rg|awk|sed)\s+[^\n]*?(?:^|\s)\.\.(?:\/(?:etc|var|root|data|app|Users|home)|\s|$)/i.test(cmdWithoutSelfWs)) {
    return {
      allowed: false,
      reason: "Sandbox isolation blocked accessing parent directory ('..') outside sandbox",
    }
  }

  return { allowed: true }
}

/**
 * Generates a bash preamble that overrides `cd` and `pushd` so a shell session
 * (including persistent interactive terminals!) can NEVER leave `$SANDBOX_ROOT`.
 */
export function buildJailedBashPreamble(jailedRoot: string): string {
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
    `builtin cd -- "$SANDBOX_ROOT"`,
  ].join("\n")
}

/**
 * Builds the concrete spawn plan for running a single command inside `workspaceDir`.
 * Uses Linux `bubblewrap` mount namespace when available, falling back cleanly to a
 * sanitized + `cd`-jailed bash shell on macOS / non-userns hosts.
 */
export function buildSandboxCommandPlan(
  workspaceDir: string,
  command: string,
  opts?: { strictIsolation?: boolean }
): SandboxJailPlan {
  mkdirSync(workspaceDir, { recursive: true })
  const workspaceReal = realpathSync(workspaceDir)
  const strict = opts?.strictIsolation !== false

  if (strict) {
    const check = validateSandboxCommand(command, workspaceReal)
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
      env: buildSanitizedSandboxEnv(workspaceReal),
      visibleWorkspaceDir: workspaceReal,
    }
  }

  if (strict && isBubblewrapAvailable()) {
    const bwrapArgs: string[] = [
      "--unshare-pid",
      "--die-with-parent",
      "--new-session",
      "--proc", "/proc",
      "--dev", "/dev",
      "--tmpfs", "/tmp",
    ]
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
    ]
    for (const p of roSystemDirs) {
      if (existsSync(p)) {
        bwrapArgs.push("--ro-bind", p, p)
      }
    }
    bwrapArgs.push(
      "--bind", workspaceReal, "/workspace",
      "--chdir", "/workspace",
      "--clearenv",
      "--setenv", "PATH", "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin",
      "--setenv", "HOME", "/workspace",
      "--setenv", "PWD", "/workspace",
      "--setenv", "TMPDIR", "/tmp",
      "--setenv", "LANG", "C.UTF-8",
      "--setenv", "TERM", "dumb",
      "--setenv", "NO_COLOR", "1",
      "--setenv", "LESSGRAVITY_SANDBOX", "1",
      "--setenv", "SANDBOX_ROOT", "/workspace",
      "--",
      "/bin/bash",
      "-c",
      `${buildJailedBashPreamble("/workspace")}\n${command}`
    )
    return {
      mode: "bwrap",
      command: "bwrap",
      args: bwrapArgs,
      cwd: workspaceReal,
      env: buildSanitizedSandboxEnv(workspaceReal, "/workspace"),
      visibleWorkspaceDir: "/workspace",
    }
  }

  // Fallback (macOS local dev or Docker without userns): strict sanitized env + jailed cd/pushd bash
  const wrappedCmd = `${buildJailedBashPreamble(workspaceReal)}\n${command}`
  return {
    mode: "restricted_shell",
    command: "/bin/bash",
    args: ["--noprofile", "--norc", "-c", wrappedCmd],
    cwd: workspaceReal,
    env: buildSanitizedSandboxEnv(workspaceReal),
    visibleWorkspaceDir: workspaceReal,
  }
}

/**
 * Builds the spawn plan for a long-lived interactive jailed bash terminal inside `workspaceDir`.
 */
export function buildJailedTerminalSpawn(
  workspaceDir: string,
  opts?: { strictIsolation?: boolean }
): SandboxJailPlan {
  mkdirSync(workspaceDir, { recursive: true })
  const workspaceReal = realpathSync(workspaceDir)
  const strict = opts?.strictIsolation !== false

  if (process.platform === "win32") {
    return {
      mode: "restricted_shell",
      command: process.env.ComSpec || "cmd.exe",
      args: ["/Q"],
      cwd: workspaceReal,
      env: buildSanitizedSandboxEnv(workspaceReal),
      visibleWorkspaceDir: workspaceReal,
    }
  }

  if (strict && isBubblewrapAvailable()) {
    const bwrapArgs: string[] = [
      "--unshare-pid",
      "--die-with-parent",
      "--proc", "/proc",
      "--dev", "/dev",
      "--tmpfs", "/tmp",
    ]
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
    ]
    for (const p of roSystemDirs) {
      if (existsSync(p)) bwrapArgs.push("--ro-bind", p, p)
    }
    bwrapArgs.push(
      "--bind", workspaceReal, "/workspace",
      "--chdir", "/workspace",
      "--clearenv",
      "--setenv", "PATH", "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin",
      "--setenv", "HOME", "/workspace",
      "--setenv", "PWD", "/workspace",
      "--setenv", "TMPDIR", "/tmp",
      "--setenv", "LANG", "C.UTF-8",
      "--setenv", "TERM", "dumb",
      "--setenv", "NO_COLOR", "1",
      "--setenv", "LESSGRAVITY_SANDBOX", "1",
      "--setenv", "SANDBOX_ROOT", "/workspace",
      "--",
      "/bin/bash",
      "--noprofile",
      "--norc"
    )
    return {
      mode: "bwrap",
      command: "bwrap",
      args: bwrapArgs,
      cwd: workspaceReal,
      env: buildSanitizedSandboxEnv(workspaceReal, "/workspace"),
      visibleWorkspaceDir: "/workspace",
    }
  }

  return {
    mode: "restricted_shell",
    command: "/bin/bash",
    args: ["--noprofile", "--norc"],
    cwd: workspaceReal,
    env: buildSanitizedSandboxEnv(workspaceReal),
    visibleWorkspaceDir: workspaceReal,
  }
}
