import { basename, isAbsolute, join, posix, relative, resolve } from "node:path"

export const FOLLOWG_FILENAME = ".followg"

export interface FollowgEntry {
  rawLine: string
  sandboxPath: string
  pcPath: string
}

export interface FollowgTrackState {
  sandboxPath: string
  pcPath: string
  lastHash: string
  sandboxMtimeMs: number
  pcMtimeMs: number
  syncedAt: string
  pendingDelete?: boolean
  /** True when the file was created or edited in sandbox while PC Bridge was offline and must push to PC on reconnect. */
  dirtyInSandbox?: boolean
}

export interface FollowgSyncSummary {
  ok: boolean
  pcOnline: boolean
  entries: FollowgEntry[]
  syncedToPc: string[]
  syncedToSandbox: string[]
  deletedEverywhere: string[]
  pendingDeletes: string[]
  skipped: Array<{ line: string; reason: string }>
}

function normalizeSlashes(p: string): string {
  return p.replace(/\\/g, "/")
}

function isAbsoluteAnyPlatform(p: string): boolean {
  return p.startsWith("/") || /^[a-zA-Z]:[\\/]/.test(p)
}

const SENSITIVE_PC_PATH_PATTERNS: Array<{ re: RegExp; reason: string }> = [
  { re: /(?:^|\/)\.(?:ssh|aws|gnupg|kube|docker|npmrc|netrc|pypirc|git-credentials)(?:\/|$)/i, reason: "sensitive credential directory or file" },
  { re: /(?:^|\/)(?:\.zshrc|\.bashrc|\.bash_profile|\.zprofile|\.profile|\.bash_history|\.zsh_history)$/i, reason: "shell startup/history dotfile" },
  { re: /(?:^|\/)(?:id_rsa|id_ed25519|id_ecdsa|id_dsa|authorized_keys|known_hosts)$/i, reason: "SSH key material" },
  { re: /(?:^|\/)Library\/Keychains(?:\/|$)/i, reason: "macOS Keychain storage" },
  { re: /^\/(?:etc|root|proc|sys|boot|dev)(?:\/|$)/i, reason: "system directory" },
  { re: /(?:^|\/)docker\.sock$/i, reason: "Docker daemon socket" },
]

/**
 * Checks whether a PC path targets sensitive credential/system files that must NEVER be
 * auto-synced via `.followg` without explicit out-of-band user action.
 */
export function detectSensitivePcPath(pcPath: string): string | null {
  const norm = normalizeSlashes(String(pcPath || "").trim())
  if (!norm) return null
  for (const rule of SENSITIVE_PC_PATH_PATTERNS) {
    if (rule.re.test(norm)) return rule.reason
  }
  return null
}

/**
 * Returns true if `targetPath` resolves strictly inside (or equal to) `rootPath`.
 */
export function isPcPathWithinRoot(targetPath: string, rootPath: string): boolean {
  const cleanTarget = String(targetPath || "").trim()
  const cleanRoot = String(rootPath || "").trim()
  if (!cleanTarget || !cleanRoot) return false
  const absRoot = resolve(cleanRoot)
  const absTarget = isAbsolute(cleanTarget) ? resolve(cleanTarget) : resolve(absRoot, cleanTarget)
  const rel = normalizeSlashes(relative(absRoot, absTarget))
  return rel === "" || (!rel.startsWith("../") && rel !== ".." && !isAbsoluteAnyPlatform(rel))
}

/**
 * Returns true if the raw line explicitly denotes a folder rather than a file.
 * `.followg` strictly ignores directories — only files are tracked and synced.
 */
export function isDirectoryLikeLine(raw: string): boolean {
  const s = raw.trim()
  if (!s) return true
  if (s === "." || s === ".." || s === "/" || s === "\\") return true
  if (s.endsWith("/") || s.endsWith("\\")) return true
  if (/^[a-zA-Z]:[\\/]?$/.test(s)) return true
  return false
}

/**
 * Computes a clean, safe sandbox-relative path for a PC file path.
 * - If `pcPath` sits inside `projectRoot`, uses its relative path (e.g. `src/app.ts`).
 * - Otherwise stores under `pc-files/<sanitized-tail>` so no path traversal can occur.
 */
export function mapPcPathToSandboxPath(pcPath: string, projectRoot: string): string {
  const cleanPc = pcPath.trim()
  const cleanRoot = projectRoot.trim()
  if (cleanRoot) {
    const absPc = isAbsolute(cleanPc) ? resolve(cleanPc) : resolve(cleanRoot, cleanPc)
    const absRoot = resolve(cleanRoot)
    const rel = normalizeSlashes(relative(absRoot, absPc))
    if (rel && !rel.startsWith("../") && rel !== ".." && !isAbsoluteAnyPlatform(rel)) {
      return rel.replace(/^\/+/, "")
    }
  }

  // Fallback for files outside projectRoot: keep last 2 clean segments under pc-files/
  const parts = normalizeSlashes(cleanPc)
    .replace(/^[a-zA-Z]:/, "")
    .split("/")
    .filter((seg) => seg && seg !== "." && seg !== "..")
  const tail = parts.slice(-2).join("/") || basename(cleanPc) || "file"
  return `pc-files/${tail}`
}

/**
 * Parses `.followg` content into deduplicated file sync entries.
 * Supported line formats:
 *   1. `src/index.ts` (relative to projectRoot & sandbox)
 *   2. `/abs/path/to/file.ts` (absolute PC path; auto-mapped to relative sandbox path)
 *   3. `sandbox/rel/file.ts -> /abs/path/to/file.ts` (explicit mapping)
 * Lines pointing to directories (ending with `/` or `\`, `.`, `..`) are ignored.
 */
export function parseFollowgContent(
  raw: string,
  projectRoot: string,
  opts?: { enforceProjectRoot?: boolean }
): { entries: FollowgEntry[]; skipped: Array<{ line: string; reason: string }> } {
  const entries: FollowgEntry[] = []
  const skipped: Array<{ line: string; reason: string }> = []
  const seenKeys = new Set<string>()
  const cleanRoot = projectRoot.trim()
  const enforceRoot = opts?.enforceProjectRoot !== false && Boolean(cleanRoot)

  for (const rawLine of (raw || "").split(/\r?\n/)) {
    const trimmed = rawLine.trim()
    if (!trimmed || trimmed.startsWith("#")) continue

    // Explicit mapping: "sandboxPath -> pcPath" or "sandboxPath => pcPath"
    const arrowMatch = /^(.+?)\s*(?:->|=>)\s*(.+)$/.exec(trimmed)
    let sandboxPath = ""
    let pcPath = ""

    if (arrowMatch) {
      const left = arrowMatch[1].trim()
      const right = arrowMatch[2].trim()
      if (isDirectoryLikeLine(left) || isDirectoryLikeLine(right)) {
        skipped.push({ line: trimmed, reason: "directory_ignored" })
        continue
      }
      sandboxPath = posix.normalize(normalizeSlashes(left)).replace(/^(\.\.\/)+/, "").replace(/^\/+/, "")
      pcPath = isAbsoluteAnyPlatform(right)
        ? right
        : cleanRoot
          ? join(cleanRoot, right)
          : ""
    } else {
      if (isDirectoryLikeLine(trimmed)) {
        skipped.push({ line: trimmed, reason: "directory_ignored" })
        continue
      }
      if (isAbsoluteAnyPlatform(trimmed)) {
        pcPath = trimmed
        sandboxPath = mapPcPathToSandboxPath(trimmed, cleanRoot)
      } else {
        const normRel = posix.normalize(normalizeSlashes(trimmed)).replace(/^(\.\.\/)+/, "").replace(/^\/+/, "")
        if (!normRel || isDirectoryLikeLine(normRel)) {
          skipped.push({ line: trimmed, reason: "directory_ignored" })
          continue
        }
        sandboxPath = normRel
        pcPath = cleanRoot ? join(cleanRoot, normRel) : ""
      }
    }

    if (!sandboxPath || sandboxPath === "." || sandboxPath.endsWith("/")) {
      skipped.push({ line: trimmed, reason: "invalid_file_path" })
      continue
    }

    if (pcPath) {
      const sensitive = detectSensitivePcPath(pcPath)
      if (sensitive) {
        skipped.push({ line: trimmed, reason: `sensitive_path_blocked:${sensitive}` })
        continue
      }
      if (enforceRoot && !isPcPathWithinRoot(pcPath, cleanRoot)) {
        skipped.push({ line: trimmed, reason: "outside_project_root" })
        continue
      }
    }

    const dedupeKey = `${sandboxPath}::${pcPath}`
    if (seenKeys.has(dedupeKey)) continue
    seenKeys.add(dedupeKey)
    entries.push({ rawLine: trimmed, sandboxPath, pcPath })
  }

  return { entries, skipped }
}

/**
 * Formats a clean `.followg` line for a tracked file.
 */
export function formatFollowgLine(sandboxPath: string, pcPath: string, projectRoot: string): string {
  const cleanSb = normalizeSlashes(sandboxPath).replace(/^\/+/, "")
  const cleanRoot = projectRoot.trim()
  if (cleanRoot && pcPath) {
    const expectedPc = normalizeSlashes(resolve(cleanRoot, cleanSb))
    const actualPc = normalizeSlashes(resolve(pcPath))
    if (expectedPc === actualPc) {
      return cleanSb
    }
  }
  if (pcPath && isAbsoluteAnyPlatform(pcPath)) {
    const autoMapped = mapPcPathToSandboxPath(pcPath, cleanRoot)
    if (autoMapped === cleanSb) {
      return pcPath
    }
    return `${cleanSb} -> ${pcPath}`
  }
  return cleanSb
}

/**
 * Adds a file entry to `.followg` text if not already present (never adds directories).
 */
export function addFileToFollowgText(
  existingRaw: string,
  sandboxPath: string,
  pcPath: string,
  projectRoot: string
): { content: string; added: boolean } {
  if (isDirectoryLikeLine(sandboxPath) || (pcPath && isDirectoryLikeLine(pcPath))) {
    return { content: existingRaw, added: false }
  }
  const { entries } = parseFollowgContent(existingRaw, projectRoot)
  const normSb = normalizeSlashes(sandboxPath).replace(/^\/+/, "")
  const already = entries.some(
    (e) =>
      e.sandboxPath === normSb ||
      (pcPath && e.pcPath && normalizeSlashes(e.pcPath) === normalizeSlashes(pcPath))
  )
  if (already) {
    return { content: existingRaw, added: false }
  }
  const line = formatFollowgLine(normSb, pcPath, projectRoot)
  const trimmed = existingRaw.replace(/\s+$/, "")
  const next = trimmed ? `${trimmed}\n${line}\n` : `${line}\n`
  return { content: next, added: true }
}

/**
 * Removes any matching file entry (by sandboxPath or pcPath) from `.followg` text while preserving comments.
 */
export function removeFileFromFollowgText(
  existingRaw: string,
  match: { sandboxPath?: string; pcPath?: string },
  projectRoot: string
): { content: string; removed: boolean } {
  const normSb = match.sandboxPath ? normalizeSlashes(match.sandboxPath).replace(/^\/+/, "") : ""
  const normPc = match.pcPath ? normalizeSlashes(match.pcPath) : ""
  let removed = false
  const outLines: string[] = []

  for (const rawLine of (existingRaw || "").split(/\r?\n/)) {
    const trimmed = rawLine.trim()
    if (!trimmed || trimmed.startsWith("#")) {
      outLines.push(rawLine)
      continue
    }
    const parsed = parseFollowgContent(trimmed, projectRoot).entries[0]
    if (!parsed) {
      outLines.push(rawLine)
      continue
    }
    const hit =
      (normSb && parsed.sandboxPath === normSb) ||
      (normPc && parsed.pcPath && normalizeSlashes(parsed.pcPath) === normPc)
    if (hit) {
      removed = true
      continue
    }
    outLines.push(rawLine)
  }

  const cleaned = outLines.join("\n").replace(/\n{3,}/g, "\n\n").trim()
  return { content: cleaned ? `${cleaned}\n` : "", removed }
}
