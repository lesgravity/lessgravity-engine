import { mkdtempSync, rmSync, writeFileSync } from "node:fs"
import { tmpdir } from "node:os"
import { basename, join } from "node:path"
import {
  applyFlexibleTextEdit,
  applyPatchHunksToText,
  extractFileOutlineOnDisk,
  parseMultiFilePatch,
  smartReadFileOnDisk,
  type FlexibleEditOptions,
  type SmartReadOptions,
} from "./file-tools-core.js"
import type { PcPermissionMode } from "./pc-bridge.js"
import { buildCompactUnifiedDiff, computeLineDiffStats } from "./sandbox.js"
import type { TerminalInfo, TerminalManager } from "./terminal-manager.js"

const MAX_REMOTE_FILE_BYTES = 4 * 1024 * 1024 // 4 MB raw binary/text limit over SSH channel
const WRITE_B64_CHUNK_CHARS = 32_768 // safe below POSIX MAX_CANON & shell arg limits

export function posixQuote(raw: string): string {
  return `'${String(raw).replace(/'/g, "'\\''")}'`
}

/** Expand leading `~/` on the remote shell cleanly without disabling quoting for spaces/special chars. */
export function remotePathExpr(rawPath: string): string {
  const trimmed = String(rawPath || "").trim()
  if (!trimmed || trimmed === ".") return "'.'"
  if (trimmed === "~") return '"$HOME"'
  if (trimmed.startsWith("~/")) {
    return `"$HOME/"${posixQuote(trimmed.slice(2))}`
  }
  return posixQuote(trimmed)
}

export interface SshExecContext {
  terminals: TerminalManager
  terminal: TerminalInfo
  sessionId: string
  projectId?: string | null
  userId: string
  actorUserId?: string
  isAdmin?: boolean
  permissionMode: PcPermissionMode
  signal?: AbortSignal
}

async function runRemote(
  ctx: SshExecContext,
  command: string,
  reason: string,
  waitMs = 30_000
): Promise<{ ok: boolean; exitCode: number | null; cwd: string; output: string; error?: string }> {
  return ctx.terminals.execSilentInTerminal({
    sessionId: ctx.sessionId,
    projectId: ctx.projectId,
    userId: ctx.userId,
    actorUserId: ctx.actorUserId,
    isAdmin: ctx.isAdmin,
    terminalId: ctx.terminal.id,
    command,
    waitMs,
    permissionMode: ctx.permissionMode,
    reason,
    signal: ctx.signal,
  })
}

function withTempFile<T>(filenameHint: string, bytes: Buffer, fn: (tmpPath: string) => T): T {
  const dir = mkdtempSync(join(tmpdir(), "lg-sshfs-"))
  const safeName = basename(filenameHint || "file").replace(/[^a-zA-Z0-9._-]/g, "_") || "file"
  const tmpFile = join(dir, safeName)
  try {
    writeFileSync(tmpFile, bytes)
    return fn(tmpFile)
  } finally {
    try {
      rmSync(dir, { recursive: true, force: true })
    } catch {
      // ignore
    }
  }
}

export async function sshReadRemoteBytes(
  ctx: SshExecContext,
  remotePath: string,
  maxBytes = MAX_REMOTE_FILE_BYTES
): Promise<{ ok: true; bytes: Buffer; resolvedPath: string } | { ok: false; error: string }> {
  const pExpr = remotePathExpr(remotePath)
  const beginTag = "__LG_B64_BEGIN__"
  const endTag = "__LG_B64_END__"
  const cmd = [
    `__p=${pExpr}`,
    `if [ ! -e "$__p" ]; then printf 'LG_ERR:NOT_FOUND\\n'; exit 2; fi`,
    `if [ -d "$__p" ]; then printf 'LG_ERR:IS_DIR\\n'; exit 3; fi`,
    `__sz=$(wc -c < "$__p" 2>/dev/null | tr -d ' \\t\\r\\n')`,
    `if [ -n "$__sz" ] && [ "$__sz" -gt ${maxBytes} ]; then printf 'LG_ERR:TOO_LARGE:%s\\n' "$__sz"; exit 4; fi`,
    `__rp=$(readlink -f "$__p" 2>/dev/null || printf '%s' "$__p")`,
    `printf 'LG_PATH:%s\\n${beginTag}\\n' "$__rp"`,
    `base64 < "$__p" | tr -d '\\r\\n'`,
    `printf '\\n${endTag}\\n'`,
  ].join("; ")

  const res = await runRemote(
    ctx,
    cmd,
    `SSH read '${remotePath}' on ${ctx.terminal.sshTarget || ctx.terminal.name}`,
    45_000
  )
  if (!res.ok) {
    return { ok: false, error: res.error || "Failed to read remote file over SSH" }
  }
  if (res.output.includes("LG_ERR:NOT_FOUND")) {
    return { ok: false, error: `File not found on SSH host (${ctx.terminal.sshTarget}): ${remotePath}` }
  }
  if (res.output.includes("LG_ERR:IS_DIR")) {
    return { ok: false, error: `Path is a directory on SSH host (${ctx.terminal.sshTarget}): ${remotePath}` }
  }
  const tooLarge = /LG_ERR:TOO_LARGE:(\d+)/.exec(res.output)
  if (tooLarge) {
    const mb = (Number(tooLarge[1]) / (1024 * 1024)).toFixed(2)
    return {
      ok: false,
      error: `Remote file '${remotePath}' is ${mb} MB (exceeds ${(maxBytes / (1024 * 1024)).toFixed(1)} MB SSH transfer limit). Use terminal_exec with head/tail/grep on this SSH terminal instead.`,
    }
  }
  const startIdx = res.output.indexOf(beginTag)
  const endIdx = res.output.indexOf(endTag, startIdx + beginTag.length)
  if (startIdx < 0 || endIdx < 0) {
    return {
      ok: false,
      error: `Failed to read '${remotePath}' on SSH host (exit ${res.exitCode}): ${res.output.trim().slice(0, 300)}`,
    }
  }
  const pathMatch = /LG_PATH:([^\r\n]+)/.exec(res.output.slice(0, startIdx))
  const resolvedPath = pathMatch ? pathMatch[1].trim() : remotePath
  const b64 = res.output
    .slice(startIdx + beginTag.length, endIdx)
    .replace(/\s+/g, "")
  return { ok: true, bytes: Buffer.from(b64, "base64"), resolvedPath }
}

export async function sshWriteRemoteBytes(
  ctx: SshExecContext,
  remotePath: string,
  bytes: Buffer
): Promise<{ ok: true; bytes: number; resolvedPath: string } | { ok: false; error: string }> {
  if (bytes.length > MAX_REMOTE_FILE_BYTES) {
    return {
      ok: false,
      error: `File size ${(bytes.length / (1024 * 1024)).toFixed(2)} MB exceeds ${(MAX_REMOTE_FILE_BYTES / (1024 * 1024)).toFixed(1)} MB SSH write limit.`,
    }
  }
  const pExpr = remotePathExpr(remotePath)
  const b64 = bytes.toString("base64")
  const chunks: string[] = []
  for (let i = 0; i < b64.length; i += WRITE_B64_CHUNK_CHARS) {
    chunks.push(b64.slice(i, i + WRITE_B64_CHUNK_CHARS))
  }

  // Create temp staging file on remote host & ensure parent directory exists
  const initCmd = [
    `__p=${pExpr}`,
    `__d=$(dirname -- "$__p")`,
    `mkdir -p -- "$__d"`,
    `__t="${'${__p}'}.lg_tmp.$$"`,
    `: > "$__t.b64"`,
    `printf 'LG_TMP:%s\\n' "$__t"`,
  ].join(" && ")
  const initRes = await runRemote(
    ctx,
    initCmd,
    `SSH write '${remotePath}' on ${ctx.terminal.sshTarget || ctx.terminal.name}`,
    30_000
  )
  if (!initRes.ok || initRes.exitCode !== 0) {
    return {
      ok: false,
      error: initRes.error || `Failed to initialize remote write for '${remotePath}': ${initRes.output.trim().slice(0, 300)}`,
    }
  }
  const tmpMatch = /LG_TMP:([^\r\n]+)/.exec(initRes.output)
  const tmpBase = tmpMatch ? tmpMatch[1].trim() : ""
  if (!tmpBase) {
    return { ok: false, error: `Failed to create remote staging file for '${remotePath}'` }
  }

  try {
    for (const chunk of chunks) {
      const appendRes = await runRemote(
        ctx,
        `printf '%s' ${posixQuote(chunk)} >> ${posixQuote(`${tmpBase}.b64`)}`,
        `SSH upload chunk for '${remotePath}'`,
        30_000
      )
      if (!appendRes.ok || appendRes.exitCode !== 0) {
        return {
          ok: false,
          error: appendRes.error || `Failed while uploading chunk to '${remotePath}'`,
        }
      }
    }

    // Decode atomically (preserving existing file mode if target already exists!)
    const finishCmd = [
      `__p=${pExpr}`,
      `__tb=${posixQuote(tmpBase)}`,
      `(base64 -d < "$__tb.b64" > "$__tb" 2>/dev/null || base64 -D < "$__tb.b64" > "$__tb" 2>/dev/null || python3 -c "import base64,sys; open(sys.argv[2],'wb').write(base64.b64decode(open(sys.argv[1],'rb').read()))" "$__tb.b64" "$__tb")`,
      `rm -f -- "$__tb.b64"`,
      `if [ -f "$__p" ]; then chmod --reference="$__p" "$__tb" 2>/dev/null || true; fi`,
      `mv -f -- "$__tb" "$__p"`,
      `__rp=$(readlink -f "$__p" 2>/dev/null || printf '%s' "$__p")`,
      `printf 'LG_WROTE:%s\\n' "$__rp"`,
    ].join(" && ")
    const finRes = await runRemote(
      ctx,
      finishCmd,
      `SSH finalize '${remotePath}' on ${ctx.terminal.sshTarget || ctx.terminal.name}`,
      30_000
    )
    if (!finRes.ok || finRes.exitCode !== 0) {
      return {
        ok: false,
        error: finRes.error || `Failed to decode/move '${remotePath}': ${finRes.output.trim().slice(0, 300)}`,
      }
    }
    const rpMatch = /LG_WROTE:([^\r\n]+)/.exec(finRes.output)
    return { ok: true, bytes: bytes.length, resolvedPath: rpMatch ? rpMatch[1].trim() : remotePath }
  } catch (err) {
    await runRemote(ctx, `rm -f -- ${posixQuote(tmpBase)} ${posixQuote(`${tmpBase}.b64`)}`, "Cleanup SSH temp").catch(() => {})
    return { ok: false, error: err instanceof Error ? err.message : String(err) }
  }
}

export async function sshListDir(
  ctx: SshExecContext,
  rawDir: string
): Promise<Record<string, unknown>> {
  const pExpr = remotePathExpr(rawDir || ".")
  const beginTag = "__LG_LS_BEGIN__"
  const endTag = "__LG_LS_END__"
  const pyScript = `
import os, sys, json
p = os.path.expanduser(sys.argv[1])
if not os.path.exists(p):
    print("LG_ERR:NOT_FOUND"); sys.exit(2)
if not os.path.isdir(p):
    print("LG_ERR:NOT_DIR"); sys.exit(3)
out = []
for entry in sorted(os.scandir(p), key=lambda e: (not e.is_dir(follow_symlinks=False), e.name.lower()))[:400]:
    try:
        st = entry.stat(follow_symlinks=False)
        kind = "dir" if entry.is_dir(follow_symlinks=False) else ("symlink" if entry.is_symlink() else "file")
        out.append({"name": entry.name, "path": os.path.join(p, entry.name), "type": kind, "size": 0 if kind == "dir" else st.st_size})
    except OSError:
        out.append({"name": entry.name, "path": os.path.join(p, entry.name), "type": "file", "size": 0})
print("${beginTag}")
print(json.dumps({"cwd": os.path.realpath(p), "entries": out}))
print("${endTag}")
`.trim()

  const cmd = [
    `__p=${pExpr}`,
    `if command -v python3 >/dev/null 2>&1; then python3 -c ${posixQuote(pyScript)} "$__p"; else`,
    `if [ ! -d "$__p" ]; then printf 'LG_ERR:NOT_FOUND\\n'; exit 2; fi;`,
    `printf '${beginTag}_RAW\\n'; ls -la -- "$__p" | head -n 400; printf '\\n${endTag}\\n'; fi`,
  ].join(" ")

  const res = await runRemote(
    ctx,
    cmd,
    `SSH list directory '${rawDir || "."}' on ${ctx.terminal.sshTarget || ctx.terminal.name}`
  )
  if (!res.ok) return { ok: false, target: "ssh", sshTarget: ctx.terminal.sshTarget, error: res.error }
  if (res.output.includes("LG_ERR:NOT_FOUND")) {
    return { ok: false, target: "ssh", sshTarget: ctx.terminal.sshTarget, error: `Directory not found on SSH host: ${rawDir || "."}` }
  }
  if (res.output.includes("LG_ERR:NOT_DIR")) {
    return { ok: false, target: "ssh", sshTarget: ctx.terminal.sshTarget, error: `Not a directory on SSH host: ${rawDir}` }
  }

  const sIdx = res.output.indexOf(beginTag)
  const eIdx = res.output.indexOf(endTag, sIdx + beginTag.length)
  if (sIdx >= 0 && eIdx > sIdx && !res.output.slice(sIdx, sIdx + beginTag.length + 4).includes("_RAW")) {
    try {
      const parsed = JSON.parse(res.output.slice(sIdx + beginTag.length, eIdx).trim()) as {
        cwd: string
        entries: Array<{ name: string; path: string; type: string; size: number }>
      }
      return {
        ok: true,
        target: "ssh",
        sshTarget: ctx.terminal.sshTarget,
        sshTerminalId: ctx.terminal.id,
        path: parsed.cwd,
        files: parsed.entries,
        entries: parsed.entries,
      }
    } catch {
      // fall through to raw listing
    }
  }
  const rawListing = sIdx >= 0 && eIdx > sIdx
    ? res.output.slice(sIdx + beginTag.length + 4, eIdx).trim()
    : res.output.trim()
  return {
    ok: true,
    target: "ssh",
    sshTarget: ctx.terminal.sshTarget,
    sshTerminalId: ctx.terminal.id,
    path: rawDir || res.cwd,
    listing: rawListing,
  }
}

export async function sshReadFile(
  ctx: SshExecContext,
  remotePath: string,
  readOpts: SmartReadOptions
): Promise<Record<string, unknown>> {
  const fetched = await sshReadRemoteBytes(ctx, remotePath)
  if (!fetched.ok) {
    return { ok: false, target: "ssh", sshTarget: ctx.terminal.sshTarget, sshTerminalId: ctx.terminal.id, error: fetched.error }
  }
  const readRes = withTempFile(remotePath, fetched.bytes, (tmpFile) =>
    smartReadFileOnDisk(tmpFile, fetched.resolvedPath, readOpts)
  )
  return {
    ok: true,
    target: "ssh",
    sshTarget: ctx.terminal.sshTarget,
    sshTerminalId: ctx.terminal.id,
    ...readRes,
  }
}

export async function sshReadFilesBatch(
  ctx: SshExecContext,
  specs: Array<{
    path: string
    startLine?: number
    endLine?: number
    headLines?: number
    tailLines?: number
    pattern?: string
    fixedStrings?: boolean
    caseInsensitive?: boolean
  }>,
  maxTotalChars = 24_000
): Promise<Record<string, unknown>> {
  const cappedSpecs = specs.slice(0, 8)
  const cap = Math.max(4_000, Math.min(36_000, maxTotalChars))
  let used = 0
  const results: Array<Record<string, unknown>> = []
  let truncated = false

  for (const s of cappedSpecs) {
    const remaining = cap - used
    if (remaining <= 200) {
      truncated = true
      break
    }
    const one = await sshReadFile(ctx, s.path, {
      startLine: s.startLine,
      endLine: s.endLine,
      headLines: s.headLines,
      tailLines: s.tailLines,
      pattern: s.pattern,
      fixedStrings: s.fixedStrings,
      caseInsensitive: s.caseInsensitive,
      maxChars: remaining,
      numbered: true,
    })
    const contentLen = typeof one.content === "string" ? one.content.length : 0
    used += contentLen
    results.push(one)
  }

  return {
    ok: true,
    target: "ssh",
    sshTarget: ctx.terminal.sshTarget,
    sshTerminalId: ctx.terminal.id,
    results,
    truncated,
  }
}

export async function sshFileOutline(
  ctx: SshExecContext,
  remotePath: string,
  opts: { query?: string; maxSymbols?: number }
): Promise<Record<string, unknown>> {
  const fetched = await sshReadRemoteBytes(ctx, remotePath)
  if (!fetched.ok) {
    return { ok: false, target: "ssh", sshTarget: ctx.terminal.sshTarget, sshTerminalId: ctx.terminal.id, error: fetched.error }
  }
  const outline = withTempFile(remotePath, fetched.bytes, (tmpFile) =>
    extractFileOutlineOnDisk(tmpFile, fetched.resolvedPath, opts)
  )
  return {
    ok: true,
    target: "ssh",
    sshTarget: ctx.terminal.sshTarget,
    sshTerminalId: ctx.terminal.id,
    ...outline,
  }
}

export async function sshWriteFile(
  ctx: SshExecContext,
  remotePath: string,
  content: string
): Promise<Record<string, unknown>> {
  const prevRes = await sshReadRemoteBytes(ctx, remotePath, 1024 * 1024).catch(() => ({ ok: false as const, error: "" }))
  const prevText = prevRes.ok ? prevRes.bytes.toString("utf8") : ""
  const buf = Buffer.from(content, "utf8")
  const wrote = await sshWriteRemoteBytes(ctx, remotePath, buf)
  if (!wrote.ok) {
    return { ok: false, target: "ssh", sshTarget: ctx.terminal.sshTarget, sshTerminalId: ctx.terminal.id, error: wrote.error }
  }
  const stats = computeLineDiffStats(prevText, content)
  const diff = prevRes.ok ? buildCompactUnifiedDiff(wrote.resolvedPath, prevText, content) : undefined
  return {
    ok: true,
    target: "ssh",
    sshTarget: ctx.terminal.sshTarget,
    sshTerminalId: ctx.terminal.id,
    path: wrote.resolvedPath,
    bytes: wrote.bytes,
    addedLines: stats.addedLines,
    removedLines: stats.removedLines,
    ...(diff ? { diff } : {}),
  }
}

export async function sshEditFile(
  ctx: SshExecContext,
  remotePath: string,
  opts: FlexibleEditOptions
): Promise<Record<string, unknown>> {
  const fetched = await sshReadRemoteBytes(ctx, remotePath)
  if (!fetched.ok) {
    return { ok: false, target: "ssh", sshTarget: ctx.terminal.sshTarget, sshTerminalId: ctx.terminal.id, error: fetched.error }
  }
  const original = fetched.bytes.toString("utf8")
  const { updated, replaced } = applyFlexibleTextEdit(original, fetched.resolvedPath, opts)
  const wrote = await sshWriteRemoteBytes(ctx, remotePath, Buffer.from(updated, "utf8"))
  if (!wrote.ok) {
    return { ok: false, target: "ssh", sshTarget: ctx.terminal.sshTarget, sshTerminalId: ctx.terminal.id, error: wrote.error }
  }
  const stats = computeLineDiffStats(original, updated)
  const diff = buildCompactUnifiedDiff(wrote.resolvedPath, original, updated)
  return {
    ok: true,
    target: "ssh",
    sshTarget: ctx.terminal.sshTarget,
    sshTerminalId: ctx.terminal.id,
    path: wrote.resolvedPath,
    replaced,
    addedLines: stats.addedLines,
    removedLines: stats.removedLines,
    diff,
  }
}

export async function sshApplyPatch(
  ctx: SshExecContext,
  params: { path?: string; edits?: FlexibleEditOptions[]; patch?: string }
): Promise<Record<string, unknown>> {
  if (typeof params.patch === "string" && params.patch.trim()) {
    const ops = parseMultiFilePatch(params.patch)
    const files: Array<Record<string, unknown>> = []
    let totalAdded = 0
    let totalRemoved = 0
    for (const op of ops) {
      if (op.kind === "delete") {
        const delRes = await sshDeleteFile(ctx, op.path, false)
        if (!delRes.ok) return delRes
        files.push({ path: op.path, action: "deleted" })
      } else if (op.kind === "add") {
        const content = op.content || ""
        const w = await sshWriteFile(ctx, op.path, content)
        if (!w.ok) return w
        totalAdded += Number(w.addedLines || 0)
        files.push({ path: op.path, action: "added", addedLines: w.addedLines })
      } else {
        const fetched = await sshReadRemoteBytes(ctx, op.path)
        if (!fetched.ok) {
          return { ok: false, target: "ssh", sshTarget: ctx.terminal.sshTarget, error: fetched.error }
        }
        const orig = fetched.bytes.toString("utf8")
        const updated = op.hunks && op.hunks.length > 0 ? applyPatchHunksToText(orig, op.path, op.hunks) : orig
        const destPath = op.moveTo || op.path
        const wrote = await sshWriteRemoteBytes(ctx, destPath, Buffer.from(updated, "utf8"))
        if (!wrote.ok) {
          return { ok: false, target: "ssh", sshTarget: ctx.terminal.sshTarget, error: wrote.error }
        }
        if (op.moveTo && op.moveTo !== op.path) {
          await sshDeleteFile(ctx, op.path, false)
        }
        const stats = computeLineDiffStats(orig, updated)
        totalAdded += stats.addedLines
        totalRemoved += stats.removedLines
        files.push({
          path: destPath,
          action: op.moveTo ? "moved" : "updated",
          addedLines: stats.addedLines,
          removedLines: stats.removedLines,
          diff: buildCompactUnifiedDiff(destPath, orig, updated),
        })
      }
    }
    return {
      ok: true,
      target: "ssh",
      sshTarget: ctx.terminal.sshTarget,
      sshTerminalId: ctx.terminal.id,
      files,
      addedLines: totalAdded,
      removedLines: totalRemoved,
    }
  }

  const remotePath = String(params.path || "").trim()
  if (!remotePath) {
    return { ok: false, target: "ssh", sshTarget: ctx.terminal.sshTarget, error: "path or patch is required" }
  }
  const edits = Array.isArray(params.edits) ? params.edits : []
  if (edits.length === 0) {
    return { ok: false, target: "ssh", sshTarget: ctx.terminal.sshTarget, error: "edits array must not be empty" }
  }
  const fetched = await sshReadRemoteBytes(ctx, remotePath)
  if (!fetched.ok) {
    return { ok: false, target: "ssh", sshTarget: ctx.terminal.sshTarget, sshTerminalId: ctx.terminal.id, error: fetched.error }
  }
  const original = fetched.bytes.toString("utf8")
  let current = original
  let totalReplaced = 0
  for (let i = 0; i < edits.length; i++) {
    try {
      const r = applyFlexibleTextEdit(current, fetched.resolvedPath, edits[i])
      current = r.updated
      totalReplaced += r.replaced
    } catch (err) {
      return {
        ok: false,
        target: "ssh",
        sshTarget: ctx.terminal.sshTarget,
        sshTerminalId: ctx.terminal.id,
        error: `Patch edit #${i + 1} failed on SSH host (file unchanged): ${err instanceof Error ? err.message : String(err)}`,
      }
    }
  }
  const wrote = await sshWriteRemoteBytes(ctx, remotePath, Buffer.from(current, "utf8"))
  if (!wrote.ok) {
    return { ok: false, target: "ssh", sshTarget: ctx.terminal.sshTarget, sshTerminalId: ctx.terminal.id, error: wrote.error }
  }
  const stats = computeLineDiffStats(original, current)
  const diff = buildCompactUnifiedDiff(wrote.resolvedPath, original, current)
  return {
    ok: true,
    target: "ssh",
    sshTarget: ctx.terminal.sshTarget,
    sshTerminalId: ctx.terminal.id,
    path: wrote.resolvedPath,
    appliedEdits: edits.length,
    replaced: totalReplaced,
    addedLines: stats.addedLines,
    removedLines: stats.removedLines,
    diff,
  }
}

export async function sshDeleteFile(
  ctx: SshExecContext,
  remotePath: string,
  allowRecursive: boolean
): Promise<Record<string, unknown>> {
  const clean = String(remotePath || "").trim()
  if (!clean || clean === "/" || clean === "." || clean === ".." || clean === "~") {
    return { ok: false, target: "ssh", sshTarget: ctx.terminal.sshTarget, error: `Refusing to delete unsafe path: "${clean}"` }
  }
  const pExpr = remotePathExpr(clean)
  const cmd = allowRecursive
    ? `__p=${pExpr}; if [ ! -e "$__p" ] && [ ! -L "$__p" ]; then printf 'LG_ERR:NOT_FOUND\\n'; exit 2; fi; rm -rf -- "$__p"`
    : `__p=${pExpr}; if [ ! -e "$__p" ] && [ ! -L "$__p" ]; then printf 'LG_ERR:NOT_FOUND\\n'; exit 2; fi; if [ -d "$__p" ]; then printf 'LG_ERR:IS_DIR\\n'; exit 3; fi; rm -f -- "$__p"`
  const res = await runRemote(
    ctx,
    cmd,
    `SSH delete '${clean}' on ${ctx.terminal.sshTarget || ctx.terminal.name}`
  )
  if (!res.ok) return { ok: false, target: "ssh", sshTarget: ctx.terminal.sshTarget, error: res.error }
  if (res.output.includes("LG_ERR:NOT_FOUND")) {
    return { ok: false, target: "ssh", sshTarget: ctx.terminal.sshTarget, error: `Path not found on SSH host: ${clean}` }
  }
  if (res.output.includes("LG_ERR:IS_DIR")) {
    return { ok: false, target: "ssh", sshTarget: ctx.terminal.sshTarget, error: `Path is a directory (use sandbox_delete_file with ssh_terminal_id for recursive delete): ${clean}` }
  }
  if (res.exitCode !== 0) {
    return { ok: false, target: "ssh", sshTarget: ctx.terminal.sshTarget, error: `Delete failed: ${res.output.trim().slice(0, 300)}` }
  }
  return { ok: true, target: "ssh", sshTarget: ctx.terminal.sshTarget, sshTerminalId: ctx.terminal.id, deleted: clean }
}

export async function sshGrep(
  ctx: SshExecContext,
  params: {
    pattern: string
    path?: string
    glob?: string
    excludeGlob?: string
    caseInsensitive?: boolean
    fixedStrings?: boolean
    contextLines?: number
    outputMode?: "content" | "files" | "count"
    maxResults?: number
    offset?: number
  }
): Promise<Record<string, unknown>> {
  const pattern = String(params.pattern || "")
  if (!pattern) return { ok: false, target: "ssh", sshTarget: ctx.terminal.sshTarget, error: "pattern is required" }
  const mode = params.outputMode === "files" || params.outputMode === "count" ? params.outputMode : "content"
  const maxResults = Math.max(1, Math.min(300, Number(params.maxResults || 120)))
  const offset = Math.max(0, Number(params.offset || 0))
  const ctxLines = Math.max(0, Math.min(5, Number(params.contextLines || 0)))
  const pExpr = remotePathExpr(params.path || ".")

  const rgFlags: string[] = ["--no-heading", "--color=never"]
  const grepFlags: string[] = ["-rn", "--color=never", "--exclude-dir=.git", "--exclude-dir=node_modules"]
  if (params.caseInsensitive) {
    rgFlags.push("-i")
    grepFlags.push("-i")
  }
  if (params.fixedStrings) {
    rgFlags.push("-F")
    grepFlags.push("-F")
  } else {
    grepFlags.push("-E")
  }
  if (mode === "files") {
    rgFlags.push("-l")
    grepFlags.push("-l")
  } else if (mode === "count") {
    rgFlags.push("-c")
    grepFlags.push("-c")
  } else {
    rgFlags.push("-n")
    if (ctxLines > 0) {
      rgFlags.push(`-C`, String(ctxLines))
      grepFlags.push(`-C`, String(ctxLines))
    }
  }
  if (params.glob) {
    rgFlags.push("-g", posixQuote(params.glob))
    grepFlags.push(`--include=${posixQuote(params.glob)}`)
  }
  if (params.excludeGlob) {
    rgFlags.push("-g", posixQuote(`!${params.excludeGlob}`))
    grepFlags.push(`--exclude=${posixQuote(params.excludeGlob)}`)
  }

  const patQ = posixQuote(pattern)
  const startLine = offset + 1
  const endLine = offset + maxResults + 1
  const cmd = `if command -v rg >/dev/null 2>&1; then rg ${rgFlags.join(" ")} -- ${patQ} ${pExpr} 2>/dev/null; else grep ${grepFlags.join(" ")} -- ${patQ} ${pExpr} 2>/dev/null; fi | sed -n '${startLine},${endLine}p'`

  const res = await runRemote(
    ctx,
    cmd,
    `SSH grep '${pattern.slice(0, 60)}' on ${ctx.terminal.sshTarget || ctx.terminal.name}`,
    35_000
  )
  if (!res.ok) return { ok: false, target: "ssh", sshTarget: ctx.terminal.sshTarget, error: res.error }

  const rawLines = res.output
    .split(/\r?\n/)
    .map((l) => l.trimEnd())
    .filter(Boolean)
  const truncated = rawLines.length > maxResults
  const sliced = truncated ? rawLines.slice(0, maxResults) : rawLines

  if (mode === "files") {
    return {
      ok: true,
      target: "ssh",
      sshTarget: ctx.terminal.sshTarget,
      sshTerminalId: ctx.terminal.id,
      outputMode: "files",
      files: sliced,
      truncated,
    }
  }
  if (mode === "count") {
    return {
      ok: true,
      target: "ssh",
      sshTarget: ctx.terminal.sshTarget,
      sshTerminalId: ctx.terminal.id,
      outputMode: "count",
      counts: sliced,
      truncated,
    }
  }
  const matches = sliced.map((line) => {
    const m = /^([^:]+):(\d+):(.*)$/.exec(line)
    if (m) return { path: m[1], line: Number(m[2]), text: m[3].slice(0, 320) }
    return { path: "", line: 0, text: line.slice(0, 320) }
  })
  return {
    ok: true,
    target: "ssh",
    sshTarget: ctx.terminal.sshTarget,
    sshTerminalId: ctx.terminal.id,
    outputMode: "content",
    matches,
    truncated,
  }
}

export async function sshGlob(
  ctx: SshExecContext,
  params: { pattern: string; path?: string; maxResults?: number }
): Promise<Record<string, unknown>> {
  const pattern = String(params.pattern || "*").trim()
  const maxResults = Math.max(1, Math.min(500, Number(params.maxResults || 150)))
  const pExpr = remotePathExpr(params.path || ".")
  const pyScript = `
import os, sys, glob, json
root = os.path.expanduser(sys.argv[1])
pat = sys.argv[2]
limit = int(sys.argv[3])
full_pat = pat if os.path.isabs(pat) else os.path.join(root, pat)
hits = []
for p in glob.glob(full_pat, recursive=True):
    if '/.git/' in p or '/node_modules/' in p: continue
    try:
        mt = os.path.getmtime(p)
    except OSError:
        mt = 0
    hits.append((mt, p))
hits.sort(key=lambda x: -x[0])
print("__LG_GLOB_BEGIN__")
print(json.dumps([h[1] for h in hits[:limit]]))
print("__LG_GLOB_END__")
`.trim()

  const findName = pattern.includes("/") ? basename(pattern) : pattern
  const cmd = `if command -v python3 >/dev/null 2>&1; then python3 -c ${posixQuote(pyScript)} ${pExpr} ${posixQuote(pattern)} ${maxResults}; else printf '__LG_GLOB_RAW__\\n'; find ${pExpr} -maxdepth 6 -not -path '*/.git/*' -not -path '*/node_modules/*' -name ${posixQuote(findName)} 2>/dev/null | head -n ${maxResults}; printf '\\n__LG_GLOB_END__\\n'; fi`
  const res = await runRemote(
    ctx,
    cmd,
    `SSH glob '${pattern}' on ${ctx.terminal.sshTarget || ctx.terminal.name}`,
    30_000
  )
  if (!res.ok) return { ok: false, target: "ssh", sshTarget: ctx.terminal.sshTarget, error: res.error }

  const bIdx = res.output.indexOf("__LG_GLOB_BEGIN__")
  const eIdx = res.output.indexOf("__LG_GLOB_END__")
  if (bIdx >= 0 && eIdx > bIdx) {
    try {
      const files = JSON.parse(res.output.slice(bIdx + "__LG_GLOB_BEGIN__".length, eIdx).trim()) as string[]
      return {
        ok: true,
        target: "ssh",
        sshTarget: ctx.terminal.sshTarget,
        sshTerminalId: ctx.terminal.id,
        files,
      }
    } catch {
      // fall through
    }
  }
  const rIdx = res.output.indexOf("__LG_GLOB_RAW__")
  const rawBody = rIdx >= 0 && eIdx > rIdx ? res.output.slice(rIdx + "__LG_GLOB_RAW__".length, eIdx) : res.output
  const files = rawBody
    .split(/\r?\n/)
    .map((s) => s.trim())
    .filter(Boolean)
    .slice(0, maxResults)
  return {
    ok: true,
    target: "ssh",
    sshTarget: ctx.terminal.sshTarget,
    sshTerminalId: ctx.terminal.id,
    files,
  }
}

export async function sshGitCommand(
  ctx: SshExecContext,
  kind: "status" | "diff" | "log",
  params: { repoPath?: string; path?: string; staged?: boolean; limit?: number }
): Promise<Record<string, unknown>> {
  const repoExpr = remotePathExpr(params.repoPath || ".")
  const fileArg = params.path ? ` -- ${posixQuote(params.path)}` : ""
  let gitCmd = ""
  if (kind === "status") {
    gitCmd = `git -C ${repoExpr} status --porcelain=v1 -b`
  } else if (kind === "diff") {
    const stagedFlag = params.staged ? " --cached" : ""
    gitCmd = `git -C ${repoExpr} diff${stagedFlag} --stat${fileArg} && echo "---" && git -C ${repoExpr} diff${stagedFlag}${fileArg} | head -c 24000`
  } else {
    const limit = Math.max(1, Math.min(50, Number(params.limit || 15)))
    gitCmd = `git -C ${repoExpr} log -n ${limit} --pretty=format:'%h | %ad | %an | %s' --date=short${fileArg}`
  }

  const res = await runRemote(
    ctx,
    gitCmd,
    `SSH git ${kind} on ${ctx.terminal.sshTarget || ctx.terminal.name}`,
    30_000
  )
  if (!res.ok) return { ok: false, target: "ssh", sshTarget: ctx.terminal.sshTarget, error: res.error }
  return {
    ok: res.exitCode === 0,
    target: "ssh",
    sshTarget: ctx.terminal.sshTarget,
    sshTerminalId: ctx.terminal.id,
    exitCode: res.exitCode,
    output: res.output.trim(),
  }
}
