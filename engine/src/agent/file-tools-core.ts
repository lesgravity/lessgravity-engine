import { closeSync, openSync, readFileSync, readSync, statSync } from "node:fs"
import { extname } from "node:path"
import { StringDecoder } from "node:string_decoder"

export const MAX_SMART_READ_BYTES = 64 * 1024 * 1024 // 64 MB streaming support!
const DIRECT_READ_THRESHOLD_BYTES = 4 * 1024 * 1024 // <= 4 MB read directly, > 4 MB stream in chunks

export interface SmartReadRange {
  startLine: number
  endLine: number
}

export interface SmartReadOptions {
  startLine?: number
  endLine?: number
  headLines?: number
  tailLines?: number
  ranges?: SmartReadRange[]
  pattern?: string
  caseInsensitive?: boolean
  fixedStrings?: boolean
  contextLines?: number
  maxMatches?: number
  colStart?: number
  colEnd?: number
  maxLineChars?: number
  maxChars?: number
  numbered?: boolean
}

export interface SmartReadResult {
  path: string
  content: string
  size: number
  mode: "range" | "ranges" | "head" | "tail" | "pattern" | "binary" | "media"
  totalLines?: number
  startLine?: number
  endLine?: number
  matchCount?: number
  truncated?: boolean
  hasMore?: boolean
  isBinary?: boolean
  minifiedHint?: string
  /** Populated for workspace image/PDF reads (<= 5 MB) so multimodal models can view them natively. */
  media?: { mimeType: string; dataUrl: string }
  /** Populated ONLY for small non-truncated plain reads when requested (for PC followg caching). */
  rawContent?: string
}

const MULTIMODAL_EXT_MIME: Record<string, string> = {
  ".png": "image/png",
  ".jpg": "image/jpeg",
  ".jpeg": "image/jpeg",
  ".webp": "image/webp",
  ".gif": "image/gif",
  ".pdf": "application/pdf",
  ".mp3": "audio/mpeg",
  ".wav": "audio/wav",
  ".m4a": "audio/mp4",
  ".aac": "audio/aac",
  ".ogg": "audio/ogg",
  ".flac": "audio/flac",
  ".opus": "audio/opus",
  ".mp4": "video/mp4",
  ".mov": "video/quicktime",
  ".webm": "video/webm",
  ".m4v": "video/mp4",
  ".mpeg": "video/mpeg",
  ".mpg": "video/mpeg",
}
const MAX_MULTIMODAL_READ_BYTES = 16 * 1024 * 1024

export interface OutlineSymbol {
  line: number
  kind: string
  name: string
  signature?: string
}

export interface FileOutlineResult {
  path: string
  language: string
  size: number
  totalLines: number
  minified: boolean
  symbols: OutlineSymbol[]
  truncated: boolean
  hint?: string
}

export interface FlexibleEditOptions {
  oldText?: string
  newText: string
  replaceAll?: boolean
  startLine?: number
  endLine?: number
  insertAtLine?: number
  insertAfter?: string
  insertBefore?: string
  regex?: boolean
  caseInsensitive?: boolean
}

export function compileSearchRegex(
  pattern: string,
  opts?: { fixedStrings?: boolean; caseInsensitive?: boolean; global?: boolean }
): RegExp {
  const flags = `${opts?.global ? "g" : ""}${opts?.caseInsensitive ? "i" : ""}`
  const escapeLiteral = (s: string) => s.replace(/[.*+?^${}()|[\]\\]/g, "\\$&")
  if (opts?.fixedStrings) {
    return new RegExp(escapeLiteral(pattern), flags)
  }
  try {
    return new RegExp(pattern, flags)
  } catch {
    return new RegExp(escapeLiteral(pattern), flags)
  }
}

/**
 * Centers a readable snippet around a regex/literal match inside a long or minified line
 * instead of truncating from column 0 (which hides matches inside JS bundles/logs).
 */
export function extractMatchWindow(
  line: string,
  matchIndex: number,
  matchLen: number,
  maxLineChars = 280
): string {
  const limit = Math.max(80, Math.min(2000, maxLineChars))
  if (line.length <= limit) return line
  const half = Math.max(40, Math.floor((limit - Math.min(matchLen, Math.floor(limit / 2))) / 2))
  const start = Math.max(0, matchIndex - half)
  const end = Math.min(line.length, Math.max(matchIndex + Math.max(1, matchLen) + half, start + limit))
  const prefix = start > 0 ? "…" : ""
  const suffix = end < line.length ? "…" : ""
  return `${prefix}${line.slice(start, end)}${suffix}  [col ${start + 1}..${end} / len ${line.length}]`
}

/**
 * Clamps a single line (or slices by 1-based column bounds) so minified bundles never burn 15k tokens in 1 line.
 */
export function clampSingleLine(
  line: string,
  maxLineChars = 500,
  colStart?: number,
  colEnd?: number
): string {
  if (colStart !== undefined || colEnd !== undefined) {
    const start0 = Math.max(0, Math.floor((colStart || 1) - 1))
    const maxSpan = Math.max(100, Math.min(8000, maxLineChars || 2000))
    const end0 =
      colEnd !== undefined
        ? Math.min(line.length, Math.max(start0, Math.floor(colEnd)))
        : Math.min(line.length, start0 + maxSpan)
    const sliced = line.slice(start0, Math.min(end0, start0 + maxSpan))
    const prefix = start0 > 0 ? "…" : ""
    const suffix = end0 < line.length ? "…" : ""
    return `${prefix}${sliced}${suffix}  [col ${start0 + 1}..${start0 + sliced.length} / len ${line.length}]`
  }
  const limit = Math.max(80, Math.min(4000, maxLineChars))
  if (line.length <= limit) return line
  const omitted = line.length - limit
  return `${line.slice(0, limit)}… [+${omitted} chars; use pattern or col_start/col_end]`
}

function isFileBinaryHead(fullPath: string, size: number): boolean {
  if (size <= 0) return false
  const fd = openSync(fullPath, "r")
  try {
    const probeLen = Math.min(4096, size)
    const buf = Buffer.allocUnsafe(probeLen)
    const n = readSync(fd, buf, 0, probeLen, 0)
    for (let i = 0; i < n; i++) {
      if (buf[i] === 0) return true
    }
    return false
  } finally {
    closeSync(fd)
  }
}

/**
 * Streams a file up to 64 MB chunk-by-chunk, invoking `onLine(line, lineNo)` (1-based).
 * Stops early if `onLine` returns `false`. Never allocates the entire huge file in memory!
 */
function streamLinesSync(
  fullPath: string,
  fileSize: number,
  onLine: (line: string, lineNo: number) => boolean | void
): { linesRead: number; reachedEof: boolean } {
  const CHUNK_SIZE = 256 * 1024
  const fd = openSync(fullPath, "r")
  const buf = Buffer.allocUnsafe(CHUNK_SIZE)
  const decoder = new StringDecoder("utf8")
  let offset = 0
  let carry = ""
  let lineNo = 0
  let stopped = false

  try {
    while (offset < fileSize) {
      const toRead = Math.min(CHUNK_SIZE, fileSize - offset)
      const bytesRead = readSync(fd, buf, 0, toRead, offset)
      if (bytesRead <= 0) break
      offset += bytesRead

      const decoded = decoder.write(buf.subarray(0, bytesRead))
      const text = carry + decoded
      let start = 0
      while (true) {
        const nl = text.indexOf("\n", start)
        if (nl < 0) break
        let line = text.slice(start, nl)
        if (line.endsWith("\r")) line = line.slice(0, -1)
        lineNo++
        if (onLine(line, lineNo) === false) {
          stopped = true
          break
        }
        start = nl + 1
      }
      if (stopped) break
      carry = text.slice(start)
      // Safety guard against multi-megabyte single-line minified files in streaming mode:
      // keep carry intact up to 32 MB, which handles minified bundles cleanly.
      if (carry.length > 32 * 1024 * 1024) {
        lineNo++
        if (onLine(carry, lineNo) === false) {
          stopped = true
          break
        }
        carry = ""
      }
    }
    if (!stopped) {
      carry += decoder.end()
    }
    if (!stopped && (carry.length > 0 || lineNo === 0)) {
      let last = carry
      if (last.endsWith("\r")) last = last.slice(0, -1)
      lineNo++
      onLine(last, lineNo)
    }
  } finally {
    closeSync(fd)
  }

  return { linesRead: lineNo, reachedEof: !stopped && offset >= fileSize }
}

/**
 * Fast backward tail reader for huge files (> 4 MB) — reads from EOF backwards without loading the file!
 */
function readTailLinesLargeFile(
  fullPath: string,
  fileSize: number,
  tailCount: number,
  maxLineChars: number,
  maxChars: number
): { content: string; linesReturned: number; truncated: boolean } {
  const CHUNK_SIZE = 128 * 1024
  const MAX_SCAN_BYTES = Math.min(fileSize, 4 * 1024 * 1024)
  const fd = openSync(fullPath, "r")
  const chunks: Buffer[] = []
  let scanned = 0
  let newlineCount = 0

  try {
    let pos = fileSize
    while (pos > 0 && scanned < MAX_SCAN_BYTES && newlineCount <= tailCount + 1) {
      const readLen = Math.min(CHUNK_SIZE, pos, MAX_SCAN_BYTES - scanned)
      pos -= readLen
      const b = Buffer.allocUnsafe(readLen)
      const n = readSync(fd, b, 0, readLen, pos)
      if (n <= 0) break
      const slice = n === readLen ? b : b.subarray(0, n)
      chunks.unshift(slice)
      scanned += n
      for (let i = 0; i < n; i++) {
        if (slice[i] === 10) newlineCount++
      }
    }
  } finally {
    closeSync(fd)
  }

  const combined = Buffer.concat(chunks).toString("utf8")
  const rawLines = combined.split(/\r?\n/)
  // Drop possible partial first line when we didn't reach BOF
  if (scanned < fileSize && rawLines.length > 1) rawLines.shift()
  const slice = rawLines.slice(-tailCount)
  const out: string[] = []
  let chars = 0
  for (let i = 0; i < slice.length; i++) {
    const rendered = clampSingleLine(slice[i], maxLineChars)
    if (chars + rendered.length + 1 > maxChars && out.length > 0) break
    out.push(rendered)
    chars += rendered.length + 1
  }
  return {
    content: out.join("\n"),
    linesReturned: out.length,
    truncated: scanned < fileSize || out.length < slice.length,
  }
}

/**
 * Unified, token-efficient file reader supporting up to 64 MB files, in-file regex/literal search
 * (with match-centered windowing on minified lines!), multi-range reads, head/tail, and column slices.
 */
export function detectImageMimeFromBuffer(buf: Buffer, fallbackMime: string): string {
  if (buf.length >= 12) {
    if (
      buf[0] === 0x52 &&
      buf[1] === 0x49 &&
      buf[2] === 0x46 &&
      buf[3] === 0x46 &&
      buf[8] === 0x57 &&
      buf[9] === 0x45 &&
      buf[10] === 0x42 &&
      buf[11] === 0x50
    ) {
      return "image/webp"
    }
    if (buf[0] === 0x89 && buf[1] === 0x50 && buf[2] === 0x4e && buf[3] === 0x47) {
      return "image/png"
    }
    if (buf[0] === 0xff && buf[1] === 0xd8 && buf[2] === 0xff) {
      return "image/jpeg"
    }
    if (buf[0] === 0x47 && buf[1] === 0x49 && buf[2] === 0x46 && buf[3] === 0x38) {
      return "image/gif"
    }
    if (buf[0] === 0x42 && buf[1] === 0x4d) {
      return "image/bmp"
    }
  }
  return fallbackMime
}

export function smartReadFileOnDisk(
  fullPath: string,
  displayPath: string,
  opts?: SmartReadOptions & { includeRawIfSmall?: boolean }
): SmartReadResult {
  const st = statSync(fullPath)
  if (st.isDirectory()) {
    throw new Error(`Path is a directory: ${displayPath}`)
  }
  if (st.size > MAX_SMART_READ_BYTES) {
    throw new Error(
      `File too large (${st.size} bytes, limit ${Math.round(MAX_SMART_READ_BYTES / (1024 * 1024))}MB). Use terminal_exec with rg/strings/head/tail for larger binaries.`
    )
  }

  const extLower = extname(fullPath).toLowerCase()
  const rawMediaMime = MULTIMODAL_EXT_MIME[extLower]
  if (rawMediaMime && !opts?.pattern && opts?.startLine === undefined && opts?.tailLines === undefined && opts?.headLines === undefined) {
    if (st.size <= MAX_MULTIMODAL_READ_BYTES) {
      const rawBuf = readFileSync(fullPath)
      const mediaMime = rawMediaMime.startsWith("image/")
        ? detectImageMimeFromBuffer(rawBuf, rawMediaMime)
        : rawMediaMime
      const b64 = rawBuf.toString("base64")
      const mediaKind = mediaMime.startsWith("video/")
        ? "Video"
        : mediaMime.startsWith("audio/")
          ? "Audio"
          : "Visual media"
      return {
        path: displayPath,
        mode: "media",
        size: st.size,
        isBinary: true,
        content: `[${mediaKind} loaded natively for multimodal LLM inspection: ${displayPath} (${mediaMime}, ${Math.round(st.size / 1024)} KB)]`,
        media: { mimeType: mediaMime, dataUrl: `data:${mediaMime};base64,${b64}` },
        truncated: false,
        hasMore: false,
      }
    }
    return {
      path: displayPath,
      mode: "binary",
      size: st.size,
      isBinary: true,
      content: `[Media file ${displayPath} (${rawMediaMime}) is ${(st.size / (1024 * 1024)).toFixed(1)} MB, exceeding the ${Math.round(MAX_MULTIMODAL_READ_BYTES / (1024 * 1024))} MB inline multimodal limit.]`,
      truncated: false,
      hasMore: false,
    }
  }

  if (isFileBinaryHead(fullPath, st.size)) {
    return {
      path: displayPath,
      mode: "binary",
      size: st.size,
      isBinary: true,
      content: `[Binary file: ${displayPath}, ${st.size} bytes. Use terminal_exec with 'strings', 'file', 'xxd', or 'hexdump' to inspect binary contents.]`,
      truncated: false,
      hasMore: false,
    }
  }

  const numbered = opts?.numbered !== false
  const maxChars = Math.max(2_000, Math.min(36_000, Number(opts?.maxChars || 24_000)))
  const maxLineChars = Math.max(80, Math.min(4_000, Number(opts?.maxLineChars || (opts?.colStart !== undefined ? 2_000 : 500))))
  const pattern = typeof opts?.pattern === "string" ? opts.pattern.trim() : ""

  // MODE 1: In-file pattern/regex search (works on files up to 64 MB, including minified JS bundles!)
  if (pattern) {
    const maxMatches = Math.max(1, Math.min(100, Number(opts?.maxMatches || 30)))
    const ctxLines = Math.max(0, Math.min(5, Number(opts?.contextLines ?? 1)))
    const singleLineRe = compileSearchRegex(pattern, {
      fixedStrings: Boolean(opts?.fixedStrings),
      caseInsensitive: Boolean(opts?.caseInsensitive),
      global: false,
    })
    const globalRe = compileSearchRegex(pattern, {
      fixedStrings: Boolean(opts?.fixedStrings),
      caseInsensitive: Boolean(opts?.caseInsensitive),
      global: true,
    })

    const outBlocks: string[] = []
    let chars = 0
    let matchCount = 0
    let truncated = false

    const handleLineMatches = (
      linesArr: string[] | null,
      lineText: string,
      lineNo: number,
      ringBefore: Array<{ lineNo: number; text: string }>
    ): boolean => {
      if (!singleLineRe.test(lineText)) return true
      // Minified / very long line: extract multiple match-centered windows along the line!
      if (lineText.length > maxLineChars) {
        globalRe.lastIndex = 0
        let m: RegExpExecArray | null
        let hitsOnLine = 0
        while ((m = globalRe.exec(lineText)) !== null) {
          if (m[0].length === 0) {
            globalRe.lastIndex++
            continue
          }
          const snippet = `${lineNo}: ${extractMatchWindow(lineText, m.index, m[0].length, Math.min(maxLineChars, 380))}`
          if (chars + snippet.length + 2 > maxChars && outBlocks.length > 0) {
            truncated = true
            return false
          }
          outBlocks.push(snippet)
          chars += snippet.length + 2
          matchCount++
          hitsOnLine++
          if (matchCount >= maxMatches) {
            truncated = true
            return false
          }
          // Skip ahead slightly past this window to avoid overlapping duplicate snippets
          const nextMinIdx = m.index + Math.max(m[0].length, 80)
          if (globalRe.lastIndex < nextMinIdx) globalRe.lastIndex = nextMinIdx
          if (hitsOnLine >= maxMatches) break
        }
        return true
      }

      const blockLines: string[] = []
      if (ctxLines > 0) {
        if (linesArr) {
          const from = Math.max(0, lineNo - 1 - ctxLines)
          const to = Math.min(linesArr.length - 1, lineNo - 1 + ctxLines)
          for (let j = from; j <= to; j++) {
            const marker = j + 1 === lineNo ? ":" : "-"
            blockLines.push(`${j + 1}${marker} ${clampSingleLine(linesArr[j], maxLineChars)}`)
          }
        } else {
          for (const prev of ringBefore) {
            blockLines.push(`${prev.lineNo}- ${clampSingleLine(prev.text, maxLineChars)}`)
          }
          blockLines.push(`${lineNo}: ${clampSingleLine(lineText, maxLineChars)}`)
        }
      } else {
        blockLines.push(`${lineNo}: ${clampSingleLine(lineText, maxLineChars)}`)
      }
      const block = blockLines.join("\n")
      if (chars + block.length + 4 > maxChars && outBlocks.length > 0) {
        truncated = true
        return false
      }
      outBlocks.push(block)
      chars += block.length + 4
      matchCount++
      if (matchCount >= maxMatches) {
        truncated = true
        return false
      }
      return true
    }

    let totalLines = 0
    if (st.size <= DIRECT_READ_THRESHOLD_BYTES) {
      const raw = readFileSync(fullPath, "utf8")
      const allLines = raw.split(/\r?\n/)
      totalLines = allLines.length
      for (let i = 0; i < allLines.length; i++) {
        if (!handleLineMatches(allLines, allLines[i], i + 1, [])) break
      }
    } else {
      const ringBefore: Array<{ lineNo: number; text: string }> = []
      const res = streamLinesSync(fullPath, st.size, (line, lineNo) => {
        totalLines = lineNo
        const keepGoing = handleLineMatches(null, line, lineNo, ringBefore)
        if (ctxLines > 0) {
          ringBefore.push({ lineNo, text: line.slice(0, 600) })
          if (ringBefore.length > ctxLines) ringBefore.shift()
        }
        return keepGoing
      })
      if (!res.reachedEof) truncated = true
    }

    return {
      path: displayPath,
      mode: "pattern",
      size: st.size,
      totalLines: st.size <= DIRECT_READ_THRESHOLD_BYTES ? totalLines : undefined,
      matchCount,
      truncated,
      hasMore: truncated,
      content:
        outBlocks.length > 0
          ? outBlocks.join("\n---\n")
          : `[No matches for ${opts?.fixedStrings ? "text" : "pattern"} "${pattern}" in ${displayPath}]`,
    }
  }

  // MODE 2: Tail read (fast EOF backward scan for > 4 MB files!)
  if (typeof opts?.tailLines === "number" && opts.tailLines > 0) {
    const tailCount = Math.max(1, Math.min(400, Math.floor(opts.tailLines)))
    if (st.size > DIRECT_READ_THRESHOLD_BYTES) {
      const res = readTailLinesLargeFile(fullPath, st.size, tailCount, maxLineChars, maxChars)
      return {
        path: displayPath,
        mode: "tail",
        size: st.size,
        content: res.content,
        truncated: res.truncated,
        hasMore: res.truncated,
      }
    }
    const raw = readFileSync(fullPath, "utf8")
    const allLines = raw.split(/\r?\n/)
    const totalLines = allLines.length
    const startLine = Math.max(1, totalLines - tailCount + 1)
    const outLines: string[] = []
    let chars = 0
    let actualEnd = startLine - 1
    for (let i = startLine - 1; i < totalLines; i++) {
      const lineNo = i + 1
      const rendered = numbered
        ? `${lineNo}: ${clampSingleLine(allLines[i], maxLineChars, opts?.colStart, opts?.colEnd)}`
        : clampSingleLine(allLines[i], maxLineChars, opts?.colStart, opts?.colEnd)
      if (chars + rendered.length + 1 > maxChars && outLines.length > 0) break
      outLines.push(rendered)
      chars += rendered.length + 1
      actualEnd = lineNo
    }
    return {
      path: displayPath,
      mode: "tail",
      size: st.size,
      totalLines,
      startLine,
      endLine: Math.max(startLine, actualEnd),
      truncated: startLine > 1 || actualEnd < totalLines,
      hasMore: startLine > 1,
      content: outLines.join("\n"),
    }
  }

  // MODE 3: Multi-range read (`ranges: [{ startLine, endLine }, ...]`)
  if (Array.isArray(opts?.ranges) && opts.ranges.length > 0) {
    const normalizedRanges = opts.ranges
      .slice(0, 10)
      .map((r) => ({
        startLine: Math.max(1, Math.floor(Number(r.startLine || 1))),
        endLine: Math.max(1, Math.floor(Number(r.endLine || r.startLine || 1))),
      }))
      .map((r) => ({ startLine: r.startLine, endLine: Math.min(r.startLine + 249, Math.max(r.startLine, r.endLine)) }))
      .sort((a, b) => a.startLine - b.startLine)

    const sections: string[] = []
    let chars = 0
    let truncated = false
    let totalLines = 0

    if (st.size <= DIRECT_READ_THRESHOLD_BYTES) {
      const raw = readFileSync(fullPath, "utf8")
      const allLines = raw.split(/\r?\n/)
      totalLines = allLines.length
      for (const range of normalizedRanges) {
        const s = Math.min(totalLines, range.startLine)
        const e = Math.min(totalLines, range.endLine)
        const buf: string[] = [`=== lines ${s}..${e} ===`]
        for (let lineNo = s; lineNo <= e; lineNo++) {
          const lineStr = numbered
            ? `${lineNo}: ${clampSingleLine(allLines[lineNo - 1], maxLineChars, opts?.colStart, opts?.colEnd)}`
            : clampSingleLine(allLines[lineNo - 1], maxLineChars, opts?.colStart, opts?.colEnd)
          if (chars + lineStr.length + 1 > maxChars && sections.length + buf.length > 1) {
            truncated = true
            break
          }
          buf.push(lineStr)
          chars += lineStr.length + 1
        }
        sections.push(buf.join("\n"))
        if (truncated) break
      }
    } else {
      const maxRequestedLine = normalizedRanges[normalizedRanges.length - 1].endLine
      const byRange = normalizedRanges.map(() => [] as string[])
      streamLinesSync(fullPath, st.size, (line, lineNo) => {
        totalLines = lineNo
        if (lineNo > maxRequestedLine) return false
        for (let rIdx = 0; rIdx < normalizedRanges.length; rIdx++) {
          const r = normalizedRanges[rIdx]
          if (lineNo >= r.startLine && lineNo <= r.endLine) {
            const lineStr = numbered
              ? `${lineNo}: ${clampSingleLine(line, maxLineChars, opts?.colStart, opts?.colEnd)}`
              : clampSingleLine(line, maxLineChars, opts?.colStart, opts?.colEnd)
            if (chars + lineStr.length + 1 > maxChars) {
              truncated = true
              return false
            }
            byRange[rIdx].push(lineStr)
            chars += lineStr.length + 1
          }
        }
        return true
      })
      for (let rIdx = 0; rIdx < normalizedRanges.length; rIdx++) {
        if (byRange[rIdx].length > 0) {
          const r = normalizedRanges[rIdx]
          sections.push(`=== lines ${r.startLine}..${r.endLine} ===\n${byRange[rIdx].join("\n")}`)
        }
      }
    }

    return {
      path: displayPath,
      mode: "ranges",
      size: st.size,
      totalLines: st.size <= DIRECT_READ_THRESHOLD_BYTES ? totalLines : undefined,
      truncated,
      hasMore: truncated,
      content: sections.join("\n\n"),
    }
  }

  // MODE 4 & 5: Head / Line-Range read (supports streaming on huge > 4 MB files!)
  const isHead = typeof opts?.headLines === "number" && opts.headLines > 0
  const startLine = isHead ? 1 : Math.max(1, Math.floor(Number(opts?.startLine || 1)))
  const requestedEnd = isHead
    ? Math.max(1, Math.min(1500, Math.floor(opts!.headLines!)))
    : opts?.endLine !== undefined
      ? Math.max(startLine, Math.floor(Number(opts.endLine)))
      : startLine + 599
  const cappedEnd = Math.min(requestedEnd, startLine + 1499)

  if (st.size > DIRECT_READ_THRESHOLD_BYTES) {
    const outLines: string[] = []
    let chars = 0
    let actualEnd = startLine - 1
    let sawLongLine = false
    const res = streamLinesSync(fullPath, st.size, (line, lineNo) => {
      if (lineNo < startLine) return true
      if (lineNo > cappedEnd) return false
      if (line.length > 2000) sawLongLine = true
      const rendered = numbered
        ? `${lineNo}: ${clampSingleLine(line, maxLineChars, opts?.colStart, opts?.colEnd)}`
        : clampSingleLine(line, maxLineChars, opts?.colStart, opts?.colEnd)
      if (chars + rendered.length + 1 > maxChars && outLines.length > 0) return false
      outLines.push(rendered)
      chars += rendered.length + 1
      actualEnd = lineNo
      return true
    })
    const hasMore = !res.reachedEof
    return {
      path: displayPath,
      mode: isHead ? "head" : "range",
      size: st.size,
      startLine,
      endLine: Math.max(startLine, actualEnd),
      truncated: startLine > 1 || hasMore,
      hasMore,
      ...(sawLongLine
        ? {
            minifiedHint:
              "Large file with very long lines detected. Pass `pattern` (with optional `fixed_strings`/`case_insensitive`) to search directly inside this file with match-centered snippets, or `col_start`/`col_end` to slice a specific line.",
          }
        : {}),
      content: outLines.join("\n"),
    }
  }

  const raw = readFileSync(fullPath, "utf8")
  const allLines = raw.split(/\r?\n/)
  const totalLines = allLines.length
  const safeStart = Math.max(1, Math.min(totalLines, startLine))
  const safeEnd = Math.min(totalLines, cappedEnd)
  const outLines: string[] = []
  let chars = 0
  let actualEnd = safeStart - 1
  let sawLongLine = false

  for (let i = safeStart - 1; i < safeEnd; i++) {
    const lineNo = i + 1
    const rawLine = allLines[i]
    if (rawLine.length > 2000) sawLongLine = true
    const rendered = numbered
      ? `${lineNo}: ${clampSingleLine(rawLine, maxLineChars, opts?.colStart, opts?.colEnd)}`
      : clampSingleLine(rawLine, maxLineChars, opts?.colStart, opts?.colEnd)
    if (chars + rendered.length + 1 > maxChars && outLines.length > 0) break
    outLines.push(rendered)
    chars += rendered.length + 1
    actualEnd = lineNo
  }

  const hasMore = actualEnd < totalLines
  const truncated = safeStart > 1 || hasMore || sawLongLine
  return {
    path: displayPath,
    mode: isHead ? "head" : "range",
    size: st.size,
    totalLines,
    startLine: safeStart,
    endLine: Math.max(safeStart, actualEnd),
    truncated,
    hasMore,
    ...(sawLongLine
      ? {
          minifiedHint:
            "Long/minified lines were clamped to save tokens. Use `pattern` to search inside this file with match-centered snippets, or `col_start`/`col_end` to inspect specific columns.",
        }
      : {}),
    content: outLines.join("\n"),
    ...(opts?.includeRawIfSmall && !truncated && st.size <= 512 * 1024 ? { rawContent: raw } : {}),
  }
}

/**
 * Zero-dependency structural code outline extractor (like Cline `list_code_definition_names` /
 * Antigravity `view_file_outline`). Lets the agent map classes, functions, methods, headings,
 * and JSON/YAML sections in ~5% of the tokens of reading the full file!
 */
export function extractFileOutlineOnDisk(
  fullPath: string,
  displayPath: string,
  opts?: { query?: string; maxSymbols?: number }
): FileOutlineResult {
  const st = statSync(fullPath)
  if (st.isDirectory()) {
    throw new Error(`Path is a directory: ${displayPath}`)
  }
  const ext = extname(displayPath).toLowerCase()
  const maxSymbols = Math.max(10, Math.min(400, Number(opts?.maxSymbols || 150)))
  const queryRe = opts?.query?.trim()
    ? compileSearchRegex(opts.query.trim(), { caseInsensitive: true })
    : null

  if (isFileBinaryHead(fullPath, st.size)) {
    return {
      path: displayPath,
      language: "binary",
      size: st.size,
      totalLines: 0,
      minified: false,
      symbols: [],
      truncated: false,
      hint: "Binary file — outline not applicable.",
    }
  }

  // Cap outline scan to first 4 MB (minified bundles > 4 MB get quick minified diagnostics)
  const scanSize = Math.min(st.size, 4 * 1024 * 1024)
  const fd = openSync(fullPath, "r")
  let text = ""
  try {
    const buf = Buffer.allocUnsafe(scanSize)
    const n = readSync(fd, buf, 0, scanSize, 0)
    text = buf.toString("utf8", 0, n)
  } finally {
    closeSync(fd)
  }

  const lines = text.split(/\r?\n/)
  const totalLines = lines.length
  const avgLineLen = text.length / Math.max(1, totalLines)
  const minified = avgLineLen > 500 || (totalLines <= 5 && text.length > 4000)

  const lang =
    ext === ".ts" || ext === ".tsx" || ext === ".mts" || ext === ".cts"
      ? "typescript"
      : ext === ".js" || ext === ".jsx" || ext === ".mjs" || ext === ".cjs"
        ? "javascript"
        : ext === ".py"
          ? "python"
          : ext === ".go"
            ? "go"
            : ext === ".rs"
              ? "rust"
              : ext === ".java" || ext === ".kt" || ext === ".kts" || ext === ".swift" || ext === ".cs"
                ? "jvm_swift_cs"
                : ext === ".c" || ext === ".h" || ext === ".cpp" || ext === ".hpp" || ext === ".cc"
                  ? "c_cpp"
                  : ext === ".md" || ext === ".mdx"
                    ? "markdown"
                    : ext === ".json"
                      ? "json"
                      : ext === ".yml" || ext === ".yaml" || ext === ".toml"
                        ? "yaml_toml"
                        : ext === ".css" || ext === ".scss" || ext === ".less"
                          ? "css"
                          : "generic"

  if (minified) {
    // Extract top-signal hints (exported names, URLs, class declarations) from minified bundles!
    const hints: OutlineSymbol[] = []
    const seen = new Set<string>()
    const addHint = (kind: string, name: string) => {
      const clean = name.trim().slice(0, 100)
      if (!clean || seen.has(`${kind}:${clean}`) || hints.length >= Math.min(maxSymbols, 60)) return
      if (queryRe && !queryRe.test(clean)) return
      seen.add(`${kind}:${clean}`)
      hints.push({ line: 1, kind, name: clean })
    }
    const urlRe = /https?:\/\/[a-zA-Z0-9._-]+(?::\d+)?(?:\/[a-zA-Z0-9._~:/?#@!$&'()*+,;=%-]*)?/g
    let m: RegExpExecArray | null
    while ((m = urlRe.exec(text)) !== null && hints.length < 25) addHint("url", m[0])
    const classRe = /\bclass\s+([A-Za-z_$][A-Za-z0-9_$]{2,40})\b/g
    while ((m = classRe.exec(text)) !== null && hints.length < 45) addHint("class", m[1])
    const fnRe = /\bfunction\s+([A-Za-z_$][A-Za-z0-9_$]{3,40})\s*\(/g
    while ((m = fnRe.exec(text)) !== null && hints.length < 60) addHint("function", m[1])

    return {
      path: displayPath,
      language: lang,
      size: st.size,
      totalLines,
      minified: true,
      symbols: hints,
      truncated: st.size > scanSize || hints.length >= 60,
      hint: `Minified file (avg ${Math.round(avgLineLen)} chars/line). Use read_file(path, pattern="...") for fast match-centered search inside this file without token bloat.`,
    }
  }

  const symbols: OutlineSymbol[] = []
  let truncated = st.size > scanSize

  const pushSym = (line: number, kind: string, name: string, signature?: string) => {
    const cleanName = name.trim()
    if (!cleanName) return
    if (queryRe && !queryRe.test(cleanName) && !(signature && queryRe.test(signature))) return
    if (symbols.length >= maxSymbols) {
      truncated = true
      return
    }
    symbols.push({
      line,
      kind,
      name: cleanName,
      ...(signature ? { signature: signature.trim().slice(0, 120) } : {}),
    })
  }

  const CONTROL_KEYWORDS = new Set([
    "if",
    "else",
    "for",
    "while",
    "switch",
    "catch",
    "try",
    "finally",
    "return",
    "new",
    "throw",
    "await",
    "case",
    "default",
  ])

  for (let i = 0; i < lines.length; i++) {
    const raw = lines[i]
    const trimmed = raw.trim()
    if (!trimmed || trimmed.startsWith("//") || trimmed.startsWith("*") || trimmed.startsWith("/*")) continue
    const lineNo = i + 1

    if (lang === "markdown") {
      const m = /^(#{1,4})\s+(.+)$/.exec(trimmed)
      if (m) pushSym(lineNo, `h${m[1].length}`, m[2])
      continue
    }

    if (lang === "json") {
      // Top-level and 2nd-level JSON keys (indent <= 4 spaces)
      const m = /^(\s{0,4})"([^"\\]{1,80})"\s*:\s*(.*)$/.exec(raw)
      if (m) {
        const depth = m[1].length <= 2 ? "key" : "subkey"
        const valPreview = m[3].trim().slice(0, 48)
        pushSym(lineNo, depth, m[2], valPreview)
      }
      continue
    }

    if (lang === "yaml_toml") {
      const sec = /^\[([^\]]+)\]$/.exec(trimmed)
      if (sec) {
        pushSym(lineNo, "section", sec[1])
        continue
      }
      const kv = /^([a-zA-Z0-9_.-]{1,64})\s*:/.exec(raw)
      if (kv) pushSym(lineNo, "key", kv[1])
      continue
    }

    if (lang === "css") {
      if (trimmed.startsWith("@media") || trimmed.startsWith("@keyframes") || trimmed.startsWith("@layer")) {
        pushSym(lineNo, "at-rule", trimmed.replace(/\{.*$/, "").trim())
      } else if (/^[.#a-zA-Z][\w\s.,:#>~+[\]="*-]{0,90}\{$/.test(trimmed)) {
        pushSym(lineNo, "selector", trimmed.slice(0, -1).trim())
      }
      continue
    }

    if (lang === "python") {
      const mClass = /^(\s*)class\s+([A-Za-z_][A-Za-z0-9_]*)([^:]*):/.exec(raw)
      if (mClass) {
        pushSym(lineNo, "class", mClass[2], mClass[3].trim())
        continue
      }
      const mDef = /^(\s*)(async\s+)?def\s+([A-Za-z_][A-Za-z0-9_]*)\s*(\([^)]*\))?/.exec(raw)
      if (mDef) {
        const kind = mDef[1].length > 0 ? "method" : "function"
        pushSym(lineNo, kind, mDef[3], `${mDef[2] ? "async " : ""}${mDef[4] || ""}`)
      }
      continue
    }

    if (lang === "go") {
      const mType = /^type\s+([A-Za-z_][A-Za-z0-9_]*)\s+(struct|interface)\b/.exec(trimmed)
      if (mType) {
        pushSym(lineNo, mType[2], mType[1])
        continue
      }
      const mFunc = /^func\s+(\([^)]+\)\s*)?([A-Za-z_][A-Za-z0-9_]*)\s*(\([^)]*\))?/.exec(trimmed)
      if (mFunc) {
        pushSym(lineNo, mFunc[1] ? "method" : "function", mFunc[2], `${mFunc[1] || ""}${mFunc[3] || ""}`)
      }
      continue
    }

    if (lang === "rust") {
      const mItem = /^(?:pub(?:\([^)]*\))?\s+)?(?:async\s+)?(fn|struct|enum|trait|impl|mod|type)\s+([A-Za-z_][A-Za-z0-9_:<>]*)/.exec(trimmed)
      if (mItem) pushSym(lineNo, mItem[1], mItem[2], trimmed.replace(/\{.*$/, "").trim())
      continue
    }

    if (lang === "typescript" || lang === "javascript") {
      const mDecl =
        /^(?:export\s+(?:default\s+)?)?(?:declare\s+)?(?:abstract\s+)?(class|interface|type|enum|namespace)\s+([A-Za-z_$][A-Za-z0-9_$]*)/.exec(
          trimmed
        )
      if (mDecl) {
        pushSym(lineNo, mDecl[1], mDecl[2], trimmed.replace(/\{.*$/, "").trim())
        continue
      }
      const mFn =
        /^(?:export\s+(?:default\s+)?)?(?:async\s+)?function\s*\*?\s+([A-Za-z_$][A-Za-z0-9_$]*)\s*(\([^)]*\))?/.exec(
          trimmed
        )
      if (mFn) {
        pushSym(lineNo, "function", mFn[1], mFn[2] || "")
        continue
      }
      const mConstFn =
        /^(?:export\s+)?const\s+([A-Za-z_$][A-Za-z0-9_$]*)\s*(?::[^=]+)?=\s*(?:async\s+)?(?:\([^)]*\)|[A-Za-z_$][A-Za-z0-9_$]*)\s*=>/.exec(
          trimmed
        )
      if (mConstFn) {
        pushSym(lineNo, "const_fn", mConstFn[1])
        continue
      }
      const mExportConst = /^export\s+(?:const|let|var)\s+([A-Za-z_$][A-Za-z0-9_$]*)\b/.exec(trimmed)
      if (mExportConst) {
        pushSym(lineNo, "export", mExportConst[1])
        continue
      }
      // Class methods (indented 2..4 spaces)
      const mMethod =
        /^\s{2,4}(?:(?:public|private|protected|static|readonly|override|abstract|async|get|set)\s+)*\*?([A-Za-z_$][A-Za-z0-9_$]*)\s*(?:<[^>]+>)?\s*\(([^)]*)\)\s*(?::[^{;]+)?\{/.exec(
          raw
        )
      if (mMethod && !CONTROL_KEYWORDS.has(mMethod[1])) {
        pushSym(lineNo, "method", mMethod[1], `(${mMethod[2].trim().slice(0, 70)})`)
      }
      continue
    }

    // Java / Kotlin / Swift / C# / C / C++ / generic fallback
    const mType =
      /^(?:(?:public|private|protected|internal|final|abstract|open|sealed|static|export)\s+)*(class|interface|struct|enum|protocol|extension|object|record)\s+([A-Za-z_][A-Za-z0-9_]*)/.exec(
        trimmed
      )
    if (mType) {
      pushSym(lineNo, mType[1], mType[2])
      continue
    }
    const mGenFn =
      /^(?:(?:public|private|protected|internal|static|async|override|virtual|inline|suspend|func|fun|def|fn)\s+)+([A-Za-z_][A-Za-z0-9_]*)\s*\(([^)]*)\)/.exec(
        trimmed
      )
    if (mGenFn && !CONTROL_KEYWORDS.has(mGenFn[1])) {
      pushSym(lineNo, "function", mGenFn[1], `(${mGenFn[2].trim().slice(0, 70)})`)
    }
  }

  return {
    path: displayPath,
    language: lang,
    size: st.size,
    totalLines,
    minified: false,
    symbols,
    truncated,
  }
}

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
 * Applies a flexible surgical edit:
 *  - Line-range replacement (`startLine` + `endLine`)
 *  - Line insertion (`insertAtLine`)
 *  - Anchor insertion (`insertAfter` / `insertBefore`)
 *  - Regex replacement (`regex: true`)
 *  - Classic exact / CRLF / unique line-trimmed `oldText` -> `newText`
 */
export function applyFlexibleTextEdit(
  source: string,
  relPath: string,
  opts: FlexibleEditOptions
): { updated: string; replaced: number } {
  const hasCrlf = source.includes("\r\n")
  const eol = hasCrlf ? "\r\n" : "\n"
  const normSource = source.replace(/\r\n/g, "\n")
  const normNew = String(opts.newText ?? "").replace(/\r\n/g, "\n")

  // 1. Line-range replacement: replace 1-based inclusive [startLine..endLine] with newText
  if (typeof opts.startLine === "number" && typeof opts.endLine === "number") {
    const lines = normSource.split("\n")
    const s = Math.floor(opts.startLine)
    const e = Math.floor(opts.endLine)
    if (s < 1 || e < s || s > lines.length) {
      throw new Error(
        `Invalid line range ${s}..${e} for ${relPath} (file has ${lines.length} lines).`
      )
    }
    const clampedEnd = Math.min(lines.length, e)
    const replacementLines = normNew === "" ? [] : normNew.split("\n")
    const nextLines = [...lines.slice(0, s - 1), ...replacementLines, ...lines.slice(clampedEnd)]
    return { updated: nextLines.join(eol), replaced: 1 }
  }

  // 2. Insert at 1-based line number (inserts BEFORE line N; if N > totalLines, appends to EOF)
  if (typeof opts.insertAtLine === "number") {
    const lines = normSource.split("\n")
    const pos = Math.max(1, Math.min(lines.length + 1, Math.floor(opts.insertAtLine)))
    const insertLines = normNew.split("\n")
    const nextLines = [...lines.slice(0, pos - 1), ...insertLines, ...lines.slice(pos - 1)]
    return { updated: nextLines.join(eol), replaced: 1 }
  }

  // 3. Insert after / before a unique anchor snippet
  if (opts.insertAfter || opts.insertBefore) {
    const isAfter = Boolean(opts.insertAfter)
    const anchor = String(isAfter ? opts.insertAfter : opts.insertBefore).replace(/\r\n/g, "\n")
    if (!anchor) throw new Error(`Anchor must be non-empty for ${relPath}`)
    if (!normSource.includes(anchor)) {
      // Unique line-trimmed fallback for anchor indentation mismatch
      const srcLines = normSource.split("\n")
      const anchorLines = anchor.split("\n")
      const trimmedAnchor = anchorLines.map((l) => l.trim())
      if (trimmedAnchor.some((l) => l.length > 0)) {
        const matches: number[] = []
        for (let i = 0; i <= srcLines.length - anchorLines.length; i++) {
          let ok = true
          for (let j = 0; j < anchorLines.length; j++) {
            if (srcLines[i + j].trim() !== trimmedAnchor[j]) {
              ok = false
              break
            }
          }
          if (ok) matches.push(i)
        }
        if (matches.length === 1) {
          const idx = matches[0]
          const matchedBlock = srcLines.slice(idx, idx + anchorLines.length).join("\n")
          const inserted = normNew.replace(/^\n/, "")
          const nextLines = isAfter
            ? [...srcLines.slice(0, idx + anchorLines.length), ...inserted.split("\n"), ...srcLines.slice(idx + anchorLines.length)]
            : [...srcLines.slice(0, idx), ...normNew.replace(/\n$/, "").split("\n"), ...srcLines.slice(idx)]
          if (matchedBlock.length > 0) {
            return { updated: nextLines.join(eol), replaced: 1 }
          }
        }
      }
      throw new Error(`Anchor snippet not found in ${relPath}. Re-read the target lines first.`)
    }
    const lineNos = findOccurrenceLines(normSource, anchor)
    if (lineNos.length > 1 && !opts.replaceAll) {
      throw new Error(
        `Ambiguous anchor in ${relPath}: found ${lineNos.length} occurrences (lines ${lineNos.slice(0, 8).join(", ")}). Include more surrounding lines.`
      )
    }
    const replacement = isAfter ? `${anchor}${normNew}` : `${normNew}${anchor}`
    const updatedNorm = opts.replaceAll
      ? normSource.split(anchor).join(replacement)
      : normSource.replace(anchor, () => replacement)
    return {
      updated: hasCrlf ? updatedNorm.replace(/\n/g, "\r\n") : updatedNorm,
      replaced: opts.replaceAll ? lineNos.length : 1,
    }
  }

  const oldText = String(opts.oldText ?? "")
  if (!oldText) {
    throw new Error(
      `old_text must be non-empty for ${relPath} (or provide start_line+end_line, insert_at_line, insert_after, or insert_before).`
    )
  }

  // 4. Regex replacement
  if (opts.regex) {
    let re: RegExp
    try {
      re = new RegExp(oldText, `${opts.replaceAll ? "g" : ""}${opts.caseInsensitive ? "i" : ""}m`)
    } catch (err) {
      throw new Error(`Invalid regex pattern for ${relPath}: ${err instanceof Error ? err.message : String(err)}`)
    }
    const probeRe = new RegExp(oldText, `g${opts.caseInsensitive ? "i" : ""}m`)
    const matches = Array.from(normSource.matchAll(probeRe))
    if (matches.length === 0) {
      throw new Error(`Regex pattern matched 0 occurrences in ${relPath}.`)
    }
    if (matches.length > 1 && !opts.replaceAll) {
      throw new Error(
        `Ambiguous regex in ${relPath}: matched ${matches.length} occurrences. Narrow the pattern or pass replace_all: true.`
      )
    }
    const usesCaptureBackref = /\$[1-9]/.test(normNew) && /\((?!\?)/.test(oldText)
    const updatedNorm = usesCaptureBackref
      ? normSource.replace(re, normNew)
      : normSource.replace(re, () => normNew)
    return {
      updated: hasCrlf ? updatedNorm.replace(/\n/g, "\r\n") : updatedNorm,
      replaced: opts.replaceAll ? matches.length : 1,
    }
  }

  // 5. Exact -> CRLF-normalized -> unique line-trimmed fallback
  if (source.includes(oldText)) {
    const lineNos = findOccurrenceLines(source, oldText)
    if (lineNos.length > 1 && !opts.replaceAll) {
      throw new Error(
        `Ambiguous edit in ${relPath}: found ${lineNos.length} occurrences of old_text (lines ${lineNos.slice(0, 8).join(", ")}${lineNos.length > 8 ? ", ..." : ""}). Include more surrounding lines or pass replace_all: true.`
      )
    }
    const updated = opts.replaceAll ? source.split(oldText).join(opts.newText) : source.replace(oldText, () => opts.newText)
    return { updated, replaced: opts.replaceAll ? lineNos.length : 1 }
  }

  const normOld = oldText.replace(/\r\n/g, "\n")
  if (normSource.includes(normOld)) {
    const lineNos = findOccurrenceLines(normSource, normOld)
    if (lineNos.length > 1 && !opts.replaceAll) {
      throw new Error(
        `Ambiguous edit in ${relPath}: found ${lineNos.length} occurrences of old_text (lines ${lineNos.slice(0, 8).join(", ")}). Include more surrounding lines or pass replace_all: true.`
      )
    }
    const replacedNorm = opts.replaceAll
      ? normSource.split(normOld).join(normNew)
      : normSource.replace(normOld, () => normNew)
    return {
      updated: hasCrlf ? replacedNorm.replace(/\n/g, "\r\n") : replacedNorm,
      replaced: opts.replaceAll ? lineNos.length : 1,
    }
  }

  const srcLines = normSource.split("\n")
  const oldLines = normOld.split("\n")
  const reindentBlock = (matchedSrcLines: string[], targetOldLines: string[], replacementLines: string[]): string[] => {
    // Detect base indentation shift between first non-empty line in `matchedSrcLines` vs `targetOldLines`
    // so trimmed-whitespace fallback preserves the file's real indentation (OpenCode-style!).
    const firstIdx = targetOldLines.findIndex((l) => l.trim().length > 0)
    if (firstIdx < 0) return replacementLines
    const srcIndent = /^([ \t]*)/.exec(matchedSrcLines[firstIdx] || "")?.[1] || ""
    const oldIndent = /^([ \t]*)/.exec(targetOldLines[firstIdx] || "")?.[1] || ""
    if (srcIndent === oldIndent) return replacementLines
    return replacementLines.map((line) => {
      if (!line.trim()) return ""
      if (oldIndent && line.startsWith(oldIndent)) {
        return `${srcIndent}${line.slice(oldIndent.length)}`
      }
      const lineIndent = /^([ \t]*)/.exec(line)?.[1] || ""
      if (!oldIndent && !lineIndent) return `${srcIndent}${line}`
      return line
    })
  }

  const trimmedOld = oldLines.map((l) => l.trim())
  const allowTrimmed =
    oldLines.length >= 2 || (oldLines.length === 1 && trimmedOld[0].length >= 6)
  if (allowTrimmed) {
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
      const matchedSlice = srcLines.slice(startIdx, startIdx + oldLines.length)
      const adjustedNew = reindentBlock(matchedSlice, oldLines, normNew.split("\n"))
      const nextLines = [...srcLines.slice(0, startIdx), ...adjustedNew, ...srcLines.slice(startIdx + oldLines.length)]
      return { updated: nextLines.join(eol), replaced: 1 }
    }
    if (matches.length > 1 && !opts.replaceAll) {
      throw new Error(
        `Ambiguous edit in ${relPath}: found ${matches.length} whitespace-trimmed matches at lines ${matches.map((m) => m + 1).join(", ")}. Provide exact indentation or more surrounding context.`
      )
    }

    // Strategy 6: Multi-space normalized fallback (handles minor internal whitespace drift uniquely)
    const collapseWs = (s: string) => s.trim().replace(/\s+/g, " ")
    const collapsedOld = oldLines.map(collapseWs)
    if (collapsedOld.some((l) => l.length > 0)) {
      const wsMatches: number[] = []
      for (let i = 0; i <= srcLines.length - oldLines.length; i++) {
        let ok = true
        for (let j = 0; j < oldLines.length; j++) {
          if (collapseWs(srcLines[i + j]) !== collapsedOld[j]) {
            ok = false
            break
          }
        }
        if (ok) wsMatches.push(i)
      }
      if (wsMatches.length === 1) {
        const startIdx = wsMatches[0]
        const matchedSlice = srcLines.slice(startIdx, startIdx + oldLines.length)
        const adjustedNew = reindentBlock(matchedSlice, oldLines, normNew.split("\n"))
        const nextLines = [...srcLines.slice(0, startIdx), ...adjustedNew, ...srcLines.slice(startIdx + oldLines.length)]
        return { updated: nextLines.join(eol), replaced: 1 }
      }
    }
  }

  throw new Error(`Target snippet not found in ${relPath}. Re-read the relevant line range first to verify exact text.`)
}

export interface MultiFilePatchOp {
  kind: "add" | "update" | "delete"
  path: string
  moveTo?: string
  content?: string
  hunks?: Array<{ oldLines: string[]; newLines: string[]; header?: string }>
}

/**
 * Parses a Codex-style `*** Begin Patch` multi-file patch supporting atomic
 * Add File / Update File (+ optional Move to) / Delete File across multiple files in 1 call.
 */
export function parseMultiFilePatch(rawPatch: string): MultiFilePatchOp[] {
  const lines = String(rawPatch || "").replace(/\r\n/g, "\n").split("\n")
  const ops: MultiFilePatchOp[] = []
  let i = 0
  while (i < lines.length && lines[i].trim() !== "*** Begin Patch") i++
  if (i >= lines.length) {
    throw new Error("Invalid multi-file patch: missing '*** Begin Patch' header")
  }
  i++

  while (i < lines.length) {
    const line = lines[i]
    if (line.trim() === "*** End Patch") break
    if (!line.trim()) {
      i++
      continue
    }

    if (line.startsWith("*** Add File:")) {
      const path = line.slice("*** Add File:".length).trim()
      if (!path) throw new Error("Empty path in '*** Add File:'")
      i++
      const bodyLines: string[] = []
      while (i < lines.length && !lines[i].startsWith("*** ")) {
        const l = lines[i]
        bodyLines.push(l.startsWith("+") ? l.slice(1) : l)
        i++
      }
      ops.push({ kind: "add", path, content: bodyLines.join("\n") })
      continue
    }

    if (line.startsWith("*** Delete File:")) {
      const path = line.slice("*** Delete File:".length).trim()
      if (!path) throw new Error("Empty path in '*** Delete File:'")
      ops.push({ kind: "delete", path })
      i++
      continue
    }

    if (line.startsWith("*** Update File:")) {
      const path = line.slice("*** Update File:".length).trim()
      if (!path) throw new Error("Empty path in '*** Update File:'")
      i++
      let moveTo: string | undefined
      if (i < lines.length && lines[i].startsWith("*** Move to:")) {
        moveTo = lines[i].slice("*** Move to:".length).trim() || undefined
        i++
      }
      const hunks: Array<{ oldLines: string[]; newLines: string[]; header?: string }> = []
      let curOld: string[] = []
      let curNew: string[] = []
      let curHeader: string | undefined
      let inHunk = false
      const flushHunk = () => {
        if (inHunk && (curOld.length > 0 || curNew.length > 0)) {
          hunks.push({ oldLines: curOld, newLines: curNew, header: curHeader })
        }
        curOld = []
        curNew = []
        curHeader = undefined
        inHunk = false
      }
      while (i < lines.length && !lines[i].startsWith("*** ")) {
        const l = lines[i]
        if (l.startsWith("@@")) {
          flushHunk()
          inHunk = true
          curHeader = l.slice(2).trim() || undefined
        } else if (l === "*** End of File") {
          // ignore optional EOF marker
        } else if (l.startsWith("+")) {
          inHunk = true
          curNew.push(l.slice(1))
        } else if (l.startsWith("-")) {
          inHunk = true
          curOld.push(l.slice(1))
        } else if (l.startsWith(" ")) {
          inHunk = true
          curOld.push(l.slice(1))
          curNew.push(l.slice(1))
        } else if (l === "") {
          if (inHunk) {
            curOld.push("")
            curNew.push("")
          }
        }
        i++
      }
      flushHunk()
      ops.push({ kind: "update", path, moveTo, hunks })
      continue
    }

    throw new Error(`Unexpected line in multi-file patch at line ${i + 1}: ${line.slice(0, 80)}`)
  }

  if (ops.length === 0) {
    throw new Error("Multi-file patch contains no file operations")
  }
  return ops
}

export function applyPatchHunksToText(
  source: string,
  relPath: string,
  hunks: Array<{ oldLines: string[]; newLines: string[]; header?: string }>
): string {
  let current = source
  for (const hunk of hunks) {
    if (hunk.oldLines.length === 0) {
      // Pure append hunk
      const eol = current.includes("\r\n") ? "\r\n" : "\n"
      const addText = hunk.newLines.join(eol)
      current = current ? `${current}${current.endsWith("\n") ? "" : eol}${addText}` : addText
      continue
    }
    const oldSnippet = hunk.oldLines.join("\n")
    const newSnippet = hunk.newLines.join("\n")
    const cleanHeader = (hunk.header || "").trim()
    if (cleanHeader && !cleanHeader.startsWith("-")) {
      const eol = current.includes("\r\n") ? "\r\n" : "\n"
      const lines = current.replace(/\r\n/g, "\n").split("\n")
      const headerMatches: number[] = []
      for (let i = 0; i < lines.length; i++) {
        if (lines[i].includes(cleanHeader)) headerMatches.push(i)
      }
      if (headerMatches.length === 1) {
        const anchorLine = headerMatches[0]
        const prefix = lines.slice(0, anchorLine).join(eol)
        const scoped = lines.slice(anchorLine).join(eol)
        try {
          const res = applyFlexibleTextEdit(scoped, relPath, {
            oldText: oldSnippet,
            newText: newSnippet,
          })
          current = prefix ? `${prefix}${eol}${res.updated}` : res.updated
          continue
        } catch {
          // Fall back to whole-file match below
        }
      }
    }
    const res = applyFlexibleTextEdit(current, relPath, {
      oldText: oldSnippet,
      newText: newSnippet,
    })
    current = res.updated
  }
  return current
}
