export function unescapePartialJsonString(raw: string): string {
  return raw
    .replace(/\\n/g, " ")
    .replace(/\\r/g, "")
    .replace(/\\t/g, " ")
    .replace(/\\"/g, '"')
    .replace(/\\\\/g, "\\")
    .trim()
}

export function formatStreamingToolStats(chars: number, lines: number): string {
  const parts: string[] = []
  if (lines >= 2) parts.push(`${lines} стр`)
  if (chars >= 1024) parts.push(`${(chars / 1024).toFixed(1)} КБ`)
  else if (chars >= 80) parts.push(`${chars} Б`)
  return parts.join(" · ")
}

const TARGET_KEY_REGEXES: ReadonlyArray<{ key: string; re: RegExp }> = [
  "path",
  "file_path",
  "filename",
  "ssh_host",
  "command",
  "pattern",
  "query",
  "url",
  "title",
].map((key) => ({
  key,
  re: new RegExp(`"${key}"\\s*:\\s*"((?:\\\\.|[^"\\\\]){1,220})"`),
}))

const REASON_KEY_REGEXES: ReadonlyArray<{ key: string; re: RegExp }> = [
  "reason",
  "reasoning",
  "explanation",
  "intent",
  "description",
].map((key) => ({
  key,
  re: new RegExp(`"${key}"\\s*:\\s*"((?:\\\\.|[^"\\\\]){1,320})(?:"|$)`),
}))

const BODY_KEY_REGEXES: ReadonlyArray<RegExp> = [
  "content",
  "new_text",
  "patch",
  "command",
  "cmd",
  "code",
  "script",
  "text",
  "message",
].map((key) => new RegExp(`"${key}"\\s*:\\s*"`))

function findUnescapedClosingQuote(slice: string): number {
  for (let i = 0; i < slice.length; i++) {
    const ch = slice.charCodeAt(i)
    if (ch === 92) {
      i++
      continue
    }
    if (ch === 34) return i
  }
  return -1
}

/**
 * Extracts live target metadata (file path / command / query), model intent (`reason`),
 * live streaming body preview (`contentPreview` / `rawPreview`), and written volume
 * from an incomplete, still-streaming JSON tool_call argument buffer.
 */
export function extractStreamingToolPreview(rawArgs: string): {
  targetPreview: string
  reasonPreview: string
  contentPreview: string
  rawPreview: string
  previewArgs: Record<string, string>
  argsChars: number
  lineCount: number
} {
  const argsChars = rawArgs.length
  const lineMatches = rawArgs.match(/\\n/g)
  const lineCount = lineMatches ? lineMatches.length : 0
  const previewArgs: Record<string, string> = {}
  let targetPreview = ""

  // Scan head (first 4KB) where path/command/target keys normally appear to keep streaming O(1)
  const head = rawArgs.length > 4096 ? rawArgs.slice(0, 4096) : rawArgs
  const tail = rawArgs.length > 4096 ? rawArgs.slice(-4096) : rawArgs
  for (const { key, re } of TARGET_KEY_REGEXES) {
    const m = re.exec(head)
    if (m && m[1]) {
      const val = unescapePartialJsonString(m[1])
      if (val) {
        previewArgs[key] = val
        if (!targetPreview) targetPreview = val
      }
    }
  }

  let reasonPreview = ""
  for (const { key, re } of REASON_KEY_REGEXES) {
    const m = re.exec(head) || (tail !== head ? re.exec(tail) : null)
    if (m && m[1]) {
      const val = unescapePartialJsonString(m[1]).trim()
      if (val) {
        previewArgs[key] = val
        if (!reasonPreview) reasonPreview = val
        break
      }
    }
  }

  let contentPreview = ""
  for (const markerRe of BODY_KEY_REGEXES) {
    const markerMatch = markerRe.exec(rawArgs)
    if (markerMatch) {
      const startIdx = markerMatch.index + markerMatch[0].length
      let slice = rawArgs.slice(startIdx)
      const endPos = findUnescapedClosingQuote(slice)
      if (slice.length > 2400) {
        if (endPos >= 0) {
          slice = slice.slice(Math.max(0, endPos - 1800), endPos)
        } else {
          slice = slice.slice(-1800)
          if (slice.startsWith("\\")) slice = slice.slice(1)
        }
      } else if (endPos >= 0) {
        slice = slice.slice(0, endPos)
      }
      const unescaped = unescapePartialJsonString(slice)
      if (unescaped.trim()) {
        contentPreview = unescaped.length > 1000 ? unescaped.slice(-1000) : unescaped
        break
      }
    }
  }

  let rawPreview = ""
  if (!contentPreview && rawArgs.trim()) {
    const trimmedRaw = rawArgs.length > 800 ? rawArgs.slice(-800) : rawArgs
    rawPreview = unescapePartialJsonString(trimmedRaw).trim()
  }

  return { targetPreview, reasonPreview, contentPreview, rawPreview, previewArgs, argsChars, lineCount }
}
