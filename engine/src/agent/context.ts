import type { CanonicalMessage, CanonicalToolCall, ChatAttachment } from "../providers/types.js"

/**
 * Context-window management primitives (pure helpers, no DB / network).
 *
 * Key guarantees:
 * 1. Rolling incremental compaction: subsequent compactions summarize the PREVIOUS summary +
 *    only the newly elapsed messages (`seq > prev.upToSeq`), never truncating recent work.
 * 2. Mid-turn safe boundaries: long single-turn agent loops (dozens of tool steps after one
 *    user prompt) can compact cleanly at any assistant step boundary without splitting
 *    tool_call / tool_result pairs.
 * 3. Tool-pair & role sanitization: kept slices never start with orphaned `tool` messages, and
 *    when a mid-turn kept slice starts with `assistant`, callers inject a lightweight user anchor
 *    so strict Anthropic / Gemini / OpenAI role rules always pass.
 * 4. Head + tail transcript budgeting: if the compacted span exceeds the summarizer budget,
 *    we keep both the beginning (original goal) and the most recent tail (latest code/errors).
 */

export const CONTEXT_COMPACT_DEFAULTS = {
  /** Compact automatically once the estimated prompt fills this share of the model window. */
  autoCompactAtPct: 0.75,
  /**
   * Practical token ceiling for auto-compaction on ultra-long context models (e.g. 1M windows).
   * Prevents routine agent sessions from re-sending 500K–900K tokens on every tool step.
   */
  autoCompactMaxTokens: 200_000,
  /** Apply `autoCompactMaxTokens` ceiling only when the model window is at least this large. */
  autoCompactCeilingMinWindow: 400_000,
  /** How much of the window (share) to keep verbatim after a compaction. */
  keepRecentShare: 0.25,
  keepRecentMinTokens: 8_000,
  keepRecentMaxTokens: 80_000,
  /** Never compact when fewer messages would remain than this. */
  minKeepMessages: 4,
  /** Do not bother compacting a handful of tiny messages. */
  minCoveredMessages: 2,
  /**
   * Cache-stable per-tool character ceiling used during live agent loops so prior tool results
   * stay BIT-FOR-BIT IDENTICAL across steps (preserving 85-95% KV prefix cache hits on Gemini/Claude/OpenAI!).
   */
  cacheStableToolResultChars: 24_000,
  /** Hard cap for old (>6 steps ago) tool results kept in the prompt (full text stays in DB/temp). */
  maxToolResultChars: 4_000,
  /** Medium recency tier (steps 3..6 ago) tool result char budget. */
  mediumToolResultChars: 8_000,
  /** Fresh recency tier (latest 3 tool results) char budget so the agent sees full files/diffs/skills. */
  recentToolResultChars: 24_000,
  /** Any single prompt message cap (user/assistant text). */
  maxMessageChars: 30_000,
  /** Budget for the transcript we feed into the summarizer. */
  transcriptMaxChars: 60_000,
  transcriptPerMessageChars: 2_500,
  transcriptPerToolChars: 700,
  /** Hard cap for the summary that ends up inside the system prompt. */
  summaryMaxChars: 24_000,
  /** Estimated overhead for tool JSON schemas attached to agent turns. */
  toolSchemaOverheadTokens: 4_200,
} as const

export interface CompactableMessage {
  seq: number
  role: string
  content: string
  toolCalls?: CanonicalToolCall[] | null
  toolCallId?: string | null
  toolName?: string | null
  attachments?: ChatAttachment[]
}

export interface CompactionBoundary {
  keepFromIndex: number
  coveredCount: number
  coveredTokens: number
  keepTokens: number
  /** True when the cut landed mid-turn on an assistant message (caller should prepend a user bridge). */
  midTurnCut: boolean
}

export interface CompactionRecord {
  /** All messages with seq <= upToSeq are replaced by the summary. */
  upToSeq: number
  coveredMessages: number
  tokensBefore: number
  tokensAfter: number
  limitTokens: number
  model: string
  mode: "manual" | "auto"
  /** llm = model-written summary, extractive = offline fallback */
  strategy: "llm" | "extractive"
  summary: string
  summaryPath: string
  transcriptPath: string
  createdAt: string
}

/**
 * Computes the effective auto-compaction trigger threshold (in tokens) for a model window.
 * Strictly honors the user's configured percentage (`limitTokens * autoCompactAtPct`) for ALL
 * context windows (including 1M+ models — never artificially capped at 200K!).
 */
export function computeAutoCompactThresholdTokens(limitTokens: number, autoCompactAtPct: number): number {
  const safeLimit = Math.max(1, Number(limitTokens) || 0)
  const safePct = Math.max(0.1, Math.min(0.98, Number(autoCompactAtPct) || CONTEXT_COMPACT_DEFAULTS.autoCompactAtPct))
  return Math.round(safeLimit * safePct)
}

/**
 * Rough token estimate that behaves well for mixed Latin/Cyrillic text
 * (~4 ASCII chars per token, ~1.8 Cyrillic/CJK chars per token for Gemini/Claude tokenizers).
 */
export function estimateTokens(text: string): number {
  if (!text) return 0
  let ascii = 0
  let wide = 0
  for (let i = 0; i < text.length; i++) {
    if (text.charCodeAt(i) < 128) ascii++
    else wide++
  }
  return Math.ceil(ascii / 4 + wide / 1.8)
}

/**
 * Returns the recency-tiered character budget for a tool result:
 * - Latest 3 tool results (`recencyIndex < 3`): 24,000 chars (never blinds the agent on fresh reads/diffs/skills)
 * - Medium recency (`3 <= recencyIndex < 7`): 8,000 chars
 * - Older tool results (`recencyIndex >= 7`): 4,000 chars
 */
export function toolResultCapForRecency(recencyIndex: number): number {
  if (recencyIndex < 3) return CONTEXT_COMPACT_DEFAULTS.recentToolResultChars
  if (recencyIndex < 7) return CONTEXT_COMPACT_DEFAULTS.mediumToolResultChars
  return CONTEXT_COMPACT_DEFAULTS.maxToolResultChars
}

/**
 * JSON-aware recency-tiered trimming for tool results.
 * When a tool result is a JSON object exceeding `maxChars`, trims large inner string fields
 * (`content`, `output`, `stdout`, `stderr`, `diff`, `text`) FIRST so valid JSON structure is preserved!
 */
export function trimToolResultForPrompt(
  raw: string,
  recencyIndex: number,
  note = "результат инструмента сокращён"
): string {
  const maxChars = toolResultCapForRecency(recencyIndex)
  return trimToolResultWithCap(raw, maxChars, note)
}

/**
 * Cache-stable JSON-aware tool result cap: uses a FIXED character ceiling (`cacheStableToolResultChars`,
 * default 16,000) that NEVER shifts as new steps are appended. Keeps prompt prefixes byte-identical
 * across consecutive LLM calls so Google Gemini / Anthropic / OpenAI KV prompt caches stay 85-95% hot!
 */
export function trimToolResultCacheStable(
  raw: string,
  maxChars: number = CONTEXT_COMPACT_DEFAULTS.cacheStableToolResultChars,
  note = "результат инструмента сокращён",
  opts?: { preserveMedia?: boolean }
): string {
  return trimToolResultWithCap(raw, maxChars, note, opts)
}

function extractToolMediaObj(obj: Record<string, unknown>): {
  container: Record<string, unknown>
  media: { mimeType?: string; dataUrl?: string }
} | null {
  const direct = obj.media as { mimeType?: string; dataUrl?: string } | undefined
  if (direct && typeof direct === "object" && typeof direct.dataUrl === "string" && direct.dataUrl.startsWith("data:")) {
    return { container: obj, media: direct }
  }
  const nestedData = obj.data as Record<string, unknown> | undefined
  if (nestedData && typeof nestedData === "object" && !Array.isArray(nestedData)) {
    const nestedMedia = nestedData.media as { mimeType?: string; dataUrl?: string } | undefined
    if (nestedMedia && typeof nestedMedia === "object" && typeof nestedMedia.dataUrl === "string" && nestedMedia.dataUrl.startsWith("data:")) {
      return { container: nestedData, media: nestedMedia }
    }
  }
  return null
}

function trimToolResultWithCap(
  raw: string,
  maxChars: number,
  note = "результат инструмента сокращён",
  opts?: { preserveMedia?: boolean }
): string {
  if (!raw || raw.length <= maxChars) return raw

  const trimmedStart = raw.trimStart()
  if (trimmedStart.startsWith("{")) {
    try {
      const parsed = JSON.parse(raw) as Record<string, unknown>
      if (parsed && typeof parsed === "object" && !Array.isArray(parsed)) {
        const copy: Record<string, unknown> = { ...parsed }
        if (copy.data && typeof copy.data === "object" && !Array.isArray(copy.data)) {
          copy.data = { ...(copy.data as Record<string, unknown>) }
        }
        const mediaRef = extractToolMediaObj(copy)
        let strippedFallback: string | null = null
        if (mediaRef) {
          if (opts?.preserveMedia) {
            // Keep inline multimodal payload intact so Gemini/Claude receive the actual image/PDF/audio/video!
            return JSON.stringify(copy)
          }
          const mime = mediaRef.media.mimeType || "application/octet-stream"
          delete mediaRef.container.media
          mediaRef.container._mediaAnalyzed = true
          mediaRef.container.mediaNote = `[Медиафайл (${mime}) уже был загружен и проанализирован на предыдущем шаге]`
          strippedFallback = JSON.stringify(copy)
          if (strippedFallback.length <= maxChars + 512) {
            return strippedFallback
          }
        }
        const shrinkableKeys = ["content", "output", "stdout", "stderr", "diff", "text", "body"]
        const fieldCap = Math.max(800, Math.floor(maxChars * 0.78))
        let changed = false
        const targets: Array<Record<string, unknown>> = [copy]
        if (copy.data && typeof copy.data === "object" && !Array.isArray(copy.data)) {
          targets.push(copy.data as Record<string, unknown>)
        }
        for (const targetObj of targets) {
          for (const k of shrinkableKeys) {
            const val = targetObj[k]
            if (typeof val === "string" && val.length > fieldCap) {
              targetObj[k] = trimForPrompt(val, fieldCap, note)
              changed = true
            }
          }
        }
        if (changed) {
          copy._truncatedForContext = true
          const serialized = JSON.stringify(copy)
          if (serialized.length <= maxChars + 512) {
            return serialized
          }
          return trimForPrompt(serialized, maxChars, note)
        }
        if (strippedFallback) {
          return trimForPrompt(strippedFallback, maxChars, note)
        }
      }
    } catch {
      // not valid JSON — fall back to plain head+tail trim
    }
  }
  return trimForPrompt(raw, maxChars, note)
}

/**
 * Estimates the tokens a message will ACTUALLY consume inside the prompt
 * (respecting recency-tiered tool result caps, tool calls, and multimodal attachments).
 */
export function estimateMessageTokens(
  msg: CompactableMessage,
  opts?: { applyPromptCaps?: boolean; toolRecencyIndex?: number; cacheStableToolResultChars?: number }
): number {
  let content = msg.content || ""
  if (opts?.applyPromptCaps) {
    if (msg.role === "tool") {
      content = trimToolResultCacheStable(content, opts.cacheStableToolResultChars)
    } else if (content.length > CONTEXT_COMPACT_DEFAULTS.maxMessageChars) {
      content = trimForPrompt(content, CONTEXT_COMPACT_DEFAULTS.maxMessageChars)
    }
  }
  let tokens = estimateTokens(content) + 4
  if (msg.toolCalls && msg.toolCalls.length > 0) {
    tokens += estimateTokens(JSON.stringify(msg.toolCalls))
  }
  if (Array.isArray(msg.attachments) && msg.attachments.length > 0) {
    for (const att of msg.attachments) {
      if (att.mimeType?.startsWith("video/")) {
        tokens += 4_000
      } else if (att.mimeType?.startsWith("audio/")) {
        tokens += 1_500
      } else if (att.kind === "image" || att.mimeType === "application/pdf") {
        tokens += 1_000
      } else if (typeof att.textContent === "string") {
        const cappedLen = Math.min(att.textContent.length, CONTEXT_COMPACT_DEFAULTS.maxMessageChars)
        tokens += Math.ceil(cappedLen / 3.5)
      }
    }
  }
  return tokens
}

export function estimateMessagesTokens(
  msgs: CompactableMessage[],
  opts?: { applyPromptCaps?: boolean; cacheStableToolResultChars?: number }
): number {
  let total = 0
  let toolSeenFromEnd = 0
  for (let i = msgs.length - 1; i >= 0; i--) {
    const m = msgs[i]
    if (m.role === "tool") {
      total += estimateMessageTokens(
        m,
        opts?.applyPromptCaps
          ? {
              applyPromptCaps: true,
              toolRecencyIndex: toolSeenFromEnd,
              cacheStableToolResultChars: opts.cacheStableToolResultChars,
            }
          : undefined
      )
      toolSeenFromEnd++
    } else {
      total += estimateMessageTokens(m, opts)
    }
  }
  return total
}

/** Keeps the head and the tail of an oversized string, marking how much was cut. */
export function trimForPrompt(text: string, maxChars: number, note = "сокращено для экономии контекста"): string {
  if (maxChars <= 0 || text.length <= maxChars) return text
  const head = Math.max(0, Math.floor(maxChars * 0.7))
  const tail = Math.max(0, maxChars - head)
  const hidden = text.length - head - tail
  return `${text.slice(0, head)}\n\n... [${note}: скрыто ${hidden} символов] ...\n\n${text.slice(text.length - tail)}`
}

/**
 * Guarantees a kept message slice is valid for Anthropic / OpenAI / Gemini:
 * - Drops leading `tool` messages whose corresponding `assistant.toolCalls` were compacted away.
 * - Drops any orphaned `tool` message referencing a `toolCallId` not present earlier in the slice.
 */
export function sanitizeKeptMessages<T extends CompactableMessage>(msgs: T[]): T[] {
  if (msgs.length === 0) return []
  let start = 0
  while (start < msgs.length && msgs[start].role === "tool") start++
  if (start >= msgs.length) return []

  const knownCallIds = new Set<string>()
  const out: T[] = []
  for (let i = start; i < msgs.length; i++) {
    const m = msgs[i]
    if (m.role === "assistant" && Array.isArray(m.toolCalls)) {
      for (const tc of m.toolCalls) {
        if (tc.id) knownCallIds.add(tc.id)
      }
      out.push(m)
      continue
    }
    if (m.role === "tool") {
      if (m.toolCallId && !knownCallIds.has(m.toolCallId)) {
        continue
      }
      if (out.length === 0) continue
      out.push(m)
      continue
    }
    out.push(m)
  }
  return out
}

/**
 * Splits uncompacted history into (older part → summary) and (recent part → kept verbatim).
 * Prefers starting the kept slice on a `user` turn; when inside one long autonomous tool turn
 * (no user turns inside the tail), cleanly falls back to a safe `assistant` step boundary so
 * long agent runs can ALWAYS compact instead of hitting context limits.
 */
export function selectCompactionBoundary(
  msgs: CompactableMessage[],
  opts: {
    limitTokens: number
    keepRecentTokens?: number
    minKeepMessages?: number
    minCoveredMessages?: number
    allowMidTurn?: boolean
    applyPromptCaps?: boolean
  }
): CompactionBoundary | null {
  if (msgs.length < 2) return null
  const limitTokens = Math.max(4_000, opts.limitTokens || 200_000)
  const minKeep = Math.max(1, opts.minKeepMessages ?? CONTEXT_COMPACT_DEFAULTS.minKeepMessages)
  const minCovered = Math.max(1, opts.minCoveredMessages ?? CONTEXT_COMPACT_DEFAULTS.minCoveredMessages)
  const allowMidTurn = opts.allowMidTurn !== false
  const capOpts = opts.applyPromptCaps ? { applyPromptCaps: true } : undefined

  const keepTarget = Math.min(
    CONTEXT_COMPACT_DEFAULTS.keepRecentMaxTokens,
    Math.max(
      CONTEXT_COMPACT_DEFAULTS.keepRecentMinTokens,
      opts.keepRecentTokens ?? Math.round(limitTokens * CONTEXT_COMPACT_DEFAULTS.keepRecentShare)
    )
  )

  let acc = 0
  let targetIdx = msgs.length
  while (targetIdx > 0 && (acc < keepTarget || msgs.length - targetIdx < minKeep)) {
    targetIdx--
    acc += estimateMessageTokens(msgs[targetIdx], capOpts)
  }

  const targetCoverTokens = estimateMessagesTokens(msgs.slice(0, targetIdx), capOpts)

  // Candidate 1: nearest `user` boundary at or after targetIdx (cleanest cut)
  let userIdx = targetIdx
  while (userIdx < msgs.length && msgs[userIdx].role !== "user") userIdx++
  if (userIdx >= msgs.length) {
    let lastUser = -1
    for (let i = msgs.length - 1; i >= minCovered; i--) {
      if (msgs[i].role === "user") {
        lastUser = i
        break
      }
    }
    userIdx = lastUser
  }

  if (userIdx >= minCovered && userIdx < msgs.length) {
    const covered = msgs.slice(0, userIdx)
    const keep = sanitizeKeptMessages(msgs.slice(userIdx))
    if (covered.length >= minCovered && keep.length >= 1) {
      const coveredTokens = estimateMessagesTokens(covered, capOpts)
      // Do NOT let a tiny earlier `user` turn shadow a necessary mid-turn compaction on turn >= 2!
      const meaningfulUserCut =
        !allowMidTurn ||
        userIdx >= targetIdx ||
        coveredTokens >= Math.max(800, Math.round(targetCoverTokens * 0.3))
      if (meaningfulUserCut) {
        return {
          keepFromIndex: userIdx,
          coveredCount: covered.length,
          coveredTokens,
          keepTokens: estimateMessagesTokens(keep, capOpts),
          midTurnCut: false,
        }
      }
    }
  }

  // Candidate 2: mid-turn safe cut on an `assistant` step boundary (never splits a tool_call/tool_result pair!)
  if (allowMidTurn) {
    const pickAssistantNear = (start: number): number => {
      for (let i = Math.max(minCovered, start); i < msgs.length; i++) {
        if (msgs[i].role === "assistant") return i
      }
      for (let i = Math.min(start - 1, msgs.length - 1); i >= minCovered; i--) {
        if (msgs[i].role === "assistant") return i
      }
      return -1
    }

    const asstIdx = pickAssistantNear(targetIdx)
    if (asstIdx >= minCovered && asstIdx < msgs.length) {
      const covered = msgs.slice(0, asstIdx)
      const keep = sanitizeKeptMessages(msgs.slice(asstIdx))
      if (covered.length >= minCovered && keep.length >= 1) {
        return {
          keepFromIndex: asstIdx,
          coveredCount: covered.length,
          coveredTokens: estimateMessagesTokens(covered, capOpts),
          keepTokens: estimateMessagesTokens(keep, capOpts),
          midTurnCut: true,
        }
      }
    }
  }

  return null
}

function toolCallsToLine(toolCalls?: CanonicalToolCall[] | null): string {
  if (!toolCalls || toolCalls.length === 0) return ""
  const parts = toolCalls.map((tc) => `${tc.name}(${trimForPrompt(tc.arguments || "", 220, "обрезано").replace(/\s+/g, " ")})`)
  return `\n[tool calls: ${parts.join(" | ")}]`
}

function formatTranscriptBlock(m: CompactableMessage, perMessage: number, perTool: number): string {
  const limit = m.role === "tool" ? perTool : perMessage
  const body = trimForPrompt(m.content || "", limit, "фрагмент")
  const header =
    m.role === "tool"
      ? `[#${m.seq} TOOL ${m.toolName || ""}]`
      : m.role === "assistant"
        ? `[#${m.seq} ASSISTANT]`
        : `[#${m.seq} ${m.role.toUpperCase()}]`
  return m.role === "assistant" ? `${header}\n${body}${toolCallsToLine(m.toolCalls)}` : `${header}\n${body}`
}

/**
 * Human-readable transcript of the messages about to be summarized.
 * If the transcript exceeds `maxChars`, preserves BOTH the beginning (original goal, ~25%)
 * AND the latest tail (most recent work, ~75%) so recent decisions are NEVER chopped off!
 */
export function buildTranscript(
  msgs: CompactableMessage[],
  opts?: { maxChars?: number; perMessageChars?: number; perToolChars?: number }
): string {
  const maxChars = opts?.maxChars ?? CONTEXT_COMPACT_DEFAULTS.transcriptMaxChars
  const perMessage = opts?.perMessageChars ?? CONTEXT_COMPACT_DEFAULTS.transcriptPerMessageChars
  const perTool = opts?.perToolChars ?? CONTEXT_COMPACT_DEFAULTS.transcriptPerToolChars

  const formatted = msgs.map((m) => formatTranscriptBlock(m, perMessage, perTool))
  const totalChars = formatted.reduce((s, b) => s + b.length + 2, 0)
  if (totalChars <= maxChars) {
    return formatted.join("\n\n")
  }

  const headBudget = Math.floor(maxChars * 0.25)
  const tailBudget = maxChars - headBudget - 120

  const headBlocks: string[] = []
  let headUsed = 0
  let headEnd = 0
  for (let i = 0; i < formatted.length; i++) {
    const b = formatted[i]
    if (headUsed + b.length + 2 > headBudget && headBlocks.length > 0) break
    headBlocks.push(b)
    headUsed += b.length + 2
    headEnd = i + 1
  }

  const tailBlocks: string[] = []
  let tailUsed = 0
  let tailStart = formatted.length
  for (let i = formatted.length - 1; i >= headEnd; i--) {
    const b = formatted[i]
    if (tailUsed + b.length + 2 > tailBudget && tailBlocks.length > 0) break
    tailBlocks.unshift(b)
    tailUsed += b.length + 2
    tailStart = i
  }

  const omitted = Math.max(0, tailStart - headEnd)
  if (omitted <= 0) return [...headBlocks, ...tailBlocks].join("\n\n")
  return [
    ...headBlocks,
    `... [пропущено ${omitted} промежуточных сообщений в середине транскрипта] ...`,
    ...tailBlocks,
  ].join("\n\n")
}

/** Offline fallback: a deterministic digest built without any model call (supports rolling merge). */
export function extractiveDigest(msgs: CompactableMessage[], previousSummary?: string | null): string {
  const userMessages: string[] = []
  const assistantMessages: string[] = []
  const tools = new Map<string, number>()
  const toolResults: string[] = []

  for (const m of msgs) {
    if (m.role === "user") {
      const text = trimForPrompt(m.content || "", 600, "обрезано").trim()
      if (text) userMessages.push(text)
    } else if (m.role === "assistant") {
      const text = trimForPrompt((m.content || "").trim(), 400, "обрезано")
      if (text) assistantMessages.push(text)
      for (const tc of m.toolCalls || []) tools.set(tc.name, (tools.get(tc.name) || 0) + 1)
    } else if (m.role === "tool" && m.content) {
      const text = trimForPrompt(m.content.trim(), 300, "обрезано").replace(/\s+/g, " ")
      if (text) toolResults.push(`- ${m.toolName || "tool"}: ${text}`)
    }
  }

  const sections: string[] = []
  if (previousSummary && previousSummary.trim()) {
    sections.push(
      `## Предыдущая сводка\n${trimForPrompt(previousSummary.trim(), 3_000, "сокращено")}`
    )
  }
  sections.push(
    `Сообщений в сжатой части: ${msgs.length} (seq ${msgs[0]?.seq ?? "-"}…${msgs[msgs.length - 1]?.seq ?? "-"}).`
  )
  if (userMessages.length > 0) {
    sections.push(
      `## Запросы пользователя\n${userMessages
        .slice(-12)
        .map((t) => `- ${t.replace(/\n+/g, " ")}`)
        .join("\n")}`
    )
  }
  if (assistantMessages.length > 0) {
    sections.push(
      `## Ключевые выводы агента\n${assistantMessages
        .slice(-8)
        .map((t) => `- ${t.replace(/\n+/g, " ")}`)
        .join("\n")}`
    )
  }
  if (tools.size > 0) {
    sections.push(
      `## Использованные инструменты\n${Array.from(tools.entries())
        .map(([name, count]) => `- ${name} ×${count}`)
        .join("\n")}`
    )
  }
  if (toolResults.length > 0) {
    sections.push(`## Последние результаты инструментов\n${toolResults.slice(-10).join("\n")}`)
  }
  return sections.join("\n\n")
}

/** Prompt sent to the model to build the structured summary (supports rolling merge with prior summary). */
export function buildSummarizerMessages(
  transcript: string,
  maxChars = 16_000,
  previousSummary?: string | null
): CanonicalMessage[] {
  const maxWords = Math.max(120, Math.min(900, Math.round(maxChars / 7)))
  const prevSection =
    previousSummary && previousSummary.trim()
      ? `Предыдущая сводка более ранней части диалога (объедини с новыми событиями, обнови устаревшее):\n\n${trimForPrompt(
          previousSummary.trim(),
          Math.min(8_000, Math.round(maxChars * 0.6)),
          "ранняя сводка сокращена"
        )}\n\n---\n\n`
      : ""
  return [
    {
      role: "system",
      content: [
        "You are a context compaction module for an autonomous software engineering agent. Compress the older transcript into a dense, factual handoff summary so the agent can continue seamlessly without losing progress.",
        "Rules:",
        "1) Match the primary language of the user's conversation (Russian, English, etc.). Be concise and factual — no filler or greetings.",
        "2) Preserve all critical engineering facts: original goal & acceptance criteria, current execution plan state, modified/created files (exact paths & key changes), verified commands/test outcomes, discovered root causes/bugs, and remaining next steps.",
        "3) If a previous summary is provided, merge and deduplicate it with the new events, dropping superseded details.",
        "4) Never fabricate file paths, command results, or decisions absent from the transcript.",
        "5) Do not copy large code blocks — keep exact file paths, symbol names, and brief descriptions of changes.",
        "6) Structure with clean Markdown sections: Goal, Current State, File Changes, Verification & Commands, Issues & Fixes, Next Steps (in the conversation's language).",
        `7) Stay strictly within ${maxWords} words (${maxChars} chars). The summary must be much shorter than the transcript.`,
      ].join("\n"),
    },
    { role: "user", content: `${prevSection}Транскрипт старой части диалога:\n\n${transcript}` },
  ]
}

/**
 * Token/char budget for a compaction summary. The summary must be MUCH smaller than the history it
 * replaces, otherwise "compaction" makes the prompt bigger (observed: 86% → 90%).
 */
export function summaryBudget(coveredTokens: number): { tokens: number; chars: number } {
  const tokens = Math.max(400, Math.min(6_000, Math.round(coveredTokens * 0.08)))
  const chars = Math.max(
    1_200,
    Math.min(CONTEXT_COMPACT_DEFAULTS.summaryMaxChars, Math.round(tokens * 2))
  )
  return { tokens, chars }
}

/** System message injected into the prompt in place of the compacted messages. */
export function renderCompactionSystemMessage(record: CompactionRecord): string {
  const summary = trimForPrompt(record.summary, CONTEXT_COMPACT_DEFAULTS.summaryMaxChars, "сводка обрезана")
  return [
    `СЖАТЫЙ КОНТЕКСТ ПРЕДЫДУЩЕЙ ЧАСТИ ДИАЛОГА (${record.coveredMessages} сообщений до #${record.upToSeq} заменены сводкой, ${record.createdAt}).`,
    "Это достоверная сводка того, что уже произошло — считай её историей диалога, не переспрашивай уже решённое.",
    summary,
    `Полный транскрипт: ${record.transcriptPath} (читается через session_temp_read, если нужны детали).`,
  ].join("\n")
}

/** Markdown document written to temp/context/<stamp>-summary.md. */
export function renderCompactionDocument(record: CompactionRecord, sessionId: string): string {
  return [
    `# Сжатие контекста — ${record.createdAt}`,
    "",
    `- Сессия: ${sessionId}`,
    `- Модель: ${record.model}`,
    `- Режим: ${record.mode === "auto" ? "автоматически" : "вручную"}`,
    `- Стратегия: ${record.strategy === "llm" ? "сводка модели" : "офлайн-дайджест"}`,
    `- Покрыто сообщений: ${record.coveredMessages} (до seq #${record.upToSeq})`,
    `- Токенов до/после: ${record.tokensBefore} → ${record.tokensAfter}`,
    `- Окно модели: ${record.limitTokens}`,
    "",
    "## Сводка",
    "",
    record.summary,
    "",
    "## Файлы",
    "",
    `- Транскрипт: ${record.transcriptPath}`,
    `- Сводка: ${record.summaryPath}`,
    "",
  ].join("\n")
}
