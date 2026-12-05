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
  /** Single tool result kept verbatim in the prompt (full text stays in PostgreSQL / temp). */
  maxToolResultChars: 4_000,
  /** Any single prompt message cap (user/assistant text). */
  maxMessageChars: 30_000,
  /** Budget for the transcript we feed into the summarizer. */
  transcriptMaxChars: 60_000,
  transcriptPerMessageChars: 2_500,
  transcriptPerToolChars: 700,
  /** Hard cap for the summary that ends up inside the system prompt. */
  summaryMaxChars: 24_000,
  /** Estimated overhead for tool JSON schemas attached to agent turns. */
  toolSchemaOverheadTokens: 2_200,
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
 * For standard windows (< 400K), uses `limitTokens * autoCompactAtPct`.
 * For ultra-long windows (e.g. 1M), caps auto-compaction at `autoCompactMaxTokens` (200K)
 * so routine agent loops stay fast and cost-effective.
 */
export function computeAutoCompactThresholdTokens(limitTokens: number, autoCompactAtPct: number): number {
  const safeLimit = Math.max(1, Number(limitTokens) || 0)
  const safePct = Math.max(0.1, Math.min(0.98, Number(autoCompactAtPct) || CONTEXT_COMPACT_DEFAULTS.autoCompactAtPct))
  const raw = Math.round(safeLimit * safePct)
  if (safeLimit >= CONTEXT_COMPACT_DEFAULTS.autoCompactCeilingMinWindow) {
    return Math.min(raw, CONTEXT_COMPACT_DEFAULTS.autoCompactMaxTokens)
  }
  return raw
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
 * Estimates the tokens a message will ACTUALLY consume inside the prompt
 * (respecting `trimForPrompt` caps, tool calls, and multimodal attachments).
 */
export function estimateMessageTokens(msg: CompactableMessage, opts?: { applyPromptCaps?: boolean }): number {
  let content = msg.content || ""
  if (opts?.applyPromptCaps) {
    const cap =
      msg.role === "tool"
        ? CONTEXT_COMPACT_DEFAULTS.maxToolResultChars
        : CONTEXT_COMPACT_DEFAULTS.maxMessageChars
    if (content.length > cap) content = trimForPrompt(content, cap)
  }
  let tokens = estimateTokens(content) + 4
  if (msg.toolCalls && msg.toolCalls.length > 0) {
    tokens += estimateTokens(JSON.stringify(msg.toolCalls))
  }
  if (Array.isArray(msg.attachments) && msg.attachments.length > 0) {
    for (const att of msg.attachments) {
      if (att.kind === "image" || att.mimeType === "application/pdf") {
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
  opts?: { applyPromptCaps?: boolean }
): number {
  let total = 0
  for (const m of msgs) total += estimateMessageTokens(m, opts)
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
      return {
        keepFromIndex: userIdx,
        coveredCount: covered.length,
        coveredTokens: estimateMessagesTokens(covered, capOpts),
        keepTokens: estimateMessagesTokens(keep, capOpts),
        midTurnCut: false,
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
        "Ты — модуль сжатия контекста в coding-агенте. Твоя задача: превратить транскрипт старой части диалога в плотную, фактическую сводку, чтобы агент мог продолжить работу без потери смысла.",
        "Правила:",
        "1) Пиши на языке диалога (по умолчанию русский), кратко и по делу, без воды и без обращений к пользователю.",
        "2) Обязательно сохрани: исходную задачу и её текущее состояние, все решения и их обоснование, изменённые/созданные файлы с путями, выполненные команды и их значимые результаты, найденные ошибки и способы их решения, открытые вопросы и следующие шаги.",
        "3) Если передана предыдущая сводка — аккуратно объедини её с новыми событиями, убирая уже неактуальное.",
        "4) Не выдумывай факты. Если чего-то нет в транскрипте — не пиши.",
        "5) Никаких больших фрагментов кода: только пути файлов, имена функций и суть изменений.",
        "6) Формат — Markdown с заголовками: «## Задача», «## Состояние», «## Изменения в файлах», «## Проверки и команды», «## Ошибки и решения», «## Дальше по плану».",
        `7) Объём — строго не более ${maxWords} слов (${maxChars} символов). Сводка обязана быть в разы короче транскрипта.`,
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
