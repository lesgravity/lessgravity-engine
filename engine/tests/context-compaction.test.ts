import assert from "node:assert/strict"
import { describe, it } from "node:test"
import {
  buildSummarizerMessages,
  buildTranscript,
  computeAutoCompactThresholdTokens,
  CONTEXT_COMPACT_DEFAULTS,
  estimateMessageTokens,
  estimateMessagesTokens,
  estimateTokens,
  extractiveDigest,
  renderCompactionSystemMessage,
  sanitizeKeptMessages,
  selectCompactionBoundary,
  trimForPrompt,
  type CompactableMessage,
  type CompactionRecord,
} from "../src/agent/context.js"
import { resolveContextWindow } from "../src/providers/catalog.js"

function history(count: number, charsPerMessage = 4_000): CompactableMessage[] {
  const msgs: CompactableMessage[] = []
  let seq = 0
  while (msgs.length < count) {
    seq++
    msgs.push({ seq, role: "user", content: `Запрос пользователя ${seq}\n${"x".repeat(charsPerMessage)}` })
    seq++
    msgs.push({
      seq,
      role: "assistant",
      content: "Читаю файл.",
      toolCalls: [{ id: `c${seq}`, name: "sandbox_read_file", arguments: '{"path":"src/index.ts"}' }],
    })
    seq++
    msgs.push({ seq, role: "tool", content: `тело файла ${"y".repeat(charsPerMessage)}`, toolName: "sandbox_read_file" })
  }
  return msgs
}

describe("context compaction helpers", () => {
  it("estimates tokens for latin and cyrillic text", () => {
    assert.equal(estimateTokens(""), 0)
    const ascii = estimateTokens("a".repeat(400))
    const cyrillic = estimateTokens("я".repeat(400))
    assert.equal(ascii, 100)
    // Cyrillic is denser per character than ASCII
    assert.ok(cyrillic > ascii)
    assert.ok(cyrillic < 400)
  })

  it("trims oversized text but keeps head and tail", () => {
    const raw = `${"A".repeat(5_000)}MIDDLE${"B".repeat(5_000)}`
    const trimmed = trimForPrompt(raw, 1_000)
    assert.ok(trimmed.length < raw.length)
    assert.ok(trimmed.startsWith("A"))
    assert.ok(trimmed.endsWith("B"))
    assert.match(trimmed, /скрыто/)
  })

  it("starts the kept window on a user turn and reports covered messages", () => {
    const msgs = history(240)
    const boundary = selectCompactionBoundary(msgs, { limitTokens: 1_048_576 })
    assert.ok(boundary, "expected a compaction boundary")
    assert.equal(msgs[boundary!.keepFromIndex].role, "user")
    assert.ok(boundary!.coveredCount >= CONTEXT_COMPACT_DEFAULTS.minCoveredMessages)
    const covered = msgs.slice(0, boundary!.keepFromIndex)
    const kept = msgs.slice(boundary!.keepFromIndex)
    assert.equal(covered.length + kept.length, msgs.length)
    assert.ok(boundary!.coveredTokens > 0)
    assert.ok(boundary!.keepTokens < estimateMessagesTokens(msgs))
  })

  it("refuses to compact a very short history", () => {
    assert.equal(selectCompactionBoundary([], { limitTokens: 200_000 }), null)
    assert.equal(
      selectCompactionBoundary(
        [
          { seq: 1, role: "user", content: "привет" },
          { seq: 2, role: "assistant", content: "привет!" },
        ],
        { limitTokens: 200_000 }
      ),
      null
    )
  })

  it("never splits a tool-call turn (kept window starts on user)", () => {
    // Long assistant turn followed by many tool results: the boundary must not land mid-turn.
    const msgs: CompactableMessage[] = [
      { seq: 1, role: "user", content: "сделай" },
      { seq: 2, role: "assistant", content: "", toolCalls: [{ id: "a", name: "t", arguments: "{}" }] },
      { seq: 3, role: "tool", content: "r".repeat(50_000), toolName: "t" },
      { seq: 4, role: "user", content: "ещё" },
      { seq: 5, role: "assistant", content: "готово" },
    ]
    const boundary = selectCompactionBoundary(msgs, {
      limitTokens: 200_000,
      keepRecentTokens: CONTEXT_COMPACT_DEFAULTS.keepRecentMinTokens,
      minKeepMessages: 1,
    })
    assert.ok(boundary)
    assert.equal(msgs[boundary!.keepFromIndex].role, "user")
    assert.equal(msgs[boundary!.keepFromIndex].seq, 4)
  })

  it("builds a bounded transcript, summarizer prompt and offline digest", () => {
    const msgs = history(20)
    const transcript = buildTranscript(msgs)
    assert.ok(transcript.length <= CONTEXT_COMPACT_DEFAULTS.transcriptMaxChars + 500)
    assert.match(transcript, /ASSISTANT/)
    assert.match(transcript, /TOOL sandbox_read_file/)

    const promptMessages = buildSummarizerMessages(transcript)
    assert.equal(promptMessages.length, 2)
    assert.equal(promptMessages[0].role, "system")
    assert.match(String(promptMessages[1].content), /Транскрипт/)

    const digest = extractiveDigest(msgs)
    assert.match(digest, /Запросы пользователя/)
    assert.match(digest, /sandbox_read_file/)
  })

  it("renders the compaction system message with the temp path", () => {
    const record: CompactionRecord = {
      upToSeq: 12,
      coveredMessages: 12,
      tokensBefore: 100_000,
      tokensAfter: 12_000,
      limitTokens: 1_048_576,
      model: "gemini-4-neon",
      mode: "auto",
      strategy: "llm",
      summary: "## Задача\nСделать сжатие контекста.",
      summaryPath: "context/2026-01-01-summary.md",
      transcriptPath: "context/2026-01-01-transcript.md",
      createdAt: new Date().toISOString(),
    }
    const rendered = renderCompactionSystemMessage(record)
    assert.match(rendered, /СЖАТЫЙ КОНТЕКСТ/)
    assert.match(rendered, /context\/2026-01-01-transcript\.md/)
    assert.match(rendered, /Сделать сжатие контекста/)
  })

  it("resolves sensible context windows per model family", () => {
    assert.equal(resolveContextWindow("gemini-4-neon-medium"), 1_048_576)
    assert.equal(resolveContextWindow("gemini-4-carbon-high"), 1_048_576)
    assert.equal(resolveContextWindow("claude-sonnet-5-5-medium"), 200_000)
    assert.equal(resolveContextWindow("deepseek-v3"), 131_072)
    assert.equal(resolveContextWindow("auto"), 200_000)
    assert.equal(resolveContextWindow(""), 200_000)
  })

  it("supports mid-turn compaction on a single-user 20-step tool session without orphaning tool results", () => {
    const msgs: CompactableMessage[] = [{ seq: 1, role: "user", content: "Рефакторь весь модуль и проверь тесты" }]
    let seq = 1
    for (let step = 0; step < 18; step++) {
      seq++
      msgs.push({
        seq,
        role: "assistant",
        content: `Шаг ${step}: проверяю файл`,
        toolCalls: [{ id: `call_${step}`, name: "sandbox_read_file", arguments: `{"path":"src/f${step}.ts"}` }],
      })
      seq++
      msgs.push({
        seq,
        role: "tool",
        toolCallId: `call_${step}`,
        toolName: "sandbox_read_file",
        content: `content_${step} ${"z".repeat(4_000)}`,
      })
    }

    const boundary = selectCompactionBoundary(msgs, {
      limitTokens: 200_000,
      keepRecentTokens: 4_000,
      minKeepMessages: 4,
    })
    assert.ok(boundary, "expected a mid-turn boundary for a single-user long tool loop")
    assert.equal(msgs[boundary!.keepFromIndex].role, "assistant")
    assert.ok(boundary!.coveredCount >= 6)
    // Verify kept slice has no orphaned tool results
    const kept = sanitizeKeptMessages(msgs.slice(boundary!.keepFromIndex))
    assert.equal(kept[0].role, "assistant")
    assert.equal(kept.length, msgs.length - boundary!.keepFromIndex)
  })

  it("sanitizes leading orphaned tool messages from a kept window", () => {
    const raw: CompactableMessage[] = [
      { seq: 10, role: "tool", toolCallId: "orphan_1", toolName: "sandbox_read_file", content: "orphan" },
      { seq: 11, role: "assistant", content: "next", toolCalls: [{ id: "valid_1", name: "sandbox_list_files", arguments: "{}" }] },
      { seq: 12, role: "tool", toolCallId: "valid_1", toolName: "sandbox_list_files", content: "[]" },
      { seq: 13, role: "tool", toolCallId: "unknown_2", toolName: "sandbox_read_file", content: "stray" },
    ]
    const clean = sanitizeKeptMessages(raw)
    assert.deepEqual(
      clean.map((m) => m.seq),
      [11, 12]
    )
  })

  it("merges previousSummary during rolling compaction and preserves head+tail in long transcripts", () => {
    const prevSummary = "## Цель\nМиграция биллинга на API-first.\n## Решения\nКурс FX хранится в SQLite."
    const msgs = history(90, 2_500)
    const transcript = buildTranscript(msgs, { maxChars: 8_000 })
    assert.ok(transcript.includes("Запрос пользователя 1"), "transcript should keep opening head")
    assert.ok(transcript.includes("пропущено"), "transcript should preserve head and tail around middle gap")

    const summarizer = buildSummarizerMessages(transcript, 16_000, prevSummary)
    assert.match(String(summarizer[1].content), /Предыдущая сводка/)
    assert.match(String(summarizer[1].content), /Миграция биллинга/)

    const digest = extractiveDigest(msgs.slice(0, 12), prevSummary)
    assert.match(digest, /Предыдущая сводка/)
    assert.match(digest, /Миграция биллинга/)
  })

  it("accounts for image and text attachments when estimating tokens", () => {
    const plain = estimateMessageTokens({ seq: 1, role: "user", content: "посмотри скрин" })
    const withAttachments = estimateMessageTokens({
      seq: 1,
      role: "user",
      content: "посмотри скрин",
      attachments: [
        { kind: "image", name: "bug.png" },
        { kind: "text", name: "log.txt", textContent: "ERR ".repeat(1000) },
      ],
    })
    assert.ok(withAttachments >= plain + 1_500, `expected attachment tokens to be counted (${plain} vs ${withAttachments})`)
  })

  it("respects exact configured auto-compaction percentage for ALL context windows (including 1M without artificial 200K cap)", () => {
    assert.equal(computeAutoCompactThresholdTokens(128_000, 0.75), 96_000)
    assert.equal(computeAutoCompactThresholdTokens(200_000, 0.75), 150_000)
    // 1M context models MUST honor the user's configured percentage (e.g. 80% = 800K, 75% = 750K), never artificially capped at 200K
    assert.equal(computeAutoCompactThresholdTokens(1_000_000, 0.8), 800_000)
    assert.equal(computeAutoCompactThresholdTokens(1_000_000, 0.75), 750_000)
    assert.equal(computeAutoCompactThresholdTokens(1_048_576, 0.8), Math.round(1_048_576 * 0.8))
    assert.equal(computeAutoCompactThresholdTokens(1_000_000, 0.15), 150_000)
  })
})
