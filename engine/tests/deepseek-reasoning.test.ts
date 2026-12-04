import assert from "node:assert/strict"
import { describe, it } from "node:test"
import { buildOpenAIBody } from "../src/providers/adapters.js"
import type { CanonicalChatRequest, CanonicalMessage } from "../src/providers/types.js"

const tools = [
  {
    name: "read_file",
    description: "Read a file",
    parameters: { type: "object", properties: { path: { type: "string" } } },
  },
]

const history: CanonicalMessage[] = [
  { role: "system", content: "You are an agent." },
  { role: "user", content: "Inspect the repository." },
  // Assistant tool turn produced by a thinking model (reasoning must be replayed as-is).
  {
    role: "assistant",
    content: "",
    thinking: "I should list files first.",
    toolCalls: [{ id: "call_1", name: "read_file", arguments: '{"path":"a.ts"}' }],
  },
  { role: "tool", content: "file body", toolCallId: "call_1", toolName: "read_file" },
  // Assistant tool turn from another model / older run without reasoning text.
  {
    role: "assistant",
    content: "",
    toolCalls: [{ id: "call_2", name: "read_file", arguments: '{"path":"b.ts"}' }],
  },
  { role: "tool", content: "another body", toolCallId: "call_2", toolName: "read_file" },
  // Plain assistant turn without reasoning text.
  { role: "assistant", content: "Done with the inspection." },
]

const build = (provider: Parameters<typeof buildOpenAIBody>[3], baseUrl?: string, withTools = true) => {
  const req: CanonicalChatRequest = { model: "deepseek-flash", messages: history }
  if (withTools) req.tools = tools
  const body = buildOpenAIBody(req, "deepseek-flash", true, provider, baseUrl)
  return body.messages as Array<Record<string, unknown>>
}

describe("DeepSeek thinking mode reasoning_content replay", () => {
  it("replays reasoning_content on every assistant turn when tools are present", () => {
    const messages = build("deepseek", "https://api.deepseek.com/v1")
    const assistants = messages.filter((m) => m.role === "assistant")

    assert.equal(assistants.length, 3)
    assert.equal(assistants[0].reasoning_content, "I should list files first.")
    // Turns from other models have no reasoning text, but the field must still be present.
    assert.equal(assistants[1].reasoning_content, "")
    assert.equal(assistants[2].reasoning_content, "")
    assert.ok(Object.hasOwn(assistants[1], "reasoning_content"))
    assert.ok(Object.hasOwn(assistants[2], "reasoning_content"))
  })

  it("never adds reasoning_content to non-assistant turns", () => {
    const messages = build("deepseek", "https://api.deepseek.com/v1")
    for (const message of messages) {
      if (message.role === "assistant") continue
      assert.ok(!Object.hasOwn(message, "reasoning_content"), `unexpected reasoning_content on ${message.role}`)
    }
  })

  it("only replays stored reasoning when the request has no tools", () => {
    const messages = build("deepseek", "https://api.deepseek.com/v1", false)
    const assistants = messages.filter((m) => m.role === "assistant")

    assert.equal(assistants[0].reasoning_content, "I should list files first.")
    assert.ok(!Object.hasOwn(assistants[1], "reasoning_content"))
    assert.ok(!Object.hasOwn(assistants[2], "reasoning_content"))
  })

  it("does not touch requests for other OpenAI-compatible providers", () => {
    const messages = build("openai", "https://api.openai.com/v1")
    for (const message of messages) {
      assert.ok(!Object.hasOwn(message, "reasoning_content"), "reasoning_content must not leak to non-DeepSeek APIs")
    }
  })

  it("detects DeepSeek behind a custom OpenAI-compatible endpoint", () => {
    const messages = build("custom_openai", "https://api.deepseek.com/v1")
    const assistants = messages.filter((m) => m.role === "assistant")
    assert.equal(assistants[1].reasoning_content, "")
    assert.equal(assistants[2].reasoning_content, "")
  })
})
