import assert from "node:assert/strict"
import { createServer } from "node:http"
import { describe, it } from "node:test"
import {
  buildOpenAIResponsesBody,
  buildUpstreamRequest,
  invokeUpstreamChat,
  streamUpstreamChat,
} from "../src/providers/adapters.js"
import type { AccountRecord, CanonicalChatRequest } from "../src/providers/types.js"
import type { ProxyManager } from "../src/proxy/manager.js"

function makeCodexAccount(baseUrl = "https://chatgpt.com/backend-api/codex"): AccountRecord {
  return {
    id: "acc_codex_test",
    ownerUserId: null,
    isShared: true,
    provider: "codex",
    authType: "oauth",
    label: "codex-test",
    email: "test@example.com",
    tier: "plus",
    credentials: {
      accessToken: "tok_test_123",
      accountId: "acct_xyz_999",
      baseUrl,
    },
    proxyMode: "direct",
    proxyId: null,
    models: ["gpt-6-luna", "gpt-6.3-astra"],
    quota: {
      overallRemainingPct: 79,
      fiveHourRemainingPct: 100,
      weeklyRemainingPct: 79,
      resetAt: null,
      perModel: {},
      lastCheckedAt: null,
      source: "live_api",
    },
    healthStatus: "healthy",
    cooldownUntil: null,
    priority: 50,
    weight: 100,
    enabled: true,
    totalRequests: 0,
    totalTokens: 0,
    lastUsedAt: null,
    lastError: "",
    createdAt: new Date().toISOString(),
    updatedAt: new Date().toISOString(),
  }
}

function makeDirectProxies(): ProxyManager {
  return {
    routedFetch: async (url: string, init: RequestInit) => {
      const started = Date.now()
      const response = await fetch(url, init)
      return {
        response,
        latencyMs: Date.now() - started,
        route: { proxy: null, mode: "direct" },
      }
    },
  } as unknown as ProxyManager
}

describe("v2.52: ChatGPT Codex Responses API adapter", () => {
  it("builds /responses request with required headers, store=false, stream=true, no temperature, and orphan tool guard", () => {
    const req: CanonicalChatRequest = {
      model: "gpt-6-luna",
      temperature: 0.7,
      topP: 0.9,
      maxTokens: 200,
      reasoningEffort: "xhigh",
      messages: [
        { role: "system", content: "You are terse." },
        { role: "user", content: "Check weather" },
        // Orphan tool message before any function_call must be dropped
        { role: "tool", toolCallId: "orphan_call", content: "stale" },
        {
          role: "assistant",
          content: "Checking...",
          toolCalls: [{ id: "call_1", name: "get_weather", arguments: '{"city":"Moscow"}' }],
        },
        { role: "tool", toolCallId: "call_1", content: "Sunny, 20C" },
      ],
      tools: [
        {
          name: "get_weather",
          description: "Weather lookup",
          parameters: { type: "object", properties: { city: { type: "string" } }, required: ["city"] },
        },
      ],
    }

    const built = buildUpstreamRequest(makeCodexAccount(), req, "gpt-6-luna", false)
    assert.equal(built.family, "openai_responses")
    assert.equal(built.url, "https://chatgpt.com/backend-api/codex/responses")
    assert.equal(built.headers["ChatGPT-Account-Id"], "acct_xyz_999")
    assert.equal(built.headers.originator, "codex_cli_rs")
    assert.equal(built.headers.Authorization, "Bearer tok_test_123")

    const body = JSON.parse(built.body) as Record<string, unknown>
    assert.equal(body.stream, true)
    assert.equal(body.store, false)
    assert.equal(body.instructions, "You are terse.")
    assert.equal(body.temperature, undefined)
    assert.equal(body.top_p, undefined)
    assert.equal(body.max_output_tokens, 200)
    assert.deepEqual(body.reasoning, { effort: "xhigh", summary: "auto" })

    const input = body.input as Array<Record<string, unknown>>
    assert.equal(input.length, 4)
    assert.equal(input[0].role, "user")
    assert.equal(input[1].role, "assistant")
    assert.equal(input[2].type, "function_call")
    assert.equal(input[2].call_id, "call_1")
    assert.equal(input[3].type, "function_call_output")
    assert.equal(input[3].call_id, "call_1")
    assert.equal(input[3].output, "Sunny, 20C")

    const tools = body.tools as Array<Record<string, unknown>>
    assert.equal(tools.length, 1)
    assert.equal(tools[0].type, "function")
    assert.equal(tools[0].name, "get_weather")
    assert.equal(tools[0].strict, false)
  })

  it("defaults instructions when system prompt is absent and clamps tiny max_output_tokens to 16", () => {
    const body = buildOpenAIResponsesBody(
      { model: "gpt-6-luna", maxTokens: 5, messages: [{ role: "user", content: "hi" }] },
      "gpt-6-luna"
    )
    assert.equal(body.instructions, "You are a helpful assistant.")
    assert.equal(body.max_output_tokens, 16)
    assert.equal(body.reasoning, undefined)
  })

  it("parses Codex SSE reasoning, text, tool calls, and usage in both invokeUpstreamChat and streamUpstreamChat", async () => {
    const ssePayload = [
      'event: response.created\ndata: {"type":"response.created","response":{"id":"resp_abc"}}',
      'event: response.reasoning_summary_part.added\ndata: {"type":"response.reasoning_summary_part.added","summary_index":0}',
      'event: response.reasoning_summary_text.delta\ndata: {"type":"response.reasoning_summary_text.delta","delta":"Step 1"}',
      'event: response.reasoning_summary_part.added\ndata: {"type":"response.reasoning_summary_part.added","summary_index":1}',
      'event: response.reasoning_summary_text.delta\ndata: {"type":"response.reasoning_summary_text.delta","delta":"Step 2"}',
      'event: response.output_text.delta\ndata: {"type":"response.output_text.delta","delta":"Calling "}',
      'event: response.output_text.delta\ndata: {"type":"response.output_text.delta","delta":"tool"}',
      'event: response.output_item.added\ndata: {"type":"response.output_item.added","output_index":1,"item":{"type":"function_call","id":"fc_1","call_id":"call_42","name":"get_time","arguments":""}}',
      'event: response.function_call_arguments.delta\ndata: {"type":"response.function_call_arguments.delta","item_id":"fc_1","output_index":1,"delta":"{\\"city\\":"}',
      'event: response.function_call_arguments.delta\ndata: {"type":"response.function_call_arguments.delta","item_id":"fc_1","output_index":1,"delta":"\\"Paris\\"}"}',
      'event: response.output_item.done\ndata: {"type":"response.output_item.done","output_index":1,"item":{"type":"function_call","id":"fc_1","call_id":"call_42","name":"get_time","arguments":"{\\"city\\":\\"Paris\\"}"}}',
      'event: response.completed\ndata: {"type":"response.completed","response":{"id":"resp_abc","status":"completed","usage":{"input_tokens":50,"output_tokens":12,"input_tokens_details":{"cached_tokens":20,"cache_write_tokens":5}}}}',
      "",
    ].join("\n\n")

    const srv = createServer((req, res) => {
      assert.equal(req.url, "/responses")
      res.writeHead(200, { "Content-Type": "text/event-stream" })
      res.end(ssePayload)
    })
    await new Promise<void>((resolve) => srv.listen(0, "127.0.0.1", () => resolve()))
    const addr = srv.address() as { port: number }
    const baseUrl = `http://127.0.0.1:${addr.port}`

    try {
      const acc = makeCodexAccount(baseUrl)
      const proxies = makeDirectProxies()
      const req: CanonicalChatRequest = {
        model: "gpt-6-luna",
        messages: [{ role: "user", content: "What time in Paris?" }],
      }

      // 1. Non-streaming invokeUpstreamChat collects SSE cleanly
      const nonStream = await invokeUpstreamChat({
        account: acc,
        request: req,
        resolvedModel: "gpt-6-luna",
        proxies,
      })
      assert.equal(nonStream.response.id, "resp_abc")
      assert.equal(nonStream.response.content, "Calling tool")
      assert.equal(nonStream.response.thinking, "Step 1\nStep 2")
      assert.equal(nonStream.response.finishReason, "tool_calls")
      assert.equal(nonStream.response.toolCalls.length, 1)
      assert.deepEqual(nonStream.response.toolCalls[0], {
        id: "call_42",
        name: "get_time",
        arguments: '{"city":"Paris"}',
      })
      assert.equal(nonStream.response.usage.inputTokens, 50)
      assert.equal(nonStream.response.usage.outputTokens, 12)
      assert.equal(nonStream.response.usage.cachedTokens, 20)
      assert.equal(nonStream.response.usage.cacheWriteTokens, 5)

      // 2. Streaming streamUpstreamChat yields exact deltas without duplicating arguments on item.done
      let streamText = ""
      let streamThinking = ""
      let toolArgs = ""
      let toolId = ""
      let toolName = ""
      let doneReason = ""
      const gen = streamUpstreamChat({
        account: acc,
        request: req,
        resolvedModel: "gpt-6-luna",
        proxies,
      })
      let finalUsage = { inputTokens: 0, outputTokens: 0, cachedTokens: 0 }
      while (true) {
        const next = await gen.next()
        if (next.done) {
          finalUsage = next.value.usage
          break
        }
        const ev = next.value
        if (ev.type === "text") streamText += ev.delta
        if (ev.type === "thinking") streamThinking += ev.delta
        if (ev.type === "tool_call_delta") {
          if (ev.id) toolId = ev.id
          if (ev.name) toolName = ev.name
          if (ev.argumentsDelta) toolArgs += ev.argumentsDelta
        }
        if (ev.type === "done") doneReason = ev.finishReason
      }
      assert.equal(streamText, "Calling tool")
      assert.equal(streamThinking, "Step 1\nStep 2")
      assert.equal(toolId, "call_42")
      assert.equal(toolName, "get_time")
      assert.equal(toolArgs, '{"city":"Paris"}')
      assert.equal(doneReason, "tool_calls")
      assert.equal(finalUsage.inputTokens, 50)
      assert.equal(finalUsage.cachedTokens, 20)
    } finally {
      await new Promise<void>((resolve) => srv.close(() => resolve()))
    }
  })
})
