import type { FastifyInstance } from "fastify"
import type { GatewayRouter } from "../providers/router.js"
import type {
  CanonicalChatRequest,
  CanonicalMessage,
  CanonicalToolDefinition,
} from "../providers/types.js"
import type { AuthService } from "../security/auth.js"
import { generateId } from "../security/crypto.js"

function parseOpenAIMessages(rawMessages: unknown[]): CanonicalMessage[] {
  const out: CanonicalMessage[] = []
  const toolNameById = new Map<string, string>()

  for (const m of rawMessages) {
    if (!m || typeof m !== "object") continue
    const obj = m as Record<string, unknown>
    const role = String(obj.role || "user") as CanonicalMessage["role"]
    let content: CanonicalMessage["content"] = ""
    if (typeof obj.content === "string") {
      content = obj.content
    } else if (Array.isArray(obj.content)) {
      const parts: Array<{ type: "text"; text: string } | { type: "image_url"; url: string }> = []
      for (const p of obj.content as Array<Record<string, unknown>>) {
        if (p.type === "text" && typeof p.text === "string") {
          parts.push({ type: "text", text: p.text })
        } else if (p.type === "image_url" && p.image_url && typeof p.image_url === "object") {
          const url = String((p.image_url as Record<string, unknown>).url || "")
          if (url) parts.push({ type: "image_url", url })
        }
      }
      content = parts
    }

    const toolCalls = Array.isArray(obj.tool_calls)
      ? (obj.tool_calls as Array<Record<string, unknown>>).map((tc) => {
          const fn = (tc.function as Record<string, unknown>) || {}
          const id = String(tc.id || generateId("call"))
          const name = String(fn.name || "")
          if (name) toolNameById.set(id, name)
          return {
            id,
            name,
            arguments: typeof fn.arguments === "string" ? fn.arguments : JSON.stringify(fn.arguments || {}),
          }
        })
      : undefined

    const toolCallId = obj.tool_call_id ? String(obj.tool_call_id) : undefined
    const resolvedToolName = obj.name
      ? String(obj.name)
      : toolCallId
        ? toolNameById.get(toolCallId)
        : undefined

    out.push({
      role,
      content,
      thinking: typeof obj.reasoning_content === "string" ? obj.reasoning_content : undefined,
      toolCalls,
      toolCallId,
      toolName: resolvedToolName,
    })
  }
  return out
}

function parseOpenAITools(rawTools: unknown): CanonicalToolDefinition[] | undefined {
  if (!Array.isArray(rawTools)) return undefined
  return (rawTools as Array<Record<string, unknown>>)
    .filter((t) => t?.function && typeof t.function === "object")
    .map((t) => {
      const fn = t.function as Record<string, unknown>
      return {
        name: String(fn.name || ""),
        description: fn.description ? String(fn.description) : undefined,
        parameters: (fn.parameters as Record<string, unknown>) || { type: "object", properties: {} },
      }
    })
}

export function registerGatewayRoutes(
  app: FastifyInstance,
  authService: AuthService,
  router: GatewayRouter
): void {
  // 1. Unified Mixed Models List (OpenAI compatible + Lessgravity rich metadata)
  app.get("/v1/models", { preHandler: authService.requireAuth }, async (req) => {
    const models = await router.getUnifiedModelCatalog(req.auth!)
    return { object: "list", data: models }
  })

  // 2. OpenAI Chat Completions (/v1/chat/completions)
  app.post("/v1/chat/completions", { preHandler: authService.requireAuth }, async (req, reply) => {
    const body = (req.body || {}) as Record<string, unknown>
    const model = String(body.model || "auto")
    const quotaCheck = await authService.checkRateAndQuota(req.auth!, model)
    if (!quotaCheck.allowed) {
      return reply.code(quotaCheck.statusCode || 429).send({
        error: { message: quotaCheck.reason, type: "rate_limit_or_permission_error" },
      })
    }

    const canonical: CanonicalChatRequest = {
      model,
      messages: parseOpenAIMessages(Array.isArray(body.messages) ? body.messages : []),
      tools: parseOpenAITools(body.tools),
      temperature: typeof body.temperature === "number" ? body.temperature : undefined,
      maxTokens:
        typeof body.max_completion_tokens === "number"
          ? body.max_completion_tokens
          : typeof body.max_tokens === "number"
            ? body.max_tokens
            : undefined,
      topP: typeof body.top_p === "number" ? body.top_p : undefined,
      stop: Array.isArray(body.stop) ? body.stop.map(String) : undefined,
      stream: Boolean(body.stream),
      reasoningEffort: body.reasoning_effort as CanonicalChatRequest["reasoningEffort"],
    }

    if (canonical.stream) {
      reply.raw.writeHead(200, {
        "Content-Type": "text/event-stream; charset=utf-8",
        "Cache-Control": "no-cache",
        Connection: "keep-alive",
      })
      const created = Math.floor(Date.now() / 1000)
      let id = generateId("chatcmpl")
      let resolvedModel = model

      try {
        for await (const chunk of router.dispatchChatStream(req.auth!, canonical, "openai")) {
          if (chunk.type === "meta") {
            id = chunk.id
            resolvedModel = chunk.resolvedModel
            continue
          }
          if (chunk.type === "thinking") {
            reply.raw.write(
              `data: ${JSON.stringify({
                id,
                object: "chat.completion.chunk",
                created,
                model: resolvedModel,
                choices: [{ index: 0, delta: { reasoning_content: chunk.delta }, finish_reason: null }],
              })}\n\n`
            )
          } else if (chunk.type === "text") {
            reply.raw.write(
              `data: ${JSON.stringify({
                id,
                object: "chat.completion.chunk",
                created,
                model: resolvedModel,
                choices: [{ index: 0, delta: { content: chunk.delta }, finish_reason: null }],
              })}\n\n`
            )
          } else if (chunk.type === "tool_call_delta") {
            reply.raw.write(
              `data: ${JSON.stringify({
                id,
                object: "chat.completion.chunk",
                created,
                model: resolvedModel,
                choices: [
                  {
                    index: 0,
                    delta: {
                      tool_calls: [
                        {
                          index: chunk.index,
                          id: chunk.id,
                          type: "function",
                          function: {
                            name: chunk.name,
                            arguments: chunk.argumentsDelta || "",
                          },
                        },
                      ],
                    },
                    finish_reason: null,
                  },
                ],
              })}\n\n`
            )
          } else if (chunk.type === "usage") {
            reply.raw.write(
              `data: ${JSON.stringify({
                id,
                object: "chat.completion.chunk",
                created,
                model: resolvedModel,
                choices: [],
                usage: {
                  prompt_tokens: chunk.usage.inputTokens,
                  completion_tokens: chunk.usage.outputTokens,
                  total_tokens: chunk.usage.inputTokens + chunk.usage.outputTokens,
                },
              })}\n\n`
            )
          } else if (chunk.type === "done") {
            reply.raw.write(
              `data: ${JSON.stringify({
                id,
                object: "chat.completion.chunk",
                created,
                model: resolvedModel,
                choices: [{ index: 0, delta: {}, finish_reason: chunk.finishReason }],
              })}\n\n`
            )
          }
        }
        reply.raw.write("data: [DONE]\n\n")
      } catch (err) {
        reply.raw.write(
          `data: ${JSON.stringify({ error: { message: err instanceof Error ? err.message : String(err) } })}\n\n`
        )
      } finally {
        reply.raw.end()
      }
      return
    }

    try {
      const result = await router.dispatchChat(req.auth!, canonical, "openai")
      return {
        id: result.id,
        object: "chat.completion",
        created: Math.floor(Date.now() / 1000),
        model: result.resolvedModel,
        choices: [
          {
            index: 0,
            message: {
              role: "assistant",
              content: result.content,
              ...(result.thinking ? { reasoning_content: result.thinking } : {}),
              ...(result.toolCalls.length > 0
                ? {
                    tool_calls: result.toolCalls.map((tc) => ({
                      id: tc.id,
                      type: "function",
                      function: { name: tc.name, arguments: tc.arguments },
                    })),
                  }
                : {}),
            },
            finish_reason: result.finishReason,
          },
        ],
        usage: {
          prompt_tokens: result.usage.inputTokens,
          completion_tokens: result.usage.outputTokens,
          total_tokens: result.usage.inputTokens + result.usage.outputTokens,
        },
        lessgravity: {
          provider: result.provider,
          account: result.accountLabel,
          proxy: result.proxyName,
          retries: result.retries,
          latencyMs: result.latencyMs,
        },
      }
    } catch (err) {
      return reply.code(502).send({
        error: { message: err instanceof Error ? err.message : String(err), type: "upstream_error" },
      })
    }
  })

  // 3. OpenAI Responses API (/v1/responses) — for Codex & modern OpenAI clients
  app.post("/v1/responses", { preHandler: authService.requireAuth }, async (req, reply) => {
    const body = (req.body || {}) as Record<string, unknown>
    const model = String(body.model || "auto")
    const quotaCheck = await authService.checkRateAndQuota(req.auth!, model)
    if (!quotaCheck.allowed) {
      return reply.code(quotaCheck.statusCode || 429).send({ error: { message: quotaCheck.reason } })
    }

    const messages: CanonicalMessage[] = []
    if (typeof body.instructions === "string" && body.instructions) {
      messages.push({ role: "system", content: body.instructions })
    }
    if (typeof body.input === "string") {
      messages.push({ role: "user", content: body.input })
    } else if (Array.isArray(body.input)) {
      messages.push(...parseOpenAIMessages(body.input))
    }

    try {
      const result = await router.dispatchChat(
        req.auth!,
        {
          model,
          messages,
          maxTokens: typeof body.max_output_tokens === "number" ? body.max_output_tokens : undefined,
        },
        "openai_responses"
      )
      return {
        id: result.id,
        object: "response",
        status: "completed",
        model: result.resolvedModel,
        output_text: result.content,
        output: [
          {
            id: generateId("msg"),
            type: "message",
            role: "assistant",
            content: [{ type: "output_text", text: result.content }],
          },
        ],
        usage: {
          input_tokens: result.usage.inputTokens,
          output_tokens: result.usage.outputTokens,
          total_tokens: result.usage.inputTokens + result.usage.outputTokens,
        },
      }
    } catch (err) {
      return reply.code(502).send({
        error: { message: err instanceof Error ? err.message : String(err) },
      })
    }
  })

  // 4. Native Anthropic Messages API (/v1/messages) — full Claude Code CLI compatibility!
  app.post("/v1/messages", { preHandler: authService.requireAuth }, async (req, reply) => {
    const body = (req.body || {}) as Record<string, unknown>
    const model = String(body.model || "auto")
    const quotaCheck = await authService.checkRateAndQuota(req.auth!, model)
    if (!quotaCheck.allowed) {
      return reply.code(quotaCheck.statusCode || 429).send({
        type: "error",
        error: { type: "rate_limit_error", message: quotaCheck.reason },
      })
    }

    const messages: CanonicalMessage[] = []
    if (typeof body.system === "string" && body.system) {
      messages.push({ role: "system", content: body.system })
    } else if (Array.isArray(body.system)) {
      const sysText = (body.system as Array<Record<string, unknown>>)
        .map((s) => (typeof s.text === "string" ? s.text : ""))
        .join("\n")
      if (sysText) messages.push({ role: "system", content: sysText })
    }

    if (Array.isArray(body.messages)) {
      const toolNameById = new Map<string, string>()
      for (const m of body.messages as Array<Record<string, unknown>>) {
        const role = String(m.role || "user") as "user" | "assistant"
        if (typeof m.content === "string") {
          messages.push({ role, content: m.content })
        } else if (Array.isArray(m.content)) {
          const textParts: string[] = []
          const thinkingParts: string[] = []
          let thinkingSignature = ""
          const toolCalls = []
          for (const block of m.content as Array<Record<string, unknown>>) {
            if (block.type === "thinking") {
              if (typeof block.thinking === "string") thinkingParts.push(block.thinking)
              if (typeof block.signature === "string" && block.signature) thinkingSignature = block.signature
            } else if (block.type === "text" && typeof block.text === "string") {
              textParts.push(block.text)
            } else if (block.type === "tool_use") {
              const id = String(block.id || generateId("toolu"))
              const name = String(block.name || "")
              if (name) toolNameById.set(id, name)
              toolCalls.push({
                id,
                name,
                arguments: JSON.stringify(block.input || {}),
              })
            } else if (block.type === "tool_result") {
              const toolUseId = String(block.tool_use_id || "")
              messages.push({
                role: "tool",
                toolCallId: toolUseId,
                toolName: toolNameById.get(toolUseId) || "tool",
                content:
                  typeof block.content === "string" ? block.content : JSON.stringify(block.content || ""),
              })
            }
          }
          if (textParts.length > 0 || toolCalls.length > 0 || thinkingParts.length > 0) {
            messages.push({
              role,
              content: textParts.join("\n"),
              thinking: thinkingParts.length > 0 ? thinkingParts.join("") : undefined,
              thinkingSignature: thinkingSignature || undefined,
              toolCalls: toolCalls.length > 0 ? toolCalls : undefined,
            })
          }
        }
      }
    }

    const tools: CanonicalToolDefinition[] | undefined = Array.isArray(body.tools)
      ? (body.tools as Array<Record<string, unknown>>).map((t) => ({
          name: String(t.name || ""),
          description: t.description ? String(t.description) : undefined,
          parameters: (t.input_schema as Record<string, unknown>) || { type: "object", properties: {} },
        }))
      : undefined

    const thinking = body.thinking as { type?: string; budget_tokens?: number } | undefined
    const canonical: CanonicalChatRequest = {
      model,
      messages,
      tools,
      maxTokens: typeof body.max_tokens === "number" ? body.max_tokens : 8192,
      temperature: typeof body.temperature === "number" ? body.temperature : undefined,
      stream: Boolean(body.stream),
      thinkingBudget: thinking?.type === "enabled" ? thinking.budget_tokens : undefined,
    }

    if (canonical.stream) {
      reply.raw.writeHead(200, {
        "Content-Type": "text/event-stream; charset=utf-8",
        "Cache-Control": "no-cache",
        Connection: "keep-alive",
      })
      const msgId = generateId("msg")
      let nextBlockIndex = 0
      let openBlock: { kind: "thinking" | "text" | "tool_use"; index: number; toolKey?: number } | null = null
      let stopReason = "end_turn"
      let outputTokens = 0

      const closeOpenBlock = () => {
        if (!openBlock) return
        reply.raw.write(
          `event: content_block_stop\ndata: ${JSON.stringify({
            type: "content_block_stop",
            index: openBlock.index,
          })}\n\n`
        )
        openBlock = null
      }

      reply.raw.write(
        `event: message_start\ndata: ${JSON.stringify({
          type: "message_start",
          message: { id: msgId, type: "message", role: "assistant", model, content: [], usage: { input_tokens: 0, output_tokens: 0 } },
        })}\n\n`
      )

      try {
        for await (const chunk of router.dispatchChatStream(req.auth!, canonical, "anthropic")) {
          if (chunk.type === "thinking") {
            if (!openBlock || openBlock.kind !== "thinking") {
              closeOpenBlock()
              const idx = nextBlockIndex++
              openBlock = { kind: "thinking", index: idx }
              reply.raw.write(
                `event: content_block_start\ndata: ${JSON.stringify({
                  type: "content_block_start",
                  index: idx,
                  content_block: { type: "thinking", thinking: "" },
                })}\n\n`
              )
            }
            reply.raw.write(
              `event: content_block_delta\ndata: ${JSON.stringify({
                type: "content_block_delta",
                index: openBlock.index,
                delta: { type: "thinking_delta", thinking: chunk.delta },
              })}\n\n`
            )
          } else if (chunk.type === "thinking_signature") {
            if (openBlock && openBlock.kind === "thinking") {
              reply.raw.write(
                `event: content_block_delta\ndata: ${JSON.stringify({
                  type: "content_block_delta",
                  index: openBlock.index,
                  delta: { type: "signature_delta", signature: chunk.signature },
                })}\n\n`
              )
            }
          } else if (chunk.type === "text") {
            if (!openBlock || openBlock.kind !== "text") {
              closeOpenBlock()
              const idx = nextBlockIndex++
              openBlock = { kind: "text", index: idx }
              reply.raw.write(
                `event: content_block_start\ndata: ${JSON.stringify({
                  type: "content_block_start",
                  index: idx,
                  content_block: { type: "text", text: "" },
                })}\n\n`
              )
            }
            reply.raw.write(
              `event: content_block_delta\ndata: ${JSON.stringify({
                type: "content_block_delta",
                index: openBlock.index,
                delta: { type: "text_delta", text: chunk.delta },
              })}\n\n`
            )
          } else if (chunk.type === "tool_call_delta") {
            if (!openBlock || openBlock.kind !== "tool_use" || openBlock.toolKey !== chunk.index) {
              closeOpenBlock()
              const idx = nextBlockIndex++
              openBlock = { kind: "tool_use", index: idx, toolKey: chunk.index }
              reply.raw.write(
                `event: content_block_start\ndata: ${JSON.stringify({
                  type: "content_block_start",
                  index: idx,
                  content_block: {
                    type: "tool_use",
                    id: chunk.id || generateId("toolu"),
                    name: chunk.name || "tool",
                    input: {},
                  },
                })}\n\n`
              )
            }
            if (chunk.argumentsDelta) {
              reply.raw.write(
                `event: content_block_delta\ndata: ${JSON.stringify({
                  type: "content_block_delta",
                  index: openBlock.index,
                  delta: { type: "input_json_delta", partial_json: chunk.argumentsDelta },
                })}\n\n`
              )
            }
          } else if (chunk.type === "usage") {
            outputTokens = chunk.usage.outputTokens
          } else if (chunk.type === "done") {
            stopReason = chunk.finishReason === "tool_calls" ? "tool_use" : chunk.finishReason === "length" ? "max_tokens" : "end_turn"
          }
        }
        closeOpenBlock()
        reply.raw.write(
          `event: message_delta\ndata: ${JSON.stringify({
            type: "message_delta",
            delta: { stop_reason: stopReason, stop_sequence: null },
            usage: { output_tokens: outputTokens },
          })}\n\n`
        )
        reply.raw.write(`event: message_stop\ndata: ${JSON.stringify({ type: "message_stop" })}\n\n`)
      } catch (err) {
        reply.raw.write(
          `event: error\ndata: ${JSON.stringify({ type: "error", error: { message: err instanceof Error ? err.message : String(err) } })}\n\n`
        )
      } finally {
        reply.raw.end()
      }
      return
    }

    try {
      const result = await router.dispatchChat(req.auth!, canonical, "anthropic")
      const content: Array<Record<string, unknown>> = []
      if (result.thinking) {
        content.push({
          type: "thinking",
          thinking: result.thinking,
          ...(result.thinkingSignature ? { signature: result.thinkingSignature } : {}),
        })
      }
      if (result.content) content.push({ type: "text", text: result.content })
      for (const tc of result.toolCalls) {
        let input: Record<string, unknown> = {}
        try {
          input = JSON.parse(tc.arguments || "{}")
        } catch {
          input = {}
        }
        content.push({ type: "tool_use", id: tc.id, name: tc.name, input })
      }
      return {
        id: result.id,
        type: "message",
        role: "assistant",
        model: result.resolvedModel,
        content,
        stop_reason: result.finishReason === "tool_calls" ? "tool_use" : "end_turn",
        stop_sequence: null,
        usage: {
          input_tokens: result.usage.inputTokens,
          output_tokens: result.usage.outputTokens,
          cache_read_input_tokens: result.usage.cachedTokens,
        },
      }
    } catch (err) {
      return reply.code(502).send({
        type: "error",
        error: { type: "api_error", message: err instanceof Error ? err.message : String(err) },
      })
    }
  })

  // 5. Google Gemini API compatibility (/v1beta/models/:modelAction)
  app.post("/v1beta/models/:modelAction", { preHandler: authService.requireAuth }, async (req, reply) => {
    const { modelAction } = req.params as { modelAction: string }
    const lastColonIdx = modelAction.lastIndexOf(":")
    const model = lastColonIdx > 0 ? modelAction.slice(0, lastColonIdx) : modelAction
    const body = (req.body || {}) as Record<string, unknown>

    const messages: CanonicalMessage[] = []
    if (body.systemInstruction && typeof body.systemInstruction === "object") {
      const parts = ((body.systemInstruction as Record<string, unknown>).parts as Array<{ text?: string }>) || []
      const sys = parts.map((p) => p.text || "").join("\n")
      if (sys) messages.push({ role: "system", content: sys })
    }
    if (Array.isArray(body.contents)) {
      for (const c of body.contents as Array<Record<string, unknown>>) {
        const role = c.role === "model" ? "assistant" : "user"
        const parts = (c.parts as Array<{ text?: string }>) || []
        messages.push({ role, content: parts.map((p) => p.text || "").join("\n") })
      }
    }

    try {
      const result = await router.dispatchChat(req.auth!, { model, messages }, "gemini")
      return {
        candidates: [
          {
            content: { role: "model", parts: [{ text: result.content }] },
            finishReason: "STOP",
          },
        ],
        usageMetadata: {
          promptTokenCount: result.usage.inputTokens,
          candidatesTokenCount: result.usage.outputTokens,
          totalTokenCount: result.usage.inputTokens + result.usage.outputTokens,
        },
      }
    } catch (err) {
      return reply.code(502).send({
        error: { code: 502, message: err instanceof Error ? err.message : String(err), status: "UNAVAILABLE" },
      })
    }
  })
}
