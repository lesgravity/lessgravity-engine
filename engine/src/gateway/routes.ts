import type { FastifyInstance, FastifyReply, FastifyRequest } from "fastify"
import { createRequestAbortController } from "./http-utils.js"
import { UpstreamHttpError } from "../providers/adapters.js"
import type { GatewayRouter } from "../providers/router.js"
import type {
  CanonicalChatRequest,
  CanonicalMessage,
  CanonicalSystemBlock,
  CanonicalThinkingBlock,
  CanonicalToolCall,
  CanonicalToolDefinition,
  CanonicalUsage,
  EffortLevel,
} from "../providers/types.js"
import type { AuthContext, AuthService } from "../security/auth.js"
import { generateId } from "../security/crypto.js"

type CanonicalContentPart =
  | { type: "text"; text: string }
  | { type: "image_url"; url: string; mimeType?: string; name?: string }

const VALID_EFFORTS = new Set<EffortLevel>(["minimal", "low", "medium", "high", "xhigh", "max"])

function normalizeEffortLevel(raw: unknown): EffortLevel | undefined {
  if (typeof raw !== "string") return undefined
  const lower = raw.trim().toLowerCase() as EffortLevel
  return VALID_EFFORTS.has(lower) ? lower : undefined
}

/**
 * Authoritative Engine model resolution for the unified Gateway API:
 * When an external harness runs inside a Lessgravity session (`ephemeralEnforceModel`),
 * Engine ALWAYS controls model routing (using the session's selected model / orchestrator / auto-pool),
 * preventing harnesses from hijacking routing with internal Haiku/Sonnet/mini sub-models or stale configs.
 */
function resolveGatewayEffectiveModel(auth: AuthContext, requestedModel: string): string {
  if (auth.ephemeralEnforceModel && auth.ephemeralModel) {
    return auth.ephemeralModel
  }
  const trimmed = String(requestedModel || "").trim()
  if (trimmed) return trimmed
  if (auth.ephemeralModel) return auth.ephemeralModel
  return "auto"
}

function resolveGatewayEffectiveEffort(
  auth: AuthContext,
  requestedEffort?: EffortLevel,
  effectiveModel?: string
): EffortLevel | undefined {
  const sessionEffort = normalizeEffortLevel(auth.ephemeralReasoningEffort)
  if (auth.ephemeralEnforceModel && sessionEffort) {
    return sessionEffort
  }
  if (
    effectiveModel &&
    /(?:^|[-:])(minimal|low|medium|high|xhigh|max)$/i.test(effectiveModel.trim()) &&
    !sessionEffort
  ) {
    return undefined
  }
  return requestedEffort ?? sessionEffort
}

function sanitizeAnthropicToolId(raw: string | undefined): string {
  const cleaned = String(raw || "").replace(/[^a-zA-Z0-9_-]/g, "_")
  return cleaned || generateId("toolu")
}

function beginRawStream(
  reply: FastifyReply,
  headers: Record<string, string>
): void {
  const inherited: Record<string, string> = {}
  for (const [k, v] of Object.entries(reply.getHeaders())) {
    if (typeof v === "string") inherited[k] = v
    else if (Array.isArray(v)) inherited[k] = v.join(", ")
  }
  reply.hijack()
  try {
    reply.raw.socket?.setNoDelay(true)
  } catch {
    // ignore
  }
  reply.raw.writeHead(200, { "X-Accel-Buffering": "no", ...inherited, ...headers })
}

function inferHttpError(err: unknown): {
  statusCode: number
  message: string
  openaiType: string
  anthropicType: string
  geminiStatus: string
} {
  const message = err instanceof Error ? err.message : String(err)
  const lower = message.toLowerCase()

  let statusCode = err instanceof UpstreamHttpError ? err.statusCode : 0
  if (!statusCode) {
    if (
      /\b529\b/.test(lower) ||
      lower.includes("overloaded_error")
    ) {
      statusCode = 529
    } else if (
      /\b429\b/.test(lower) ||
      lower.includes("исчерпан лимит") ||
      lower.includes("перегружен") ||
      lower.includes("capacity 429") ||
      lower.includes("rate_limit") ||
      lower.includes("rate limit") ||
      lower.includes("quota_exhausted") ||
      lower.includes("resource_exhausted")
    ) {
      statusCode = 429
    } else if (
      /\b401\b/.test(lower) ||
      lower.includes("авторизации (401") ||
      lower.includes("unauthorized") ||
      lower.includes("invalid_api_key")
    ) {
      statusCode = 401
    } else if (
      /\b403\b/.test(lower) ||
      lower.includes("запрещён") ||
      lower.includes("заблокирован") ||
      lower.includes("permission_error") ||
      lower.includes("forbidden")
    ) {
      statusCode = 403
    } else if (
      /\b400\b/.test(lower) ||
      lower.includes("контекст диалога слишком большой") ||
      lower.includes("context_length") ||
      lower.includes("ошибка запроса к api") ||
      lower.includes("invalid_request")
    ) {
      statusCode = 400
    } else if (
      /\b404\b/.test(lower) ||
      lower.includes("отклонена api провайдера как недоступная") ||
      lower.includes("model_not_found")
    ) {
      statusCode = 404
    } else if (lower.includes("нет доступных аккаунтов")) {
      statusCode = 503
    } else {
      statusCode = 502
    }
  }

  if (statusCode === 429) {
    return {
      statusCode,
      message,
      openaiType: "rate_limit_error",
      anthropicType: "rate_limit_error",
      geminiStatus: "RESOURCE_EXHAUSTED",
    }
  }
  if (statusCode === 529 || statusCode === 503) {
    return {
      statusCode,
      message,
      openaiType: "server_error",
      anthropicType: "overloaded_error",
      geminiStatus: "UNAVAILABLE",
    }
  }
  if (statusCode === 401) {
    return {
      statusCode,
      message,
      openaiType: "authentication_error",
      anthropicType: "authentication_error",
      geminiStatus: "UNAUTHENTICATED",
    }
  }
  if (statusCode === 403) {
    return {
      statusCode,
      message,
      openaiType: "permission_error",
      anthropicType: "permission_error",
      geminiStatus: "PERMISSION_DENIED",
    }
  }
  if (statusCode === 400 || statusCode === 413 || statusCode === 422) {
    return {
      statusCode,
      message,
      openaiType: "invalid_request_error",
      anthropicType: "invalid_request_error",
      geminiStatus: "INVALID_ARGUMENT",
    }
  }
  if (statusCode === 404) {
    return {
      statusCode,
      message,
      openaiType: "not_found_error",
      anthropicType: "not_found_error",
      geminiStatus: "NOT_FOUND",
    }
  }
  return {
    statusCode: statusCode >= 400 && statusCode <= 599 ? statusCode : 502,
    message,
    openaiType: "upstream_error",
    anthropicType: "api_error",
    geminiStatus: "UNAVAILABLE",
  }
}

function buildAnthropicGatewayErrorResponse(
  auth: AuthContext | undefined,
  info: ReturnType<typeof inferHttpError>
): {
  statusCode: number
  anthropicType: string
  message: string
  noRetryHeader: boolean
} {
  const isEphemeralHarness = String(auth?.apiKeyId || "").startsWith("ephemeral:")
  return {
    statusCode: info.statusCode,
    anthropicType: info.anthropicType,
    noRetryHeader: isEphemeralHarness,
    message: info.message,
  }
}

function isOpenCodeInternalTitleGenRequest(
  auth: AuthContext | undefined,
  canonical: CanonicalChatRequest
): boolean {
  if (!String(auth?.apiKeyId || "").startsWith("ephemeral:opencode:")) return false
  if (canonical.tools && canonical.tools.length > 0) return false
  const firstSys = canonical.messages.find((m) => m.role === "system")
  if (!firstSys || typeof firstSys.content !== "string") return false
  return /^you are a title generator\.\s*you output only a thread title\./i.test(
    firstSys.content.trim()
  )
}

function parseOpenAIToolChoice(raw: unknown): CanonicalChatRequest["toolChoice"] {
  if (typeof raw === "string") {
    if (raw === "auto" || raw === "none" || raw === "required") return raw
    return undefined
  }
  if (raw && typeof raw === "object") {
    const obj = raw as Record<string, unknown>
    if (obj.type === "function") {
      const fn = obj.function as Record<string, unknown> | undefined
      if (fn && typeof fn.name === "string" && fn.name) {
        return { name: fn.name }
      }
      if (typeof obj.name === "string" && obj.name) {
        return { name: obj.name }
      }
    }
    if (typeof obj.name === "string" && obj.name) {
      return { name: obj.name }
    }
  }
  return undefined
}

function parseAnthropicToolChoice(raw: unknown): CanonicalChatRequest["toolChoice"] {
  if (typeof raw === "string") {
    if (raw === "auto" || raw === "none") return raw
    if (raw === "any" || raw === "required") return "required"
    return undefined
  }
  if (raw && typeof raw === "object") {
    const obj = raw as Record<string, unknown>
    const t = String(obj.type || "")
    if (t === "auto") return "auto"
    if (t === "none") return "none"
    if (t === "any") return "required"
    if (t === "tool" && typeof obj.name === "string" && obj.name) {
      return { name: obj.name }
    }
  }
  return undefined
}

function normalizeOpenAIRole(rawRole: unknown): CanonicalMessage["role"] {
  const r = String(rawRole || "user").toLowerCase()
  if (r === "developer" || r === "system") return "system"
  if (r === "assistant") return "assistant"
  if (r === "tool") return "tool"
  return "user"
}

function parseOpenAIMessageContent(rawContent: unknown): CanonicalMessage["content"] {
  if (typeof rawContent === "string") return rawContent
  if (!Array.isArray(rawContent)) return ""
  const parts: CanonicalContentPart[] = []
  let hasMedia = false
  for (const item of rawContent as Array<Record<string, unknown>>) {
    if (!item || typeof item !== "object") continue
    const t = String(item.type || "")
    if ((t === "text" || t === "input_text" || t === "output_text") && typeof item.text === "string") {
      parts.push({ type: "text", text: item.text })
    } else if (t === "image_url" || t === "input_image") {
      let url = ""
      if (typeof item.image_url === "string") {
        url = item.image_url
      } else if (item.image_url && typeof item.image_url === "object") {
        url = String((item.image_url as Record<string, unknown>).url || "")
      } else if (typeof item.url === "string") {
        url = item.url
      }
      if (url) {
        parts.push({ type: "image_url", url })
        hasMedia = true
      }
    }
  }
  if (!hasMedia) {
    return parts.map((p) => (p.type === "text" ? p.text : "")).join("\n")
  }
  return parts
}

function parseOpenAIMessages(rawMessages: unknown[]): CanonicalMessage[] {
  const out: CanonicalMessage[] = []
  const toolNameById = new Map<string, string>()

  for (const m of rawMessages) {
    if (!m || typeof m !== "object") continue
    const obj = m as Record<string, unknown>
    const role = normalizeOpenAIRole(obj.role)
    const content = parseOpenAIMessageContent(obj.content)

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

interface ParsedNamespaceToolInfo {
  namespace: string
  name: string
  isCustom?: boolean
}

function parseOpenAITools(
  rawTools: unknown,
  outMeta?: {
    customToolNames?: Set<string>
    namespaceToolMap?: Map<string, ParsedNamespaceToolInfo>
    shortNameNamespaceMap?: Map<string, ParsedNamespaceToolInfo | null>
  }
): CanonicalToolDefinition[] | undefined {
  if (!Array.isArray(rawTools)) return undefined
  const defs: CanonicalToolDefinition[] = []
  const topLevelNames = new Set<string>()

  const pushSingleTool = (
    raw: Record<string, unknown>,
    namespacePrefix?: string
  ): void => {
    const qualify = (rawName: string): { canonicalName: string; shortName: string } => {
      const clean = rawName.trim()
      if (!namespacePrefix) {
        topLevelNames.add(clean)
        return { canonicalName: clean, shortName: clean }
      }
      const canonicalName = clean.startsWith(`${namespacePrefix}__`)
        ? clean
        : `${namespacePrefix}__${clean}`
      return { canonicalName, shortName: clean }
    }

    const recordNamespace = (canonicalName: string, shortName: string, isCustom = false) => {
      if (!namespacePrefix) return
      const info: ParsedNamespaceToolInfo = { namespace: namespacePrefix, name: shortName, isCustom }
      outMeta?.namespaceToolMap?.set(canonicalName, info)
      if (outMeta?.shortNameNamespaceMap) {
        if (outMeta.shortNameNamespaceMap.has(shortName)) {
          // Ambiguous short name across multiple namespaces — disable unqualified fallback
          outMeta.shortNameNamespaceMap.set(shortName, null)
        } else {
          outMeta.shortNameNamespaceMap.set(shortName, info)
        }
      }
    }

    if (raw.function && typeof raw.function === "object") {
      const fn = raw.function as Record<string, unknown>
      const rawName = String(fn.name || "")
      if (!rawName.trim()) return
      const { canonicalName, shortName } = qualify(rawName)
      recordNamespace(canonicalName, shortName, false)
      defs.push({
        name: canonicalName,
        description: fn.description ? String(fn.description) : undefined,
        parameters: (fn.parameters as Record<string, unknown>) || { type: "object", properties: {} },
      })
    } else if (raw.type === "function" && typeof raw.name === "string" && raw.name.trim()) {
      const { canonicalName, shortName } = qualify(raw.name)
      recordNamespace(canonicalName, shortName, false)
      defs.push({
        name: canonicalName,
        description: raw.description ? String(raw.description) : undefined,
        parameters: (raw.parameters as Record<string, unknown>) || { type: "object", properties: {} },
      })
    } else if (raw.type === "custom" && typeof raw.name === "string" && raw.name.trim()) {
      const { canonicalName, shortName } = qualify(raw.name)
      outMeta?.customToolNames?.add(canonicalName)
      recordNamespace(canonicalName, shortName, true)
      const format = raw.format && typeof raw.format === "object" ? (raw.format as Record<string, unknown>) : undefined
      const rawParams =
        raw.parameters && typeof raw.parameters === "object" && !Array.isArray(raw.parameters)
          ? (raw.parameters as Record<string, unknown>)
          : {
              type: "object",
              properties: {
                input: {
                  type: "string",
                  ...(format && typeof format.type === "string"
                    ? { description: `Raw ${String(format.syntax || format.type)} input payload` }
                    : {}),
                },
              },
              required: ["input"],
            }
      let description = typeof raw.description === "string" ? raw.description : ""
      if (!description && format && typeof format.definition === "string" && format.definition.trim()) {
        description = `Custom tool (${String(format.syntax || format.type || "text")}):\n${format.definition.slice(0, 1500)}`
      }
      defs.push({
        name: canonicalName,
        description: description || undefined,
        parameters: rawParams,
      })
    }
  }

  for (const raw of rawTools as Array<Record<string, unknown>>) {
    if (!raw || typeof raw !== "object") continue
    if (raw.type === "namespace" && typeof raw.name === "string" && raw.name.trim() && Array.isArray(raw.tools)) {
      const ns = raw.name.trim()
      for (const sub of raw.tools as Array<Record<string, unknown>>) {
        if (!sub || typeof sub !== "object") continue
        pushSingleTool(sub, ns)
      }
      continue
    }
    pushSingleTool(raw)
  }

  // Never let short-name fallback shadow an explicit top-level tool name
  if (outMeta?.shortNameNamespaceMap) {
    for (const top of topLevelNames) {
      outMeta.shortNameNamespaceMap.delete(top)
    }
  }

  return defs.length > 0 ? defs : undefined
}

function extractCustomToolInput(rawArguments: string): string {
  const trimmed = (rawArguments || "").trim()
  if (!trimmed) return ""
  try {
    const parsed = JSON.parse(trimmed)
    if (typeof parsed === "string") return parsed
    if (parsed && typeof parsed === "object" && !Array.isArray(parsed)) {
      const obj = parsed as Record<string, unknown>
      if (typeof obj.input === "string") return obj.input
      if (typeof obj.patch === "string") return obj.patch
      const keys = Object.keys(obj)
      if (keys.length === 1 && typeof obj[keys[0]] === "string") {
        return obj[keys[0]] as string
      }
    }
  } catch {
    // Already raw non-JSON text payload
  }
  return rawArguments
}

function parseResponsesInput(rawInput: unknown): CanonicalMessage[] {
  if (typeof rawInput === "string") {
    return [{ role: "user", content: rawInput }]
  }
  if (!Array.isArray(rawInput)) return []

  const out: CanonicalMessage[] = []
  const toolNameByCallId = new Map<string, string>()
  let pendingReasoning = ""

  for (const raw of rawInput) {
    if (typeof raw === "string") {
      out.push({ role: "user", content: raw })
      continue
    }
    if (!raw || typeof raw !== "object") continue
    const item = raw as Record<string, unknown>
    const itemType = typeof item.type === "string" ? item.type : ""

    if (itemType === "reasoning") {
      const parts: string[] = []
      if (Array.isArray(item.summary)) {
        for (const s of item.summary as Array<unknown>) {
          if (typeof s === "string" && s) parts.push(s)
          else if (s && typeof s === "object" && typeof (s as Record<string, unknown>).text === "string") {
            parts.push(String((s as Record<string, unknown>).text))
          }
        }
      } else if (Array.isArray(item.content)) {
        for (const s of item.content as Array<unknown>) {
          if (s && typeof s === "object" && typeof (s as Record<string, unknown>).text === "string") {
            parts.push(String((s as Record<string, unknown>).text))
          }
        }
      } else if (typeof item.text === "string" && item.text) {
        parts.push(item.text)
      }
      if (parts.length > 0) {
        pendingReasoning = pendingReasoning ? `${pendingReasoning}\n${parts.join("\n")}` : parts.join("\n")
      }
      continue
    }

    if (itemType === "function_call" || itemType === "custom_tool_call") {
      const callId = String(item.call_id || item.id || generateId("call"))
      const rawName = String(item.name || "").trim()
      const rawNs = typeof item.namespace === "string" ? item.namespace.trim() : ""
      const name = rawNs && rawName && !rawName.startsWith(`${rawNs}__`) ? `${rawNs}__${rawName}` : rawName
      let args: string
      if (itemType === "custom_tool_call") {
        if (typeof item.input === "string") {
          args = JSON.stringify({ input: item.input })
        } else if (item.input !== undefined && item.input !== null) {
          args = JSON.stringify(
            typeof item.input === "object" && !Array.isArray(item.input) ? item.input : { input: item.input }
          )
        } else if (typeof item.arguments === "string") {
          args = item.arguments
        } else {
          args = JSON.stringify(item.arguments ?? { input: "" })
        }
      } else {
        args =
          typeof item.arguments === "string"
            ? item.arguments
            : JSON.stringify(item.arguments ?? {})
      }
      if (name) toolNameByCallId.set(callId, name)

      const tc: CanonicalToolCall = { id: callId, name, arguments: args }
      const prev = out[out.length - 1]
      if (prev && prev.role === "assistant") {
        prev.toolCalls = [...(prev.toolCalls || []), tc]
        if (pendingReasoning) {
          prev.thinking = prev.thinking ? `${prev.thinking}\n${pendingReasoning}` : pendingReasoning
          pendingReasoning = ""
        }
      } else {
        out.push({
          role: "assistant",
          content: "",
          thinking: pendingReasoning || undefined,
          toolCalls: [tc],
        })
        pendingReasoning = ""
      }
      continue
    }

    if (itemType === "function_call_output" || itemType === "custom_tool_call_output") {
      const callId = String(item.call_id || item.id || "")
      let content: CanonicalMessage["content"] = ""
      if (typeof item.output === "string") {
        content = item.output
      } else if (Array.isArray(item.output)) {
        content = parseOpenAIMessageContent(item.output)
      } else if (item.output !== undefined && item.output !== null) {
        content = JSON.stringify(item.output)
      }
      out.push({
        role: "tool",
        toolCallId: callId,
        toolName: toolNameByCallId.get(callId) || "tool",
        content,
      })
      continue
    }

    if (itemType === "message" || typeof item.role === "string") {
      const role = normalizeOpenAIRole(item.role)
      const content = parseOpenAIMessageContent(item.content)
      const msg: CanonicalMessage = { role, content }
      if (role === "assistant" && pendingReasoning) {
        msg.thinking = pendingReasoning
        pendingReasoning = ""
      }
      if (Array.isArray(item.tool_calls)) {
        msg.toolCalls = (item.tool_calls as Array<Record<string, unknown>>).map((tc) => {
          const fn = (tc.function as Record<string, unknown>) || {}
          const id = String(tc.id || generateId("call"))
          const name = String(fn.name || tc.name || "")
          if (name) toolNameByCallId.set(id, name)
          return {
            id,
            name,
            arguments:
              typeof fn.arguments === "string"
                ? fn.arguments
                : JSON.stringify(fn.arguments ?? tc.arguments ?? {}),
          }
        })
      }
      if (role === "tool") {
        const callId = item.tool_call_id ? String(item.tool_call_id) : undefined
        msg.toolCallId = callId
        msg.toolName = item.name ? String(item.name) : callId ? toolNameByCallId.get(callId) : undefined
      }
      out.push(msg)
    }
  }

  return out
}

function parseAnthropicMediaBlock(block: Record<string, unknown>): CanonicalContentPart | null {
  const source = block.source as Record<string, unknown> | undefined
  if (!source || typeof source !== "object") return null

  if (block.type === "image") {
    if (source.type === "base64" && typeof source.data === "string" && source.data) {
      const mimeType = typeof source.media_type === "string" && source.media_type ? source.media_type : "image/png"
      return {
        type: "image_url",
        url: `data:${mimeType};base64,${source.data}`,
        mimeType,
      }
    }
    if (source.type === "url" && typeof source.url === "string" && source.url) {
      return { type: "image_url", url: source.url }
    }
    return null
  }

  if (block.type === "document") {
    const title = typeof block.title === "string" && block.title ? block.title : "document.pdf"
    if (source.type === "base64" && typeof source.data === "string" && source.data) {
      const mimeType =
        typeof source.media_type === "string" && source.media_type ? source.media_type : "application/pdf"
      return {
        type: "image_url",
        url: `data:${mimeType};base64,${source.data}`,
        mimeType,
        name: title,
      }
    }
    if (source.type === "text" && typeof source.data === "string") {
      return { type: "text", text: source.data }
    }
    if (source.type === "url" && typeof source.url === "string" && source.url) {
      return {
        type: "image_url",
        url: source.url,
        mimeType: "application/pdf",
        name: title,
      }
    }
  }

  return null
}

function parseAnthropicToolResultContent(rawContent: unknown): CanonicalMessage["content"] {
  if (typeof rawContent === "string") return rawContent
  if (rawContent === undefined || rawContent === null) return ""
  if (!Array.isArray(rawContent)) return JSON.stringify(rawContent)

  const parts: CanonicalContentPart[] = []
  let hasMedia = false

  for (const item of rawContent) {
    if (typeof item === "string") {
      if (item) parts.push({ type: "text", text: item })
      continue
    }
    if (!item || typeof item !== "object") continue
    const block = item as Record<string, unknown>
    if (block.type === "text" && typeof block.text === "string") {
      parts.push({ type: "text", text: block.text })
    } else if (block.type === "image" || block.type === "document") {
      const mediaPart = parseAnthropicMediaBlock(block)
      if (mediaPart) {
        parts.push(mediaPart)
        if (mediaPart.type === "image_url") hasMedia = true
      }
    } else if (typeof block.text === "string") {
      parts.push({ type: "text", text: block.text })
    } else {
      parts.push({ type: "text", text: JSON.stringify(block) })
    }
  }

  if (!hasMedia) {
    return parts.map((p) => (p.type === "text" ? p.text : "")).join("\n")
  }
  return parts
}

function parseAnthropicMessagesAndSystem(body: Record<string, unknown>): {
  messages: CanonicalMessage[]
  systemBlocks?: CanonicalSystemBlock[]
} {
  const messages: CanonicalMessage[] = []
  let systemBlocks: CanonicalSystemBlock[] | undefined

  if (typeof body.system === "string" && body.system) {
    messages.push({ role: "system", content: body.system })
  } else if (Array.isArray(body.system)) {
    const parsedBlocks: CanonicalSystemBlock[] = []
    const textParts: string[] = []
    for (const s of body.system as Array<Record<string, unknown>>) {
      if (!s || typeof s !== "object") continue
      if (typeof s.text !== "string") continue
      textParts.push(s.text)
      const cc = s.cache_control as Record<string, unknown> | undefined
      const cacheControl =
        cc && cc.type === "ephemeral"
          ? {
              type: "ephemeral" as const,
              ...(typeof cc.ttl === "string" && cc.ttl ? { ttl: cc.ttl } : {}),
            }
          : undefined
      parsedBlocks.push({
        type: "text",
        text: s.text,
        ...(cacheControl ? { cacheControl } : {}),
      })
    }
    if (parsedBlocks.length > 0) {
      systemBlocks = parsedBlocks
      const joined = textParts.filter(Boolean).join("\n\n")
      if (joined) messages.push({ role: "system", content: joined })
    }
  }

  if (Array.isArray(body.messages)) {
    const toolNameById = new Map<string, string>()
    for (const m of body.messages as Array<Record<string, unknown>>) {
      if (!m || typeof m !== "object") continue
      const role = m.role === "assistant" ? "assistant" : "user"
      if (typeof m.content === "string") {
        messages.push({ role, content: m.content })
      } else if (Array.isArray(m.content)) {
        const contentParts: CanonicalContentPart[] = []
        let hasMedia = false
        const thinkingParts: string[] = []
        let thinkingSignature = ""
        const redactedThinking: string[] = []
        const thinkingBlocks: CanonicalThinkingBlock[] = []
        const toolCalls: CanonicalToolCall[] = []

        for (const block of m.content as Array<Record<string, unknown>>) {
          if (!block || typeof block !== "object") continue
          if (block.type === "thinking") {
            const tText = typeof block.thinking === "string" ? block.thinking : ""
            const sig =
              typeof block.signature === "string" && block.signature ? block.signature : undefined
            if (tText) thinkingParts.push(tText)
            if (sig) thinkingSignature = sig
            thinkingBlocks.push({
              type: "thinking",
              thinking: tText,
              ...(sig ? { signature: sig } : {}),
            })
          } else if (block.type === "redacted_thinking") {
            if (typeof block.data === "string" && block.data) {
              redactedThinking.push(block.data)
              thinkingBlocks.push({ type: "redacted_thinking", data: block.data })
            }
          } else if (block.type === "text" && typeof block.text === "string") {
            contentParts.push({ type: "text", text: block.text })
          } else if (block.type === "image" || block.type === "document") {
            const mediaPart = parseAnthropicMediaBlock(block)
            if (mediaPart) {
              contentParts.push(mediaPart)
              if (mediaPart.type === "image_url") hasMedia = true
            }
          } else if (block.type === "tool_use") {
            const id = String(block.id || generateId("toolu"))
            const name = String(block.name || "")
            if (name) toolNameById.set(id, name)
            toolCalls.push({
              id,
              name,
              arguments: JSON.stringify(block.input ?? {}),
            })
          } else if (block.type === "tool_result") {
            const toolUseId = String(block.tool_use_id || "")
            messages.push({
              role: "tool",
              toolCallId: toolUseId,
              toolName: toolNameById.get(toolUseId) || "tool",
              content: parseAnthropicToolResultContent(block.content),
              ...(block.is_error === true ? { toolError: true } : {}),
            })
          }
        }

        if (contentParts.length > 0 || toolCalls.length > 0 || thinkingBlocks.length > 0) {
          const finalContent: CanonicalMessage["content"] = hasMedia
            ? contentParts
            : contentParts.map((p) => (p.type === "text" ? p.text : "")).join("\n")
          messages.push({
            role,
            content: finalContent,
            thinking: thinkingParts.length > 0 ? thinkingParts.join("") : undefined,
            thinkingSignature: thinkingSignature || undefined,
            redactedThinking: redactedThinking.length > 0 ? redactedThinking : undefined,
            thinkingBlocks: thinkingBlocks.length > 0 ? thinkingBlocks : undefined,
            toolCalls: toolCalls.length > 0 ? toolCalls : undefined,
          })
        }
      }
    }
  }

  return { messages, systemBlocks }
}

function buildAnthropicUsage(u: CanonicalUsage): {
  input_tokens: number
  output_tokens: number
  cache_read_input_tokens: number
  cache_creation_input_tokens: number
} {
  const cacheRead = Math.max(0, u.cachedTokens || 0)
  const cacheCreate = Math.max(0, u.cacheWriteTokens || 0)
  const uncachedIn = Math.max(0, (u.inputTokens || 0) - cacheRead - cacheCreate)
  return {
    input_tokens: uncachedIn,
    output_tokens: Math.max(0, u.outputTokens || 0),
    cache_read_input_tokens: cacheRead,
    cache_creation_input_tokens: cacheCreate,
  }
}

function estimateAnthropicInputTokens(body: Record<string, unknown>): number {
  let chars = 0
  let mediaTokens = 0

  const countMediaOrBlock = (block: unknown): void => {
    if (typeof block === "string") {
      chars += block.length
      return
    }
    if (!block || typeof block !== "object") return
    const b = block as Record<string, unknown>
    if (b.type === "text" && typeof b.text === "string") {
      chars += b.text.length
    } else if (b.type === "thinking" && typeof b.thinking === "string") {
      chars += b.thinking.length
    } else if (b.type === "redacted_thinking") {
      mediaTokens += 256
    } else if (b.type === "image") {
      mediaTokens += 1600
    } else if (b.type === "document") {
      const src = b.source as Record<string, unknown> | undefined
      if (src?.type === "text" && typeof src.data === "string") {
        chars += src.data.length
      } else {
        mediaTokens += 2000
      }
    } else if (b.type === "tool_use") {
      chars += String(b.name || "").length + 16
      if (b.input !== undefined) {
        try {
          chars += JSON.stringify(b.input).length
        } catch {
          // ignore
        }
      }
    } else if (b.type === "tool_result") {
      chars += 16
      if (typeof b.content === "string") {
        chars += b.content.length
      } else if (Array.isArray(b.content)) {
        for (const sub of b.content) countMediaOrBlock(sub)
      } else if (b.content !== undefined && b.content !== null) {
        try {
          chars += JSON.stringify(b.content).length
        } catch {
          // ignore
        }
      }
    } else if (typeof b.text === "string") {
      chars += b.text.length
    }
  }

  if (typeof body.system === "string") {
    chars += body.system.length
  } else if (Array.isArray(body.system)) {
    for (const s of body.system) countMediaOrBlock(s)
  }

  if (Array.isArray(body.messages)) {
    for (const m of body.messages as Array<Record<string, unknown>>) {
      if (!m || typeof m !== "object") continue
      chars += 12 // role / framing overhead
      if (typeof m.content === "string") {
        chars += m.content.length
      } else if (Array.isArray(m.content)) {
        for (const blk of m.content) countMediaOrBlock(blk)
      }
    }
  }

  if (Array.isArray(body.tools)) {
    for (const t of body.tools as Array<Record<string, unknown>>) {
      if (!t || typeof t !== "object") continue
      chars += String(t.name || "").length + String(t.description || "").length + 24
      if (t.input_schema !== undefined) {
        try {
          chars += JSON.stringify(t.input_schema).length
        } catch {
          // ignore
        }
      }
    }
  }

  return Math.ceil(chars / 3.5) + mediaTokens
}

function isClearlyNonAdaptiveAnthropicTarget(model: string): boolean {
  const lower = (model || "").trim().toLowerCase()
  if (!lower || lower === "auto") return false
  if (
    /^(?:zcode|openai|codex|deepseek|glm|gemini|antigravity|openrouter|copilot|xai|kimi|custom_openai|cliproxyapi):/i.test(
      lower
    )
  ) {
    return true
  }
  if (lower.includes("/")) return true
  if (/^(?:gpt-|o[134](?:-|$)|deepseek|glm-|gemini-|qwen|llama|mistral|mixtral|grok|kimi|moonshot)/i.test(lower)) {
    return true
  }
  if (/claude-(?:2|instant|3-(?:opus|sonnet|haiku)|3[.-]5-|3[.-]7-)/i.test(lower)) return true
  if (/claude-(?:opus|sonnet|haiku)-4[.-][0-5](?:$|-)/i.test(lower)) return true
  return false
}

function estimateGeminiInputTokens(rawBody: Record<string, unknown>): number {
  const body =
    rawBody.generateContentRequest && typeof rawBody.generateContentRequest === "object"
      ? (rawBody.generateContentRequest as Record<string, unknown>)
      : rawBody
  let chars = 0
  let mediaTokens = 0

  const countPart = (part: unknown): void => {
    if (typeof part === "string") {
      chars += part.length
      return
    }
    if (!part || typeof part !== "object") return
    const p = part as Record<string, unknown>
    if (typeof p.text === "string") chars += p.text.length
    if (typeof p.thought === "string") chars += p.thought.length
    const inlineData = (p.inlineData || p.inline_data) as Record<string, unknown> | undefined
    if (inlineData && typeof inlineData === "object") {
      const mime = String(inlineData.mimeType || inlineData.mime_type || "").toLowerCase()
      mediaTokens += mime === "application/pdf" ? 2000 : 1600
    }
    const fileData = (p.fileData || p.file_data) as Record<string, unknown> | undefined
    if (fileData && typeof fileData === "object") {
      mediaTokens += 1600
    }
    const fnCall = (p.functionCall || p.function_call) as Record<string, unknown> | undefined
    if (fnCall && typeof fnCall === "object") {
      chars += String(fnCall.name || "").length + 16
      if (fnCall.args !== undefined) {
        try {
          chars += JSON.stringify(fnCall.args).length
        } catch {
          // ignore
        }
      }
    }
    const fnResp = (p.functionResponse || p.function_response) as Record<string, unknown> | undefined
    if (fnResp && typeof fnResp === "object") {
      chars += String(fnResp.name || "").length + 16
      if (fnResp.response !== undefined) {
        try {
          chars +=
            typeof fnResp.response === "string"
              ? fnResp.response.length
              : JSON.stringify(fnResp.response).length
        } catch {
          // ignore
        }
      }
      if (Array.isArray(fnResp.parts)) {
        for (const sub of fnResp.parts) countPart(sub)
      }
    }
  }

  const sysInstr = (body.systemInstruction || body.system_instruction) as Record<string, unknown> | string | undefined
  if (typeof sysInstr === "string") {
    chars += sysInstr.length
  } else if (sysInstr && typeof sysInstr === "object" && Array.isArray(sysInstr.parts)) {
    for (const p of sysInstr.parts) countPart(p)
  }

  if (Array.isArray(body.contents)) {
    for (const c of body.contents as Array<Record<string, unknown>>) {
      if (!c || typeof c !== "object") continue
      chars += 12
      if (Array.isArray(c.parts)) {
        for (const p of c.parts) countPart(p)
      }
    }
  }

  if (Array.isArray(body.tools)) {
    for (const t of body.tools as Array<Record<string, unknown>>) {
      if (!t || typeof t !== "object") continue
      const decls = (t.functionDeclarations || t.function_declarations) as
        | Array<Record<string, unknown>>
        | undefined
      if (!Array.isArray(decls)) continue
      for (const fd of decls) {
        if (!fd || typeof fd !== "object") continue
        chars += String(fd.name || "").length + String(fd.description || "").length + 24
        const params = fd.parameters || fd.parametersJsonSchema
        if (params !== undefined) {
          try {
            chars += JSON.stringify(params).length
          } catch {
            // ignore
          }
        }
      }
    }
  }

  return Math.max(1, Math.ceil(chars / 3.5) + mediaTokens)
}

function parseGeminiRequest(
  model: string,
  body: Record<string, unknown>
): CanonicalChatRequest {
  const messages: CanonicalMessage[] = []
  const sysInstr = (body.systemInstruction || body.system_instruction) as
    | Record<string, unknown>
    | string
    | undefined
  if (typeof sysInstr === "string" && sysInstr.trim()) {
    messages.push({ role: "system", content: sysInstr })
  } else if (sysInstr && typeof sysInstr === "object") {
    const parts = Array.isArray(sysInstr.parts) ? (sysInstr.parts as Array<{ text?: string }>) : []
    const sysText = parts.map((p) => (typeof p?.text === "string" ? p.text : "")).filter(Boolean).join("\n")
    if (sysText) messages.push({ role: "system", content: sysText })
  }

  const callIdQueueByName = new Map<string, string[]>()
  const enqueueCallId = (name: string, id: string) => {
    const q = callIdQueueByName.get(name) || []
    q.push(id)
    callIdQueueByName.set(name, q)
  }
  const dequeueCallId = (name: string): string | undefined => {
    const q = callIdQueueByName.get(name)
    return q && q.length > 0 ? q.shift() : undefined
  }

  if (Array.isArray(body.contents)) {
    for (const c of body.contents as Array<Record<string, unknown>>) {
      if (!c || typeof c !== "object") continue
      const role = c.role === "model" ? "assistant" : "user"
      const parts = Array.isArray(c.parts) ? (c.parts as Array<Record<string, unknown>>) : []

      const contentParts: CanonicalContentPart[] = []
      let hasMedia = false
      const thinkingParts: string[] = []
      let thinkingSignature = ""
      const toolCalls: CanonicalToolCall[] = []

      for (const p of parts) {
        if (!p || typeof p !== "object") continue
        const partSig =
          (typeof p.thoughtSignature === "string" && p.thoughtSignature) ||
          (typeof p.thought_signature === "string" && p.thought_signature) ||
          undefined

        if (p.thought === true && typeof p.text === "string") {
          thinkingParts.push(p.text)
          if (partSig) thinkingSignature = partSig
        } else if (typeof p.thought === "string" && p.thought) {
          thinkingParts.push(p.thought)
          if (partSig) thinkingSignature = partSig
        } else if (typeof p.text === "string") {
          contentParts.push({ type: "text", text: p.text })
        }

        const inlineData = (p.inlineData || p.inline_data) as Record<string, unknown> | undefined
        if (inlineData && typeof inlineData === "object") {
          const data = typeof inlineData.data === "string" ? inlineData.data : ""
          const mimeType = String(inlineData.mimeType || inlineData.mime_type || "image/png")
          if (data) {
            contentParts.push({
              type: "image_url",
              url: `data:${mimeType};base64,${data}`,
              mimeType,
            })
            hasMedia = true
          }
        }

        const fnCall = (p.functionCall || p.function_call) as Record<string, unknown> | undefined
        if (fnCall && typeof fnCall === "object") {
          const name = String(fnCall.name || "")
          const id = typeof fnCall.id === "string" && fnCall.id ? fnCall.id : generateId("call")
          if (name) enqueueCallId(name, id)
          toolCalls.push({
            id,
            name,
            arguments: JSON.stringify(fnCall.args ?? {}),
            ...(partSig ? { thoughtSignature: partSig } : {}),
          })
        }

        const fnResp = (p.functionResponse || p.function_response) as Record<string, unknown> | undefined
        if (fnResp && typeof fnResp === "object") {
          const name = String(fnResp.name || "tool")
          const id =
            typeof fnResp.id === "string" && fnResp.id
              ? fnResp.id
              : dequeueCallId(name) || generateId("call")
          const resp = fnResp.response
          const fnParts = Array.isArray(fnResp.parts) ? (fnResp.parts as Array<Record<string, unknown>>) : []

          const respContentParts: CanonicalContentPart[] = []
          let respHasMedia = false
          if (resp !== undefined && resp !== null) {
            const respStr = typeof resp === "string" ? resp : JSON.stringify(resp)
            if (respStr && (respStr !== "{}" || fnParts.length === 0)) {
              respContentParts.push({ type: "text", text: respStr })
            }
          }
          for (const sub of fnParts) {
            if (!sub || typeof sub !== "object") continue
            if (typeof sub.text === "string" && sub.text) {
              respContentParts.push({ type: "text", text: sub.text })
            }
            const subInline = (sub.inlineData || sub.inline_data) as Record<string, unknown> | undefined
            if (subInline && typeof subInline === "object") {
              const data = typeof subInline.data === "string" ? subInline.data : ""
              const mimeType = String(subInline.mimeType || subInline.mime_type || "image/png")
              if (data) {
                respContentParts.push({
                  type: "image_url",
                  url: `data:${mimeType};base64,${data}`,
                  mimeType,
                })
                respHasMedia = true
              }
            }
            const subFile = (sub.fileData || sub.file_data) as Record<string, unknown> | undefined
            if (subFile && typeof subFile === "object") {
              const fileUri = String(subFile.fileUri || subFile.file_uri || "")
              const mimeType = String(subFile.mimeType || subFile.mime_type || "")
              if (fileUri) {
                respContentParts.push({
                  type: "text",
                  text: `[file:${fileUri}${mimeType ? ` (${mimeType})` : ""}]`,
                })
              }
            }
          }

          let finalToolContent: CanonicalMessage["content"]
          if (respHasMedia) {
            finalToolContent = respContentParts
          } else if (respContentParts.length > 0) {
            finalToolContent = respContentParts.map((cp) => (cp.type === "text" ? cp.text : "")).join("\n")
          } else {
            finalToolContent = typeof resp === "string" ? resp : JSON.stringify(resp ?? {})
          }

          messages.push({
            role: "tool",
            toolCallId: id,
            toolName: name,
            content: finalToolContent,
          })
        }
      }

      if (contentParts.length > 0 || toolCalls.length > 0 || thinkingParts.length > 0) {
        const finalContent: CanonicalMessage["content"] = hasMedia
          ? contentParts
          : contentParts.map((p) => (p.type === "text" ? p.text : "")).join("\n")
        messages.push({
          role,
          content: finalContent,
          thinking: thinkingParts.length > 0 ? thinkingParts.join("") : undefined,
          thinkingSignature: thinkingSignature || undefined,
          toolCalls: toolCalls.length > 0 ? toolCalls : undefined,
        })
      }
    }
  }

function normalizeGeminiSchemaToJsonSchema(schema: unknown, depth = 0): Record<string, unknown> {
  if (!schema || typeof schema !== "object" || Array.isArray(schema) || depth > 12) {
    return { type: "object", properties: {} }
  }
  const src = schema as Record<string, unknown>
  const out: Record<string, unknown> = {}
  for (const [k, v] of Object.entries(src)) {
    if (v === undefined) continue
    if (k === "type" && typeof v === "string") {
      const lower = v.toLowerCase()
      out.type = lower === "type_unspecified" ? "string" : lower
      continue
    }
    if (k === "nullable") {
      // Standard JSON Schema 2020-12 / OpenAI / Anthropic reject OpenAPI 3.0 `nullable: true`;
      // handled cleanly below by omitting `nullable` (required fields stay intact).
      continue
    }
    if (k === "properties" && v && typeof v === "object" && !Array.isArray(v)) {
      const cleanProps: Record<string, unknown> = {}
      for (const [pk, pv] of Object.entries(v as Record<string, unknown>)) {
        cleanProps[pk] = normalizeGeminiSchemaToJsonSchema(pv, depth + 1)
      }
      out.properties = cleanProps
      continue
    }
    if (k === "items" && v && typeof v === "object") {
      out.items = Array.isArray(v)
        ? v.map((it) => normalizeGeminiSchemaToJsonSchema(it, depth + 1))
        : normalizeGeminiSchemaToJsonSchema(v, depth + 1)
      continue
    }
    if ((k === "anyOf" || k === "oneOf" || k === "allOf") && Array.isArray(v)) {
      out[k] = v.map((branch) => normalizeGeminiSchemaToJsonSchema(branch, depth + 1))
      continue
    }
    if (k === "additionalProperties" && v && typeof v === "object") {
      out.additionalProperties = normalizeGeminiSchemaToJsonSchema(v, depth + 1)
      continue
    }
    out[k] = v
  }
  if (out.type === "object" && !out.properties) {
    out.properties = {}
  }
  return out
}

  let tools: CanonicalToolDefinition[] | undefined
  if (Array.isArray(body.tools)) {
    const defs: CanonicalToolDefinition[] = []
    for (const toolEntry of body.tools as Array<Record<string, unknown>>) {
      if (!toolEntry || typeof toolEntry !== "object") continue
      const decls = (toolEntry.functionDeclarations || toolEntry.function_declarations) as
        | Array<Record<string, unknown>>
        | undefined
      if (!Array.isArray(decls)) continue
      for (const fd of decls) {
        if (!fd || typeof fd !== "object" || typeof fd.name !== "string" || !fd.name) continue
        const rawParams = fd.parametersJsonSchema || fd.parameters
        defs.push({
          name: fd.name,
          description: typeof fd.description === "string" ? fd.description : undefined,
          parameters: rawParams
            ? normalizeGeminiSchemaToJsonSchema(rawParams)
            : { type: "object", properties: {} },
        })
      }
    }
    if (defs.length > 0) tools = defs
  }

  let toolChoice: CanonicalChatRequest["toolChoice"]
  const toolConfig = (body.toolConfig || body.tool_config) as Record<string, unknown> | undefined
  const fcCfg = (toolConfig?.functionCallingConfig || toolConfig?.function_calling_config) as
    | Record<string, unknown>
    | undefined
  if (fcCfg && typeof fcCfg === "object") {
    const mode = String(fcCfg.mode || "").toUpperCase()
    const allowed = Array.isArray(fcCfg.allowedFunctionNames)
      ? (fcCfg.allowedFunctionNames as unknown[]).map(String).filter(Boolean)
      : Array.isArray(fcCfg.allowed_function_names)
        ? (fcCfg.allowed_function_names as unknown[]).map(String).filter(Boolean)
        : []
    if (mode === "NONE") toolChoice = "none"
    else if (mode === "AUTO") toolChoice = "auto"
    else if (mode === "ANY") toolChoice = allowed.length === 1 ? { name: allowed[0] } : "required"
  }

  const genCfg = (body.generationConfig || body.generation_config) as Record<string, unknown> | undefined
  const thinkingCfg = (genCfg?.thinkingConfig || genCfg?.thinking_config) as Record<string, unknown> | undefined
  const rawBudget =
    typeof thinkingCfg?.thinkingBudget === "number"
      ? thinkingCfg.thinkingBudget
      : typeof thinkingCfg?.thinking_budget === "number"
        ? thinkingCfg.thinking_budget
        : undefined
  const rawThinkingLevel = thinkingCfg?.thinkingLevel ?? thinkingCfg?.thinking_level
  const reasoningEffort = normalizeEffortLevel(rawThinkingLevel)
  const thinkingMode: CanonicalChatRequest["thinkingMode"] =
    rawBudget === 0 ? "disabled" : rawBudget && rawBudget > 0 ? "enabled" : undefined

  const stopRaw = genCfg?.stopSequences ?? genCfg?.stop_sequences
  const maxOut =
    typeof genCfg?.maxOutputTokens === "number"
      ? genCfg.maxOutputTokens
      : typeof genCfg?.max_output_tokens === "number"
        ? genCfg.max_output_tokens
        : undefined
  const topP =
    typeof genCfg?.topP === "number"
      ? genCfg.topP
      : typeof genCfg?.top_p === "number"
        ? genCfg.top_p
        : undefined
  const responseMimeType = String(
    genCfg?.responseMimeType ?? genCfg?.response_mime_type ?? ""
  ).trim().toLowerCase()
  const rawResponseSchema =
    genCfg?.responseJsonSchema ?? genCfg?.response_json_schema ?? genCfg?.responseSchema ?? genCfg?.response_schema
  if (responseMimeType === "application/json") {
    const schemaNote =
      rawResponseSchema && typeof rawResponseSchema === "object"
        ? `\nJSON Schema:\n${JSON.stringify(normalizeGeminiSchemaToJsonSchema(rawResponseSchema))}`
        : ""
    const jsonInstruction = `Respond ONLY with valid raw JSON (no markdown fences, no commentary).${schemaNote}`
    const existingSysIdx = messages.findIndex((m) => m.role === "system")
    if (existingSysIdx >= 0 && typeof messages[existingSysIdx].content === "string") {
      messages[existingSysIdx] = {
        ...messages[existingSysIdx],
        content: `${messages[existingSysIdx].content}\n\n${jsonInstruction}`,
      }
    } else {
      messages.unshift({ role: "system", content: jsonInstruction })
    }
  }

  return {
    model,
    messages,
    tools,
    toolChoice,
    temperature: typeof genCfg?.temperature === "number" ? genCfg.temperature : undefined,
    maxTokens: maxOut,
    topP,
    stop: Array.isArray(stopRaw) ? stopRaw.map(String) : undefined,
    thinkingBudget: rawBudget && rawBudget > 0 ? rawBudget : undefined,
    thinkingMode,
    reasoningEffort,
  }
}

function safeParseJsonObject(raw: string): Record<string, unknown> {
  try {
    const parsed = JSON.parse(raw || "{}")
    return parsed && typeof parsed === "object" && !Array.isArray(parsed)
      ? (parsed as Record<string, unknown>)
      : {}
  } catch {
    return {}
  }
}

function extractGatewaySessionId(
  req: FastifyRequest,
  body?: Record<string, unknown>
): string | undefined {
  if (req.auth?.ephemeralSessionId) return req.auth.ephemeralSessionId
  if (typeof body?.prompt_cache_key === "string" && body.prompt_cache_key.trim()) {
    return body.prompt_cache_key.trim().slice(0, 128)
  }
  for (const h of ["x-session-id", "session_id", "x-codex-session-id", "x-conversation-id"]) {
    const val = req.headers[h]
    const str = Array.isArray(val) ? val[0] : val
    if (typeof str === "string" && str.trim()) return str.trim().slice(0, 128)
  }
  return undefined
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

  // 2. OpenAI Chat Completions (/v1/chat/completions) — OpenCode & OpenAI-compatible clients
  app.post("/v1/chat/completions", { preHandler: authService.requireAuth }, async (req, reply) => {
    const body = (req.body || {}) as Record<string, unknown>
    const model = resolveGatewayEffectiveModel(req.auth!, String(body.model || "auto"))
    const quotaCheck = await authService.checkRateAndQuota(req.auth!, model)
    if (!quotaCheck.allowed) {
      return reply.code(quotaCheck.statusCode || 429).send({
        error: { message: quotaCheck.reason, type: "rate_limit_or_permission_error" },
      })
    }

    const { controller: ac, cleanup: cleanupAbort } = createRequestAbortController(req, reply)
    const canonical: CanonicalChatRequest = {
      model,
      messages: parseOpenAIMessages(Array.isArray(body.messages) ? body.messages : []),
      tools: parseOpenAITools(body.tools),
      toolChoice: parseOpenAIToolChoice(body.tool_choice),
      temperature: typeof body.temperature === "number" ? body.temperature : undefined,
      maxTokens:
        typeof body.max_completion_tokens === "number"
          ? body.max_completion_tokens
          : typeof body.max_tokens === "number"
            ? body.max_tokens
            : undefined,
      topP: typeof body.top_p === "number" ? body.top_p : undefined,
      stop:
        typeof body.stop === "string"
          ? [body.stop]
          : Array.isArray(body.stop)
            ? body.stop.map(String)
            : undefined,
      stream: Boolean(body.stream),
      reasoningEffort: resolveGatewayEffectiveEffort(
        req.auth!,
        normalizeEffortLevel(body.reasoning_effort),
        model
      ),
      sessionId: extractGatewaySessionId(req, body),
      signal: ac.signal,
    }

    // Fast-path OpenCode's throwaway internal title-generator call: Lessgravity manages session titles
    // natively, so short-circuiting this avoids concurrent rate-limit collisions and saves quota.
    if (isOpenCodeInternalTitleGenRequest(req.auth, canonical)) {
      cleanupAbort()
      const created = Math.floor(Date.now() / 1000)
      const synthId = generateId("chatcmpl")
      if (canonical.stream) {
        beginRawStream(reply, {
          "Content-Type": "text/event-stream; charset=utf-8",
          "Cache-Control": "no-cache",
          Connection: "keep-alive",
        })
        reply.raw.write(
          `data: ${JSON.stringify({
            id: synthId,
            object: "chat.completion.chunk",
            created,
            model,
            choices: [{ index: 0, delta: { role: "assistant", content: "Session" }, finish_reason: null }],
          })}\n\n`
        )
        reply.raw.write(
          `data: ${JSON.stringify({
            id: synthId,
            object: "chat.completion.chunk",
            created,
            model,
            choices: [{ index: 0, delta: {}, finish_reason: "stop" }],
          })}\n\n`
        )
        reply.raw.write("data: [DONE]\n\n")
        reply.raw.end()
        return
      }
      return {
        id: synthId,
        object: "chat.completion",
        created,
        model,
        choices: [
          {
            index: 0,
            message: { role: "assistant", content: "Session" },
            finish_reason: "stop",
          },
        ],
        usage: { prompt_tokens: 0, completion_tokens: 1, total_tokens: 1 },
      }
    }

    if (canonical.stream) {
      const created = Math.floor(Date.now() / 1000)
      let id = generateId("chatcmpl")
      let resolvedModel = model
      let streamStarted = false
      let roleEmitted = false
      let latestUsage: CanonicalUsage | null = null
      const toolIndexRemap = new Map<number, number>()
      const toolDeltaState = new Map<number, { emittedType: boolean; emittedId: boolean; emittedName: boolean }>()
      let nextToolIdx = 0

      const ensureStreamStarted = () => {
        if (streamStarted) return
        streamStarted = true
        beginRawStream(reply, {
          "Content-Type": "text/event-stream; charset=utf-8",
          "Cache-Control": "no-cache",
          Connection: "keep-alive",
        })
      }

      const emitRoleIfNeeded = () => {
        if (roleEmitted) return
        roleEmitted = true
        reply.raw.write(
          `data: ${JSON.stringify({
            id,
            object: "chat.completion.chunk",
            created,
            model: resolvedModel,
            choices: [{ index: 0, delta: { role: "assistant" }, finish_reason: null }],
          })}\n\n`
        )
      }

      try {
        for await (const chunk of router.dispatchChatStream(req.auth!, canonical, "openai", ac.signal, req.auth?.onStage)) {
          if (chunk.type === "meta") {
            id = chunk.id
            resolvedModel = chunk.resolvedModel
            continue
          }
          if (chunk.type === "usage") {
            latestUsage = chunk.usage
            continue
          }
          if (chunk.type === "thinking") {
            if (!chunk.delta) continue
            ensureStreamStarted()
            emitRoleIfNeeded()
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
            ensureStreamStarted()
            emitRoleIfNeeded()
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
            ensureStreamStarted()
            emitRoleIfNeeded()
            let mappedIndex = toolIndexRemap.get(chunk.index)
            if (mappedIndex === undefined) {
              mappedIndex = nextToolIdx++
              toolIndexRemap.set(chunk.index, mappedIndex)
            }
            let st = toolDeltaState.get(mappedIndex)
            if (!st) {
              st = { emittedType: false, emittedId: false, emittedName: false }
              toolDeltaState.set(mappedIndex, st)
            }

            const fnDelta: Record<string, unknown> = {}
            if (!st.emittedName && chunk.name) {
              fnDelta.name = chunk.name
              st.emittedName = true
            }
            if (chunk.argumentsDelta !== undefined) fnDelta.arguments = chunk.argumentsDelta
            else if (!st.emittedType) fnDelta.arguments = ""

            const tcDelta: Record<string, unknown> = {
              index: mappedIndex,
              ...(!st.emittedId && chunk.id ? { id: chunk.id } : {}),
              ...(!st.emittedType ? { type: "function" } : {}),
              function: fnDelta,
            }
            if (!st.emittedId && chunk.id) st.emittedId = true
            st.emittedType = true

            reply.raw.write(
              `data: ${JSON.stringify({
                id,
                object: "chat.completion.chunk",
                created,
                model: resolvedModel,
                choices: [
                  {
                    index: 0,
                    delta: { tool_calls: [tcDelta] },
                    finish_reason: null,
                  },
                ],
              })}\n\n`
            )
          } else if (chunk.type === "done") {
            ensureStreamStarted()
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
        ensureStreamStarted()
        if (latestUsage) {
          reply.raw.write(
            `data: ${JSON.stringify({
              id,
              object: "chat.completion.chunk",
              created,
              model: resolvedModel,
              choices: [],
              usage: {
                prompt_tokens: latestUsage.inputTokens,
                completion_tokens: latestUsage.outputTokens,
                total_tokens: latestUsage.inputTokens + latestUsage.outputTokens,
                prompt_tokens_details: {
                  cached_tokens: latestUsage.cachedTokens || 0,
                },
              },
            })}\n\n`
          )
        }
        reply.raw.write("data: [DONE]\n\n")
      } catch (err) {
        if (ac.signal.aborted && (reply.raw.destroyed || reply.raw.writableEnded)) {
          return
        }
        const info = inferHttpError(err)
        if (!streamStarted) {
          if (String(req.auth?.apiKeyId || "").startsWith("ephemeral:")) {
            reply.header("x-should-retry", "false")
          }
          return reply.code(info.statusCode).send({
            error: { message: info.message, type: info.openaiType },
          })
        }
        if (!reply.raw.writableEnded) {
          reply.raw.write(
            `data: ${JSON.stringify({ error: { message: info.message, type: info.openaiType } })}\n\n`
          )
        }
      } finally {
        cleanupAbort()
        if (streamStarted && !reply.raw.writableEnded) {
          reply.raw.end()
        }
      }
      return
    }

    try {
      const result = await router.dispatchChat(req.auth!, canonical, "openai", ac.signal)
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
          prompt_tokens_details: {
            cached_tokens: result.usage.cachedTokens || 0,
          },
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
      if (ac.signal.aborted && (reply.raw.destroyed || reply.raw.writableEnded)) {
        return
      }
      const info = inferHttpError(err)
      if (String(req.auth?.apiKeyId || "").startsWith("ephemeral:")) {
        reply.header("x-should-retry", "false")
      }
      return reply.code(info.statusCode).send({
        error: { message: info.message, type: info.openaiType },
      })
    } finally {
      cleanupAbort()
    }
  })

  // 3. OpenAI Responses API (/v1/responses) — full OpenAI Codex CLI compatibility!
  app.post("/v1/responses", { preHandler: authService.requireAuth }, async (req, reply) => {
    const body = (req.body || {}) as Record<string, unknown>
    const model = resolveGatewayEffectiveModel(req.auth!, String(body.model || "auto"))
    const quotaCheck = await authService.checkRateAndQuota(req.auth!, model)
    if (!quotaCheck.allowed) {
      return reply.code(quotaCheck.statusCode || 429).send({
        error: { message: quotaCheck.reason, type: "rate_limit_or_permission_error" },
      })
    }

    const { controller: ac, cleanup: cleanupAbort } = createRequestAbortController(req, reply)
    const messages: CanonicalMessage[] = []
    if (typeof body.instructions === "string" && body.instructions) {
      messages.push({ role: "system", content: body.instructions })
    }
    messages.push(...parseResponsesInput(body.input))

    const customToolNames = new Set<string>()
    const namespaceToolMap = new Map<string, ParsedNamespaceToolInfo>()
    const shortNameNamespaceMap = new Map<string, ParsedNamespaceToolInfo | null>()
    const parsedTools = parseOpenAITools(body.tools, {
      customToolNames,
      namespaceToolMap,
      shortNameNamespaceMap,
    })

    const resolveResponsesToolTarget = (
      canonicalName: string
    ): { name: string; namespace?: string; isCustom: boolean } => {
      const clean = (canonicalName || "").trim()
      const exactNs = namespaceToolMap.get(clean)
      if (exactNs) {
        return {
          name: exactNs.name,
          namespace: exactNs.namespace,
          isCustom: Boolean(exactNs.isCustom) || customToolNames.has(clean),
        }
      }
      const fallbackNs = shortNameNamespaceMap.get(clean)
      if (fallbackNs) {
        return {
          name: fallbackNs.name,
          namespace: fallbackNs.namespace,
          isCustom: Boolean(fallbackNs.isCustom),
        }
      }
      return {
        name: clean || "tool",
        isCustom: customToolNames.has(clean),
      }
    }

    const reasoningObj = body.reasoning as Record<string, unknown> | undefined
    const canonical: CanonicalChatRequest = {
      model,
      messages,
      tools: parsedTools,
      toolChoice: parseOpenAIToolChoice(body.tool_choice),
      temperature: typeof body.temperature === "number" ? body.temperature : undefined,
      topP: typeof body.top_p === "number" ? body.top_p : undefined,
      maxTokens: typeof body.max_output_tokens === "number" ? body.max_output_tokens : undefined,
      reasoningEffort: resolveGatewayEffectiveEffort(
        req.auth!,
        normalizeEffortLevel(reasoningObj?.effort),
        model
      ),
      stream: Boolean(body.stream),
      sessionId: extractGatewaySessionId(req, body),
      signal: ac.signal,
    }

    // Fast-path OpenCode's throwaway internal title-generator call: Lessgravity manages session titles
    // natively, so short-circuiting this avoids concurrent rate-limit collisions and saves quota.
    if (isOpenCodeInternalTitleGenRequest(req.auth, canonical)) {
      cleanupAbort()
      const created = Math.floor(Date.now() / 1000)
      const synthId = generateId("chatcmpl")
      if (canonical.stream) {
        beginRawStream(reply, {
          "Content-Type": "text/event-stream; charset=utf-8",
          "Cache-Control": "no-cache",
          Connection: "keep-alive",
        })
        reply.raw.write(
          `data: ${JSON.stringify({
            id: synthId,
            object: "chat.completion.chunk",
            created,
            model,
            choices: [{ index: 0, delta: { role: "assistant", content: "Session" }, finish_reason: null }],
          })}\n\n`
        )
        reply.raw.write(
          `data: ${JSON.stringify({
            id: synthId,
            object: "chat.completion.chunk",
            created,
            model,
            choices: [{ index: 0, delta: {}, finish_reason: "stop" }],
          })}\n\n`
        )
        reply.raw.write("data: [DONE]\n\n")
        reply.raw.end()
        return
      }
      return {
        id: synthId,
        object: "chat.completion",
        created,
        model,
        choices: [
          {
            index: 0,
            message: { role: "assistant", content: "Session" },
            finish_reason: "stop",
          },
        ],
        usage: { prompt_tokens: 0, completion_tokens: 1, total_tokens: 1 },
      }
    }

    if (canonical.stream) {
      const createdAt = Math.floor(Date.now() / 1000)
      let responseId = generateId("resp")
      let resolvedModel = model
      let streamStarted = false
      let sequenceNumber = 0
      let nextOutputIndex = 0
      const completedOutputItems: Array<Record<string, unknown>> = []
      let reasoningItem: { id: string; outputIndex: number; text: string } | null = null
      let textItem: { id: string; outputIndex: number; text: string } | null = null
      const toolItems = new Map<
        number,
        {
          id: string
          callId: string
          name: string
          namespace?: string
          nameResolved: boolean
          arguments: string
          outputIndex: number
          closed: boolean
          isCustom: boolean
        }
      >()
      let latestUsage: CanonicalUsage = { inputTokens: 0, outputTokens: 0, cachedTokens: 0 }
      let finishReason: "stop" | "tool_calls" | "length" = "stop"

      const writeEvent = (eventName: string, payload: Record<string, unknown>) => {
        reply.raw.write(
          `event: ${eventName}\ndata: ${JSON.stringify({
            type: eventName,
            sequence_number: sequenceNumber++,
            ...payload,
          })}\n\n`
        )
      }

      const ensureStreamStarted = () => {
        if (streamStarted) return
        streamStarted = true
        beginRawStream(reply, {
          "Content-Type": "text/event-stream; charset=utf-8",
          "Cache-Control": "no-cache",
          Connection: "keep-alive",
        })
        const baseResponse = {
          id: responseId,
          object: "response",
          created_at: createdAt,
          status: "in_progress",
          model: resolvedModel,
          output: [],
        }
        writeEvent("response.created", { response: baseResponse })
        writeEvent("response.in_progress", { response: baseResponse })
      }

      const closeReasoningItem = () => {
        if (!reasoningItem) return
        const { id, outputIndex, text } = reasoningItem
        writeEvent("response.reasoning_summary_text.done", {
          item_id: id,
          output_index: outputIndex,
          summary_index: 0,
          text,
        })
        writeEvent("response.reasoning_summary_part.done", {
          item_id: id,
          output_index: outputIndex,
          summary_index: 0,
          part: { type: "summary_text", text },
        })
        const doneItem = {
          id,
          type: "reasoning",
          status: "completed",
          summary: [{ type: "summary_text", text }],
        }
        writeEvent("response.output_item.done", {
          output_index: outputIndex,
          item: doneItem,
        })
        completedOutputItems.push(doneItem)
        reasoningItem = null
      }

      const closeTextItem = () => {
        if (!textItem) return
        const { id, outputIndex, text } = textItem
        writeEvent("response.output_text.done", {
          item_id: id,
          output_index: outputIndex,
          content_index: 0,
          text,
        })
        writeEvent("response.content_part.done", {
          item_id: id,
          output_index: outputIndex,
          content_index: 0,
          part: { type: "output_text", text, annotations: [] },
        })
        const doneItem = {
          id,
          type: "message",
          status: "completed",
          role: "assistant",
          content: [{ type: "output_text", text, annotations: [] }],
        }
        writeEvent("response.output_item.done", {
          output_index: outputIndex,
          item: doneItem,
        })
        completedOutputItems.push(doneItem)
        textItem = null
      }

      const closeAllToolItems = () => {
        for (const ti of toolItems.values()) {
          if (ti.closed) continue
          ti.closed = true
          if (ti.isCustom) {
            const finalInput = extractCustomToolInput(ti.arguments)
            if (finalInput) {
              writeEvent("response.custom_tool_call_input.delta", {
                item_id: ti.id,
                output_index: ti.outputIndex,
                delta: finalInput,
              })
            }
            writeEvent("response.custom_tool_call_input.done", {
              item_id: ti.id,
              output_index: ti.outputIndex,
              input: finalInput,
            })
            const doneItem = {
              id: ti.id,
              type: "custom_tool_call",
              call_id: ti.callId,
              name: ti.name,
              ...(ti.namespace ? { namespace: ti.namespace } : {}),
              input: finalInput,
              status: "completed",
            }
            writeEvent("response.output_item.done", {
              output_index: ti.outputIndex,
              item: doneItem,
            })
            completedOutputItems.push(doneItem)
            continue
          }
          const finalArgs = ti.arguments || "{}"
          writeEvent("response.function_call_arguments.done", {
            item_id: ti.id,
            output_index: ti.outputIndex,
            name: ti.name,
            arguments: finalArgs,
          })
          const doneItem = {
            id: ti.id,
            type: "function_call",
            call_id: ti.callId,
            name: ti.name,
            ...(ti.namespace ? { namespace: ti.namespace } : {}),
            arguments: finalArgs,
            status: "completed",
          }
          writeEvent("response.output_item.done", {
            output_index: ti.outputIndex,
            item: doneItem,
          })
          completedOutputItems.push(doneItem)
        }
      }

      try {
        for await (const chunk of router.dispatchChatStream(req.auth!, canonical, "openai_responses", ac.signal, req.auth?.onStage)) {
          if (chunk.type === "meta") {
            if (chunk.id.startsWith("resp_")) responseId = chunk.id
            resolvedModel = chunk.resolvedModel
            continue
          }
          if (chunk.type === "usage") {
            latestUsage = chunk.usage
            continue
          }
          if (chunk.type === "thinking") {
            if (!chunk.delta) continue
            ensureStreamStarted()
            if (!reasoningItem) {
              const outputIndex = nextOutputIndex++
              const id = generateId("rs")
              reasoningItem = { id, outputIndex, text: "" }
              writeEvent("response.output_item.added", {
                output_index: outputIndex,
                item: { id, type: "reasoning", status: "in_progress", summary: [] },
              })
              writeEvent("response.reasoning_summary_part.added", {
                item_id: id,
                output_index: outputIndex,
                summary_index: 0,
                part: { type: "summary_text", text: "" },
              })
            }
            reasoningItem.text += chunk.delta
            writeEvent("response.reasoning_summary_text.delta", {
              item_id: reasoningItem.id,
              output_index: reasoningItem.outputIndex,
              summary_index: 0,
              delta: chunk.delta,
            })
          } else if (chunk.type === "text") {
            if (!chunk.delta) continue
            ensureStreamStarted()
            closeReasoningItem()
            if (!textItem) {
              const outputIndex = nextOutputIndex++
              const id = generateId("msg")
              textItem = { id, outputIndex, text: "" }
              writeEvent("response.output_item.added", {
                output_index: outputIndex,
                item: { id, type: "message", status: "in_progress", role: "assistant", content: [] },
              })
              writeEvent("response.content_part.added", {
                item_id: id,
                output_index: outputIndex,
                content_index: 0,
                part: { type: "output_text", text: "", annotations: [] },
              })
            }
            textItem.text += chunk.delta
            writeEvent("response.output_text.delta", {
              item_id: textItem.id,
              output_index: textItem.outputIndex,
              content_index: 0,
              delta: chunk.delta,
            })
          } else if (chunk.type === "tool_call_delta") {
            ensureStreamStarted()
            closeReasoningItem()
            closeTextItem()
            let ti = toolItems.get(chunk.index)
            if (!ti) {
              const outputIndex = nextOutputIndex++
              const callId = chunk.id || generateId("call")
              const nameResolved = Boolean(chunk.name && chunk.name.trim())
              const target = nameResolved
                ? resolveResponsesToolTarget(chunk.name!.trim())
                : { name: "tool", namespace: undefined, isCustom: false }
              const id = generateId(target.isCustom ? "ctc" : "fc")
              ti = {
                id,
                callId,
                name: target.name,
                namespace: target.namespace,
                nameResolved,
                arguments: "",
                outputIndex,
                closed: false,
                isCustom: target.isCustom,
              }
              toolItems.set(chunk.index, ti)
              writeEvent("response.output_item.added", {
                output_index: outputIndex,
                item: target.isCustom
                  ? {
                      id,
                      type: "custom_tool_call",
                      call_id: callId,
                      name: target.name,
                      ...(target.namespace ? { namespace: target.namespace } : {}),
                      input: "",
                      status: "in_progress",
                    }
                  : {
                      id,
                      type: "function_call",
                      call_id: callId,
                      name: target.name,
                      ...(target.namespace ? { namespace: target.namespace } : {}),
                      arguments: "",
                      status: "in_progress",
                    },
              })
            } else {
              if (chunk.name && chunk.name.trim() && !ti.nameResolved) {
                const target = resolveResponsesToolTarget(chunk.name.trim())
                ti.name = target.name
                ti.namespace = target.namespace
                ti.nameResolved = true
                ti.isCustom = target.isCustom
              }
              if (chunk.id && !ti.callId) ti.callId = chunk.id
            }
            if (chunk.argumentsDelta) {
              ti.arguments += chunk.argumentsDelta
              if (!ti.isCustom) {
                writeEvent("response.function_call_arguments.delta", {
                  item_id: ti.id,
                  output_index: ti.outputIndex,
                  delta: chunk.argumentsDelta,
                })
              }
            }
          } else if (chunk.type === "done") {
            finishReason = chunk.finishReason
          }
        }

        ensureStreamStarted()
        closeReasoningItem()
        closeTextItem()
        closeAllToolItems()

        const fullOutputText = completedOutputItems
          .filter((i) => i.type === "message")
          .flatMap((i) => (Array.isArray(i.content) ? (i.content as Array<{ text?: string }>) : []))
          .map((c) => c.text || "")
          .join("")

        const finalStatus = finishReason === "length" ? "incomplete" : "completed"
        writeEvent("response.completed", {
          response: {
            id: responseId,
            object: "response",
            created_at: createdAt,
            status: finalStatus,
            ...(finalStatus === "incomplete"
              ? { incomplete_details: { reason: "max_output_tokens" } }
              : {}),
            model: resolvedModel,
            output_text: fullOutputText,
            output: completedOutputItems,
            usage: {
              input_tokens: latestUsage.inputTokens,
              input_tokens_details: { cached_tokens: latestUsage.cachedTokens || 0 },
              output_tokens: latestUsage.outputTokens,
              output_tokens_details: { reasoning_tokens: 0 },
              total_tokens: latestUsage.inputTokens + latestUsage.outputTokens,
            },
          },
        })
      } catch (err) {
        if (ac.signal.aborted && (reply.raw.destroyed || reply.raw.writableEnded)) {
          return
        }
        const info = inferHttpError(err)
        if (!streamStarted) {
          if (String(req.auth?.apiKeyId || "").startsWith("ephemeral:")) {
            reply.header("x-should-retry", "false")
          }
          return reply.code(info.statusCode).send({
            error: { message: info.message, type: info.openaiType },
          })
        }
        if (!reply.raw.writableEnded) {
          writeEvent("error", {
            message: info.message,
            code: info.openaiType,
            error: { message: info.message, type: info.openaiType },
          })
        }
      } finally {
        cleanupAbort()
        if (streamStarted && !reply.raw.writableEnded) {
          reply.raw.end()
        }
      }
      return
    }

    try {
      const result = await router.dispatchChat(req.auth!, canonical, "openai_responses", ac.signal)
      const output: Array<Record<string, unknown>> = []
      if (result.thinking) {
        output.push({
          id: generateId("rs"),
          type: "reasoning",
          status: "completed",
          summary: [{ type: "summary_text", text: result.thinking }],
        })
      }
      if (result.content || result.toolCalls.length === 0) {
        output.push({
          id: generateId("msg"),
          type: "message",
          status: "completed",
          role: "assistant",
          content: [{ type: "output_text", text: result.content, annotations: [] }],
        })
      }
      for (const tc of result.toolCalls) {
        const target = resolveResponsesToolTarget(tc.name)
        if (target.isCustom) {
          output.push({
            id: generateId("ctc"),
            type: "custom_tool_call",
            call_id: tc.id,
            name: target.name,
            ...(target.namespace ? { namespace: target.namespace } : {}),
            input: extractCustomToolInput(tc.arguments),
            status: "completed",
          })
        } else {
          output.push({
            id: generateId("fc"),
            type: "function_call",
            call_id: tc.id,
            name: target.name,
            ...(target.namespace ? { namespace: target.namespace } : {}),
            arguments: tc.arguments || "{}",
            status: "completed",
          })
        }
      }

      const finalStatus = result.finishReason === "length" ? "incomplete" : "completed"
      return {
        id: result.id.startsWith("resp_") ? result.id : generateId("resp"),
        object: "response",
        created_at: Math.floor(Date.now() / 1000),
        status: finalStatus,
        ...(finalStatus === "incomplete"
          ? { incomplete_details: { reason: "max_output_tokens" } }
          : {}),
        model: result.resolvedModel,
        output_text: result.content,
        output,
        usage: {
          input_tokens: result.usage.inputTokens,
          input_tokens_details: { cached_tokens: result.usage.cachedTokens || 0 },
          output_tokens: result.usage.outputTokens,
          output_tokens_details: { reasoning_tokens: 0 },
          total_tokens: result.usage.inputTokens + result.usage.outputTokens,
        },
      }
    } catch (err) {
      if (ac.signal.aborted && (reply.raw.destroyed || reply.raw.writableEnded)) {
        return
      }
      const info = inferHttpError(err)
      if (String(req.auth?.apiKeyId || "").startsWith("ephemeral:")) {
        reply.header("x-should-retry", "false")
      }
      return reply.code(info.statusCode).send({
        error: { message: info.message, type: info.openaiType },
      })
    } finally {
      cleanupAbort()
    }
  })

  // 4a. Anthropic Token Counter (/v1/messages/count_tokens) — Claude Code pre-flight context check
  app.post("/v1/messages/count_tokens", { preHandler: authService.requireAuth }, async (req) => {
    const body = (req.body || {}) as Record<string, unknown>
    const inputTokens = estimateAnthropicInputTokens(body)
    return { input_tokens: inputTokens }
  })

  // 4b. Native Anthropic Messages API (/v1/messages) — full Claude Code CLI compatibility!
  app.post("/v1/messages", { preHandler: authService.requireAuth }, async (req, reply) => {
    const body = (req.body || {}) as Record<string, unknown>
    const model = resolveGatewayEffectiveModel(req.auth!, String(body.model || "auto"))
    const quotaCheck = await authService.checkRateAndQuota(req.auth!, model)
    if (!quotaCheck.allowed) {
      return reply.code(quotaCheck.statusCode || 429).send({
        type: "error",
        error: {
          type: (quotaCheck.statusCode || 429) === 403 ? "permission_error" : "rate_limit_error",
          message: quotaCheck.reason,
        },
      })
    }

    const { controller: ac, cleanup: cleanupAbort } = createRequestAbortController(req, reply)
    const { messages, systemBlocks } = parseAnthropicMessagesAndSystem(body)

    const tools: CanonicalToolDefinition[] | undefined = Array.isArray(body.tools)
      ? (body.tools as Array<Record<string, unknown>>)
          .filter((t) => t && typeof t === "object" && typeof t.name === "string" && t.name)
          .map((t) => ({
            name: String(t.name),
            description: t.description ? String(t.description) : undefined,
            parameters: (t.input_schema as Record<string, unknown>) || { type: "object", properties: {} },
          }))
      : undefined

    const thinking = body.thinking as { type?: string; budget_tokens?: number } | undefined
    const outputConfig = body.output_config as { effort?: string } | undefined
    const maxTokens = typeof body.max_tokens === "number" ? body.max_tokens : 8192
    const isTinyProbe = typeof body.max_tokens === "number" && body.max_tokens <= 128
    const explicitThinkingDisabled = thinking?.type === "disabled"

    let thinkingMode: CanonicalChatRequest["thinkingMode"]
    let thinkingBudget: number | undefined
    let reasoningEffort: EffortLevel | undefined

    if (isTinyProbe || explicitThinkingDisabled) {
      // Never force thinking or session reasoningEffort on tiny warmup/probe calls (e.g. max_tokens: 1)
      // or when the caller explicitly requested thinking.type === "disabled".
      thinkingMode = "disabled"
      thinkingBudget = undefined
      reasoningEffort = undefined
    } else {
      if (thinking?.type === "adaptive") {
        // Avoid forwarding incompatible `thinking: { type: "adaptive" }` to non-adaptive models/providers;
        // leave thinkingMode undefined so downstream adapters map reasoningEffort safely for their provider.
        thinkingMode = isClearlyNonAdaptiveAnthropicTarget(model) ? undefined : "adaptive"
      } else if (thinking?.type === "enabled") {
        thinkingMode = "enabled"
        if (typeof thinking.budget_tokens === "number" && thinking.budget_tokens > 0) {
          thinkingBudget = thinking.budget_tokens
        }
      }
      reasoningEffort = resolveGatewayEffectiveEffort(req.auth!, normalizeEffortLevel(outputConfig?.effort), model)
    }

    const rawBeta = req.headers["anthropic-beta"]
    const anthropicBeta = Array.isArray(rawBeta)
      ? rawBeta.join(",")
      : typeof rawBeta === "string" && rawBeta.trim()
        ? rawBeta.trim()
        : undefined

    const canonical: CanonicalChatRequest = {
      model,
      messages,
      systemBlocks,
      tools: tools && tools.length > 0 ? tools : undefined,
      toolChoice: parseAnthropicToolChoice(body.tool_choice),
      maxTokens,
      temperature: typeof body.temperature === "number" ? body.temperature : undefined,
      topP: typeof body.top_p === "number" ? body.top_p : undefined,
      stop: Array.isArray(body.stop_sequences) ? body.stop_sequences.map(String) : undefined,
      stream: Boolean(body.stream),
      thinkingBudget,
      thinkingMode,
      reasoningEffort,
      anthropicBeta,
      sessionId: extractGatewaySessionId(req, body),
      signal: ac.signal,
    }

    // Fast-path OpenCode's throwaway internal title-generator call: Lessgravity manages session titles
    // natively, so short-circuiting this avoids concurrent rate-limit collisions and saves quota.
    if (isOpenCodeInternalTitleGenRequest(req.auth, canonical)) {
      cleanupAbort()
      const created = Math.floor(Date.now() / 1000)
      const synthId = generateId("chatcmpl")
      if (canonical.stream) {
        beginRawStream(reply, {
          "Content-Type": "text/event-stream; charset=utf-8",
          "Cache-Control": "no-cache",
          Connection: "keep-alive",
        })
        reply.raw.write(
          `data: ${JSON.stringify({
            id: synthId,
            object: "chat.completion.chunk",
            created,
            model,
            choices: [{ index: 0, delta: { role: "assistant", content: "Session" }, finish_reason: null }],
          })}\n\n`
        )
        reply.raw.write(
          `data: ${JSON.stringify({
            id: synthId,
            object: "chat.completion.chunk",
            created,
            model,
            choices: [{ index: 0, delta: {}, finish_reason: "stop" }],
          })}\n\n`
        )
        reply.raw.write("data: [DONE]\n\n")
        reply.raw.end()
        return
      }
      return {
        id: synthId,
        object: "chat.completion",
        created,
        model,
        choices: [
          {
            index: 0,
            message: { role: "assistant", content: "Session" },
            finish_reason: "stop",
          },
        ],
        usage: { prompt_tokens: 0, completion_tokens: 1, total_tokens: 1 },
      }
    }

    if (canonical.stream) {
      let msgId = generateId("msg")
      let resolvedModel = model
      let streamStarted = false
      let nextBlockIndex = 0
      let openBlock: {
        kind: "thinking" | "text" | "tool_use"
        index: number
        toolKey?: number
        thinkingKey?: number
      } | null = null
      let stopReason: "end_turn" | "tool_use" | "max_tokens" = "end_turn"
      let latestUsage: CanonicalUsage = { inputTokens: 0, outputTokens: 0, cachedTokens: 0 }
      let pingTimer: ReturnType<typeof setInterval> | null = null

      const stopPing = () => {
        if (pingTimer) {
          clearInterval(pingTimer)
          pingTimer = null
        }
      }

      const ensureStreamStarted = () => {
        if (streamStarted) return
        streamStarted = true
        beginRawStream(reply, {
          "Content-Type": "text/event-stream; charset=utf-8",
          "Cache-Control": "no-cache",
          Connection: "keep-alive",
        })
        const u = buildAnthropicUsage(latestUsage)
        reply.raw.write(
          `event: message_start\ndata: ${JSON.stringify({
            type: "message_start",
            message: {
              id: msgId,
              type: "message",
              role: "assistant",
              model: resolvedModel,
              content: [],
              stop_reason: null,
              stop_sequence: null,
              usage: {
                input_tokens: u.input_tokens,
                cache_creation_input_tokens: u.cache_creation_input_tokens,
                cache_read_input_tokens: u.cache_read_input_tokens,
                output_tokens: 0,
              },
            },
          })}\n\n`
        )
        pingTimer = setInterval(() => {
          if (!reply.raw.writableEnded && !reply.raw.destroyed) {
            reply.raw.write(`event: ping\ndata: ${JSON.stringify({ type: "ping" })}\n\n`)
          }
        }, 15_000)
      }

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

      try {
        for await (const chunk of router.dispatchChatStream(req.auth!, canonical, "anthropic", ac.signal, req.auth?.onStage)) {
          if (chunk.type === "meta") {
            msgId = chunk.id.startsWith("msg_") ? chunk.id : generateId("msg")
            resolvedModel = chunk.resolvedModel
            continue
          }
          if (chunk.type === "usage") {
            latestUsage = chunk.usage
            continue
          }
          if (chunk.type === "thinking") {
            ensureStreamStarted()
            if (chunk.redactedThinkingData !== undefined) {
              closeOpenBlock()
              const idx = nextBlockIndex++
              reply.raw.write(
                `event: content_block_start\ndata: ${JSON.stringify({
                  type: "content_block_start",
                  index: idx,
                  content_block: { type: "redacted_thinking", data: chunk.redactedThinkingData },
                })}\n\n`
              )
              reply.raw.write(
                `event: content_block_stop\ndata: ${JSON.stringify({
                  type: "content_block_stop",
                  index: idx,
                })}\n\n`
              )
              continue
            }
            if (
              !openBlock ||
              openBlock.kind !== "thinking" ||
              (chunk.thinkingIndex !== undefined && openBlock.thinkingKey !== chunk.thinkingIndex)
            ) {
              closeOpenBlock()
              const idx = nextBlockIndex++
              openBlock = { kind: "thinking", index: idx, thinkingKey: chunk.thinkingIndex }
              reply.raw.write(
                `event: content_block_start\ndata: ${JSON.stringify({
                  type: "content_block_start",
                  index: idx,
                  content_block: { type: "thinking", thinking: "" },
                })}\n\n`
              )
            }
            if (chunk.delta) {
              reply.raw.write(
                `event: content_block_delta\ndata: ${JSON.stringify({
                  type: "content_block_delta",
                  index: openBlock.index,
                  delta: { type: "thinking_delta", thinking: chunk.delta },
                })}\n\n`
              )
            }
          } else if (chunk.type === "thinking_signature") {
            ensureStreamStarted()
            if (
              !openBlock ||
              openBlock.kind !== "thinking" ||
              (chunk.thinkingIndex !== undefined && openBlock.thinkingKey !== chunk.thinkingIndex)
            ) {
              closeOpenBlock()
              const idx = nextBlockIndex++
              openBlock = { kind: "thinking", index: idx, thinkingKey: chunk.thinkingIndex }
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
                delta: { type: "signature_delta", signature: chunk.signature },
              })}\n\n`
            )
          } else if (chunk.type === "text") {
            ensureStreamStarted()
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
            ensureStreamStarted()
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
                    id: sanitizeAnthropicToolId(chunk.id),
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
          } else if (chunk.type === "done") {
            stopReason =
              chunk.finishReason === "tool_calls"
                ? "tool_use"
                : chunk.finishReason === "length"
                  ? "max_tokens"
                  : "end_turn"
          }
        }

        ensureStreamStarted()
        closeOpenBlock()
        const finalUsage = buildAnthropicUsage(latestUsage)
        reply.raw.write(
          `event: message_delta\ndata: ${JSON.stringify({
            type: "message_delta",
            delta: { stop_reason: stopReason, stop_sequence: null },
            usage: {
              input_tokens: finalUsage.input_tokens,
              cache_read_input_tokens: finalUsage.cache_read_input_tokens,
              cache_creation_input_tokens: finalUsage.cache_creation_input_tokens,
              output_tokens: finalUsage.output_tokens,
            },
          })}\n\n`
        )
        reply.raw.write(`event: message_stop\ndata: ${JSON.stringify({ type: "message_stop" })}\n\n`)
      } catch (err) {
        stopPing()
        if (ac.signal.aborted && (reply.raw.destroyed || reply.raw.writableEnded)) {
          return
        }
        const errPayload = buildAnthropicGatewayErrorResponse(req.auth, inferHttpError(err))
        if (!streamStarted) {
          if (errPayload.noRetryHeader) {
            reply.header("x-should-retry", "false")
          }
          return reply.code(errPayload.statusCode).send({
            type: "error",
            error: { type: errPayload.anthropicType, message: errPayload.message },
          })
        }
        if (!reply.raw.writableEnded) {
          reply.raw.write(
            `event: error\ndata: ${JSON.stringify({
              type: "error",
              error: { type: errPayload.anthropicType, message: errPayload.message },
            })}\n\n`
          )
        }
      } finally {
        stopPing()
        cleanupAbort()
        if (streamStarted && !reply.raw.writableEnded) {
          reply.raw.end()
        }
      }
      return
    }

    try {
      const result = await router.dispatchChat(req.auth!, canonical, "anthropic", ac.signal)
      const content: Array<Record<string, unknown>> = []
      if (result.thinkingBlocks && result.thinkingBlocks.length > 0) {
        for (const tb of result.thinkingBlocks) {
          if (tb.type === "redacted_thinking") {
            content.push({ type: "redacted_thinking", data: tb.data })
          } else {
            content.push({
              type: "thinking",
              thinking: tb.thinking,
              ...(tb.signature ? { signature: tb.signature } : {}),
            })
          }
        }
      } else {
        if (result.thinking) {
          content.push({
            type: "thinking",
            thinking: result.thinking,
            ...(result.thinkingSignature ? { signature: result.thinkingSignature } : {}),
          })
        }
        if (result.redactedThinking && result.redactedThinking.length > 0) {
          for (const data of result.redactedThinking) {
            content.push({ type: "redacted_thinking", data })
          }
        }
      }
      if (result.content) content.push({ type: "text", text: result.content })
      for (const tc of result.toolCalls) {
        content.push({
          type: "tool_use",
          id: sanitizeAnthropicToolId(tc.id),
          name: tc.name,
          input: safeParseJsonObject(tc.arguments),
        })
      }
      const stopReason =
        result.finishReason === "tool_calls"
          ? "tool_use"
          : result.finishReason === "length"
            ? "max_tokens"
            : "end_turn"
      const usage = buildAnthropicUsage(result.usage)
      return {
        id: result.id.startsWith("msg_") ? result.id : generateId("msg"),
        type: "message",
        role: "assistant",
        model: result.resolvedModel,
        content,
        stop_reason: stopReason,
        stop_sequence: null,
        usage,
      }
    } catch (err) {
      if (ac.signal.aborted && (reply.raw.destroyed || reply.raw.writableEnded)) {
        return
      }
      const errPayload = buildAnthropicGatewayErrorResponse(req.auth, inferHttpError(err))
      if (errPayload.noRetryHeader) {
        reply.header("x-should-retry", "false")
      }
      return reply.code(errPayload.statusCode).send({
        type: "error",
        error: { type: errPayload.anthropicType, message: errPayload.message },
      })
    } finally {
      cleanupAbort()
    }
  })

  // 5a. Google Gemini Models List (GET /v1beta/models & GET /v1beta/models/*) — Gemini CLI compatible!
  const formatGeminiModelEntry = (m: {
    id: string
    displayName?: string
    family?: string
    owned_by?: string
    providers?: string[]
    contextWindow?: number
    maxOutputTokens?: number
  }) => ({
    name: m.id.startsWith("models/") ? m.id : `models/${m.id}`,
    baseModelId: m.id.replace(/^models\//, ""),
    version: "001",
    displayName: m.displayName || m.id,
    description: `${m.family || m.owned_by || "lessgravity"}${m.providers?.length ? ` (${m.providers.join(", ")})` : ""}`,
    inputTokenLimit: m.contextWindow || 200_000,
    outputTokenLimit: m.maxOutputTokens || 8192,
    supportedGenerationMethods: ["generateContent", "streamGenerateContent", "countTokens"],
  })

  app.get("/v1beta/models", { preHandler: authService.requireAuth }, async (req) => {
    const catalog = await router.getUnifiedModelCatalog(req.auth!)
    return {
      models: catalog.map((m) => formatGeminiModelEntry(m)),
    }
  })

  app.get("/v1beta/models/*", { preHandler: authService.requireAuth }, async (req) => {
    const rawStar = String((req.params as Record<string, string>)["*"] || "").trim()
    let decodedId = rawStar
    try {
      decodedId = decodeURIComponent(rawStar)
    } catch {
      // keep rawStar
    }
    const cleanId = decodedId.replace(/^models\//, "")
    const effectiveId = resolveGatewayEffectiveModel(req.auth!, cleanId)
    const catalog = await router.getUnifiedModelCatalog(req.auth!)
    const matched = catalog.find((m) => m.id === cleanId || m.id === effectiveId)
    if (matched) {
      return formatGeminiModelEntry(matched)
    }
    return formatGeminiModelEntry({ id: cleanId || effectiveId })
  })

  // 5b. Google Gemini API compatibility (POST /v1beta/models/*) — supports slash-containing model IDs & :countTokens!
  const GEMINI_MODEL_ACTIONS = new Set([
    "generateContent",
    "streamGenerateContent",
    "countTokens",
    "embedContent",
    "batchEmbedContents",
  ])

  app.post("/v1beta/models/*", { preHandler: authService.requireAuth }, async (req, reply) => {
    const rawStar = String((req.params as Record<string, string>)["*"] || "").trim()
    let modelAction = rawStar
    try {
      modelAction = decodeURIComponent(rawStar)
    } catch {
      // keep rawStar
    }
    const lastColonIdx = modelAction.lastIndexOf(":")
    const maybeAction = lastColonIdx > 0 ? modelAction.slice(lastColonIdx + 1) : ""
    const hasExplicitAction =
      lastColonIdx > 0 &&
      (GEMINI_MODEL_ACTIONS.has(maybeAction) || /Content$|Tokens$/.test(maybeAction))
    const requestedModel = (hasExplicitAction ? modelAction.slice(0, lastColonIdx) : modelAction).replace(
      /^models\//,
      ""
    )
    const action = hasExplicitAction ? maybeAction : "generateContent"
    const body = (req.body || {}) as Record<string, unknown>

    // Fast local token counter for Gemini CLI (:countTokens) — NEVER dispatch to upstream chat!
    if (action === "countTokens") {
      return { totalTokens: estimateGeminiInputTokens(body) }
    }

    const model = resolveGatewayEffectiveModel(req.auth!, requestedModel)
    const isStreamAction = action === "streamGenerateContent"
    const query = (req.query || {}) as Record<string, unknown>
    const isSse = String(query.alt || "").toLowerCase() === "sse"

    const quotaCheck = await authService.checkRateAndQuota(req.auth!, model)
    if (!quotaCheck.allowed) {
      const code = quotaCheck.statusCode || 429
      return reply.code(code).send({
        error: {
          code,
          message: quotaCheck.reason,
          status: code === 403 ? "PERMISSION_DENIED" : "RESOURCE_EXHAUSTED",
        },
      })
    }

    const { controller: ac, cleanup: cleanupAbort } = createRequestAbortController(req, reply)
    const parsedGemini = parseGeminiRequest(model, body)
    const isTinyProbe = parsedGemini.maxTokens !== undefined && parsedGemini.maxTokens <= 128
    const disableThinking = parsedGemini.thinkingMode === "disabled" || isTinyProbe
    const canonical: CanonicalChatRequest = {
      ...parsedGemini,
      thinkingMode: disableThinking ? "disabled" : parsedGemini.thinkingMode,
      thinkingBudget: disableThinking ? undefined : parsedGemini.thinkingBudget,
      reasoningEffort: disableThinking
        ? undefined
        : resolveGatewayEffectiveEffort(req.auth!, parsedGemini.reasoningEffort, model),
      stream: isStreamAction,
      sessionId: extractGatewaySessionId(req, body),
      signal: ac.signal,
    }

    if (isStreamAction) {
      let resolvedModel = model
      let streamStarted = false
      let jsonArrayItemsWritten = 0
      let latestUsage: CanonicalUsage = { inputTokens: 0, outputTokens: 0, cachedTokens: 0 }
      let finishReason: "stop" | "tool_calls" | "length" = "stop"
      let pendingThoughtSignature: string | undefined
      const pendingToolCalls = new Map<
        number,
        { id: string; name: string; arguments: string; thoughtSignature?: string }
      >()

      const ensureStreamStarted = () => {
        if (streamStarted) return
        streamStarted = true
        if (isSse) {
          beginRawStream(reply, {
            "Content-Type": "text/event-stream; charset=utf-8",
            "Cache-Control": "no-cache",
            Connection: "keep-alive",
          })
        } else {
          beginRawStream(reply, {
            "Content-Type": "application/json; charset=utf-8",
            "Cache-Control": "no-cache",
          })
          reply.raw.write("[")
        }
      }

      const emitGeminiChunk = (payload: Record<string, unknown>) => {
        ensureStreamStarted()
        if (isSse) {
          reply.raw.write(`data: ${JSON.stringify(payload)}\n\n`)
        } else {
          if (jsonArrayItemsWritten > 0) reply.raw.write(",\n")
          reply.raw.write(JSON.stringify(payload))
          jsonArrayItemsWritten++
        }
      }

      try {
        for await (const chunk of router.dispatchChatStream(req.auth!, canonical, "gemini", ac.signal, req.auth?.onStage)) {
          if (chunk.type === "meta") {
            resolvedModel = chunk.resolvedModel
            continue
          }
          if (chunk.type === "usage") {
            latestUsage = chunk.usage
            continue
          }
          if (chunk.type === "thinking") {
            if (!chunk.delta) continue
            emitGeminiChunk({
              candidates: [
                {
                  content: {
                    role: "model",
                    parts: [{ thought: true, text: chunk.delta }],
                  },
                },
              ],
              modelVersion: resolvedModel,
            })
          } else if (chunk.type === "thinking_signature") {
            pendingThoughtSignature = chunk.isDelta
              ? (pendingThoughtSignature || "") + chunk.signature
              : chunk.signature
          } else if (chunk.type === "text") {
            if (!chunk.delta) continue
            emitGeminiChunk({
              candidates: [
                {
                  content: {
                    role: "model",
                    parts: [{ text: chunk.delta }],
                  },
                },
              ],
              modelVersion: resolvedModel,
            })
          } else if (chunk.type === "tool_call_delta") {
            let tc = pendingToolCalls.get(chunk.index)
            if (!tc) {
              tc = {
                id: chunk.id || generateId("call"),
                name: chunk.name || "tool",
                arguments: "",
                thoughtSignature: chunk.thoughtSignature || pendingThoughtSignature,
              }
              pendingToolCalls.set(chunk.index, tc)
            } else {
              if (chunk.id && !tc.id) tc.id = chunk.id
              if (chunk.name && !tc.name) tc.name = chunk.name
              if (chunk.thoughtSignature) tc.thoughtSignature = chunk.thoughtSignature
            }
            if (chunk.argumentsDelta) {
              tc.arguments += chunk.argumentsDelta
            }
          } else if (chunk.type === "done") {
            finishReason = chunk.finishReason
          }
        }

        const finalParts: Array<Record<string, unknown>> = []
        const sortedTools = Array.from(pendingToolCalls.entries()).sort((a, b) => a[0] - b[0])
        for (const [, tc] of sortedTools) {
          finalParts.push({
            functionCall: {
              id: tc.id,
              name: tc.name,
              args: safeParseJsonObject(tc.arguments),
            },
            ...(tc.thoughtSignature ? { thoughtSignature: tc.thoughtSignature } : {}),
          })
        }

        const gemFinishReason = finishReason === "length" ? "MAX_TOKENS" : "STOP"
        emitGeminiChunk({
          candidates: [
            {
              content: {
                role: "model",
                parts: finalParts,
              },
              finishReason: gemFinishReason,
            },
          ],
          usageMetadata: {
            promptTokenCount: latestUsage.inputTokens,
            candidatesTokenCount: latestUsage.outputTokens,
            totalTokenCount: latestUsage.inputTokens + latestUsage.outputTokens,
            ...(latestUsage.cachedTokens > 0
              ? { cachedContentTokenCount: latestUsage.cachedTokens }
              : {}),
          },
          modelVersion: resolvedModel,
        })

        if (!isSse && streamStarted) {
          reply.raw.write("]")
        }
      } catch (err) {
        if (ac.signal.aborted && (reply.raw.destroyed || reply.raw.writableEnded)) {
          return
        }
        const info = inferHttpError(err)
        if (!streamStarted) {
          return reply.code(info.statusCode).send({
            error: {
              code: info.statusCode,
              message: info.message,
              status: info.geminiStatus,
            },
          })
        }
        if (!reply.raw.writableEnded) {
          if (isSse) {
            reply.raw.write(
              `data: ${JSON.stringify({
                error: { code: info.statusCode, message: info.message, status: info.geminiStatus },
              })}\n\n`
            )
          } else {
            reply.raw.write("]")
          }
        }
      } finally {
        cleanupAbort()
        if (streamStarted && !reply.raw.writableEnded) {
          reply.raw.end()
        }
      }
      return
    }

    try {
      const result = await router.dispatchChat(req.auth!, canonical, "gemini", ac.signal)
      const parts: Array<Record<string, unknown>> = []
      if (result.thinking) {
        parts.push({
          thought: true,
          text: result.thinking,
          ...(result.thinkingSignature ? { thoughtSignature: result.thinkingSignature } : {}),
        })
      }
      if (result.content) {
        parts.push({ text: result.content })
      }
      for (const tc of result.toolCalls) {
        parts.push({
          functionCall: {
            id: tc.id,
            name: tc.name,
            args: safeParseJsonObject(tc.arguments),
          },
          ...(tc.thoughtSignature ? { thoughtSignature: tc.thoughtSignature } : {}),
        })
      }
      if (parts.length === 0) {
        parts.push({ text: "" })
      }

      return {
        candidates: [
          {
            content: { role: "model", parts },
            finishReason: result.finishReason === "length" ? "MAX_TOKENS" : "STOP",
          },
        ],
        usageMetadata: {
          promptTokenCount: result.usage.inputTokens,
          candidatesTokenCount: result.usage.outputTokens,
          totalTokenCount: result.usage.inputTokens + result.usage.outputTokens,
          ...(result.usage.cachedTokens > 0
            ? { cachedContentTokenCount: result.usage.cachedTokens }
            : {}),
        },
        modelVersion: result.resolvedModel,
      }
    } catch (err) {
      if (ac.signal.aborted && (reply.raw.destroyed || reply.raw.writableEnded)) {
        return
      }
      const info = inferHttpError(err)
      return reply.code(info.statusCode).send({
        error: {
          code: info.statusCode,
          message: info.message,
          status: info.geminiStatus,
        },
      })
    } finally {
      cleanupAbort()
    }
  })
}
