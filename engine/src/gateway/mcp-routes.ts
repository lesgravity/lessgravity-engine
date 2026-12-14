import type { FastifyInstance, FastifyReply, FastifyRequest } from "fastify"
import { ENGINE_VERSION } from "../config/version.js"
import type { AuthContext, AuthService } from "../security/auth.js"

export interface HarnessMcpTool {
  name: string
  description?: string
  inputSchema: Record<string, unknown>
}

export interface HarnessMcpToolCallResult {
  content: Array<Record<string, unknown>>
  isError?: boolean
}

export interface HarnessMcpAgentRunner {
  listHarnessMcpTools(auth: AuthContext, sessionId: string): Promise<HarnessMcpTool[]>
  callHarnessMcpTool(
    auth: AuthContext,
    sessionId: string,
    name: string,
    args: Record<string, unknown>,
    signal?: AbortSignal
  ): Promise<HarnessMcpToolCallResult>
}

export interface RegisterGatewayMcpRoutesDeps {
  authService: AuthService
  agentRunner: HarnessMcpAgentRunner
}

type JsonRpcId = string | number | null

function jsonRpcResult(id: JsonRpcId, result: Record<string, unknown>): Record<string, unknown> {
  return {
    jsonrpc: "2.0",
    id,
    result,
  }
}

function jsonRpcError(
  id: JsonRpcId,
  code: number,
  message: string,
  data?: unknown
): Record<string, unknown> {
  return {
    jsonrpc: "2.0",
    id,
    error: {
      code,
      message,
      ...(data !== undefined ? { data } : {}),
    },
  }
}

function resolveStrictMcpSessionId(auth: AuthContext, req: FastifyRequest): string {
  // Security: if the request is authenticated with a session-bound ephemeral gateway token,
  // NEVER allow an incoming header to override or spoof a different sessionId!
  if (auth.ephemeralSessionId) {
    return auth.ephemeralSessionId
  }
  const rawHeader = req.headers["x-lessgravity-session-id"]
  if (Array.isArray(rawHeader)) {
    return String(rawHeader[0] || "").trim()
  }
  return String(rawHeader || "").trim()
}

function createRequestAbortController(
  req: FastifyRequest,
  reply: FastifyReply
): { controller: AbortController; cleanup: () => void } {
  const controller = new AbortController()
  const onClose = () => {
    if (!reply.raw.writableEnded) {
      controller.abort()
    }
  }
  const onAborted = () => {
    controller.abort()
  }
  reply.raw.on("close", onClose)
  req.raw.on("aborted", onAborted)
  return {
    controller,
    cleanup: () => {
      reply.raw.off("close", onClose)
      req.raw.off("aborted", onAborted)
    },
  }
}

/**
 * Streamable HTTP MCP JSON-RPC 2.0 server at `/v1/mcp`.
 * Exposes session-scoped Lessgravity tools (and plugin MCP tools) to external harnesses
 * authenticated via scoped `lg_gw_*` ephemeral tokens or normal user API keys.
 */
export function registerGatewayMcpRoutes(
  app: FastifyInstance,
  deps: RegisterGatewayMcpRoutesDeps
): void {
  const { authService, agentRunner } = deps

  const handleSingleRpc = async (
    raw: unknown,
    auth: AuthContext,
    sessionId: string,
    signal: AbortSignal
  ): Promise<{ isNotification: true } | { isNotification: false; response: Record<string, unknown> }> => {
    if (!raw || typeof raw !== "object" || Array.isArray(raw)) {
      return {
        isNotification: false,
        response: jsonRpcError(null, -32600, "Invalid Request: expected JSON-RPC 2.0 object"),
      }
    }

    const msg = raw as Record<string, unknown>
    const hasId = Object.prototype.hasOwnProperty.call(msg, "id") && msg.id !== undefined
    const id: JsonRpcId =
      typeof msg.id === "string" || typeof msg.id === "number" ? msg.id : null
    const method = typeof msg.method === "string" ? msg.method.trim() : ""

    if (msg.jsonrpc !== "2.0" || !method) {
      return {
        isNotification: false,
        response: jsonRpcError(id, -32600, "Invalid Request: 'jsonrpc' must be '2.0' and 'method' is required"),
      }
    }

    const params =
      msg.params && typeof msg.params === "object" && !Array.isArray(msg.params)
        ? (msg.params as Record<string, unknown>)
        : {}

    if (method === "notifications/initialized" || (!hasId && method.startsWith("notifications/"))) {
      return { isNotification: true }
    }

    if (method === "initialize") {
      const protocolVersion =
        typeof params.protocolVersion === "string" && params.protocolVersion.trim()
          ? params.protocolVersion.trim()
          : "2025-03-26"
      return {
        isNotification: false,
        response: jsonRpcResult(id, {
          protocolVersion,
          capabilities: { tools: {} },
          serverInfo: {
            name: "lessgravity-engine-mcp",
            version: ENGINE_VERSION,
          },
        }),
      }
    }

    if (method === "ping") {
      return {
        isNotification: false,
        response: jsonRpcResult(id, {}),
      }
    }

    if (method === "tools/list") {
      if (!sessionId) {
        return {
          isNotification: false,
          response: jsonRpcError(
            id,
            -32602,
            "Missing sessionId: provide a scoped gateway token or X-Lessgravity-Session-Id header"
          ),
        }
      }
      try {
        const tools = await agentRunner.listHarnessMcpTools(auth, sessionId)
        return {
          isNotification: false,
          response: jsonRpcResult(id, {
            tools: Array.isArray(tools) ? tools : [],
          }),
        }
      } catch (err) {
        return {
          isNotification: false,
          response: jsonRpcError(
            id,
            -32603,
            err instanceof Error ? err.message : String(err)
          ),
        }
      }
    }

    if (method === "tools/call") {
      if (!sessionId) {
        return {
          isNotification: false,
          response: jsonRpcError(
            id,
            -32602,
            "Missing sessionId: provide a scoped gateway token or X-Lessgravity-Session-Id header"
          ),
        }
      }
      const toolName = typeof params.name === "string" ? params.name.trim() : ""
      if (!toolName) {
        return {
          isNotification: false,
          response: jsonRpcError(id, -32602, "Invalid params: 'name' must be a non-empty string"),
        }
      }
      const toolArgs =
        params.arguments && typeof params.arguments === "object" && !Array.isArray(params.arguments)
          ? (params.arguments as Record<string, unknown>)
          : {}
      try {
        const result = await agentRunner.callHarnessMcpTool(
          auth,
          sessionId,
          toolName,
          toolArgs,
          signal
        )
        const content = Array.isArray(result?.content)
          ? result.content
          : [{ type: "text", text: typeof result === "string" ? result : JSON.stringify(result ?? "") }]
        return {
          isNotification: false,
          response: jsonRpcResult(id, {
            content,
            isError: Boolean(result?.isError),
          }),
        }
      } catch (err) {
        return {
          isNotification: false,
          response: jsonRpcError(
            id,
            -32603,
            err instanceof Error ? err.message : String(err)
          ),
        }
      }
    }

    if (!hasId) {
      return { isNotification: true }
    }

    return {
      isNotification: false,
      response: jsonRpcError(id, -32601, `Method not found: ${method}`),
    }
  }

  // Streamable HTTP MCP 2025-03-26: POST-only server returns 405 on GET so clients skip SSE stream open cleanly.
  app.get("/v1/mcp", { preHandler: authService.requireAuth }, async (_req, reply) => {
    reply.header("Allow", "POST, DELETE")
    return reply.code(405).send({
      error: {
        message: "Method Not Allowed: use POST /v1/mcp for MCP JSON-RPC 2.0 requests",
        type: "method_not_allowed",
      },
    })
  })

  app.delete("/v1/mcp", { preHandler: authService.requireAuth }, async (_req, reply) => {
    return reply.code(204).send()
  })

  app.post("/v1/mcp", { preHandler: authService.requireAuth }, async (req, reply) => {
    const auth = req.auth!
    const sessionId = resolveStrictMcpSessionId(auth, req)
    if (sessionId) {
      reply.header("Mcp-Session-Id", sessionId)
    }

    const { controller: ac, cleanup } = createRequestAbortController(req, reply)
    try {
      const body = req.body
      if (Array.isArray(body)) {
        if (body.length === 0) {
          return reply
            .code(400)
            .send(jsonRpcError(null, -32600, "Invalid Request: batch array must not be empty"))
        }
        const responses: Array<Record<string, unknown>> = []
        for (const item of body) {
          const outcome = await handleSingleRpc(item, auth, sessionId, ac.signal)
          if (!outcome.isNotification) {
            responses.push(outcome.response)
          }
        }
        if (responses.length === 0) {
          return reply.code(202).send({ ok: true })
        }
        return reply.code(200).send(responses)
      }

      const outcome = await handleSingleRpc(body, auth, sessionId, ac.signal)
      if (outcome.isNotification) {
        return reply.code(202).send({ ok: true })
      }
      return reply.code(200).send(outcome.response)
    } finally {
      cleanup()
    }
  })
}
