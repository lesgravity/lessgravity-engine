import type { FastifyReply, FastifyRequest } from "fastify"

/**
 * Creates a request-scoped AbortController wired to client disconnect.
 * Note: In Node.js 16+, `req.raw` emits `close` as soon as the POST body finishes reading,
 * so client disconnect must be detected via `reply.raw` `close` (while `!reply.raw.writableEnded`)
 * and `req.raw` `aborted`.
 */
export function createRequestAbortController(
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
