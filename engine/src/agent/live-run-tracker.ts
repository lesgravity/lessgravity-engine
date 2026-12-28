import type { SessionLiveRunSnapshot, SessionLiveToolSnapshot } from "./runner-types.js"

interface InternalLiveRunState {
  runId: string
  startedAt: number
  stage: SessionLiveRunSnapshot["stage"]
  streamingThinking: string
  streamingText: string
  liveTools: Map<string, SessionLiveToolSnapshot>
  liveMetrics: SessionLiveRunSnapshot["liveMetrics"]
}

const MAX_LIVE_BUF_CHARS = 65_536

/**
 * Tracks in-progress streaming state per active session run so reconnecting or restarted clients
 * immediately recover live thinking, partial assistant text, stage telemetry, and active tool calls.
 */
export class LiveRunTracker {
  private readonly states = new Map<string, InternalLiveRunState>()

  begin(sessionId: string, runId: string): void {
    this.states.set(sessionId, {
      runId,
      startedAt: Date.now(),
      stage: null,
      streamingThinking: "",
      streamingText: "",
      liveTools: new Map(),
      liveMetrics: null,
    })
  }

  clear(sessionId: string): void {
    this.states.delete(sessionId)
  }

  getSnapshot(sessionId: string, activeRunIds: ReadonlyMap<string, string>): SessionLiveRunSnapshot | null {
    const state = this.states.get(sessionId)
    if (!state) return null
    if (!activeRunIds.has(sessionId)) {
      this.states.delete(sessionId)
      return null
    }
    return {
      runId: state.runId,
      startedAt: state.startedAt,
      stage: state.stage ? { ...state.stage } : null,
      streamingThinking: state.streamingThinking,
      streamingText: state.streamingText,
      liveTools: Array.from(state.liveTools.values()).map((t) => ({ ...t })),
      liveMetrics: state.liveMetrics ? { ...state.liveMetrics } : null,
    }
  }

  private ensureState(
    sessionId: string,
    activeRunIds: ReadonlyMap<string, string>,
    runId?: string
  ): InternalLiveRunState | null {
    let state = this.states.get(sessionId)
    const activeRunId = runId || activeRunIds.get(sessionId)
    if (!activeRunId) return null
    if (!state || (runId && state.runId !== runId)) {
      state = {
        runId: activeRunId,
        startedAt: Date.now(),
        stage: null,
        streamingThinking: "",
        streamingText: "",
        liveTools: new Map(),
        liveMetrics: null,
      }
      this.states.set(sessionId, state)
    }
    return state
  }

  captureEvent(
    event: {
      type: string
      sessionId?: string
      payload?: Record<string, unknown>
    },
    activeRunIds: ReadonlyMap<string, string>
  ): void {
    const sid = event.sessionId
    if (!sid) return
    const p = event.payload || {}
    const eventRunId = typeof p.runId === "string" ? p.runId : undefined

    if (event.type === "session.status") {
      const st = String(p.status || "")
      if (st === "idle" || st === "error") {
        this.states.delete(sid)
      }
      return
    }

    if (!activeRunIds.has(sid)) return
    const state = this.ensureState(sid, activeRunIds, eventRunId)
    if (!state) return
    if (eventRunId && state.runId !== eventRunId) return

    if (event.type === "session.stage") {
      const rawMetrics = p.liveMetrics as SessionLiveRunSnapshot["liveMetrics"] | undefined
      if (rawMetrics && typeof rawMetrics === "object") {
        state.liveMetrics = {
          inputTokens: Number(rawMetrics.inputTokens || 0),
          outputTokens: Number(rawMetrics.outputTokens || 0),
          cachedTokens: Number(rawMetrics.cachedTokens || 0),
          costUsd: Number(rawMetrics.costUsd || 0),
          llmSteps: Number(rawMetrics.llmSteps || 0),
          ...(typeof rawMetrics.accountLabel === "string" ? { accountLabel: rawMetrics.accountLabel } : {}),
        }
      }
      if (p.metricsOnly === true) return
      const phase = String(p.phase || "working")
      if (phase === "retrying") {
        state.streamingThinking = ""
        state.streamingText = ""
      }
      const label = String(p.label || "")
      const detail = typeof p.detail === "string" && p.detail.trim() ? p.detail.trim() : undefined
      const resolvedModel =
        typeof p.resolvedModel === "string" && p.resolvedModel.trim()
          ? p.resolvedModel.trim()
          : state.stage?.resolvedModel
      const keepStartedAt = state.stage && state.stage.phase === phase ? state.stage.startedAt : Date.now()
      state.stage = { phase, label, detail, resolvedModel, startedAt: keepStartedAt }
    } else if (event.type === "session.delta_reset") {
      state.streamingThinking = ""
      state.streamingText = ""
    } else if (event.type === "session.thinking") {
      const delta = typeof p.delta === "string" ? p.delta : ""
      if (delta) {
        state.streamingThinking += delta
        if (state.streamingThinking.length > MAX_LIVE_BUF_CHARS) {
          state.streamingThinking = state.streamingThinking.slice(-MAX_LIVE_BUF_CHARS)
        }
      }
    } else if (event.type === "session.delta") {
      const delta = typeof p.delta === "string" ? p.delta : ""
      if (delta) {
        state.streamingText += delta
        if (state.streamingText.length > MAX_LIVE_BUF_CHARS) {
          state.streamingText = state.streamingText.slice(-MAX_LIVE_BUF_CHARS)
        }
      }
    } else if (event.type === "session.tool_call") {
      const tcId = String(p.toolCallId || "")
      if (!tcId) return
      const existing = state.liveTools.get(tcId)
      const isPreparing = p.phase === "preparing"
      const incomingArgs = p.args && typeof p.args === "object" ? (p.args as Record<string, unknown>) : {}
      const mergedArgs =
        Object.keys(incomingArgs).length > 0
          ? isPreparing && existing?.args
            ? { ...existing.args, ...incomingArgs }
            : incomingArgs
          : existing?.args || {}
      const nextStatus: SessionLiveToolSnapshot["status"] =
        existing?.status === "done" || existing?.status === "error"
          ? existing.status
          : isPreparing && existing?.status !== "running"
            ? "preparing"
            : "running"
      state.liveTools.set(tcId, {
        toolCallId: tcId,
        name: String(p.name || existing?.name || "tool"),
        args: mergedArgs,
        status: nextStatus,
        ...(typeof p.streamingChars === "number"
          ? { streamingChars: p.streamingChars }
          : existing?.streamingChars !== undefined
            ? { streamingChars: existing.streamingChars }
            : {}),
        ...(typeof p.streamingLines === "number"
          ? { streamingLines: p.streamingLines }
          : existing?.streamingLines !== undefined
            ? { streamingLines: existing.streamingLines }
            : {}),
        ...(typeof p.targetPreview === "string" && p.targetPreview.trim()
          ? { targetPreview: p.targetPreview.trim() }
          : existing?.targetPreview
            ? { targetPreview: existing.targetPreview }
            : {}),
        ...(typeof p.reasonPreview === "string" && p.reasonPreview.trim()
          ? { reasonPreview: p.reasonPreview.trim() }
          : existing?.reasonPreview
            ? { reasonPreview: existing.reasonPreview }
            : {}),
        ...(typeof p.contentPreview === "string" && p.contentPreview.trim()
          ? { contentPreview: p.contentPreview }
          : existing?.contentPreview
            ? { contentPreview: existing.contentPreview }
            : {}),
        ...(typeof p.rawPreview === "string" && p.rawPreview.trim()
          ? { rawPreview: p.rawPreview }
          : existing?.rawPreview
            ? { rawPreview: existing.rawPreview }
            : {}),
        ...(existing?.resultRaw !== undefined ? { resultRaw: existing.resultRaw } : {}),
      })
    } else if (event.type === "session.tool_result") {
      const tcId = String(p.toolCallId || "")
      if (!tcId) return
      const existing = state.liveTools.get(tcId)
      const rawRes = p.result
      const resultRaw =
        typeof rawRes === "string" ? rawRes : rawRes !== undefined ? JSON.stringify(rawRes) : null
      state.liveTools.set(tcId, {
        toolCallId: tcId,
        name: String(p.name || existing?.name || "tool"),
        args: existing?.args || {},
        status: p.isError ? "error" : "done",
        resultRaw,
      })
    } else if (event.type === "session.message") {
      const msg = p.message as { role?: string; toolCallId?: string | null } | undefined
      if (msg?.role === "assistant") {
        state.streamingThinking = ""
        state.streamingText = ""
        for (const [k, t] of state.liveTools.entries()) {
          if (t.status === "preparing") state.liveTools.delete(k)
        }
      } else if (msg?.role === "tool" && msg.toolCallId) {
        state.liveTools.delete(msg.toolCallId)
      }
    }
  }
}
