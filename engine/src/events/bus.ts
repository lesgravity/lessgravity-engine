import { EventEmitter } from "node:events"

export interface EngineEvent {
  type:
    | "session.updated"
    | "session.message"
    | "session.delta"
    | "session.delta_reset"
    | "session.thinking"
    | "session.tool_call"
    | "session.tool_result"
    | "session.subagent"
    | "session.stage"
    | "session.plan"
    | "session.queue"
    | "session.git"
    | "automation.triggered"
    | "session.question"
    | "session.question_resolved"
    | "session.status"
    | "session.context"
    | "session.terminal"
    | "followg.sync_start"
    | "followg.synced"
    | "pc_bridge.status"
    | "pc_approval.requested"
    | "pc_approval.resolved"
    | "account.updated"
    | "routes.updated"
    | "proxy.updated"
    | "plugins.updated"
    | "harnesses.updated"
    | "request.logged"
    | "settings.updated"
    | "user.preferences.updated"
  userId?: string | null
  sessionId?: string
  seq?: number
  timestamp: string
  payload: Record<string, unknown>
}

export class EventBus {
  private readonly emitter = new EventEmitter()
  private seqCounter = 0

  constructor() {
    this.emitter.setMaxListeners(500)
  }

  publish(event: Omit<EngineEvent, "timestamp" | "seq">): EngineEvent {
    const enriched: EngineEvent = {
      ...event,
      seq: ++this.seqCounter,
      timestamp: new Date().toISOString(),
    }
    this.emitter.emit("event", enriched)
    return enriched
  }

  subscribe(listener: (event: EngineEvent) => void): () => void {
    this.emitter.on("event", listener)
    return () => {
      this.emitter.off("event", listener)
    }
  }
}
