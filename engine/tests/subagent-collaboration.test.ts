import assert from "node:assert/strict"
import { mkdtempSync, rmSync } from "node:fs"
import { tmpdir } from "node:os"
import { join } from "node:path"
import { describe, it } from "node:test"
import { SubagentCollaborationHub } from "../src/agent/subagent-hub.js"

describe("SubagentCollaborationHub (cross-chat reading, live peer messaging & persistence)", () => {
  it("allows sibling subagents to read each other's chats and exchange real-time messages", async () => {
    const tempDir = mkdtempSync(join(tmpdir(), "lg-subhub-"))
    try {
      const hub = new SubagentCollaborationHub()
      const sessionId = "sess_collab_1"

      hub.registerRun(
        {
          sessionId,
          subagentId: "srun_backend",
          agentName: "backend-auditor",
          role: "Backend Auditor",
          model: "claude-opus-5-5",
          toolPreset: "research",
          maxSteps: 10,
          task: "Inspect auth middleware and report endpoints",
        },
        tempDir
      )
      hub.registerRun(
        {
          sessionId,
          subagentId: "srun_frontend",
          agentName: "frontend-reviewer",
          role: "Frontend Reviewer",
          model: "gemini-4-neon",
          toolPreset: "research",
          maxSteps: 10,
          task: "Inspect API client calls in React UI",
        },
        tempDir
      )

      hub.appendTranscript(sessionId, "srun_backend", {
        role: "assistant",
        content: "Found POST /api/accounts/discover-local in admin-routes.ts:1031",
      })

      // Frontend subagent reads Backend subagent's chat by agent name!
      const chatRes = hub.readChat(sessionId, "backend-auditor", { storageDir: tempDir })
      assert.equal(chatRes.ok, true)
      assert.equal(chatRes.subagent?.model, "claude-opus-5-5")
      assert.ok(chatRes.messages?.some((m) => m.content.includes("discover-local")))

      // Backend starts waiting for a live reply while Frontend sends it
      const waitPromise = hub.waitForReply(
        sessionId,
        "srun_backend",
        "backend-auditor",
        "frontend-reviewer",
        3000
      )

      const sent = hub.sendMessage(
        {
          sessionId,
          fromId: "srun_frontend",
          fromName: "frontend-reviewer",
          fromRole: "Frontend Reviewer",
          to: "backend-auditor",
          message: "Confirmed: AddAccountModal calls /api/accounts/discover-local with extraUrls",
        },
        tempDir
      )
      assert.equal(sent.ok, true)

      const liveReply = await waitPromise
      assert.notEqual(liveReply, null)
      assert.equal(liveReply?.fromName, "frontend-reviewer")
      assert.ok(liveReply?.message.includes("AddAccountModal"))

      // Broadcast message is drained once per recipient and never delivered back to sender
      hub.sendMessage(
        {
          sessionId,
          fromId: "srun_backend",
          fromName: "backend-auditor",
          fromRole: "Backend Auditor",
          to: "all",
          message: "Schema frozen — ready for integration",
        },
        tempDir
      )
      assert.equal(hub.drainUnreadFor(sessionId, "srun_backend", "backend-auditor").length, 0)
      const feUnread = hub.drainUnreadFor(sessionId, "srun_frontend", "frontend-reviewer")
      assert.equal(feUnread.length, 1)
      assert.ok(feUnread[0].message.includes("Schema frozen"))
      // Second drain is empty (marked read)
      assert.equal(hub.drainUnreadFor(sessionId, "srun_frontend", "frontend-reviewer").length, 0)

      // Disk persistence: fresh hub instance hydrates transcripts & runs cleanly!
      const freshHub = new SubagentCollaborationHub()
      const hydratedRuns = freshHub.listRuns(sessionId, tempDir)
      assert.equal(hydratedRuns.length, 2)
      const hydratedChat = freshHub.readChat(sessionId, "srun_backend", { storageDir: tempDir })
      assert.equal(hydratedChat.ok, true)
      assert.ok(hydratedChat.messages?.some((m) => m.content.includes("discover-local")))
    } finally {
      rmSync(tempDir, { recursive: true, force: true })
    }
  })
})
