import assert from "node:assert/strict"
import { EventEmitter } from "node:events"
import { mkdtempSync, rmSync } from "node:fs"
import { tmpdir } from "node:os"
import { join } from "node:path"
import { after, describe, it } from "node:test"
import { PcBridgeHub } from "../src/agent/pc-bridge.js"
import { TerminalManager } from "../src/agent/terminal-manager.js"
import type { EngineEnv } from "../src/config/env.js"
import { EngineDatabase } from "../src/db/database.js"
import { EventBus } from "../src/events/bus.js"
import { createEngineServer, type EngineServerBundle } from "../src/index.js"

function makeTestEnv(dataDir: string): Partial<EngineEnv> {
  return {
    host: "127.0.0.1",
    port: 0,
    publicUrl: "http://127.0.0.1:0",
    dataDir,
    sandboxRoot: join(dataDir, "workspaces"),
    webDistDir: join(dataDir, "no-web-dist"),
    adminApiKey: "test-v249-admin-key",
    adminKeySource: "env",
    encryptionSecret: "test-v249-secret-key",
    databaseUrl: "",
    singboxBin: "nonexistent-sing-box",
    xrayBin: "nonexistent-xray",
    singboxBasePort: 26300,
    defaultDohServers: ["https://1.1.1.1/dns-query"],
    forceIpv4: true,
    isLocalDeploy: true,
    maxBodyMb: 10,
    logLevel: "silent",
  }
}

class MockWsSocket extends EventEmitter {
  readyState = 1
  sent: Array<Record<string, unknown>> = []
  closedCode: number | null = null
  closedReason = ""
  onSend?: (msg: Record<string, unknown>) => void
  send(data: string): void {
    try {
      const parsed = JSON.parse(data) as Record<string, unknown>
      this.sent.push(parsed)
      this.onSend?.(parsed)
    } catch {
      this.sent.push({ raw: data })
    }
  }
  close(code?: number, reason?: string): void {
    this.readyState = 3
    this.closedCode = code ?? null
    this.closedReason = reason ?? ""
    this.emit("close", code, reason ? Buffer.from(reason) : undefined)
  }
}

describe("v2.49: unlimited/0 limits, server-synced user prefs, Multi-PC Bridge routing & cross-PC sync fallback", () => {
  const dirsToClean: string[] = []
  let server: EngineServerBundle | null = null

  after(async () => {
    if (server) await server.close()
    for (const d of dirsToClean) {
      rmSync(d, { recursive: true, force: true })
    }
  })

  it("1. Accepts unrestricted positive numbers and 0 (infinite) for terminal, subagent, step, and concurrency limits", async () => {
    const dir = mkdtempSync(join(tmpdir(), "lg-v249-limits-"))
    dirsToClean.push(dir)
    const db = await EngineDatabase.create(makeTestEnv(dir) as EngineEnv)
    const bus = new EventBus()
    const hub = new PcBridgeHub(db, bus)
    const nowIso = new Date().toISOString()
    await db.execute(
      `INSERT INTO sessions (id, user_id, title, model, runtime, system_prompt, sandbox_path, git_repo_url, git_branch, status, metadata_json, created_at, updated_at)
       VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
      ["sess_multi", "admin", "Multi PC Test", "auto", "native", "", dir, "", "", "idle", "{}", nowIso, nowIso]
    )
    const tm = new TerminalManager(db, hub, bus)

    const large = await db.updateSettings({
      maxTerminalsPerSession: 75,
      maxSubagentsPerTurn: 42,
      maxSubagentSteps: 500,
      maxConcurrentRunsPerUser: 99,
    })
    assert.equal(large.maxTerminalsPerSession, 75)
    assert.equal(large.maxSubagentsPerTurn, 42)
    assert.equal(large.maxSubagentSteps, 500)
    assert.equal(large.maxConcurrentRunsPerUser, 99)

    const inf = await db.updateSettings({
      maxTerminalsPerSession: 0,
      maxSubagentsPerTurn: 0,
      maxSubagentSteps: 0,
      maxConcurrentRunsPerUser: 0,
    })
    assert.equal(inf.maxTerminalsPerSession, 0)
    assert.equal(inf.maxSubagentsPerTurn, 0)
    assert.equal(inf.maxSubagentSteps, 0)
    assert.equal(inf.maxConcurrentRunsPerUser, 0)

    const sbPath = join(dir, "sb")
    const { mkdirSync } = await import("node:fs")
    mkdirSync(sbPath, { recursive: true })
    const t1 = await tm.openTerminal({ sessionId: "s1", userId: "admin", sandboxPath: sbPath, target: "sandbox" })
    const t2 = await tm.openTerminal({ sessionId: "s1", userId: "admin", sandboxPath: sbPath, target: "sandbox" })
    const t3 = await tm.openTerminal({ sessionId: "s1", userId: "admin", sandboxPath: sbPath, target: "sandbox" })
    assert.equal(tm.listForSession("s1").length, 3)

    await tm.closeTerminal({ sessionId: "s1", userId: "admin", terminalId: t1.id })
    await tm.closeTerminal({ sessionId: "s1", userId: "admin", terminalId: t2.id })
    await tm.closeTerminal({ sessionId: "s1", userId: "admin", terminalId: t3.id })
    await db.close()
  })

  it("2. Supports simultaneous Multi-PC Bridge per user, explicit pc_id routing, origin preference & selective disconnect", async () => {
    const dir = mkdtempSync(join(tmpdir(), "lg-v249-multipc-"))
    dirsToClean.push(dir)
    const db = await EngineDatabase.create(makeTestEnv(dir) as EngineEnv)
    const bus = new EventBus()
    const hub = new PcBridgeHub(db, bus)
    const nowIso = new Date().toISOString()
    await db.execute(
      `INSERT INTO sessions (id, user_id, title, model, runtime, system_prompt, sandbox_path, git_repo_url, git_branch, status, metadata_json, created_at, updated_at)
       VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
      ["sess_multi", "admin", "Multi PC Test", "auto", "native", "", dir, "", "", "idle", "{}", nowIso, nowIso]
    )

    const pc1 = new MockWsSocket()
    const pc2 = new MockWsSocket()

    pc1.onSend = (msg) => {
      if (msg.type === "execute_tool" && msg.requestId) {
        pc1.emit(
          "message",
          Buffer.from(JSON.stringify({ type: "tool_result", requestId: msg.requestId, ok: true, data: { host: "MacBook-Alpha" } }))
        )
      }
    }
    pc2.onSend = (msg) => {
      if (msg.type === "execute_tool" && msg.requestId) {
        pc2.emit(
          "message",
          Buffer.from(JSON.stringify({ type: "tool_result", requestId: msg.requestId, ok: true, data: { host: "Windows-Beta" } }))
        )
      }
    }

    hub.registerConnection("admin", pc1 as unknown as import("ws").WebSocket, {
      initialMessages: [
        Buffer.from(
          JSON.stringify({
            type: "register",
            clientId: "pc_alpha_mac",
            hostname: "MacBook-Alpha",
            platform: "darwin",
            arch: "arm64",
            capabilities: ["pc_list_dir", "followg_stat_read"],
          })
        ),
      ],
    })
    hub.registerConnection("admin", pc2 as unknown as import("ws").WebSocket, {
      initialMessages: [
        Buffer.from(
          JSON.stringify({
            type: "register",
            clientId: "pc_beta_win",
            hostname: "Windows-Beta",
            platform: "win32",
            arch: "x64",
            capabilities: ["pc_list_dir", "followg_stat_read"],
          })
        ),
      ],
    })

    // Both PCs must stay online simultaneously!
    assert.ok(pc1.sent.some((m) => m.type === "registered"))
    assert.ok(pc2.sent.some((m) => m.type === "registered"))
    assert.equal(pc1.readyState, 1)
    assert.equal(pc2.readyState, 1)
    assert.equal(hub.getClientsForUser("admin").length, 2)

    // Explicit targetClientId by hostname -> routes strictly to Windows-Beta
    const resWin = await hub.requestAndExecutePcTool({
      userId: "admin",
      targetClientId: "Windows-Beta",
      preferredClientId: "pc_alpha_mac",
      sessionId: "sess_multi",
      runId: "run_1",
      toolCallId: "tc_1",
      toolName: "pc_list_dir",
      args: { path: "C:\\Projects" },
      reason: "List Windows dir",
      permissionMode: "full_access",
    })
    assert.equal(resWin.ok, true)
    assert.equal(resWin.pcClientId, "pc_beta_win")
    assert.equal(resWin.pcHostname, "Windows-Beta")
    assert.equal((resWin.data as { host: string }).host, "Windows-Beta")

    // Default routing with preferredClientId (request origin PC) -> routes to MacBook-Alpha
    const resOrigin = await hub.requestAndExecutePcTool({
      userId: "admin",
      preferredClientId: "pc_alpha_mac",
      sessionId: "sess_multi",
      runId: "run_1",
      toolCallId: "tc_2",
      toolName: "pc_list_dir",
      args: { path: "/Users/artem" },
      reason: "List Mac dir",
      permissionMode: "full_access",
    })
    assert.equal(resOrigin.ok, true)
    assert.equal(resOrigin.pcClientId, "pc_alpha_mac")
    assert.equal((resOrigin.data as { host: string }).host, "MacBook-Alpha")

    // Explicitly targeting an OFFLINE PC -> returns error listing online PCs (NEVER silently runs on wrong PC!)
    const resMissing = await hub.requestAndExecutePcTool({
      userId: "admin",
      targetClientId: "Linux-Office",
      sessionId: "sess_multi",
      runId: "run_1",
      toolCallId: "tc_3",
      toolName: "pc_list_dir",
      args: { path: "/home" },
      reason: "Check offline PC",
      permissionMode: "full_access",
    })
    assert.equal(resMissing.ok, false)
    assert.match(resMissing.error || "", /MacBook-Alpha/)
    assert.match(resMissing.error || "", /Windows-Beta/)

    // Selective disconnect removes ONLY pc_beta_win while pc_alpha_mac stays online!
    const disc = await hub.disconnectUserPcBridge("admin", "pc_beta_win")
    assert.equal(disc.disconnected, 1)
    assert.equal(pc2.closedCode, 4410)
    assert.equal(pc1.readyState, 1)
    assert.equal(hub.getClientsForUser("admin").length, 1)
    assert.equal(hub.getClientsForUser("admin")[0].clientId, "pc_alpha_mac")

    pc1.close()
    await db.close()
  })

  it("3. Syncs full user preferences and falls back safely to session sandbox when path is missing on another PC", async () => {
    const dir = mkdtempSync(join(tmpdir(), "lg-v249-srv-"))
    dirsToClean.push(dir)
    server = await createEngineServer(makeTestEnv(dir))
    const headers = { Authorization: "Bearer test-v249-admin-key" }

    // PATCH user preferences
    const patchRes = await server.app.inject({
      method: "PATCH",
      url: "/api/user/preferences",
      headers,
      payload: {
        chatWidth: "wide",
        displayCurrency: "RUB",
        appLanguage: "ru",
        compactUi: true,
        sendOnEnter: false,
        defaultReasoningEffort: "xhigh",
        defaultPermissionMode: "",
      },
    })
    assert.equal(patchRes.statusCode, 200)
    const body = patchRes.json() as {
      preferences: Record<string, unknown>
    }
    assert.equal(body.preferences.chatWidth, "wide")
    assert.equal(body.preferences.displayCurrency, "RUB")
    assert.equal(body.preferences.compactUi, true)
    assert.equal(body.preferences.sendOnEnter, false)
    assert.equal(body.preferences.defaultReasoningEffort, "xhigh")
    assert.equal(body.preferences.defaultPermissionMode, "")

    // Connect a Windows PC that does NOT have a macOS project folder
    const winPc = new MockWsSocket()
    winPc.onSend = (msg) => {
      if (msg.type === "execute_tool" && msg.toolName === "followg_stat_read" && msg.requestId) {
        winPc.emit(
          "message",
          Buffer.from(JSON.stringify({ type: "tool_result", requestId: msg.requestId, ok: true, data: { exists: false, isDir: false } }))
        )
      }
    }
    server.pcBridge.registerConnection("admin", winPc as unknown as import("ws").WebSocket, {
      initialMessages: [
        Buffer.from(
          JSON.stringify({
            type: "register",
            clientId: "pc_win_other",
            hostname: "Other-Windows-PC",
            platform: "win32",
            arch: "x64",
            capabilities: ["followg_stat_read", "pc_list_dir"],
          })
        ),
      ],
    })

    // Create session with a sandbox file + legacy macOS workingDir, then sync from Other-Windows-PC with empty local folder
    const sessRes = await server.app.inject({
      method: "POST",
      url: "/api/sessions",
      headers,
      payload: { title: "Cross-PC Session", workingDir: "/Users/artem/MacOnlyProject" },
    })
    assert.equal(sessRes.statusCode, 200)
    const { session } = sessRes.json() as { session: { id: string } }

    // Write a file into session sandbox
    const putFile = await server.app.inject({
      method: "PUT",
      url: `/api/sessions/${session.id}/files`,
      headers,
      payload: { path: "notes.txt", content: "must survive cross-PC sync" },
    })
    assert.equal(putFile.statusCode, 200)

    // Manual sync from Other-Windows-PC where localWorkingDir is "" (app personal memory)
    const syncRes = await server.app.inject({
      method: "POST",
      url: `/api/sessions/${session.id}/followg/sync`,
      headers,
      payload: {
        clientContext: {
          clientType: "desktop",
          pcId: "pc_win_other",
          pcHostname: "Other-Windows-PC",
          pcPlatform: "win32",
          pcArch: "x64",
          localWorkingDir: "",
        },
      },
    })
    assert.equal(syncRes.statusCode, 200)
    const syncBody = syncRes.json() as { ok: boolean; deletedEverywhere: string[]; skipped: Array<{ reason: string }> }
    assert.equal(syncBody.ok, true)
    assert.equal(syncBody.deletedEverywhere.length, 0)
    assert.ok(syncBody.skipped.some((s) => s.reason.includes("session")))

    // Sandbox file MUST remain completely intact inside session folder!
    const readBack = await server.app.inject({
      method: "GET",
      url: `/api/sessions/${session.id}/files?path=notes.txt`,
      headers,
    })
    assert.equal(readBack.statusCode, 200)
    assert.equal((readBack.json() as { content: string }).content, "must survive cross-PC sync")

    // Verify /api/auth/me exposes onlinePcs array
    const me = await server.app.inject({ method: "GET", url: "/api/auth/me", headers })
    assert.equal(me.statusCode, 200)
    const meJson = me.json() as { user: { onlinePcs?: Array<{ clientId: string; hostname: string }> } }
    assert.equal(meJson.user.onlinePcs?.length, 1)
    assert.equal(meJson.user.onlinePcs?.[0].hostname, "Other-Windows-PC")

    winPc.close()
  })
})
