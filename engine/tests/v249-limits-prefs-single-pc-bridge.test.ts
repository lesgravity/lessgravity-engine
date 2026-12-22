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
  send(data: string): void {
    try {
      this.sent.push(JSON.parse(data) as Record<string, unknown>)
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

describe("v2.49: unlimited/0 agent & terminal limits, server-synced user preferences & 1-PC Bridge lock", () => {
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
    const tm = new TerminalManager(db, hub, bus)

    // Large arbitrary values must NOT be artificially clamped to 5/20/200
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

    // Setting 0 = infinite limit must persist as 0 and NOT reject opening terminals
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

    // Open 3 sandbox terminals under maxTerminalsPerSession = 0 (infinite)
    const sbPath = join(dir, "sb")
    const { mkdirSync } = await import("node:fs")
    mkdirSync(sbPath, { recursive: true })
    const t1 = await tm.openTerminal({ sessionId: "s1", userId: "admin", sandboxPath: sbPath, target: "sandbox" })
    const t2 = await tm.openTerminal({ sessionId: "s1", userId: "admin", sandboxPath: sbPath, target: "sandbox" })
    const t3 = await tm.openTerminal({ sessionId: "s1", userId: "admin", sandboxPath: sbPath, target: "sandbox" })
    assert.equal(tm.listForSession("s1").length, 3)

    // Clean up open terminals
    await tm.closeTerminal({ sessionId: "s1", userId: "admin", terminalId: t1.id })
    await tm.closeTerminal({ sessionId: "s1", userId: "admin", terminalId: t2.id })
    await tm.closeTerminal({ sessionId: "s1", userId: "admin", terminalId: t3.id })
    await db.close()
  })

  it("2. Enforces strict 1-PC-per-user PC Bridge binding while allowing reconnects and explicit unbind", async () => {
    const dir = mkdtempSync(join(tmpdir(), "lg-v249-pc-"))
    dirsToClean.push(dir)
    const db = await EngineDatabase.create(makeTestEnv(dir) as EngineEnv)
    const bus = new EventBus()
    const hub = new PcBridgeHub(db, bus)

    // First PC connects & permanently binds to admin
    const pc1 = new MockWsSocket()
    hub.registerConnection("admin", pc1 as unknown as import("ws").WebSocket, {
      initialMessages: [
        Buffer.from(
          JSON.stringify({
            type: "register",
            clientId: "pc_machine_alpha_darwin",
            hostname: "MacBook-Alpha",
            platform: "darwin",
            arch: "arm64",
          })
        ),
      ],
    })
    assert.ok(pc1.sent.some((m) => m.type === "registered"), "First PC must bind and register")
    assert.equal(hub.isPcOnlineForUser("admin"), true)
    assert.equal((await hub.getBoundPcForUser("admin"))?.machineId, "pc_machine_alpha_darwin")

    // Second DIFFERENT PC tries to connect PC Bridge on the same account -> MUST BE REJECTED with 4409
    const pc2 = new MockWsSocket()
    hub.registerConnection("admin", pc2 as unknown as import("ws").WebSocket, {
      initialMessages: [
        Buffer.from(
          JSON.stringify({
            type: "register",
            clientId: "pc_machine_beta_win32",
            hostname: "Windows-Beta",
            platform: "win32",
            arch: "x64",
          })
        ),
      ],
    })
    const rejected = pc2.sent.find((m) => m.type === "rejected")
    assert.ok(rejected, "Second PC must receive rejected frame")
    assert.equal(rejected?.code, "PC_BRIDGE_ALREADY_BOUND")
    assert.equal(pc2.closedCode, 4409)
    // First PC must remain online and undisturbed
    assert.equal(pc1.readyState, 1)
    assert.equal(hub.isPcOnlineForUser("admin"), true)
    assert.equal((await hub.getBoundPcForUser("admin"))?.hostname, "MacBook-Alpha")

    // Same first PC reconnecting (e.g. after sleep) -> ALLOWED
    const pc1Reconnect = new MockWsSocket()
    hub.registerConnection("admin", pc1Reconnect as unknown as import("ws").WebSocket, {
      initialMessages: [
        Buffer.from(
          JSON.stringify({
            type: "register",
            clientId: "pc_machine_alpha_darwin",
            hostname: "MacBook-Alpha-Renamed",
            platform: "darwin",
            arch: "arm64",
          })
        ),
      ],
    })
    assert.ok(pc1Reconnect.sent.some((m) => m.type === "registered"), "Bound PC reconnect must succeed")
    assert.equal((await hub.getBoundPcForUser("admin"))?.hostname, "MacBook-Alpha-Renamed")

    // Explicit unbind disconnects PC1 (4410) and clears binding so PC2 can bind
    const unbindRes = await hub.unbindUserPcBridge("admin")
    assert.equal(unbindRes.unbound, true)
    assert.equal(pc1Reconnect.closedCode, 4410)
    assert.equal(await hub.getBoundPcForUser("admin"), null)
    assert.equal(hub.isPcOnlineForUser("admin"), false)

    // Now PC2 can bind as the new single PC!
    const pc2AfterUnbind = new MockWsSocket()
    hub.registerConnection("admin", pc2AfterUnbind as unknown as import("ws").WebSocket, {
      initialMessages: [
        Buffer.from(
          JSON.stringify({
            type: "register",
            clientId: "pc_machine_beta_win32",
            hostname: "Windows-Beta",
            platform: "win32",
            arch: "x64",
          })
        ),
      ],
    })
    assert.ok(pc2AfterUnbind.sent.some((m) => m.type === "registered"), "PC2 must bind after unbind")
    assert.equal((await hub.getBoundPcForUser("admin"))?.machineId, "pc_machine_beta_win32")

    pc2AfterUnbind.close()
    await db.close()
  })

  it("3. Syncs full user preferences (including chatWidth compact/standard/wide/full & displayCurrency) and protects boundPcBridge", async () => {
    const dir = mkdtempSync(join(tmpdir(), "lg-v249-srv-"))
    dirsToClean.push(dir)
    server = await createEngineServer(makeTestEnv(dir))
    const headers = { Authorization: "Bearer test-v249-admin-key" }

    // Bind a PC directly via DB
    await server.database.setUserBoundPcBridge("admin", {
      machineId: "pc_real_123",
      hostname: "Real-Mac",
      platform: "darwin",
      arch: "arm64",
      boundAt: new Date().toISOString(),
      lastSeenAt: new Date().toISOString(),
    })

    // PATCH user preferences (including spoofed boundPcBridge attempt — must be ignored!)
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
        boundPcBridge: null,
      },
    })
    assert.equal(patchRes.statusCode, 200)
    const body = patchRes.json() as {
      preferences: Record<string, unknown>
      effective: Record<string, unknown>
    }
    assert.equal(body.preferences.chatWidth, "wide")
    assert.equal(body.preferences.displayCurrency, "RUB")
    assert.equal(body.preferences.compactUi, true)
    assert.equal(body.preferences.sendOnEnter, false)
    assert.equal(body.preferences.defaultReasoningEffort, "xhigh")
    assert.equal(body.preferences.defaultPermissionMode, "")
    assert.equal("boundPcBridge" in body.preferences, false)

    // Verify /api/auth/me exposes boundPcBridge cleanly and unlimited non-bridge auth calls work
    const me1 = await server.app.inject({ method: "GET", url: "/api/auth/me", headers })
    const me2 = await server.app.inject({ method: "GET", url: "/api/auth/me", headers })
    assert.equal(me1.statusCode, 200)
    assert.equal(me2.statusCode, 200)
    const meJson = me1.json() as { user: { boundPcBridge?: { machineId: string } | null } }
    assert.equal(meJson.user.boundPcBridge?.machineId, "pc_real_123")

    // Unbind via DELETE /api/pc-bridge/binding
    const delRes = await server.app.inject({ method: "DELETE", url: "/api/pc-bridge/binding", headers })
    assert.equal(delRes.statusCode, 200)
    const me3 = await server.app.inject({ method: "GET", url: "/api/auth/me", headers })
    assert.equal((me3.json() as { user: { boundPcBridge?: unknown } }).user.boundPcBridge, null)
  })
})
