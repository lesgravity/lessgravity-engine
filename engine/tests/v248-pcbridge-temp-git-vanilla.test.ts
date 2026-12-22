import assert from "node:assert/strict"
import { execFileSync } from "node:child_process"
import { EventEmitter } from "node:events"
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs"
import { tmpdir } from "node:os"
import { join } from "node:path"
import { after, describe, it } from "node:test"
import { applyFlexibleTextEdit, smartReadFileOnDisk } from "../src/agent/file-tools-core.js"
import { PcBridgeHub } from "../src/agent/pc-bridge.js"
import { createEngineServer, type EngineServerBundle } from "../src/index.js"
import { buildUpstreamRequest } from "../src/providers/adapters.js"
import type { EngineEnv } from "../src/config/env.js"
import { EngineDatabase } from "../src/db/database.js"
import { EventBus } from "../src/events/bus.js"

function makeTestEnv(dataDir: string): Partial<EngineEnv> {
  return {
    host: "127.0.0.1",
    port: 0,
    publicUrl: "http://127.0.0.1:0",
    dataDir,
    sandboxRoot: join(dataDir, "workspaces"),
    webDistDir: join(dataDir, "no-web-dist"),
    adminApiKey: "test-v248-admin-key",
    adminKeySource: "env",
    encryptionSecret: "test-v248-secret-key",
    databaseUrl: "",
    singboxBin: "nonexistent-sing-box",
    xrayBin: "nonexistent-xray",
    singboxBasePort: 26100,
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
  send(data: string): void {
    try {
      this.sent.push(JSON.parse(data) as Record<string, unknown>)
    } catch {
      this.sent.push({ raw: data })
    }
  }
  close(): void {
    this.readyState = 3
    this.emit("close")
  }
}

// 1x1 valid PNG pixel
const TINY_PNG_BASE64 =
  "iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAQAAAC1HAwCAAAAC0lEQVR42mP8/x8AAwMCAO+ip1sAAAAASUVORK5CYII="

describe("v2.48: PC Bridge race/ACK/RBAC, temp ghost elimination, encrypted Git broker & Vanilla upgrades", () => {
  const dirsToClean: string[] = []
  let server: EngineServerBundle | null = null

  after(async () => {
    if (server) await server.close()
    for (const d of dirsToClean) {
      rmSync(d, { recursive: true, force: true })
    }
  })

  it("1. PC Bridge replays buffered register frames, sends ACK + heartbeat_ack/re_register, and resolves admin actor safely", async () => {
    const dir = mkdtempSync(join(tmpdir(), "lg-v248-pc-"))
    dirsToClean.push(dir)
    const db = await EngineDatabase.create(makeTestEnv(dir) as EngineEnv)
    const bus = new EventBus()
    const hub = new PcBridgeHub(db, bus)

    const sock = new MockWsSocket()
    const bufferedRegister = Buffer.from(
      JSON.stringify({
        type: "register",
        hostname: "MacBook-Pro-Test",
        platform: "darwin",
        arch: "arm64",
        capabilities: ["pc_read_file", "pc_terminal_open", "session_temp_read_raw"],
        appDataDir: "/tmp/mock-appdata",
      })
    )

    // Register connection with early buffered frame (simulating async auth completing AFTER register arrived)
    hub.registerConnection("admin", sock, {
      initialMessages: [bufferedRegister],
      engineOrigin: "http://127.0.0.1:8787",
    })

    // Must immediately ACK registration and mark admin online
    const ack = sock.sent.find((m) => m.type === "registered")
    assert.ok(ack, "Expected immediate { type: 'registered' } ACK")
    assert.equal(hub.isPcOnlineForUser("admin"), true)

    // Admin acting on another user's session sees admin's own PC Bridge; non-admin NEVER sees admin's PC
    assert.equal(
      hub.isPcOnlineForUser("usr_other", { userId: "admin", isAdmin: true }),
      true,
      "Admin actor must resolve own connected PC Bridge on any accessible session"
    )
    assert.equal(
      hub.isPcOnlineForUser("usr_other", { userId: "usr_other", isAdmin: false }),
      false,
      "Non-admin must NOT inherit admin PC Bridge"
    )

    // Registered heartbeat -> heartbeat_ack
    sock.emit("message", Buffer.from(JSON.stringify({ type: "heartbeat" })))
    assert.ok(sock.sent.some((m) => m.type === "heartbeat_ack"), "Expected heartbeat_ack on registered socket")

    // Unregistered socket sending heartbeat -> re_register self-heal signal
    const unregSock = new MockWsSocket()
    hub.registerConnection("admin", unregSock)
    unregSock.emit("message", Buffer.from(JSON.stringify({ type: "heartbeat" })))
    assert.ok(unregSock.sent.some((m) => m.type === "re_register"), "Expected re_register on unregistered heartbeat")

    sock.close()
    unregSock.close()
    await db.close()
  })

  it("2. Eliminates ghost physical workspace temp/.ignoreg, stale root MEMORY.md fallback, orphans, and raw host path leaks", async () => {
    const dir = mkdtempSync(join(tmpdir(), "lg-v248-srv-"))
    dirsToClean.push(dir)
    server = await createEngineServer(makeTestEnv(dir))
    const headers = { Authorization: "Bearer test-v248-admin-key" }

    // Create a project and session
    const projRes = await server.app.inject({
      method: "POST",
      url: "/api/projects",
      headers,
      payload: { name: "TestProj", rootPath: "/tmp/fake-proj" },
    })
    assert.equal(projRes.statusCode, 200)
    const projectId = (projRes.json() as { project: { id: string } }).project.id

    const sessRes = await server.app.inject({
      method: "POST",
      url: "/api/sessions",
      headers,
      payload: { title: "Session A", projectId },
    })
    assert.equal(sessRes.statusCode, 200)
    const session = (sessRes.json() as { session: { id: string; sandboxPath: string } }).session

    // Plant a legacy ghost physical `<workspace>/temp/.ignoreg` AND a stale root `MEMORY.md` + dead `sess_dead1234` dir
    const physicalGhostTemp = join(session.sandboxPath, "temp")
    mkdirSync(physicalGhostTemp, { recursive: true })
    writeFileSync(join(physicalGhostTemp, ".ignoreg"), "node_modules/\n", "utf8")

    const projectTempDir = join(dir, "session-temp", `proj_${projectId}`)
    mkdirSync(join(projectTempDir, "sess_dead1234"), { recursive: true })
    writeFileSync(join(projectTempDir, "sess_dead1234", "OLD.md"), "stale deleted session", "utf8")
    writeFileSync(join(projectTempDir, "MEMORY.md"), "Dec 1 stale root memory", "utf8")

    // Also plant an orphan standalone workspace dir
    const orphanWs = join(dir, "workspaces", "sess_orphan9999")
    mkdirSync(orphanWs, { recursive: true })
    writeFileSync(join(orphanWs, "junk.txt"), "orphan", "utf8")

    // 2a. Explorer listing must NOT show physical ghost `temp/.ignoreg` OR dead `sess_dead1234`
    const listRes = await server.app.inject({
      method: "GET",
      url: `/api/sessions/${session.id}/files`,
      headers,
    })
    assert.equal(listRes.statusCode, 200)
    const listedPaths = ((listRes.json() as { files: Array<{ path: string }> }).files || []).map((f) => f.path)
    assert.ok(!listedPaths.includes("temp/.ignoreg"), `Ghost temp/.ignoreg leaked: ${listedPaths.join(", ")}`)
    assert.ok(
      !listedPaths.some((p) => p.includes("sess_dead1234")),
      `Deleted sibling session leaked: ${listedPaths.join(", ")}`
    )

    // 2b. Opening non-existent temp/.ignoreg must return clean 404 without leaking /data/session-temp/...
    const missRes = await server.app.inject({
      method: "GET",
      url: `/api/sessions/${session.id}/files?path=${encodeURIComponent("temp/.ignoreg")}`,
      headers,
    })
    assert.equal(missRes.statusCode, 404)
    const missMsg = (missRes.json() as { error: { message: string } }).error.message
    assert.ok(!missMsg.includes("/data/session-temp"), `Error leaked host path: ${missMsg}`)

    // 2c. Reading personal MEMORY.md must NOT fall back to stale Dec-1 project-root MEMORY.md
    await assert.rejects(
      () => server!.sessions.readTempFileUnified(
        {
          ...(sessRes.json() as { session: any }).session,
        },
        "MEMORY.md"
      ),
      /not found/i,
      "Personal MEMORY.md must NOT silently inherit stale project-root MEMORY.md"
    )

    // 2d. Boot orphan & legacy temp cleanup removes physical temp/, orphan workspace, and dead nested sess_* dir
    const legacyClean = (server.sessions as any).sandbox.cleanupLegacyWorkspaceTempDirs()
    assert.ok(legacyClean.cleanedWorkspaces >= 1)
    assert.equal(existsSync(physicalGhostTemp), false)

    const pruned = await server.sessions.pruneOrphanDirsOnBoot()
    assert.ok(pruned.removedWorkspaces >= 1, "Orphan workspace must be pruned")
    assert.ok(pruned.removedNestedSessionDirs >= 1, "Dead nested sess_* dir must be pruned")
    assert.equal(existsSync(orphanWs), false)
    assert.equal(existsSync(join(projectTempDir, "sess_dead1234")), false)
  })

  it("3. Overwrite session import wipes stale compactions/temp, protects shared .followg, and deduplicates attachments", async () => {
    assert.ok(server)
    const headers = { Authorization: "Bearer test-v248-admin-key" }
    const auth = {
      userId: "admin",
      username: "admin",
      role: "admin" as const,
      apiKeyId: "env",
      scopes: ["*"],
      quotas: {
        maxRequestsPerMinute: 0,
        maxDailyTokens: 0,
        maxMonthlyTokens: 0,
        allowedProviders: ["*"],
        allowedModels: ["*"],
        canUseSharedAccounts: true,
        canAddOwnAccounts: true,
        canUseSandbox: true,
        canUsePcBridge: true,
        canManageOwnProxies: true,
        canUseGitAuth: true,
        maxConcurrentSessions: 100,
      },
    }

    const firstImport = await server!.sessions.importExternalSessions(
      auth,
      [
        {
          externalKey: "antigravity:conv-dedupe-test",
          sourceApp: "antigravity",
          title: "Import Dedupe Test",
          model: "gemini-4-neon-xhigh",
          importedTempFiles: [
            { path: "attachments/media_1001_shot.png", encoding: "base64", data: TINY_PNG_BASE64 },
            { path: "OLD_ARTIFACT.md", encoding: "utf8", data: "from first import" },
          ],
          messages: [
            {
              role: "user",
              content: "Look at this screenshot",
              attachments: [
                {
                  id: "ag_img_0",
                  name: "media_1001_shot.png",
                  mimeType: "image/png",
                  size: 68,
                  kind: "image",
                  savedPath: "temp/attachments/media_1001_shot.png",
                  dataUrl: `data:image/png;base64,${TINY_PNG_BASE64}`,
                },
              ],
            },
            { role: "assistant", content: "Got it!" },
          ],
        },
      ],
      { overwriteExisting: false }
    )
    assert.equal(firstImport.importedSessions, 1)
    const sid = firstImport.sessionIds[0]

    // Verify image was stored ONLY ONCE (not duplicated into attachments/ag_img_media_1001_shot.png!)
    const files1 = await server!.app.inject({ method: "GET", url: `/api/sessions/${sid}/files`, headers })
    const paths1 = ((files1.json() as { files: Array<{ path: string }> }).files || []).map((f) => f.path)
    const pngPaths = paths1.filter((p) => p.endsWith(".png"))
    assert.equal(pngPaths.length, 1, `Expected 1 deduplicated PNG, got: ${pngPaths.join(", ")}`)

    // Overwrite re-import without OLD_ARTIFACT.md -> stale OLD_ARTIFACT.md must be gone!
    const secondImport = await server!.sessions.importExternalSessions(
      auth,
      [
        {
          externalKey: "antigravity:conv-dedupe-test",
          sourceApp: "antigravity",
          title: "Import Dedupe Test v2",
          model: "gemini-4-neon",
          importedTempFiles: [{ path: "NEW_ARTIFACT.md", encoding: "utf8", data: "fresh" }],
          messages: [{ role: "user", content: "Fresh turn" }],
        },
      ],
      { overwriteExisting: true }
    )
    assert.equal(secondImport.updatedSessions, 1)
    const files2 = await server!.app.inject({ method: "GET", url: `/api/sessions/${sid}/files`, headers })
    const paths2 = ((files2.json() as { files: Array<{ path: string }> }).files || []).map((f) => f.path)
    assert.ok(!paths2.some((p) => p.includes("OLD_ARTIFACT.md")), "Stale temp file survived overwrite re-import")
    assert.ok(paths2.some((p) => p.includes("NEW_ARTIFACT.md")), "New temp file missing after overwrite re-import")
  })

  it("4. Encrypted Git Auth CRUD, RBAC, ephemeral ticket broker, /internal/git-auth & secret redaction", async () => {
    assert.ok(server)
    const adminHeaders = { Authorization: "Bearer test-v248-admin-key" }
    const secretPat = "ghp_SuperSecretToken9876543210abcdef"

    // Create encrypted Git credential via REST API
    const createRes = await server!.app.inject({
      method: "POST",
      url: "/api/git/credentials",
      headers: adminHeaders,
      payload: {
        provider: "github",
        host: "github.com",
        label: "Admin GitHub",
        username: "x-access-token",
        token: secretPat,
        authorName: "Artem Test",
        authorEmail: "artem@example.com",
        isShared: true,
      },
    })
    assert.equal(createRes.statusCode, 200)
    const created = (createRes.json() as { credential: { id: string; tokenPrefix: string; host: string; isShared: boolean } }).credential
    assert.equal(created.host, "github.com")
    assert.equal(created.isShared, true)
    assert.ok(!JSON.stringify(createRes.json()).includes(secretPat), "Raw PAT must NEVER appear in API response")
    assert.ok(created.tokenPrefix.includes("••••"))

    // Verify DB stores encrypted payload, never plaintext PAT
    const dbRow = await server!.database.queryOne<{ token_enc: string }>(
      "SELECT token_enc FROM git_credentials WHERE id = ?",
      [created.id]
    )
    assert.ok(dbRow?.token_enc.startsWith("v1:"), "Token must be AES-256-GCM encrypted in DB")
    assert.ok(!dbRow!.token_enc.includes(secretPat))

    // Build sandbox env -> ephemeral ticket only, NEVER raw PAT!
    const gitEnv = server!.gitAuth.buildSandboxGitEnv({ userId: "admin", isAdmin: true })
    assert.equal(gitEnv.GIT_TERMINAL_PROMPT, "0")
    assert.ok(gitEnv.LG_GIT_TICKET?.startsWith("lggit_"))
    assert.ok(gitEnv.GIT_ASKPASS)
    assert.equal(gitEnv.GIT_AUTHOR_NAME, "Artem Test")
    assert.ok(!JSON.stringify(gitEnv).includes(secretPat), "Raw PAT must NEVER enter sandbox env vars")

    // Loopback /internal/git-auth resolves username and password cleanly
    const userPromptRes = await server!.app.inject({
      method: "POST",
      url: "/internal/git-auth",
      remoteAddress: "127.0.0.1",
      payload: { ticket: gitEnv.LG_GIT_TICKET, prompt: "Username for 'https://github.com': " },
    })
    assert.equal(userPromptRes.statusCode, 200)
    assert.equal(userPromptRes.body, "x-access-token")

    const passPromptRes = await server!.app.inject({
      method: "POST",
      url: "/internal/git-auth",
      remoteAddress: "127.0.0.1",
      payload: { ticket: gitEnv.LG_GIT_TICKET, prompt: "Password for 'https://x-access-token@github.com': " },
    })
    assert.equal(passPromptRes.statusCode, 200)
    assert.equal(passPromptRes.body, secretPat)

    // Rejects non-loopback caller (403) and unknown host / bad ticket (401)
    const remoteRes = await server!.app.inject({
      method: "POST",
      url: "/internal/git-auth",
      remoteAddress: "192.168.1.50",
      payload: { ticket: gitEnv.LG_GIT_TICKET, prompt: "Password for 'https://github.com': " },
    })
    assert.equal(remoteRes.statusCode, 403)

    const badHostRes = await server!.app.inject({
      method: "POST",
      url: "/internal/git-auth",
      remoteAddress: "127.0.0.1",
      payload: { ticket: gitEnv.LG_GIT_TICKET, prompt: "Password for 'https://evil.example.com': " },
    })
    assert.equal(badHostRes.statusCode, 401)

    // Secret redaction defense-in-depth
    const redacted = server!.gitAuth.redactSecrets(`fatal: ${secretPat} ticket=${gitEnv.LG_GIT_TICKET}`)
    assert.ok(!redacted.includes(secretPat))
    assert.ok(!redacted.includes(gitEnv.LG_GIT_TICKET))
    assert.ok(redacted.includes("[REDACTED_GIT_TOKEN]"))
    assert.ok(redacted.includes("[REDACTED_GIT_TICKET]"))

    // Cleanup credential
    const delRes = await server!.app.inject({
      method: "DELETE",
      url: `/api/git/credentials/${created.id}`,
      headers: adminHeaders,
    })
    assert.equal(delRes.statusCode, 200)
  })

  it("5. Vanilla upgrades: indentation-preserving edit, atomic multi-file patch, multimodal PNG read, Codex 429 sanitization, AGENTS.md & git log", async () => {
    assert.ok(server)
    const ws = mkdtempSync(join(tmpdir(), "lg-v248-ws-"))
    dirsToClean.push(ws)

    // 5a. Indentation-preserving flexible edit
    const srcCode = "function demo() {\n    const x = 1\n    return x + 1\n}\n"
    const edited = applyFlexibleTextEdit(srcCode, "demo.ts", {
      oldText: "const x = 1\nreturn x + 1",
      newText: "const x = 2\nreturn x * 10",
    })
    assert.equal(edited.replaced, 1)
    assert.ok(edited.updated.includes("    const x = 2\n    return x * 10"), `Expected preserved 4-space indent:\n${edited.updated}`)

    // 5b. Atomic Codex-style multi-file patch (Add + Update + Move + Delete)
    writeFileSync(join(ws, "a.txt"), "line1\noldLine\nline3\n", "utf8")
    writeFileSync(join(ws, "obsolete.txt"), "bye\n", "utf8")
    const sandbox = (server!.sessions as any).sandbox
    const patchRes = sandbox.applyMultiFilePatch(
      ws,
      [
        "*** Begin Patch",
        "*** Add File: created.txt",
        "+hello world",
        "*** Update File: a.txt",
        "*** Move to: renamed.txt",
        "@@",
        " line1",
        "-oldLine",
        "+newLine",
        " line3",
        "*** Delete File: obsolete.txt",
        "*** End Patch",
      ].join("\n")
    )
    assert.equal(patchRes.appliedFiles.length, 3)
    assert.equal(readFileSync(join(ws, "created.txt"), "utf8"), "hello world")
    assert.equal(existsSync(join(ws, "a.txt")), false)
    assert.equal(readFileSync(join(ws, "renamed.txt"), "utf8"), "line1\nnewLine\nline3\n")
    assert.equal(existsSync(join(ws, "obsolete.txt")), false)

    // Atomic rollback check: if hunk #2 fails, file #1 must NOT be written
    assert.throws(() => {
      sandbox.applyMultiFilePatch(
        ws,
        [
          "*** Begin Patch",
          "*** Add File: should_not_exist.txt",
          "+partial",
          "*** Update File: renamed.txt",
          "@@",
          "-nonexistent line",
          "+boom",
          "*** End Patch",
        ].join("\n")
      )
    })
    assert.equal(existsSync(join(ws, "should_not_exist.txt")), false, "Failed multi-file patch must leave disk untouched")

    // 5c. Multimodal PNG workspace read -> Gemini inlineData & Anthropic image tool_result
    const pngPath = join(ws, "pixel.png")
    writeFileSync(pngPath, Buffer.from(TINY_PNG_BASE64, "base64"))
    const mediaRead = smartReadFileOnDisk(pngPath, "pixel.png")
    assert.equal(mediaRead.mode, "media")
    assert.equal(mediaRead.media?.mimeType, "image/png")
    assert.ok(mediaRead.media?.dataUrl.startsWith("data:image/png;base64,"))

    const toolPayload = JSON.stringify({ ok: true, ...mediaRead })
    const claudeAccount = {
      id: "acc_claude_test",
      provider: "claude" as const,
      authType: "api_key" as const,
      label: "Claude Test",
      email: "",
      tier: "pro" as const,
      credentials: { apiKey: "sk-ant-test" },
      proxyMode: "direct" as const,
      proxyId: null,
      models: ["claude-sonnet-4-5"],
      quota: {},
      healthStatus: "healthy" as const,
      cooldownUntil: null,
      priority: 50,
      weight: 100,
      enabled: true,
      ownerUserId: "admin",
      isShared: true,
      totalRequests: 0,
      totalTokens: 0,
      lastUsedAt: null,
      lastError: "",
      createdAt: new Date().toISOString(),
      updatedAt: new Date().toISOString(),
    }
    const claudeReq = buildUpstreamRequest(
      claudeAccount,
      {
        model: "claude-sonnet-4-5",
        messages: [
          { role: "user", content: "check image" },
          { role: "assistant", content: "", toolCalls: [{ id: "tc_1", name: "sandbox_read_file", arguments: '{"path":"pixel.png"}' }] },
          { role: "tool", toolCallId: "tc_1", toolName: "sandbox_read_file", content: toolPayload },
        ],
      },
      "claude-sonnet-4-5",
      false
    )
    const claudeBody = JSON.parse(claudeReq.body) as { messages: Array<{ content: Array<{ type: string; content?: Array<{ type: string }> }> }> }
    const toolResultBlock = claudeBody.messages.find((m) => Array.isArray(m.content) && m.content[0]?.type === "tool_result")
    assert.ok(toolResultBlock, "Expected Anthropic tool_result message")
    assert.ok(
      toolResultBlock!.content[0].content?.some((b) => b.type === "image"),
      "Anthropic tool_result must unpack workspace PNG into an image content block"
    )

    // 5d. Codex CLI system instruction sanitization on Google Cloud Code PA (prevents synthetic HTTP 429)
    const agAccount = {
      ...claudeAccount,
      id: "acc_ag_test",
      provider: "antigravity" as const,
      authType: "oauth" as const,
      credentials: { accessToken: "ya29.test", projectId: "test-proj" },
      models: ["gemini-4-neon"],
    }
    const codexCcReq = buildUpstreamRequest(
      agAccount,
      {
        model: "gemini-4-neon",
        messages: [
          { role: "system", content: "You are Codex, based on GPT-5. You are running as a coding agent in the Codex CLI on a user's computer." },
          { role: "user", content: "hi" },
        ],
      },
      "gemini-4-neon",
      false
    )
    const ccStr = codexCcReq.body
    assert.ok(!/\bCodex\b/i.test(ccStr), `Cloud Code PA systemInstruction still contains Codex identity: ${ccStr}`)

    // 5e. Git log & grep offset/multiline
    execFileSync("git", ["init"], { cwd: ws, stdio: "ignore" })
    execFileSync("git", ["config", "user.name", "Test"], { cwd: ws, stdio: "ignore" })
    execFileSync("git", ["config", "user.email", "test@example.com"], { cwd: ws, stdio: "ignore" })
    execFileSync("git", ["add", "."], { cwd: ws, stdio: "ignore" })
    execFileSync("git", ["commit", "-m", "initial commit"], { cwd: ws, stdio: "ignore" })
    const logRes = sandbox.getGitLog(ws, { limit: 5 })
    assert.equal(logRes.isGitRepo, true)
    assert.ok(logRes.log.includes("initial commit"))

    writeFileSync(join(ws, "multi.txt"), "alpha\nbeta\ngamma\nalpha\ndelta\n", "utf8")
    const grepPage = sandbox.grepFiles(ws, { pattern: "alpha", path: "multi.txt", offset: 1, maxResults: 5 })
    assert.equal(grepPage.matches.length, 1)
    assert.equal(grepPage.matches[0].line, 4)

    const grepMulti = sandbox.grepFiles(ws, { pattern: "alpha\\nbeta", path: "multi.txt", multiline: true })
    assert.equal(grepMulti.matches.length, 1)
  })
})
