import assert from "node:assert/strict"
import { mkdtempSync, rmSync } from "node:fs"
import { tmpdir } from "node:os"
import { join } from "node:path"
import { after, describe, it } from "node:test"
import { computeAutoCompactThresholdTokens } from "../src/agent/context.js"
import { PcBridgeHub } from "../src/agent/pc-bridge.js"
import { AgentSessionRunner } from "../src/agent/runner.js"
import { SandboxManager } from "../src/agent/sandbox.js"
import { TerminalManager } from "../src/agent/terminal-manager.js"
import type { EngineEnv } from "../src/config/env.js"
import { EngineDatabase } from "../src/db/database.js"
import { EventBus } from "../src/events/bus.js"
import { ProxyManager, RoutedTransportError } from "../src/network/proxy-manager.js"
import { SmartDnsUnlocker, isPublicUnicastIpv4 } from "../src/network/smart-dns.js"
import { AccountManager } from "../src/providers/accounts.js"
import { buildUpstreamRequest } from "../src/providers/adapters.js"
import { OAuthManager } from "../src/providers/oauth.js"
import { pricingRegistry, resolveEffectiveContextWindow } from "../src/providers/pricing.js"
import { GatewayRouter } from "../src/providers/router.js"
import { CryptoVault } from "../src/security/crypto.js"

function makeTestEnv(dataDir: string): EngineEnv {
  return {
    host: "127.0.0.1",
    port: 0,
    publicUrl: "http://127.0.0.1:0",
    dataDir,
    sandboxRoot: join(dataDir, "workspaces"),
    webDistDir: join(dataDir, "no-web-dist"),
    adminApiKey: "test-v246-admin-key",
    adminKeySource: "env",
    encryptionSecret: "test-v246-secret",
    databaseUrl: "",
    singboxBin: "nonexistent-sing-box",
    xrayBin: "nonexistent-xray",
    singboxBasePort: 25900,
    defaultDohServers: ["https://1.1.1.1/dns-query"],
    forceIpv4: true,
    isLocalDeploy: true,
    maxBodyMb: 10,
    logLevel: "silent",
  }
}

describe("v2.46: Context 1M threshold, >512KB temp attachments, VPN sticky reset guard, universal costs & KV affinity", () => {
  const dirsToClean: string[] = []

  after(() => {
    for (const d of dirsToClean) {
      rmSync(d, { recursive: true, force: true })
    }
  })

  it("1. Honors 80% auto-compaction on 1M models, strips provider prefix in context lookup, and prices subscription models", () => {
    assert.equal(computeAutoCompactThresholdTokens(1_000_000, 0.8), 800_000)
    assert.equal(computeAutoCompactThresholdTokens(1_048_576, 0.8), Math.round(1_048_576 * 0.8))
    assert.equal(resolveEffectiveContextWindow("antigravity:gemini-4-neon-xhigh"), 1_048_576)
    assert.equal(resolveEffectiveContextWindow("openai:gpt-4.1"), 1_047_576)

    const subCost = pricingRegistry.resolveRequestCost({
      modelId: "gemini-helium-low",
      provider: "antigravity",
      authType: "oauth",
      usage: { inputTokens: 100_000, outputTokens: 10_000, cachedTokens: 50_000 },
    })
    assert.ok(subCost.costUsd > 0, `Subscription model must compute positive API-equivalent cost, got ${subCost.costUsd}`)

    const copilotCost = pricingRegistry.resolveRequestCost({
      modelId: "claude-opus-4-6",
      provider: "copilot",
      authType: "device_oauth",
      usage: { inputTokens: 50_000, outputTokens: 5_000, cachedTokens: 20_000 },
    })
    assert.ok(copilotCost.costUsd > 0, `Copilot subscription model must compute positive cost, got ${copilotCost.costUsd}`)
  })

  it("2. Resolves >512KB uploaded attachments via temp/ path in sandbox_read_file, sandbox_grep & session_temp_read, and preserves attachments on edit", async () => {
    const dataDir = mkdtempSync(join(tmpdir(), "lg-v246-att-"))
    dirsToClean.push(dataDir)
    const env = makeTestEnv(dataDir)
    const db = await EngineDatabase.create(env)
    const vault = new CryptoVault(env.encryptionSecret)
    const bus = new EventBus()
    const proxies = new ProxyManager(env, db, vault, bus)
    const accounts = new AccountManager(db, vault, proxies, bus)
    const oauth = new OAuthManager(env, db, accounts, proxies)
    const router = new GatewayRouter(db, accounts, oauth, proxies, bus)
    const sandbox = new SandboxManager(env, db)
    const pcBridge = new PcBridgeHub(db, bus)
    const terminals = new TerminalManager(sandbox, pcBridge, bus)
    const runner = new AgentSessionRunner(db, router, sandbox, pcBridge, bus, terminals)

    const adminAuth = {
      userId: "user_admin",
      username: "admin",
      role: "admin" as const,
      apiKeyId: null,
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
        maxConcurrentSessions: 5,
      },
    }

    try {
      const proj = await runner.createProject(adminAuth, { name: "GriffelTest" })
      const sess = await runner.createSession(adminAuth, {
        title: "Attachment Test",
        projectId: proj.id,
        model: "gemini-4-neon-xhigh",
      })

      // Build a >700KB log file (exceeds legacy 512KB limit!)
      const hugeLogLines: string[] = []
      for (let i = 1; i <= 10_000; i++) {
        hugeLogLines.push(
          i === 5432
            ? `[2026-12-21 21:50:43] ERROR NEEDLE_CYRILLIC_BUG glyph=Ж overlap=0.91`
            : `[2026-12-21 21:50:00] INFO rendering stroke batch #${i} padding=0123456789abcdef0123456789abcdef`
        )
      }
      const hugeLog = hugeLogLines.join("\n")
      assert.ok(Buffer.byteLength(hugeLog, "utf8") > 700_000)

      // Persist attachment via private method (exact same path as enqueueUserMessage)
      const persisted = await (
        runner as unknown as {
          persistUploadedAttachments: (s: typeof sess, raw: unknown[]) => Promise<Array<{ id: string; savedPath?: string; name: string }>>
        }
      ).persistUploadedAttachments(sess, [
        {
          id: "att_3qnjl",
          name: "Griffel-logs-2026-12-21_21-50-43.txt",
          mimeType: "text/plain",
          size: Buffer.byteLength(hugeLog, "utf8"),
          kind: "text",
          textContent: hugeLog,
        },
      ])
      assert.equal(persisted.length, 1)
      const savedPath = persisted[0].savedPath!
      assert.ok(savedPath.startsWith("temp/"), `Expected savedPath starting with temp/, got ${savedPath}`)

      // 1) sandbox_read_file with exact default savedPath AND pattern search works on >700KB log!
      const execTool = (name: string, args: Record<string, unknown>) =>
        (
          runner as unknown as {
            executeToolCall: (
              auth: typeof adminAuth,
              session: typeof sess,
              runId: string,
              toolCallId: string,
              name: string,
              args: Record<string, unknown>,
              signal: AbortSignal
            ) => Promise<Record<string, unknown>>
          }
        ).executeToolCall(
          adminAuth,
          sess,
          "run_test",
          "tc_1",
          name,
          args,
          new AbortController().signal
        )

      const readHit = await execTool("sandbox_read_file", {
        path: savedPath,
        pattern: "NEEDLE_CYRILLIC_BUG",
      })
      assert.equal(readHit.ok, true)
      assert.match(String(readHit.content || ""), /NEEDLE_CYRILLIC_BUG/)

      // 2) sandbox_read_file ALSO works with bare `temp/attachments/...` (without <sessionId>/ prefix)
      const bareTempPath = `temp/attachments/${savedPath.split("/").pop()}`
      const readBare = await execTool("sandbox_read_file", {
        path: bareTempPath,
        start_line: 5430,
        end_line: 5435,
      })
      assert.equal(readBare.ok, true)
      assert.match(String(readBare.content || ""), /NEEDLE_CYRILLIC_BUG/)

      // 3) sandbox_grep works on `temp/...`
      const grepHit = await execTool("sandbox_grep", {
        path: savedPath,
        pattern: "NEEDLE_CYRILLIC_BUG",
      })
      assert.equal(grepHit.ok, true)
      assert.ok(Array.isArray(grepHit.matches) && grepHit.matches.length >= 1)

      // 4) session_temp_read works with leading `temp/` prefix AND pattern search on >700KB log!
      const tempRead = await execTool("session_temp_read", {
        filename: savedPath,
        pattern: "NEEDLE_CYRILLIC_BUG",
      })
      assert.equal(tempRead.ok, true)
      assert.match(String(tempRead.content || ""), /NEEDLE_CYRILLIC_BUG/)
    } finally {
      proxies.shutdown()
      await db.close()
    }
  })

  it("3. VPN sticky reset avoids the reset proxy, blocks stale in-flight re-pin, and never reverts an alive new router back to the old one", async () => {
    const dataDir = mkdtempSync(join(tmpdir(), "lg-v246-vpn-"))
    dirsToClean.push(dataDir)
    const env = makeTestEnv(dataDir)
    const db = await EngineDatabase.create(env)
    const vault = new CryptoVault(env.encryptionSecret)
    const bus = new EventBus()
    const proxies = new ProxyManager(env, db, vault, bus)
    const accounts = new AccountManager(db, vault, proxies, bus)
    await db.updateSettings({ autoProxyEnabled: true })

    try {
      const eeOld = await proxies.addProxy({ name: "🇪🇪 Old VPN | Эстония", uri: "http://127.0.0.1:29971", country: "EE" })
      const eeNew = await proxies.addProxy({ name: "🇪🇪 New VPN | Эстония", uri: "http://127.0.0.1:29972", country: "EE" })
      await db.execute("UPDATE proxies SET health_status = 'healthy', latency_ms = 25 WHERE id IN (?, ?)", [eeOld.id, eeNew.id])
      await proxies.markProxyProven(eeOld.id, "daily-cloudcode-pa.googleapis.com", 40)

      const acc = await accounts.createAccount({
        ownerUserId: null,
        isShared: true,
        provider: "antigravity",
        authType: "oauth",
        label: "ResetTestAcc",
        email: "reset@example.com",
        credentials: { accessToken: "ya29.test" },
        quota: {
          stickyProxyId: eeOld.id,
          stickyProxyName: eeOld.name,
          stickyCountry: "EE",
        },
      })

      const preResetStartMs = Date.now() - 500
      // User clicks Reset VPN
      const afterReset = (await accounts.updateAccount(acc.id, { resetStickyProxy: true }))!
      assert.equal(afterReset.quota.stickyProxyId, null)
      assert.equal(afterReset.quota.avoidProxyIdAfterReset, eeOld.id)
      assert.ok(afterReset.quota.stickyResetAt)

      // 1) Stale in-flight request started BEFORE reset MUST NOT re-pin eeOld!
      await accounts.pinStickyProxy(acc.id, eeOld, { provenByModel: true, startedAtMs: preResetStartMs })
      assert.equal((await accounts.getById(acc.id))!.quota.stickyProxyId, null)

      // 2) Next route selection softly avoids eeOld and picks eeNew!
      const nextRoute = await proxies.resolveRoute(
        "https://daily-cloudcode-pa.googleapis.com/v1internal:generateContent",
        {
          preferredProxyMode: "auto",
          softAvoidProxyId: afterReset.quota.avoidProxyIdAfterReset,
        }
      )
      assert.equal(nextRoute.proxy?.id, eeNew.id)

      // 3) Pin eeNew; then even if a model call later runs on eeOld with provenByModel: true,
      //    while eeNew is alive it MUST NOT revert stickyProxyId back to eeOld!
      await accounts.pinStickyProxy(acc.id, eeNew, { provenByModel: true, startedAtMs: Date.now() })
      assert.equal((await accounts.getById(acc.id))!.quota.stickyProxyId, eeNew.id)

      await accounts.pinStickyProxy(acc.id, eeOld, { provenByModel: true, startedAtMs: Date.now() })
      assert.equal((await accounts.getById(acc.id))!.quota.stickyProxyId, eeNew.id)
    } finally {
      proxies.shutdown()
      await db.close()
    }
  })

  it("4. Computes getContextStatus via O(1)-memory SQL fast-path on >350-message uncompacted sessions", async () => {
    const dataDir = mkdtempSync(join(tmpdir(), "lg-v246-bigctx-"))
    dirsToClean.push(dataDir)
    const env = makeTestEnv(dataDir)
    const db = await EngineDatabase.create(env)
    const vault = new CryptoVault(env.encryptionSecret)
    const bus = new EventBus()
    const proxies = new ProxyManager(env, db, vault, bus)
    const accounts = new AccountManager(db, vault, proxies, bus)
    const oauth = new OAuthManager(env, db, accounts, proxies)
    const router = new GatewayRouter(db, accounts, oauth, proxies, bus)
    const sandbox = new SandboxManager(env, db)
    const pcBridge = new PcBridgeHub(db, bus)
    const terminals = new TerminalManager(sandbox, pcBridge, bus)
    const runner = new AgentSessionRunner(db, router, sandbox, pcBridge, bus, terminals)

    const adminAuth = {
      userId: "user_admin",
      username: "admin",
      role: "admin" as const,
      apiKeyId: null,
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
        maxConcurrentSessions: 5,
      },
    }

    try {
      const sess = await runner.createSession(adminAuth, {
        title: "Huge Uncompacted Chat",
        model: "gemini-4-neon",
      })
      const now = new Date().toISOString()
      const placeholders: string[] = []
      const params: unknown[] = []
      for (let i = 1; i <= 360; i++) {
        const isAssistant = i % 2 === 0
        placeholders.push("(?, ?, ?, ?, ?, '', NULL, NULL, NULL, ?, '', ?, '[]', ?)")
        params.push(
          `msg_big_${i}`,
          sess.id,
          i,
          isAssistant ? "assistant" : "user",
          `Message #${i} payload with sample text for token estimation`,
          isAssistant ? "gemini-4-neon" : "",
          isAssistant && i === 358
            ? JSON.stringify({ inputTokens: 185_400, outputTokens: 600, provider: "antigravity" })
            : "{}",
          now
        )
      }
      await db.execute(
        `INSERT INTO session_messages (
          id, session_id, seq, role, content, thinking, tool_calls_json,
          tool_call_id, tool_name, model, account_id, usage_json, attachments_json, created_at
        ) VALUES ${placeholders.join(", ")}`,
        params
      )

      const ctx = await runner.getContextStatus(adminAuth, sess)
      assert.equal(ctx.messagesTotal, 360)
      assert.equal(ctx.messagesInPrompt, 360)
      assert.equal(ctx.limitTokens, 1_048_576)
      assert.equal(ctx.lastRequestInputTokens, 185_400)
      assert.ok(ctx.usedTokens >= 185_400, `Expected calibrated usedTokens >= 185400, got ${ctx.usedTokens}`)
      assert.equal(ctx.canCompact, true)
    } finally {
      proxies.shutdown()
      await db.close()
    }
  })

  it("5. Rotates to next same-provider account on geo_block instead of stopping prematurely & filters ISP DPI stub IPs", async () => {
    // ISP DPI stub ranges (8.6.112.* and 8.47.69.*) must never be accepted as public unicast IPs
    assert.equal(isPublicUnicastIpv4("8.6.112.5"), false)
    assert.equal(isPublicUnicastIpv4("8.47.69.7"), false)
    assert.equal(isPublicUnicastIpv4("37.221.93.128"), true)

    const { createServer } = await import("node:http")
    const hits: string[] = []
    const srv = createServer((req, res) => {
      const authHdr = String(req.headers.authorization || "")
      hits.push(authHdr)
      if (authHdr.includes("tok_geo_blocked")) {
        res.writeHead(400, { "Content-Type": "application/json" })
        res.end(JSON.stringify({ error: { message: "User location is not supported for the API use." } }))
        return
      }
      res.writeHead(200, { "Content-Type": "application/json" })
      res.end(
        JSON.stringify({
          response: {
            candidates: [{ content: { parts: [{ text: "ROTATED_OK" }] }, finishReason: "STOP" }],
            usageMetadata: { promptTokenCount: 12, candidatesTokenCount: 4 },
          },
        })
      )
    })
    await new Promise<void>((r) => srv.listen(0, "127.0.0.1", () => r()))
    const port = (srv.address() as { port: number }).port
    const baseUrl = `http://127.0.0.1:${port}`

    const dataDir = mkdtempSync(join(tmpdir(), "lg-v246-georot-"))
    dirsToClean.push(dataDir)
    const env = makeTestEnv(dataDir)
    const db = await EngineDatabase.create(env)
    const vault = new CryptoVault(env.encryptionSecret)
    const bus = new EventBus()
    const proxies = new ProxyManager(env, db, vault, bus)
    const accounts = new AccountManager(db, vault, proxies, bus)
    const oauth = new OAuthManager(env, db, accounts, proxies)
    const router = new GatewayRouter(db, accounts, oauth, proxies, bus)

    try {
      await accounts.createAccount({
        ownerUserId: null,
        isShared: true,
        provider: "antigravity",
        authType: "oauth",
        label: "GeoBlockedAcc",
        priority: 100,
        proxyMode: "direct",
        models: ["gemini-4-neon"],
        credentials: { accessToken: "tok_geo_blocked", projectId: "p1", baseUrl },
      })
      await accounts.createAccount({
        ownerUserId: null,
        isShared: true,
        provider: "antigravity",
        authType: "oauth",
        label: "HealthyBackupAcc",
        priority: 50,
        proxyMode: "direct",
        models: ["gemini-4-neon"],
        credentials: { accessToken: "tok_healthy_ok", projectId: "p2", baseUrl },
      })

      const auth = {
        userId: "user_admin",
        username: "admin",
        role: "admin" as const,
        apiKeyId: null,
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
          maxConcurrentSessions: 5,
        },
      }
      const res = await router.dispatchChat(
        auth,
        { model: "gemini-4-neon", messages: [{ role: "user", content: "ping" }] },
        "openai"
      )
      assert.equal(res.content, "ROTATED_OK")
      assert.equal(res.accountLabel, "HealthyBackupAcc")
      assert.ok(hits.some((h) => h.includes("tok_geo_blocked")))
      assert.ok(hits.some((h) => h.includes("tok_healthy_ok")))
    } finally {
      proxies.shutdown()
      await db.close()
      srv.close()
    }
  })

  it("6. Compacts completed-turn thoughtSignature blobs, deduplicates parallel signatures, and strips heavy historical inline PNGs while preserving current-turn media", async () => {
    const bigSigOld = "A".repeat(4000)
    const bigSigActive = "B".repeat(4000)
    const fakeAcc: any = {
      id: "acc_ag",
      provider: "antigravity",
      authType: "oauth",
      credentials: { accessToken: "tok", projectId: "proj-1" },
      models: ["gemini-4-neon-xhigh"],
      quota: {},
    }
    const built = buildUpstreamRequest(
      fakeAcc,
      {
        model: "gemini-4-neon-xhigh",
        messages: [
          { role: "user", content: "Old turn" },
          {
            role: "assistant",
            content: "",
            toolCalls: [
              { id: "call_old_1", name: "read_file", arguments: '{"path":"a.ts"}', thoughtSignature: bigSigOld },
              { id: "call_old_2", name: "read_file", arguments: '{"path":"b.ts"}', thoughtSignature: bigSigOld },
            ],
          },
          { role: "tool", toolCallId: "call_old_1", toolName: "read_file", content: '{"ok":true}' },
          { role: "tool", toolCallId: "call_old_2", toolName: "read_file", content: '{"ok":true}' },
          { role: "assistant", content: "Done with old turn" },
          { role: "user", content: "Current turn" },
          {
            role: "assistant",
            content: "",
            toolCalls: [
              { id: "call_cur_1", name: "read_file", arguments: '{"path":"c.ts"}', thoughtSignature: bigSigActive },
              { id: "call_cur_2", name: "read_file", arguments: '{"path":"d.ts"}', thoughtSignature: bigSigActive },
            ],
          },
          { role: "tool", toolCallId: "call_cur_1", toolName: "read_file", content: '{"ok":true}' },
          { role: "tool", toolCallId: "call_cur_2", toolName: "read_file", content: '{"ok":true}' },
        ],
      },
      "gemini-4-neon-xhigh",
      true
    )
    const gem = JSON.parse(built.body)
    const oldModelParts = gem.request.contents[1].parts
    assert.equal(oldModelParts[0].thoughtSignature, "skip_thought_signature_validator")
    assert.equal(oldModelParts[1].thoughtSignature, undefined, "Parallel old tool call must omit duplicated signature")

    const activeModelParts = gem.request.contents[5].parts
    assert.equal(activeModelParts[0].thoughtSignature, bigSigActive, "Active turn must keep verbatim signature")
    assert.equal(activeModelParts[1].thoughtSignature, undefined, "Parallel active tool call must omit duplicated signature")

    // Verify historical inline image retention in AgentSessionRunner.toCanonicalHistory
    const dataDir = mkdtempSync(join(tmpdir(), "lg-v247-media-prune-"))
    dirsToClean.push(dataDir)
    const env = makeTestEnv(dataDir)
    const db = await EngineDatabase.create(env)
    const vault = new CryptoVault("v247-media-prune")
    const bus = new EventBus()
    const proxies = new ProxyManager(env, db, vault, bus)
    const accounts = new AccountManager(db, vault, proxies)
    const oauth = new OAuthManager(db, accounts, proxies)
    const router = new GatewayRouter(db, accounts, proxies, oauth)
    const sandbox = new SandboxManager(env.sandboxRoot, env.dataDir)
    const pcBridge = new PcBridgeHub(db, bus)
    const terminals = new TerminalManager(sandbox, pcBridge, bus)
    const runner = new AgentSessionRunner(db, router, sandbox, pcBridge, bus, terminals)
    try {
      const tinyPng = "data:image/png;base64," + "x".repeat(1200)
      const hugePng = "data:image/png;base64," + "y".repeat(400_000)
      const msgs: any[] = [
        {
          id: "m1",
          seq: 1,
          role: "user",
          content: "Old turn with huge PNG",
          attachments: [
            { id: "a1", name: "old_retina.png", mimeType: "image/png", kind: "image", size: 650_000, dataUrl: hugePng, savedPath: "temp/attachments/old_retina.png" },
          ],
        },
        { id: "m2", seq: 2, role: "assistant", content: "Analyzed old PNG." },
        {
          id: "m3",
          seq: 3,
          role: "user",
          content: "Recent turn with compact PNG",
          attachments: [
            { id: "a2", name: "small.png", mimeType: "image/png", kind: "image", size: 80_000, dataUrl: tinyPng, savedPath: "temp/attachments/small.png" },
          ],
        },
        { id: "m4", seq: 4, role: "assistant", content: "Analyzed small PNG." },
        {
          id: "m5",
          seq: 5,
          role: "user",
          content: "Current turn with huge PNG",
          attachments: [
            { id: "a3", name: "current_retina.png", mimeType: "image/png", kind: "image", size: 950_000, dataUrl: hugePng, savedPath: "temp/attachments/current_retina.png" },
          ],
        },
      ]
      const canonical = (runner as any).toCanonicalHistory(msgs)
      // m1 (2 turns ago, 650KB > 220KB): stripped to text placeholder with savedPath
      assert.equal(typeof canonical[0].content, "string")
      assert.ok(String(canonical[0].content).includes("old_retina.png"))
      assert.ok(String(canonical[0].content).includes("temp/attachments/old_retina.png"))
      // m3 (1 turn ago, 80KB <= 220KB): kept inline!
      assert.ok(Array.isArray(canonical[2].content))
      assert.ok(canonical[2].content.some((p: any) => p.type === "image_url"))
      // m5 (current turn, 950KB): ALWAYS kept inline in full!
      assert.ok(Array.isArray(canonical[4].content))
      assert.ok(canonical[4].content.some((p: any) => p.type === "image_url"))
    } finally {
      proxies.shutdown()
      await db.close()
    }
  })

  it("7. Prioritizes 1-hop direct-clean proxies over 2-hop Smart-DNS proxies & ranks Smart-DNS IPs by EWMA live latency", async () => {
    const dataDir = mkdtempSync(join(tmpdir(), "lg-v247-prio-"))
    dirsToClean.push(dataDir)
    const env = makeTestEnv(dataDir)
    const db = await EngineDatabase.create(env)
    const vault = new CryptoVault(env.encryptionSecret)
    const bus = new EventBus()
    const proxies = new ProxyManager(env, db, vault, bus)
    await db.updateSettings({ autoProxyEnabled: true })

    try {
      const twoHopFast = await proxies.addProxy({
        name: "🇪🇪 2-Hop SmartDNS | Эстония",
        uri: "http://127.0.0.1:29981",
        country: "EE",
      })
      const oneHopSlow = await proxies.addProxy({
        name: "🇬🇧 1-Hop Direct Slow | Англия",
        uri: "http://127.0.0.1:29982",
        country: "GB",
      })
      const oneHopFast = await proxies.addProxy({
        name: "🇬🇧 1-Hop Direct Fast | Англия",
        uri: "http://127.0.0.1:29983",
        country: "GB",
      })
      await db.execute("UPDATE proxies SET health_status = 'healthy', latency_ms = 40 WHERE id = ?", [twoHopFast.id])
      await db.execute("UPDATE proxies SET health_status = 'healthy', latency_ms = 480 WHERE id = ?", [oneHopSlow.id])
      await db.execute("UPDATE proxies SET health_status = 'healthy', latency_ms = 90 WHERE id = ?", [oneHopFast.id])

      // Mark 2-hop Smart-DNS proven vs 1-hop direct-clean proven
      await proxies.markProxyProven(twoHopFast.id, "daily-cloudcode-pa.googleapis.com", 40, {
        smartDnsBypass: "proxy_smart",
      })
      await proxies.markProxyProven(oneHopSlow.id, "daily-cloudcode-pa.googleapis.com", 480)
      await proxies.markProxyProven(oneHopFast.id, "daily-cloudcode-pa.googleapis.com", 90)

      // 1) Fast 1-hop direct-clean MUST beat both slow 1-hop and fast 2-hop Smart-DNS!
      const r1 = await proxies.resolveRoute("https://daily-cloudcode-pa.googleapis.com/v1internal:streamGenerateContent", {
        preferredProxyMode: "auto",
      })
      assert.equal(r1.proxy?.id, oneHopFast.id)

      // 2) Even slow 1-hop direct-clean (+4500 - 480 = +4020) MUST beat 2-hop Smart-DNS (+2000 - 40 = +1960)!
      const r2 = await proxies.resolveRoute("https://daily-cloudcode-pa.googleapis.com/v1internal:streamGenerateContent", {
        preferredProxyMode: "auto",
        excludeProxyIds: [oneHopFast.id],
      })
      assert.equal(r2.proxy?.id, oneHopSlow.id)

      // 3) SmartDnsUnlocker EWMA live latency feedback reorders proven IPs so fastest real endpoint wins!
      const dns = new SmartDnsUnlocker()
      const host = "daily-cloudcode-pa.googleapis.com"
      const epMap = new Map<string, any>([
        [
          "37.221.93.128",
          { ip: "37.221.93.128", provider: "geohide.ru", checkedAt: Date.now(), latencyMs: 120, reachable: true, refused: false, proven: true, directAnswer: true },
        ],
        [
          "45.131.64.204",
          { ip: "45.131.64.204", provider: "geohide.ru", checkedAt: Date.now(), latencyMs: 320, reachable: true, refused: false, proven: true, directAnswer: true },
        ],
      ])
      ;(dns as any).hostEndpoints.set(host, epMap)
      assert.equal(dns.getCachedAddresses(host)[0], "37.221.93.128")

      // Observed live latencies: 37.221.93.128 degrades to 2400ms while 45.131.64.204 responds in 110ms
      dns.feedback(host, "37.221.93.128", true, "geo_refused", 2400)
      dns.feedback(host, "45.131.64.204", true, "geo_refused", 110)
      assert.equal(dns.getCachedAddresses(host)[0], "45.131.64.204")
    } finally {
      proxies.shutdown()
      await db.close()
    }
  })

  it("8. Falls back from cold proxy_carrier to warm proxy_smart, preserves smart_dns tags across canary probes, and pauses background canary sweeps during active LLM traffic", async () => {
    const dataDir = mkdtempSync(join(tmpdir(), "lg-v247-coldsmart-"))
    dirsToClean.push(dataDir)
    const env = makeTestEnv(dataDir)
    const db = await EngineDatabase.create(env)
    const vault = new CryptoVault(env.encryptionSecret)
    const bus = new EventBus()
    const proxies = new ProxyManager(env, db, vault, bus)
    await db.updateSettings({ autoProxyEnabled: true, smartDnsBypassEnabled: true })

    try {
      const eeProxy = await proxies.addProxy({
        name: "🇪🇪 Dino VPN | Эстония",
        uri: "http://127.0.0.1:29988",
        country: "EE",
      })
      await db.execute("UPDATE proxies SET health_status = 'healthy', latency_ms = 120 WHERE id = ?", [eeProxy.id])
      // Persist legacy `smart_dns:proxy_carrier` tag
      await proxies.markProxyProven(eeProxy.id, "daily-cloudcode-pa.googleapis.com", 250, {
        smartDnsBypass: "proxy_carrier",
      })

      // Seed warm direct Smart-DNS IP (like geohide.ru 45.131.64.204) while carrier-SNI cache is EMPTY!
      const host = "daily-cloudcode-pa.googleapis.com"
      ;(proxies as any).smartDns.hostEndpoints.set(
        host,
        new Map([
          [
            "45.131.64.204",
            {
              ip: "45.131.64.204",
              provider: "geohide.ru",
              checkedAt: Date.now(),
              latencyMs: 180,
              reachable: true,
              refused: false,
              proven: true,
              directAnswer: true,
            },
          ],
        ])
      )

      const freshProxy = (await proxies.getProxyById(eeProxy.id))!
      const pre = await (proxies as any).resolvePreAppliedSmartDnsRoute(
        {
          mode: "proxy",
          proxy: freshProxy,
          effectiveProxyUrl: "http://127.0.0.1:29988",
          forceIpv4: false,
          dohEnabled: false,
          matchedRule: null,
        },
        host,
        true
      )
      assert.ok(pre, "Must NOT return null and trigger a raw 400 geo-block when warm direct Smart-DNS IP exists!")
      assert.equal(pre.mode, "proxy_smart")
      assert.equal(pre.smartIp, "45.131.64.204")
      assert.equal(pre.route.carrierSni, null)

      // 2) Background probe outcome `ok: true` MUST preserve `smart_dns:*` tag!
      await proxies.recordProxyOutcome(eeProxy.id, host, {
        ok: true,
        statusCode: 200,
        latencyMs: 90,
        domainOnly: true,
      })
      const afterProbe = (await proxies.getProxyById(eeProxy.id))!
      assert.equal(afterProbe.verifiedDomains[host]?.blockedReason, "smart_dns:proxy_carrier")

      // 3) Background canary sweep MUST immediately yield when a user LLM request is active!
      ;(proxies as any).beginGenerationTraffic()
      const bgSweep = await proxies.runCanarySweep({ background: true })
      assert.deepEqual(bgSweep, [])
      ;(proxies as any).endGenerationTraffic()

      // 4) SmartDnsUnlocker preserves discovered candidates even when direct host-ISP probe fails,
      //    and promotes proxy-verified endpoints immediately into cached routes for both Cloud Code hosts!
      const dns2 = new SmartDnsUnlocker()
      ;(dns2 as any).recordDiscoveredCandidates(host, ["45.131.64.204", "37.221.93.128"], "geohide.ru")
      assert.deepEqual(dns2.getDiscoveredCandidateAddresses(host), ["45.131.64.204", "37.221.93.128"])
      assert.deepEqual(dns2.getCachedAddresses(host), [])
      dns2.recordProxyVerifiedEndpoint(host, "37.221.93.128", 497)
      assert.deepEqual(dns2.getCachedAddresses(host), ["37.221.93.128"])
      assert.deepEqual(dns2.getCachedAddresses("cloudcode-pa.googleapis.com"), ["37.221.93.128"])
    } finally {
      proxies.shutdown()
      await db.close()
    }
  })

  it("9. Benches stalled Smart-DNS IPs, prefers fast siblings over sluggish proven IPs, fails over to sibling Smart-DNS IP without RU direct stall, and SWR-caches PC harnesses", async () => {
    const dir = mkdtempSync(join(tmpdir(), "lg-v246-9-"))
    const env = makeTestEnv(dir)
    const db = await EngineDatabase.create(env)
    const vault = new CryptoVault(env.encryptionSecret)
    const bus = new EventBus()
    const proxies = new ProxyManager(env, db, vault, bus)
    const pcBridge = new PcBridgeHub(db, bus)

    try {
      const host = "daily-cloudcode-pa.googleapis.com"
      // 1) SmartDnsUnlocker: sluggish proven IP (>=18s) yields to fast sibling, and transport_error benches 45s
      const dns = new SmartDnsUnlocker()
      dns.recordProxyVerifiedEndpoint(host, "45.131.64.204", 420)
      dns.recordProxyVerifiedEndpoint(host, "37.221.93.128", 450)
      // Mark 45.131.64.204 proven with sluggish 24s EWMA across 4 samples
      for (let k = 0; k < 4; k++) dns.feedback(host, "45.131.64.204", true, "geo_refused", 24_000)
      assert.equal(dns.getCachedAddresses(host)[0], "37.221.93.128")
      // Bench 37.221.93.128 on transport_error -> excluded immediately for 45s
      dns.feedback(host, "37.221.93.128", false, "transport_error")
      assert.deepEqual(dns.getCachedAddresses(host), ["45.131.64.204"])

      // 2) ProxyManager sibling Smart-DNS failover skips direct-ISP blackhole when directSmartDnsBlockedUntil is active
      const proxy = await proxies.addProxy({
        name: "🇪🇪 Test EE",
        uri: "http://127.0.0.1:19999",
        country: "EE",
      })
      ;(proxies as any).proxyRequiresSmartDns.set(proxy.id, "proxy_smart")
      ;(proxies as any).noteDirectSmartDnsBlocked(60_000)
      proxies.smartDns.recordProxyVerifiedEndpoint(host, "45.131.64.204", 400)
      proxies.smartDns.recordProxyVerifiedEndpoint(host, "37.221.93.128", 500)

      const attempted: Array<{ mode: string; smartDnsIp: string | null | undefined }> = []
      ;(proxies as any).executeSingleRoutedFetch = async (_url: string, route: any) => {
        attempted.push({ mode: route.mode, smartDnsIp: route.smartDnsIp })
        if (route.smartDnsIp === "45.131.64.204") {
          throw new RoutedTransportError("HTTP/2 stream stalled (65s without data)", route)
        }
        return {
          response: new Response('{"ok":true}', { status: 200 }),
          route,
          latencyMs: 520,
        }
      }

      const res = await proxies.routedFetch(`https://${host}/v1internal:streamGenerateContent?alt=sse`, {
        method: "POST",
        body: "{}",
        preferredProxyMode: "specific",
        preferredProxyId: proxy.id,
      })
      assert.equal(res.response.status, 200)
      assert.deepEqual(attempted, [
        { mode: "proxy", smartDnsIp: "45.131.64.204" },
        { mode: "proxy", smartDnsIp: "37.221.93.128" },
      ])

      // 3) PcBridgeHub.checkPcHarnesses returns stale snapshot in <25ms (SWR) while refreshing asynchronously
      let sentMessages = 0
      const fakeClient = {
        clientId: "pc-swr-test",
        userId: "user_1",
        hostname: "mac",
        platform: "darwin",
        appDataDir: "/tmp",
        capabilities: ["harness_exec"],
        socket: {
          readyState: 1,
          send: () => {
            sentMessages++
          },
        },
        connectedAt: Date.now(),
      }
      ;(pcBridge as any).clients.set(fakeClient.clientId, fakeClient)
      ;(pcBridge as any).harnessCheckCache.set("user_1::pc-swr-test", {
        harnesses: { "claude-code": { installed: true, version: "2.1.0" } },
        expiresAt: Date.now() - 1_000, // expired 1s ago (within 25m SWR window)
      })
      const t0 = Date.now()
      const swrRes = await pcBridge.checkPcHarnesses("user_1")
      const elapsed = Date.now() - t0
      assert.equal(swrRes["claude-code"]?.installed, true)
      assert.ok(elapsed < 50, `Expected SWR hit <50ms, got ${elapsed}ms`)
      assert.equal(sentMessages, 1, "Expected async background refresh RPC to be triggered")
    } finally {
      proxies.shutdown()
      await db.close()
      rmSync(dir, { recursive: true, force: true })
    }
  })
})
