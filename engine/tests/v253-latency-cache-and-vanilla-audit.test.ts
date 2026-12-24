import assert from "node:assert/strict"
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs"
import { tmpdir } from "node:os"
import { join } from "node:path"
import { after, describe, it } from "node:test"
import { applyFlexibleTextEdit, applyPatchHunksToText } from "../src/agent/file-tools-core.js"
import { buildCompactUnifiedDiff, SandboxManager } from "../src/agent/sandbox.js"
import { validateSandboxCommand } from "../src/agent/sandbox-jail.js"
import type { EngineEnv } from "../src/config/env.js"
import { EngineDatabase } from "../src/db/database.js"
import { parseHarnessJsonLine } from "../src/harnesses/adapter.js"
import { createEngineServer } from "../src/index.js"
import { isModelGenerationUrl } from "../src/network/proxy-manager.js"
import { parseProxyUri } from "../src/network/singbox.js"
import { buildOpenAIResponsesBody, buildUpstreamRequest } from "../src/providers/adapters.js"
import type { AccountRecord, CanonicalChatRequest } from "../src/providers/types.js"

function makeEnv(baseDir: string): EngineEnv {
  return {
    host: "127.0.0.1",
    port: 0,
    publicUrl: "http://127.0.0.1:0",
    dataDir: join(baseDir, "data"),
    sandboxRoot: join(baseDir, "workspaces"),
    webDistDir: join(baseDir, "no-web-dist"),
    adminApiKey: "test-v253-admin-key",
    encryptionSecret: "test-v253-secret",
    databaseUrl: "",
    singboxBin: "sing-box",
    xrayBin: "xray",
    singboxBasePort: 24900,
    defaultDohServers: ["https://1.1.1.1/dns-query"],
    forceIpv4: true,
    localDeploy: true,
    maxBodyMb: 10,
    logLevel: "silent",
    googleOAuthClientId: "",
    googleOAuthClientSecret: "",
  }
}

function makeCodexAccount(): AccountRecord {
  return {
    id: "acc_v253_codex",
    ownerUserId: null,
    isShared: true,
    provider: "codex",
    authType: "oauth",
    label: "v253-codex",
    email: "v253@example.com",
    tier: "plus",
    credentials: {
      accessToken: "tok_v253",
      accountId: "acct_v253",
      baseUrl: "https://chatgpt.com/backend-api/codex",
    },
    proxyMode: "direct",
    proxyId: null,
    models: ["gpt-6.3-astra"],
    quota: {
      overallRemainingPct: 90,
      fiveHourRemainingPct: 100,
      weeklyRemainingPct: 90,
      resetAt: null,
      perModel: {},
      lastCheckedAt: null,
      source: "live_api",
    },
    healthStatus: "healthy",
    cooldownUntil: null,
    priority: 50,
    weight: 100,
    enabled: true,
    totalRequests: 0,
    totalTokens: 0,
    lastUsedAt: null,
    lastError: "",
    createdAt: new Date().toISOString(),
    updatedAt: new Date().toISOString(),
  }
}

describe("v2.53: Latency, Prompt Cache, Checkpoints, Authoritative Diff & Stats Consistency", () => {
  const cleanupDirs: string[] = []

  after(() => {
    for (const d of cleanupDirs) {
      rmSync(d, { recursive: true, force: true })
    }
  })

  it("1. isModelGenerationUrl matches Codex /responses, /v1/responses, /v1/messages, /v1/chat/completions & Gemini streamGenerateContent", () => {
    assert.equal(isModelGenerationUrl("https://chatgpt.com/backend-api/codex/responses"), true)
    assert.equal(isModelGenerationUrl("https://api.openai.com/v1/responses"), true)
    assert.equal(isModelGenerationUrl("https://api.anthropic.com/v1/messages"), true)
    assert.equal(isModelGenerationUrl("https://api.deepseek.com/v1/chat/completions"), true)
    assert.equal(
      isModelGenerationUrl("https://daily-cloudcode-pa.sandbox.googleapis.com/v1internal:streamGenerateContent?alt=sse"),
      true
    )
    assert.equal(isModelGenerationUrl("https://chatgpt.com/backend-api/wham/usage"), false)
  })

  it("2. buildOpenAIResponsesBody & buildUpstreamRequest set prompt_cache_key and session_id while preserving reasoning", () => {
    const req: CanonicalChatRequest = {
      model: "gpt-6.3-astra",
      sessionId: "sess_codex_cache_42",
      reasoningEffort: "high",
      messages: [
        { role: "system", content: "Be concise." },
        { role: "user", content: "Hello" },
      ],
    }
    const directBody = buildOpenAIResponsesBody(req, "gpt-6.3-astra", "explicit_key_1")
    assert.equal(directBody.prompt_cache_key, "explicit_key_1")
    assert.deepEqual(directBody.reasoning, { effort: "high", summary: "auto" })

    const built = buildUpstreamRequest(makeCodexAccount(), req, "gpt-6.3-astra", true)
    assert.equal(built.headers.session_id, "sess_codex_cache_42")
    const parsed = JSON.parse(built.body) as Record<string, unknown>
    assert.equal(parsed.prompt_cache_key, "sess_codex_cache_42")
    assert.deepEqual(parsed.reasoning, { effort: "high", summary: "auto" })
  })

  it("3. parseProxyUri preserves socks5h:// scheme without collapsing to socks5://", () => {
    const parsed = parseProxyUri("socks5h://user1:pass1@198.51.100.10:1080#TestNode")
    assert.equal(parsed.protocol, "socks5")
    assert.ok(parsed.rawUri.startsWith("socks5h://"), `Expected socks5h:// rawUri, got ${parsed.rawUri}`)
  })

  it("4. buildCompactUnifiedDiff emits multi-hunk unified diffs for distant line edits", () => {
    const beforeLines = Array.from({ length: 60 }, (_, i) => `const line_${i + 1} = ${i + 1};`)
    const afterLines = [...beforeLines]
    afterLines[2] = "const line_3 = 999;"
    afterLines[52] = "const line_53 = 888;"
    const diff = buildCompactUnifiedDiff("src/sample.ts", beforeLines.join("\n"), afterLines.join("\n"), 80)
    const hunkMatches = diff.match(/@@ /g) || []
    assert.ok(hunkMatches.length >= 2, `Expected >=2 hunks for distant changes, got ${diff}`)
    assert.match(diff, /-const line_3 = 3;/)
    assert.match(diff, /\+const line_3 = 999;/)
    assert.match(diff, /-const line_53 = 53;/)
    assert.match(diff, /\+const line_53 = 888;/)
  })

  it("5. applyFlexibleTextEdit preserves $&/$1/$$ literals in regex replacement unless capture group + $1..$9, and handles single-line trimmed fallback", () => {
    const src = "const price = 10;\n    const deeplyIndentedValue = 42;\n"
    const res1 = applyFlexibleTextEdit(src, "a.ts", {
      oldText: "price = \\d+",
      newText: "price = '$&/$1/$$'",
      regex: true,
    })
    assert.match(res1.updated, /price = '\$&\/\$1\/\$\$'/)

    const res2 = applyFlexibleTextEdit(src, "a.ts", {
      oldText: "const deeplyIndentedValue = 42;",
      newText: "const deeplyIndentedValue = 100;",
    })
    assert.match(res2.updated, /^    const deeplyIndentedValue = 100;$/m)
  })

  it("6. applyPatchHunksToText honors hunk.header anchor when two identical blocks exist", () => {
    const src = [
      "function firstBlock() {",
      "  return 1;",
      "}",
      "",
      "function secondBlock() {",
      "  return 1;",
      "}",
    ].join("\n")
    const out = applyPatchHunksToText(src, "blocks.ts", [
      { header: "function secondBlock()", oldLines: ["  return 1;"], newLines: ["  return 2;"] },
    ])
    assert.match(out, /function firstBlock\(\) \{\n  return 1;\n\}/)
    assert.match(out, /function secondBlock\(\) \{\n  return 2;\n\}/)
  })

  it("7. validateSandboxCommand allows /tmp inside bwrap while always blocking cd /tmp, /tmp/host & !insideBwrap /tmp", () => {
    const ws = "/tmp/fake-ws-v253"
    assert.equal(validateSandboxCommand("echo hi > /tmp/out.txt && cat /tmp/out.txt", ws, { insideBwrap: true }).allowed, true)
    assert.equal(validateSandboxCommand("cd /tmp && ls", ws, { insideBwrap: true }).allowed, false)
    assert.equal(validateSandboxCommand("cat /tmp/host/secret", ws, { insideBwrap: true }).allowed, false)
    assert.equal(validateSandboxCommand("cat /tmp/out.txt", ws, { insideBwrap: false }).allowed, false)
  })

  it("8. parseHarnessJsonLine (claude-code) includes cache_read + cache_creation in inputTokens and keeps cachedTokens = cache_read ONLY", () => {
    const events = parseHarnessJsonLine(
      "claude-code",
      JSON.stringify({
        type: "assistant",
        message: {
          content: [{ type: "text", text: "Done." }],
          usage: {
            input_tokens: 1200,
            cache_read_input_tokens: 6000,
            cache_creation_input_tokens: 2800,
            output_tokens: 450,
          },
        },
      })
    )
    const usageEvt = events.find((e) => e.type === "usage") as
      | { type: "usage"; inputTokens: number; outputTokens: number; cachedTokens?: number }
      | undefined
    assert.ok(usageEvt)
    assert.equal(usageEvt.inputTokens, 10000)
    assert.equal(usageEvt.outputTokens, 450)
    assert.equal(usageEvt.cachedTokens, 6000)
  })

  it("9. createCheckpointAsync + diffWorkspaceAgainstCheckpointAsync + restoreCheckpoint handle shell/patch/dist/binary/oversized/dirs accurately", async () => {
    const dir = mkdtempSync(join(tmpdir(), "lg-v253-cp-"))
    cleanupDirs.push(dir)
    const env = makeEnv(dir)
    const db = await EngineDatabase.create(env)
    try {
      const sb = new SandboxManager(env, db)
      const ws = sb.ensureSessionWorkspace("sess_v253_cp")

      writeFileSync(join(ws, "keep.txt"), "line1\nline2\n", "utf8")
      writeFileSync(join(ws, "modify.txt"), "alpha\nbeta\ngamma\n", "utf8")
      writeFileSync(join(ws, "delete_me.txt"), "gone1\ngone2\n", "utf8")
      writeFileSync(join(ws, "big_existing.bin"), Buffer.alloc(11 * 1024 * 1024, 0xaa))

      const cp = await sb.createCheckpointAsync(ws, "turn_v253_1")
      assert.ok(cp.fileCount >= 4)

      // Multi-file mutations simulating shell/apply_patch/build outputs
      sb.applyMultiFilePatch(
        ws,
        [
          "*** Begin Patch",
          "*** Update File: modify.txt",
          "@@",
          " alpha",
          "-beta",
          "+beta_updated",
          "+extra_line",
          " gamma",
          "*** End Patch",
        ].join("\n")
      )
      rmSync(join(ws, "delete_me.txt"))
      mkdirSync(join(ws, "dist", "nested"), { recursive: true })
      writeFileSync(join(ws, "dist", "bundle.js"), "console.log('ok')\nconsole.log('two')\n", "utf8")
      writeFileSync(join(ws, "dist", "nested", "asset.bin"), Buffer.from([0x00, 0x01, 0x02, 0x03]))
      writeFileSync(join(ws, "big_created.bin"), Buffer.alloc(11 * 1024 * 1024, 0xbb))

      const diff = await sb.diffWorkspaceAgainstCheckpointAsync(ws, "turn_v253_1")
      assert.equal(diff.available, true)
      const byPath = new Map(diff.changes.map((c) => [c.path, c]))

      assert.equal(byPath.get("modify.txt")?.action, "modified")
      assert.equal(byPath.get("modify.txt")?.addedLines, 2)
      assert.equal(byPath.get("modify.txt")?.removedLines, 1)

      assert.equal(byPath.get("delete_me.txt")?.action, "deleted")
      assert.equal(byPath.get("delete_me.txt")?.removedLines, 2)

      assert.equal(byPath.get("dist/bundle.js")?.action, "created")
      assert.equal(byPath.get("dist/bundle.js")?.addedLines, 2)

      assert.equal(byPath.get("dist/nested/asset.bin")?.action, "created")
      assert.equal(byPath.get("dist/nested/asset.bin")?.isBinary, true)

      assert.equal(byPath.get("big_created.bin")?.action, "created")
      assert.equal(byPath.get("big_created.bin")?.isBinary, true)

      assert.equal(byPath.has("keep.txt"), false)
      assert.equal(byPath.has("big_existing.bin"), false)

      // Restore checkpoint: restores modified/deleted, removes ALL newly created files & empty new dirs, preserves pre-existing oversized file!
      const restored = sb.restoreCheckpoint(ws, "turn_v253_1")
      assert.equal(restored.restored, true)
      assert.equal(readFileSync(join(ws, "modify.txt"), "utf8"), "alpha\nbeta\ngamma\n")
      assert.equal(readFileSync(join(ws, "delete_me.txt"), "utf8"), "gone1\ngone2\n")
      assert.equal(existsSync(join(ws, "dist/bundle.js")), false)
      assert.equal(existsSync(join(ws, "big_created.bin")), false)
      assert.equal(existsSync(join(ws, "dist")), false)
      assert.equal(existsSync(join(ws, "big_existing.bin")), true)
    } finally {
      await db.close()
    }
  })

  it("10. getSessionUsageStats skips harnessToolCarrier rows, sums llmCalls & latency samples, and keeps pure subscription label intact", async () => {
    const dir = mkdtempSync(join(tmpdir(), "lg-v253-stats-"))
    cleanupDirs.push(dir)
    const bundle = await createEngineServer(makeEnv(dir))
    try {
      const headers = { authorization: "Bearer test-v253-admin-key", "content-type": "application/json" }
      const createRes = await bundle.app.inject({
        method: "POST",
        url: "/api/sessions",
        headers,
        payload: { title: "v253 stats check", model: "gemini-helium-low", runtime: "claude-code" },
      })
      const sessionId = (createRes.json() as { session: { id: string } }).session.id

      // 1 user message + 2 harnessToolCarrier intermediate rows + 1 final assistant row with canonical llmCalls & latency stats
      await bundle.sessions.appendMessage({
        sessionId,
        userId: "admin",
        role: "user",
        content: "Fix tests",
      })
      await bundle.sessions.appendMessage({
        sessionId,
        userId: "admin",
        role: "assistant",
        content: "",
        toolCalls: [{ id: "tc_1", name: "Read", arguments: '{"path":"a.ts"}' }],
        model: "gemini-helium-low",
        accountId: "acc_sub_1",
        usage: {
          provider: "antigravity",
          accountLabel: "Артём",
          harnessId: "claude-code",
          harnessToolCarrier: true,
        },
      })
      await bundle.sessions.appendMessage({
        sessionId,
        userId: "admin",
        role: "tool",
        content: "file body",
        toolCallId: "tc_1",
        toolName: "Read",
      })
      await bundle.sessions.appendMessage({
        sessionId,
        userId: "admin",
        role: "assistant",
        content: "Fixed.",
        model: "gemini-helium-low",
        accountId: "acc_sub_1",
        usage: {
          inputTokens: 15000,
          outputTokens: 1000,
          cachedTokens: 10000,
          costUsd: 0.05,
          billingMode: "subscription",
          provider: "antigravity",
          accountLabel: "Артём",
          harnessId: "claude-code",
          llmCalls: 3,
          avgLatencyMs: 1200,
          maxLatencyMs: 2100,
          lastLatencyMs: 800,
          latencySamples: 3,
          turnDurationMs: 4200,
          durationMs: 4200,
        },
      })

      const usageRes = await bundle.app.inject({
        method: "GET",
        url: `/api/sessions/${sessionId}/usage`,
        headers,
      })
      assert.equal(usageRes.statusCode, 200)
      const { usage } = usageRes.json() as {
        usage: Awaited<ReturnType<typeof bundle.sessions.getSessionUsageStats>>
      }
      assert.equal(usage.steps, 3, "Must sum llmCalls=3 and skip harnessToolCarrier row")
      assert.equal(usage.tokens.input, 15000)
      assert.equal(usage.tokens.output, 1000)
      assert.equal(usage.tokens.cached, 10000)
      assert.equal(usage.tokens.total, 16000)
      assert.equal(usage.cost.usd, 0.05)
      assert.equal(usage.cost.subscription, true, "Pure subscription must remain subscription: true even when tariff costUsd > 0")
      assert.equal(usage.cost.mixedSubscription, false, "Pure subscription must not be flagged as mixedSubscription")
      assert.equal(usage.latency.avgMs, 1200)
      assert.equal(usage.latency.maxMs, 2100)
      assert.equal(usage.latency.lastMs, 800)
      assert.equal(usage.models[0].steps, 3)
      assert.equal(usage.accounts[0].steps, 3)

      // 11. listMessagesPage(downToSeq) returns contiguous rows immediately preceding beforeSeq in ascending order
      const pageSessRes = await bundle.app.inject({
        method: "POST",
        url: "/api/sessions",
        headers,
        payload: { title: "v253 pagination check", model: "gemini-helium-low" },
      })
      const pageSid = (pageSessRes.json() as { session: { id: string } }).session.id
      for (let i = 1; i <= 12; i++) {
        await bundle.sessions.appendMessage({
          sessionId: pageSid,
          userId: "admin",
          role: i % 2 === 1 ? "user" : "assistant",
          content: `msg_${i}`,
        })
      }
      const page = await bundle.sessions.listMessagesPage(pageSid, { beforeSeq: 10, downToSeq: 3 })
      assert.deepEqual(
        page.messages.map((m) => m.seq),
        [3, 4, 5, 6, 7, 8, 9],
        "downToSeq page must return contiguous ascending seqs up to beforeSeq - 1"
      )
      assert.equal(page.oldestSeq, 3)
      assert.equal(page.hasMoreMessages, true)
    } finally {
      await bundle.close()
    }
  })
})
