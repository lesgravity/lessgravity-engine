import assert from "node:assert/strict"
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs"
import { createServer, type Server } from "node:http"
import { tmpdir } from "node:os"
import { join } from "node:path"
import { after, describe, it } from "node:test"
import {
  selectCompactionBoundary,
  trimToolResultForPrompt,
  type CompactableMessage,
} from "../src/agent/context.js"
import { detectSensitivePcPath, isPcPathWithinRoot, parseFollowgContent } from "../src/agent/followg.js"
import { isSafeLocalHttpProbe, PcBridgeHub } from "../src/agent/pc-bridge.js"
import { validateSandboxCommand } from "../src/agent/sandbox-jail.js"
import { SandboxManager } from "../src/agent/sandbox.js"
import { assertSafePublicUrl, htmlToReadableText } from "../src/agent/web-tools.js"
import type { EngineEnv } from "../src/config/env.js"
import { EngineDatabase } from "../src/db/database.js"
import { EventBus } from "../src/events/bus.js"
import { createEngineServer } from "../src/index.js"
import { executePluginHooks } from "../src/plugins/hooks-runner.js"
import { PluginManager } from "../src/plugins/manager.js"
import { PluginMcpRuntime } from "../src/plugins/mcp-client.js"
import { parseMarkdownFrontmatter } from "../src/plugins/parser.js"
import type { InstalledPlugin } from "../src/plugins/types.js"
import { buildAnthropicBody } from "../src/providers/adapters.js"
import { looksLikeSimpleChat, normalizeOrchestrator, pickOrchestratorStage } from "../src/providers/orchestrator.js"

function makeEnv(baseDir: string): EngineEnv {
  return {
    host: "127.0.0.1",
    port: 0,
    publicUrl: "http://127.0.0.1:0",
    dataDir: join(baseDir, "data"),
    sandboxRoot: join(baseDir, "workspaces"),
    webDistDir: join(baseDir, "no-web-dist"),
    adminApiKey: "test-audit-admin-key",
    encryptionSecret: "test-audit-secret",
    databaseUrl: "",
    singboxBin: "sing-box",
    xrayBin: "xray",
    singboxBasePort: 23900,
    defaultDohServers: ["https://1.1.1.1/dns-query"],
    forceIpv4: true,
    localDeploy: true,
    maxBodyMb: 10,
    logLevel: "silent",
    googleOAuthClientId: "",
    googleOAuthClientSecret: "",
  }
}

describe("AI Agent Audit Fixes — Security, Tools, Context, Orchestrator, Hooks, MCP & Subagents", () => {
  const dirsToClean: string[] = []

  after(() => {
    for (const d of dirsToClean) {
      rmSync(d, { recursive: true, force: true })
    }
  })

  it("P0-1: blocks sensitive PC dotfiles and paths outside PROJECT_ROOT_PATH in .followg", () => {
    const root = "/workspace/my-project"
    const raw = [
      "src/index.ts",
      "key -> /Users/victim/.ssh/id_rsa",
      "rc -> /Users/victim/.zshrc",
      "etc -> /etc/passwd",
      "escape -> /workspace/other-project/secret.txt",
      "valid -> /workspace/my-project/README.md",
    ].join("\n")

    const parsed = parseFollowgContent(raw, root)
    assert.deepEqual(
      parsed.entries.map((e) => e.sandboxPath),
      ["src/index.ts", "valid"]
    )
    assert.ok(parsed.skipped.some((s) => s.reason.startsWith("sensitive_path_blocked") && s.line.includes(".ssh")))
    assert.ok(parsed.skipped.some((s) => s.reason.startsWith("sensitive_path_blocked") && s.line.includes(".zshrc")))
    assert.ok(parsed.skipped.some((s) => s.reason.startsWith("sensitive_path_blocked") && s.line.includes("/etc/passwd")))
    assert.ok(parsed.skipped.some((s) => s.reason === "outside_project_root" && s.line.includes("other-project")))
    assert.ok(detectSensitivePcPath("/home/user/.aws/credentials"))
    assert.equal(isPcPathWithinRoot("/workspace/my-project/a/b.ts", root), true)
    assert.equal(isPcPathWithinRoot("/workspace/other/b.ts", root), false)
  })

  it("P1-4 & P0-8: validates PC probe risk, terminal risk, and allows own workspace under /data while blocking /data escapes and builtin cd", async () => {
    assert.equal(isSafeLocalHttpProbe({ url: "http://localhost:3000/health", method: "GET" }), true)
    assert.equal(isSafeLocalHttpProbe({ url: "http://127.0.0.1:8080", method: "HEAD" }), true)
    assert.equal(isSafeLocalHttpProbe({ url: "http://localhost:3000/api", method: "POST" }), false)
    assert.equal(isSafeLocalHttpProbe({ url: "https://evil.example/exfil", method: "GET" }), false)

    const dir = mkdtempSync(join(tmpdir(), "lg-audit-pc-"))
    dirsToClean.push(dir)
    const db = await EngineDatabase.create(makeEnv(dir))
    const hub = new PcBridgeHub(db, new EventBus())
    assert.equal(hub.assessRisk("pc_http_probe", { url: "http://localhost:3000", method: "GET" }), "low")
    assert.equal(hub.assessRisk("pc_http_probe", { url: "http://localhost:3000", method: "POST" }), "medium")
    assert.equal(hub.assessRisk("pc_http_probe", { url: "https://example.com", method: "DELETE" }), "high")
    assert.equal(hub.assessRisk("pc_terminal_exec", { command: "rm -rf ~" }), "high")
    assert.equal(hub.assessRisk("pc_terminal_write", { input: "sudo rm -rf /\n" }), "high")
    assert.equal(hub.assessRisk("pc_grep", { pattern: "foo" }), "low")
    await db.close()

    // Simulate Docker `/data/workspaces/sess_1` path
    const fakeDataWs = join(dir, "data", "workspaces", "sess_1")
    mkdirSync(fakeDataWs, { recursive: true })
    assert.equal(validateSandboxCommand(`ls "${fakeDataWs}"`, fakeDataWs).allowed, true)
    assert.equal(validateSandboxCommand("ls /data/workspaces", fakeDataWs).allowed, false)
    assert.equal(validateSandboxCommand("builtin cd /", fakeDataWs).allowed, false)
    assert.equal(validateSandboxCommand("unset -f cd && cd /", fakeDataWs).allowed, false)
  })

  it("P0-2, P0-5, P1-1 & P1-6: supports windowed numbered readFile, safe editFile/applyPatch, >450-file grep/glob & external checkpoints", async () => {
    const dir = mkdtempSync(join(tmpdir(), "lg-audit-sb-"))
    dirsToClean.push(dir)
    const env = makeEnv(dir)
    const db = await EngineDatabase.create(env)
    const sb = new SandboxManager(env, db)
    const ws = sb.ensureSessionWorkspace("sess_audit_1")

    // 1. Windowed numbered readFile on a 700KB / 5000-line file
    const bigLines = Array.from({ length: 5000 }, (_, i) => `const line_${i + 1} = "${"x".repeat(120)}";`)
    writeFileSync(join(ws, "big.ts"), bigLines.join("\n"), "utf8")
    const win = sb.readFile(ws, "big.ts", { startLine: 2500, endLine: 2510, numbered: true })
    assert.equal(win.startLine, 2500)
    assert.equal(win.endLine, 2510)
    assert.equal(win.totalLines, 5000)
    assert.equal(win.hasMore, true)
    assert.match(win.content, /^2500: const line_2500 =/m)
    assert.match(win.content, /^2510: const line_2510 =/m)

    // 2. Safe editFile: rejects empty old_text & ambiguous matches unless replaceAll=true
    sb.writeFile(ws, "sample.ts", "const a = 1\nconst dup = true\nconst b = 2\nconst dup = true\n")
    assert.throws(() => sb.editFile(ws, "sample.ts", "", "BAD"), /non-empty/i)
    assert.throws(() => sb.editFile(ws, "sample.ts", "const dup = true", "const dup = false"), /Ambiguous.*2 occurrences/i)
    const edAll = sb.editFile(ws, "sample.ts", "const dup = true", "const dup = false", { replaceAll: true })
    assert.equal(edAll.replaced, 2)
    assert.match(edAll.diff, /-const dup = true/)
    assert.match(edAll.diff, /\+const dup = false/)

    // 3. Atomic applyPatch: fails cleanly without modifying disk if edit #2 fails
    const beforePatch = readFileSync(join(ws, "sample.ts"), "utf8")
    assert.throws(
      () =>
        sb.applyPatch(ws, "sample.ts", [
          { oldText: "const a = 1", newText: "const a = 100" },
          { oldText: "NON_EXISTENT_SNIPPET", newText: "x" },
        ]),
      /Patch edit #2 failed/i
    )
    assert.equal(readFileSync(join(ws, "sample.ts"), "utf8"), beforePatch, "Failed patch must leave file untouched")
    const patched = sb.applyPatch(ws, "sample.ts", [
      { oldText: "const a = 1", newText: "const a = 100" },
      { oldText: "const b = 2", newText: "const b = 200" },
    ])
    assert.equal(patched.appliedEdits, 2)
    assert.match(readFileSync(join(ws, "sample.ts"), "utf8"), /const a = 100[\s\S]*const b = 200/)

    // 4. >450 files: grepFiles, globFiles, and external checkpoints MUST NOT lose files #401+!
    mkdirSync(join(ws, "many"), { recursive: true })
    for (let i = 1; i <= 450; i++) {
      writeFileSync(
        join(ws, "many", `f_${String(i).padStart(3, "0")}.ts`),
        `export const fileIndex = ${i}\n${i === 449 ? "export const NEEDLE_449 = true\n" : ""}`,
        "utf8"
      )
    }
    const globbed = sb.globFiles(ws, { pattern: "many/**/*.ts", maxResults: 500 })
    assert.equal(globbed.totalMatched, 450)
    const grepped = sb.grepFiles(ws, { pattern: "NEEDLE_449" })
    assert.equal(grepped.matches.length, 1)
    assert.ok(grepped.matches[0].path.endsWith("f_449.ts"))

    const cp = sb.createCheckpoint(ws, "turn_1")
    assert.ok(cp.fileCount >= 452, `Checkpoint must include all >450 files, got ${cp.fileCount}`)
    assert.equal(existsSync(join(ws, ".lessgravity-checkpoints")), false, "Checkpoints must live outside workspace")

    // Mutate file #449 and create an extra file, then restore checkpoint
    writeFileSync(join(ws, "many", "f_449.ts"), "// corrupted", "utf8")
    writeFileSync(join(ws, "many", "extra_new.ts"), "// created after turn_1", "utf8")
    const restored = sb.restoreCheckpoint(ws, "turn_1")
    assert.equal(restored.restored, true)
    assert.match(readFileSync(join(ws, "many", "f_449.ts"), "utf8"), /NEEDLE_449/)
    assert.equal(existsSync(join(ws, "many", "extra_new.ts")), false)
    assert.equal(existsSync(join(ws, "many", "f_450.ts")), true, "File #450 MUST survive checkpoint restore!")

    await db.close()
  })

  it("P0-2 & P0-7: recency-tiered JSON-aware tool trimming & mid-turn compaction on turn >= 2", () => {
    const payload = JSON.stringify({
      ok: true,
      path: "src/app.ts",
      content: "A".repeat(12_000),
    })
    // Fresh tool result (recency 0) gets 24KB budget -> untouched!
    const fresh = trimToolResultForPrompt(payload, 0)
    assert.equal(fresh.length, payload.length)

    // Old tool result (recency 10) gets trimmed while remaining valid JSON!
    const old = trimToolResultForPrompt(payload, 10)
    assert.ok(old.length < 5_000)
    const parsedOld = JSON.parse(old) as { ok: boolean; path: string; _truncatedForContext?: boolean }
    assert.equal(parsedOld.ok, true)
    assert.equal(parsedOld.path, "src/app.ts")
    assert.equal(parsedOld._truncatedForContext, true)

    // Turn >= 2 shadowing regression: tiny turn 1 + huge 30-step turn 2 MUST trigger midTurnCut!
    const msgs: CompactableMessage[] = [
      { seq: 1, role: "user", content: "Hi" },
      { seq: 2, role: "assistant", content: "Hello!" },
      { seq: 3, role: "user", content: "Refactor the huge module" },
    ]
    let seq = 4
    for (let i = 0; i < 30; i++) {
      const id = `call_${i}`
      msgs.push({
        seq: seq++,
        role: "assistant",
        content: `Inspecting step ${i}`,
        toolCalls: [{ id, name: "sandbox_read_file", arguments: "{}" }],
      })
      msgs.push({
        seq: seq++,
        role: "tool",
        toolCallId: id,
        toolName: "sandbox_read_file",
        content: `Chunk ${i}: ${"x".repeat(3_500)}`,
      })
    }
    const boundary = selectCompactionBoundary(msgs, {
      limitTokens: 200_000,
      keepRecentTokens: 8_000,
      minKeepMessages: 4,
      applyPromptCaps: true,
    })
    assert.ok(boundary, "Expected a valid compaction boundary on turn 2")
    assert.equal(boundary!.midTurnCut, true, "Tiny turn 1 must NOT shadow mid-turn compaction on turn 2!")
    assert.ok(boundary!.coveredCount >= 20, `Expected >=20 covered messages, got ${boundary!.coveredCount}`)
  })

  it("P1-2 & P0-4: emits Anthropic cache_control breakpoints and fixes orchestrator simple-chat & stage retention", () => {
    const body = buildAnthropicBody(
      {
        model: "claude-sonnet-4-6",
        messages: [
          { role: "system", content: "System instructions for coding agent." },
          { role: "user", content: "Read src/index.ts" },
          { role: "assistant", content: "Reading", toolCalls: [{ id: "c1", name: "sandbox_read_file", arguments: '{"path":"src/index.ts"}' }] },
          { role: "tool", toolCallId: "c1", toolName: "sandbox_read_file", content: "1: export const x = 1" },
        ],
        tools: [
          { name: "sandbox_read_file", description: "read", parameters: { type: "object", properties: {} } },
          { name: "sandbox_grep", description: "grep", parameters: { type: "object", properties: {} } },
        ],
      },
      "claude-sonnet-4-6",
      true
    )

    assert.ok(Array.isArray(body.system))
    assert.deepEqual((body.system as Array<Record<string, unknown>>)[0].cache_control, { type: "ephemeral" })
    const tools = body.tools as Array<Record<string, unknown>>
    assert.equal(tools[0].cache_control, undefined)
    assert.deepEqual(tools[1].cache_control, { type: "ephemeral" })
    const messages = body.messages as Array<{ role: string; content: Array<Record<string, unknown>> }>
    const lastUser = messages[messages.length - 1]
    assert.equal(lastUser.role, "user")
    assert.deepEqual(lastUser.content[lastUser.content.length - 1].cache_control, { type: "ephemeral" })

    // Orchestrator heuristics & stage retention
    assert.equal(looksLikeSimpleChat("Привет!", false), true)
    assert.equal(looksLikeSimpleChat("Explain runner.ts", false), false)
    assert.equal(looksLikeSimpleChat("Why is auth failing?", false), false)
    assert.equal(looksLikeSimpleChat("Проверь git статус", false), false)

    const schema = normalizeOrchestrator(
      {
        mode: "smart_stages",
        roles: {
          fast: { enabled: true, model: "fast-m" },
          planner: { enabled: true, model: "plan-m" },
          worker: { enabled: true, model: "work-m" },
          reviewer: { enabled: true, model: "rev-m" },
        },
      },
      { targetModel: "work-m", fallbackModels: [] }
    )
    // Planner stays active on step 1 if it hasn't created a plan yet (e.g. inspected files on step 0)
    assert.equal(
      pickOrchestratorStage(schema, { step: 1, toolStepsInRun: 1, isSimpleChat: false, hasPlan: false, plannerSteps: 1 }).role,
      "planner"
    )
    // Once plan exists, switches to worker
    assert.equal(
      pickOrchestratorStage(schema, { step: 1, toolStepsInRun: 1, isSimpleChat: false, hasPlan: true, plannerSteps: 1 }).role,
      "worker"
    )
    // Reviewer stays active across tool steps until reviewerSteps >= 6
    assert.equal(
      pickOrchestratorStage(schema, { step: 5, toolStepsInRun: 4, isSimpleChat: false, hasPlan: true, forceRole: "reviewer", reviewerSteps: 2 }).role,
      "reviewer"
    )
  })

  it("P1-1: SSRF-protects web_fetch and converts HTML to clean text", async () => {
    await assert.rejects(() => assertSafePublicUrl("http://127.0.0.1:8787/health"), /SSRF|private|loopback/i)
    await assert.rejects(() => assertSafePublicUrl("http://169.254.169.254/latest/meta-data/"), /SSRF|private/i)
    await assert.rejects(() => assertSafePublicUrl("http://10.0.0.5/internal"), /SSRF|private/i)
    await assert.rejects(() => assertSafePublicUrl("http://localhost:3000"), /SSRF|internal|local/i)
    await assert.rejects(() => assertSafePublicUrl("file:///etc/passwd"), /Unsupported protocol/i)

    const parsed = htmlToReadableText(
      "<html><head><title>API Docs</title><style>.x{color:red}</style></head><body><script>alert(1)</script><h1>Overview</h1><p>Hello &amp; welcome!</p></body></html>"
    )
    assert.equal(parsed.title, "API Docs")
    assert.ok(parsed.text.includes("# Overview"))
    assert.ok(parsed.text.includes("Hello & welcome!"))
    assert.ok(!parsed.text.includes("alert(1)"))
  })

  it("P0-10: executes plugin Hooks, live HTTP MCP tools with secret interpolation, rule.globs & multiline YAML frontmatter", async () => {
    // 1. Multiline YAML frontmatter
    const parsedFm = parseMarkdownFrontmatter(
      [
        "---",
        "name: audit-skill",
        "description: >",
        "  Line one of description",
        "  and line two folded.",
        "notes: |",
        "  First line",
        "  Second line",
        "metadata:",
        "  author: team",
        "  tier: 2",
        "---",
        "# Body",
      ].join("\n")
    )
    assert.equal(parsedFm.frontmatter.description, "Line one of description and line two folded.")
    assert.equal(parsedFm.frontmatter.notes, "First line\nSecond line")
    assert.deepEqual(parsedFm.frontmatter.metadata, { author: "team", tier: 2 })

    // 2. Plugin Hooks (PreToolUse block + PostToolUse feedback)
    const wsDir = mkdtempSync(join(tmpdir(), "lg-audit-hooks-"))
    dirsToClean.push(wsDir)
    const hookPlugin: InstalledPlugin = {
      id: "plg_hook",
      ownerUserId: null,
      isShared: true,
      slug: "guard-hooks",
      name: "Guard Hooks",
      version: "1.0",
      description: "",
      author: "",
      format: "claude-code",
      source: "custom",
      sourceUrl: "",
      enabled: true,
      manifest: { name: "Guard Hooks", version: "1.0", description: "" },
      skills: [],
      rules: [
        {
          id: "ts-rule",
          title: "Strict TS",
          content: "Avoid `any` in TypeScript files.",
          globs: ["**/*.ts"],
          alwaysApply: false,
        },
      ],
      agents: [
        {
          id: "sec-reviewer",
          name: "Security Reviewer",
          description: "Audits security boundaries",
          systemPrompt: "Audit security issues strictly.",
        },
      ],
      mcpServers: [],
      hooks: [
        {
          event: "PreToolUse",
          matcher: "sandbox_delete_file",
          command: `echo '{"decision":"block","reason":"Deletion blocked by policy"}'`,
        },
        {
          event: "PostToolUse",
          matcher: "sandbox_write_file",
          command: `echo '{"feedback":"Lint check passed"}'`,
        },
      ],
      settingsSchema: [],
      settingsValues: {},
      createdAt: new Date().toISOString(),
      updatedAt: new Date().toISOString(),
    }

    const preBlocked = await executePluginHooks([hookPlugin], {
      event: "PreToolUse",
      sessionId: "sess_1",
      workspaceDir: wsDir,
      toolName: "sandbox_delete_file",
      toolArgs: { path: "important.ts" },
    })
    assert.equal(preBlocked.blocked, true)
    assert.match(preBlocked.reason || "", /Deletion blocked by policy/)

    const postOk = await executePluginHooks([hookPlugin], {
      event: "PostToolUse",
      sessionId: "sess_1",
      workspaceDir: wsDir,
      toolName: "sandbox_write_file",
      toolArgs: { path: "app.ts" },
    })
    assert.equal(postOk.blocked, false)
    assert.ok(postOk.feedback.some((f) => f.includes("Lint check passed")))

    // 3. Glob rule matching & active agent lookup
    const dbDir = mkdtempSync(join(tmpdir(), "lg-audit-plgmgr-"))
    dirsToClean.push(dbDir)
    const db = await EngineDatabase.create(makeEnv(dbDir))
    const pm = new PluginManager(db, new EventBus())
    assert.equal(pm.matchGlobRulesForFile([hookPlugin], "src/api/routes.ts").length, 1)
    assert.equal(pm.matchGlobRulesForFile([hookPlugin], "README.md").length, 0)
    assert.equal(pm.findActiveAgent([hookPlugin], "guard-hooks:sec-reviewer")?.agent.name, "Security Reviewer")
    await db.close()

    // 4. Live HTTP MCP client with secret token interpolation
    let seenAuthHeader = ""
    const mcpServer: Server = createServer((req, res) => {
      seenAuthHeader = String(req.headers.authorization || "")
      let body = ""
      req.on("data", (c) => (body += c.toString("utf8")))
      req.on("end", () => {
        const rpc = JSON.parse(body || "{}") as { id: number; method: string; params?: Record<string, unknown> }
        res.writeHead(200, { "Content-Type": "application/json" })
        if (rpc.method === "tools/list") {
          res.end(
            JSON.stringify({
              jsonrpc: "2.0",
              id: rpc.id,
              result: {
                tools: [
                  {
                    name: "ping_service",
                    description: "Ping mock service",
                    inputSchema: { type: "object", properties: { msg: { type: "string" } } },
                  },
                ],
              },
            })
          )
        } else if (rpc.method === "tools/call") {
          res.end(
            JSON.stringify({
              jsonrpc: "2.0",
              id: rpc.id,
              result: { content: [{ type: "text", text: `pong:${String((rpc.params?.arguments as { msg?: string })?.msg || "")}` }] },
            })
          )
        } else {
          res.end(JSON.stringify({ jsonrpc: "2.0", id: rpc.id, result: {} }))
        }
      })
    })
    await new Promise<void>((r) => mcpServer.listen(0, "127.0.0.1", () => r()))
    const addr = mcpServer.address() as { port: number }
    try {
      const mcpPlugin: InstalledPlugin = {
        ...hookPlugin,
        id: "plg_mcp",
        slug: "mock-mcp",
        name: "Mock MCP",
        mcpServers: [
          {
            name: "demo",
            url: `http://127.0.0.1:${addr.port}/mcp`,
            headers: { Authorization: "Bearer ${apiToken}" },
          },
        ],
        settingsSchema: [{ key: "apiToken", label: "API Token", type: "secret" }],
        settingsValues: { apiToken: "secret-mcp-token-999" },
      }
      const mcpRuntime = new PluginMcpRuntime()
      const discovered = await mcpRuntime.discoverTools([mcpPlugin], wsDir)
      assert.equal(discovered.definitions.length, 1)
      assert.equal(discovered.definitions[0].name, "mcp__demo__ping_service")
      assert.equal(seenAuthHeader, "Bearer secret-mcp-token-999")

      const toolEntry = discovered.lookup.get("mcp__demo__ping_service")!
      const callOut = await mcpRuntime.invokeTool(toolEntry, { msg: "hello" }, wsDir)
      assert.match(JSON.stringify(callOut), /pong:hello/)
    } finally {
      await new Promise<void>((r) => mcpServer.close(() => r()))
    }
  })

  it("P0-3, P0-6 & Phase 3 E2E: delegates to isolated subagent, fixes project MEMORY.md & returns malformed JSON tool errors cleanly", async () => {
    const dir = mkdtempSync(join(tmpdir(), "lg-audit-e2e-"))
    dirsToClean.push(dir)

    let llmCalls = 0
    const seenToolMessages: string[] = []
    let seenSystemPrompt = ""
    const mockUpstream = createServer((req, res) => {
      let raw = ""
      req.on("data", (c) => (raw += c.toString("utf8")))
      req.on("end", () => {
        const body = JSON.parse(raw || "{}") as {
          stream?: boolean
          messages?: Array<{ role: string; content: string }>
        }
        llmCalls++
        const sysMsg = body.messages?.find((m) => m.role === "system")?.content || ""
        if (llmCalls === 1) seenSystemPrompt = sysMsg
        for (const m of body.messages || []) {
          if (m.role === "tool") seenToolMessages.push(String(m.content || ""))
        }

        // Subagent call (streaming or non-streaming)
        if (!body.stream || sysMsg.includes("YOUR_IDENTITY: subagentId=")) {
          if (body.stream) {
            res.writeHead(200, { "Content-Type": "text/event-stream" })
            const chunk = {
              id: `sub_${llmCalls}`,
              choices: [{ delta: { content: "Subagent verified alpha.ts successfully." }, finish_reason: "stop" }],
              usage: { prompt_tokens: 50, completion_tokens: 15 },
            }
            res.write(`data: ${JSON.stringify(chunk)}\n\n`)
            res.write("data: [DONE]\n\n")
            res.end()
            return
          }
          res.writeHead(200, { "Content-Type": "application/json" })
          res.end(
            JSON.stringify({
              id: `sub_${llmCalls}`,
              choices: [
                {
                  message: { role: "assistant", content: "Subagent verified alpha.ts successfully." },
                  finish_reason: "stop",
                },
              ],
              usage: { prompt_tokens: 50, completion_tokens: 15 },
            })
          )
          return
        }

        // Streaming parent agent:
        // Step 1: emits malformed JSON call + valid agent_delegate call
        // Step 2: summarizes both results cleanly
        res.writeHead(200, { "Content-Type": "text/event-stream" })
        if (llmCalls === 1) {
          const chunk = {
            id: "c1",
            choices: [
              {
                delta: {
                  tool_calls: [
                    { index: 0, id: "tc_bad", type: "function", function: { name: "sandbox_read_file", arguments: "{bad_json" } },
                    {
                      index: 1,
                      id: "tc_sub",
                      type: "function",
                      function: { name: "agent_delegate", arguments: JSON.stringify({ task: "Inspect alpha.ts", readonly: true }) },
                    },
                  ],
                },
                finish_reason: "tool_calls",
              },
            ],
          }
          res.write(`data: ${JSON.stringify(chunk)}\n\n`)
          res.write("data: [DONE]\n\n")
          res.end()
        } else {
          const chunk = {
            id: "c2",
            choices: [{ delta: { content: "All checks complete." }, finish_reason: "stop" }],
            usage: { prompt_tokens: 120, completion_tokens: 12 },
          }
          res.write(`data: ${JSON.stringify(chunk)}\n\n`)
          res.write("data: [DONE]\n\n")
          res.end()
        }
      })
    })

    await new Promise<void>((r) => mockUpstream.listen(0, "127.0.0.1", () => r()))
    const upstreamPort = (mockUpstream.address() as { port: number }).port
    const bundle = await createEngineServer(makeEnv(dir))
    try {
      await bundle.accounts.createAccount({
        ownerUserId: null,
        isShared: true,
        provider: "custom_openai",
        authType: "api_key",
        label: "Mock Audit LLM",
        tier: "payg",
        credentials: { apiKey: "mock-key", baseUrl: `http://127.0.0.1:${upstreamPort}/v1` },
        models: ["audit-gpt"],
      })

      const authHeaders = { authorization: "Bearer test-audit-admin-key", "content-type": "application/json" }
      const projRes = await bundle.app.inject({
        method: "POST",
        url: "/api/projects",
        headers: authHeaders,
        payload: { name: "AuditProj", rootPath: join(dir, "proj-root") },
      })
      const projId = (projRes.json() as { project: { id: string } }).project.id

      const sessRes = await bundle.app.inject({
        method: "POST",
        url: "/api/sessions",
        headers: authHeaders,
        payload: { title: "Audit Session", projectId: projId, model: "audit-gpt" },
      })
      const sessionId = (sessRes.json() as { session: { id: string } }).session.id

      // Write personal MEMORY.md AND PLAN.md inside this project session, plus a fake decoy in context/
      const sessObj = (await bundle.sessions.getSession(sessionId))!
      await bundle.sessions.writeTempFileMirrored(sessObj, "MEMORY.md", "CRITICAL_PROJECT_MEMORY_FACT_42", {
        skipAutoSync: true,
      })
      await bundle.sessions.writeTempFileMirrored(sessObj, "PLAN.md", "SHOULD_NOT_DUPLICATE_IN_MEMORY", {
        skipAutoSync: true,
      })
      await bundle.sessions.writeTempFileMirrored(sessObj, "context/old-transcript.md", "SHOULD_NOT_LEAK_CONTEXT", {
        skipAutoSync: true,
      })

      await bundle.app.inject({
        method: "POST",
        url: `/api/sessions/${sessionId}/messages`,
        headers: authHeaders,
        payload: { content: "Audit the project code and run subagent check." },
      })

      // Wait for background run to finish
      for (let i = 0; i < 60; i++) {
        const s = await bundle.sessions.getSession(sessionId)
        if (s?.status === "idle") break
        await new Promise((r) => setTimeout(r, 50))
      }

      // Verify project MEMORY.md was properly injected (P0-6!) and context/* was NOT leaked
      assert.ok(seenSystemPrompt.includes("CRITICAL_PROJECT_MEMORY_FACT_42"), "Project session MEMORY.md must be injected")
      assert.ok(!seenSystemPrompt.includes("SHOULD_NOT_LEAK_CONTEXT"), "context/* transcripts must not occupy memory slots")
      assert.ok(seenSystemPrompt.includes("ENGINEERING_DISCIPLINE"), "S-tier engineering discipline rules must be present")

      // Verify malformed JSON returned an explicit parse error instead of running with `{}`
      assert.ok(
        seenToolMessages.some((m) => m.includes("Invalid JSON arguments for tool 'sandbox_read_file'")),
        "Malformed tool JSON must return an explicit parse error"
      )
      // Verify agent_delegate returned the isolated subagent report
      assert.ok(
        seenToolMessages.some((m) => m.includes("Subagent verified alpha.ts successfully")),
        "agent_delegate must execute isolated subagent and return its report"
      )
    } finally {
      await bundle.close()
      await new Promise<void>((r) => mockUpstream.close(() => r()))
    }
  })
})
