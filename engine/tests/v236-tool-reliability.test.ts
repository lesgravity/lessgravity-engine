import assert from "node:assert/strict"
import { mkdtempSync, rmSync } from "node:fs"
import http from "node:http"
import { tmpdir } from "node:os"
import { join } from "node:path"
import { describe, it } from "node:test"
import { applyFlexibleTextEdit } from "../src/agent/file-tools-core.js"
import { shouldAttachPcToolsForSession } from "../src/agent/runner.js"
import { resolveStrictSandboxPath, validateSandboxCommand } from "../src/agent/sandbox-jail.js"
import {
  compactToolDefinitionsForLocalModel,
  DELEGATION_TOOLS,
  FOLLOWG_SYNC_TOOLS,
  parseToolArgumentsSafely,
  PC_BRIDGE_TOOLS,
  SANDBOX_TOOLS,
  SESSION_TEMP_TOOLS,
  TERMINAL_TOOLS,
  WEB_TOOLS,
} from "../src/agent/tools.js"
import { createEngineServer } from "../src/index.js"
import { pricingRegistry } from "../src/providers/pricing.js"

describe("v2.36 local/cloud tool reliability, two-machine clarity & JSON repair", () => {
  it("1. compactToolDefinitionsForLocalModel shrinks schema size, drops overlapping aliases, and keeps MCP tools", () => {
    const fullTools = [
      ...SESSION_TEMP_TOOLS,
      ...WEB_TOOLS,
      ...DELEGATION_TOOLS,
      ...SANDBOX_TOOLS,
      ...TERMINAL_TOOLS,
      ...FOLLOWG_SYNC_TOOLS,
      ...PC_BRIDGE_TOOLS,
      {
        name: "mcp__demo__ping",
        description: "Demo MCP tool",
        parameters: { type: "object", properties: { msg: { type: "string" } } },
      },
    ]
    const compact = compactToolDefinitionsForLocalModel(fullTools, { hasPluginSkills: false })
    const names = new Set(compact.map((t) => t.name))

    // Dropped redundant overlapping tools
    assert.equal(names.has("sandbox_search_files"), false)
    assert.equal(names.has("sandbox_read_files"), false)
    assert.equal(names.has("sandbox_apply_patch"), false)
    assert.equal(names.has("sandbox_run_command"), false)
    assert.equal(names.has("pc_read_files"), false)
    assert.equal(names.has("pc_apply_patch"), false)
    assert.equal(names.has("pc_run_command"), false)
    assert.equal(names.has("skill_load"), false)

    // Core tools + MCP preserved
    assert.equal(names.has("sandbox_write_file"), true)
    assert.equal(names.has("sandbox_edit_file"), true)
    assert.equal(names.has("terminal_open"), true)
    assert.equal(names.has("terminal_exec"), true)
    assert.equal(names.has("pc_read_file"), true)
    assert.equal(names.has("mcp__demo__ping"), true)

    // Environment labels and optional `reason` on PC tools
    const pcRead = compact.find((t) => t.name === "pc_read_file")!
    assert.match(pcRead.description, /\[USER PC\]/)
    const pcReadReq = (pcRead.parameters as { required?: string[] }).required || []
    assert.equal(pcReadReq.includes("reason"), false)

    // Substantial schema byte reduction (>50% vs full cloud toolset)
    const fullBytes = JSON.stringify(fullTools).length
    const compactBytes = JSON.stringify(compact).length
    assert.ok(compactBytes < fullBytes * 0.5, `Expected >50% schema reduction: ${compactBytes} vs ${fullBytes}`)
  })

  it("2. shouldAttachPcToolsForSession stays sticky across turns to preserve local KV cache", () => {
    // Pure sandbox chat with no PC mention -> false
    assert.equal(
      shouldAttachPcToolsForSession({
        pcOnline: true,
        isLocalModel: true,
        hasProjectOrWorkingDir: false,
        messages: [{ role: "user", content: "Напиши скрипт калькулятора на Python" }],
      }),
      false
    )

    // Turn 1 mentions /Applications/MultiTool.app -> true
    const turn1 = [{ role: "user", content: "Посмотри /Applications/MultiTool.app/Contents/Info.plist" }]
    assert.equal(
      shouldAttachPcToolsForSession({
        pcOnline: true,
        isLocalModel: true,
        hasProjectOrWorkingDir: false,
        messages: turn1,
      }),
      true
    )

    // Turn 2 has NO PC keywords, only Python script request — MUST STILL BE TRUE so KV cache never thrashes!
    const turn2 = [
      ...turn1,
      { role: "assistant", content: "Нашёл версию 1.0" },
      { role: "user", content: "Напиши модуль на python и проверь его" },
    ]
    assert.equal(
      shouldAttachPcToolsForSession({
        pcOnline: true,
        isLocalModel: true,
        hasProjectOrWorkingDir: false,
        messages: turn2,
      }),
      true
    )

    // Offline PC -> always false
    assert.equal(
      shouldAttachPcToolsForSession({
        pcOnline: false,
        isLocalModel: true,
        hasProjectOrWorkingDir: true,
        messages: turn2,
      }),
      false
    )
  })

  it("3. parseToolArgumentsSafely deterministically repairs minor syntax quirks without fabricating truncated JSON", () => {
    // Valid JSON
    const ok = parseToolArgumentsSafely("sandbox_write_file", '{"path":"a.py","content":"x=1"}')
    assert.equal(ok.ok, true)
    if (ok.ok) assert.equal(ok.args.path, "a.py")

    // Markdown fence + trailing comma
    const fenced = parseToolArgumentsSafely("sandbox_read_file", '```json\n{"path":"a.py",}\n```')
    assert.equal(fenced.ok, true)
    if (fenced.ok) {
      assert.equal(fenced.args.path, "a.py")
      assert.equal(fenced.repaired, true)
    }

    // Raw literal newline inside JSON string literal
    const rawNewline = parseToolArgumentsSafely("sandbox_write_file", '{"path":"a.py","content":"line1\nline2"}')
    assert.equal(rawNewline.ok, true)
    if (rawNewline.ok) {
      assert.equal(rawNewline.args.content, "line1\nline2")
      assert.equal(rawNewline.repaired, true)
    }

    // Double-encoded JSON string
    const dbl = parseToolArgumentsSafely("terminal_open", JSON.stringify('{"target":"sandbox","name":"main"}'))
    assert.equal(dbl.ok, true)
    if (dbl.ok) {
      assert.equal(dbl.args.target, "sandbox")
      assert.equal(dbl.repaired, true)
    }

    // Truncated JSON string MUST fail with actionable split-file guidance (never silently return {})
    const trunc = parseToolArgumentsSafely("sandbox_write_file", '{"path":"big.py","content":"def foo():\\n  pass')
    assert.equal(trunc.ok, false)
    if (!trunc.ok) {
      assert.match(trunc.error, /truncated|edit_file/i)
    }
  })

  it("4. sandbox-jail blocks /Applications and /Library paths with clear two-machine redirect hint", () => {
    const ws = mkdtempSync(join(tmpdir(), "lg-jail-v236-"))
    try {
      assert.throws(
        () => resolveStrictSandboxPath(ws, "/Applications/MultiTool.app/Contents/Info.plist"),
        /host path blocked outside sandbox.*terminal_open\(target='pc'\)/i
      )
      const cmdCheck = validateSandboxCommand(
        'npx @electron/asar extract "/Applications/MultiTool.app/Contents/Resources/app.asar" out',
        ws
      )
      assert.equal(cmdCheck.allowed, false)
      assert.match(cmdCheck.reason || "", /Sandbox isolation blocked host path.*\/Applications\/MultiTool\.app/i)
      assert.match(cmdCheck.reason || "", /terminal_open\(target='pc'\)/i)
    } finally {
      rmSync(ws, { recursive: true, force: true })
    }
  })

  it("5. applyFlexibleTextEdit insertAfter supports unique line-trimmed indentation fallback", () => {
    const src = "def safe_div(a, b):\n    if b == 0:\n        return None\n    return a / b\n"
    const res = applyFlexibleTextEdit(src, "calc.py", {
      insertAfter: "return a / b",
      newText: "\n\ndef power(a, b):\n    return a ** b",
    })
    assert.equal(res.replaced, 1)
    assert.match(res.updated, /def power\(a, b\):/)
  })

  it("6. Engine runner returns actionable errors for sandbox host cwd, pc /workspace path, and stale terminal_id + accurate local context", async () => {
    const tmp = mkdtempSync(join(tmpdir(), "lg-v236-e2e-"))
    let server: http.Server | null = null
    let bundle: Awaited<ReturnType<typeof createEngineServer>> | null = null
    let step = 0
    try {
      server = http.createServer((req, res) => {
        if (req.url === "/v1/models") {
          res.writeHead(200, { "Content-Type": "application/json" })
          res.end(
            JSON.stringify({
              object: "list",
              data: [{ id: "qwen4-local-test", meta: { n_ctx: 32768 } }],
            })
          )
          return
        }
        let body = ""
        req.on("data", (c) => (body += c))
        req.on("end", () => {
          step++
          res.writeHead(200, { "Content-Type": "text/event-stream" })
          if (step === 1) {
            // Emit 3 deliberately mismatched tool calls in one turn to test engine's actionable errors!
            const toolCalls = [
              {
                index: 0,
                id: "call_1",
                type: "function",
                function: {
                  name: "terminal_open",
                  arguments: JSON.stringify({ target: "sandbox", cwd: "/Applications/MultiTool.app" }),
                },
              },
              {
                index: 1,
                id: "call_2",
                type: "function",
                function: {
                  name: "pc_read_file",
                  arguments: JSON.stringify({ path: "/workspace/report.py", reason: "read sandbox file" }),
                },
              },
              {
                index: 2,
                id: "call_3",
                type: "function",
                function: {
                  name: "terminal_exec",
                  arguments: JSON.stringify({ terminal_id: "term_expired_dead_id", command: "echo hi" }),
                },
              },
            ]
            res.write(
              `data: ${JSON.stringify({
                id: "c1",
                object: "chat.completion.chunk",
                model: "qwen4-local-test",
                choices: [{ index: 0, delta: { role: "assistant", tool_calls: toolCalls }, finish_reason: "tool_calls" }],
              })}\n\n`
            )
            res.write("data: [DONE]\n\n")
            res.end()
            return
          }
          res.write(
            `data: ${JSON.stringify({
              id: "c2",
              object: "chat.completion.chunk",
              model: "qwen4-local-test",
              choices: [{ index: 0, delta: { role: "assistant", content: "Понял все подсказки." }, finish_reason: "stop" }],
              usage: { prompt_tokens: 3200, completion_tokens: 12 },
            })}\n\n`
          )
          res.write("data: [DONE]\n\n")
          res.end()
        })
      })
      await new Promise<void>((r) => server!.listen(0, "127.0.0.1", () => r()))
      const port = (server.address() as { port: number }).port

      const dataDir = join(tmp, "engine")
      bundle = await createEngineServer({
        host: "127.0.0.1",
        port: 0,
        dataDir,
        sandboxRoot: join(dataDir, "workspaces"),
        adminApiKey: "lg-v236-key",
        encryptionSecret: "v236-test-secret-0123456789abcdef",
        logLevel: "silent",
        webDistDir: join(dataDir, "no-web-dist"),
      })

      pricingRegistry.registerAccountModelContextWindow("custom_openai", "qwen4-local-test", 32_768)
      await bundle.accounts.createAccount({
        ownerUserId: null,
        isShared: true,
        provider: "custom_openai",
        authType: "api_key",
        label: "Mock Local Qwen4",
        tier: "payg",
        credentials: { apiKey: "k", baseUrl: `http://127.0.0.1:${port}/v1` },
        models: ["qwen4-local-test"],
      })

      const headers = { authorization: "Bearer lg-v236-key", "content-type": "application/json" }
      const sessRes = await bundle.app.inject({
        method: "POST",
        url: "/api/sessions",
        headers,
        payload: { title: "Test v2.36", model: "qwen4-local-test" },
      })
      const sessionId = (sessRes.json() as { session: { id: string } }).session.id

      // Open one live sandbox terminal so `activeTerminals` is populated in the dead-id error!
      const liveTerm = await bundle.terminals.openTerminal({
        sessionId,
        userId: "admin",
        sandboxPath: (await bundle.sessions.getSession(sessionId))!.sandboxPath,
        target: "sandbox",
        name: "live-sbx",
      })

      await bundle.app.inject({
        method: "POST",
        url: `/api/sessions/${sessionId}/messages`,
        headers,
        payload: { content: "Проверь /Applications/MultiTool.app и выполни задачу" },
      })

      for (let i = 0; i < 60; i++) {
        const s = await bundle.sessions.getSession(sessionId)
        if (s?.status === "idle") break
        await new Promise((r) => setTimeout(r, 50))
      }

      const msgs = await bundle.sessions.listMessages(sessionId)
      const toolMsgs = msgs.filter((m) => m.role === "tool")
      assert.equal(toolMsgs.length, 3)

      const r1 = JSON.parse(toolMsgs[0].content)
      assert.equal(r1.ok, false)
      assert.match(r1.error, /host\/PC path.*target: "pc"/i)

      const r2 = JSON.parse(toolMsgs[1].content)
      assert.equal(r2.ok, false)
      assert.match(r2.error, /isolated Linux server SANDBOX.*sandbox_\*/i)

      const r3 = JSON.parse(toolMsgs[2].content)
      assert.equal(r3.ok, false)
      assert.match(r3.error, /not active.*activeTerminals/i)
      assert.ok(Array.isArray(r3.activeTerminals) && r3.activeTerminals.some((t: { id: string }) => t.id === liveTerm.id))

      // Context status must report exact 32768 window and compact local systemTokens (<6500)
      const ctxRes = await bundle.app.inject({ method: "GET", url: `/api/sessions/${sessionId}/context`, headers })
      const ctx = (ctxRes.json() as { context: { limitTokens: number; systemTokens: number } }).context
      assert.equal(ctx.limitTokens, 32_768)
      assert.ok(ctx.systemTokens > 1500 && ctx.systemTokens < 7000, `Unexpected local systemTokens: ${ctx.systemTokens}`)
    } finally {
      if (bundle) await bundle.close().catch(() => {})
      if (server) await new Promise<void>((r) => server!.close(() => r()))
      rmSync(tmp, { recursive: true, force: true })
    }
  })
})
