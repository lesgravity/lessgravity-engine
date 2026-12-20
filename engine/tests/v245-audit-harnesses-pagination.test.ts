import assert from "node:assert/strict"
import { chmodSync, mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs"
import http from "node:http"
import type net from "node:net"
import { tmpdir } from "node:os"
import { join } from "node:path"
import { after, describe, it } from "node:test"
import { buildHarnessCommandSpec, parseHarnessJsonLine } from "../src/harnesses/adapter.js"
import { parseProxyUri, parseSubscriptionPayload } from "../src/network/singbox.js"
import {
  buildUpstreamRequest,
  clearToolCallThoughtSignatureCache,
  lookupToolCallThoughtSignature,
  rememberToolCallThoughtSignature,
  sanitizeSystemInstructionForCloudCode,
} from "../src/providers/adapters.js"
import { createEngineServer } from "../src/index.js"

const dirsToClean: string[] = []

after(() => {
  for (const dir of dirsToClean) {
    try {
      rmSync(dir, { recursive: true, force: true })
    } catch {
      // ignore
    }
  }
})

describe("v2.45: Harnesses, PC Bridge MCP, Auto Resolved Model, Pagination & Import Normalization", () => {
  it("builds hardened specs and parses edge-case events for gemini-cli, codex, opencode, and claude-code", () => {
    const gemSpec = buildHarnessCommandSpec({
      harnessId: "gemini-cli",
      target: "sandbox",
      sessionId: "sess_g1",
      model: "gemini-helium-low",
      prompt: "-fix leading dash bug",
      systemPrompt: "Use Lessgravity PC Bridge MCP",
      permissionMode: "full_access",
      gatewayBaseUrl: "http://127.0.0.1:8787",
      gatewayToken: "lg_gw_gem_tok",
      sandboxPath: "/tmp/ws",
      homeDir: "/tmp/gem-home",
    })
    assert.equal(gemSpec.env.GEMINI_CLI_AUTH_OVERRIDE, "gemini-api-key")
    assert.equal(gemSpec.env.GEMINI_CLI_TRUST_WORKSPACE, "true")
    assert.equal(gemSpec.env.GEMINI_CLI_LG_MCP_URL, "http://127.0.0.1:8787/v1/mcp")
    assert.equal(gemSpec.env.GEMINI_CLI_LG_MCP_AUTH, "lg_gw_gem_tok")
    assert.equal(gemSpec.env.GEMINI_MODEL, "gemini-2.5-pro", "Custom/suffixed IDs clamp to canonical Gemini CLI model")
    assert.ok(gemSpec.envUnset.includes("GOOGLE_CLOUD_LOCATION"))
    assert.ok(gemSpec.envUnset.includes("GEMINI_CLI_SYSTEM_SETTINGS_PATH"))
    assert.ok(gemSpec.args.includes("--approval-mode"))
    assert.ok(gemSpec.args.includes("yolo"))
    assert.ok(
      gemSpec.args.some(
        (a) => a.includes("-fix leading dash bug") && a.includes("Use Lessgravity PC Bridge MCP")
      ),
      "Gemini CLI must pass prompt safely with system instructions"
    )

    // Warning severity must NOT become a fatal error; fallback result error must carry fallbackOnly: true
    const gemWarn = parseHarnessJsonLine(
      "gemini-cli",
      JSON.stringify({ type: "error", severity: "warning", message: "Non-fatal notice" })
    )
    assert.ok(gemWarn.every((e) => e.type !== "error"))
    const gemFallback = parseHarnessJsonLine(
      "gemini-cli",
      JSON.stringify({ type: "result", status: "error", stats: { input_tokens: 10, output_tokens: 2 } })
    )
    const errEv = gemFallback.find((e) => e.type === "error")
    assert.ok(errEv && errEv.type === "error" && errEv.fallbackOnly === true)

    // Codex web_search completion emits both tool_call and tool_result
    const codexWs = parseHarnessJsonLine(
      "codex",
      JSON.stringify({
        type: "item.completed",
        item: { id: "ws_1", type: "web_search", query: "lessgravity", status: "completed" },
      })
    )
    assert.ok(codexWs.some((e) => e.type === "tool_call" && e.id === "ws_1" && e.name === "web_search"))
    assert.ok(codexWs.some((e) => e.type === "tool_result" && e.id === "ws_1" && e.name === "web_search"))

    // Codex includes long MCP tool timeout for PC approvals
    const codexSpec = buildHarnessCommandSpec({
      harnessId: "codex",
      sessionId: "sess_c1",
      model: "gpt-5.4",
      prompt: "hi",
      permissionMode: "ask_smart",
      gatewayBaseUrl: "http://127.0.0.1:8787",
      gatewayToken: "lg_gw_codex",
      sandboxPath: "/tmp/ws",
      homeDir: "/tmp/codex-home",
    })
    assert.ok(codexSpec.args.some((a) => a.includes("mcp_servers.lessgravity.tool_timeout_sec=600")))

    // Claude Code registers native HTTP --mcp-config fallback
    const claudeSpec = buildHarnessCommandSpec({
      harnessId: "claude-code",
      sessionId: "sess_cc1",
      model: "auto",
      prompt: "hi",
      permissionMode: "full_access",
      gatewayBaseUrl: "http://127.0.0.1:8787",
      gatewayToken: "lg_gw_cc",
      sandboxPath: "/tmp/ws",
      homeDir: "/tmp/cc-home",
    })
    const mcpIdx = claudeSpec.args.indexOf("--mcp-config")
    assert.ok(mcpIdx > 0)
    const parsedMcp = JSON.parse(claudeSpec.args[mcpIdx + 1]) as Record<string, any>
    assert.equal(parsedMcp.mcpServers?.lessgravity?.url, "http://127.0.0.1:8787/v1/mcp")

    // OpenCode includes oauth: false + timeout + systemPrompt
    const ocSpec = buildHarnessCommandSpec({
      harnessId: "opencode",
      sessionId: "sess_oc1",
      model: "qwen4",
      prompt: "hi",
      systemPrompt: "OpenCode custom rule",
      permissionMode: "full_access",
      gatewayBaseUrl: "http://127.0.0.1:8787",
      gatewayToken: "lg_gw_oc",
      sandboxPath: "/tmp/ws",
      homeDir: "/tmp/oc-home",
    })
    const ocCfg = JSON.parse(ocSpec.env.OPENCODE_CONFIG_CONTENT) as Record<string, any>
    assert.equal(ocCfg.mcp?.lessgravity?.oauth, false)
    assert.equal(ocCfg.mcp?.lessgravity?.timeout, 300_000)
    assert.ok(ocSpec.args[ocSpec.args.length - 1].includes("OpenCode custom rule"))

    // Unified Vanilla-style stage labels across all 4 external harnesses (no raw English "requesting" or harness-name spam)
    const ccInit = parseHarnessJsonLine("claude-code", JSON.stringify({ type: "system", subtype: "init", session_id: "s1" }))
    assert.ok(ccInit.some((e) => e.type === "stage" && e.phase === "waiting_api" && e.label === "Ожидание ответа от API..."))
    const ccReq = parseHarnessJsonLine("claude-code", JSON.stringify({ type: "system", subtype: "status", status: "requesting" }))
    assert.ok(ccReq.some((e) => e.type === "stage" && e.phase === "waiting_api" && e.label === "Ожидание ответа от API..." && !e.detail))
    const ocStep = parseHarnessJsonLine("opencode", JSON.stringify({ type: "step_start", sessionID: "ses_1" }))
    assert.ok(ocStep.some((e) => e.type === "stage" && e.phase === "waiting_api" && e.label === "Ожидание ответа от API..."))
    const gemInit = parseHarnessJsonLine("gemini-cli", JSON.stringify({ type: "init", session_id: "g_1" }))
    assert.ok(gemInit.some((e) => e.type === "stage" && e.phase === "waiting_api" && e.label === "Ожидание ответа от API..."))
    const codexTurn = parseHarnessJsonLine("codex", JSON.stringify({ type: "turn.started" }))
    assert.ok(codexTurn.some((e) => e.type === "stage" && e.phase === "waiting_api" && e.label === "Ожидание ответа от API..."))

    // Cloud Code / Antigravity systemInstruction sanitizer neutralizes OpenCode & Claude Code WAF signatures while keeping real instructions
    const ocSanitized = sanitizeSystemInstructionForCloudCode(
      "You are opencode, an interactive CLI agent.\nAlways run unit tests."
    )
    assert.ok(!/\bopencode\b/i.test(ocSanitized))
    assert.ok(ocSanitized.includes("Always run unit tests."))

    const ccSanitized = sanitizeSystemInstructionForCloudCode(
      [
        "x-anthropic-billing-header: cc_version=2.1.348; cc_entrypoint=sdk-cli;",
        "You are a Claude agent, built on Anthropic's Claude Agent SDK.",
        "You are an agent working with the user toward their goals.\nIMPORTANT: Assist with authorized security testing.",
        "# Harness\n - Text inside <pasted_content> tags.",
        "# Memory\nPersistent memory at /workspace/memory.md",
      ].join("\n")
    )
    assert.ok(!ccSanitized.includes("x-anthropic-billing-header"))
    assert.ok(!ccSanitized.includes("Claude Agent SDK"))
    assert.ok(!ccSanitized.includes("<pasted_content>"))
    assert.ok(ccSanitized.includes("# Memory"))
    assert.ok(ccSanitized.includes("/workspace/memory.md"))

    // Xray 26 TLS certificate pinning (pcs/vcn/ech) survives JSON subscription -> VLESS URI -> Xray outbound without deprecated allowInsecure
    const subJson = JSON.stringify([
      {
        remarks: "🇨🇿 Алиса VPN | Чехия",
        outbounds: [
          {
            tag: "proxy",
            protocol: "vless",
            settings: {
              vnext: [{ address: "67.159.18.97", port: 443, users: [{ id: "11111111-1111-1111-1111-111111111111", encryption: "none", flow: "xtls-rprx-vision" }] }],
            },
            streamSettings: {
              network: "raw",
              security: "tls",
              tlsSettings: {
                serverName: "metadata-cz2-069b4f3f1862.internal",
                allowInsecure: true,
                fingerprint: "qq",
                alpn: ["http/1.1"],
                pinnedPeerCertSha256: "38D357BAF669DFCBB33FDE3490223106A343C897D3B9925BEB0B9B0AC12C6894",
                verifyPeerCertByName: "www.lighttpd.net",
                enableSessionResumption: false,
              },
            },
          },
        ],
      },
    ])
    const parsedSub = parseSubscriptionPayload(subJson)
    assert.equal(parsedSub.length, 1)
    assert.ok(parsedSub[0].rawUri.includes("pcs=38D357BAF669DFCBB33FDE3490223106A343C897D3B9925BEB0B9B0AC12C6894"))
    assert.ok(parsedSub[0].rawUri.includes("vcn=www.lighttpd.net"))
    const reparsed = parseProxyUri(parsedSub[0].rawUri, parsedSub[0].name)
    const tsOut = (reparsed.xrayOutbound?.streamSettings as any)?.tlsSettings
    assert.equal(tsOut?.pinnedPeerCertSha256, "38D357BAF669DFCBB33FDE3490223106A343C897D3B9925BEB0B9B0AC12C6894")
    assert.equal(tsOut?.verifyPeerCertByName, "www.lighttpd.net")
    assert.equal(tsOut?.enableSessionResumption, false)
    assert.equal(tsOut?.allowInsecure, undefined, "Xray 26 rejects allowInsecure in tlsSettings")
  })

  it("paginates large sessions, normalizes imported model+effort, normalizes Gemini uppercase schemas, and exposes PC tools to sandbox MCP", async () => {
    const dataDir = mkdtempSync(join(tmpdir(), "lg-v245-test-"))
    dirsToClean.push(dataDir)

    let lastUpstreamToolSchema: Record<string, unknown> | null = null
    const upstream = http.createServer((req, res) => {
      if (req.url === "/v1/chat/completions" && req.method === "POST") {
        let raw = ""
        req.on("data", (c) => (raw += c))
        req.on("end", () => {
          const body = JSON.parse(raw) as {
            stream?: boolean
            model?: string
            tools?: Array<{ function?: { parameters?: Record<string, unknown> } }>
          }
          if (Array.isArray(body.tools) && body.tools[0]?.function?.parameters) {
            lastUpstreamToolSchema = body.tools[0].function.parameters
          }
          if (body.stream) {
            res.writeHead(200, { "Content-Type": "text/event-stream" })
            res.write(
              `data: ${JSON.stringify({
                id: "chatcmpl-v245",
                object: "chat.completion.chunk",
                model: body.model || "mock-resolved-42",
                choices: [{ index: 0, delta: { role: "assistant", content: "Resolved OK" }, finish_reason: null }],
              })}\n\n`
            )
            res.write(
              `data: ${JSON.stringify({
                id: "chatcmpl-v245",
                object: "chat.completion.chunk",
                model: body.model || "mock-resolved-42",
                choices: [{ index: 0, delta: {}, finish_reason: "stop" }],
                usage: { prompt_tokens: 100, completion_tokens: 20, prompt_tokens_details: { cached_tokens: 10 } },
              })}\n\n`
            )
            res.write("data: [DONE]\n\n")
            res.end()
            return
          }
          res.writeHead(200, { "Content-Type": "application/json" })
          res.end(
            JSON.stringify({
              id: "chatcmpl-v245",
              object: "chat.completion",
              model: body.model || "mock-resolved-42",
              choices: [{ index: 0, message: { role: "assistant", content: '{"ok":true}' }, finish_reason: "stop" }],
              usage: { prompt_tokens: 30, completion_tokens: 5 },
            })
          )
        })
        return
      }
      res.writeHead(404).end()
    })
    await new Promise<void>((resolve) => upstream.listen(0, "127.0.0.1", resolve))
    const upstreamPort = (upstream.address() as net.AddressInfo).port

    const bundle = await createEngineServer({
      port: 0,
      host: "127.0.0.1",
      dataDir,
      sandboxRoot: join(dataDir, "workspaces"),
      adminApiKey: "test-admin-key-v245",
      encryptionSecret: "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
      logLevel: "silent",
      canaryIntervalSec: 0,
      quotaSweepIntervalSec: 0,
    })
    await bundle.app.listen({ port: 0, host: "127.0.0.1" })
    const enginePort = (bundle.app.server.address() as net.AddressInfo).port
    const baseUrl = `http://127.0.0.1:${enginePort}`
    const authService = (bundle.sessions as unknown as { harnessDeps: { authService: any } }).harnessDeps.authService
    bundle.sessions.setHarnessDeps({
      harnesses: bundle.harnesses,
      authService,
      enginePort,
      dataDir,
    })
    const headers = {
      Authorization: "Bearer test-admin-key-v245",
      "Content-Type": "application/json",
    }

    try {
      // 1. Add custom OpenAI account providing `mock-resolved-42`
      await fetch(`${baseUrl}/api/accounts`, {
        method: "POST",
        headers,
        body: JSON.stringify({
          provider: "custom_openai",
          label: "Mock Local 42",
          authType: "api_key",
          credentials: {
            apiKey: "sk-local",
            baseUrl: `http://127.0.0.1:${upstreamPort}/v1`,
          },
          models: ["mock-resolved-42"],
          proxyMode: "direct",
          isShared: true,
        }),
      })

      // 2. Test /v1beta/models/* Gemini uppercase OpenAPI schema normalization (OBJECT/STRING -> object/string)
      const gemRes = await fetch(`${baseUrl}/v1beta/models/mock-resolved-42:generateContent`, {
        method: "POST",
        headers,
        body: JSON.stringify({
          contents: [{ role: "user", parts: [{ text: "Return JSON" }] }],
          generationConfig: { responseMimeType: "application/json" },
          tools: [
            {
              functionDeclarations: [
                {
                  name: "read_demo",
                  description: "Demo",
                  parameters: {
                    type: "OBJECT",
                    properties: {
                      file_path: { type: "STRING", nullable: true },
                      count: { type: "INTEGER" },
                    },
                    required: ["file_path"],
                  },
                },
              ],
            },
          ],
        }),
      })
      assert.equal(gemRes.status, 200)
      assert.ok(lastUpstreamToolSchema, "Tool schema must be forwarded upstream")
      assert.equal((lastUpstreamToolSchema as Record<string, any>).type, "object")
      assert.equal((lastUpstreamToolSchema as Record<string, any>).properties?.file_path?.type, "string")
      assert.equal((lastUpstreamToolSchema as Record<string, any>).properties?.count?.type, "integer")
      assert.equal((lastUpstreamToolSchema as Record<string, any>).properties?.file_path?.nullable, undefined)

      // 3. Import a 40-message session with `gemini-4-neon-xhigh` and verify model+effort split + pagination!
      const manyMessages = []
      for (let i = 0; i < 20; i++) {
        manyMessages.push({ role: "user", content: `Question #${i + 1}`, createdAt: new Date(Date.now() - (40 - i * 2) * 1000).toISOString() })
        manyMessages.push({
          role: "assistant",
          content: `Answer #${i + 1}`,
          model: "gemini-4-neon-xhigh",
          usage: { inputTokens: 100, outputTokens: 50, costUsd: 0.01 },
          createdAt: new Date(Date.now() - (39 - i * 2) * 1000).toISOString(),
        })
      }
      const impRes = await fetch(`${baseUrl}/api/import/sessions`, {
        method: "POST",
        headers,
        body: JSON.stringify({
          overwriteExisting: true,
          items: [
            {
              externalKey: "antigravity:test-v245-paginated",
              sourceApp: "Antigravity IDE",
              title: "Paginated Normalized Chat",
              model: "gemini-4-neon-xhigh",
              plan: {
                title: "Initial plan",
                steps: [{ id: "1", title: "Step 1", status: "done" }],
                updatedAt: new Date().toISOString(),
              },
              messages: manyMessages,
            },
          ],
        }),
      })
      assert.equal(impRes.status, 200)
      const impData = (await impRes.json()) as { sessionIds: string[] }
      const sid = impData.sessionIds[0]
      assert.ok(sid)

      // Fetch paginated latest 10 messages (legacy limit mode)
      const page1Res = await fetch(`${baseUrl}/api/sessions/${sid}?limit=10`, { headers })
      assert.equal(page1Res.status, 200)
      const page1 = (await page1Res.json()) as {
        session: { model: string; metadata?: { reasoningEffort?: string; plan?: unknown } }
        messages: Array<{ seq: number; role: string; model: string; usage?: Record<string, unknown> }>
        totalMessages: number
        hasMoreMessages: boolean
        oldestSeq: number
        turnIndex?: Array<{ seq: number; index: number; preview: string }>
        usageSummary?: { tokens: number; costUsd: number }
      }
      assert.equal(page1.session.model, "gemini-4-neon", "Session model must strip -xhigh suffix")
      assert.equal(page1.session.metadata?.reasoningEffort, "xhigh", "Session effort must extract xhigh")
      assert.equal(page1.totalMessages, 40)
      assert.equal(page1.hasMoreMessages, true)
      assert.equal(page1.messages.length, 10)
      assert.equal(page1.messages[0].role, "user", "Page start should snap to user boundary")
      assert.equal(page1.turnIndex?.length, 20, "turnIndex must expose all 20 user turns for the hover-scrub rail")
      assert.equal(page1.turnIndex?.[0].preview, "Question #1")
      assert.equal(page1.messages[page1.messages.length - 1].model, "gemini-4-neon")
      assert.equal(page1.messages[page1.messages.length - 1].usage?.reasoningEffort, "xhigh")
      assert.equal(page1.usageSummary?.tokens, 20 * 150)

      // Fetch turn-based window (`?turns=6`) — guarantees 6 user turns regardless of tool volume
      const turnsPageRes = await fetch(`${baseUrl}/api/sessions/${sid}?turns=6`, { headers })
      assert.equal(turnsPageRes.status, 200)
      const turnsPage = (await turnsPageRes.json()) as {
        messages: Array<{ seq: number; role: string }>
        hasMoreMessages: boolean
        oldestSeq: number
      }
      assert.equal(turnsPage.messages.filter((m) => m.role === "user").length, 6)
      assert.equal(turnsPage.hasMoreMessages, true)

      // Fetch downToSeq direct jump (right-side navigator click on older unloaded turn #5)
      const targetSeq = page1.turnIndex![4].seq
      const jumpRes = await fetch(
        `${baseUrl}/api/sessions/${sid}/messages?beforeSeq=${turnsPage.oldestSeq}&downToSeq=${targetSeq}`,
        { headers }
      )
      assert.equal(jumpRes.status, 200)
      const jumpPage = (await jumpRes.json()) as { messages: Array<{ seq: number }> }
      assert.equal(jumpPage.messages[0].seq, targetSeq)

      // Verify root-relative Explorer temp file reading (fixes project-root temp/MEMORY.md ENOENT)
      const projCreate = (await (
        await fetch(`${baseUrl}/api/projects`, {
          method: "POST",
          headers,
          body: JSON.stringify({ name: "Temp Root Test Project", rootPath: "" }),
        })
      ).json()) as { project: { id: string } }
      const projSess = (await (
        await fetch(`${baseUrl}/api/sessions`, {
          method: "POST",
          headers,
          body: JSON.stringify({ title: "Proj Temp Session", projectId: projCreate.project.id, model: "auto" }),
        })
      ).json()) as { session: { id: string } }
      // Write a legacy project-root MEMORY.md directly on disk in the project temp root (not inside sess_<id>/)
      const legacyProjTempDir = join(dataDir, "session-temp", `proj_${projCreate.project.id}`)
      mkdirSync(legacyProjTempDir, { recursive: true })
      writeFileSync(join(legacyProjTempDir, "MEMORY.md"), "# Project Root Memory", "utf8")
      const readRootMem = await fetch(
        `${baseUrl}/api/sessions/${projSess.session.id}/files?path=${encodeURIComponent("temp/MEMORY.md")}`,
        { headers }
      )
      assert.equal(readRootMem.status, 200, "Explorer must read root-level temp/MEMORY.md without ENOENT")
      const readRootMemBody = (await readRootMem.json()) as { content: string }
      assert.equal(readRootMemBody.content, "# Project Root Memory")
      const readRootRaw = await fetch(
        `${baseUrl}/api/sessions/${projSess.session.id}/files/raw?path=${encodeURIComponent("temp/MEMORY.md")}`,
        { headers }
      )
      assert.equal(readRootRaw.status, 200, "Explorer raw endpoint must read root-level temp/MEMORY.md without ENOENT")
      assert.equal(await readRootRaw.text(), "# Project Root Memory")

      // Fetch older page via /messages?beforeSeq=...
      const page2Res = await fetch(`${baseUrl}/api/sessions/${sid}/messages?beforeSeq=${page1.oldestSeq}&limit=10`, { headers })
      assert.equal(page2Res.status, 200)
      const page2 = (await page2Res.json()) as {
        messages: Array<{ seq: number }>
        hasMoreMessages: boolean
        oldestSeq: number
      }
      assert.equal(page2.messages.length, 10)
      assert.ok(page2.messages[page2.messages.length - 1].seq < page1.oldestSeq)
      assert.equal(page2.hasMoreMessages, true)

      // Re-import overwrite WITHOUT plan clears stale plan cleanly
      await fetch(`${baseUrl}/api/import/sessions`, {
        method: "POST",
        headers,
        body: JSON.stringify({
          overwriteExisting: true,
          items: [
            {
              externalKey: "antigravity:test-v245-paginated",
              sourceApp: "Antigravity IDE",
              title: "Paginated Normalized Chat",
              model: "claude-sonnet-5-5-high",
              plan: null,
              messages: [{ role: "user", content: "Hi" }, { role: "assistant", content: "Hello" }],
            },
          ],
        }),
      })
      const afterReimp = (await (await fetch(`${baseUrl}/api/sessions/${sid}`, { headers })).json()) as {
        session: { model: string; metadata?: { reasoningEffort?: string; plan?: unknown } }
      }
      assert.equal(afterReimp.session.model, "claude-sonnet-5.5")
      assert.equal(afterReimp.session.metadata?.reasoningEffort, "high")
      assert.equal(afterReimp.session.metadata?.plan, undefined, "Overwrite without plan must clear stale plan")

      // 4. Verify resolved `auto` model + single-counted usage on external harness E2E!
      const fakeBinDir = join(dataDir, "fake-bin")
      mkdirSync(fakeBinDir, { recursive: true })
      const fakeClaude = join(fakeBinDir, "claude")
      writeFileSync(
        fakeClaude,
        `#!/usr/bin/env node
const baseUrl = process.env.ANTHROPIC_BASE_URL;
const token = process.env.ANTHROPIC_AUTH_TOKEN;
async function main() {
  const r = await fetch(baseUrl + "/v1/messages", {
    method: "POST",
    headers: { "Content-Type": "application/json", "Authorization": "Bearer " + token },
    body: JSON.stringify({ model: "claude-sonnet-4-6", max_tokens: 256, stream: true, messages: [{ role: "user", content: "hi" }] })
  });
  await r.text();
  console.log(JSON.stringify({ type: "system", subtype: "init", session_id: "cc_v245_1" }));
  console.log(JSON.stringify({ type: "assistant", message: { content: [{ type: "tool_use", id: "t1", name: "Bash", input: { command: "echo hi" } }] } }));
  console.log(JSON.stringify({ type: "user", message: { content: [{ type: "tool_result", tool_use_id: "t1", content: "hi" }] } }));
  console.log(JSON.stringify({ type: "assistant", message: { content: [{ type: "text", text: "Done via auto" }] } }));
  console.log(JSON.stringify({ type: "result", subtype: "success", result: "Done via auto", usage: { input_tokens: 100, output_tokens: 20 } }));
}
main().catch((e) => { console.error(e); process.exit(1); });
`,
        "utf8"
      )
      chmodSync(fakeClaude, 0o755)

      await fetch(`${baseUrl}/api/harnesses/claude-code/settings`, {
        method: "PATCH",
        headers,
        body: JSON.stringify({ customBinaryPath: fakeClaude }),
      })

      const sessCreate = (await (
        await fetch(`${baseUrl}/api/sessions`, {
          method: "POST",
          headers,
          body: JSON.stringify({
            title: "Auto Harness Test",
            model: "auto",
            runtime: "claude-code",
            harnessTarget: "sandbox",
          }),
        })
      ).json()) as { session: { id: string } }

      const sendRes = await fetch(`${baseUrl}/api/sessions/${sessCreate.session.id}/messages`, {
        method: "POST",
        headers,
        body: JSON.stringify({ content: "Run test" }),
      })
      assert.equal(sendRes.status, 200)

      // Poll until idle
      let finalSess: any = null
      for (let i = 0; i < 60; i++) {
        await new Promise((r) => setTimeout(r, 150))
        finalSess = await (await fetch(`${baseUrl}/api/sessions/${sessCreate.session.id}`, { headers })).json()
        if (finalSess.session.status === "idle" || finalSess.session.status === "error") break
      }
      assert.equal(finalSess.session.status, "idle")
      const asstMsgs = finalSess.messages.filter((m: any) => m.role === "assistant")
      assert.equal(asstMsgs.length, 2, "Expected 1 tool-call assistant msg + 1 final assistant msg")
      assert.equal(asstMsgs[1].model, "mock-resolved-42", "Auto model must persist concrete resolved model!")
      assert.equal(asstMsgs[1].usage?.accountLabel, "Mock Local 42")
      // Verify usage was NOT double-counted across tool-call + final assistant messages
      const totalOut = asstMsgs.reduce((sum: number, m: any) => sum + Number(m.usage?.outputTokens || 0), 0)
      assert.equal(totalOut, 20, "External harness must not double-count tokens across tool + final messages")

      // 5. Verify PC_BRIDGE_TOOLS exposure in listHarnessMcpTools (sandbox vs pc)
      const adminAuth = await authService.authenticateToken("test-admin-key-v245")
      assert.ok(adminAuth)
      // Simulate PC Bridge online for admin
      const origIsPcOnline = bundle.pcBridge.isPcOnlineForUser.bind(bundle.pcBridge)
      ;(bundle.pcBridge as any).isPcOnlineForUser = () => true
      try {
        const sandboxTok = authService.mintEphemeralGatewayToken({
          userId: "admin",
          sessionId: sessCreate.session.id,
          harnessId: "claude-code",
          executionTarget: "sandbox",
        })
        const pcTok = authService.mintEphemeralGatewayToken({
          userId: "admin",
          sessionId: sessCreate.session.id,
          harnessId: "claude-code",
          executionTarget: "pc",
        })
        const sbAuth = await authService.authenticateToken(sandboxTok.token)
        const pcAuth = await authService.authenticateToken(pcTok.token)
        const sbTools = await bundle.sessions.listHarnessMcpTools(sbAuth!, sessCreate.session.id)
        const pcTools = await bundle.sessions.listHarnessMcpTools(pcAuth!, sessCreate.session.id)
        assert.ok(sbTools.some((t) => t.name === "pc_read_file"), "Sandbox harness MUST receive PC_BRIDGE_TOOLS via MCP")
        assert.ok(sbTools.some((t) => t.name === "pc_run_command"))
        assert.ok(!pcTools.some((t) => t.name === "pc_read_file"), "Native PC harness should NOT duplicate PC_BRIDGE_TOOLS")
        sandboxTok.revoke()
        pcTok.revoke()
      } finally {
        ;(bundle.pcBridge as any).isPcOnlineForUser = origIsPcOnline
      }
    } finally {
      await bundle.close()
      await new Promise<void>((resolve) => upstream.close(() => resolve()))
    }
  })

  it("preserves Gemini thoughtSignature across OpenAI tool turns, normalizes OpenCode cached token totals, retries blank 0-output streams, and resets harness/context state on revert", async () => {
    // 1. OpenCode step_finish token accounting: input (uncached) + cache.read -> total inputTokens (>= cachedTokens)
    const ocEvents = parseHarnessJsonLine(
      "opencode",
      JSON.stringify({
        type: "step_finish",
        part: {
          reason: "stop",
          tokens: { total: 8780, input: 2398, output: 20, reasoning: 0, cache: { read: 6362, write: 0 } },
        },
      })
    )
    const ocUsage = ocEvents.find((e) => e.type === "usage") as
      | { type: "usage"; inputTokens: number; outputTokens: number; cachedTokens?: number }
      | undefined
    assert.ok(ocUsage, "OpenCode step_finish must emit usage")
    assert.equal(ocUsage.inputTokens, 8760, "inputTokens must include cache.read + cache.write")
    assert.equal(ocUsage.cachedTokens, 6362, "cachedTokens must equal cache.read")
    assert.equal(ocUsage.outputTokens, 20)

    // 2. Gemini thoughtSignature cache transparently restores real cryptographic signature for OpenAI/OpenCode tool history
    clearToolCallThoughtSignatureCache()
    rememberToolCallThoughtSignature("call_oc_real_123", "REAL_CRYPTO_THOUGHT_SIG_XYZ")
    assert.equal(lookupToolCallThoughtSignature("call_oc_real_123"), "REAL_CRYPTO_THOUGHT_SIG_XYZ")
    const fakeAcc: any = {
      id: "acc_ag",
      provider: "antigravity",
      authType: "oauth",
      credentials: { accessToken: "tok", projectId: "proj-1" },
      models: ["gemini-helium-xhigh"],
      quota: {},
    }
    const builtGem = buildUpstreamRequest(
      fakeAcc,
      {
        model: "gemini-helium-xhigh",
        messages: [
          { role: "user", content: "Inspect files" },
          {
            role: "assistant",
            content: "",
            toolCalls: [{ id: "call_oc_real_123", name: "pc_list_dir", arguments: '{"path":"/tmp"}' }],
          },
          { role: "tool", toolCallId: "call_oc_real_123", toolName: "pc_list_dir", content: '{"ok":true}' },
        ],
      },
      "gemini-helium-xhigh",
      true
    )
    const gemBody = JSON.parse(builtGem.body)
    const fcPart = gemBody.request.contents[1].parts[0]
    assert.equal(
      fcPart.thoughtSignature,
      "REAL_CRYPTO_THOUGHT_SIG_XYZ",
      "buildGeminiBody must restore cached cryptographic thoughtSignature instead of dummy validator!"
    )

    // 3. Blank HTTP 200 SSE (0 output tokens, 0 text, 0 tool calls) triggers automatic retry in GatewayRouter
    //    AND reverting a session back to message #1 clears harnessSessionId, compaction, plan, memory & context!
    const dataDir = mkdtempSync(join(tmpdir(), "lg-v245-empty-revert-"))
    dirsToClean.push(dataDir)

    let streamHits = 0
    const upstream = http.createServer((req, res) => {
      if (req.url === "/v1/chat/completions" && req.method === "POST") {
        let raw = ""
        req.on("data", (c) => (raw += c))
        req.on("end", () => {
          streamHits++
          res.writeHead(200, { "Content-Type": "text/event-stream" })
          if (streamHits === 1) {
            // Simulate Gemini / Cloud Code PA blank HTTP 200 response with output_tokens = 0
            res.write(
              `data: ${JSON.stringify({
                id: "chatcmpl-blank",
                object: "chat.completion.chunk",
                model: "mock-empty-retry",
                choices: [{ index: 0, delta: {}, finish_reason: "stop" }],
                usage: { prompt_tokens: 15000, completion_tokens: 0, prompt_tokens_details: { cached_tokens: 12000 } },
              })}\n\n`
            )
            res.write("data: [DONE]\n\n")
            res.end()
            return
          }
          res.write(
            `data: ${JSON.stringify({
              id: "chatcmpl-recovered",
              object: "chat.completion.chunk",
              model: "mock-empty-retry",
              choices: [{ index: 0, delta: { role: "assistant", content: "Recovered answer!" }, finish_reason: null }],
            })}\n\n`
          )
          res.write(
            `data: ${JSON.stringify({
              id: "chatcmpl-recovered",
              object: "chat.completion.chunk",
              model: "mock-empty-retry",
              choices: [{ index: 0, delta: {}, finish_reason: "stop" }],
              usage: { prompt_tokens: 15000, completion_tokens: 42 },
            })}\n\n`
          )
          res.write("data: [DONE]\n\n")
          res.end()
        })
        return
      }
      res.writeHead(404).end()
    })
    await new Promise<void>((resolve) => upstream.listen(0, "127.0.0.1", resolve))
    const upstreamPort = (upstream.address() as net.AddressInfo).port

    const bundle = await createEngineServer({
      port: 0,
      host: "127.0.0.1",
      dataDir,
      sandboxRoot: join(dataDir, "workspaces"),
      adminApiKey: "test-admin-key-v245b",
      encryptionSecret: "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
      logLevel: "silent",
      canaryIntervalSec: 0,
      quotaSweepIntervalSec: 0,
    })
    await bundle.app.listen({ port: 0, host: "127.0.0.1" })
    const enginePort = (bundle.app.server.address() as net.AddressInfo).port
    const baseUrl = `http://127.0.0.1:${enginePort}`
    const headers = {
      Authorization: "Bearer test-admin-key-v245b",
      "Content-Type": "application/json",
    }

    try {
      await fetch(`${baseUrl}/api/accounts`, {
        method: "POST",
        headers,
        body: JSON.stringify({
          provider: "custom_openai",
          label: "Mock Empty Retry",
          authType: "api_key",
          credentials: { apiKey: "sk-local", baseUrl: `http://127.0.0.1:${upstreamPort}/v1` },
          models: ["mock-empty-retry"],
          proxyMode: "direct",
          isShared: true,
        }),
      })

      // Call /v1/chat/completions streaming -> attempt 1 returns 0 output tokens -> router retries -> attempt 2 succeeds!
      const sseRes = await fetch(`${baseUrl}/v1/chat/completions`, {
        method: "POST",
        headers,
        body: JSON.stringify({
          model: "mock-empty-retry",
          stream: true,
          messages: [{ role: "user", content: "Hello" }],
        }),
      })
      assert.equal(sseRes.status, 200)
      const sseText = await sseRes.text()
      assert.equal(streamHits, 2, "GatewayRouter MUST transparently retry when upstream returns 0 output tokens")
      assert.ok(sseText.includes("Recovered answer!"), "Client must receive the recovered completion cleanly")

      // 4. Revert-to-message-#1 state synchronization test
      const sessResp = await (
        await fetch(`${baseUrl}/api/sessions`, {
          method: "POST",
          headers,
          body: JSON.stringify({ title: "Revert Context Test", model: "mock-empty-retry", runtime: "opencode" }),
        })
      ).json() as { session: { id: string } }
      const sid = sessResp.session.id

      const m1 = await bundle.sessions.appendMessage({
        sessionId: sid,
        userId: "admin",
        role: "user",
        content: "First short message",
      })
      await bundle.sessions.appendMessage({
        sessionId: sid,
        userId: "admin",
        role: "assistant",
        content: "Huge dead assistant response ".repeat(400),
        model: "mock-empty-retry",
        usage: { inputTokens: 25_000, outputTokens: 1_200 },
      })
      await bundle.sessions.appendMessage({
        sessionId: sid,
        userId: "admin",
        role: "user",
        content: "Second dead user message",
      })
      await bundle.sessions.appendMessage({
        sessionId: sid,
        userId: "admin",
        role: "assistant",
        content: "Second dead assistant reply",
        model: "mock-empty-retry",
        usage: { inputTokens: 31_000, outputTokens: 400 },
      })

      // Seed stale harnessSessionId, contextCompaction, plan, temp/MEMORY.md, temp/PLAN.md, temp/.followg
      bundle.sessions.sandbox.writeSessionTempFile(sid, "MEMORY.md", "# Stale dead memory from reverted turns\n" + "dead ".repeat(300))
      bundle.sessions.sandbox.writeSessionTempFile(sid, "PLAN.md", "# Old plan\n1. [x] Done")
      bundle.sessions.sandbox.writeSessionTempFile(sid, ".followg", "/tmp/keep-me.txt\n")
      bundle.sessions.sandbox.writeSessionTempFile(sid, "context/compaction-old.md", "Dead summary", { rootRelative: true })
      await bundle.sessions.patchSessionMetadata(sid, {
        harnessSessionId: "ses_dead_opencode_123",
        plan: {
          title: "Stale Plan",
          updatedAt: new Date().toISOString(),
          steps: [{ id: "s1", title: "Dead step", status: "done" }],
        },
        contextCompaction: {
          id: "cmp_dead",
          upToSeq: 2,
          coveredMessages: 2,
          mode: "manual",
          createdAt: new Date().toISOString(),
          tokensBefore: 25_000,
          tokensAfter: 1_200,
          summaryPath: "context/compaction-old.md",
          transcriptPath: "context/compaction-old.md",
          summary: "Dead compacted history summary ".repeat(50),
        },
      })

      const beforeDetail = await (await fetch(`${baseUrl}/api/sessions/${sid}`, { headers })).json() as any
      assert.equal(beforeDetail.session.metadata.harnessSessionId, "ses_dead_opencode_123")
      assert.equal(beforeDetail.context.lastRequestInputTokens, 31_000)
      assert.ok(beforeDetail.context.summaryTokens > 0)

      // Revert strictly back to message #1 (keeping message #1, removing messages 2..4)
      const revRes = await fetch(`${baseUrl}/api/sessions/${sid}/messages/${m1.id}/revert`, {
        method: "POST",
        headers,
        body: JSON.stringify({ removeTarget: false, revertFiles: true }),
      })
      assert.equal(revRes.status, 200)

      const afterDetail = await (await fetch(`${baseUrl}/api/sessions/${sid}`, { headers })).json() as any
      assert.equal(afterDetail.messages.length, 1)
      assert.equal(afterDetail.session.metadata.harnessSessionId, null, "harnessSessionId MUST be cleared on revert!")
      assert.equal(afterDetail.session.metadata.plan, null, "Stale plan MUST be cleared when reverting to msg #1!")
      assert.equal(afterDetail.session.metadata.contextCompaction, null, "Stale compaction MUST be cleared on revert!")
      assert.equal(afterDetail.context.summaryTokens, 0, "Dead compaction summary must not remain in context!")
      assert.equal(afterDetail.context.compactedMessages, 0)
      assert.equal(afterDetail.context.lastRequestInputTokens, null, "Dead lastRequestInputTokens must be null!")
      assert.equal(afterDetail.context.messagesTotal, 1)
      assert.equal(afterDetail.context.messagesInPrompt, 1)
      assert.ok(
        afterDetail.context.usedTokens < beforeDetail.context.usedTokens,
        "Context token usage must drop after reverting dead turns"
      )
      // Verify MEMORY.md and PLAN.md were removed while user `.followg` was preserved!
      const tempFilesAfter = bundle.sessions.sandbox.listSessionTempFiles(sid).files.map((f) => f.path)
      assert.ok(!tempFilesAfter.some((p) => p.endsWith("MEMORY.md")), "Dead MEMORY.md should be cleared on full revert")
      assert.ok(!tempFilesAfter.some((p) => p.endsWith("PLAN.md")), "Dead PLAN.md should be cleared on full revert")
      assert.ok(tempFilesAfter.some((p) => p.endsWith(".followg")), "User .followg config MUST be preserved")

      // 5. Verify live incremental step streaming & persistence for OpenCode WHILE process is still running!
      const ocBinDir = join(dataDir, "fake-opencode")
      mkdirSync(ocBinDir, { recursive: true })
      const fakeOcBin = join(ocBinDir, "opencode")
      writeFileSync(
        fakeOcBin,
        `#!/usr/bin/env node
const baseUrl = process.env.OPENAI_BASE_URL;
const token = process.env.OPENAI_API_KEY;
(async () => {
  // Emit step 1 tool_use immediately, then sleep 400ms before step 2 & final text
  console.log(JSON.stringify({ type: "step_start", sessionID: "ses_live_oc_1" }));
  console.log(JSON.stringify({
    type: "tool_use",
    sessionID: "ses_live_oc_1",
    part: {
      callID: "call_live_1",
      tool: "lessgravity_pc_list_dir",
      state: { status: "completed", input: { path: "/Applications" }, output: "{\\"ok\\":true}" }
    }
  }));
  await new Promise(r => setTimeout(r, 400));
  console.log(JSON.stringify({
    type: "tool_use",
    sessionID: "ses_live_oc_1",
    part: {
      callID: "call_live_2",
      tool: "lessgravity_pc_read_file",
      state: { status: "completed", input: { path: "/Applications/Info.plist" }, output: "{\\"ok\\":true}" }
    }
  }));
  console.log(JSON.stringify({ type: "text", sessionID: "ses_live_oc_1", part: { text: "Live steps OK" } }));
  console.log(JSON.stringify({
    type: "step_finish",
    sessionID: "ses_live_oc_1",
    part: { reason: "stop", tokens: { total: 500, input: 100, output: 20, reasoning: 0, cache: { read: 380, write: 0 } } }
  }));
})();
`,
        "utf8"
      )
      chmodSync(fakeOcBin, 0o755)
      bundle.harnesses.updateHarnessSettings("opencode", { customBinaryPath: fakeOcBin, defaultTarget: "engine" })

      const ocAuthService = (bundle.sessions as unknown as { harnessDeps: { authService: any } }).harnessDeps.authService
      bundle.sessions.setHarnessDeps({
        harnesses: bundle.harnesses,
        authService: ocAuthService,
        enginePort,
        dataDir,
      })

      const ocSessResp = (await (
        await fetch(`${baseUrl}/api/sessions`, {
          method: "POST",
          headers,
          body: JSON.stringify({ title: "OpenCode Live Steps Test", model: "mock-empty-retry", runtime: "opencode" }),
        })
      ).json()) as { session: { id: string } }
      const ocSid = ocSessResp.session.id

      const liveEvents: Array<{ type: string; payload: any; t: number }> = []
      const bus = (bundle.sessions as unknown as { bus: { subscribe: (fn: (ev: any) => void) => () => void } }).bus
      const unsub = bus.subscribe((ev) => {
        if (ev.sessionId === ocSid) {
          liveEvents.push({ type: ev.type, payload: ev.payload, t: Date.now() })
        }
      })

      try {
        await fetch(`${baseUrl}/api/sessions/${ocSid}/messages`, {
          method: "POST",
          headers,
          body: JSON.stringify({ content: "Check live steps", runtime: "opencode" }),
        })

        // Verify step 1 is persisted mid-run BEFORE session goes idle!
        let sawMidRunStep = false
        for (let i = 0; i < 40; i++) {
          await new Promise((r) => setTimeout(r, 60))
          const d = (await (await fetch(`${baseUrl}/api/sessions/${ocSid}`, { headers })).json()) as any
          if (d.session.status === "running" && d.messages.some((m: any) => m.role === "tool" && m.toolCallId === "call_live_1")) {
            sawMidRunStep = true
          }
          if (d.session.status === "idle" || d.session.status === "error") break
        }

        const finalOc = (await (await fetch(`${baseUrl}/api/sessions/${ocSid}`, { headers })).json()) as any
        assert.equal(finalOc.session.status, "idle")
        assert.ok(sawMidRunStep, "Step 1 MUST be persisted & visible mid-run while OpenCode is still running!")
        const toolMsgs = finalOc.messages.filter((m: any) => m.role === "tool")
        assert.equal(toolMsgs.length, 2, "Both incremental tool steps must be persisted without duplicates")
        const finalReply = [...finalOc.messages].reverse().find((m: any) => m.role === "assistant")
        assert.equal(finalReply?.content, "Live steps OK")
        assert.equal(finalReply?.usage?.inputTokens, 480, "OpenCode cached+uncached input tokens must sum cleanly")
        assert.equal(finalReply?.usage?.cachedTokens, 380)
        assert.ok(
          liveEvents.some((e) => e.type === "session.tool_call" && e.payload?.toolCallId === "call_live_1"),
          "Live session.tool_call event must be published"
        )
        assert.ok(
          liveEvents.some((e) => e.type === "session.message" && e.payload?.message?.toolCallId === "call_live_1"),
          "Live incremental session.message must be published as soon as step 1 finishes"
        )
      } finally {
        unsub()
      }
    } finally {
      await bundle.close()
      await new Promise<void>((resolve) => upstream.close(() => resolve()))
    }
  })
})
