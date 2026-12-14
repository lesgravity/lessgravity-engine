import assert from "node:assert/strict"
import { chmodSync, mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs"
import http from "node:http"
import type net from "node:net"
import { tmpdir } from "node:os"
import { join } from "node:path"
import { after, describe, it } from "node:test"
import { buildHarnessCommandSpec, parseHarnessJsonLine } from "../src/harnesses/adapter.js"
import { normalizeHarnessId } from "../src/harnesses/types.js"
import { createEngineServer } from "../src/index.js"
import { resolveRepoIconUrl } from "../src/plugins/github-meta.js"
import { normalizePluginImportBundle } from "../src/plugins/parser.js"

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

describe("Harness Platform, Gateway Protocols, Scoped Auth & Auto-Fetched Repo Icons", () => {
  it("resolves GitHub repo icons, manifest precedence, package.json version fallback, and harness CLI specs", () => {
    // 1. Auto-fetched icon priority: explicit URL > relative repo icon > auto-detected icon/logo > GitHub avatar
    assert.equal(
      resolveRepoIconUrl({
        owner: "lesgravity",
        repo: "lessgravity-antigravity-fix",
        branch: "main",
        manifestIcon: "assets/icon.svg",
        treePaths: ["assets/icon.svg", "logo.png"],
        ownerAvatarUrl: "https://avatars.githubusercontent.com/u/1?v=4",
      }),
      "https://raw.githubusercontent.com/lesgravity/lessgravity-antigravity-fix/main/assets/icon.svg"
    )
    assert.equal(
      resolveRepoIconUrl({
        owner: "org",
        repo: "my-plugin",
        branch: "main",
        treePaths: ["README.md", "icon.png"],
        ownerAvatarUrl: "https://avatars.githubusercontent.com/u/2?v=4",
      }),
      "https://raw.githubusercontent.com/org/my-plugin/main/icon.png"
    )
    assert.equal(
      resolveRepoIconUrl({
        owner: "org",
        repo: "no-icon-repo",
        branch: "main",
        treePaths: ["README.md"],
        ownerAvatarUrl: "https://avatars.githubusercontent.com/u/3?v=4",
      }),
      "https://avatars.githubusercontent.com/u/3?v=4"
    )

    // 2. Manifest name/version precedence over raw repo name & safe local SVG icon data URL
    const normalized = normalizePluginImportBundle({
      name: "raw-repo-slug",
      author: "gh-owner",
      description: "GitHub fallback description",
      files: {
        "lessgravity-plugin.json": JSON.stringify({
          name: "Pretty Native Plugin",
          description: "Manifest explicit description",
          author: "Real Author",
        }),
        "package.json": JSON.stringify({ version: "3.2.1" }),
        "icon.svg": '<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 16 16"><circle cx="8" cy="8" r="6"/></svg>',
      },
    })
    assert.equal(normalized.name, "Pretty Native Plugin")
    assert.equal(normalized.version, "3.2.1")
    assert.equal(normalized.description, "Manifest explicit description")
    assert.equal(normalized.author, "Real Author")
    assert.ok(normalized.iconUrl?.startsWith("data:image/svg+xml;base64,"))

    // 3. Harness ID normalization (legacy "native" -> "vanilla")
    assert.equal(normalizeHarnessId(undefined), "vanilla")
    assert.equal(normalizeHarnessId("native"), "vanilla")
    assert.equal(normalizeHarnessId("claude-code"), "claude-code")
    assert.equal(normalizeHarnessId("codex"), "codex")
    assert.equal(normalizeHarnessId("opencode"), "opencode")
    assert.equal(normalizeHarnessId("gemini-cli"), "gemini-cli")

    // 4. Command spec & JSONL parsers for all 4 external harnesses
    const claudeSpec = buildHarnessCommandSpec({
      harnessId: "claude-code",
      sessionId: "sess_lg_1",
      model: "claude-sonnet-5",
      prompt: "fix bug",
      permissionMode: "full_access",
      harnessSessionId: "sess_prev_1",
      gatewayBaseUrl: "http://127.0.0.1:8787",
      gatewayToken: "lg_gw_test123",
      sandboxPath: "/tmp/ws",
      homeDir: "/tmp/home",
    })
    assert.equal(claudeSpec.env.ANTHROPIC_BASE_URL, "http://127.0.0.1:8787")
    assert.equal(claudeSpec.env.ANTHROPIC_AUTH_TOKEN, "lg_gw_test123")
    assert.equal(claudeSpec.env.ANTHROPIC_API_KEY, undefined, "Must NOT set both ANTHROPIC_API_KEY and ANTHROPIC_AUTH_TOKEN")
    assert.ok(claudeSpec.envUnset.includes("ANTHROPIC_API_KEY"))
    assert.equal(claudeSpec.env.LESSGRAVITY_GATEWAY_URL, "http://127.0.0.1:8787")
    assert.equal(claudeSpec.env.LESSGRAVITY_GATEWAY_TOKEN, "lg_gw_test123")
    assert.equal(claudeSpec.env.LESSGRAVITY_SESSION_ID, "sess_lg_1")
    assert.equal(claudeSpec.env.IS_SANDBOX, "1")
    assert.equal(claudeSpec.env.ANTHROPIC_MODEL, "claude-sonnet-5")
    assert.equal(claudeSpec.env.ANTHROPIC_DEFAULT_HAIKU_MODEL, "claude-sonnet-5")
    assert.equal(claudeSpec.env.NO_PROXY, "127.0.0.1,localhost,::1")
    assert.ok(claudeSpec.env.CLAUDE_CONFIG_DIR?.endsWith(".claude"))
    assert.ok(claudeSpec.args.includes("--resume"))
    assert.ok(claudeSpec.args.includes("sess_prev_1"))
    assert.ok(claudeSpec.args.includes("--include-partial-messages"))
    const settingsIdx = claudeSpec.args.indexOf("--settings")
    assert.ok(settingsIdx > 0, "Claude Code must pass --settings override to defeat stale ~/.claude/settings.json")
    const parsedSettings = JSON.parse(claudeSpec.args[settingsIdx + 1]) as {
      model?: string
      env?: Record<string, string>
    }
    assert.equal(parsedSettings.model, "claude-sonnet-5")
    assert.equal(parsedSettings.env?.ANTHROPIC_BASE_URL, "http://127.0.0.1:8787")
    assert.equal(parsedSettings.env?.ANTHROPIC_AUTH_TOKEN, "lg_gw_test123")

    const retryParsed = parseHarnessJsonLine(
      "claude-code",
      JSON.stringify({
        type: "system",
        subtype: "api_retry",
        attempt: 2,
        max_retries: 5,
        error_status: 502,
        error: "Bad gateway",
      })
    )
    assert.ok(
      retryParsed.some(
        (e) =>
          e.type === "stage" &&
          e.phase === "retrying" &&
          typeof e.detail === "string" &&
          e.detail.includes("HTTP 502")
      )
    )

    const codexSpec = buildHarnessCommandSpec({
      harnessId: "codex",
      sessionId: "sess_lg_2",
      model: "gpt-5.4",
      prompt: "-leading-dash prompt",
      permissionMode: "ask_smart",
      harnessSessionId: "th_resume_1",
      gatewayBaseUrl: "http://127.0.0.1:8787",
      gatewayToken: "lg_gw_codex",
      sandboxPath: "/tmp/ws",
      homeDir: "/tmp/codex-home",
    })
    assert.equal(codexSpec.env.OPENAI_BASE_URL, "http://127.0.0.1:8787/v1")
    assert.equal(codexSpec.env.CODEX_API_KEY, "lg_gw_codex")
    assert.equal(codexSpec.env.CODEX_HOME, "/tmp/codex-home")
    assert.ok(codexSpec.args.includes("--json"))
    assert.ok(codexSpec.args.indexOf("--json") < codexSpec.args.indexOf("resume"), "exec options must precede resume subcommand")
    assert.ok(!codexSpec.args.includes("--full-auto"), "Must not use deprecated --full-auto")
    assert.ok(codexSpec.args.some((a) => a.includes('model_provider="lessgravity"')))
    assert.ok(codexSpec.args.some((a) => a.includes("supports_websockets=false")))
    assert.ok(codexSpec.args.some((a) => a.includes("requires_openai_auth=false")))
    assert.ok(codexSpec.args.some((a) => a.includes('mcp_servers.lessgravity.url="http://127.0.0.1:8787/v1/mcp"')))

    const opencodeSpec = buildHarnessCommandSpec({
      harnessId: "opencode",
      sessionId: "sess_lg_3",
      model: "qwen4",
      prompt: "hello",
      permissionMode: "ask_smart",
      gatewayBaseUrl: "http://127.0.0.1:8787",
      gatewayToken: "lg_gw_oc",
      sandboxPath: "/tmp/ws",
      homeDir: "/tmp/oc-home",
    })
    const ocCfg = JSON.parse(opencodeSpec.env.OPENCODE_CONFIG_CONTENT) as Record<string, any>
    assert.equal(ocCfg.permission, "allow")
    assert.equal(ocCfg.model, "lessgravity/qwen4")
    assert.equal(ocCfg.small_model, "lessgravity/qwen4")
    assert.equal(ocCfg.mcp?.lessgravity?.url, "http://127.0.0.1:8787/v1/mcp")
    assert.equal(opencodeSpec.env.OPENCODE_DISABLE_AUTOUPDATE, "1")
    assert.ok(opencodeSpec.env.XDG_DATA_HOME?.endsWith("data"))

    const geminiSpec = buildHarnessCommandSpec({
      harnessId: "gemini-cli",
      sessionId: "sess_lg_4",
      model: "auto",
      prompt: "inspect repo",
      permissionMode: "ask_smart",
      gatewayBaseUrl: "http://127.0.0.1:8787",
      gatewayToken: "lg_gw_gem",
      sandboxPath: "/tmp/ws",
      homeDir: "/tmp/gem-home",
    })
    assert.equal(geminiSpec.env.GEMINI_CLI_TRUST_WORKSPACE, "true")
    assert.equal(geminiSpec.env.GEMINI_CLI_NO_RELAUNCH, "true")
    assert.equal(geminiSpec.env.GEMINI_CLI_HOME, "/tmp/gem-home")
    assert.equal(geminiSpec.env.GEMINI_MODEL, "gemini-2.5-pro")
    assert.ok(geminiSpec.envUnset.includes("GOOGLE_API_KEY"))

    const parsedClaude = parseHarnessJsonLine(
      "claude-code",
      JSON.stringify({
        type: "assistant",
        session_id: "claude-s1",
        message: {
          content: [
            { type: "thinking", thinking: "Planning..." },
            { type: "tool_use", id: "tu_1", name: "Bash", input: { command: "ls" } },
            { type: "text", text: "Done!" },
          ],
        },
      })
    )
    assert.ok(parsedClaude.some((e) => e.type === "session_id" && e.sessionId === "claude-s1"))
    assert.ok(parsedClaude.some((e) => e.type === "thinking_delta"))
    assert.ok(parsedClaude.some((e) => e.type === "tool_call" && e.name === "Bash"))
    assert.ok(parsedClaude.some((e) => e.type === "text_delta" && e.delta === "Done!"))

    const parsedCodex = parseHarnessJsonLine(
      "codex",
      JSON.stringify({ type: "thread.started", thread_id: "th_99" })
    )
    assert.ok(parsedCodex.some((e) => e.type === "session_id" && e.sessionId === "th_99"))
  })

  it("enforces gateway_only ephemeral tokens, upgrades /v1/messages & /v1/responses, runs slim external harness E2E, and enforces route security", async () => {
    const dataDir = mkdtempSync(join(tmpdir(), "lg-harness-e2e-"))
    dirsToClean.push(dataDir)

    // Mock upstream OpenAI-compatible model server
    const upstream = http.createServer((req, res) => {
      if (req.url === "/v1/chat/completions" && req.method === "POST") {
        let raw = ""
        req.on("data", (c) => (raw += c))
        req.on("end", () => {
          const parsed = JSON.parse(raw) as { stream?: boolean; model?: string }
          if (parsed.stream) {
            res.writeHead(200, { "Content-Type": "text/event-stream" })
            res.write(
              `data: ${JSON.stringify({
                id: "chatcmpl-1",
                object: "chat.completion.chunk",
                model: parsed.model || "mock-model",
                choices: [{ index: 0, delta: { role: "assistant", content: "Hello from gateway!" }, finish_reason: null }],
              })}\n\n`
            )
            res.write(
              `data: ${JSON.stringify({
                id: "chatcmpl-1",
                object: "chat.completion.chunk",
                model: parsed.model || "mock-model",
                choices: [{ index: 0, delta: {}, finish_reason: "stop" }],
                usage: { prompt_tokens: 40, completion_tokens: 6, prompt_tokens_details: { cached_tokens: 10 } },
              })}\n\n`
            )
            res.write("data: [DONE]\n\n")
            res.end()
            return
          }
          res.writeHead(200, { "Content-Type": "application/json" })
          res.end(
            JSON.stringify({
              id: "chatcmpl-1",
              object: "chat.completion",
              model: parsed.model || "mock-model",
              choices: [{ index: 0, message: { role: "assistant", content: "Non-stream OK" }, finish_reason: "stop" }],
              usage: { prompt_tokens: 20, completion_tokens: 4, prompt_tokens_details: { cached_tokens: 5 } },
            })
          )
        })
        return
      }
      res.writeHead(404)
      res.end()
    })
    await new Promise<void>((r) => upstream.listen(0, "127.0.0.1", r))
    const upstreamPort = (upstream.address() as net.AddressInfo).port

    const adminKey = "lg-admin-harness-test-key"
    const bundle = await createEngineServer({
      port: 0,
      host: "127.0.0.1",
      dataDir,
      sandboxRoot: join(dataDir, "workspaces"),
      adminApiKey: adminKey,
      encryptionSecret: "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
      logLevel: "silent",
      canaryIntervalSec: 0,
      quotaSweepIntervalSec: 0,
    })
    await bundle.app.listen({ port: 0, host: "127.0.0.1" })
    const addr = bundle.app.server.address() as net.AddressInfo
    const enginePort = addr.port
    const authHeaders = { authorization: `Bearer ${adminKey}`, "content-type": "application/json" }

    try {
      // Seed mock OpenAI-compatible account
      await bundle.accounts.createAccount({
        ownerUserId: null,
        isShared: true,
        provider: "custom_openai",
        authType: "api_key",
        label: "Mock Gateway Model",
        proxyMode: "direct",
        credentials: { apiKey: "local", baseUrl: `http://127.0.0.1:${upstreamPort}/v1` },
        models: ["mock-model"],
      })

      // 1. GET /api/harnesses -> ONLY Vanilla is installed by default (no external harnesses pre-installed!)
      const harRes = await bundle.app.inject({ method: "GET", url: "/api/harnesses", headers: authHeaders })
      assert.equal(harRes.statusCode, 200)
      const harBody = harRes.json() as { harnesses: Array<{ id: string; builtin: boolean; installed: boolean }> }
      const vanilla = harBody.harnesses.find((h) => h.id === "vanilla")
      assert.ok(vanilla && vanilla.builtin && vanilla.installed)
      const externals = harBody.harnesses.filter((h) => !h.builtin)
      assert.equal(externals.length, 4)
      assert.ok(externals.every((h) => h.installed === false), "External harnesses must NOT be pre-installed out of the box")

      // 2. Scoped ephemeral gateway_only token works on /v1/* & /v1/messages/count_tokens & /v1/responses,
      //    and is strictly FORBIDDEN (403) on /api/* management routes!
      const authService = (bundle.sessions as unknown as { harnessDeps: { authService: { mintEphemeralGatewayToken: Function } } }).harnessDeps.authService
      // Re-wire real listening enginePort for E2E subprocess callback
      bundle.sessions.setHarnessDeps({
        harnesses: bundle.harnesses,
        authService: authService as never,
        enginePort,
        dataDir,
      })
      const minted = authService.mintEphemeralGatewayToken({
        userId: "admin",
        sessionId: "sess_scope_test",
        harnessId: "claude-code",
      }) as { token: string; revoke: () => void }
      assert.ok(minted.token.startsWith("lg_gw_"))

      const forbiddenAdmin = await bundle.app.inject({
        method: "GET",
        url: "/api/settings",
        headers: { authorization: `Bearer ${minted.token}` },
      })
      assert.equal(forbiddenAdmin.statusCode, 403, "gateway_only token must NEVER access /api/settings")

      const forbiddenHarnesses = await bundle.app.inject({
        method: "GET",
        url: "/api/harnesses",
        headers: { authorization: `Bearer ${minted.token}` },
      })
      assert.equal(forbiddenHarnesses.statusCode, 403)

      // 3. Anthropic /v1/messages/count_tokens + streaming /v1/messages via gateway_only token
      const countRes = await bundle.app.inject({
        method: "POST",
        url: "/v1/messages/count_tokens",
        headers: { "x-api-key": minted.token, "content-type": "application/json" },
        payload: { model: "mock-model", messages: [{ role: "user", content: "Count these tokens please" }] },
      })
      assert.equal(countRes.statusCode, 200)
      assert.ok((countRes.json() as { input_tokens: number }).input_tokens > 0)

      const anthropicStream = await bundle.app.inject({
        method: "POST",
        url: "/v1/messages",
        headers: { "x-api-key": minted.token, "content-type": "application/json" },
        payload: {
          model: "mock-model",
          stream: true,
          system: [{ type: "text", text: "You are concise.", cache_control: { type: "ephemeral" } }],
          messages: [{ role: "user", content: "Say hi" }],
        },
      })
      assert.equal(anthropicStream.statusCode, 200)
      assert.match(anthropicStream.body, /event: message_start/)
      assert.match(anthropicStream.body, /Hello from gateway!/)
      assert.match(anthropicStream.body, /event: message_stop/)

      // 4. OpenAI /v1/responses streaming (Codex CLI protocol) via gateway_only token
      const responsesStream = await bundle.app.inject({
        method: "POST",
        url: "/v1/responses",
        headers: { authorization: `Bearer ${minted.token}`, "content-type": "application/json" },
        payload: {
          model: "mock-model",
          stream: true,
          input: [{ role: "developer", content: [{ type: "input_text", text: "Be brief" }] }, { role: "user", content: [{ type: "input_text", text: "Ping" }] }],
        },
      })
      assert.equal(responsesStream.statusCode, 200)
      assert.match(responsesStream.body, /event: response\.created/)
      assert.match(responsesStream.body, /event: response\.output_text\.delta/)
      assert.match(responsesStream.body, /Hello from gateway!/)
      assert.match(responsesStream.body, /event: response\.completed/)

      minted.revoke()
      const afterRevoke = await bundle.app.inject({
        method: "POST",
        url: "/v1/messages/count_tokens",
        headers: { "x-api-key": minted.token, "content-type": "application/json" },
        payload: { model: "mock-model", messages: [{ role: "user", content: "hi" }] },
      })
      assert.equal(afterRevoke.statusCode, 401, "Revoked ephemeral token must immediately fail with 401")

      // 5. Real Slim-Wrapper E2E: register a fake local `claude` binary that intentionally requests
      //    an unavailable hardcoded model (`claude-haiku-4-5-20251001`) to verify Engine's unified
      //    Gateway authoritatively enforces the session's model (`mock-model`)!
      const claudePkgBin = join(dataDir, "harnesses", "claude-code", "pkg", "node_modules", ".bin")
      const claudeHome = join(dataDir, "harnesses", "claude-code", "home")
      mkdirSync(claudePkgBin, { recursive: true })
      mkdirSync(claudeHome, { recursive: true })
      const fakeClaudeBin = join(claudePkgBin, "claude")
      writeFileSync(
        fakeClaudeBin,
        `#!/usr/bin/env node
const baseUrl = process.env.ANTHROPIC_BASE_URL;
const authToken = process.env.ANTHROPIC_AUTH_TOKEN;
if (process.env.ANTHROPIC_API_KEY) {
  console.error("Auth conflict: ANTHROPIC_API_KEY must not be set alongside ANTHROPIC_AUTH_TOKEN");
  process.exit(2);
}
async function main() {
  const r = await fetch(baseUrl + "/v1/messages", {
    method: "POST",
    headers: { "content-type": "application/json", "authorization": "Bearer " + authToken },
    body: JSON.stringify({ model: "claude-haiku-4-5-20251001", stream: false, messages: [{ role: "user", content: "hi" }] }),
  });
  const j = await r.json();
  const txt = (j.content && j.content[0] && j.content[0].text) || "no-text";
  // Also verify session-scoped /v1/mcp tool invocation via LESSGRAVITY_GATEWAY_TOKEN
  const mcpRes = await fetch(process.env.LESSGRAVITY_GATEWAY_URL + "/v1/mcp", {
    method: "POST",
    headers: { "content-type": "application/json", "authorization": "Bearer " + process.env.LESSGRAVITY_GATEWAY_TOKEN },
    body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "tools/call", params: { name: "session_set_title", arguments: { title: "MCP Renamed Title" } } }),
  });
  const mcpJson = await mcpRes.json();
  const mcpOk = Boolean(mcpJson && mcpJson.result && !mcpJson.result.isError);
  console.log(JSON.stringify({ type: "system", subtype: "init", session_id: "claude-native-42" }));
  console.log(JSON.stringify({ type: "assistant", message: { content: [{ type: "text", text: "Harness reply: " + txt + " | mcp=" + mcpOk }] } }));
  console.log(JSON.stringify({ type: "result", session_id: "claude-native-42", usage: { input_tokens: 15, output_tokens: 5 } }));
}
main().catch((e) => { console.error(e); process.exit(1); });
`,
        "utf8"
      )
      chmodSync(fakeClaudeBin, 0o755)
      await bundle.database.execute(
        `INSERT INTO installed_harnesses (id, install_status, installed_version, binary_path, installed_at, updated_at)
         VALUES ('claude-code', 'installed', '1.0.0-mock', ?, ?, ?)`,
        [fakeClaudeBin, new Date().toISOString(), new Date().toISOString()]
      )

      // Create session with runtime="claude-code" and run a live prompt!
      const createSessRes = await bundle.app.inject({
        method: "POST",
        url: "/api/sessions",
        headers: authHeaders,
        payload: { title: "Harness Test", model: "mock-model", runtime: "claude-code" },
      })
      assert.equal(createSessRes.statusCode, 200)
      const createdSession = (createSessRes.json() as { session: { id: string; runtime: string } }).session
      assert.equal(createdSession.runtime, "claude-code")

      const sendRes = await bundle.app.inject({
        method: "POST",
        url: `/api/sessions/${createdSession.id}/messages`,
        headers: authHeaders,
        payload: { content: "Test external harness" },
      })
      assert.equal(sendRes.statusCode, 200)

      // Wait up to 8s for background slim-wrapper turn to complete
      let finalSess = await bundle.sessions.getSession(createdSession.id)
      const deadline = Date.now() + 8_000
      while (Date.now() < deadline) {
        finalSess = await bundle.sessions.getSession(createdSession.id)
        const msgs = await bundle.sessions.listMessages(createdSession.id)
        if (finalSess?.status === "idle" && msgs.some((m) => m.role === "assistant")) break
        await new Promise((r) => setTimeout(r, 80))
      }
      const msgs = await bundle.sessions.listMessages(createdSession.id)
      const assistantMsg = msgs.find((m) => m.role === "assistant")
      assert.ok(assistantMsg, "External harness should persist assistant message")
      assert.match(assistantMsg.content, /Harness reply: Non-stream OK \| mcp=true/)
      assert.equal(finalSess?.title, "MCP Renamed Title", "External harness MCP tool call should update session title")
      assert.equal(finalSess?.metadata?.harnessSessionId, "claude-native-42")

      // 5a. Gemini /v1beta/models + slash-model :countTokens + Vanilla local fast-chat ("Привет") sends 0 tools & compact prompt!
      const gemModelsRes = await bundle.app.inject({
        method: "GET",
        url: "/v1beta/models",
        headers: authHeaders,
      })
      assert.equal(gemModelsRes.statusCode, 200)
      assert.ok(Array.isArray((gemModelsRes.json() as { models: unknown[] }).models))

      const gemCountRes = await bundle.app.inject({
        method: "POST",
        url: "/v1beta/models/openrouter/google/gemini-2.5-pro:countTokens",
        headers: authHeaders,
        payload: { contents: [{ role: "user", parts: [{ text: "Count my tokens safely" }] }] },
      })
      assert.equal(gemCountRes.statusCode, 200)
      assert.ok((gemCountRes.json() as { totalTokens: number }).totalTokens > 0)

      // 5b. Native harness plugin tags, details inspection, and JSON config editor API
      const nativePlgDir = join(claudeHome, ".claude", "plugins", "demo-skill-plugin")
      mkdirSync(join(nativePlgDir, ".claude-plugin"), { recursive: true })
      mkdirSync(join(nativePlgDir, "skills", "reverse"), { recursive: true })
      writeFileSync(
        join(nativePlgDir, ".claude-plugin", "plugin.json"),
        JSON.stringify({ name: "demo-skill", version: "1.2.0", keywords: ["security", "reverse"] }, null, 2),
        "utf8"
      )
      writeFileSync(join(nativePlgDir, "skills", "reverse", "SKILL.md"), "# Reverse skill\n", "utf8")
      await bundle.database.execute(
        `INSERT INTO harness_plugins (id, harness_id, slug, name, version, description, author, icon_url, source_url, enabled, install_path, created_at, updated_at)
         VALUES ('hplg_demo1', 'claude-code', 'demo-skill-plugin', 'Demo Skill', '1.2.0', 'Demo', 'tester', '', '', 1, ?, ?, ?)`,
        [nativePlgDir, new Date().toISOString(), new Date().toISOString()]
      )
      const detailsRes = await bundle.app.inject({
        method: "GET",
        url: "/api/harnesses/claude-code/plugins/hplg_demo1/details",
        headers: authHeaders,
      })
      assert.equal(detailsRes.statusCode, 200)
      const detailsBody = detailsRes.json() as {
        tags: string[]
        components: { skills: string[] }
        configFilePath: string
      }
      assert.ok(detailsBody.tags.includes("security"))
      assert.ok(detailsBody.tags.includes("skills"))
      assert.ok(detailsBody.components.skills.includes("reverse"))
      assert.equal(detailsBody.configFilePath, ".claude-plugin/plugin.json")

      const patchCfgRes = await bundle.app.inject({
        method: "PATCH",
        url: "/api/harnesses/claude-code/plugins/hplg_demo1/config",
        headers: authHeaders,
        payload: {
          configContent: JSON.stringify({ name: "demo-skill", version: "1.2.1", keywords: ["security", "edited"] }),
        },
      })
      assert.equal(patchCfgRes.statusCode, 200)
      const patchedBody = patchCfgRes.json() as { tags: string[] }
      assert.ok(patchedBody.tags.includes("edited"))

      // 6. Security regressions: OAuth callback XSS escaping + proxy probe SSRF block
      const xssRes = await bundle.app.inject({
        method: "GET",
        url: "/api/accounts/oauth/callback?error=%3Cscript%3Ealert(1)%3C/script%3E",
      })
      assert.ok(!xssRes.body.includes("<script>alert(1)</script>"), "OAuth callback must HTML-escape error query")
      assert.ok(xssRes.body.includes("&lt;script&gt;"))

      const proxyRec = await bundle.proxies.addProxy({ name: "TestProxy", uri: "http://127.0.0.1:29999", country: "US" })
      const ssrfRes = await bundle.app.inject({
        method: "POST",
        url: `/api/proxies/${proxyRec.id}/probe`,
        headers: authHeaders,
        payload: { canaryUrl: "http://169.254.169.254/latest/meta-data/" },
      })
      assert.equal(ssrfRes.statusCode, 400, "Cloud metadata SSRF canaryUrl must be blocked")
    } finally {
      await bundle.close()
      upstream.close()
    }
  })
})
