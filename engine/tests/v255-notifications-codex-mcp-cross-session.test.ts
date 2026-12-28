import assert from "node:assert/strict"
import { mkdtempSync, rmSync } from "node:fs"
import { tmpdir } from "node:os"
import { join } from "node:path"
import { after, describe, it } from "node:test"
import { trimToolResultCacheStable } from "../src/agent/context.js"
import { extractStreamingToolPreview } from "../src/agent/runner.js"
import { posixQuote, remotePathExpr } from "../src/agent/ssh-file-ops.js"
import { normalizeSshConfig } from "../src/agent/terminal-manager.js"
import { PC_BRIDGE_TOOLS, SANDBOX_TOOLS, TERMINAL_TOOLS } from "../src/agent/tools.js"
import { parsePluginFiles } from "../src/plugins/parser.js"
import { buildGeminiBody } from "../src/providers/adapters.js"
import type { EngineEnv } from "../src/config/env.js"
import { createEngineServer } from "../src/index.js"
import type { CanonicalChatRequest, CanonicalChatResponse, CanonicalStreamChunk } from "../src/providers/types.js"

function makeEnv(baseDir: string): EngineEnv {
  return {
    host: "127.0.0.1",
    port: 0,
    publicUrl: "http://127.0.0.1:0",
    dataDir: join(baseDir, "data"),
    sandboxRoot: join(baseDir, "workspaces"),
    webDistDir: join(baseDir, "no-web-dist"),
    adminApiKey: "test-v255-admin-key",
    encryptionSecret: "test-v255-secret",
    databaseUrl: "",
    singboxBin: "sing-box",
    xrayBin: "xray",
    singboxBasePort: 25200,
    defaultDohServers: ["https://1.1.1.1/dns-query"],
    forceIpv4: true,
    localDeploy: true,
    maxBodyMb: 10,
    logLevel: "silent",
    googleOAuthClientId: "",
    googleOAuthClientSecret: "",
  }
}

describe("v2.55: Notification Prefs, Codex Namespace MCP Tools, Search Limit Clamp & Cross-Session Tools", () => {
  const tmpRoots: string[] = []
  after(() => {
    for (const d of tmpRoots) {
      rmSync(d, { recursive: true, force: true })
    }
  })

  it("1. End-to-end: notificationPrefs persistence, search limit clamp, Codex namespace tools in /v1/responses, and cross-session tools (no delete)", async () => {
    const tmp = mkdtempSync(join(tmpdir(), "lg-v255-"))
    tmpRoots.push(tmp)
    const env = makeEnv(tmp)
    const bundle = await createEngineServer(env)
    const headers = { Authorization: `Bearer ${env.adminApiKey}` }

    try {
      // --- A. User notification preferences persistence ---
      const patchPrefRes = await bundle.app.inject({
        method: "PATCH",
        url: "/api/user/preferences",
        headers,
        payload: {
          desktopNotifications: true,
          notificationPrefs: {
            inAppToasts: true,
            osNotifications: true,
            osOnlyWhenUnfocused: false,
            quietMode: true,
            quotaLowThresholdPct: 15,
            quotaDeltaPct: 5,
            balanceLowThresholdUsd: 12.5,
            events: {
              accountQuotaRestored: true,
              accountQuotaLow: true,
              sessionSubagent: true,
              routesUpdated: false,
            },
          },
        },
      })
      assert.equal(patchPrefRes.statusCode, 200)
      const getPrefRes = await bundle.app.inject({ method: "GET", url: "/api/user/preferences", headers })
      assert.equal(getPrefRes.statusCode, 200)
      const prefJson = getPrefRes.json() as {
        preferences: { notificationPrefs?: Record<string, unknown> }
        effective: { notificationPrefs?: Record<string, unknown> }
      }
      assert.equal(prefJson.preferences.notificationPrefs?.quotaLowThresholdPct, 15)
      assert.equal(prefJson.preferences.notificationPrefs?.quietMode, true)
      assert.equal(prefJson.preferences.notificationPrefs?.balanceLowThresholdUsd, 12.5)
      assert.equal(
        (prefJson.preferences.notificationPrefs?.events as Record<string, boolean>)?.sessionSubagent,
        true
      )

      // --- B. Global search strictly respects limit across title + message matches ---
      const createdSessions: Array<{ id: string; title: string }> = []
      for (let i = 1; i <= 5; i++) {
        const sRes = await bundle.app.inject({
          method: "POST",
          url: "/api/sessions",
          headers,
          payload: { title: `Alpha Topic ${i}`, model: "auto" },
        })
        assert.equal(sRes.statusCode, 200)
        const s = (sRes.json() as { session: { id: string; title: string } }).session
        createdSessions.push(s)
        await bundle.sessions.appendMessage({
          sessionId: s.id,
          role: "user",
          content: `Alpha prompt number ${i}`,
        })
        await bundle.sessions.appendMessage({
          sessionId: s.id,
          role: "assistant",
          content: `Alpha answer number ${i}`,
        })
      }

      const searchLimitRes = await bundle.app.inject({
        method: "GET",
        url: "/api/sessions/search?q=Alpha&limit=3",
        headers,
      })
      assert.equal(searchLimitRes.statusCode, 200)
      const searchData = searchLimitRes.json() as { results: unknown[]; total: number }
      assert.equal(searchData.results.length, 3)
      assert.equal(searchData.total, 3)

      // --- C. Cross-session tools exposed via /v1/mcp (and NO delete tool!) ---
      const sourceSession = createdSessions[0]
      const targetSession = createdSessions[1]
      const mcpListRes = await bundle.app.inject({
        method: "POST",
        url: "/v1/mcp",
        headers: {
          ...headers,
          "X-Lessgravity-Session-Id": sourceSession.id,
        },
        payload: { jsonrpc: "2.0", id: 1, method: "tools/list", params: {} },
      })
      assert.equal(mcpListRes.statusCode, 200)
      const mcpTools = (
        mcpListRes.json() as { result: { tools: Array<{ name: string }> } }
      ).result.tools.map((t) => t.name)
      assert.ok(mcpTools.includes("sessions_list"))
      assert.ok(mcpTools.includes("sessions_read"))
      assert.ok(mcpTools.includes("sessions_create"))
      assert.ok(mcpTools.includes("sessions_send_message"))
      assert.ok(!mcpTools.some((n) => /sessions_delete|delete_session/i.test(n)))

      // C1. sessions_list via MCP
      const listCallRes = await bundle.app.inject({
        method: "POST",
        url: "/v1/mcp",
        headers: { ...headers, "X-Lessgravity-Session-Id": sourceSession.id },
        payload: {
          jsonrpc: "2.0",
          id: 2,
          method: "tools/call",
          params: { name: "sessions_list", arguments: { query: "Alpha Topic", limit: 10 } },
        },
      })
      assert.equal(listCallRes.statusCode, 200)
      const listPayload = JSON.parse(
        (listCallRes.json() as { result: { content: Array<{ text: string }> } }).result.content[0].text
      ) as { ok: boolean; sessions: Array<{ id: string; title: string; isCurrent: boolean }> }
      assert.equal(listPayload.ok, true)
      assert.equal(listPayload.sessions.length, 5)
      assert.equal(listPayload.sessions.find((s) => s.id === sourceSession.id)?.isCurrent, true)

      // C2. sessions_read by title (not only ID!)
      const readCallRes = await bundle.app.inject({
        method: "POST",
        url: "/v1/mcp",
        headers: { ...headers, "X-Lessgravity-Session-Id": sourceSession.id },
        payload: {
          jsonrpc: "2.0",
          id: 3,
          method: "tools/call",
          params: { name: "sessions_read", arguments: { session_id: "Alpha Topic 2", limit: 10 } },
        },
      })
      assert.equal(readCallRes.statusCode, 200)
      const readPayload = JSON.parse(
        (readCallRes.json() as { result: { content: Array<{ text: string }> } }).result.content[0].text
      ) as { ok: boolean; session: { id: string }; messages: Array<{ role: string; content: string }> }
      assert.equal(readPayload.ok, true)
      assert.equal(readPayload.session.id, targetSession.id)
      assert.ok(readPayload.messages.some((m) => m.content.includes("Alpha answer number 2")))

      // C3. sessions_create (without auto-run)
      const createCallRes = await bundle.app.inject({
        method: "POST",
        url: "/v1/mcp",
        headers: { ...headers, "X-Lessgravity-Session-Id": sourceSession.id },
        payload: {
          jsonrpc: "2.0",
          id: 4,
          method: "tools/call",
          params: { name: "sessions_create", arguments: { title: "Child Helper Chat" } },
        },
      })
      assert.equal(createCallRes.statusCode, 200)
      const createPayload = JSON.parse(
        (createCallRes.json() as { result: { content: Array<{ text: string }> } }).result.content[0].text
      ) as { ok: boolean; session: { id: string; title: string } }
      assert.equal(createPayload.ok, true)
      assert.equal(createPayload.session.title, "Child Helper Chat")

      // C4. Self-send must be rejected cleanly
      const selfSendRes = await bundle.app.inject({
        method: "POST",
        url: "/v1/mcp",
        headers: { ...headers, "X-Lessgravity-Session-Id": sourceSession.id },
        payload: {
          jsonrpc: "2.0",
          id: 5,
          method: "tools/call",
          params: {
            name: "sessions_send_message",
            arguments: { session_id: sourceSession.id, message: "Ping self" },
          },
        },
      })
      assert.equal(selfSendRes.statusCode, 200)
      const selfSendPayload = JSON.parse(
        (selfSendRes.json() as { result: { content: Array<{ text: string }> } }).result.content[0].text
      ) as { ok: boolean; error?: string }
      assert.equal(selfSendPayload.ok, false)
      assert.match(String(selfSendPayload.error), /current session/i)

      // --- D. OpenAI Responses API (/v1/responses) Codex CLI 0.179+ `type: "namespace"` MCP tools ---
      let capturedReq: CanonicalChatRequest | null = null
      const origDispatch = bundle.router.dispatchChat.bind(bundle.router)
      const origStream = bundle.router.dispatchChatStream.bind(bundle.router)
      ;(bundle.router as unknown as { dispatchChat: typeof origDispatch }).dispatchChat = async (
        _auth,
        req
      ): Promise<CanonicalChatResponse> => {
        capturedReq = req
        return {
          id: "resp_mock",
          model: req.model,
          provider: "openai",
          accountId: "acc_mock",
          content: "",
          toolCalls: [
            {
              id: "call_ns_1",
              name: "mcp__lessgravity__pc_read_file",
              arguments: JSON.stringify({ path: "/Users/test/PopovDP.pptx" }),
            },
          ],
          finishReason: "tool_calls",
          usage: { inputTokens: 10, outputTokens: 12, cachedTokens: 0 },
          latencyMs: 5,
        }
      }
      ;(bundle.router as unknown as { dispatchChatStream: typeof origStream }).dispatchChatStream = async function* (
        _auth,
        req
      ): AsyncGenerator<CanonicalStreamChunk> {
        capturedReq = req
        yield {
          type: "tool_call_delta",
          index: 0,
          id: "call_ns_stream_1",
          name: "mcp__lessgravity__pc_read_file",
          argumentsDelta: JSON.stringify({ path: "/Users/test/PopovDP.pptx" }),
        }
        yield { type: "usage", usage: { inputTokens: 10, outputTokens: 12, cachedTokens: 0 } }
        yield { type: "done", finishReason: "tool_calls" }
      }

      const codexToolsPayload = [
        {
          type: "function",
          name: "exec_command",
          description: "Run command",
          parameters: { type: "object", properties: { cmd: { type: "string" } } },
        },
        {
          type: "namespace",
          name: "mcp__lessgravity",
          description: "Lessgravity MCP tools",
          tools: [
            {
              type: "function",
              name: "pc_read_file",
              description: "Read file on user PC",
              parameters: {
                type: "object",
                properties: { path: { type: "string" } },
                required: ["path"],
              },
            },
          ],
        },
      ]

      // D1. Non-streaming /v1/responses
      const respNonStream = await bundle.app.inject({
        method: "POST",
        url: "/v1/responses",
        headers,
        payload: {
          model: "gemini-4-neon",
          stream: false,
          tools: codexToolsPayload,
          input: [
            { type: "message", role: "user", content: [{ type: "input_text", text: "Read PopovDP.pptx" }] },
            {
              type: "function_call",
              call_id: "call_prev_1",
              name: "pc_read_file",
              namespace: "mcp__lessgravity",
              arguments: JSON.stringify({ path: "/tmp/old" }),
            },
            {
              type: "function_call_output",
              call_id: "call_prev_1",
              output: "prev_ok",
            },
          ],
        },
      })
      assert.equal(respNonStream.statusCode, 200)
      assert.ok(capturedReq)
      // Verify namespace tool was flattened and exposed to the downstream LLM!
      const exposedNames = (capturedReq!.tools || []).map((t) => t.name)
      assert.ok(exposedNames.includes("exec_command"))
      assert.ok(exposedNames.includes("mcp__lessgravity__pc_read_file"))
      // Verify prior function_call with namespace in input was qualified to match the tool definition!
      const prevCallMsg = capturedReq!.messages.find((m) => m.role === "assistant" && m.toolCalls?.length)
      assert.equal(prevCallMsg?.toolCalls?.[0]?.name, "mcp__lessgravity__pc_read_file")
      // Verify outgoing Responses API function_call restores `{ name: "pc_read_file", namespace: "mcp__lessgravity" }`!
      const respJson = respNonStream.json() as {
        output: Array<{ type: string; name?: string; namespace?: string; call_id?: string }>
      }
      const fcOut = respJson.output.find((i) => i.type === "function_call")
      assert.equal(fcOut?.name, "pc_read_file")
      assert.equal(fcOut?.namespace, "mcp__lessgravity")

      // D2. Streaming SSE /v1/responses
      const respStream = await bundle.app.inject({
        method: "POST",
        url: "/v1/responses",
        headers,
        payload: {
          model: "gemini-4-neon",
          stream: true,
          tools: codexToolsPayload,
          input: [{ type: "message", role: "user", content: [{ type: "input_text", text: "Read again" }] }],
        },
      })
      assert.equal(respStream.statusCode, 200)
      assert.ok(respStream.body.includes(`"namespace":"mcp__lessgravity"`))
      assert.ok(respStream.body.includes(`"name":"pc_read_file"`))

      // --- E. Queue item paused/editing guard + import filter for hidden AI-app dirs (.zcode/plans) ---
      const qSessRes = await bundle.app.inject({
        method: "POST",
        url: "/api/sessions",
        headers,
        payload: { title: "Queue Pause Guard", model: "auto" },
      })
      assert.equal(qSessRes.statusCode, 200)
      const qSess = (qSessRes.json() as { session: { id: string } }).session
      const qEnq = await bundle.app.inject({
        method: "POST",
        url: `/api/sessions/${qSess.id}/messages`,
        headers,
        payload: { content: "Draft follow-up", queue: true },
      })
      assert.equal(qEnq.statusCode, 200)
      const qItem = (qEnq.json() as { queuedMessage: { id: string } }).queuedMessage
      assert.ok(qItem?.id)

      // Hold item out of queue while editing
      const qPauseRes = await bundle.app.inject({
        method: "PATCH",
        url: `/api/sessions/${qSess.id}/queue/${qItem.id}`,
        headers,
        payload: { paused: true },
      })
      assert.equal(qPauseRes.statusCode, 200)
      assert.equal((qPauseRes.json() as { item: { paused?: boolean } }).item.paused, true)

      // Attempting run-next while paused MUST be rejected cleanly (409)
      const qRunBlocked = await bundle.app.inject({
        method: "POST",
        url: `/api/sessions/${qSess.id}/queue/run-next`,
        headers,
        payload: { itemId: qItem.id },
      })
      assert.equal(qRunBlocked.statusCode, 409)

      // Saving edited content with paused=false restores it to active queue
      const qSaveRes = await bundle.app.inject({
        method: "PATCH",
        url: `/api/sessions/${qSess.id}/queue/${qItem.id}`,
        headers,
        payload: { content: "Finished follow-up", paused: false },
      })
      assert.equal(qSaveRes.statusCode, 200)
      const savedItem = (qSaveRes.json() as { item: { content: string; paused?: boolean } }).item
      assert.equal(savedItem.content, "Finished follow-up")
      assert.equal(savedItem.paused, undefined)

      // Import filter must drop hidden AI-app dirs (.zcode/plans/plan-other.md) while keeping real files
      const impRes = await bundle.app.inject({
        method: "POST",
        url: "/api/import/sessions",
        headers,
        payload: {
          items: [
            {
              externalKey: "zcode:sess_import_filter_test",
              sourceApp: "ZCode",
              title: "Import Filter Check",
              importedFiles: [
                { path: ".zcode/plans/plan-sess_other.md", encoding: "utf8", data: "RoboPostBot secret" },
                { path: ".video_agent/tmp.txt", encoding: "utf8", data: "junk" },
                { path: "notes.md", encoding: "utf8", data: "real project note" },
              ],
              messages: [{ role: "user", content: "Check notes.md" }],
            },
          ],
        },
      })
      assert.equal(impRes.statusCode, 200)
      const impBody = impRes.json() as { sessionIds: string[]; importedFiles: number }
      const impId = impBody.sessionIds?.[0]
      assert.ok(impId)
      assert.equal(impBody.importedFiles, 1)
      const impFilesRes = await bundle.app.inject({
        method: "GET",
        url: `/api/sessions/${impId}/files`,
        headers,
      })
      assert.equal(impFilesRes.statusCode, 200)
      const impPaths = (impFilesRes.json() as { files: Array<{ path: string }> }).files.map((f) => f.path)
      assert.ok(impPaths.includes("notes.md"))
      assert.ok(!impPaths.some((p) => p.includes(".zcode") || p.includes(".video_agent")))

      // Shared project sandbox + shared persistent terminals across sessions in the same project
      const projRes = await bundle.app.inject({
        method: "POST",
        url: "/api/projects",
        headers,
        payload: { name: "Shared Sandbox Proj" },
      })
      assert.equal(projRes.statusCode, 200)
      const sharedProj = (projRes.json() as { project: { id: string } }).project
      const psA = (
        (
          await bundle.app.inject({
            method: "POST",
            url: "/api/sessions",
            headers,
            payload: { title: "Proj Sess A", projectId: sharedProj.id },
          })
        ).json() as { session: { id: string; sandboxPath: string } }
      ).session
      const psB = (
        (
          await bundle.app.inject({
            method: "POST",
            url: "/api/sessions",
            headers,
            payload: { title: "Proj Sess B", projectId: sharedProj.id },
          })
        ).json() as { session: { id: string; sandboxPath: string } }
      ).session
      assert.equal(psA.sandboxPath, psB.sandboxPath)

      const openTermRes = await bundle.app.inject({
        method: "POST",
        url: `/api/sessions/${psA.id}/terminals`,
        headers,
        payload: { target: "sandbox", name: "proj-shared" },
      })
      assert.equal(openTermRes.statusCode, 200)
      const sharedTerm = (openTermRes.json() as { terminal: { id: string; projectId?: string } }).terminal
      assert.equal(sharedTerm.projectId, sharedProj.id)

      // Session B immediately sees & can execute commands in the shared terminal opened by Session A
      const listTermB = await bundle.app.inject({
        method: "GET",
        url: `/api/sessions/${psB.id}/terminals`,
        headers,
      })
      assert.equal(listTermB.statusCode, 200)
      const termsB = (listTermB.json() as { terminals: Array<{ id: string }> }).terminals
      assert.ok(termsB.some((t) => t.id === sharedTerm.id))

      const execTermB = await bundle.app.inject({
        method: "POST",
        url: `/api/sessions/${psB.id}/terminals/${sharedTerm.id}/exec`,
        headers,
        payload: { command: "echo shared_ok > shared.txt && cat shared.txt" },
      })
      assert.equal(execTermB.statusCode, 200)
      assert.ok((execTermB.json() as { output: string }).output.includes("shared_ok"))

      // Deleting Session A must NOT kill the shared terminal while Session B still exists!
      const delA = await bundle.app.inject({
        method: "DELETE",
        url: `/api/sessions/${psA.id}`,
        headers,
      })
      assert.equal(delA.statusCode, 200)
      const listTermBAfterDel = await bundle.app.inject({
        method: "GET",
        url: `/api/sessions/${psB.id}/terminals`,
        headers,
      })
      const termsBAfterDel = (listTermBAfterDel.json() as { terminals: Array<{ id: string; status: string }> }).terminals
      assert.ok(termsBAfterDel.some((t) => t.id === sharedTerm.id && t.status !== "closed"))

      // 8. Persistent SSH terminal config normalization & security validation
      const parsed1 = normalizeSshConfig({ host: "ssh://root@10.0.0.5:2222/" })
      assert.equal(parsed1.user, "root")
      assert.equal(parsed1.host, "10.0.0.5")
      assert.equal(parsed1.port, 2222)
      assert.equal(parsed1.displayTarget, "root@10.0.0.5:2222")

      const parsed2 = normalizeSshConfig({ host: "prod-vps", via: "pc", identityFile: "~/.ssh/id_ed25519" })
      assert.equal(parsed2.host, "prod-vps")
      assert.equal(parsed2.port, undefined)
      assert.equal(parsed2.via, "pc")
      assert.equal(parsed2.displayTarget, "prod-vps")

      const parsedIpv6 = normalizeSshConfig({ host: "ubuntu@[::1]:2200" })
      assert.equal(parsedIpv6.user, "ubuntu")
      assert.equal(parsedIpv6.host, "::1")
      assert.equal(parsedIpv6.port, 2200)

      assert.throws(() => normalizeSshConfig({ host: "-oProxyCommand=evil" }), /Invalid SSH host/)
      assert.throws(() => normalizeSshConfig({ host: "host;rm -rf /" }), /Invalid SSH host/)
      assert.throws(() => normalizeSshConfig({ host: "example.com", port: 99999 }), /Invalid SSH port/)
      assert.throws(() => normalizeSshConfig({ host: "example.com", user: "-bad" }), /Invalid SSH username/)

      const missingSshHost = await bundle.app.inject({
        method: "POST",
        url: `/api/sessions/${psB.id}/terminals`,
        headers,
        payload: { target: "ssh" },
      })
      assert.equal(missingSshHost.statusCode, 400)

      const badSshHost = await bundle.app.inject({
        method: "POST",
        url: `/api/sessions/${psB.id}/terminals`,
        headers,
        payload: { target: "ssh", ssh: { host: "-oProxyCommand=id", via: "server" } },
      })
      assert.equal(badSshHost.statusCode, 400)

      // 9. Streaming partial tool_call preview extraction (path + line count + byte size before JSON closes)
      const partialPatchJson =
        '{"path":"lessgravity/src/components/WorkspaceView.tsx","edits":[{"old_text":"a\\nb","new_text":"a\\nb\\nc\\nd\\ne'
      const preview = extractStreamingToolPreview(partialPatchJson)
      assert.equal(preview.targetPreview, "lessgravity/src/components/WorkspaceView.tsx")
      assert.equal(preview.previewArgs.path, "lessgravity/src/components/WorkspaceView.tsx")
      assert.equal(preview.lineCount, 5)
      assert.equal(preview.argsChars, partialPatchJson.length)

      // 10. Unified SSH file ops helpers & ssh_terminal_id injection across existing file/git tools
      assert.equal(posixQuote("it's a test"), "'it'\\''s a test'")
      assert.equal(remotePathExpr("~/my dir/file.txt"), '"$HOME/"\'my dir/file.txt\'')
      assert.equal(remotePathExpr("~"), '"$HOME"')
      assert.equal(remotePathExpr("/etc/nginx/nginx.conf"), "'/etc/nginx/nginx.conf'")

      const sbRead = SANDBOX_TOOLS.find((t) => t.name === "sandbox_read_file")
      const sbEdit = SANDBOX_TOOLS.find((t) => t.name === "sandbox_edit_file")
      const sbGit = SANDBOX_TOOLS.find((t) => t.name === "sandbox_git_status")
      const pcRead = PC_BRIDGE_TOOLS.find((t) => t.name === "pc_read_file")
      const pcPatch = PC_BRIDGE_TOOLS.find((t) => t.name === "pc_apply_patch")
      const sshTransfer = TERMINAL_TOOLS.find((t) => t.name === "terminal_ssh_transfer")
      const termOpen = TERMINAL_TOOLS.find((t) => t.name === "terminal_open")
      const termExec = TERMINAL_TOOLS.find((t) => t.name === "terminal_exec")
      assert.ok((sbRead?.parameters?.properties as Record<string, unknown>)?.ssh_terminal_id)
      assert.ok((sbEdit?.parameters?.properties as Record<string, unknown>)?.ssh_terminal_id)
      assert.ok((sbGit?.parameters?.properties as Record<string, unknown>)?.ssh_terminal_id)
      assert.ok((pcRead?.parameters?.properties as Record<string, unknown>)?.ssh_terminal_id)
      assert.ok((pcPatch?.parameters?.properties as Record<string, unknown>)?.ssh_terminal_id)
      assert.ok((termOpen?.parameters?.properties as Record<string, unknown>)?.ssh_private_key)
      assert.ok((termExec?.parameters?.properties as Record<string, unknown>)?.ssh_private_key)
      assert.ok(sshTransfer)

      // Direct server SSH route works without PC Bridge (explicit via="pc" fails cleanly with actionable hint when PC is offline)
      const pcOfflineSsh = await bundle.app.inject({
        method: "POST",
        url: `/api/sessions/${psB.id}/terminals`,
        headers,
        payload: { target: "ssh", ssh: { host: "127.0.0.1", port: 22, via: "pc" } },
      })
      assert.equal(pcOfflineSsh.statusCode, 400)
      assert.match((pcOfflineSsh.json() as { error?: { message?: string } }).error?.message || "", /ssh_via='server'|PC Bridge/i)

      // 11. Native multimodal audio/video for Gemini (inlineData) + media preservation in context trimming + PC MCP target
      const fakeMp4 = Buffer.from("ftypisom-fake-mp4-bytes").toString("base64")
      const fakeMp3 = Buffer.from("ID3-fake-mp3-bytes").toString("base64")
      const bigMediaToolJson = JSON.stringify({
        ok: true,
        data: {
          path: "/Users/artem/Videos/clip01.mp4",
          mode: "media",
          content: "x".repeat(20_000),
          media: { mimeType: "video/mp4", dataUrl: `data:video/mp4;base64,${fakeMp4}` },
        },
      })
      const keptMedia = trimToolResultCacheStable(bigMediaToolJson, 4000, "trim", { preserveMedia: true })
      assert.ok(keptMedia.includes(fakeMp4))
      const strippedMedia = trimToolResultCacheStable(bigMediaToolJson, 4000, "trim", { preserveMedia: false })
      assert.ok(!strippedMedia.includes(fakeMp4))
      assert.ok(strippedMedia.includes("_mediaAnalyzed"))

      const gemReq = buildGeminiBody({
        model: "gemini-4-neon",
        messages: [
          {
            role: "user",
            content: [
              { type: "text", text: "Listen to this techno track" },
              { type: "image_url", url: `data:audio/mpeg;base64,${fakeMp3}`, mimeType: "audio/mpeg", name: "track.mp3" },
            ],
          },
          {
            role: "assistant",
            content: "",
            toolCalls: [{ id: "call_vid1", name: "pc_read_file", arguments: '{"path":"/tmp/clip.mp4"}' }],
          },
          {
            role: "tool",
            toolCallId: "call_vid1",
            toolName: "pc_read_file",
            content: keptMedia,
          },
        ],
      }) as { contents: Array<{ role: string; parts: Array<Record<string, unknown>> }> }
      const gemPartsJson = JSON.stringify(gemReq.contents)
      assert.ok(gemPartsJson.includes('"mimeType":"audio/mpeg"'))
      assert.ok(gemPartsJson.includes('"mimeType":"video/mp4"'))

      const parsedPcPlugin = parsePluginFiles({
        "lessgravity-plugin.json": JSON.stringify({ name: "DaVinci Resolve Studio", slug: "davinci-resolve-studio", version: "1.0.0" }),
        ".mcp.json": JSON.stringify({
          mcpServers: {
            davinci_resolve: {
              target: "pc",
              command: "/Applications/DaVinci Resolve/DaVinci Resolve.app/Contents/Applications/ResolveMCP",
            },
          },
        }),
      })
      assert.equal(parsedPcPlugin.mcpServers.length, 1)
      assert.equal(parsedPcPlugin.mcpServers[0].target, "pc")

      // 12. Standalone MCP server manager CRUD + JSON import + encrypted secret masking
      const createMcp = await bundle.app.inject({
        method: "POST",
        url: "/api/mcp-servers",
        headers,
        payload: {
          name: "davinci_resolve",
          label: "DaVinci Resolve Studio",
          transport: "stdio",
          target: "pc",
          command: "/Applications/DaVinci Resolve/DaVinci Resolve.app/Contents/Applications/ResolveMCP",
          env: { SECRET_TOKEN: "super-secret-value" },
          isShared: true,
        },
      })
      assert.equal(createMcp.statusCode, 200)
      const createdMcp = (createMcp.json() as { server: { id: string; name: string; target: string; envKeys: string[] } }).server
      assert.equal(createdMcp.name, "davinci_resolve")
      assert.equal(createdMcp.target, "pc")
      assert.deepEqual(createdMcp.envKeys, ["SECRET_TOKEN"])
      assert.ok(!JSON.stringify(createMcp.json()).includes("super-secret-value"))

      const importJsonRes = await bundle.app.inject({
        method: "POST",
        url: "/api/mcp-servers/import-json",
        headers,
        payload: {
          target: "server",
          json: JSON.stringify({
            mcpServers: {
              github_mcp: { command: "npx", args: ["-y", "@modelcontextprotocol/server-github"], env: { GITHUB_TOKEN: "ghp_123" } },
              remote_docs: { url: "https://mcp.example.com/mcp", headers: { Authorization: "Bearer tok" } },
            },
          }),
        },
      })
      assert.equal(importJsonRes.statusCode, 200)
      assert.equal((importJsonRes.json() as { importedCount: number }).importedCount, 2)

      const listMcp = await bundle.app.inject({
        method: "GET",
        url: "/api/mcp-servers",
        headers,
      })
      assert.equal(listMcp.statusCode, 200)
      assert.equal((listMcp.json() as { servers: unknown[] }).servers.length, 3)

      const patchMcp = await bundle.app.inject({
        method: "PATCH",
        url: `/api/mcp-servers/${createdMcp.id}`,
        headers,
        payload: { enabled: false },
      })
      assert.equal(patchMcp.statusCode, 200)
      assert.equal((patchMcp.json() as { server: { enabled: boolean } }).server.enabled, false)

      const delMcp = await bundle.app.inject({
        method: "DELETE",
        url: `/api/mcp-servers/${createdMcp.id}`,
        headers,
      })
      assert.equal(delMcp.statusCode, 200)
    } finally {
      await bundle.close()
    }
  })
})
