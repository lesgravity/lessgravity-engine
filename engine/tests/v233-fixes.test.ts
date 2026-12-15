import assert from "node:assert/strict"
import { mkdtempSync, rmSync } from "node:fs"
import http from "node:http"
import { tmpdir } from "node:os"
import { join } from "node:path"
import { describe, it } from "node:test"
import { PcBridgeHub } from "../src/agent/pc-bridge.js"
import { EngineDatabase } from "../src/db/database.js"
import { EventBus } from "../src/events/bus.js"
import { parseHarnessJsonLine } from "../src/harnesses/adapter.js"
import { buildUpstreamRequest, formatFriendlyFailureMessage, parseUpstreamError } from "../src/providers/adapters.js"
import { pricingRegistry, resolveEffectiveContextWindow } from "../src/providers/pricing.js"
import { createEngineServer } from "../src/index.js"

describe("v2.33 reliability, fallback, context-window, and harness status fixes", () => {
  it("1. TOS_VIOLATION on account #1 continues fallback to healthy account #2 and succeeds", async () => {
    const tmp = mkdtempSync(join(tmpdir(), "lg-v233-tos-"))
    let server: http.Server | null = null
    let bundle: Awaited<ReturnType<typeof createEngineServer>> | null = null
    let bannedHits = 0
    let healthyHits = 0
    try {
      server = http.createServer((req, res) => {
        const auth = String(req.headers.authorization || "")
        if (auth.includes("key-banned")) {
          bannedHits++
          res.writeHead(403, { "Content-Type": "application/json" })
          res.end(
            JSON.stringify({
              error: {
                code: 403,
                status: "PERMISSION_DENIED",
                message:
                  "This service has been disabled in this account for violation of Terms of Service. Please submit an appeal to continue using this product. TOS_VIOLATION",
              },
            })
          )
          return
        }
        if (auth.includes("key-healthy")) {
          healthyHits++
          res.writeHead(200, { "Content-Type": "application/json" })
          res.end(
            JSON.stringify({
              id: "cmpl_ok",
              object: "chat.completion",
              model: "fallback-test-model",
              choices: [
                {
                  index: 0,
                  message: { role: "assistant", content: "Fallback succeeded cleanly!" },
                  finish_reason: "stop",
                },
              ],
              usage: { prompt_tokens: 12, completion_tokens: 6, total_tokens: 18 },
            })
          )
          return
        }
        res.writeHead(404)
        res.end("{}")
      })
      await new Promise<void>((resolve) => server!.listen(0, "127.0.0.1", () => resolve()))
      const addr = server.address() as { port: number }
      const baseUrl = `http://127.0.0.1:${addr.port}/v1`

      const dataDir = join(tmp, "engine")
      bundle = await createEngineServer({
        host: "127.0.0.1",
        port: 0,
        dataDir,
        sandboxRoot: join(dataDir, "workspaces"),
        adminApiKey: "lg-v233-test-key",
        encryptionSecret: "v233-test-secret-0123456789abcdef",
        logLevel: "silent",
        webDistDir: join(dataDir, "no-web-dist"),
      })

      const accBanned = await bundle.accounts.createAccount({
        ownerUserId: null,
        isShared: true,
        provider: "custom_openai",
        authType: "api_key",
        label: "Banned Account",
        priority: 90,
        proxyMode: "direct",
        credentials: { apiKey: "key-banned", baseUrl },
        models: ["fallback-test-model"],
      })
      await bundle.accounts.createAccount({
        ownerUserId: null,
        isShared: true,
        provider: "custom_openai",
        authType: "api_key",
        label: "Healthy Backup",
        priority: 10,
        proxyMode: "direct",
        credentials: { apiKey: "key-healthy", baseUrl },
        models: ["fallback-test-model"],
      })

      const res = await bundle.app.inject({
        method: "POST",
        url: "/v1/chat/completions",
        headers: {
          Authorization: "Bearer lg-v233-test-key",
          "Content-Type": "application/json",
        },
        payload: {
          model: "fallback-test-model",
          messages: [{ role: "user", content: "hello" }],
          stream: false,
        },
      })

      assert.equal(res.statusCode, 200, `Expected 200 after fallback, got ${res.statusCode}: ${res.body}`)
      const body = res.json() as { choices: Array<{ message: { content: string } }> }
      assert.equal(body.choices[0]?.message?.content, "Fallback succeeded cleanly!")
      assert.equal(bannedHits, 1, "Banned account should be tried once and not retried")
      assert.equal(healthyHits, 1, "Router must rotate to healthy backup after TOS_VIOLATION")
      const afterBanned = await bundle.accounts.getById(accBanned.id)
      assert.equal(afterBanned?.healthStatus, "forbidden_403", "Banned account should be locked for 24h")
    } finally {
      if (bundle) await bundle.close()
      server?.close()
      rmSync(tmp, { recursive: true, force: true })
    }
  })

  it("2. formatFriendlyFailureMessage enumerates every tried account when all accounts fail (mixed TOS + 429 + 401)", () => {
    const msg = formatFriendlyFailureMessage("gemini-4-neon", [
      {
        accountLabel: "Google Pro or Ultra",
        provider: "antigravity",
        resolvedModel: "gemini-4-neon-high",
        parsed: parseUpstreamError(
          new Error("This service has been disabled in this account for violation of Terms of Service TOS_VIOLATION")
        ),
      },
      {
        accountLabel: "gogpuls",
        provider: "antigravity",
        resolvedModel: "gemini-4-neon-high",
        parsed: {
          kind: "rate_limit_429",
          statusCode: 429,
          isModelSpecific: true,
          isTransientCapacity: true,
          shortReason: "Серверы модели временно перегружены (capacity 429)",
          rawSummary: "MODEL_CAPACITY_EXHAUSTED",
        },
      },
      {
        accountLabel: "deepseekapi",
        provider: "antigravity",
        resolvedModel: "gemini-4-neon-high",
        parsed: {
          kind: "auth_401",
          statusCode: 401,
          isModelSpecific: false,
          shortReason: "Ошибка авторизации (401)",
          rawSummary: "unauthorized",
        },
      },
    ])

    assert.match(msg, /проверено 3/i)
    assert.match(msg, /• Google Pro or Ultra \(antigravity, gemini-4-neon-high\):/)
    assert.match(msg, /• gogpuls \(antigravity, gemini-4-neon-high\):/)
    assert.match(msg, /• deepseekapi \(antigravity, gemini-4-neon-high\):/)
  })

  it("3. buildUpstreamRequest sanitizes malformed/truncated tool call JSON so llama.cpp never crashes with HTTP 500", () => {
    const built = buildUpstreamRequest(
      {
        id: "acc_local",
        ownerUserId: null,
        isShared: true,
        provider: "custom_openai",
        authType: "api_key",
        label: "llama.cpp (:8044)",
        email: "",
        tier: "free",
        credentials: { apiKey: "local", baseUrl: "http://127.0.0.1:8044/v1" },
        proxyMode: "direct",
        proxyId: null,
        models: ["Qwen4-35B"],
        quota: { overallRemainingPct: 100 },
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
      },
      {
        model: "Qwen4-35B",
        messages: [
          { role: "user", content: "Write giga_client.py" },
          {
            role: "assistant",
            content: "",
            toolCalls: [
              {
                id: "call_broken_1",
                name: "sandbox_write_file",
                arguments: '{"path":"giga_client.py","content":"unterminated string...',
              },
            ],
          },
          {
            role: "tool",
            toolCallId: "call_broken_1",
            toolName: "sandbox_write_file",
            content: '{"ok":false,"error":"Invalid JSON arguments"}',
          },
        ],
        stream: false,
      },
      "Qwen4-35B"
    )

    const body = JSON.parse(built.body) as {
      messages: Array<{ role: string; tool_calls?: Array<{ function: { arguments: string } }> }>
    }
    const asst = body.messages.find((m) => m.role === "assistant")
    assert.ok(asst?.tool_calls?.[0]?.function.arguments, "tool call arguments must exist")
    const reparsed = JSON.parse(asst!.tool_calls![0].function.arguments) as Record<string, unknown>
    assert.ok(
      typeof reparsed._invalid_json_arguments === "string",
      "Malformed JSON arguments must be wrapped in valid JSON"
    )
  })

  it("4. Local llama.cpp n_ctx registers in pricingRegistry and resolves dynamically via resolveEffectiveContextWindow", () => {
    const modelId = "OpenUncensored/Qwen4-35B-A3B-Test-v233:IQ3_XS"
    pricingRegistry.registerAccountModelContextWindow("custom_openai", modelId, 32_768)
    assert.equal(resolveEffectiveContextWindow(modelId, "custom_openai"), 32_768)
    assert.equal(resolveEffectiveContextWindow(modelId), 32_768)
  })

  it("5. parseHarnessJsonLine cleanly maps Claude Code system status/hook/api_retry events without raw labels", () => {
    // status: null must be ignored (never emit "Claude Code: status")
    const idleStatus = parseHarnessJsonLine(
      "claude-code",
      JSON.stringify({ type: "system", subtype: "status", status: null })
    )
    assert.equal(idleStatus.length, 0)

    const compacting = parseHarnessJsonLine(
      "claude-code",
      JSON.stringify({ type: "system", subtype: "status", status: "compacting" })
    )
    assert.equal(compacting.length, 1)
    assert.equal(compacting[0].type, "stage")
    if (compacting[0].type === "stage") {
      assert.equal(compacting[0].phase, "compacting")
      assert.match(compacting[0].label, /Сжатие контекста/i)
    }

    const hookResp = parseHarnessJsonLine(
      "claude-code",
      JSON.stringify({ type: "system", subtype: "hook_response", output: "ok" })
    )
    assert.equal(hookResp.length, 0)

    const retry = parseHarnessJsonLine(
      "claude-code",
      JSON.stringify({
        type: "system",
        subtype: "api_retry",
        attempt: 1,
        max_retries: 10,
        error_status: 429,
        error: "rate_limit",
      })
    )
    assert.equal(retry.length, 1)
    if (retry[0].type === "stage") {
      assert.equal(retry[0].phase, "retrying")
      assert.match(retry[0].detail || "", /попытка 1\/10/i)
      assert.match(retry[0].detail || "", /перегружена/i)
      assert.match(retry[0].detail || "", /HTTP 429/i)
    }

    const codexReconnect = parseHarnessJsonLine(
      "codex",
      JSON.stringify({ type: "error", message: "Reconnecting... 1/5 (HTTP 429)" })
    )
    assert.equal(codexReconnect.length, 1)
    assert.equal(codexReconnect[0].type, "stage")
    if (codexReconnect[0].type === "stage") {
      assert.equal(codexReconnect[0].phase, "retrying")
      assert.match(codexReconnect[0].detail || "", /Reconnecting/i)
    }
  })

  it("6. PcBridgeHub.checkPcHarnesses caches results for 30s and clears on invalidateHarnessCache", async () => {
    const tmp = mkdtempSync(join(tmpdir(), "lg-v233-pc-cache-"))
    try {
      const db = await EngineDatabase.create({
        port: 0,
        host: "127.0.0.1",
        dataDir: tmp,
        sandboxRoot: join(tmp, "sb"),
        encryptionSecret: "v233-test-secret-0123456789abcdef",
        adminKey: "adm",
        logLevel: "error",
        corsOrigin: "*",
        databaseUrl: "",
        singboxBin: "sing-box",
        singboxPortStart: 24230,
        singboxPortEnd: 24250,
      })
      const bus = new EventBus()
      const hub = new PcBridgeHub(db, bus)

      let sendCount = 0
      const listeners: Record<string, Array<(...args: unknown[]) => void>> = {}
      const fakeSocket = {
        readyState: 1,
        on(ev: string, fn: (...args: unknown[]) => void) {
          ;(listeners[ev] ||= []).push(fn)
        },
        send(raw: string) {
          const msg = JSON.parse(raw) as { type: string; requestId?: string }
          if (msg.type === "harness_check" && msg.requestId) {
            sendCount++
            const reply = JSON.stringify({
              type: "tool_result",
              requestId: msg.requestId,
              ok: true,
              data: {
                harnesses: {
                  "claude-code": { installed: true, version: "2.1.0", command: "/opt/homebrew/bin/claude" },
                },
              },
            })
            queueMicrotask(() => {
              for (const fn of listeners.message || []) fn(Buffer.from(reply))
            })
          }
        },
      }

      hub.registerConnection("usr_cache", fakeSocket as never)
      const registerPayload = JSON.stringify({
        type: "register",
        clientId: "pc_test_1",
        hostname: "TestMac",
        platform: "darwin",
        arch: "arm64",
        capabilities: ["harness_exec"],
      })
      for (const fn of listeners.message || []) fn(Buffer.from(registerPayload))

      const first = await hub.checkPcHarnesses("usr_cache")
      const second = await hub.checkPcHarnesses("usr_cache")
      assert.equal(first["claude-code"]?.installed, true)
      assert.equal(second["claude-code"]?.version, "2.1.0")
      assert.equal(sendCount, 1, "Second call within 30s must hit cache without spawning another RPC")

      hub.invalidateHarnessCache("usr_cache")
      await hub.checkPcHarnesses("usr_cache")
      assert.equal(sendCount, 2, "Call after invalidation must re-query PC bridge")
    } finally {
      rmSync(tmp, { recursive: true, force: true })
    }
  })
})
