import assert from "node:assert/strict"
import { mkdtempSync, rmSync } from "node:fs"
import { createServer, type AddressInfo } from "node:http"
import { tmpdir } from "node:os"
import { join } from "node:path"
import { after, describe, it } from "node:test"
import { getSandboxIsolationDiagnostics } from "../src/agent/sandbox-jail.js"
import type { EngineEnv } from "../src/config/env.js"
import { compareTwoDigitVersions, ENGINE_VERSION } from "../src/config/version.js"
import { EngineDatabase } from "../src/db/database.js"
import { EventBus } from "../src/events/bus.js"
import { createEngineServer } from "../src/index.js"
import { ProxyManager } from "../src/network/proxy-manager.js"
import { CryptoVault } from "../src/security/crypto.js"

const tempDirs: string[] = []

after(() => {
  for (const dir of tempDirs) {
    try {
      rmSync(dir, { recursive: true, force: true })
    } catch {
      // ignore cleanup errors
    }
  }
})

function makeTempDir(prefix: string): string {
  const dir = mkdtempSync(join(tmpdir(), prefix))
  tempDirs.push(dir)
  return dir
}

function makeTestEnv(dataDir: string): EngineEnv {
  return {
    host: "127.0.0.1",
    port: 0,
    publicUrl: "http://127.0.0.1:0",
    dataDir,
    sandboxRoot: join(dataDir, "workspaces"),
    webDistDir: join(dataDir, "no-web-dist"),
    adminApiKey: "test-v241-admin-key",
    adminKeySource: "env",
    encryptionSecret: "test-v241-secret",
    databaseUrl: "",
    singboxBin: "nonexistent-sing-box",
    xrayBin: "nonexistent-xray",
    singboxBasePort: 25150,
    defaultDohServers: ["https://1.1.1.1/dns-query"],
    forceIpv4: true,
    isLocalDeploy: true,
    maxBodyMb: 10,
    logLevel: "silent",
  }
}

describe("v2.41 Harness bwrap /proc, AbortSignal ClientRequest safety & Effort Suffix Preservation", () => {
  it("1. Reports valid bwrapProcMode including masked ro-proc support", () => {
    assert.ok(compareTwoDigitVersions(ENGINE_VERSION, "2.41") >= 0)
    const diag = getSandboxIsolationDiagnostics()
    assert.ok(
      diag.bwrapProcMode === "proc" ||
        diag.bwrapProcMode === "ro-proc" ||
        diag.bwrapProcMode === "tmpfs" ||
        diag.bwrapProcMode === "none",
      `Unexpected bwrapProcMode: ${diag.bwrapProcMode}`
    )
    if (process.platform === "linux" && diag.bwrapAvailable) {
      assert.notEqual(diag.bwrapProcMode, "none")
    }
  })

  it("2. ProxyManager.routedFetch() rejects cleanly when AbortSignal is already aborted (no unhandled error crash)", async () => {
    const dataDir = makeTempDir("lg-v241-abort-")
    const env = makeTestEnv(dataDir)
    const db = await EngineDatabase.create(env)
    const vault = new CryptoVault(env.encryptionSecret)
    const bus = new EventBus()
    const proxies = new ProxyManager(env, db, vault, bus)

    let serverHitCount = 0
    const srv = createServer((_req, res) => {
      serverHitCount++
      res.writeHead(200, { "content-type": "application/json" })
      res.end(JSON.stringify({ ok: true }))
    })
    await new Promise<void>((resolveListen) => srv.listen(0, "127.0.0.1", resolveListen))
    const port = (srv.address() as AddressInfo).port

    let uncaughtErr: unknown = null
    const onUncaught = (err: unknown) => {
      uncaughtErr = err
    }
    process.once("uncaughtException", onUncaught)

    try {
      const ac = new AbortController()
      ac.abort()

      await assert.rejects(
        () =>
          proxies.routedFetch(`http://127.0.0.1:${port}/test`, {
            method: "POST",
            body: "hello",
            signal: ac.signal,
            preferredProxyMode: "direct",
          }),
        /aborted/i
      )
      await new Promise((r) => setTimeout(r, 50))
      assert.equal(uncaughtErr, null, "Aborted ClientRequest must never emit an unhandled 'error' event")
      assert.equal(serverHitCount, 0)
    } finally {
      process.removeListener("uncaughtException", onUncaught)
      await new Promise<void>((resolveClose) => srv.close(() => resolveClose()))
      await db.close()
    }
  })

  it("3. Preserves explicit -low model suffix when /v1/messages receives Claude Code output_config.effort=high", async () => {
    const dataDir = makeTempDir("lg-v241-effort-")
    let observedUpstreamBody: Record<string, unknown> | null = null

    const upstream = createServer(async (req, res) => {
      const chunks: Buffer[] = []
      for await (const c of req) chunks.push(Buffer.from(c))
      observedUpstreamBody = JSON.parse(Buffer.concat(chunks).toString("utf8")) as Record<string, unknown>
      res.writeHead(200, { "content-type": "application/json" })
      res.end(
        JSON.stringify({
          id: "chatcmpl_effort_test",
          object: "chat.completion",
          model: String(observedUpstreamBody.model || "my-unit-model"),
          choices: [{ index: 0, message: { role: "assistant", content: "OK" }, finish_reason: "stop" }],
          usage: { prompt_tokens: 10, completion_tokens: 2, total_tokens: 12 },
        })
      )
    })
    await new Promise<void>((resolveListen) => upstream.listen(0, "127.0.0.1", resolveListen))
    const upstreamUrl = `http://127.0.0.1:${(upstream.address() as AddressInfo).port}`

    const bundle = await createEngineServer({
      host: "127.0.0.1",
      port: 0,
      publicUrl: "http://127.0.0.1:0",
      dataDir,
      sandboxRoot: join(dataDir, "workspaces"),
      webDistDir: join(dataDir, "no-web-dist"),
      adminApiKey: "test-v241-admin-key",
      encryptionSecret: "test-v241-secret",
      databaseUrl: "",
      singboxBin: "nonexistent-sing-box",
      xrayBin: "nonexistent-xray",
      singboxBasePort: 25160,
      defaultDohServers: ["https://1.1.1.1/dns-query"],
      forceIpv4: true,
      localDeploy: true,
      maxBodyMb: 10,
      logLevel: "silent",
      googleOAuthClientId: "",
      googleOAuthClientSecret: "",
    })

    try {
      await bundle.accounts.createAccount({
        ownerUserId: null,
        isShared: true,
        provider: "openai",
        authType: "api_key",
        label: "Mock Effort Upstream",
        tier: "payg",
        proxyMode: "direct",
        models: ["gpt-5-low", "gpt-5-high"],
        credentials: { apiKey: "sk-unit-test", baseUrl: `${upstreamUrl}/v1` },
      })

      // Case A: Explicit `-low` suffix on model MUST NOT be escalated by Claude Code output_config.effort=high
      const msgLowRes = await bundle.app.inject({
        method: "POST",
        url: "/v1/messages",
        headers: {
          authorization: "Bearer test-v241-admin-key",
          "content-type": "application/json",
          "anthropic-version": "2023-06-01",
        },
        payload: {
          model: "gpt-5-low",
          max_tokens: 4096,
          thinking: { type: "adaptive" },
          output_config: { effort: "high" },
          messages: [{ role: "user", content: "Say OK" }],
        },
      })
      assert.equal(msgLowRes.statusCode, 200, msgLowRes.body)
      assert.ok(observedUpstreamBody)
      assert.equal(
        (observedUpstreamBody as Record<string, unknown>).model,
        "gpt-5-low",
        "Expected explicit '-low' model suffix to stay 'gpt-5-low' instead of escalating to 'gpt-5-high'"
      )

      // Case B: Un-suffixed base model SHOULD still honor output_config.effort=high
      observedUpstreamBody = null
      const msgHighRes = await bundle.app.inject({
        method: "POST",
        url: "/v1/messages",
        headers: {
          authorization: "Bearer test-v241-admin-key",
          "content-type": "application/json",
          "anthropic-version": "2023-06-01",
        },
        payload: {
          model: "gpt-5",
          max_tokens: 4096,
          thinking: { type: "adaptive" },
          output_config: { effort: "high" },
          messages: [{ role: "user", content: "Say OK" }],
        },
      })
      assert.equal(msgHighRes.statusCode, 200, msgHighRes.body)
      assert.ok(observedUpstreamBody)
      assert.equal((observedUpstreamBody as Record<string, unknown>).model, "gpt-5-high")

      const logsRes = await bundle.app.inject({
        method: "GET",
        url: "/api/logs/requests?limit=5",
        headers: { authorization: "Bearer test-v241-admin-key" },
      })
      assert.equal(logsRes.statusCode, 200)
      const logs = (logsRes.json() as { logs: Array<Record<string, unknown>> }).logs
      const lowLog = logs.find((l) => l.requested_model === "gpt-5-low")
      const highLog = logs.find((l) => l.requested_model === "gpt-5")
      assert.equal(lowLog?.resolved_model, "gpt-5-low")
      assert.equal(lowLog?.effort, "low")
      assert.equal(highLog?.resolved_model, "gpt-5-high")
      assert.equal(highLog?.effort, "high")
    } finally {
      await bundle.close()
      await new Promise<void>((resolveClose) => upstream.close(() => resolveClose()))
    }
  })
})
