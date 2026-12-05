import assert from "node:assert/strict"
import { mkdirSync, mkdtempSync, rmSync, symlinkSync, writeFileSync } from "node:fs"
import { tmpdir } from "node:os"
import { join } from "node:path"
import { after, before, describe, it } from "node:test"
import {
  buildSanitizedSandboxEnv,
  compactTerminalOutput,
  isEscapingSymlink,
  resolveStrictSandboxPath,
  validateSandboxCommand,
} from "../src/agent/sandbox-jail.js"
import { createEngineServer, type EngineServerBundle } from "../src/index.js"

describe("Strict Server Sandbox Isolation & Multi-Terminal Session Manager", () => {
  let tmpDir: string
  let bundle: EngineServerBundle
  const adminKey = "lg_test_sandbox_term_admin_key"

  before(async () => {
    tmpDir = mkdtempSync(join(tmpdir(), "lg-sb-term-"))
    bundle = await createEngineServer({
      host: "127.0.0.1",
      port: 0,
      publicUrl: "http://127.0.0.1:0",
      dataDir: join(tmpDir, "data"),
      sandboxRoot: join(tmpDir, "workspaces"),
      webDistDir: join(tmpDir, "no-web-dist"),
      adminApiKey: adminKey,
      encryptionSecret: "test-sandbox-secret",
      databaseUrl: "",
      singboxBin: "sing-box",
      xrayBin: "xray",
      singboxBasePort: 23600,
      defaultDohServers: ["https://1.1.1.1/dns-query"],
      forceIpv4: true,
      localDeploy: true,
      maxBodyMb: 10,
      logLevel: "silent",
      googleOAuthClientId: "",
      googleOAuthClientSecret: "",
    })
  })

  after(async () => {
    await bundle.close()
    rmSync(tmpDir, { recursive: true, force: true })
  })

  it("blocks path traversal, internal metadata files, and escaping symlinks in sandbox", () => {
    const sbRoot = mkdtempSync(join(tmpdir(), "lg-jail-root-"))
    const outsideDir = mkdtempSync(join(tmpdir(), "lg-jail-outside-"))
    try {
      const outsideSecret = join(outsideDir, "secret.txt")
      writeFileSync(outsideSecret, "TOP_SECRET_VALUE", "utf8")
      mkdirSync(join(sbRoot, "src"), { recursive: true })
      writeFileSync(join(sbRoot, "src", "app.ts"), "export const x = 1\n", "utf8")
      const evilLink = join(sbRoot, "escape-link")
      symlinkSync(outsideSecret, evilLink)

      // Valid relative path succeeds
      const ok = resolveStrictSandboxPath(sbRoot, "src/app.ts")
      assert.ok(ok.endsWith(join("src", "app.ts")))

      // Traversal, absolute host paths, null bytes, internal dirs, and escaping symlink MUST throw
      assert.throws(() => resolveStrictSandboxPath(sbRoot, "../escape.txt"), /denied|outside|escape/i)
      assert.throws(() => resolveStrictSandboxPath(sbRoot, "/etc/passwd"), /denied|outside|escape/i)
      assert.throws(() => resolveStrictSandboxPath(sbRoot, "src/\0bad.ts"), /null byte|invalid/i)
      assert.throws(() => resolveStrictSandboxPath(sbRoot, ".lessgravity-checkpoints/1"), /internal|denied/i)
      assert.throws(() => resolveStrictSandboxPath(sbRoot, ".lg_sandbox_marker"), /internal|denied/i)
      assert.throws(() => resolveStrictSandboxPath(sbRoot, "escape-link"), /symlink|outside|escape/i)
      assert.equal(isEscapingSymlink(sbRoot, evilLink), true)
    } finally {
      rmSync(sbRoot, { recursive: true, force: true })
      rmSync(outsideDir, { recursive: true, force: true })
    }
  })

  it("strips server secrets from sandbox env and blocks host-escaping shell commands", () => {
    const prevAdmin = process.env.LESSGRAVITY_ADMIN_KEY
    const prevDb = process.env.DATABASE_URL
    const prevOpenAi = process.env.OPENAI_API_KEY
    process.env.LESSGRAVITY_ADMIN_KEY = "super-secret-admin"
    process.env.DATABASE_URL = "postgres://secret:pass@db/lg"
    process.env.OPENAI_API_KEY = "sk-secret-key"
    try {
      const env = buildSanitizedSandboxEnv(join(tmpDir, "workspaces", "dummy"))
      assert.equal(env.LESSGRAVITY_ADMIN_KEY, undefined)
      assert.equal(env.DATABASE_URL, undefined)
      assert.equal(env.OPENAI_API_KEY, undefined)
      assert.ok(env.PATH)
      assert.ok(env.HOME)
    } finally {
      if (prevAdmin === undefined) delete process.env.LESSGRAVITY_ADMIN_KEY
      else process.env.LESSGRAVITY_ADMIN_KEY = prevAdmin
      if (prevDb === undefined) delete process.env.DATABASE_URL
      else process.env.DATABASE_URL = prevDb
      if (prevOpenAi === undefined) delete process.env.OPENAI_API_KEY
      else process.env.OPENAI_API_KEY = prevOpenAi
    }

    const sb = join(tmpDir, "workspaces", "cmd-check")
    mkdirSync(sb, { recursive: true })
    assert.equal(validateSandboxCommand("npm test && ls -la src", sb).allowed, true)
    assert.equal(validateSandboxCommand("cat /etc/shadow", sb).allowed, false)
    assert.equal(validateSandboxCommand("ls /data/workspaces", sb).allowed, false)
    assert.equal(validateSandboxCommand("cat /proc/1/environ", sb).allowed, false)
    assert.equal(validateSandboxCommand("cat /var/run/docker.sock", sb).allowed, false)
    assert.equal(validateSandboxCommand("cat ../../../etc/passwd", sb).allowed, false)
    assert.equal(validateSandboxCommand("ln -s /etc/hosts evil", sb).allowed, false)
  })

  it("compacts terminal output to save LLM output tokens (ANSI, \\r progress bars, duplicate spam)", () => {
    const noisy = [
      "\x1b[32mBuilding...\x1b[0m",
      "Progress 10%\rProgress 50%\rProgress 100%",
      "warning: deprecated foo",
      "warning: deprecated foo",
      "warning: deprecated foo",
      "warning: deprecated foo",
      "warning: deprecated foo",
      "Done!",
    ].join("\n")

    const compact = compactTerminalOutput(noisy)
    assert.ok(!compact.includes("\x1b["), "ANSI sequences must be stripped")
    assert.ok(!compact.includes("Progress 10%"), "Intermediate progress frames must be collapsed")
    assert.ok(compact.includes("Progress 100%"), "Final progress frame must be preserved")
    assert.ok(compact.includes("[×5]"), "Repeated identical lines must be folded with count")
    assert.ok(compact.includes("Done!"))
  })

  it("manages multiple persistent jailed terminals per session with preserved cwd/env and incremental reads", async () => {
    const authHeaders = { authorization: `Bearer ${adminKey}`, "content-type": "application/json" }

    // Create session
    const createRes = await bundle.app.inject({
      method: "POST",
      url: "/api/sessions",
      headers: authHeaders,
      payload: { title: "Terminal Test Session" },
    })
    assert.equal(createRes.statusCode, 200)
    const sessionId = (createRes.json() as { session: { id: string } }).session.id

    // Open two persistent sandbox terminals
    const open1 = await bundle.app.inject({
      method: "POST",
      url: `/api/sessions/${sessionId}/terminals`,
      headers: authHeaders,
      payload: { name: "build-shell", target: "sandbox" },
    })
    assert.equal(open1.statusCode, 200)
    const term1Id = (open1.json() as { terminal: { id: string } }).terminal.id

    const open2 = await bundle.app.inject({
      method: "POST",
      url: `/api/sessions/${sessionId}/terminals`,
      headers: authHeaders,
      payload: { name: "test-shell", target: "sandbox" },
    })
    assert.equal(open2.statusCode, 200)
    const term2Id = (open2.json() as { terminal: { id: string } }).terminal.id

    // List terminals confirms 2 active terminals
    const listRes = await bundle.app.inject({
      method: "GET",
      url: `/api/sessions/${sessionId}/terminals`,
      headers: authHeaders,
    })
    assert.equal(listRes.statusCode, 200)
    assert.equal((listRes.json() as { terminals: unknown[] }).terminals.length, 2)

    // Run stateful command in terminal 1: mkdir + cd + export env var
    const exec1 = await bundle.app.inject({
      method: "POST",
      url: `/api/sessions/${sessionId}/terminals/${term1Id}/exec`,
      headers: authHeaders,
      payload: { command: "mkdir -p nested/sub && cd nested/sub && export LG_STICKY=token_saved_42 && pwd" },
    })
    assert.equal(exec1.statusCode, 200)
    const exec1Body = exec1.json() as { exitCode: number; output: string }
    assert.equal(exec1Body.exitCode, 0)
    assert.ok(exec1Body.output.includes("nested/sub"))

    // Subsequent command in terminal 1 MUST retain BOTH cwd AND env variable without re-exporting!
    const exec2 = await bundle.app.inject({
      method: "POST",
      url: `/api/sessions/${sessionId}/terminals/${term1Id}/exec`,
      headers: authHeaders,
      payload: { command: 'echo "VAR=$LG_STICKY DIR=$(basename "$PWD")"' },
    })
    assert.equal(exec2.statusCode, 200)
    const exec2Body = exec2.json() as { exitCode: number; output: string }
    assert.equal(exec2Body.exitCode, 0)
    assert.ok(exec2Body.output.includes("VAR=token_saved_42 DIR=sub"))

    // Layer 1: command validator blocks `cd /tmp` and `cat /etc/shadow` before execution
    const escapeRes = await bundle.app.inject({
      method: "POST",
      url: `/api/sessions/${sessionId}/terminals/${term1Id}/exec`,
      headers: authHeaders,
      payload: { command: "cd /tmp" },
    })
    assert.equal(escapeRes.statusCode, 200)
    const escapeBody = escapeRes.json() as { ok: boolean; exitCode: number; error?: string }
    assert.equal(escapeBody.ok, false)
    assert.equal(escapeBody.exitCode, 126)
    assert.match(escapeBody.error || "", /sandbox|blocked|outside/i)

    const blockedCmd = await bundle.app.inject({
      method: "POST",
      url: `/api/sessions/${sessionId}/terminals/${term1Id}/exec`,
      headers: authHeaders,
      payload: { command: "cat /etc/shadow" },
    })
    assert.equal(blockedCmd.statusCode, 200)
    const blockedBody = blockedCmd.json() as { ok: boolean; exitCode: number; error?: string }
    assert.equal(blockedBody.ok, false)
    assert.equal(blockedBody.exitCode, 126)

    // Layer 2: jailed bash `cd` preamble prevents stepping above sandbox root via `cd ..`
    const jailCdRes = await bundle.app.inject({
      method: "POST",
      url: `/api/sessions/${sessionId}/terminals/${term2Id}/exec`,
      headers: authHeaders,
      payload: { command: "cd .." },
    })
    assert.equal(jailCdRes.statusCode, 200)
    const jailCdBody = jailCdRes.json() as { exitCode: number; output: string }
    assert.notEqual(jailCdBody.exitCode, 0)
    assert.match(jailCdBody.output, /sandbox|escape|blocked|denied/i)

    // Incremental output reading returns delta only
    const read1 = await bundle.app.inject({
      method: "GET",
      url: `/api/sessions/${sessionId}/terminals/${term1Id}/output?fromOffset=0`,
      headers: { authorization: `Bearer ${adminKey}` },
    })
    assert.equal(read1.statusCode, 200)
    const r1 = read1.json() as { output: string; offset: number }
    assert.ok(r1.offset > 0)

    await bundle.app.inject({
      method: "POST",
      url: `/api/sessions/${sessionId}/terminals/${term1Id}/exec`,
      headers: authHeaders,
      payload: { command: "echo DELTA_MARKER_999" },
    })
    const read2 = await bundle.app.inject({
      method: "GET",
      url: `/api/sessions/${sessionId}/terminals/${term1Id}/output?fromOffset=${r1.offset}`,
      headers: { authorization: `Bearer ${adminKey}` },
    })
    assert.equal(read2.statusCode, 200)
    const r2 = read2.json() as { output: string; offset: number }
    assert.ok(r2.output.includes("DELTA_MARKER_999"))
    assert.ok(!r2.output.includes("VAR=token_saved_42"), "Delta read must exclude already-read lines")

    // Close both terminals cleanly
    const del1 = await bundle.app.inject({
      method: "DELETE",
      url: `/api/sessions/${sessionId}/terminals/${term1Id}`,
      headers: { authorization: `Bearer ${adminKey}` },
    })
    assert.equal(del1.statusCode, 200)
    const del2 = await bundle.app.inject({
      method: "DELETE",
      url: `/api/sessions/${sessionId}/terminals/${term2Id}`,
      headers: { authorization: `Bearer ${adminKey}` },
    })
    assert.equal(del2.statusCode, 200)
  })
})
