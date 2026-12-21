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
    assert.equal(validateSandboxCommand("git diff HEAD..main && echo {1..5}", sb).allowed, true)
    assert.equal(validateSandboxCommand("cat src/../README.md", sb).allowed, true)
    assert.equal(validateSandboxCommand("cat ../README.md", sb, { currentSubdirDepth: 1 }).allowed, true)
    assert.equal(validateSandboxCommand("ls ..", sb).allowed, false)
    assert.equal(validateSandboxCommand("cat ../proj_proj_59ebec1470e9c083", sb).allowed, false)
    assert.equal(validateSandboxCommand("rm -rf ../sess_other", sb).allowed, false)
    assert.equal(validateSandboxCommand("node -e \"console.log(fs.readdirSync('..'))\"", sb).allowed, false)
    assert.equal(validateSandboxCommand("python3 -c \"import os; print(os.listdir('..'))\"", sb).allowed, false)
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

  it("supports command-indexed terminal reads (asc/desc & negative indexes), raw binary preview endpoint, and /health isolation diagnostics", async () => {
    const authHeaders = { authorization: `Bearer ${adminKey}`, "content-type": "application/json" }

    // 1. /health reports sandboxIsolation diagnostics
    const healthRes = await bundle.app.inject({ method: "GET", url: "/health" })
    assert.equal(healthRes.statusCode, 200)
    const health = healthRes.json() as {
      sandboxIsolation?: { effectiveMode: string; bwrapAvailable: boolean; kernelHardened: boolean }
    }
    assert.ok(health.sandboxIsolation?.effectiveMode)

    const createRes = await bundle.app.inject({
      method: "POST",
      url: "/api/sessions",
      headers: authHeaders,
      payload: { title: "Indexed Terminal & Raw Preview Test" },
    })
    const sessionId = (createRes.json() as { session: { id: string } }).session.id

    const openRes = await bundle.app.inject({
      method: "POST",
      url: `/api/sessions/${sessionId}/terminals`,
      headers: authHeaders,
      payload: { name: "indexed", target: "sandbox" },
    })
    const tid = (openRes.json() as { terminal: { id: string } }).terminal.id

    const e1 = await bundle.app.inject({
      method: "POST",
      url: `/api/sessions/${sessionId}/terminals/${tid}/exec`,
      headers: authHeaders,
      payload: { command: "echo CMD_ONE" },
    })
    const b1 = e1.json() as { commandIndex: number; output: string; exitCode: number }
    assert.equal(b1.commandIndex, 1)
    assert.equal(b1.exitCode, 0)
    assert.ok(b1.output.includes("CMD_ONE"))

    const e2 = await bundle.app.inject({
      method: "POST",
      url: `/api/sessions/${sessionId}/terminals/${tid}/exec`,
      headers: authHeaders,
      payload: { command: "echo CMD_TWO" },
    })
    assert.equal((e2.json() as { commandIndex: number }).commandIndex, 2)

    // Blocked escape attempt is also indexed and visibly reported
    const e3 = await bundle.app.inject({
      method: "POST",
      url: `/api/sessions/${sessionId}/terminals/${tid}/exec`,
      headers: authHeaders,
      payload: { command: "ls ../proj_other" },
    })
    const b3 = e3.json() as { ok: boolean; commandIndex: number; exitCode: number; output: string }
    assert.equal(b3.ok, false)
    assert.equal(b3.commandIndex, 3)
    assert.equal(b3.exitCode, 126)
    assert.match(b3.output, /sandbox|blocked/i)

    // Read by positive top-down index (#1)
    const rFirst = await bundle.app.inject({
      method: "GET",
      url: `/api/sessions/${sessionId}/terminals/${tid}/output?commandIndex=1`,
      headers: { authorization: `Bearer ${adminKey}` },
    })
    const rFirstJson = rFirst.json() as { commands: Array<{ index: number; command: string; output: string }> }
    assert.equal(rFirstJson.commands.length, 1)
    assert.equal(rFirstJson.commands[0].index, 1)
    assert.ok(rFirstJson.commands[0].output.includes("CMD_ONE"))

    // Read by negative bottom-up index (-2 = CMD_TWO)
    const rNeg = await bundle.app.inject({
      method: "GET",
      url: `/api/sessions/${sessionId}/terminals/${tid}/output?commandIndex=-2`,
      headers: { authorization: `Bearer ${adminKey}` },
    })
    const rNegJson = rNeg.json() as { commands: Array<{ index: number; output: string }> }
    assert.equal(rNegJson.commands.length, 1)
    assert.equal(rNegJson.commands[0].index, 2)
    assert.ok(rNegJson.commands[0].output.includes("CMD_TWO"))

    // Read last 2 commands descending (#3 then #2)
    const rDesc = await bundle.app.inject({
      method: "GET",
      url: `/api/sessions/${sessionId}/terminals/${tid}/output?lastCommands=2&order=desc&includeRaw=1`,
      headers: { authorization: `Bearer ${adminKey}` },
    })
    const rDescJson = rDesc.json() as { commands: Array<{ index: number; status: string; rawOutput?: string }> }
    assert.deepEqual(
      rDescJson.commands.map((c) => c.index),
      [3, 2]
    )
    assert.equal(rDescJson.commands[0].status, "blocked")

    // Raw binary file preview endpoint (PNG header) + traversal rejection
    const sess = await bundle.sessions.getSession(sessionId)
    assert.ok(sess)
    const pngBytes = Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a])
    writeFileSync(join(sess.sandboxPath, "sample.png"), pngBytes)
    const rawOk = await bundle.app.inject({
      method: "GET",
      url: `/api/sessions/${sessionId}/files/raw?path=sample.png`,
      headers: { authorization: `Bearer ${adminKey}` },
    })
    assert.equal(rawOk.statusCode, 200)
    assert.equal(rawOk.headers["content-type"], "image/png")
    assert.deepEqual(rawOk.rawPayload, pngBytes)

    const rawEscape = await bundle.app.inject({
      method: "GET",
      url: `/api/sessions/${sessionId}/files/raw?path=../escape.png`,
      headers: { authorization: `Bearer ${adminKey}` },
    })
    assert.equal(rawEscape.statusCode, 400)

    await bundle.app.inject({
      method: "DELETE",
      url: `/api/sessions/${sessionId}/terminals/${tid}`,
      headers: { authorization: `Bearer ${adminKey}` },
    })
  })

  it("enforces strict 1-exit-IP-per-provider isolation regardless of proxy ID while allowing cross-provider IP sharing", async () => {
    // Seed 3 enabled proxies: p1 & p2 share exit IP 31.59.207.11; p3 has a distinct exit IP 91.102.50.77
    const p1 = await bundle.proxies.addProxy({
      name: "Node PL-1",
      uri: "http://198.51.100.1:8080",
      country: "PL",
    })
    const p2 = await bundle.proxies.addProxy({
      name: "Node PL-2 (same exit IP)",
      uri: "http://198.51.100.2:8080",
      country: "PL",
    })
    const p3 = await bundle.proxies.addProxy({
      name: "Node DE-1 (unique exit IP)",
      uri: "http://198.51.100.3:8080",
      country: "DE",
    })
    const setExitMeta = async (id: string, ip: string) => {
      await bundle.database.execute("UPDATE proxies SET verified_domains_json = ?, health_status = 'healthy' WHERE id = ?", [
        JSON.stringify({ __exit__: { ok: true, blockedReason: `ip:${ip}`, checkedAt: new Date().toISOString() } }),
        id,
      ])
    }
    await setExitMeta(p1.id, "31.59.207.11")
    await setExitMeta(p2.id, "31.59.207.11")
    await setExitMeta(p3.id, "91.102.50.77")

    // Create 2 antigravity accounts + 1 claude + 1 codex account
    const ag1 = await bundle.accounts.createAccount({
      provider: "antigravity",
      authType: "oauth",
      label: "AG-1",
      proxyMode: "auto",
      credentials: { accessToken: "tok1" },
      quota: { stickyProxyId: p1.id, stickyProxyName: p1.name, stickyExitIp: "31.59.207.11", stickyCountry: "PL" },
    })
    const ag2 = await bundle.accounts.createAccount({
      provider: "antigravity",
      authType: "oauth",
      label: "AG-2",
      proxyMode: "auto",
      credentials: { accessToken: "tok2" },
    })
    const claude1 = await bundle.accounts.createAccount({
      provider: "claude",
      authType: "oauth",
      label: "Claude-1",
      proxyMode: "specific",
      proxyId: p1.id,
      credentials: { accessToken: "tok_c" },
    })
    const codex1 = await bundle.accounts.createAccount({
      provider: "codex",
      authType: "oauth",
      label: "Codex-1",
      proxyMode: "specific",
      proxyId: p2.id,
      credentials: { accessToken: "tok_x" },
    })

    // 1. AG-2 MUST skip BOTH p1 AND p2 (same exit IP 31.59.207.11!) and pick p3 (91.102.50.77)
    const ag2Scope = await bundle.accounts.getSameServiceIpConstraints("antigravity", ag2.id)
    assert.ok(ag2Scope.blockedExitIps.includes("31.59.207.11"))
    const ag2Route = await bundle.proxies.resolveRoute("https://daily-cloudcode-pa.googleapis.com/v1internal:generateContent", {
      preferredProxyMode: "auto",
      avoidProxyIds: ag2Scope.usedProxyIds,
      blockedExitIps: ag2Scope.blockedExitIps,
      blockDirectForSameService: ag2Scope.directUsed,
    })
    assert.equal(ag2Route.mode, "proxy")
    assert.equal(ag2Route.proxy?.id, p3.id)

    // 2. AG-2 explicitly requesting p2 (different proxy ID, SAME exit IP 31.59.207.11) MUST BE REJECTED!
    await assert.rejects(
      () =>
        bundle.proxies.resolveRoute("https://daily-cloudcode-pa.googleapis.com/v1internal:generateContent", {
          preferredProxyMode: "specific",
          preferredProxyId: p2.id,
          avoidProxyIds: ag2Scope.usedProxyIds,
          blockedExitIps: ag2Scope.blockedExitIps,
        }),
      /31\.59\.207\.11|1 IP/i
    )

    // 3. Claude AND Codex CAN both use exit IP 31.59.207.11 simultaneously with AG-1!
    const claudeScope = await bundle.accounts.getSameServiceIpConstraints("claude", claude1.id)
    assert.equal(claudeScope.blockedExitIps.length, 0)
    const claudeRoute = await bundle.proxies.resolveRoute("https://api.anthropic.com/v1/messages", {
      preferredProxyMode: "specific",
      preferredProxyId: p1.id,
      avoidProxyIds: claudeScope.usedProxyIds,
      blockedExitIps: claudeScope.blockedExitIps,
    })
    assert.equal(claudeRoute.proxy?.id, p1.id)

    const codexScope = await bundle.accounts.getSameServiceIpConstraints("codex", codex1.id)
    assert.equal(codexScope.blockedExitIps.length, 0)
    const codexRoute = await bundle.proxies.resolveRoute("https://api.openai.com/v1/responses", {
      preferredProxyMode: "specific",
      preferredProxyId: p2.id,
      avoidProxyIds: codexScope.usedProxyIds,
      blockedExitIps: codexScope.blockedExitIps,
    })
    assert.equal(codexRoute.proxy?.id, p2.id)

    // 4. Disabling p3 leaves ONLY 31.59.207.11 proxies -> AG-2 MUST fail cleanly rather than sharing AG-1's IP!
    await bundle.database.execute("UPDATE proxies SET enabled = 0 WHERE id = ?", [p3.id])
    await assert.rejects(
      () =>
        bundle.proxies.resolveRoute("https://daily-cloudcode-pa.googleapis.com/v1internal:generateContent", {
          preferredProxyMode: "auto",
          avoidProxyIds: ag2Scope.usedProxyIds,
          blockedExitIps: ag2Scope.blockedExitIps,
        }),
      /31\.59\.207\.11|уникальным выходным IP/i
    )

    // Clean up test accounts/proxies
    for (const accId of [ag1.id, ag2.id, claude1.id, codex1.id]) {
      await bundle.accounts.deleteAccount(accId)
    }
    for (const pid of [p1.id, p2.id, p3.id]) {
      await bundle.proxies.deleteProxy(pid)
    }
  })

  it("prevents fake draft/default projects on import, migrates imported files into sandbox, and computes mixed paid+subscription session costs accurately", async () => {
    const authHeaders = { authorization: `Bearer ${adminKey}`, "content-type": "application/json" }

    // 1. Import sessions with ephemeral ZCode workspace paths + attached files
    const importRes = await bundle.app.inject({
      method: "POST",
      url: "/api/import/sessions",
      headers: authHeaders,
      payload: {
        items: [
          {
            externalKey: "zcode:test_draft_1",
            sourceApp: "ZCode",
            title: "Draft Session Without Real Project",
            projectName: "draft-d2d4e4e6",
            projectRootPath: "/Users/demo/.zcode/workspace/draft-d2d4e4e6-d8cc-4d14-b2c0-e5799cee87f3",
            importedFiles: [
              { path: "notes.txt", encoding: "base64", data: Buffer.from("migrated file content").toString("base64") },
            ],
            messages: [
              { role: "user", content: "hello" },
              { role: "assistant", content: "hi" },
            ],
          },
          {
            externalKey: "zcode:test_default_1",
            sourceApp: "ZCode",
            title: "Default Workspace Session",
            projectName: "default",
            projectRootPath: "/Users/demo/.zcode/workspace/default",
            messages: [{ role: "user", content: "test" }],
          },
        ],
      },
    })
    assert.equal(importRes.statusCode, 200)
    const imp = importRes.json() as {
      importedSessions: number
      createdProjects: number
      importedFiles: number
      sessionIds: string[]
    }
    assert.equal(imp.importedSessions, 2)
    assert.equal(imp.createdProjects, 0, "Ephemeral draft/default folders must NEVER create projects")
    assert.equal(imp.importedFiles, 1)

    const s1 = await bundle.sessions.getSession(imp.sessionIds[0])
    assert.ok(s1)
    assert.equal(s1.projectId, null)
    assert.equal(s1.metadata?.workingDir, undefined)
    const fileRes = await bundle.app.inject({
      method: "GET",
      url: `/api/sessions/${s1.id}/files?path=notes.txt`,
      headers: { authorization: `Bearer ${adminKey}` },
    })
    assert.equal(fileRes.statusCode, 200)
    assert.equal((fileRes.json() as { content: string }).content, "migrated file content")

    // 2. Mixed subscription ($0) + paid API ($0.0042) session cost & duplicate-label account disambiguation
    const now = new Date().toISOString()
    await bundle.database.execute(
      `INSERT INTO session_messages (id, session_id, seq, role, content, thinking, model, account_id, usage_json, attachments_json, created_at)
       VALUES (?, ?, 10, 'assistant', 'sub1', '', 'gemini-4-hydrogen-high', 'acc_1111aaaa', ?, '[]', ?)`,
      [
        "msg_cost_1",
        s1.id,
        JSON.stringify({
          inputTokens: 1000,
          outputTokens: 100,
          cachedTokens: 0,
          costUsd: 0,
          billingMode: "subscription",
          provider: "antigravity",
          accountLabel: "Артём",
        }),
        now,
      ]
    )
    await bundle.database.execute(
      `INSERT INTO session_messages (id, session_id, seq, role, content, thinking, model, account_id, usage_json, attachments_json, created_at)
       VALUES (?, ?, 11, 'assistant', 'sub2', '', 'gemini-4-hydrogen-medium', 'acc_2222bbbb', ?, '[]', ?)`,
      [
        "msg_cost_2",
        s1.id,
        JSON.stringify({
          inputTokens: 800,
          outputTokens: 50,
          cachedTokens: 0,
          costUsd: 0,
          billingMode: "subscription",
          provider: "antigravity",
          accountLabel: "Артём",
        }),
        now,
      ]
    )
    await bundle.database.execute(
      `INSERT INTO session_messages (id, session_id, seq, role, content, thinking, model, account_id, usage_json, attachments_json, created_at)
       VALUES (?, ?, 12, 'assistant', 'paid', '', 'deepseek-flash', 'acc_3333cccc', ?, '[]', ?)`,
      [
        "msg_cost_3",
        s1.id,
        JSON.stringify({
          inputTokens: 5000,
          outputTokens: 200,
          cachedTokens: 0,
          costUsd: 0.0042,
          billingMode: "per_token",
          provider: "deepseek",
          accountLabel: "DeepSeek API",
        }),
        now,
      ]
    )

    const usageRes = await bundle.app.inject({
      method: "GET",
      url: `/api/sessions/${s1.id}/usage`,
      headers: { authorization: `Bearer ${adminKey}` },
    })
    assert.equal(usageRes.statusCode, 200)
    const u = (usageRes.json() as {
      usage: {
        cost: { usd: number; subscription: boolean; mixedSubscription: boolean; subscriptionSteps: number; paidSteps: number }
        accounts: Array<{ accountId: string; label: string; steps: number }>
      }
    }).usage
    assert.ok(u.cost.usd > 0.0042, `Mixed paid + subscription session must sum paid + calculated subscription costs, got ${u.cost.usd}`)
    assert.equal(u.cost.subscription, false, "Mixed paid+subscription session must NOT report subscription=true ($0)")
    assert.equal(u.cost.mixedSubscription, true)
    assert.equal(u.cost.subscriptionSteps, 3)
    assert.equal(u.cost.paidSteps, 1)
    const artemLabels = u.accounts.filter((a) => a.label.startsWith("Артём")).map((a) => a.label)
    assert.equal(artemLabels.length, 2)
    assert.notEqual(artemLabels[0], artemLabels[1], "Distinct accounts sharing a display name must be disambiguated")
  })
})
