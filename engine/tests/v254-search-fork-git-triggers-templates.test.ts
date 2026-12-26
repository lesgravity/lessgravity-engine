import assert from "node:assert/strict"
import { execFileSync } from "node:child_process"
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs"
import { tmpdir } from "node:os"
import { join } from "node:path"
import { after, describe, it } from "node:test"
import { computeNextCronDate, parseCronExpr } from "../src/agent/queue-scheduler.js"
import { normalizeMountPath, sanitizeGitRepoUrl } from "../src/agent/session-git.js"
import type { EngineEnv } from "../src/config/env.js"
import { createEngineServer } from "../src/index.js"

function makeEnv(baseDir: string): EngineEnv {
  return {
    host: "127.0.0.1",
    port: 0,
    publicUrl: "http://127.0.0.1:0",
    dataDir: join(baseDir, "data"),
    sandboxRoot: join(baseDir, "workspaces"),
    webDistDir: join(baseDir, "no-web-dist"),
    adminApiKey: "test-v254-admin-key",
    encryptionSecret: "test-v254-secret",
    databaseUrl: "",
    singboxBin: "sing-box",
    xrayBin: "xray",
    singboxBasePort: 25100,
    defaultDohServers: ["https://1.1.1.1/dns-query"],
    forceIpv4: true,
    localDeploy: true,
    maxBodyMb: 10,
    logLevel: "silent",
    googleOAuthClientId: "",
    googleOAuthClientSecret: "",
  }
}

function initBareRepoWithFile(baseDir: string, name: string, fileName: string, content: string): string {
  const bareDir = join(baseDir, `${name}.git`)
  const workDir = join(baseDir, `${name}-seed`)
  mkdirSync(bareDir, { recursive: true })
  mkdirSync(workDir, { recursive: true })
  execFileSync("git", ["init", "--bare", "-b", "main", bareDir], { stdio: "ignore" })
  execFileSync("git", ["init", "-b", "main", workDir], { stdio: "ignore" })
  execFileSync("git", ["config", "user.name", "Test Bot"], { cwd: workDir, stdio: "ignore" })
  execFileSync("git", ["config", "user.email", "bot@test.local"], { cwd: workDir, stdio: "ignore" })
  writeFileSync(join(workDir, fileName), content, "utf8")
  execFileSync("git", ["add", "-A"], { cwd: workDir, stdio: "ignore" })
  execFileSync("git", ["commit", "-m", `initial ${name}`], { cwd: workDir, stdio: "ignore" })
  execFileSync("git", ["remote", "add", "origin", bareDir], { cwd: workDir, stdio: "ignore" })
  execFileSync("git", ["push", "-u", "origin", "main"], { cwd: workDir, stdio: "ignore" })
  return `file://${bareDir}`
}

describe("v2.54: Global Search, Session Fork, Serverless Multi-Repo Git, Event Triggers & Templates", () => {
  const tmpRoots: string[] = []
  after(() => {
    delete process.env.LESSGRAVITY_ALLOW_LOCAL_GIT_CLONE
    for (const d of tmpRoots) {
      rmSync(d, { recursive: true, force: true })
    }
  })

  it("1. Cron parser & Git mount/URL security validators handle edge cases strictly", () => {
    const parsed = parseCronExpr("30 9 * * 1-5")
    assert.equal(parsed.minute.values.has(30), true)
    assert.equal(parsed.hour.values.has(9), true)
    assert.equal(parsed.dow.values.has(0), false)
    assert.equal(parsed.dow.values.has(1), true)

    const next = computeNextCronDate("0 9 * * *", new Date("2026-12-24T08:15:00.000Z"))
    assert.ok(next)
    assert.equal(next!.getMinutes(), 0)
    assert.equal(next!.getHours(), 9)

    assert.throws(() => parseCronExpr("* * *"), /5 fields/)
    assert.throws(() => normalizeMountPath("../escape", "repo"), /Invalid/)
    assert.throws(() => normalizeMountPath(".git/hooks", "repo"), /Invalid/)
    assert.equal(normalizeMountPath("repos/backend/", "repo"), "repos/backend")

    delete process.env.LESSGRAVITY_ALLOW_LOCAL_GIT_CLONE
    assert.throws(() => sanitizeGitRepoUrl("file:///etc/passwd"), /https:\/\//i)
    assert.equal(
      sanitizeGitRepoUrl("https://user:secret_tok@github.com/org/repo.git"),
      "https://github.com/org/repo.git",
      "Must strip embedded credentials from repository URL"
    )
  })

  it("2. End-to-end: Global Search, Fork+Checkpoint, Multi-Repo Git without PC Bridge, Event Triggers & Templates", async () => {
    process.env.LESSGRAVITY_ALLOW_LOCAL_GIT_CLONE = "1"
    const dir = mkdtempSync(join(tmpdir(), "lg-v254-"))
    tmpRoots.push(dir)
    const bundle = await createEngineServer(makeEnv(dir))
    const headers = { Authorization: "Bearer test-v254-admin-key" }

    try {
      // --- A. Create session & populate messages + checkpoints ---
      const s1Res = await bundle.app.inject({
        method: "POST",
        url: "/api/sessions",
        headers,
        payload: { title: "Alpha Quantum Pipeline", model: "gemini-helium-low" },
      })
      assert.equal(s1Res.statusCode, 200)
      const s1 = (s1Res.json() as { session: { id: string; sandboxPath: string } }).session

      // Write file v1, capture checkpoint at turn 2, then overwrite file v2
      writeFileSync(join(s1.sandboxPath, "app.ts"), "export const version = 1\n", "utf8")
      const m1 = await bundle.sessions.appendMessage({
        sessionId: s1.id,
        userId: "admin",
        role: "user",
        content: "Design the quantum telemetry aggregator",
      })
      await bundle.sessions.appendMessage({
        sessionId: s1.id,
        userId: "admin",
        role: "assistant",
        content: "Implemented version 1 of the telemetry aggregator in app.ts",
      })
      const m3 = await bundle.sessions.appendMessage({
        sessionId: s1.id,
        userId: "admin",
        role: "user",
        content: "Now upgrade to version 2",
      })
      // Simulate pre-turn checkpoint for m3 (captures version = 1 right before turn 2!)
      await bundle.sessions.sandbox.createCheckpointAsync(s1.sandboxPath, m3.id)
      writeFileSync(join(s1.sandboxPath, "app.ts"), "export const version = 2\n", "utf8")
      await bundle.sessions.appendMessage({
        sessionId: s1.id,
        userId: "admin",
        role: "assistant",
        content: "Upgraded app.ts to version 2",
      })

      // --- B. Global Full-Text Search (⌘⇧F) ---
      const searchRes = await bundle.app.inject({
        method: "GET",
        url: "/api/sessions/search?q=telemetry+aggregator",
        headers,
      })
      assert.equal(searchRes.statusCode, 200)
      const searchData = searchRes.json() as {
        results: Array<{ sessionId: string; seq: number | null; role: string; snippet: string }>
      }
      assert.ok(searchData.results.length >= 2, "Must match both user & assistant messages across sessions")
      assert.ok(searchData.results.some((r) => r.sessionId === s1.id && r.seq === m1.seq))

      // --- C. Fork Session from message seq=2 (verifying checkpoint rollback to version = 1!) ---
      const forkRes = await bundle.app.inject({
        method: "POST",
        url: `/api/sessions/${s1.id}/fork`,
        headers,
        payload: { upToSeq: 2, title: "Alpha Fork Experiment" },
      })
      assert.equal(forkRes.statusCode, 200)
      const forkBody = forkRes.json() as {
        session: { id: string; title: string; sandboxPath: string; metadata: { forkedFrom?: { sessionId: string; upToSeq: number } } }
        copiedMessages: number
        checkpointRestored: boolean
      }
      assert.equal(forkBody.copiedMessages, 2)
      assert.equal(forkBody.checkpointRestored, true)
      assert.equal(forkBody.session.metadata.forkedFrom?.sessionId, s1.id)
      assert.equal(forkBody.session.metadata.forkedFrom?.upToSeq, 2)
      assert.equal(readFileSync(join(forkBody.session.sandboxPath, "app.ts"), "utf8"), "export const version = 1\n")
      // Source workspace remains untouched at version 2!
      assert.equal(readFileSync(join(s1.sandboxPath, "app.ts"), "utf8"), "export const version = 2\n")

      // --- D. Serverless Multi-Repo Git (NO PC Bridge online!) ---
      const repoAUrl = initBareRepoWithFile(dir, "frontend", "README.md", "# Frontend\n")
      const repoBUrl = initBareRepoWithFile(dir, "backend", "server.ts", "export const ok = true\n")

      const attachA = await bundle.app.inject({
        method: "POST",
        url: `/api/sessions/${s1.id}/git/repos`,
        headers,
        payload: { url: repoAUrl, mountPath: "repos/frontend", name: "frontend" },
      })
      assert.equal(attachA.statusCode, 200, attachA.body)
      const attachB = await bundle.app.inject({
        method: "POST",
        url: `/api/sessions/${s1.id}/git/repos`,
        headers,
        payload: { url: repoBUrl, mountPath: "repos/backend", name: "backend" },
      })
      assert.equal(attachB.statusCode, 200, attachB.body)

      const listRepos = await bundle.app.inject({
        method: "GET",
        url: `/api/sessions/${s1.id}/git/repos`,
        headers,
      })
      assert.equal(listRepos.statusCode, 200)
      const repos = (listRepos.json() as { repos: Array<{ mountPath: string; existsOnDisk: boolean }> }).repos
      assert.equal(repos.length, 2)
      assert.ok(repos.every((r) => r.existsOnDisk))

      // Edit file in repos/backend, inspect diff, stage, generate commit msg, commit & push!
      writeFileSync(join(s1.sandboxPath, "repos/backend/server.ts"), "export const ok = true\nexport const v = 2\n", "utf8")
      const stRes = await bundle.app.inject({
        method: "GET",
        url: `/api/sessions/${s1.id}/git/status?repo=repos/backend`,
        headers,
      })
      assert.equal(stRes.statusCode, 200)
      const stBody = stRes.json() as {
        files: Array<{ path: string; unstaged: boolean; unstagedAdditions?: number; additions?: number }>
        totals?: { unstagedAdditions: number; additions: number; deletions: number }
      }
      const serverFile = stBody.files.find((f) => f.path === "server.ts" && f.unstaged)
      assert.ok(serverFile)
      assert.equal(serverFile.unstagedAdditions, 1)
      assert.equal(serverFile.additions, 1)
      assert.equal(stBody.totals?.unstagedAdditions, 1)
      assert.equal(stBody.totals?.additions, 1)

      const diffRes = await bundle.app.inject({
        method: "GET",
        url: `/api/sessions/${s1.id}/git/diff?repo=repos/backend&path=server.ts`,
        headers,
      })
      assert.equal(diffRes.statusCode, 200)
      const diffBody = diffRes.json() as { diff: string; additions: number }
      assert.ok(diffBody.diff.includes("+export const v = 2"))
      assert.equal(diffBody.additions, 1)

      const stageRes = await bundle.app.inject({
        method: "POST",
        url: `/api/sessions/${s1.id}/git/stage`,
        headers,
        payload: { repo: "repos/backend", paths: ["server.ts"] },
      })
      assert.equal(stageRes.statusCode, 200)

      const genRes = await bundle.app.inject({
        method: "POST",
        url: `/api/sessions/${s1.id}/git/generate-commit-message`,
        headers,
        payload: { repo: "repos/backend" },
      })
      assert.equal(genRes.statusCode, 200)
      assert.ok((genRes.json() as { message: string }).message.length > 4)

      const commitRes = await bundle.app.inject({
        method: "POST",
        url: `/api/sessions/${s1.id}/git/commit`,
        headers,
        payload: { repo: "repos/backend", message: "feat: add v2 constant" },
      })
      assert.equal(commitRes.statusCode, 200)
      assert.ok((commitRes.json() as { hash: string }).hash.length >= 6)

      const pushRes = await bundle.app.inject({
        method: "POST",
        url: `/api/sessions/${s1.id}/git/sync`,
        headers,
        payload: { repo: "repos/backend", action: "push" },
      })
      assert.equal(pushRes.statusCode, 200, pushRes.body)

      const branchRes = await bundle.app.inject({
        method: "POST",
        url: `/api/sessions/${s1.id}/git/checkout`,
        headers,
        payload: { repo: "repos/backend", branch: "feat/test-branch", create: true },
      })
      assert.equal(branchRes.statusCode, 200)
      assert.equal((branchRes.json() as { repo: { branch: string } }).repo.branch, "feat/test-branch")

      // --- E. Scheduled & Event-Triggered Queue Items ---
      const trigRes = await bundle.app.inject({
        method: "POST",
        url: `/api/sessions/${s1.id}/messages`,
        headers,
        payload: {
          content: "Run nightly health summary",
          trigger: { kind: "cron", cronExpr: "0 9 * * *", label: "Daily 09:00" },
        },
      })
      assert.equal(trigRes.statusCode, 200)
      const trigBody = trigRes.json() as {
        queued: boolean
        queuedMessage: { id: string; trigger: { kind: string; fireAt: string } }
      }
      assert.equal(trigBody.queued, true, "Triggered message must ALWAYS enter queue even when session is idle")
      assert.equal(trigBody.queuedMessage.trigger.kind, "cron")
      assert.ok(Date.parse(trigBody.queuedMessage.trigger.fireAt) > Date.now())

      const quotaTrigRes = await bundle.app.inject({
        method: "POST",
        url: `/api/sessions/${s1.id}/messages`,
        headers,
        payload: {
          content: "Resume heavy refactor after quota reset",
          trigger: { kind: "quota_reset", minQuotaPct: 25, waitForReset: true, accountName: "Primary" },
        },
      })
      assert.equal(quotaTrigRes.statusCode, 200)

      const autoListRes = await bundle.app.inject({
        method: "GET",
        url: "/api/automations",
        headers,
      })
      assert.equal(autoListRes.statusCode, 200)
      assert.equal((autoListRes.json() as { automations: unknown[] }).automations.length, 2)

      // Pause & resume trigger via PATCH /queue/:itemId
      const pauseRes = await bundle.app.inject({
        method: "PATCH",
        url: `/api/sessions/${s1.id}/queue/${trigBody.queuedMessage.id}`,
        headers,
        payload: {
          trigger: { ...trigBody.queuedMessage.trigger, paused: true },
        },
      })
      assert.equal(pauseRes.statusCode, 200)
      assert.equal((pauseRes.json() as { item: { trigger: { paused: boolean } } }).item.trigger.paused, true)

      // --- F. Prompt & Slash Templates CRUD ---
      const tplListRes = await bundle.app.inject({ method: "GET", url: "/api/templates", headers })
      assert.equal(tplListRes.statusCode, 200)
      const builtins = (tplListRes.json() as { templates: Array<{ slug: string; isBuiltin?: boolean }> }).templates
      assert.ok(builtins.some((t) => t.slug === "review" && t.isBuiltin))

      const tplCreateRes = await bundle.app.inject({
        method: "POST",
        url: "/api/templates",
        headers,
        payload: {
          slug: "ship-pr",
          title: "Ship PR Checklist",
          content: "Verify {{branch:main}}, run {{cmd:npm test}}, and summarize diff.",
          category: "git",
        },
      })
      assert.equal(tplCreateRes.statusCode, 200)
      const createdTpl = (tplCreateRes.json() as { template: { id: string; slug: string } }).template
      assert.equal(createdTpl.slug, "ship-pr")

      const tplPatchRes = await bundle.app.inject({
        method: "PATCH",
        url: `/api/templates/${createdTpl.id}`,
        headers,
        payload: { title: "Ship PR v2" },
      })
      assert.equal(tplPatchRes.statusCode, 200)
      assert.equal((tplPatchRes.json() as { template: { title: string } }).template.title, "Ship PR v2")

      const tplUseRes = await bundle.app.inject({
        method: "POST",
        url: `/api/templates/${createdTpl.id}/use`,
        headers,
      })
      assert.equal(tplUseRes.statusCode, 200)

      const tplDelRes = await bundle.app.inject({
        method: "DELETE",
        url: `/api/templates/${createdTpl.id}`,
        headers,
      })
      assert.equal(tplDelRes.statusCode, 200)

      // --- G. Single-message delete (without deleting paired reply, subsequent messages, or files) ---
      const delSessRes = await bundle.app.inject({
        method: "POST",
        url: "/api/sessions",
        headers,
        payload: { title: "Delete Single Msg Test", model: "auto" },
      })
      assert.equal(delSessRes.statusCode, 200)
      const delSess = (delSessRes.json() as { session: { id: string; sandboxPath: string } }).session
      writeFileSync(join(delSess.sandboxPath, "keep.txt"), "do-not-revert", "utf8")

      const u1 = await bundle.sessions.appendMessage({ sessionId: delSess.id, role: "user", content: "Prompt one" })
      const a1 = await bundle.sessions.appendMessage({ sessionId: delSess.id, role: "assistant", content: "Answer one" })
      const u2 = await bundle.sessions.appendMessage({ sessionId: delSess.id, role: "user", content: "Prompt two" })
      const a2Tool = await bundle.sessions.appendMessage({
        sessionId: delSess.id,
        role: "assistant",
        content: "",
        toolCalls: [{ id: "tc_1", name: "read_file", arguments: "{}" }],
      })
      const a2Res = await bundle.sessions.appendMessage({
        sessionId: delSess.id,
        role: "tool",
        toolCallId: "tc_1",
        toolName: "read_file",
        content: "ok",
      })
      const a2Final = await bundle.sessions.appendMessage({ sessionId: delSess.id, role: "assistant", content: "Answer two" })
      const u3 = await bundle.sessions.appendMessage({ sessionId: delSess.id, role: "user", content: "Prompt three" })

      // 1) Delete ONLY user message u1 — Answer one and everything after MUST survive!
      const delUserRes = await bundle.app.inject({
        method: "DELETE",
        url: `/api/sessions/${delSess.id}/messages/${u1.id}?scope=single`,
        headers,
      })
      assert.equal(delUserRes.statusCode, 200)
      const delUserBody = delUserRes.json() as { ok: boolean; removedMessages: number; removedIds: string[] }
      assert.equal(delUserBody.ok, true)
      assert.deepEqual(delUserBody.removedIds, [u1.id])

      const afterUserDel = await bundle.sessions.listMessages(delSess.id)
      assert.deepEqual(
        afterUserDel.map((m) => m.id),
        [a1.id, u2.id, a2Tool.id, a2Res.id, a2Final.id, u3.id]
      )
      assert.equal(readFileSync(join(delSess.sandboxPath, "keep.txt"), "utf8"), "do-not-revert")

      // 2) Delete ONLY assistant turn #2 (via a2Final, scope=turn) — u2, a1, and u3 MUST survive!
      const delTurnRes = await bundle.app.inject({
        method: "DELETE",
        url: `/api/sessions/${delSess.id}/messages/${a2Final.id}?scope=turn`,
        headers,
      })
      assert.equal(delTurnRes.statusCode, 200)
      const delTurnBody = delTurnRes.json() as { ok: boolean; removedIds: string[] }
      assert.equal(delTurnBody.ok, true)
      assert.deepEqual(new Set(delTurnBody.removedIds), new Set([a2Tool.id, a2Res.id, a2Final.id]))

      const afterTurnDel = await bundle.sessions.listMessages(delSess.id)
      assert.deepEqual(
        afterTurnDel.map((m) => m.id),
        [a1.id, u2.id, u3.id]
      )
    } finally {
      await bundle.close()
    }
  })
})
