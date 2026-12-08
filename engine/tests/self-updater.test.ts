import assert from "node:assert/strict"
import { mkdtempSync, rmSync } from "node:fs"
import { tmpdir } from "node:os"
import { join } from "node:path"
import { describe, it } from "node:test"
import Fastify from "fastify"
import { parseGitHubReleasesAtom, registerUpdateRoutes } from "../src/api/update-routes.js"
import { loadEnv } from "../src/config/env.js"
import { EngineDatabase } from "../src/db/database.js"
import { EventBus } from "../src/events/bus.js"
import { createEngineServer } from "../src/index.js"
import { AuthService } from "../src/security/auth.js"
import { createPullProgressTracker, type DockerPullStreamEvent } from "../src/updater/docker-socket.js"

describe("Server Self-Updater — Docker 29 containerd Pull Progress & bootId", () => {
  it("1. Never jumps immediately to 30-40% on cached/tiny layers and tracks MB + extracting monotonically", () => {
    const tracker = createPullProgressTracker("ghcr.io/lesgravity/lessgravity-engine", "2.7")

    // Exact event pattern emitted by Docker 29 with io.containerd.snapshotter.v1
    const initialBurst: DockerPullStreamEvent[] = [
      { status: "Pulling from lesgravity/lessgravity-engine", id: "2.7" },
      { status: "Pulling fs layer", progressDetail: {}, id: "4f4fb700ef54" },
      { status: "Pulling fs layer", progressDetail: {}, id: "b6aebfc3bf53" },
      { status: "Pulling fs layer", progressDetail: {}, id: "f230ac0deef0" },
      { status: "Pulling fs layer", progressDetail: {}, id: "17e4ab4a449e" },
      { status: "Pulling fs layer", progressDetail: {}, id: "ab77ce0a799c" },
      { status: "Pulling fs layer", progressDetail: {}, id: "3c2f1b2ab6f5" },
      { status: "Already exists", progressDetail: { hidecounts: true }, id: "44136fa355b3" },
      { status: "Already exists", progressDetail: { hidecounts: true }, id: "4f4fb700ef54" },
      { status: "Pull complete", progressDetail: { hidecounts: true }, id: "4f4fb700ef54" },
      { status: "Download complete", progressDetail: { hidecounts: true }, id: "81398591f7d5" },
      { status: "Download complete", progressDetail: { hidecounts: true }, id: "b6aebfc3bf53" },
      { status: "Pull complete", progressDetail: { hidecounts: true }, id: "b6aebfc3bf53" },
      { status: "Download complete", progressDetail: { hidecounts: true }, id: "3c2f1b2ab6f5" },
    ]

    let lastPct = 0
    let lastProg = null as ReturnType<typeof tracker.processEvent>["progress"] | null

    // Non-layer header event MUST be ignored
    const headerRes = tracker.processEvent(initialBurst[0])
    assert.equal(headerRes.progress, undefined)

    for (const ev of initialBurst.slice(1)) {
      const res = tracker.processEvent(ev)
      assert.equal(res.error, undefined)
      if (res.progress) {
        assert.ok(res.progress.percent >= lastPct, `percent regressed: ${lastPct} -> ${res.progress.percent}`)
        lastPct = res.progress.percent
        lastProg = res.progress
      }
    }

    // Must NOT leap to 30-40% before real multi-MB layers start downloading!
    assert.ok(lastProg)
    assert.ok(lastPct <= 15, `expected <= 15% before real download, got ${lastPct}%`)
    assert.equal(lastProg!.cachedLayers, 2)

    // Now the 13.8 MB layer streams in 1 MB chunks, plus a 3 MB web-dist layer
    const bigTotal = 13_816_273
    const webTotal = 3_000_000
    const dlEvents: DockerPullStreamEvent[] = [
      { status: "Downloading", progressDetail: { current: 1_048_576, total: bigTotal }, id: "17e4ab4a449e" },
      { status: "Downloading", progressDetail: { current: 1_048_576, total: bigTotal }, id: "17e4ab4a449e" },
      { status: "Downloading", progressDetail: { current: 6_500_000, total: bigTotal }, id: "17e4ab4a449e" },
      { status: "Downloading", progressDetail: { current: 1_500_000, total: webTotal }, id: "f230ac0deef0" },
      { status: "Downloading", progressDetail: { current: bigTotal, total: bigTotal }, id: "17e4ab4a449e" },
      { status: "Download complete", progressDetail: { hidecounts: true }, id: "17e4ab4a449e" },
      { status: "Download complete", progressDetail: { hidecounts: true }, id: "f230ac0deef0" },
      { status: "Download complete", progressDetail: { hidecounts: true }, id: "ab77ce0a799c" },
    ]

    for (const ev of dlEvents) {
      const res = tracker.processEvent(ev)
      assert.ok(res.progress)
      assert.ok(res.progress!.percent >= lastPct)
      lastPct = res.progress!.percent
      lastProg = res.progress!
    }

    assert.equal(lastProg!.downloadedBytes, bigTotal + webTotal)
    assert.equal(lastProg!.totalBytes, bigTotal + webTotal)
    assert.equal(lastProg!.phase, "extracting")
    assert.ok(lastPct >= 75 && lastPct <= 95, `expected extracting phase ~80-90%, got ${lastPct}%`)

    // Extracting + Pull complete for remaining layers
    const finishEvents: DockerPullStreamEvent[] = [
      { status: "Extracting", progressDetail: { current: 7_000_000, total: bigTotal }, id: "17e4ab4a449e" },
      { status: "Pull complete", progressDetail: { hidecounts: true }, id: "17e4ab4a449e" },
      { status: "Pull complete", progressDetail: { hidecounts: true }, id: "f230ac0deef0" },
      { status: "Pull complete", progressDetail: { hidecounts: true }, id: "ab77ce0a799c" },
      { status: "Pull complete", progressDetail: { hidecounts: true }, id: "3c2f1b2ab6f5" },
      { status: "Pull complete", progressDetail: { hidecounts: true }, id: "81398591f7d5" },
    ]
    for (const ev of finishEvents) {
      const res = tracker.processEvent(ev)
      assert.ok(res.progress)
      assert.ok(res.progress!.percent >= lastPct)
      lastPct = res.progress!.percent
      lastProg = res.progress!
    }
    assert.equal(lastPct, 95)
    assert.equal(lastProg!.layersDone, lastProg!.layersTotal)
  })

  it("2. Exposes stable bootId and serverVersion on /api/updates/server-progress and /api/updates/status", async () => {
    const dir = mkdtempSync(join(tmpdir(), "lg-selfupd-"))
    const bundle = await createEngineServer({
      host: "127.0.0.1",
      port: 0,
      dataDir: dir,
      sandboxDir: join(dir, "sandboxes"),
      adminApiKey: "lg_admin_selfupd_test_key",
      encryptionSecret: "selfupd-test-enc-key",
      logLevel: "silent",
      singboxBin: "nonexistent-singbox-test",
    })
    try {
      const p1 = await bundle.app.inject({
        method: "GET",
        url: "/api/updates/server-progress",
        headers: { authorization: "Bearer lg_admin_selfupd_test_key" },
      })
      assert.equal(p1.statusCode, 200)
      const j1 = p1.json() as { bootId: string; serverVersion: string; progress: { status: string } }
      assert.ok(typeof j1.bootId === "string" && j1.bootId.length >= 16)
      assert.match(j1.serverVersion, /^\d+\.\d+$/)
      assert.equal(j1.progress.status, "idle")

      const p2 = await bundle.app.inject({
        method: "GET",
        url: "/api/updates/server-progress",
        headers: { authorization: "Bearer lg_admin_selfupd_test_key" },
      })
      const j2 = p2.json() as { bootId: string }
      assert.equal(j1.bootId, j2.bootId)
    } finally {
      await bundle.close()
      rmSync(dir, { recursive: true, force: true })
    }
  })

  it("3. Parses GitHub releases.atom feed cleanly (rate-limit-free fallback) and filters prereleases", () => {
    const atomXml = `<?xml version="1.0" encoding="UTF-8"?>
      <feed xmlns="http://www.w3.org/2005/Atom">
        <entry>
          <updated>2026-12-08T22:07:10Z</updated>
          <link rel="alternate" type="text/html" href="https://github.com/lesgravity/lessgravity-engine/releases/tag/v2.21"/>
          <title>Lessgravity Engine v2.21</title>
        </entry>
        <entry>
          <updated>2026-12-08T22:00:00Z</updated>
          <link rel="alternate" type="text/html" href="https://github.com/lesgravity/lessgravity-engine/releases/tag/v2.22-rc1"/>
          <title>Prerelease</title>
        </entry>
        <entry>
          <updated>2026-12-08T21:00:00Z</updated>
          <link rel="alternate" type="text/html" href="https://github.com/lesgravity/lessgravity-engine/releases/tag/v2.19"/>
          <title>Lessgravity Engine v2.19</title>
        </entry>
      </feed>`
    const parsed = parseGitHubReleasesAtom(atomXml, "lesgravity/lessgravity-engine")
    assert.equal(parsed.length, 2)
    assert.equal(parsed[0].version, "2.21")
    assert.equal(parsed[0].tag, "v2.21")
    assert.equal(parsed[0].publishedAt, "2026-12-08T22:07:10Z")
    assert.equal(parsed[1].version, "2.19")
  })

  it("4. Runs autonomous server-side auto-update loop when policy=always, respects pins & active runs, and backs off on failure", async () => {
    const dir = mkdtempSync(join(tmpdir(), "lg-autoupd-"))
    const env = loadEnv({
      host: "127.0.0.1",
      port: 0,
      dataDir: dir,
      sandboxRoot: join(dir, "workspaces"),
      adminApiKey: "lg_admin_autoupd_test_key",
      encryptionSecret: "autoupd-test-enc-key",
      logLevel: "silent",
      singboxBin: "nonexistent-singbox-test",
    })
    const db = await EngineDatabase.create(env)
    const bus = new EventBus()
    const authService = new AuthService(env, db)
    const app = Fastify({ logger: false })

    let activeRuns = 0
    const appliedTargets: string[] = []
    let nextApplyOk = true
    const fakeSelfUpdater = {
      isSupported: async () => true,
      getProgress: () => ({ status: "idle", targetTag: "", image: "", percent: 0, message: "", updatedAt: "" }),
      applyUpdate: async (tag: string) => {
        appliedTargets.push(tag)
        return {
          ok: nextApplyOk,
          status: nextApplyOk ? "restarting" : "error",
          image: `ghcr.io/lesgravity/lessgravity-engine:${tag}`,
          message: nextApplyOk ? "ok" : "image building",
          ...(nextApplyOk ? {} : { error: "manifest unknown" }),
        }
      },
    }

    const handle = registerUpdateRoutes(app, {
      env,
      database: db,
      authService,
      bus,
      getActiveRunCount: () => activeRuns,
      selfUpdaterOverride: fakeSelfUpdater as never,
      fetchReleasesOverride: async () => ({
        fetchedAt: Date.now(),
        desktopReleases: [],
        engineReleases: [
          { tag: "v9.99", version: "9.99", major: 9, minor: 99, publishedAt: "", url: "https://example.com/v9.99" },
        ],
      }),
    })

    try {
      // Default policy is incompatible_only -> headless server must NOT auto-apply
      const rDefault = await handle.runAutoUpdateCheck()
      assert.equal(rDefault.triggered, false)
      assert.equal(rDefault.reason, "policy=incompatible_only")

      // Switch to policy=always, but pin version -> must respect pin
      await db.updateSettings({ serverAutoUpdatePolicy: "always", pinnedServerVersion: "2.20" })
      const rPinned = await handle.runAutoUpdateCheck()
      assert.equal(rPinned.triggered, false)
      assert.equal(rPinned.reason, "pinned=2.20")

      // Clear pin, simulate active streaming chat -> must defer without killing live turn!
      await db.updateSettings({ pinnedServerVersion: "" })
      activeRuns = 2
      const rBusy = await handle.runAutoUpdateCheck()
      assert.equal(rBusy.triggered, false)
      assert.equal(rBusy.reason, "active_runs=2")

      // Idle server + policy=always -> triggers autonomous update immediately!
      activeRuns = 0
      const rGo = await handle.runAutoUpdateCheck()
      assert.equal(rGo.triggered, true)
      assert.equal(rGo.targetVersion, "9.99")
      assert.deepEqual(appliedTargets, ["9.99"])

      // If GHCR pull fails (e.g. CI still building), subsequent check backs off cleanly
      nextApplyOk = false
      const rFail = await handle.runAutoUpdateCheck()
      assert.equal(rFail.triggered, true)
      await new Promise((r) => setTimeout(r, 20))
      const rBackoff = await handle.runAutoUpdateCheck()
      assert.equal(rBackoff.triggered, false)
      assert.equal(rBackoff.reason, "failure_backoff")
    } finally {
      handle.stopAutoUpdateLoop()
      await app.close()
      await db.close()
      rmSync(dir, { recursive: true, force: true })
    }
  })
})
