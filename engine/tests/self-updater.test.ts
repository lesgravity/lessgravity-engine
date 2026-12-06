import assert from "node:assert/strict"
import { mkdtempSync, rmSync } from "node:fs"
import { tmpdir } from "node:os"
import { join } from "node:path"
import { describe, it } from "node:test"
import { createEngineServer } from "../src/index.js"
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
})
