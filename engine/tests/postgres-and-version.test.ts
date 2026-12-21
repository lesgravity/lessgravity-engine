import assert from "node:assert/strict"
import { existsSync, mkdtempSync, rmSync } from "node:fs"
import { tmpdir } from "node:os"
import { join } from "node:path"
import { after, describe, it } from "node:test"
import type { EngineEnv } from "../src/config/env.js"
import {
  areVersionsCompatible,
  compareTwoDigitVersions,
  ENGINE_VERSION,
  findLatestCommonRelease,
  formatTwoDigitVersion,
  parseTwoDigitVersion,
} from "../src/config/version.js"
import { EngineDatabase } from "../src/db/database.js"
import { toPgPlaceholders } from "../src/db/pg-driver.js"

function makeTestEnv(dataDir: string): EngineEnv {
  return {
    host: "127.0.0.1",
    port: 0,
    publicUrl: "http://127.0.0.1:0",
    dataDir,
    sandboxRoot: join(dataDir, "workspaces"),
    webDistDir: join(dataDir, "no-web-dist"),
    adminApiKey: "test-pg-admin-key",
    encryptionSecret: "test-pg-secret",
    databaseUrl: "",
    singboxBin: "sing-box",
    xrayBin: "xray",
    singboxBasePort: 23800,
    defaultDohServers: ["https://1.1.1.1/dns-query"],
    forceIpv4: true,
    localDeploy: true,
    maxBodyMb: 10,
    logLevel: "silent",
    googleOAuthClientId: "",
    googleOAuthClientSecret: "",
  }
}

describe("PostgreSQL Driver, Persistence, Legacy SQLite Migration & 2-Digit Versioning", () => {
  const dirsToClean: string[] = []

  after(() => {
    for (const d of dirsToClean) {
      rmSync(d, { recursive: true, force: true })
    }
  })

  it("translates `?` placeholders to PostgreSQL `$N` while preserving string literals and comments", () => {
    const sql =
      "SELECT * FROM sessions WHERE title = ? AND note != 'really?' -- trailing?\nAND status = ?"
    const converted = toPgPlaceholders(sql)
    assert.equal(
      converted,
      "SELECT * FROM sessions WHERE title = $1 AND note != 'really?' -- trailing?\nAND status = $2"
    )
  })

  it("initializes genuine PostgreSQL schema (PGlite), persists settings & plugins across restarts", async () => {
    const dataDir = mkdtempSync(join(tmpdir(), "lg-pg-persist-"))
    dirsToClean.push(dataDir)

    const db1 = await EngineDatabase.create(makeTestEnv(dataDir))
    const info = db1.getBackendInfo()
    assert.equal(info.backend, "pglite")
    assert.ok(info.version.toLowerCase().includes("postgres"))

    const tables = await db1.query<{ table_name: string }>(
      "SELECT table_name FROM information_schema.tables WHERE table_schema = 'public'"
    )
    const names = new Set(tables.map((t) => t.table_name))
    assert.ok(names.has("users"))
    assert.ok(names.has("sessions"))
    assert.ok(names.has("session_messages"))
    assert.ok(names.has("projects"))
    assert.ok(names.has("installed_plugins"))
    assert.ok(names.has("server_settings"))

    await db1.updateSettings({
      serverName: "PG Verified Server",
      maxTerminalsPerSession: 11,
      serverAutoUpdateEnabled: false,
      pinnedServerVersion: "2.0",
    })
    await db1.close()

    // Reopen fresh instance from the same pgdata directory and verify persistence
    const db2 = await EngineDatabase.create(makeTestEnv(dataDir))
    const loaded = db2.getSettings()
    assert.equal(loaded.serverName, "PG Verified Server")
    assert.equal(loaded.maxTerminalsPerSession, 11)
    assert.equal(loaded.serverAutoUpdateEnabled, false)
    assert.equal(loaded.pinnedServerVersion, "2.0")
    await db2.close()
  })

  it("automatically migrates legacy lessgravity.sqlite data into PostgreSQL on first boot", async () => {
    const dataDir = mkdtempSync(join(tmpdir(), "lg-pg-migrate-"))
    dirsToClean.push(dataDir)
    const sqlitePath = join(dataDir, "lessgravity.sqlite")

    // Create a synthetic legacy SQLite file via Node 22 built-in node:sqlite
    const { DatabaseSync } = await import("node:sqlite")
    const legacy = new DatabaseSync(sqlitePath)
    legacy.exec(`
      CREATE TABLE server_settings (key TEXT PRIMARY KEY, value_json TEXT NOT NULL, updated_at TEXT NOT NULL);
      CREATE TABLE projects (
        id TEXT PRIMARY KEY, user_id TEXT NOT NULL, name TEXT NOT NULL,
        root_path TEXT NOT NULL DEFAULT '', description TEXT NOT NULL DEFAULT '',
        default_model TEXT NOT NULL DEFAULT '', default_system_prompt TEXT NOT NULL DEFAULT '',
        default_permission_mode TEXT NOT NULL DEFAULT '', created_at TEXT NOT NULL, updated_at TEXT NOT NULL
      );
      CREATE TABLE sessions (
        id TEXT PRIMARY KEY, user_id TEXT NOT NULL, project_id TEXT, title TEXT NOT NULL,
        model TEXT NOT NULL, status TEXT NOT NULL, sandbox_path TEXT NOT NULL,
        system_prompt TEXT NOT NULL, metadata_json TEXT NOT NULL, created_at TEXT NOT NULL, updated_at TEXT NOT NULL
      );
    `)
    const now = new Date().toISOString()
    legacy
      .prepare("INSERT INTO server_settings (key, value_json, updated_at) VALUES (?, ?, ?)")
      .run("core", JSON.stringify({ serverName: "Migrated From SQLite" }), now)
    legacy
      .prepare(
        "INSERT INTO projects (id, user_id, name, root_path, description, default_model, default_system_prompt, default_permission_mode, created_at, updated_at) VALUES (?, ?, ?, ?, '', '', '', '', ?, ?)"
      )
      .run("proj_legacy_1", "admin", "Legacy Project", "/workspace/legacy", now, now)
    legacy
      .prepare(
        "INSERT INTO sessions (id, user_id, project_id, title, model, status, sandbox_path, system_prompt, metadata_json, created_at, updated_at) VALUES (?, ?, ?, ?, ?, ?, ?, '', '{}', ?, ?)"
      )
      .run("sess_legacy_1", "admin", "proj_legacy_1", "Legacy Chat", "auto", "idle", join(dataDir, "sb"), now, now)
    legacy.close()

    const db = await EngineDatabase.create(makeTestEnv(dataDir))
    assert.equal(db.getSettings().serverName, "Migrated From SQLite")
    const proj = await db.queryOne<{ id: string; name: string }>(
      "SELECT id, name FROM projects WHERE id = ?",
      ["proj_legacy_1"]
    )
    assert.equal(proj?.name, "Legacy Project")
    const sess = await db.queryOne<{ id: string; title: string }>(
      "SELECT id, title FROM sessions WHERE id = ?",
      ["sess_legacy_1"]
    )
    assert.equal(sess?.title, "Legacy Chat")
    // Legacy SQLite should be archived to .migrated so migration runs only once
    assert.equal(existsSync(sqlitePath), false)
    assert.equal(existsSync(`${sqlitePath}.migrated`), true)
    await db.close()
  })

  it("enforces 2-digit MAJOR.MINOR compatibility rules and resolves latest common releases", () => {
    assert.match(ENGINE_VERSION, /^\d+\.\d+$/)
    assert.deepEqual(parseTwoDigitVersion("v2.3.9"), {
      major: 2,
      minor: 3,
      display: "2.3",
      raw: "v2.3.9",
    })
    assert.equal(formatTwoDigitVersion("2.0.0"), "2.0")
    assert.equal(formatTwoDigitVersion("v3.14"), "3.14")

    // First digit ONLY determines compatibility; minor differences NEVER break compatibility
    assert.equal(areVersionsCompatible("2.0", "2.0"), true)
    assert.equal(areVersionsCompatible("2.0", "2.9"), true)
    assert.equal(areVersionsCompatible("v2.4", "2.1"), true)
    assert.equal(areVersionsCompatible("2.0", "1.9"), false)
    assert.equal(areVersionsCompatible("3.0", "2.9"), false)

    assert.equal(compareTwoDigitVersions("2.1", "2.10"), -1)
    assert.equal(compareTwoDigitVersions("3.0", "2.99"), 1)
    assert.equal(compareTwoDigitVersions("2.5", "v2.5.0"), 0)

    // Latest common release picks highest shared MAJOR with highest MINOR per side
    const common = findLatestCommonRelease(
      ["3.1", "2.4", "2.1", "1.9"],
      ["2.6", "2.2", "1.8"]
    )
    assert.deepEqual(common, {
      major: 2,
      clientVersion: "2.4",
      serverVersion: "2.6",
    })

    // No shared major returns null
    assert.equal(findLatestCommonRelease(["3.0"], ["2.0"]), null)
  })

  it("backfills $0 subscription request_logs rows with API-equivalent costs on startup migration", async () => {
    const dir = mkdtempSync(join(tmpdir(), "lg-pg-subcost-"))
    dirsToClean.push(dir)
    const env = makeTestEnv(dir)
    const db1 = await EngineDatabase.create(env)
    const now = new Date().toISOString()
    await db1.execute(
      `INSERT INTO request_logs
       (id, timestamp, user_id, protocol, requested_model, resolved_model, provider, status_code, latency_ms, input_tokens, output_tokens, cached_tokens, estimated_cost_usd, cost_currency, cost_native, cost_source)
       VALUES
       ('log_sub_1', ?, 'admin', 'agent_session', 'gemini-3-pro', 'gemini-3-pro', 'antigravity', 200, 500, 10000, 500, 0, 0, 'USD', 0, 'subscription'),
       ('log_api_1', ?, 'admin', 'agent_session', 'deepseek-chat', 'deepseek-chat', 'deepseek', 200, 400, 10000, 500, 8000, 0.05, 'USD', 0.05, 'estimated')`,
      [now, now]
    )
    await db1.close()

    // Re-open database so startup migration runs
    const db2 = await EngineDatabase.create(env)
    const subRow = await db2.queryOne<{ estimated_cost_usd: number; cost_source: string }>(
      "SELECT estimated_cost_usd, cost_source FROM request_logs WHERE id = 'log_sub_1'"
    )
    const apiRow = await db2.queryOne<{ estimated_cost_usd: number; cached_tokens: number }>(
      "SELECT estimated_cost_usd, cached_tokens FROM request_logs WHERE id = 'log_api_1'"
    )
    assert.ok(Number(subRow?.estimated_cost_usd) > 0, "Expected $0 subscription log to be backfilled with API-equivalent cost")
    assert.equal(Number(apiRow?.estimated_cost_usd), 0.05)
    assert.equal(Number(apiRow?.cached_tokens), 8000)
    await db2.close()
  })
})
