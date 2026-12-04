import assert from "node:assert/strict"
import { existsSync, mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs"
import { tmpdir } from "node:os"
import { join } from "node:path"
import { test } from "node:test"
import { SandboxManager } from "../src/agent/sandbox.js"
import type { EngineEnv } from "../src/config/env.js"
import type { EngineDatabase } from "../src/db/database.js"

function createManager(root: string): SandboxManager {
  const env = { sandboxRoot: root, dataDir: join(root, ".data") } as unknown as EngineEnv
  return new SandboxManager(env, {} as unknown as EngineDatabase)
}

test("deleteFile deletes a whole directory recursively (regression: temp/pc-files/tmp)", () => {
  const root = mkdtempSync(join(tmpdir(), "lg-sandbox-delete-"))
  try {
    const manager = createManager(root)
    mkdirSync(join(root, "pc-files", "tmp", "nested"), { recursive: true })
    writeFileSync(join(root, "pc-files", "tmp", "nested", "file.txt"), "hello")
    writeFileSync(join(root, "pc-files", "keep.txt"), "keep")

    const res = manager.deleteFile(root, "pc-files/tmp")

    assert.equal(res.deleted, true)
    assert.equal(res.path, "pc-files/tmp")
    assert.equal(existsSync(join(root, "pc-files", "tmp")), false)
    // Sibling entries must survive a folder delete
    assert.equal(existsSync(join(root, "pc-files", "keep.txt")), true)
  } finally {
    rmSync(root, { recursive: true, force: true })
  }
})

test("deleteFile refuses to escape the sandbox root", () => {
  const root = mkdtempSync(join(tmpdir(), "lg-sandbox-guard-"))
  try {
    const manager = createManager(root)
    assert.throws(() => manager.deleteFile(root, "../outside.txt"), /Path traversal blocked/)
    assert.throws(() => manager.deleteEntry(root, ""), /Cannot delete the sandbox root directory/)
  } finally {
    rmSync(root, { recursive: true, force: true })
  }
})
