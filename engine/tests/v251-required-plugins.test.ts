import assert from "node:assert/strict"
import { mkdtempSync, rmSync } from "node:fs"
import { tmpdir } from "node:os"
import { join } from "node:path"
import { describe, it } from "node:test"
import { createEngineServer } from "../src/index.js"

const ADMIN = "lg_admin_required_plugins_key"

async function boot() {
  const dir = mkdtempSync(join(tmpdir(), "lg-required-plg-"))
  const bundle = await createEngineServer({
    host: "127.0.0.1",
    port: 0,
    dataDir: dir,
    sandboxDir: join(dir, "sandboxes"),
    adminApiKey: ADMIN,
    encryptionSecret: "required-plugins-enc-secret-test",
    logLevel: "silent",
    singboxBin: "nonexistent-singbox-test",
  })
  return { bundle, dir }
}

const auth = { authorization: `Bearer ${ADMIN}` }

function requiredManifest(name: string) {
  return JSON.stringify({
    name,
    version: "1.0.0",
    description: "critical plugin",
    required: true,
    riskWarning: "Отключение опасно.",
  })
}

describe("v2.51: required plugins need explicit risk confirmation", () => {
  it("blocks disable/delete of manifest.required plugins until confirmed", async () => {
    const { bundle, dir } = await boot()
    try {
      const inst = await bundle.app.inject({
        method: "POST",
        url: "/api/plugins",
        headers: auth,
        payload: { files: { "lessgravity-plugin.json": requiredManifest("critical-one") }, scope: "global" },
      })
      assert.equal(inst.statusCode, 200)
      const plugin = (inst.json() as { plugin: { id: string; manifest: { required?: boolean } } }).plugin
      assert.equal(plugin.manifest.required, true)

      const blockedOff = await bundle.app.inject({
        method: "PATCH",
        url: `/api/plugins/${plugin.id}`,
        headers: auth,
        payload: { enabled: false },
      })
      assert.equal(blockedOff.statusCode, 409)
      assert.equal((blockedOff.json() as { error: { code: string } }).error.code, "PLUGIN_REQUIRED_CONFIRM")

      const confirmedOff = await bundle.app.inject({
        method: "PATCH",
        url: `/api/plugins/${plugin.id}`,
        headers: auth,
        payload: { enabled: false, confirmRisk: true },
      })
      assert.equal(confirmedOff.statusCode, 200)
      assert.equal((confirmedOff.json() as { plugin: { enabled: boolean } }).plugin.enabled, false)

      // enabling never needs confirmation
      const on = await bundle.app.inject({
        method: "PATCH",
        url: `/api/plugins/${plugin.id}`,
        headers: auth,
        payload: { enabled: true },
      })
      assert.equal(on.statusCode, 200)

      const blockedDel = await bundle.app.inject({ method: "DELETE", url: `/api/plugins/${plugin.id}`, headers: auth })
      assert.equal(blockedDel.statusCode, 409)
      const del = await bundle.app.inject({
        method: "DELETE",
        url: `/api/plugins/${plugin.id}?confirmRisk=1`,
        headers: auth,
      })
      assert.equal(del.statusCode, 200)
    } finally {
      await bundle.close()
      rmSync(dir, { recursive: true, force: true })
    }
  })

  it("migrates the legacy lessgravity-antigravity-fix plugin in place and does not reinstall a removed one", async () => {
    const { bundle, dir } = await boot()
    const realFetch = globalThis.fetch
    globalThis.fetch = (async () => {
      throw new Error("offline (test)")
    }) as typeof fetch
    try {
      const legacy = await bundle.plugins.installPlugin(
        {
          slug: "lesgravity-lessgravity-antigravity-fix",
          files: {
            "lessgravity-plugin.json": JSON.stringify({ name: "lessgravity-antigravity-fix", version: "1.3.3", description: "old" }),
          },
          source: "github",
          sourceUrl: "https://github.com/lesgravity/lessgravity-antigravity-fix",
        },
        { userId: null, isShared: true, source: "github", sourceUrl: "https://github.com/lesgravity/lessgravity-antigravity-fix" }
      )
      await bundle.plugins.ensureRequiredPlugins(99) // 99 = never schedule retries

      const migrated = await bundle.plugins.getById(legacy.id)
      assert.ok(migrated)
      assert.equal(migrated!.slug, "antigravity-fix")
      assert.equal(migrated!.name, "antigravity-fix")
      assert.equal(migrated!.sourceUrl, "https://github.com/lesgravity/antigravity-fix")

      // removed on purpose -> marker prevents silent reinstall
      await bundle.plugins.deletePlugin(legacy.id)
      await bundle.plugins.ensureRequiredPlugins(99)
      const all = await bundle.database.query<{ slug: string }>("SELECT slug FROM installed_plugins WHERE slug = 'antigravity-fix'")
      assert.equal(all.length, 0)
    } finally {
      globalThis.fetch = realFetch
      await bundle.close()
      rmSync(dir, { recursive: true, force: true })
    }
  })
})
