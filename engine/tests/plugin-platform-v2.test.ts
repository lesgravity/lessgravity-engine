import assert from "node:assert/strict"
import { mkdtempSync, rmSync } from "node:fs"
import { createServer, type IncomingMessage, type ServerResponse } from "node:http"
import { tmpdir } from "node:os"
import { join } from "node:path"
import { describe, it } from "node:test"
import { createEngineServer } from "../src/index.js"
import { parsePluginFiles, sanitizePluginFiles } from "../src/plugins/parser.js"

function mkTempDir(prefix: string): string {
  return mkdtempSync(join(tmpdir(), prefix))
}

async function createTestBundle(dataDir: string) {
  return await createEngineServer({
    host: "127.0.0.1",
    port: 0,
    dataDir,
    sandboxDir: join(dataDir, "sandboxes"),
    adminApiKey: "lg_admin_platform_v2_secret_key",
    encryptionSecret: "platform-v2-enc-secret-test-key",
    logLevel: "silent",
    singboxBin: "nonexistent-singbox-test",
  })
}

async function createUserAndKey(
  bundle: Awaited<ReturnType<typeof createTestBundle>>,
  username: string
): Promise<{ userId: string; apiKey: string }> {
  const res = await bundle.app.inject({
    method: "POST",
    url: "/api/users",
    headers: { authorization: "Bearer lg_admin_platform_v2_secret_key" },
    payload: {
      username,
      displayName: username,
      role: "user",
      quotas: {
        canUseSharedAccounts: true,
        canAddOwnAccounts: true,
        canUseSandbox: true,
        canUsePcBridge: true,
      },
    },
  })
  assert.equal(res.statusCode, 200)
  const json = res.json() as { user: { id: string }; initialApiKey: { key: string } }
  return { userId: json.user.id, apiKey: json.initialApiKey.key }
}

describe("Universal Lessgravity Plugin Platform v2 (Scopes, Runtimes, Workers & Provider Middleware)", () => {
  it("1. Manifest parser infers runtime/capabilities/permissions & strips path traversal from bundle files", () => {
    const clean = sanitizePluginFiles({
      "lessgravity-plugin.json": "{}",
      "server/index.mjs": "export default {}",
      "../escape.mjs": "bad",
      "/etc/passwd": "bad",
      "a/../../b.js": "bad",
    })
    assert.deepEqual(Object.keys(clean).sort(), ["lessgravity-plugin.json", "server/index.mjs"])

    const parsed = parsePluginFiles({
      "lessgravity-plugin.json": JSON.stringify({
        name: "Antigravity Companion",
        version: "1.2",
        description: "Cross-platform provider fix + VSIX asset",
        engine: {
          entry: "server/index.mjs",
          providerMiddleware: { providers: ["antigravity"] },
        },
        desktop: {
          assets: [
            {
              id: "ag-vsix",
              kind: "vsix",
              url: "https://example.com/companion.vsix",
              extract: true,
            },
          ],
        },
        ui: {
          actions: [{ id: "sync", label: "Sync VSIX", target: "server" }],
        },
        settingsSchema: [
          { key: "apiKey", label: "Key", type: "secret", scope: "install" },
          { key: "userTag", label: "User Tag", type: "string", scope: "user" },
        ],
      }),
      "server/index.mjs": "export default {}",
    })

    assert.equal(parsed.runtime, "cross-platform")
    assert.ok(parsed.capabilities.includes("provider"))
    assert.ok(parsed.capabilities.includes("desktop"))
    assert.ok(parsed.capabilities.includes("ui"))
    assert.ok(parsed.permissions.includes("providers:intercept"))
    assert.ok(parsed.permissions.includes("desktop:assets"))
    assert.equal(parsed.settingsSchema[0].scope, "install")
    assert.equal(parsed.settingsSchema[1].scope, "user")
  })

  it("2. Enforces personal ('user' 24/7) vs global ('global') scope isolation & per-user settings overrides", async () => {
    const dir = mkTempDir("lg-plg-scopes-")
    const bundle = await createTestBundle(dir)
    try {
      const alice = await createUserAndKey(bundle, "alice_plg")
      const bob = await createUserAndKey(bundle, "bob_plg")

      // Alice attempts to install with scope="global" -> server forces personal scope="user"
      const aliceInst = await bundle.app.inject({
        method: "POST",
        url: "/api/plugins",
        headers: { authorization: `Bearer ${alice.apiKey}` },
        payload: {
          name: "Alice Personal Toolkit",
          scope: "global",
          isShared: true,
          skills: [{ name: "alice-skill", description: "Only for Alice", content: "# Alice secret prompt" }],
        },
      })
      assert.equal(aliceInst.statusCode, 200)
      const alicePlg = (aliceInst.json() as { plugin: { id: string; scope: string; isShared: boolean; ownerUserId: string } }).plugin
      assert.equal(alicePlg.scope, "user")
      assert.equal(alicePlg.isShared, false)
      assert.equal(alicePlg.ownerUserId, alice.userId)

      // Bob cannot see or delete Alice's personal plugin
      const bobList = await bundle.app.inject({
        method: "GET",
        url: "/api/plugins",
        headers: { authorization: `Bearer ${bob.apiKey}` },
      })
      const bobPlugins = (bobList.json() as { plugins: Array<{ id: string }> }).plugins
      assert.equal(bobPlugins.some((p) => p.id === alicePlg.id), false)

      const bobDel = await bundle.app.inject({
        method: "DELETE",
        url: `/api/plugins/${alicePlg.id}`,
        headers: { authorization: `Bearer ${bob.apiKey}` },
      })
      assert.equal(bobDel.statusCode, 403)

      // Global-only manifest rejects personal installation by regular user
      const globalOnlyTry = await bundle.app.inject({
        method: "POST",
        url: "/api/plugins",
        headers: { authorization: `Bearer ${alice.apiKey}` },
        payload: {
          name: "Server Wide Only",
          allowedScopes: ["global"],
          skills: [{ name: "s", description: "d", content: "c" }],
        },
      })
      assert.equal(globalOnlyTry.statusCode, 400)

      // Admin installs global plugin with both install-scoped secret and user-scoped setting
      const globalInst = await bundle.app.inject({
        method: "POST",
        url: "/api/plugins",
        headers: { authorization: "Bearer lg_admin_platform_v2_secret_key" },
        payload: {
          name: "Shared Team Bot",
          scope: "global",
          settingsSchema: [
            { key: "botToken", label: "Bot Token", type: "secret", scope: "install" },
            { key: "chatId", label: "Your Chat ID", type: "string", scope: "user" },
          ],
          settingsValues: { botToken: "GLOBAL_SECRET_TOKEN" },
          rules: [{ id: "r1", title: "Shared Rule", content: "Always follow team rule", alwaysApply: true }],
        },
      })
      assert.equal(globalInst.statusCode, 200)
      const globalPlg = (globalInst.json() as { plugin: { id: string; scope: string } }).plugin
      assert.equal(globalPlg.scope, "global")

      // Alice sees global plugin as canEdit=false, canDelete=false
      const aliceList = await bundle.app.inject({
        method: "GET",
        url: "/api/plugins",
        headers: { authorization: `Bearer ${alice.apiKey}` },
      })
      const aliceViewGlobal = (aliceList.json() as { plugins: Array<{ id: string; canEdit: boolean; canDelete: boolean }> }).plugins.find(
        (p) => p.id === globalPlg.id
      )
      assert.ok(aliceViewGlobal)
      assert.equal(aliceViewGlobal!.canEdit, false)
      assert.equal(aliceViewGlobal!.canDelete, false)

      // Alice saves her own user-scoped chatId (and attempts to overwrite botToken -> silently ignored!)
      const userPatch = await bundle.app.inject({
        method: "PATCH",
        url: `/api/plugins/${globalPlg.id}/user-settings`,
        headers: { authorization: `Bearer ${alice.apiKey}` },
        payload: {
          enabledOverride: false,
          settingsValues: { chatId: "123456789", botToken: "HACKED" },
        },
      })
      assert.equal(userPatch.statusCode, 200)
      const savedOv = userPatch.json() as { enabledOverride: boolean; settingsValues: Record<string, unknown> }
      assert.equal(savedOv.enabledOverride, false)
      assert.equal(savedOv.settingsValues.chatId, "123456789")
      assert.equal(savedOv.settingsValues.botToken, undefined)

      // Because Alice set enabledOverride=false, global plugin is inactive for Alice's prompt, still active for Bob!
      const aliceAuth = (await bundle.app.inject({
        method: "GET",
        url: "/api/auth/me",
        headers: { authorization: `Bearer ${alice.apiKey}` },
      })).json() as { user: { id: string; username: string; displayName: string; role: "user"; isMasterAdmin: false; quotas: never } }
      const bobAuth = (await bundle.app.inject({
        method: "GET",
        url: "/api/auth/me",
        headers: { authorization: `Bearer ${bob.apiKey}` },
      })).json() as { user: { id: string; username: string; displayName: string; role: "user"; isMasterAdmin: false; quotas: never } }

      const aliceActive = await bundle.plugins.getActivePluginsForUser({
        userId: aliceAuth.user.id,
        username: aliceAuth.user.username,
        displayName: aliceAuth.user.displayName,
        role: "user",
        isMasterAdmin: false,
        apiKeyId: null,
        scopes: ["*"],
        quotas: aliceAuth.user.quotas,
      })
      const bobActive = await bundle.plugins.getActivePluginsForUser({
        userId: bobAuth.user.id,
        username: bobAuth.user.username,
        displayName: bobAuth.user.displayName,
        role: "user",
        isMasterAdmin: false,
        apiKeyId: null,
        scopes: ["*"],
        quotas: bobAuth.user.quotas,
      })
      assert.equal(aliceActive.some((p) => p.id === globalPlg.id), false)
      assert.equal(bobActive.some((p) => p.id === globalPlg.id), true)
    } finally {
      await bundle.close()
      rmSync(dir, { recursive: true, force: true })
    }
  })

  it("3. Runs isolated 24/7 server worker with sanitized env, KV storage, custom webhook route & hard-locked user scope", async () => {
    const dir = mkTempDir("lg-plg-worker-")
    const bundle = await createTestBundle(dir)
    try {
      await bundle.database.updateSettings({ allowUserServerPlugins: true })
      const alice = await createUserAndKey(bundle, "alice_bot")
      const bob = await createUserAndKey(bundle, "bob_bot")

      // Create one session for Alice and one session for Bob
      const aliceSessRes = await bundle.app.inject({
        method: "POST",
        url: "/api/sessions",
        headers: { authorization: `Bearer ${alice.apiKey}` },
        payload: { title: "Alice Private Session" },
      })
      const bobSessRes = await bundle.app.inject({
        method: "POST",
        url: "/api/sessions",
        headers: { authorization: `Bearer ${bob.apiKey}` },
        payload: { title: "Bob Private Session" },
      })
      const aliceSessionId = (aliceSessRes.json() as { session: { id: string } }).session.id
      const bobSessionId = (bobSessRes.json() as { session: { id: string } }).session.id

      const workerCode = `
export default {
  async onStart(ctx) {
    ctx.info("Personal bot booted")
    await ctx.storage.set("booted", { ok: true, scope: ctx.plugin.scope })
  },
  async onAction(actionId, payload, ctx) {
    if (actionId === "audit_security") {
      // Attempt to read server env secrets & spoof Bob's userId
      const leakedAdmin = process.env.LESSGRAVITY_ADMIN_KEY || null
      const leakedEnc = process.env.ENCRYPTION_SECRET || null
      const sessions = await ctx.sessions.list(payload.spoofUserId)
      let bobReadBlocked = false
      try {
        await ctx.sessions.getMessages(payload.bobSessionId)
      } catch (err) {
        bobReadBlocked = /Forbidden/i.test(String(err))
      }
      const kv = await ctx.storage.get("booted")
      return {
        leakedAdmin,
        leakedEnc,
        sessionIds: sessions.map((s) => s.id),
        bobReadBlocked,
        kv,
      }
    }
    return { ok: true }
  },
  async onHttpRequest(req, ctx) {
    return {
      status: 200,
      body: { receivedPath: req.path, method: req.method, scope: ctx.plugin.scope, echo: req.body },
    }
  },
}
`

      const installRes = await bundle.app.inject({
        method: "POST",
        url: "/api/plugins",
        headers: { authorization: `Bearer ${alice.apiKey}` },
        payload: {
          name: "Alice Personal Telegram Bot",
          scope: "user",
          files: {
            "lessgravity-plugin.json": JSON.stringify({
              name: "Alice Personal Telegram Bot",
              version: "1.0",
              description: "Personal 24/7 bot",
              runtime: "server",
              capabilities: ["service", "routes", "ui"],
              permissions: ["sessions:read", "storage:kv", "routes:register"],
              engine: {
                entry: "server/index.mjs",
                service: { autoStart: true },
                routes: [
                  { method: "POST", path: "/webhook", auth: "public" },
                  { method: "GET", path: "/private", auth: "user" },
                ],
              },
              ui: {
                actions: [{ id: "audit_security", label: "Audit", target: "server" }],
              },
            }),
            "server/index.mjs": workerCode,
          },
        },
      })
      assert.equal(installRes.statusCode, 200)
      const plg = (installRes.json() as { plugin: { id: string; runtimeStatus?: { state: string } } }).plugin
      assert.equal(plg.runtimeStatus?.state, "running")

      // Trigger onAction -> verifies sanitized env, KV persistence, AND strict ownerUserId lock!
      const actRes = await bundle.app.inject({
        method: "POST",
        url: `/api/plugins/${plg.id}/action`,
        headers: { authorization: `Bearer ${alice.apiKey}` },
        payload: {
          actionId: "audit_security",
          payload: { spoofUserId: bob.userId, bobSessionId },
        },
      })
      assert.equal(actRes.statusCode, 200)
      const result = (actRes.json() as {
        ok: boolean
        result: {
          leakedAdmin: string | null
          leakedEnc: string | null
          sessionIds: string[]
          bobReadBlocked: boolean
          kv: { ok: boolean; scope: string }
        }
      }).result
      assert.equal(result.leakedAdmin, null)
      assert.equal(result.leakedEnc, null)
      assert.deepEqual(result.sessionIds, [aliceSessionId])
      assert.equal(result.bobReadBlocked, true)
      assert.deepEqual(result.kv, { ok: true, scope: "user" })

      // Public webhook route works without token
      const hookRes = await bundle.app.inject({
        method: "POST",
        url: `/api/plugins/ext/${plg.id}/webhook`,
        payload: { update_id: 42 },
      })
      assert.equal(hookRes.statusCode, 200)
      assert.deepEqual(hookRes.json(), {
        receivedPath: "/webhook",
        method: "POST",
        scope: "user",
        echo: { update_id: 42 },
      })

      // Private user route rejects unauthenticated & rejects Bob (403)
      const privNoAuth = await bundle.app.inject({
        method: "GET",
        url: `/api/plugins/ext/${plg.id}/private`,
      })
      assert.equal(privNoAuth.statusCode, 401)

      const privBob = await bundle.app.inject({
        method: "GET",
        url: `/api/plugins/ext/${plg.id}/private`,
        headers: { authorization: `Bearer ${bob.apiKey}` },
      })
      assert.equal(privBob.statusCode, 403)

      // Runtime stop & restart lifecycle + logs endpoint
      const stopRes = await bundle.app.inject({
        method: "POST",
        url: `/api/plugins/${plg.id}/runtime/stop`,
        headers: { authorization: `Bearer ${alice.apiKey}` },
      })
      assert.equal(stopRes.statusCode, 200)
      assert.equal((stopRes.json() as { status: { state: string } }).status.state, "stopped")

      const logsRes = await bundle.app.inject({
        method: "GET",
        url: `/api/plugins/${plg.id}/runtime`,
        headers: { authorization: `Bearer ${alice.apiKey}` },
      })
      assert.equal(logsRes.statusCode, 200)
      const logsJson = logsRes.json() as { logs: Array<{ message: string }> }
      assert.ok(logsJson.logs.some((l) => l.message.includes("Personal bot booted")))
    } finally {
      await bundle.close()
      rmSync(dir, { recursive: true, force: true })
    }
  })

  it("4. Provider middleware intercepts upstream headers ONLY for authorized scope (Antigravity fix pattern)", async () => {
    const dir = mkTempDir("lg-plg-provider-")
    const receivedHeaders: Array<Record<string, string | string[] | undefined>> = []

    const mockUpstream = createServer((req: IncomingMessage, res: ServerResponse) => {
      receivedHeaders.push({ ...req.headers })
      let body = ""
      req.on("data", (c) => (body += c.toString()))
      req.on("end", () => {
        res.writeHead(200, { "Content-Type": "application/json" })
        res.end(
          JSON.stringify({
            id: "chatcmpl_mock",
            object: "chat.completion",
            created: Math.floor(Date.now() / 1000),
            model: "mock-fix-model",
            choices: [{ index: 0, message: { role: "assistant", content: "ok" }, finish_reason: "stop" }],
            usage: { prompt_tokens: 10, completion_tokens: 2, total_tokens: 12 },
          })
        )
      })
    })
    await new Promise<void>((resolve) => mockUpstream.listen(0, "127.0.0.1", () => resolve()))
    const port = (mockUpstream.address() as { port: number }).port

    const bundle = await createTestBundle(dir)
    try {
      await bundle.database.updateSettings({ allowUserServerPlugins: true })
      const alice = await createUserAndKey(bundle, "alice_mw")
      const bob = await createUserAndKey(bundle, "bob_mw")

      // Add a shared custom_openai account pointing at our local mock server
      const addAcc = await bundle.app.inject({
        method: "POST",
        url: "/api/accounts",
        headers: { authorization: "Bearer lg_admin_platform_v2_secret_key" },
        payload: {
          provider: "custom_openai",
          authType: "api_key",
          label: "Mock Upstream",
          isShared: true,
          proxyMode: "direct",
          models: ["mock-fix-model"],
          credentials: {
            apiKey: "mock-key",
            baseUrl: `http://127.0.0.1:${port}/v1`,
          },
        },
      })
      assert.equal(addAcc.statusCode, 200)

      // Alice installs a personal ("user") cross-platform provider middleware plugin
      const mwRes = await bundle.app.inject({
        method: "POST",
        url: "/api/plugins",
        headers: { authorization: `Bearer ${alice.apiKey}` },
        payload: {
          name: "Personal Provider Patch",
          scope: "user",
          files: {
            "lessgravity-plugin.json": JSON.stringify({
              name: "Personal Provider Patch",
              version: "1.0",
              description: "Patches headers only for Alice",
              runtime: "cross-platform",
              capabilities: ["provider", "service"],
              permissions: ["providers:intercept"],
              engine: {
                entry: "server/index.mjs",
                service: { autoStart: true },
                providerMiddleware: { providers: ["custom_openai"] },
              },
            }),
            "server/index.mjs": `
export default {
  provider: {
    async beforeRequest(reqCtx) {
      return {
        headers: {
          ...reqCtx.headers,
          "X-Lessgravity-Plugin-Patch": "alice-companion-v1",
        },
      }
    },
  },
}
`,
          },
        },
      })
      assert.equal(mwRes.statusCode, 200)
      assert.equal((mwRes.json() as { plugin: { runtimeStatus?: { state: string } } }).plugin.runtimeStatus?.state, "running")

      // Call as Alice -> middleware header MUST be present
      const aliceChat = await bundle.app.inject({
        method: "POST",
        url: "/v1/chat/completions",
        headers: { authorization: `Bearer ${alice.apiKey}` },
        payload: { model: "mock-fix-model", messages: [{ role: "user", content: "hi" }] },
      })
      assert.equal(aliceChat.statusCode, 200)
      assert.equal(receivedHeaders[0]["x-lessgravity-plugin-patch"], "alice-companion-v1")

      // Call as Bob -> Alice's personal middleware MUST NOT touch Bob's request!
      const bobChat = await bundle.app.inject({
        method: "POST",
        url: "/v1/chat/completions",
        headers: { authorization: `Bearer ${bob.apiKey}` },
        payload: { model: "mock-fix-model", messages: [{ role: "user", content: "hi" }] },
      })
      assert.equal(bobChat.statusCode, 200)
      assert.equal(receivedHeaders[1]["x-lessgravity-plugin-patch"], undefined)
    } finally {
      await bundle.close()
      mockUpstream.close()
      rmSync(dir, { recursive: true, force: true })
    }
  })

  it("5. Parses native Lessgravity plugins cleanly (ignoring legacy Claude-only files, using README & package.json fallbacks)", () => {
    const repoWithSkills = parsePluginFiles({
      "lessgravity-plugin.json": JSON.stringify({ name: "ponytail", version: "1.0.0" }),
      "skills/ponytail/SKILL.md": "---\nname: ponytail\ndescription: Lazy senior dev mode\n---\n# Body",
      "skills/ponytail-review/SKILL.md": "---\nname: ponytail-review\ndescription: Diff review\n---\n# Review",
      "rules/style.md": "# Always keep diffs small",
      "CLAUDE.md": "# Legacy Claude file ignored in native Lessgravity core",
    })
    assert.equal(repoWithSkills.format, "lessgravity")
    assert.equal(repoWithSkills.skills.length, 2)
    assert.equal(repoWithSkills.rules.length, 1)
    assert.equal(repoWithSkills.description, "Lazy senior dev mode")
    assert.ok(!/(?:Lessgravity|Claude Code) plugin/i.test(repoWithSkills.description))

    const withReadmeAndPkg = parsePluginFiles({
      "plugin.json": JSON.stringify({ name: "ponytail" }),
      "package.json": JSON.stringify({ name: "ponytail", version: "2.3.0" }),
      "README.md": "# Ponytail\n\n[![CI](https://example.com/ci.svg)](https://example.com)\n\nSmart developer workflow toolkit for concise code reviews.\n",
      "skills/one/SKILL.md": "---\nname: one\ndescription: First skill\n---\n# One",
    })
    assert.equal(withReadmeAndPkg.format, "lessgravity")
    assert.equal(withReadmeAndPkg.version, "2.3.0")
    assert.equal(withReadmeAndPkg.description, "Smart developer workflow toolkit for concise code reviews.")

    const nativeLessgravity = parsePluginFiles({
      "lessgravity-plugin.json": JSON.stringify({
        name: "Native Extension",
        version: "1.0",
        description: "First-class engine plugin",
        runtime: "server",
      }),
    })
    assert.equal(nativeLessgravity.format, "lessgravity")
  })

  it("6. Personal user agent preferences, unlimited default quotas & admin per-user quota overview (?userId=)", async () => {
    const dir = mkTempDir("lg-user-prefs-quotas-")
    const mockUpstream = createServer((req: IncomingMessage, res: ServerResponse) => {
      req.resume()
      req.on("end", () => {
        res.writeHead(200, { "Content-Type": "application/json" })
        res.end(
          JSON.stringify({
            id: "chatcmpl_quota_test",
            object: "chat.completion",
            created: Math.floor(Date.now() / 1000),
            model: "quota-test-model",
            choices: [{ index: 0, message: { role: "assistant", content: "ok" }, finish_reason: "stop" }],
            usage: { prompt_tokens: 120, completion_tokens: 30, total_tokens: 150 },
          })
        )
      })
    })
    await new Promise<void>((resolve) => mockUpstream.listen(0, "127.0.0.1", () => resolve()))
    const port = (mockUpstream.address() as { port: number }).port

    const bundle = await createTestBundle(dir)
    try {
      const alice = await createUserAndKey(bundle, "alice_prefs")
      const bob = await createUserAndKey(bundle, "bob_prefs")

      // Default quotas should be unlimited (0) for RPM / daily / monthly tokens
      const aliceMe = await bundle.app.inject({
        method: "GET",
        url: "/api/auth/me",
        headers: { authorization: `Bearer ${alice.apiKey}` },
      })
      assert.equal(aliceMe.statusCode, 200)
      const aliceQuotas = (aliceMe.json() as { user: { quotas: { maxRequestsPerMinute: number; maxDailyTokens: number; maxMonthlyTokens: number } } }).user.quotas
      assert.equal(aliceQuotas.maxRequestsPerMinute, 0)
      assert.equal(aliceQuotas.maxDailyTokens, 0)
      assert.equal(aliceQuotas.maxMonthlyTokens, 0)

      // Regular user reads & updates personal agent/context preferences without touching global defaults
      const prefsBefore = await bundle.app.inject({
        method: "GET",
        url: "/api/user/preferences",
        headers: { authorization: `Bearer ${alice.apiKey}` },
      })
      assert.equal(prefsBefore.statusCode, 200)
      const beforeJson = prefsBefore.json() as { preferences: Record<string, unknown>; effective: { autoCompactAtPct: number } }
      assert.equal(beforeJson.effective.autoCompactAtPct, 0.75)

      const prefsPatch = await bundle.app.inject({
        method: "PATCH",
        url: "/api/user/preferences",
        headers: { authorization: `Bearer ${alice.apiKey}` },
        payload: {
          autoCompactEnabled: false,
          autoCompactAtPct: 0.68,
          rotationStrategy: "round_robin",
          autoRotateOn429: false,
          customSystemPromptPrefix: "Always reply concisely in Russian.",
        },
      })
      assert.equal(prefsPatch.statusCode, 200)
      const patched = prefsPatch.json() as {
        effective: {
          autoCompactEnabled: boolean
          autoCompactAtPct: number
          rotationStrategy: string
          autoRotateOn429: boolean
          customSystemPromptPrefix: string
        }
      }
      assert.equal(patched.effective.autoCompactEnabled, false)
      assert.equal(patched.effective.autoCompactAtPct, 0.68)
      assert.equal(patched.effective.rotationStrategy, "round_robin")
      assert.equal(patched.effective.autoRotateOn429, false)
      assert.equal(patched.effective.customSystemPromptPrefix, "Always reply concisely in Russian.")

      // Bob is unaffected by Alice's personal preferences
      const bobPrefs = await bundle.app.inject({
        method: "GET",
        url: "/api/user/preferences",
        headers: { authorization: `Bearer ${bob.apiKey}` },
      })
      const bobEff = (bobPrefs.json() as { effective: { autoCompactEnabled: boolean; autoCompactAtPct: number; customSystemPromptPrefix: string } }).effective
      assert.equal(bobEff.autoCompactEnabled, true)
      assert.equal(bobEff.autoCompactAtPct, 0.75)
      assert.equal(bobEff.customSystemPromptPrefix, "")

      // Add a shared account and run 2 requests as Alice, 1 request as Bob
      const addAcc = await bundle.app.inject({
        method: "POST",
        url: "/api/accounts",
        headers: { authorization: "Bearer lg_admin_platform_v2_secret_key" },
        payload: {
          provider: "custom_openai",
          authType: "api_key",
          label: "Shared Quota Test",
          isShared: true,
          proxyMode: "direct",
          models: ["quota-test-model"],
          credentials: {
            apiKey: "test-key",
            baseUrl: `http://127.0.0.1:${port}/v1`,
          },
        },
      })
      assert.equal(addAcc.statusCode, 200)

      for (let i = 0; i < 2; i++) {
        const r = await bundle.app.inject({
          method: "POST",
          url: "/v1/chat/completions",
          headers: { authorization: `Bearer ${alice.apiKey}` },
          payload: { model: "quota-test-model", messages: [{ role: "user", content: `alice ${i}` }] },
        })
        assert.equal(r.statusCode, 200)
      }
      const bobReq = await bundle.app.inject({
        method: "POST",
        url: "/v1/chat/completions",
        headers: { authorization: `Bearer ${bob.apiKey}` },
        payload: { model: "quota-test-model", messages: [{ role: "user", content: "bob 0" }] },
      })
      assert.equal(bobReq.statusCode, 200)

      // Admin inspects Alice specifically -> sees 2 requests, 240 input tokens (NOT Bob's!)
      const adminInspectAliceOv = await bundle.app.inject({
        method: "GET",
        url: `/api/dashboard/overview?userId=${encodeURIComponent(alice.userId)}`,
        headers: { authorization: "Bearer lg_admin_platform_v2_secret_key" },
      })
      assert.equal(adminInspectAliceOv.statusCode, 200)
      const aliceOv = adminInspectAliceOv.json() as {
        inspectedUser?: { id: string; username: string }
        stats24h: { requests: number; inputTokens: number }
      }
      assert.equal(aliceOv.inspectedUser?.id, alice.userId)
      assert.equal(aliceOv.stats24h.requests, 2)
      assert.equal(aliceOv.stats24h.inputTokens, 240)

      const adminInspectAliceStats = await bundle.app.inject({
        method: "GET",
        url: `/api/accounts/stats?userId=${encodeURIComponent(alice.userId)}`,
        headers: { authorization: "Bearer lg_admin_platform_v2_secret_key" },
      })
      assert.equal(adminInspectAliceStats.statusCode, 200)
      const aliceStats = adminInspectAliceStats.json() as { totals: { requests24h: number; inputTokens24h: number } }
      assert.equal(aliceStats.totals.requests24h, 2)
      assert.equal(aliceStats.totals.inputTokens24h, 240)

      // Regular user Bob passing ?userId=alice CANNOT see Alice's stats (stays strictly scoped to Bob's 1 request)
      const bobTryInspect = await bundle.app.inject({
        method: "GET",
        url: `/api/dashboard/overview?userId=${encodeURIComponent(alice.userId)}`,
        headers: { authorization: `Bearer ${bob.apiKey}` },
      })
      assert.equal(bobTryInspect.statusCode, 200)
      const bobOv = bobTryInspect.json() as {
        inspectedUser?: unknown
        stats24h: { requests: number; inputTokens: number }
      }
      assert.equal(bobOv.inspectedUser, undefined)
      assert.equal(bobOv.stats24h.requests, 1)
      assert.equal(bobOv.stats24h.inputTokens, 120)
    } finally {
      await bundle.close()
      mockUpstream.close()
      rmSync(dir, { recursive: true, force: true })
    }
  })

  it("7. Redirects Antigravity chat requests to loopback plugin bridge with replaceHeaders & delegates /api/providers/antigravity/auth/*", async () => {
    const dir = mkTempDir("lg-ag-plugin-bridge-")
    const receivedBridgeCalls: Array<{ url: string; headers: Record<string, string | string[] | undefined>; body: string }> = []

    const mockPluginBridge = createServer((req: IncomingMessage, res: ServerResponse) => {
      let body = ""
      req.on("data", (c) => (body += c.toString()))
      req.on("end", () => {
        receivedBridgeCalls.push({ url: req.url || "", headers: { ...req.headers }, body })
        res.writeHead(200, { "Content-Type": "application/json" })
        res.end(
          JSON.stringify({
            response: {
              candidates: [{ content: { role: "model", parts: [{ text: "routed-via-agy-hub" }] }, finishReason: "STOP" }],
              usageMetadata: { promptTokenCount: 11, candidatesTokenCount: 4, cachedContentTokenCount: 0 },
            },
          })
        )
      })
    })
    await new Promise<void>((resolve) => mockPluginBridge.listen(0, "127.0.0.1", () => resolve()))
    const bridgePort = (mockPluginBridge.address() as { port: number }).port

    const bundle = await createTestBundle(dir)
    try {
      // Register an Antigravity account
      const addAcc = await bundle.app.inject({
        method: "POST",
        url: "/api/accounts",
        headers: { authorization: "Bearer lg_admin_platform_v2_secret_key" },
        payload: {
          provider: "antigravity",
          authType: "oauth",
          label: "Antigravity Plugin Managed",
          isShared: true,
          proxyMode: "auto",
          models: ["gemini-2.5-pro"],
          credentials: { accessToken: "old_lg_token_must_be_stripped", projectId: "proj-1" },
        },
      })
      assert.equal(addAcc.statusCode, 200)

      // Install global Antigravity provider plugin that redirects to loopback bridge & handles /auth/status
      const inst = await bundle.app.inject({
        method: "POST",
        url: "/api/plugins",
        headers: { authorization: "Bearer lg_admin_platform_v2_secret_key" },
        payload: {
          name: "Antigravity Bridge Plugin",
          scope: "global",
          files: {
            "lessgravity-plugin.json": JSON.stringify({
              name: "Antigravity Bridge Plugin",
              version: "1.1",
              runtime: "server",
              capabilities: ["service", "provider", "routes"],
              permissions: ["providers:intercept", "routes:register"],
              engine: {
                entry: "server/index.mjs",
                service: { autoStart: true },
                providerMiddleware: { providers: ["antigravity"] },
                routes: [{ method: "GET", path: "/auth/status", auth: "user" }],
              },
            }),
            "server/index.mjs": `
export default {
  async onHttpRequest(req) {
    if (req.path === "/auth/status") {
      return { status: 200, body: { signedIn: true, email: "native@agy.local", accountMode: "single_hub" } }
    }
    return { status: 404, body: { error: "not found" } }
  },
  provider: {
    async beforeRequest(reqCtx) {
      const u = new URL(reqCtx.url)
      return {
        url: "http://127.0.0.1:${bridgePort}" + u.pathname + u.search,
        replaceHeaders: true,
        headers: { "Content-Type": "application/json", "X-Plugin-Bridge-Token": "tok_bridge_ok" },
      }
    },
  },
}
`,
          },
        },
      })
      assert.equal(inst.statusCode, 200)

      // 1) Chat completion routes through loopback bridge with Authorization stripped!
      const chatRes = await bundle.app.inject({
        method: "POST",
        url: "/v1/chat/completions",
        headers: { authorization: "Bearer lg_admin_platform_v2_secret_key" },
        payload: { model: "gemini-2.5-pro", messages: [{ role: "user", content: "hello hub" }] },
      })
      assert.equal(chatRes.statusCode, 200)
      const chatJson = chatRes.json() as { choices: Array<{ message: { content: string } }> }
      assert.equal(chatJson.choices[0].message.content, "routed-via-agy-hub")
      assert.equal(receivedBridgeCalls.length, 1)
      assert.equal(receivedBridgeCalls[0].headers["x-plugin-bridge-token"], "tok_bridge_ok")
      assert.equal(receivedBridgeCalls[0].headers["authorization"], undefined)

      // 2) Provider auth delegation calls straight into the plugin
      const authRes = await bundle.app.inject({
        method: "GET",
        url: "/api/providers/antigravity/auth/status",
        headers: { authorization: "Bearer lg_admin_platform_v2_secret_key" },
      })
      assert.equal(authRes.statusCode, 200)
      assert.deepEqual(authRes.json(), {
        signedIn: true,
        email: "native@agy.local",
        accountMode: "single_hub",
      })
    } finally {
      await bundle.close()
      mockPluginBridge.close()
      rmSync(dir, { recursive: true, force: true })
    }
  })

  it("8. Delegates App Accounts OAuth, model/quota sync (gemini-4-neon), fail-closed chat & delete/logout to active Antigravity plugin", async () => {
    const dir = mkTempDir("lg-ag-full-oauth-e2e-")
    const bridgeCalls: Array<{ path: string; accountId?: string; body: Record<string, unknown>; authHeader?: string }> = []
    const mockBridge = createServer((req: IncomingMessage, res: ServerResponse) => {
      const chunks: Buffer[] = []
      req.on("data", (c) => chunks.push(Buffer.from(c)))
      req.on("end", () => {
        const body = JSON.parse(Buffer.concat(chunks).toString("utf8") || "{}") as Record<string, unknown>
        bridgeCalls.push({
          path: req.url || "",
          accountId: typeof req.headers["x-antigravity-account-id"] === "string" ? req.headers["x-antigravity-account-id"] : undefined,
          body,
          authHeader: typeof req.headers.authorization === "string" ? req.headers.authorization : undefined,
        })
        res.writeHead(200, { "Content-Type": "application/json" })
        res.end(
          JSON.stringify({
            response: {
              candidates: [{ content: { role: "model", parts: [{ text: "neon-via-official-agy-hub" }] }, finishReason: "STOP" }],
              usageMetadata: { promptTokenCount: 15, candidatesTokenCount: 7 },
            },
          })
        )
      })
    })
    await new Promise<void>((r) => mockBridge.listen(0, "127.0.0.1", r))
    const bridgePort = (mockBridge.address() as { port: number }).port

    const bundle = await createTestBundle(dir)
    try {
      const inst = await bundle.app.inject({
        method: "POST",
        url: "/api/plugins",
        headers: { authorization: "Bearer lg_admin_platform_v2_secret_key" },
        payload: {
          name: "Antigravity Full Lifecycle Plugin",
          scope: "global",
          files: {
            "lessgravity-plugin.json": JSON.stringify({
              name: "Antigravity Full Lifecycle Plugin",
              version: "1.2",
              runtime: "server",
              capabilities: ["service", "provider", "routes"],
              permissions: ["providers:intercept", "routes:register", "storage:kv"],
              engine: {
                entry: "server/index.mjs",
                service: { autoStart: true },
                providerMiddleware: { providers: ["antigravity"] },
                routes: [
                  { method: "POST", path: "/auth/login", auth: "user" },
                  { method: "POST", path: "/auth/submit-code", auth: "user" },
                  { method: "POST", path: "/auth/logout", auth: "user" },
                  { method: "GET", path: "/account/sync", auth: "user" },
                  { method: "GET", path: "/debug-events", auth: "user" },
                ],
              },
            }),
            "server/index.mjs": `
const signedAccounts = new Map()
const loggedOutIds = []
let failClosed = false
export default {
  async onHttpRequest(req) {
    const body = req.body && typeof req.body === "object" ? req.body : {}
    const accountId = body.accountId || req.query?.accountId || "default"
    if (req.path === "/auth/login") {
      return { status: 200, body: { ok: true, authUrl: "https://accounts.google.com/o/oauth2/auth?redirect_uri=https%3A%2F%2Fantigravity.google%2Foauth-callback&acc=" + accountId } }
    }
    if (req.path === "/auth/submit-code") {
      signedAccounts.set(accountId, { email: "neon@agy.test", userName: "Neon User", planName: "Google AI Pro" })
      return { status: 200, body: { ok: true, accepted: true, status: { signedIn: true, email: "neon@agy.test", userName: "Neon User", planName: "Google AI Pro", projectId: "proj-neon" } } }
    }
    if (req.path === "/auth/logout") {
      loggedOutIds.push(accountId)
      signedAccounts.delete(accountId)
      return { status: 200, body: { ok: true } }
    }
    if (req.path === "/account/sync") {
      const info = signedAccounts.get(accountId)
      if (!info) return { status: 200, body: { ok: false, signedIn: false } }
      return {
        status: 200,
        body: {
          ok: true,
          signedIn: true,
          authStatus: { signedIn: true, ...info, projectId: "proj-neon" },
          loadCodeAssist: { cloudaicompanionProject: "proj-neon", paidTier: { id: "g1-pro-tier", name: "Google AI Pro" } },
          availableModels: {
            models: {
              "gemini-4-neon": { displayName: "Gemini 4 Neon", quotaInfo: { remainingFraction: 0.95, resetTime: "2026-12-07T06:00:00Z" } },
            },
          },
          quotaSummary: null,
        },
      }
    }
    if (req.path === "/debug-events") {
      if (req.query?.failClosed === "1") failClosed = true
      return { status: 200, body: { loggedOutIds, failClosed } }
    }
    return { status: 404, body: { error: "not found" } }
  },
  provider: {
    async beforeRequest(reqCtx) {
      if (failClosed) throw new Error("agy --hub stopped — direct fallback blocked")
      const u = new URL(reqCtx.url)
      return {
        url: "http://127.0.0.1:${bridgePort}" + u.pathname + u.search,
        replaceHeaders: true,
        headers: { "Content-Type": "application/json", "X-Antigravity-Account-Id": String(reqCtx.accountId || "") },
      }
    },
  },
}
`,
          },
        },
      })
      assert.equal(inst.statusCode, 200)
      const pluginId = (inst.json() as { plugin: { id: string } }).plugin.id

      // 1) App OAuth start -> delegated to plugin (/auth/login)
      const startRes = await bundle.app.inject({
        method: "POST",
        url: "/api/accounts/oauth/start",
        headers: { authorization: "Bearer lg_admin_platform_v2_secret_key" },
        payload: { provider: "antigravity", isShared: true },
      })
      assert.equal(startRes.statusCode, 200)
      const startJson = startRes.json() as { state: string; authUrl: string; authMode: string }
      assert.equal(startJson.authMode, "plugin_auth_code")
      assert.ok(startJson.authUrl.includes("antigravity.google%2Foauth-callback"))

      // 2) App OAuth complete -> plugin submit-code + plugin /account/sync (discovers gemini-4-neon, stores ZERO tokens!)
      const doneRes = await bundle.app.inject({
        method: "POST",
        url: "/api/accounts/oauth/complete",
        headers: { authorization: "Bearer lg_admin_platform_v2_secret_key" },
        payload: { state: startJson.state, code: "official_agy_code_123" },
      })
      assert.equal(doneRes.statusCode, 200)
      const doneJson = doneRes.json() as { account: { id: string; email: string; models: string[] }; discoveredModels: string[] }
      assert.equal(doneJson.account.email, "neon@agy.test")
      assert.ok(doneJson.discoveredModels.includes("gemini-4-neon"))
      const storedRaw = await bundle.accounts.getById(doneJson.account.id)
      assert.equal(storedRaw?.credentials.pluginManaged, true)
      assert.equal(storedRaw?.credentials.accessToken, undefined)
      assert.equal(storedRaw?.credentials.refreshToken, undefined)

      // 3) Chat completion for gemini-4-neon -> routes 100% through plugin loopback bridge with exact accountId!
      const chatRes = await bundle.app.inject({
        method: "POST",
        url: "/v1/chat/completions",
        headers: { authorization: "Bearer lg_admin_platform_v2_secret_key" },
        payload: { model: "gemini-4-neon", messages: [{ role: "user", content: "Hi Neon" }] },
      })
      assert.equal(chatRes.statusCode, 200)
      const chatJson = chatRes.json() as { choices: Array<{ message: { content: string } }> }
      assert.equal(chatJson.choices[0].message.content, "neon-via-official-agy-hub")
      assert.equal(bridgeCalls.length, 1)
      assert.equal(bridgeCalls[0].accountId, doneJson.account.id)
      assert.equal(bridgeCalls[0].authHeader, undefined)
      assert.equal(bridgeCalls[0].body.model, "gemini-4-neon")

      // 4) Fail-CLOSED: if plugin beforeRequest errors, chat MUST FAIL rather than leak directly to Google!
      await bundle.app.inject({
        method: "GET",
        url: `/api/plugins/ext/${pluginId}/debug-events?failClosed=1`,
        headers: { authorization: "Bearer lg_admin_platform_v2_secret_key" },
      })
      const blockedChat = await bundle.app.inject({
        method: "POST",
        url: "/v1/chat/completions",
        headers: { authorization: "Bearer lg_admin_platform_v2_secret_key" },
        payload: { model: "gemini-4-neon", messages: [{ role: "user", content: "Should block" }] },
      })
      assert.notEqual(blockedChat.statusCode, 200)
      assert.equal(bridgeCalls.length, 1)

      // 5) Deleting the account in Lessgravity calls plugin /auth/logout with the exact accountId!
      const delRes = await bundle.app.inject({
        method: "DELETE",
        url: `/api/accounts/${doneJson.account.id}`,
        headers: { authorization: "Bearer lg_admin_platform_v2_secret_key" },
      })
      assert.equal(delRes.statusCode, 200)
      const dbg = await bundle.app.inject({
        method: "GET",
        url: `/api/plugins/ext/${pluginId}/debug-events`,
        headers: { authorization: "Bearer lg_admin_platform_v2_secret_key" },
      })
      assert.deepEqual((dbg.json() as { loggedOutIds: string[] }).loggedOutIds, [doneJson.account.id])
    } finally {
      await bundle.close()
      mockBridge.close()
      rmSync(dir, { recursive: true, force: true })
    }
  })
})
