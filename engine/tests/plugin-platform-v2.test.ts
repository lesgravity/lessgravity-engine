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
})
