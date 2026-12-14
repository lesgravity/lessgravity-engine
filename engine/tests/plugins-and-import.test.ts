import assert from "node:assert/strict"
import { mkdtempSync, rmSync } from "node:fs"
import { tmpdir } from "node:os"
import { join } from "node:path"
import { after, before, describe, it } from "node:test"
import { ENGINE_VERSION } from "../src/config/version.js"
import { createEngineServer, type EngineServerBundle } from "../src/index.js"
import { parsePluginFiles } from "../src/plugins/parser.js"

describe("Claude-Compatible Plugins & Skills, PC AI App Session Import & Update Status API", () => {
  let tmpDir: string
  let bundle: EngineServerBundle
  const adminKey = "lg_test_plugins_import_admin_key"

  before(async () => {
    tmpDir = mkdtempSync(join(tmpdir(), "lg-plugins-imp-"))
    bundle = await createEngineServer({
      host: "127.0.0.1",
      port: 0,
      publicUrl: "http://127.0.0.1:0",
      dataDir: join(tmpDir, "data"),
      sandboxRoot: join(tmpDir, "workspaces"),
      webDistDir: join(tmpDir, "no-web-dist"),
      adminApiKey: adminKey,
      encryptionSecret: "test-plugins-secret",
      databaseUrl: "",
      singboxBin: "sing-box",
      xrayBin: "xray",
      singboxBasePort: 23700,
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

  it("parses native Lessgravity plugin bundles (lessgravity-plugin.json, SKILL.md, rules, agents, .mcp.json, hooks, settingsSchema)", () => {
    const parsed = parsePluginFiles({
      "lessgravity-plugin.json": JSON.stringify({
        name: "lg-super-kit",
        version: "1.4",
        description: "Native Lessgravity Vanilla skill pack",
        author: { name: "Community" },
        settingsSchema: [
          { key: "strictMode", label: "Strict Mode", type: "boolean", default: true },
          { key: "apiToken", label: "Service Token", type: "secret", default: "" },
        ],
      }),
      "skills/refactor/SKILL.md": [
        "---",
        "name: safe-refactor",
        "description: Refactor TypeScript modules safely with zero breaking changes",
        "tags: [typescript, refactor]",
        "---",
        "Always run typecheck before and after refactoring.",
      ].join("\n"),
      "agents/reviewer.md": [
        "---",
        "description: Dedicated code reviewer subagent",
        "model: claude-sonnet",
        "---",
        "Focus on correctness and test coverage.",
      ].join("\n"),
      "rules/pure-ts.md": "Prefer pure functions and explicit types.",
      ".mcp.json": JSON.stringify({
        mcpServers: {
          docs: { command: "npx", args: ["-y", "docs-mcp"] },
        },
      }),
      "hooks/hooks.json": JSON.stringify({
        hooks: {
          PreToolUse: [{ matcher: "Bash", command: "echo checking" }],
        },
      }),
    })

    assert.equal(parsed.format, "lessgravity")
    assert.equal(parsed.slug, "lg-super-kit")
    assert.equal(parsed.skills.length, 1)
    assert.ok(parsed.skills.some((s) => s.name === "safe-refactor"))
    assert.equal(parsed.agents.length, 1)
    assert.equal(parsed.rules.length, 1)
    assert.equal(parsed.mcpServers.length, 1)
    assert.equal(parsed.hooks.length, 1)
    assert.equal(parsed.settingsSchema.length, 2)
  })

  it("installs plugins via REST API, updates dynamic plugin settings, and exposes active skills", async () => {
    const authHeaders = { authorization: `Bearer ${adminKey}`, "content-type": "application/json" }

    // Built-in plugins should already be seeded
    const listBefore = await bundle.app.inject({
      method: "GET",
      url: "/api/plugins",
      headers: authHeaders,
    })
    assert.equal(listBefore.statusCode, 200)
    const beforeBody = listBefore.json() as {
      plugins: Array<{ slug: string; settingsSchema: unknown[] }>
      activeSkills: unknown[]
    }
    assert.ok(beforeBody.plugins.length >= 1)
    assert.ok(beforeBody.plugins.some((p) => p.settingsSchema.length > 0))

    // Install custom native Lessgravity plugin with settingsSchema
    const installRes = await bundle.app.inject({
      method: "POST",
      url: "/api/plugins",
      headers: authHeaders,
      payload: {
        name: "Custom Lint Helper",
        files: {
          "lessgravity-plugin.json": JSON.stringify({
            name: "custom-lint-helper",
            version: "2.0",
            description: "Lint & style conventions",
            settingsSchema: [
              { key: "maxLineLength", label: "Max line length", type: "number", default: 100 },
              { key: "enforceStrict", label: "Strict", type: "boolean", default: true },
            ],
          }),
          "skills/lint-check/SKILL.md": [
            "---",
            "name: lint-check",
            "description: Verify code formatting and lint rules",
            "---",
            "Run linter and report any unused variables.",
          ].join("\n"),
        },
      },
    })
    assert.equal(installRes.statusCode, 200)
    const installed = (installRes.json() as {
      plugin: { id: string; slug: string; settingsValues: Record<string, unknown> }
    }).plugin
    assert.equal(installed.slug, "custom-lint-helper")
    assert.equal(installed.settingsValues.maxLineLength, 100)

    // Update plugin settings values (as edited from Settings -> Plugins section)
    const patchRes = await bundle.app.inject({
      method: "PATCH",
      url: `/api/plugins/${installed.id}`,
      headers: authHeaders,
      payload: {
        settingsValues: { maxLineLength: 120, enforceStrict: false },
      },
    })
    assert.equal(patchRes.statusCode, 200)
    const patched = (patchRes.json() as {
      plugin: { settingsValues: Record<string, unknown> }
    }).plugin
    assert.equal(patched.settingsValues.maxLineLength, 120)
    assert.equal(patched.settingsValues.enforceStrict, false)

    // Verify plugin skill appears in activeSkills and on-demand skill loading works cleanly
    const listAfter = await bundle.app.inject({
      method: "GET",
      url: "/api/plugins",
      headers: authHeaders,
    })
    const afterBody = listAfter.json() as { activeSkills: Array<{ name: string; pluginSlug: string }> }
    assert.ok(afterBody.activeSkills.some((s) => s.name === "lint-check" && s.pluginSlug === "custom-lint-helper"))

    const fakeAuth = {
      userId: "user_regular_1",
      username: "alice",
      displayName: "Alice",
      role: "user" as const,
      isMasterAdmin: false,
      apiKeyId: null,
      scopes: ["*"],
      quotas: {
        maxRequestsPerMinute: 60,
        maxDailyTokens: 1_000_000,
        maxMonthlyTokens: 10_000_000,
        allowedProviders: ["*"],
        allowedModels: ["*"],
        canUseSharedAccounts: true,
        canAddOwnAccounts: true,
        canUseSandbox: true,
        canUsePcBridge: true,
        canManageOwnProxies: true,
        maxConcurrentSessions: 5,
      },
    }
    const ctxServer = await bundle.plugins.buildPromptContextForUser(fakeAuth)
    assert.ok(ctxServer.promptSection.includes("custom-lint-helper:lint-check"))
    const loadedServer = await bundle.plugins.loadSkillContent(fakeAuth, "lint-check")
    assert.equal(loadedServer.ok, true)
    assert.ok(loadedServer.skill?.content.includes("Run linter"))

    // Delete plugin cleanly and verify it is no longer exposed
    const delRes = await bundle.app.inject({
      method: "DELETE",
      url: `/api/plugins/${installed.id}`,
      headers: { authorization: `Bearer ${adminKey}` },
    })
    assert.equal(delRes.statusCode, 200)
    const afterDelCtx = await bundle.plugins.buildPromptContextForUser(fakeAuth)
    assert.equal(afterDelCtx.promptSection.includes("custom-lint-helper:lint-check"), false)
  })

  it("imports external PC AI app sessions, auto-creates projects by rootPath, and deduplicates re-imports", async () => {
    const authHeaders = { authorization: `Bearer ${adminKey}`, "content-type": "application/json" }

    const payload = {
      items: [
        {
          externalKey: "claude-code:sess-001",
          sourceApp: "claude-code",
          title: "Refactor auth middleware",
          projectName: "MyApp",
          projectRootPath: "/projects/my-app",
          model: "claude-sonnet-4-5",
          messages: [
            { role: "user", content: "Please audit the JWT middleware" },
            { role: "assistant", content: "Audited middleware and fixed expiry validation." },
          ],
        },
        {
          externalKey: "codex-cli:sess-002",
          sourceApp: "codex-cli",
          title: "Add unit tests",
          projectName: "MyApp",
          projectRootPath: "/projects/my-app",
          model: "gpt-5-codex",
          messages: [
            { role: "user", content: "Write tests for parser" },
            { role: "assistant", content: "Added 12 unit tests." },
          ],
        },
      ],
    }

    // First import creates 1 shared project + 2 sessions + 4 messages
    const first = await bundle.app.inject({
      method: "POST",
      url: "/api/import/sessions",
      headers: authHeaders,
      payload,
    })
    assert.equal(first.statusCode, 200)
    const r1 = first.json() as {
      importedSessions: number
      skippedDuplicates: number
      createdProjects: number
      importedMessages: number
    }
    assert.equal(r1.importedSessions, 2)
    assert.equal(r1.skippedDuplicates, 0)
    assert.equal(r1.createdProjects, 1)
    assert.equal(r1.importedMessages, 4)

    // Second identical import MUST skip both duplicates and create 0 new projects/sessions
    const second = await bundle.app.inject({
      method: "POST",
      url: "/api/import/sessions",
      headers: authHeaders,
      payload,
    })
    assert.equal(second.statusCode, 200)
    const r2 = second.json() as {
      importedSessions: number
      skippedDuplicates: number
      createdProjects: number
    }
    assert.equal(r2.importedSessions, 0)
    assert.equal(r2.skippedDuplicates, 2)
    assert.equal(r2.createdProjects, 0)
  })

  it("reports 2-digit version compatibility on /api/updates/status and persists /api/updates/config", async () => {
    const authHeaders = { authorization: `Bearer ${adminKey}`, "content-type": "application/json" }

    // Same major (2.x vs 2.0) -> compatible, no forced sync update
    const okRes = await bundle.app.inject({
      method: "GET",
      url: "/api/updates/status?clientVersion=2.7",
      headers: authHeaders,
    })
    assert.equal(okRes.statusCode, 200)
    const okBody = okRes.json() as {
      serverVersion: string
      compatible: boolean
      requiresSyncUpdate: boolean
    }
    assert.equal(okBody.serverVersion, ENGINE_VERSION)
    assert.equal(okBody.compatible, true)
    assert.equal(okBody.requiresSyncUpdate, false)

    // Different major (1.9 vs 2.0) -> incompatible, requiresSyncUpdate = true
    const badRes = await bundle.app.inject({
      method: "GET",
      url: "/api/updates/status?clientVersion=1.9",
      headers: authHeaders,
    })
    assert.equal(badRes.statusCode, 200)
    const badBody = badRes.json() as { compatible: boolean; requiresSyncUpdate: boolean }
    assert.equal(badBody.compatible, false)
    assert.equal(badBody.requiresSyncUpdate, true)

    // Admin can disable server auto-update & pin version via /api/updates/config
    const cfgRes = await bundle.app.inject({
      method: "PATCH",
      url: "/api/updates/config",
      headers: authHeaders,
      payload: { serverAutoUpdateEnabled: false, pinnedServerVersion: "2.0" },
    })
    assert.equal(cfgRes.statusCode, 200)
    const cfgBody = cfgRes.json() as { serverAutoUpdateEnabled: boolean; pinnedServerVersion: string }
    assert.equal(cfgBody.serverAutoUpdateEnabled, false)
    assert.equal(cfgBody.pinnedServerVersion, "2.0")
  })

  it("exposes cached_tokens in /api/stats/tokens and supports admin-only DELETE /api/logs/requests", async () => {
    const authHeaders = { authorization: `Bearer ${adminKey}` }
    const now = new Date().toISOString()
    await bundle.database.execute(
      `INSERT INTO request_logs
       (id, timestamp, user_id, protocol, requested_model, resolved_model, provider, status_code, latency_ms, input_tokens, output_tokens, cached_tokens, estimated_cost_usd, cost_currency, cost_native, cost_source)
       VALUES
       ('log_cache_1', ?, 'admin', 'agent_session', 'deepseek-flash', 'deepseek-flash', 'deepseek', 200, 350, 100000, 1200, 95000, 0.012, 'USD', 0.012, 'estimated'),
       ('log_cache_2', ?, 'admin', 'agent_session', 'claude-sonnet-4-6', 'claude-sonnet-4-6', 'anthropic', 200, 500, 20000, 800, 10000, 0.045, 'USD', 0.045, 'estimated')`,
      [now, now]
    )

    const statsRes = await bundle.app.inject({
      method: "GET",
      url: "/api/stats/tokens",
      headers: authHeaders,
    })
    assert.equal(statsRes.statusCode, 200)
    const stats = statsRes.json() as {
      byModel: Array<{ model: string; provider: string; input_tokens: number; cached_tokens: number }>
      byProvider: Array<{ provider: string; input_tokens: number; cached_tokens: number }>
    }
    const dsProvider = stats.byProvider.find((p) => p.provider === "deepseek")
    assert.ok(dsProvider)
    assert.equal(dsProvider!.cached_tokens, 95_000)
    const dsModel = stats.byModel.find((m) => m.model === "deepseek-flash")
    assert.ok(dsModel)
    assert.equal(dsModel!.cached_tokens, 95_000)

    // Delete only deepseek logs first
    const delOne = await bundle.app.inject({
      method: "DELETE",
      url: "/api/logs/requests?provider=deepseek",
      headers: authHeaders,
    })
    assert.equal(delOne.statusCode, 200)
    assert.equal((delOne.json() as { ok: boolean; deleted: number }).deleted, 1)

    // Delete remaining logs
    const delAll = await bundle.app.inject({
      method: "DELETE",
      url: "/api/logs/requests",
      headers: authHeaders,
    })
    assert.equal(delAll.statusCode, 200)
    assert.ok((delAll.json() as { ok: boolean; deleted: number }).deleted >= 1)

    const afterStats = await bundle.app.inject({
      method: "GET",
      url: "/api/stats/tokens",
      headers: authHeaders,
    })
    assert.equal((afterStats.json() as { byProvider: unknown[] }).byProvider.length, 0)
  })

  it("deduplicates skills and rules with identical ids when parsing mirrored plugin directories", () => {
    const parsed = parsePluginFiles({
      "skills/ponytail/SKILL.md": "---\nname: ponytail\ndescription: Short\n---\nShort body",
      ".claude/skills/ponytail/SKILL.md":
        "---\nname: ponytail\ndescription: Full description\n---\nFull detailed skill instructions for ponytail.",
      "skills/ponytail-review/SKILL.md": "---\nname: ponytail-review\ndescription: Review\n---\nReview instructions",
      ".claude/skills/ponytail-review/SKILL.md":
        "---\nname: ponytail-review\ndescription: Review\n---\nReview instructions",
      "AGENTS.md": "# Agents rule\nKeep changes minimal.",
      "rules/AGENTS.md": "# Agents rule\nKeep changes minimal and verified with tests.",
    })

    assert.equal(parsed.skills.length, 2, "Duplicate SKILL.md mirrors must be collapsed by id")
    const mainSkill = parsed.skills.find((s) => s.id === "ponytail")
    assert.ok(mainSkill)
    assert.match(mainSkill!.content, /Full detailed skill instructions/)

    assert.equal(parsed.rules.length, 1, "Duplicate rules with identical id must be collapsed")
    assert.match(parsed.rules[0].content, /verified with tests/)
  })
})
