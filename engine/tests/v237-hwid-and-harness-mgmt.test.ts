import assert from "node:assert/strict"
import { chmodSync, mkdtempSync, rmSync, writeFileSync } from "node:fs"
import http from "node:http"
import type net from "node:net"
import { tmpdir } from "node:os"
import { join } from "node:path"
import { after, describe, it } from "node:test"
import WebSocket from "ws"
import { compareTwoDigitVersions, ENGINE_VERSION } from "../src/config/version.js"
import {
  buildHarnessCommandSpec,
  executeHarnessTurn,
  sanitizeHarnessExtraEnv,
  type PcHarnessExecSpec,
} from "../src/harnesses/adapter.js"
import { DEFAULT_LESSGRAVITY_HARNESS_PLUGIN_SLUG } from "../src/harnesses/catalog.js"
import type { HarnessRecord, HarnessUserSettings } from "../src/harnesses/types.js"
import { createEngineServer } from "../src/index.js"
import {
  buildSubscriptionRequestHeaders,
  isPlaceholderSubscriptionNode,
} from "../src/network/proxy-manager.js"
import { parseProxyUri } from "../src/network/singbox.js"

const dirsToClean: string[] = []

after(() => {
  for (const dir of dirsToClean) {
    try {
      rmSync(dir, { recursive: true, force: true })
    } catch {
      // ignore
    }
  }
})

describe("v2.37 VPN Subscription HWID, Placeholder Filtering & Harness Management", () => {
  it("keeps ENGINE_VERSION >= 2.37 and accurately detects placeholder subscription nodes", () => {
    assert.ok(compareTwoDigitVersions(ENGINE_VERSION, "2.37") >= 0)

    const hwidBanner = parseProxyUri(
      "vless://11111111-1111-1111-1111-111111111111@0.0.0.0:1#Включите отправку HWID в настройках приложения"
    )
    assert.equal(isPlaceholderSubscriptionNode(hwidBanner), true)
    assert.equal(hwidBanner.name, "Включите отправку HWID в настройках приложения")

    const loopbackV4 = parseProxyUri(
      "vless://11111111-1111-1111-1111-111111111111@127.0.0.1:443#Local banner"
    )
    assert.equal(isPlaceholderSubscriptionNode(loopbackV4), true)

    const localhostNode = parseProxyUri(
      "vless://11111111-1111-1111-1111-111111111111@localhost:8443#Info"
    )
    assert.equal(isPlaceholderSubscriptionNode(localhostNode), true)

    const ipv6Loopback = parseProxyUri(
      "vless://11111111-1111-1111-1111-111111111111@[::1]:443#IPv6 loopback"
    )
    assert.equal(isPlaceholderSubscriptionNode(ipv6Loopback), true)

    const ipv6Any = parseProxyUri(
      "vless://11111111-1111-1111-1111-111111111111@[::]:443#IPv6 unspecified"
    )
    assert.equal(isPlaceholderSubscriptionNode(ipv6Any), true)

    const portZero = {
      name: "Port 0 banner",
      protocol: "vless" as const,
      host: "panel.example.com",
      port: 0,
      rawUri: "vless://uuid@panel.example.com:0#Port 0 banner",
    }
    assert.equal(isPlaceholderSubscriptionNode(portZero), true)

    const emptyHost = {
      name: "Empty host",
      protocol: "vless" as const,
      host: "",
      port: 443,
      rawUri: "vless://uuid@:443#Empty host",
    }
    assert.equal(isPlaceholderSubscriptionNode(emptyHost), true)

    const validGermany = parseProxyUri(
      "vless://22222222-2222-2222-2222-222222222222@de1.example.com:443?security=tls&type=tcp#🇩🇪 Germany 1"
    )
    assert.equal(isPlaceholderSubscriptionNode(validGermany), false)

    const validIp = parseProxyUri(
      "vless://33333333-3333-3333-3333-333333333333@185.199.108.153:8443?security=reality&pbk=abc#🇳🇱 NL Fast"
    )
    assert.equal(isPlaceholderSubscriptionNode(validIp), false)

    const headers = buildSubscriptionRequestHeaders("Happ/3.0.0/macOS", "abcdef0123456789abcdef0123456789")
    assert.deepEqual(headers, {
      "User-Agent": "Happ/3.0.0/macOS",
      "x-hwid": "abcdef0123456789abcdef0123456789",
      "x-device-os": "macOS",
      "x-ver-os": "15.2",
      "x-device-model": "MacBookPro18,3",
      Accept: "*/*",
    })
  })

  it("sends x-hwid + x-device-os headers on subscription sync, filters 0.0.0.0:1 banners, and exposes /api/proxies/hwid", async () => {
    const dataDir = mkdtempSync(join(tmpdir(), "lg-v237-hwid-"))
    dirsToClean.push(dataDir)

    const seenRequests: Array<{ url: string; ua: string; hwid: string; os: string }> = []
    const subServer = http.createServer((req, res) => {
      const ua = String(req.headers["user-agent"] || "")
      const hwid = String(req.headers["x-hwid"] || "")
      const os = String(req.headers["x-device-os"] || "")
      seenRequests.push({ url: req.url || "/", ua, hwid, os })

      if (req.url === "/sub-requires-hwid") {
        // Without x-hwid returns only a dummy 0.0.0.0:1 warning banner;
        // with x-hwid + x-device-os returns a banner + 2 real VLESS servers!
        if (!hwid || !os) {
          const dummyOnly =
            "vless://11111111-1111-1111-1111-111111111111@0.0.0.0:1#Включите отправку HWID в настройках приложения"
          res.writeHead(200, { "Content-Type": "text/plain; charset=utf-8" })
          res.end(Buffer.from(dummyOnly, "utf8").toString("base64"))
          return
        }
        const mixedPayload = [
          "vless://11111111-1111-1111-1111-111111111111@0.0.0.0:1#📅 Подписка активна до 2027",
          "vless://22222222-2222-2222-2222-222222222222@de1.example.com:443?security=tls&type=tcp#🇩🇪 Germany 1",
          "vless://33333333-3333-3333-3333-333333333333@nl1.example.com:8443?security=tls&type=tcp#🇳🇱 Netherlands 1",
        ].join("\n")
        res.writeHead(200, { "Content-Type": "text/plain; charset=utf-8" })
        res.end(Buffer.from(mixedPayload, "utf8").toString("base64"))
        return
      }

      if (req.url === "/sub-banner-only") {
        const bannerOnly =
          "vless://11111111-1111-1111-1111-111111111111@0.0.0.0:1#Включите отправку HWID в настройках приложения"
        res.writeHead(200, { "Content-Type": "text/plain; charset=utf-8" })
        res.end(Buffer.from(bannerOnly, "utf8").toString("base64"))
        return
      }

      res.writeHead(404)
      res.end()
    })

    await new Promise<void>((r) => subServer.listen(0, "127.0.0.1", r))
    const subPort = (subServer.address() as net.AddressInfo).port

    const adminKey = "lg-v237-hwid-admin-key"
    const bundle = await createEngineServer({
      port: 0,
      host: "127.0.0.1",
      dataDir,
      sandboxRoot: join(dataDir, "workspaces"),
      adminApiKey: adminKey,
      encryptionSecret: "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
      logLevel: "silent",
      canaryIntervalSec: 0,
      quotaSweepIntervalSec: 0,
    })

    const authOnlyHeaders = { authorization: `Bearer ${adminKey}` }
    const authHeaders = { authorization: `Bearer ${adminKey}`, "content-type": "application/json" }

    try {
      // 1. GET /api/proxies creates & persists a stable 32-hex subscriptionHwid
      const p1 = await bundle.app.inject({ method: "GET", url: "/api/proxies", headers: authOnlyHeaders })
      assert.equal(p1.statusCode, 200)
      const hwid1 = (p1.json() as { subscriptionHwid: string }).subscriptionHwid
      assert.match(hwid1, /^[0-9a-f]{32}$/)

      const p2 = await bundle.app.inject({ method: "GET", url: "/api/proxies", headers: authOnlyHeaders })
      assert.equal((p2.json() as { subscriptionHwid: string }).subscriptionHwid, hwid1)

      // 2. Sync subscription requiring x-hwid + x-device-os: receives 2 real VLESS nodes, skips 0.0.0.0:1 banner
      const addRes = await bundle.proxies.addSubscription({
        name: "HWID Sub",
        url: `http://127.0.0.1:${subPort}/sub-requires-hwid`,
      })
      assert.equal(addRes.error, undefined)
      assert.equal(addRes.importedCount, 2)

      const imported = await bundle.proxies.listProxies()
      assert.equal(imported.length, 2)
      assert.ok(imported.every((p) => p.host !== "0.0.0.0" && p.port > 1))
      assert.ok(seenRequests.some((r) => r.url === "/sub-requires-hwid" && r.hwid === hwid1 && r.os === "macOS"))
      assert.equal(seenRequests[0].ua, "Happ/3.0.0/macOS")

      // 3. Banner-only subscription tries all UAs, imports 0 nodes, and surfaces provider's banner text
      const beforeBannerCount = seenRequests.length
      const bannerSub = await bundle.proxies.addSubscription({
        name: "Banner Only Sub",
        url: `http://127.0.0.1:${subPort}/sub-banner-only`,
      })
      assert.equal(bannerSub.importedCount, 0)
      assert.ok(bannerSub.error && bannerSub.error.includes("Включите отправку HWID в настройках приложения"))
      const bannerAttempts = seenRequests.slice(beforeBannerCount).filter((r) => r.url === "/sub-banner-only")
      assert.equal(bannerAttempts.length, 6, "Must try all 6 compatible UAs before failing on banner-only sub")
      const allProxiesAfter = await bundle.proxies.listProxies()
      assert.equal(allProxiesAfter.length, 2, "Must NEVER import 0.0.0.0:1 placeholder nodes into DB")

      // 4. PATCH /api/proxies/hwid sets custom trimmed HWID and supports regenerate: true
      const customPatch = await bundle.app.inject({
        method: "PATCH",
        url: "/api/proxies/hwid",
        headers: authHeaders,
        payload: { hwid: "  my-device-hwid-999  " },
      })
      assert.equal(customPatch.statusCode, 200)
      assert.equal((customPatch.json() as { subscriptionHwid: string }).subscriptionHwid, "my-device-hwid-999")

      const afterCustom = await bundle.app.inject({ method: "GET", url: "/api/proxies", headers: authHeaders })
      assert.equal((afterCustom.json() as { subscriptionHwid: string }).subscriptionHwid, "my-device-hwid-999")

      const regenPatch = await bundle.app.inject({
        method: "PATCH",
        url: "/api/proxies/hwid",
        headers: authHeaders,
        payload: { regenerate: true },
      })
      assert.equal(regenPatch.statusCode, 200)
      const regenerated = (regenPatch.json() as { subscriptionHwid: string }).subscriptionHwid
      assert.match(regenerated, /^[0-9a-f]{32}$/)
      assert.notEqual(regenerated, "my-device-hwid-999")

      const badPatch = await bundle.app.inject({
        method: "PATCH",
        url: "/api/proxies/hwid",
        headers: authHeaders,
        payload: { hwid: "   " },
      })
      assert.equal(badPatch.statusCode, 400)
    } finally {
      await bundle.close()
      subServer.close()
    }
  })

  it("persists harness settings, enforces extraArgs/extraEnv/customBinaryPath/defaultPluginRepo, dismisses & restores default plugin, and supports PC uninstall/hide_pc", async () => {
    const dataDir = mkdtempSync(join(tmpdir(), "lg-v237-harness-"))
    dirsToClean.push(dataDir)

    const fakeCustomBin = join(dataDir, "custom-claude-bin")
    writeFileSync(fakeCustomBin, "#!/bin/sh\necho ok\n", "utf8")
    chmodSync(fakeCustomBin, 0o755)

    // 1. Pure unit tests for HarnessUserSettings in buildHarnessCommandSpec
    assert.deepEqual(
      sanitizeHarnessExtraEnv({
        SAFE_FLAG: "1",
        PATH: "/evil/bin",
        LD_PRELOAD: "/evil.so",
        DYLD_INSERT_LIBRARIES: "/evil.dylib",
        LESSGRAVITY_GATEWAY_TOKEN: "hijack",
      }),
      { SAFE_FLAG: "1" }
    )

    const claudeSpec = buildHarnessCommandSpec({
      harnessId: "claude-code",
      target: "sandbox",
      model: "claude-sonnet-4-6",
      prompt: "hello",
      permissionMode: "full_access",
      gatewayBaseUrl: "http://127.0.0.1:8787",
      gatewayToken: "lg_gw_tok",
      sandboxPath: dataDir,
      homeDir: dataDir,
      binaryPath: "/default/bin/claude",
      customBinaryPath: fakeCustomBin,
      extraArgs: ["--max-turns", "7"],
      extraEnv: {
        MY_CUSTOM_OPT: "enabled",
        PATH: "/evil",
        LD_PRELOAD: "/evil.so",
        DYLD_INSERT_LIBRARIES: "/evil.dylib",
      },
      defaultPluginRepo: null,
    })
    assert.equal(claudeSpec.command, fakeCustomBin, "Existing customBinaryPath must take precedence")
    assert.equal(claudeSpec.defaultPluginRepo, undefined, "null defaultPluginRepo must omit repo")
    assert.equal(claudeSpec.env.MY_CUSTOM_OPT, "enabled")
    assert.equal(claudeSpec.env.PATH, undefined)
    assert.equal(claudeSpec.env.LD_PRELOAD, undefined)
    assert.equal(claudeSpec.env.DYLD_INSERT_LIBRARIES, undefined)
    const dashDashIdx = claudeSpec.args.indexOf("--")
    assert.ok(claudeSpec.args.indexOf("--max-turns") > 0 && claudeSpec.args.indexOf("--max-turns") < dashDashIdx)
    assert.equal(claudeSpec.args[claudeSpec.args.indexOf("--max-turns") + 1], "7")

    const geminiSpec = buildHarnessCommandSpec({
      harnessId: "gemini-cli",
      target: "sandbox",
      model: "gemini-2.5-pro",
      prompt: "run task",
      permissionMode: "full_access",
      gatewayBaseUrl: "http://127.0.0.1:8787",
      gatewayToken: "lg_gw_gem",
      sandboxPath: dataDir,
      homeDir: dataDir,
      binaryPath: "/default/bin/gemini",
      customBinaryPath: "/nonexistent/custom/gemini",
      extraArgs: ["--debug"],
      extraEnv: { GEM_USER_VAR: "42", DYLD_INSERT_LIBRARIES: "/bad.dylib" },
    })
    assert.equal(geminiSpec.command, "/default/bin/gemini", "Non-existent customBinaryPath must fall back")
    assert.ok(geminiSpec.args.indexOf("--debug") < geminiSpec.args.indexOf("-p"))
    assert.equal(geminiSpec.env.GEM_USER_VAR, "42")
    assert.equal(geminiSpec.env.DYLD_INSERT_LIBRARIES, undefined)

    const codexSpec = buildHarnessCommandSpec({
      harnessId: "codex",
      target: "sandbox",
      model: "gpt-5.4",
      prompt: "check codex",
      permissionMode: "full_access",
      harnessSessionId: "th_prev",
      gatewayBaseUrl: "http://127.0.0.1:8787",
      gatewayToken: "lg_gw_codex",
      sandboxPath: dataDir,
      homeDir: dataDir,
      extraArgs: ["-c", "foo=bar"],
      extraEnv: { CODEX_CUSTOM: "ok", PATH: "/blocked" },
    })
    assert.ok(codexSpec.args.indexOf("foo=bar") < codexSpec.args.indexOf("resume"))
    assert.equal(codexSpec.env.CODEX_CUSTOM, "ok")
    assert.equal(codexSpec.env.PATH, undefined)

    const opencodeSpec = buildHarnessCommandSpec({
      harnessId: "opencode",
      target: "sandbox",
      model: "qwen4",
      prompt: "check oc",
      permissionMode: "full_access",
      gatewayBaseUrl: "http://127.0.0.1:8787",
      gatewayToken: "lg_gw_oc",
      sandboxPath: dataDir,
      homeDir: dataDir,
      extraArgs: ["--agent", "coder"],
      extraEnv: { OC_CUSTOM: "yes", LD_PRELOAD: "/blocked.so" },
    })
    assert.ok(opencodeSpec.args.indexOf("--agent") < opencodeSpec.args.indexOf("--"))
    assert.equal(opencodeSpec.env.OC_CUSTOM, "yes")
    assert.equal(opencodeSpec.env.LD_PRELOAD, undefined)

    // 2. Full Engine + real PC Bridge WebSocket + mocked GitHub fetch for default plugin lifecycle
    const origFetch = globalThis.fetch
    let githubFetchCount = 0
    globalThis.fetch = (async (input: string | URL | Request, init?: RequestInit) => {
      const url = typeof input === "string" ? input : input instanceof URL ? input.toString() : input.url
      if (url.startsWith("https://api.github.com/repos/lesgravity/lessgravity-harness-plugin/git/trees/")) {
        githubFetchCount++
        return new Response(
          JSON.stringify({
            sha: "abc123def456",
            truncated: false,
            tree: [
              { path: "gemini-extension.json", type: "blob", size: 120 },
              { path: "skills/memory/SKILL.md", type: "blob", size: 80 },
              { path: "README.md", type: "blob", size: 60 },
            ],
          }),
          { status: 200, headers: { "content-type": "application/json" } }
        )
      }
      if (url === "https://api.github.com/repos/lesgravity/lessgravity-harness-plugin") {
        githubFetchCount++
        return new Response(
          JSON.stringify({
            name: "lessgravity-harness-plugin",
            full_name: "lesgravity/lessgravity-harness-plugin",
            description: "Official Lessgravity cross-harness plugin",
            html_url: "https://github.com/lesgravity/lessgravity-harness-plugin",
            default_branch: "main",
            owner: { login: "lesgravity", avatar_url: "https://avatars.githubusercontent.com/u/1?v=4" },
          }),
          { status: 200, headers: { "content-type": "application/json" } }
        )
      }
      if (url.startsWith("https://raw.githubusercontent.com/lesgravity/lessgravity-harness-plugin/")) {
        if (url.endsWith("gemini-extension.json")) {
          return new Response(
            JSON.stringify({
              name: "Lessgravity",
              version: "1.0.0",
              description: "Native Lessgravity integration",
              keywords: ["lessgravity", "mcp"],
            }),
            { status: 200 }
          )
        }
        if (url.endsWith("SKILL.md")) {
          return new Response("---\nname: memory\ndescription: Lessgravity memory\n---\n# Memory\n", {
            status: 200,
          })
        }
        return new Response("# Lessgravity Harness Plugin\n", { status: 200 })
      }
      return origFetch(input, init)
    }) as typeof fetch

    const adminKey = "lg-v237-harness-admin-key"
    const bundle = await createEngineServer({
      port: 0,
      host: "127.0.0.1",
      dataDir,
      sandboxRoot: join(dataDir, "workspaces"),
      adminApiKey: adminKey,
      encryptionSecret: "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
      logLevel: "silent",
      canaryIntervalSec: 0,
      quotaSweepIntervalSec: 0,
    })
    await bundle.app.listen({ port: 0, host: "127.0.0.1" })
    const enginePort = (bundle.app.server.address() as net.AddressInfo).port
    const authOnlyHeaders = { authorization: `Bearer ${adminKey}` }
    const authHeaders = { authorization: `Bearer ${adminKey}`, "content-type": "application/json" }

    let pcWs: WebSocket | null = null
    const uninstallRpcs: Array<{ harnessId: string; npmPackage: string }> = []
    let pcGeminiInstalled = true

    try {
      // Connect simulated PC Bridge client reporting gemini-cli installed on PC (NOT on Engine!)
      pcWs = new WebSocket(`ws://127.0.0.1:${enginePort}/ws/pc-bridge?token=${encodeURIComponent(adminKey)}`)
      await new Promise<void>((resolveWs, rejectWs) => {
        pcWs!.once("open", () => {
          pcWs!.send(
            JSON.stringify({
              type: "register",
              clientId: "pc_test_v237",
              hostname: "TestMac",
              platform: "darwin",
              arch: "arm64",
              capabilities: ["harness_exec"],
            })
          )
          resolveWs()
        })
        pcWs!.once("error", rejectWs)
      })
      pcWs.on("message", (raw) => {
        const msg = JSON.parse(raw.toString("utf8")) as Record<string, unknown>
        if (msg.type === "harness_check") {
          pcWs!.send(
            JSON.stringify({
              type: "tool_result",
              requestId: msg.requestId,
              ok: true,
              data: {
                harnesses: {
                  "gemini-cli": { installed: pcGeminiInstalled, version: pcGeminiInstalled ? "0.9.1" : null },
                },
              },
            })
          )
        } else if (msg.type === "harness_uninstall") {
          uninstallRpcs.push({
            harnessId: String(msg.harnessId || ""),
            npmPackage: String(msg.npmPackage || ""),
          })
          pcGeminiInstalled = false
          pcWs!.send(
            JSON.stringify({
              type: "tool_result",
              requestId: msg.requestId,
              ok: true,
              data: { output: "removed @google/gemini-cli" },
            })
          )
        }
      })

      // Give register frame a moment to process
      await new Promise((r) => setTimeout(r, 80))

      // A. GET /api/harnesses auto-installs default lessgravity plugin for PC-only gemini-cli on first load!
      const listRes1 = await bundle.app.inject({ method: "GET", url: "/api/harnesses", headers: authHeaders })
      assert.equal(listRes1.statusCode, 200)
      const harnesses1 = (listRes1.json() as { harnesses: HarnessRecord[] }).harnesses
      const gemini1 = harnesses1.find((h) => h.id === "gemini-cli")
      assert.ok(gemini1)
      assert.equal(gemini1.installed, false)
      assert.equal(gemini1.pcAvailable, true)
      assert.equal(gemini1.plugins.length, 1, "PC-only gemini-cli should immediately get default lessgravity plugin")
      const defaultPlugin = gemini1.plugins[0]
      assert.equal(defaultPlugin.slug, DEFAULT_LESSGRAVITY_HARNESS_PLUGIN_SLUG)
      assert.equal(defaultPlugin.isDefaultPlugin, true)

      // B. GET/PATCH /api/harnesses/:id/settings persistence
      const getSetRes = await bundle.app.inject({
        method: "GET",
        url: "/api/harnesses/gemini-cli/settings",
        headers: authHeaders,
      })
      assert.equal(getSetRes.statusCode, 200)
      const initialSettings = (getSetRes.json() as { settings: HarnessUserSettings }).settings
      assert.equal(initialSettings.defaultTarget, "auto")
      assert.equal(initialSettings.autoAttachDefaultPlugin, true)
      assert.equal(initialSettings.defaultPluginDismissed, false)

      const patchSetRes = await bundle.app.inject({
        method: "PATCH",
        url: "/api/harnesses/gemini-cli/settings",
        headers: authHeaders,
        payload: {
          defaultTarget: "pc",
          extraArgs: ["--sandbox=false"],
          extraEnv: { MY_GEMINI_FLAG: "yes" },
          customBinaryPath: fakeCustomBin,
        },
      })
      assert.equal(patchSetRes.statusCode, 200)
      const patchedSettings = (patchSetRes.json() as { settings: HarnessUserSettings }).settings
      assert.equal(patchedSettings.defaultTarget, "pc")
      assert.deepEqual(patchedSettings.extraArgs, ["--sandbox=false"])
      assert.deepEqual(patchedSettings.extraEnv, { MY_GEMINI_FLAG: "yes" })
      assert.equal(patchedSettings.customBinaryPath, fakeCustomBin)

      // C. Deleting the default plugin marks defaultPluginDismissed: true so it stays deleted on refresh!
      const delPluginRes = await bundle.app.inject({
        method: "DELETE",
        url: `/api/harnesses/gemini-cli/plugins/${defaultPlugin.id}`,
        headers: authOnlyHeaders,
      })
      assert.equal(delPluginRes.statusCode, 200)

      const fetchCountAfterDelete = githubFetchCount
      const listRes2 = await bundle.app.inject({ method: "GET", url: "/api/harnesses", headers: authHeaders })
      assert.equal(listRes2.statusCode, 200)
      const gemini2 = (listRes2.json() as { harnesses: HarnessRecord[] }).harnesses.find(
        (h) => h.id === "gemini-cli"
      )!
      assert.equal(gemini2.plugins.length, 0, "Deleted default plugin must NOT silently re-install on refresh")
      assert.equal(gemini2.settings?.defaultPluginDismissed, true)
      assert.equal(githubFetchCount, fetchCountAfterDelete, "Must not re-fetch GitHub while dismissed")

      // Verify executeHarnessTurn does NOT pass defaultPluginRepo to PC Bridge when dismissed!
      let capturedPcSpec: PcHarnessExecSpec | null = null
      await executeHarnessTurn({
        harnessId: "gemini-cli",
        target: "pc",
        sessionId: "sess_pc_1",
        runId: "run_pc_1",
        userId: "admin",
        model: "gemini-2.5-pro",
        prompt: "hi",
        sandboxPath: dataDir,
        pcWorkingDir: "/Users/test",
        permissionMode: "full_access",
        gatewayBaseUrl: `http://127.0.0.1:${enginePort}`,
        gatewayToken: "lg_gw_1",
        signal: new AbortController().signal,
        harnesses: bundle.harnesses,
        onStage: () => {},
        onThinkingDelta: () => {},
        onTextDelta: () => {},
        onToolCall: () => {},
        onToolResult: () => {},
        runOnPc: async (spec) => {
          capturedPcSpec = spec
          return { exitCode: 0, stderr: "" }
        },
      })
      assert.ok(capturedPcSpec)
      assert.equal(
        (capturedPcSpec as PcHarnessExecSpec).defaultPluginRepo,
        undefined,
        "Dismissed default plugin must NOT pass defaultPluginRepo to PC Bridge"
      )
      assert.ok((capturedPcSpec as PcHarnessExecSpec).args.includes("--sandbox=false"))
      assert.equal((capturedPcSpec as PcHarnessExecSpec).env.MY_GEMINI_FLAG, "yes")

      // D. POST /api/harnesses/:id/plugins/install-default restores it cleanly!
      const restoreRes = await bundle.app.inject({
        method: "POST",
        url: "/api/harnesses/gemini-cli/plugins/install-default",
        headers: authOnlyHeaders,
      })
      assert.equal(restoreRes.statusCode, 200)
      const restored = (restoreRes.json() as { plugin: { slug: string; isDefaultPlugin?: boolean } }).plugin
      assert.equal(restored.slug, DEFAULT_LESSGRAVITY_HARNESS_PLUGIN_SLUG)
      assert.equal(restored.isDefaultPlugin, true)

      const settingsAfterRestore = bundle.harnesses.getHarnessSettings("gemini-cli")
      assert.equal(settingsAfterRestore.defaultPluginDismissed, false)
      assert.equal(settingsAfterRestore.autoAttachDefaultPlugin, true)

      // E. DELETE /api/harnesses/:id?scope=hide_pc hides PC-only harness until re-enabled
      const hideRes = await bundle.app.inject({
        method: "DELETE",
        url: "/api/harnesses/gemini-cli?scope=hide_pc",
        headers: authOnlyHeaders,
      })
      assert.equal(hideRes.statusCode, 200)
      const listAfterHide = await bundle.app.inject({ method: "GET", url: "/api/harnesses", headers: authOnlyHeaders })
      const geminiHidden = (listAfterHide.json() as { harnesses: HarnessRecord[] }).harnesses.find(
        (h) => h.id === "gemini-cli"
      )!
      assert.equal(geminiHidden.pcAvailable, false, "hiddenOnPc=true while not installed on engine must report pcAvailable=false")
      assert.equal(geminiHidden.settings?.hiddenOnPc, true)

      // Re-enable hiddenOnPc: false -> pcAvailable comes back
      await bundle.app.inject({
        method: "PATCH",
        url: "/api/harnesses/gemini-cli/settings",
        headers: authHeaders,
        payload: { hiddenOnPc: false },
      })
      const listUnhidden = await bundle.app.inject({ method: "GET", url: "/api/harnesses", headers: authOnlyHeaders })
      const geminiShown = (listUnhidden.json() as { harnesses: HarnessRecord[] }).harnesses.find(
        (h) => h.id === "gemini-cli"
      )!
      assert.equal(geminiShown.pcAvailable, true)

      // F. DELETE /api/harnesses/:id?scope=pc sends harness_uninstall WS RPC and invalidates cache!
      const pcUninstRes = await bundle.app.inject({
        method: "DELETE",
        url: "/api/harnesses/gemini-cli?scope=pc",
        headers: authOnlyHeaders,
      })
      assert.equal(pcUninstRes.statusCode, 200)
      assert.equal(uninstallRpcs.length, 1)
      assert.deepEqual(uninstallRpcs[0], {
        harnessId: "gemini-cli",
        npmPackage: "@google/gemini-cli",
      })

      const listAfterPcUninstall = await bundle.app.inject({
        method: "GET",
        url: "/api/harnesses",
        headers: authHeaders,
      })
      const geminiGone = (listAfterPcUninstall.json() as { harnesses: HarnessRecord[] }).harnesses.find(
        (h) => h.id === "gemini-cli"
      )!
      assert.equal(geminiGone.pcAvailable, false, "Invalidated PC harness cache should reflect uninstalled PC harness")
    } finally {
      globalThis.fetch = origFetch
      if (pcWs) {
        try {
          pcWs.close()
        } catch {
          // ignore
        }
      }
      await bundle.close()
    }
  })
})
