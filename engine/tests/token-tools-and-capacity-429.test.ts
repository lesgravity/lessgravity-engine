import assert from "node:assert/strict"
import { mkdtempSync, rmSync, writeFileSync } from "node:fs"
import { createServer, type IncomingMessage, type ServerResponse } from "node:http"
import { tmpdir } from "node:os"
import { join } from "node:path"
import { after, before, describe, it } from "node:test"
import { trimToolResultCacheStable } from "../src/agent/context.js"
import { SandboxManager } from "../src/agent/sandbox.js"
import { compactTerminalOutput } from "../src/agent/sandbox-jail.js"
import { TerminalManager } from "../src/agent/terminal-manager.js"
import { PcBridgeHub } from "../src/agent/pc-bridge.js"
import { loadEnv } from "../src/config/env.js"
import { EngineDatabase } from "../src/db/database.js"
import { EventBus } from "../src/events/bus.js"
import {
  formatFriendlyFailureMessage,
  parseUpstreamError,
  UpstreamHttpError,
} from "../src/providers/adapters.js"
import { createEngineServer } from "../src/index.js"

describe("Token-Efficient Tools & Transient Capacity 429 Resilience", () => {
  const tempRoot = mkdtempSync(join(tmpdir(), "lg-tools-429-"))

  after(() => {
    try {
      rmSync(tempRoot, { recursive: true, force: true })
    } catch {
      // ignore
    }
  })

  it("1. parseUpstreamError distinguishes transient MODEL_CAPACITY_EXHAUSTED 429 from real QUOTA_EXHAUSTED 429", () => {
    const fakeRoute = { proxy: null, effectiveProxyUrl: null, smartDnsIp: null } as never

    // Google Antigravity Pro transient capacity spike (no quota reset, MODEL_CAPACITY_EXHAUSTED)
    const capBody = JSON.stringify({
      error: {
        code: 429,
        message: "No capacity available for model gemini-4-neon-medium on the server",
        status: "RESOURCE_EXHAUSTED",
        details: [{ "@type": "type.googleapis.com/google.rpc.ErrorInfo", reason: "MODEL_CAPACITY_EXHAUSTED" }],
      },
    })
    const capParsed = parseUpstreamError(new UpstreamHttpError(429, capBody, fakeRoute))
    assert.equal(capParsed.kind, "rate_limit_429")
    assert.equal(capParsed.isTransientCapacity, true)
    assert.match(capParsed.shortReason, /перегрузк|capacity/i)
    assert.ok(!capParsed.shortReason.includes("квота исчерпана"))

    const capFriendly = formatFriendlyFailureMessage("gemini-4-neon", [
      { accountLabel: "deepseekapi", provider: "antigravity", resolvedModel: "gemini-4-neon-medium", parsed: capParsed },
    ])
    assert.match(capFriendly, /квота аккаунта НЕ исчерпана/i)

    // Real Google quota exhaustion with reset timestamp
    const quotaBody = JSON.stringify({
      error: {
        code: 429,
        message: "You have exhausted your capacity on this model. Your quota will reset after 4h10m.",
        status: "RESOURCE_EXHAUSTED",
        details: [
          { reason: "QUOTA_EXHAUSTED", metadata: { quotaResetDelay: "15000s" } },
        ],
      },
    })
    const quotaParsed = parseUpstreamError(new UpstreamHttpError(429, quotaBody, fakeRoute))
    assert.equal(quotaParsed.kind, "rate_limit_429")
    assert.equal(quotaParsed.isTransientCapacity, false)
    assert.ok((quotaParsed.retryAfterSec || 0) >= 14000)

    // Standard OpenAI/API rate limit exceeded without capacity signal -> NOT transient capacity
    const rlBody = JSON.stringify({ error: { message: "Rate limit exceeded on acc-1" } })
    const rlParsed = parseUpstreamError(new UpstreamHttpError(429, rlBody, fakeRoute))
    assert.equal(rlParsed.isTransientCapacity, false)
  })

  it("2. Router auto-retries transient capacity 429 on SAME account, preserves quota, and zeroes quota ONLY on real quota exhaustion", async () => {
    let transientHits = 0
    let alwaysOverloadHits = 0
    let quotaHits = 0

    const mockServer = createServer((req: IncomingMessage, res: ServerResponse) => {
      const chunks: Buffer[] = []
      req.on("data", (c) => chunks.push(c))
      req.on("end", () => {
        const auth = String(req.headers.authorization || "")
        if (auth.includes("key-transient-ok")) {
          transientHits++
          if (transientHits <= 2) {
            res.writeHead(429, { "Content-Type": "application/json", "Retry-After": "1" })
            res.end(
              JSON.stringify({
                error: {
                  code: 429,
                  message: "No capacity available for model gemini-4-neon-medium",
                  status: "RESOURCE_EXHAUSTED",
                  details: [{ reason: "MODEL_CAPACITY_EXHAUSTED" }],
                },
              })
            )
            return
          }
          res.writeHead(200, { "Content-Type": "application/json" })
          res.end(
            JSON.stringify({
              id: "chatcmpl_cap_ok",
              object: "chat.completion",
              model: "pro-cap-model",
              choices: [{ index: 0, message: { role: "assistant", content: "Recovered after capacity spike!" }, finish_reason: "stop" }],
              usage: { prompt_tokens: 10, completion_tokens: 6, total_tokens: 16 },
            })
          )
          return
        }

        if (auth.includes("key-always-capacity")) {
          alwaysOverloadHits++
          res.writeHead(429, { "Content-Type": "application/json", "Retry-After": "1" })
          res.end(
            JSON.stringify({
              error: {
                code: 429,
                message: "No capacity available for model overload-only",
                status: "RESOURCE_EXHAUSTED",
                details: [{ reason: "MODEL_CAPACITY_EXHAUSTED" }],
              },
            })
          )
          return
        }

        if (auth.includes("key-real-quota")) {
          quotaHits++
          res.writeHead(429, { "Content-Type": "application/json", "Retry-After": "3600" })
          res.end(
            JSON.stringify({
              error: {
                code: 429,
                message: "QUOTA_EXHAUSTED: daily quota depleted",
                status: "RESOURCE_EXHAUSTED",
                details: [{ reason: "QUOTA_EXHAUSTED", metadata: { quotaResetDelay: "3600s" } }],
              },
            })
          )
          return
        }

        res.writeHead(404)
        res.end("not found")
      })
    })

    await new Promise<void>((r) => mockServer.listen(0, "127.0.0.1", r))
    const addr = mockServer.address()
    const baseUrl = `http://127.0.0.1:${typeof addr === "object" && addr ? addr.port : 0}/v1`

    const dataDir = join(tempRoot, "router-engine")
    const bundle = await createEngineServer({
      host: "127.0.0.1",
      port: 0,
      dataDir,
      sandboxRoot: join(dataDir, "workspaces"),
      adminApiKey: "lg-test-cap-429-key",
      encryptionSecret: "unit-test-secret-0123456789abcdef",
      logLevel: "silent",
      webDistDir: join(dataDir, "no-web-dist"),
    })

    try {
      // 2a. Transient capacity 429 x2 -> recovers on 3rd attempt WITHOUT touching quota!
      const accOk = await bundle.accounts.createAccount({
        provider: "openai_compat",
        authType: "api_key",
        label: "Pro Transient Account",
        tier: "pro",
        proxyMode: "direct",
        credentials: { apiKey: "key-transient-ok", baseUrl },
        models: ["pro-cap-model"],
      })
      // Seed explicit 11% quota to simulate Pro account like deepseekapi
      await bundle.database.execute(
        "UPDATE accounts SET quota_json = ? WHERE id = ?",
        [
          JSON.stringify({
            overallRemainingPct: 11,
            perModel: { "pro-cap-model": { remainingPct: 11, resetAt: null } },
          }),
          accOk.id,
        ]
      )

      const resOk = await bundle.app.inject({
        method: "POST",
        url: "/v1/chat/completions",
        headers: { Authorization: "Bearer lg-test-cap-429-key" },
        payload: { model: "pro-cap-model", messages: [{ role: "user", content: "ping" }] },
      })
      assert.equal(resOk.statusCode, 200, `Expected recovery after transient 429s, got ${resOk.statusCode}: ${resOk.body}`)
      assert.equal(transientHits, 3, "Should have retried twice and succeeded on 3rd attempt")
      const afterOk = await bundle.accounts.getById(accOk.id)
      assert.equal(afterOk?.quota.perModel?.["pro-cap-model"]?.remainingPct, 11, "Quota must NOT be wiped on transient capacity 429")

      // 2b. Persistent capacity 429 -> retries 3x (4 total hits), returns honest capacity message, STILL preserves quota!
      const accCap = await bundle.accounts.createAccount({
        provider: "openai_compat",
        authType: "api_key",
        label: "Always Overloaded Pro",
        tier: "pro",
        proxyMode: "direct",
        credentials: { apiKey: "key-always-capacity", baseUrl },
        models: ["overload-only"],
      })
      await bundle.database.execute(
        "UPDATE accounts SET quota_json = ? WHERE id = ?",
        [
          JSON.stringify({
            overallRemainingPct: 11,
            perModel: { "overload-only": { remainingPct: 11, resetAt: null } },
          }),
          accCap.id,
        ]
      )
      const resCap = await bundle.app.inject({
        method: "POST",
        url: "/v1/chat/completions",
        headers: { Authorization: "Bearer lg-test-cap-429-key" },
        payload: { model: "overload-only", messages: [{ role: "user", content: "ping" }] },
      })
      assert.equal(resCap.statusCode, 502)
      assert.equal(alwaysOverloadHits, 4, "1 initial attempt + 3 transient capacity retries = 4 hits")
      assert.match(resCap.body, /квота аккаунта НЕ исчерпана/i)
      const afterCap = await bundle.accounts.getById(accCap.id)
      assert.equal(afterCap?.quota.perModel?.["overload-only"]?.remainingPct, 11, "Quota MUST stay 11% even when capacity retries exhaust")
      assert.equal(afterCap?.healthStatus, "healthy", "Account must NOT be flagged rate_limited on transient capacity spike")

      // 2c. Real QUOTA_EXHAUSTED 429 -> fails immediately (1 hit, 0 retries) and zeroes quota to 0%!
      const accQuota = await bundle.accounts.createAccount({
        provider: "openai_compat",
        authType: "api_key",
        label: "Real Quota Depleted",
        tier: "pro",
        proxyMode: "direct",
        credentials: { apiKey: "key-real-quota", baseUrl },
        models: ["quota-only"],
      })
      await bundle.database.execute(
        "UPDATE accounts SET quota_json = ? WHERE id = ?",
        [
          JSON.stringify({
            overallRemainingPct: 11,
            perModel: { "quota-only": { remainingPct: 11, resetAt: null } },
          }),
          accQuota.id,
        ]
      )
      const resQuota = await bundle.app.inject({
        method: "POST",
        url: "/v1/chat/completions",
        headers: { Authorization: "Bearer lg-test-cap-429-key" },
        payload: { model: "quota-only", messages: [{ role: "user", content: "ping" }] },
      })
      assert.equal(resQuota.statusCode, 502)
      assert.equal(quotaHits, 1, "Real QUOTA_EXHAUSTED must NOT waste retries on the same account")
      const afterQuota = await bundle.accounts.getById(accQuota.id)
      assert.equal(afterQuota?.quota.perModel?.["quota-only"]?.remainingPct, 0, "Real QUOTA_EXHAUSTED MUST zero model quota")
    } finally {
      await bundle.close()
      mockServer.close()
    }
  })

  it("3. Flexible file tools handle 6MB minified bundles, multi-range, tail, outlines, batch reads, flexible edits, and match-centered grep", async () => {
    const dataDir = join(tempRoot, "sandbox-tools")
    const env = loadEnv({
      dataDir,
      sandboxRoot: join(dataDir, "workspaces"),
    })
    const db = await EngineDatabase.create(env)
    const sb = new SandboxManager(env, db)
    const ws = sb.ensureSessionWorkspace("sess_smart_tools")

    try {
      // 3a. Huge 6 MB single-line minified JS bundle (previously threw 'File too large (limit 4MB)'!)
      const filler = "var a=1;function noop(){return 42;}"
      const padA = filler.repeat(Math.ceil((2.5 * 1024 * 1024) / filler.length))
      const padB = filler.repeat(Math.ceil((3.5 * 1024 * 1024) / filler.length))
      const minifiedBundle = `${padA}const GATEWAY_URL="https://api.example.internal/v2/chat";const API_TOKEN_HEADER="X-Secret-Auth";${padB}`
      writeFileSync(join(ws, "bundle.min.js"), minifiedBundle, "utf8")

      // Search inside 6 MB minified bundle -> match-centered tiny snippet!
      const patRes = sb.readFile(ws, "bundle.min.js", {
        pattern: "GATEWAY_URL|API_TOKEN_HEADER",
        numbered: true,
      })
      assert.equal(patRes.mode, "pattern")
      assert.ok((patRes.matchCount || 0) >= 1)
      assert.match(patRes.content, /https:\/\/api\.example\.internal\/v2\/chat/)
      assert.match(patRes.content, /\[col \d+\.\.\d+ \/ len \d+\]/)
      assert.ok(patRes.content.length < 2_500, `Minified pattern snippet must stay compact, got ${patRes.content.length} chars`)

      // Column slice on 6 MB minified line
      const targetOffset = minifiedBundle.indexOf("GATEWAY_URL")
      const colRes = sb.readFile(ws, "bundle.min.js", {
        startLine: 1,
        endLine: 1,
        colStart: targetOffset + 1,
        colEnd: targetOffset + 80,
        numbered: true,
      })
      assert.match(colRes.content, /GATEWAY_URL="https:\/\/api\.example\.internal/)
      assert.ok(colRes.content.length < 300)

      // Outline detects minified bundle & surfaces URL hints
      const minOutline = sb.getFileOutline(ws, "bundle.min.js")
      assert.equal(minOutline.minified, true)
      assert.ok(minOutline.symbols.some((s) => s.kind === "url" && s.name.includes("api.example.internal")))

      // 3b. Large 5 MB multi-line log file -> fast backward EOF tail read!
      const logLines: string[] = []
      for (let i = 1; i <= 85_000; i++) {
        logLines.push(`2026-12-09T10:00:00Z [INFO] worker-step-${i} payload=${"x".repeat(25)}`)
      }
      logLines.push("2026-12-09T10:59:59Z [FATAL] Final crash marker #99999")
      writeFileSync(join(ws, "huge.log"), logLines.join("\n"), "utf8")

      const tailRes = sb.readFile(ws, "huge.log", { tailLines: 5, numbered: true })
      assert.equal(tailRes.mode, "tail")
      assert.match(tailRes.content, /Final crash marker #99999/)
      assert.ok(tailRes.content.length < 1_000)

      // 3c. Binary file detection
      writeFileSync(join(ws, "app.bin"), Buffer.from([0x7f, 0x45, 0x4c, 0x46, 0x00, 0x01, 0x02, 0x03]))
      const binRes = sb.readFile(ws, "app.bin", { numbered: true })
      assert.equal(binRes.isBinary, true)
      assert.match(binRes.content, /Binary file/)

      // 3d. Multi-range read & TypeScript outline
      const tsSource = [
        "export interface UserConfig {",
        "  host: string",
        "  port: number",
        "}",
        "",
        "export class AuthService {",
        "  private token = ''",
        "  async login(user: string): Promise<boolean> {",
        "    return Boolean(user)",
        "  }",
        "  logout(): void {",
        "    this.token = ''",
        "  }",
        "}",
        "",
        "export function createDefaultConfig(): UserConfig {",
        "  return { host: 'localhost', port: 8080 }",
        "}",
      ].join("\n")
      writeFileSync(join(ws, "auth.ts"), tsSource, "utf8")

      const outline = sb.getFileOutline(ws, "auth.ts")
      assert.equal(outline.minified, false)
      assert.equal(outline.language, "typescript")
      const names = outline.symbols.map((s) => `${s.kind}:${s.name}`)
      assert.ok(names.includes("interface:UserConfig"), `Got symbols: ${names.join(", ")}`)
      assert.ok(names.includes("class:AuthService"))
      assert.ok(names.includes("method:login"))
      assert.ok(names.includes("function:createDefaultConfig"))

      const rangesRes = sb.readFile(ws, "auth.ts", {
        ranges: [
          { startLine: 1, endLine: 4 },
          { startLine: 16, endLine: 18 },
        ],
        numbered: true,
      })
      assert.equal(rangesRes.mode, "ranges")
      assert.match(rangesRes.content, /=== lines 1\.\.4 ===/)
      assert.match(rangesRes.content, /=== lines 16\.\.18 ===/)
      assert.ok(!rangesRes.content.includes("logout()"))

      // 3e. Batch multi-file read (including 1 missing file handled gracefully)
      const batchRes = sb.readFilesBatch(ws, [
        { path: "auth.ts", headLines: 4 },
        { path: "huge.log", tailLines: 2 },
        { path: "does-not-exist.ts" },
      ])
      assert.equal(batchRes.results.length, 3)
      assert.equal(batchRes.results[0].ok, true)
      assert.equal(batchRes.results[1].ok, true)
      assert.equal(batchRes.results[2].ok, false)

      // 3f. Flexible edit modes: start_line+end_line, insert_after, insert_at_line, regex
      sb.editFile(ws, "auth.ts", "", "  port: number\n  secure: boolean", { startLine: 3, endLine: 3 })
      sb.editFile(ws, "auth.ts", "", "\n  // inserted via anchor", { insertAfter: "logout(): void {" })
      sb.editFile(ws, "auth.ts", "", "// Header comment", { insertAtLine: 1 })
      sb.editFile(ws, "auth.ts", "port:\\s*8080", "port: 9090", { regex: true })
      const editedText = sb.readFile(ws, "auth.ts").content
      assert.ok(editedText.startsWith("// Header comment\n"))
      assert.match(editedText, /secure: boolean/)
      assert.match(editedText, /\/\/ inserted via anchor/)
      assert.match(editedText, /port: 9090/)

      // 3g. Match-centered grep on minified line + excludeGlob
      writeFileSync(join(ws, "small.min.js"), `${"a".repeat(2000)}FIND_ME_HERE${"b".repeat(2000)}`, "utf8")
      const grepHit = sb.grepFiles(ws, { pattern: "FIND_ME_HERE", path: "small.min.js", maxLineChars: 180 })
      assert.equal(grepHit.matches.length, 1)
      assert.match(grepHit.matches[0].text || "", /FIND_ME_HERE/)
      assert.ok((grepHit.matches[0].text || "").length <= 240)

      const grepExcluded = sb.grepFiles(ws, { pattern: "FIND_ME_HERE", excludeGlob: "*.min.js" })
      assert.equal(grepExcluded.matches.length, 0)
    } finally {
      await db.close()
    }
  })

  it("4. Terminal compactTerminalOutput clamps 50KB single lines, filters by pattern, and cache-stable tool trimming preserves KV prefix", async () => {
    // 4a. Single 50KB minified line MUST be clamped by maxLineChars (never dumps 50KB!)
    const giantLine = `${"z".repeat(25_000)}CRITICAL_ERR_42${"y".repeat(25_000)}`
    const clamped = compactTerminalOutput(giantLine, { maxChars: 12_000, maxLineChars: 300 })
    assert.ok(clamped.length < 400, `Giant line must be clamped, got ${clamped.length} chars`)
    assert.match(clamped, /\[\+\d+ chars\]/)

    // 4b. filterPattern centers around the match even on a 50KB line!
    const filtered = compactTerminalOutput(`ok line 1\n${giantLine}\nok line 3`, {
      filterPattern: "CRITICAL_ERR_42",
      maxLineChars: 240,
    })
    assert.match(filtered, /CRITICAL_ERR_42/)
    assert.ok(!filtered.includes("ok line 1"))
    assert.ok(filtered.length < 320)

    // 4c. Real TerminalManager execInTerminal + readTerminal with filterPattern & tailLines
    const dataDir = join(tempRoot, "term-tools")
    const env = loadEnv({
      dataDir,
      sandboxRoot: join(dataDir, "workspaces"),
    })
    const db = await EngineDatabase.create(env)
    const bus = new EventBus()
    const sb = new SandboxManager(env, db)
    const ws = sb.ensureSessionWorkspace("sess_term_filter")
    const pcBridge = new PcBridgeHub(db, bus)
    const tm = new TerminalManager(db, pcBridge, bus)

    try {
      const term = await tm.openTerminal({
        sessionId: "sess_term_filter",
        userId: "user_admin",
        sandboxPath: ws,
        target: "sandbox",
        name: "filter-test",
      })
      const execRes = await tm.execInTerminal({
        sessionId: "sess_term_filter",
        userId: "user_admin",
        terminalId: term.id,
        command: `printf "alpha\\nbeta ERROR_LINE_99\\ngamma\\ndelta\\n"`,
        filterPattern: "ERROR_LINE_99",
      })
      assert.equal(execRes.ok, true)
      assert.match(execRes.output, /ERROR_LINE_99/)
      assert.ok(!execRes.output.includes("alpha"))

      // Full raw output is STILL retained for terminal_read with tailLines!
      const readTail = await tm.readTerminal({
        sessionId: "sess_term_filter",
        userId: "user_admin",
        terminalId: term.id,
        commandIndex: -1,
        tailLines: 2,
      })
      assert.match(readTail.output, /gamma/)
      assert.match(readTail.output, /delta/)

      await tm.closeTerminal({ sessionId: "sess_term_filter", userId: "user_admin", terminalId: term.id })
    } finally {
      tm.shutdownAll()
      await db.close()
    }

    // 4d. Cache-stable tool trimming stays byte-identical across turns and preserves JSON validity
    const bigToolPayload = JSON.stringify({ ok: true, path: "a.ts", content: "X".repeat(25_000) })
    const pass1 = trimToolResultCacheStable(bigToolPayload)
    const pass2 = trimToolResultCacheStable(bigToolPayload)
    assert.equal(pass1, pass2)
    assert.ok(pass1.length <= 16_600)
    const parsed = JSON.parse(pass1) as { ok: boolean; _truncatedForContext?: boolean }
    assert.equal(parsed.ok, true)
    assert.equal(parsed._truncatedForContext, true)
  })

  it("5. resetStickyProxy clears stickyCountry even with spread quota, and auto mode escapes IP-deadlocked stickyCountry instead of falsely throwing IP collision", async () => {
    const dataDir = join(tempRoot, "ip-deadlock-escape")
    const bundle = await createEngineServer({
      host: "127.0.0.1",
      port: 0,
      dataDir,
      sandboxRoot: join(dataDir, "workspaces"),
      adminApiKey: "lg-test-ip-escape-key",
      encryptionSecret: "unit-test-secret-0123456789abcdef",
      logLevel: "silent",
      webDistDir: join(dataDir, "no-web-dist"),
    })

    try {
      await bundle.database.updateSettings({ autoProxyEnabled: true })
      const nl1 = await bundle.proxies.addProxy({ name: "NL Bridge 1", uri: "http://198.51.100.11:8080", country: "NL" })
      const nl2 = await bundle.proxies.addProxy({ name: "NL Bridge 2", uri: "http://198.51.100.12:8080", country: "NL" })
      const de1 = await bundle.proxies.addProxy({ name: "DE Clean 1", uri: "http://198.51.100.21:8080", country: "DE" })
      const setExit = async (id: string, ip: string) => {
        await bundle.database.execute(
          "UPDATE proxies SET verified_domains_json = ?, health_status = 'healthy' WHERE id = ?",
          [JSON.stringify({ __exit__: { ok: true, blockedReason: `ip:${ip}`, checkedAt: new Date().toISOString() } }), id]
        )
      }
      // Both NL bridges egress through 31.59.207.11; DE Clean 1 has its own distinct exit IP!
      await setExit(nl1.id, "31.59.207.11")
      await setExit(nl2.id, "31.59.207.11")
      await setExit(de1.id, "91.102.50.88")

      const ag1 = await bundle.accounts.createAccount({
        provider: "antigravity",
        authType: "oauth",
        label: "Artyom-Starter",
        proxyMode: "auto",
        credentials: { accessToken: "tok-ag1" },
        quota: { stickyProxyId: nl1.id, stickyProxyName: nl1.name, stickyExitIp: "31.59.207.11", stickyCountry: "NL" },
      })
      const ag2 = await bundle.accounts.createAccount({
        provider: "antigravity",
        authType: "oauth",
        label: "deepseekapi-Pro",
        proxyMode: "auto",
        credentials: { accessToken: "tok-ag2" },
        quota: { stickyProxyId: nl2.id, stickyProxyName: nl2.name, stickyExitIp: "31.59.207.11", stickyCountry: "NL" },
      })
      assert.ok(ag1.id)

      // 5a. Even BEFORE resetting stickyCountry="NL", ag2 MUST automatically escape the NL IP-isolation
      // deadlock (all NL bridges share 31.59.207.11 with ag1) and pick DE Clean 1!
      const ipConstraints = await bundle.accounts.getSameServiceIpConstraints("antigravity", ag2.id)
      const escapedRoute = await bundle.proxies.resolveRoute(
        "https://daily-cloudcode-pa.googleapis.com/v1internal:generateContent",
        {
          preferredProxyMode: "auto",
          stickyProxyId: ag2.quota.stickyProxyId,
          stickyCountry: ag2.quota.stickyCountry,
          strictCountry: false,
          avoidProxyIds: ipConstraints.usedProxyIds,
          blockedExitIps: ipConstraints.blockedExitIps,
        }
      )
      assert.equal(escapedRoute.mode, "proxy")
      assert.equal(escapedRoute.proxy?.id, de1.id, "Must escape deadlocked NL and select DE Clean 1 with unique IP")

      // 5b. Even when ag2 sends resetStickyProxy: true alongside spread old quota (containing stickyCountry: "NL"),
      // updateAccount MUST clear stickyCountry + stickyProxyId + stickyExitIp!
      const resetAcc = await bundle.accounts.updateAccount(ag2.id, {
        resetStickyProxy: true,
        quota: { ...ag2.quota, stickyCountryLocked: false },
      })
      assert.equal(resetAcc?.quota.stickyProxyId, null)
      assert.equal(resetAcc?.quota.stickyExitIp, null)
      assert.equal(resetAcc?.quota.stickyCountry, null)
      assert.equal(resetAcc?.quota.stickyCountryLocked, false)

      // 5c. When DE Clean 1 is excluded (already tried & failed/geo-blocked), resolveRoute MUST NOT throw
      // a bogus 'all proxies share IP' error (so routedFetch can proceed cleanly to Phase 2/3 Smart-DNS)!
      const afterDeExcluded = await bundle.proxies.resolveRoute(
        "https://daily-cloudcode-pa.googleapis.com/v1internal:generateContent",
        {
          preferredProxyMode: "auto",
          avoidProxyIds: ipConstraints.usedProxyIds,
          blockedExitIps: ipConstraints.blockedExitIps,
          excludeProxyIds: [de1.id],
        }
      )
      assert.equal(afterDeExcluded.mode, "direct")
    } finally {
      await bundle.close()
    }
  })
})
