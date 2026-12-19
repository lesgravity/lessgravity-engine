import assert from "node:assert/strict"
import { mkdtempSync, rmSync } from "node:fs"
import { createServer, type AddressInfo } from "node:http"
import { tmpdir } from "node:os"
import { join } from "node:path"
import { after, describe, it } from "node:test"
import { compareTwoDigitVersions, ENGINE_VERSION } from "../src/config/version.js"
import { parseHarnessJsonLine } from "../src/harnesses/adapter.js"
import { createEngineServer } from "../src/index.js"
import { sanitizeGeminiSchema } from "../src/providers/adapters.js"

const tempDirs: string[] = []

after(() => {
  for (const dir of tempDirs) {
    try {
      rmSync(dir, { recursive: true, force: true })
    } catch {
      // ignore cleanup errors
    }
  }
})

function makeTempDir(prefix: string): string {
  const dir = mkdtempSync(join(tmpdir(), prefix))
  tempDirs.push(dir)
  return dir
}

function collectForbiddenSchemaKeys(obj: unknown, path = "$"): string[] {
  const hits: string[] = []
  if (!obj || typeof obj !== "object") return hits
  if (Array.isArray(obj)) {
    obj.forEach((v, i) => hits.push(...collectForbiddenSchemaKeys(v, `${path}[${i}]`)))
    return hits
  }
  const forbidden = new Set([
    "const",
    "anyOf",
    "oneOf",
    "allOf",
    "not",
    "$schema",
    "$id",
    "$defs",
    "definitions",
    "additionalProperties",
    "propertyNames",
    "default",
    "examples",
    "exclusiveMinimum",
    "exclusiveMaximum",
  ])
  for (const [k, v] of Object.entries(obj as Record<string, unknown>)) {
    if (forbidden.has(k)) hits.push(`${path}.${k}`)
    hits.push(...collectForbiddenSchemaKeys(v, `${path}.${k}`))
  }
  return hits
}

describe("v2.42 Gemini Schema Sanitization & Claude Code 429 Retry Prevention", () => {
  it("1. Flattens anyOf/allOf/const and strips unsupported formats from Claude Code tool schemas", () => {
    assert.ok(compareTwoDigitVersions(ENGINE_VERSION, "2.42") >= 0)

    const taskUpdateSchema = {
      $schema: "https://json-schema.org/draft/2020-12/schema",
      type: "object",
      properties: {
        taskId: { description: "Task ID", type: "string" },
        status: {
          description: "New status for the task",
          anyOf: [
            { type: "string", enum: ["pending", "in_progress", "completed"] },
            { type: "string", const: "deleted" },
          ],
        },
        metadata: {
          type: "object",
          propertyNames: { type: "string" },
          additionalProperties: {},
        },
      },
      required: ["taskId"],
      additionalProperties: false,
    }

    const sendMessageSchema = {
      $schema: "https://json-schema.org/draft/2020-12/schema",
      type: "object",
      properties: {
        to: {
          description: "Recipient",
          type: "string",
          allOf: [{ pattern: "^[^\\n\\r]*$" }, { minLength: 1 }],
        },
        message: { default: "", description: "Plain text", type: "string" },
        nullableUri: {
          type: ["string", "null"],
          format: "uri",
        },
      },
      required: ["to", "message"],
      additionalProperties: false,
    }

    const cleanTask = sanitizeGeminiSchema(taskUpdateSchema)
    assert.deepEqual(collectForbiddenSchemaKeys(cleanTask), [])
    const taskProps = cleanTask.properties as Record<string, Record<string, unknown>>
    assert.deepEqual(taskProps.status, {
      type: "string",
      enum: ["pending", "in_progress", "completed", "deleted"],
      description: "New status for the task",
    })
    assert.deepEqual(taskProps.metadata, { type: "object", properties: {} })

    const cleanMsg = sanitizeGeminiSchema(sendMessageSchema)
    assert.deepEqual(collectForbiddenSchemaKeys(cleanMsg), [])
    const msgProps = cleanMsg.properties as Record<string, Record<string, unknown>>
    assert.equal(msgProps.to.type, "string")
    assert.equal(msgProps.to.pattern, "^[^\\n\\r]*$")
    assert.equal(msgProps.to.minLength, 1)
    assert.equal(msgProps.nullableUri.type, "string")
    assert.equal(msgProps.nullableUri.nullable, true)
    assert.equal(msgProps.nullableUri.format, undefined)

    const validDateSchema = sanitizeGeminiSchema({ type: "string", format: "date-time" })
    assert.equal(validDateSchema.format, "date-time")

    const syntheticErrorAssistantLine = JSON.stringify({
      type: "assistant",
      is_api_error_message: true,
      message: {
        role: "assistant",
        content: [{ type: "text", text: "API Error: 403 Google Antigravity rejected" }],
      },
    })
    const parsedSynthetic = parseHarnessJsonLine("claude-code", syntheticErrorAssistantLine)
    assert.equal(
      parsedSynthetic.some((e) => e.type === "text_delta"),
      false,
      "Synthetic is_api_error_message assistant lines must not emit normal text_delta"
    )
  })

  it("2-4. /v1/messages returns 403 + x-should-retry:false for Claude Code Antigravity 429, 429 + x-should-retry:false for non-Antigravity harness 429, and standard 429 for external API keys", async () => {
    const dataDir = makeTempDir("lg-v242-retry-")

    const upstream = createServer(async (_req, res) => {
      res.writeHead(429, { "content-type": "application/json" })
      res.end(
        JSON.stringify({
          error: {
            code: 429,
            status: "RESOURCE_EXHAUSTED",
            message: "Rate limit exceeded on upstream server",
          },
        })
      )
    })
    await new Promise<void>((resolveListen) => upstream.listen(0, "127.0.0.1", resolveListen))
    const upstreamUrl = `http://127.0.0.1:${(upstream.address() as AddressInfo).port}`

    const bundle = await createEngineServer({
      host: "127.0.0.1",
      port: 0,
      publicUrl: "http://127.0.0.1:0",
      dataDir,
      sandboxRoot: join(dataDir, "workspaces"),
      webDistDir: join(dataDir, "no-web-dist"),
      adminApiKey: "test-v242-admin-key",
      encryptionSecret: "test-v242-secret",
      databaseUrl: "",
      singboxBin: "nonexistent-sing-box",
      xrayBin: "nonexistent-xray",
      singboxBasePort: 25170,
      defaultDohServers: ["https://1.1.1.1/dns-query"],
      forceIpv4: true,
      localDeploy: true,
      maxBodyMb: 10,
      logLevel: "silent",
      googleOAuthClientId: "",
      googleOAuthClientSecret: "",
    })

    try {
      await bundle.accounts.createAccount({
        ownerUserId: null,
        isShared: true,
        provider: "antigravity",
        authType: "oauth",
        label: "Mock Antigravity 429",
        tier: "pro",
        proxyMode: "direct",
        models: ["gemini-helium-low"],
        credentials: { accessToken: "mock-ag-token", baseUrl: upstreamUrl, projectId: "mock-proj" },
      })

      await bundle.accounts.createAccount({
        ownerUserId: null,
        isShared: true,
        provider: "openai",
        authType: "api_key",
        label: "Mock OpenAI 429",
        tier: "payg",
        proxyMode: "direct",
        models: ["gpt-5-low"],
        credentials: { apiKey: "sk-unit-test", baseUrl: `${upstreamUrl}/v1` },
      })

      const authService = (
        bundle.sessions as unknown as {
          harnessDeps: {
            authService: {
              mintEphemeralGatewayToken: (p: {
                userId: string
                sessionId: string
                harnessId: string
                sessionModel?: string
                sessionReasoningEffort?: string
                enforceSessionModel?: boolean
              }) => { token: string }
            }
          }
        }
      ).harnessDeps.authService

      const claudeAntigravityToken = authService.mintEphemeralGatewayToken({
        userId: "admin",
        sessionId: "sess_v242_ag",
        harnessId: "claude-code",
        sessionModel: "gemini-helium",
        sessionReasoningEffort: "low",
        enforceSessionModel: true,
      })

      const claudeOpenAiToken = authService.mintEphemeralGatewayToken({
        userId: "admin",
        sessionId: "sess_v242_oai",
        harnessId: "claude-code",
        sessionModel: "gpt-5-low",
        enforceSessionModel: true,
      })

      // Case 2: Ephemeral Claude Code on Antigravity 429 -> 403 permission_error + x-should-retry: false
      const resAg = await bundle.app.inject({
        method: "POST",
        url: "/v1/messages",
        headers: {
          authorization: `Bearer ${claudeAntigravityToken.token}`,
          "content-type": "application/json",
          "anthropic-version": "2023-06-01",
        },
        payload: {
          model: "claude-sonnet-4-6",
          max_tokens: 1024,
          stream: true,
          messages: [{ role: "user", content: "Say OK" }],
        },
      })
      assert.equal(resAg.statusCode, 403, resAg.body)
      assert.equal(resAg.headers["x-should-retry"], "false")
      const agBody = resAg.json() as { error: { type: string; message: string } }
      assert.equal(agBody.error.type, "permission_error")
      assert.match(agBody.error.message, /Vanilla/i)
      assert.match(agBody.error.message, /Antigravity/i)

      // Case 3: Ephemeral Claude Code on non-Antigravity 429 -> stays 429 + x-should-retry: false
      const resOaiHarness = await bundle.app.inject({
        method: "POST",
        url: "/v1/messages",
        headers: {
          authorization: `Bearer ${claudeOpenAiToken.token}`,
          "content-type": "application/json",
          "anthropic-version": "2023-06-01",
        },
        payload: {
          model: "claude-sonnet-4-6",
          max_tokens: 1024,
          stream: false,
          messages: [{ role: "user", content: "Say OK" }],
        },
      })
      assert.equal(resOaiHarness.statusCode, 429, resOaiHarness.body)
      assert.equal(resOaiHarness.headers["x-should-retry"], "false")

      await bundle.accounts.createAccount({
        ownerUserId: null,
        isShared: true,
        provider: "openai",
        authType: "api_key",
        label: "Mock OpenAI 429 Ext",
        tier: "payg",
        proxyMode: "direct",
        models: ["gpt-5-medium"],
        credentials: { apiKey: "sk-unit-test-ext", baseUrl: `${upstreamUrl}/v1` },
      })

      // Case 4: External normal API key on 429 -> stays 429 without x-should-retry: false
      const resExt = await bundle.app.inject({
        method: "POST",
        url: "/v1/messages",
        headers: {
          authorization: "Bearer test-v242-admin-key",
          "content-type": "application/json",
          "anthropic-version": "2023-06-01",
        },
        payload: {
          model: "gpt-5-medium",
          max_tokens: 1024,
          stream: true,
          messages: [{ role: "user", content: "Say OK" }],
        },
      })
      assert.equal(resExt.statusCode, 429, resExt.body)
      assert.equal(resExt.headers["x-should-retry"], undefined)
    } finally {
      await bundle.close()
      await new Promise<void>((resolveClose) => upstream.close(() => resolveClose()))
    }
  })
})
