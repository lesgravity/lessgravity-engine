import assert from "node:assert/strict"
import http from "node:http"
import { afterEach, describe, it } from "node:test"
import {
  discoverLocalApiServers,
  isLocalOrLanUrl,
  normalizeLocalOpenAiBaseUrl,
} from "../src/providers/local-api-discovery.js"

describe("Local AI API auto-discovery (real loopback HTTP servers)", () => {
  const openServers: http.Server[] = []

  afterEach(async () => {
    while (openServers.length > 0) {
      const srv = openServers.pop()!
      await new Promise<void>((r) => srv.close(() => r()))
    }
  })

  async function startServer(handler: http.RequestListener): Promise<number> {
    const srv = http.createServer(handler)
    await new Promise<void>((r) => srv.listen(0, "127.0.0.1", r))
    openServers.push(srv)
    const addr = srv.address()
    return typeof addr === "object" && addr ? addr.port : 0
  }

  it("discovers running Ollama & LM Studio mock servers, ignores non-AI HTML servers, and flags existing accounts", async () => {
    const ollamaPort = await startServer((req, res) => {
      if (req.url === "/api/tags") {
        res.writeHead(200, { "Content-Type": "application/json" })
        res.end(
          JSON.stringify({
            models: [
              { name: "qwen2.5-coder:32b" },
              { name: "nomic-embed-text:latest" },
            ],
          })
        )
        return
      }
      if (req.url === "/v1/models") {
        res.writeHead(200, { "Content-Type": "application/json" })
        res.end(
          JSON.stringify({
            object: "list",
            data: [{ id: "qwen2.5-coder:32b", owned_by: "library" }],
          })
        )
        return
      }
      res.writeHead(404)
      res.end()
    })

    const lmStudioPort = await startServer((req, res) => {
      if (req.url === "/v1/models") {
        res.writeHead(200, { "Content-Type": "application/json", "X-Powered-By": "LM Studio" })
        res.end(
          JSON.stringify({
            object: "list",
            data: [{ id: "llama-3.3-70b-instruct", owned_by: "organization_owner" }],
          })
        )
        return
      }
      res.writeHead(404)
      res.end()
    })

    const randomWebPort = await startServer((_req, res) => {
      res.writeHead(200, { "Content-Type": "text/html" })
      res.end("<html><body>Not an AI server</body></html>")
    })

    const res = await discoverLocalApiServers({
      hostsOverride: ["127.0.0.1"],
      specsOverride: [
        {
          port: ollamaPort,
          defaultSoftware: "ollama",
          defaultName: "Ollama",
          provider: "custom_openai",
          checkOllamaTags: true,
        },
        {
          port: lmStudioPort,
          defaultSoftware: "lmstudio",
          defaultName: "LM Studio",
          provider: "custom_openai",
        },
        {
          port: randomWebPort,
          defaultSoftware: "llamacpp",
          defaultName: "llama.cpp",
          provider: "custom_openai",
        },
      ],
      existingAccounts: [
        {
          id: "acc_existing_ollama",
          provider: "custom_openai",
          baseUrl: `http://host.docker.internal:${ollamaPort}/v1`,
        },
      ],
    })

    assert.equal(res.servers.length, 2)

    const ollama = res.servers.find((s) => s.port === ollamaPort)
    assert.ok(ollama)
    assert.equal(ollama?.software, "ollama")
    assert.deepEqual(ollama?.models, ["qwen2.5-coder:32b"]) // embedding model filtered out!
    assert.equal(ollama?.alreadyConnected, true)
    assert.equal(ollama?.existingAccountId, "acc_existing_ollama")

    const lms = res.servers.find((s) => s.port === lmStudioPort)
    assert.ok(lms)
    assert.equal(lms?.software, "lmstudio")
    assert.deepEqual(lms?.models, ["llama-3.3-70b-instruct"])
    assert.equal(lms?.alreadyConnected, false)
  })

  it("correctly classifies local/LAN URLs and normalizes OpenAI-compatible base URLs", () => {
    assert.equal(isLocalOrLanUrl("http://127.0.0.1:11434/v1"), true)
    assert.equal(isLocalOrLanUrl("http://host.docker.internal:1234/v1"), true)
    assert.equal(isLocalOrLanUrl("http://192.168.1.50:8000/v1"), true)
    assert.equal(isLocalOrLanUrl("https://api.openai.com/v1"), false)
    assert.equal(isLocalOrLanUrl("https://daily-cloudcode-pa.googleapis.com"), false)

    assert.equal(normalizeLocalOpenAiBaseUrl("127.0.0.1:11434"), "http://127.0.0.1:11434/v1")
    assert.equal(normalizeLocalOpenAiBaseUrl("http://127.0.0.1:11434/api/tags"), "http://127.0.0.1:11434/v1")
    assert.equal(normalizeLocalOpenAiBaseUrl("http://127.0.0.1:1234/v1/models"), "http://127.0.0.1:1234/v1")
  })
})
