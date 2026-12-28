import assert from "node:assert/strict"
import { describe, it } from "node:test"
import {
  buildSearchQueryCandidates,
  isSearchBotChallenge,
  normalizeResultUrl,
  parseBingHtml,
  parseDuckDuckGoHtml,
  parseDuckDuckGoLiteHtml,
} from "../src/agent/web-tools.js"
import { rankPluginSearchResults, type GitHubSearchRepoItem } from "../src/plugins/github-meta.js"

function makeRepo(partial: Partial<GitHubSearchRepoItem> & { fullName: string; name: string }): GitHubSearchRepoItem {
  const owner = partial.fullName.split("/")[0] || "owner"
  return {
    fullName: partial.fullName,
    name: partial.name,
    description: partial.description ?? "",
    owner,
    author: owner,
    iconUrl: null,
    stars: partial.stars ?? 100,
    forks: partial.forks ?? 10,
    updatedAt: partial.updatedAt ?? "2026-04-01T00:00:00Z",
    topics: partial.topics ?? [],
    htmlUrl: `https://github.com/${partial.fullName}`,
    url: `https://github.com/${partial.fullName}`,
    defaultBranch: "main",
  }
}

describe("web_search helpers", () => {
  it("builds progressive relaxed query candidates for complex boolean queries", () => {
    const candidates = buildSearchQueryCandidates(
      '"Breath of the Wild" "1.6.0" FPSLocker OR "01007EF00011E000" 60fps ui speed menu'
    )
    assert.ok(candidates.length >= 2)
    assert.equal(
      candidates[0],
      '"Breath of the Wild" "1.6.0" FPSLocker OR "01007EF00011E000" 60fps ui speed menu'
    )
    assert.ok(!candidates[1].includes('"'))
    assert.ok(!/\bOR\b/.test(candidates[1]))
    assert.ok(candidates[1].includes("FPSLocker"))
    if (candidates[2]) {
      assert.ok(candidates[2].split(/\s+/).length <= 7)
    }
  })

  it("detects DuckDuckGo HTTP 202 and anti-bot challenge pages", () => {
    assert.equal(isSearchBotChallenge(202, "<html><body>ok</body></html>"), true)
    assert.equal(
      isSearchBotChallenge(200, "<html><script src='anomaly.js'></script>Unfortunately, bots use DuckDuckGo too.</html>"),
      true
    )
    assert.equal(
      isSearchBotChallenge(200, '<html><div class="result"><a class="result__a" href="https://example.com">Ok</a></div></html>'),
      false
    )
  })

  it("parses DuckDuckGo HTML per-block, skips ads, and keeps snippets aligned", () => {
    const html = `
      <div class="result results_links result--ad">
        <a class="result__a" href="https://duckduckgo.com/y.js?ad=1">Sponsored Ad</a>
        <a class="result__snippet">Buy stuff</a>
      </div>
      <div class="result results_links">
        <a class="result__a" href="//duckduckgo.com/l/?uddg=https%3A%2F%2Fgithub.com%2Fmasagrator%2FFPSLocker">masagrator/FPSLocker</a>
        <a class="result__snippet">FPSLocker patches for Nintendo Switch games</a>
      </div>
      <div class="result results_links">
        <a class="result__a" href="https://gbatemp.net/threads/botw-60fps.12345/">BotW 1.6.0 60FPS</a>
        <div class="result__snippet">UI speed fix for 1.6.0</div>
      </div>
    `
    const parsed = parseDuckDuckGoHtml(html, 6)
    assert.equal(parsed.length, 2)
    assert.equal(parsed[0].url, "https://github.com/masagrator/FPSLocker")
    assert.equal(parsed[0].title, "masagrator/FPSLocker")
    assert.equal(parsed[0].snippet, "FPSLocker patches for Nintendo Switch games")
    assert.equal(parsed[0].domain, "github.com")
    assert.equal(parsed[1].url, "https://gbatemp.net/threads/botw-60fps.12345/")
    assert.equal(parsed[1].snippet, "UI speed fix for 1.6.0")
  })

  it("parses DuckDuckGo Lite and Bing HTML cleanly and deduplicates normalized URLs", () => {
    const liteHtml = `
      <tr><td><a rel="nofollow" href="//duckduckgo.com/l/?uddg=https%3A%2F%2Fexample.org%2Fpage%2F%3Futm_source%3Dddg" class='result-link'>Example Page</a></td></tr>
      <tr><td class='result-snippet'>Lite snippet text</td></tr>
    `
    const lite = parseDuckDuckGoLiteHtml(liteHtml, 5)
    assert.equal(lite.length, 1)
    assert.equal(lite[0].title, "Example Page")
    assert.equal(lite[0].snippet, "Lite snippet text")

    const encodedTarget = `a1${Buffer.from("https://docs.example.com/guide", "utf8").toString("base64url")}`
    const bingHtml = `
      <li class="b_algo">
        <h2><a href="https://www.bing.com/ck/a?u=${encodedTarget}">Guide Title</a></h2>
        <div class="b_caption"><p>Guide snippet here</p></div>
      </li>
    `
    const bing = parseBingHtml(bingHtml, 5)
    assert.equal(bing.length, 1)
    assert.equal(bing[0].url, "https://docs.example.com/guide")
    assert.equal(bing[0].title, "Guide Title")
    assert.equal(bing[0].snippet, "Guide snippet here")

    assert.equal(
      normalizeResultUrl("https://Example.org/path/?utm_source=x&id=1#top"),
      normalizeResultUrl("https://example.org/path?id=1")
    )
  })
})

describe("plugin search relevance ranking", () => {
  it("ranks exact plugin matches above high-star unrelated repos and filters awesome noise", () => {
    const items = [
      makeRepo({
        fullName: "vinta/awesome-python",
        name: "awesome-python",
        description: "A curated list of Python frameworks",
        stars: 240_000,
      }),
      makeRepo({
        fullName: "random/unrelated-tool",
        name: "unrelated-tool",
        description: "Some database CLI",
        stars: 50_000,
      }),
      makeRepo({
        fullName: "DietrichGebert/ponytail",
        name: "ponytail",
        description: "Agent skill for code audits and technical debt tracking",
        stars: 2_500,
        topics: ["agent-skills", "claude-code"],
      }),
      makeRepo({
        fullName: "someone/ponytail-codex-helper",
        name: "ponytail-codex-helper",
        description: "Helper for codex",
        stars: 40,
        topics: ["codex"],
      }),
    ]

    const ranked = rankPluginSearchResults(items, {
      query: "ponytail",
      harnessKeywords: ["codex", "agent-skills"],
      sort: "stars",
      page: 1,
    })

    assert.equal(ranked.some((r) => r.fullName === "vinta/awesome-python"), false)
    assert.equal(ranked.some((r) => r.fullName === "random/unrelated-tool"), false)
    assert.equal(ranked[0].fullName, "DietrichGebert/ponytail")
  })
})
