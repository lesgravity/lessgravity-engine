import { lookup } from "node:dns/promises"
import { isIP } from "node:net"

/**
 * SSRF-hardened web fetch & resilient multi-backend web search tools for the Lessgravity AI agent.
 * Blocks all loopback, private RFC1918, link-local, cloud-metadata, and internal hostnames
 * both before request and on every HTTP redirect hop.
 */

export interface WebSearchResultItem {
  title: string
  url: string
  snippet: string
  domain?: string
}

export interface WebSearchResponse {
  ok: boolean
  query: string
  effectiveQuery?: string
  relaxed?: boolean
  engine?: string
  results: WebSearchResultItem[]
  error?: string
}

const SEARCH_CACHE_TTL_MS = 60_000
const SEARCH_CACHE_MAX_ENTRIES = 128
const searchResultCache = new Map<string, { at: number; response: WebSearchResponse }>()

const TEXT_BROWSER_UAS: readonly string[] = [
  "Lynx/2.8.9rel.1 libwww-FM/2.14 SSL-MM/1.4.1",
  "w3m/0.5.3+git20230121",
]

const SEARCH_STOP_WORDS = new Set([
  "the",
  "and",
  "for",
  "with",
  "from",
  "that",
  "this",
  "into",
  "about",
  "how",
  "what",
  "when",
  "where",
  "why",
  "does",
  "can",
  "you",
  "your",
  "are",
  "was",
  "were",
  "have",
  "has",
  "not",
  "but",
  "all",
  "any",
  "как",
  "что",
  "для",
  "или",
  "при",
  "это",
  "про",
  "без",
  "под",
  "над",
])

function isPrivateIpAddress(ip: string): boolean {
  const clean = ip.trim().toLowerCase()
  if (!clean) return true
  if (clean.startsWith("::ffff:")) {
    return isPrivateIpAddress(clean.slice(7))
  }
  const family = isIP(clean)
  if (family === 4) {
    const parts = clean.split(".").map((x) => Number(x))
    if (parts.length !== 4 || parts.some((n) => !Number.isInteger(n) || n < 0 || n > 255)) return true
    const [a, b] = parts
    if (a === 0 || a === 10 || a === 127) return true
    if (a === 169 && b === 254) return true // Link-local & AWS/GCP/Azure metadata
    if (a === 172 && b >= 16 && b <= 31) return true
    if (a === 192 && b === 168) return true
    if (a === 100 && b >= 64 && b <= 127) return true // CGNAT
    if (a >= 224) return true // Multicast / reserved
    return false
  }
  if (family === 6) {
    if (clean === "::1" || clean === "::" || clean.startsWith("fe80:") || clean.startsWith("fc") || clean.startsWith("fd")) {
      return true
    }
    return false
  }
  return true
}

export async function assertSafePublicUrl(rawUrl: string): Promise<URL> {
  let parsed: URL
  try {
    parsed = new URL(String(rawUrl || "").trim())
  } catch {
    throw new Error(`Invalid URL: '${rawUrl}'`)
  }
  if (parsed.protocol !== "http:" && parsed.protocol !== "https:") {
    throw new Error(`Unsupported protocol '${parsed.protocol}'. Only http:// and https:// are allowed.`)
  }
  const host = parsed.hostname.toLowerCase()
  if (
    !host ||
    host === "localhost" ||
    host.endsWith(".localhost") ||
    host.endsWith(".local") ||
    host.endsWith(".internal") ||
    host === "metadata.google.internal"
  ) {
    throw new Error(`Blocked internal/local host '${host}' for security (SSRF protection).`)
  }

  if (isIP(host)) {
    if (isPrivateIpAddress(host)) {
      throw new Error(`Blocked private/loopback IP '${host}' for security (SSRF protection).`)
    }
    return parsed
  }

  const records = await lookup(host, { all: true }).catch(() => [])
  if (records.length === 0) {
    throw new Error(`Could not resolve hostname '${host}'`)
  }
  for (const r of records) {
    if (isPrivateIpAddress(r.address)) {
      throw new Error(`Hostname '${host}' resolves to blocked private/loopback IP '${r.address}' (SSRF protection).`)
    }
  }
  return parsed
}

function decodeHtmlEntities(input: string): string {
  return input
    .replace(/&nbsp;/gi, " ")
    .replace(/&amp;/gi, "&")
    .replace(/&lt;/gi, "<")
    .replace(/&gt;/gi, ">")
    .replace(/&quot;/gi, '"')
    .replace(/&#39;|&apos;/gi, "'")
    .replace(/&#(\d+);/g, (_, num) => String.fromCharCode(Number(num) || 32))
    .replace(/&#x([0-9a-f]+);/gi, (_, hex) => String.fromCharCode(parseInt(hex, 16) || 32))
}

function stripTagsAndClean(raw: string): string {
  return decodeHtmlEntities(raw.replace(/<[^>]+>/g, " "))
    .replace(/\s+/g, " ")
    .trim()
}

export function htmlToReadableText(html: string): { title: string; text: string } {
  const titleMatch = /<title[^>]*>([\s\S]*?)<\/title>/i.exec(html)
  const title = titleMatch ? decodeHtmlEntities(titleMatch[1].replace(/\s+/g, " ").trim()) : ""

  const cleaned = html
    .replace(/<script[\s\S]*?<\/script>/gi, "\n")
    .replace(/<style[\s\S]*?<\/style>/gi, "\n")
    .replace(/<noscript[\s\S]*?<\/noscript>/gi, "\n")
    .replace(/<svg[\s\S]*?<\/svg>/gi, "\n")
    .replace(/<!--[\s\S]*?-->/g, "")
    .replace(/<(h[1-6])[^>]*>([\s\S]*?)<\/\1>/gi, (_, tag: string, inner: string) => {
      const lvl = Math.max(1, Math.min(6, Number(tag[1]) || 2))
      return `\n${"#".repeat(lvl)} ${inner.replace(/<[^>]+>/g, " ").replace(/\s+/g, " ").trim()}\n`
    })
    .replace(/<li[^>]*>/gi, "\n- ")
    .replace(/<br\s*\/?>/gi, "\n")
    .replace(/<\/(p|div|section|article|tr|pre|blockquote|header|footer|main)>/gi, "\n")
    .replace(/<[^>]+>/g, " ")

  const decoded = decodeHtmlEntities(cleaned)
    .replace(/[ \t]+\n/g, "\n")
    .replace(/\n[ \t]+/g, "\n")
    .replace(/[ \t]{2,}/g, " ")
    .replace(/\n{3,}/g, "\n\n")
    .trim()

  return { title, text: decoded }
}

export async function webFetchUrl(
  rawUrl: string,
  opts?: { maxChars?: number; signal?: AbortSignal }
): Promise<{
  ok: boolean
  url: string
  status: number
  contentType: string
  title?: string
  content: string
  truncated: boolean
  error?: string
}> {
  const maxChars = Math.max(1_000, Math.min(24_000, Number(opts?.maxChars || 14_000)))
  let currentUrl = (await assertSafePublicUrl(rawUrl)).toString()
  const timeout = AbortSignal.timeout(15_000)
  const composite = opts?.signal ? AbortSignal.any([opts.signal, timeout]) : timeout

  let res: Response | null = null
  for (let hop = 0; hop < 5; hop++) {
    res = await fetch(currentUrl, {
      method: "GET",
      redirect: "manual",
      headers: {
        "User-Agent": "Lessgravity-Agent/2.5 (+https://github.com/lesgravity/Lessgravity)",
        Accept: "text/html,application/xhtml+xml,text/markdown,text/plain,application/json;q=0.9,*/*;q=0.5",
      },
      signal: composite,
    })
    if (res.status >= 300 && res.status < 400) {
      const loc = res.headers.get("location")
      if (!loc) break
      const next = new URL(loc, currentUrl).toString()
      currentUrl = (await assertSafePublicUrl(next)).toString()
      continue
    }
    break
  }

  if (!res) {
    return { ok: false, url: currentUrl, status: 0, contentType: "", content: "", truncated: false, error: "No response" }
  }

  const contentType = (res.headers.get("content-type") || "text/plain").toLowerCase()
  const buf = await res.arrayBuffer()
  const rawBody = Buffer.from(buf.slice(0, 2 * 1024 * 1024)).toString("utf8")

  let title = ""
  let text = rawBody
  if (contentType.includes("text/html") || contentType.includes("application/xhtml")) {
    const parsed = htmlToReadableText(rawBody)
    title = parsed.title
    text = parsed.text
  }

  const truncated = text.length > maxChars
  const content = truncated ? `${text.slice(0, maxChars)}\n... [page truncated at ${maxChars} chars]` : text
  return {
    ok: res.ok,
    url: currentUrl,
    status: res.status,
    contentType,
    ...(title ? { title } : {}),
    content,
    truncated,
  }
}

export function normalizeResultUrl(rawUrl: string): string {
  try {
    const parsed = new URL(rawUrl)
    parsed.hash = ""
    for (const key of Array.from(parsed.searchParams.keys())) {
      if (/^(?:utm_.*|fbclid|gclid|ref|source)$/i.test(key)) {
        parsed.searchParams.delete(key)
      }
    }
    const path = parsed.pathname.replace(/\/+$/, "") || "/"
    return `${parsed.protocol}//${parsed.hostname.toLowerCase()}${path}${parsed.search}`
  } catch {
    return rawUrl.trim().toLowerCase()
  }
}

function extractDomain(rawUrl: string): string | undefined {
  try {
    return new URL(rawUrl).hostname.replace(/^www\./i, "").toLowerCase()
  } catch {
    return undefined
  }
}

function unwrapDuckDuckGoHref(rawHref: string): string | null {
  let href = decodeHtmlEntities(rawHref).trim()
  if (!href) return null
  if (href.startsWith("//")) href = `https:${href}`
  if (/duckduckgo\.com\/y\.js/i.test(href)) return null
  if (href.includes("uddg=")) {
    try {
      const parsed = new URL(href, "https://duckduckgo.com")
      const uddg = parsed.searchParams.get("uddg")
      if (uddg) href = uddg
    } catch {
      // keep original href
    }
  }
  if (!/^https?:\/\//i.test(href)) return null
  if (/^https?:\/\/(?:www\.)?duckduckgo\.com\/y\.js/i.test(href)) return null
  return href
}

function unwrapBingHref(rawHref: string): string | null {
  const href = decodeHtmlEntities(rawHref).trim()
  if (!/^https?:\/\//i.test(href)) return null
  try {
    const parsed = new URL(href)
    if (parsed.hostname.endsWith("bing.com") && parsed.pathname.startsWith("/ck/a")) {
      const encoded = parsed.searchParams.get("u")
      if (encoded && encoded.startsWith("a1")) {
        const b64 = encoded.slice(2).replace(/-/g, "+").replace(/_/g, "/")
        const decoded = Buffer.from(b64, "base64").toString("utf8")
        if (/^https?:\/\//i.test(decoded)) return decoded
      }
    }
  } catch {
    // keep original
  }
  return href
}

export function isSearchBotChallenge(status: number, html: string): boolean {
  if (status === 202 || status === 403 || status === 429) return true
  if (!html) return true
  const sample = html.slice(0, 24_000)
  return (
    /anomaly\.js|challenge-form|bots\s+use\s+duckduckgo\s+too|please\s+complete\s+the\s+following\s+challenge/i.test(sample) ||
    /cf-challenge|turnstile|g-recaptcha|hcaptcha|unusual\s+traffic\s+from\s+your\s+computer/i.test(sample)
  )
}

export function buildSearchQueryCandidates(query: string): string[] {
  const original = String(query || "").trim().replace(/\s+/g, " ")
  if (!original) return []

  const candidates: string[] = [original]
  const seen = new Set<string>([original.toLowerCase()])
  const pushUnique = (q: string) => {
    const clean = q.trim().replace(/\s+/g, " ")
    if (!clean) return
    const key = clean.toLowerCase()
    if (!seen.has(key)) {
      seen.add(key)
      candidates.push(clean)
    }
  }

  // Step 2: relax quotes, parentheses, and boolean OR/AND operators (engines often return 0 results for complex boolean syntax)
  const relaxed = original
    .replace(/\b(?:OR|AND)\b/g, " ")
    .replace(/["'()]/g, " ")
    .replace(/\s+/g, " ")
    .trim()
  pushUnique(relaxed)

  // Step 3: concise high-signal keyword query for overly long queries
  const tokens = relaxed
    .split(/\s+/)
    .map((t) => t.replace(/^[,;:!?]+|[,;:!?]+$/g, ""))
    .filter(Boolean)

  if (tokens.length > 6) {
    const deduped: string[] = []
    const tokenSeen = new Set<string>()
    for (const token of tokens) {
      const lower = token.toLowerCase()
      if (tokenSeen.has(lower)) continue
      if (SEARCH_STOP_WORDS.has(lower) && token.length <= 4) continue
      tokenSeen.add(lower)
      deduped.push(token)
    }
    if (deduped.length > 6) {
      // Keep the first core subject tokens plus any technical identifiers / version numbers
      const core = deduped.slice(0, 5)
      const extras = deduped
        .slice(5)
        .filter((t) => /[0-9._:/-]/.test(t) || t.length >= 6)
        .slice(0, 2)
      pushUnique([...core, ...extras].join(" "))
    } else if (deduped.length >= 2) {
      pushUnique(deduped.join(" "))
    }
  }

  return candidates
}

export function parseDuckDuckGoHtml(html: string, maxResults: number): WebSearchResultItem[] {
  const results: WebSearchResultItem[] = []
  const seenUrls = new Set<string>()

  // Split by result containers so titles, links, and snippets stay strictly paired even when ads are skipped
  const blocks = html.split(/(?=<div[^>]+class="[^"]*\bresult\b[^"]*")/i)
  for (const block of blocks) {
    if (results.length >= maxResults) break
    if (!/class="[^"]*\bresult__a\b/i.test(block)) continue
    if (/class="[^"]*\bresult--ad\b/i.test(block) || /badge--ad/i.test(block)) continue

    const linkMatch =
      /<a[^>]*class="[^"]*\bresult__a\b[^"]*"[^>]*href="([^"]+)"[^>]*>([\s\S]*?)<\/a>/i.exec(block) ||
      /<a[^>]*href="([^"]+)"[^>]*class="[^"]*\bresult__a\b[^"]*"[^>]*>([\s\S]*?)<\/a>/i.exec(block)
    if (!linkMatch) continue

    const url = unwrapDuckDuckGoHref(linkMatch[1])
    if (!url) continue
    const normUrl = normalizeResultUrl(url)
    if (seenUrls.has(normUrl)) continue
    seenUrls.add(normUrl)

    const title = stripTagsAndClean(linkMatch[2]) || url
    const snippetMatch =
      /<a[^>]*class="[^"]*\bresult__snippet\b[^"]*"[^>]*>([\s\S]*?)<\/a>/i.exec(block) ||
      /<div[^>]*class="[^"]*\bresult__snippet\b[^"]*"[^>]*>([\s\S]*?)<\/div>/i.exec(block)
    const snippet = snippetMatch ? stripTagsAndClean(snippetMatch[1]) : ""

    results.push({
      title,
      url,
      snippet,
      ...(extractDomain(url) ? { domain: extractDomain(url) } : {}),
    })
  }

  return results
}

export function parseDuckDuckGoLiteHtml(html: string, maxResults: number): WebSearchResultItem[] {
  const results: WebSearchResultItem[] = []
  const seenUrls = new Set<string>()

  const linkRe =
    /<a\b([^>]*\bclass=['"][^'"]*result-link[^'"]*['"][^>]*)>([\s\S]*?)<\/a>/gi
  const snippetRe = /<td[^>]*class=['"][^'"]*result-snippet[^'"]*['"][^>]*>([\s\S]*?)<\/td>/gi

  const linkMatches: Array<{ url: string; title: string; index: number }> = []
  let lm: RegExpExecArray | null
  while ((lm = linkRe.exec(html)) !== null) {
    const hrefMatch = /\bhref=['"]([^'"]+)['"]/i.exec(lm[1])
    if (!hrefMatch) continue
    const url = unwrapDuckDuckGoHref(hrefMatch[1])
    if (!url) continue
    linkMatches.push({
      url,
      title: stripTagsAndClean(lm[2]) || url,
      index: lm.index,
    })
  }

  const snippetMatches: Array<{ text: string; index: number }> = []
  let sm: RegExpExecArray | null
  while ((sm = snippetRe.exec(html)) !== null) {
    snippetMatches.push({ text: stripTagsAndClean(sm[1]), index: sm.index })
  }

  for (let i = 0; i < linkMatches.length && results.length < maxResults; i++) {
    const cur = linkMatches[i]
    const nextIdx = i + 1 < linkMatches.length ? linkMatches[i + 1].index : Number.MAX_SAFE_INTEGER
    const normUrl = normalizeResultUrl(cur.url)
    if (seenUrls.has(normUrl)) continue
    seenUrls.add(normUrl)

    const matchedSnippet = snippetMatches.find((s) => s.index > cur.index && s.index < nextIdx)?.text || ""
    results.push({
      title: cur.title,
      url: cur.url,
      snippet: matchedSnippet,
      ...(extractDomain(cur.url) ? { domain: extractDomain(cur.url) } : {}),
    })
  }

  return results
}

export function parseBingHtml(html: string, maxResults: number): WebSearchResultItem[] {
  const results: WebSearchResultItem[] = []
  const seenUrls = new Set<string>()
  const blocks = html.split(/(?=<li[^>]+class="[^"]*\bb_algo\b[^"]*")/i)

  for (const block of blocks) {
    if (results.length >= maxResults) break
    if (!/class="[^"]*\bb_algo\b/i.test(block)) continue
    const linkMatch = /<h2[^>]*>[\s\S]*?<a[^>]*href="([^"]+)"[^>]*>([\s\S]*?)<\/a>/i.exec(block)
    if (!linkMatch) continue

    const url = unwrapBingHref(linkMatch[1])
    if (!url) continue
    const normUrl = normalizeResultUrl(url)
    if (seenUrls.has(normUrl)) continue
    seenUrls.add(normUrl)

    const title = stripTagsAndClean(linkMatch[2]) || url
    const snippetMatch =
      /<div[^>]*class="[^"]*\bb_caption\b[^"]*"[^>]*>[\s\S]*?<p[^>]*>([\s\S]*?)<\/p>/i.exec(block) ||
      /<p[^>]*class="[^"]*\bb_lineclamp[^"]*"[^>]*>([\s\S]*?)<\/p>/i.exec(block) ||
      /<p[^>]*>([\s\S]*?)<\/p>/i.exec(block)
    const snippet = snippetMatch ? stripTagsAndClean(snippetMatch[1]) : ""

    results.push({
      title,
      url,
      snippet,
      ...(extractDomain(url) ? { domain: extractDomain(url) } : {}),
    })
  }

  return results
}

interface BackendAttemptResult {
  ok: boolean
  engine: string
  results: WebSearchResultItem[]
  error?: string
}

async function searchViaConfiguredApi(
  query: string,
  maxResults: number,
  signal: AbortSignal
): Promise<BackendAttemptResult | null> {
  const tavilyKey = (process.env.TAVILY_API_KEY || "").trim()
  if (tavilyKey) {
    try {
      const res = await fetch("https://api.tavily.com/search", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          api_key: tavilyKey,
          query,
          max_results: maxResults,
          search_depth: "basic",
        }),
        signal,
      })
      if (res.ok) {
        const json = (await res.json()) as {
          results?: Array<{ title?: string; url?: string; content?: string }>
        }
        const items = (json.results || [])
          .filter((r) => r.url && /^https?:\/\//i.test(r.url))
          .slice(0, maxResults)
          .map((r) => ({
            title: String(r.title || r.url).trim(),
            url: String(r.url),
            snippet: String(r.content || "").trim(),
            ...(extractDomain(String(r.url)) ? { domain: extractDomain(String(r.url)) } : {}),
          }))
        return { ok: true, engine: "tavily", results: items }
      }
    } catch {
      // fall through to other backends
    }
  }

  const braveKey = (process.env.BRAVE_SEARCH_API_KEY || "").trim()
  if (braveKey) {
    try {
      const res = await fetch(
        `https://api.search.brave.com/res/v1/web/search?q=${encodeURIComponent(query)}&count=${maxResults}`,
        {
          headers: {
            Accept: "application/json",
            "X-Subscription-Token": braveKey,
          },
          signal,
        }
      )
      if (res.ok) {
        const json = (await res.json()) as {
          web?: { results?: Array<{ title?: string; url?: string; description?: string }> }
        }
        const items = (json.web?.results || [])
          .filter((r) => r.url && /^https?:\/\//i.test(r.url))
          .slice(0, maxResults)
          .map((r) => ({
            title: String(r.title || r.url).trim(),
            url: String(r.url),
            snippet: stripTagsAndClean(String(r.description || "")),
            ...(extractDomain(String(r.url)) ? { domain: extractDomain(String(r.url)) } : {}),
          }))
        return { ok: true, engine: "brave", results: items }
      }
    } catch {
      // fall through
    }
  }

  const serperKey = (process.env.SERPER_API_KEY || "").trim()
  if (serperKey) {
    try {
      const res = await fetch("https://google.serper.dev/search", {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          "X-API-KEY": serperKey,
        },
        body: JSON.stringify({ q: query, num: maxResults }),
        signal,
      })
      if (res.ok) {
        const json = (await res.json()) as {
          organic?: Array<{ title?: string; link?: string; snippet?: string }>
        }
        const items = (json.organic || [])
          .filter((r) => r.link && /^https?:\/\//i.test(r.link))
          .slice(0, maxResults)
          .map((r) => ({
            title: String(r.title || r.link).trim(),
            url: String(r.link),
            snippet: String(r.snippet || "").trim(),
            ...(extractDomain(String(r.link)) ? { domain: extractDomain(String(r.link)) } : {}),
          }))
        return { ok: true, engine: "serper", results: items }
      }
    } catch {
      // fall through
    }
  }

  const searxUrl = (process.env.SEARXNG_URL || "").trim().replace(/\/+$/, "")
  if (searxUrl) {
    try {
      const res = await fetch(`${searxUrl}/search?q=${encodeURIComponent(query)}&format=json`, {
        headers: { Accept: "application/json" },
        signal,
      })
      if (res.ok) {
        const json = (await res.json()) as {
          results?: Array<{ title?: string; url?: string; content?: string }>
        }
        const items = (json.results || [])
          .filter((r) => r.url && /^https?:\/\//i.test(r.url))
          .slice(0, maxResults)
          .map((r) => ({
            title: String(r.title || r.url).trim(),
            url: String(r.url),
            snippet: String(r.content || "").trim(),
            ...(extractDomain(String(r.url)) ? { domain: extractDomain(String(r.url)) } : {}),
          }))
        return { ok: true, engine: "searxng", results: items }
      }
    } catch {
      // fall through
    }
  }

  return null
}

async function searchDuckDuckGoHtml(
  query: string,
  maxResults: number,
  signal: AbortSignal
): Promise<BackendAttemptResult> {
  const url = `https://html.duckduckgo.com/html/?q=${encodeURIComponent(query)}`
  let lastError = "DuckDuckGo HTML search failed"
  for (const ua of TEXT_BROWSER_UAS) {
    try {
      const res = await fetch(url, {
        method: "GET",
        headers: {
          "User-Agent": ua,
          Accept: "text/html,application/xhtml+xml;q=0.9,*/*;q=0.8",
          "Accept-Language": "en-US,en;q=0.9,ru;q=0.8",
        },
        signal,
      })
      const html = await res.text()
      if (!res.ok || isSearchBotChallenge(res.status, html)) {
        lastError = `DuckDuckGo HTML blocked/challenged (HTTP ${res.status})`
        continue
      }
      return {
        ok: true,
        engine: "duckduckgo-html",
        results: parseDuckDuckGoHtml(html, maxResults),
      }
    } catch (err) {
      lastError = err instanceof Error ? err.message : String(err)
    }
  }
  return { ok: false, engine: "duckduckgo-html", results: [], error: lastError }
}

async function searchDuckDuckGoLite(
  query: string,
  maxResults: number,
  signal: AbortSignal
): Promise<BackendAttemptResult> {
  try {
    const res = await fetch(`https://lite.duckduckgo.com/lite/?q=${encodeURIComponent(query)}`, {
      method: "GET",
      headers: {
        "User-Agent": TEXT_BROWSER_UAS[0],
        Accept: "text/html,*/*;q=0.8",
        "Accept-Language": "en-US,en;q=0.9",
      },
      signal,
    })
    const html = await res.text()
    if (!res.ok || isSearchBotChallenge(res.status, html)) {
      return { ok: false, engine: "duckduckgo-lite", results: [], error: `DuckDuckGo Lite HTTP ${res.status}` }
    }
    return {
      ok: true,
      engine: "duckduckgo-lite",
      results: parseDuckDuckGoLiteHtml(html, maxResults),
    }
  } catch (err) {
    return {
      ok: false,
      engine: "duckduckgo-lite",
      results: [],
      error: err instanceof Error ? err.message : String(err),
    }
  }
}

async function searchBingHtml(
  query: string,
  maxResults: number,
  signal: AbortSignal
): Promise<BackendAttemptResult> {
  try {
    const res = await fetch(
      `https://www.bing.com/search?q=${encodeURIComponent(query)}&count=${Math.min(20, maxResults + 4)}`,
      {
        method: "GET",
        headers: {
          "User-Agent":
            "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/126.0.0.0 Safari/537.36",
          Accept: "text/html,application/xhtml+xml;q=0.9,*/*;q=0.8",
          "Accept-Language": "en-US,en;q=0.9",
        },
        signal,
      }
    )
    const html = await res.text()
    if (!res.ok || isSearchBotChallenge(res.status, html)) {
      return { ok: false, engine: "bing", results: [], error: `Bing HTTP ${res.status}` }
    }
    return {
      ok: true,
      engine: "bing",
      results: parseBingHtml(html, maxResults),
    }
  } catch (err) {
    return {
      ok: false,
      engine: "bing",
      results: [],
      error: err instanceof Error ? err.message : String(err),
    }
  }
}

async function searchWikipediaFallback(
  query: string,
  maxResults: number,
  signal: AbortSignal
): Promise<BackendAttemptResult> {
  try {
    const isCyrillic = /[а-яё]/i.test(query)
    const lang = isCyrillic ? "ru" : "en"
    const url = `https://${lang}.wikipedia.org/w/api.php?action=query&list=search&srsearch=${encodeURIComponent(query)}&srlimit=${Math.min(6, maxResults)}&utf8=1&format=json`
    const res = await fetch(url, {
      headers: {
        "User-Agent": "Lessgravity-Agent/2.5 (+https://github.com/lesgravity/Lessgravity)",
        Accept: "application/json",
      },
      signal,
    })
    if (!res.ok) {
      return { ok: false, engine: "wikipedia", results: [], error: `Wikipedia HTTP ${res.status}` }
    }
    const json = (await res.json()) as {
      query?: { search?: Array<{ title?: string; snippet?: string }> }
    }
    const items = (json.query?.search || []).slice(0, maxResults).map((entry) => {
      const title = String(entry.title || "").trim()
      const pageUrl = `https://${lang}.wikipedia.org/wiki/${encodeURIComponent(title.replace(/\s+/g, "_"))}`
      return {
        title,
        url: pageUrl,
        snippet: stripTagsAndClean(String(entry.snippet || "")),
        domain: `${lang}.wikipedia.org`,
      }
    })
    return { ok: true, engine: "wikipedia", results: items }
  } catch (err) {
    return {
      ok: false,
      engine: "wikipedia",
      results: [],
      error: err instanceof Error ? err.message : String(err),
    }
  }
}

async function executeSearchQueryAcrossBackends(
  query: string,
  maxResults: number,
  signal: AbortSignal
): Promise<BackendAttemptResult> {
  const configured = await searchViaConfiguredApi(query, maxResults, signal)
  if (configured && configured.ok && configured.results.length > 0) {
    return configured
  }

  const ddgHtml = await searchDuckDuckGoHtml(query, maxResults, signal)
  if (ddgHtml.ok && ddgHtml.results.length > 0) {
    return ddgHtml
  }

  // If DDG HTML was blocked/challenged or returned empty, try DDG Lite then Bing
  const ddgLite = await searchDuckDuckGoLite(query, maxResults, signal)
  if (ddgLite.ok && ddgLite.results.length > 0) {
    return ddgLite
  }

  const bing = await searchBingHtml(query, maxResults, signal)
  if (bing.ok && bing.results.length > 0) {
    return bing
  }

  // If at least one primary engine responded cleanly without bot-challenge (just genuinely 0 hits for this specific query), return ok: true with []
  if (ddgHtml.ok || ddgLite.ok || bing.ok) {
    return {
      ok: true,
      engine: ddgHtml.ok ? ddgHtml.engine : ddgLite.ok ? ddgLite.engine : bing.engine,
      results: [],
    }
  }

  return {
    ok: false,
    engine: "none",
    results: [],
    error: ddgHtml.error || ddgLite.error || bing.error || "All web search backends failed",
  }
}

export async function webSearchQuery(
  query: string,
  opts?: { maxResults?: number; signal?: AbortSignal }
): Promise<WebSearchResponse> {
  const q = String(query || "").trim()
  if (!q) return { ok: false, query: q, results: [], error: "query is required" }

  const maxResults = Math.max(1, Math.min(12, Number(opts?.maxResults || 8)))
  const cacheKey = `${q.toLowerCase()}|${maxResults}`
  const cached = searchResultCache.get(cacheKey)
  if (cached && Date.now() - cached.at < SEARCH_CACHE_TTL_MS) {
    return cached.response
  }

  const timeout = AbortSignal.timeout(16_000)
  const composite = opts?.signal ? AbortSignal.any([opts.signal, timeout]) : timeout

  try {
    const candidates = buildSearchQueryCandidates(q)
    const minDesired = Math.min(3, maxResults)
    const merged: WebSearchResultItem[] = []
    const seenUrls = new Set<string>()
    let effectiveQuery = q
    let relaxed = false
    let usedEngine: string | undefined
    let anyBackendSucceeded = false
    let lastError: string | undefined

    const addUnique = (items: WebSearchResultItem[]) => {
      for (const item of items) {
        const key = normalizeResultUrl(item.url)
        if (seenUrls.has(key)) continue
        seenUrls.add(key)
        merged.push(item)
        if (merged.length >= maxResults) break
      }
    }

    for (let i = 0; i < candidates.length && merged.length < minDesired; i++) {
      const candidate = candidates[i]
      const attempt = await executeSearchQueryAcrossBackends(candidate, maxResults, composite)
      if (attempt.ok) {
        anyBackendSucceeded = true
        if (attempt.results.length > 0) {
          if (!usedEngine) usedEngine = attempt.engine
          if (i > 0) {
            relaxed = true
            effectiveQuery = candidate
          }
          addUnique(attempt.results)
        }
      } else if (attempt.error) {
        lastError = attempt.error
      }
    }

    // Last-resort encyclopedic fallback when web search engines return 0 hits or are rate-limited
    if (merged.length === 0) {
      const wikiQuery = candidates[candidates.length - 1] || q
      const wiki = await searchWikipediaFallback(wikiQuery, Math.min(5, maxResults), composite)
      if (wiki.ok && wiki.results.length > 0) {
        anyBackendSucceeded = true
        usedEngine = wiki.engine
        if (wikiQuery !== q) {
          relaxed = true
          effectiveQuery = wikiQuery
        }
        addUnique(wiki.results)
      }
    }

    const response: WebSearchResponse = anyBackendSucceeded
      ? {
          ok: true,
          query: q,
          ...(relaxed && effectiveQuery !== q ? { effectiveQuery, relaxed: true } : {}),
          ...(usedEngine ? { engine: usedEngine } : {}),
          results: merged.slice(0, maxResults),
        }
      : {
          ok: false,
          query: q,
          results: [],
          error: lastError || "Web search failed across all backends",
        }

    if (response.ok && response.results.length > 0) {
      if (searchResultCache.size >= SEARCH_CACHE_MAX_ENTRIES) {
        const oldestKey = searchResultCache.keys().next().value
        if (oldestKey) searchResultCache.delete(oldestKey)
      }
      searchResultCache.set(cacheKey, { at: Date.now(), response })
    }

    return response
  } catch (err) {
    return {
      ok: false,
      query: q,
      results: [],
      error: err instanceof Error ? err.message : String(err),
    }
  }
}
