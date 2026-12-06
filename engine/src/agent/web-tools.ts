import { lookup } from "node:dns/promises"
import { isIP } from "node:net"

/**
 * SSRF-hardened web fetch & search tools for the Lessgravity AI agent.
 * Blocks all loopback, private RFC1918, link-local, cloud-metadata, and internal hostnames
 * both before request and on every HTTP redirect hop.
 */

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

export async function webSearchQuery(
  query: string,
  opts?: { maxResults?: number; signal?: AbortSignal }
): Promise<{
  ok: boolean
  query: string
  results: Array<{ title: string; url: string; snippet: string }>
  error?: string
}> {
  const q = String(query || "").trim()
  if (!q) return { ok: false, query: q, results: [], error: "query is required" }
  const maxResults = Math.max(1, Math.min(12, Number(opts?.maxResults || 6)))
  const timeout = AbortSignal.timeout(12_000)
  const composite = opts?.signal ? AbortSignal.any([opts.signal, timeout]) : timeout

  try {
    const url = `https://html.duckduckgo.com/html/?q=${encodeURIComponent(q)}`
    const res = await fetch(url, {
      method: "GET",
      headers: {
        "User-Agent": "Mozilla/5.0 (compatible; Lessgravity-Agent/2.5)",
        Accept: "text/html",
      },
      signal: composite,
    })
    if (!res.ok) {
      return { ok: false, query: q, results: [], error: `Search engine returned HTTP ${res.status}` }
    }
    const html = await res.text()
    const results: Array<{ title: string; url: string; snippet: string }> = []
    const resultRe = /<a[^>]*class="[^"]*result__a[^"]*"[^>]*href="([^"]+)"[^>]*>([\s\S]*?)<\/a>/gi
    const snippetRe = /<a[^>]*class="[^"]*result__snippet[^"]*"[^>]*>([\s\S]*?)<\/a>|<div[^>]*class="[^"]*result__snippet[^"]*"[^>]*>([\s\S]*?)<\/div>/gi

    const snippets: string[] = []
    let sm: RegExpExecArray | null
    while ((sm = snippetRe.exec(html)) !== null) {
      const raw = sm[1] || sm[2] || ""
      snippets.push(decodeHtmlEntities(raw.replace(/<[^>]+>/g, " ").replace(/\s+/g, " ").trim()))
    }

    let m: RegExpExecArray | null
    let idx = 0
    while ((m = resultRe.exec(html)) !== null && results.length < maxResults) {
      let href = decodeHtmlEntities(m[1])
      if (href.includes("uddg=")) {
        try {
          const parsed = new URL(href.startsWith("//") ? `https:${href}` : href, "https://duckduckgo.com")
          const uddg = parsed.searchParams.get("uddg")
          if (uddg) href = uddg
        } catch {
          // keep original href
        }
      }
      if (!/^https?:\/\//i.test(href)) {
        idx++
        continue
      }
      const title = decodeHtmlEntities(m[2].replace(/<[^>]+>/g, " ").replace(/\s+/g, " ").trim())
      results.push({
        title: title || href,
        url: href,
        snippet: snippets[idx] || "",
      })
      idx++
    }
    return { ok: true, query: q, results }
  } catch (err) {
    return {
      ok: false,
      query: q,
      results: [],
      error: err instanceof Error ? err.message : String(err),
    }
  }
}
