/**
 * Shared GitHub repository metadata, icon resolver, README summarizer,
 * and repository search utilities used by BOTH Lessgravity native plugins
 * and per-harness native plugins.
 */

export interface GitHubRepoSpec {
  owner: string
  repo: string
  ref?: string
  subPath?: string
}

export interface GitHubRepoMeta {
  owner: string
  repo: string
  fullName: string
  name: string
  description: string
  avatarUrl: string | null
  htmlUrl: string
  defaultBranch: string
  stars: number
  topics: string[]
  license: string | null
  updatedAt: string
}

export interface GitHubTreeEntry {
  path: string
  type: "blob" | "tree" | string
  size?: number
  sha?: string
}

export interface GitHubSearchRepoItem {
  fullName: string
  name: string
  description: string
  owner: string
  author: string
  iconUrl: string | null
  stars: number
  forks: number
  updatedAt: string
  topics: string[]
  htmlUrl: string
  url: string
  defaultBranch: string
}

export type GitHubSearchSort = "stars" | "updated" | "forks" | "best-match"

const VALID_GH_SEGMENT_RE = /^[a-zA-Z0-9_.-]+$/

const AUTO_ICON_CANDIDATES: readonly string[] = [
  "icon.svg",
  "icon.png",
  "logo.svg",
  "logo.png",
  "assets/icon.svg",
  "assets/icon.png",
  "assets/logo.svg",
  "assets/logo.png",
  ".github/icon.png",
  ".github/logo.svg",
  "docs/logo.svg",
  "public/icon.png",
  // Additional common repo icon locations (checked after primary spec list)
  ".github/icon.svg",
  ".github/logo.png",
  "docs/logo.png",
  "docs/icon.svg",
  "docs/icon.png",
  "public/icon.svg",
  "public/logo.svg",
  "public/logo.png",
  ".claude-plugin/icon.svg",
  ".claude-plugin/icon.png",
]

const GENERIC_DESCRIPTION_PATTERNS: readonly RegExp[] = [
  /^(?:(?:claude\s*code|lessgravity|opencode|codex|gemini(?:\s*cli)?)\s+(?:plugin|extension|skill)|плагин\s+(?:claude\s*code|lessgravity|opencode|codex|gemini(?:\s*cli)?))\s*(?:\([^)]*\))?\.?$/i,
  /^(?:(?:claude\s*code|lessgravity)\s+plugin|плагин\s+(?:claude\s*code|lessgravity))\s*\(/i,
  /^(?:no\s+description(?:\s+provided)?|none|n\/a|todo|tbd|placeholder|untitled|описание\s+отсутствует|\.+|-+)$/i,
]

interface CachedSearchResult {
  at: number
  result: {
    items: GitHubSearchRepoItem[]
    hasMore: boolean
    rateLimited?: boolean
  }
}

const searchCache = new Map<string, CachedSearchResult>()
const SEARCH_CACHE_TTL_MS = 90_000
const SEARCH_CACHE_MAX_ENTRIES = 120

export function buildGitHubHeaders(accept = "application/vnd.github+json"): Record<string, string> {
  const token = (process.env.GITHUB_TOKEN || process.env.GH_TOKEN || "").trim()
  const headers: Record<string, string> = {
    Accept: accept,
    "User-Agent": "Lessgravity-Engine/2.28",
  }
  if (token) {
    headers.Authorization = `Bearer ${token}`
  }
  return headers
}

/**
 * Parses a GitHub repository reference in any common format:
 * - `owner/repo` or `owner/repo.git`
 * - `https://github.com/owner/repo` (with optional `.git`, trailing slash, query/hash)
 * - `https://github.com/owner/repo/tree/branch`
 * - `https://github.com/owner/repo/tree/branch/sub/path`
 * - `git@github.com:owner/repo.git`
 */
export function parseGitHubRepoSpec(raw: string): GitHubRepoSpec | null {
  const trimmed = String(raw || "").trim()
  if (!trimmed) return null

  // Handle SSH clone spec: git@github.com:owner/repo(.git)
  const sshMatch = /^git@github\.com:([a-zA-Z0-9_.-]+)\/([a-zA-Z0-9_.-]+?)(?:\.git)?\/?$/i.exec(trimmed)
  if (sshMatch) {
    const owner = sshMatch[1]
    const repo = sshMatch[2]
    if (!isValidSegment(owner) || !isValidSegment(repo)) return null
    return { owner, repo }
  }

  // Handle full URL (https://github.com/... or github.com/...)
  if (/^(?:https?:\/\/)?(?:www\.)?github\.com\//i.test(trimmed)) {
    const withProto = /^https?:\/\//i.test(trimmed) ? trimmed : `https://${trimmed}`
    let url: URL
    try {
      url = new URL(withProto)
    } catch {
      return null
    }
    const hostname = url.hostname.toLowerCase()
    if (hostname !== "github.com" && hostname !== "www.github.com") return null

    const parts = url.pathname
      .split("/")
      .map((p) => decodeSafe(p))
      .filter(Boolean)
    if (parts.length < 2) return null

    const owner = parts[0]
    const repo = parts[1].replace(/\.git$/i, "")
    if (!isValidSegment(owner) || !isValidSegment(repo)) return null

    // Optional `/tree/<branch>[/<subPath...>]` (or `/blob/<branch>/<subPath...>`)
    if ((parts[2] === "tree" || parts[2] === "blob") && parts.length >= 4) {
      const ref = parts[3]
      if (!ref || ref === "." || ref === "..") return { owner, repo }
      const subSegments = parts.slice(4)
      if (subSegments.some((s) => s === "." || s === "..")) return null
      const subPath = subSegments.length > 0 ? subSegments.join("/") : undefined
      return {
        owner,
        repo,
        ref,
        ...(subPath ? { subPath } : {}),
      }
    }

    return { owner, repo }
  }

  // Handle bare `owner/repo[.git]` (optionally with `/tree/<ref>[/<subPath>]`)
  const withoutHashQuery = trimmed.split(/[?#]/)[0].replace(/^\/+|\/+$/g, "")
  const bareParts = withoutHashQuery.split("/").filter(Boolean)
  if (bareParts.length < 2) return null

  const owner = bareParts[0]
  const repo = bareParts[1].replace(/\.git$/i, "")
  if (!isValidSegment(owner) || !isValidSegment(repo)) return null

  if (bareParts.length === 2) {
    return { owner, repo }
  }

  if (bareParts[2] === "tree" && bareParts.length >= 4) {
    const ref = bareParts[3]
    const subSegments = bareParts.slice(4)
    if (!ref || ref === "." || ref === ".." || subSegments.some((s) => s === "." || s === "..")) {
      return null
    }
    const subPath = subSegments.length > 0 ? subSegments.join("/") : undefined
    return {
      owner,
      repo,
      ref,
      ...(subPath ? { subPath } : {}),
    }
  }

  return null
}

function isValidSegment(seg: string): boolean {
  return Boolean(seg) && seg !== "." && seg !== ".." && VALID_GH_SEGMENT_RE.test(seg)
}

function decodeSafe(part: string): string {
  try {
    return decodeURIComponent(part)
  } catch {
    return part
  }
}

function encodeGitHubPath(relPath: string): string {
  return relPath
    .split("/")
    .filter(Boolean)
    .map((seg) => encodeURIComponent(seg))
    .join("/")
}

export function buildGitHubRawUrl(owner: string, repo: string, branch: string, relPath: string): string {
  const cleanRel = relPath.replace(/\\/g, "/").replace(/^\.?\//, "").replace(/^\/+/, "")
  return `https://raw.githubusercontent.com/${encodeURIComponent(owner)}/${encodeURIComponent(repo)}/${encodeURIComponent(branch)}/${encodeGitHubPath(cleanRel)}`
}

/**
 * Fetches metadata for a GitHub repository via the GitHub REST API.
 * Returns `null` on 404, rate-limit, timeout, or network error.
 */
export async function fetchGitHubRepoMeta(
  owner: string,
  repo: string,
  timeoutMs = 8_000
): Promise<GitHubRepoMeta | null> {
  if (!isValidSegment(owner) || !isValidSegment(repo)) return null
  const url = `https://api.github.com/repos/${encodeURIComponent(owner)}/${encodeURIComponent(repo)}`
  try {
    const res = await fetch(url, {
      headers: buildGitHubHeaders(),
      signal: AbortSignal.timeout(Math.max(1_000, timeoutMs)),
    })
    if (!res.ok) return null
    const data = (await res.json()) as {
      name?: string
      full_name?: string
      description?: string | null
      html_url?: string
      default_branch?: string
      stargazers_count?: number
      topics?: string[]
      updated_at?: string
      owner?: { login?: string; avatar_url?: string }
      license?: { spdx_id?: string | null; name?: string | null } | null
    }
    const resolvedOwner = data.owner?.login || owner
    const resolvedRepo = data.name || repo
    const licenseId =
      data.license?.spdx_id && data.license.spdx_id !== "NOASSERTION"
        ? data.license.spdx_id
        : data.license?.name || null
    return {
      owner: resolvedOwner,
      repo: resolvedRepo,
      fullName: data.full_name || `${resolvedOwner}/${resolvedRepo}`,
      name: resolvedRepo,
      description: String(data.description || "").trim(),
      avatarUrl: data.owner?.avatar_url?.trim() || null,
      htmlUrl: data.html_url || `https://github.com/${resolvedOwner}/${resolvedRepo}`,
      defaultBranch: data.default_branch || "main",
      stars: Number(data.stargazers_count || 0),
      topics: Array.isArray(data.topics) ? data.topics.map(String) : [],
      license: licenseId,
      updatedAt: data.updated_at || new Date().toISOString(),
    }
  } catch {
    return null
  }
}

/**
 * Fetches the recursive git tree for a repository ref (`HEAD`, branch name, or SHA).
 */
export async function fetchGitHubRepoTree(
  owner: string,
  repo: string,
  ref = "HEAD",
  timeoutMs = 15_000
): Promise<{ sha: string | null; entries: GitHubTreeEntry[]; truncated: boolean; status: number }> {
  const url = `https://api.github.com/repos/${encodeURIComponent(owner)}/${encodeURIComponent(repo)}/git/trees/${encodeURIComponent(ref || "HEAD")}?recursive=1`
  const res = await fetch(url, {
    headers: buildGitHubHeaders(),
    signal: AbortSignal.timeout(Math.max(2_000, timeoutMs)),
  })
  if (!res.ok) {
    return { sha: null, entries: [], truncated: false, status: res.status }
  }
  const json = (await res.json()) as {
    sha?: string
    truncated?: boolean
    tree?: GitHubTreeEntry[]
  }
  return {
    sha: json.sha || null,
    entries: Array.isArray(json.tree) ? json.tree : [],
    truncated: Boolean(json.truncated),
    status: res.status,
  }
}

/**
 * Downloads a raw file from GitHub as a Buffer (supports both text and binary assets).
 */
export async function fetchGitHubRawBuffer(
  owner: string,
  repo: string,
  branch: string,
  relPath: string,
  timeoutMs = 12_000
): Promise<Buffer | null> {
  const url = buildGitHubRawUrl(owner, repo, branch, relPath)
  try {
    const res = await fetch(url, {
      headers: buildGitHubHeaders("*/*"),
      signal: AbortSignal.timeout(Math.max(2_000, timeoutMs)),
    })
    if (!res.ok) return null
    const arr = await res.arrayBuffer()
    return Buffer.from(arr)
  } catch {
    return null
  }
}

/**
 * Resolves the best display icon URL for a GitHub-sourced plugin/extension:
 * 1) Explicit `manifestIcon` if it is a valid `https://` or `data:image/` URL.
 * 2) Explicit `manifestIcon` if it is a safe relative path inside the repository.
 * 3) Auto-detected common icon/logo file in `treePaths` (case-insensitive).
 * 4) Repository owner's GitHub avatar (`ownerAvatarUrl`).
 */
export function resolveRepoIconUrl(params: {
  owner: string
  repo: string
  branch: string
  manifestIcon?: string | null
  treePaths?: string[]
  ownerAvatarUrl?: string | null
}): string | null {
  const { owner, repo, branch } = params
  const safeBranch = (branch || "main").trim() || "main"
  const rawIcon = typeof params.manifestIcon === "string" ? params.manifestIcon.trim() : ""

  if (rawIcon) {
    // 1) Valid https:// or data:image/ URL
    if (/^data:image\/(?:png|jpeg|jpg|gif|webp|svg\+xml|x-icon|vnd\.microsoft\.icon)[;,]/i.test(rawIcon)) {
      return rawIcon
    }
    if (/^https:\/\//i.test(rawIcon)) {
      try {
        const parsed = new URL(rawIcon)
        if (parsed.protocol === "https:") {
          return parsed.toString()
        }
      } catch {
        // invalid URL -> fall through
      }
    }

    // 2) Safe relative file path inside repository (reject schemes, traversal, null bytes)
    if (!/^[a-zA-Z][a-zA-Z0-9+.-]*:/.test(rawIcon) && !rawIcon.includes("\0")) {
      const cleaned = rawIcon.replace(/\\/g, "/").replace(/^(?:\.\/|\/)+/, "")
      const segs = cleaned.split("/").filter(Boolean)
      if (segs.length > 0 && !segs.some((s) => s === "." || s === "..")) {
        return buildGitHubRawUrl(owner, repo, safeBranch, segs.join("/"))
      }
    }
  }

  // 3) Auto-detect common icon files in treePaths (case-insensitive)
  if (Array.isArray(params.treePaths) && params.treePaths.length > 0) {
    const lowerMap = new Map<string, string>()
    for (const p of params.treePaths) {
      const norm = String(p || "").replace(/\\/g, "/").replace(/^\/+/, "")
      if (!norm) continue
      const key = norm.toLowerCase()
      if (!lowerMap.has(key)) {
        lowerMap.set(key, norm)
      }
    }
    for (const candidate of AUTO_ICON_CANDIDATES) {
      const matched = lowerMap.get(candidate)
      if (matched) {
        return buildGitHubRawUrl(owner, repo, safeBranch, matched)
      }
    }
  }

  // 4) Fallback to GitHub owner avatar URL
  const avatar = typeof params.ownerAvatarUrl === "string" ? params.ownerAvatarUrl.trim() : ""
  if (avatar && /^https:\/\//i.test(avatar)) {
    return avatar
  }

  return null
}

/**
 * Extracts the first clean meaningful prose paragraph from a Markdown README,
 * stripping badges, headings, HTML blocks/tags, fenced code blocks, and quotes.
 */
export function extractReadmeSummary(readme: string): string {
  if (!readme) return ""
  // Remove HTML comments first
  const withoutComments = String(readme)
    .replace(/<!--[\s\S]*?-->/g, "")
    .replace(/\r\n/g, "\n")

  const lines = withoutComments.split("\n")
  let inCodeBlock = false
  const paragraphLines: string[] = []

  for (const raw of lines) {
    const trimmed = raw.trim()
    if (trimmed.startsWith("```") || trimmed.startsWith("~~~")) {
      inCodeBlock = !inCodeBlock
      continue
    }
    if (inCodeBlock) continue

    if (!trimmed) {
      if (paragraphLines.length > 0) break
      continue
    }

    // Skip headings, horizontal rules, markdown tables, blockquotes, and pure badge/image lines
    if (
      trimmed.startsWith("#") ||
      trimmed.startsWith(">") ||
      trimmed.startsWith("|") ||
      /^[-*_]{3,}$/.test(trimmed) ||
      /^(?:!\[[^\]]*\]\([^)]*\)|\[!\[[^\]]*\]\([^)]*\)\]\([^)]*\)|\s)+$/.test(trimmed)
    ) {
      if (paragraphLines.length > 0) break
      continue
    }

    // Strip inline badges/images, HTML tags, markdown link wrappers, and formatting marks
    const cleaned = trimmed
      .replace(/\[!\[[^\]]*\]\([^)]*\)\]\([^)]*\)/g, "")
      .replace(/!\[[^\]]*\]\([^)]*\)/g, "")
      .replace(/<[^>]+>/g, " ")
      .replace(/\[([^\]]+)\]\([^)]+\)/g, "$1")
      .replace(/[`*_~]+/g, "")
      .replace(/\s+/g, " ")
      .trim()

    if (!cleaned) {
      if (paragraphLines.length > 0) break
      continue
    }

    // Skip single-word navigation / badge captions like "English | 中文" or "License"
    if (paragraphLines.length === 0 && /^(?:[a-zA-Z0-9_-]+\s*\|\s*)+[a-zA-Z0-9_-]+$/.test(cleaned)) {
      continue
    }

    paragraphLines.push(cleaned)
    if (paragraphLines.join(" ").length >= 220) break
  }

  const summary = paragraphLines.join(" ").replace(/\s+/g, " ").trim()
  if (!summary) return ""
  return summary.length > 260 ? `${summary.slice(0, 257).trimEnd()}...` : summary
}

/**
 * Returns `true` when a plugin/repo description is empty or a low-value generic placeholder.
 */
export function isGenericDescription(text: string): boolean {
  const s = String(text || "").trim()
  if (!s || s.length < 3) return true
  return GENERIC_DESCRIPTION_PATTERNS.some((re) => re.test(s))
}

const PLUGIN_SIGNAL_KEYWORDS: readonly string[] = [
  "plugin",
  "plugins",
  "skill",
  "skills",
  "extension",
  "extensions",
  "mcp",
  "agent-skill",
  "agent-skills",
  "claude",
  "codex",
  "opencode",
  "gemini",
  "lessgravity",
  "slash-command",
]

export function rankPluginSearchResults(
  items: GitHubSearchRepoItem[],
  opts: {
    query: string
    harnessKeywords: string[]
    sort: GitHubSearchSort
    page?: number
  }
): GitHubSearchRepoItem[] {
  const queryLower = String(opts.query || "").trim().toLowerCase()
  if (!queryLower || items.length === 0) return items

  const tokens = queryLower
    .split(/[\s/_-]+/)
    .map((t) => t.trim())
    .filter((t) => t.length >= 2)
  const harnessKws = opts.harnessKeywords.map((k) => k.toLowerCase()).filter(Boolean)
  const userAskedAwesome = queryLower.includes("awesome")

  const scored = items
    .map((item) => {
      const nameLower = item.name.toLowerCase()
      const fullLower = item.fullName.toLowerCase()
      const descLower = item.description.toLowerCase()
      const topicsLower = item.topics.map((t) => t.toLowerCase())
      const metaText = `${nameLower} ${fullLower} ${descLower} ${topicsLower.join(" ")}`

      const exactName = nameLower === queryLower || fullLower === queryLower
      const nameMatches =
        exactName ||
        nameLower.includes(queryLower) ||
        (tokens.length > 0 && tokens.every((t) => nameLower.includes(t) || fullLower.includes(t)))
      const metaMatches =
        nameMatches ||
        descLower.includes(queryLower) ||
        topicsLower.some((t) => t.includes(queryLower)) ||
        (tokens.length > 0 && tokens.every((t) => metaText.includes(t)))

      const hasHarnessSignal = harnessKws.some((kw) => metaText.includes(kw))
      const hasPluginSignal = PLUGIN_SIGNAL_KEYWORDS.some((kw) => metaText.includes(kw))

      const isAwesomeNoise =
        !userAskedAwesome &&
        !nameMatches &&
        (nameLower.startsWith("awesome-") || nameLower.endsWith("-awesome") || nameLower === "awesome")

      if (isAwesomeNoise) return null
      if (!metaMatches && !hasHarnessSignal) return null

      let score = Math.log10(Math.max(1, item.stars) + 1) * 18
      if (exactName) score += 160
      else if (nameMatches) score += 95
      else if (metaMatches) score += 35

      if (hasHarnessSignal) score += 135
      if (hasPluginSignal) score += 65
      if (exactName && (hasHarnessSignal || hasPluginSignal)) score += 180
      if (nameMatches && hasHarnessSignal) score += 110

      return { item, score }
    })
    .filter((entry): entry is { item: GitHubSearchRepoItem; score: number } => entry !== null)

  if (opts.sort === "forks") {
    scored.sort((a, b) => b.item.forks - a.item.forks || b.score - a.score)
  } else if (opts.sort === "updated") {
    scored.sort(
      (a, b) =>
        (Date.parse(b.item.updatedAt) || 0) - (Date.parse(a.item.updatedAt) || 0) || b.score - a.score
    )
  } else {
    scored.sort((a, b) => b.score - a.score || b.item.stars - a.item.stars)
  }

  return scored.map((s) => s.item)
}

/**
 * Searches GitHub repositories across one or more query strings, deduplicates,
 * ranks results, includes `iconUrl: owner.avatar_url`, and detects API rate limits.
 */
export async function searchGitHubRepos(params: {
  queries: string[]
  page?: number
  perPage?: number
  sort?: GitHubSearchSort
}): Promise<{
  items: GitHubSearchRepoItem[]
  hasMore: boolean
  rateLimited?: boolean
}> {
  const queries = (params.queries || [])
    .map((q) => String(q || "").trim())
    .filter(Boolean)
    .slice(0, 4)

  if (queries.length === 0) {
    return { items: [], hasMore: false }
  }

  const page = Math.max(1, Math.min(15, Math.round(Number(params.page || 1) || 1)))
  const perPage = Math.max(5, Math.min(30, Math.round(Number(params.perPage || 15) || 15)))
  const sort: GitHubSearchSort =
    params.sort === "updated" || params.sort === "forks" || params.sort === "best-match"
      ? params.sort
      : "stars"

  const cacheKey = `${queries.join("||").toLowerCase()}|${sort}|${page}|${perPage}`
  const cached = searchCache.get(cacheKey)
  if (cached && Date.now() - cached.at < SEARCH_CACHE_TTL_MS) {
    return cached.result
  }

  const sortParam = sort === "best-match" ? "" : `&sort=${encodeURIComponent(sort)}&order=desc`
  const headers = buildGitHubHeaders()

  interface BatchOutcome {
    items: GitHubSearchRepoItem[]
    totalCount: number
    rawCount: number
    rateLimited: boolean
  }

  const runSingle = async (q: string): Promise<BatchOutcome> => {
    const url = `https://api.github.com/search/repositories?q=${encodeURIComponent(q)}${sortParam}&per_page=${perPage}&page=${page}`
    try {
      const res = await fetch(url, {
        headers,
        signal: AbortSignal.timeout(10_000),
      })
      if (res.status === 429 || (res.status === 403 && res.headers.get("x-ratelimit-remaining") === "0")) {
        return { items: [], totalCount: 0, rawCount: 0, rateLimited: true }
      }
      if (!res.ok) {
        if (res.status === 403) {
          const txt = await res.text().catch(() => "")
          if (/rate\s*limit/i.test(txt)) {
            return { items: [], totalCount: 0, rawCount: 0, rateLimited: true }
          }
        }
        return { items: [], totalCount: 0, rawCount: 0, rateLimited: false }
      }
      const json = (await res.json()) as {
        total_count?: number
        items?: Array<{
          full_name: string
          name: string
          description: string | null
          stargazers_count?: number
          forks_count?: number
          html_url: string
          topics?: string[]
          updated_at?: string
          default_branch?: string
          owner?: { login?: string; avatar_url?: string }
        }>
      }
      const rawItems = Array.isArray(json.items) ? json.items : []
      const mapped: GitHubSearchRepoItem[] = rawItems.map((item) => {
        const owner = item.owner?.login || item.full_name.split("/")[0] || ""
        return {
          fullName: item.full_name,
          name: item.name,
          description: String(item.description || "").trim(),
          owner,
          author: owner,
          iconUrl: item.owner?.avatar_url?.trim() || null,
          stars: Number(item.stargazers_count || 0),
          forks: Number(item.forks_count || 0),
          updatedAt: item.updated_at || "",
          topics: Array.isArray(item.topics) ? item.topics.map(String) : [],
          htmlUrl: item.html_url,
          url: item.html_url,
          defaultBranch: item.default_branch || "main",
        }
      })
      return {
        items: mapped,
        totalCount: Number(json.total_count || 0),
        rawCount: rawItems.length,
        rateLimited: false,
      }
    } catch {
      return { items: [], totalCount: 0, rawCount: 0, rateLimited: false }
    }
  }

  const settled = await Promise.all(queries.map((q) => runSingle(q)))
  const rateLimited = settled.some((s) => s.rateLimited)

  const seen = new Map<string, GitHubSearchRepoItem>()
  const limit = Math.max(24, perPage * queries.length)

  if (sort === "best-match") {
    const maxLen = settled.reduce((m, b) => Math.max(m, b.items.length), 0)
    for (let i = 0; i < maxLen; i++) {
      for (const batch of settled) {
        const hit = batch.items[i]
        if (!hit) continue
        const key = hit.fullName.toLowerCase()
        if (!seen.has(key)) seen.set(key, hit)
      }
    }
  } else {
    for (const batch of settled) {
      for (const hit of batch.items) {
        const key = hit.fullName.toLowerCase()
        if (!seen.has(key)) seen.set(key, hit)
      }
    }
  }

  let items = Array.from(seen.values())
  if (sort === "stars") {
    items.sort((a, b) => b.stars - a.stars)
  } else if (sort === "forks") {
    items.sort((a, b) => b.forks - a.forks || b.stars - a.stars)
  } else if (sort === "updated") {
    items.sort((a, b) => (Date.parse(b.updatedAt) || 0) - (Date.parse(a.updatedAt) || 0))
  }
  items = items.slice(0, limit)

  const hasMore =
    page < 15 &&
    settled.some((s) => s.rawCount >= perPage && page * perPage < Math.min(s.totalCount, 1000))

  const result = {
    items,
    hasMore,
    ...(rateLimited ? { rateLimited: true } : {}),
  }

  if (!rateLimited && items.length > 0) {
    if (searchCache.size >= SEARCH_CACHE_MAX_ENTRIES) {
      const oldestKey = searchCache.keys().next().value
      if (oldestKey) searchCache.delete(oldestKey)
    }
    searchCache.set(cacheKey, { at: Date.now(), result })
  }

  return result
}
