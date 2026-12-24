import { randomBytes } from "node:crypto"
import { chmodSync, existsSync, mkdirSync, writeFileSync } from "node:fs"
import { resolve } from "node:path"
import type { EngineEnv } from "../config/env.js"
import type { EngineDatabase } from "../db/database.js"
import { constantTimeEquals, generateId, type CryptoVault } from "./crypto.js"

export type GitProviderKind = "github" | "gitlab" | "bitbucket" | "gitea" | "custom"

export interface GitCredentialPublic {
  id: string
  ownerUserId: string | null
  isShared: boolean
  label: string
  provider: GitProviderKind
  host: string
  username: string
  tokenPrefix: string
  authorName: string
  authorEmail: string
  defaultBranch: string
  enabled: boolean
  lastUsedAt: string | null
  createdAt: string
  updatedAt: string
  canEdit: boolean
}

interface GitCredentialRow {
  id: string
  owner_user_id: string | null
  is_shared: number
  label: string
  provider: string
  host: string
  username: string
  token_enc: string
  token_prefix: string
  author_name: string
  author_email: string
  default_branch: string
  enabled: number
  last_used_at: string | null
  created_at: string
  updated_at: string
}

interface CachedGitCredential {
  id: string
  ownerUserId: string | null
  isShared: boolean
  provider: GitProviderKind
  host: string
  username: string
  token: string
  authorName: string
  authorEmail: string
  enabled: boolean
}

interface EphemeralGitTicket {
  ticket: string
  userId: string
  isAdmin: boolean
  preferredCredentialId?: string
  expiresAt: number
}

const DOCKER_ASKPASS_PATH = "/usr/local/bin/lg-git-askpass"
const TICKET_TTL_MS = 15 * 60 * 1000
const MAX_ACTIVE_TICKETS = 512

const PROVIDER_DEFAULTS: Record<GitProviderKind, { host: string; username: string }> = {
  github: { host: "github.com", username: "x-access-token" },
  gitlab: { host: "gitlab.com", username: "oauth2" },
  bitbucket: { host: "bitbucket.org", username: "x-token-auth" },
  gitea: { host: "", username: "git" },
  custom: { host: "", username: "git" },
}

const ASKPASS_NODE_SCRIPT = `#!/usr/bin/env node
const prompt = process.argv[2] || "";
const ticket = process.env.LG_GIT_TICKET || "";
const authUrl = process.env.LG_GIT_AUTH_URL || "";
if (!ticket || !authUrl) process.exit(0);
(async () => {
  try {
    const res = await fetch(authUrl, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ ticket, prompt }),
      signal: AbortSignal.timeout(8000),
    });
    if (!res.ok) process.exit(0);
    const val = await res.text();
    if (val) process.stdout.write(val + "\\n");
  } catch {
    process.exit(0);
  }
})();
`

export function normalizeGitHost(raw: string): string {
  let s = String(raw || "").trim().toLowerCase()
  if (!s) return ""
  // Accept full URLs like https://github.com/org/repo.git -> github.com
  if (/^https?:\/\//i.test(s)) {
    try {
      const u = new URL(s)
      return u.host.toLowerCase()
    } catch {
      // fall through
    }
  }
  s = s.replace(/^ssh:\/\//i, "").replace(/^git@/i, "")
  const slashIdx = s.indexOf("/")
  if (slashIdx >= 0) s = s.slice(0, slashIdx)
  const colonIdx = s.indexOf(":")
  if (colonIdx >= 0 && !/:\d+$/.test(s)) s = s.slice(0, colonIdx)
  return s.replace(/[^a-z0-9.:_-]/g, "")
}

export function maskGitToken(token: string): string {
  const clean = String(token || "").trim()
  if (!clean) return ""
  if (clean.length <= 8) return `${clean.slice(0, 2)}••••`
  return `${clean.slice(0, 6)}••••${clean.slice(-4)}`
}

export function extractHostFromAskpassPrompt(prompt: string): string {
  const raw = String(prompt || "")
  // Typical Git prompts:
  //   Username for 'https://github.com':
  //   Password for 'https://x-access-token@github.com':
  //   Password for 'https://github.com/org/repo.git':
  const urlMatch = /https?:\/\/(?:[^@\s'"]+[@])?([^/\s'":]+(?::\d+)?)/i.exec(raw)
  if (urlMatch?.[1]) return normalizeGitHost(urlMatch[1])
  const quoted = /'([^']+)'/.exec(raw)
  if (quoted?.[1]) return normalizeGitHost(quoted[1])
  return ""
}

export class GitAuthService {
  private cachedCreds: CachedGitCredential[] = []
  private readonly tickets = new Map<string, EphemeralGitTicket>()
  private resolvedAskpassPath: string | null = null

  constructor(
    private readonly database: EngineDatabase,
    private readonly vault: CryptoVault,
    private readonly env: EngineEnv
  ) {}

  async warmCache(): Promise<void> {
    try {
      const rows = await this.database.query<GitCredentialRow>(
        "SELECT * FROM git_credentials ORDER BY updated_at DESC"
      )
      const next: CachedGitCredential[] = []
      for (const r of rows) {
        const token = this.vault.decryptSafe(r.token_enc, "")
        if (!token) continue
        next.push({
          id: r.id,
          ownerUserId: r.owner_user_id,
          isShared: Boolean(r.is_shared),
          provider: this.sanitizeProvider(r.provider),
          host: normalizeGitHost(r.host),
          username: r.username || "x-access-token",
          token,
          authorName: r.author_name || "",
          authorEmail: r.author_email || "",
          enabled: Boolean(r.enabled),
        })
      }
      this.cachedCreds = next
    } catch {
      this.cachedCreds = []
    }
  }

  private sanitizeProvider(raw: unknown): GitProviderKind {
    const v = String(raw || "").trim().toLowerCase()
    if (v === "github" || v === "gitlab" || v === "bitbucket" || v === "gitea" || v === "custom") {
      return v
    }
    return "custom"
  }

  private toPublic(row: GitCredentialRow, actor: { userId: string; isAdmin: boolean }): GitCredentialPublic {
    const isShared = Boolean(row.is_shared)
    const canEdit = actor.isAdmin || (!isShared && row.owner_user_id === actor.userId)
    return {
      id: row.id,
      ownerUserId: row.owner_user_id,
      isShared,
      label: row.label,
      provider: this.sanitizeProvider(row.provider),
      host: row.host,
      username: row.username,
      tokenPrefix: row.token_prefix,
      authorName: row.author_name || "",
      authorEmail: row.author_email || "",
      defaultBranch: row.default_branch || "",
      enabled: Boolean(row.enabled),
      lastUsedAt: row.last_used_at,
      createdAt: row.created_at,
      updatedAt: row.updated_at,
      canEdit,
    }
  }

  private ensureAskpassBinary(): string {
    if (this.resolvedAskpassPath && existsSync(this.resolvedAskpassPath)) {
      return this.resolvedAskpassPath
    }
    if (existsSync(DOCKER_ASKPASS_PATH)) {
      this.resolvedAskpassPath = DOCKER_ASKPASS_PATH
      return DOCKER_ASKPASS_PATH
    }
    // Fallback for non-Docker local dev / unit tests on macOS or Linux
    const binDir = resolve(this.env.dataDir, "bin")
    mkdirSync(binDir, { recursive: true })
    const scriptPath = resolve(binDir, "lg-git-askpass")
    writeFileSync(scriptPath, ASKPASS_NODE_SCRIPT, "utf8")
    try {
      chmodSync(scriptPath, 0o755)
    } catch {
      // ignore on platforms without chmod
    }
    this.resolvedAskpassPath = scriptPath
    return scriptPath
  }

  async listCredentials(actor: { userId: string; isAdmin: boolean }): Promise<GitCredentialPublic[]> {
    const rows = actor.isAdmin
      ? await this.database.query<GitCredentialRow>(
          "SELECT * FROM git_credentials ORDER BY is_shared DESC, updated_at DESC"
        )
      : await this.database.query<GitCredentialRow>(
          "SELECT * FROM git_credentials WHERE owner_user_id = ? OR is_shared = 1 ORDER BY is_shared ASC, updated_at DESC",
          [actor.userId]
        )
    return rows.map((r) => this.toPublic(r, actor))
  }

  async createCredential(
    actor: { userId: string; isAdmin: boolean },
    input: {
      label?: string
      provider?: string
      host?: string
      username?: string
      token: string
      authorName?: string
      authorEmail?: string
      defaultBranch?: string
      isShared?: boolean
      enabled?: boolean
    }
  ): Promise<GitCredentialPublic> {
    const token = String(input.token || "").trim()
    if (!token || token.length < 4) {
      throw new Error("Git personal access token is required")
    }
    const provider = this.sanitizeProvider(input.provider || "github")
    const defaults = PROVIDER_DEFAULTS[provider]
    const host = normalizeGitHost(input.host || defaults.host)
    if (!host) {
      throw new Error("Git host is required (e.g. github.com, gitlab.com, git.company.com)")
    }
    const username = String(input.username || "").trim() || defaults.username || "x-access-token"
    const label = String(input.label || "").trim() || `${provider === "custom" ? host : provider} (${host})`
    const isShared = actor.isAdmin && Boolean(input.isShared)
    const id = generateId("gitc")
    const now = new Date().toISOString()

    await this.database.execute(
      `INSERT INTO git_credentials (
        id, owner_user_id, is_shared, label, provider, host, username,
        token_enc, token_prefix, author_name, author_email, default_branch,
        enabled, last_used_at, created_at, updated_at
      ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, NULL, ?, ?)`,
      [
        id,
        actor.userId,
        isShared ? 1 : 0,
        label.slice(0, 120),
        provider,
        host.slice(0, 180),
        username.slice(0, 120),
        this.vault.encrypt(token),
        maskGitToken(token),
        String(input.authorName || "").trim().slice(0, 120),
        String(input.authorEmail || "").trim().slice(0, 160),
        String(input.defaultBranch || "").trim().slice(0, 80),
        input.enabled === false ? 0 : 1,
        now,
        now,
      ]
    )
    await this.warmCache()
    const row = await this.database.queryOne<GitCredentialRow>("SELECT * FROM git_credentials WHERE id = ?", [id])
    if (!row) throw new Error("Failed to save Git credential")
    return this.toPublic(row, actor)
  }

  async updateCredential(
    id: string,
    actor: { userId: string; isAdmin: boolean },
    patch: {
      label?: string
      provider?: string
      host?: string
      username?: string
      token?: string
      authorName?: string
      authorEmail?: string
      defaultBranch?: string
      isShared?: boolean
      enabled?: boolean
    }
  ): Promise<GitCredentialPublic> {
    const existing = await this.database.queryOne<GitCredentialRow>(
      "SELECT * FROM git_credentials WHERE id = ?",
      [id]
    )
    if (!existing) throw new Error("Git credential not found")
    const canEdit = actor.isAdmin || (!existing.is_shared && existing.owner_user_id === actor.userId)
    if (!canEdit) throw new Error("Forbidden: cannot modify another user's or shared Git credential")

    const nextProvider = patch.provider !== undefined ? this.sanitizeProvider(patch.provider) : this.sanitizeProvider(existing.provider)
    const nextHost =
      patch.host !== undefined ? normalizeGitHost(patch.host) || existing.host : existing.host
    if (!nextHost) throw new Error("Git host cannot be empty")
    const nextUsername =
      patch.username !== undefined ? String(patch.username).trim() || existing.username : existing.username
    const nextLabel =
      patch.label !== undefined ? String(patch.label).trim() || existing.label : existing.label
    const nextTokenTrim = typeof patch.token === "string" ? patch.token.trim() : ""
    const nextTokenEnc = nextTokenTrim ? this.vault.encrypt(nextTokenTrim) : existing.token_enc
    const nextTokenPrefix = nextTokenTrim ? maskGitToken(nextTokenTrim) : existing.token_prefix
    const nextShared = actor.isAdmin && typeof patch.isShared === "boolean" ? (patch.isShared ? 1 : 0) : existing.is_shared
    const nextEnabled = typeof patch.enabled === "boolean" ? (patch.enabled ? 1 : 0) : existing.enabled
    const nextAuthorName =
      patch.authorName !== undefined ? String(patch.authorName).trim().slice(0, 120) : existing.author_name
    const nextAuthorEmail =
      patch.authorEmail !== undefined ? String(patch.authorEmail).trim().slice(0, 160) : existing.author_email
    const nextDefaultBranch =
      patch.defaultBranch !== undefined ? String(patch.defaultBranch).trim().slice(0, 80) : existing.default_branch
    const now = new Date().toISOString()

    await this.database.execute(
      `UPDATE git_credentials SET
        label = ?, provider = ?, host = ?, username = ?,
        token_enc = ?, token_prefix = ?, author_name = ?, author_email = ?,
        default_branch = ?, is_shared = ?, enabled = ?, updated_at = ?
       WHERE id = ?`,
      [
        nextLabel.slice(0, 120),
        nextProvider,
        nextHost.slice(0, 180),
        nextUsername.slice(0, 120),
        nextTokenEnc,
        nextTokenPrefix,
        nextAuthorName,
        nextAuthorEmail,
        nextDefaultBranch,
        nextShared,
        nextEnabled,
        now,
        id,
      ]
    )
    await this.warmCache()
    const updated = await this.database.queryOne<GitCredentialRow>("SELECT * FROM git_credentials WHERE id = ?", [id])
    if (!updated) throw new Error("Git credential not found")
    return this.toPublic(updated, actor)
  }

  async deleteCredential(id: string, actor: { userId: string; isAdmin: boolean }): Promise<boolean> {
    const existing = await this.database.queryOne<GitCredentialRow>(
      "SELECT * FROM git_credentials WHERE id = ?",
      [id]
    )
    if (!existing) return false
    const canEdit = actor.isAdmin || (!existing.is_shared && existing.owner_user_id === actor.userId)
    if (!canEdit) throw new Error("Forbidden: cannot delete another user's or shared Git credential")
    await this.database.execute("DELETE FROM git_credentials WHERE id = ?", [id])
    await this.warmCache()
    return true
  }

  async testCredential(
    id: string,
    actor: { userId: string; isAdmin: boolean }
  ): Promise<{ ok: boolean; host: string; login?: string; latencyMs: number; error?: string }> {
    const row = await this.database.queryOne<GitCredentialRow>("SELECT * FROM git_credentials WHERE id = ?", [id])
    if (!row) throw new Error("Git credential not found")
    const canSee = actor.isAdmin || Boolean(row.is_shared) || row.owner_user_id === actor.userId
    if (!canSee) throw new Error("Forbidden")
    const token = this.vault.decryptSafe(row.token_enc, "")
    if (!token) return { ok: false, host: row.host, latencyMs: 0, error: "Token decryption failed" }

    const started = Date.now()
    const host = normalizeGitHost(row.host)
    try {
      if (host === "github.com") {
        const res = await fetch("https://api.github.com/user", {
          headers: {
            Authorization: `Bearer ${token}`,
            Accept: "application/vnd.github+json",
            "User-Agent": "Lessgravity-Engine",
          },
          signal: AbortSignal.timeout(10_000),
        })
        const latencyMs = Date.now() - started
        if (!res.ok) {
          return { ok: false, host, latencyMs, error: `GitHub API returned HTTP ${res.status}` }
        }
        const data = (await res.json()) as { login?: string }
        return { ok: true, host, login: data.login || row.username, latencyMs }
      }
      if (host === "gitlab.com" || row.provider === "gitlab") {
        const res = await fetch(`https://${host}/api/v4/user`, {
          headers: { "PRIVATE-TOKEN": token, "User-Agent": "Lessgravity-Engine" },
          signal: AbortSignal.timeout(10_000),
        })
        const latencyMs = Date.now() - started
        if (!res.ok) {
          return { ok: false, host, latencyMs, error: `GitLab API returned HTTP ${res.status}` }
        }
        const data = (await res.json()) as { username?: string }
        return { ok: true, host, login: data.username || row.username, latencyMs }
      }
      if (host === "bitbucket.org") {
        const basic = Buffer.from(`${row.username}:${token}`, "utf8").toString("base64")
        const res = await fetch("https://api.bitbucket.org/2.0/user", {
          headers: { Authorization: `Basic ${basic}`, "User-Agent": "Lessgravity-Engine" },
          signal: AbortSignal.timeout(10_000),
        })
        const latencyMs = Date.now() - started
        if (!res.ok) {
          return { ok: false, host, latencyMs, error: `Bitbucket API returned HTTP ${res.status}` }
        }
        const data = (await res.json()) as { username?: string; display_name?: string }
        return { ok: true, host, login: data.username || data.display_name || row.username, latencyMs }
      }
      // Generic Gitea / Forgejo / self-hosted HTTPS check
      const res = await fetch(`https://${host}/api/v1/user`, {
        headers: { Authorization: `token ${token}`, "User-Agent": "Lessgravity-Engine" },
        signal: AbortSignal.timeout(10_000),
      })
      const latencyMs = Date.now() - started
      if (res.ok) {
        const data = (await res.json().catch(() => ({}))) as { login?: string; username?: string }
        return { ok: true, host, login: data.login || data.username || row.username, latencyMs }
      }
      if (res.status === 404) {
        // Host reachable via HTTPS even if /api/v1/user isn't exposed (generic Git server)
        return { ok: true, host, login: row.username, latencyMs }
      }
      return { ok: false, host, latencyMs, error: `Host ${host} returned HTTP ${res.status}` }
    } catch (err) {
      return {
        ok: false,
        host,
        latencyMs: Date.now() - started,
        error: this.redactSecrets(err instanceof Error ? err.message : String(err)),
      }
    }
  }

  private getAccessibleCachedCreds(userId: string, isAdmin: boolean): CachedGitCredential[] {
    const own: CachedGitCredential[] = []
    const shared: CachedGitCredential[] = []
    const otherAdmin: CachedGitCredential[] = []
    for (const c of this.cachedCreds) {
      if (!c.enabled || !c.token) continue
      if (c.ownerUserId === userId) own.push(c)
      else if (c.isShared) shared.push(c)
      else if (isAdmin) otherAdmin.push(c)
    }
    // Always prefer user's own credential over shared credential for the same host
    return [...own, ...shared, ...otherAdmin]
  }

  /** Synchronous list of configured remote Git hosts for a user (used for concise environment metadata). */
  listConfiguredHostsSync(userId: string, isAdmin: boolean, canUseGitAuth = true): string[] {
    const settings = this.database.getSettings()
    if (settings.allowSandboxGitAuth === false || canUseGitAuth === false) return []
    const creds = this.getAccessibleCachedCreds(userId, isAdmin)
    return Array.from(new Set(creds.map((c) => c.host).filter(Boolean)))
  }

  private pruneExpiredTickets(): void {
    const now = Date.now()
    for (const [k, v] of this.tickets.entries()) {
      if (v.expiresAt <= now) this.tickets.delete(k)
    }
    if (this.tickets.size > MAX_ACTIVE_TICKETS) {
      const overflow = this.tickets.size - MAX_ACTIVE_TICKETS
      let removed = 0
      for (const k of this.tickets.keys()) {
        this.tickets.delete(k)
        removed++
        if (removed >= overflow) break
      }
    }
  }

  /**
   * Synchronously mints a short-lived ephemeral `LG_GIT_TICKET` and returns sandbox-safe Git
   * environment variables (`GIT_ASKPASS`, `GIT_TERMINAL_PROMPT=0`, optional author identity).
   * Raw PAT tokens NEVER enter the sandbox process environment!
   */
  buildSandboxGitEnv(params: {
    userId: string
    isAdmin: boolean
    canUseGitAuth?: boolean
    preferredCredentialId?: string | null
    port?: number
  }): Record<string, string> {
    const settings = this.database.getSettings()
    if (settings.allowSandboxGitAuth === false || params.canUseGitAuth === false) {
      return { GIT_TERMINAL_PROMPT: "0" }
    }
    const creds = this.getAccessibleCachedCreds(params.userId, params.isAdmin)
    if (creds.length === 0) {
      return { GIT_TERMINAL_PROMPT: "0" }
    }

    this.pruneExpiredTickets()
    const ticket = `lggit_${randomBytes(24).toString("hex")}`
    const prefId = params.preferredCredentialId?.trim() || undefined
    this.tickets.set(ticket, {
      ticket,
      userId: params.userId,
      isAdmin: params.isAdmin,
      ...(prefId ? { preferredCredentialId: prefId } : {}),
      expiresAt: Date.now() + TICKET_TTL_MS,
    })

    const askpassPath = this.ensureAskpassBinary()
    const port = params.port || this.env.port || 8787
    const envOut: Record<string, string> = {
      GIT_TERMINAL_PROMPT: "0",
      GIT_ASKPASS: askpassPath,
      LG_GIT_TICKET: ticket,
      LG_GIT_AUTH_URL: `http://127.0.0.1:${port}/internal/git-auth`,
    }

    const preferredCred = prefId ? creds.find((c) => c.id === prefId) : undefined
    const primaryWithAuthor =
      (preferredCred && (preferredCred.authorName || preferredCred.authorEmail) ? preferredCred : undefined) ||
      creds.find((c) => c.authorName || c.authorEmail)
    if (primaryWithAuthor?.authorName) {
      envOut.GIT_AUTHOR_NAME = primaryWithAuthor.authorName
      envOut.GIT_COMMITTER_NAME = primaryWithAuthor.authorName
    }
    if (primaryWithAuthor?.authorEmail) {
      envOut.GIT_AUTHOR_EMAIL = primaryWithAuthor.authorEmail
      envOut.GIT_COMMITTER_EMAIL = primaryWithAuthor.authorEmail
    }

    return envOut
  }

  /**
   * Loopback-only askpass resolution: validates ephemeral ticket, parses the host requested by
   * `git` from `prompt`, and returns either the configured username or decrypted PAT token.
   */
  resolveInternalGitAuth(params: {
    ticket: string
    prompt: string
    host?: string
  }): { ok: boolean; value: string } {
    const rawTicket = String(params.ticket || "").trim()
    if (!rawTicket) return { ok: false, value: "" }
    this.pruneExpiredTickets()

    let matched: EphemeralGitTicket | null = null
    for (const entry of this.tickets.values()) {
      if (constantTimeEquals(entry.ticket, rawTicket)) {
        matched = entry
        break
      }
    }
    if (!matched || matched.expiresAt <= Date.now()) {
      return { ok: false, value: "" }
    }

    const settings = this.database.getSettings()
    if (settings.allowSandboxGitAuth === false) {
      return { ok: false, value: "" }
    }

    const requestedHost = normalizeGitHost(params.host || extractHostFromAskpassPrompt(params.prompt))
    if (!requestedHost) return { ok: false, value: "" }

    const creds = this.getAccessibleCachedCreds(matched.userId, matched.isAdmin)
    const cred =
      (matched.preferredCredentialId
        ? creds.find((c) => c.id === matched.preferredCredentialId && c.host === requestedHost)
        : undefined) || creds.find((c) => c.host === requestedHost)
    if (!cred) return { ok: false, value: "" }

    const promptLower = String(params.prompt || "").toLowerCase()
    const wantsUsername = promptLower.includes("username") && !promptLower.includes("password")
    if (wantsUsername) {
      return { ok: true, value: cred.username || "x-access-token" }
    }

    // Best-effort last_used_at stamp (non-blocking)
    this.database
      .execute("UPDATE git_credentials SET last_used_at = ? WHERE id = ?", [new Date().toISOString(), cred.id])
      .catch(() => {})

    return { ok: true, value: cred.token }
  }

  /** Defense-in-depth redaction: strips any known PAT tokens or ephemeral tickets from output. */
  redactSecrets(text: string): string {
    if (!text) return text
    let out = text
    for (const c of this.cachedCreds) {
      if (c.token && c.token.length >= 6 && out.includes(c.token)) {
        out = out.split(c.token).join("[REDACTED_GIT_TOKEN]")
      }
    }
    if (out.includes("lggit_")) {
      out = out.replace(/lggit_[a-f0-9]{16,}/gi, "[REDACTED_GIT_TICKET]")
    }
    return out
  }
}
