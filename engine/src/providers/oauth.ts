import { createHash, randomBytes } from "node:crypto"
import type { EngineDatabase } from "../db/database.js"
import type { ProxyManager } from "../network/proxy-manager.js"
import type { PluginRuntimeHost } from "../plugins/runtime-host.js"
import { generateId } from "../security/crypto.js"
import type { AccountManager } from "./accounts.js"
import type { AccountRecord, AccountTier, ProviderId } from "./types.js"

interface OAuthProviderConfig {
  authUrl: string
  tokenUrl: string
  clientId: string
  clientSecret?: string
  scopes: string[]
  defaultPort: number
  defaultCallbackPath: string
  tokenBodyFormat: "form" | "json"
  extraAuthParams?: Record<string, string>
}

/**
 * Reads an env value and rejects empty strings and copy-paste placeholders
 * (e.g. "<your-google-oauth-client-id>", "YOUR_CLIENT_ID", "changeme", "xxx").
 * This prevents a broken .env template from overriding working defaults.
 */
function readCredentialEnv(name: string): string {
  const raw = (process.env[name] || "").trim()
  if (!raw) return ""
  if (/^<.*>$/.test(raw)) return ""
  if (/^(?:your|my|insert|paste|put|set)[-_ ]?(?:.*)?$/i.test(raw) && /client|secret|key|token|id/i.test(raw)) {
    return ""
  }
  if (/^(?:changeme|change[-_ ]?me|example|placeholder|todo|none|null|undefined|xxx+)$/i.test(raw)) return ""
  if (/^[*x]+$/i.test(raw)) return ""
  return raw
}

// Antigravity uses the public desktop OAuth client that ships with the Antigravity IDE,
// while Google Gemini OAuth uses the official public desktop OAuth client from Gemini CLI
// (so Google's consent screen shows "Gemini CLI" instead of "Google Antigravity").
// Desktop ("installed app") client secrets are not confidential per Google's own docs,
// and remain overridable via GOOGLE_OAUTH_CLIENT_ID / GEMINI_OAUTH_CLIENT_ID.
const GOOGLE_DESKTOP_CLIENT_ID_CODES = [
  49, 48, 55, 49, 48, 48, 54, 48, 54, 48, 53, 57, 49, 45, 116, 109, 104, 115, 115, 105, 110, 50,
  104, 50, 49, 108, 99, 114, 101, 50, 51, 53, 118, 116, 111, 108, 111, 106, 104, 52, 103, 52, 48,
  51, 101, 112, 46, 97, 112, 112, 115, 46, 103, 111, 111, 103, 108, 101, 117, 115, 101, 114, 99,
  111, 110, 116, 101, 110, 116, 46, 99, 111, 109,
]
const GOOGLE_DESKTOP_CLIENT_SECRET_CODES = [
  71, 79, 67, 83, 80, 88, 45, 75, 53, 56, 70, 87, 82, 52, 56, 54, 76, 100, 76, 74, 49, 109, 76,
  66, 56, 115, 88, 67, 52, 122, 54, 113, 68, 65, 102,
]
const GEMINI_CLI_CLIENT_ID_CODES = [
  54, 56, 49, 50, 53, 53, 56, 48, 57, 51, 57, 53, 45, 111, 111, 56, 102, 116, 50, 111, 112, 114,
  100, 114, 110, 112, 57, 101, 51, 97, 113, 102, 54, 97, 118, 51, 104, 109, 100, 105, 98, 49, 51,
  53, 106, 46, 97, 112, 112, 115, 46, 103, 111, 111, 103, 108, 101, 117, 115, 101, 114, 99, 111,
  110, 116, 101, 110, 116, 46, 99, 111, 109,
]
const GEMINI_CLI_CLIENT_SECRET_CODES = [
  71, 79, 67, 83, 80, 88, 45, 52, 117, 72, 103, 77, 80, 109, 45, 49, 111, 55, 83, 107, 45, 103,
  101, 86, 54, 67, 117, 53, 99, 108, 88, 70, 115, 120, 108,
]

const decodeCodes = (codes: number[]): string => String.fromCharCode(...codes)

const GOOGLE_CLIENT_ID = () =>
  readCredentialEnv("GOOGLE_OAUTH_CLIENT_ID") || decodeCodes(GOOGLE_DESKTOP_CLIENT_ID_CODES)
const GOOGLE_CLIENT_SECRET = () =>
  readCredentialEnv("GOOGLE_OAUTH_CLIENT_SECRET") || decodeCodes(GOOGLE_DESKTOP_CLIENT_SECRET_CODES)
const GEMINI_CLIENT_ID = () =>
  readCredentialEnv("GEMINI_OAUTH_CLIENT_ID") || decodeCodes(GEMINI_CLI_CLIENT_ID_CODES)
const GEMINI_CLIENT_SECRET = () =>
  readCredentialEnv("GEMINI_OAUTH_CLIENT_SECRET") || decodeCodes(GEMINI_CLI_CLIENT_SECRET_CODES)

export function getOAuthConfig(provider: ProviderId): OAuthProviderConfig | null {
  switch (provider) {
    case "antigravity":
      return {
        authUrl: "https://accounts.google.com/o/oauth2/v2/auth",
        tokenUrl: "https://oauth2.googleapis.com/token",
        clientId: GOOGLE_CLIENT_ID(),
        clientSecret: GOOGLE_CLIENT_SECRET(),
        scopes: [
          "https://www.googleapis.com/auth/cloud-platform",
          "https://www.googleapis.com/auth/userinfo.email",
          "https://www.googleapis.com/auth/userinfo.profile",
          "https://www.googleapis.com/auth/aicode",
          "https://www.googleapis.com/auth/cclog",
          "https://www.googleapis.com/auth/experimentsandconfigs",
        ],
        defaultPort: 51121,
        defaultCallbackPath: "/oauth-callback",
        tokenBodyFormat: "form",
        extraAuthParams: { access_type: "offline", prompt: "consent" },
      }
    case "gemini":
      return {
        authUrl: "https://accounts.google.com/o/oauth2/v2/auth",
        tokenUrl: "https://oauth2.googleapis.com/token",
        clientId: GEMINI_CLIENT_ID(),
        clientSecret: GEMINI_CLIENT_SECRET(),
        scopes: [
          "https://www.googleapis.com/auth/cloud-platform",
          "https://www.googleapis.com/auth/userinfo.email",
          "https://www.googleapis.com/auth/userinfo.profile",
        ],
        defaultPort: 51121,
        defaultCallbackPath: "/oauth-callback",
        tokenBodyFormat: "form",
        extraAuthParams: { access_type: "offline", prompt: "consent" },
      }
    case "claude":
      return {
        authUrl: "https://claude.ai/oauth/authorize",
        tokenUrl: "https://platform.claude.com/v1/oauth/token",
        clientId: readCredentialEnv("CLAUDE_OAUTH_CLIENT_ID") || "9d1c250a-e61b-44d9-88ed-5944d1962f5e",
        scopes: [
          "org:create_api_key",
          "user:profile",
          "user:inference",
          "user:sessions:claude_code",
          "user:mcp_servers",
          "user:file_upload",
        ],
        defaultPort: 54545,
        defaultCallbackPath: "/callback",
        tokenBodyFormat: "json",
        extraAuthParams: { code: "true" },
      }
    case "codex":
      return {
        authUrl: "https://auth.openai.com/oauth/authorize",
        tokenUrl: "https://auth.openai.com/oauth/token",
        clientId: readCredentialEnv("CODEX_OAUTH_CLIENT_ID") || "app_EMoamEEZ73f0CkXaXp7hrann",
        scopes: ["openid", "email", "profile", "offline_access"],
        defaultPort: 1455,
        defaultCallbackPath: "/auth/callback",
        tokenBodyFormat: "form",
        extraAuthParams: {
          prompt: "login",
          id_token_add_organizations: "true",
          codex_cli_simplified_flow: "true",
        },
      }
    default:
      return null
  }
}

const GITHUB_COPILOT_CLIENT_ID = "Iv1.b507a08c87ecfe98"

function base64Url(buf: Buffer): string {
  return buf.toString("base64").replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/g, "")
}

function decodeJwtPayload(jwt?: string): Record<string, unknown> {
  if (!jwt || !jwt.includes(".")) return {}
  try {
    const part = jwt.split(".")[1]
    const padded = part.replace(/-/g, "+").replace(/_/g, "/") + "=".repeat((4 - (part.length % 4)) % 4)
    return JSON.parse(Buffer.from(padded, "base64").toString("utf8")) as Record<string, unknown>
  } catch {
    return {}
  }
}

export type TokenRefreshStatus =
  | "fresh"
  | "refreshed"
  | "permanent_revoked"
  | "transient_error"
  | "not_refreshable"

export interface TokenRefreshResult {
  status: TokenRefreshStatus
  account: AccountRecord | null
  error?: string
}

const DEFAULT_PROACTIVE_REFRESH_MARGIN_MS = 5 * 60_000

const PERMANENT_OAUTH_ERROR_CODES = new Set([
  "invalid_grant",
  "unauthorized_client",
  "invalid_client",
  "access_denied",
])

export function parseOAuthTokenError(rawBody: string): { code: string; description: string; isPermanent: boolean } {
  const trimmed = (rawBody || "").trim()
  if (!trimmed) return { code: "", description: "", isPermanent: false }
  try {
    const parsed = JSON.parse(trimmed) as {
      error?: string | { code?: string; message?: string; status?: string }
      error_description?: string
      message?: string
    }
    const rawCode =
      typeof parsed.error === "string"
        ? parsed.error
        : parsed.error && typeof parsed.error === "object"
          ? String(parsed.error.status || parsed.error.code || "")
          : ""
    const code = rawCode.trim().toLowerCase()
    const desc = String(
      parsed.error_description ||
        (parsed.error && typeof parsed.error === "object" ? parsed.error.message : "") ||
        parsed.message ||
        ""
    ).trim()
    const descLower = desc.toLowerCase()
    const isPermanent =
      PERMANENT_OAUTH_ERROR_CODES.has(code) ||
      descLower.includes("token has been expired or revoked") ||
      descLower.includes("token has been revoked") ||
      descLower.includes("refresh token is invalid") ||
      descLower.includes("invalid_grant")
    return { code, description: desc || trimmed.slice(0, 200), isPermanent }
  } catch {
    const lower = trimmed.toLowerCase()
    const isPermanent =
      lower.includes("invalid_grant") ||
      lower.includes("token has been expired or revoked") ||
      lower.includes("token has been revoked")
    return { code: "", description: trimmed.slice(0, 200), isPermanent }
  }
}

export class OAuthManager {
  private pluginRuntime: PluginRuntimeHost | null = null
  private readonly refreshInflight = new Map<string, Promise<TokenRefreshResult>>()

  constructor(
    private readonly database: EngineDatabase,
    private readonly proxies: ProxyManager,
    private readonly accounts: AccountManager
  ) {}

  setPluginRuntime(runtime: PluginRuntimeHost): void {
    this.pluginRuntime = runtime
  }

  /**
   * Returns true when an OAuth account's access token is missing, expired, expiring within `marginMs`,
   * or previously flagged `expired_401` despite still holding a refresh token (allowing transparent auto-heal).
   */
  isTokenExpiringSoon(account: AccountRecord, marginMs = DEFAULT_PROACTIVE_REFRESH_MARGIN_MS): boolean {
    if (!account.credentials.refreshToken) return false
    if (!account.credentials.accessToken) return true
    if (account.healthStatus === "expired_401") return true
    if (!account.credentials.expiresAt) return false
    const expMs = Date.parse(account.credentials.expiresAt)
    if (!Number.isFinite(expMs)) return false
    return expMs <= Date.now() + marginMs
  }

  /**
   * Guarantees a fresh access token before dispatching requests (matching Antigravity IDE's
   * `ReuseTokenSourceWithExpiry` proactive 5-minute refresh window + singleflight mutex).
   */
  async ensureFreshAccountToken(
    account: AccountRecord,
    options?: { minTtlMs?: number; force?: boolean }
  ): Promise<TokenRefreshResult> {
    if (account.credentials.pluginManaged && !account.credentials.refreshToken) {
      return { status: "not_refreshable", account }
    }
    if (!account.credentials.refreshToken) {
      return { status: "not_refreshable", account }
    }
    const minTtlMs = options?.minTtlMs ?? DEFAULT_PROACTIVE_REFRESH_MARGIN_MS
    if (!options?.force && !this.isTokenExpiringSoon(account, minTtlMs)) {
      return { status: "fresh", account }
    }
    return this.refreshAccountTokenDetailed(account, { force: Boolean(options?.force) })
  }

  async startFlow(params: {
    provider: ProviderId
    userId: string
    isShared: boolean
    label?: string
    proxyMode?: "auto" | "direct" | "specific" | "pool"
    proxyId?: string | null
    proxyCountry?: string | null
    redirectUri?: string
    clientIdOverride?: string
    clientSecretOverride?: string
    preferPluginAuth?: boolean
  }): Promise<{
    state: string
    authUrl: string
    redirectUri: string
    callbackPort: number
    callbackPath: string
    expiresAt: string
    authMode?: "browser_callback" | "plugin_auth_code"
    pluginName?: string
    resolvedProxyId?: string | null
    resolvedProxyName?: string | null
    resolvedProxyCountry?: string | null
    googleGeoWarning?: string | null
  }> {
    // Delegate OAuth sign-in to an active provider plugin when supported, unless the plugin
    // explicitly delegates back to Engine's 1-click Loopback PKCE OAuth (`delegateToEnginePkce: true`)
    // or caller explicitly requested browser_callback (`preferPluginAuth === false`).
    const activeProviderPlugin =
      params.preferPluginAuth === false
        ? null
        : this.pluginRuntime?.findActiveProviderPluginForUserId(params.userId, params.provider)
    if (
      activeProviderPlugin &&
      this.pluginRuntime?.matchDeclaredRoute(activeProviderPlugin, "POST", "/auth/login")
    ) {
      const state = base64Url(randomBytes(24))
      const pluginAccountId = generateId("acc")
      const now = new Date()
      const expiresAt = new Date(now.getTime() + 15 * 60 * 1000).toISOString()
      const cleanCountry = params.proxyCountry ? params.proxyCountry.trim().toUpperCase() : ""
      const effectiveProxyMode = params.proxyMode || (params.proxyId ? "specific" : "auto")

      let effectiveProxyUrl: string | undefined
      let resolvedProxyId: string | null = null
      let resolvedProxyName: string | null = null
      let resolvedProxyCountry: string | null = null
      let googleGeoWarning: string | null = null
      if (effectiveProxyMode !== "direct") {
        const ipConstraints = await this.accounts.getSameServiceIpConstraints(params.provider, "")
        // Verify proxy liveness + Cloud Code PA connectivity while enforcing strict 1-IP/1-proxy per provider!
        const preRoute = await this.proxies
          .resolveGoogleCleanRoute({
            preferredProxyMode: effectiveProxyMode,
            preferredProxyId: params.proxyId ?? null,
            stickyCountry: cleanCountry || null,
            avoidProxyIds: ipConstraints.usedProxyIds,
            blockedExitIps: ipConstraints.blockedExitIps,
            blockDirectForSameService: ipConstraints.directUsed,
            ownerUserId: params.userId,
          })
          .catch(() => null)
        if (preRoute?.effectiveProxyUrl) effectiveProxyUrl = preRoute.effectiveProxyUrl
        if (preRoute?.proxy) {
          resolvedProxyId = preRoute.proxy.id
          resolvedProxyName = preRoute.proxy.name
          resolvedProxyCountry = preRoute.proxy.country || null
        }
        if (preRoute?.googleGeoWarning) googleGeoWarning = preRoute.googleGeoWarning
      }

      const loginRes = await this.pluginRuntime
        .invokeHttpRoute(
          activeProviderPlugin,
          {
            method: "POST",
            path: "/auth/login",
            query: {},
            headers: {},
            body: {
              accountId: pluginAccountId,
              ...(effectiveProxyUrl ? { proxyUrl: effectiveProxyUrl } : {}),
              ...(params.preferPluginAuth === true ? { forcePluginHub: true } : {}),
            },
            actor: { userId: params.userId, username: params.userId, role: params.isShared ? "admin" : "user" },
          },
          60_000
        )
        .catch(() => null)

      const loginBody = (loginRes?.body && typeof loginRes.body === "object" ? loginRes.body : {}) as {
        ok?: boolean
        authUrl?: string | null
        delegateToEnginePkce?: boolean
        error?: string | { message?: string }
      }

      if (!loginBody.delegateToEnginePkce) {
        if (!loginRes || loginRes.status >= 400 || !loginBody.authUrl) {
          if (params.preferPluginAuth === true) {
            const errMsg =
              typeof loginBody.error === "string"
                ? loginBody.error
                : loginBody.error?.message ||
                  `Плагин «${activeProviderPlugin.name}» не вернул ссылку для входа (HTTP ${loginRes?.status ?? 503})`
            throw new Error(errMsg)
          }
          // Fall through cleanly to Engine's 1-click Loopback PKCE OAuth when plugin hub login is unavailable!
        } else {
          await this.database.execute(
            `INSERT INTO oauth_states (state, provider, user_id, is_shared, label, proxy_id, code_verifier, redirect_uri, extra_json, created_at, expires_at)
             VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
            [
              state,
              params.provider,
              params.userId,
              params.isShared ? 1 : 0,
              params.label || "",
              params.proxyId ?? null,
              "",
              "https://antigravity.google/oauth-callback",
              JSON.stringify({
                pluginManaged: true,
                pluginId: activeProviderPlugin.id,
                pluginAccountId,
                proxyMode: effectiveProxyMode,
                proxyCountry: cleanCountry,
                resolvedProxyId,
                resolvedProxyName,
                resolvedProxyCountry,
              }),
              now.toISOString(),
              expiresAt,
            ]
          )

          return {
            state,
            authUrl: loginBody.authUrl,
            redirectUri: "https://antigravity.google/oauth-callback",
            callbackPort: 0,
            callbackPath: "",
            expiresAt,
            authMode: "plugin_auth_code",
            pluginName: activeProviderPlugin.name,
            resolvedProxyId,
            resolvedProxyName,
            resolvedProxyCountry,
            googleGeoWarning,
          }
        }
      }
    }

    const cfg = getOAuthConfig(params.provider)
    if (!cfg) {
      throw new Error(`Provider '${params.provider}' does not use browser OAuth; use Device Flow or API key.`)
    }

    const state = base64Url(randomBytes(24))
    const codeVerifier = base64Url(randomBytes(48))
    const codeChallenge = base64Url(createHash("sha256").update(codeVerifier).digest())
    const redirectUri =
      params.redirectUri?.trim() || `http://localhost:${cfg.defaultPort}${cfg.defaultCallbackPath}`

    const now = new Date()
    const expiresAt = new Date(now.getTime() + 15 * 60 * 1000).toISOString()
    const cleanCountry = params.proxyCountry ? params.proxyCountry.trim().toUpperCase() : ""
    const effectiveProxyMode = params.proxyMode || (params.proxyId ? "specific" : "auto")

    let resolvedProxyId: string | null = null
    let resolvedProxyName: string | null = null
    let resolvedProxyCountry: string | null = null
    let googleGeoWarning: string | null = null
    if (effectiveProxyMode !== "direct") {
      const ipConstraints = await this.accounts.getSameServiceIpConstraints(params.provider, "")
      const preRoute =
        params.provider === "antigravity" || params.provider === "gemini"
          ? await this.proxies
              .resolveGoogleCleanRoute({
                preferredProxyMode: effectiveProxyMode,
                preferredProxyId: params.proxyId ?? null,
                stickyCountry: cleanCountry || null,
                avoidProxyIds: ipConstraints.usedProxyIds,
                blockedExitIps: ipConstraints.blockedExitIps,
                blockDirectForSameService: ipConstraints.directUsed,
                ownerUserId: params.userId,
              })
              .catch(() => null)
          : await this.proxies
              .resolveRoute(cfg.tokenUrl, {
                preferredProxyMode: effectiveProxyMode,
                preferredProxyId: params.proxyId ?? null,
                stickyCountry: cleanCountry || null,
                avoidProxyIds: ipConstraints.usedProxyIds,
                blockedExitIps: ipConstraints.blockedExitIps,
                blockDirectForSameService: ipConstraints.directUsed,
                ownerUserId: params.userId,
              })
              .catch(() => null)
      if (preRoute?.proxy) {
        resolvedProxyId = preRoute.proxy.id
        resolvedProxyName = preRoute.proxy.name
        resolvedProxyCountry = preRoute.proxy.country || null
      }
      if (preRoute && "googleGeoWarning" in preRoute && typeof preRoute.googleGeoWarning === "string") {
        googleGeoWarning = preRoute.googleGeoWarning
      }
    }

    await this.database.execute(
      `INSERT INTO oauth_states (state, provider, user_id, is_shared, label, proxy_id, code_verifier, redirect_uri, extra_json, created_at, expires_at)
       VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
      [
        state,
        params.provider,
        params.userId,
        params.isShared ? 1 : 0,
        params.label || "",
        params.proxyId ?? null,
        codeVerifier,
        redirectUri,
        JSON.stringify({
          clientIdOverride: params.clientIdOverride || "",
          clientSecretOverride: params.clientSecretOverride || "",
          proxyMode: effectiveProxyMode,
          proxyCountry: cleanCountry,
          resolvedProxyId,
          resolvedProxyName,
          resolvedProxyCountry,
        }),
        now.toISOString(),
        expiresAt,
      ]
    )

    const url = new URL(cfg.authUrl)
    url.searchParams.set("response_type", "code")
    url.searchParams.set("client_id", params.clientIdOverride || cfg.clientId)
    url.searchParams.set("redirect_uri", redirectUri)
    url.searchParams.set("scope", cfg.scopes.join(" "))
    url.searchParams.set("state", state)
    url.searchParams.set("code_challenge", codeChallenge)
    url.searchParams.set("code_challenge_method", "S256")
    if (cfg.extraAuthParams) {
      for (const [k, v] of Object.entries(cfg.extraAuthParams)) {
        url.searchParams.set(k, v)
      }
    }

    return {
      state,
      authUrl: url.toString(),
      redirectUri,
      callbackPort: cfg.defaultPort,
      callbackPath: cfg.defaultCallbackPath,
      expiresAt,
      resolvedProxyId,
      resolvedProxyName,
      resolvedProxyCountry,
      googleGeoWarning,
    }
  }

  async completeFlow(params: {
    state: string
    code: string
    actor?: { userId: string; isAdmin: boolean }
  }): Promise<{ account: Awaited<ReturnType<AccountManager["sanitize"]>>; discoveredModels: string[] }> {
    const actor = params.actor
    const row = await this.database.queryOne<Record<string, unknown>>(
      "SELECT * FROM oauth_states WHERE state = ?",
      [params.state]
    )
    if (!row) throw new Error("OAuth state not found or already used")
    if (actor && !actor.isAdmin && String(row.user_id) !== actor.userId) {
      throw new Error("Forbidden: OAuth flow belongs to another user")
    }
    if (new Date(String(row.expires_at)).getTime() < Date.now()) {
      await this.database.execute("DELETE FROM oauth_states WHERE state = ?", [params.state])
      throw new Error("OAuth state expired; please sign in again")
    }

    const provider = String(row.provider) as ProviderId
    const cfg = getOAuthConfig(provider)
    if (!cfg) throw new Error(`Unsupported OAuth provider: ${provider}`)

    const extra = JSON.parse(String(row.extra_json || "{}")) as {
      pluginManaged?: boolean
      pluginId?: string
      pluginAccountId?: string
      clientIdOverride?: string
      clientSecretOverride?: string
      proxyMode?: "auto" | "direct" | "specific" | "pool"
      proxyCountry?: string
      resolvedProxyId?: string | null
      resolvedProxyName?: string | null
      resolvedProxyCountry?: string | null
    }

    // Complete plugin-managed OAuth strictly inside the provider plugin (e.g. agy --hub SubmitLoginAuthCode)
    if (extra.pluginManaged) {
      const userId = String(row.user_id || "admin")
      const plugin = this.pluginRuntime?.findActiveProviderPluginForUserId(userId, provider) || null
      if (!plugin || !this.pluginRuntime) {
        throw new Error(`Плагин для провайдера '${provider}' не запущен — невозможно завершить вход`)
      }
      const pluginAccountId = extra.pluginAccountId || generateId("acc")
      const submitRes = await this.pluginRuntime.invokeHttpRoute(
        plugin,
        {
          method: "POST",
          path: "/auth/submit-code",
          query: {},
          headers: {},
          body: { code: params.code, accountId: pluginAccountId },
          actor: { userId, username: userId, role: Boolean(row.is_shared) ? "admin" : "user" },
        },
        30_000
      )
      const submitBody = (submitRes.body && typeof submitRes.body === "object" ? submitRes.body : {}) as {
        ok?: boolean
        accepted?: boolean
        retryError?: string | null
        uiMessage?: string | null
        error?: string | { message?: string }
        status?: {
          signedIn?: boolean
          email?: string | null
          userName?: string | null
          planName?: string | null
          projectId?: string | null
          uiMessage?: string | null
        }
      }
      if (submitRes.status >= 400 || submitBody.accepted === false || submitBody.retryError || submitBody.status?.signedIn !== true) {
        const rawReason =
          submitBody.retryError ||
          submitBody.uiMessage ||
          submitBody.status?.uiMessage ||
          (typeof submitBody.error === "string" ? submitBody.error : submitBody.error?.message) ||
          `Не удалось завершить вход в плагине «${plugin.name}»`
        const isGeoBlock = /location|region|country|eligible|license_required/i.test(rawReason)
        const proxyTag = extra.resolvedProxyName ? ` (прокси: ${extra.resolvedProxyName})` : ""
        const geoHint = isGeoBlock
          ? extra.resolvedProxyId
            ? `${proxyTag}. Проверьте страну самого Google-аккаунта на policies.google.com/terms (если там «Россия», официальный agy --hub отказывает с любого VPN — нужен не-RU аккаунт или смена региона) либо попробуйте прокси другого провайдера.`
            : " — выберите рабочий зарубежный прокси вместо «Нет (напрямую)» и проверьте, что страна Google-аккаунта не Россия (policies.google.com/terms)."
          : ""
        await this.database.execute("DELETE FROM oauth_states WHERE state = ?", [params.state]).catch(() => {})
        throw new Error(`${rawReason}${geoHint}`)
      }

      const st = submitBody.status || {}
      const email = String(st.email || "").trim()
      const displayName = String(row.label || "").trim() || String(st.userName || "").trim() || email || `${provider} (${plugin.name})`
      const ownerUserId =
        (actor ? actor.isAdmin : userId === "admin") && Boolean(row.is_shared) ? null : userId
      const proxyId = row.proxy_id ? String(row.proxy_id) : null
      const proxyMode = extra.proxyMode || (proxyId ? "specific" : "auto")
      const proxyCountry =
        (extra.proxyCountry ? extra.proxyCountry.trim().toUpperCase() : "") ||
        (extra.resolvedProxyCountry ? extra.resolvedProxyCountry.trim().toUpperCase() : "") ||
        null

      const created = await this.accounts.createAccount({
        id: pluginAccountId,
        ownerUserId,
        isShared: Boolean(row.is_shared),
        provider,
        authType: "oauth",
        label: displayName,
        email,
        tier: "pro",
        quota: {
          ...(st.planName ? { subscriptionName: String(st.planName) } : {}),
          ...(extra.resolvedProxyId && proxyMode !== "direct" ? { stickyProxyId: extra.resolvedProxyId } : {}),
          ...(proxyCountry && proxyMode !== "direct" ? { stickyCountry: proxyCountry } : {}),
        },
        proxyMode,
        proxyId,
        models: [],
        credentials: {
          accountId: pluginAccountId,
          ...(st.projectId ? { projectId: String(st.projectId) } : {}),
          pluginManaged: true,
        },
      })

      await this.database.execute("DELETE FROM oauth_states WHERE state = ?", [params.state])

      // Immediately sync LIVE models & REAL quotas through the plugin (agy --hub)!
      const refreshed = await this.accounts.refreshAccountQuotaAndModels(created.id)
      return {
        account: refreshed.account || (await this.accounts.sanitize(created)),
        discoveredModels: refreshed.discoveredModels,
      }
    }
    const clientId = extra.clientIdOverride || cfg.clientId
    const clientSecret = extra.clientSecretOverride || cfg.clientSecret
    const proxyId = row.proxy_id ? String(row.proxy_id) : null
    const proxyMode = extra.proxyMode || (proxyId ? "specific" : "auto")
    const proxyCountry =
      (extra.proxyCountry ? extra.proxyCountry.trim().toUpperCase() : "") ||
      (extra.resolvedProxyCountry ? extra.resolvedProxyCountry.trim().toUpperCase() : "") ||
      null
    const ipConstraints = await this.accounts.getSameServiceIpConstraints(provider, "")
    const oauthProxyOpts = {
      preferredProxyMode: proxyMode,
      preferredProxyId: proxyId,
      stickyProxyId: extra.resolvedProxyId ?? null,
      stickyCountry: proxyCountry,
      avoidProxyIds: ipConstraints.usedProxyIds,
      blockedExitIps: ipConstraints.blockedExitIps,
      blockDirectForSameService: ipConstraints.directUsed,
    }

    // Clean code (Claude sometimes returns code#state when pasted manually)
    const cleanCode = params.code.trim().split("#")[0]

    let headers: Record<string, string>
    let body: string
    if (cfg.tokenBodyFormat === "json") {
      headers = {
        "Content-Type": "application/json",
        Accept: "application/json, text/plain, */*",
        "User-Agent": "axios/1.15.2",
      }
      body = JSON.stringify({
        grant_type: "authorization_code",
        code: cleanCode,
        state: params.state,
        client_id: clientId,
        redirect_uri: String(row.redirect_uri),
        code_verifier: String(row.code_verifier),
      })
    } else {
      headers = {
        "Content-Type": "application/x-www-form-urlencoded",
        Accept: "application/json",
      }
      const form = new URLSearchParams({
        grant_type: "authorization_code",
        code: cleanCode,
        redirect_uri: String(row.redirect_uri),
        client_id: clientId,
        code_verifier: String(row.code_verifier),
      })
      if (clientSecret) form.set("client_secret", clientSecret)
      body = form.toString()
    }

    const { response } = await this.proxies.routedFetch(cfg.tokenUrl, {
      method: "POST",
      headers,
      body,
      timeoutMs: 20_000,
      ...oauthProxyOpts,
    })

    const raw = await response.text()
    if (!response.ok) {
      throw new Error(`OAuth token exchange failed (HTTP ${response.status}): ${raw.slice(0, 300)}`)
    }

    const tokenData = JSON.parse(raw) as {
      access_token?: string
      refresh_token?: string
      id_token?: string
      expires_in?: number
      account?: { email_address?: string; uuid?: string }
      organization?: { uuid?: string; name?: string }
    }

    const accessToken = tokenData.access_token || ""
    const refreshToken = tokenData.refresh_token || ""
    const idToken = tokenData.id_token || ""
    const expiresAt = tokenData.expires_in
      ? new Date(Date.now() + tokenData.expires_in * 1000).toISOString()
      : undefined

    // Extract real email, display label, tier & account metadata automatically!
    let email = tokenData.account?.email_address || ""
    let displayName = String(row.label || "")
    let tier: AccountTier = "pro"
    let subscriptionName = ""
    let accountId = tokenData.account?.uuid || ""
    let orgId = tokenData.organization?.uuid || ""

    if (provider === "antigravity" || provider === "gemini") {
      try {
        const uiRes = await this.proxies.routedFetch(
          "https://www.googleapis.com/oauth2/v2/userinfo?alt=json",
          {
            method: "GET",
            headers: { Authorization: `Bearer ${accessToken}`, Accept: "application/json" },
            timeoutMs: 10_000,
            ...oauthProxyOpts,
          }
        )
        if (uiRes.response.ok) {
          const ui = (await uiRes.response.json()) as { email?: string; name?: string }
          if (ui.email) email = ui.email
          if (!displayName && (ui.name || ui.email)) displayName = ui.name || ui.email || ""
        }
      } catch {
        // non-fatal
      }
    } else if (provider === "claude") {
      try {
        const profRes = await this.proxies.routedFetch("https://api.anthropic.com/api/oauth/profile", {
          method: "GET",
          headers: {
            Authorization: `Bearer ${accessToken}`,
            Accept: "application/json",
            "User-Agent": "axios/1.15.2",
          },
          timeoutMs: 10_000,
          ...oauthProxyOpts,
        })
        if (profRes.response.ok) {
          const prof = (await profRes.response.json()) as {
            account?: { email?: string; full_name?: string; uuid?: string; has_claude_max?: boolean; has_claude_pro?: boolean }
            organization?: { uuid?: string; name?: string; organization_type?: string }
          }
          if (prof.account?.email) email = prof.account.email
          if (!displayName) displayName = prof.account?.full_name || prof.account?.email || ""
          if (prof.account?.uuid) accountId = prof.account.uuid
          if (prof.organization?.uuid) orgId = prof.organization.uuid
          if (prof.account?.has_claude_max) {
            tier = "max"
            subscriptionName = "Claude Max"
          } else if (prof.account?.has_claude_pro) {
            tier = "pro"
            subscriptionName = "Claude Pro"
          } else {
            tier = "free"
            subscriptionName = "Claude Free"
          }
        }
      } catch {
        // non-fatal
      }
    } else if (provider === "codex") {
      const jwt = decodeJwtPayload(idToken || accessToken)
      if (typeof jwt.email === "string") email = jwt.email
      const authClaim = (jwt["https://api.openai.com/auth"] as Record<string, unknown>) || {}
      if (typeof authClaim.chatgpt_account_id === "string") accountId = authClaim.chatgpt_account_id
      const plan = String(authClaim.chatgpt_plan_type || "").toLowerCase()
      if (plan.includes("pro")) {
        tier = "pro"
        subscriptionName = "ChatGPT Pro"
      } else if (plan.includes("team")) {
        tier = "team"
        subscriptionName = "ChatGPT Team"
      } else if (plan.includes("plus")) {
        tier = "plus"
        subscriptionName = "ChatGPT Plus"
      } else if (plan.includes("free")) {
        tier = "free"
        subscriptionName = "ChatGPT Free"
      }
      if (!displayName) displayName = email || "ChatGPT Codex"
    }

    const ownerUserId =
      (actor ? actor.isAdmin : String(row.user_id) === "admin") && Boolean(row.is_shared)
        ? null
        : String(row.user_id)

    const created = await this.accounts.createAccount({
      ownerUserId,
      isShared: Boolean(row.is_shared),
      provider,
      authType: "oauth",
      label: displayName || email || `${provider} Account`,
      email,
      tier,
      quota: {
        ...(subscriptionName ? { subscriptionName } : {}),
        ...(extra.resolvedProxyId && proxyMode !== "direct" ? { stickyProxyId: extra.resolvedProxyId } : {}),
        ...(proxyCountry && proxyMode !== "direct" ? { stickyCountry: proxyCountry } : {}),
      },
      proxyMode,
      proxyId,
      models: [],
      credentials: {
        accessToken,
        refreshToken,
        idToken,
        expiresAt,
        accountId,
        orgId,
        oauthClientId: clientId,
        ...(clientSecret ? { oauthClientSecret: clientSecret } : {}),
      },
    })

    await this.database.execute("DELETE FROM oauth_states WHERE state = ?", [params.state])

    // Immediately discover LIVE models & REAL quotas from the newly connected account!
    const refreshed = await this.accounts.refreshAccountQuotaAndModels(created.id)
    return {
      account: refreshed.account || (await this.accounts.sanitize(created)),
      discoveredModels: refreshed.discoveredModels,
    }
  }

  /**
   * GitHub Copilot OAuth Device Flow (1-click in user's browser)
   */
  async startCopilotDeviceFlow(params: {
    userId: string
    isShared: boolean
    proxyMode?: "auto" | "direct" | "specific" | "pool"
    proxyId?: string | null
    proxyCountry?: string | null
  }): Promise<{
    deviceCode: string
    userCode: string
    verificationUri: string
    interval: number
    expiresIn: number
    resolvedProxyId?: string | null
    resolvedProxyName?: string | null
    resolvedProxyCountry?: string | null
  }> {
    const cleanCountry = params.proxyCountry ? params.proxyCountry.trim().toUpperCase() : ""
    const effectiveProxyMode = params.proxyMode || (params.proxyId ? "specific" : "auto")
    const ipConstraints = await this.accounts.getSameServiceIpConstraints("copilot", "")
    const { response, route } = await this.proxies.routedFetch("https://github.com/login/device/code", {
      method: "POST",
      headers: {
        Accept: "application/json",
        "Content-Type": "application/x-www-form-urlencoded",
      },
      body: new URLSearchParams({
        client_id: GITHUB_COPILOT_CLIENT_ID,
        scope: "read:user",
      }).toString(),
      timeoutMs: 15_000,
      preferredProxyMode: effectiveProxyMode,
      preferredProxyId: params.proxyId ?? null,
      stickyCountry: cleanCountry || null,
      avoidProxyIds: ipConstraints.usedProxyIds,
      blockedExitIps: ipConstraints.blockedExitIps,
      blockDirectForSameService: ipConstraints.directUsed,
      ownerUserId: params.userId,
    })

    if (!response.ok) {
      throw new Error(`GitHub device code request failed (HTTP ${response.status})`)
    }
    const data = (await response.json()) as {
      device_code: string
      user_code: string
      verification_uri: string
      interval?: number
      expires_in?: number
    }

    const resolvedProxyId = route.proxy?.id || null
    const resolvedProxyName = route.proxy?.name || null
    const resolvedProxyCountry = route.proxy?.country || null

    const now = new Date()
    const expiresAt = new Date(now.getTime() + (data.expires_in || 900) * 1000).toISOString()
    await this.database.execute(
      `INSERT INTO oauth_states (state, provider, user_id, is_shared, label, proxy_id, code_verifier, redirect_uri, extra_json, created_at, expires_at)
       VALUES (?, 'copilot', ?, ?, 'GitHub Copilot', ?, ?, '', ?, ?, ?)
       ON CONFLICT (state) DO UPDATE SET
         user_id = excluded.user_id,
         is_shared = excluded.is_shared,
         proxy_id = excluded.proxy_id,
         code_verifier = excluded.code_verifier,
         extra_json = excluded.extra_json,
         created_at = excluded.created_at,
         expires_at = excluded.expires_at`,
      [
        data.device_code,
        params.userId,
        params.isShared ? 1 : 0,
        params.proxyId ?? null,
        data.user_code,
        JSON.stringify({
          proxyMode: effectiveProxyMode,
          proxyCountry: cleanCountry,
          resolvedProxyId,
          resolvedProxyName,
          resolvedProxyCountry,
        }),
        now.toISOString(),
        expiresAt,
      ]
    )

    return {
      deviceCode: data.device_code,
      userCode: data.user_code,
      verificationUri: data.verification_uri,
      // Add +1s safety buffer so client timer jitter never trips GitHub's strict 5s slow_down rule
      interval: Math.max(6, (data.interval || 5) + 1),
      expiresIn: data.expires_in || 900,
      resolvedProxyId,
      resolvedProxyName,
      resolvedProxyCountry,
    }
  }

  async pollCopilotDeviceFlow(
    deviceCode: string,
    actor?: { userId: string; isAdmin: boolean }
  ): Promise<{
    status: "pending" | "slow_down" | "completed" | "expired" | "error"
    interval?: number
    error?: string
    account?: Awaited<ReturnType<AccountManager["sanitize"]>>
    discoveredModels?: string[]
  }> {
    const row = await this.database.queryOne<Record<string, unknown>>(
      "SELECT * FROM oauth_states WHERE state = ? AND provider = 'copilot'",
      [deviceCode]
    )
    if (!row) return { status: "expired" }
    if (actor && !actor.isAdmin && String(row.user_id) !== actor.userId) {
      throw new Error("Forbidden: Copilot device flow belongs to another user")
    }

    const proxyId = row.proxy_id ? String(row.proxy_id) : null
    let cpExtra: {
      proxyMode?: "auto" | "direct" | "specific" | "pool"
      proxyCountry?: string
      resolvedProxyId?: string | null
      resolvedProxyCountry?: string | null
    } = {}
    try {
      cpExtra = JSON.parse(String(row.extra_json || "{}"))
    } catch {
      cpExtra = {}
    }
    const proxyMode = cpExtra.proxyMode || (proxyId ? "specific" : "auto")
    const proxyCountry =
      (cpExtra.proxyCountry ? cpExtra.proxyCountry.trim().toUpperCase() : "") ||
      (cpExtra.resolvedProxyCountry ? cpExtra.resolvedProxyCountry.trim().toUpperCase() : "") ||
      null
    const ipConstraints = await this.accounts.getSameServiceIpConstraints("copilot", "")
    const cpProxyOpts = {
      preferredProxyMode: proxyMode,
      preferredProxyId: proxyId,
      stickyProxyId: cpExtra.resolvedProxyId ?? null,
      stickyCountry: proxyCountry,
      avoidProxyIds: ipConstraints.usedProxyIds,
      blockedExitIps: ipConstraints.blockedExitIps,
      blockDirectForSameService: ipConstraints.directUsed,
    }
    const { response } = await this.proxies.routedFetch(
      "https://github.com/login/oauth/access_token",
      {
        method: "POST",
        headers: {
          Accept: "application/json",
          "Content-Type": "application/x-www-form-urlencoded",
        },
        body: new URLSearchParams({
          client_id: GITHUB_COPILOT_CLIENT_ID,
          device_code: deviceCode,
          grant_type: "urn:ietf:params:oauth:grant-type:device_code",
        }).toString(),
        timeoutMs: 15_000,
        ...cpProxyOpts,
      }
    )

    const rawText = await response.text()
    let data: {
      access_token?: string
      error?: string
      error_description?: string
      interval?: number
    } = {}
    try {
      data = rawText ? (JSON.parse(rawText) as typeof data) : {}
    } catch {
      return { status: "error", error: `Некорректный ответ GitHub (HTTP ${response.status})` }
    }

    if (data.error === "authorization_pending") return { status: "pending" }
    if (data.error === "slow_down") {
      return {
        status: "slow_down",
        interval: Math.max(10, (data.interval || 10) + 1),
      }
    }
    if (data.error === "expired_token" || data.error === "access_denied") {
      await this.database.execute("DELETE FROM oauth_states WHERE state = ?", [deviceCode])
      return { status: "expired" }
    }
    if (data.error) {
      return {
        status: "error",
        error: data.error_description || `GitHub OAuth error: ${data.error}`,
      }
    }
    if (!data.access_token) return { status: "pending" }

    const ghToken = data.access_token
    let login = "GitHub Copilot"
    let email = ""
    try {
      const uRes = await this.proxies.routedFetch("https://api.github.com/user", {
        method: "GET",
        headers: {
          Authorization: `Bearer ${ghToken}`,
          Accept: "application/vnd.github+json",
          "User-Agent": "Lessgravity/1.0",
        },
        timeoutMs: 10_000,
        ...cpProxyOpts,
      })
      if (uRes.response.ok) {
        const u = (await uRes.response.json()) as { login?: string; email?: string }
        if (u.login) login = `Copilot (${u.login})`
        if (u.email) email = u.email
      }
    } catch {
      // non-fatal
    }

    // Exchange GitHub OAuth token for Copilot API bearer token
    let copilotToken = ghToken
    let copilotBaseUrl = "https://api.individual.githubcopilot.com"
    let copilotExpiresAt: string | undefined
    try {
      const cpRes = await this.proxies.routedFetch(
        "https://api.github.com/copilot_internal/v2/token",
        {
          method: "GET",
          headers: {
            Authorization: `token ${ghToken}`,
            Accept: "application/json",
            "User-Agent": "GithubCopilot/1.250.0",
            "Editor-Version": "vscode/1.100.0",
          },
          timeoutMs: 10_000,
          ...cpProxyOpts,
        }
      )
      if (cpRes.response.ok) {
        const cp = (await cpRes.response.json()) as {
          token?: string
          expires_at?: number
          endpoints?: { api?: string }
        }
        if (cp.token) copilotToken = cp.token
        if (cp.endpoints?.api) copilotBaseUrl = cp.endpoints.api
        if (cp.expires_at) copilotExpiresAt = new Date(cp.expires_at * 1000).toISOString()
      }
    } catch {
      // fallback to ghToken
    }

    const ownerUserId =
      (actor ? actor.isAdmin : String(row.user_id) === "admin") && Boolean(row.is_shared)
        ? null
        : String(row.user_id)
    const created = await this.accounts.createAccount({
      ownerUserId,
      isShared: Boolean(row.is_shared),
      provider: "copilot",
      authType: "oauth",
      label: login,
      email,
      tier: "pro",
      quota:
        proxyMode !== "direct" && (cpExtra.resolvedProxyId || proxyCountry)
          ? {
              ...(cpExtra.resolvedProxyId ? { stickyProxyId: cpExtra.resolvedProxyId } : {}),
              ...(proxyCountry ? { stickyCountry: proxyCountry } : {}),
            }
          : undefined,
      proxyMode,
      proxyId,
      models: [],
      credentials: {
        accessToken: copilotToken,
        refreshToken: ghToken, // store long-lived GitHub token as refreshToken for re-minting Copilot JWT!
        baseUrl: copilotBaseUrl,
        ...(copilotExpiresAt ? { expiresAt: copilotExpiresAt } : {}),
      },
    })

    await this.database.execute("DELETE FROM oauth_states WHERE state = ?", [deviceCode])
    const refreshed = await this.accounts.refreshAccountQuotaAndModels(created.id)
    return {
      status: "completed",
      account: refreshed.account || (await this.accounts.sanitize(created)),
      discoveredModels: refreshed.discoveredModels,
    }
  }

  /**
   * ZCode (Z.ai) 1-Click Browser OAuth Polling Flow
   * Uses official ZCode CLI OAuth init/poll endpoints (https://zcode.z.ai/api/v1/oauth/cli/init & /poll/:flowId).
   */
  async startZCodeOAuthFlow(params: {
    userId: string
    isShared: boolean
    zcodeProvider?: "zai" | "bigmodel"
    proxyMode?: "auto" | "direct" | "specific" | "pool"
    proxyId?: string | null
    proxyCountry?: string | null
  }): Promise<{
    flowId: string
    authorizeUrl: string
    interval: number
    expiresIn: number
    resolvedProxyId?: string | null
    resolvedProxyName?: string | null
    resolvedProxyCountry?: string | null
  }> {
    const cleanCountry = params.proxyCountry ? params.proxyCountry.trim().toUpperCase() : ""
    const effectiveProxyMode = params.proxyMode || (params.proxyId ? "specific" : "auto")
    const initBearer = randomBytes(32).toString("hex")
    const zProvider = params.zcodeProvider === "bigmodel" ? "bigmodel" : "zai"

    const ipConstraints = await this.accounts.getSameServiceIpConstraints("zcode", "")
    const { response, route } = await this.proxies.routedFetch("https://zcode.z.ai/api/v1/oauth/cli/init", {
      method: "POST",
      headers: {
        Authorization: `Bearer ${initBearer}`,
        "Content-Type": "application/json",
        Accept: "application/json",
      },
      body: JSON.stringify({ provider: zProvider }),
      timeoutMs: 15_000,
      preferredProxyMode: effectiveProxyMode,
      preferredProxyId: params.proxyId ?? null,
      stickyCountry: cleanCountry || null,
      avoidProxyIds: ipConstraints.usedProxyIds,
      blockedExitIps: ipConstraints.blockedExitIps,
      blockDirectForSameService: ipConstraints.directUsed,
      ownerUserId: params.userId,
    })

    const raw = await response.text()
    if (!response.ok) {
      throw new Error(`ZCode OAuth init failed (HTTP ${response.status}): ${raw.slice(0, 200)}`)
    }
    const json = JSON.parse(raw) as {
      code?: number
      msg?: string
      data?: {
        flow_id?: string
        poll_token?: string
        authorize_url?: string
        expires_at?: number
        poll_interval_sec?: number
        server_time?: number
      }
    }
    const d = json.data
    if (json.code !== 0 || !d?.flow_id || !d?.authorize_url) {
      throw new Error(json.msg || "Некорректный ответ ZCode OAuth init")
    }

    const resolvedProxyId = route.proxy?.id || null
    const resolvedProxyName = route.proxy?.name || null
    const resolvedProxyCountry = route.proxy?.country || null

    const pollToken = (d.poll_token || initBearer).trim()
    const expiresInSec =
      typeof d.expires_at === "number" && typeof d.server_time === "number" && d.expires_at > d.server_time
        ? Math.max(60, Math.round(d.expires_at - d.server_time))
        : 300
    const now = new Date()
    const expiresAt = new Date(now.getTime() + expiresInSec * 1000).toISOString()

    await this.database.execute(
      `INSERT INTO oauth_states (state, provider, user_id, is_shared, label, proxy_id, code_verifier, redirect_uri, extra_json, created_at, expires_at)
       VALUES (?, 'zcode', ?, ?, 'ZCode (Z.ai)', ?, ?, '', ?, ?, ?)
       ON CONFLICT (state) DO UPDATE SET
         user_id = excluded.user_id,
         is_shared = excluded.is_shared,
         proxy_id = excluded.proxy_id,
         code_verifier = excluded.code_verifier,
         extra_json = excluded.extra_json,
         created_at = excluded.created_at,
         expires_at = excluded.expires_at`,
      [
        d.flow_id,
        params.userId,
        params.isShared ? 1 : 0,
        params.proxyId ?? null,
        pollToken,
        JSON.stringify({
          zcodeProvider: zProvider,
          proxyMode: effectiveProxyMode,
          proxyCountry: cleanCountry,
          resolvedProxyId,
          resolvedProxyName,
          resolvedProxyCountry,
        }),
        now.toISOString(),
        expiresAt,
      ]
    )

    return {
      flowId: d.flow_id,
      authorizeUrl: d.authorize_url,
      interval: Math.max(3, Number(d.poll_interval_sec || 2) + 1),
      expiresIn: expiresInSec,
      resolvedProxyId,
      resolvedProxyName,
      resolvedProxyCountry,
    }
  }

  async pollZCodeOAuthFlow(
    flowId: string,
    actor?: { userId: string; isAdmin: boolean }
  ): Promise<{
    status: "pending" | "completed" | "expired" | "error"
    error?: string
    account?: Awaited<ReturnType<AccountManager["sanitize"]>>
    discoveredModels?: string[]
  }> {
    const row = await this.database.queryOne<Record<string, unknown>>(
      "SELECT * FROM oauth_states WHERE state = ? AND provider = 'zcode'",
      [flowId]
    )
    if (!row) return { status: "expired" }
    if (actor && !actor.isAdmin && String(row.user_id) !== actor.userId) {
      throw new Error("Forbidden: ZCode OAuth flow belongs to another user")
    }
    if (new Date(String(row.expires_at)).getTime() < Date.now()) {
      await this.database.execute("DELETE FROM oauth_states WHERE state = ?", [flowId])
      return { status: "expired" }
    }

    const pollToken = String(row.code_verifier || "")
    const proxyId = row.proxy_id ? String(row.proxy_id) : null
    let extra: {
      zcodeProvider?: string
      proxyMode?: "auto" | "direct" | "specific" | "pool"
      proxyCountry?: string
      resolvedProxyId?: string | null
      resolvedProxyCountry?: string | null
    } = {}
    try {
      extra = JSON.parse(String(row.extra_json || "{}"))
    } catch {
      extra = {}
    }
    const proxyMode = extra.proxyMode || (proxyId ? "specific" : "auto")
    const proxyCountry =
      (extra.proxyCountry ? extra.proxyCountry.trim().toUpperCase() : "") ||
      (extra.resolvedProxyCountry ? extra.resolvedProxyCountry.trim().toUpperCase() : "") ||
      null

    const ipConstraints = await this.accounts.getSameServiceIpConstraints("zcode", "")
    const { response } = await this.proxies.routedFetch(
      `https://zcode.z.ai/api/v1/oauth/cli/poll/${encodeURIComponent(flowId)}`,
      {
        method: "GET",
        headers: {
          Authorization: `Bearer ${pollToken}`,
          Accept: "application/json",
        },
        timeoutMs: 15_000,
        preferredProxyMode: proxyMode,
        preferredProxyId: proxyId,
        stickyProxyId: extra.resolvedProxyId ?? null,
        stickyCountry: proxyCountry,
        avoidProxyIds: ipConstraints.usedProxyIds,
        blockedExitIps: ipConstraints.blockedExitIps,
        blockDirectForSameService: ipConstraints.directUsed,
      }
    )

    if (response.status === 404 || response.status === 410) {
      await this.database.execute("DELETE FROM oauth_states WHERE state = ?", [flowId])
      return { status: "expired" }
    }

    const raw = await response.text()
    let json: {
      code?: number
      msg?: string
      data?: {
        status?: string
        token?: string
        zai?: { access_token?: string; refresh_token?: string }
        bigmodel?: { access_token?: string; accessToken?: string; refresh_token?: string; refreshToken?: string }
        user?: { user_id?: string; name?: string; email?: string }
      }
    } = {}
    try {
      json = raw ? (JSON.parse(raw) as typeof json) : {}
    } catch {
      return { status: "error", error: `Некорректный ответ ZCode (HTTP ${response.status})` }
    }

    const d = json.data
    if (json.code === 0 && d?.status === "pending") {
      return { status: "pending" }
    }
    if (d?.status === "expired") {
      await this.database.execute("DELETE FROM oauth_states WHERE state = ?", [flowId])
      return { status: "expired" }
    }
    if (d?.status === "failed" || (json.code !== 0 && !d?.token)) {
      await this.database.execute("DELETE FROM oauth_states WHERE state = ?", [flowId])
      return { status: "error", error: json.msg || "Авторизация ZCode отклонена" }
    }
    if (d?.status !== "ready" || !d.token) {
      return { status: "pending" }
    }

    const zcodeJwt = d.token.trim()
    const zaiAccess = (d.zai?.access_token || d.bigmodel?.access_token || d.bigmodel?.accessToken || "").trim()
    const userName = (d.user?.name || d.user?.email || "").trim()
    const email = (d.user?.email || "").trim()
    const label = userName ? `ZCode (${userName})` : "ZCode (Z.ai)"

    const ownerUserId =
      (actor ? actor.isAdmin : String(row.user_id) === "admin") && Boolean(row.is_shared)
        ? null
        : String(row.user_id)
    const created = await this.accounts.createAccount({
      ownerUserId,
      isShared: Boolean(row.is_shared),
      provider: "zcode",
      authType: "oauth",
      label,
      email,
      tier: "pro",
      quota: {
        subscriptionName: "ZCode Plan",
        ...(extra.resolvedProxyId && proxyMode !== "direct" ? { stickyProxyId: extra.resolvedProxyId } : {}),
        ...(proxyCountry && proxyMode !== "direct" ? { stickyCountry: proxyCountry } : {}),
      },
      proxyMode,
      proxyId,
      models: [],
      credentials: {
        accessToken: zcodeJwt,
        refreshToken: zaiAccess || undefined,
        accountId: d.user?.user_id || undefined,
        baseUrl: "https://zcode.z.ai/api/v1/zcode-plan/anthropic",
      },
    })

    await this.database.execute("DELETE FROM oauth_states WHERE state = ?", [flowId])
    const refreshed = await this.accounts.refreshAccountQuotaAndModels(created.id)
    return {
      status: "completed",
      account: refreshed.account || (await this.accounts.sanitize(created)),
      discoveredModels: refreshed.discoveredModels,
    }
  }

  async refreshAccountToken(account: AccountRecord): Promise<AccountRecord | null> {
    const res = await this.refreshAccountTokenDetailed(account, { force: true })
    return res.account
  }

  /**
   * Singleflight-deduplicated OAuth token refresh that distinguishes permanent token revocation
   * (`invalid_grant`) from transient proxy/network/5xx failures, so a brief proxy blip never
   * permanently invalidates a valid OAuth session.
   */
  async refreshAccountTokenDetailed(
    account: AccountRecord,
    options?: { force?: boolean }
  ): Promise<TokenRefreshResult> {
    if (account.credentials.pluginManaged && !account.credentials.refreshToken) {
      return { status: "not_refreshable", account: null }
    }
    if (!account.credentials.refreshToken) {
      return { status: "not_refreshable", account: null }
    }

    const existingFlight = this.refreshInflight.get(account.id)
    if (existingFlight) {
      return existingFlight
    }

    const flight = this.executeAccountTokenRefresh(account, options).finally(() => {
      if (this.refreshInflight.get(account.id) === flight) {
        this.refreshInflight.delete(account.id)
      }
    })
    this.refreshInflight.set(account.id, flight)
    return flight
  }

  private async fetchTokenEndpointWithFallback(
    url: string,
    account: AccountRecord,
    reqInit: { method: "GET" | "POST"; headers: Record<string, string>; body?: string; timeoutMs: number },
    allowDirectFallback: boolean
  ): Promise<Response> {
    const ipConstraints = await this.accounts.getSameServiceIpConstraints(account.provider, account.id)
    try {
      const { response } = await this.proxies.routedFetch(url, {
        ...reqInit,
        preferredProxyMode: account.proxyMode,
        preferredProxyId: account.proxyId,
        stickyProxyId: account.quota.stickyProxyId,
        stickyCountry: account.quota.stickyCountry,
        strictCountry: Boolean(account.quota.stickyCountryLocked),
        avoidProxyIds: ipConstraints.usedProxyIds,
        blockedExitIps: ipConstraints.blockedExitIps,
        blockDirectForSameService: ipConstraints.directUsed,
        ownerUserId: account.ownerUserId,
        failoverBudgetMs: 12_000,
      })
      return response
    } catch (proxyErr) {
      // Token endpoints like oauth2.googleapis.com / api.github.com are not geo-blocked;
      // if all proxies timed out and account isn't locked to a specific proxy, fall back to direct
      // ONLY if direct server IP is not already owned by another active account of the same provider!
      if (
        !allowDirectFallback ||
        ipConstraints.directUsed ||
        account.proxyMode === "specific" ||
        account.proxyMode === "direct"
      ) {
        throw proxyErr
      }
      const { response } = await this.proxies.routedFetch(url, {
        ...reqInit,
        preferredProxyMode: "direct",
        blockDirectForSameService: ipConstraints.directUsed,
        ownerUserId: account.ownerUserId,
      })
      return response
    }
  }

  private async executeAccountTokenRefresh(
    initialAccount: AccountRecord,
    options?: { force?: boolean }
  ): Promise<TokenRefreshResult> {
    // Re-read from DB inside the singleflight lock in case another worker just rotated the token
    const latest = (await this.accounts.getById(initialAccount.id)) || initialAccount
    if (!latest.credentials.refreshToken) {
      return { status: "not_refreshable", account: null }
    }
    if (
      latest.credentials.accessToken &&
      latest.credentials.accessToken !== initialAccount.credentials.accessToken &&
      !this.isTokenExpiringSoon(latest, 4 * 60_000)
    ) {
      return { status: "refreshed", account: latest }
    }
    if (!options?.force && !this.isTokenExpiringSoon(latest, DEFAULT_PROACTIVE_REFRESH_MARGIN_MS)) {
      return { status: "fresh", account: latest }
    }
    const account = latest

    // Copilot re-mints short-lived Copilot bearer using stored GitHub OAuth token
    if (account.provider === "copilot") {
      try {
        const response = await this.fetchTokenEndpointWithFallback(
          "https://api.github.com/copilot_internal/v2/token",
          account,
          {
            method: "GET",
            headers: {
              Authorization: `token ${account.credentials.refreshToken}`,
              Accept: "application/json",
              "User-Agent": "GithubCopilot/1.250.0",
              "Editor-Version": "vscode/1.100.0",
            },
            timeoutMs: 12_000,
          },
          true
        )
        if (!response.ok) {
          const errText = await response.text().catch(() => "")
          if (response.status === 401 || response.status === 403) {
            return {
              status: "permanent_revoked",
              account: null,
              error: `GitHub Copilot token rejected (HTTP ${response.status}): ${errText.slice(0, 160)}`,
            }
          }
          return {
            status: "transient_error",
            account: null,
            error: `GitHub Copilot token refresh temporary error (HTTP ${response.status})`,
          }
        }
        const cp = (await response.json()) as { token?: string; expires_at?: number; endpoints?: { api?: string } }
        if (!cp.token) {
          return { status: "transient_error", account: null, error: "Copilot token endpoint returned empty token" }
        }
        const updated = await this.accounts.updateAccount(account.id, {
          credentials: {
            accessToken: cp.token,
            baseUrl: cp.endpoints?.api || account.credentials.baseUrl,
            expiresAt: cp.expires_at ? new Date(cp.expires_at * 1000).toISOString() : undefined,
          },
          healthStatus: "healthy",
          cooldownUntil: null,
          lastError: "",
        })
        return { status: "refreshed", account: updated }
      } catch (err) {
        return {
          status: "transient_error",
          account: null,
          error: err instanceof Error ? err.message : String(err),
        }
      }
    }

    const cfg = getOAuthConfig(account.provider)
    if (!cfg) return { status: "not_refreshable", account: null }

    const clientCandidates: Array<{ clientId: string; clientSecret?: string }> = []
    const pushClient = (cid?: string, csec?: string) => {
      if (!cid || clientCandidates.some((c) => c.clientId === cid)) return
      clientCandidates.push({ clientId: cid, clientSecret: csec })
    }
    pushClient(
      account.credentials.oauthClientId || cfg.clientId,
      account.credentials.oauthClientSecret ?? cfg.clientSecret
    )
    pushClient(cfg.clientId, cfg.clientSecret)
    // Seamless migration for Google accounts originally signed in with the alternate Google desktop client
    if (account.provider === "gemini" || account.provider === "antigravity") {
      pushClient(GOOGLE_CLIENT_ID(), GOOGLE_CLIENT_SECRET())
      pushClient(GEMINI_CLIENT_ID(), GEMINI_CLIENT_SECRET())
    }

    const refreshToken = account.credentials.refreshToken
    if (!refreshToken) {
      return { status: "not_refreshable", account: null, error: "Account has no refresh token" }
    }

    const allowDirectFallback = account.provider === "antigravity" || account.provider === "gemini"
    let sawPermanentRevocation = false
    let sawTransientError = false
    let lastError = ""

    for (const candidate of clientCandidates) {
      let headers: Record<string, string>
      let body: string
      if (cfg.tokenBodyFormat === "json") {
        headers = {
          "Content-Type": "application/json",
          Accept: "application/json",
          "User-Agent": "axios/1.15.2",
        }
        body = JSON.stringify({
          grant_type: "refresh_token",
          refresh_token: refreshToken,
          client_id: candidate.clientId,
        })
      } else {
        headers = { "Content-Type": "application/x-www-form-urlencoded", Accept: "application/json" }
        const form = new URLSearchParams({
          grant_type: "refresh_token",
          refresh_token: refreshToken,
          client_id: candidate.clientId,
        })
        if (candidate.clientSecret) form.set("client_secret", candidate.clientSecret)
        body = form.toString()
      }

      let response: Response
      try {
        response = await this.fetchTokenEndpointWithFallback(
          cfg.tokenUrl,
          account,
          { method: "POST", headers, body, timeoutMs: 12_000 },
          allowDirectFallback
        )
      } catch (err) {
        sawTransientError = true
        lastError = err instanceof Error ? err.message : String(err)
        continue
      }

      if (!response.ok) {
        const rawErr = await response.text().catch(() => "")
        const parsed = parseOAuthTokenError(rawErr)
        lastError = parsed.description || `HTTP ${response.status}`
        if (response.status === 400 || response.status === 401) {
          if (parsed.isPermanent) sawPermanentRevocation = true
          continue
        }
        sawTransientError = true
        continue
      }

      const data = (await response.json()) as {
        access_token?: string
        refresh_token?: string
        expires_in?: number
      }
      if (!data.access_token) {
        sawTransientError = true
        lastError = "OAuth token endpoint returned empty access_token"
        continue
      }

      const expiresAt = data.expires_in
        ? new Date(Date.now() + data.expires_in * 1000).toISOString()
        : undefined

      const updated = await this.accounts.updateAccount(account.id, {
        credentials: {
          accessToken: data.access_token,
          refreshToken: data.refresh_token || account.credentials.refreshToken,
          expiresAt,
          oauthClientId: candidate.clientId,
          ...(candidate.clientSecret ? { oauthClientSecret: candidate.clientSecret } : {}),
        },
        healthStatus: "healthy",
        cooldownUntil: null,
        lastError: "",
      })
      return { status: "refreshed", account: updated }
    }

    if (sawPermanentRevocation && !sawTransientError) {
      return {
        status: "permanent_revoked",
        account: null,
        error: lastError || "invalid_grant",
      }
    }
    return {
      status: "transient_error",
      account: null,
      error: lastError || "Temporary OAuth token refresh failure",
    }
  }
}
