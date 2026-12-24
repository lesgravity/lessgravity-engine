import { randomBytes } from "node:crypto"
import type { FastifyReply, FastifyRequest } from "fastify"
import type { EngineEnv } from "../config/env.js"
import { DEFAULT_USER_QUOTAS, type EngineDatabase, type UserQuotas } from "../db/database.js"
import type { CanonicalUsage, CostSource, ProviderId } from "../providers/types.js"
import { constantTimeEquals, sha256Hex } from "./crypto.js"

const DEFAULT_EPHEMERAL_GATEWAY_TTL_MS = 30 * 60 * 1000

export interface EphemeralRouteResolvedInfo {
  resolvedModel: string
  provider: ProviderId
  accountId: string
  accountLabel: string
  proxyName: string
  isTinyProbe?: boolean
}

export interface EphemeralRequestCompletedInfo extends EphemeralRouteResolvedInfo {
  usage: CanonicalUsage
  latencyMs?: number
  costUsd: number
  costNative: number
  costCurrency: string
  costSource: CostSource
  billingMode: "subscription" | "per_token"
}

export interface MintEphemeralGatewayTokenParams {
  userId: string
  sessionId: string
  harnessId: string
  executionTarget?: "sandbox" | "pc"
  ttlMs?: number
  allowedModels?: string[]
  /** Session-selected model enforced by Engine's unified gateway router so harnesses cannot override/invent models. */
  sessionModel?: string
  /** Session-selected reasoning effort applied uniformly by Engine gateway. */
  sessionReasoningEffort?: string
  /** When true (default for managed harness sessions), Engine ALWAYS routes requests to `sessionModel`. */
  enforceSessionModel?: boolean
  onRouteResolved?: (info: EphemeralRouteResolvedInfo) => void
  onRequestCompleted?: (info: EphemeralRequestCompletedInfo) => void
  onStage?: (stage: { phase: string; label: string; detail?: string }) => void
  onGatewayThinkingDelta?: (delta: string) => void
  onGatewayToolCall?: (call: { id: string; name: string; args: Record<string, unknown> }) => void
}

export interface MintedEphemeralGatewayToken {
  token: string
  expiresAt: number
  revoke: () => void
}

interface EphemeralGatewayTokenEntry {
  token: string
  userId: string
  sessionId: string
  harnessId: string
  executionTarget?: "sandbox" | "pc"
  expiresAt: number
  allowedModels?: string[]
  sessionModel?: string
  sessionReasoningEffort?: string
  enforceSessionModel?: boolean
  onRouteResolved?: (info: EphemeralRouteResolvedInfo) => void
  onRequestCompleted?: (info: EphemeralRequestCompletedInfo) => void
  onStage?: (stage: { phase: string; label: string; detail?: string }) => void
  onGatewayThinkingDelta?: (delta: string) => void
  onGatewayToolCall?: (call: { id: string; name: string; args: Record<string, unknown> }) => void
}

export interface AuthContext {
  userId: string
  username: string
  displayName: string
  role: "admin" | "user"
  isMasterAdmin: boolean
  apiKeyId: string | null
  scopes: string[]
  quotas: UserQuotas
  gatewayOnly?: boolean
  ephemeralSessionId?: string
  ephemeralTarget?: "sandbox" | "pc"
  ephemeralModel?: string
  ephemeralReasoningEffort?: string
  ephemeralEnforceModel?: boolean
  onRouteResolved?: (info: EphemeralRouteResolvedInfo) => void
  onRequestCompleted?: (info: EphemeralRequestCompletedInfo) => void
  onStage?: (stage: { phase: string; label: string; detail?: string }) => void
  onGatewayThinkingDelta?: (delta: string) => void
  onGatewayToolCall?: (call: { id: string; name: string; args: Record<string, unknown> }) => void
}

function modelMatchesPattern(pattern: string, candidate: string): boolean {
  if (pattern === "*") return true
  if (pattern === candidate) return true
  if (pattern.endsWith("*")) return candidate.startsWith(pattern.slice(0, -1))
  return false
}

function intersectAllowedModels(userAllowed: string[], tokenAllowed?: string[]): string[] {
  if (!tokenAllowed || tokenAllowed.length === 0 || tokenAllowed.includes("*")) {
    return userAllowed
  }
  if (!userAllowed || userAllowed.length === 0 || userAllowed.includes("*")) {
    return [...tokenAllowed]
  }
  const intersected: string[] = []
  for (const tPat of tokenAllowed) {
    if (userAllowed.some((uPat) => modelMatchesPattern(uPat, tPat))) {
      intersected.push(tPat)
    }
  }
  for (const uPat of userAllowed) {
    if (!intersected.includes(uPat) && tokenAllowed.some((tPat) => modelMatchesPattern(tPat, uPat))) {
      intersected.push(uPat)
    }
  }
  return intersected.length > 0 ? intersected : ["__none__"]
}

function isGatewayEndpointUrl(rawUrl: string | undefined): boolean {
  const pathOnly = (rawUrl || "").split("?")[0]
  if (!pathOnly.startsWith("/v1/") && !pathOnly.startsWith("/v1beta/")) {
    return false
  }
  let decoded = pathOnly
  try {
    decoded = decodeURIComponent(pathOnly)
  } catch {
    return false
  }
  if (pathOnly.includes("..") || decoded.includes("..") || decoded.includes("\\")) {
    return false
  }
  return decoded.startsWith("/v1/") || decoded.startsWith("/v1beta/")
}

declare module "fastify" {
  interface FastifyRequest {
    auth?: AuthContext
  }
}

export class AuthService {
  private readonly rpmBuckets = new Map<string, { windowStart: number; count: number }>()
  private readonly ephemeralTokens = new Map<string, EphemeralGatewayTokenEntry>()
  private readonly lastUsedWriteAt = new Map<string, number>()

  constructor(
    private readonly env: EngineEnv,
    private readonly database: EngineDatabase
  ) {}

  private pruneExpiredEphemeralTokens(now = Date.now()): void {
    for (const [tok, entry] of this.ephemeralTokens) {
      if (entry.expiresAt <= now) {
        this.ephemeralTokens.delete(tok)
      }
    }
  }

  mintEphemeralGatewayToken(params: MintEphemeralGatewayTokenParams): MintedEphemeralGatewayToken {
    const now = Date.now()
    this.pruneExpiredEphemeralTokens(now)

    const ttlMs =
      typeof params.ttlMs === "number" && Number.isFinite(params.ttlMs) && params.ttlMs > 0
        ? params.ttlMs
        : DEFAULT_EPHEMERAL_GATEWAY_TTL_MS
    const token = `lg_gw_${randomBytes(16).toString("hex")}`
    const expiresAt = now + ttlMs

    this.ephemeralTokens.set(token, {
      token,
      userId: params.userId,
      sessionId: params.sessionId,
      harnessId: params.harnessId,
      executionTarget: params.executionTarget,
      expiresAt,
      allowedModels: params.allowedModels ? [...params.allowedModels] : undefined,
      sessionModel: params.sessionModel?.trim() || undefined,
      sessionReasoningEffort: params.sessionReasoningEffort?.trim() || undefined,
      enforceSessionModel: Boolean(params.enforceSessionModel),
      onRouteResolved: params.onRouteResolved,
      onRequestCompleted: params.onRequestCompleted,
      onStage: params.onStage,
      onGatewayThinkingDelta: params.onGatewayThinkingDelta,
      onGatewayToolCall: params.onGatewayToolCall,
    })

    return {
      token,
      expiresAt,
      revoke: () => this.revokeEphemeralToken(token),
    }
  }

  revokeEphemeralToken(token: string): void {
    this.ephemeralTokens.delete(token)
  }

  extractToken(req: FastifyRequest): string | null {
    const authHeader = req.headers.authorization
    if (typeof authHeader === "string") {
      if (authHeader.startsWith("Bearer ")) return authHeader.slice(7).trim()
      if (authHeader.startsWith("Token ")) return authHeader.slice(6).trim()
    }

    const xApiKey = req.headers["x-api-key"]
    if (typeof xApiKey === "string" && xApiKey.trim()) return xApiKey.trim()

    const googKey = req.headers["x-goog-api-key"]
    if (typeof googKey === "string" && googKey.trim()) return googKey.trim()

    const query = req.query as Record<string, unknown> | undefined
    if (typeof query?.api_key === "string" && query.api_key.trim()) return query.api_key.trim()
    if (typeof query?.key === "string" && query.key.trim()) return query.key.trim()
    if (typeof query?.token === "string" && query.token.trim()) return query.token.trim()

    return null
  }

  async authenticateToken(token: string | null): Promise<AuthContext | null> {
    if (!token) return null

    // 0. Ephemeral in-memory gateway-only session tokens (`lg_gw_<32 hex>`)
    if (token.startsWith("lg_gw_")) {
      const now = Date.now()
      this.pruneExpiredEphemeralTokens(now)
      const entry = this.ephemeralTokens.get(token)
      if (!entry || entry.expiresAt <= now) {
        if (entry) this.ephemeralTokens.delete(token)
        return null
      }

      const userRow = await this.database.queryOne<{
        id: string
        username: string
        display_name: string
        role: string
        enabled: number
        quotas_json: string
      }>(
        "SELECT id, username, display_name, role, enabled, quotas_json FROM users WHERE id = ?",
        [entry.userId]
      )
      if (userRow && !userRow.enabled) {
        return null
      }

      let quotas: UserQuotas = { ...DEFAULT_USER_QUOTAS }
      if (userRow?.quotas_json) {
        try {
          quotas = { ...DEFAULT_USER_QUOTAS, ...JSON.parse(userRow.quotas_json) }
        } catch {
          // fallback to safe defaults
        }
      }
      if (entry.allowedModels && entry.allowedModels.length > 0) {
        quotas = {
          ...quotas,
          allowedModels: intersectAllowedModels(quotas.allowedModels, entry.allowedModels),
        }
      }

      const resolvedUserId = userRow?.id || entry.userId
      const resolvedRole: "admin" | "user" = userRow
        ? userRow.role === "admin"
          ? "admin"
          : "user"
        : resolvedUserId === "admin"
          ? "admin"
          : "user"

      return {
        userId: resolvedUserId,
        username: userRow?.username || entry.userId,
        displayName: userRow?.display_name || `Harness (${entry.harnessId})`,
        role: resolvedRole,
        isMasterAdmin: resolvedUserId === "admin",
        apiKeyId: `ephemeral:${entry.harnessId}:${entry.sessionId}`,
        scopes: ["gateway_only"],
        gatewayOnly: true,
        quotas,
        ephemeralSessionId: entry.sessionId,
        ...(entry.executionTarget ? { ephemeralTarget: entry.executionTarget } : {}),
        ...(entry.sessionModel ? { ephemeralModel: entry.sessionModel } : {}),
        ...(entry.sessionReasoningEffort ? { ephemeralReasoningEffort: entry.sessionReasoningEffort } : {}),
        ...(entry.enforceSessionModel ? { ephemeralEnforceModel: true } : {}),
        ...(entry.onRouteResolved ? { onRouteResolved: entry.onRouteResolved } : {}),
        ...(entry.onRequestCompleted ? { onRequestCompleted: entry.onRequestCompleted } : {}),
        ...(entry.onStage ? { onStage: entry.onStage } : {}),
        ...(entry.onGatewayThinkingDelta ? { onGatewayThinkingDelta: entry.onGatewayThinkingDelta } : {}),
        ...(entry.onGatewayToolCall ? { onGatewayToolCall: entry.onGatewayToolCall } : {}),
      }
    }

    // 1. .env Master Admin Key (allows everything by default, ONLY obtainable from server .env)
    if (constantTimeEquals(token, this.env.adminApiKey)) {
      const row = await this.database.queryOne<{
        id: string
        username: string
        display_name: string
        quotas_json: string
      }>("SELECT id, username, display_name, quotas_json FROM users WHERE id = 'admin'")
      const quotas = row ? { ...DEFAULT_USER_QUOTAS, ...JSON.parse(row.quotas_json) } : DEFAULT_USER_QUOTAS
      return {
        userId: "admin",
        username: row?.username || "admin",
        displayName: row?.display_name || "Server Administrator",
        role: "admin",
        isMasterAdmin: true,
        apiKeyId: "env_master_key",
        scopes: ["*"],
        quotas: {
          ...quotas,
          maxRequestsPerMinute: 100000,
          canUseSharedAccounts: true,
          canAddOwnAccounts: true,
          canUseSandbox: true,
          canUsePcBridge: true,
          canManageOwnProxies: true,
        },
      }
    }

    // 2. Scoped User API Keys stored as SHA-256 hash in PostgreSQL
    const hash = sha256Hex(token)
    const row = await this.database.queryOne<{
      key_id: string
      scopes_json: string
      revoked: number
      expires_at: string | null
      user_id: string
      username: string
      display_name: string
      role: string
      enabled: number
      quotas_json: string
    }>(
      `SELECT
        k.id as key_id,
        k.scopes_json,
        k.revoked,
        k.expires_at,
        u.id as user_id,
        u.username,
        u.display_name,
        u.role,
        u.enabled,
        u.quotas_json
       FROM api_keys k
       JOIN users u ON u.id = k.user_id
       WHERE k.key_hash = ?`,
      [hash]
    )

    if (!row || row.revoked || !row.enabled) return null
    if (row.expires_at && new Date(row.expires_at).getTime() < Date.now()) return null

    const nowMs = Date.now()
    const lastWriteMs = this.lastUsedWriteAt.get(row.key_id) || 0
    if (nowMs - lastWriteMs > 60_000) {
      this.lastUsedWriteAt.set(row.key_id, nowMs)
      if (this.lastUsedWriteAt.size > 1024) {
        const oldest = this.lastUsedWriteAt.keys().next().value
        if (oldest) this.lastUsedWriteAt.delete(oldest)
      }
      this.database
        .execute("UPDATE api_keys SET last_used_at = ? WHERE id = ?", [
          new Date(nowMs).toISOString(),
          row.key_id,
        ])
        .catch(() => {})
    }

    let quotas: UserQuotas = { ...DEFAULT_USER_QUOTAS }
    try {
      quotas = { ...DEFAULT_USER_QUOTAS, ...JSON.parse(row.quotas_json) }
    } catch {
      // default
    }

    let scopes: string[] = ["*"]
    try {
      scopes = JSON.parse(row.scopes_json)
    } catch {
      scopes = ["*"]
    }

    return {
      userId: row.user_id,
      username: row.username,
      displayName: row.display_name,
      role: row.role === "admin" ? "admin" : "user",
      isMasterAdmin: false,
      apiKeyId: row.key_id,
      scopes,
      quotas,
    }
  }

  /** Synthesizes an AuthContext for internal server-side scheduled/event triggers owned by `userId`. */
  async buildInternalAuthContextForUser(userId: string): Promise<AuthContext | null> {
    const row = await this.database.queryOne<{
      id: string
      username: string
      display_name: string
      role: string
      enabled: number
      quotas_json: string
    }>(
      "SELECT id, username, display_name, role, enabled, quotas_json FROM users WHERE id = ?",
      [userId]
    )
    if (!row) {
      if (userId === "admin") {
        return {
          userId: "admin",
          username: "admin",
          displayName: "Server Administrator",
          role: "admin",
          isMasterAdmin: true,
          apiKeyId: "internal_scheduler",
          scopes: ["*"],
          quotas: { ...DEFAULT_USER_QUOTAS },
        }
      }
      return null
    }
    if (!row.enabled) return null
    let quotas: UserQuotas = { ...DEFAULT_USER_QUOTAS }
    try {
      quotas = { ...DEFAULT_USER_QUOTAS, ...JSON.parse(row.quotas_json || "{}") }
    } catch {
      // default quotas
    }
    return {
      userId: row.id,
      username: row.username,
      displayName: row.display_name || row.username,
      role: row.role === "admin" ? "admin" : "user",
      isMasterAdmin: row.id === "admin",
      apiKeyId: "internal_scheduler",
      scopes: ["*"],
      quotas,
    }
  }

  requireAuth = async (req: FastifyRequest, reply: FastifyReply): Promise<void> => {
    const token = this.extractToken(req)
    const auth = await this.authenticateToken(token)
    if (!auth) {
      reply.code(401).send({
        error: {
          message: "Unauthorized: valid Master (.env) or User API key required",
          type: "authentication_error",
        },
      })
      return
    }
    if ((auth.gatewayOnly || auth.scopes.includes("gateway_only")) && !auth.scopes.includes("*")) {
      if (!isGatewayEndpointUrl(req.url)) {
        reply.code(403).send({
          error: {
            message: "Scoped gateway token cannot access management APIs",
            type: "forbidden",
          },
        })
        return
      }
    }
    req.auth = auth
  }

  requireAdmin = async (req: FastifyRequest, reply: FastifyReply): Promise<void> => {
    await this.requireAuth(req, reply)
    if (reply.sent) return
    if (
      req.auth?.gatewayOnly ||
      req.auth?.scopes.includes("gateway_only") ||
      (!req.auth?.isMasterAdmin && req.auth?.role !== "admin")
    ) {
      reply.code(403).send({
        error: {
          message: "Forbidden: administrator privileges required",
          type: "permission_error",
        },
      })
      return
    }
  }

  async checkRateAndQuota(
    auth: AuthContext,
    model?: string,
    provider?: string
  ): Promise<{ allowed: boolean; reason?: string; statusCode?: number }> {
    if (auth.isMasterAdmin) return { allowed: true }

    if (auth.quotas.maxRequestsPerMinute > 0) {
      const now = Date.now()
      const bucketKey = `${auth.userId}:${auth.apiKeyId}`
      const existing = this.rpmBuckets.get(bucketKey)
      if (!existing || now - existing.windowStart >= 60_000) {
        this.rpmBuckets.set(bucketKey, { windowStart: now, count: 1 })
      } else {
        if (existing.count >= auth.quotas.maxRequestsPerMinute) {
          return {
            allowed: false,
            statusCode: 429,
            reason: `User RPM limit exceeded (${auth.quotas.maxRequestsPerMinute}/min)`,
          }
        }
        existing.count++
      }
    }

    if (
      provider &&
      auth.quotas.allowedProviders.length > 0 &&
      !auth.quotas.allowedProviders.includes("*") &&
      !auth.quotas.allowedProviders.includes(provider)
    ) {
      return {
        allowed: false,
        statusCode: 403,
        reason: `Provider '${provider}' is not permitted for your API key`,
      }
    }

    if (
      model &&
      auth.quotas.allowedModels.length > 0 &&
      !auth.quotas.allowedModels.includes("*") &&
      !auth.quotas.allowedModels.some((pat) => {
        if (pat === model) return true
        if (pat.endsWith("*")) return model.startsWith(pat.slice(0, -1))
        return false
      })
    ) {
      return {
        allowed: false,
        statusCode: 403,
        reason: `Model '${model}' is not permitted for your API key`,
      }
    }

    if (auth.quotas.maxDailyTokens > 0) {
      const startOfDay = new Date()
      startOfDay.setUTCHours(0, 0, 0, 0)
      const dailyUsage = await this.database.queryOne<{ total: number }>(
        `SELECT COALESCE(SUM(input_tokens + output_tokens), 0) as total
         FROM request_logs
         WHERE user_id = ? AND timestamp >= ?`,
        [auth.userId, startOfDay.toISOString()]
      )

      if (Number(dailyUsage?.total || 0) >= auth.quotas.maxDailyTokens) {
        return {
          allowed: false,
          statusCode: 429,
          reason: `Daily token quota reached (${Number(dailyUsage?.total || 0)}/${auth.quotas.maxDailyTokens})`,
        }
      }
    }

    if (auth.quotas.maxMonthlyTokens > 0) {
      const startOfMonth = new Date()
      startOfMonth.setUTCDate(1)
      startOfMonth.setUTCHours(0, 0, 0, 0)
      const monthlyUsage = await this.database.queryOne<{ total: number }>(
        `SELECT COALESCE(SUM(input_tokens + output_tokens), 0) as total
         FROM request_logs
         WHERE user_id = ? AND timestamp >= ?`,
        [auth.userId, startOfMonth.toISOString()]
      )

      if (Number(monthlyUsage?.total || 0) >= auth.quotas.maxMonthlyTokens) {
        return {
          allowed: false,
          statusCode: 429,
          reason: `Monthly token quota reached (${Number(monthlyUsage?.total || 0)}/${auth.quotas.maxMonthlyTokens})`,
        }
      }
    }

    return { allowed: true }
  }
}
