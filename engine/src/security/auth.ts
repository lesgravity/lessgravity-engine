import type { FastifyReply, FastifyRequest } from "fastify"
import type { EngineEnv } from "../config/env.js"
import { DEFAULT_USER_QUOTAS, type EngineDatabase, type UserQuotas } from "../db/database.js"
import { constantTimeEquals, sha256Hex } from "./crypto.js"

export interface AuthContext {
  userId: string
  username: string
  displayName: string
  role: "admin" | "user"
  isMasterAdmin: boolean
  apiKeyId: string | null
  scopes: string[]
  quotas: UserQuotas
}

declare module "fastify" {
  interface FastifyRequest {
    auth?: AuthContext
  }
}

export class AuthService {
  private readonly rpmBuckets = new Map<string, { windowStart: number; count: number }>()

  constructor(
    private readonly env: EngineEnv,
    private readonly database: EngineDatabase
  ) {}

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

    await this.database.execute("UPDATE api_keys SET last_used_at = ? WHERE id = ?", [
      new Date().toISOString(),
      row.key_id,
    ])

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
    req.auth = auth
  }

  requireAdmin = async (req: FastifyRequest, reply: FastifyReply): Promise<void> => {
    await this.requireAuth(req, reply)
    if (reply.sent) return
    if (req.auth?.role !== "admin") {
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
