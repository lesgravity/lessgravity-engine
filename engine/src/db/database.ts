import { DatabaseSync } from "node:sqlite"
import { resolve } from "node:path"
import type { EngineEnv } from "../config/env.js"
import { estimateCostUsd, isSubscriptionBilling } from "../providers/catalog.js"
import type { ProviderId } from "../providers/types.js"
import { generateId } from "../security/crypto.js"

export interface ServerSettings {
  serverName: string
  rotationStrategy: "highest_quota" | "tiered_priority" | "round_robin" | "lowest_latency"
  autoRotateOn429: boolean
  autoRefreshOn401: boolean
  autoSkipOn403: boolean
  rateLimitCooldownSec: number
  forbiddenCooldownSec: number
  backgroundDowngradeEnabled: boolean
  backgroundDowngradeModel: string
  autoProxyEnabled: boolean
  forceIpv4: boolean
  dohEnabled: boolean
  dohServers: string[]
  canaryProbeIntervalSec: number
  proxyFailCooldownSec: number
  quotaPollIntervalSec: number
  sandboxCommandTimeoutSec: number
  sandboxMaxOutputKb: number
  pcApprovalTimeoutSec: number
  allowPcBridge: boolean
  requireManualPcApproval: boolean
  logRetentionDays: number
  maxConcurrentRunsPerUser: number
  customSystemPromptPrefix: string
  /** Compact the agent context automatically once it fills the given share of the model window. */
  autoCompactEnabled: boolean
  /** Fill ratio (0.1–0.95) that triggers automatic compaction. */
  autoCompactAtPct: number
  /** Re-read LIVE quotas of all enabled accounts in the background every `quotaPollIntervalSec`. */
  autoQuotaRefreshEnabled: boolean
}

export const DEFAULT_SERVER_SETTINGS: ServerSettings = {
  serverName: "Lessgravity Engine",
  rotationStrategy: "highest_quota",
  autoRotateOn429: true,
  autoRefreshOn401: true,
  autoSkipOn403: true,
  rateLimitCooldownSec: 120,
  forbiddenCooldownSec: 1800,
  backgroundDowngradeEnabled: false,
  backgroundDowngradeModel: "",
  autoProxyEnabled: true,
  forceIpv4: true,
  dohEnabled: true,
  dohServers: [
    "https://1.1.1.1/dns-query",
    "https://8.8.8.8/dns-query",
    "https://9.9.9.9/dns-query",
  ],
  canaryProbeIntervalSec: 300,
  proxyFailCooldownSec: 180,
  quotaPollIntervalSec: 300,
  sandboxCommandTimeoutSec: 120,
  sandboxMaxOutputKb: 256,
  pcApprovalTimeoutSec: 600,
  allowPcBridge: true,
  requireManualPcApproval: true,
  logRetentionDays: 30,
  maxConcurrentRunsPerUser: 5,
  customSystemPromptPrefix: "",
  autoCompactEnabled: true,
  autoCompactAtPct: 0.75,
  autoQuotaRefreshEnabled: true,
}

export interface UserQuotas {
  maxRequestsPerMinute: number
  maxDailyTokens: number
  maxMonthlyTokens: number
  allowedProviders: string[]
  allowedModels: string[]
  canUseSharedAccounts: boolean
  canAddOwnAccounts: boolean
  canUseSandbox: boolean
  canUsePcBridge: boolean
  canManageOwnProxies: boolean
  maxConcurrentSessions: number
}

export const DEFAULT_USER_QUOTAS: UserQuotas = {
  maxRequestsPerMinute: 60,
  maxDailyTokens: 2_000_000,
  maxMonthlyTokens: 30_000_000,
  allowedProviders: ["*"],
  allowedModels: ["*"],
  canUseSharedAccounts: true,
  canAddOwnAccounts: true,
  canUseSandbox: true,
  canUsePcBridge: true,
  canManageOwnProxies: true,
  maxConcurrentSessions: 5,
}

export class EngineDatabase {
  public readonly db: DatabaseSync
  private readonly env: EngineEnv

  constructor(env: EngineEnv) {
    this.env = env
    const dbPath = resolve(env.dataDir, "lessgravity.sqlite")
    this.db = new DatabaseSync(dbPath)
    this.db.exec("PRAGMA journal_mode = WAL;")
    this.db.exec("PRAGMA foreign_keys = ON;")
    this.db.exec("PRAGMA busy_timeout = 5000;")
    this.migrate()
    this.seedDefaults()
  }

  private migrate(): void {
    this.db.exec(`
      CREATE TABLE IF NOT EXISTS server_settings (
        key TEXT PRIMARY KEY,
        value_json TEXT NOT NULL,
        updated_at TEXT NOT NULL
      );

      CREATE TABLE IF NOT EXISTS users (
        id TEXT PRIMARY KEY,
        username TEXT UNIQUE NOT NULL,
        display_name TEXT NOT NULL,
        role TEXT NOT NULL DEFAULT 'user',
        enabled INTEGER NOT NULL DEFAULT 1,
        quotas_json TEXT NOT NULL,
        notes TEXT DEFAULT '',
        created_at TEXT NOT NULL,
        updated_at TEXT NOT NULL
      );

      CREATE TABLE IF NOT EXISTS api_keys (
        id TEXT PRIMARY KEY,
        user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
        name TEXT NOT NULL,
        key_prefix TEXT NOT NULL,
        key_hash TEXT UNIQUE NOT NULL,
        scopes_json TEXT NOT NULL DEFAULT '["*"]',
        revoked INTEGER NOT NULL DEFAULT 0,
        expires_at TEXT,
        last_used_at TEXT,
        created_at TEXT NOT NULL
      );

      CREATE TABLE IF NOT EXISTS accounts (
        id TEXT PRIMARY KEY,
        owner_user_id TEXT REFERENCES users(id) ON DELETE CASCADE,
        is_shared INTEGER NOT NULL DEFAULT 1,
        provider TEXT NOT NULL,
        auth_type TEXT NOT NULL DEFAULT 'api_key',
        label TEXT NOT NULL,
        email TEXT DEFAULT '',
        tier TEXT NOT NULL DEFAULT 'pro',
        credentials_enc TEXT NOT NULL,
        proxy_mode TEXT NOT NULL DEFAULT 'auto',
        proxy_id TEXT,
        models_json TEXT NOT NULL DEFAULT '[]',
        quota_json TEXT NOT NULL DEFAULT '{}',
        health_status TEXT NOT NULL DEFAULT 'healthy',
        cooldown_until TEXT,
        priority INTEGER NOT NULL DEFAULT 50,
        weight INTEGER NOT NULL DEFAULT 100,
        enabled INTEGER NOT NULL DEFAULT 1,
        total_requests INTEGER NOT NULL DEFAULT 0,
        total_tokens INTEGER NOT NULL DEFAULT 0,
        last_used_at TEXT,
        last_error TEXT DEFAULT '',
        created_at TEXT NOT NULL,
        updated_at TEXT NOT NULL
      );

      CREATE TABLE IF NOT EXISTS proxy_subscriptions (
        id TEXT PRIMARY KEY,
        name TEXT NOT NULL,
        url_enc TEXT NOT NULL,
        auto_update_minutes INTEGER NOT NULL DEFAULT 60,
        last_synced_at TEXT,
        node_count INTEGER NOT NULL DEFAULT 0,
        last_error TEXT DEFAULT '',
        enabled INTEGER NOT NULL DEFAULT 1,
        created_at TEXT NOT NULL
      );

      CREATE TABLE IF NOT EXISTS proxies (
        id TEXT PRIMARY KEY,
        owner_user_id TEXT REFERENCES users(id) ON DELETE CASCADE,
        name TEXT NOT NULL,
        protocol TEXT NOT NULL,
        raw_uri_enc TEXT NOT NULL,
        host TEXT NOT NULL DEFAULT '',
        port INTEGER NOT NULL DEFAULT 0,
        country TEXT DEFAULT '',
        tags_json TEXT NOT NULL DEFAULT '[]',
        subscription_id TEXT REFERENCES proxy_subscriptions(id) ON DELETE CASCADE,
        local_port INTEGER,
        enabled INTEGER NOT NULL DEFAULT 1,
        health_status TEXT NOT NULL DEFAULT 'unchecked',
        latency_ms INTEGER,
        verified_domains_json TEXT NOT NULL DEFAULT '{}',
        fail_count INTEGER NOT NULL DEFAULT 0,
        cooldown_until TEXT,
        last_checked_at TEXT,
        last_error TEXT DEFAULT '',
        created_at TEXT NOT NULL,
        updated_at TEXT NOT NULL
      );

      CREATE TABLE IF NOT EXISTS bypass_rules (
        id TEXT PRIMARY KEY,
        domain_pattern TEXT NOT NULL,
        service TEXT NOT NULL,
        strategy TEXT NOT NULL DEFAULT 'auto_canary',
        proxy_id TEXT,
        force_ipv4 INTEGER NOT NULL DEFAULT 1,
        doh_enabled INTEGER NOT NULL DEFAULT 1,
        canary_url TEXT NOT NULL DEFAULT '',
        enabled INTEGER NOT NULL DEFAULT 1,
        priority INTEGER NOT NULL DEFAULT 50,
        created_at TEXT NOT NULL
      );

      CREATE TABLE IF NOT EXISTS model_routes (
        id TEXT PRIMARY KEY,
        name TEXT NOT NULL,
        pattern TEXT NOT NULL,
        match_type TEXT NOT NULL DEFAULT 'exact',
        target_model TEXT NOT NULL,
        target_provider TEXT DEFAULT '',
        strategy TEXT NOT NULL DEFAULT 'highest_quota',
        fallback_models_json TEXT NOT NULL DEFAULT '[]',
        is_background_downgrade INTEGER NOT NULL DEFAULT 0,
        enabled INTEGER NOT NULL DEFAULT 1,
        priority INTEGER NOT NULL DEFAULT 50,
        created_at TEXT NOT NULL
      );

      CREATE TABLE IF NOT EXISTS request_logs (
        id TEXT PRIMARY KEY,
        timestamp TEXT NOT NULL,
        user_id TEXT,
        api_key_id TEXT,
        protocol TEXT NOT NULL,
        requested_model TEXT NOT NULL,
        resolved_model TEXT NOT NULL,
        provider TEXT NOT NULL,
        account_id TEXT,
        account_label TEXT DEFAULT '',
        proxy_id TEXT,
        proxy_name TEXT DEFAULT '',
        status_code INTEGER NOT NULL,
        latency_ms INTEGER NOT NULL,
        input_tokens INTEGER NOT NULL DEFAULT 0,
        output_tokens INTEGER NOT NULL DEFAULT 0,
        cached_tokens INTEGER NOT NULL DEFAULT 0,
        estimated_cost_usd REAL NOT NULL DEFAULT 0,
        retries INTEGER NOT NULL DEFAULT 0,
        error_message TEXT DEFAULT ''
      );

      CREATE INDEX IF NOT EXISTS idx_request_logs_ts ON request_logs(timestamp DESC);
      CREATE INDEX IF NOT EXISTS idx_request_logs_user ON request_logs(user_id, timestamp DESC);

      CREATE TABLE IF NOT EXISTS audit_logs (
        id TEXT PRIMARY KEY,
        timestamp TEXT NOT NULL,
        actor_user_id TEXT NOT NULL,
        action TEXT NOT NULL,
        target_type TEXT NOT NULL,
        target_id TEXT DEFAULT '',
        details_json TEXT NOT NULL DEFAULT '{}',
        ip_address TEXT DEFAULT ''
      );

      CREATE INDEX IF NOT EXISTS idx_audit_logs_ts ON audit_logs(timestamp DESC);

      CREATE TABLE IF NOT EXISTS projects (
        id TEXT PRIMARY KEY,
        user_id TEXT NOT NULL,
        name TEXT NOT NULL,
        root_path TEXT NOT NULL DEFAULT '',
        description TEXT DEFAULT '',
        default_model TEXT DEFAULT '',
        default_system_prompt TEXT DEFAULT '',
        default_permission_mode TEXT DEFAULT '',
        created_at TEXT NOT NULL,
        updated_at TEXT NOT NULL
      );

      CREATE INDEX IF NOT EXISTS idx_projects_user ON projects(user_id, updated_at DESC);

      CREATE TABLE IF NOT EXISTS sessions (
        id TEXT PRIMARY KEY,
        user_id TEXT NOT NULL,
        project_id TEXT,
        title TEXT NOT NULL,
        model TEXT NOT NULL DEFAULT 'auto',
        runtime TEXT NOT NULL DEFAULT 'native',
        system_prompt TEXT DEFAULT '',
        sandbox_path TEXT NOT NULL,
        git_repo_url TEXT DEFAULT '',
        git_branch TEXT DEFAULT '',
        status TEXT NOT NULL DEFAULT 'idle',
        active_run_id TEXT,
        metadata_json TEXT NOT NULL DEFAULT '{}',
        created_at TEXT NOT NULL,
        updated_at TEXT NOT NULL
      );

      CREATE INDEX IF NOT EXISTS idx_sessions_user ON sessions(user_id, updated_at DESC);

      CREATE TABLE IF NOT EXISTS session_messages (
        id TEXT PRIMARY KEY,
        session_id TEXT NOT NULL REFERENCES sessions(id) ON DELETE CASCADE,
        seq INTEGER NOT NULL,
        role TEXT NOT NULL,
        content TEXT NOT NULL DEFAULT '',
        thinking TEXT DEFAULT '',
        tool_calls_json TEXT,
        tool_call_id TEXT,
        tool_name TEXT,
        model TEXT DEFAULT '',
        account_id TEXT DEFAULT '',
        usage_json TEXT DEFAULT '{}',
        created_at TEXT NOT NULL
      );

      CREATE INDEX IF NOT EXISTS idx_session_messages_sess ON session_messages(session_id, seq ASC);

      CREATE TABLE IF NOT EXISTS pc_approval_requests (
        id TEXT PRIMARY KEY,
        session_id TEXT NOT NULL REFERENCES sessions(id) ON DELETE CASCADE,
        run_id TEXT NOT NULL,
        tool_call_id TEXT NOT NULL,
        user_id TEXT NOT NULL,
        client_id TEXT DEFAULT '',
        tool_name TEXT NOT NULL,
        args_json TEXT NOT NULL,
        reason TEXT DEFAULT '',
        risk_level TEXT NOT NULL DEFAULT 'medium',
        status TEXT NOT NULL DEFAULT 'pending',
        decision_by TEXT DEFAULT '',
        edited_args_json TEXT,
        result_json TEXT,
        created_at TEXT NOT NULL,
        resolved_at TEXT
      );

      CREATE INDEX IF NOT EXISTS idx_pc_approvals_user ON pc_approval_requests(user_id, status, created_at DESC);

      CREATE TABLE IF NOT EXISTS oauth_states (
        state TEXT PRIMARY KEY,
        provider TEXT NOT NULL,
        user_id TEXT NOT NULL,
        is_shared INTEGER NOT NULL DEFAULT 1,
        label TEXT DEFAULT '',
        proxy_id TEXT,
        code_verifier TEXT NOT NULL,
        redirect_uri TEXT NOT NULL,
        extra_json TEXT NOT NULL DEFAULT '{}',
        created_at TEXT NOT NULL,
        expires_at TEXT NOT NULL
      );
    `)

    // Safe forward migration: add sessions.project_id to existing databases
    const sessCols = this.db.prepare("PRAGMA table_info(sessions)").all() as Array<{ name: string }>
    if (!sessCols.some((c) => c.name === "project_id")) {
      this.db.exec("ALTER TABLE sessions ADD COLUMN project_id TEXT")
    }
    this.db.exec("CREATE INDEX IF NOT EXISTS idx_sessions_project ON sessions(project_id, updated_at DESC)")

    // Safe forward migration: add model_routes.owner_user_id and orchestrator_json
    const routeCols = this.db.prepare("PRAGMA table_info(model_routes)").all() as Array<{ name: string }>
    if (!routeCols.some((c) => c.name === "owner_user_id")) {
      this.db.exec("ALTER TABLE model_routes ADD COLUMN owner_user_id TEXT")
    }
    if (!routeCols.some((c) => c.name === "orchestrator_json")) {
      this.db.exec("ALTER TABLE model_routes ADD COLUMN orchestrator_json TEXT NOT NULL DEFAULT '{}'")
    }

    // Safe forward migration: add session_messages.attachments_json for multimodal files & images
    const msgCols = this.db.prepare("PRAGMA table_info(session_messages)").all() as Array<{ name: string }>
    if (!msgCols.some((c) => c.name === "attachments_json")) {
      this.db.exec("ALTER TABLE session_messages ADD COLUMN attachments_json TEXT NOT NULL DEFAULT '[]'")
    }

    // Safe forward migration: native currency & cost provenance on request_logs
    const reqCols = this.db.prepare("PRAGMA table_info(request_logs)").all() as Array<{ name: string }>
    if (!reqCols.some((c) => c.name === "cost_currency")) {
      this.db.exec("ALTER TABLE request_logs ADD COLUMN cost_currency TEXT NOT NULL DEFAULT 'USD'")
    }
    if (!reqCols.some((c) => c.name === "cost_native")) {
      this.db.exec("ALTER TABLE request_logs ADD COLUMN cost_native REAL NOT NULL DEFAULT 0")
    }
    if (!reqCols.some((c) => c.name === "cost_source")) {
      this.db.exec("ALTER TABLE request_logs ADD COLUMN cost_source TEXT NOT NULL DEFAULT 'estimated'")
    }
  }

  private seedDefaults(): void {
    const now = new Date().toISOString()

    const existingSettings = this.db
      .prepare("SELECT key FROM server_settings WHERE key = 'core'")
      .get()
    if (!existingSettings) {
      const initial: ServerSettings = {
        ...DEFAULT_SERVER_SETTINGS,
        dohServers: this.env.defaultDohServers,
        forceIpv4: this.env.forceIpv4,
      }
      this.db
        .prepare("INSERT INTO server_settings (key, value_json, updated_at) VALUES (?, ?, ?)")
        .run("core", JSON.stringify(initial), now)
    }

    const rootUser = this.db.prepare("SELECT id FROM users WHERE id = 'admin'").get()
    if (!rootUser) {
      const adminQuotas: UserQuotas = {
        ...DEFAULT_USER_QUOTAS,
        maxRequestsPerMinute: 10000,
        maxDailyTokens: 1_000_000_000,
        maxMonthlyTokens: 30_000_000_000,
        maxConcurrentSessions: 100,
      }
      this.db
        .prepare(
          `INSERT INTO users (id, username, display_name, role, enabled, quotas_json, notes, created_at, updated_at)
           VALUES (?, ?, ?, 'admin', 1, ?, ?, ?, ?)`
        )
        .run(
          "admin",
          "admin",
          "Server Administrator",
          JSON.stringify(adminQuotas),
          "Master administrator authenticated via .env LESSGRAVITY_ADMIN_KEY",
          now,
          now
        )
    }

    const ruleCount = (
      this.db.prepare("SELECT COUNT(*) as c FROM bypass_rules").get() as { c: number }
    ).c
    if (ruleCount === 0) {
      const defaultRules = [
        { domain_pattern: "cloudcode-pa.googleapis.com", service: "antigravity", canary_url: "https://cloudcode-pa.googleapis.com/", priority: 10 },
        { domain_pattern: "daily-cloudcode-pa.googleapis.com", service: "antigravity", canary_url: "https://daily-cloudcode-pa.googleapis.com/", priority: 11 },
        { domain_pattern: "generativelanguage.googleapis.com", service: "gemini", canary_url: "https://generativelanguage.googleapis.com/v1beta/models", priority: 15 },
        { domain_pattern: "api.anthropic.com", service: "claude", canary_url: "https://api.anthropic.com/v1/models", priority: 20 },
        { domain_pattern: "claude.ai", service: "claude", canary_url: "https://claude.ai/", priority: 21 },
        { domain_pattern: "api.openai.com", service: "openai", canary_url: "https://api.openai.com/v1/models", priority: 25 },
        { domain_pattern: "chatgpt.com", service: "codex", canary_url: "https://chatgpt.com/backend-api/models", priority: 26 },
        { domain_pattern: "open.bigmodel.cn", service: "glm", canary_url: "https://open.bigmodel.cn/api/paas/v4/models", priority: 30 },
        { domain_pattern: "api.z.ai", service: "glm", canary_url: "https://api.z.ai/api/paas/v4/models", priority: 31 },
        { domain_pattern: "api.deepseek.com", service: "deepseek", canary_url: "https://api.deepseek.com/v1/models", priority: 35 },
        { domain_pattern: "openrouter.ai", service: "openrouter", canary_url: "https://openrouter.ai/api/v1/models", priority: 40 },
      ]

      const stmt = this.db.prepare(
        `INSERT INTO bypass_rules (id, domain_pattern, service, strategy, proxy_id, force_ipv4, doh_enabled, canary_url, enabled, priority, created_at)
         VALUES (?, ?, ?, 'auto_canary', NULL, 1, 1, ?, 1, ?, ?)`
      )
      for (const r of defaultRules) {
        stmt.run(generateId("rule"), r.domain_pattern, r.service, r.canary_url, r.priority, now)
      }
    }

    // Clean up legacy hardcoded stub routes and settings from earlier versions so no fake/outdated models appear
    this.db
      .prepare(
        `DELETE FROM model_routes
         WHERE (name = 'Auto Smart Flagship' AND target_model = 'claude-sonnet-4-5')
            OR (name = 'Fast / Background Tasks' AND target_model = 'gemini-2.5-flash')`
      )
      .run()

    const currentSettings = this.getSettings()
    if (currentSettings.backgroundDowngradeModel === "gemini-2.5-flash") {
      this.updateSettings({
        backgroundDowngradeEnabled: false,
        backgroundDowngradeModel: "",
      })
    }

    // Backfill historical request_logs rows that had estimated_cost_usd = 0 despite real token usage
    const zeroCostRows = this.db
      .prepare(
        `SELECT id, resolved_model, provider, input_tokens, output_tokens, cached_tokens
         FROM request_logs
         WHERE estimated_cost_usd = 0 AND (input_tokens > 0 OR output_tokens > 0)`
      )
      .all() as Array<{
      id: string
      resolved_model: string
      provider: string
      input_tokens: number
      output_tokens: number
      cached_tokens: number
    }>
    if (zeroCostRows.length > 0) {
      const upd = this.db.prepare("UPDATE request_logs SET estimated_cost_usd = ? WHERE id = ?")
      for (const r of zeroCostRows) {
        const cost = isSubscriptionBilling(r.provider as ProviderId)
          ? 0
          : estimateCostUsd(
              r.resolved_model,
              r.provider as ProviderId,
              r.input_tokens,
              r.output_tokens,
              r.cached_tokens
            )
        if (cost > 0) upd.run(cost, r.id)
      }
    }
  }

  getSettings(): ServerSettings {
    const row = this.db
      .prepare("SELECT value_json FROM server_settings WHERE key = 'core'")
      .get() as { value_json: string } | undefined
    if (!row) return { ...DEFAULT_SERVER_SETTINGS }
    try {
      return { ...DEFAULT_SERVER_SETTINGS, ...JSON.parse(row.value_json) }
    } catch {
      return { ...DEFAULT_SERVER_SETTINGS }
    }
  }

  updateSettings(patch: Partial<ServerSettings>): ServerSettings {
    const merged: ServerSettings = {
      ...this.getSettings(),
      ...patch,
    }
    const now = new Date().toISOString()
    this.db
      .prepare(
        `INSERT INTO server_settings (key, value_json, updated_at) VALUES ('core', ?, ?)
         ON CONFLICT(key) DO UPDATE SET value_json = excluded.value_json, updated_at = excluded.updated_at`
      )
      .run(JSON.stringify(merged), now)
    return merged
  }

  addAuditLog(params: {
    actorUserId: string
    action: string
    targetType: string
    targetId?: string
    details?: Record<string, unknown>
    ipAddress?: string
  }): void {
    this.db
      .prepare(
        `INSERT INTO audit_logs (id, timestamp, actor_user_id, action, target_type, target_id, details_json, ip_address)
         VALUES (?, ?, ?, ?, ?, ?, ?, ?)`
      )
      .run(
        generateId("aud"),
        new Date().toISOString(),
        params.actorUserId,
        params.action,
        params.targetType,
        params.targetId || "",
        JSON.stringify(params.details || {}),
        params.ipAddress || ""
      )
  }

  close(): void {
    this.db.close()
  }
}
