import { existsSync, renameSync } from "node:fs"
import { resolve } from "node:path"
import type { EngineEnv } from "../config/env.js"
import { HARNESS_TABLES_DDL } from "../harnesses/manager.js"
import type { HarnessUserSettings } from "../harnesses/types.js"
import { estimateCostUsd, isSubscriptionBilling } from "../providers/catalog.js"
import type { ProviderId } from "../providers/types.js"
import { generateId } from "../security/crypto.js"
import { createPgDriver, type PgDriver } from "./pg-driver.js"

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
  /** Automatically update Docker server image when a MAJOR version mismatch is detected (legacy boolean). */
  serverAutoUpdateEnabled: boolean
  /** Policy for server auto-updates: "always" | "incompatible_only" | "manual". */
  serverAutoUpdatePolicy: "always" | "incompatible_only" | "manual"
  /** Optional pinned server version tag (e.g. "2.0"); empty = latest compatible. */
  pinnedServerVersion: string
  /** Enforce strict server-side sandbox jail (namespace/path isolation + stripped secrets). */
  sandboxStrictIsolation: boolean
  /** Maximum concurrent persistent terminals per session (0 = unlimited). */
  maxTerminalsPerSession: number
  /** Strip ANSI/progress spam and deduplicate terminal output to save tokens. */
  terminalCompactOutput: boolean
  /** Allow regular users to run isolated personal server-side plugins (e.g. personal Telegram bots). */
  allowUserServerPlugins: boolean
  /** Automatically update shared/global server plugins in the background. */
  serverPluginAutoUpdate: boolean
  /** Background plugin update check interval in minutes (15-1440). */
  pluginUpdateCheckIntervalMin: number
  /** Stable device HWID sent with VPN subscription HTTP requests (`x-hwid`). */
  subscriptionHwid: string
  /** Avoid VPN subscription auto-router / balancer / undeclared-country nodes when picking proxies automatically. */
  avoidAutoRouterProxies: boolean
  /** Enable automatic in-place Smart-DNS / carrier-SNI regional geo-bypass without rotating user proxies. */
  smartDnsBypassEnabled: boolean
  /** Allow agent sessions to spawn isolated subagents (`agent_delegate`, `subagent_create`). */
  subagentsEnabled: boolean
  /** Max concurrent subagents per turn (0 = unlimited). */
  maxSubagentsPerTurn: number
  /** Max tool/LLM steps per delegated subagent (0 = unlimited). */
  maxSubagentSteps: number
  /** Allow non-admin users to run or manage external CLI harnesses (beyond Vanilla). */
  allowUserHarnesses: boolean
  /** Allow sandboxed shell commands and harnesses to authenticate with remote Git repos using encrypted stored PATs. */
  allowSandboxGitAuth: boolean
  /** Per-harness user configuration overrides (target, default plugin, args, env, binary path, hiddenOnPc). */
  harnessSettings: Record<string, HarnessUserSettings>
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
  serverAutoUpdateEnabled: true,
  serverAutoUpdatePolicy: "incompatible_only",
  pinnedServerVersion: "",
  sandboxStrictIsolation: true,
  maxTerminalsPerSession: 6,
  terminalCompactOutput: true,
  allowUserServerPlugins: false,
  serverPluginAutoUpdate: true,
  pluginUpdateCheckIntervalMin: 60,
  subscriptionHwid: "",
  avoidAutoRouterProxies: true,
  smartDnsBypassEnabled: true,
  subagentsEnabled: true,
  maxSubagentsPerTurn: 5,
  maxSubagentSteps: 0,
  allowUserHarnesses: false,
  allowSandboxGitAuth: true,
  harnessSettings: {},
}

export interface UserAgentPreferences {
  autoCompactEnabled?: boolean
  autoCompactAtPct?: number
  customSystemPromptPrefix?: string
  rotationStrategy?: ServerSettings["rotationStrategy"]
  autoRotateOn429?: boolean
  autoRefreshOn401?: boolean
  autoSkipOn403?: boolean
  /** Global auto-update toggle for this user's own personal plugins (`scope === "user"`). */
  pluginAutoUpdate?: boolean
  /** Preferred client UI theme key (e.g. "obsidian"). */
  appTheme?: string
  /** Preferred client UI language ("auto" | "ru" | "en"). */
  appLanguage?: "auto" | "ru" | "en"
  /** Client app auto-update policy ("always" | "incompatible_only" | "manual"). */
  clientAutoUpdatePolicy?: "always" | "incompatible_only" | "manual"
  compactUi?: boolean
  desktopNotifications?: boolean
  defaultModel?: string
  defaultReasoningEffort?: "minimal" | "low" | "medium" | "high" | "xhigh" | "max" | ""
  defaultPermissionMode?: "ask_always" | "ask_smart" | "full_access" | ""
  cursorSpotlight?: boolean
  reduceMotion?: boolean
  chatWidth?: "compact" | "standard" | "wide" | "full"
  autoScroll?: boolean
  autoExpandThinking?: boolean
  showMessageFooters?: boolean
  sendOnEnter?: boolean
  soundEffects?: boolean
  subagentLiveStream?: boolean
  displayCurrency?: "USD" | "EUR" | "RUB" | "CNY"
  /** Rich per-event app notification settings (synced across Desktop & Web). */
  notificationPrefs?: Record<string, unknown>
  /** Last opened workspace session ID (synced across Desktop & Web launches). */
  lastSessionId?: string
  /** Epoch ms when lastSessionId was last updated. */
  lastSessionUpdatedAt?: number
}

export interface EffectiveAgentSettings {
  autoCompactEnabled: boolean
  autoCompactAtPct: number
  customSystemPromptPrefix: string
  globalSystemPromptPrefix: string
  rotationStrategy: ServerSettings["rotationStrategy"]
  autoRotateOn429: boolean
  autoRefreshOn401: boolean
  autoSkipOn403: boolean
  pluginAutoUpdate: boolean
  appTheme: string
  appLanguage: "auto" | "ru" | "en"
  clientAutoUpdatePolicy: "always" | "incompatible_only" | "manual"
  compactUi: boolean
  desktopNotifications: boolean
  defaultModel: string
  defaultReasoningEffort: "minimal" | "low" | "medium" | "high" | "xhigh" | "max" | ""
  defaultPermissionMode: "ask_always" | "ask_smart" | "full_access" | ""
  cursorSpotlight: boolean
  reduceMotion: boolean
  chatWidth: "compact" | "standard" | "wide" | "full"
  autoScroll: boolean
  autoExpandThinking: boolean
  showMessageFooters: boolean
  sendOnEnter: boolean
  soundEffects: boolean
  subagentLiveStream: boolean
  displayCurrency: "USD" | "EUR" | "RUB" | "CNY"
  notificationPrefs?: Record<string, unknown>
}

export interface UserQuotas {
  maxDailyTokens: number
  maxMonthlyTokens: number
  allowedProviders: string[]
  allowedModels: string[]
  canUseSharedAccounts: boolean
  canAddOwnAccounts: boolean
  canUseSandbox: boolean
  canUsePcBridge: boolean
  canManageOwnProxies: boolean
  canUseGitAuth?: boolean
  maxConcurrentSessions: number
}

export const DEFAULT_USER_QUOTAS: UserQuotas = {
  /** 0 = unlimited (no artificial token caps by default) */
  maxDailyTokens: 0,
  maxMonthlyTokens: 0,
  allowedProviders: ["*"],
  allowedModels: ["*"],
  canUseSharedAccounts: true,
  canAddOwnAccounts: true,
  canUseSandbox: true,
  canUsePcBridge: true,
  canManageOwnProxies: true,
  canUseGitAuth: true,
  maxConcurrentSessions: 5,
}

export function normalizeUserQuotas(raw: unknown): UserQuotas {
  const src = raw && typeof raw === "object" ? (raw as Record<string, unknown>) : {}
  const toNonNegInt = (v: unknown, fallback: number): number => {
    const n = Number(v)
    return Number.isFinite(n) && n > 0 ? Math.floor(n) : fallback
  }
  const toStringList = (v: unknown, fallback: string[]): string[] =>
    Array.isArray(v)
      ? v.map((item) => String(item).trim()).filter(Boolean)
      : [...fallback]

  return {
    maxDailyTokens: toNonNegInt(src.maxDailyTokens, DEFAULT_USER_QUOTAS.maxDailyTokens),
    maxMonthlyTokens: toNonNegInt(src.maxMonthlyTokens, DEFAULT_USER_QUOTAS.maxMonthlyTokens),
    allowedProviders: toStringList(src.allowedProviders, DEFAULT_USER_QUOTAS.allowedProviders),
    allowedModels: toStringList(src.allowedModels, DEFAULT_USER_QUOTAS.allowedModels),
    canUseSharedAccounts:
      typeof src.canUseSharedAccounts === "boolean"
        ? src.canUseSharedAccounts
        : DEFAULT_USER_QUOTAS.canUseSharedAccounts,
    canAddOwnAccounts:
      typeof src.canAddOwnAccounts === "boolean"
        ? src.canAddOwnAccounts
        : DEFAULT_USER_QUOTAS.canAddOwnAccounts,
    canUseSandbox:
      typeof src.canUseSandbox === "boolean"
        ? src.canUseSandbox
        : DEFAULT_USER_QUOTAS.canUseSandbox,
    canUsePcBridge:
      typeof src.canUsePcBridge === "boolean"
        ? src.canUsePcBridge
        : DEFAULT_USER_QUOTAS.canUsePcBridge,
    canManageOwnProxies:
      typeof src.canManageOwnProxies === "boolean"
        ? src.canManageOwnProxies
        : DEFAULT_USER_QUOTAS.canManageOwnProxies,
    canUseGitAuth:
      typeof src.canUseGitAuth === "boolean"
        ? src.canUseGitAuth
        : DEFAULT_USER_QUOTAS.canUseGitAuth,
    maxConcurrentSessions:
      typeof src.maxConcurrentSessions === "number" && Number.isFinite(src.maxConcurrentSessions) && src.maxConcurrentSessions >= 0
        ? Math.floor(src.maxConcurrentSessions)
        : DEFAULT_USER_QUOTAS.maxConcurrentSessions,
  }
}

export class EngineDatabase {
  private settingsCache: ServerSettings
  private readonly userPrefsCache = new Map<string, UserAgentPreferences>()

  private constructor(
    private readonly driver: PgDriver,
    private readonly env: EngineEnv
  ) {
    this.settingsCache = {
      ...DEFAULT_SERVER_SETTINGS,
      dohServers: env.defaultDohServers,
      forceIpv4: env.forceIpv4,
    }
  }

  static async create(env: EngineEnv): Promise<EngineDatabase> {
    const driver = await createPgDriver({
      databaseUrl: env.databaseUrl,
      dataDir: env.dataDir,
    })
    const instance = new EngineDatabase(driver, env)
    await instance.migrate()
    await instance.maybeImportLegacySqlite()
    await instance.seedDefaults()
    await instance.reloadSettingsCache()
    await instance.preloadUserPreferencesCache()
    return instance
  }

  private async preloadUserPreferencesCache(): Promise<void> {
    try {
      const rows = await this.query<{ id: string; preferences_json: string }>(
        "SELECT id, preferences_json FROM users"
      )
      for (const row of rows) {
        if (!row.id) continue
        let parsed: UserAgentPreferences = {}
        if (row.preferences_json) {
          try {
            const obj = JSON.parse(row.preferences_json)
            if (obj && typeof obj === "object") {
          parsed = obj as UserAgentPreferences
          // Legacy: the old single-PC account binding no longer exists
          delete (parsed as Record<string, unknown>).boundPcBridge
        }
          } catch {
            parsed = {}
          }
        }
        this.userPrefsCache.set(row.id, parsed)
      }
    } catch {
      // ignore if table not ready
    }
  }

  getBackendInfo(): {
    backend: "postgres" | "pglite"
    version: string
    target: string
  } {
    return {
      backend: this.driver.backend,
      version: this.driver.serverVersion,
      target: this.driver.targetLabel,
    }
  }

  query<T = Record<string, unknown>>(sql: string, params?: unknown[]): Promise<T[]> {
    return this.driver.query<T>(sql, params)
  }

  queryOne<T = Record<string, unknown>>(sql: string, params?: unknown[]): Promise<T | null> {
    return this.driver.queryOne<T>(sql, params)
  }

  execute(sql: string, params?: unknown[]): Promise<{ changes: number }> {
    return this.driver.execute(sql, params)
  }

  exec(sql: string): Promise<void> {
    return this.driver.exec(sql)
  }

  private async migrate(): Promise<void> {
    await this.driver.exec(`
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
        total_requests BIGINT NOT NULL DEFAULT 0,
        total_tokens BIGINT NOT NULL DEFAULT 0,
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
        owner_user_id TEXT,
        name TEXT NOT NULL,
        pattern TEXT NOT NULL,
        match_type TEXT NOT NULL DEFAULT 'exact',
        target_model TEXT NOT NULL,
        target_provider TEXT DEFAULT '',
        strategy TEXT NOT NULL DEFAULT 'highest_quota',
        fallback_models_json TEXT NOT NULL DEFAULT '[]',
        orchestrator_json TEXT NOT NULL DEFAULT '{}',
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
        input_tokens BIGINT NOT NULL DEFAULT 0,
        output_tokens BIGINT NOT NULL DEFAULT 0,
        cached_tokens BIGINT NOT NULL DEFAULT 0,
        estimated_cost_usd DOUBLE PRECISION NOT NULL DEFAULT 0,
        cost_currency TEXT NOT NULL DEFAULT 'USD',
        cost_native DOUBLE PRECISION NOT NULL DEFAULT 0,
        cost_source TEXT NOT NULL DEFAULT 'estimated',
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
      CREATE INDEX IF NOT EXISTS idx_sessions_project ON sessions(project_id, updated_at DESC);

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
        attachments_json TEXT NOT NULL DEFAULT '[]',
        created_at TEXT NOT NULL
      );

      CREATE INDEX IF NOT EXISTS idx_session_messages_sess ON session_messages(session_id, seq ASC);
      CREATE INDEX IF NOT EXISTS idx_session_messages_sess_role_seq ON session_messages(session_id, role, seq DESC);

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

      CREATE TABLE IF NOT EXISTS installed_plugins (
        id TEXT PRIMARY KEY,
        owner_user_id TEXT REFERENCES users(id) ON DELETE CASCADE,
        is_shared INTEGER NOT NULL DEFAULT 1,
        slug TEXT NOT NULL,
        name TEXT NOT NULL,
        version TEXT NOT NULL DEFAULT '1.0',
        description TEXT NOT NULL DEFAULT '',
        author TEXT NOT NULL DEFAULT '',
        format TEXT NOT NULL DEFAULT 'lessgravity',
        source TEXT NOT NULL DEFAULT 'local',
        source_url TEXT NOT NULL DEFAULT '',
        enabled INTEGER NOT NULL DEFAULT 1,
        manifest_json TEXT NOT NULL DEFAULT '{}',
        skills_json TEXT NOT NULL DEFAULT '[]',
        rules_json TEXT NOT NULL DEFAULT '[]',
        agents_json TEXT NOT NULL DEFAULT '[]',
        mcp_servers_json TEXT NOT NULL DEFAULT '[]',
        hooks_json TEXT NOT NULL DEFAULT '[]',
        settings_schema_json TEXT NOT NULL DEFAULT '[]',
        settings_values_json TEXT NOT NULL DEFAULT '{}',
        runtime TEXT NOT NULL DEFAULT 'sandbox',
        capabilities_json TEXT NOT NULL DEFAULT '["agent"]',
        permissions_json TEXT NOT NULL DEFAULT '[]',
        files_json TEXT NOT NULL DEFAULT '{}',
        auto_update INTEGER,
        update_meta_json TEXT NOT NULL DEFAULT '{}',
        created_at TEXT NOT NULL,
        updated_at TEXT NOT NULL
      );

      CREATE INDEX IF NOT EXISTS idx_installed_plugins_owner ON installed_plugins(owner_user_id, enabled);
      CREATE INDEX IF NOT EXISTS idx_installed_plugins_slug ON installed_plugins(slug);

      CREATE TABLE IF NOT EXISTS plugin_user_settings (
        plugin_id TEXT NOT NULL REFERENCES installed_plugins(id) ON DELETE CASCADE,
        user_id TEXT NOT NULL,
        enabled_override INTEGER,
        settings_values_json TEXT NOT NULL DEFAULT '{}',
        updated_at TEXT NOT NULL,
        PRIMARY KEY (plugin_id, user_id)
      );

      CREATE TABLE IF NOT EXISTS plugin_kv_storage (
        plugin_id TEXT NOT NULL REFERENCES installed_plugins(id) ON DELETE CASCADE,
        scope_user_id TEXT NOT NULL DEFAULT '',
        key TEXT NOT NULL,
        value_json TEXT NOT NULL,
        updated_at TEXT NOT NULL,
        PRIMARY KEY (plugin_id, scope_user_id, key)
      );

      CREATE TABLE IF NOT EXISTS git_credentials (
        id TEXT PRIMARY KEY,
        owner_user_id TEXT REFERENCES users(id) ON DELETE CASCADE,
        is_shared INTEGER NOT NULL DEFAULT 0,
        label TEXT NOT NULL,
        provider TEXT NOT NULL DEFAULT 'github',
        host TEXT NOT NULL,
        username TEXT NOT NULL DEFAULT 'x-access-token',
        token_enc TEXT NOT NULL,
        token_prefix TEXT NOT NULL DEFAULT '',
        author_name TEXT NOT NULL DEFAULT '',
        author_email TEXT NOT NULL DEFAULT '',
        default_branch TEXT NOT NULL DEFAULT '',
        enabled INTEGER NOT NULL DEFAULT 1,
        last_used_at TEXT,
        created_at TEXT NOT NULL,
        updated_at TEXT NOT NULL
      );

      CREATE INDEX IF NOT EXISTS idx_git_creds_owner ON git_credentials(owner_user_id, enabled);

      CREATE TABLE IF NOT EXISTS prompt_templates (
        id TEXT PRIMARY KEY,
        user_id TEXT REFERENCES users(id) ON DELETE CASCADE,
        slug TEXT NOT NULL,
        title TEXT NOT NULL,
        description TEXT NOT NULL DEFAULT '',
        content TEXT NOT NULL,
        category TEXT NOT NULL DEFAULT 'general',
        is_shared INTEGER NOT NULL DEFAULT 0,
        usage_count INTEGER NOT NULL DEFAULT 0,
        created_at TEXT NOT NULL,
        updated_at TEXT NOT NULL
      );

      CREATE INDEX IF NOT EXISTS idx_prompt_templates_user ON prompt_templates(user_id, updated_at DESC);

      CREATE TABLE IF NOT EXISTS mcp_servers (
        id TEXT PRIMARY KEY,
        owner_user_id TEXT REFERENCES users(id) ON DELETE CASCADE,
        is_shared INTEGER NOT NULL DEFAULT 0,
        name TEXT NOT NULL,
        label TEXT NOT NULL DEFAULT '',
        description TEXT NOT NULL DEFAULT '',
        transport TEXT NOT NULL DEFAULT 'stdio',
        target TEXT NOT NULL DEFAULT 'server',
        command TEXT NOT NULL DEFAULT '',
        args_json TEXT NOT NULL DEFAULT '[]',
        url TEXT NOT NULL DEFAULT '',
        env_enc TEXT NOT NULL DEFAULT '',
        headers_enc TEXT NOT NULL DEFAULT '',
        enabled INTEGER NOT NULL DEFAULT 1,
        created_at TEXT NOT NULL,
        updated_at TEXT NOT NULL
      );

      CREATE INDEX IF NOT EXISTS idx_mcp_servers_owner ON mcp_servers(owner_user_id, enabled);

      ${HARNESS_TABLES_DDL}
    `)

    // Idempotent forward migrations for existing PostgreSQL deployments
    await this.driver.exec(`
      ALTER TABLE sessions ADD COLUMN IF NOT EXISTS project_id TEXT;
      ALTER TABLE projects ADD COLUMN IF NOT EXISTS git_repo_url TEXT DEFAULT '';
      ALTER TABLE projects ADD COLUMN IF NOT EXISTS git_branch TEXT DEFAULT '';
      ALTER TABLE model_routes ADD COLUMN IF NOT EXISTS owner_user_id TEXT;
      ALTER TABLE model_routes ADD COLUMN IF NOT EXISTS orchestrator_json TEXT NOT NULL DEFAULT '{}';
      ALTER TABLE session_messages ADD COLUMN IF NOT EXISTS attachments_json TEXT NOT NULL DEFAULT '[]';
      ALTER TABLE request_logs ADD COLUMN IF NOT EXISTS cost_currency TEXT NOT NULL DEFAULT 'USD';
      ALTER TABLE request_logs ADD COLUMN IF NOT EXISTS cost_native DOUBLE PRECISION NOT NULL DEFAULT 0;
      ALTER TABLE request_logs ADD COLUMN IF NOT EXISTS cost_source TEXT NOT NULL DEFAULT 'estimated';
      ALTER TABLE installed_plugins ADD COLUMN IF NOT EXISTS is_shared INTEGER NOT NULL DEFAULT 1;
      ALTER TABLE installed_plugins ADD COLUMN IF NOT EXISTS slug TEXT NOT NULL DEFAULT '';
      ALTER TABLE installed_plugins ADD COLUMN IF NOT EXISTS source TEXT NOT NULL DEFAULT 'local';
      ALTER TABLE installed_plugins ADD COLUMN IF NOT EXISTS source_url TEXT NOT NULL DEFAULT '';
      ALTER TABLE installed_plugins ADD COLUMN IF NOT EXISTS runtime TEXT NOT NULL DEFAULT 'sandbox';
      ALTER TABLE installed_plugins ADD COLUMN IF NOT EXISTS capabilities_json TEXT NOT NULL DEFAULT '["agent"]';
      ALTER TABLE installed_plugins ADD COLUMN IF NOT EXISTS permissions_json TEXT NOT NULL DEFAULT '[]';
      ALTER TABLE installed_plugins ADD COLUMN IF NOT EXISTS files_json TEXT NOT NULL DEFAULT '{}';
      ALTER TABLE installed_plugins ADD COLUMN IF NOT EXISTS auto_update INTEGER;
      ALTER TABLE installed_plugins ADD COLUMN IF NOT EXISTS update_meta_json TEXT NOT NULL DEFAULT '{}';
      ALTER TABLE users ADD COLUMN IF NOT EXISTS preferences_json TEXT NOT NULL DEFAULT '{}';
      UPDATE request_logs
        SET estimated_cost_usd = 0, cost_native = 0, cost_source = 'subscription'
        WHERE estimated_cost_usd > 0 AND provider IN ('antigravity', 'copilot', 'zcode');
    `)
  }

  /**
   * Automatic zero-data-loss migration for users upgrading from legacy SQLite to PostgreSQL.
   * Runs only once when PostgreSQL is empty and `lessgravity.sqlite` is found in DATA_DIR.
   */
  private async maybeImportLegacySqlite(): Promise<void> {
    const legacyPath = resolve(this.env.dataDir, "lessgravity.sqlite")
    if (!existsSync(legacyPath)) return

    const existingUsers = await this.queryOne<{ c: number }>("SELECT COUNT(*) AS c FROM users")
    if (Number(existingUsers?.c || 0) > 0) return

    try {
      const { DatabaseSync } = await import("node:sqlite")
      const sqlite = new DatabaseSync(legacyPath, { readOnly: true })
      const tablesInOrder = [
        "server_settings",
        "users",
        "api_keys",
        "proxy_subscriptions",
        "proxies",
        "accounts",
        "bypass_rules",
        "model_routes",
        "projects",
        "sessions",
        "session_messages",
        "pc_approval_requests",
        "request_logs",
        "audit_logs",
      ]

      const pgColsByTable = new Map<string, Set<string>>()
      for (const tbl of tablesInOrder) {
        const cols = await this.query<{ column_name: string }>(
          "SELECT column_name FROM information_schema.columns WHERE table_name = ?",
          [tbl]
        )
        pgColsByTable.set(tbl, new Set(cols.map((c) => c.column_name)))
      }

      for (const tbl of tablesInOrder) {
        try {
          const rows = sqlite.prepare(`SELECT * FROM ${tbl}`).all() as Record<string, unknown>[]
          if (rows.length === 0) continue
          const allowed = pgColsByTable.get(tbl)
          if (!allowed || allowed.size === 0) continue
          for (const row of rows) {
            const cols = Object.keys(row).filter((k) => allowed.has(k))
            if (cols.length === 0) continue
            const placeholders = cols.map(() => "?").join(", ")
            const values = cols.map((k) => row[k])
            await this.execute(
              `INSERT INTO ${tbl} (${cols.join(", ")}) VALUES (${placeholders}) ON CONFLICT DO NOTHING`,
              values
            )
          }
        } catch {
          // Table may not exist in older SQLite snapshots
        }
      }
      sqlite.close()
      try {
        renameSync(legacyPath, `${legacyPath}.migrated`)
      } catch {
        // non-fatal
      }
    } catch {
      // non-fatal: proceed cleanly with fresh PostgreSQL database
    }
  }

  private async seedDefaults(): Promise<void> {
    const now = new Date().toISOString()

    const existingSettings = await this.queryOne("SELECT key FROM server_settings WHERE key = 'core'")
    if (!existingSettings) {
      const initial: ServerSettings = {
        ...DEFAULT_SERVER_SETTINGS,
        dohServers: this.env.defaultDohServers,
        forceIpv4: this.env.forceIpv4,
      }
      await this.execute("INSERT INTO server_settings (key, value_json, updated_at) VALUES (?, ?, ?)", [
        "core",
        JSON.stringify(initial),
        now,
      ])
    }

    const rootUser = await this.queryOne("SELECT id FROM users WHERE id = 'admin'")
    if (!rootUser) {
      const adminQuotas: UserQuotas = {
        ...DEFAULT_USER_QUOTAS,
        maxDailyTokens: 0,
        maxMonthlyTokens: 0,
        maxConcurrentSessions: 100,
      }
      await this.execute(
        `INSERT INTO users (id, username, display_name, role, enabled, quotas_json, notes, created_at, updated_at)
         VALUES (?, ?, ?, 'admin', 1, ?, ?, ?, ?)
         ON CONFLICT (id) DO NOTHING`,
        [
          "admin",
          "admin",
          "Server Administrator",
          JSON.stringify(adminQuotas),
          "Master administrator authenticated via .env LESSGRAVITY_ADMIN_KEY",
          now,
          now,
        ]
      )
    }

    const ruleCountRow = await this.queryOne<{ c: number }>("SELECT COUNT(*) AS c FROM bypass_rules")
    if (Number(ruleCountRow?.c || 0) === 0) {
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

      for (const r of defaultRules) {
        await this.execute(
          `INSERT INTO bypass_rules (id, domain_pattern, service, strategy, proxy_id, force_ipv4, doh_enabled, canary_url, enabled, priority, created_at)
           VALUES (?, ?, ?, 'auto_canary', NULL, 1, 1, ?, 1, ?, ?)`,
          [generateId("rule"), r.domain_pattern, r.service, r.canary_url, r.priority, now]
        )
      }
    }

    await this.execute(
      `DELETE FROM model_routes
       WHERE (name = 'Auto Smart Flagship' AND target_model = 'claude-sonnet-4-5')
          OR (name = 'Fast / Background Tasks' AND target_model = 'gemini-2.5-flash')`
    )

    await this.reloadSettingsCache()
    if (this.settingsCache.backgroundDowngradeModel === "gemini-2.5-flash") {
      await this.updateSettings({
        backgroundDowngradeEnabled: false,
        backgroundDowngradeModel: "",
      })
    }

    // Backfill historical request_logs rows that had estimated_cost_usd = 0 despite real token usage
    // (including subscription & local/custom models so API-equivalent spend is tracked across all models!).
    const zeroCostRows = await this.query<{
      id: string
      resolved_model: string
      provider: string
      input_tokens: number
      output_tokens: number
      cached_tokens: number
    }>(
      `SELECT id, resolved_model, provider, input_tokens, output_tokens, cached_tokens
       FROM request_logs
       WHERE estimated_cost_usd = 0
         AND (input_tokens > 0 OR output_tokens > 0)
       LIMIT 2000`
    )
    for (const r of zeroCostRows) {
      const cost = estimateCostUsd(
        r.resolved_model,
        r.provider as ProviderId,
        Number(r.input_tokens),
        Number(r.output_tokens),
        Number(r.cached_tokens)
      )
      if (cost > 0) {
        await this.execute("UPDATE request_logs SET estimated_cost_usd = ?, cost_source = 'estimated' WHERE id = ?", [
          cost,
          r.id,
        ])
      }
    }

    // Compact & prune historical pc_approval_requests bloat (which previously stored unbounded MB tool outputs)
    // so Raspberry Pi / low-RAM deployments stay fast and lean!
    try {
      await this.execute(
        `DELETE FROM pc_approval_requests
         WHERE status != 'pending'
           AND id NOT IN (
             SELECT id FROM pc_approval_requests
             WHERE status != 'pending'
             ORDER BY created_at DESC
             LIMIT 300
           )`
      )
      await this.execute(
        `UPDATE pc_approval_requests
         SET result_json = '{"ok":true,"truncated":true}'
         WHERE result_json IS NOT NULL AND length(result_json) > 4096`
      )
    } catch {
      // non-fatal on minimal schemas
    }
  }

  private async reloadSettingsCache(): Promise<void> {
    const row = await this.queryOne<{ value_json: string }>(
      "SELECT value_json FROM server_settings WHERE key = 'core'"
    )
    if (!row) {
      this.settingsCache = {
        ...DEFAULT_SERVER_SETTINGS,
        dohServers: this.env.defaultDohServers,
        forceIpv4: this.env.forceIpv4,
      }
      return
    }
    try {
      const parsed = JSON.parse(row.value_json) as Partial<ServerSettings>
      const merged: ServerSettings = {
        ...DEFAULT_SERVER_SETTINGS,
        ...parsed,
        subscriptionHwid: typeof parsed.subscriptionHwid === "string" ? parsed.subscriptionHwid : "",
        harnessSettings:
          parsed.harnessSettings &&
          typeof parsed.harnessSettings === "object" &&
          !Array.isArray(parsed.harnessSettings)
            ? parsed.harnessSettings
            : {},
      }
      this.settingsCache = merged
    } catch {
      this.settingsCache = { ...DEFAULT_SERVER_SETTINGS, harnessSettings: {} }
    }
  }

  getSettings(): ServerSettings {
    return {
      ...this.settingsCache,
      harnessSettings: { ...(this.settingsCache.harnessSettings || {}) },
    }
  }

  /**
   * Returns only the non-sensitive subset of ServerSettings safe for non-admin users.
   */
  getPublicSettingsSnapshot(): Record<string, unknown> {
    const s = this.settingsCache
    return {
      serverName: s.serverName,
      allowPcBridge: s.allowPcBridge,
      allowUserServerPlugins: s.allowUserServerPlugins,
      allowUserHarnesses: s.allowUserHarnesses,
      allowSandboxGitAuth: s.allowSandboxGitAuth !== false,
      subagentsEnabled: s.subagentsEnabled,
      maxSubagentsPerTurn: s.maxSubagentsPerTurn,
      maxSubagentSteps: s.maxSubagentSteps,
      autoCompactEnabled: s.autoCompactEnabled,
      autoCompactAtPct: s.autoCompactAtPct,
      serverAutoUpdatePolicy: s.serverAutoUpdatePolicy,
    }
  }

  async getUserPreferences(userId: string): Promise<UserAgentPreferences> {
    if (!userId) return {}
    const cached = this.userPrefsCache.get(userId)
    if (cached) return { ...cached }
    const row = await this.queryOne<{ preferences_json: string }>(
      "SELECT preferences_json FROM users WHERE id = ?",
      [userId]
    )
    let parsed: UserAgentPreferences = {}
    if (row?.preferences_json) {
      try {
        const obj = JSON.parse(row.preferences_json)
        if (obj && typeof obj === "object") {
          parsed = obj as UserAgentPreferences
          // Legacy: the old single-PC account binding no longer exists
          delete (parsed as Record<string, unknown>).boundPcBridge
        }
      } catch {
        parsed = {}
      }
    }
    this.userPrefsCache.set(userId, parsed)
    return { ...parsed }
  }

  async updateUserPreferences(
    userId: string,
    patch: Partial<UserAgentPreferences>
  ): Promise<UserAgentPreferences> {
    const prev = await this.getUserPreferences(userId)
    const next: UserAgentPreferences = { ...prev }
    if (typeof patch.autoCompactEnabled === "boolean") next.autoCompactEnabled = patch.autoCompactEnabled
    if (typeof patch.autoCompactAtPct === "number" && Number.isFinite(patch.autoCompactAtPct)) {
      next.autoCompactAtPct = Math.max(0.5, Math.min(0.95, patch.autoCompactAtPct))
    }
    if (typeof patch.customSystemPromptPrefix === "string") {
      next.customSystemPromptPrefix = patch.customSystemPromptPrefix.slice(0, 12_000)
    }
    if (
      patch.rotationStrategy &&
      ["highest_quota", "tiered_priority", "round_robin", "lowest_latency"].includes(patch.rotationStrategy)
    ) {
      next.rotationStrategy = patch.rotationStrategy
    }
    if (typeof patch.autoRotateOn429 === "boolean") next.autoRotateOn429 = patch.autoRotateOn429
    if (typeof patch.autoRefreshOn401 === "boolean") next.autoRefreshOn401 = patch.autoRefreshOn401
    if (typeof patch.autoSkipOn403 === "boolean") next.autoSkipOn403 = patch.autoSkipOn403
    if (typeof patch.pluginAutoUpdate === "boolean") next.pluginAutoUpdate = patch.pluginAutoUpdate
    if (typeof patch.appTheme === "string" && patch.appTheme.trim()) {
      next.appTheme = patch.appTheme.trim().slice(0, 40)
    }
    if (patch.appLanguage && ["auto", "ru", "en"].includes(patch.appLanguage)) {
      next.appLanguage = patch.appLanguage
    }
    if (
      patch.clientAutoUpdatePolicy &&
      ["always", "incompatible_only", "manual"].includes(patch.clientAutoUpdatePolicy)
    ) {
      next.clientAutoUpdatePolicy = patch.clientAutoUpdatePolicy
    }
    if (typeof patch.compactUi === "boolean") next.compactUi = patch.compactUi
    if (typeof patch.desktopNotifications === "boolean") next.desktopNotifications = patch.desktopNotifications
    if (typeof patch.defaultModel === "string") next.defaultModel = patch.defaultModel.trim().slice(0, 160)
    if (
      patch.defaultReasoningEffort !== undefined &&
      ["", "minimal", "low", "medium", "high", "xhigh", "max"].includes(patch.defaultReasoningEffort)
    ) {
      next.defaultReasoningEffort = patch.defaultReasoningEffort
    }
    if (
      patch.defaultPermissionMode !== undefined &&
      ["", "ask_always", "ask_smart", "full_access"].includes(patch.defaultPermissionMode)
    ) {
      next.defaultPermissionMode = patch.defaultPermissionMode
    }
    if (typeof patch.cursorSpotlight === "boolean") next.cursorSpotlight = patch.cursorSpotlight
    if (typeof patch.reduceMotion === "boolean") next.reduceMotion = patch.reduceMotion
    if (typeof patch.chatWidth === "string") {
      const rawW = String(patch.chatWidth)
      const normalizedWidth =
        rawW === "narrow" ? "compact" : rawW === "normal" ? "standard" : rawW
      if (["compact", "standard", "wide", "full"].includes(normalizedWidth)) {
        next.chatWidth = normalizedWidth as UserAgentPreferences["chatWidth"]
      }
    }
    if (typeof patch.autoScroll === "boolean") next.autoScroll = patch.autoScroll
    if (typeof patch.autoExpandThinking === "boolean") next.autoExpandThinking = patch.autoExpandThinking
    if (typeof patch.showMessageFooters === "boolean") next.showMessageFooters = patch.showMessageFooters
    if (typeof patch.sendOnEnter === "boolean") next.sendOnEnter = patch.sendOnEnter
    if (typeof patch.soundEffects === "boolean") next.soundEffects = patch.soundEffects
    if (typeof patch.subagentLiveStream === "boolean") next.subagentLiveStream = patch.subagentLiveStream
    if (patch.displayCurrency && ["USD", "EUR", "RUB", "CNY"].includes(patch.displayCurrency)) {
      next.displayCurrency = patch.displayCurrency
    }
    if (patch.notificationPrefs && typeof patch.notificationPrefs === "object" && !Array.isArray(patch.notificationPrefs)) {
      const rawNp = patch.notificationPrefs as Record<string, unknown>
      const prevNp =
        next.notificationPrefs && typeof next.notificationPrefs === "object"
          ? (next.notificationPrefs as Record<string, unknown>)
          : {}
      const mergedNp: Record<string, unknown> = { ...prevNp }
      for (const bKey of ["inAppToasts", "osNotifications", "osOnlyWhenUnfocused", "quietMode"]) {
        if (typeof rawNp[bKey] === "boolean") mergedNp[bKey] = rawNp[bKey]
      }
      if (typeof rawNp.quotaLowThresholdPct === "number" && Number.isFinite(rawNp.quotaLowThresholdPct)) {
        mergedNp.quotaLowThresholdPct = Math.max(1, Math.min(90, Math.round(rawNp.quotaLowThresholdPct)))
      }
      if (typeof rawNp.quotaDeltaPct === "number" && Number.isFinite(rawNp.quotaDeltaPct)) {
        mergedNp.quotaDeltaPct = Math.max(1, Math.min(50, Math.round(rawNp.quotaDeltaPct)))
      }
      if (typeof rawNp.balanceLowThresholdUsd === "number" && Number.isFinite(rawNp.balanceLowThresholdUsd)) {
        mergedNp.balanceLowThresholdUsd = Math.max(0, Math.min(10_000, Number(rawNp.balanceLowThresholdUsd.toFixed(2))))
      }
      if (rawNp.events && typeof rawNp.events === "object" && !Array.isArray(rawNp.events)) {
        const prevEvents =
          prevNp.events && typeof prevNp.events === "object"
            ? (prevNp.events as Record<string, unknown>)
            : {}
        const cleanEvents: Record<string, boolean> = {}
        for (const [k, v] of Object.entries(prevEvents)) {
          if (typeof v === "boolean") cleanEvents[k.slice(0, 64)] = v
        }
        for (const [k, v] of Object.entries(rawNp.events as Record<string, unknown>)) {
          if (typeof v === "boolean") cleanEvents[k.slice(0, 64)] = v
        }
        mergedNp.events = cleanEvents
      }
      next.notificationPrefs = mergedNp
    }
    if (typeof patch.lastSessionId === "string") {
      const cleanSid = patch.lastSessionId.trim().slice(0, 128)
      if (cleanSid) next.lastSessionId = cleanSid
      else delete next.lastSessionId
    }
    if (typeof patch.lastSessionUpdatedAt === "number" && Number.isFinite(patch.lastSessionUpdatedAt) && patch.lastSessionUpdatedAt >= 0) {
      next.lastSessionUpdatedAt = Math.floor(patch.lastSessionUpdatedAt)
    }

    await this.execute("UPDATE users SET preferences_json = ?, updated_at = ? WHERE id = ?", [
      JSON.stringify(next),
      new Date().toISOString(),
      userId,
    ])
    this.userPrefsCache.set(userId, next)
    return { ...next }
  }

  async getEffectiveAgentSettings(userId: string): Promise<EffectiveAgentSettings> {
    const srv = this.settingsCache
    const prefs = await this.getUserPreferences(userId)
    const rawWidth = String(prefs.chatWidth || "standard")
    const chatWidth: EffectiveAgentSettings["chatWidth"] =
      rawWidth === "compact" || rawWidth === "narrow"
        ? "compact"
        : rawWidth === "wide"
          ? "wide"
          : rawWidth === "full"
            ? "full"
            : "standard"
    return {
      autoCompactEnabled: prefs.autoCompactEnabled ?? srv.autoCompactEnabled,
      autoCompactAtPct: prefs.autoCompactAtPct ?? srv.autoCompactAtPct,
      customSystemPromptPrefix: prefs.customSystemPromptPrefix ?? "",
      globalSystemPromptPrefix: srv.customSystemPromptPrefix || "",
      rotationStrategy: prefs.rotationStrategy ?? srv.rotationStrategy,
      autoRotateOn429: prefs.autoRotateOn429 ?? srv.autoRotateOn429,
      autoRefreshOn401: prefs.autoRefreshOn401 ?? srv.autoRefreshOn401,
      autoSkipOn403: prefs.autoSkipOn403 ?? srv.autoSkipOn403,
      pluginAutoUpdate: prefs.pluginAutoUpdate ?? true,
      appTheme: prefs.appTheme || "obsidian",
      appLanguage: prefs.appLanguage || "auto",
      clientAutoUpdatePolicy: prefs.clientAutoUpdatePolicy || "incompatible_only",
      compactUi: prefs.compactUi ?? false,
      desktopNotifications: prefs.desktopNotifications ?? true,
      defaultModel: prefs.defaultModel || "",
      defaultReasoningEffort: prefs.defaultReasoningEffort || "",
      defaultPermissionMode: prefs.defaultPermissionMode ?? "",
      cursorSpotlight: prefs.cursorSpotlight ?? true,
      reduceMotion: prefs.reduceMotion ?? false,
      chatWidth,
      autoScroll: prefs.autoScroll ?? true,
      autoExpandThinking: prefs.autoExpandThinking ?? false,
      showMessageFooters: prefs.showMessageFooters ?? true,
      sendOnEnter: prefs.sendOnEnter ?? true,
      soundEffects: prefs.soundEffects ?? false,
      subagentLiveStream: prefs.subagentLiveStream ?? true,
      displayCurrency: prefs.displayCurrency || "USD",
      ...(prefs.notificationPrefs ? { notificationPrefs: prefs.notificationPrefs } : {}),
    }
  }

  async updateSettings(patch: Partial<ServerSettings>): Promise<ServerSettings> {
    const sanitizedPatch: Partial<ServerSettings> = { ...patch }
    if (typeof sanitizedPatch.autoCompactAtPct === "number" && Number.isFinite(sanitizedPatch.autoCompactAtPct)) {
      sanitizedPatch.autoCompactAtPct = Math.max(0.5, Math.min(0.95, sanitizedPatch.autoCompactAtPct))
    }
    if (typeof sanitizedPatch.maxSubagentSteps === "number" && Number.isFinite(sanitizedPatch.maxSubagentSteps)) {
      sanitizedPatch.maxSubagentSteps = Math.max(0, Math.round(sanitizedPatch.maxSubagentSteps))
    }
    if (typeof sanitizedPatch.maxSubagentsPerTurn === "number" && Number.isFinite(sanitizedPatch.maxSubagentsPerTurn)) {
      sanitizedPatch.maxSubagentsPerTurn = Math.max(0, Math.round(sanitizedPatch.maxSubagentsPerTurn))
    }
    if (typeof sanitizedPatch.maxTerminalsPerSession === "number" && Number.isFinite(sanitizedPatch.maxTerminalsPerSession)) {
      sanitizedPatch.maxTerminalsPerSession = Math.max(0, Math.round(sanitizedPatch.maxTerminalsPerSession))
    }
    if (typeof sanitizedPatch.maxConcurrentRunsPerUser === "number" && Number.isFinite(sanitizedPatch.maxConcurrentRunsPerUser)) {
      sanitizedPatch.maxConcurrentRunsPerUser = Math.max(0, Math.round(sanitizedPatch.maxConcurrentRunsPerUser))
    }
    const merged: ServerSettings = {
      ...this.settingsCache,
      ...sanitizedPatch,
    }
    const now = new Date().toISOString()
    await this.execute(
      `INSERT INTO server_settings (key, value_json, updated_at) VALUES ('core', ?, ?)
       ON CONFLICT (key) DO UPDATE SET value_json = excluded.value_json, updated_at = excluded.updated_at`,
      [JSON.stringify(merged), now]
    )
    this.settingsCache = merged
    return { ...merged }
  }

  async addAuditLog(params: {
    actorUserId: string
    action: string
    targetType: string
    targetId?: string
    details?: Record<string, unknown>
    ipAddress?: string
  }): Promise<void> {
    await this.execute(
      `INSERT INTO audit_logs (id, timestamp, actor_user_id, action, target_type, target_id, details_json, ip_address)
       VALUES (?, ?, ?, ?, ?, ?, ?, ?)`,
      [
        generateId("aud"),
        new Date().toISOString(),
        params.actorUserId,
        params.action,
        params.targetType,
        params.targetId || "",
        JSON.stringify(params.details || {}),
        params.ipAddress || "",
      ]
    )
  }

  async close(): Promise<void> {
    await this.driver.close()
  }
}
