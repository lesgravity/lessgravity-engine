import cors from "@fastify/cors"
import fastifyStatic from "@fastify/static"
import websocket from "@fastify/websocket"
import Fastify, { type FastifyInstance } from "fastify"
import { existsSync } from "node:fs"
import { join } from "node:path"
import { PcBridgeHub } from "./agent/pc-bridge.js"
import { QueueTriggerScheduler } from "./agent/queue-scheduler.js"
import { AgentSessionRunner } from "./agent/runner.js"
import { SessionGitManager } from "./agent/session-git.js"
import { SandboxManager } from "./agent/sandbox.js"
import { getSandboxIsolationDiagnostics, hardenServerSandboxHost } from "./agent/sandbox-jail.js"
import { TerminalManager } from "./agent/terminal-manager.js"
import { registerAdminAndManagementRoutes } from "./api/admin-routes.js"
import { registerGitRoutes } from "./api/git-routes.js"
import { registerHarnessRoutes } from "./api/harness-routes.js"
import { registerMcpRoutes } from "./api/mcp-routes.js"
import { registerPluginRoutes } from "./api/plugin-routes.js"
import { registerSessionAndBridgeRoutes } from "./api/session-routes.js"
import { registerTemplateRoutes } from "./api/template-routes.js"
import { registerUpdateRoutes } from "./api/update-routes.js"
import { loadEnv, type EngineEnv } from "./config/env.js"
import { ENGINE_VERSION } from "./config/version.js"
import { EngineDatabase } from "./db/database.js"
import { EventBus } from "./events/bus.js"
import { registerGatewayMcpRoutes } from "./gateway/mcp-routes.js"
import { registerGatewayRoutes } from "./gateway/routes.js"
import { HarnessManager } from "./harnesses/manager.js"
import { ProxyManager } from "./network/proxy-manager.js"
import { PluginManager } from "./plugins/manager.js"
import { McpServerManager } from "./plugins/mcp-manager.js"
import { PluginRuntimeHost } from "./plugins/runtime-host.js"
import { AccountManager } from "./providers/accounts.js"
import { OAuthManager } from "./providers/oauth.js"
import { pricingRegistry } from "./providers/pricing.js"
import { GatewayRouter } from "./providers/router.js"
import { AuthService } from "./security/auth.js"
import { CryptoVault } from "./security/crypto.js"
import { GitAuthService } from "./security/git-auth.js"

export interface EngineServerBundle {
  app: FastifyInstance
  env: EngineEnv
  database: EngineDatabase
  authService: AuthService
  proxies: ProxyManager
  accounts: AccountManager
  router: GatewayRouter
  pcBridge: PcBridgeHub
  terminals: TerminalManager
  plugins: PluginManager
  mcpServers: McpServerManager
  pluginRuntime: PluginRuntimeHost
  harnesses: HarnessManager
  gitAuth: GitAuthService
  sessionGit: SessionGitManager
  queueScheduler: QueueTriggerScheduler
  sessions: AgentSessionRunner
  close: () => Promise<void>
}

export async function createEngineServer(envOverride?: Partial<EngineEnv>): Promise<EngineServerBundle> {
  const env: EngineEnv = { ...loadEnv(envOverride), ...(envOverride || {}) }
  const vault = new CryptoVault(env.encryptionSecret)
  const database = await EngineDatabase.create(env)
  await pricingRegistry.attachDatabase(database)
  if (env.logLevel !== "silent") {
    pricingRegistry.startBackgroundRefresh()
  }
  const bus = new EventBus()
  const authService = new AuthService(env, database)
  const proxies = new ProxyManager(env, database, vault, bus)
  const accounts = new AccountManager(database, vault, proxies, bus)
  const oauth = new OAuthManager(database, proxies, accounts)
  accounts.setTokenRefresher((acc) => oauth.refreshAccountToken(acc))
  accounts.setTokenLifecycle((acc, opts) => oauth.ensureFreshAccountToken(acc, opts))
  const router = new GatewayRouter(database, accounts, oauth, proxies, bus)
  const hostHardening = hardenServerSandboxHost(env.dataDir, env.sandboxRoot)
  const sandboxDiag = getSandboxIsolationDiagnostics()
  if (env.logLevel !== "silent") {
    console.log(
      `[sandbox] isolation=${sandboxDiag.effectiveMode} bwrap=${sandboxDiag.bwrapAvailable}` +
        `${sandboxDiag.bwrapAvailable ? `(${sandboxDiag.bwrapUseUserNs ? "userns" : "direct"}/${sandboxDiag.bwrapProcMode})` : ""}` +
        ` uidJail=${sandboxDiag.uidIsolationAvailable}` +
        `${hostHardening.hardened ? ` hardenedWorkspaces=${hostHardening.workspacesHardened}` : ""}` +
        `${sandboxDiag.bwrapError && process.platform === "linux" ? ` bwrapReason=${sandboxDiag.bwrapError}` : ""}`
    )
  }
  const sandbox = new SandboxManager(env, database)
  await sandbox.hydrateScopeCache()
  const pcBridge = new PcBridgeHub(database, bus)
  const terminals = new TerminalManager(database, pcBridge, bus)
  const gitAuth = new GitAuthService(database, vault, env)
  await gitAuth.warmCache()
  terminals.setSandboxGitHooks({
    getEnv: ({ userId, isAdmin }) => gitAuth.buildSandboxGitEnv({ userId, isAdmin: Boolean(isAdmin) }),
    redact: (_userId, text) => gitAuth.redactSecrets(text),
  })
  const plugins = new PluginManager(database, bus)
  await plugins.seedBuiltins()
  const mcpServers = new McpServerManager(database, vault, bus)
  const harnesses = new HarnessManager(database, bus, env)
  await harnesses.initialize()
  const sessions = new AgentSessionRunner(database, router, sandbox, pcBridge, bus, terminals, plugins)
  sessions.setMcpServers(mcpServers)
  sessions.setGitAuth(gitAuth)
  sessions.setHarnessDeps({
    harnesses,
    authService,
    enginePort: env.port,
    dataDir: env.dataDir,
  })
  const sessionGit = new SessionGitManager(sessions, gitAuth, router, bus, pcBridge)
  sessions.setSessionGit(sessionGit)
  const queueScheduler = new QueueTriggerScheduler(database, bus, sessions, accounts, pcBridge, authService)
  sessions.setQueueScheduler(queueScheduler)
  const pluginRuntime = new PluginRuntimeHost({
    env,
    database,
    bus,
    getSessions: () => sessions,
    getRouter: () => router,
    getPcBridge: () => pcBridge,
    getPluginById: (id) => plugins.getById(id),
    getUserPluginSettings: (pluginId, userId) => plugins.getUserPluginSettings(pluginId, userId),
  })
  plugins.attachRuntimeHost(pluginRuntime)
  router.setPluginRuntime(pluginRuntime)
  accounts.setPluginRuntime(pluginRuntime)
  oauth.setPluginRuntime(pluginRuntime)
  try {
    const enabledServerPlugins = await plugins.listAllEnabledServerPlugins()
    await pluginRuntime.startAllEnabled(enabledServerPlugins)
  } catch (err) {
    console.warn("[plugins] startup sync warning:", err instanceof Error ? err.message : err)
  }

  // Any run that was in flight died with the previous process -> never leave sessions stuck in "running".
  try {
    await sessions.recoverInterruptedSessions()
  } catch (err) {
    console.log(`[sessions] stale run recovery failed: ${err instanceof Error ? err.message : String(err)}`)
  }

  await proxies.initialize()
  // Enforce strict 1-proxy / 1-exit-IP per provider on startup by clearing any legacy colliding sticky bindings.
  try {
    const dedup = await accounts.deduplicateSameServiceStickyProxies()
    if (dedup.clearedCount > 0 && env.logLevel !== "silent") {
      console.log(`[accounts] deduplicated ${dedup.clearedCount} conflicting same-service sticky proxy binding(s)`)
    }
  } catch (err) {
    console.warn("[accounts] sticky proxy deduplication skipped:", err instanceof Error ? err.message : err)
  }
  // Clean up fake auto-imported projects (e.g. ~/.zcode/workspace/draft-* / default) and give
  // detached standalone sessions their own private sandbox directory instead of stale proj_* dirs.
  try {
    const cleaned = await sessions.cleanupFakeImportedProjectsAndOrphanSandboxes()
    if (
      cleaned.fakeProjectsRemoved > 0 ||
      cleaned.sandboxesMigrated > 0 ||
      cleaned.workingDirsCleaned > 0
    ) {
      console.log(
        `[sandbox] cleanup: ${cleaned.fakeProjectsRemoved} fake project(s) removed, ` +
          `${cleaned.sandboxesMigrated} standalone sandbox(es) migrated, ${cleaned.workingDirsCleaned} stale workingDir(s) cleared`
      )
    }
  } catch (err) {
    console.warn("[sandbox] fake-project cleanup skipped:", err instanceof Error ? err.message : err)
  }
  // Sessions of one project share a single sandbox workspace + temp folder: migrate legacy per-session dirs.
  try {
    const migrated = await sandbox.migrateToProjectScopes()
    if (migrated.sessionsMigrated > 0 || migrated.tempDirsMerged > 0) {
      console.log(
        `[sandbox] project scopes: ${migrated.sessionsMigrated} session(s) migrated, ${migrated.tempDirsMerged} temp dir(s) merged`
      )
    }
  } catch (err) {
    console.warn("[sandbox] project scope migration skipped:", err instanceof Error ? err.message : err)
  }
  // Remove legacy physical `<workspace>/temp/` folders BEFORE personal-temp retirement so stale
  // root MEMORY.md/PLAN.md files from legacy workspace temp/ are migrated & retired in one pass.
  try {
    const legacyTemp = sandbox.cleanupLegacyWorkspaceTempDirs()
    if (legacyTemp.cleanedWorkspaces > 0) {
      console.log(
        `[sandbox] legacy workspace temp cleanup: ${legacyTemp.cleanedWorkspaces} workspace(s), ${legacyTemp.migratedFiles} file(s)`
      )
    }
  } catch (err) {
    console.warn("[sandbox] legacy workspace temp cleanup skipped:", err instanceof Error ? err.message : err)
  }
  // Personal agent files (PLAN.md / MEMORY.md) are per-session: seed them from the shared notes once.
  try {
    const seeded = await sandbox.migratePersonalTempFiles()
    if (seeded.sessionsSeeded > 0 || seeded.legacyRootsRetired > 0) {
      console.log(
        `[sandbox] personal temp migration: ${seeded.sessionsSeeded} session(s) seeded, ` +
          `${seeded.legacyRootsRetired} legacy root note(s) retired`
      )
    }
  } catch (err) {
    console.warn("[sandbox] personal temp migration skipped:", err instanceof Error ? err.message : err)
  }
  // Prune orphaned workspace/temp dirs & dead nested `sess_*` folders on boot.
  try {
    const pruned = await sessions.pruneOrphanDirsOnBoot()
    if (
      pruned.removedWorkspaces > 0 ||
      pruned.removedTempDirs > 0 ||
      pruned.removedNestedSessionDirs > 0
    ) {
      console.log(
        `[sandbox] orphan cleanup: ${pruned.removedWorkspaces} workspace(s), ` +
          `${pruned.removedTempDirs} temp dir(s), ${pruned.removedNestedSessionDirs} nested session temp(s)`
      )
    }
  } catch (err) {
    console.warn("[sandbox] orphan cleanup skipped:", err instanceof Error ? err.message : err)
  }
  if (env.logLevel !== "silent") {
    plugins.startAutoUpdateLoop()
    // Required plugins (antigravity-fix): auto-install / migrate in the background (skipped in silent test runs)
    if (process.env.LESSGRAVITY_SKIP_REQUIRED_PLUGINS !== "1") void plugins.ensureRequiredPlugins()
  }
  accounts.startActiveQuotaRefresher(30_000, () => {
    const s = database.getSettings()
    return {
      enabled: s.autoQuotaRefreshEnabled !== false,
      intervalMs: Math.max(60_000, Number(s.quotaPollIntervalSec || 300) * 1000),
    }
  })

  await queueScheduler.start(env.logLevel === "silent" ? 0 : 15_000)

  const app = Fastify({
    logger: env.logLevel === "silent" ? false : { level: env.logLevel },
    bodyLimit: env.maxBodyMb * 1024 * 1024,
  })

  await app.register(cors, {
    origin: true,
    credentials: true,
    methods: ["GET", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"],
  })
  await app.register(websocket, {
    options: { maxPayload: 64 * 1024 * 1024 },
  })

  // Public health endpoint (never exposes secrets!)
  app.get("/health", async () => ({
    status: "ok",
    service: "lessgravity-engine",
    serverName: database.getSettings().serverName,
    version: ENGINE_VERSION,
    database: database.getBackendInfo(),
    uptimeSec: Math.round(process.uptime()),
    isLocalDeploy: env.isLocalDeploy,
    singboxRunning: proxies.singbox.getStatus().running,
    sandboxIsolation: getSandboxIsolationDiagnostics(),
  }))

  registerGatewayRoutes(app, authService, router)
  registerGatewayMcpRoutes(app, { authService, agentRunner: sessions })
  registerAdminAndManagementRoutes(app, {
    env,
    database,
    authService,
    accounts,
    oauth,
    proxies,
    router,
    pcBridge,
    sessions,
    bus,
  })
  registerSessionAndBridgeRoutes(app, {
    authService,
    sessions,
    sandbox,
    pcBridge,
    bus,
    database,
  })
  registerPluginRoutes(app, {
    authService,
    plugins,
    pluginRuntime,
    database,
  })
  registerMcpRoutes(app, {
    authService,
    mcpServers,
    mcpRuntime: sessions.getMcpRuntime(),
    pcBridge,
    database,
    env,
  })
  registerHarnessRoutes(app, {
    harnesses,
    authService,
    database,
    pcBridge,
  })
  registerGitRoutes(app, {
    authService,
    gitAuth,
    database,
    pcBridge,
    sessions,
    sessionGit,
  })
  registerTemplateRoutes(app, {
    authService,
    database,
  })
  const updateRoutes = registerUpdateRoutes(app, {
    env,
    database,
    authService,
    bus,
    getActiveRunCount: () => sessions.getActiveRunCount(),
  })

  // Serve built Lessgravity Web UI / Admin Console if bundled into webDistDir
  if (existsSync(join(env.webDistDir, "index.html"))) {
    await app.register(fastifyStatic, {
      root: env.webDistDir,
      prefix: "/",
    })
    app.setNotFoundHandler((req, reply) => {
      if (req.url.startsWith("/api/") || req.url.startsWith("/v1/") || req.url.startsWith("/v1beta/")) {
        reply.code(404).send({ error: { message: `Route not found: ${req.method} ${req.url}` } })
        return
      }
      reply.sendFile("index.html")
    })
  }

  return {
    app,
    env,
    database,
    authService,
    proxies,
    accounts,
    router,
    pcBridge,
    terminals,
    plugins,
    mcpServers,
    pluginRuntime,
    harnesses,
    gitAuth,
    sessionGit,
    queueScheduler,
    sessions,
    close: async () => {
      queueScheduler.stop()
      updateRoutes.stopAutoUpdateLoop()
      plugins.stopAutoUpdateLoop()
      await pluginRuntime.shutdownAll()
      pricingRegistry.stopBackgroundRefresh()
      accounts.stopActiveQuotaRefresher()
      terminals.shutdownAll()
      proxies.shutdown()
      app.server.closeAllConnections?.()
      await app.close()
      await database.close()
    },
  }
}

const isEntrypoint =
  import.meta.url === `file://${process.argv[1]}` ||
  process.argv[1]?.endsWith("dist/index.js") ||
  process.argv[1]?.endsWith("src/index.ts")

if (isEntrypoint) {
  createEngineServer()
    .then(async (bundle) => {
      await bundle.app.listen({ host: bundle.env.host, port: bundle.env.port })
      console.log(
        `[Lessgravity Engine] Listening on http://${bundle.env.host}:${bundle.env.port} (Admin key source: ${bundle.env.adminKeySource})`
      )

      const shutdown = async () => {
        console.log("[Lessgravity Engine] Shutting down gracefully...")
        await bundle.close()
        process.exit(0)
      }
      process.on("SIGINT", shutdown)
      process.on("SIGTERM", shutdown)
    })
    .catch((err) => {
      console.error("[Lessgravity Engine] Fatal startup error:", err)
      process.exit(1)
    })
}
