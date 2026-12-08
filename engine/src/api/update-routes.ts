import { randomUUID } from "node:crypto"
import type { FastifyInstance } from "fastify"
import type { EngineEnv } from "../config/env.js"
import {
  areVersionsCompatible,
  compareTwoDigitVersions,
  ENGINE_VERSION,
  findLatestCommonRelease,
  parseTwoDigitVersion,
} from "../config/version.js"

export interface ReleaseDescriptor {
  tag: string
  version: string
  major: number
  minor: number
  publishedAt: string
  url: string
  notes?: string
  assets?: Array<{ name: string; downloadUrl: string; size: number }>
}
import type { EngineDatabase } from "../db/database.js"
import type { EventBus } from "../events/bus.js"
import type { AuthService } from "../security/auth.js"
import { ServerSelfUpdater } from "../updater/self-updater.js"

const DESKTOP_REPO = "lesgravity/Lessgravity"
const ENGINE_REPO = "lesgravity/lessgravity-engine"
const DOCKER_IMAGE = "ghcr.io/lesgravity/lessgravity-engine"

interface ReleaseCacheEntry {
  fetchedAt: number
  desktopReleases: ReleaseDescriptor[]
  engineReleases: ReleaseDescriptor[]
  error?: string
}

let releaseCache: ReleaseCacheEntry | null = null
const CACHE_TTL_MS = 15 * 60_000

async function fetchRepoReleases(repo: string): Promise<ReleaseDescriptor[]> {
  const res = await fetch(`https://api.github.com/repos/${repo}/releases?per_page=25`, {
    headers: {
      Accept: "application/vnd.github+json",
      "User-Agent": `Lessgravity-Engine/${ENGINE_VERSION}`,
    },
    signal: AbortSignal.timeout(10_000),
  })
  if (!res.ok) {
    throw new Error(`GitHub API ${repo} returned HTTP ${res.status}`)
  }
  const items = (await res.json()) as Array<{
    tag_name?: string
    html_url?: string
    published_at?: string
    draft?: boolean
    prerelease?: boolean
    body?: string
    assets?: Array<{ name?: string; browser_download_url?: string; size?: number }>
  }>
  const out: ReleaseDescriptor[] = []
  for (const r of items) {
    if (r.draft || r.prerelease || !r.tag_name) continue
    const parsed = parseTwoDigitVersion(r.tag_name)
    if (parsed.major <= 0) continue
    out.push({
      tag: r.tag_name,
      version: parsed.display,
      major: parsed.major,
      minor: parsed.minor,
      publishedAt: r.published_at || "",
      url: r.html_url || `https://github.com/${repo}/releases/tag/${r.tag_name}`,
      notes: (r.body || "").slice(0, 1200),
      assets: (r.assets || []).map((a) => ({
        name: String(a.name || ""),
        downloadUrl: String(a.browser_download_url || ""),
        size: Number(a.size || 0),
      })),
    })
  }
  return out.sort((a, b) => compareTwoDigitVersions(b.version, a.version))
}

async function getCachedReleases(force = false): Promise<ReleaseCacheEntry> {
  if (!force && releaseCache && Date.now() - releaseCache.fetchedAt < CACHE_TTL_MS) {
    return releaseCache
  }
  try {
    const [desktopReleases, engineReleases] = await Promise.all([
      fetchRepoReleases(DESKTOP_REPO).catch((): ReleaseDescriptor[] => []),
      fetchRepoReleases(ENGINE_REPO).catch((): ReleaseDescriptor[] => []),
    ])
    // Ensure current engine version is always visible in the engine release catalog
    const curParsed = parseTwoDigitVersion(ENGINE_VERSION)!
    if (!engineReleases.some((r) => r.version === ENGINE_VERSION)) {
      engineReleases.unshift({
        tag: `v${ENGINE_VERSION}`,
        version: ENGINE_VERSION,
        major: curParsed.major,
        minor: curParsed.minor,
        publishedAt: new Date().toISOString(),
        url: `https://github.com/${ENGINE_REPO}/releases`,
      })
    }
    releaseCache = {
      fetchedAt: Date.now(),
      desktopReleases,
      engineReleases,
    }
    return releaseCache
  } catch (err) {
    return {
      fetchedAt: Date.now(),
      desktopReleases: releaseCache?.desktopReleases || [],
      engineReleases: releaseCache?.engineReleases || [],
      error: err instanceof Error ? err.message : String(err),
    }
  }
}

export function registerUpdateRoutes(
  app: FastifyInstance,
  deps: {
    env: EngineEnv
    database: EngineDatabase
    authService: AuthService
    bus: EventBus
  }
): void {
  const { env, database, authService, bus } = deps
  const selfUpdater = new ServerSelfUpdater(env.port)
  const bootId = randomUUID()

  app.get("/api/updates/status", { preHandler: authService.requireAuth }, async (req) => {
    const q = req.query as { clientVersion?: string; force?: string }
    const settings = database.getSettings()
    const clientVersionRaw = (q.clientVersion || "").trim()
    const clientParsed = clientVersionRaw ? parseTwoDigitVersion(clientVersionRaw) : null
    const serverParsed = parseTwoDigitVersion(ENGINE_VERSION)
    const clientVersion = clientParsed && clientParsed.major > 0 ? clientParsed.display : null

    const compatible = clientVersion ? areVersionsCompatible(clientVersion, ENGINE_VERSION) : true

    const catalog = await getCachedReleases(q.force === "1" || q.force === "true")
    const common = findLatestCommonRelease(
      catalog.desktopReleases.map((r) => r.version),
      catalog.engineReleases.map((r) => r.version)
    )
    const latestDesktop = catalog.desktopReleases[0] || null
    const latestEngine = catalog.engineReleases[0] || null

    const clientUpdateAvailable =
      Boolean(clientVersion && latestDesktop && compareTwoDigitVersions(latestDesktop.version, clientVersion) > 0)
    const serverUpdateAvailable =
      Boolean(latestEngine && compareTwoDigitVersions(latestEngine.version, ENGINE_VERSION) > 0)

    const targetCommonTag = common?.serverVersion || latestEngine?.version || ENGINE_VERSION
    const selfUpdateSupported = await selfUpdater.isSupported()

    return {
      serverVersion: ENGINE_VERSION,
      serverMajor: serverParsed.major,
      serverMinor: serverParsed.minor,
      clientVersion,
      compatible,
      requiresSyncUpdate: !compatible,
      reason: !compatible
        ? `Несовместимые версии: клиент v${clientVersion} и сервер v${ENGINE_VERSION}. Рекомендуется обновиться до общей версии v${targetCommonTag}.`
        : clientUpdateAvailable || serverUpdateAvailable
          ? "Доступно обновление (текущие версии совместимы, обновление необязательно)."
          : "Установлена актуальная совместимая версия.",
      recommendedCommonVersion: targetCommonTag,
      recommendedClientVersion: common?.clientVersion || latestDesktop?.version || clientVersion || ENGINE_VERSION,
      recommendedServerVersion: common?.serverVersion || latestEngine?.version || ENGINE_VERSION,
      commonRelease: common,
      latestDesktop,
      latestEngine,
      clientUpdateAvailable,
      serverUpdateAvailable,
      availableDesktopVersions: catalog.desktopReleases.slice(0, 15),
      availableEngineVersions: catalog.engineReleases.slice(0, 15),
      serverAutoUpdateEnabled: settings.serverAutoUpdateEnabled !== false,
      serverAutoUpdatePolicy:
        settings.serverAutoUpdatePolicy ||
        (settings.serverAutoUpdateEnabled === false ? "manual" : "incompatible_only"),
      pinnedServerVersion: settings.pinnedServerVersion || "",
      dockerImage: DOCKER_IMAGE,
      isLocalDeploy: env.isLocalDeploy,
      selfUpdateSupported,
      bootId,
      serverUpdateProgress: selfUpdater.getProgress(),
      checkedAt: new Date(catalog.fetchedAt).toISOString(),
      fetchError: catalog.error || null,
    }
  })

  app.get("/api/updates/server-progress", { preHandler: authService.requireAuth }, async () => {
    const supported = await selfUpdater.isSupported()
    return {
      supported,
      bootId,
      serverVersion: ENGINE_VERSION,
      progress: selfUpdater.getProgress(),
    }
  })

  app.post("/api/updates/apply-server", { preHandler: authService.requireAdmin }, async (req, reply) => {
    const body = (req.body || {}) as { targetVersion?: string }
    const rawTag = String(body.targetVersion || "latest").trim().replace(/^v/i, "") || "latest"
    if (!/^[a-zA-Z0-9._-]{1,40}$/.test(rawTag)) {
      return reply.code(400).send({ error: "Некорректный формат версии сервера" })
    }
    const supported = await selfUpdater.isSupported()
    if (!supported) {
      return reply.code(409).send({
        ok: false,
        supported: false,
        error: "На этом сервере не включён доступ контейнера к Docker Engine для самообновления.",
      })
    }

    const current = selfUpdater.getProgress()
    if (["pulling", "preparing", "restarting"].includes(current.status)) {
      return { ok: true, alreadyRunning: true, bootId, serverVersion: ENGINE_VERSION, progress: current }
    }

    await database.addAuditLog({
      actorUserId: req.auth!.userId,
      action: "updates.apply_server",
      targetType: "server",
      details: { targetVersion: rawTag },
      ipAddress: req.ip,
    })

    // Fire and forget so large image pulls never hit HTTP request timeouts; clients poll /api/updates/server-progress
    selfUpdater.applyUpdate(rawTag).catch(() => {})
    return {
      ok: true,
      started: true,
      bootId,
      serverVersion: ENGINE_VERSION,
      targetVersion: rawTag,
      image: `${DOCKER_IMAGE}:${rawTag}`,
      progress: selfUpdater.getProgress(),
    }
  })

  app.patch("/api/updates/config", { preHandler: authService.requireAdmin }, async (req) => {
    const body = (req.body || {}) as {
      serverAutoUpdateEnabled?: boolean
      serverAutoUpdatePolicy?: "always" | "incompatible_only" | "manual"
      pinnedServerVersion?: string
    }
    const patch: Record<string, unknown> = {}
    if (
      body.serverAutoUpdatePolicy &&
      ["always", "incompatible_only", "manual"].includes(body.serverAutoUpdatePolicy)
    ) {
      patch.serverAutoUpdatePolicy = body.serverAutoUpdatePolicy
      patch.serverAutoUpdateEnabled = body.serverAutoUpdatePolicy !== "manual"
    } else if (typeof body.serverAutoUpdateEnabled === "boolean") {
      patch.serverAutoUpdateEnabled = body.serverAutoUpdateEnabled
      patch.serverAutoUpdatePolicy = body.serverAutoUpdateEnabled ? "incompatible_only" : "manual"
    }
    if (typeof body.pinnedServerVersion === "string") {
      patch.pinnedServerVersion = body.pinnedServerVersion.trim().replace(/^v/i, "")
    }
    const updated = await database.updateSettings(patch)
    await database.addAuditLog({
      actorUserId: req.auth!.userId,
      action: "updates.config",
      targetType: "server_settings",
      details: patch,
      ipAddress: req.ip,
    })
    bus.publish({
      type: "settings.updated",
      userId: null,
      payload: { settings: updated },
    })
    return {
      ok: true,
      serverAutoUpdateEnabled: updated.serverAutoUpdateEnabled,
      serverAutoUpdatePolicy: updated.serverAutoUpdatePolicy,
      pinnedServerVersion: updated.pinnedServerVersion,
    }
  })

  app.post("/api/updates/plan-server", { preHandler: authService.requireAdmin }, async (req) => {
    const body = (req.body || {}) as { targetVersion?: string }
    const targetTag = (body.targetVersion || "latest").trim().replace(/^v/i, "") || "latest"
    const imageRef = `${DOCKER_IMAGE}:${targetTag}`
    await database.updateSettings({
      pinnedServerVersion: targetTag === "latest" ? "" : targetTag,
    })
    return {
      ok: true,
      targetVersion: targetTag,
      image: imageRef,
      dockerCommands: [
        `docker pull ${imageRef}`,
        `LESSGRAVITY_IMAGE_TAG=${targetTag} docker compose up -d --force-recreate lessgravity-engine`,
      ],
      standaloneCommand: `docker pull ${imageRef} && docker stop lessgravity-engine && docker rm lessgravity-engine`,
    }
  })
}
