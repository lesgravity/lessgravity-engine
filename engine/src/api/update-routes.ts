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
import type { EngineDatabase } from "../db/database.js"
import type { EventBus } from "../events/bus.js"
import type { AuthService } from "../security/auth.js"
import { ServerSelfUpdater } from "../updater/self-updater.js"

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

const DESKTOP_REPO = "lesgravity/Lessgravity"
const ENGINE_REPO = "lesgravity/lessgravity-engine"
const DOCKER_IMAGE = "ghcr.io/lesgravity/lessgravity-engine"

interface ReleaseCacheEntry {
  fetchedAt: number
  desktopReleases: ReleaseDescriptor[]
  engineReleases: ReleaseDescriptor[]
  error?: string
  partialFailure?: boolean
}

let releaseCache: ReleaseCacheEntry | null = null
const repoEtagCache = new Map<string, { etag: string; releases: ReleaseDescriptor[] }>()
const CACHE_TTL_MS = 3 * 60_000
const ERROR_RETRY_TTL_MS = 60_000
const SERVER_AUTO_UPDATE_INITIAL_DELAY_MS = 45_000
const SERVER_AUTO_UPDATE_POLL_MS = 5 * 60_000
const SERVER_AUTO_UPDATE_FAIL_BACKOFF_MS = 10 * 60_000

/**
 * Parses GitHub's public Atom releases feed (`https://github.com/<owner>/<repo>/releases.atom`).
 * Unlike `api.github.com` (60 unauthenticated requests/hour per IP), the Atom feed has no REST API
 * rate-limit cap and works reliably even when an IP's unauthenticated API quota is exhausted.
 */
export function parseGitHubReleasesAtom(xml: string, repo: string): ReleaseDescriptor[] {
  const out: ReleaseDescriptor[] = []
  const seenVersions = new Set<string>()
  const entryRe = /<entry\b[^>]*>([\s\S]*?)<\/entry>/gi
  let m: RegExpExecArray | null
  while ((m = entryRe.exec(xml)) !== null) {
    const block = m[1]
    const tagMatch = /href=["'][^"']*\/releases\/tag\/([^"'?#\s]+)["']/i.exec(block)
    if (!tagMatch?.[1]) continue
    let tag = tagMatch[1]
    try {
      tag = decodeURIComponent(tag)
    } catch {
      // keep raw tag
    }
    if (/(?:alpha|beta|rc|dev|nightly|canary|pre)/i.test(tag)) continue
    const parsed = parseTwoDigitVersion(tag)
    if (parsed.major <= 0 || seenVersions.has(parsed.display)) continue
    seenVersions.add(parsed.display)
    const updatedMatch = /<updated>([^<]+)<\/updated>/i.exec(block)
    out.push({
      tag,
      version: parsed.display,
      major: parsed.major,
      minor: parsed.minor,
      publishedAt: updatedMatch?.[1]?.trim() || "",
      url: `https://github.com/${repo}/releases/tag/${encodeURIComponent(tag)}`,
    })
  }
  return out.sort((a, b) => compareTwoDigitVersions(b.version, a.version))
}

async function fetchRepoReleasesViaAtom(repo: string): Promise<ReleaseDescriptor[]> {
  const res = await fetch(`https://github.com/${repo}/releases.atom`, {
    headers: {
      Accept: "application/atom+xml, application/xml, text/xml",
      "User-Agent": `Lessgravity-Engine/${ENGINE_VERSION}`,
    },
    signal: AbortSignal.timeout(10_000),
  })
  if (!res.ok) {
    throw new Error(`GitHub Atom ${repo} returned HTTP ${res.status}`)
  }
  const xml = await res.text()
  const parsed = parseGitHubReleasesAtom(xml, repo)
  if (parsed.length === 0) {
    throw new Error(`GitHub Atom ${repo} returned no parseable releases`)
  }
  return parsed
}

async function fetchRepoLatestRedirect(repo: string): Promise<ReleaseDescriptor[]> {
  const res = await fetch(`https://github.com/${repo}/releases/latest`, {
    method: "HEAD",
    redirect: "manual",
    headers: { "User-Agent": `Lessgravity-Engine/${ENGINE_VERSION}` },
    signal: AbortSignal.timeout(8_000),
  })
  const loc = res.headers.get("location") || ""
  const m = /\/releases\/tag\/([^/?#\s]+)/i.exec(loc)
  if (!m?.[1]) {
    throw new Error(`GitHub latest redirect ${repo} missing tag (HTTP ${res.status})`)
  }
  const tag = decodeURIComponent(m[1])
  const parsed = parseTwoDigitVersion(tag)
  if (parsed.major <= 0) {
    throw new Error(`GitHub latest redirect ${repo} returned unparseable tag ${tag}`)
  }
  return [
    {
      tag,
      version: parsed.display,
      major: parsed.major,
      minor: parsed.minor,
      publishedAt: "",
      url: `https://github.com/${repo}/releases/tag/${encodeURIComponent(tag)}`,
    },
  ]
}

async function fetchRepoReleases(repo: string): Promise<ReleaseDescriptor[]> {
  const ghToken = (process.env.GITHUB_TOKEN || process.env.GH_TOKEN || "").trim()
  const etagEntry = repoEtagCache.get(repo)
  const headers: Record<string, string> = {
    Accept: "application/vnd.github+json",
    "User-Agent": `Lessgravity-Engine/${ENGINE_VERSION}`,
  }
  if (ghToken) headers.Authorization = `Bearer ${ghToken}`
  if (etagEntry?.etag) headers["If-None-Match"] = etagEntry.etag

  let apiErr: Error | null = null
  try {
    const res = await fetch(`https://api.github.com/repos/${repo}/releases?per_page=25`, {
      headers,
      signal: AbortSignal.timeout(10_000),
    })
    if (res.status === 304 && etagEntry) {
      return etagEntry.releases
    }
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
    const sorted = out.sort((a, b) => compareTwoDigitVersions(b.version, a.version))
    const newEtag = res.headers.get("etag")
    if (newEtag) {
      repoEtagCache.set(repo, { etag: newEtag, releases: sorted })
    }
    return sorted
  } catch (err) {
    apiErr = err instanceof Error ? err : new Error(String(err))
  }

  // Fallback 1: GitHub public Atom feed (not subject to api.github.com 60/hr unauthenticated rate limits!)
  try {
    return await fetchRepoReleasesViaAtom(repo)
  } catch {
    // Fallback 2: /releases/latest redirect header
    try {
      return await fetchRepoLatestRedirect(repo)
    } catch {
      throw apiErr
    }
  }
}

async function getCachedReleases(force = false): Promise<ReleaseCacheEntry> {
  if (!force && releaseCache) {
    const ttl = releaseCache.partialFailure ? ERROR_RETRY_TTL_MS : CACHE_TTL_MS
    if (Date.now() - releaseCache.fetchedAt < ttl) {
      return releaseCache
    }
  }

  const errors: string[] = []
  const [desktopRes, engineRes] = await Promise.allSettled([
    fetchRepoReleases(DESKTOP_REPO),
    fetchRepoReleases(ENGINE_REPO),
  ])

  const desktopReleases =
    desktopRes.status === "fulfilled" ? desktopRes.value : releaseCache?.desktopReleases || []
  const engineReleases =
    engineRes.status === "fulfilled" ? [...engineRes.value] : [...(releaseCache?.engineReleases || [])]

  if (desktopRes.status === "rejected") {
    errors.push(desktopRes.reason instanceof Error ? desktopRes.reason.message : String(desktopRes.reason))
  }
  if (engineRes.status === "rejected") {
    errors.push(engineRes.reason instanceof Error ? engineRes.reason.message : String(engineRes.reason))
  }

  // Ensure current engine version is always visible in the engine release catalog
  const curParsed = parseTwoDigitVersion(ENGINE_VERSION)!
  if (!engineReleases.some((r) => r.version === ENGINE_VERSION)) {
    engineReleases.push({
      tag: `v${ENGINE_VERSION}`,
      version: ENGINE_VERSION,
      major: curParsed.major,
      minor: curParsed.minor,
      publishedAt: new Date().toISOString(),
      url: `https://github.com/${ENGINE_REPO}/releases`,
    })
    engineReleases.sort((a, b) => compareTwoDigitVersions(b.version, a.version))
  }

  releaseCache = {
    fetchedAt: Date.now(),
    desktopReleases,
    engineReleases,
    ...(errors.length > 0 ? { error: errors.join("; "), partialFailure: true } : {}),
  }
  return releaseCache
}

export interface UpdateRoutesHandle {
  stopAutoUpdateLoop: () => void
  runAutoUpdateCheck: () => Promise<{ triggered: boolean; reason: string; targetVersion?: string }>
}

export function registerUpdateRoutes(
  app: FastifyInstance,
  deps: {
    env: EngineEnv
    database: EngineDatabase
    authService: AuthService
    bus: EventBus
    getActiveRunCount?: () => number
    selfUpdaterOverride?: ServerSelfUpdater
    fetchReleasesOverride?: (force?: boolean) => Promise<ReleaseCacheEntry>
  }
): UpdateRoutesHandle {
  const { env, database, authService, bus } = deps
  const selfUpdater = deps.selfUpdaterOverride || new ServerSelfUpdater(env.port)
  const fetchCatalog = deps.fetchReleasesOverride || getCachedReleases
  const bootId = randomUUID()
  const failedTargets = new Map<string, number>()
  let autoCheckInflight: Promise<{ triggered: boolean; reason: string; targetVersion?: string }> | null = null
  let autoInitialTimer: ReturnType<typeof setTimeout> | null = null
  let autoIntervalTimer: ReturnType<typeof setInterval> | null = null
  let bootCleanupTimer: ReturnType<typeof setTimeout> | null = null

  /**
   * Server-side autonomous auto-update check (runs on the Engine itself, independent of any open Admin UI!).
   * When `serverAutoUpdatePolicy === "always"`, automatically pulls & swaps to the latest Engine Docker
   * release once no agent turns are actively streaming and no version pin is set.
   */
  const runAutoUpdateCheck = async (): Promise<{ triggered: boolean; reason: string; targetVersion?: string }> => {
    if (autoCheckInflight) return autoCheckInflight
    const runPromise = (async () => {
      const settings = database.getSettings()
      const policy =
        settings.serverAutoUpdatePolicy ||
        (settings.serverAutoUpdateEnabled === false ? "manual" : "incompatible_only")
      if (policy !== "always") {
        return { triggered: false, reason: `policy=${policy}` }
      }
      if (settings.pinnedServerVersion && settings.pinnedServerVersion.trim()) {
        return { triggered: false, reason: `pinned=${settings.pinnedServerVersion}` }
      }
      const curProgress = selfUpdater.getProgress()
      if (["pulling", "preparing", "restarting"].includes(curProgress.status)) {
        return { triggered: false, reason: `already_${curProgress.status}` }
      }
      if (!(await selfUpdater.isSupported())) {
        return { triggered: false, reason: "self_update_unsupported" }
      }
      const activeRuns = deps.getActiveRunCount ? deps.getActiveRunCount() : 0
      if (activeRuns > 0) {
        return { triggered: false, reason: `active_runs=${activeRuns}` }
      }

      const catalog = await fetchCatalog(true)
      const latestEngine = catalog.engineReleases[0] || null
      if (!latestEngine || compareTwoDigitVersions(latestEngine.version, ENGINE_VERSION) <= 0) {
        return { triggered: false, reason: "up_to_date" }
      }

      const targetVersion = latestEngine.version
      const lastFailAt = failedTargets.get(targetVersion)
      if (lastFailAt && Date.now() - lastFailAt < SERVER_AUTO_UPDATE_FAIL_BACKOFF_MS) {
        return { triggered: false, reason: "failure_backoff", targetVersion }
      }

      console.log(
        `[updates] Autonomous server auto-update triggered: v${ENGINE_VERSION} -> v${targetVersion} (policy=always)`
      )
      await database
        .addAuditLog({
          actorUserId: "system",
          action: "updates.auto_apply_server",
          targetType: "server",
          details: { fromVersion: ENGINE_VERSION, targetVersion, policy },
          ipAddress: "127.0.0.1",
        })
        .catch(() => {})

      // Fire-and-forget applyUpdate with backoff tracking if GHCR image is still building in CI
      selfUpdater
        .applyUpdate(targetVersion)
        .then((res) => {
          if (!res.ok) {
            failedTargets.set(targetVersion, Date.now())
            console.warn(`[updates] Autonomous auto-update to v${targetVersion} deferred: ${res.error || res.message}`)
          }
        })
        .catch((err) => {
          failedTargets.set(targetVersion, Date.now())
          console.warn(
            `[updates] Autonomous auto-update to v${targetVersion} failed:`,
            err instanceof Error ? err.message : err
          )
        })

      return { triggered: true, reason: "started", targetVersion }
    })()
    autoCheckInflight = runPromise
    runPromise.finally(() => {
      if (autoCheckInflight === runPromise) autoCheckInflight = null
    })
    return runPromise
  }

  if (env.logLevel !== "silent") {
    // Clean up old/dangling lessgravity-engine images & stopped rollback containers shortly after boot
    // (15s delay lets the detached swap-self --rm helper exit first so the previous image is unreferenced).
    bootCleanupTimer = setTimeout(() => {
      bootCleanupTimer = null
      if (selfUpdater.isUpdateInProgress()) return
      selfUpdater
        .cleanupOldArtifacts()
        .then((res) => {
          if (res.removedContainers.length > 0 || res.removedImages.length > 0) {
            const mb = (res.reclaimedBytes / (1024 * 1024)).toFixed(0)
            console.log(
              `[updates] Docker cleanup: removed ${res.removedContainers.length} old container(s) and ` +
                `${res.removedImages.length} old engine image(s) (~${mb} MB freed)`
            )
          }
        })
        .catch(() => {})
    }, 15_000)
    bootCleanupTimer.unref()

    autoInitialTimer = setTimeout(() => {
      autoInitialTimer = null
      runAutoUpdateCheck().catch(() => {})
    }, SERVER_AUTO_UPDATE_INITIAL_DELAY_MS)
    autoInitialTimer.unref()

    autoIntervalTimer = setInterval(() => {
      runAutoUpdateCheck().catch(() => {})
    }, SERVER_AUTO_UPDATE_POLL_MS)
    autoIntervalTimer.unref()
  }

  const stopAutoUpdateLoop = () => {
    if (bootCleanupTimer) {
      clearTimeout(bootCleanupTimer)
      bootCleanupTimer = null
    }
    if (autoInitialTimer) {
      clearTimeout(autoInitialTimer)
      autoInitialTimer = null
    }
    if (autoIntervalTimer) {
      clearInterval(autoIntervalTimer)
      autoIntervalTimer = null
    }
  }

  app.get("/api/updates/status", { preHandler: authService.requireAuth }, async (req) => {
    const q = req.query as { clientVersion?: string; force?: string }
    const settings = database.getSettings()
    const clientVersionRaw = (q.clientVersion || "").trim()
    const clientParsed = clientVersionRaw ? parseTwoDigitVersion(clientVersionRaw) : null
    const serverParsed = parseTwoDigitVersion(ENGINE_VERSION)
    const clientVersion = clientParsed && clientParsed.major > 0 ? clientParsed.display : null

    const compatible = clientVersion ? areVersionsCompatible(clientVersion, ENGINE_VERSION) : true

    const catalog = await fetchCatalog(q.force === "1" || q.force === "true")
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
      ...(req.auth?.role === "admin"
        ? {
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
          }
        : {}),
      checkedAt: new Date(catalog.fetchedAt).toISOString(),
      fetchError: catalog.error || null,
    }
  })

  app.get("/api/updates/server-progress", { preHandler: authService.requireAuth }, async (req) => {
    if (req.auth?.role !== "admin") {
      return {
        serverVersion: ENGINE_VERSION,
      }
    }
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
    if (selfUpdater.isUpdateInProgress()) {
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
    if (updated.serverAutoUpdatePolicy === "always" && env.logLevel !== "silent") {
      setTimeout(() => {
        runAutoUpdateCheck().catch(() => {})
      }, 1500).unref()
    }
    return {
      ok: true,
      serverAutoUpdateEnabled: updated.serverAutoUpdateEnabled,
      serverAutoUpdatePolicy: updated.serverAutoUpdatePolicy,
      pinnedServerVersion: updated.pinnedServerVersion,
    }
  })

  app.post("/api/updates/cleanup-docker", { preHandler: authService.requireAdmin }, async () => {
    return await selfUpdater.cleanupOldArtifacts()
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

  return {
    stopAutoUpdateLoop,
    runAutoUpdateCheck,
  }
}
