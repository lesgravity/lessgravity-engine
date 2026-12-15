import { existsSync } from "node:fs"
import { DEFAULT_DOCKER_SOCKET, dockerSocketJson } from "./docker-socket.js"

const ENGINE_REPO_SUBSTR = "lesgravity/lessgravity-engine"
const ENGINE_SOURCE_URL = "https://github.com/lesgravity/lessgravity-engine"
const STALE_CONTAINER_RE = /^\/?(?:lessgravity-engine(?:-local)?-rollback-\d+|lessgravity-self-updater-\d+)$/i
const UPDATER_HELPER_RE = /^\/?lessgravity-self-updater-(\d+)$/i
const CONTAINER_TIMESTAMP_SUFFIX_RE = /-(\d{10,15})$/
/** Grace period (ms) before any updater/rollback helper container is eligible for cleanup. */
const HELPER_MIN_AGE_MS = 180_000

export interface DockerContainerSummary {
  Id: string
  Names?: string[]
  Image?: string
  ImageID?: string
  State?: string
  Status?: string
  Created?: number
}

export interface DockerImageSummary {
  Id: string
  RepoTags?: string[] | null
  RepoDigests?: string[] | null
  Labels?: Record<string, string> | null
  Size?: number
  Created?: number
}

export interface DockerCleanupResult {
  ok: boolean
  supported: boolean
  removedContainers: string[]
  removedImages: string[]
  reclaimedBytes: number
  errors: string[]
}

/**
 * Returns true ONLY for Docker images that unambiguously belong to `lessgravity-engine`
 * (including tagged releases `ghcr.io/lesgravity/lessgravity-engine:2.x`, `:latest`,
 * local builds `lessgravity-engine:*`, and untagged `<none>:<none>` dangling images
 * retaining our `RepoDigests` or OCI `org.opencontainers.image.*` labels).
 *
 * Unrelated images (`postgres`, `node`, user projects, unrelated `<none>` builds) always return false.
 */
export function isLessgravityEngineImage(img: DockerImageSummary): boolean {
  const tags = Array.isArray(img.RepoTags) ? img.RepoTags : []
  for (const rawTag of tags) {
    const t = String(rawTag || "").toLowerCase()
    if (!t || t === "<none>:<none>") continue
    if (
      t.includes(ENGINE_REPO_SUBSTR) ||
      t.startsWith("lessgravity-engine:") ||
      t.includes("/lessgravity-engine:")
    ) {
      return true
    }
  }

  const digests = Array.isArray(img.RepoDigests) ? img.RepoDigests : []
  for (const rawDigest of digests) {
    const d = String(rawDigest || "").toLowerCase()
    if (!d || d === "<none>@<none>") continue
    if (d.includes(ENGINE_REPO_SUBSTR) || d.includes("/lessgravity-engine@")) {
      return true
    }
  }

  const labels = img.Labels && typeof img.Labels === "object" ? img.Labels : null
  if (labels) {
    const title = String(labels["org.opencontainers.image.title"] || "").trim().toLowerCase()
    const source = String(labels["org.opencontainers.image.source"] || "").trim().toLowerCase()
    if (title === "lessgravity-engine" || source === ENGINE_SOURCE_URL) {
      return true
    }
  }

  return false
}

function extractContainerCreatedMs(c: DockerContainerSummary): number | null {
  if (typeof c.Created === "number" && Number.isFinite(c.Created) && c.Created > 0) {
    return c.Created > 1e12 ? c.Created : c.Created * 1000
  }
  const names = Array.isArray(c.Names) ? c.Names : []
  for (const raw of names) {
    const m = CONTAINER_TIMESTAMP_SUFFIX_RE.exec(String(raw || "").trim())
    if (m) {
      const ts = Number(m[1])
      if (Number.isFinite(ts) && ts > 0) {
        return ts > 1e12 ? ts : ts * 1000
      }
    }
  }
  return null
}

/**
 * Returns true when an active or very recently created `lessgravity-self-updater-*` helper
 * container is present on the Docker host — cleanup MUST skip image/helper pruning so it
 * can NEVER assassinate a live self-update or delete its freshly pulled target image!
 */
export function hasActiveLessgravitySelfUpdater(
  containers: DockerContainerSummary[],
  nowMs = Date.now()
): boolean {
  for (const c of containers) {
    const names = Array.isArray(c.Names) ? c.Names : []
    if (!names.some((n) => UPDATER_HELPER_RE.test(String(n || "").trim()))) continue
    const state = String(c.State || "").trim().toLowerCase()
    if (state === "created" || state === "running" || state === "restarting" || state === "paused") {
      return true
    }
    const createdMs = extractContainerCreatedMs(c)
    if (createdMs !== null && nowMs - createdMs < HELPER_MIN_AGE_MS) {
      return true
    }
  }
  return false
}

/**
 * Returns true ONLY for stopped/exited rollback/updater helper containers created by past
 * Lessgravity self-updates (and older than the safety grace period).
 * Active (`created`/`running`/`restarting`/`paused`) helpers and all user containers are NEVER matched.
 */
export function isStaleLessgravityUpdaterContainer(
  c: DockerContainerSummary,
  nowMs = Date.now()
): boolean {
  const state = String(c.State || "").trim().toLowerCase()
  if (state === "created" || state === "running" || state === "restarting" || state === "paused") {
    return false
  }
  const names = Array.isArray(c.Names) ? c.Names : []
  if (!names.some((n) => STALE_CONTAINER_RE.test(String(n || "").trim()))) {
    return false
  }
  const createdMs = extractContainerCreatedMs(c)
  if (createdMs !== null && nowMs - createdMs < HELPER_MIN_AGE_MS) {
    return false
  }
  return true
}

export function selectStaleLessgravityContainers(
  containers: DockerContainerSummary[],
  nowMs = Date.now()
): DockerContainerSummary[] {
  return containers.filter((c) => isStaleLessgravityUpdaterContainer(c, nowMs))
}

export function selectStaleLessgravityImages(
  images: DockerImageSummary[],
  containers: DockerContainerSummary[],
  extraKeepImageIds: Iterable<string> = [],
  extraKeepImageTags: Iterable<string> = [],
  nowMs = Date.now()
): DockerImageSummary[] {
  // Never prune ANY lessgravity-engine image while a self-updater helper is active or just ran!
  if (hasActiveLessgravitySelfUpdater(containers, nowMs)) {
    return []
  }

  const keepIds = new Set<string>()
  for (const id of extraKeepImageIds) {
    if (id) keepIds.add(id)
  }
  const keepTags = new Set<string>()
  for (const tag of extraKeepImageTags) {
    const norm = String(tag || "").trim().toLowerCase()
    if (norm) keepTags.add(norm)
  }
  for (const c of containers) {
    if (c.ImageID) keepIds.add(c.ImageID)
    if (c.Image && c.Image.startsWith("sha256:")) keepIds.add(c.Image)
    if (c.Image && !c.Image.startsWith("sha256:")) keepTags.add(c.Image.trim().toLowerCase())
  }

  return images.filter((img) => {
    if (!img?.Id || keepIds.has(img.Id)) return false
    const tags = Array.isArray(img.RepoTags) ? img.RepoTags : []
    if (tags.some((t) => keepTags.has(String(t || "").trim().toLowerCase()))) return false
    return isLessgravityEngineImage(img)
  })
}

/**
 * Safely cleans up old/dangling `lessgravity-engine` Docker images and stopped
 * rollback/updater helper containers via the Docker Engine Unix socket.
 *
 * Strictly preserves:
 *  - Every image referenced by ANY existing container (running or stopped)
 *  - The currently running Lessgravity Engine image (`keepImageIds`)
 *  - Every non-Lessgravity container and image (`postgres`, `node`, other apps)
 */
export async function cleanupOldLessgravityDockerArtifacts(options?: {
  socketPath?: string
  keepImageIds?: string[]
  keepImageTags?: string[]
}): Promise<DockerCleanupResult> {
  const socketPath = options?.socketPath || DEFAULT_DOCKER_SOCKET
  if (!existsSync(socketPath)) {
    return {
      ok: true,
      supported: false,
      removedContainers: [],
      removedImages: [],
      reclaimedBytes: 0,
      errors: [],
    }
  }

  const removedContainers: string[] = []
  const removedImages: string[] = []
  let reclaimedBytes = 0
  const errors: string[] = []

  const containersRes = await dockerSocketJson<DockerContainerSummary[]>({
    socketPath,
    method: "GET",
    path: "/containers/json?all=1",
    timeoutMs: 10_000,
  }).catch((err) => {
    errors.push(`list containers failed: ${err instanceof Error ? err.message : String(err)}`)
    return null
  })

  if (!containersRes || containersRes.statusCode !== 200 || !Array.isArray(containersRes.data)) {
    return {
      ok: false,
      supported: true,
      removedContainers,
      removedImages,
      reclaimedBytes,
      errors: errors.length > 0 ? errors : [`Docker API /containers/json returned ${containersRes?.statusCode ?? 0}`],
    }
  }

  const removedContainerIds = new Set<string>()
  const staleContainers = selectStaleLessgravityContainers(containersRes.data)
  for (const c of staleContainers) {
    const label = (c.Names?.[0] || c.Id.slice(0, 12)).replace(/^\/+/, "")
    const delRes = await dockerSocketJson({
      socketPath,
      method: "DELETE",
      path: `/containers/${encodeURIComponent(c.Id)}?force=1`,
      timeoutMs: 15_000,
    }).catch((err) => {
      errors.push(`remove container ${label}: ${err instanceof Error ? err.message : String(err)}`)
      return null
    })
    if (delRes && delRes.statusCode >= 200 && delRes.statusCode < 300) {
      removedContainerIds.add(c.Id)
      removedContainers.push(label)
    }
  }

  const remainingContainers = containersRes.data.filter((c) => !removedContainerIds.has(c.Id))

  const imagesRes = await dockerSocketJson<DockerImageSummary[]>({
    socketPath,
    method: "GET",
    path: "/images/json?all=0",
    timeoutMs: 10_000,
  }).catch((err) => {
    errors.push(`list images failed: ${err instanceof Error ? err.message : String(err)}`)
    return null
  })

  if (!imagesRes || imagesRes.statusCode !== 200 || !Array.isArray(imagesRes.data)) {
    return {
      ok: errors.length === 0,
      supported: true,
      removedContainers,
      removedImages,
      reclaimedBytes,
      errors: errors.length > 0 ? errors : [`Docker API /images/json returned ${imagesRes?.statusCode ?? 0}`],
    }
  }

  const staleImages = selectStaleLessgravityImages(
    imagesRes.data,
    remainingContainers,
    options?.keepImageIds || [],
    options?.keepImageTags || []
  )

  for (const img of staleImages) {
    const label =
      (img.RepoTags || []).find((t) => t && t !== "<none>:<none>") ||
      `dangling:${img.Id.replace(/^sha256:/, "").slice(0, 12)}`
    const delRes = await dockerSocketJson({
      socketPath,
      method: "DELETE",
      path: `/images/${encodeURIComponent(img.Id)}?force=0&noprune=0`,
      timeoutMs: 20_000,
    }).catch((err) => {
      errors.push(`remove image ${label}: ${err instanceof Error ? err.message : String(err)}`)
      return null
    })
    if (delRes && delRes.statusCode >= 200 && delRes.statusCode < 300) {
      removedImages.push(label)
      reclaimedBytes += Number(img.Size || 0)
    } else if (delRes && delRes.statusCode !== 404 && delRes.statusCode !== 409) {
      errors.push(`remove image ${label}: HTTP ${delRes.statusCode}`)
    }
  }

  return {
    ok: errors.length === 0,
    supported: true,
    removedContainers,
    removedImages,
    reclaimedBytes,
    errors,
  }
}
