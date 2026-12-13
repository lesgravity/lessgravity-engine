import { existsSync } from "node:fs"
import { DEFAULT_DOCKER_SOCKET, dockerSocketJson } from "./docker-socket.js"

const ENGINE_REPO_SUBSTR = "lesgravity/lessgravity-engine"
const ENGINE_SOURCE_URL = "https://github.com/lesgravity/lessgravity-engine"
const STALE_CONTAINER_RE = /^\/?(?:lessgravity-engine(?:-local)?-rollback-\d+|lessgravity-self-updater-\d+)$/i

export interface DockerContainerSummary {
  Id: string
  Names?: string[]
  Image?: string
  ImageID?: string
  State?: string
  Status?: string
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

/**
 * Returns true ONLY for non-running rollback/updater helper containers created by Lessgravity self-updates.
 * Running/restarting containers and all user/third-party containers are NEVER matched.
 */
export function isStaleLessgravityUpdaterContainer(c: DockerContainerSummary): boolean {
  const state = String(c.State || "").trim().toLowerCase()
  if (state === "running" || state === "restarting" || state === "paused") {
    return false
  }
  const names = Array.isArray(c.Names) ? c.Names : []
  return names.some((n) => STALE_CONTAINER_RE.test(String(n || "").trim()))
}

export function selectStaleLessgravityContainers(
  containers: DockerContainerSummary[]
): DockerContainerSummary[] {
  return containers.filter(isStaleLessgravityUpdaterContainer)
}

export function selectStaleLessgravityImages(
  images: DockerImageSummary[],
  containers: DockerContainerSummary[],
  extraKeepImageIds: Iterable<string> = []
): DockerImageSummary[] {
  const keepIds = new Set<string>()
  for (const id of extraKeepImageIds) {
    if (id) keepIds.add(id)
  }
  for (const c of containers) {
    if (c.ImageID) keepIds.add(c.ImageID)
    if (c.Image && c.Image.startsWith("sha256:")) keepIds.add(c.Image)
  }

  return images.filter((img) => {
    if (!img?.Id || keepIds.has(img.Id)) return false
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
    options?.keepImageIds || []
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
