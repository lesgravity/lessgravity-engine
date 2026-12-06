import http from "node:http"

export const DEFAULT_DOCKER_SOCKET = process.env.DOCKER_SOCKET_PATH || "/var/run/docker.sock"

export interface DockerHttpResponse {
  statusCode: number
  body: string
}

export function dockerSocketRequest(options: {
  socketPath?: string
  method: "GET" | "POST" | "DELETE" | "PUT"
  path: string
  body?: unknown
  timeoutMs?: number
}): Promise<DockerHttpResponse> {
  const socketPath = options.socketPath || DEFAULT_DOCKER_SOCKET
  const payload = options.body !== undefined ? JSON.stringify(options.body) : undefined

  return new Promise((resolve, reject) => {
    const req = http.request(
      {
        socketPath,
        path: options.path,
        method: options.method,
        headers: payload
          ? {
              "Content-Type": "application/json",
              "Content-Length": Buffer.byteLength(payload),
            }
          : undefined,
      },
      (res) => {
        const chunks: Buffer[] = []
        res.on("data", (chunk: Buffer) => chunks.push(chunk))
        res.on("end", () => {
          resolve({
            statusCode: res.statusCode || 0,
            body: Buffer.concat(chunks).toString("utf8"),
          })
        })
      }
    )

    req.on("error", reject)
    req.setTimeout(options.timeoutMs ?? 30_000, () => {
      req.destroy(new Error(`Docker API timeout on ${options.method} ${options.path}`))
    })
    if (payload) req.write(payload)
    req.end()
  })
}

export async function dockerSocketJson<T = unknown>(options: {
  socketPath?: string
  method: "GET" | "POST" | "DELETE" | "PUT"
  path: string
  body?: unknown
  timeoutMs?: number
}): Promise<{ statusCode: number; data: T | null; raw: string }> {
  const res = await dockerSocketRequest(options)
  if (!res.body.trim()) {
    return { statusCode: res.statusCode, data: null, raw: res.body }
  }
  try {
    return { statusCode: res.statusCode, data: JSON.parse(res.body) as T, raw: res.body }
  } catch {
    return { statusCode: res.statusCode, data: null, raw: res.body }
  }
}

export interface PullLayerProgress {
  percent: number
  phase: "pulling" | "extracting"
  downloadedBytes: number
  totalBytes: number
  layersDone: number
  layersTotal: number
  cachedLayers: number
  message: string
}

export interface DockerPullStreamEvent {
  id?: string
  status?: string
  error?: string
  errorDetail?: { message?: string }
  progressDetail?: { current?: number; total?: number; hidecounts?: boolean }
}

interface TrackedLayer {
  cached: boolean
  downloadCurrent: number
  downloadTotal: number
  downloadDone: boolean
  extractCurrent: number
  extractTotal: number
  done: boolean
}

function formatMb(bytes: number): string {
  const mb = bytes / (1024 * 1024)
  return mb >= 100 ? mb.toFixed(0) : mb.toFixed(1)
}

/**
 * Stateful tracker for Docker Engine `/images/create` JSON event streams
 * (compatible with both classic overlay2 and Docker 29+ containerd snapshotter).
 *
 * Guarantees:
 *  - Ignores non-layer header events (`Pulling from ...`, `Digest: ...`, `Status: ...`)
 *  - Never jumps immediately to 30-40% just because base layers are `Already exists`
 *  - Tracks download (85%) and extraction (15%) separately per active layer
 *  - Monotonic progress (0..95%) with live MB and layer counts
 */
export function createPullProgressTracker(image: string, tag: string) {
  const layers = new Map<string, TrackedLayer>()
  let maxPercent = 0
  const imageRef = `${image}:${tag}`

  function isLayerEvent(ev: DockerPullStreamEvent): boolean {
    const id = (ev.id || "").trim()
    if (!id || id === tag) return false
    const st = (ev.status || "").trim().toLowerCase()
    if (
      st.startsWith("pulling from") ||
      st.startsWith("digest:") ||
      st.startsWith("status:")
    ) {
      return false
    }
    return true
  }

  function processEvent(ev: DockerPullStreamEvent): { error?: string; progress?: PullLayerProgress } {
    if (ev.error || ev.errorDetail?.message) {
      return { error: ev.error || ev.errorDetail?.message || "Image pull failed" }
    }
    if (!isLayerEvent(ev)) {
      return {}
    }

    const id = ev.id!.trim()
    const st = (ev.status || "").trim().toLowerCase()
    const prev: TrackedLayer = layers.get(id) || {
      cached: false,
      downloadCurrent: 0,
      downloadTotal: 0,
      downloadDone: false,
      extractCurrent: 0,
      extractTotal: 0,
      done: false,
    }

    const cur = Number(ev.progressDetail?.current || 0)
    const tot = Number(ev.progressDetail?.total || 0)

    if (st.includes("already exists")) {
      prev.cached = true
      prev.downloadDone = true
      prev.done = true
    } else if (st.includes("pull complete")) {
      prev.downloadDone = true
      prev.done = true
      if (prev.downloadTotal > 0) prev.downloadCurrent = prev.downloadTotal
      if (prev.extractTotal > 0) prev.extractCurrent = prev.extractTotal
    } else if (st.includes("download complete") || st.includes("verifying checksum")) {
      prev.downloadDone = true
      if (prev.downloadTotal > 0) prev.downloadCurrent = prev.downloadTotal
    } else if (st.includes("extracting")) {
      prev.downloadDone = true
      if (prev.downloadTotal > 0) prev.downloadCurrent = prev.downloadTotal
      if (tot > 0) {
        prev.extractTotal = Math.max(prev.extractTotal, tot)
        prev.extractCurrent = Math.min(prev.extractTotal, Math.max(prev.extractCurrent, cur))
      }
    } else if (st.includes("downloading")) {
      if (tot > 0) {
        prev.downloadTotal = Math.max(prev.downloadTotal, tot)
        prev.downloadCurrent = Math.min(prev.downloadTotal, Math.max(prev.downloadCurrent, cur))
      }
    }

    layers.set(id, prev)

    let cachedLayers = 0
    const activeLayers: TrackedLayer[] = []
    for (const l of layers.values()) {
      if (l.cached) cachedLayers++
      else activeLayers.push(l)
    }

    // If every discovered layer so far is cached, don't jump prematurely to 40%;
    // stay gently at 5-10% until active layers appear or pull finishes.
    if (activeLayers.length === 0) {
      const pct = Math.max(maxPercent, 8)
      maxPercent = pct
      return {
        progress: {
          percent: pct,
          phase: "pulling",
          downloadedBytes: 0,
          totalBytes: 0,
          layersDone: cachedLayers,
          layersTotal: cachedLayers,
          cachedLayers,
          message: `Проверка слоёв образа ${imageRef}...`,
        },
      }
    }

    let downloadedBytes = 0
    let totalBytes = 0
    let knownSizeCount = 0
    let layersDone = 0
    let allDownloadsDone = true

    for (const l of activeLayers) {
      if (l.done) layersDone++
      if (!l.downloadDone && !l.done) allDownloadsDone = false
      if (l.downloadTotal > 0) {
        knownSizeCount++
        totalBytes += l.downloadTotal
        downloadedBytes += l.downloadDone || l.done ? l.downloadTotal : l.downloadCurrent
      }
    }

    // Layers that completed without ever reporting a byte total (Docker's `hidecounts: true`
    // for tiny metadata/chmod/config layers) are always tiny (<64 KB). Never let them inflate
    // progress to 30-40% before real multi-MB layers start downloading!
    let rawPct: number
    if (knownSizeCount === 0) {
      if (layersDone === activeLayers.length) {
        rawPct = 95
      } else {
        // Gentle 5..15% range while only tiny/metadata layers have finished and real downloads are pending
        rawPct = 5 + Math.round((layersDone / activeLayers.length) * 10)
      }
    } else {
      const avgKnownBytes = totalBytes / knownSizeCount
      const TINY_LAYER_WEIGHT = 64 * 1024
      const PENDING_LAYER_WEIGHT = Math.max(256 * 1024, Math.min(2 * 1024 * 1024, avgKnownBytes * 0.25))
      let weightedDone = 0
      let weightedTotal = 0
      for (const l of activeLayers) {
        const weight =
          l.downloadTotal > 0
            ? l.downloadTotal
            : l.downloadDone || l.done
              ? TINY_LAYER_WEIGHT
              : PENDING_LAYER_WEIGHT
        weightedTotal += weight
        if (l.done) {
          weightedDone += weight
        } else {
          const dlFrac = l.downloadDone
            ? 1
            : l.downloadTotal > 0
              ? Math.min(1, l.downloadCurrent / l.downloadTotal)
              : 0
          const exFrac = l.extractTotal > 0 ? Math.min(1, l.extractCurrent / l.extractTotal) : 0
          // Download = 85%, Extract = 15%
          weightedDone += weight * (dlFrac * 0.85 + exFrac * 0.15)
        }
      }
      rawPct = weightedTotal > 0 ? Math.round((weightedDone / weightedTotal) * 95) : 5
    }

    const percent = Math.max(maxPercent, Math.min(95, Math.max(5, rawPct)))
    maxPercent = percent

    const phase: "pulling" | "extracting" = allDownloadsDone ? "extracting" : "pulling"
    const layerInfo = `слоёв ${layersDone}/${activeLayers.length}`
    let message: string
    if (phase === "extracting") {
      message = `Распаковка образа ${imageRef} (${percent}%) · ${layerInfo}`
    } else if (totalBytes > 0) {
      message = `Загрузка образа: ${formatMb(downloadedBytes)} / ${formatMb(totalBytes)} МБ (${percent}%) · ${layerInfo}`
    } else {
      message = `Загрузка образа ${imageRef} (${percent}%) · ${layerInfo}`
    }

    return {
      progress: {
        percent,
        phase,
        downloadedBytes,
        totalBytes,
        layersDone,
        layersTotal: activeLayers.length,
        cachedLayers,
        message,
      },
    }
  }

  return { processEvent }
}

/**
 * Pulls an image via the Docker Engine API (`POST /images/create`) and streams layer progress.
 */
export function dockerPullImageViaSocket(options: {
  socketPath?: string
  image: string
  tag: string
  onProgress?: (p: PullLayerProgress) => void
  idleTimeoutMs?: number
}): Promise<{ ok: boolean; error?: string }> {
  const socketPath = options.socketPath || DEFAULT_DOCKER_SOCKET
  const apiPath = `/images/create?fromImage=${encodeURIComponent(options.image)}&tag=${encodeURIComponent(options.tag)}`

  return new Promise((resolve) => {
    const tracker = createPullProgressTracker(options.image, options.tag)
    let buffer = ""
    let lastError = ""
    let finished = false

    const finish = (result: { ok: boolean; error?: string }) => {
      if (finished) return
      finished = true
      if (idleTimer) clearTimeout(idleTimer)
      resolve(result)
    }

    let idleTimer: ReturnType<typeof setTimeout> | null = null
    const resetIdle = (req: http.ClientRequest) => {
      if (idleTimer) clearTimeout(idleTimer)
      idleTimer = setTimeout(() => {
        req.destroy()
        finish({ ok: false, error: "Превышено время ожидания ответа от реестра образов (3 мин без данных)" })
      }, options.idleTimeoutMs ?? 180_000)
    }

    const req = http.request(
      {
        socketPath,
        path: apiPath,
        method: "POST",
      },
      (res) => {
        resetIdle(req)
        const status = res.statusCode || 0

        res.on("data", (chunk: Buffer) => {
          resetIdle(req)
          buffer += chunk.toString("utf8")
          const lines = buffer.split(/\r?\n/)
          buffer = lines.pop() || ""
          for (const line of lines) {
            const trimmed = line.trim()
            if (!trimmed) continue
            try {
              const ev = JSON.parse(trimmed) as DockerPullStreamEvent
              const resEv = tracker.processEvent(ev)
              if (resEv.error) {
                lastError = resEv.error
                continue
              }
              if (resEv.progress) {
                options.onProgress?.(resEv.progress)
              }
            } catch {
              // ignore non-json fragments
            }
          }
        })

        res.on("end", () => {
          if (buffer.trim()) {
            try {
              const ev = JSON.parse(buffer.trim()) as { error?: string; message?: string }
              if (ev.error || (status >= 400 && ev.message)) {
                lastError = ev.error || ev.message || lastError
              }
            } catch {
              if (status >= 400 && !lastError) lastError = buffer.trim().slice(0, 240)
            }
          }
          if (status >= 200 && status < 300 && !lastError) {
            finish({ ok: true })
          } else {
            finish({ ok: false, error: lastError || `Docker pull returned HTTP ${status}` })
          }
        })
      }
    )

    req.on("error", (err) => {
      finish({ ok: false, error: err.message })
    })
    resetIdle(req)
    req.end()
  })
}
