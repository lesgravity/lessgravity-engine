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
  message: string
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
    const layers = new Map<string, { current: number; total: number; done: boolean }>()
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
        finish({ ok: false, error: "Превышено время ожидания загрузки образа" })
      }, options.idleTimeoutMs ?? 90_000)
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
              const ev = JSON.parse(trimmed) as {
                id?: string
                status?: string
                error?: string
                errorDetail?: { message?: string }
                progressDetail?: { current?: number; total?: number }
              }
              if (ev.error || ev.errorDetail?.message) {
                lastError = ev.error || ev.errorDetail?.message || "Image pull failed"
                continue
              }
              if (ev.id) {
                const prev = layers.get(ev.id) || { current: 0, total: 0, done: false }
                const st = (ev.status || "").toLowerCase()
                if (st.includes("pull complete") || st.includes("already exists")) {
                  prev.done = true
                  if (prev.total > 0) prev.current = prev.total
                } else if (ev.progressDetail?.total && ev.progressDetail.total > 0) {
                  prev.total = Math.max(prev.total, ev.progressDetail.total)
                  prev.current = Math.min(prev.total, Math.max(prev.current, ev.progressDetail.current || 0))
                }
                layers.set(ev.id, prev)
              }

              let sumCur = 0
              let sumTot = 0
              let doneCount = 0
              for (const l of layers.values()) {
                if (l.done) doneCount++
                if (l.total > 0) {
                  sumCur += l.done ? l.total : l.current
                  sumTot += l.total
                }
              }
              const percent =
                sumTot > 0
                  ? Math.min(99, Math.round((sumCur / sumTot) * 100))
                  : layers.size > 0
                    ? Math.min(95, Math.round((doneCount / layers.size) * 100))
                    : 5
              options.onProgress?.({
                percent,
                message:
                  percent > 0
                    ? `Загрузка образа ${options.image}:${options.tag} (${percent}%)...`
                    : `Загрузка образа ${options.image}:${options.tag}...`,
              })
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
