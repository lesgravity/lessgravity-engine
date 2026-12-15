import { existsSync } from "node:fs"
import { hostname as osHostname } from "node:os"
import {
  DEFAULT_DOCKER_SOCKET,
  dockerPullImageViaSocket,
  dockerSocketJson,
} from "./docker-socket.js"
import {
  cleanupOldLessgravityDockerArtifacts,
  type DockerCleanupResult,
} from "./docker-cleanup.js"

const DOCKER_IMAGE_REPO = "ghcr.io/lesgravity/lessgravity-engine"

export interface ServerSelfUpdateProgress {
  status: "idle" | "pulling" | "preparing" | "restarting" | "done" | "error"
  phase?: "idle" | "pulling" | "extracting" | "preparing" | "restarting" | "done" | "error"
  targetTag: string
  image: string
  percent: number
  downloadedBytes?: number
  totalBytes?: number
  layersDone?: number
  layersTotal?: number
  message: string
  error?: string
  updatedAt: string
}

interface DockerInspectContainer {
  Id: string
  Name: string
  Image: string
  Config: {
    Hostname?: string
    Domainname?: string
    User?: string
    ExposedPorts?: Record<string, unknown>
    Env?: string[]
    Cmd?: string[]
    Healthcheck?: Record<string, unknown>
    Image?: string
    Volumes?: Record<string, unknown>
    WorkingDir?: string
    Entrypoint?: string[]
    Labels?: Record<string, string>
    StopSignal?: string
    StopTimeout?: number
  }
  HostConfig: Record<string, unknown>
  NetworkSettings?: {
    Networks?: Record<
      string,
      {
        Aliases?: string[] | null
        IPAMConfig?: Record<string, unknown> | null
      }
    >
  }
}

export class ServerSelfUpdater {
  private readonly socketPath: string
  private cachedSelfId: string | null | undefined = undefined
  private progress: ServerSelfUpdateProgress = {
    status: "idle",
    targetTag: "",
    image: "",
    percent: 0,
    message: "",
    updatedAt: new Date().toISOString(),
  }
  private activeUpdate: Promise<{
    ok: boolean
    status: ServerSelfUpdateProgress["status"]
    image: string
    message: string
    error?: string
  }> | null = null
  private helperWatchdogTimer: ReturnType<typeof setTimeout> | null = null

  constructor(private readonly serverPort = 8787, socketPath = DEFAULT_DOCKER_SOCKET) {
    this.socketPath = socketPath
  }

  isUpdateInProgress(): boolean {
    if (this.activeUpdate) return true
    if (this.progress.status === "pulling" || this.progress.status === "preparing") return true
    if (this.progress.status === "restarting") {
      // If we are still alive >90s after spawning the swap helper, restarting definitely failed
      const ageMs = Date.now() - Date.parse(this.progress.updatedAt || "")
      if (!Number.isFinite(ageMs) || ageMs < 90_000) return true
    }
    return false
  }

  getProgress(): ServerSelfUpdateProgress {
    if (this.progress.status === "restarting") {
      const ageMs = Date.now() - Date.parse(this.progress.updatedAt || "")
      if (Number.isFinite(ageMs) && ageMs >= 90_000) {
        this.setProgress({
          status: "error",
          phase: "error",
          percent: 0,
          message: "Перезапуск сервера не завершился за 90с — попробуйте запустить обновление ещё раз.",
          error: "Swap helper did not replace the container within 90s",
        })
      }
    }
    return { ...this.progress }
  }

  private setProgress(patch: Partial<ServerSelfUpdateProgress>): void {
    this.progress = {
      ...this.progress,
      ...patch,
      updatedAt: new Date().toISOString(),
    }
  }

  private async detectSelfContainer(): Promise<DockerInspectContainer | null> {
    if (!existsSync(this.socketPath)) {
      this.cachedSelfId = null
      return null
    }
    const candidateId = this.cachedSelfId || osHostname()
    if (candidateId) {
      const res = await dockerSocketJson<DockerInspectContainer>({
        socketPath: this.socketPath,
        method: "GET",
        path: `/containers/${encodeURIComponent(candidateId)}/json`,
        timeoutMs: 5000,
      }).catch(() => null)
      if (res && res.statusCode === 200 && res.data?.Id) {
        this.cachedSelfId = res.data.Id
        return res.data
      }
    }

    // Fallback: search running containers matching our hostname
    const listRes = await dockerSocketJson<Array<{ Id: string; Names?: string[] }>>({
      socketPath: this.socketPath,
      method: "GET",
      path: "/containers/json",
      timeoutMs: 5000,
    }).catch(() => null)
    if (!listRes || listRes.statusCode !== 200 || !Array.isArray(listRes.data)) {
      return null
    }
    const host = osHostname()
    for (const c of listRes.data) {
      if (c.Id.startsWith(host)) {
        const insp = await dockerSocketJson<DockerInspectContainer>({
          socketPath: this.socketPath,
          method: "GET",
          path: `/containers/${c.Id}/json`,
          timeoutMs: 5000,
        }).catch(() => null)
        if (insp?.statusCode === 200 && insp.data?.Id) {
          this.cachedSelfId = insp.data.Id
          return insp.data
        }
      }
    }
    return null
  }

  async isSupported(): Promise<boolean> {
    const self = await this.detectSelfContainer()
    return Boolean(self)
  }

  /**
   * Safely prunes old/dangling `lessgravity-engine` Docker images and stale stopped
   * rollback/updater containers while strictly keeping the active container's image
   * and all unrelated Docker containers/images untouched.
   */
  async cleanupOldArtifacts(): Promise<DockerCleanupResult> {
    // CRITICAL: Never prune Docker containers or images while a self-update is pulling,
    // preparing, or swapping — otherwise cleanup can kill the helper or delete the freshly pulled image!
    if (this.isUpdateInProgress()) {
      return {
        ok: true,
        supported: true,
        removedContainers: [],
        removedImages: [],
        reclaimedBytes: 0,
        errors: [],
      }
    }
    const self = await this.detectSelfContainer().catch(() => null)
    const keepImageIds = self?.Image ? [self.Image] : []
    const keepImageTags = [self?.Config?.Image, this.progress.image].filter(
      (v): v is string => Boolean(v)
    )
    return await cleanupOldLessgravityDockerArtifacts({
      socketPath: this.socketPath,
      keepImageIds,
      keepImageTags,
    })
  }

  private scheduleHelperWatchdog(helperId: string, targetTag: string, targetImage: string): void {
    if (this.helperWatchdogTimer) {
      clearTimeout(this.helperWatchdogTimer)
      this.helperWatchdogTimer = null
    }
    // `swap-self.js` stops THIS container ~1.5s after start. If this old container is still alive
    // 12s later and the helper is already gone or exited, surface a clean error so UI unlocks!
    const check = async (attempt: number) => {
      if (this.progress.status !== "restarting" || this.progress.targetTag !== targetTag) return
      const insp = await dockerSocketJson<{ State?: { Running?: boolean; ExitCode?: number; Error?: string } }>({
        socketPath: this.socketPath,
        method: "GET",
        path: `/containers/${encodeURIComponent(helperId)}/json`,
        timeoutMs: 4000,
      }).catch(() => null)

      const goneOrDead =
        !insp ||
        insp.statusCode === 404 ||
        (insp.statusCode === 200 && insp.data?.State && !insp.data.State.Running)
      if (goneOrDead) {
        const code = insp?.data?.State?.ExitCode
        const detail =
          typeof code === "number" && code !== 0 ? ` (код выхода ${code})` : ""
        this.setProgress({
          status: "error",
          phase: "error",
          targetTag,
          image: targetImage,
          percent: 0,
          message: `Перезапуск сервера прервался${detail}. Попробуйте запустить обновление ещё раз.`,
          error: `Self-updater helper exited before replacing container${detail}`,
        })
        return
      }
      if (attempt < 4) {
        this.helperWatchdogTimer = setTimeout(() => {
          void check(attempt + 1)
        }, 15_000)
        this.helperWatchdogTimer.unref()
      }
    }
    this.helperWatchdogTimer = setTimeout(() => {
      void check(1)
    }, 12_000)
    this.helperWatchdogTimer.unref()
  }

  /**
   * Pulls the requested engine tag directly on the Docker host and launches a detached
   * self-swapper container that atomically replaces this container with automatic rollback.
   */
  async applyUpdate(targetTagRaw = "latest"): Promise<{
    ok: boolean
    status: ServerSelfUpdateProgress["status"]
    image: string
    message: string
    error?: string
  }> {
    if (this.activeUpdate) {
      return await this.activeUpdate
    }

    const cleanTag = String(targetTagRaw || "latest").trim().replace(/^v/i, "") || "latest"
    const targetImage = `${DOCKER_IMAGE_REPO}:${cleanTag}`

    const run = async () => {
      try {
        const self = await this.detectSelfContainer()
        if (!self) {
          const err = "Самообновление недоступно: контейнер не подключён к Docker Engine."
          this.setProgress({ status: "error", targetTag: cleanTag, image: targetImage, percent: 0, message: err, error: err })
          return { ok: false, status: "error" as const, image: targetImage, message: err, error: err }
        }

        this.setProgress({
          status: "pulling",
          phase: "pulling",
          targetTag: cleanTag,
          image: targetImage,
          percent: 5,
          downloadedBytes: 0,
          totalBytes: 0,
          layersDone: 0,
          layersTotal: 0,
          message: `Подключение к реестру ${targetImage}...`,
          error: undefined,
        })

        const pullRes = await dockerPullImageViaSocket({
          socketPath: this.socketPath,
          image: DOCKER_IMAGE_REPO,
          tag: cleanTag,
          onProgress: (p) => {
            this.setProgress({
              status: "pulling",
              phase: p.phase,
              targetTag: cleanTag,
              image: targetImage,
              percent: p.percent,
              downloadedBytes: p.downloadedBytes,
              totalBytes: p.totalBytes,
              layersDone: p.layersDone,
              layersTotal: p.layersTotal,
              message: p.message,
            })
          },
        })

        if (!pullRes.ok) {
          const isDenied = /denied|unauthorized|403|forbidden|not found|manifest unknown/i.test(pullRes.error || "")
          const err = isDenied
            ? `Образ сервера (${targetImage}) временно недоступен для загрузки. Попробуйте позже или выберите другую версию.`
            : `Не удалось загрузить образ сервера (${targetImage}): ${pullRes.error || "ошибка сети"}`
          this.setProgress({ status: "error", phase: "error", targetTag: cleanTag, image: targetImage, percent: 0, message: err, error: err })
          return { ok: false, status: "error" as const, image: targetImage, message: err, error: err }
        }

        this.setProgress({
          status: "preparing",
          phase: "preparing",
          targetTag: cleanTag,
          image: targetImage,
          percent: 96,
          message: "Образ загружен. Подготовка безопасного перезапуска сервера...",
        })

        const containerName = self.Name.replace(/^\/+/, "") || "lessgravity-engine"
        const shortSelfId = self.Id.slice(0, 12)

        // Preserve all custom Docker networks (e.g. Compose network containing Postgres!)
        const networksMap = self.NetworkSettings?.Networks || {}
        const networkEntries = Object.entries(networksMap)
          .filter(([name]) => Boolean(name))
          .map(([name, cfg]) => ({
            name,
            aliases: (cfg.Aliases || []).filter((a) => a && a !== shortSelfId && a !== self.Id),
          }))

        const primaryNet = networkEntries[0] || null
        const extraNetworks = networkEntries.slice(1)

        // Clean HostConfig copy preserving volumes, binds, port bindings, restart policy & limits
        const rawHost = self.HostConfig || {}
        const safeHostConfig: Record<string, unknown> = {}
        const hostKeys = [
          "Binds",
          "Mounts",
          "PortBindings",
          "RestartPolicy",
          "NetworkMode",
          "ExtraHosts",
          "Dns",
          "DnsSearch",
          "Links",
          "Privileged",
          "CapAdd",
          "CapDrop",
          "SecurityOpt",
          "Devices",
          "Memory",
          "NanoCpus",
          "LogConfig",
          "ShmSize",
        ]
        for (const k of hostKeys) {
          if (rawHost[k] !== undefined && rawHost[k] !== null) {
            safeHostConfig[k] = rawHost[k]
          }
        }
        // Enable unprivileged bubblewrap (bwrap) user+mount namespaces in the upgraded container
        // without granting CAP_SYS_ADMIN or privileged mode.
        const existingSecOpt = Array.isArray(safeHostConfig.SecurityOpt)
          ? (safeHostConfig.SecurityOpt as unknown[]).map(String)
          : []
        if (!existingSecOpt.some((opt) => opt.startsWith("seccomp"))) {
          safeHostConfig.SecurityOpt = [...existingSecOpt, "seccomp=unconfined"]
        }

        const createBody: Record<string, unknown> = {
          Image: targetImage,
          Env: self.Config.Env || [],
          ExposedPorts: self.Config.ExposedPorts,
          Labels: self.Config.Labels,
          WorkingDir: self.Config.WorkingDir,
          User: self.Config.User,
          Healthcheck: self.Config.Healthcheck,
          HostConfig: safeHostConfig,
          ...(primaryNet
            ? {
                NetworkingConfig: {
                  EndpointsConfig: {
                    [primaryNet.name]:
                      primaryNet.aliases.length > 0 ? { Aliases: primaryNet.aliases } : {},
                  },
                },
              }
            : {}),
        }

        const swapPayload = {
          socketPath: this.socketPath,
          oldContainerId: self.Id,
          containerName,
          targetImage,
          createBody,
          extraNetworks,
          port: this.serverPort,
        }
        const payloadB64 = Buffer.from(JSON.stringify(swapPayload), "utf8").toString("base64")
        const helperName = `lessgravity-self-updater-${Date.now()}`

        // Use the CURRENT image for the helper so `dist/updater/swap-self.js` is guaranteed
        // to exist even when downgrading to an older release!
        const helperImage = self.Image || self.Config.Image || targetImage
        const helperCreate = await dockerSocketJson<{ Id?: string; message?: string }>({
          socketPath: this.socketPath,
          method: "POST",
          path: `/containers/create?name=${encodeURIComponent(helperName)}`,
          body: {
            Image: helperImage,
            Entrypoint: ["node"],
            Cmd: ["/app/engine/dist/updater/swap-self.js"],
            Env: [
              `LG_SWAP_PAYLOAD_B64=${payloadB64}`,
              `DOCKER_SOCKET_PATH=${this.socketPath}`,
            ],
            HostConfig: {
              Binds: [`${this.socketPath}:${this.socketPath}`],
              AutoRemove: true,
              NetworkMode: "none",
            },
          },
        })

        if (helperCreate.statusCode < 200 || helperCreate.statusCode >= 300 || !helperCreate.data?.Id) {
          const err = `Не удалось запустить процесс перезапуска сервера (${helperCreate.statusCode})`
          this.setProgress({ status: "error", targetTag: cleanTag, image: targetImage, percent: 0, message: err, error: err })
          return { ok: false, status: "error" as const, image: targetImage, message: err, error: err }
        }

        const startHelper = await dockerSocketJson({
          socketPath: this.socketPath,
          method: "POST",
          path: `/containers/${helperCreate.data.Id}/start`,
        })
        if (startHelper.statusCode < 200 || startHelper.statusCode >= 300) {
          const err = `Не удалось стартовать обновление сервера (${startHelper.statusCode})`
          this.setProgress({ status: "error", targetTag: cleanTag, image: targetImage, percent: 0, message: err, error: err })
          return { ok: false, status: "error" as const, image: targetImage, message: err, error: err }
        }

        const msg = `Перезапуск сервера на версию ${cleanTag === "latest" ? "последнюю" : `v${cleanTag}`}...`
        this.setProgress({
          status: "restarting",
          phase: "restarting",
          targetTag: cleanTag,
          image: targetImage,
          percent: 100,
          message: msg,
        })
        this.scheduleHelperWatchdog(helperCreate.data.Id, cleanTag, targetImage)
        return { ok: true, status: "restarting" as const, image: targetImage, message: msg }
      } catch (err) {
        const msg = err instanceof Error ? err.message : String(err)
        this.setProgress({ status: "error", targetTag: cleanTag, image: targetImage, percent: 0, message: msg, error: msg })
        return { ok: false, status: "error" as const, image: targetImage, message: msg, error: msg }
      } finally {
        this.activeUpdate = null
      }
    }

    this.activeUpdate = run()
    return await this.activeUpdate
  }
}
