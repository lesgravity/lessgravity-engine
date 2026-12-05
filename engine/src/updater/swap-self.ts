/**
 * Short-lived helper executed in a detached `--rm` container to atomically swap the
 * Lessgravity Engine container onto a newly pulled image while preserving 100% of its
 * environment (secrets, DB URL), volumes, ports, and networks — with automatic rollback
 * if the new container fails to become healthy!
 */
import { DEFAULT_DOCKER_SOCKET, dockerSocketJson } from "./docker-socket.js"

interface SwapPayload {
  socketPath?: string
  oldContainerId: string
  containerName: string
  targetImage: string
  createBody: Record<string, unknown>
  extraNetworks: Array<{ name: string; aliases: string[] }>
  port: number
}

interface InspectState {
  State?: {
    Status?: string
    Running?: boolean
    Restarting?: boolean
    ExitCode?: number
    Health?: { Status?: string }
  }
  RestartCount?: number
}

function sleep(ms: number): Promise<void> {
  return new Promise((r) => setTimeout(r, ms))
}

async function rollback(
  socketPath: string,
  oldId: string,
  origName: string,
  newId: string | null,
  reason: string
): Promise<never> {
  console.error(`[Lessgravity Swap] Rolling back due to: ${reason}`)
  if (newId) {
    await dockerSocketJson({ socketPath, method: "POST", path: `/containers/${newId}/stop?t=5` }).catch(() => {})
    await dockerSocketJson({ socketPath, method: "DELETE", path: `/containers/${newId}?force=1` }).catch(() => {})
  }
  await dockerSocketJson({
    socketPath,
    method: "POST",
    path: `/containers/${oldId}/rename?name=${encodeURIComponent(origName)}`,
  }).catch(() => {})
  await dockerSocketJson({
    socketPath,
    method: "POST",
    path: `/containers/${oldId}/start`,
  }).catch(() => {})
  console.error(`[Lessgravity Swap] Previous container '${origName}' restored.`)
  process.exit(1)
}

async function main(): Promise<void> {
  const b64 = process.env.LG_SWAP_PAYLOAD_B64 || ""
  if (!b64) {
    console.error("[Lessgravity Swap] Missing LG_SWAP_PAYLOAD_B64")
    process.exit(1)
  }
  const payload = JSON.parse(Buffer.from(b64, "base64").toString("utf8")) as SwapPayload
  const socketPath = payload.socketPath || DEFAULT_DOCKER_SOCKET
  const backupName = `${payload.containerName}-rollback-${Date.now()}`

  // Give the running server a moment to flush the HTTP response to the client
  await sleep(1200)

  console.log(`[Lessgravity Swap] Stopping current container ${payload.containerName} (${payload.oldContainerId.slice(0, 12)})...`)
  await dockerSocketJson({
    socketPath,
    method: "POST",
    path: `/containers/${payload.oldContainerId}/stop?t=10`,
    timeoutMs: 25_000,
  })

  const renameRes = await dockerSocketJson({
    socketPath,
    method: "POST",
    path: `/containers/${payload.oldContainerId}/rename?name=${encodeURIComponent(backupName)}`,
  })
  if (renameRes.statusCode < 200 || renameRes.statusCode >= 300) {
    await rollback(socketPath, payload.oldContainerId, payload.containerName, null, `rename failed (${renameRes.statusCode}): ${renameRes.raw}`)
  }

  console.log(`[Lessgravity Swap] Creating replacement container ${payload.containerName} with image ${payload.targetImage}...`)
  const createRes = await dockerSocketJson<{ Id?: string; message?: string }>({
    socketPath,
    method: "POST",
    path: `/containers/create?name=${encodeURIComponent(payload.containerName)}`,
    body: {
      ...payload.createBody,
      Image: payload.targetImage,
    },
  })
  const newId = createRes.data?.Id || null
  if (createRes.statusCode < 200 || createRes.statusCode >= 300 || !newId) {
    return await rollback(
      socketPath,
      payload.oldContainerId,
      payload.containerName,
      newId,
      `create failed (${createRes.statusCode}): ${createRes.raw}`
    )
  }

  // Attach any additional Docker networks (primary network is already in NetworkingConfig)
  for (const net of payload.extraNetworks || []) {
    await dockerSocketJson({
      socketPath,
      method: "POST",
      path: `/networks/${encodeURIComponent(net.name)}/connect`,
      body: {
        Container: newId,
        EndpointConfig: net.aliases.length > 0 ? { Aliases: net.aliases } : {},
      },
    }).catch(() => {})
  }

  console.log(`[Lessgravity Swap] Starting new container ${newId.slice(0, 12)}...`)
  const startRes = await dockerSocketJson({
    socketPath,
    method: "POST",
    path: `/containers/${newId}/start`,
  })
  if (startRes.statusCode < 200 || startRes.statusCode >= 300) {
    await rollback(
      socketPath,
      payload.oldContainerId,
      payload.containerName,
      newId,
      `start failed (${startRes.statusCode}): ${startRes.raw}`
    )
  }

  // Verify the new container stays alive & healthy before removing the backup
  const deadline = Date.now() + 60_000
  let stableRunningSince: number | null = null
  while (Date.now() < deadline) {
    await sleep(1500)
    const insp = await dockerSocketJson<InspectState>({
      socketPath,
      method: "GET",
      path: `/containers/${newId}/json`,
    })
    const st = insp.data?.State
    const restarts = insp.data?.RestartCount ?? 0
    if (!st) continue

    const healthStatus = st.Health?.Status
    if (healthStatus === "healthy") {
      console.log(`[Lessgravity Swap] New container is healthy! Removing backup ${backupName}...`)
      await dockerSocketJson({
        socketPath,
        method: "DELETE",
        path: `/containers/${payload.oldContainerId}?force=1`,
      }).catch(() => {})
      process.exit(0)
    }

    if (healthStatus === "unhealthy" || restarts >= 2 || (!st.Running && !st.Restarting)) {
      await rollback(
        socketPath,
        payload.oldContainerId,
        payload.containerName,
        newId,
        `new container failed health check (status=${st.Status}, health=${healthStatus || "none"}, restarts=${restarts}, exit=${st.ExitCode})`
      )
    }

    if (!healthStatus && st.Running && !st.Restarting && restarts === 0) {
      if (!stableRunningSince) stableRunningSince = Date.now()
      if (Date.now() - stableRunningSince >= 6000) {
        console.log(`[Lessgravity Swap] New container running stably! Removing backup ${backupName}...`)
        await dockerSocketJson({
          socketPath,
          method: "DELETE",
          path: `/containers/${payload.oldContainerId}?force=1`,
        }).catch(() => {})
        process.exit(0)
      }
    } else {
      stableRunningSince = null
    }
  }

  await rollback(socketPath, payload.oldContainerId, payload.containerName, newId, "health check timed out after 60s")
}

main().catch((err) => {
  console.error("[Lessgravity Swap] Fatal error:", err)
  process.exit(1)
})
