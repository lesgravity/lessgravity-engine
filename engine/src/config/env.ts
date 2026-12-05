import { randomBytes } from "node:crypto"
import { existsSync, mkdirSync, readFileSync, writeFileSync } from "node:fs"
import { resolve } from "node:path"
import dotenv from "dotenv"

dotenv.config()
dotenv.config({ path: resolve(process.cwd(), "../.env") })

export interface EngineEnv {
  host: string
  port: number
  publicUrl: string
  databaseUrl: string
  dataDir: string
  sandboxRoot: string
  webDistDir: string
  adminApiKey: string
  adminKeySource: "env" | "generated_env_file"
  encryptionSecret: string
  singboxBin: string
  xrayBin: string
  singboxBasePort: number
  defaultDohServers: string[]
  forceIpv4: boolean
  isLocalDeploy: boolean
  maxBodyMb: number
  logLevel: string
}

function loadOrGenerateAdminKey(dataDir: string): { key: string; source: "env" | "generated_env_file" } {
  const fromEnv = process.env.LESSGRAVITY_ADMIN_KEY?.trim()
  if (fromEnv && fromEnv.length >= 12) {
    return { key: fromEnv, source: "env" }
  }

  // Only written to a local .admin.env file on disk (mode 0600) — NEVER retrievable via HTTP API!
  const persistedEnvPath = resolve(dataDir, ".admin.env")
  if (existsSync(persistedEnvPath)) {
    const content = readFileSync(persistedEnvPath, "utf-8")
    const match = content.match(/^LESSGRAVITY_ADMIN_KEY=(.+)$/m)
    if (match?.[1]?.trim()) {
      return { key: match[1].trim(), source: "generated_env_file" }
    }
  }

  const generated = `lg_admin_${randomBytes(24).toString("hex")}`
  mkdirSync(dataDir, { recursive: true })
  writeFileSync(
    persistedEnvPath,
    `# Auto-generated Master Admin API Key (obtainable ONLY from server .env)\nLESSGRAVITY_ADMIN_KEY=${generated}\n`,
    { mode: 0o600 }
  )
  return { key: generated, source: "generated_env_file" }
}

export function loadEnv(overrides?: Partial<EngineEnv>): EngineEnv {
  const dataDir = resolve(overrides?.dataDir || process.env.DATA_DIR || "./data")
  const sandboxRoot = resolve(
    overrides?.sandboxRoot || process.env.SANDBOX_ROOT || resolve(dataDir, "workspaces")
  )
  const webDistDir = resolve(overrides?.webDistDir || process.env.WEB_DIST_DIR || "./web-dist")
  mkdirSync(dataDir, { recursive: true })
  mkdirSync(sandboxRoot, { recursive: true })

  const { key: adminApiKey, source: adminKeySource } = overrides?.adminApiKey
    ? { key: overrides.adminApiKey, source: overrides.adminKeySource || ("env" as const) }
    : loadOrGenerateAdminKey(dataDir)
  const encryptionSecret =
    process.env.LESSGRAVITY_ENCRYPTION_SECRET?.trim() || `${adminApiKey}::lessgravity-vault-v1`

  const defaultDohServers = (
    process.env.DEFAULT_DOH_SERVERS ||
    "https://1.1.1.1/dns-query,https://8.8.8.8/dns-query,https://9.9.9.9/dns-query"
  )
    .split(",")
    .map((s) => s.trim())
    .filter(Boolean)

  const port = Number(process.env.PORT || 8787)
  const host = process.env.HOST || "0.0.0.0"

  return {
    host,
    port: Number.isFinite(port) && port > 0 ? port : 8787,
    publicUrl: (process.env.PUBLIC_URL || `http://localhost:${port}`).replace(/\/+$/, ""),
    databaseUrl: (overrides?.databaseUrl ?? process.env.DATABASE_URL ?? "").trim(),
    dataDir,
    sandboxRoot,
    webDistDir,
    adminApiKey,
    adminKeySource,
    encryptionSecret,
    singboxBin: process.env.SINGBOX_BIN || "sing-box",
    xrayBin: process.env.XRAY_BIN || "xray",
    singboxBasePort: Number(process.env.SINGBOX_BASE_PORT || 20100),
    defaultDohServers,
    forceIpv4: (process.env.FORCE_IPV4 ?? "true").toLowerCase() !== "false",
    isLocalDeploy: (process.env.LESSGRAVITY_LOCAL_DEPLOY ?? "false").toLowerCase() === "true",
    maxBodyMb: Math.max(1, Number(process.env.MAX_BODY_MB || 100)),
    logLevel: process.env.LOG_LEVEL || "info",
  }
}
