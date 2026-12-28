import type { EngineDatabase } from "../db/database.js"
import type { EventBus } from "../events/bus.js"
import type { CryptoVault } from "../security/crypto.js"
import { generateId } from "../security/crypto.js"
import type { PluginMcpServer } from "./types.js"

export type McpTransportKind = "stdio" | "http"
export type McpExecTarget = "server" | "pc"

export interface StandaloneMcpServerRecord {
  id: string
  ownerUserId: string | null
  isShared: boolean
  name: string
  label: string
  description: string
  transport: McpTransportKind
  target: McpExecTarget
  command: string
  args: string[]
  url: string
  env: Record<string, string>
  headers: Record<string, string>
  enabled: boolean
  createdAt: string
  updatedAt: string
}

export interface PublicMcpServerRecord {
  id: string
  ownerUserId: string | null
  isShared: boolean
  name: string
  label: string
  description: string
  transport: McpTransportKind
  target: McpExecTarget
  command: string
  args: string[]
  url: string
  envKeys: string[]
  headerKeys: string[]
  enabled: boolean
  createdAt: string
  updatedAt: string
}

export interface CreateMcpServerInput {
  name: string
  label?: string
  description?: string
  transport?: McpTransportKind
  target?: McpExecTarget
  command?: string
  args?: string[]
  url?: string
  env?: Record<string, string>
  headers?: Record<string, string>
  enabled?: boolean
  isShared?: boolean
}

export interface UpdateMcpServerInput {
  name?: string
  label?: string
  description?: string
  transport?: McpTransportKind
  target?: McpExecTarget
  command?: string
  args?: string[]
  url?: string
  env?: Record<string, string>
  removeEnvKeys?: string[]
  headers?: Record<string, string>
  removeHeaderKeys?: string[]
  enabled?: boolean
  isShared?: boolean
}

function normalizeMcpName(raw: string): string {
  return String(raw || "")
    .trim()
    .toLowerCase()
    .replace(/[^a-z0-9_-]+/g, "_")
    .replace(/^[_-]+|[_-]+$/g, "")
    .slice(0, 48)
}

function cleanStringRecord(raw: unknown): Record<string, string> {
  if (!raw || typeof raw !== "object" || Array.isArray(raw)) return {}
  const out: Record<string, string> = {}
  for (const [k, v] of Object.entries(raw as Record<string, unknown>)) {
    const key = String(k || "").trim()
    if (!key) continue
    out[key] = v === undefined || v === null ? "" : String(v)
  }
  return out
}

function cleanArgsArray(raw: unknown): string[] {
  if (!Array.isArray(raw)) return []
  return raw.map((x) => String(x ?? "")).filter((x) => x.length > 0)
}

export function parseMcpServersJson(
  rawJson: string,
  defaults?: { target?: McpExecTarget; isShared?: boolean }
): CreateMcpServerInput[] {
  let parsed: unknown
  try {
    parsed = JSON.parse(rawJson)
  } catch (err) {
    throw new Error(`Invalid JSON: ${err instanceof Error ? err.message : String(err)}`)
  }
  if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) {
    throw new Error('Expected a JSON object like {"mcpServers": {"name": {"command": "...", "args": [...]}}}')
  }
  const root = parsed as Record<string, unknown>

  // Support single-object shape `{ name, command, args }` or `{ name, url }`
  if (typeof root.name === "string" && (typeof root.command === "string" || typeof root.url === "string")) {
    const url = typeof root.url === "string" ? root.url.trim() : ""
    const command = typeof root.command === "string" ? root.command.trim() : ""
    const transport: McpTransportKind = url ? "http" : "stdio"
    const target: McpExecTarget =
      root.target === "pc" || root.target === "server"
        ? root.target
        : defaults?.target || "server"
    return [
      {
        name: root.name,
        label: typeof root.label === "string" ? root.label : root.name,
        description: typeof root.description === "string" ? root.description : "",
        transport,
        target,
        command,
        args: cleanArgsArray(root.args),
        url,
        env: cleanStringRecord(root.env),
        headers: cleanStringRecord(root.headers),
        enabled: root.enabled !== false,
        isShared: defaults?.isShared,
      },
    ]
  }

  const mapRaw =
    root.mcpServers && typeof root.mcpServers === "object" && !Array.isArray(root.mcpServers)
      ? (root.mcpServers as Record<string, unknown>)
      : root.servers && typeof root.servers === "object" && !Array.isArray(root.servers)
        ? (root.servers as Record<string, unknown>)
        : root

  const items: CreateMcpServerInput[] = []
  for (const [srvName, cfgRaw] of Object.entries(mapRaw)) {
    if (!cfgRaw || typeof cfgRaw !== "object" || Array.isArray(cfgRaw)) continue
    const cfg = cfgRaw as Record<string, unknown>
    const url = typeof cfg.url === "string" ? cfg.url.trim() : typeof cfg.serverUrl === "string" ? cfg.serverUrl.trim() : ""
    const command = typeof cfg.command === "string" ? cfg.command.trim() : ""
    if (!url && !command) continue
    const transport: McpTransportKind = url ? "http" : "stdio"
    const target: McpExecTarget =
      cfg.target === "pc" || cfg.target === "server"
        ? cfg.target
        : defaults?.target || "server"
    items.push({
      name: srvName,
      label: typeof cfg.label === "string" && cfg.label.trim() ? cfg.label.trim() : srvName,
      description: typeof cfg.description === "string" ? cfg.description.trim() : "",
      transport,
      target,
      command,
      args: cleanArgsArray(cfg.args),
      url,
      env: cleanStringRecord(cfg.env),
      headers: cleanStringRecord(cfg.headers),
      enabled: cfg.disabled === true ? false : cfg.enabled !== false,
      isShared: defaults?.isShared,
    })
  }
  if (items.length === 0) {
    throw new Error('No valid MCP server definitions found in JSON (each entry needs "command" or "url")')
  }
  return items
}

export class McpServerManager {
  constructor(
    private readonly database: EngineDatabase,
    private readonly vault: CryptoVault,
    private readonly bus?: EventBus
  ) {}

  private mapRow(row: Record<string, unknown>): StandaloneMcpServerRecord {
    let args: string[] = []
    try {
      const parsed = JSON.parse(String(row.args_json || "[]"))
      if (Array.isArray(parsed)) args = parsed.map(String)
    } catch {
      args = []
    }
    const env = row.env_enc ? this.vault.decryptJson<Record<string, string>>(String(row.env_enc), {}) : {}
    const headers = row.headers_enc
      ? this.vault.decryptJson<Record<string, string>>(String(row.headers_enc), {})
      : {}
    const transport: McpTransportKind = row.transport === "http" ? "http" : "stdio"
    const target: McpExecTarget = row.target === "pc" ? "pc" : "server"
    return {
      id: String(row.id),
      ownerUserId: row.owner_user_id ? String(row.owner_user_id) : null,
      isShared: Number(row.is_shared || 0) === 1,
      name: String(row.name || ""),
      label: String(row.label || row.name || ""),
      description: String(row.description || ""),
      transport,
      target,
      command: String(row.command || ""),
      args,
      url: String(row.url || ""),
      env: cleanStringRecord(env),
      headers: cleanStringRecord(headers),
      enabled: Number(row.enabled ?? 1) === 1,
      createdAt: String(row.created_at || ""),
      updatedAt: String(row.updated_at || ""),
    }
  }

  toPublic(rec: StandaloneMcpServerRecord): PublicMcpServerRecord {
    return {
      id: rec.id,
      ownerUserId: rec.ownerUserId,
      isShared: rec.isShared,
      name: rec.name,
      label: rec.label,
      description: rec.description,
      transport: rec.transport,
      target: rec.target,
      command: rec.command,
      args: rec.args,
      url: rec.url,
      envKeys: Object.keys(rec.env),
      headerKeys: Object.keys(rec.headers),
      enabled: rec.enabled,
      createdAt: rec.createdAt,
      updatedAt: rec.updatedAt,
    }
  }

  toPluginMcpServer(rec: StandaloneMcpServerRecord): PluginMcpServer {
    return {
      name: rec.name,
      ...(rec.transport === "stdio" ? { target: rec.target, command: rec.command, args: rec.args } : { url: rec.url }),
      ...(Object.keys(rec.env).length > 0 ? { env: rec.env } : {}),
      ...(Object.keys(rec.headers).length > 0 ? { headers: rec.headers } : {}),
    }
  }

  async listForActor(actor: { userId: string; isAdmin: boolean }): Promise<StandaloneMcpServerRecord[]> {
    const rows = actor.isAdmin
      ? await this.database.query<Record<string, unknown>>(
          `SELECT * FROM mcp_servers ORDER BY is_shared DESC, created_at ASC`
        )
      : await this.database.query<Record<string, unknown>>(
          `SELECT * FROM mcp_servers WHERE owner_user_id = ? OR is_shared = 1 ORDER BY is_shared DESC, created_at ASC`,
          [actor.userId]
        )
    return rows.map((r) => this.mapRow(r))
  }

  async listActiveForUser(userId: string): Promise<StandaloneMcpServerRecord[]> {
    const rows = await this.database.query<Record<string, unknown>>(
      `SELECT * FROM mcp_servers WHERE enabled = 1 AND (owner_user_id = ? OR is_shared = 1) ORDER BY created_at ASC`,
      [userId]
    )
    return rows.map((r) => this.mapRow(r))
  }

  async getById(id: string): Promise<StandaloneMcpServerRecord | null> {
    const row = await this.database.queryOne<Record<string, unknown>>(
      `SELECT * FROM mcp_servers WHERE id = ?`,
      [id]
    )
    return row ? this.mapRow(row) : null
  }

  private validateAndNormalizeCreate(input: CreateMcpServerInput): {
    name: string
    label: string
    description: string
    transport: McpTransportKind
    target: McpExecTarget
    command: string
    args: string[]
    url: string
    env: Record<string, string>
    headers: Record<string, string>
    enabled: boolean
  } {
    const name = normalizeMcpName(input.name)
    if (!name) {
      throw new Error("MCP server name is required (letters, digits, _ or -)")
    }
    const url = String(input.url || "").trim()
    const command = String(input.command || "").trim()
    const transport: McpTransportKind =
      input.transport === "http" ? "http" : input.transport === "stdio" ? "stdio" : url ? "http" : "stdio"

    if (transport === "http") {
      if (!url || !/^https?:\/\//i.test(url)) {
        throw new Error("Valid http:// or https:// URL is required for HTTP MCP server")
      }
    } else {
      if (!command) {
        throw new Error("Command is required for stdio MCP server (e.g. npx, uvx, or binary path)")
      }
    }

    const target: McpExecTarget = input.target === "pc" ? "pc" : "server"
    const label = String(input.label || "").trim().slice(0, 80) || name
    const description = String(input.description || "").trim().slice(0, 300)
    return {
      name,
      label,
      description,
      transport,
      target,
      command: transport === "stdio" ? command : "",
      args: transport === "stdio" ? cleanArgsArray(input.args) : [],
      url: transport === "http" ? url : "",
      env: cleanStringRecord(input.env),
      headers: cleanStringRecord(input.headers),
      enabled: input.enabled !== false,
    }
  }

  async create(
    input: CreateMcpServerInput,
    actor: { userId: string; isAdmin: boolean }
  ): Promise<StandaloneMcpServerRecord> {
    const norm = this.validateAndNormalizeCreate(input)
    const isShared = Boolean(actor.isAdmin && input.isShared)
    const ownerUserId = isShared ? null : actor.userId
    const now = new Date().toISOString()

    // Check if same name already exists in this scope -> upsert cleanly
    const existing = isShared
      ? await this.database.queryOne<Record<string, unknown>>(
          `SELECT * FROM mcp_servers WHERE is_shared = 1 AND name = ?`,
          [norm.name]
        )
      : await this.database.queryOne<Record<string, unknown>>(
          `SELECT * FROM mcp_servers WHERE owner_user_id = ? AND is_shared = 0 AND name = ?`,
          [actor.userId, norm.name]
        )

    if (existing) {
      return await this.update(
        String(existing.id),
        {
          label: norm.label,
          description: norm.description,
          transport: norm.transport,
          target: norm.target,
          command: norm.command,
          args: norm.args,
          url: norm.url,
          env: norm.env,
          headers: norm.headers,
          enabled: norm.enabled,
        },
        actor
      )
    }

    const id = generateId("mcp")
    const envEnc = Object.keys(norm.env).length > 0 ? this.vault.encryptJson(norm.env) : ""
    const headersEnc = Object.keys(norm.headers).length > 0 ? this.vault.encryptJson(norm.headers) : ""

    await this.database.execute(
      `INSERT INTO mcp_servers (
        id, owner_user_id, is_shared, name, label, description,
        transport, target, command, args_json, url,
        env_enc, headers_enc, enabled, created_at, updated_at
      ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
      [
        id,
        ownerUserId,
        isShared ? 1 : 0,
        norm.name,
        norm.label,
        norm.description,
        norm.transport,
        norm.target,
        norm.command,
        JSON.stringify(norm.args),
        norm.url,
        envEnc,
        headersEnc,
        norm.enabled ? 1 : 0,
        now,
        now,
      ]
    )

    const saved = (await this.getById(id))!
    this.emitUpdated(actor.userId, isShared)
    return saved
  }

  async importJson(
    rawJson: string,
    opts: { target?: McpExecTarget; isShared?: boolean },
    actor: { userId: string; isAdmin: boolean }
  ): Promise<StandaloneMcpServerRecord[]> {
    const specs = parseMcpServersJson(rawJson, {
      target: opts.target,
      isShared: actor.isAdmin ? opts.isShared : false,
    })
    const created: StandaloneMcpServerRecord[] = []
    for (const spec of specs) {
      created.push(await this.create(spec, actor))
    }
    return created
  }

  async update(
    id: string,
    patch: UpdateMcpServerInput,
    actor: { userId: string; isAdmin: boolean }
  ): Promise<StandaloneMcpServerRecord> {
    const existing = await this.getById(id)
    if (!existing) throw new Error(`MCP server not found: ${id}`)
    if (!actor.isAdmin && (existing.isShared || existing.ownerUserId !== actor.userId)) {
      throw new Error("Access denied to modify this MCP server")
    }

    const name = patch.name !== undefined ? normalizeMcpName(patch.name) : existing.name
    if (!name) throw new Error("MCP server name cannot be empty")
    const transport: McpTransportKind =
      patch.transport === "http" ? "http" : patch.transport === "stdio" ? "stdio" : existing.transport
    const target: McpExecTarget =
      patch.target === "pc" ? "pc" : patch.target === "server" ? "server" : existing.target
    const command = patch.command !== undefined ? String(patch.command).trim() : existing.command
    const args = patch.args !== undefined ? cleanArgsArray(patch.args) : existing.args
    const url = patch.url !== undefined ? String(patch.url).trim() : existing.url
    if (transport === "http" && (!url || !/^https?:\/\//i.test(url))) {
      throw new Error("Valid http:// or https:// URL is required for HTTP MCP server")
    }
    if (transport === "stdio" && !command) {
      throw new Error("Command is required for stdio MCP server")
    }

    const mergedEnv: Record<string, string> = { ...existing.env }
    if (Array.isArray(patch.removeEnvKeys)) {
      for (const k of patch.removeEnvKeys) delete mergedEnv[k]
    }
    if (patch.env && typeof patch.env === "object") {
      for (const [k, v] of Object.entries(patch.env)) {
        const key = k.trim()
        if (!key) continue
        // Empty string preserves existing secret if already stored; non-empty updates it
        if (v === "" && key in mergedEnv) continue
        mergedEnv[key] = String(v)
      }
    }

    const mergedHeaders: Record<string, string> = { ...existing.headers }
    if (Array.isArray(patch.removeHeaderKeys)) {
      for (const k of patch.removeHeaderKeys) delete mergedHeaders[k]
    }
    if (patch.headers && typeof patch.headers === "object") {
      for (const [k, v] of Object.entries(patch.headers)) {
        const key = k.trim()
        if (!key) continue
        if (v === "" && key in mergedHeaders) continue
        mergedHeaders[key] = String(v)
      }
    }

    const isShared = actor.isAdmin && patch.isShared !== undefined ? Boolean(patch.isShared) : existing.isShared
    const ownerUserId = isShared ? null : existing.ownerUserId || actor.userId
    const label = patch.label !== undefined ? String(patch.label).trim().slice(0, 80) || name : existing.label
    const description =
      patch.description !== undefined ? String(patch.description).trim().slice(0, 300) : existing.description
    const enabled = patch.enabled !== undefined ? Boolean(patch.enabled) : existing.enabled
    const now = new Date().toISOString()

    await this.database.execute(
      `UPDATE mcp_servers SET
        owner_user_id = ?, is_shared = ?, name = ?, label = ?, description = ?,
        transport = ?, target = ?, command = ?, args_json = ?, url = ?,
        env_enc = ?, headers_enc = ?, enabled = ?, updated_at = ?
       WHERE id = ?`,
      [
        ownerUserId,
        isShared ? 1 : 0,
        name,
        label,
        description,
        transport,
        target,
        transport === "stdio" ? command : "",
        JSON.stringify(transport === "stdio" ? args : []),
        transport === "http" ? url : "",
        Object.keys(mergedEnv).length > 0 ? this.vault.encryptJson(mergedEnv) : "",
        Object.keys(mergedHeaders).length > 0 ? this.vault.encryptJson(mergedHeaders) : "",
        enabled ? 1 : 0,
        now,
        id,
      ]
    )

    const updated = (await this.getById(id))!
    this.emitUpdated(actor.userId, isShared)
    return updated
  }

  async delete(id: string, actor: { userId: string; isAdmin: boolean }): Promise<boolean> {
    const existing = await this.getById(id)
    if (!existing) return false
    if (!actor.isAdmin && (existing.isShared || existing.ownerUserId !== actor.userId)) {
      throw new Error("Access denied to delete this MCP server")
    }
    await this.database.execute(`DELETE FROM mcp_servers WHERE id = ?`, [id])
    this.emitUpdated(actor.userId, existing.isShared)
    return true
  }

  private emitUpdated(userId: string, isShared: boolean): void {
    this.bus?.publish({
      type: "plugins.updated",
      userId: isShared ? null : userId,
      payload: { kind: "mcp_servers" },
    })
  }
}
