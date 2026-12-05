import { mkdirSync } from "node:fs"
import { resolve } from "node:path"
import pg from "pg"
import { PGlite } from "@electric-sql/pglite"

// Ensure PostgreSQL BIGINT (OID 20) & NUMERIC (OID 1700) return JS numbers consistently
pg.types.setTypeParser(20, (val: string) => Number(val))
pg.types.setTypeParser(1700, (val: string) => Number(val))

export interface PgQueryResult<T = Record<string, unknown>> {
  rows: T[]
  rowCount: number
}

export interface PgDriver {
  readonly backend: "postgres" | "pglite"
  readonly targetLabel: string
  readonly serverVersion: string
  query<T = Record<string, unknown>>(sql: string, params?: unknown[]): Promise<T[]>
  queryOne<T = Record<string, unknown>>(sql: string, params?: unknown[]): Promise<T | null>
  execute(sql: string, params?: unknown[]): Promise<{ changes: number }>
  exec(sql: string): Promise<void>
  close(): Promise<void>
}

/**
 * Safely translates `?` parameter placeholders to PostgreSQL `$1, $2, ...`,
 * ignoring `?` inside single-quoted string literals or `--` comments.
 */
export function toPgPlaceholders(sql: string): string {
  if (!sql.includes("?")) return sql
  let out = ""
  let idx = 0
  let inSingle = false
  let inLineComment = false
  for (let i = 0; i < sql.length; i++) {
    const ch = sql[i]
    const next = sql[i + 1]
    if (inLineComment) {
      out += ch
      if (ch === "\n") inLineComment = false
      continue
    }
    if (!inSingle && ch === "-" && next === "-") {
      inLineComment = true
      out += "--"
      i++
      continue
    }
    if (ch === "'") {
      if (inSingle && next === "'") {
        out += "''"
        i++
        continue
      }
      inSingle = !inSingle
      out += ch
      continue
    }
    if (!inSingle && ch === "?") {
      idx++
      out += `$${idx}`
      continue
    }
    out += ch
  }
  return out
}

function normalizeRowNumbers<T>(row: T): T {
  if (!row || typeof row !== "object") return row
  const obj = row as Record<string, unknown>
  for (const key of Object.keys(obj)) {
    const val = obj[key]
    if (typeof val === "bigint") {
      obj[key] = Number(val)
    }
  }
  return row
}

function maskDatabaseUrl(url: string): string {
  try {
    const parsed = new URL(url)
    const host = parsed.hostname || "localhost"
    const port = parsed.port ? `:${parsed.port}` : ""
    const db = parsed.pathname.replace(/^\//, "") || "postgres"
    return `postgresql://${host}${port}/${db}`
  } catch {
    return "postgresql://configured"
  }
}

export async function createPgDriver(opts: {
  databaseUrl?: string
  dataDir: string
}): Promise<PgDriver> {
  const url = (opts.databaseUrl || "").trim()

  if (url && /^postgres(ql)?:\/\//i.test(url)) {
    const pool = new pg.Pool({
      connectionString: url,
      max: 16,
      idleTimeoutMillis: 30_000,
      connectionTimeoutMillis: 10_000,
    })

    // Verify connection & discover PostgreSQL server version
    let serverVersion = "PostgreSQL"
    const verRes = await pool.query<{ version: string }>("SELECT version()")
    if (verRes.rows[0]?.version) {
      serverVersion = verRes.rows[0].version.split(" on ")[0].trim()
    }

    return {
      backend: "postgres",
      targetLabel: maskDatabaseUrl(url),
      serverVersion,
      async query<T = Record<string, unknown>>(sql: string, params: unknown[] = []): Promise<T[]> {
        const res = await pool.query(toPgPlaceholders(sql), params)
        return (res.rows as T[]).map(normalizeRowNumbers)
      },
      async queryOne<T = Record<string, unknown>>(sql: string, params: unknown[] = []): Promise<T | null> {
        const res = await pool.query(toPgPlaceholders(sql), params)
        return res.rows[0] ? normalizeRowNumbers(res.rows[0] as T) : null
      },
      async execute(sql: string, params: unknown[] = []): Promise<{ changes: number }> {
        const res = await pool.query(toPgPlaceholders(sql), params)
        return { changes: Number(res.rowCount ?? 0) }
      },
      async exec(sql: string): Promise<void> {
        await pool.query(sql)
      },
      async close(): Promise<void> {
        await pool.end()
      },
    }
  }

  // Embedded genuine PostgreSQL engine (PGlite) — zero external daemon required for standalone Docker / tests!
  const isMemory = url === "pglite://memory"
  const pgDataDir = isMemory ? undefined : resolve(opts.dataDir, "pgdata")
  if (pgDataDir) mkdirSync(pgDataDir, { recursive: true })

  const pglite = pgDataDir ? new PGlite(pgDataDir) : new PGlite()
  await pglite.waitReady

  let serverVersion = "PostgreSQL (embedded)"
  try {
    const verRes = await pglite.query<{ version: string }>("SELECT version()")
    if (verRes.rows[0]?.version) {
      serverVersion = `${verRes.rows[0].version.split(" on ")[0].trim()} (embedded)`
    }
  } catch {
    // ignore
  }

  return {
    backend: "pglite",
    targetLabel: isMemory ? "pglite://memory" : pgDataDir!,
    serverVersion,
    async query<T = Record<string, unknown>>(sql: string, params: unknown[] = []): Promise<T[]> {
      const res = await pglite.query<T>(toPgPlaceholders(sql), params)
      return res.rows.map(normalizeRowNumbers)
    },
    async queryOne<T = Record<string, unknown>>(sql: string, params: unknown[] = []): Promise<T | null> {
      const res = await pglite.query<T>(toPgPlaceholders(sql), params)
      return res.rows[0] ? normalizeRowNumbers(res.rows[0]) : null
    },
    async execute(sql: string, params: unknown[] = []): Promise<{ changes: number }> {
      const res = await pglite.query(toPgPlaceholders(sql), params)
      return { changes: Number(res.affectedRows ?? 0) }
    },
    async exec(sql: string): Promise<void> {
      await pglite.exec(sql)
    },
    async close(): Promise<void> {
      await pglite.close()
    },
  }
}
