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

/**
 * Strips NUL bytes (`0x00`) and unpaired UTF-16 surrogates that PostgreSQL strictly rejects
 * with `invalid byte sequence for encoding "UTF8": 0x00` on TEXT/JSON columns.
 */
export function sanitizeUtf8ForPostgres(input: string): string {
  if (!input) return input
  let out = input.includes("\u0000") ? input.replace(/\u0000/g, "") : input
  // Replace lone UTF-16 surrogates only if present (fast regex guard avoids allocation on clean text)
  if (/[\uD800-\uDFFF]/.test(out)) {
    let fixed = ""
    for (let i = 0; i < out.length; i++) {
      const code = out.charCodeAt(i)
      if (code >= 0xd800 && code <= 0xdbff) {
        const next = i + 1 < out.length ? out.charCodeAt(i + 1) : 0
        if (next >= 0xdc00 && next <= 0xdfff) {
          fixed += out[i] + out[i + 1]
          i++
        } else {
          fixed += "\uFFFD"
        }
      } else if (code >= 0xdc00 && code <= 0xdfff) {
        fixed += "\uFFFD"
      } else {
        fixed += out[i]
      }
    }
    out = fixed
  }
  return out
}

function sanitizePgParam(val: unknown): unknown {
  if (typeof val === "string") return sanitizeUtf8ForPostgres(val)
  if (Array.isArray(val)) return val.map(sanitizePgParam)
  return val
}

function sanitizePgParams(params: unknown[]): unknown[] {
  if (!params || params.length === 0) return params
  let changed = false
  const out = params.map((p) => {
    const clean = sanitizePgParam(p)
    if (clean !== p) changed = true
    return clean
  })
  return changed ? out : params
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
        const res = await pool.query(toPgPlaceholders(sql), sanitizePgParams(params))
        return (res.rows as T[]).map(normalizeRowNumbers)
      },
      async queryOne<T = Record<string, unknown>>(sql: string, params: unknown[] = []): Promise<T | null> {
        const res = await pool.query(toPgPlaceholders(sql), sanitizePgParams(params))
        return res.rows[0] ? normalizeRowNumbers(res.rows[0] as T) : null
      },
      async execute(sql: string, params: unknown[] = []): Promise<{ changes: number }> {
        const res = await pool.query(toPgPlaceholders(sql), sanitizePgParams(params))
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
      const res = await pglite.query<T>(toPgPlaceholders(sql), sanitizePgParams(params))
      return res.rows.map(normalizeRowNumbers)
    },
    async queryOne<T = Record<string, unknown>>(sql: string, params: unknown[] = []): Promise<T | null> {
      const res = await pglite.query<T>(toPgPlaceholders(sql), sanitizePgParams(params))
      return res.rows[0] ? normalizeRowNumbers(res.rows[0]) : null
    },
    async execute(sql: string, params: unknown[] = []): Promise<{ changes: number }> {
      const res = await pglite.query(toPgPlaceholders(sql), sanitizePgParams(params))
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
