import type { FastifyInstance } from "fastify"
import type { EngineDatabase } from "../db/database.js"
import type { PromptTemplateRecord } from "../providers/types.js"
import type { AuthService } from "../security/auth.js"
import { generateId } from "../security/crypto.js"

interface PromptTemplateRow {
  id: string
  user_id: string | null
  slug: string
  title: string
  description: string
  content: string
  category: string
  is_shared: number
  usage_count: number
  created_at: string
  updated_at: string
}

const BUILTIN_TEMPLATES: PromptTemplateRecord[] = [
  {
    id: "builtin_review",
    userId: null,
    slug: "review",
    title: "Code Review",
    description: "Deep review for bugs, edge cases, security & performance",
    content:
      "Review {{target:recent changes}} carefully. Check for logic bugs, edge cases, security issues, and performance bottlenecks. Focus on: {{focus:correctness and maintainability}}. Give actionable fixes with exact file paths.",
    category: "engineering",
    isShared: true,
    isBuiltin: true,
    usageCount: 0,
    createdAt: "2026-01-01T00:00:00.000Z",
    updatedAt: "2026-01-01T00:00:00.000Z",
  },
  {
    id: "builtin_refactor",
    userId: null,
    slug: "refactor",
    title: "Clean Refactor",
    description: "Simplify & modularize code without changing behavior",
    content:
      "Refactor {{target}} to improve clarity, remove duplication, and keep functions modular. Preserve existing behavior and verify with {{verify:tests and typecheck}}.",
    category: "engineering",
    isShared: true,
    isBuiltin: true,
    usageCount: 0,
    createdAt: "2026-01-01T00:00:00.000Z",
    updatedAt: "2026-01-01T00:00:00.000Z",
  },
  {
    id: "builtin_bugfix",
    userId: null,
    slug: "bugfix",
    title: "Root-Cause Bugfix",
    description: "Diagnose root cause, fix cleanly, and add a regression test",
    content:
      "Investigate and fix this bug: {{symptom}}. Find the exact root cause (do not patch symptoms), implement the minimal clean fix, and add a regression test covering it.",
    category: "debugging",
    isShared: true,
    isBuiltin: true,
    usageCount: 0,
    createdAt: "2026-01-01T00:00:00.000Z",
    updatedAt: "2026-01-01T00:00:00.000Z",
  },
  {
    id: "builtin_tests",
    userId: null,
    slug: "tests",
    title: "Write Tests",
    description: "Add unit & edge-case test coverage",
    content:
      "Write thorough automated tests for {{target}} covering happy paths, error handling, and boundary conditions. Run the test suite and make sure all tests pass.",
    category: "testing",
    isShared: true,
    isBuiltin: true,
    usageCount: 0,
    createdAt: "2026-01-01T00:00:00.000Z",
    updatedAt: "2026-01-01T00:00:00.000Z",
  },
  {
    id: "builtin_audit",
    userId: null,
    slug: "audit",
    title: "Security & Architecture Audit",
    description: "Audit permissions, input validation, leaks & dead code",
    content:
      "Perform a thorough audit of {{scope:the current project}}: check RBAC/auth boundaries, secret leaks, unsafe shell/path handling, memory leaks, and dead code. Summarize findings by severity and fix critical issues.",
    category: "security",
    isShared: true,
    isBuiltin: true,
    usageCount: 0,
    createdAt: "2026-01-01T00:00:00.000Z",
    updatedAt: "2026-01-01T00:00:00.000Z",
  },
]

const RESERVED_SLUGS = new Set(["new", "clear", "model", "compact", "settings", "export", "stop", "help"])

function normalizeSlug(raw: string): string {
  const clean = String(raw || "")
    .trim()
    .toLowerCase()
    .replace(/^\/+/, "")
    .replace(/[^a-z0-9_-]+/g, "-")
    .replace(/^-+|-+$/g, "")
    .slice(0, 40)
  if (!clean) throw new Error("Template slash slug is required (e.g. review, fix-pr)")
  if (RESERVED_SLUGS.has(clean)) {
    throw new Error(`Slug "/${clean}" is reserved by a built-in command`)
  }
  return clean
}

function mapTemplateRow(r: PromptTemplateRow): PromptTemplateRecord {
  return {
    id: r.id,
    userId: r.user_id,
    slug: r.slug,
    title: r.title,
    description: r.description || "",
    content: r.content,
    category: r.category || "general",
    isShared: Boolean(r.is_shared),
    isBuiltin: false,
    usageCount: Number(r.usage_count || 0),
    createdAt: r.created_at,
    updatedAt: r.updated_at,
  }
}

export function registerTemplateRoutes(
  app: FastifyInstance,
  deps: {
    authService: AuthService
    database: EngineDatabase
  }
): void {
  const { authService, database } = deps

  app.get("/api/templates", { preHandler: authService.requireAuth }, async (req) => {
    const auth = req.auth!
    const rows = await database.query<PromptTemplateRow>(
      `SELECT * FROM prompt_templates
       WHERE user_id = ? OR is_shared = 1
       ORDER BY usage_count DESC, updated_at DESC`,
      [auth.userId]
    )
    const custom = rows.map(mapTemplateRow)
    const overriddenSlugs = new Set(custom.map((t) => t.slug))
    const builtins = BUILTIN_TEMPLATES.filter((b) => !overriddenSlugs.has(b.slug))
    return { templates: [...custom, ...builtins] }
  })

  app.post("/api/templates", { preHandler: authService.requireAuth }, async (req, reply) => {
    const auth = req.auth!
    const body = (req.body || {}) as {
      slug?: string
      title?: string
      description?: string
      content?: string
      category?: string
      isShared?: boolean
    }
    try {
      const slug = normalizeSlug(body.slug || body.title || "")
      const title = String(body.title || slug).trim().slice(0, 120)
      const content = String(body.content || "").trim()
      if (!content) return reply.code(400).send({ error: { message: "Template content is required" } })
      const description = String(body.description || "").trim().slice(0, 240)
      const category = String(body.category || "general").trim().slice(0, 48) || "general"
      const isShared = auth.role === "admin" && Boolean(body.isShared)

      const dup = await database.queryOne<{ id: string }>(
        "SELECT id FROM prompt_templates WHERE user_id = ? AND slug = ?",
        [auth.userId, slug]
      )
      if (dup) {
        return reply.code(409).send({ error: { message: `Template "/${slug}" already exists` } })
      }

      const id = generateId("tpl")
      const now = new Date().toISOString()
      await database.execute(
        `INSERT INTO prompt_templates (
          id, user_id, slug, title, description, content, category, is_shared, usage_count, created_at, updated_at
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, 0, ?, ?)`,
        [id, auth.userId, slug, title, description, content, category, isShared ? 1 : 0, now, now]
      )
      const row = await database.queryOne<PromptTemplateRow>("SELECT * FROM prompt_templates WHERE id = ?", [id])
      return { template: row ? mapTemplateRow(row) : null }
    } catch (err) {
      return reply.code(400).send({ error: { message: err instanceof Error ? err.message : String(err) } })
    }
  })

  app.patch("/api/templates/:id", { preHandler: authService.requireAuth }, async (req, reply) => {
    const auth = req.auth!
    const { id } = req.params as { id: string }
    const existing = await database.queryOne<PromptTemplateRow>("SELECT * FROM prompt_templates WHERE id = ?", [id])
    if (!existing) return reply.code(404).send({ error: { message: "Template not found" } })
    if (existing.user_id !== auth.userId && auth.role !== "admin") {
      return reply.code(403).send({ error: { message: "Forbidden" } })
    }
    const body = (req.body || {}) as {
      slug?: string
      title?: string
      description?: string
      content?: string
      category?: string
      isShared?: boolean
    }
    try {
      const slug = body.slug !== undefined ? normalizeSlug(body.slug) : existing.slug
      const title = body.title !== undefined ? String(body.title).trim().slice(0, 120) || existing.title : existing.title
      const content = body.content !== undefined ? String(body.content).trim() : existing.content
      if (!content) return reply.code(400).send({ error: { message: "Template content cannot be empty" } })
      const description =
        body.description !== undefined ? String(body.description).trim().slice(0, 240) : existing.description
      const category =
        body.category !== undefined ? String(body.category).trim().slice(0, 48) || "general" : existing.category
      const isShared =
        auth.role === "admin" && typeof body.isShared === "boolean"
          ? body.isShared
            ? 1
            : 0
          : existing.is_shared
      const now = new Date().toISOString()

      await database.execute(
        `UPDATE prompt_templates
         SET slug = ?, title = ?, description = ?, content = ?, category = ?, is_shared = ?, updated_at = ?
         WHERE id = ?`,
        [slug, title, description, content, category, isShared, now, id]
      )
      const updated = await database.queryOne<PromptTemplateRow>("SELECT * FROM prompt_templates WHERE id = ?", [id])
      return { template: updated ? mapTemplateRow(updated) : null }
    } catch (err) {
      return reply.code(400).send({ error: { message: err instanceof Error ? err.message : String(err) } })
    }
  })

  app.delete("/api/templates/:id", { preHandler: authService.requireAuth }, async (req, reply) => {
    const auth = req.auth!
    const { id } = req.params as { id: string }
    const existing = await database.queryOne<PromptTemplateRow>("SELECT * FROM prompt_templates WHERE id = ?", [id])
    if (!existing) return reply.code(404).send({ error: { message: "Template not found" } })
    if (existing.user_id !== auth.userId && auth.role !== "admin") {
      return reply.code(403).send({ error: { message: "Forbidden" } })
    }
    await database.execute("DELETE FROM prompt_templates WHERE id = ?", [id])
    return { ok: true }
  })

  app.post("/api/templates/:id/use", { preHandler: authService.requireAuth }, async (req) => {
    const { id } = req.params as { id: string }
    if (id.startsWith("builtin_")) return { ok: true }
    await database
      .execute("UPDATE prompt_templates SET usage_count = usage_count + 1 WHERE id = ?", [id])
      .catch(() => {})
    return { ok: true }
  })
}
