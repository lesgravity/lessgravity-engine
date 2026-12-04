export const IGNOREG_FILENAME = ".ignoreg"

export const DEFAULT_IGNOREG_CONTENT = `# Lessgravity .ignoreg — игнорируемые папки и файлы (не синхронизируются с ПК)
# Поддерживаются стандартные шаблоны .gitignore: папки/, *, **, ?, !исключения

# Зависимости и окружения
node_modules/
.venv/
venv/
__pycache__/
.pytest_cache/
vendor/

# Системы контроля версий и IDE
.git/
.svn/
.hg/
.idea/
.vscode/
.DS_Store
Thumbs.db

# Сборки, артефакты и кэш
dist/
dist-electron/
build/
out/
release/
target/
.next/
.nuxt/
.turbo/
.cache/
coverage/

# Логи, базы данных, архивы и тяжёлые бинарники
*.log
*.sqlite
*.sqlite-*
*.db
*.zip
*.tar
*.tar.gz
*.tgz
*.dmg
*.pkg
*.exe
*.dll
*.so
*.dylib
*.wasm
*.asar
*.mp4
*.mov
*.avi
*.mp3
*.wav

# Автогенерируемые lock-файлы
package-lock.json
bun.lock
yarn.lock
pnpm-lock.yaml
`

interface CompiledIgnoreRule {
  raw: string
  negated: boolean
  dirOnly: boolean
  anchored: boolean
  hasSlash: boolean
  regex: RegExp
}

function normalizePath(p: string): string {
  return p.replace(/\\/g, "/").replace(/^\/+/, "").replace(/\/+$/, "")
}

function globToRegexSource(glob: string): string {
  let out = ""
  for (let i = 0; i < glob.length; i++) {
    const ch = glob[i]
    if (ch === "*") {
      if (glob[i + 1] === "*") {
        // Handle /**/ or leading **/ or trailing /**
        if (glob[i + 2] === "/") {
          out += "(?:.*/)?"
          i += 2
        } else {
          out += ".*"
          i += 1
        }
      } else {
        out += "[^/]*"
      }
    } else if (ch === "?") {
      out += "[^/]"
    } else if (/[.+^${}()|[\]\\]/.test(ch)) {
      out += `\\${ch}`
    } else {
      out += ch
    }
  }
  return out
}

function compileRule(rawLine: string): CompiledIgnoreRule | null {
  let line = rawLine.trim()
  if (!line || line.startsWith("#")) return null

  let negated = false
  if (line.startsWith("!")) {
    negated = true
    line = line.slice(1).trim()
    if (!line) return null
  }

  let dirOnly = false
  if (line.endsWith("/")) {
    dirOnly = true
    line = line.replace(/\/+$/, "")
    if (!line) return null
  }

  let anchored = false
  if (line.startsWith("/")) {
    anchored = true
    line = line.replace(/^\/+/, "")
    if (!line) return null
  }

  const normalized = line.replace(/\\/g, "/")
  const hasSlash = normalized.includes("/")
  const patSrc = globToRegexSource(normalized)

  // gitignore semantics:
  // - anchored or contains slash -> matches from root (and matches descendants if dir)
  // - basename pattern (no slash) -> matches any path segment or file basename at any depth
  let regex: RegExp
  if (anchored || hasSlash) {
    regex = new RegExp(`^${patSrc}(?:$|/)`)
  } else {
    regex = new RegExp(`(?:^|/)${patSrc}(?:$|/)`)
  }

  return { raw: rawLine.trim(), negated, dirOnly, anchored, hasSlash, regex }
}

export function parseIgnoregPatterns(raw: string): string[] {
  return (raw || "")
    .split(/\r?\n/)
    .map((l) => l.trim())
    .filter((l) => Boolean(l) && !l.startsWith("#"))
}

export class IgnoregMatcher {
  private readonly rules: CompiledIgnoreRule[]
  private readonly rawPatterns: string[]

  constructor(rawTexts: Array<string | null | undefined>) {
    this.rules = []
    this.rawPatterns = []
    for (const raw of rawTexts) {
      if (!raw) continue
      for (const line of raw.split(/\r?\n/)) {
        const rule = compileRule(line)
        if (rule) {
          this.rules.push(rule)
          this.rawPatterns.push(rule.raw)
        }
      }
    }
  }

  getRawPatterns(): string[] {
    return [...this.rawPatterns]
  }

  /**
   * Returns true if `relPath` (file or directory) is ignored by `.ignoreg` rules.
   * Properly handles parent-directory ignores (e.g. `dist/` ignores `dist/a/b.js`) and `!negation`.
   */
  isIgnored(relPath: string, isDir = false): boolean {
    const clean = normalizePath(relPath)
    if (!clean) return false
    const segments = clean.split("/")

    let ignored = false
    for (const rule of this.rules) {
      let matched = false
      if (rule.dirOnly) {
        if (isDir) {
          matched = rule.regex.test(clean)
        } else {
          // A file is matched by a dirOnly rule if any ancestor directory matches it
          for (let i = 1; i < segments.length; i++) {
            const ancestor = segments.slice(0, i).join("/")
            if (rule.regex.test(ancestor)) {
              matched = true
              break
            }
          }
        }
      } else {
        matched = rule.regex.test(clean)
      }
      if (matched) {
        ignored = !rule.negated
      }
    }
    return ignored
  }
}

export function addPatternsToIgnoregText(
  existingRaw: string,
  patterns: string[]
): { content: string; added: string[] } {
  const existingSet = new Set(parseIgnoregPatterns(existingRaw))
  const added: string[] = []
  for (const raw of patterns) {
    const clean = raw.trim()
    if (!clean || clean.startsWith("#") || existingSet.has(clean)) continue
    existingSet.add(clean)
    added.push(clean)
  }
  if (added.length === 0) {
    return { content: existingRaw, added: [] }
  }
  const base = existingRaw.replace(/\s+$/, "")
  const next = base ? `${base}\n${added.join("\n")}\n` : `${added.join("\n")}\n`
  return { content: next, added }
}
