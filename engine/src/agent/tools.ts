import type { CanonicalToolDefinition } from "../providers/types.js"

export const SANDBOX_TOOLS: CanonicalToolDefinition[] = [
  {
    name: "sandbox_list_files",
    description: "List files and directories inside the persistent server-side session sandbox (capped at 400 entries; use sandbox_glob for larger projects).",
    parameters: {
      type: "object",
      properties: { path: { type: "string", description: "Relative subdirectory (default '.')" } },
    },
  },
  {
    name: "sandbox_read_file",
    description:
      "Read a file inside the server sandbox (up to 64MB text/minified-safe, or visual image/PDF up to 5MB!). Supports line window (`start_line`/`end_line`, default 1..220), in-file `pattern` search, multi-range (`ranges`), `head_lines`/`tail_lines`, and column slicing (`col_start`/`col_end`).",
    parameters: {
      type: "object",
      properties: {
        path: { type: "string", description: "Relative file path inside sandbox" },
        start_line: { type: "number", description: "1-based start line (default 1)" },
        end_line: { type: "number", description: "1-based inclusive end line (default start_line + 219)" },
        head_lines: { type: "number", description: "Read only the first N lines (1–400)" },
        tail_lines: { type: "number", description: "Read only the last N lines (1–400, fast EOF scan)" },
        ranges: {
          type: "array",
          description: "Read multiple non-contiguous line ranges in 1 call (up to 10 ranges)",
          items: {
            type: "object",
            properties: {
              start_line: { type: "number" },
              end_line: { type: "number" },
            },
            required: ["start_line", "end_line"],
          },
        },
        pattern: {
          type: "string",
          description: "Regex or literal text to search INSIDE this file (works on huge/minified files up to 64MB!)",
        },
        case_insensitive: { type: "boolean", description: "Case-insensitive `pattern` search (default false)" },
        fixed_strings: { type: "boolean", description: "Treat `pattern` as literal text instead of regex" },
        context_lines: { type: "number", description: "Context lines around each `pattern` match (0–5, default 1)" },
        max_matches: { type: "number", description: "Max `pattern` matches to return (default 30, max 100)" },
        col_start: { type: "number", description: "Optional 1-based column start for slicing very long/minified lines" },
        col_end: { type: "number", description: "Optional 1-based column end for slicing very long/minified lines" },
        max_line_chars: { type: "number", description: "Max chars per line before clamping (default 500, max 4000)" },
      },
      required: ["path"],
    },
  },
  {
    name: "sandbox_read_files",
    description:
      "Batch-read up to 8 sandbox files (with per-file line range, tail_lines, or in-file `pattern`) in ONE tool call to save turns and tokens.",
    parameters: {
      type: "object",
      properties: {
        files: {
          type: "array",
          description: "List of up to 8 file read specs",
          items: {
            type: "object",
            properties: {
              path: { type: "string" },
              start_line: { type: "number" },
              end_line: { type: "number" },
              head_lines: { type: "number" },
              tail_lines: { type: "number" },
              pattern: { type: "string" },
              fixed_strings: { type: "boolean" },
              case_insensitive: { type: "boolean" },
            },
            required: ["path"],
          },
        },
        max_total_chars: { type: "number", description: "Total char budget across batch (default 24000, max 36000)" },
      },
      required: ["files"],
    },
  },
  {
    name: "sandbox_file_outline",
    description:
      "Extract a compact structural outline of a file (classes, functions, methods, interfaces, Markdown headings, JSON/YAML keys + line numbers) using ~5% of the tokens of reading the full file. Prefer this BEFORE reading unfamiliar medium/large files!",
    parameters: {
      type: "object",
      properties: {
        path: { type: "string", description: "Relative file path inside sandbox" },
        query: { type: "string", description: "Optional regex/substring filter for symbol names" },
        max_symbols: { type: "number", description: "Max symbols to return (default 150, max 400)" },
      },
      required: ["path"],
    },
  },
  {
    name: "sandbox_write_file",
    description: "Create or overwrite a file inside the server-side session sandbox.",
    parameters: {
      type: "object",
      properties: {
        path: { type: "string", description: "Relative file path inside sandbox" },
        content: { type: "string", description: "Full file contents" },
      },
      required: ["path", "content"],
    },
  },
  {
    name: "sandbox_edit_file",
    description:
      "Flexible surgical editor for a sandbox file (returns compact unified diff). Supports: (1) unique `old_text` -> `new_text` (exact/CRLF/trimmed fallback, or `regex: true`), (2) `start_line`+`end_line` line-range replacement, (3) `insert_after` / `insert_before` anchor insertion, or (4) `insert_at_line`.",
    parameters: {
      type: "object",
      properties: {
        path: { type: "string", description: "Relative file path inside sandbox" },
        old_text: { type: "string", description: "Exact snippet (or regex when regex=true) to replace" },
        new_text: { type: "string", description: "Replacement or inserted text" },
        replace_all: { type: "boolean", description: "Replace every occurrence (default false)" },
        start_line: { type: "number", description: "1-based start line for line-range replacement (requires end_line)" },
        end_line: { type: "number", description: "1-based inclusive end line for line-range replacement" },
        insert_at_line: { type: "number", description: "Insert new_text before this 1-based line number" },
        insert_after: { type: "string", description: "Insert new_text immediately after this unique anchor snippet" },
        insert_before: { type: "string", description: "Insert new_text immediately before this unique anchor snippet" },
        regex: { type: "boolean", description: "Treat old_text as a regular expression (default false)" },
        case_insensitive: { type: "boolean", description: "Case-insensitive regex replacement (only when regex=true)" },
      },
      required: ["path", "new_text"],
    },
  },
  {
    name: "sandbox_apply_patch",
    description:
      "Atomically apply surgical edits (all-or-nothing, returns unified diff). Supports BOTH: (1) single-file `{ path, edits: [...] }` (`old_text`->`new_text`, `start_line`+`end_line`, `insert_after`/`insert_before`, `insert_at_line`, `regex`), AND (2) Codex-style multi-file `{ patch: '*** Begin Patch\\n*** Update File: a.ts\\n@@\\n-old\\n+new\\n*** Add File: b.ts\\n+hello\\n*** Delete File: c.ts\\n*** End Patch' }` (supports `*** Move to:`).",
    parameters: {
      type: "object",
      properties: {
        path: { type: "string", description: "Relative file path inside sandbox (for single-file `edits` mode)" },
        edits: {
          type: "array",
          description: "Ordered list of edits to apply atomically to `path`",
          items: {
            type: "object",
            properties: {
              old_text: { type: "string" },
              new_text: { type: "string" },
              replace_all: { type: "boolean" },
              start_line: { type: "number" },
              end_line: { type: "number" },
              insert_at_line: { type: "number" },
              insert_after: { type: "string" },
              insert_before: { type: "string" },
              regex: { type: "boolean" },
              case_insensitive: { type: "boolean" },
            },
            required: ["new_text"],
          },
        },
        patch: {
          type: "string",
          description: "Optional Codex-style multi-file `*** Begin Patch ... *** End Patch` block for atomic multi-file add/update/move/delete",
        },
      },
    },
  },
  {
    name: "sandbox_grep",
    description:
      "Fast ripgrep-backed regex/text search across the sandbox (match-centered on minified lines). Prefer `output_mode='files'` or `'count'` first on large codebases; use `offset` to paginate.",
    parameters: {
      type: "object",
      properties: {
        pattern: { type: "string", description: "Regular expression (or literal text when fixed_strings=true)" },
        path: { type: "string", description: "Optional relative file or directory to restrict search (default '.')" },
        glob: { type: "string", description: "Optional include glob (e.g. '*.ts', 'src/**/*.tsx')" },
        exclude_glob: { type: "string", description: "Optional exclude glob (e.g. '*.min.js', '*.lock')" },
        case_insensitive: { type: "boolean", description: "Ignore case (default false)" },
        fixed_strings: { type: "boolean", description: "Treat pattern as literal text instead of regex (default false)" },
        multiline: { type: "boolean", description: "Allow pattern to match across multiple lines (default false)" },
        context_lines: { type: "number", description: "Optional surrounding context lines (0–5)" },
        output_mode: {
          type: "string",
          enum: ["content", "files", "count"],
          description: "'content' (matching lines), 'files' (paths only), or 'count' (counts per file)",
        },
        offset: { type: "number", description: "Skip the first N matching lines/files for pagination (default 0)" },
        max_results: { type: "number", description: "Max results to return (default 120, max 300)" },
        max_line_chars: { type: "number", description: "Max snippet length per match (default 260, centered around match)" },
      },
      required: ["pattern"],
    },
  },
  {
    name: "sandbox_glob",
    description: "Find files in the sandbox matching a glob pattern (e.g. '**/*.ts', 'src/**/test*'), sorted by most recently modified first.",
    parameters: {
      type: "object",
      properties: {
        pattern: { type: "string", description: "Glob pattern (e.g. '**/*.ts', '*.json')" },
        path: { type: "string", description: "Optional starting subdirectory (default '.')" },
        max_results: { type: "number", description: "Max files to return (default 150, max 500)" },
      },
      required: ["pattern"],
    },
  },
  {
    name: "sandbox_git_status",
    description: "Return git branch, remotes, ahead/behind, and working-tree status inside the sandbox.",
    parameters: {
      type: "object",
      properties: {
        repo_path: { type: "string", description: "Optional relative repo subdirectory inside sandbox (default '.')" },
      },
    },
  },
  {
    name: "sandbox_git_diff",
    description: "Return git diff (stat + patch) inside the sandbox, optionally scoped to a repo/path or staged changes.",
    parameters: {
      type: "object",
      properties: {
        repo_path: { type: "string", description: "Optional relative repo subdirectory inside sandbox (default '.')" },
        path: { type: "string", description: "Optional relative file or folder path" },
        staged: { type: "boolean", description: "Show staged (--cached) diff instead of unstaged (default false)" },
      },
    },
  },
  {
    name: "sandbox_git_log",
    description: "Return recent git commits (hash, date, author, subject) inside the sandbox.",
    parameters: {
      type: "object",
      properties: {
        repo_path: { type: "string", description: "Optional relative repo subdirectory inside sandbox (default '.')" },
        path: { type: "string", description: "Optional relative file or folder path" },
        limit: { type: "number", description: "Number of commits (default 15, max 50)" },
      },
    },
  },
  {
    name: "sandbox_delete_file",
    description:
      "Delete a file OR folder (recursively) from the server-side session sandbox. If tracked in temp/.followg, PC deletion respects session PC_ACCESS_POLICY.",
    parameters: {
      type: "object",
      properties: { path: { type: "string", description: "Relative path inside sandbox (file or folder)" } },
      required: ["path"],
    },
  },
  {
    name: "sandbox_run_command",
    description:
      "Execute a stateless one-shot shell command inside the isolated server-side session sandbox (prefer `terminal_exec` for persistent cwd/env & command history).",
    parameters: {
      type: "object",
      properties: {
        command: { type: "string", description: "Shell command to execute" },
        cwd: { type: "string", description: "Optional relative subdirectory inside sandbox" },
        timeout_sec: { type: "number", description: "Optional timeout in seconds" },
      },
      required: ["command"],
    },
  },
]

const RAW_PC_BRIDGE_TOOLS: CanonicalToolDefinition[] = [
  {
    name: "pc_list_devices",
    description:
      "List all currently ONLINE PCs connected via PC Bridge on this user's account (returns each PC's `pc_id`, `hostname`, `platform`, `arch`, and whether it is the request origin PC). Use when multiple PCs are connected and you want to check or choose which computer to target via `pc_id`.",
    parameters: {
      type: "object",
      properties: {},
    },
  },
  {
    name: "pc_list_dir",
    description: "List files in a directory on the user's LOCAL PC. Subject to session PC_ACCESS_POLICY.",
    parameters: {
      type: "object",
      properties: {
        path: { type: "string", description: "Directory path on the user's PC (absolute or relative to PROJECT_ROOT_PATH)" },
        reason: { type: "string", description: "Clear explanation shown to user" },
      },
      required: ["path", "reason"],
    },
  },
  {
    name: "pc_read_file",
    description:
      "Flexible token-saving file reader on the user's LOCAL PC (up to 64MB, streaming & minified-safe!). Modes: line window (`start_line`/`end_line`), in-file search (`pattern` with match-centered windows on minified/huge files!), multi-range (`ranges`), `head_lines`/`tail_lines`, or column slice (`col_start`/`col_end`). Subject to session PC_ACCESS_POLICY.",
    parameters: {
      type: "object",
      properties: {
        path: { type: "string", description: "File path on PC (absolute or relative to PROJECT_ROOT_PATH)" },
        start_line: { type: "number", description: "1-based start line (default 1)" },
        end_line: { type: "number", description: "1-based inclusive end line (default start_line + 219)" },
        head_lines: { type: "number", description: "Read only the first N lines (1–400)" },
        tail_lines: { type: "number", description: "Read only the last N lines (1–400, fast EOF scan)" },
        ranges: {
          type: "array",
          description: "Read up to 10 non-contiguous line ranges in 1 call",
          items: {
            type: "object",
            properties: { start_line: { type: "number" }, end_line: { type: "number" } },
            required: ["start_line", "end_line"],
          },
        },
        pattern: {
          type: "string",
          description: "Regex or literal text to search INSIDE this file (works on huge/minified files up to 64MB!)",
        },
        case_insensitive: { type: "boolean" },
        fixed_strings: { type: "boolean" },
        context_lines: { type: "number", description: "Context lines around each match (0–5, default 1)" },
        max_matches: { type: "number", description: "Max pattern matches (default 30, max 100)" },
        col_start: { type: "number", description: "1-based column start for long/minified lines" },
        col_end: { type: "number", description: "1-based column end for long/minified lines" },
        max_line_chars: { type: "number", description: "Max chars per line before clamping (default 500)" },
        reason: { type: "string", description: "Clear explanation shown to user" },
      },
      required: ["path", "reason"],
    },
  },
  {
    name: "pc_read_files",
    description:
      "Batch-read up to 8 files on the user's LOCAL PC (with per-file range, tail_lines, or in-file `pattern`) in ONE tool call. Auto-runs in ask_smart.",
    parameters: {
      type: "object",
      properties: {
        files: {
          type: "array",
          items: {
            type: "object",
            properties: {
              path: { type: "string" },
              start_line: { type: "number" },
              end_line: { type: "number" },
              head_lines: { type: "number" },
              tail_lines: { type: "number" },
              pattern: { type: "string" },
              fixed_strings: { type: "boolean" },
              case_insensitive: { type: "boolean" },
            },
            required: ["path"],
          },
        },
        max_total_chars: { type: "number" },
        reason: { type: "string", description: "Clear explanation shown to user" },
      },
      required: ["files", "reason"],
    },
  },
  {
    name: "pc_file_outline",
    description:
      "Extract a compact structural outline (classes, functions, methods, headings, JSON/YAML keys + line numbers, or minified bundle hints) of a file on the user's LOCAL PC using ~5% of the tokens of reading the full file. Auto-runs in ask_smart.",
    parameters: {
      type: "object",
      properties: {
        path: { type: "string", description: "File path on PC (absolute or relative to PROJECT_ROOT_PATH)" },
        query: { type: "string", description: "Optional regex/substring filter for symbol names" },
        max_symbols: { type: "number", description: "Max symbols (default 150, max 400)" },
        reason: { type: "string", description: "Clear explanation shown to user" },
      },
      required: ["path", "reason"],
    },
  },
  {
    name: "pc_grep",
    description:
      "Fast regex/text search inside a directory or file on the user's LOCAL PC (ripgrep when available, Node fallback, match-centered windowing on minified lines!). Subject to session PC_ACCESS_POLICY.",
    parameters: {
      type: "object",
      properties: {
        pattern: { type: "string", description: "Regex or literal search pattern" },
        path: { type: "string", description: "Directory or file path on PC (default PROJECT_ROOT_PATH)" },
        glob: { type: "string", description: "Optional include glob (e.g. '*.ts')" },
        exclude_glob: { type: "string", description: "Optional exclude glob (e.g. '*.min.js')" },
        case_insensitive: { type: "boolean" },
        fixed_strings: { type: "boolean", description: "Treat pattern as literal text instead of regex" },
        context_lines: { type: "number", description: "Surrounding context lines (0–5)" },
        output_mode: { type: "string", enum: ["content", "files", "count"] },
        max_results: { type: "number" },
        max_line_chars: { type: "number", description: "Max snippet length per match (default 260)" },
        reason: { type: "string", description: "Clear explanation shown to user" },
      },
      required: ["pattern", "reason"],
    },
  },
  {
    name: "pc_glob",
    description:
      "Find files matching a glob pattern on the user's LOCAL PC, sorted by most recently modified first. Subject to session PC_ACCESS_POLICY.",
    parameters: {
      type: "object",
      properties: {
        pattern: { type: "string", description: "Glob pattern (e.g. '**/*.tsx')" },
        path: { type: "string", description: "Directory path on PC (default PROJECT_ROOT_PATH)" },
        max_results: { type: "number" },
        reason: { type: "string", description: "Clear explanation shown to user" },
      },
      required: ["pattern", "reason"],
    },
  },
  {
    name: "pc_run_command",
    description: "Execute a one-shot shell command on the user's LOCAL PC. Subject to session PC_ACCESS_POLICY.",
    parameters: {
      type: "object",
      properties: {
        command: { type: "string", description: "Exact shell command to execute on the user's PC" },
        cwd: { type: "string", description: "Optional working directory on the user's PC" },
        timeout_sec: { type: "number", description: "Optional timeout in seconds (default 60, max 180)" },
        reason: { type: "string", description: "Clear explanation shown to user" },
      },
      required: ["command", "reason"],
    },
  },
  {
    name: "pc_http_probe",
    description:
      "Send an HTTP request from the user's LOCAL PC (e.g. to verify a local dev server on localhost). Read-only GET/HEAD to localhost auto-runs in ask_smart; mutating methods or external URLs require approval.",
    parameters: {
      type: "object",
      properties: {
        url: { type: "string", description: "URL such as http://localhost:3000/health" },
        method: { type: "string", description: "HTTP method (default GET)" },
        reason: { type: "string", description: "Clear explanation shown to user" },
      },
      required: ["url", "reason"],
    },
  },
  {
    name: "pc_copy_to_sandbox",
    description: "Read a file from the user's LOCAL PC and copy it into the server sandbox. Subject to session PC_ACCESS_POLICY.",
    parameters: {
      type: "object",
      properties: {
        path: { type: "string", description: "Source file path on the user's PC" },
        sandbox_dest: { type: "string", description: "Relative destination path inside server sandbox" },
        reason: { type: "string", description: "Clear explanation shown to user" },
      },
      required: ["path", "sandbox_dest", "reason"],
    },
  },
  {
    name: "pc_write_file",
    description: "Create or overwrite a file on the user's LOCAL PC. Subject to session PC_ACCESS_POLICY.",
    parameters: {
      type: "object",
      properties: {
        path: { type: "string", description: "File path on PC (absolute or relative to PROJECT_ROOT_PATH)" },
        content: { type: "string", description: "Full file contents to write" },
        reason: { type: "string", description: "Clear explanation shown to user" },
      },
      required: ["path", "content", "reason"],
    },
  },
  {
    name: "pc_edit_file",
    description:
      "Flexible surgical editor for a file on the user's LOCAL PC (returns compact unified diff). Supports `old_text`->`new_text` (exact/CRLF/trimmed or `regex: true`), `start_line`+`end_line`, `insert_after`/`insert_before`, or `insert_at_line`. Subject to session PC_ACCESS_POLICY.",
    parameters: {
      type: "object",
      properties: {
        path: { type: "string", description: "File path on PC (absolute or relative to PROJECT_ROOT_PATH)" },
        old_text: { type: "string", description: "Exact snippet (or regex when regex=true) to replace" },
        new_text: { type: "string", description: "Replacement or inserted text" },
        replace_all: { type: "boolean", description: "Replace all occurrences (default false)" },
        start_line: { type: "number" },
        end_line: { type: "number" },
        insert_at_line: { type: "number" },
        insert_after: { type: "string" },
        insert_before: { type: "string" },
        regex: { type: "boolean" },
        case_insensitive: { type: "boolean" },
        reason: { type: "string", description: "Clear explanation shown to user" },
      },
      required: ["path", "new_text", "reason"],
    },
  },
  {
    name: "pc_apply_patch",
    description:
      "Atomically apply multiple surgical edits to a single file on the user's LOCAL PC (all-or-nothing, returns unified diff). Supports `old_text`->`new_text`, `start_line`+`end_line`, `insert_after`/`insert_before`, `insert_at_line`, or `regex: true`. Subject to session PC_ACCESS_POLICY.",
    parameters: {
      type: "object",
      properties: {
        path: { type: "string", description: "File path on PC (absolute or relative to PROJECT_ROOT_PATH)" },
        edits: {
          type: "array",
          items: {
            type: "object",
            properties: {
              old_text: { type: "string" },
              new_text: { type: "string" },
              replace_all: { type: "boolean" },
              start_line: { type: "number" },
              end_line: { type: "number" },
              insert_at_line: { type: "number" },
              insert_after: { type: "string" },
              insert_before: { type: "string" },
              regex: { type: "boolean" },
              case_insensitive: { type: "boolean" },
            },
            required: ["new_text"],
          },
        },
        reason: { type: "string", description: "Clear explanation shown to user" },
      },
      required: ["path", "edits", "reason"],
    },
  },
  {
    name: "pc_delete_file",
    description:
      "Delete a single file (NOT directories) on the user's LOCAL PC. Subject to session PC_ACCESS_POLICY.",
    parameters: {
      type: "object",
      properties: {
        path: { type: "string", description: "File path on PC (absolute or relative to PROJECT_ROOT_PATH)" },
        reason: { type: "string", description: "Clear explanation shown to user" },
      },
      required: ["path", "reason"],
    },
  },
]

export const PC_BRIDGE_TOOLS: CanonicalToolDefinition[] = RAW_PC_BRIDGE_TOOLS.map((tool) => {
  if (tool.name === "pc_list_devices") return tool
  const props =
    tool.parameters && typeof tool.parameters === "object" && tool.parameters.properties && typeof tool.parameters.properties === "object"
      ? (tool.parameters.properties as Record<string, unknown>)
      : {}
  return {
    ...tool,
    parameters: {
      ...tool.parameters,
      properties: {
        ...props,
        pc_id: {
          type: "string",
          description:
            "Optional target PC ID or hostname when multiple PCs are connected via PC Bridge (defaults to the request origin PC).",
        },
      },
    },
  }
})

export const SESSION_TEMP_TOOLS: CanonicalToolDefinition[] = [
  {
    name: "session_temp_write",
    description:
      "Write a personal note/memory file into THIS session's isolated temp/<sessionId>/ folder (e.g. MEMORY.md, NOTES.md). Writing '.followg' or '.ignoreg' updates project sync rules (restricted strictly inside PROJECT_ROOT_PATH).",
    parameters: {
      type: "object",
      properties: {
        filename: { type: "string", description: "Relative file name inside temp/ (e.g. 'MEMORY.md', '.ignoreg')" },
        content: { type: "string", description: "File contents" },
      },
      required: ["filename", "content"],
    },
  },
  {
    name: "session_temp_read",
    description:
      "Read or search a file stored in this session's temp/ directory (e.g. attachments/*, MEMORY.md, PLAN.md, .followg). Supports line ranges and pattern search for large log files.",
    parameters: {
      type: "object",
      properties: {
        filename: { type: "string", description: "Relative file name inside temp/ (with or without leading 'temp/')" },
        start_line: { type: "number", description: "1-based starting line number" },
        end_line: { type: "number", description: "1-based ending line number (inclusive)" },
        head_lines: { type: "number", description: "Read first N lines" },
        tail_lines: { type: "number", description: "Read last N lines" },
        pattern: { type: "string", description: "Regex or substring pattern to search inside the file" },
        case_insensitive: { type: "boolean", description: "Case-insensitive pattern match" },
        fixed_strings: { type: "boolean", description: "Treat pattern as literal text instead of regex" },
        context_lines: { type: "number", description: "Lines of context around each pattern match" },
        max_matches: { type: "number", description: "Max matching lines to return" },
      },
      required: ["filename"],
    },
  },
  {
    name: "session_temp_list",
    description: "List files stored in this session's temp/ directory.",
    parameters: { type: "object", properties: {} },
  },
  {
    name: "session_temp_delete",
    description: "Delete a file or folder from this session's temp/ directory.",
    parameters: {
      type: "object",
      properties: {
        filename: { type: "string", description: "Relative path inside temp/" },
      },
      required: ["filename"],
    },
  },
  {
    name: "session_set_title",
    description: "Set a concise 2–5 word title for this session in the user's language.",
    parameters: {
      type: "object",
      properties: {
        title: { type: "string", description: "Short descriptive title (max 60 chars)" },
      },
      required: ["title"],
    },
  },
  {
    name: "session_update_plan",
    description: "Create or update the live checklist shown in the Plan Tracker widget (mirrored to temp/PLAN.md).",
    parameters: {
      type: "object",
      properties: {
        title: { type: "string", description: "Short plan title in the user's language" },
        steps: {
          type: "array",
          description: "Ordered checklist of 3–8 concise steps",
          items: {
            type: "object",
            properties: {
              id: { type: "string" },
              title: { type: "string" },
              status: { type: "string", enum: ["pending", "in_progress", "done", "failed", "skipped"] },
              detail: { type: "string" },
            },
            required: ["title", "status"],
          },
        },
      },
      required: ["steps"],
    },
  },
  {
    name: "session_ask_user",
    description: "Pause and ask the user 1–4 concise multiple-choice clarifying questions when genuine architectural ambiguity exists.",
    parameters: {
      type: "object",
      properties: {
        title: { type: "string" },
        questions: {
          type: "array",
          items: {
            type: "object",
            properties: {
              id: { type: "string" },
              question: { type: "string" },
              multiSelect: { type: "boolean" },
              allowCustom: { type: "boolean" },
              options: {
                type: "array",
                items: {
                  type: "object",
                  properties: {
                    label: { type: "string" },
                    description: { type: "string" },
                  },
                  required: ["label"],
                },
              },
            },
            required: ["question", "options"],
          },
        },
      },
      required: ["questions"],
    },
  },
  {
    name: "skill_load",
    description:
      "Load full instructions and non-secret settings of an enabled plugin skill (from AVAILABLE_PLUGIN_SKILLS) on demand. Pass '<pluginSlug>:<skillId>' or slash command (e.g. '/review').",
    parameters: {
      type: "object",
      properties: {
        skill: { type: "string", description: "Skill identifier or slash command" },
      },
      required: ["skill"],
    },
  },
]

export const LIGHT_CHAT_TOOLS: CanonicalToolDefinition[] = SESSION_TEMP_TOOLS.filter(
  (t) => t.name === "session_set_title" || t.name === "skill_load"
)

export const TERMINAL_TOOLS: CanonicalToolDefinition[] = [
  {
    name: "terminal_open",
    description:
      "PREFERRED way to run shell commands. Opens a persistent interactive terminal (preserves cwd, env, venvs, background servers). target='sandbox' (default) runs in the isolated Linux container at '/workspace'; target='pc' runs on the user's actual computer (for '/Applications', '/Users', '~', local apps).",
    parameters: {
      type: "object",
      properties: {
        name: { type: "string", description: "Short label (e.g. 'main', 'tests', 'dev-server', 'pc-inspect')" },
        target: {
          type: "string",
          enum: ["sandbox", "pc"],
          description: "'sandbox' = isolated Linux server at /workspace (default); 'pc' = user's actual computer",
        },
        cwd: {
          type: "string",
          description: "Initial working dir: relative or '/workspace' for target='sandbox'; host path like '~', '/Users/...', '/tmp' for target='pc'",
        },
        pc_id: {
          type: "string",
          description: "Optional target PC ID or hostname when target='pc' and multiple PCs are connected",
        },
        reason: { type: "string", description: "Reason shown to user when target='pc'" },
      },
    },
  },
  {
    name: "terminal_exec",
    description:
      "PREFERRED shell runner (1-turn!). Runs a command in a persistent terminal and returns compact output (<=12KB), `terminalId`, `commandIndex`, `exitCode`, `durationMs`, and `cwd`. If `terminal_id` is omitted, automatically reuses an idle terminal for `target` ('sandbox' default, or 'pc') or opens one — no need to call `terminal_open` first!",
    parameters: {
      type: "object",
      properties: {
        terminal_id: { type: "string", description: "Optional existing terminal ID; omit to auto-reuse/open default terminal for `target`" },
        target: {
          type: "string",
          enum: ["sandbox", "pc"],
          description: "Used when `terminal_id` is omitted: 'sandbox' (default) or 'pc'",
        },
        cwd: { type: "string", description: "Optional initial working directory if auto-opening a new terminal" },
        pc_id: {
          type: "string",
          description: "Optional target PC ID or hostname when target='pc' and multiple PCs are connected",
        },
        command: { type: "string" },
        wait_ms: { type: "number", description: "Wait ms before returning running status (default 15000, max 180000)" },
        filter_pattern: { type: "string", description: "Optional regex/text filter so ONLY matching output lines are returned" },
        case_insensitive: { type: "boolean", description: "Case-insensitive filter_pattern (default true)" },
        head_lines: { type: "number", description: "Return only the first N lines of output" },
        tail_lines: { type: "number", description: "Return only the last N lines of output" },
        max_chars: { type: "number", description: "Override return char cap (1000–32000, default 12000)" },
        reason: { type: "string" },
      },
      required: ["command"],
    },
  },
  {
    name: "terminal_read",
    description:
      "Inspect terminal history by COMMAND INDEX (top-down or bottom-up) OR read new streaming output from a running background process. Supports `command_index` (1=first, -1=latest, -2=previous), `last_commands`, `from_command`/`to_command`, `order` ('asc'|'desc'), PLUS `filter_pattern`, `head_lines`, `tail_lines`, `max_chars` to extract exact lines from large logs!",
    parameters: {
      type: "object",
      properties: {
        terminal_id: { type: "string" },
        command_index: {
          type: "number",
          description: "Specific command by index: positive (1, 2, ...) from top, negative (-1=latest, -2=second latest) from bottom",
        },
        last_commands: {
          type: "number",
          description: "Read the last N commands with their outputs (1–50)",
        },
        from_command: { type: "number", description: "Range start command index (positive or negative)" },
        to_command: { type: "number", description: "Range end command index (positive or negative)" },
        order: {
          type: "string",
          enum: ["asc", "desc"],
          description: "Command ordering: 'asc' (top-down #1->#N) or 'desc' (bottom-up #N->#1, newest first)",
        },
        filter_pattern: { type: "string", description: "Optional regex/text filter over the selected output" },
        case_insensitive: { type: "boolean", description: "Case-insensitive filter_pattern (default true)" },
        head_lines: { type: "number", description: "Return only the first N lines" },
        tail_lines: { type: "number", description: "Return only the last N lines" },
        from_offset: { type: "number", description: "Optional raw byte offset for streaming background output" },
        max_lines: { type: "number", description: "Max output lines per command (default 160)" },
        max_chars: { type: "number", description: "Max total chars returned (1000–32000, default 14000)" },
      },
      required: ["terminal_id"],
    },
  },
  {
    name: "terminal_write",
    description: "Send stdin text or Ctrl+C (interrupt=true) to a persistent terminal.",
    parameters: {
      type: "object",
      properties: {
        terminal_id: { type: "string" },
        input: { type: "string" },
        interrupt: { type: "boolean" },
      },
      required: ["terminal_id"],
    },
  },
  {
    name: "terminal_list",
    description: "List active persistent terminals in the current session.",
    parameters: { type: "object", properties: {} },
  },
  {
    name: "terminal_close",
    description: "Close a persistent terminal and stop its background processes.",
    parameters: {
      type: "object",
      properties: { terminal_id: { type: "string" } },
      required: ["terminal_id"],
    },
  },
]

export const FOLLOWG_SYNC_TOOLS: CanonicalToolDefinition[] = [
  {
    name: "followg_project_inspect",
    description:
      "Inspect project folder tree on PC respecting temp/.ignoreg (counts/sizes/paths without reading file contents).",
    parameters: {
      type: "object",
      properties: {
        path: { type: "string", description: "Optional subdirectory relative to project root (default '.')" },
        max_depth: { type: "number", description: "Max recursion depth (default 4)" },
      },
    },
  },
  {
    name: "followg_sync_paths",
    description:
      "Index specific project files/folders into temp/.followg (strictly within PROJECT_ROOT_PATH, respecting temp/.ignoreg) and pull them into the server sandbox.",
    parameters: {
      type: "object",
      properties: {
        paths: { type: "array", items: { type: "string" } },
        max_files: { type: "number", description: "Safety cap (default 80, max 250)" },
      },
      required: ["paths"],
    },
  },
  {
    name: "followg_ignore_add",
    description: "Add gitignore-style patterns to temp/.ignoreg and optionally prune matching entries from temp/.followg.",
    parameters: {
      type: "object",
      properties: {
        patterns: { type: "array", items: { type: "string" } },
        prune_followg: { type: "boolean" },
      },
      required: ["patterns"],
    },
  },
]

export const WEB_TOOLS: CanonicalToolDefinition[] = [
  {
    name: "web_search",
    description: "Search the public web for up-to-date documentation, library APIs, error explanations, or references.",
    parameters: {
      type: "object",
      properties: {
        query: { type: "string", description: "Concise search query" },
        max_results: { type: "number", description: "Max results (default 6, max 12)" },
      },
      required: ["query"],
    },
  },
  {
    name: "web_fetch",
    description:
      "Fetch a public HTTP/HTTPS web page or documentation URL and convert HTML into clean readable text/Markdown (SSRF-protected).",
    parameters: {
      type: "object",
      properties: {
        url: { type: "string", description: "Public http:// or https:// URL" },
        max_chars: { type: "number", description: "Max characters to return (default 14000, max 24000)" },
      },
      required: ["url"],
    },
  },
]

export const DELEGATION_TOOLS: CanonicalToolDefinition[] = [
  {
    name: "subagent_create",
    description:
      "Create and register a reusable specialized subagent for this session with its own name, role, system prompt, optional model, and tool access preset. Once created, invoke it anytime via `agent_delegate` or `agent_delegate_parallel`.",
    parameters: {
      type: "object",
      properties: {
        name: {
          type: "string",
          description: "Unique short identifier for this subagent (e.g. 'security-auditor', 'test-writer', 'docs-researcher')",
        },
        role: {
          type: "string",
          description: "Human-readable role title (e.g. 'Security Auditor', 'Frontend Reviewer')",
        },
        system_prompt: {
          type: "string",
          description: "Focused instructions, expertise, output format, and constraints for this subagent",
        },
        description: {
          type: "string",
          description: "Brief 1-sentence summary of when to use this subagent",
        },
        model: {
          type: "string",
          description:
            "Optional model ID (or provider:model) from AVAILABLE_MODELS_FOR_SUBAGENTS / subagent_list. Omit to inherit the parent agent's own active model.",
        },
        effort: {
          type: "string",
          enum: ["minimal", "low", "medium", "high", "xhigh", "max"],
          description: "Optional reasoning effort level for this subagent",
        },
        tool_preset: {
          type: "string",
          enum: ["read_only", "research", "coding", "full"],
          description:
            "Tool permission preset: 'read_only' (inspect files/git), 'research' (read files + web search/fetch), 'coding' (read/write/edit/run sandbox commands), 'full' (all sandbox + web + temp tools). Default 'research'.",
        },
        allowed_tools: {
          type: "array",
          items: { type: "string" },
          description: "Optional explicit whitelist of tool names to further restrict this subagent",
        },
        max_steps: {
          type: "number",
          description: "Default max tool steps for this subagent (1-15, default 10)",
        },
      },
      required: ["name", "role", "system_prompt"],
    },
  },
  {
    name: "subagent_list",
    description:
      "List active & completed subagent runs in this session (with their IDs, roles, models, statuses), custom/plugin subagents, the parent agent's current model, and the live catalog of available models you can assign to subagents.",
    parameters: {
      type: "object",
      properties: {},
    },
  },
  {
    name: "subagent_read_chat",
    description:
      "Read the live or completed chat transcript (task, reasoning/outputs, tool calls, peer messages, and findings) of another subagent in this session. Enables subagents and the parent agent to inspect each other's work directly.",
    parameters: {
      type: "object",
      properties: {
        subagent_id: {
          type: "string",
          description: "Target subagent ID (e.g. 'srun_...'), agent name, or role from subagent_list / peer roster",
        },
        last_messages: {
          type: "number",
          description: "Number of most recent transcript entries to return (default 25, max 60)",
        },
        offset: {
          type: "number",
          description: "Optional 0-based start offset into the transcript instead of reading from the end",
        },
        include_tool_outputs: {
          type: "boolean",
          description: "Whether to include trimmed tool outputs alongside messages (default true)",
        },
      },
      required: ["subagent_id"],
    },
  },
  {
    name: "subagent_send_message",
    description:
      "Send a real-time collaboration message to another running subagent (by subagent_id or agent name) or broadcast to 'all' teammates in this session. Messages are automatically delivered into the recipient's active context on their next step.",
    parameters: {
      type: "object",
      properties: {
        to: {
          type: "string",
          description: "Recipient subagent_id, agent name, or 'all' to broadcast to every peer in this session",
        },
        message: {
          type: "string",
          description: "Concise finding, question, interface contract, or coordination note to share",
        },
        wait_for_reply_sec: {
          type: "number",
          description: "Optional seconds (1-15) to wait for a live reply from the target peer before continuing",
        },
      },
      required: ["to", "message"],
    },
  },
  {
    name: "subagent_read_messages",
    description:
      "Read collaboration messages exchanged between subagents (and broadcasts) in this session.",
    parameters: {
      type: "object",
      properties: {
        only_unread: {
          type: "boolean",
          description: "If true, return only messages not yet read by this agent (default false)",
        },
        limit: {
          type: "number",
          description: "Max messages to return (default 25, max 50)",
        },
      },
    },
  },
  {
    name: "agent_delegate",
    description:
      "Delegate a focused subtask to a subagent with its own clean context window. You can pick any available model from AVAILABLE_MODELS_FOR_SUBAGENTS / subagent_list (or omit `model` to inherit your own current model). Subagents can inspect each other's chats via `subagent_read_chat` and collaborate via `subagent_send_message`.",
    parameters: {
      type: "object",
      properties: {
        task: { type: "string", description: "Clear self-contained task description and expected output format" },
        agent_name: {
          type: "string",
          description: "Optional name of a subagent created via subagent_create or listed in AVAILABLE_PLUGIN_AGENTS",
        },
        role: {
          type: "string",
          description: "Optional role title when spawning an ad-hoc custom subagent inline (e.g. 'Database Debugger')",
        },
        system_prompt: {
          type: "string",
          description: "Optional custom system prompt for an inline subagent (overrides default instructions)",
        },
        model: {
          type: "string",
          description:
            "Optional model ID (or provider:model) from AVAILABLE_MODELS_FOR_SUBAGENTS. Omit to inherit your own current model.",
        },
        effort: {
          type: "string",
          enum: ["minimal", "low", "medium", "high", "xhigh", "max"],
          description: "Optional reasoning effort level",
        },
        tool_preset: {
          type: "string",
          enum: ["read_only", "research", "coding", "full"],
          description: "Tool preset ('read_only' | 'research' | 'coding' | 'full'). Overrides `readonly` when provided.",
        },
        allowed_tools: {
          type: "array",
          items: { type: "string" },
          description: "Optional explicit tool whitelist",
        },
        readonly: {
          type: "boolean",
          description: "Legacy flag: restrict subagent strictly to read-only inspection/search tools (default true unless tool_preset is 'coding'/'full')",
        },
        context_files: {
          type: "array",
          items: { type: "string" },
          description: "Optional sandbox file paths the subagent should inspect first",
        },
        max_steps: {
          type: "number",
          description: "Optional max tool steps for the subagent (omit or 0 for unlimited / server default)",
        },
      },
      required: ["task"],
    },
  },
  {
    name: "agent_delegate_parallel",
    description:
      "Spawn multiple collaborating subagents concurrently (each optionally on a different available model, defaulting to your own current model) and return all reports together. Sibling subagents automatically receive each other's roster and can read each other's chats (`subagent_read_chat`) and coordinate in real time (`subagent_send_message`).",
    parameters: {
      type: "object",
      properties: {
        tasks: {
          type: "array",
          description: "Array of subagent task specifications to execute in parallel (they can read each other's chats and exchange messages)",
          items: {
            type: "object",
            properties: {
              task: { type: "string", description: "Self-contained subtask prompt" },
              agent_name: { type: "string", description: "Optional saved/plugin subagent name" },
              role: { type: "string", description: "Optional inline role title" },
              system_prompt: { type: "string", description: "Optional inline system prompt" },
              model: {
                type: "string",
                description:
                  "Optional model ID (or provider:model) from AVAILABLE_MODELS_FOR_SUBAGENTS; defaults to parent agent's own model",
              },
              effort: { type: "string", enum: ["minimal", "low", "medium", "high", "xhigh", "max"] },
              tool_preset: { type: "string", enum: ["read_only", "research", "coding", "full"] },
              readonly: { type: "boolean" },
              context_files: { type: "array", items: { type: "string" } },
              max_steps: { type: "number" },
            },
            required: ["task"],
          },
        },
      },
      required: ["tasks"],
    },
  },
]

export const SUBAGENT_COLLAB_TOOLS: CanonicalToolDefinition[] = DELEGATION_TOOLS.filter((t) =>
  ["subagent_list", "subagent_read_chat", "subagent_send_message", "subagent_read_messages"].includes(t.name)
)

const TOOL_STAGE_LABELS: Record<string, { label: string; detailKey?: string }> = {
  pc_run_command: { label: "Выполняется команда на ПК...", detailKey: "command" },
  sandbox_run_command: { label: "Выполняется команда в песочнице...", detailKey: "command" },
  pc_read_file: { label: "Чтение файла на ПК...", detailKey: "path" },
  sandbox_read_file: { label: "Чтение файла в песочнице...", detailKey: "path" },
  pc_read_files: { label: "Пакетное чтение файлов на ПК..." },
  sandbox_read_files: { label: "Пакетное чтение файлов..." },
  pc_file_outline: { label: "Структура файла на ПК...", detailKey: "path" },
  sandbox_file_outline: { label: "Структура файла...", detailKey: "path" },
  session_temp_read: { label: "Чтение файла из temp/...", detailKey: "filename" },
  pc_write_file: { label: "Запись файла на ПК...", detailKey: "path" },
  sandbox_write_file: { label: "Запись файла в песочнице...", detailKey: "path" },
  session_temp_write: { label: "Сохранение заметки в temp/...", detailKey: "filename" },
  pc_edit_file: { label: "Редактирование файла на ПК...", detailKey: "path" },
  sandbox_edit_file: { label: "Редактирование файла...", detailKey: "path" },
  pc_apply_patch: { label: "Патч файла на ПК...", detailKey: "path" },
  sandbox_apply_patch: { label: "Применение патча к файлу...", detailKey: "path" },
  pc_list_dir: { label: "Просмотр папки на ПК...", detailKey: "path" },
  sandbox_list_files: { label: "Просмотр файлов песочницы...", detailKey: "path" },
  pc_grep: { label: "Поиск по коду на ПК...", detailKey: "pattern" },
  sandbox_grep: { label: "Поиск по коду (grep)...", detailKey: "pattern" },
  pc_glob: { label: "Поиск файлов на ПК...", detailKey: "pattern" },
  sandbox_glob: { label: "Поиск файлов (glob)...", detailKey: "pattern" },
  sandbox_git_status: { label: "Проверка git status..." },
  sandbox_git_diff: { label: "Просмотр git diff...", detailKey: "path" },
  session_temp_list: { label: "Просмотр файлов temp/..." },
  session_temp_delete: { label: "Удаление файла из temp/...", detailKey: "filename" },
  session_set_title: { label: "Обновление названия сессии...", detailKey: "title" },
  session_update_plan: { label: "Обновление плана выполнения...", detailKey: "title" },
  session_ask_user: { label: "Ожидание ответа пользователя...", detailKey: "title" },
  followg_project_inspect: { label: "Сканирование структуры проекта...", detailKey: "path" },
  followg_sync_paths: { label: "Индексация и синхронизация файлов..." },
  followg_ignore_add: { label: "Обновление правил .ignoreg..." },
  sandbox_delete_file: { label: "Удаление файла...", detailKey: "path" },
  pc_delete_file: { label: "Удаление файла на ПК...", detailKey: "path" },
  sandbox_search_files: { label: "Поиск по файлам...", detailKey: "query" },
  pc_http_probe: { label: "Проверка локального сервиса...", detailKey: "url" },
  pc_copy_to_sandbox: { label: "Копирование файла в песочницу...", detailKey: "path" },
  terminal_open: { label: "Открытие терминала...", detailKey: "name" },
  terminal_exec: { label: "Команда в терминале...", detailKey: "command" },
  terminal_read: { label: "Чтение вывода терминала...", detailKey: "terminal_id" },
  terminal_write: { label: "Ввод в терминал...", detailKey: "terminal_id" },
  terminal_list: { label: "Список терминалов сессии..." },
  terminal_close: { label: "Закрытие терминала...", detailKey: "terminal_id" },
  skill_load: { label: "Загрузка скилла плагина...", detailKey: "skill" },
  web_search: { label: "Поиск в интернете...", detailKey: "query" },
  web_fetch: { label: "Чтение веб-страницы...", detailKey: "url" },
  subagent_create: { label: "Создание субагента...", detailKey: "name" },
  subagent_list: { label: "Список субагентов и моделей..." },
  subagent_read_chat: { label: "Чтение чата субагента...", detailKey: "subagent_id" },
  subagent_send_message: { label: "Сообщение субагенту...", detailKey: "to" },
  subagent_read_messages: { label: "Чтение сообщений субагентов..." },
  agent_delegate: { label: "Запуск субагента...", detailKey: "agent_name" },
  agent_delegate_parallel: { label: "Параллельный запуск субагентов..." },
}

export function describeToolStage(
  name: string,
  args: Record<string, unknown>
): { label: string; detail?: string } {
  if (name.startsWith("mcp__")) {
    const parts = name.split("__")
    return { label: `Вызов MCP (${parts[1] || "plugin"})...`, detail: parts.slice(2).join("__") || undefined }
  }
  const entry = TOOL_STAGE_LABELS[name]
  if (!entry) return { label: `Выполняется действие: ${name}...` }
  if (!entry.detailKey) return { label: entry.label }
  const raw = args[entry.detailKey]
  if (typeof raw !== "string") return { label: entry.label }
  const clean = raw.replace(/\s+/g, " ").trim()
  if (!clean) return { label: entry.label }
  return {
    label: entry.label,
    detail: clean.length <= 64 ? clean : `${clean.slice(0, 63)}…`,
  }
}

/**
 * Compact, high-signal tool profile for local / small-context models (e.g. llama.cpp Qwen4-35B 32K).
 * - Drops overlapping alias/batch tools (`sandbox_search_files`, `sandbox_read_files`, `sandbox_apply_patch`,
 *   `sandbox_run_command`, `pc_read_files`, `pc_apply_patch`, `pc_run_command`, `pc_http_probe`,
 *   `session_temp_list`, `session_temp_delete`) to eliminate tool-selection confusion.
 * - Explicitly labels `[SANDBOX /workspace]` vs `[USER PC]` in descriptions so local models never mix environments.
 * - Trims verbose schemas from ~51KB (~12.5K tokens) down to ~8-11KB (~2-3K tokens), preserving full capabilities
 *   while keeping MCP plugin tools intact.
 */
const LOCAL_COMPACT_SPECS: Record<
  string,
  { description: string; keepProps?: string[]; optionalRequired?: string[] }
> = {
  sandbox_list_files: {
    description: "[SANDBOX /workspace] List files in session sandbox directory (relative path, default '.').",
    keepProps: ["path"],
  },
  sandbox_read_file: {
    description:
      "[SANDBOX /workspace] Read file in sandbox by line range (`start_line`/`end_line`), `head_lines`/`tail_lines`, or in-file `pattern` search.",
    keepProps: ["path", "start_line", "end_line", "head_lines", "tail_lines", "pattern", "case_insensitive", "fixed_strings", "context_lines"],
  },
  sandbox_file_outline: {
    description: "[SANDBOX /workspace] Compact symbol/heading outline of a sandbox file with line numbers.",
    keepProps: ["path", "query"],
  },
  sandbox_write_file: {
    description: "[SANDBOX /workspace] Create or overwrite a file inside the isolated Linux sandbox '/workspace' (NOT on user's PC).",
    keepProps: ["path", "content"],
  },
  sandbox_edit_file: {
    description:
      "[SANDBOX /workspace] Edit a sandbox file by replacing unique `old_text` with `new_text` (or replacing line range `start_line`..`end_line`).",
    keepProps: ["path", "old_text", "new_text", "replace_all", "start_line", "end_line"],
  },
  sandbox_grep: {
    description: "[SANDBOX /workspace] Regex or literal text search across sandbox files.",
    keepProps: ["pattern", "path", "glob", "case_insensitive", "fixed_strings", "output_mode", "max_results"],
  },
  sandbox_glob: {
    description: "[SANDBOX /workspace] Find files matching glob pattern inside sandbox.",
    keepProps: ["pattern", "path", "max_results"],
  },
  sandbox_git_status: {
    description: "[SANDBOX /workspace] Git branch and working-tree status inside sandbox.",
    keepProps: [],
  },
  sandbox_git_diff: {
    description: "[SANDBOX /workspace] Git diff inside sandbox.",
    keepProps: ["path", "staged"],
  },
  sandbox_delete_file: {
    description: "[SANDBOX /workspace] Delete a file or folder inside sandbox.",
    keepProps: ["path"],
  },
  terminal_open: {
    description:
      "Open a persistent shell terminal. target='sandbox' (default): isolated Linux container at '/workspace' (for creating/running code). target='pc': user's actual computer (for '/Applications', '/Users', '~', local apps).",
    keepProps: ["name", "target", "cwd", "reason"],
  },
  terminal_exec: {
    description:
      "Run a command in an open terminal (`terminal_id` from `terminal_open`). Immediately returns output, `exitCode`, and `cwd`. Do NOT call `terminal_read` after unless background command is still running.",
    keepProps: ["terminal_id", "command", "wait_ms", "filter_pattern", "tail_lines", "reason"],
  },
  terminal_read: {
    description: "Read past command output by `command_index` (1=first, -1=latest) or `last_commands`, or stream running background output.",
    keepProps: ["terminal_id", "command_index", "last_commands", "order", "filter_pattern", "tail_lines"],
  },
  terminal_write: {
    description: "Send stdin text or Ctrl+C (`interrupt: true`) to a running terminal.",
    keepProps: ["terminal_id", "input", "interrupt"],
  },
  terminal_list: {
    description: "List currently active terminals (with their IDs, targets, and cwds).",
    keepProps: [],
  },
  terminal_close: {
    description: "Close an open terminal.",
    keepProps: ["terminal_id"],
  },
  pc_list_dir: {
    description: "[USER PC] List files in a directory on the user's computer (e.g. '/Applications', '/Users/...', '~'). Never pass '/workspace'.",
    keepProps: ["path", "reason"],
    optionalRequired: ["reason"],
  },
  pc_read_file: {
    description: "[USER PC] Read a file on the user's computer (line window, head/tail, or `pattern` search). Never pass '/workspace'.",
    keepProps: ["path", "start_line", "end_line", "head_lines", "tail_lines", "pattern", "case_insensitive", "fixed_strings", "reason"],
    optionalRequired: ["reason"],
  },
  pc_file_outline: {
    description: "[USER PC] Compact symbol/heading outline of a file on the user's computer.",
    keepProps: ["path", "query", "reason"],
    optionalRequired: ["reason"],
  },
  pc_grep: {
    description: "[USER PC] Regex/text search in a directory or file on the user's computer.",
    keepProps: ["pattern", "path", "glob", "case_insensitive", "fixed_strings", "output_mode", "max_results", "reason"],
    optionalRequired: ["reason"],
  },
  pc_glob: {
    description: "[USER PC] Find files matching a glob pattern on the user's computer.",
    keepProps: ["pattern", "path", "max_results", "reason"],
    optionalRequired: ["reason"],
  },
  pc_write_file: {
    description: "[USER PC] Create or overwrite a file on the user's computer (use `sandbox_write_file` for standalone code instead).",
    keepProps: ["path", "content", "reason"],
    optionalRequired: ["reason"],
  },
  pc_edit_file: {
    description: "[USER PC] Edit a file on the user's computer by replacing unique `old_text` with `new_text` (or line range `start_line`..`end_line`).",
    keepProps: ["path", "old_text", "new_text", "replace_all", "start_line", "end_line", "reason"],
    optionalRequired: ["reason"],
  },
  pc_delete_file: {
    description: "[USER PC] Delete a single file on the user's computer.",
    keepProps: ["path", "reason"],
    optionalRequired: ["reason"],
  },
  pc_copy_to_sandbox: {
    description: "[USER PC -> SANDBOX] Copy a file from the user's computer into the Linux sandbox '/workspace'.",
    keepProps: ["path", "sandbox_dest", "reason"],
    optionalRequired: ["reason"],
  },
  followg_project_inspect: {
    description: "[PROJECT] Inspect project folder tree on PC respecting .ignoreg.",
    keepProps: ["path", "max_depth"],
  },
  followg_sync_paths: {
    description: "[PROJECT] Sync specific project files/folders from PC into sandbox '/workspace'.",
    keepProps: ["paths", "max_files"],
  },
  followg_ignore_add: {
    description: "[PROJECT] Add ignore patterns to temp/.ignoreg.",
    keepProps: ["patterns", "prune_followg"],
  },
  session_temp_write: {
    description: "Save a short personal note (e.g. MEMORY.md) in this session's temp/ folder.",
    keepProps: ["filename", "content"],
  },
  session_temp_read: {
    description: "Read a note from this session's temp/ folder.",
    keepProps: ["filename"],
  },
  session_set_title: {
    description: "Set a short 2–5 word title for this chat session.",
    keepProps: ["title"],
  },
  session_update_plan: {
    description: "Create/update the live task checklist (3–8 steps).",
    keepProps: ["title", "steps"],
  },
  session_ask_user: {
    description: "Ask the user 1–4 short multiple-choice clarifying questions when genuinely blocked.",
    keepProps: ["title", "questions"],
  },
  skill_load: {
    description: "Load instructions of an enabled plugin skill.",
    keepProps: ["skill"],
  },
  web_search: {
    description: "Search the web for documentation or references.",
    keepProps: ["query", "max_results"],
  },
  web_fetch: {
    description: "Fetch a public HTTP/HTTPS web page as readable text.",
    keepProps: ["url", "max_chars"],
  },
}

function compactSingleProperty(prop: unknown): Record<string, unknown> {
  if (!prop || typeof prop !== "object" || Array.isArray(prop)) return {}
  const src = prop as Record<string, unknown>
  const out: Record<string, unknown> = {}
  if (src.type !== undefined) out.type = src.type
  if (src.enum !== undefined) out.enum = src.enum
  if (src.items !== undefined) out.items = src.items
  if (typeof src.description === "string" && src.description.trim()) {
    const clean = src.description.replace(/\s+/g, " ").trim()
    out.description = clean.length <= 96 ? clean : `${clean.slice(0, 93)}...`
  }
  return out
}

export function compactToolDefinitionsForLocalModel(
  tools: CanonicalToolDefinition[],
  opts?: { hasPluginSkills?: boolean }
): CanonicalToolDefinition[] {
  const result: CanonicalToolDefinition[] = []
  for (const tool of tools) {
    if (tool.name.startsWith("mcp__")) {
      result.push(tool)
      continue
    }
    if (tool.name === "skill_load" && opts?.hasPluginSkills === false) {
      continue
    }
    const spec = LOCAL_COMPACT_SPECS[tool.name]
    if (!spec) continue

    const rawParams = (tool.parameters || { type: "object", properties: {} }) as {
      type?: string
      properties?: Record<string, unknown>
      required?: string[]
    }
    const srcProps = rawParams.properties || {}
    const keepSet = spec.keepProps ? new Set(spec.keepProps) : null
    const compactProps: Record<string, unknown> = {}
    for (const [k, v] of Object.entries(srcProps)) {
      if (keepSet && !keepSet.has(k)) continue
      compactProps[k] = compactSingleProperty(v)
    }

    const optReq = new Set(spec.optionalRequired || [])
    const compactRequired = Array.isArray(rawParams.required)
      ? rawParams.required.filter((r) => (!keepSet || keepSet.has(r)) && !optReq.has(r))
      : undefined

    result.push({
      name: tool.name,
      description: spec.description,
      parameters: {
        type: "object",
        properties: compactProps,
        ...(compactRequired && compactRequired.length > 0 ? { required: compactRequired } : {}),
      },
    })
  }
  return result
}

/**
 * Escapes raw unescaped control chars (`\n`, `\r`, `\t`) inside JSON double-quoted strings
 * and strips trailing commas before `}` or `]` outside strings.
 * Strictly deterministic: NEVER guesses or synthesizes missing truncated content.
 */
function repairDeterministicJsonSyntax(input: string): string {
  let out = ""
  let inString = false
  let escaped = false
  for (let i = 0; i < input.length; i++) {
    const ch = input[i]
    if (inString) {
      if (escaped) {
        out += ch
        escaped = false
      } else if (ch === "\\") {
        out += ch
        escaped = true
      } else if (ch === '"') {
        out += ch
        inString = false
      } else if (ch === "\n") {
        out += "\\n"
      } else if (ch === "\r") {
        out += "\\r"
      } else if (ch === "\t") {
        out += "\\t"
      } else {
        out += ch
      }
    } else {
      if (ch === '"') {
        inString = true
        out += ch
      } else if (ch === ",") {
        // Strip trailing commas directly before `}` or `]`
        let j = i + 1
        while (j < input.length && /\s/.test(input[j])) j++
        if (j < input.length && (input[j] === "}" || input[j] === "]")) {
          continue
        }
        out += ch
      } else {
        out += ch
      }
    }
  }
  return out
}

/**
 * Parses model-emitted tool call arguments safely with deterministic repairs for common local-LLM quirks
 * (markdown code fences, double-encoded JSON strings, raw literal newlines/tabs inside strings, trailing commas).
 * Never invents missing content on truncated JSON — instead returns a clear, actionable recovery error.
 */
export function parseToolArgumentsSafely(
  toolName: string,
  rawArgs: string | null | undefined
): { ok: true; args: Record<string, unknown>; repaired?: boolean } | { ok: false; error: string } {
  const raw = String(rawArgs || "").trim()
  if (!raw) return { ok: true, args: {} }

  const unwrapIfPlainObject = (val: unknown): Record<string, unknown> | null => {
    if (val && typeof val === "object" && !Array.isArray(val)) {
      return val as Record<string, unknown>
    }
    if (typeof val === "string") {
      const inner = val.trim()
      if (inner.startsWith("{") && inner.endsWith("}")) {
        try {
          const parsedInner = JSON.parse(inner)
          if (parsedInner && typeof parsedInner === "object" && !Array.isArray(parsedInner)) {
            return parsedInner as Record<string, unknown>
          }
        } catch {
          // ignore
        }
      }
    }
    return null
  }

  let firstErr: unknown = null
  try {
    const parsed = JSON.parse(raw)
    const obj = unwrapIfPlainObject(parsed)
    if (obj) {
      return { ok: true, args: obj, ...(typeof parsed === "string" ? { repaired: true } : {}) }
    }
    return {
      ok: false,
      error: `Tool '${toolName}' arguments must be a JSON object, got ${Array.isArray(parsed) ? "array" : typeof parsed}.`,
    }
  } catch (err) {
    firstErr = err
  }

  // Deterministic non-inventive repair pass: strip markdown fences, escape raw newlines/tabs in strings, strip trailing commas
  let candidate = raw
  const fenceMatch = /^```(?:json)?\s*([\s\S]*?)\s*```$/i.exec(candidate)
  if (fenceMatch) candidate = fenceMatch[1].trim()
  candidate = repairDeterministicJsonSyntax(candidate)
  try {
    const parsed = JSON.parse(candidate)
    const obj = unwrapIfPlainObject(parsed)
    if (obj) {
      return { ok: true, args: obj, repaired: true }
    }
  } catch {
    // fall through to actionable error
  }

  const errMsg = firstErr instanceof Error ? firstErr.message : String(firstErr)
  const looksTruncated = /unterminated string|unexpected end of json/i.test(errMsg)
  const isFileWrite = /(?:write_file|edit_file|apply_patch)$/i.test(toolName)
  if (looksTruncated && isFileWrite) {
    return {
      ok: false,
      error: `Invalid JSON arguments for tool '${toolName}': ${errMsg} (raw length ${raw.length} chars). Your JSON argument was truncated or had unescaped quotes/newlines. Write a shorter file first (under ~150 lines) and add remaining sections with edit_file, making sure quotes and newlines inside JSON strings are properly escaped.`,
    }
  }
  return {
    ok: false,
    error: `Invalid JSON arguments for tool '${toolName}': ${errMsg}. Re-call with a valid compact JSON object.`,
  }
}
