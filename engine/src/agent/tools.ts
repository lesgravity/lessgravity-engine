import type { CanonicalToolDefinition } from "../providers/types.js"

const SSH_FILE_CAPABLE_TOOLS = new Set([
  "sandbox_list_files",
  "sandbox_read_file",
  "sandbox_read_files",
  "sandbox_file_outline",
  "sandbox_write_file",
  "sandbox_edit_file",
  "sandbox_apply_patch",
  "sandbox_grep",
  "sandbox_glob",
  "sandbox_git_status",
  "sandbox_git_diff",
  "sandbox_git_log",
  "sandbox_delete_file",
  "pc_list_dir",
  "pc_read_file",
  "pc_read_files",
  "pc_file_outline",
  "pc_grep",
  "pc_glob",
  "pc_copy_to_sandbox",
  "pc_write_file",
  "pc_edit_file",
  "pc_apply_patch",
  "pc_delete_file",
])

const SSH_TERMINAL_ID_PROP = {
  type: "string",
  description:
    "Optional active SSH terminal ID or sshTarget (from terminal_open(target='ssh') / ACTIVE_TERMINALS) to run this file/git operation directly on that remote SSH server without reconnecting.",
}

const RAW_SANDBOX_TOOLS: CanonicalToolDefinition[] = [
  {
    name: "sandbox_list_files",
    description: "[SANDBOX /workspace] List files and directories (capped at 400; use sandbox_glob for large trees).",
    parameters: {
      type: "object",
      properties: { path: { type: "string", description: "Relative directory (default '.')" } },
    },
  },
  {
    name: "sandbox_read_file",
    description:
      "[SANDBOX /workspace] Read text/minified files (up to 64MB) OR multimodal media (images, PDFs, audio .mp3/.wav/.m4a/.flac, video .mp4/.mov/.webm up to 16MB — sent natively to multimodal LLMs like Gemini!). Supports `start_line`/`end_line` (default 1..600), `pattern` search, `ranges`, `head_lines`/`tail_lines`, and `col_start`/`col_end`.",
    parameters: {
      type: "object",
      properties: {
        path: { type: "string", description: "Relative path inside sandbox" },
        start_line: { type: "number", description: "1-based start line (default 1)" },
        end_line: { type: "number", description: "1-based end line (default start_line + 599)" },
        head_lines: { type: "number", description: "First N lines (1-400)" },
        tail_lines: { type: "number", description: "Last N lines (1-400)" },
        ranges: {
          type: "array",
          description: "Up to 10 non-contiguous line ranges",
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
          description: "Regex or text to search inside this file",
        },
        case_insensitive: { type: "boolean", description: "Case-insensitive search" },
        fixed_strings: { type: "boolean", description: "Literal search instead of regex" },
        context_lines: { type: "number", description: "Context lines around matches (0-5)" },
        max_matches: { type: "number", description: "Max matches (default 30, max 100)" },
        col_start: { type: "number", description: "1-based start column" },
        col_end: { type: "number", description: "1-based end column" },
        max_line_chars: { type: "number", description: "Max chars per line (default 500)" },
      },
      required: ["path"],
    },
  },
  {
    name: "sandbox_read_files",
    description: "[SANDBOX /workspace] Batch-read up to 8 files in one call.",
    parameters: {
      type: "object",
      properties: {
        files: {
          type: "array",
          description: "Up to 8 file read specs",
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
        max_total_chars: { type: "number", description: "Total char cap (default 24000, max 36000)" },
      },
      required: ["files"],
    },
  },
  {
    name: "sandbox_file_outline",
    description:
      "[SANDBOX /workspace] Extract structural symbol/heading outline with line numbers before reading full files.",
    parameters: {
      type: "object",
      properties: {
        path: { type: "string", description: "Relative file path" },
        query: { type: "string", description: "Optional symbol filter" },
        max_symbols: { type: "number", description: "Max symbols (default 150, max 400)" },
      },
      required: ["path"],
    },
  },
  {
    name: "sandbox_write_file",
    description: "[SANDBOX /workspace] Create or overwrite a file in sandbox.",
    parameters: {
      type: "object",
      properties: {
        path: { type: "string", description: "Relative file path" },
        content: { type: "string", description: "Full file contents" },
        reason: { type: "string", description: "Optional short note shown in UI explaining what this step changes" },
      },
      required: ["path", "content"],
    },
  },
  {
    name: "sandbox_edit_file",
    description:
      "[SANDBOX /workspace] Surgical edit returning unified diff. Supports `old_text`->`new_text` (or `regex`), `start_line`+`end_line`, `insert_after`/`insert_before`, or `insert_at_line`.",
    parameters: {
      type: "object",
      properties: {
        path: { type: "string", description: "Relative file path" },
        old_text: { type: "string", description: "Target snippet (or regex when regex=true)" },
        new_text: { type: "string", description: "Replacement or inserted text" },
        replace_all: { type: "boolean" },
        start_line: { type: "number" },
        end_line: { type: "number" },
        insert_at_line: { type: "number" },
        insert_after: { type: "string" },
        insert_before: { type: "string" },
        regex: { type: "boolean" },
        case_insensitive: { type: "boolean" },
        reason: { type: "string", description: "Optional short note shown in UI explaining what this edit does" },
      },
      required: ["path", "new_text"],
    },
  },
  {
    name: "sandbox_apply_patch",
    description:
      "[SANDBOX /workspace] Atomic patch returning unified diff: single-file `{ path, edits }` or Codex multi-file `{ patch: '*** Begin Patch ... *** End Patch' }`.",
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
        reason: { type: "string", description: "Optional short note shown in UI explaining the purpose of this patch" },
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
    name: "session_git_repos",
    description:
      "List all detected and attached Git repositories for this session (both in `/workspace` sandbox and on the user's PC project directory), including branch, dirty file counts, remote URL, and mount paths.",
    parameters: {
      type: "object",
      properties: {},
    },
  },
  {
    name: "session_git_attach",
    description:
      "Attach one or multiple Git repositories to this session: clone HTTPS URL(s) into `/workspace`, OR pass `local_path` on the user's PC (a single repo or a parent folder containing multiple Git repos) to auto-detect and attach them.",
    parameters: {
      type: "object",
      properties: {
        urls: {
          type: "array",
          items: { type: "string" },
          description: "One or more HTTPS Git repository URLs to clone into `/workspace`",
        },
        url: { type: "string", description: "Single HTTPS Git repository URL to clone into `/workspace`" },
        local_path: {
          type: "string",
          description: "Absolute folder path on the user's PC (single Git repo or parent folder containing multiple repos)",
        },
        mount_path: { type: "string", description: "Optional target subfolder in `/workspace` (for single HTTPS URL)" },
        branch: { type: "string", description: "Optional branch to checkout" },
      },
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

export const SANDBOX_TOOLS: CanonicalToolDefinition[] = RAW_SANDBOX_TOOLS.map((tool) => {
  if (!SSH_FILE_CAPABLE_TOOLS.has(tool.name)) return tool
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
        ssh_terminal_id: SSH_TERMINAL_ID_PROP,
      },
    },
  }
})

const RAW_PC_BRIDGE_TOOLS: CanonicalToolDefinition[] = [
  {
    name: "pc_list_devices",
    description:
      "[USER PC ONLY — NOT /workspace] List online PCs connected via PC Bridge to choose `pc_id` when multiple PCs exist.",
    parameters: {
      type: "object",
      properties: {},
    },
  },
  {
    name: "pc_list_dir",
    description: "[USER PC ONLY — NOT /workspace] List directory contents on the user's LOCAL PC (respects PC_ACCESS_POLICY).",
    parameters: {
      type: "object",
      properties: {
        path: { type: "string", description: "Directory path on PC (absolute or relative to PROJECT_ROOT_PATH)" },
        reason: { type: "string", description: "Optional explanation shown to user" },
      },
      required: ["path"],
    },
  },
  {
    name: "pc_read_file",
    description:
      "[USER PC ONLY — NOT /workspace] Read a text file OR multimodal media (images, PDFs, audio .mp3/.wav/.m4a/.flac, video .mp4/.mov/.webm — sent natively to Gemini; large macOS video/audio >14MB auto-transcoded to lightweight hardware preview proxy!). Supports `start_line`/`end_line`, `pattern`, `ranges`, `head_lines`/`tail_lines`, `col_start`/`col_end`.",
    parameters: {
      type: "object",
      properties: {
        path: { type: "string", description: "File path on PC" },
        start_line: { type: "number", description: "1-based start line (default 1)" },
        end_line: { type: "number", description: "1-based end line (default start_line + 599)" },
        head_lines: { type: "number" },
        tail_lines: { type: "number" },
        ranges: {
          type: "array",
          items: {
            type: "object",
            properties: { start_line: { type: "number" }, end_line: { type: "number" } },
            required: ["start_line", "end_line"],
          },
        },
        pattern: { type: "string", description: "Regex or text to search inside this file" },
        case_insensitive: { type: "boolean" },
        fixed_strings: { type: "boolean" },
        context_lines: { type: "number" },
        max_matches: { type: "number" },
        col_start: { type: "number" },
        col_end: { type: "number" },
        max_line_chars: { type: "number" },
        reason: { type: "string", description: "Optional explanation shown to user" },
      },
      required: ["path"],
    },
  },
  {
    name: "pc_read_files",
    description: "[USER PC ONLY — NOT /workspace] Batch-read up to 8 files on the user's LOCAL PC.",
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
        reason: { type: "string" },
      },
      required: ["files"],
    },
  },
  {
    name: "pc_file_outline",
    description: "[USER PC ONLY — NOT /workspace] Compact symbol/heading outline of a file on the user's LOCAL PC.",
    parameters: {
      type: "object",
      properties: {
        path: { type: "string", description: "File path on PC" },
        query: { type: "string" },
        max_symbols: { type: "number" },
        reason: { type: "string" },
      },
      required: ["path"],
    },
  },
  {
    name: "pc_grep",
    description: "[USER PC ONLY — NOT /workspace] Regex/text search on the user's LOCAL PC.",
    parameters: {
      type: "object",
      properties: {
        pattern: { type: "string" },
        path: { type: "string" },
        glob: { type: "string" },
        exclude_glob: { type: "string" },
        case_insensitive: { type: "boolean" },
        fixed_strings: { type: "boolean" },
        context_lines: { type: "number" },
        output_mode: { type: "string", enum: ["content", "files", "count"] },
        max_results: { type: "number" },
        max_line_chars: { type: "number" },
        reason: { type: "string" },
      },
      required: ["pattern"],
    },
  },
  {
    name: "pc_glob",
    description: "[USER PC ONLY — NOT /workspace] Find files matching a glob on the user's LOCAL PC.",
    parameters: {
      type: "object",
      properties: {
        pattern: { type: "string" },
        path: { type: "string" },
        max_results: { type: "number" },
        reason: { type: "string" },
      },
      required: ["pattern"],
    },
  },
  {
    name: "pc_run_command",
    description: "[USER PC ONLY — NOT /workspace] Run one-shot command on the user's LOCAL PC (prefer terminal_exec(target='pc')).",
    parameters: {
      type: "object",
      properties: {
        command: { type: "string" },
        cwd: { type: "string" },
        timeout_sec: { type: "number" },
        reason: { type: "string" },
      },
      required: ["command"],
    },
  },
  {
    name: "pc_http_probe",
    description: "[USER PC ONLY — NOT /workspace] Send HTTP request from the user's LOCAL PC (e.g. localhost health check).",
    parameters: {
      type: "object",
      properties: {
        url: { type: "string" },
        method: { type: "string" },
        reason: { type: "string" },
      },
      required: ["url"],
    },
  },
  {
    name: "pc_copy_to_sandbox",
    description: "[USER PC ONLY — NOT /workspace] Copy a file from the user's LOCAL PC into the server sandbox.",
    parameters: {
      type: "object",
      properties: {
        path: { type: "string", description: "Source path on PC" },
        sandbox_dest: { type: "string", description: "Relative destination in sandbox" },
        reason: { type: "string" },
      },
      required: ["path", "sandbox_dest"],
    },
  },
  {
    name: "pc_write_file",
    description: "[USER PC ONLY — NOT /workspace] Create or overwrite a file on the user's LOCAL PC.",
    parameters: {
      type: "object",
      properties: {
        path: { type: "string" },
        content: { type: "string" },
        reason: { type: "string" },
      },
      required: ["path", "content"],
    },
  },
  {
    name: "pc_edit_file",
    description: "[USER PC ONLY — NOT /workspace] Surgical editor for a file on the user's LOCAL PC (returns unified diff).",
    parameters: {
      type: "object",
      properties: {
        path: { type: "string" },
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
        reason: { type: "string" },
      },
      required: ["path", "new_text"],
    },
  },
  {
    name: "pc_apply_patch",
    description: "[USER PC ONLY — NOT /workspace] Atomically apply multiple edits to a file on the user's LOCAL PC.",
    parameters: {
      type: "object",
      properties: {
        path: { type: "string" },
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
        reason: { type: "string" },
      },
      required: ["path", "edits"],
    },
  },
  {
    name: "pc_delete_file",
    description: "[USER PC ONLY — NOT /workspace] Delete a single file on the user's LOCAL PC.",
    parameters: {
      type: "object",
      properties: {
        path: { type: "string" },
        reason: { type: "string" },
      },
      required: ["path"],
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
        ...(SSH_FILE_CAPABLE_TOOLS.has(tool.name) ? { ssh_terminal_id: SSH_TERMINAL_ID_PROP } : {}),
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
      "Open a persistent interactive terminal (preserves cwd, env, background servers, and remote SSH connections). Prefer target='ssh' for remote servers so you stay connected across commands instead of running one-shot `ssh` repeatedly. `terminal_exec` can also auto-open/reuse one directly.",
    parameters: {
      type: "object",
      properties: {
        name: { type: "string", description: "Short label (e.g. 'main', 'tests', 'prod-ssh')" },
        target: {
          type: "string",
          enum: ["sandbox", "pc", "ssh"],
          description: "'sandbox' (/workspace, default), 'pc' (user's PC), or 'ssh' (persistent remote SSH shell)",
        },
        cwd: {
          type: "string",
          description: "Initial cwd (relative for sandbox; host path for pc; remote path for ssh)",
        },
        pc_id: {
          type: "string",
          description: "Optional PC ID/hostname when target='pc' or target='ssh' via PC",
        },
        ssh_host: {
          type: "string",
          description: "Required when target='ssh': hostname, IP, ~/.ssh/config alias, or user@host[:port]",
        },
        ssh_user: { type: "string", description: "Optional SSH username (if not in ssh_host)" },
        ssh_port: { type: "number", description: "Optional SSH port (default 22 or ~/.ssh/config)" },
        ssh_via: {
          type: "string",
          enum: ["auto", "server", "pc"],
          description:
            "Where to originate SSH from: 'server' (direct from Engine server — works independently WITHOUT PC Bridge, ideal for VPS/public/Docker-reachable hosts), 'pc' (via user's PC Bridge — uses local ~/.ssh keys, config & LAN/VPN), or 'auto' (prefers PC if online with automatic fallback to direct Engine server).",
        },
        ssh_identity_file: { type: "string", description: "Optional path to private key file (e.g. ~/.ssh/id_ed25519)" },
        ssh_private_key: {
          type: "string",
          description: "Optional inline PEM private key (ephemeral 0600 file deleted immediately after handshake; ideal for ssh_via='server' without PC Bridge)",
        },
        ssh_password: { type: "string", description: "Optional SSH password (used ephemerally via SSH_ASKPASS, never logged)" },
        ssh_jump_host: { type: "string", description: "Optional SSH jump/bastion host (-J)" },
        reason: { type: "string" },
      },
    },
  },
  {
    name: "terminal_exec",
    description:
      "Run a shell command in a persistent terminal (auto-reuses an idle terminal for `target` / `ssh_host` or opens one when `terminal_id` is omitted). Set `background: true` to launch a long-running build/test/server task in its own background terminal immediately and continue working, then await completion via `terminal_wait`. Use `target='ssh'` + `ssh_host` to stay connected to a remote server across multiple commands without reconnecting.",
    parameters: {
      type: "object",
      properties: {
        terminal_id: { type: "string", description: "Optional existing terminal ID" },
        name: {
          type: "string",
          description: "Optional short label when auto-opening a terminal (especially useful with background=true, e.g. 'build-engine', 'tests')",
        },
        target: {
          type: "string",
          enum: ["sandbox", "pc", "ssh"],
          description: "Used if terminal_id omitted ('sandbox' default, 'pc', or 'ssh')",
        },
        cwd: { type: "string", description: "Initial cwd if auto-opening a terminal" },
        pc_id: {
          type: "string",
          description: "Optional PC ID/hostname when target='pc' or target='ssh' via PC",
        },
        ssh_host: {
          type: "string",
          description: "Required when target='ssh' and terminal_id is omitted: user@host[:port] or ~/.ssh/config alias",
        },
        ssh_user: { type: "string", description: "Optional SSH username" },
        ssh_port: { type: "number", description: "Optional SSH port" },
        ssh_via: {
          type: "string",
          enum: ["auto", "server", "pc"],
          description: "Origin route: 'server' (direct without PC Bridge), 'pc' (via PC Bridge), or 'auto' (PC with server fallback)",
        },
        ssh_identity_file: { type: "string" },
        ssh_private_key: { type: "string", description: "Optional inline PEM private key (ephemeral, never logged)" },
        ssh_password: { type: "string" },
        ssh_jump_host: { type: "string" },
        command: { type: "string" },
        background: {
          type: "boolean",
          description:
            "If true, launch the command as a non-blocking background task (auto-opening a dedicated terminal if busy) and return immediately so you can do other work and later await completion with `terminal_wait`.",
        },
        wait_ms: { type: "number", description: "Wait ms before returning running status (default 15000; ignored when background=true)" },
        filter_pattern: { type: "string", description: "Regex/text filter over output lines" },
        case_insensitive: { type: "boolean" },
        head_lines: { type: "number" },
        tail_lines: { type: "number" },
        max_chars: { type: "number", description: "Return char cap (1000-32000, default 12000)" },
        reason: { type: "string" },
      },
      required: ["command"],
    },
  },
  {
    name: "terminal_wait",
    description:
      "Wait for one or more background terminal tasks (started via `terminal_exec(background=true)` or still running) to finish, returning their exit codes, durations, and final output without busy-polling.",
    parameters: {
      type: "object",
      properties: {
        terminal_id: {
          type: "string",
          description: "Single terminal ID to wait for (use either `terminal_id` or `terminal_ids`).",
        },
        terminal_ids: {
          type: "array",
          items: { type: "string" },
          description: "Multiple terminal IDs to wait for concurrently.",
        },
        mode: {
          type: "string",
          enum: ["any", "all"],
          description: "'any' (default) returns as soon as any targeted terminal finishes; 'all' waits until every targeted terminal finishes.",
        },
        timeout_ms: {
          type: "number",
          description: "Max wait time in milliseconds (default 60000, min 1000, max 600000).",
        },
        filter_pattern: { type: "string", description: "Optional regex/text filter over returned command output" },
        case_insensitive: { type: "boolean" },
        tail_lines: { type: "number", description: "Optional tail line cap per terminal result" },
        max_chars: { type: "number", description: "Max output chars per terminal result (1000-32000, default 10000)" },
        reason: { type: "string" },
      },
    },
  },
  {
    name: "terminal_read",
    description:
      "Read terminal command history (`command_index` / `last_commands`) or new streaming output (`from_offset`) from a running command.",
    parameters: {
      type: "object",
      properties: {
        terminal_id: { type: "string" },
        command_index: { type: "number" },
        last_commands: { type: "number" },
        from_command: { type: "number" },
        to_command: { type: "number" },
        order: { type: "string", enum: ["asc", "desc"] },
        filter_pattern: { type: "string" },
        case_insensitive: { type: "boolean" },
        head_lines: { type: "number" },
        tail_lines: { type: "number" },
        from_offset: { type: "number" },
        max_lines: { type: "number" },
        max_chars: { type: "number" },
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
  {
    name: "terminal_ssh_transfer",
    description:
      "Upload or download a file (text or binary, up to 4MB) over an already-open persistent SSH terminal without reconnecting.",
    parameters: {
      type: "object",
      properties: {
        ssh_terminal_id: {
          type: "string",
          description: "Active SSH terminal ID or sshTarget (from terminal_open(target='ssh') / ACTIVE_TERMINALS)",
        },
        direction: {
          type: "string",
          enum: ["upload", "download"],
          description: "'upload' (local -> remote SSH host) or 'download' (remote SSH host -> local)",
        },
        remote_path: { type: "string", description: "File path on the remote SSH host" },
        local_path: { type: "string", description: "Path in sandbox (/workspace relative) or on user's PC" },
        local_target: {
          type: "string",
          enum: ["sandbox", "pc"],
          description: "Local side of transfer: 'sandbox' (default) or 'pc'",
        },
        pc_id: { type: "string", description: "Optional PC ID/hostname when local_target='pc'" },
        reason: { type: "string" },
      },
      required: ["ssh_terminal_id", "direction", "remote_path", "local_path"],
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
    description: "Register a reusable subagent with a role, prompt, optional model, and tool preset.",
    parameters: {
      type: "object",
      properties: {
        name: { type: "string", description: "Unique short ID" },
        role: { type: "string", description: "Role title" },
        system_prompt: { type: "string", description: "Focused subagent instructions" },
        description: { type: "string" },
        model: { type: "string", description: "Optional model ID (omit to inherit parent model)" },
        effort: { type: "string", enum: ["minimal", "low", "medium", "high", "xhigh", "max"] },
        tool_preset: { type: "string", enum: ["read_only", "research", "coding", "full"] },
        allowed_tools: { type: "array", items: { type: "string" } },
        max_steps: { type: "number" },
      },
      required: ["name", "role", "system_prompt"],
    },
  },
  {
    name: "subagent_list",
    description: "List session subagent runs, custom/plugin subagents, and available models.",
    parameters: {
      type: "object",
      properties: {},
    },
  },
  {
    name: "subagent_read_chat",
    description: "Read transcript/findings of a running or completed subagent in this session.",
    parameters: {
      type: "object",
      properties: {
        subagent_id: { type: "string", description: "Target subagent ID, name, or role" },
        last_messages: { type: "number" },
        offset: { type: "number" },
        include_tool_outputs: { type: "boolean" },
      },
      required: ["subagent_id"],
    },
  },
  {
    name: "subagent_send_message",
    description: "Send a coordination message to another subagent or 'all' teammates.",
    parameters: {
      type: "object",
      properties: {
        to: { type: "string", description: "Recipient subagent_id, name, or 'all'" },
        message: { type: "string" },
        wait_for_reply_sec: { type: "number" },
      },
      required: ["to", "message"],
    },
  },
  {
    name: "subagent_read_messages",
    description: "Read collaboration messages exchanged between subagents.",
    parameters: {
      type: "object",
      properties: {
        only_unread: { type: "boolean" },
        limit: { type: "number" },
      },
    },
  },
  {
    name: "agent_delegate",
    description:
      "Delegate a subtask to a subagent with its own context window (omit `model` to inherit your current model).",
    parameters: {
      type: "object",
      properties: {
        task: { type: "string", description: "Self-contained subtask prompt" },
        agent_name: { type: "string" },
        role: { type: "string" },
        system_prompt: { type: "string" },
        model: { type: "string" },
        effort: { type: "string", enum: ["minimal", "low", "medium", "high", "xhigh", "max"] },
        tool_preset: { type: "string", enum: ["read_only", "research", "coding", "full"] },
        allowed_tools: { type: "array", items: { type: "string" } },
        readonly: { type: "boolean" },
        context_files: { type: "array", items: { type: "string" } },
        max_steps: { type: "number" },
      },
      required: ["task"],
    },
  },
  {
    name: "agent_delegate_parallel",
    description: "Spawn multiple collaborating subagents concurrently and return all reports.",
    parameters: {
      type: "object",
      properties: {
        tasks: {
          type: "array",
          items: {
            type: "object",
            properties: {
              task: { type: "string" },
              agent_name: { type: "string" },
              role: { type: "string" },
              system_prompt: { type: "string" },
              model: { type: "string" },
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

/**
 * Cross-session collaboration tools: allow an agent to inspect other chats, converse with them,
 * send prompts/questions into them, and create new chat sessions — strictly WITHOUT any delete capability.
 */
export const CROSS_SESSION_TOOLS: CanonicalToolDefinition[] = [
  {
    name: "sessions_list",
    description:
      "List other chat sessions visible to the user (with id, title, project, status, model, runtime, and latest message preview). Cannot delete sessions.",
    parameters: {
      type: "object",
      properties: {
        query: { type: "string", description: "Optional case-insensitive filter by session title or ID" },
        project_id: {
          type: "string",
          description: "Optional project ID filter, or 'current' for this session's project",
        },
        status: {
          type: "string",
          enum: ["all", "idle", "running", "error", "awaiting_user_input", "awaiting_pc_approval"],
          description: "Optional status filter (default 'all')",
        },
        limit: { type: "number", description: "Max sessions to return (default 25, max 80)" },
      },
    },
  },
  {
    name: "sessions_read",
    description:
      "Read messages and metadata of another chat session by session ID or title. Use to inspect context, progress, or replies from another chat.",
    parameters: {
      type: "object",
      properties: {
        session_id: {
          type: "string",
          description: "Target session ID (e.g. 'sess_...') or exact/partial session title",
        },
        limit: { type: "number", description: "Max messages to return (default 20, max 60)" },
        before_seq: { type: "number", description: "Optional pagination: return messages with seq < before_seq" },
        after_seq: { type: "number", description: "Optional pagination: return messages with seq > after_seq" },
        include_tools: {
          type: "boolean",
          description: "Include tool call summaries and truncated tool outputs (default false)",
        },
      },
      required: ["session_id"],
    },
  },
  {
    name: "sessions_create",
    description:
      "Create a new chat session (optionally sending an initial_message and waiting for its reply). Cannot delete sessions.",
    parameters: {
      type: "object",
      properties: {
        title: { type: "string", description: "Concise title for the new chat session" },
        project_id: {
          type: "string",
          description: "Optional project ID, or 'current' to attach to the current session's project",
        },
        model: { type: "string", description: "Optional model ID (defaults to current session/project model)" },
        runtime: {
          type: "string",
          enum: ["vanilla", "claude-code", "codex", "opencode", "gemini-cli"],
          description: "Optional harness runtime (default 'vanilla')",
        },
        system_prompt: { type: "string", description: "Optional custom system prompt for the new session" },
        initial_message: {
          type: "string",
          description: "Optional first message to send immediately and start the new session",
        },
        wait_for_reply_sec: {
          type: "number",
          description: "If initial_message is set, optionally wait up to N seconds (max 120) for the reply",
        },
      },
      required: ["title"],
    },
  },
  {
    name: "sessions_send_message",
    description:
      "Send a message to another chat session to collaborate, ask questions, or delegate work (enqueues if busy, starts run if idle; optionally waits for reply). Cannot delete sessions or messages.",
    parameters: {
      type: "object",
      properties: {
        session_id: {
          type: "string",
          description: "Target session ID or exact/partial title (must be a different session)",
        },
        message: { type: "string", description: "Message text to send to the target session" },
        model: { type: "string", description: "Optional model override for this message" },
        wait_for_reply_sec: {
          type: "number",
          description: "Optional seconds (0-120) to wait for the target chat to finish replying and return its answer",
        },
      },
      required: ["session_id", "message"],
    },
  },
]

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
  session_git_repos: { label: "Поиск Git-репозиториев..." },
  session_git_attach: { label: "Подключение Git-репозиториев...", detailKey: "local_path" },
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
  terminal_wait: { label: "Ожидание фоновых задач...", detailKey: "terminal_id" },
  terminal_read: { label: "Чтение вывода терминала...", detailKey: "terminal_id" },
  terminal_write: { label: "Ввод в терминал...", detailKey: "terminal_id" },
  terminal_list: { label: "Список терминалов сессии..." },
  terminal_close: { label: "Закрытие терминала...", detailKey: "terminal_id" },
  terminal_ssh_transfer: { label: "SSH · Перенос файла...", detailKey: "remote_path" },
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
  sessions_list: { label: "Список других чатов...", detailKey: "query" },
  sessions_read: { label: "Чтение другого чата...", detailKey: "session_id" },
  sessions_create: { label: "Создание нового чата...", detailKey: "title" },
  sessions_send_message: { label: "Отправка сообщения в чат...", detailKey: "session_id" },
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
  const isSshOp =
    typeof args.ssh_terminal_id === "string" && args.ssh_terminal_id.trim().length > 0
  const label = isSshOp && !entry.label.startsWith("SSH") ? `SSH · ${entry.label}` : entry.label
  if (!entry.detailKey) return { label }
  const raw = args[entry.detailKey]
  if (typeof raw !== "string") return { label }
  const clean = raw.replace(/\s+/g, " ").trim()
  if (!clean) return { label }
  return {
    label,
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
      "Open a persistent shell terminal. target='sandbox' (default): Linux container '/workspace'. target='pc': user's computer. target='ssh': persistent remote SSH shell (`ssh_host`, choose `ssh_via`: 'server' direct without PC Bridge, 'pc' via PC Bridge, or 'auto').",
    keepProps: ["name", "target", "cwd", "ssh_host", "ssh_user", "ssh_port", "ssh_via", "ssh_identity_file", "ssh_private_key", "ssh_password", "reason"],
  },
  terminal_exec: {
    description:
      "Run a command in a terminal (auto-reuses idle terminal or opens one if `terminal_id` is omitted). Pass `background: true` to run in background and await later via `terminal_wait`.",
    keepProps: ["terminal_id", "name", "target", "cwd", "ssh_host", "ssh_user", "ssh_port", "ssh_via", "ssh_password", "command", "background", "wait_ms", "filter_pattern", "tail_lines", "reason"],
  },
  terminal_wait: {
    description: "Wait for background terminal command(s) (`terminal_id` or `terminal_ids`) to finish (`mode`: 'any' or 'all') and return exit codes and output.",
    keepProps: ["terminal_id", "terminal_ids", "mode", "timeout_ms", "tail_lines", "filter_pattern", "reason"],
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
  sessions_list: {
    description: "List other chat sessions visible to the user.",
    keepProps: ["query", "project_id", "status", "limit"],
  },
  sessions_read: {
    description: "Read messages from another chat session by ID or title.",
    keepProps: ["session_id", "limit", "include_tools"],
  },
  sessions_create: {
    description: "Create a new chat session (optionally with initial_message).",
    keepProps: ["title", "project_id", "model", "initial_message", "wait_for_reply_sec"],
  },
  sessions_send_message: {
    description: "Send a message to another chat session and optionally wait for its reply.",
    keepProps: ["session_id", "message", "wait_for_reply_sec"],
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
