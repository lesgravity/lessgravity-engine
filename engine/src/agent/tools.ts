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
      "Read a file inside the server-side session sandbox with 1-based line numbers. Supports line ranges (`start_line`/`end_line`, default first 300 lines, up to 600 lines per call) so large files can be inspected cleanly without truncation.",
    parameters: {
      type: "object",
      properties: {
        path: { type: "string", description: "Relative file path inside sandbox" },
        start_line: { type: "number", description: "Optional 1-based start line (default 1)" },
        end_line: { type: "number", description: "Optional 1-based inclusive end line (default start_line + 299)" },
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
      "Surgically replace a unique snippet in a sandbox file (returns a compact unified diff). Fails if old_text is empty or appears multiple times unless replace_all=true.",
    parameters: {
      type: "object",
      properties: {
        path: { type: "string", description: "Relative file path inside sandbox" },
        old_text: { type: "string", description: "Non-empty exact snippet to replace (include surrounding lines for uniqueness)" },
        new_text: { type: "string", description: "Replacement snippet" },
        replace_all: { type: "boolean", description: "Set true to replace every occurrence in the file (default false)" },
      },
      required: ["path", "old_text", "new_text"],
    },
  },
  {
    name: "sandbox_apply_patch",
    description:
      "Atomically apply multiple surgical edits to a single sandbox file in one call (all-or-nothing, returns unified diff). Prefer over repeated sandbox_edit_file calls on the same file.",
    parameters: {
      type: "object",
      properties: {
        path: { type: "string", description: "Relative file path inside sandbox" },
        edits: {
          type: "array",
          description: "Ordered list of edits to apply atomically",
          items: {
            type: "object",
            properties: {
              old_text: { type: "string", description: "Non-empty exact snippet to replace" },
              new_text: { type: "string", description: "Replacement snippet" },
              replace_all: { type: "boolean", description: "Optional replace all occurrences (default false)" },
            },
            required: ["old_text", "new_text"],
          },
        },
      },
      required: ["path", "edits"],
    },
  },
  {
    name: "sandbox_grep",
    description:
      "Fast ripgrep-backed regex/text search across the sandbox (no 400-file cap). Supports glob filtering, context lines, and 'content'/'files'/'count' modes.",
    parameters: {
      type: "object",
      properties: {
        pattern: { type: "string", description: "Regular expression (or literal text when fixed_strings=true)" },
        path: { type: "string", description: "Optional relative file or directory to restrict search (default '.')" },
        glob: { type: "string", description: "Optional glob filter (e.g. '*.ts', 'src/**/*.tsx')" },
        case_insensitive: { type: "boolean", description: "Ignore case (default false)" },
        fixed_strings: { type: "boolean", description: "Treat pattern as literal text instead of regex (default false)" },
        context_lines: { type: "number", description: "Optional surrounding context lines (0–5)" },
        output_mode: {
          type: "string",
          enum: ["content", "files", "count"],
          description: "'content' (matching lines), 'files' (paths only), or 'count' (counts per file)",
        },
        max_results: { type: "number", description: "Max results to return (default 120, max 300)" },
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
    name: "sandbox_search_files",
    description: "Quick case-insensitive literal substring search across the sandbox (alias for sandbox_grep with fixed_strings=true).",
    parameters: {
      type: "object",
      properties: { query: { type: "string" } },
      required: ["query"],
    },
  },
  {
    name: "sandbox_git_status",
    description: "Return current git branch and short working-tree status inside the sandbox.",
    parameters: { type: "object", properties: {} },
  },
  {
    name: "sandbox_git_diff",
    description: "Return git diff (stat + patch) inside the sandbox, optionally scoped to a path or staged changes.",
    parameters: {
      type: "object",
      properties: {
        path: { type: "string", description: "Optional relative file or folder path" },
        staged: { type: "boolean", description: "Show staged (--cached) diff instead of unstaged (default false)" },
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
      "Execute a stateless one-shot shell command inside the isolated server-side session sandbox. Prefer `terminal_open` + `terminal_exec` for builds, tests, git, package installs, and any multi-step shell workflow (preserves cwd/env, gives instant output + indexed command history visible in the UI).",
    parameters: {
      type: "object",
      properties: {
        command: { type: "string", description: "Shell command to execute" },
        timeout_sec: { type: "number", description: "Optional timeout in seconds" },
      },
      required: ["command"],
    },
  },
]

export const PC_BRIDGE_TOOLS: CanonicalToolDefinition[] = [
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
      "Read a file on the user's LOCAL PC with 1-based line numbers and optional start_line/end_line windowing. Subject to session PC_ACCESS_POLICY.",
    parameters: {
      type: "object",
      properties: {
        path: { type: "string", description: "File path on the user's PC (absolute or relative to PROJECT_ROOT_PATH)" },
        start_line: { type: "number", description: "Optional 1-based start line (default 1)" },
        end_line: { type: "number", description: "Optional 1-based inclusive end line (default start_line + 299)" },
        reason: { type: "string", description: "Clear explanation shown to user" },
      },
      required: ["path", "reason"],
    },
  },
  {
    name: "pc_grep",
    description:
      "Fast regex/text search inside a directory on the user's LOCAL PC (ripgrep when available, Node fallback). Subject to session PC_ACCESS_POLICY.",
    parameters: {
      type: "object",
      properties: {
        pattern: { type: "string", description: "Regex or literal search pattern" },
        path: { type: "string", description: "Directory or file path on PC (default PROJECT_ROOT_PATH)" },
        glob: { type: "string", description: "Optional glob filter (e.g. '*.ts')" },
        case_insensitive: { type: "boolean" },
        output_mode: { type: "string", enum: ["content", "files", "count"] },
        max_results: { type: "number" },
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
      "Surgically replace a unique text snippet inside a file on the user's LOCAL PC (returns compact unified diff). Fails on empty old_text or ambiguous matches unless replace_all=true. Subject to session PC_ACCESS_POLICY.",
    parameters: {
      type: "object",
      properties: {
        path: { type: "string", description: "File path on PC (absolute or relative to PROJECT_ROOT_PATH)" },
        old_text: { type: "string", description: "Non-empty exact snippet to replace" },
        new_text: { type: "string", description: "Replacement text" },
        replace_all: { type: "boolean", description: "Replace all occurrences (default false)" },
        reason: { type: "string", description: "Clear explanation shown to user" },
      },
      required: ["path", "old_text", "new_text", "reason"],
    },
  },
  {
    name: "pc_apply_patch",
    description:
      "Atomically apply multiple surgical edits to a single file on the user's LOCAL PC (all-or-nothing, returns unified diff). Subject to session PC_ACCESS_POLICY.",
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
            },
            required: ["old_text", "new_text"],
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
    description: "Read a file stored in this session's temp/ directory (e.g. MEMORY.md, PLAN.md, .followg, .ignoreg).",
    parameters: {
      type: "object",
      properties: {
        filename: { type: "string", description: "Relative file name inside temp/" },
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
      "PREFERRED way to run shell commands. Opens a persistent interactive terminal (preserves cwd, env, venvs, background servers across calls and shows structured command history in the user's terminal panel). target='sandbox' (jailed server shell) or target='pc' (local PC via PC Bridge).",
    parameters: {
      type: "object",
      properties: {
        name: { type: "string", description: "Short label (e.g. 'main', 'tests', 'dev-server', 'build')" },
        target: { type: "string", enum: ["sandbox", "pc"] },
        cwd: { type: "string", description: "Initial working directory" },
        reason: { type: "string", description: "Reason shown to user when target='pc'" },
      },
    },
  },
  {
    name: "terminal_exec",
    description:
      "PREFERRED over `sandbox_run_command`. Runs a command in an open persistent terminal and IMMEDIATELY returns its compact output, `commandIndex` (#1..#N), `exitCode`, `durationMs`, and updated `cwd` in a single tool call — NO follow-up `terminal_read` needed unless a background server/watcher keeps running (set smaller `wait_ms` like 3000 for servers).",
    parameters: {
      type: "object",
      properties: {
        terminal_id: { type: "string" },
        command: { type: "string" },
        wait_ms: { type: "number", description: "Wait ms before returning running status (default 15000, max 180000)" },
        reason: { type: "string" },
      },
      required: ["terminal_id", "command"],
    },
  },
  {
    name: "terminal_read",
    description:
      "Inspect terminal history by COMMAND INDEX (top-down or bottom-up) OR read new streaming output from a running background process. Supports `command_index` (1=first, -1=latest, -2=previous), `last_commands` (N most recent), `from_command`/`to_command`, and `order` ('asc' top-down or 'desc' bottom-up).",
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
        from_offset: { type: "number", description: "Optional raw byte offset for streaming background output" },
        max_lines: { type: "number", description: "Max output lines per command (default 160)" },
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
          description: "Optional model ID (or provider:model) to run this subagent on; defaults to current session model",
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
    description: "List all custom subagents created in this session and all available plugin subagents.",
    parameters: {
      type: "object",
      properties: {},
    },
  },
  {
    name: "agent_delegate",
    description:
      "Delegate a focused subtask to an isolated subagent with its own clean context window. You can invoke a session-created custom subagent (`subagent_create`), a plugin agent (`AVAILABLE_PLUGIN_AGENTS`), OR define a custom ad-hoc subagent inline by specifying `role`/`system_prompt`/`model`/`tool_preset`. Returns a concise structured report without bloating main context.",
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
          description: "Optional model ID (or provider:model) to run this subagent on",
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
          description: "Max tool steps for the subagent (default 10, max 15)",
        },
      },
      required: ["task"],
    },
  },
  {
    name: "agent_delegate_parallel",
    description:
      "Spawn 2 to 5 independent isolated subagents concurrently and return all of their reports together. Ideal for parallel codebase exploration, multi-angle reviews, or splitting independent modules.",
    parameters: {
      type: "object",
      properties: {
        tasks: {
          type: "array",
          description: "Array of 2-5 independent subagent task specifications to execute in parallel",
          items: {
            type: "object",
            properties: {
              task: { type: "string", description: "Self-contained subtask prompt" },
              agent_name: { type: "string", description: "Optional saved/plugin subagent name" },
              role: { type: "string", description: "Optional inline role title" },
              system_prompt: { type: "string", description: "Optional inline system prompt" },
              model: { type: "string", description: "Optional model ID" },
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

const TOOL_STAGE_LABELS: Record<string, { label: string; detailKey?: string }> = {
  pc_run_command: { label: "Выполняется команда на ПК...", detailKey: "command" },
  sandbox_run_command: { label: "Выполняется команда в песочнице...", detailKey: "command" },
  pc_read_file: { label: "Чтение файла на ПК...", detailKey: "path" },
  sandbox_read_file: { label: "Чтение файла в песочнице...", detailKey: "path" },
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
  subagent_list: { label: "Список субагентов..." },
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
