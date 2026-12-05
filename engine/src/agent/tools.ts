import type { CanonicalToolDefinition } from "../providers/types.js"

export const SANDBOX_TOOLS: CanonicalToolDefinition[] = [
  {
    name: "sandbox_list_files",
    description: "List files and directories inside the persistent server-side session sandbox.",
    parameters: {
      type: "object",
      properties: { path: { type: "string", description: "Relative subdirectory (default '.')" } },
    },
  },
  {
    name: "sandbox_read_file",
    description: "Read a file inside the server-side session sandbox.",
    parameters: {
      type: "object",
      properties: { path: { type: "string", description: "Relative file path inside sandbox" } },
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
    description: "Replace exact text inside a file in the server-side session sandbox.",
    parameters: {
      type: "object",
      properties: {
        path: { type: "string" },
        old_text: { type: "string" },
        new_text: { type: "string" },
      },
      required: ["path", "old_text", "new_text"],
    },
  },
  {
    name: "sandbox_search_files",
    description: "Search for a text string across all files in the server-side session sandbox.",
    parameters: {
      type: "object",
      properties: { query: { type: "string" } },
      required: ["query"],
    },
  },
  {
    name: "sandbox_delete_file",
    description:
      "Delete a file OR a whole folder (recursively) from the server-side session sandbox. Anything tracked in temp/.followg is also deleted from the user's PC (tracked children of a deleted folder included).",
    parameters: {
      type: "object",
      properties: { path: { type: "string", description: "Relative path inside sandbox (file or folder)" } },
      required: ["path"],
    },
  },
  {
    name: "sandbox_run_command",
    description:
      "Execute a shell command inside the isolated server-side session sandbox (runs even when user's PC is turned off).",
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
    description:
      "List files in a directory on the user's LOCAL PC outside the server sandbox. ALWAYS requires manual user approval.",
    parameters: {
      type: "object",
      properties: {
        path: { type: "string", description: "Absolute directory path on the user's PC" },
        reason: { type: "string", description: "Clear explanation shown to user for approval" },
      },
      required: ["path", "reason"],
    },
  },
  {
    name: "pc_read_file",
    description:
      "Read a file on the user's LOCAL PC outside the server sandbox. ALWAYS requires manual user approval.",
    parameters: {
      type: "object",
      properties: {
        path: { type: "string", description: "Absolute file path on the user's PC" },
        reason: { type: "string", description: "Clear explanation shown to user for approval" },
      },
      required: ["path", "reason"],
    },
  },
  {
    name: "pc_run_command",
    description:
      "Execute a command or local test on the user's LOCAL PC. ALWAYS requires manual user approval.",
    parameters: {
      type: "object",
      properties: {
        command: { type: "string", description: "Exact shell command to execute on the user's PC" },
        cwd: { type: "string", description: "Optional working directory on the user's PC" },
        reason: { type: "string", description: "Clear explanation shown to user for approval" },
      },
      required: ["command", "reason"],
    },
  },
  {
    name: "pc_http_probe",
    description:
      "Send an HTTP request to a localhost service running on the user's LOCAL PC to verify local behavior. ALWAYS requires manual user approval.",
    parameters: {
      type: "object",
      properties: {
        url: { type: "string", description: "Local URL such as http://localhost:3000/health" },
        method: { type: "string", description: "HTTP method (default GET)" },
        reason: { type: "string", description: "Clear explanation shown to user for approval" },
      },
      required: ["url", "reason"],
    },
  },
  {
    name: "pc_copy_to_sandbox",
    description:
      "Read a file from the user's LOCAL PC and copy it into the server sandbox. ALWAYS requires manual user approval.",
    parameters: {
      type: "object",
      properties: {
        path: { type: "string", description: "Absolute source file path on the user's PC" },
        sandbox_dest: { type: "string", description: "Relative destination path inside server sandbox" },
        reason: { type: "string", description: "Clear explanation shown to user for approval" },
      },
      required: ["path", "sandbox_dest", "reason"],
    },
  },
  {
    name: "pc_write_file",
    description:
      "Create or overwrite a file on the user's LOCAL PC (typically inside the session's project folder). Follows PC permission policy.",
    parameters: {
      type: "object",
      properties: {
        path: {
          type: "string",
          description: "File path on the user's PC (absolute, or relative to project root)",
        },
        content: { type: "string", description: "Full file contents to write" },
        reason: { type: "string", description: "Clear explanation shown to user for approval" },
      },
      required: ["path", "content", "reason"],
    },
  },
  {
    name: "pc_edit_file",
    description:
      "Replace exact text inside an existing file on the user's LOCAL PC. Follows PC permission policy.",
    parameters: {
      type: "object",
      properties: {
        path: {
          type: "string",
          description: "File path on the user's PC (absolute, or relative to project root)",
        },
        old_text: { type: "string", description: "Exact snippet to replace" },
        new_text: { type: "string", description: "Replacement text" },
        reason: { type: "string", description: "Clear explanation shown to user for approval" },
      },
      required: ["path", "old_text", "new_text", "reason"],
    },
  },
  {
    name: "pc_delete_file",
    description:
      "Delete a single file (files only, NOT directories) on the user's LOCAL PC. If tracked in temp/.followg, it is also removed from the server sandbox.",
    parameters: {
      type: "object",
      properties: {
        path: {
          type: "string",
          description: "File path on the user's PC (absolute, or relative to project root)",
        },
        reason: { type: "string", description: "Clear explanation shown to user for approval" },
      },
      required: ["path", "reason"],
    },
  },
]

export const SESSION_TEMP_TOOLS: CanonicalToolDefinition[] = [
  {
    name: "session_temp_write",
    description:
      "Write a personal temp/memory file into THIS session's own folder temp/<sessionId>/ (shown as temp/ in explorer) — e.g. PLAN.md, MEMORY.md, notes. Only `.followg`/`.ignoreg` are shared by the whole project. Use .md files like 'MEMORY.md' or 'PLAN.md' to record compact architecture/findings and save input tokens across turns. Writing '.followg' or '.ignoreg' updates PC file sync and ignore rules.",
    parameters: {
      type: "object",
      properties: {
        filename: {
          type: "string",
          description: "Relative file name inside temp/, e.g. 'MEMORY.md', 'PLAN.md', '.followg', '.ignoreg'",
        },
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
    description: "List files currently stored in this session's temp/ directory.",
    parameters: {
      type: "object",
      properties: {},
    },
  },
  {
    name: "session_temp_delete",
    description:
      "Delete a file OR a whole folder (recursively) from this session's temp/ directory (server copy + the PC mirror).",
    parameters: {
      type: "object",
      properties: {
        filename: { type: "string", description: "Relative path inside temp/ (file or folder)" },
      },
      required: ["filename"],
    },
  },
  {
    name: "session_set_title",
    description:
      "Rename the current chat session to a concise, meaningful 2–5 word title in the user's language (replacing default titles like 'Сессия №3'). Call once early in a new session once you understand the user's goal.",
    parameters: {
      type: "object",
      properties: {
        title: { type: "string", description: "Short descriptive title (2–5 words, max 60 chars)" },
      },
      required: ["title"],
    },
  },
  {
    name: "session_update_plan",
    description:
      "Create or update the live execution plan shown in the user's top-right Plan Tracker widget (and mirrored to temp/PLAN.md). For any multi-step engineering, coding, debugging, or research task, call this FIRST with 3–8 concise steps (first step 'in_progress'), update step statuses as you work ('done' -> next 'in_progress'), and mark all steps complete before finishing. Skip for trivial 1-turn Q&A.",
    parameters: {
      type: "object",
      properties: {
        title: {
          type: "string",
          description: "Short plan title in the user's language (e.g. 'Рефакторинг авторизации')",
        },
        steps: {
          type: "array",
          description: "Full ordered checklist of steps (replaces previous step list)",
          items: {
            type: "object",
            properties: {
              id: { type: "string", description: "Optional stable step id (e.g. '1', '2')" },
              title: { type: "string", description: "Concise imperative step description (2–8 words)" },
              status: {
                type: "string",
                enum: ["pending", "in_progress", "done", "failed", "skipped"],
              },
              detail: { type: "string", description: "Optional short progress note or result" },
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
    description:
      "Ask the user 1–4 clarifying questions with selectable multiple-choice options (and optional custom free-text input) BEFORE making irreversible or ambiguous architectural decisions. Execution pauses cleanly until the user submits their choices. Use sparingly — only when genuine ambiguity blocks high-quality execution.",
    parameters: {
      type: "object",
      properties: {
        title: {
          type: "string",
          description: "Short header for the questionnaire card (e.g. 'Уточните детали реализации')",
        },
        questions: {
          type: "array",
          description: "Ordered list of 1–4 concise questions",
          items: {
            type: "object",
            properties: {
              id: { type: "string", description: "Optional stable question key" },
              question: { type: "string", description: "Clear question in the user's language" },
              multiSelect: {
                type: "boolean",
                description: "True if the user may pick multiple options (default false)",
              },
              allowCustom: {
                type: "boolean",
                description: "Allow typing a custom answer in addition to choices (default true)",
              },
              options: {
                type: "array",
                description: "2–6 concrete selectable options",
                items: {
                  type: "object",
                  properties: {
                    label: { type: "string", description: "Short option label" },
                    description: { type: "string", description: "Optional brief trade-off note" },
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
]

export const TERMINAL_TOOLS: CanonicalToolDefinition[] = [
  {
    name: "terminal_open",
    description:
      "Open a persistent interactive terminal for this session (saves tokens: working directory, env vars, venvs & background servers stay alive across calls!). Use target='sandbox' (default) for a jailed shell strictly inside the server sandbox, or target='pc' to open a regular terminal at any path on the user's PC via PC Bridge.",
    parameters: {
      type: "object",
      properties: {
        name: { type: "string", description: "Short label (e.g. 'dev-server', 'tests', 'build')" },
        target: {
          type: "string",
          enum: ["sandbox", "pc"],
          description: "Where to spawn the terminal: 'sandbox' (strictly jailed on server) or 'pc' (user's local PC via PC Bridge)",
        },
        cwd: {
          type: "string",
          description: "Initial working directory (relative subdirectory inside sandbox, or absolute/project-relative path on PC)",
        },
        reason: { type: "string", description: "Short reason shown to user when target='pc'" },
      },
    },
  },
  {
    name: "terminal_exec",
    description:
      "Execute a command in an already-open persistent terminal (keeps cwd/env/venv between calls and returns compact ANSI-stripped output!). For long-running servers/watchers, set wait_ms (e.g. 3000) so it returns while the process keeps running in the background.",
    parameters: {
      type: "object",
      properties: {
        terminal_id: { type: "string", description: "Terminal ID returned by terminal_open or terminal_list" },
        command: { type: "string", description: "Shell command to run in this terminal" },
        wait_ms: {
          type: "number",
          description: "Milliseconds to wait before returning running status (default 15000, max 180000)",
        },
        reason: { type: "string", description: "Short reason shown to user when running in a PC terminal" },
      },
      required: ["terminal_id", "command"],
    },
  },
  {
    name: "terminal_read",
    description:
      "Read ONLY new incremental output from a persistent terminal since the last read (compact & ANSI-stripped — saves tokens!). Ideal for checking background servers, builds, or long tests.",
    parameters: {
      type: "object",
      properties: {
        terminal_id: { type: "string", description: "Terminal ID" },
        from_offset: {
          type: "number",
          description: "Optional byte/char offset to read from (omit to read only new output since last read)",
        },
        max_lines: { type: "number", description: "Max output lines to return (default 160)" },
      },
      required: ["terminal_id"],
    },
  },
  {
    name: "terminal_write",
    description:
      "Send raw stdin text or Ctrl+C (interrupt=true) to a running persistent terminal.",
    parameters: {
      type: "object",
      properties: {
        terminal_id: { type: "string", description: "Terminal ID" },
        input: { type: "string", description: "Text to send to stdin (include '\\n' for Enter)" },
        interrupt: { type: "boolean", description: "Set true to send SIGINT (Ctrl+C) to stop the active foreground command" },
      },
      required: ["terminal_id"],
    },
  },
  {
    name: "terminal_list",
    description: "List all active persistent terminals in the current session with their target, cwd, and status.",
    parameters: { type: "object", properties: {} },
  },
  {
    name: "terminal_close",
    description: "Close a persistent terminal and terminate its background processes.",
    parameters: {
      type: "object",
      properties: {
        terminal_id: { type: "string", description: "Terminal ID to close" },
      },
      required: ["terminal_id"],
    },
  },
  {
    name: "skill_load",
    description:
      "Load the full instructions and settings of an enabled plugin skill (from AVAILABLE_PLUGIN_SKILLS) on demand. Pass skill='<pluginSlug>:<skillId>' or slash command (e.g. '/review').",
    parameters: {
      type: "object",
      properties: {
        skill: {
          type: "string",
          description: "Skill identifier (e.g. 'code-quality-guard:deep-code-review' or '/review')",
        },
      },
      required: ["skill"],
    },
  },
]

export const FOLLOWG_SYNC_TOOLS: CanonicalToolDefinition[] = [
  {
    name: "followg_project_inspect",
    description:
      "Inspect the project folder tree on the user's PC respecting temp/.ignoreg (returns compact folder counts, sizes, and file list WITHOUT reading file contents). Use this before syncing large folders so you never pull junk or unnecessary files.",
    parameters: {
      type: "object",
      properties: {
        path: {
          type: "string",
          description: "Optional subdirectory relative to project root (default '.')",
        },
        max_depth: { type: "number", description: "Max recursion depth (default 4)" },
      },
    },
  },
  {
    name: "followg_sync_paths",
    description:
      "Index specific files or directories (relative to project root or absolute PC paths) into temp/.followg — automatically skipping anything matched by temp/.ignoreg and binaries — and immediately sync those files into the server sandbox for fast local access.",
    parameters: {
      type: "object",
      properties: {
        paths: {
          type: "array",
          items: { type: "string" },
          description: "Files or directories to index & sync, e.g. ['src/api', 'package.json']",
        },
        max_files: {
          type: "number",
          description: "Safety cap on number of files to index in one call (default 80, max 250)",
        },
      },
      required: ["paths"],
    },
  },
  {
    name: "followg_ignore_add",
    description:
      "Add gitignore-style patterns (folders or files, e.g. 'assets/', '*.min.js', 'docs/archive/') to temp/.ignoreg so they are excluded from project syncing, and optionally prune matching paths from temp/.followg.",
    parameters: {
      type: "object",
      properties: {
        patterns: {
          type: "array",
          items: { type: "string" },
          description: "Gitignore-style patterns to add to temp/.ignoreg",
        },
        prune_followg: {
          type: "boolean",
          description: "Remove any newly-ignored paths from temp/.followg (default true)",
        },
      },
      required: ["patterns"],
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
  pc_list_dir: { label: "Просмотр папки на ПК...", detailKey: "path" },
  sandbox_list_files: { label: "Просмотр файлов песочницы...", detailKey: "path" },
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
}

export function describeToolStage(
  name: string,
  args: Record<string, unknown>
): { label: string; detail?: string } {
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
