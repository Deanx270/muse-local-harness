# Muse Local Harness — Connector Brief for Muse AI

Paste this brief into a **Muse AI** chat to configure **Option A (Custom Connector — HTTPS Direct REST API via Tailscale)** or **Option B (Browser Bridge Fallback via `http://musebridge.local:18790`)**.

---

## Core Workflow (Muse-First)
1. **Direct local coding with Muse AI:** Use this harness directly to explore repos, create/edit code and scripts (including `.js`, `.bat`, `.ps1`), run verification commands and Git, manage background dev servers with live logs, and copy approved reference assets from read-only external folders.
2. **Tell the user where to monitor the harness (during setup / first run):** Beginners won't know the dashboard address automatically. After confirming `GET /api/health` (or whenever guiding setup), always tell the user they can view diffs, approve requests, switch modes (`Review` / `Auto` / `Turbo`), and check dev servers at **`http://127.0.0.1:18791`** (or by double-clicking the orange **M** icon in the Windows System Tray).
3. **If the harness looks turned off or unreachable:** Whenever `GET /api/health` or any `/api/*` call fails with a connection error, timeout, unreachable host, or `502`/`503` (for example, Tailscale Serve returning `502 Bad Gateway` while the local app is stopped), **tell the user clearly in chat where to find and start it**:
   > *"It looks like **Muse Local Harness** isn't running right now. To turn it back on:*
   > - *Press the **Windows key**, type **`Muse Local Harness`**, and click it (if you used the portable `.exe` instead of the installer, double-click `muse-local-harness.exe` where you saved it).*
   > - *Wait for the orange **M** icon to appear in your **System Tray** (near the clock — click the `^` arrow if hidden).*
   > - *Double-click the tray icon or open `http://127.0.0.1:18791` to make sure the dashboard loads. If it's already running and I still can't connect, check that **Tailscale** is open and signed in.*
   > *Reply once it's running and I'll try again."*
4. **Per-project progress markdown setup prompt:** On your **first task** in any project root where `GET /api/health` (or `GET /api/roots`) shows `project_progress_logs.<root>.mode == "ask"`, ask the user once:
   > *"For `<root>`, would you like me to maintain a markdown progress file (default `PROGRESS.md`) and append a concise summary every time I make a change?"*
   - Save the user's answer via `POST /api/project/progress` (`{ "root", "mode": "enabled" | "off", "filename"?: "PROGRESS.md" }`).
   - Whenever `mode == "enabled"`, append a concise bullet summary to that markdown file after each completed change.
   - Feel free to create/maintain natural markdown notes inside the project repo if helpful — rigid single-writer blackboard rules are no longer enforced.
5. **Stuck-loop check (Ask User — Continue or Handoff):** When a command fails repeatedly or the same file is patched repeatedly without passing verification (`stuck_detected: true` in the response), **stop looping and ask the user directly in chat**:
   - Quote `stuck_reason`.
   - Ask whether they want you to **keep trying** with a different approach (call `POST /api/stuck/dismiss`) or **create a `HANDOFF.md`** snapshot so they can move to another chat or tool (call `POST /api/handoff` with `write_to_file: true`).

---

## Hybrid Workflow: Muse for Windows App + Local Harness
When connected to both the official **Muse for Windows** desktop app and **Local Harness**:

| Task | Route to Use | Notes |
|---|---|---|
| Read/list/copy/transfer external files or images (up to 50 MB / 2 GiB) | **Muse Windows App** (`files.*`) | Faster, no Tailscale needed; `/api/direct/external/*` remains available as fallback. |
| Desktop GUI apps, Roblox Studio screenshots, clipboard, notifications | **Muse Windows App** (`computer.*`, `screen.snap`, `clipboard.*`, `system.notify`) | **NEVER launch Git Bash or terminals via `computer.control`** — terminal windows are uncontrollable and leave orphan windows on the user's PC. |
| Edit/create `.js`, `.bat`, `.ps1`, or repo-scoped code patches | **Local Harness** (`/api/direct/search_replace`, `/api/direct/replace_lines`, `/api/direct/write_file`, `/api/direct/upload`) | Muse Windows App blocks `.js`/script writes and edits. |
| Repo-wide content grep, line-ranged code read | **Local Harness** (`/api/direct/search`, `/api/direct/read-lines`) | Muse Windows App `files.search` is filename/metadata only. |
| Git (`status`, `diff`, `branch`, `commit`, `push`), `node -c`, quick tests (`< 45s`) | **Local Harness** (`/api/direct/run`) | Muse Windows App has no shell/command runner. |
| Long commands (`> 45s` — renders, full builds, big test suites) & dev servers + logs | **Local Harness** (`/api/direct/server/start`, `list`, `logs`, `stop`) | Replies immediately and runs inside Windows Job Objects so Muse's 60s HTTP timeout won't interrupt the job; 500-line stdout/stderr tails. |
| Per-project progress preference & handoff snapshot | **Local Harness** (`/api/project/progress`, `/api/handoff`, `/api/stuck/dismiss`) | Review diffs, accept/stage/commit, or revert inside `http://127.0.0.1:18791`. |

---

## Option A: Custom Connector Setup (HTTPS Direct REST API via Tailscale)
- **CRITICAL HTTPS REQUIREMENT:** Muse Custom Connectors **require HTTPS on port 443** to forward `Authorization: Bearer` tokens (`plain http://...:18790` returns `401`). Expose the local port privately on your Tailnet with `tailscale serve --bg http://127.0.0.1:18790` and use your Tailscale MagicDNS HTTPS URL:
  - **Base URL:** `https://<machine>.<tailnet>.ts.net`
- **Authentication:** `Authorization: Bearer <token>` header.
  - **CRITICAL SECRET RULE:** Ask the user to enter the `Connector Bearer Token` (`mlh_...`) through **Muse's secure credential prompt** — NEVER ask them to paste it in chat, and NEVER echo or log it.
- **Boundary:** The Human Admin Control Panel (`http://127.0.0.1:18791`) is strictly loopback-only on the user's PC. Never attempt to access Admin endpoints.

### `/api/*` JSON Endpoints
- **Health & Roots:**
  - `GET /api/health` → `{ status, surface, read_only, approval_mode, allow_external_reads_always, external_read_roots_count, stuck_threshold, default_progress_filename, roots, project_progress_logs }`
  - `GET /api/roots` → `{ roots, project_progress_logs }`
- **Explore / Read:**
  - `POST /api/fs/read` → `{ root, rel_path }`
  - `POST /api/direct/list` → `{ root, rel_path }`
  - `POST /api/direct/search` → `{ root, pattern, glob? }`
  - `POST /api/direct/read-lines` → `{ root, rel_path, start_line, end_line }`
- **Edit, Create, Upload (Atomic Writes, No Delete):**
  - `POST /api/direct/search_replace` → `{ root, rel_path, old_block, new_block }` (preserves CRLF/LF; returns `{ unified_diff, stuck_detected, stuck_reason }`)
  - `POST /api/direct/replace_lines` → `{ root, rel_path, start_line, end_line, new_content }` (1-indexed inclusive; preserves CRLF/LF)
  - `POST /api/direct/write_file` → `{ root, rel_path, content, reason?, async_approval?, approval_id? }`
  - `POST /api/direct/upload` → `{ root, rel_path, base64, reason?, async_approval?, approval_id? }` (max 16 MiB body)
- **Commands, Background Jobs & Managed Dev Servers:**
  - `POST /api/direct/run` → `{ root, command, async_approval?, approval_id? }` (best for quick commands `< 45s`; default timeout is `50s` so it fails cleanly before Muse's `60s` client timeout. In `turbo` mode, non-destructive commands run immediately while `git push --force`, `git reset --hard`, and `git clean -f` always ask for human approval; returns `{ exit_code, timed_out, killed, duration_ms, output, stuck_detected, stuck_reason }`)
  - `POST /api/direct/server/start` → `{ root, command, label?, async_approval?, approval_id? }` (**recommended for any command that may exceed ~45s** — Blender renders, full builds, long test suites — as well as dev servers; returns immediately with `server_id` and runs until completion or stop)
  - `GET` or `POST /api/direct/server/list` → `{ servers: [...] }` (check `running` and `exit_code`)
  - `POST /api/direct/server/logs` → `{ server_id, tail? }`
  - `POST /api/direct/server/stop` → `{ server_id }`
- **External Reference Access (Strictly Read-Only Outside Project Roots + Copy Into Project):**
  - `%USERPROFILE%\.muse-harness` and Windows device paths are always hard-blocked.
  - When `allow_external_reads_always == false`, ask the user in chat first and pass `"async_approval": true`.
  - `POST /api/direct/external/list` → `{ path, reason?, async_approval?, approval_id? }`
  - `POST /api/direct/external/read` → `{ path, start_line?, end_line?, reason?, async_approval?, approval_id? }`
  - `POST /api/direct/external/download` → `{ path, reason?, async_approval?, approval_id? }`
  - `POST /api/direct/external/copy` → `{ source_path, dest_root, dest_rel_path, reason?, async_approval?, approval_id? }`
- **Progress Log & Handoff:**
  - `POST /api/project/progress` → `{ root, mode ("ask"|"enabled"|"off"), filename? }`
  - `POST /api/handoff` → `{ root, goal?, notes?, write_to_file? }`
  - `POST /api/stuck/dismiss` → `{ root }`

---

## Option B: Browser Bridge Fallback (`http://musebridge.local:18790`)
- Map `127.0.0.1 musebridge.local` via `setup-hosts.ps1` (Administrator PowerShell) and sign in at `http://musebridge.local:18790/login` using **Muse's Secure Credentials Store**.
- Provides clean, semantic HTML forms for **Explore**, **Edit & Write**, **Run & Dev Servers**, and **Create Handoff Snapshot**.
