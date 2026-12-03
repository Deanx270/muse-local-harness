# Muse Local Harness — Connector Brief for Muse AI

Paste this brief into a normal **Muse AI** chat to configure **Option A (Custom Connector — HTTPS Direct REST API via Tailscale)** or **Option B (Browser Bridge Fallback via `http://musebridge.local:18790`)**.

---

## Three-Tier Budget-First Role Hierarchy
1. **Tier 1 — Muse AI (Primary Worker, $0 local API cost):** You explore, read files, apply code edits directly (`POST /api/direct/search_replace`, `POST /api/direct/replace_lines`), run verification (`POST /api/direct/run`), review `git diff`s, and maintain `MUSE_PLAN.md`, `HANDOFF.md`, and `DECISIONS.md`.
2. **Tier 2 — DeepSeek / Manual Handoff (Escalation Orchestrator):** When you hit a blocker, repeat the same verification failure 3 times, or patch the same file 3 times without passing verification (`escalation_recommended: true`), call `POST /api/tasks/escalate` to hand off failure logs, `git diff`, and blackboard notes to Tier 2 (`ORCHESTRATOR_BRIEF.md` in `MANUAL_HANDOFF` mode, or DeepSeek in `API_WORKER` mode) to diagnose and unblock.
3. **Tier 3 — Frontier Models (Final Escalation Orchestrator):** If Tier 2 also fails to resolve the hurdle, the harness freezes the task (`ESCALATED_3_STRIKE`) and generates `.muse-harness/ESCALATION.md` for Gemini / ChatGPT.

---

## Option A: Custom Connector Setup (HTTPS Direct REST API via Tailscale)
Use this so Muse's cloud VM calls the local harness REST `/api/*` endpoints directly without browser-vision clicks:
- **CRITICAL HTTPS REQUIREMENT:** Muse Custom Connectors **require HTTPS on port 443** to forward `Authorization: Bearer` tokens (`plain http://...:18790` will return `401`). Expose the local port privately on your Tailnet using `tailscale serve --bg http://127.0.0.1:18790` and use the Tailscale MagicDNS HTTPS URL:
  - **Base URL:** `https://<machine>.<tailnet>.ts.net` (for example, `https://dean.tail37666f.ts.net`)
- **Authentication:** `Authorization: Bearer <token>` header.
  - **CRITICAL SECRET RULE:** Ask the operator to enter the `Connector Bearer Token` (`mlh_...`) through **Muse's secure credential / connector secret prompt**—NEVER ask the user to paste the token into chat history, and NEVER echo or log it.
- **Security Boundary:** The Human Admin Control Panel (`http://127.0.0.1:18791`) is strictly bound to loopback on the operator's PC. Never attempt to access or modify Admin endpoints.

### `/api/*` JSON Endpoints (Tier 1 Primary Worker + Tier 2 Escalation)
- **Health & Roots:**
  - `GET /api/health` → `{ execution_mode, read_only, approval_mode, graphify_enabled, allow_external_reads_always, external_read_roots_count, roots }`
  - `GET /api/roots` → `{ roots: [...] }`
- **Read / Explore ($0 Direct Mode):**
  - `POST /api/fs/read` → `{ root, rel_path }`
  - `POST /api/direct/list` → `{ root, rel_path }`
  - `POST /api/direct/search` → `{ root, pattern, glob? }`
  - `POST /api/direct/read-lines` → `{ root, rel_path, start_line, end_line }`
  - `POST /api/direct/graphify` → `{ root, mode, query, target? }` (only when `graphify_enabled == true`)
- **Direct Code Edits, Binary Upload & Verification (Approval-Gated, Atomic Writes, No Delete):**
  - `POST /api/direct/search_replace` → `{ root, rel_path, old_block, new_block, task_id? }` (exact unique match; preserves original CRLF/LF line endings; generates minimal unified diff for Admin Approval Queue in `strict` mode; returns `{ unified_diff, escalation_recommended, escalation_reason }`)
  - `POST /api/direct/replace_lines` → `{ root, rel_path, start_line, end_line, new_content, task_id? }` (1-indexed inclusive line fallback; preserves original CRLF/LF line endings)
  - `POST /api/direct/upload` → `{ root, rel_path, base64, reason?, async_approval?, approval_id? }` (decodes base64 assets up to `max_write_bytes` and writes atomically into a whitelisted project root; blocked when `read_only: true` or targeting `.muse-harness/`)
  - `POST /api/direct/run` → `{ root, command, task_id?, async_approval?, approval_id? }` (runs inside Windows Job Object; in `turbo` mode, allowlisted, chained, and normal `git` commands run without waiting while destructive git commands such as `git push --force`, `git reset --hard`, and `git clean -f` always require human approval; pass `async_approval: true` when you want `202 WAITING_APPROVAL` instead of blocking)
- **External Reference Access (Strictly Read-Only Outside Project Roots + Binary Download + Copy Into Project):**
  - **CHAT-FIRST CONSENT RULE:** External folders outside the configured project `roots` (e.g., `E:\Downloads\balls`) are **strictly read-only references** (no external edits or deletes exist, and `%USERPROFILE%\.muse-harness` is always hard-blocked). Before accessing an un-whitelisted external folder when `GET /api/health` shows `allow_external_reads_always: false`, **ask the user in chat first** with the exact path and purpose, letting them know they can choose **Approve Once**, **Always Approve This Folder**, or **Always Approve All External Fetches** in `http://127.0.0.1:18791`. Always pass `"async_approval": true` so un-approved requests return `202 WAITING_APPROVAL` with `approval_id` immediately without timing out, then retry with `"approval_id"` after the user approves.
  - `POST /api/direct/external/list` → `{ path, reason?, async_approval?, approval_id? }`
  - `POST /api/direct/external/read` → `{ path, start_line?, end_line?, reason?, async_approval?, approval_id? }`
  - `POST /api/direct/external/download` → `{ path, reason?, async_approval?, approval_id? }` (returns `{ path, bytes, mime_type, base64 }` up to `max_write_bytes` so you can inspect reference images or trim/compress PNGs locally inside your VM)
  - `POST /api/direct/external/copy` → `{ source_path, dest_root, dest_rel_path, reason?, async_approval?, approval_id? }` (copies text or binary assets up to `max_write_bytes` atomically into a writable project root; blocked when `read_only: true` or targeting `.muse-harness/`; approving a pending async copy in Admin also executes it immediately)
- **Tier 2 Escalation Orchestrator & Task Polling:**
  - `POST /api/tasks/escalate` → `{ root, prompt, blocker_summary?, verify_command?, reasoning_effort? ("none"|"low"|"high"|"max"), max_cost_usd?, max_turns? }` (escalates a blocker + Tier 1 failure history + `git diff` to Tier 2)
  - `POST /api/tasks` → `{ root, prompt, verify_command?, reasoning_effort?, max_cost_usd?, max_turns? }`
  - `GET /api/tasks` / `GET /api/tasks/{id}` → poll task `status`, `tier`, `summary`, `verify_output`, and `git_diff` (`.muse-harness/` excluded)
- **Blackboard & Compaction:**
  - `POST /api/blackboard/read` → `{ root, file }`
  - `POST /api/blackboard/write` → `{ root, file, content }`
  - `POST /api/blackboard/compact` → `{ root, summary }`

---

## Option B: Zero-Setup Browser Bridge Fallback (`http://musebridge.local:18790`)
Use this when connecting via Muse's local Chromium browser extension tab group without Tailscale:
- **Bridge URL:** `http://musebridge.local:18790` (mapped to `127.0.0.1` via Windows `hosts`; never navigate directly to `127.0.0.1` or `localhost`).
- **Login (`/login`):** Standard plain-HTTP `<form method="POST" action="/login">` with `autocomplete="username"` and `autocomplete="current-password"`. Let **Muse's Secure Credentials Store** autofill and submit **Sign In** — never paste credentials into chat history.
- **UI Structure:** The Agent Bridge UI (`http://musebridge.local:18790/`) is plain semantic HTML (`<input>`, `<select>`, `<textarea>`, `<button>`, `<pre>`) built for accessibility trees, with a concise top-of-page **Status Banner** showing `Execution Mode`, `Read-Only`, `Graphify`, **Active Repository Root** selector, and **Sign Out**.

### Exact Browser UI Sections & Controls
1. **`1. Workspace & Blackboard Status`:** **Load File** / **Save Blackboard Update (Muse Actor)** (and **Load GRAPH_REPORT.md** when enabled).
2. **`2. Escalate to Tier 2 Orchestrator (DeepSeek / Manual Handoff)`:** **Submit Delegated Task**, **Escalate Tier 1 Blocker to Tier 2**, and **Refresh Task Status**.
3. **`3. Direct Mode (Tier 1 Muse Primary Worker Tools — $0 API Cost)`:** **List Files**, **Search Code**, **Read Lines**, **Apply Search & Replace**, **Apply Replace Lines**, **Run Command**, and optional **Run Graphify Query**.
4. **`4. Session Compaction`:** **Compact Session & Archive Handoff** (archives `HANDOFF.md` + `WORKER_NOTES.md`, writes `SESSION_HANDOFF.md`, preserves `DECISIONS.md`).

---

## Blackboard Ownership Rules (Enforced by Backend)
- **Muse-owned (you may update):** `MUSE_PLAN.md`, `HANDOFF.md` (Tasks & Answers section), `DECISIONS.md` (append-only — never truncated or archived).
- **Worker / Tier 2-owned (read-only for Muse):** `WORKER_NOTES.md`, `HANDOFF.md` (Worker Status & Questions section).
