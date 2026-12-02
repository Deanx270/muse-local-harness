# Muse Local Harness — Connector Brief for Muse AI

Paste this brief into a normal **Muse AI** chat to configure **Option A (Custom Connector — Direct `/api/*` via Tailscale + Bearer Token)** or **Option B (Browser Bridge Fallback via `http://musebridge.local:18790`)**.

---

## Option A: Custom Connector Setup (Direct REST API via Tailscale MagicDNS + Bearer Token)
Use this when the operator has enabled `tailscale_bind_addr` so Muse's cloud VM can call the local harness REST `/api/*` endpoints directly without browser-vision clicks (this is a direct HTTP REST API, not an MCP server or browser UI):
- **Base URL:** `http://<tailscale-magicdns-fqdn>:18790` (use the machine's full Tailscale MagicDNS hostname from `tailscale status`, e.g., `http://dean.tail37666f.ts.net:18790` — note that Custom Connectors require a hostname rather than a bare IP).
- **Authentication:** `Authorization: Bearer <token>` header.
  - **CRITICAL SECRET RULE:** Ask the operator to enter the `Connector Bearer Token` through **Muse's secure credential / connector secret prompt**—NEVER ask the user to paste the token into chat history, and NEVER echo or log it.
- **Security Boundary:** The Human Admin Control Panel (`http://127.0.0.1:18791`) is strictly bound to loopback on the operator's PC. Never attempt to access or modify Admin endpoints.

### `/api/*` JSON Endpoints
- `GET /api/health` → `{ execution_mode, read_only, graphify_enabled, roots }`
- `GET /api/roots` → `{ roots: [...] }`
- `POST /api/fs/read` → `{ root, rel_path }`
- `POST /api/direct/list` → `{ root, rel_path }`
- `POST /api/direct/search` → `{ root, pattern, glob? }`
- `POST /api/direct/read-lines` → `{ root, rel_path, start_line, end_line }`
- `POST /api/direct/run` → `{ root, command }`
- `POST /api/direct/graphify` → `{ root, mode, query, target? }` (only when `graphify_enabled == true`)
- `POST /api/tasks` → `{ root, prompt, verify_command?, reasoning_effort? ("none"|"low"|"high"|"max"), max_cost_usd?, max_turns? }`
- `GET /api/tasks` / `GET /api/tasks/{id}` → poll task `status`, `summary`, `verify_output`, and `git_diff`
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
1. **`1. Workspace & Blackboard Status`:**
   - Select **Blackboard File** (`MUSE_PLAN.md`, `HANDOFF.md`, `DECISIONS.md`, `WORKER_NOTES.md`, `SESSION_HANDOFF.md`, `ESCALATION.md`), click **Load File**, edit Muse-owned content, and click **Save Blackboard Update (Muse Actor)**.
   - When `Graphify` is enabled, **Load GRAPH_REPORT.md** also appears here.
2. **`2. Delegate Task`:**
   - Fill **Task Prompt**, select **Active Repository Root** at the top, and optionally set **Verification Command**, **Reasoning Effort** (`none (thinking disabled)`, `low`, `high`, `max`), **Max Cost (USD)**, and **Max Turns**.
   - Click **Submit Delegated Task** and poll/click **Refresh Task Status** to inspect **Active / Latest Task** (`Status`, **Summary / Notes**, **Verification Output**, and **Git Diff**).
3. **`3. Direct Mode (Zero-API-Cost Quick Tools)`:**
   - **List Files:** enter **Relative Directory** and click **List Files**.
   - **Search Code (Regex):** enter **Regex Pattern** (+ optional **File Glob**) and click **Search Code**.
   - **Read File Lines:** enter **Relative File Path**, **Start Line**, **End Line**, and click **Read Lines**.
   - **Run Verification / Allowlisted Command:** enter **Command** and click **Run Command**.
   - **Query Graphify** (`query` / `path` / `explain` + **Run Graphify Query**) appears only when Graphify is enabled and on `PATH`.
4. **`4. Session Compaction`:**
   - Enter a **Session Handoff Summary** and click **Compact Session & Archive Handoff** to write `SESSION_HANDOFF.md` and archive `HANDOFF.md` + `WORKER_NOTES.md` to `.muse-harness/archive/<timestamp>/` (never archiving `DECISIONS.md`).

---

## Operating Modes & Blackboard Rules
- **`MANUAL_HANDOFF` (Default, $0 API cost):** Rust compiles `.muse-harness/WORKER_BRIEF.md` for the human operator. Wait while status is `WAITING_APPROVAL` / `WAITING_MANUAL_HANDOFF` until it becomes `COMPLETED` (or `FAILED` / `ESCALATED_3_STRIKE`), then inspect `summary`, `verify_output`, and `git_diff` (`.muse-harness/` metadata is excluded from returned diffs).
- **`API_WORKER` (Optional):** Active only when the operator has configured an OpenAI-compatible / DeepSeek API key or local endpoint.
- **Muse-owned (you may update):** `MUSE_PLAN.md`, `HANDOFF.md` (Tasks & Answers section), `DECISIONS.md` (append-only — never truncated or archived).
- **Worker-owned (read-only for Muse):** `WORKER_NOTES.md`, `HANDOFF.md` (Worker Status & Questions section).
- **3-Strike Circuit Breaker:** If the same verification command fails 3 times in a row or the same file is patched 3 times without passing verification, the task freezes (`ESCALATED_3_STRIKE`) and generates `.muse-harness/ESCALATION.md` for Tier 3 escalation (Gemini / ChatGPT).
