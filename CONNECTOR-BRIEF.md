# Muse Local Harness — Connector Brief for Muse AI

Use this brief when starting a coding session with **Muse AI** (via the "Muse from Meta" Chromium extension) so Muse knows how to navigate and operate the local Rust harness cleanly.

---

## 1. Bridge Access & Authentication
- **Bridge URL:** `http://musebridge.local:18790` (mapped to `127.0.0.1` via Windows `hosts`; never navigate directly to `127.0.0.1` or `localhost`).
- **Login (`/login`):** Standard plain-HTTP `<form method="POST" action="/login">` with `autocomplete="username"` and `autocomplete="current-password"`. Let **Muse's Secure Credentials Store** autofill and submit **Sign In** — never paste credentials into chat history.
- **UI Structure:** The Agent Bridge UI (`http://musebridge.local:18790/`) is plain semantic HTML (`<input>`, `<select>`, `<textarea>`, `<button>`, `<pre>`) built for accessibility trees, with a concise top-of-page **Status Banner** showing `Execution Mode`, `Read-Only`, `Graphify`, **Active Repository Root** selector, and **Sign Out**.
- **Surface Isolation:** The Human Admin Control Panel (`http://127.0.0.1:18791`) is strictly for the human operator. Do not attempt to navigate to or modify Admin settings.

## 2. Operating Modes (Shown in Top Banner)
- **`MANUAL_HANDOFF` (Default, $0 API cost):** When you submit a task, Rust compiles `.muse-harness/WORKER_BRIEF.md` for the human operator. Wait while status is `WAITING_APPROVAL` / `WAITING_MANUAL_HANDOFF` until it becomes `COMPLETED` (or `FAILED` / `ESCALATED_3_STRIKE`), then inspect **Summary / Notes**, **Verification Output**, and **Git Diff** (`.muse-harness/` metadata is excluded from returned diffs).
- **`API_WORKER` (Optional):** Active only when the operator has configured an OpenAI-compatible / DeepSeek API key or local endpoint. Rust runs the tool-calling loop under turn and USD caps and returns the summary, verification output, and `git diff`.

## 3. Exact UI Sections & Controls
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

## 4. Blackboard Ownership & 3-Strike Escalation
- **Muse-owned (you may update):** `MUSE_PLAN.md`, `HANDOFF.md` (Tasks & Answers section), `DECISIONS.md` (append-only — never truncated or archived).
- **Worker-owned (read-only for Muse):** `WORKER_NOTES.md`, `HANDOFF.md` (Worker Status & Questions section).
- **3-Strike Circuit Breaker:** If the same verification command fails 3 times in a row or the same file is patched 3 times without passing verification, the task freezes (`ESCALATED_3_STRIKE`) and generates `.muse-harness/ESCALATION.md` for Tier 3 escalation (Gemini / ChatGPT).
