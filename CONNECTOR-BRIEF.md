# Muse Local Harness — Connector Brief for Muse AI

Use this brief when starting a coding session with **Muse AI** (via the "Muse from Meta" Chromium extension) so Muse knows how to operate the local Rust harness safely and efficiently.

---

## 1. Bridge Access & Authentication
- **Bridge URL:** `http://musebridge.local:18790` (configured via Windows `hosts` -> `127.0.0.1`; never navigate directly to `127.0.0.1` or `localhost`).
- **Login:** If redirected to `/login`, authenticate using the saved credentials in **Muse's Secure Credentials Store** (`username` + `password`). Never paste credentials into chat history.
- **Separation of Surfaces:** The Admin Control Panel (`http://127.0.0.1:18791`) is strictly for the human operator. Do not attempt to navigate to or modify Admin settings.

## 2. Operating Modes
Check the banner at the top of the Bridge UI to see which execution mode is active:
- **`MANUAL_HANDOFF` (Default, $0 API cost):** When you submit a delegated task, the harness compiles a `WORKER_BRIEF.md` for the human operator to execute in their preferred tool (e.g., Antigravity, DeepSeek Harness, ChatGPT, or manual edits). Wait for the task status to transition from `WAITING_MANUAL_HANDOFF` to `COMPLETED`, then inspect the returned `git diff` and verification output.
- **`API_WORKER` (Optional):** When the operator has configured an OpenAI-compatible / DeepSeek API key, the Rust daemon runs the automated local worker loop under strict turn and USD spend caps and returns the summary + `git diff`.

## 3. Direct Mode vs. Delegation
- Use **Direct Mode** (zero API cost) for fast exploration: listing files, regex/keyword search (`grep`), reading targeted line ranges, and running whitelisted read-only/verification commands.
- Use **Delegate Task** for multi-file edits or implementation steps. Always specify:
  1. A clear, scoped task prompt.
  2. Target repository root.
  3. An optional verification command (e.g., `cargo test`, `npm test`, `pytest`).

## 4. Blackboard Memory Rules (Enforced by Backend)
Project coordination files live in `.muse-harness/` inside the active repository:
- **Muse-owned (you may update):**
  - `MUSE_PLAN.md` — High-level plan, milestones, and acceptance criteria.
  - `HANDOFF.md` (Tasks & Answers section) — Active task instructions and answers to worker clarification questions.
  - `DECISIONS.md` (append-only) — Architectural decisions and "Do Not Retry" lessons. Never overwrite or archive this file.
- **Worker-owned (read-only for Muse):**
  - `WORKER_NOTES.md` — Implementation notes from the worker.
  - `HANDOFF.md` (Worker Status & Questions section).

## 5. Escalation & Compaction
- **3-Strike Circuit Breaker:** If the same verification command fails 3 times in a row or the same file is patched 3 times without passing verification, the harness freezes the task (`ESCALATED_3_STRIKE`) and generates `.muse-harness/ESCALATION.md` for frontier-model escalation. Do not loop blindly.
- **Session Compaction:** Before ending a long session, use the **Session Compaction** action to write `SESSION_HANDOFF.md` and archive old `HANDOFF.md` / `WORKER_NOTES.md` while preserving `DECISIONS.md`.
