<div align="center">
  <img src="./assets/logo-github.png" alt="Muse Local Harness" width="96" />
  <h1>Muse Local Harness (Rust v1)</h1>
</div>

A budget-first, security-hardened Windows local multi-agent harness built around **Muse AI** as the **Tier 1 Primary Worker** via HTTPS Custom Connector (or local `musebridge.local` fallback), with optional **DeepSeek / Manual Handoff** as a **Tier 2 Escalation Orchestrator** and **Frontier Models** as **Tier 3 Final Escalation**.

---

## Architecture (Three-Tier Budget Stack)

1. **Tier 1 — Muse AI (Primary Worker, $0 Local API Cost):**
   - Connects directly via **HTTPS Custom Connector** (`https://<machine>.<tailnet>.ts.net`, e.g. via Tailscale Serve) or via the local Chromium browser extension (`http://musebridge.local:18790`).
   - Explores repos (`list`, `search`, `read-lines`, optional Graphify), applies approval-gated atomic code patches (`POST /api/direct/search_replace`, `POST /api/direct/replace_lines`), runs verification commands (`POST /api/direct/run`), reviews returned `git diff`s (excluding `.muse-harness/`), and maintains `MUSE_PLAN.md` / `DECISIONS.md`.
2. **Tier 2 — DeepSeek / Manual Handoff (Escalation Orchestrator):**
   - Triggered when Tier 1 (Muse) hits a blocker (`POST /api/tasks/escalate`), fails the same verification command 3 times in a row, or patches the same file 3 times without passing verification (`escalation_recommended: true`):
   - **Mode A — Manual Handoff (`MANUAL_HANDOFF`, default, $0 cost):** Compiles `.muse-harness/ORCHESTRATOR_BRIEF.md` (task/blocker, recent failures, `git diff`, `MUSE_PLAN.md`, `DECISIONS.md`) in the Human Admin Panel with a 1-click **Copy Brief** button. Paste into any tool, then click **Capture Git Diff & Verify**.
   - **Mode B — Built-in DeepSeek Escalation Orchestrator (`API_WORKER`, optional):** Active only when you save an API key in the Admin Panel (or set `DEEPSEEK_API_KEY` / `WORKER_API_KEY`, or enable a local no-key endpoint like Ollama). Calls DeepSeek (default `deepseek-flash` / `deepseek-v4-pro`) with static prompt-cache prefixes, `reasoning_effort` (`none`, `low`, `high`, `max`), and peak/off-peak USD cost caps to diagnose the blocker, update recovery notes, or apply a targeted unblock fix and verify.
3. **Tier 3 — Frontier Models (Final Escalation Orchestrator):**
   - If Tier 2 also fails to resolve the hurdle (or trips the 3-strike circuit breaker), the harness freezes the task (`ESCALATED_3_STRIKE`) and generates `.muse-harness/ESCALATION.md` ready to copy-paste into Gemini or ChatGPT.

---

## Security & Transport Invariants

- **Strictly Loopback + Optional Private Tailnet:** Binds to `127.0.0.1` by default (never `0.0.0.0`). Optional `tailscale_bind_addr` accepts only Tailscale CGNAT (`100.64.0.0/10`), RFC1918/ULA, or loopback IPs.
- **Dual-Port Surface Isolation + `Host` Validation:**
  - **Agent Surface (`18790` + optional Tailscale Serve HTTPS `443`):** Accepts only `musebridge.local:18790`, configured `tailscale_bind_addr`, or configured `extra_agent_hosts` (such as `dean.tail37666f.ts.net`). Rejects `127.0.0.1:18790` and `localhost:18790` with `403`.
  - **Admin Control Panel (`127.0.0.1:18791`):** Strictly bound to `127.0.0.1` and rejects any `Host` other than `127.0.0.1:18791`. Muse cannot access approval buttons, policy toggles, or API key settings even under prompt injection.
- **Auth Boundaries:** `/api/*` accepts either a valid `muse_session` cookie or `Authorization: Bearer <token>` (constant-time SHA-256 verification). HTML routes require the `HttpOnly; SameSite=Lax` (no `Secure` flag for plain HTTP `musebridge.local`) session cookie.
- **Safe-by-Default Onboarding & 1-Click Permission Modes:** Initial `config.json` sets `read_only: true`, `approval_mode: "strict"`, and `graphify.enabled: false`. The Admin Panel header provides instant pill switching between **Request Review** (`strict`), **Auto** (`cautious_auto_approve` — auto-approves patches, copies, and allowlisted commands including `git status`/`diff`/`branch`/`checkout`/`add`/`commit`/`push` and `node -c`), and **Turbo** (`turbo` — auto-approves patches, asset uploads/copies, and chained/non-destructive commands while still gating destructive git commands such as `git push --force`/`--delete`/`--mirror`, `git reset --hard`, `git clean -f`, and optional `turbo_require_push_approval`).
- **Path Jail, CRLF Preservation, `write_file`, Binary Transfer & No Delete:** All project edits are canonicalized inside named `roots` (rejecting `..`, drive prefixes, UNC/device paths, and symlink escapes). `search_replace` and `replace_lines` preserve Windows `CRLF` vs `LF` line endings for minimal diffs, `POST /api/direct/write_file` creates/updates UTF-8 files (including `.js` scripts), `/api/direct/upload` writes decoded base64 assets atomically into project roots, and there is intentionally **no delete tool or endpoint**.
- **Working Tree Change Review (Single-Pass + Collapsible):** The Admin Panel includes a fast **Review Working Tree Changes** panel (`GET /api/admin/git-review`, `POST /api/admin/git-accept`, `POST /api/admin/git-commit`, `POST /api/admin/git-revert`) to inspect per-file diffs, stage/accept files (which auto-collapse into a 1-line row), commit staged changes, or revert tracked modifications cleanly.
- **Windows Job Objects & Managed Background Dev Servers (`windows-sys`):** Every shell/verification command runs inside a Job Object with `JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE` and a hard timeout. Managed dev servers (`POST /api/direct/server/{start,list,logs,stop}`) run long-lived servers (`python -m http.server`, `rojo serve`, etc.) inside dedicated Job Objects with a 500-line stdout/stderr log buffer and clean shutdown on stop or exit.
- **Native Windows System Tray Service:** Release builds run quietly in the Windows System Tray with zero console window (`daemon.log` written under `%USERPROFILE%\.muse-harness\daemon.log`; pass `--no-tray` for foreground console logging). Right-click the tray icon to open `http://127.0.0.1:18791`, switch between **Request Review (Strict)** / **Auto** / **Turbo**, trigger **Kill Active Jobs & Dev Servers**, or **Quit**. Launching `muse-local-harness.exe` while already running automatically opens the Admin Control Panel.
- **Hybrid Division of Labor with Muse for Windows App:** Use the official **Muse for Windows** desktop app for external files/assets up to 50 MB, non-script edits, Roblox Studio GUI, clipboard, and notifications, while routing repo-wide grep, `.js`/script edits & creation, Git, command execution, managed dev servers, and Tier 2 escalation through `muse-local-harness`.
- **External Reference Access (Read-Only + Binary Download + Copy Into Project):**
  - Endpoints `/api/direct/external/list`, `/api/direct/external/read`, `/api/direct/external/download` (base64 binary reference download for Muse's VM), and `/api/direct/external/copy` let Muse inspect external reference folders (e.g. `E:\Downloads\balls`), view/process reference images, and copy needed assets into a whitelisted project root—while **never** allowing edits or deletions outside project roots, and hard-blocking `%USERPROFILE%\.muse-harness` and Windows device paths.
  - Every un-whitelisted external fetch triggers an approval item in the Admin Panel (`http://127.0.0.1:18791`) with three scopes (**Approve Once**, **Always Approve This Folder**, or **Always Approve All External Fetches**), and approving a pending `external/copy` executes it immediately on disk.
- **Redacted JSONL Audit Log:** Every request, login, approval, file edit, external reference fetch/copy, API call, and command execution is logged to `%USERPROFILE%\.muse-harness\audit.log` with secrets redacted.

---

## Setup Option 1: HTTPS Custom Connector via Tailscale Serve (Recommended)

> **CRITICAL:** Muse Custom Connectors **require HTTPS on port 443** to inject `Authorization: Bearer` tokens. Plain HTTP on port `18790` (`http://<tailscale-ip>:18790` or `http://<machine>.<tailnet>.ts.net:18790`) will be sent without the Bearer header and return `401`. Use private **Tailscale Serve** (tailnet-only HTTPS, not public Funnel) to terminate TLS automatically.

1. **Install & sign in to Tailscale on Windows**, then verify your IP and MagicDNS FQDN:
   ```powershell
   tailscale ip -4
   tailscale status
   ```
   Your MagicDNS FQDN looks like `<machine>.<tailnet>.ts.net` (e.g., `dean.tail37666f.ts.net`).
2. **Start the harness once** (runs quietly in the Windows System Tray with no console window; logs go to `%USERPROFILE%\.muse-harness\daemon.log`, or pass `--no-tray` for console output) to generate `%USERPROFILE%\.muse-harness\config.json` and `Connector Bearer Token` (in `initial-credentials.txt` or `connector-credentials.txt`):
   ```powershell
   cargo build --release
   .\target\release\muse-local-harness.exe
   ```
   *(Double-clicking `muse-local-harness.exe` again while it is already running opens the Admin Control Panel automatically.)*
3. **Configure roots & MagicDNS Host in the Admin Panel (`http://127.0.0.1:18791`):**
   - Add your project root(s) (e.g., `marble=E:\Documents\Personal Programs\marble-legends-bounce-bounce`).
   - Add your MagicDNS FQDN (`<machine>.<tailnet>.ts.net`) to **Optional Extra Agent Hostnames** (`extra_agent_hosts`) and click **Save Policy & Roots**.
   - *(Optional)* If also testing direct Tailscale IP traffic, set `tailscale_bind_addr` to `<tailscale-ip>:18790` and allow only the Tailscale CGNAT subnet in Windows Firewall:
     ```powershell
     New-NetFirewallRule -DisplayName "Muse Local Harness (Tailscale)" -Direction Inbound -Protocol TCP -LocalPort 18790 -RemoteAddress 100.64.0.0/10 -Action Allow
     ```
4. **Enable private Tailscale Serve HTTPS (port 443 → `127.0.0.1:18790`):**
   ```powershell
   tailscale serve --bg http://127.0.0.1:18790
   tailscale serve status
   ```
   *(If prompted that Serve is not yet enabled on your tailnet, visit the printed `https://login.tailscale.com/f/serve?...` URL once and re-run.)*
5. **Connect Muse's Ubuntu VM & Register Custom Connector:**
   - Connect Muse's VM to the same Tailnet.
   - Paste [CONNECTOR-BRIEF.md](./CONNECTOR-BRIEF.md) into a Muse chat with your HTTPS base URL (`https://<machine>.<tailnet>.ts.net`).
   - When Muse displays its secure credential card, paste **only** the `mlh_...` `Connector Bearer Token` (never in chat).

---

## Setup Option 2: Zero-Tunnel Browser Fallback (`musebridge.local`)

### Why is `musebridge.local` required?
Empirically, the **"Muse from Meta"** Chromium extension blocks direct navigation to `http://127.0.0.1:...` and `http://localhost:...` with `invalid_request`, while allowing navigation to `http://musebridge.local:18790`. Mapping `musebridge.local` to `127.0.0.1` in your Windows `hosts` file keeps all traffic strictly on loopback without any tunnel or VPN.

> Note: On startup, the daemon checks whether `musebridge.local` resolves to `127.0.0.1`. If not, it logs a warning and shows a banner in the Admin Control Panel (`http://127.0.0.1:18791`).

### Option 2A (Automatic): Run `setup-hosts.ps1` as Administrator
Open **PowerShell as Administrator** in the repository folder and run:
```powershell
.\setup-hosts.ps1
```
- Checks Administrator privileges, checks whether `127.0.0.1 musebridge.local` already exists before appending (idempotent), and runs `ipconfig /flushdns`.
- To remove the entry cleanly later: `.\setup-hosts.ps1 -Remove`.

### Option 2B (Manual): Edit `hosts` in Notepad as Administrator
1. Open the Start Menu, type **Notepad**, right-click **Notepad**, and select **Run as administrator**.
2. Click **File → Open**, switch filter to `All Files (*.*)`, and open `C:\Windows\System32\drivers\etc\hosts`.
3. Append:
   ```text
   127.0.0.1    musebridge.local
   ```
4. Save (**Ctrl+S**) and optionally run `ipconfig /flushdns`.

Then navigate Muse's browser tab group to `http://musebridge.local:18790`, sign in with the credentials from `%USERPROFILE%\.muse-harness\initial-credentials.txt`, and give Muse [CONNECTOR-BRIEF.md](./CONNECTOR-BRIEF.md).

---

## Smoke Tests

### Smoke Test 1 — Tier 1 Muse Worker + Tier 2 Manual Escalation ($0 Cost)
1. Confirm `execution_mode` is `MANUAL_HANDOFF` at `http://127.0.0.1:18791`.
2. Add a Git repository root in the Admin Panel, uncheck **Safe Read-Only Mode**, and click **Save Policy & Roots**.
3. Call `POST /api/direct/list`, `POST /api/direct/search`, and `POST /api/direct/search_replace` from Muse (or `agent.html`), and approve the unified diff in the Admin Approval Queue (`Strict` mode).
4. Submit a Tier 2 escalation (`POST /api/tasks/escalate` or **Escalate Tier 1 Blocker to Tier 2**), copy `ORCHESTRATOR_BRIEF.md` from the Admin **Tier 2 Escalation / Manual Handoff Inbox**, make an edit, and click **Capture Git Diff & Verify**.

### Smoke Test 2 — Optional Tier 2 DeepSeek Escalation Orchestrator (`API_WORKER`)
1. In the Admin Panel (`http://127.0.0.1:18791`), paste your DeepSeek (or OpenAI-compatible) API key under **Optional Built-in Worker API** and click **Save API Key** (or enable **Allow no-key local endpoint** for Ollama at `http://127.0.0.1:11434/v1`).
2. Confirm `execution_mode` switches to `API_WORKER` (default `deepseek-flash`, `reasoning_effort` configurable as `none`, `low`, `high`, `max`).
3. Escalate a blocker via `POST /api/tasks/escalate` with a low USD cap (e.g. `$0.10`), monitor live tokens/cost and the **Kill Active Job** switch in the Admin Panel, and verify that if Tier 2 also fails, `ESCALATED_3_STRIKE` + `.muse-harness/ESCALATION.md` are generated for Tier 3.

---

## Development Checks

```powershell
cargo check --all-targets
cargo clippy --all-targets -- -D warnings
cargo test
```
