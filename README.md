# Muse Local Harness (Rust v1)

A budget-first, security-hardened Windows local multi-agent harness that turns **Muse AI** (via the free *"Muse from Meta"* Chromium extension) into a local coding orchestrator—without public tunnels, paid desktop apps, or mandatory paid APIs.

---

## Architecture (Three-Tier Budget Stack)

1. **Tier 1 — Muse AI (Orchestrator, `http://musebridge.local:18790`):**
   - Plain semantic HTML UI embedded in the Rust binary (`include_str!`), optimized for browser-agent accessibility trees.
   - Supports **Direct Mode** ($0 API cost file listing, regex `search_code`, targeted `read_lines`, allowlisted command execution, and optional Graphify queries), **Task Delegation**, **Blackboard Editing**, and **Session Compaction**.
2. **Tier 2 — Flexible Local Execution (API Key Strictly Optional):**
   - **Mode A — Manual Handoff Mode (`MANUAL_HANDOFF`, default, $0 cost):** Compiles a clean, copy-ready `WORKER_BRIEF.md` and surfaces it in the Human Admin Panel with a 1-click **Copy Brief** button. Paste into any tool (Antigravity, DeepSeek Harness, ChatGPT, Gemini, or edit manually), then click **Capture Git Diff & Verify**.
   - **Mode B — Built-in API Worker (`API_WORKER`, optional):** Active only when you save an API key in the Admin Panel (or set `DEEPSEEK_API_KEY` / `WORKER_API_KEY`, or enable a local no-key endpoint like Ollama). Runs an automated OpenAI-compatible tool-calling loop with static prompt-cache prefixes, DeepSeek `thinking` / `reasoning_effort` (`off`, `low`, `high`, `max`), peak/off-peak USD cost tracking, and hard caps.
3. **Tier 3 — Frontier Escalation (`ESCALATION.md`):**
   - A deterministic **3-strike circuit breaker** freezes the task (`ESCALATED_3_STRIKE`) if the same verification command fails 3 times in a row or the same file is patched 3 times without passing verification, generating `.muse-harness/ESCALATION.md` ready to copy-paste into Gemini or ChatGPT.

---

## Security & Transport Invariants

- **Strictly Loopback (`127.0.0.1`):** Never binds to `0.0.0.0`.
- **Dual-Port Surface Isolation + `Host` Validation:**
  - **Agent Port (`127.0.0.1:18790`):** Rejects any request whose `Host` header is not `musebridge.local:18790` (blocks DNS rebinding and cross-site access).
  - **Admin Port (`127.0.0.1:18791`):** Rejects any request whose `Host` header is not `127.0.0.1:18791`. Because Muse blocks direct navigation to `127.0.0.1`, Muse cannot reach Approve/Reject buttons, API keys, or policy settings even under prompt injection.
- **Plain-HTTP Cookie Rule:** Agent Port session cookies use `HttpOnly; SameSite=Lax; Path=/` and **omit** `Secure`, because Chromium drops `Secure` cookies over plain HTTP on `musebridge.local`. The Agent UI avoids Secure-Context-only APIs (`navigator.clipboard`, `crypto.subtle`).
- **Safe-by-Default Onboarding:** Initial `config.json` sets `read_only: true`, `approval_mode: "strict"`, and `graphify.enabled: false`.
- **Path Jail, Atomic Writes & No Delete:** All file paths are canonicalized inside named `roots` (rejecting `..`, drive prefixes, UNC/device paths, and symlink escapes). All writes use temp-file + atomic rename. There is intentionally **no delete tool or endpoint**.
- **Windows Job Objects (`windows-sys`):** Every shell/verification command runs inside a Job Object with `JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE` and a hard timeout so child process trees terminate cleanly with zero orphan processes.
- **Redacted JSONL Audit Log:** Every request, login, approval, file edit, API call, and command execution is logged to `%USERPROFILE%\.muse-harness\audit.log` with secrets redacted.

---

## Windows Hosts Setup (`musebridge.local`)

### Why is `musebridge.local` required?
Empirically, the **"Muse from Meta"** Chromium extension blocks direct navigation to `http://127.0.0.1:...` and `http://localhost:...` with `invalid_request`, while allowing navigation to `http://musebridge.local:18790`. Mapping `musebridge.local` to `127.0.0.1` in your Windows `hosts` file keeps all traffic strictly on loopback without any tunnel or external exposure.

> Note: On startup, the daemon checks whether `musebridge.local` resolves to `127.0.0.1`. If not, it does not crash—it logs a warning and shows a banner in the Admin Control Panel (`http://127.0.0.1:18791`).

### Option 1 (Automatic): Run `setup-hosts.ps1` as Administrator
Open **PowerShell as Administrator** in the repository folder and run:
```powershell
.\setup-hosts.ps1
```
- The script checks for Administrator privileges, checks whether `127.0.0.1 musebridge.local` already exists before appending (idempotent—safe to re-run), and runs `ipconfig /flushdns`.
- To cleanly remove the entry later:
  ```powershell
  .\setup-hosts.ps1 -Remove
  ```

### Option 2 (Manual): Edit `hosts` in Notepad as Administrator
If you prefer not to run elevated scripts:
1. Open the Start Menu, type **Notepad**, right-click **Notepad**, and select **Run as administrator**.
2. Click **File → Open**, change the file filter from `Text Documents (*.txt)` to `All Files (*.*)`, and open:
   `C:\Windows\System32\drivers\etc\hosts`
3. Add this line at the bottom of the file:
   ```text
   127.0.0.1    musebridge.local
   ```
4. Save the file (**Ctrl+S**) and optionally run `ipconfig /flushdns` in a terminal.

---

## Build & Run

```powershell
cargo build --release
cargo run
```

On first run, the daemon creates `%USERPROFILE%\.muse-harness\`:
- `config.json` (`read_only: true`, `approval_mode: "strict"`, `graphify.enabled: false`)
- `secrets.json` (Argon2id-hashed agent password, SHA-256-hashed `connector_bearer_token`, and signing key)
- `initial-credentials.txt` (one-time generated username `muse-agent`, password for **Muse's Secure Credentials Store**, and `Connector Bearer Token` for **Custom Connector**)
- `audit.log` (JSONL audit trail)

Open the **Human Admin Control Panel** in your regular browser:
- `http://127.0.0.1:18791`

Add at least one named project root (e.g., `myproj=E:\Documents\Personal Programs\my-repo`) and, when ready to allow edits, uncheck **Safe Read-Only Mode** and click **Save Policy & Roots**.

### Connecting Muse (Choose Either Mode)
- **Zero-Setup Browser Fallback:** In Muse's browser tab group, navigate to `http://musebridge.local:18790`, sign in via **Muse's Secure Credentials Store**, and give Muse [CONNECTOR-BRIEF.md](./CONNECTOR-BRIEF.md).
- **Custom Connector + Tailscale (Direct API from Muse Cloud VM):**
  1. Find your Windows Tailscale IPv4 address:
     ```powershell
     tailscale ip -4
     ```
     (e.g., `100.64.x.y`).
  2. In the Admin Panel (`http://127.0.0.1:18791`), enter `<tailscale-ip>:18790` into **Optional Tailscale Agent Bind**, click **Save Policy & Roots**, and restart the daemon.
     - The harness binds the Agent `/api/*` listener to both `127.0.0.1:18790` and `<tailscale-ip>:18790` (never `0.0.0.0`), while the Admin Control Panel stays strictly bound to `127.0.0.1:18791`.
  3. If Windows Firewall blocks incoming Tailscale traffic on port `18790`, allow **only** the Tailscale CGNAT subnet (`100.64.0.0/10`) in an Administrator PowerShell:
     ```powershell
     New-NetFirewallRule -DisplayName "Muse Local Harness (Tailscale)" -Direction Inbound -Protocol TCP -LocalPort 18790 -RemoteAddress 100.64.0.0/10 -Action Allow
     ```
  4. Paste [CONNECTOR-BRIEF.md](./CONNECTOR-BRIEF.md) into a normal Muse chat to configure a Custom Connector pointing to `http://<tailscale-ip>:18790`, and enter the `Connector Bearer Token` from `initial-credentials.txt` (or `connector-credentials.txt` / `rotated-credentials.txt`) into Muse's secure credential prompt.

---

## Smoke Tests

### Smoke Test 1 — Zero-API-Key Mode (`MANUAL_HANDOFF`, $0 Cost)
1. Confirm no Worker API key is configured in `http://127.0.0.1:18791` (Execution Mode shows `MANUAL_HANDOFF`).
2. Add a Git repository root in the Admin Panel and disable `read_only`.
3. In Muse (`http://musebridge.local:18790`):
   - Run **Direct Mode → List Files** and **Search Code** to verify zero-cost exploration.
   - Submit a **Delegate Task** with a verification command (e.g., `echo ok` or `cargo test`).
4. In the Admin Panel (`http://127.0.0.1:18791`):
   - Approve the task launch (if in `Strict` mode).
   - In **Manual Handoff Inbox**, click **Copy Brief to Clipboard**, make a small edit in the target repo, and click **Capture Git Diff & Verify**.
5. Refresh/poll the task in Muse (`http://musebridge.local:18790`) and verify `COMPLETED`, verification output, and `git diff` appear.

### Smoke Test 2 — Optional Built-in API Worker Mode (`API_WORKER`)
1. In the Admin Panel (`http://127.0.0.1:18791`), paste your DeepSeek (or OpenAI-compatible) API key under **Optional Built-in Worker API** and click **Save API Key** (or enable **Allow no-key local endpoint** for Ollama at `http://127.0.0.1:11434/v1`).
2. Confirm Execution Mode switches to `API_WORKER` (while the key itself stays masked and never returned by any GET response).
3. Submit a scoped task from Muse (`http://musebridge.local:18790`) with a low budget cap (e.g. `$0.10`).
4. Watch real-time token/cost counters and the **Kill Active Job** switch in the Admin Panel, approve any gated file patch/command diffs (in `Strict` mode), and verify the returned summary and `git diff` in Muse.

---

## Development Checks

```powershell
cargo check --all-targets
cargo clippy --all-targets -- -D warnings
cargo test
```
