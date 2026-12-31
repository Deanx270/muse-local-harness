<p align="center">
  <img src="assets/logo-muse-dark.png" alt="Muse Local Harness" width="112" />
</p>

<h1 align="center">Muse Local Harness</h1>

<p align="center">
  A security-hardened Windows local harness for <strong>Muse AI</strong> — running quietly in the System Tray with a clean loopback web dashboard.
</p>

---

## What It Does
Gives **Muse AI** safe, sandboxed access to whitelisted local project repositories without public tunnels, API keys, or terminal clutter:
- **Direct Code Tools:** list, regex search, line-range read, CRLF-preserving `search_replace` / `replace_lines`, atomic `write_file` (`.js`, `.bat`, `.ps1`, etc.), and base64 binary `upload` — **no delete tool or endpoint** exists anywhere.
- **Commands & Managed Dev Servers:** Windows Job Objects (`JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE`) guarantee clean process-tree shutdown and 500-line stdout/stderr tails.
- **Permission Modes:** `Request Review` (`strict`), `Auto` (`cautious_auto_approve`), and `Turbo` (`turbo`) — switchable from the top bar or System Tray icon. Destructive Git commands (`push --force`, `reset --hard`, `clean -f`) always require explicit approval.
- **4-Tab Admin Control Panel (`http://127.0.0.1:18791`):**
  - **Changes:** conditional approval tray, stuck-loop prompt, master-detail diff viewer with auto-collapsed `Accepted (staged)` rows, and `Commit staged`.
  - **Servers:** live managed dev servers with inline log tails + recent command table.
  - **Projects:** structured root rows (with live path-exists status), per-project progress markdown preference (`Ask on setup` / `PROGRESS.md` / `Off`), and read-only external reference folders.
  - **Settings:** **Muse** (default cobalt blue) and **Rust** (optional orange) palettes following your **System** light/dark theme, safety toggles, allowlist chips, stuck threshold, connector URL & brief copy, credential rotation, and collapsible network/audit log.
- **Human-in-the-Loop Stuck Check:** After `stuck_threshold` (default `3`) repeated failures or repeated patches to the same file without passing verification, Muse asks whether to **continue trying** or generate a **`HANDOFF.md`** snapshot.
- **Zero Extra API Keys:** Built solely for Muse AI (no DeepSeek/OpenAI worker client, no `reqwest`, no USD cost meters).

## Hybrid Workflow with Muse for Windows App
| Task | Best Tool |
|---|---|
| External files/images (up to 50 MB / 2 GiB), GUI apps, Roblox Studio screenshots, clipboard, notifications | **Muse for Windows App** |
| `.js`/`.bat`/`.ps1` edits & creation, repo-wide regex grep, Git & tests, dev servers + logs, diff review | **Local Harness** |

*Never launch Git Bash or terminal windows via `computer.control`.*

## Quick Start (Windows)
1. **Build or launch:**
   ```powershell
   cargo build --release
   Start-Process -FilePath ".\target\release\muse-local-harness.exe"
   ```
   Use `--no-tray` to run in the foreground with console logs. Double-click the System Tray icon anytime to open `http://127.0.0.1:18791`.
2. **Expose privately via Tailscale HTTPS (required for Muse Custom Connectors):**
   ```powershell
   tailscale serve --bg http://127.0.0.1:18790
   ```
   Set `extra_agent_hosts` in Settings (e.g. `your-machine.your-tailnet.ts.net`). Plain HTTP `:18790` will return `401` on Custom Connectors because Bearer tokens require HTTPS on port `443`.
3. **Connect Muse:** Copy the brief from **Settings → Copy brief** (or [CONNECTOR-BRIEF.md](CONNECTOR-BRIEF.md)) into a Muse chat and enter your Connector Bearer Token from `%USERPROFILE%\.muse-harness\connector-credentials.txt` (or `initial-credentials.txt`) through Muse's secure credential prompt — never paste tokens into chat.
4. **Browser fallback (optional):** Run `setup-hosts.ps1` as Administrator to map `127.0.0.1 musebridge.local` (`-Remove` reverts) and open `http://musebridge.local:18790`.

## Security Invariants
- Admin (`127.0.0.1:18791`) is strictly loopback-only and rejects foreign `Host` headers.
- Agent (`18790`) binds only to loopback plus an optional private/Tailscale CGNAT address (never `0.0.0.0`).
- External reference folders are strictly read-only (list/read/download/copy into project root only); `%USERPROFILE%\.muse-harness` and Windows device paths are always hard-blocked.
- Plain-HTTP `HttpOnly; SameSite=Lax` session cookies on `musebridge.local`; constant-time SHA-256 verification for Connector Bearer tokens; Argon2id password hashes; redacted JSONL `audit.log`.
- No delete endpoint anywhere on either surface.

## Verify
```powershell
cargo clippy --all-targets -- -D warnings; if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
cargo test; if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
cargo build --release
```

## Notes
- Previous multi-tier/DeepSeek worker code remains accessible in Git history (commit `b648a80`). `blackboard` and `graphify` are excluded from the active build.
- Running `muse-local-harness.exe` should be stopped before running `cargo build --release` to avoid Windows file locks (`os error 5`).
