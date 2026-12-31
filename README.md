<p align="center">
  <img src="assets/logo-github.png" alt="Muse Local Harness" width="96" />
</p>

<h1 align="center">Muse Local Harness</h1>

<p align="center">
  A local Windows companion that lets <strong>Muse AI</strong> read, edit, run commands, and manage dev servers inside folders you choose — safely, with a simple dashboard in your browser.
</p>

---

## Easiest Way to Set Up (Let Muse Guide You)

Muse AI has its own cloud computer and can read this repository directly. Open a chat on Muse's website and paste:

> Read `https://github.com/Deanx270/muse-local-harness` (especially `README.md` and `CONNECTOR-BRIEF.md`) and walk me through setting it up on my Windows PC step by step so you can work on my local files.

---

## What You Need

- **Windows 10 or 11**
- **A Muse AI account**
- **Tailscale** ([tailscale.com](https://tailscale.com)) with a **free account** — gives Muse a private HTTPS link to your PC without exposing anything to the public internet
- **Rust toolchain** ([rustup.rs](https://rustup.rs)) — *optional*, only needed if you prefer building from source instead of downloading the prebuilt `.exe`

---

## First-Time Setup

### 1. Install and start the app
Download **`muse-local-harness-setup.exe`** from the [latest GitHub Release](https://github.com/Deanx270/muse-local-harness/releases/latest) (each release includes matching `.sha256` checksums and a portable `muse-local-harness.exe` option), then run it.

- Installs **per-user** (no Administrator prompt needed) to `%LOCALAPPDATA%\Programs\Muse Local Harness`.
- Adds **Muse Local Harness** to the **Start Menu** so you can press the **Windows key** and search for it anytime.
- Offers an optional **start automatically when I sign in to Windows** checkbox (on by default) and clean uninstall via Windows **Settings → Apps**.

> Because the installer and `.exe` are unsigned, Windows SmartScreen may show *"Windows protected your PC"* — click **More info → Run anyway** (or build from source below if you prefer).

When launched, an **orange M** icon appears in your Windows System Tray (near the clock — distinct from the official blue Muse app). Double-click it anytime to open the dashboard at **`http://127.0.0.1:18791`**.

<details>
<summary>Prefer the portable <code>.exe</code> or building from source?</summary>

- **Portable:** Download `muse-local-harness.exe` from the [latest GitHub Release](https://github.com/Deanx270/muse-local-harness/releases/latest), place it in a folder you won't accidentally delete, and double-click it (note: Windows Search only indexes Start Menu shortcuts, so use the installer if you want it searchable).
- **Build from source:**
```powershell
git clone https://github.com/Deanx270/muse-local-harness.git
cd muse-local-harness
cargo build --release
Start-Process -FilePath ".\target\release\muse-local-harness.exe" -ArgumentList "--open-dashboard"
```
Stop the running app first before rebuilding, otherwise Windows blocks overwriting the `.exe`.

</details>

### 2. Turn on your private Tailscale HTTPS link
Make sure Tailscale is installed, signed in, and **MagicDNS + HTTPS** are enabled in your Tailscale admin console. Then run:
```powershell
tailscale serve --bg http://127.0.0.1:18790
tailscale serve status
```
Copy the `https://<your-pc>.<your-tailnet>.ts.net` URL shown by `tailscale serve status`.

> Muse Custom Connectors require **HTTPS on port 443** (plain `http://...:18790` returns `401`).

### 3. Add a project folder and Tailscale hostname
Open **`http://127.0.0.1:18791`**:
1. Go to **Projects → Add project**, give it a short name (for example `my-app`), and paste the folder path on your PC.
2. Go to **Settings → Advanced network & activity log**, paste your MagicDNS hostname (for example `my-pc.tail12345.ts.net`, without `https://`) into **Extra agent hostnames**, and click **Save network settings**.
3. While in **Settings**, click **Copy brief**.

### 4. Connect Muse AI
1. On Muse's website, paste the copied brief (from **Copy brief**, or [CONNECTOR-BRIEF.md](CONNECTOR-BRIEF.md)) into a chat along with your `https://...ts.net` URL.
2. Open `%USERPROFILE%\.muse-harness\initial-credentials.txt` (or `connector-credentials.txt` if upgraded) and copy the `mlh_...` **Connector Bearer Token**.
3. Enter that token **only** when Muse opens its secure credential prompt — never paste it into regular chat messages.
4. Ask Muse to call `GET /api/health` and list your project folder to confirm it works. During setup, Muse will also share your local dashboard link (**`http://127.0.0.1:18791`**) so you can easily monitor changes, approvals, and dev servers.

### Optional: Browser Fallback (`http://musebridge.local:18790`)
If you prefer not to use Tailscale, run `setup-hosts.ps1` in an **Administrator PowerShell** (`.\setup-hosts.ps1 -Remove` undoes it), open `http://musebridge.local:18790`, and sign in using the username/password in `%USERPROFILE%\.muse-harness\initial-credentials.txt`.

---

## Everyday Use

- **System Tray icon:** Double-click to open the dashboard. Right-click to switch permission modes, stop running jobs/servers, or quit.
- **Dashboard (`http://127.0.0.1:18791`):**
  - **Changes:** Review diffs file by file, approve/reject pending requests, stage (`Accept`), commit, or revert tracked changes.
  - **Servers:** View running background jobs and dev servers (useful for renders, long builds, or local servers over ~45s), live logs, recent commands, and stop them cleanly.
  - **Projects:** Add/edit/remove allowed folders, check if a path moved, manage per-project progress logs, and control read-only external folders.
  - **Settings:** Choose **Muse** (blue, default) or **Rust** (orange) palette with **System / Light / Dark** theme, toggle read-only mode, edit allowed commands, adjust the stuck-loop threshold, copy the connector brief, or rotate credentials.
- **Permission modes:**
  - **Review** (`strict`, default): asks before every edit, upload, and command.
  - **Auto** (`cautious_auto_approve`): auto-approves edits and allowlisted commands.
  - **Turbo** (`turbo`): auto-approves non-destructive actions inside project folders; destructive Git commands (`push --force`, `reset --hard`, `clean -f`) still ask first.
- **Progress log & stuck-loop checks:**
  - On your first task in a project, Muse asks **in chat** whether you want it to maintain a markdown progress file (default `PROGRESS.md`) and saves your choice.
  - If the same command fails or the same file gets patched repeatedly without passing (default `3`), Muse asks **in chat** whether to keep trying or create a `HANDOFF.md` snapshot.

### Using Alongside the Muse for Windows App
If you also use the official Muse for Windows app: let it handle large external files/images, GUI apps, screenshots, clipboard, and notifications; let Local Harness handle script edits (`.js`, `.bat`, `.ps1`), repo-wide code search, Git/tests, managed dev servers, and diff review.

---

## Safety & Privacy

- **Loopback admin:** `http://127.0.0.1:18791` is only reachable on your PC.
- **No delete tool:** There is no delete endpoint on either surface.
- **Folder sandbox:** Muse can only edit inside projects you add under **Projects**. External folders are strictly read-only, and `%USERPROFILE%\.muse-harness` is always blocked.
- **No extra API keys:** Built purely for Muse AI — credentials are hashed (Argon2id / SHA-256) and never echoed back over HTTP.
- **Clean shutdown:** Commands and dev servers run inside Windows Job Objects so stopping or quitting terminates child processes cleanly.

---

## Troubleshooting

- **Muse says the harness isn't running / unreachable (`502` or connection error):** Press the **Windows key**, type **`Muse Local Harness`**, and click it (wait for the orange **M** icon in the System Tray). If it's already running, check that **Tailscale** is open and signed in.
- **Muse gets `401 Unauthorized`:** Check that you're using the `https://...ts.net` URL from `tailscale serve status` (not `http://...:18790`) and re-enter the `mlh_...` token in Muse's secure credential prompt.
- **Muse gets `403 Forbidden`:** Make sure your exact MagicDNS hostname is listed in **Settings → Advanced network & activity log → Extra agent hostnames**, or verify the folder is writable (not in Safe Read-Only mode).
- **Dashboard says `Path not found`:** Open **Projects → Edit** and update the folder path if you moved the repository.
- **Logs:** Check `%USERPROFILE%\.muse-harness\daemon.log` or run `.\target\release\muse-local-harness.exe --no-tray` in a terminal to watch logs live.

---

## Development

```powershell
cargo clippy --all-targets -- -D warnings; if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
cargo test; if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
cargo build --release
```

## License

[MIT](LICENSE)
