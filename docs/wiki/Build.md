# Build and Deployment

## Toolchain

| Tool | Used for | Tested with |
|---|---|---|
| Rust (rustup, stable) | `backend/` Axum service | rustc 1.100 (dev), Pi native release builds |
| Node.js + npm | `frontend/` Angular build | Node 24 / npm 11, Angular CLI 20 |
| Python 3 | Overview server, portal binauth | 3.13 (Pi), 3.12+ locally |
| WSL + rsync/scp | Windows → Pi deployment | Ubuntu WSL |

## Local development

```powershell
# Terminal 1 — backend (demo data until .env has AdGuard credentials)
cd backend; cargo run
# Terminal 2 — frontend dev server (proxies /api to :8088 via proxy.conf.json)
cd frontend; npm install; npm start   # http://localhost:4200
```
Without credentials the backend serves clearly-labelled **demo** data
(`source:"demo"`, amber DEMO badge) so the UI is testable offline.
Run `prompt-credentials.ps1` (repo root) on Windows to create a local
`.env` interactively — the password is typed hidden, stored only in the
gitignored `.env`, ACL-restricted, and validated against AdGuard;
it is never printed or sent anywhere else.

Production-shape local run (single binary serves API + built UI):
```powershell
cd frontend; npm run build
cd ..; backend\target\debug\family-pi-guard.exe   # from repo root; serves :8088
# or: .\start.ps1
```

## Production build (on the Pi, aarch64)

```bash
cd frontend && npm run build                 # → frontend/dist/frontend/browser
cd ../backend && cargo build --release       # → target/release/family-pi-guard
```
⚠️ **Architecture matters:** a locally built x86_64 binary will not run on
the Pi. Build natively on the Pi (what `deploy.sh` does), or cross‑compile
for `aarch64-unknown-linux-gnu`. A prebuilt Pi binary is committed at
`bin/family-pi-guard-linux-arm64` for convenience:
SHA256 `71F71E3F7A41A3118E1049B849547ED8DE597255B8EBF0017BCDC5F0D2F17A86`
(rebuild from source preferred; verify with `sha256sum`).

## Deploy Family Pi Guard to the Pi (`deploy/deploy.sh`)

From WSL on the Windows workstation:
```bash
wsl
cd /mnt/c/path/to/family-pi-guard   # checkout/worktree of this repo
./deploy/deploy.sh                    # DEPLOY_USER is hardcoded to satish; DEPLOY_HOST defaults to 192.168.0.221
```
The script, in order:
1. Reuses the prebuilt frontend bundle if present (else `npm run build`)
2. Copies your Windows SSH key into WSL and opens an SSH **ControlMaster**
   (password, if needed at all, is asked **once**; sudo is asked **once**)
3. Stages sources + frontend in `~/family-pi-guard-build/` on the Pi (home dir, no sudo)
4. Builds the Rust release **natively on the Pi** (installs rustup first if missing)
5. In one sudo session: creates `/opt/family-pi-guard`, atomic binary swap,
   frontend copy, installs `config/kids.json` + `.env` **only if absent**
   (portal-added accounts and live credentials survive redeploys),
   disables the old Python `kids-admin.service`, installs the systemd unit
   (`User=` substituted from `DEPLOY_USER`), enables + restarts
6. Health-checks `/api/health` on the Pi

`deploy/deploy.ps1` is the Windows-native variant (builds locally and
copies over scp) — only suitable for a Windows target; prefer `deploy.sh`
via WSL for the Pi so the binary is built natively there.

### Manual backend-only update (used for hotfixes)
```bash
scp backend/src/*.rs pi:~/family-pi-guard-build/backend-src/src/   # changed files
ssh pi@192.168.0.221 'export PATH="$HOME/.cargo/bin:$PATH"; cd ~/family-pi-guard-build/backend-src && cargo build --release && cp target/release/family-pi-guard /opt/family-pi-guard/family-pi-guard.new && chmod +x /opt/family-pi-guard/family-pi-guard.new && mv /opt/family-pi-guard/family-pi-guard.new /opt/family-pi-guard/family-pi-guard && sudo systemctl restart family-pi-guard'
```

## Deploy Pi Overview changes
```bash
scp overview/server.py overview/index.html pi:~/adguard-dash/
ssh pi@192.168.0.221 'python3 -m py_compile ~/adguard-dash/server.py && systemctl --user restart adguard-dash.service'
```
It's a **user** service — no sudo needed. Backups: keep `*.bak-*` copies
next to the originals on the Pi before overwriting (e.g.
`server.py.bak-prelive`, `splash.html.bak-prewelcome`).

## Tests

```bash
cd backend && cargo test        # unit tests: sessionization, limits, auth helpers, stats, mac parsers
cd frontend && npm run build    # strict-template Angular build
python3 -m py_compile overview/server.py deploy/kids-binauth.py
```
