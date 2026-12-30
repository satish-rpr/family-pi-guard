# Family Pi Guard

Parental internet controls for a Raspberry Pi home AP: captive‑portal login
with per‑kid bedtime windows, AdGuard‑based DNS filtering and per‑kid session
accounting, daily time limits + quiet hours enforced at the Wi‑Fi layer
(nft MAC blocking with a kid‑friendly block page), and live/stats dashboards.

This repository contains the **Family Pi Guard** portal (Rust/Axum backend +
Angular 20/Tailwind frontend in `backend/` + `frontend/`), the **Pi
Overview** dashboard integration (`overview/`, including the
captive‑portal splash page), the portal auth script (`deploy/kids-binauth.py`),
deployment scripts (`deploy/`), Pi network config references
(`deploy/pi-config/`), and a prebuilt ARM64 backend binary
(`bin/family-pi-guard-linux-arm64`).

> Build & setup documentation lives in the [Wiki](https://github.com/satish-rpr/family-pi-guard/wiki)
> (page sources in [`docs/wiki/`](docs/wiki/) in this repo).

## Family Pi Guard portal

A replacement for the old primitive Python admin page (`http://192.168.0.221:8088`):
a **Rust (Axum) backend** that reads **AdGuard Home** (`http://192.168.0.221/`) and an
**Angular 20 + Tailwind CSS** dashboard with the two things the old page blurred together
now kept strictly separate:

| Section | Meaning (enforced by the Rust backend, not the browser) |
|---|---|
| **Active sessions** | A device whose **last DNS query was ≤ 5 minutes ago** (`ACTIVE_WINDOW_MINUTES`). Shown with a live pulse, “last seen Xs ago”, current/latest domains and session stats. |
| **Recent sessions** | Sessions that **ended earlier** but fall inside the recent window (default **24h**, switchable to 3d/7d in the UI). Shown as a history list — never mixed into Active. |
| *Session* | One continuous period of activity from one device. It breaks after **10 quiet minutes** (`SESSION_GAP_MINUTES`) and a new session starts at the next query. |

Kid profiles: **Kid One** (pink) and **Kid Two** (blue), matched to devices by the
identifiers in `config/kids.json` (AdGuard client name, device IP, or MAC).

```
family-pi-guard/
├── backend/                 Rust Axum service (port 8088)
│   ├── Cargo.toml
│   └── src/
│       ├── main.rs          routes, state, static-file serving
│       ├── config.rs        env config + kid profiles (config/kids.json)
│       ├── adguard.rs       AdGuard Home REST client (/control/querylog, /control/clients)
│       ├── sessions.rs      sessionization + ACTIVE/RECENT split  (unit-tested)
│       ├── demo.rs          labelled sample data when AdGuard creds are missing
│       └── models.rs
├── frontend/                Angular 20 standalone + signals + Tailwind v4
│   └── src/app/
│       ├── app.ts / app.html / app.css   dashboard (profile cards, Active, Recent, filters)
│       ├── sessions.service.ts           /api client (10s polling)
│       └── models.ts
├── config/kids.json         ### EDIT: Kid One/Kid Two device identifiers (IPs/names)
├── .env.example             copy to .env and put real AdGuard credentials there
├── deploy/
│   ├── deploy.sh            build + deploy to 192.168.0.221 over SSH (recommended, from Linux/WSL)
│   ├── deploy.ps1           Windows variant
│   └── family-pi-guard.service  systemd unit (port 8088)
└── start.ps1                one-shot local run (build frontend + backend, serve on :8088)
```

---

## 1. Run it locally right now (demo data)

No credentials needed — with no `.env` the backend serves clearly-labelled **demo**
sessions (Kid One active, Kid Two recent, …) so you can see the layout immediately:

```powershell
cd C:\path\to\family-pi-guard
.\start.ps1            # builds Angular + Rust, serves everything on http://localhost:8088
```

Or manually:

```powershell
cd frontend; npm install; npm run build; cd ..
cd backend;  cargo build;  cd ..
.\backend\target\debug\family-pi-guard.exe     # run from the project root!
```

> Always start the binary from the project root (or set `FRONTEND_DIR`), so it finds
> `frontend/dist/frontend/browser` and `config/kids.json`. Start it and open
> <http://localhost:8088>.

### Dev mode (hot reload)

```powershell
# Terminal 1 — Rust backend on :8088
cd C:\path\to\family-pi-guard\backend; cargo run
# Terminal 2 — Angular dev server on :4200 (proxies /api to :8088)
cd C:\path\to\family-pi-guard\frontend; npm start
# open http://localhost:4200
```

---

## 2. Go live against the real AdGuard Home

1. **Enter your AdGuard credentials locally — never in chat.**
   Double-click **`prompt-credentials.cmd`** (or run
   `powershell -ExecutionPolicy Bypass -File .\prompt-credentials.ps1`).
   It prompts for the AdGuard password with hidden input on this PC,
   writes `.env` (gitignored, ACL-restricted to your account), refreshes
   `config/kids.json`, and validates against
   `http://192.168.0.221/control/status` without printing the password.
   Afterwards just say “credentials saved” — never paste the password
   into any chat/AI tool. Restart the backend (`.\start.ps1`).
   The amber “Demo data” badge disappears and `GET /api/health` shows
   `"source":"adguard"`.

   Manual alternative: `cp .env.example .env`, then set
   `ADGUARD_USERNAME` / `ADGUARD_PASSWORD` (login for
   <http://192.168.0.221/>, `FORCE_DEMO=false`) yourself in that file.

2. **Devices are mapped in `config/kids.json`** (already filled, and
   refreshed by the prompt script):
   ```json
   {
     "profiles": [
       { "id": "kid-one", "name": "Kid One", "color": "#ec4899",
         "identifiers": ["192.168.0.11", "KidOneTablet", "kid-one"] },
       { "id": "kid-two", "name": "Kid Two", "color": "#3b82f6",
         "identifiers": ["192.168.0.22", "kid-two"] },
       { "id": "shared-laptop", "name": "Shared laptop", "color": "#64748b",
         "identifiers": ["SharedLaptop"] }
     ]
   }
   ```
   Matching is **two-pass: exact IP/MAC first, hostname second.**
   Kid One is `192.168.0.11` / `KidOneTablet` on Family Pi Guard. Kid Two is the
   Family Pi Guard lease `192.168.0.22` of the shared laptop `SharedLaptop`.

   **Shared-laptop rule:** the same physical laptop is also used by a
   parent on a different SSID (the one the kids are blocked from). There
   it has a different IP, so hostname `SharedLaptop` alone maps to the
   separate **Shared laptop** profile — parent sessions can never be
   misattributed to Kid Two, whose `192.168.0.22` IP match wins first.
   (If that other SSID doesn't route DNS through AdGuard at
   192.168.0.221, its queries simply never appear here — also fine.)
   Devices matching nothing appear as “Other device”.

3. (Optional) Tune `ACTIVE_WINDOW_MINUTES` (default **5**), `SESSION_GAP_MINUTES`
   (default **10**) and `RECENT_WINDOW_HOURS` (default **24**) in `.env`.

---

## 3. API (all JSON, served by Rust on :8088)

| Endpoint | Returns |
|---|---|
| `GET /api/health` | backend/AdGuard reachability, demo vs live, version, SSID |
| `GET /api/sessions?hours=24` | `{ active: [...], recent: [...] }` — the separated split |
| `GET /api/sessions/active` | **only** sessions with a query in the last 5 min |
| `GET /api/sessions/recent?hours=72` | **only** ended sessions inside the window |
| `GET /api/stats/summary` | per-kid totals (queries, blocked, active/recent counts, top domains) |
| `GET /api/profiles` | kid profiles from `config/kids.json` |
| `GET /api/clients` | AdGuard clients mapped to kid profiles (incl. `blocked` kick state) |
| `POST /api/profiles` | Add a kid account `{name, identifiers[], color?}` — persisted to `kids.json` |
| `DELETE /api/profiles/{id}` | Remove an account from tracking (AdGuard client itself untouched) |
| `POST /api/profiles/{id}/block` `{blocked}` | **Kick off / allow back**: sets+verifies the matched AdGuard client's `blocked` flag (device keeps Wi-Fi association but loses DNS/internet until allowed back); allow-back grants a custom `extendMinutes` override (default 30); also applies an nft MAC block on wlan0, persisted as manual intent in the ledger and reconciled every tick so it takes effect when the device next connects; blocked HTTP is redirected to a local “Internet closed. That's it for today.” page (cartoon, port 8089 — `BLOCK_PAGE_PORT`) while DHCP/DNS still pass so the page can load |
| `GET /api/limits/status` | Per-kid usage today, remaining daily seconds, quiet-active, auto-block reason, override expiry |
| `GET /api/kids/{id}/stats?hours=N` | Exhaustive per-kid query-log stats (1–2160h): totals, top/blocked domains, by-reason, by-device, time series, latest 100 visits. Paged fetch capped by `QUERYLOG_STATS_MAX` (default 50k, `truncated` flagged), cached 60s |
| `PUT /api/limits/{id}` | Set/clear a kid's daily cap + quiet hours (validated `HH:MM`, max 1440m), persisted to `kids.json` |
| `POST /api/auth/login` · `GET /api/auth/me` · `POST /api/auth/logout` | Portal login (verified against AdGuard, HttpOnly session cookie, 12h). All other `/api/*` require it; `/api/health` stays open |
| `GET /` | the built Angular dashboard (single-binary deployment) |

AdGuard errors / missing credentials never break the page: the API falls back to
demo data with `"source":"demo"` and the UI shows a DEMO badge.

---

## 4. Deploy to 192.168.0.221 (replace the Python service on :8088)

Prerequisites on the target: SSH access, `cargo`/`rustup` (if building there),
and the old Python admin stopped so port 8088 is free
(`sudo ss -tlnp | grep 8088` → stop that service/process).

**From this Windows PC via WSL (recommended):**
```bash
wsl
cd /mnt/c/path/to/family-pi-guard
# DEPLOY_USER defaults to satish in deploy.sh (override only if needed)
./deploy/deploy.sh                                     # host defaults to 192.168.0.221
```
If the server has no `.env` yet, `deploy.sh` copies your local `.env`
(created by `prompt-credentials.ps1`) over SSH; otherwise it preserves
the server's existing `.env`. Then
`sudo systemctl restart family-pi-guard` and open <http://192.168.0.221:8088>.

**From Windows PowerShell:** `.\deploy\deploy.ps1 -User <ssh-user>` builds locally
and copies the binary + frontend over `scp` (same-OS/arch targets; prefer
`deploy.sh` for a Linux/Pi target since it builds natively there).

> ⚠️ This repo was built and verified **locally**; it has **not** been deployed to
> 192.168.0.221 yet because no SSH/AdGuard credentials were provided. Nothing on
> the Pi/router has been changed.

---

## 5. Verification already performed (local, 2026-12-28)

- `cargo test` — **25 tests pass**: blocked-domain detection, query-log parsing,
  10-min-gap session splitting, exactly-5-minutes-still-active boundary,
  active-vs-recent separation, and the shared-laptop rule (SharedLaptop at
  192.168.0.22 = Kid Two; SharedLaptop at any other IP = Shared laptop).
- `npm run build` — Angular **production build succeeds** (270 kB initial bundle).
- Backend run locally (demo data): `GET /api/sessions` returned **Active = 1**
  (Kid One @192.168.0.11, 9 queries, 1 blocked) and **Recent = 4**
  (Kid Two @192.168.0.22 ×2, Shared laptop ×1, other device ×1) with zero
  overlap; `/api/sessions/active` and `/api/sessions/recent` each return
  only their own bucket; `GET /` serves the dashboard (HTTP 200).
- Add/kick/remove integration-tested locally in isolated demo mode (temp
  config copy, real AdGuard untouched): add → profiles list, kick → simulated
  blocked response, allow-back with custom extend minutes, remove → back to the original 3 profiles;
  invalid add → 400 with a clear message; unknown id → 404. The first real
  kick verifies AdGuard actually applied `blocked=true` (re-fetch check);
  if a future AdGuard version ignores that flag the portal reports an error
  instead of pretending success.
- Time-limit enforcement integration-tested in isolated demo mode (5s tick):
  seeded quiet window (21:00–07:00) auto-blocked both kids, invalid time →
  400, a 1-minute daily cap auto-blocked at 68s used, Allow back cleared it
  and recorded the +30m override. Daily counters persist in `config/usage.json`
  and reset at local midnight; manual kicks are never auto-lifted.
- Portal login + Overview Live tab integration-tested locally (demo backend
  + Python proxy import): unauthenticated `/api/sessions` → 401
  `auth_required`, demo login → cookie → sessions/limits 200, logout →
  401 again; Overview `fetch_portal` logged in, fetched sessions+limits,
  and reused its cached cookie on the second call.
- Unmatched devices now display their hostname instead of "Other device":
  backend enriches AdGuard query entries with dnsmasq DHCP lease hostnames
  (`/var/lib/misc/dnsmasq.leases` on the Pi) + `/etc/hosts`, then cached
  reverse-resolver lookups (`getent hosts`, covering main-LAN devices), and
  the session heading falls back to that hostname (verified in demo:
  `unknown-device`; live `getent` resolves .0.x devices such as SharedLaptop,
  OnePlus-15, Pixel-6-Pro). NOTE: AdGuard v1.0.3's `/control/clients/update`
  is POST-only (PUT returns 405) — kick/time-limit code uses POST and
  verifies by re-fetching.
- Per-kid stats endpoint integration-tested in isolated demo mode:
  24h stats for Kid One returned totals/blocked%/unique domains/top domains/
  by-reason/by-device/hourly series/latest visits correctly; invalid hours
  → 400, unknown kid → 404. Enforcement note: AdGuard v1.0.3's
  `/control/clients/update` is POST-only with a `{name, data}` wrapper
  (PUT → 405, flat payload → 400 "empty name") — kick/time-limit code uses
  that shape and verifies by re-fetching.
- Live AdGuard verification (health/sessions) succeeded with real credentials (see §2):
  `curl -u <user>:<pass> http://192.168.0.221/control/status` should return 200,
  after which the same endpoints serve real sessions instead of demo ones.

## Troubleshooting

| Symptom | Fix |
|---|---|
| Amber **Demo data** badge stays on | `.env` missing/empty credentials, or AdGuard returned 401 — check `ADGUARD_USERNAME/PASSWORD`; see backend log line “AdGuard fetch failed …”. |
| Everything is “Other device” | Put the kids’ real IPs/MACs/client names in `config/kids.json` (AdGuard → Clients). |
| Parent's laptop shows as Kid Two | It should show as **Shared laptop** unless its IP is `192.168.0.22`. Check `config/kids.json`: `192.168.0.22` must be under Kid Two only, and `SharedLaptop` under Shared laptop. IP matching runs before hostname matching. |
| `address already in use :8088` | The old Python admin still runs — stop it first (see §4). |
| Page says API running but no UI | Run `npm run build` in `frontend/` once, or set `FRONTEND_DIR` to the built folder. |
| Times look off | Backend and AdGuard host clocks must agree (NTP); sessions are classified by “now − last query”. |
