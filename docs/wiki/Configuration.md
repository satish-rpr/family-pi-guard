# Configuration

## Family Pi Guard backend environment (`.env` next to the binary's working dir)

| Variable | Default | Meaning |
|---|---|---|
| `BIND_ADDR` | `0.0.0.0:8088` | Portal/API listen address |
| `ADGUARD_BASE_URL` | `http://192.168.0.221` | AdGuard Home origin (API + login verification) |
| `ADGUARD_USERNAME` / `ADGUARD_PASSWORD` | — | Server-side AdGuard credentials (backend→AdGuard API). Empty ⇒ demo mode |
| `FORCE_DEMO` | `false` | Force demo data even if credentials exist |
| `SSID` | `Family Pi Guard` | Display label only |
| `ACTIVE_WINDOW_MINUTES` | `5` | A session counts as *active* if its last query is this recent |
| `SESSION_GAP_MINUTES` | `10` | Inactivity gap that splits sessions |
| `QUERYLOG_LIMIT` | `1000` | Entries fetched per dashboard poll |
| `QUERYLOG_STATS_MAX` | `50000` | Cap for per-kid stats scans (`truncated` flag in UI when hit) |
| `RECENT_WINDOW_HOURS` | `24` | Default recent-sessions window |
| `TIMELIMIT_TICK_SECONDS` | `30` | Enforcement/accounting tick interval |
| `BLOCK_PAGE_PORT` | `8089` | “Internet closed” page port (nft redirect target); `0` disables |
| `ADMIN_TOKEN` | empty | Optional second factor for mutations (add/remove/kick/limits) via `X-Admin-Token`; portal prompts once and stores it in browser localStorage |
| `KIDS_CONFIG` | `config/kids.json` | Profiles+limits file (also searched relative to cwd/exe) |
| `FRONTEND_DIR` | auto-detect | Built Angular folder; auto-detects `frontend/dist/frontend/browser` |

Create it with `prompt-credentials.ps1` (Windows) or copy `.env.example`.
**Never commit `.env`.** The backend log line at startup states whether
credentials are set and whether demo mode is on (never the values).

## Profiles and limits — `config/kids.json`

```json
{
  "profiles": [
    {"id": "kid-one", "name": "Kid One", "color": "#ec4899",
     "identifiers": ["192.168.0.11", "192.168.50.11", "KidOneTablet", "kid-one"]},
    {"id": "shared-laptop", "name": "Shared laptop", "color": "#64748b",
     "identifiers": ["SharedLaptop"]}
  ],
  "limits": {
    "kid-one": {"dailyMinutes": 120, "quietStart": "21:00", "quietEnd": "08:00"}
  }
}
```

- **Matching (per query):** exact IP/MAC match across *all* profiles first,
  then hostname/client-name match. This is what keeps the shared family
  laptop attributed to the *other-SSID parent* session (hostname only)
  instead of the kid who uses it on Family Pi Guard (IP match wins).
- **Hostname enrichment:** AdGuard client name → Pi DHCP leases
  (`/var/lib/misc/dnsmasq.leases`) → `/etc/hosts` → cached reverse resolver
  (`getent hosts`, nsswitch mdns/dns). Unmatched devices display their
  hostname; only truly unknown devices read “Other device”.
- **`dailyMinutes`** (`null`/0/missing = no cap): active-session seconds
  budget per local day. **Quiet hours** wrap midnight (`21:00`–`08:00`).
  Missing limit entry = unlimited/no quiet block (e.g. Shared laptop).
- The file is preserved across redeploys and rewritten by portal actions
  (add/remove/limits/save) — edit it only while the service is stopped.

## Usage ledger — `config/usage.json` (generated, gitignored)

Written by the backend every tick; do not hand-edit while running.

| Field | Meaning |
|---|---|
| `date` | Local date the counters belong to (rollover at local midnight) |
| `seconds` | profileId → active seconds accumulated today (frozen while blocked) |
| `autoBlocked` | profileId → `daily`/`quiet` (blocks the backend imposed; auto-lifted) |
| `manualBlocked` | profileId → timestamp (parent kicks; never auto-lifted) |
| `resumeBlockAt` | profileId → when a timed extension expires and the block resumes |
| `overrideUntil` | profileId → allow-back extension expiry (+custom minutes) |

## Captive portal accounts — `/etc/nodogsplash/kids.json` (root-only, 600)

```json
{ "admin":  {"salt": "…", "hash": "…"},
  "users":  {"kid-one": {"salt": "…", "hash": "…",
                          "wake": "8:00", "bedtime": "21:00",
                          "max_session_min": 180}} }
```
`hash = sha256(bytes.fromhex(salt) + password.encode()).hexdigest()`,
salt is 16 random bytes hex (see Prerequisites). `wake`/`bedtime` are
`H:MM` 24h; bedtimes after midnight (`"1:00"`) wrap correctly in the
bundled `kids-binauth.py`. Usernames are **case‑sensitive** (lowercase).
Every attempt is logged to `/var/log/kids-portal.log`.

## Firewall / forwarding persistence (Pi)

| Piece | File | Notes |
|---|---|---|
| AP inet filter/nat | `/etc/nftables.conf` (ref: `deploy/pi-config/nftables.conf`) | Input accepts include **8089**; `flush ruleset` header wipes the dynamic guard table on reload (backend recreates ≤30s) |
| Dynamic guard | `inet family_guard` (backend-created) | `prerouting_redirect` (nat): blocked MACs' tcp/80 → `:8089`; `prerouting_guard` (filter −100): DHCP + DNS from blocked MACs pass, rest drops |
| Kernel forwarding | `/etc/sysctl.d/99-family-pi-guard-forward.conf` | `net.ipv4.ip_forward=1` — required or *no* forwarded traffic flows, however correct the rules look |
| Legacy ip-filter INPUT | nodogsplash-owned | Evaluated alongside inet input; backend ensures a wlan0→8089 accept there too (self-heals after nodogsplash restarts) |
| Portal config | `/etc/nodogsplash/nodogsplash.conf` (ref: `deploy/pi-config/`) | Gateway 2050, BinAuth, timeouts, firewall rule sets |

## AdGuard log retention

Raw per‑query log: `<data-dir>/data/querylog.json` (+ rotated siblings),
retained per `querylog.interval` in `AdGuardHome.yaml` (**90 days** on the
reference install). Aggregates live in `data/stats.db`. AdGuard runs as
root — inspect with `sudo` on the Pi; the portal reads it via the
authenticated API, never the files directly.
