# Family Pi Guard — Home

Parental internet controls for a Raspberry Pi home access point. Kids join a
dedicated SSID, log in through a captive portal with their own account and
bedtime window, and their traffic is filtered, accounted, and time‑limited by
the Pi. Parents manage accounts, limits, and kicks from the Family Pi Guard
portal; live monitoring lives in the Pi Overview dashboard.

## Architecture

```
 Kids devices
     │  Wi-Fi (SSID e.g. "Family Pi Guard", wlan0 192.168.50.0/24)
     ▼
 ┌──────────────────────────────────────────────────────────────┐
 │ Raspberry Pi (Pi)                                    │
 │                                                              │
 │  hostapd (AP) ── dnsmasq (DHCP/DNS fwd) ── kids-net (wlan0)  │
 │  nodogsplash captive portal (:2050)                          │
 │    └─ kids-binauth.py … per-kid wake/bedtime windows,        │
 │       per-MAC session caps, /var/log/kids-portal.log         │
 │  nftables: inet filter/nat (AP firewall + NAT)               │
 │           + family_guard (dynamic MAC block/redirect)       │
 │  AdGuard Home (DNS :53, UI :80) — filtering, client blocks,  │
 │           query log (90-day retention by default)            │
 │  Family Pi Guard (Rust/Axum + Angular, :8088)                  │
 │    ├─ portal login validated against AdGuard (12h cookie)    │
 │    ├─ kid profiles + daily/quiet time limits (ledger tick)   │
 │    ├─ kick/allow-back/extend (AdGuard + nft layers)          │
 │    ├─ per-kid exhaustive query-log statistics                │
 │    └─ block/welcome page server (:8089)                      │
 │  Pi Overview (Python, :8060)                         │
 │    ├─ AdGuard overview (stats/clients/querylog sample)       │
 │    └─ "Live" tab — kid sessions proxied server-side          │
 │       from Family Pi Guard (sessions + limit status)           │
 └──────────────────────────────────────────────────────────────┘
     │ eth0 (main LAN, e.g. 192.168.0.0/24)
     ▼
 Router → Internet
```

## Components

| Component | Where | Purpose |
|---|---|---|
| Family Pi Guard backend | `backend/` (Rust/Axum) | Portal API, auth, sessions, usage ledger, time‑limit enforcement loop, nft/AdGuard kill layers, block page server |
| Family Pi Guard frontend | `frontend/` (Angular 20 + Tailwind) | Management UI: login, kid cards, time limits, kick/add/remove, per‑kid stats sheet |
| Pi Overview | `overview/` (Python + static HTML) | AdGuard overview dashboard; **Live** tab shows kid Active/Recent sessions via server‑side proxy to Family Pi Guard |
| Captive portal auth | `deploy/kids-binauth.py` + `overview/splash.html` | Nodogsplash BinAuth: per‑kid credentials, wake/bedtime windows, session caps; splash redirects to the welcome/check page after login |
| AP firewall baseline | `deploy/pi-config/nftables.conf` | inet filter/nat tables for the AP (input accepts, forwarding, masquerade, DNS DNAT) — the dynamic `family_guard` table is created by the backend |
| Deployment | `deploy/deploy.sh` / `deploy.ps1`, `prompt-credentials.ps1` | Build + install to the Pi; local credential prompting (passwords never enter git/chat) |
| Prebuilt backend | `bin/family-pi-guard-linux-arm64` | ARM64 release binary (SHA256 in Build page) — rebuild from source preferred |

## Enforcement layers (how a kid gets cut off)

1. **Captive portal** — no login (or outside the kid's wake→bedtime window) ⇒
   no forwarded traffic at all; only DHCP/DNS/portal HTTP pass.
2. **nft MAC guard** (`inet family_guard`) — manual kick or a spent
   time limit adds the device MAC(s) to `blocked_macs`: HTTP is redirected
   to the local “Internet closed” page, DHCP/DNS still pass, everything else
   drops. Blocks are *intent* stored in the ledger, reconciled every 30s, so
   kicking while the kid is offline still applies when they next connect.
3. **AdGuard client block** — applied when no MAC is known (IP-identified
   persistent clients), cleared when the MAC layer takes over so the block
   page can resolve/load.

## Pages in this wiki

- [[Prerequisites-and-Setup]] — Pi/AP prerequisites, portal accounts, first-time setup order
- [[Build]] — toolchain, local dev, production builds, deployment flow
- [[Configuration]] — every env var, `kids.json` (both files), ledger, nft/sysctl persistence
- [[Operations-and-Troubleshooting]] — daily use, kick/extend semantics, block-page behaviour, symptom→cause→fix table
