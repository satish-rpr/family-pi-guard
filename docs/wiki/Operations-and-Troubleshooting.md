# Operations and Troubleshooting

## Daily flow (kid device)

1. Join the Family Pi Guard SSID → DHCP lease (gateway/DNS `192.168.50.1`).
2. First HTTP request (or OS connectivity probe) is redirected to the
   captive portal splash (`:2050`).
3. Log in with the **portal** Login ID (lowercase, case‑sensitive) +
   portal password. The binauth script checks credentials, then the
   wake→bedtime window, then grants a session (≤`max_session_min`,
   capped at bedtime).
4. Browser is redirected to the **welcome page** (`:8089/welcome`), which
   runs a live internet check from the device and reports:
   - *“You're connected!”* — internet works, or
   - *“Signed in, but internet is still blocked”* — portal auth passed but
     a Family Pi Guard time limit/quiet block is active; ask a parent to extend.
5. Sessions idle out after `AuthIdleTimeout` (120m); pre‑auth tokens expire
   after `PreAuthIdleTimeout` (30m) — stale bookmarks show
   “Token is invalid” in the nodogsplash journal and a fresh splash.

## Parent operations (Family Pi Guard, AdGuard login required)

- **Add kid** — name + device identifiers (Family Pi Guard IPs look like
  `192.168.50.x`; MAC/hostname/AdGuard client name also work) + colour.
  Persisted to `kids.json` on the Pi.
- **Kick off internet** — two layers, either is enough to report success:
  nft MAC block on wlan0 (HTTP → block page, rest dropped, DHCP/DNS pass)
  and the AdGuard client `blocked` flag (verified by re‑fetch; AdGuard
  v1.0.3 has no such field on clients, so this layer may report
  “not applied” while the MAC layer still blocks — the message says which).
  If the device is offline, the *intent* is saved and applied within one
  tick of it connecting. Manual kicks are **never auto‑lifted**.
- **Allow back / Extend time** — grants a custom‑minutes override
  (default 30). If the account was blocked, a resume‑block is scheduled
  for the extension expiry and re‑applied automatically. Allowing back
  with no active block just sets the override window.
- **Time limits** — daily active‑seconds budget (resets local midnight)
  plus quiet hours (wraps midnight). Blocked time does not count against
  the budget. Limit blocks auto‑lift at window end/midnight; manual
  kicks persist until Allow back.
- **Stats sheet** (per kid) — 24h/7d/30d/90d selectable; totals, blocked %,
  top domains, top blocked, by‑status (AdGuard reasons), by‑device,
  activity chart, latest 100 visits. Fetches are paged in parallel and
  cached 5 minutes; the sheet flags when a scan hit the entry cap
  (`QUERYLOG_STATS_MAX`) as *truncated*.

## Pi Overview “Live” tab

Shows the same Active/Recent sessions (all devices, incl. Shared laptop
attribution) by proxying the Family Pi Guard backend server‑side. The Overview
backend logs into Family Pi Guard with the AdGuard credentials from your Overview
session (cached per session) — if the tab says unavailable, check the
Family Pi Guard service is up (`curl :8088/api/health` needs no login).

## Troubleshooting

| Symptom | Likely cause | Check / fix |
|---|---|---|
| Associated, portal login **form clears with no message** | Binauth denied (bedtime window or bad credentials) — denials don't set `$error_msg` | `tail /var/log/kids-portal.log` — `outside-window` vs `bad-credentials` (username is case‑sensitive). Wait for wake time, fix bedtime, or parent override: `sudo ndsctl auth <ip>` on the Pi |
| Authenticated but **no internet**, tray shows globe | Forwarding off, guard block active, or welcome check failing post‑auth | `cat /proc/sys/net/ipv4/ip_forward` expect 1 (persist via `/etc/sysctl.d/99-family-pi-guard-forward.conf`); `sudo nft list set inet family_guard blocked_macs`; Family Pi Guard card badges (quiet/limit/manual) |
| Welcome/block page **doesn't load** from Family Pi Guard Wi‑Fi | Port 8089 dropped by an input chain | Both layers must accept: `inet filter` input (in `/etc/nftables.conf`) **and** legacy `ip filter` INPUT (backend self‑heals ≤30s). Verify: `sudo nft list table inet filter`, `sudo nft list chain ip filter INPUT`. Type the URL with explicit `http://` |
| Kick shows an error / no effect | AdGuard layer rejected (check message) and/or MAC unresolved at kick time | `journalctl -u family-pi-guard` for `time limit:` lines; MAC resolves from leaks/ARP/`ip neigh` once the device is online — intent persists and applies on join. AdGuard v1.0.3 note: update is **POST** `{name,data}` and clients report no `blocked` field — nft layer is primary |
| Usage **exceeds the daily limit** on the card | Enforcement was failing (see kick errors) while counting continued | Confirm blocks now apply (journal without `failed` retries); counters freeze while blocked. Midnight rollover resets `seconds` |
| “Token is invalid” in nodogsplash journal | Stale bookmarked splash URL / portal restart cleared sessions | Re-trigger via `http://neverssl.com/`; completes in <30 min (pre‑auth timeout) |
| Hostname shows “Other device” | No AdGuard client name, no lease/reverse hit for that IP | Py check `getent hosts <ip>` on the Pi; main‑LAN (`192.168.0.x`) names come from reverse DNS only — Family Pi Guard (`192.168.50.x`) names come from dnsmasq leases |
| Service crash‑looping `217/USER` | Unit file contains literal `User=__APP_USER__` | Substitute the real user when installing the unit by hand (`deploy.sh` does this), `systemctl daemon-reload` |
| Guard stops working after nodogsplash restart | Its iptables init recreates ip‑filter chains (8089 accept lost) | Backend re‑ensures within one tick (30s); verify `sudo nft list chain ip filter INPUT` contains dport 8089 |
| sudo/nft silently does nothing in backend | `NoNewPrivileges=true` in the unit (breaks sudo) or missing NOPASSWD entry | `sudo -l` for the service user; remove `NoNewPrivileges` from the unit |
| Stats sheet slow on 90d | Large window × household volume | Parallel paging + 5m cache help; watch the *truncated* note — narrow the range or raise `QUERYLOG_STATS_MAX` |
| SpyKids SSID not visible at all | Broadcom firmware hang: `wlan0` DOWN/no IP while hostapd still shows active (kernel: `brcmf... bus is down`) | Auto-healed by `family-pi-guard-ap-watchdog.timer` (checks every 60s, restarts kids-net + hostapd); manual: `sudo systemctl restart kids-net hostapd` |

## Logs cheat‑sheet (Pi)

```bash
journalctl -u family-pi-guard -f            # portal backend + enforcement ticks
journalctl --user -u adguard-dash -f      # Overview (user service)
journalctl -u nodogsplash -f              # portal authn (token errors here)
journalctl -u hostapd -u kids-dnsmasq -f  # association/DHCP flapping
tail -f /var/log/kids-portal.log          # ALLOW/DENY per portal attempt (reasons!)
sudo tail -f /home/satish/adguardhome/AdGuardHome/data/querylog.json   # raw DNS log (root-only)
```
