# Prerequisites and Setup

## Hardware and base system

- Raspberry Pi (tested: aarch64, Debian 13 “trixie”, Pi OS)
- Two network sides:
  - **eth0** — main LAN (e.g. `192.168.0.221/24`, default route via home router)
  - **wlan0** — kids AP (e.g. SSID `Family Pi Guard`, `192.168.50.1/24`, DHCP pool `.10–.200`)

## Pre-existing AP stack (site infrastructure, Dec 2025 baseline)

This repository builds on an already-working AP stack; it does not install
hostapd/dnsmasq/AdGuard from scratch. Expected services on the Pi:

| Service | Role |
|---|---|
| `hostapd.service` | Wi‑Fi AP on wlan0 (config `/etc/hostapd/hostapd.conf`) |
| `kids-dnsmasq.service` | DHCP for the AP subnet (leases in `/var/lib/misc/dnsmasq.leases`) |
| `kids-net.service` | One-shot: sets wlan0 MAC/IP (` ExecStart` ip link/addr cmds) |
| `nodogsplash.service` | Captive portal on gateway `:2050`, BinAuth hook (below) |
| `adguardhome.service` | DNS filtering + query log (runs as root; data dir is root-only) |
| `nftables.service` | Loads `/etc/nftables.conf` at boot |

Reference copies of the live firewall/portal configs are in
`deploy/pi-config/`:
- `nftables.conf` — inet filter (input incl. 8089 accept, forward) + inet nat (DNS DNAT, masquerade)
- `nodogsplash.conf` — gateway, timeouts, BinAuth path, firewall rule sets

> **Never run `nft flush ruleset` casually:** `/etc/nftables.conf` starts with
> it, which wipes the dynamic `family_guard` table. The backend recreates
> it within one tick (≤30s), and recreates the legacy ip‑filter INPUT 8089
> accept the same way, but expect a brief enforcement gap.

## Kernel forwarding (required)

```bash
sudo tee /etc/sysctl.d/99-family-pi-guard-forward.conf <<< 'net.ipv4.ip_forward=1'
sudo sysctl -w net.ipv4.ip_forward=1
cat /proc/sys/net/ipv4/ip_forward   # expect 1
```
Without this, authenticated kids associate and get DNS, but *no* forwarded
traffic reaches the internet (the classic “connected, no internet” after a
reboot — nothing in the AP setup scripts enables it, hence the sysctl file).

## Sudoers for the backend user

The Family Pi Guard backend runs as an unprivileged user (example: `satish`) and
needs **passwordless** sudo for exactly the nft/systemctl/cp family it uses
for the MAC guard and service management. Install with `sudo visudo`, e.g.:

```
satish ALL=(root) NOPASSWD: /usr/sbin/nft, /usr/bin/systemctl, /usr/bin/cp, /usr/bin/install, /usr/bin/chmod, /usr/bin/tee
```
Verify with `sudo -l` (lists allowed commands without prompting).
⚠️ The systemd unit must **not** set `NoNewPrivileges=true` — it silently
breaks sudo inside the service and disables MAC blocking with no error.

## Captive portal accounts (`/etc/nodogsplash/kids.json`)

Portal usernames are **case‑sensitive** and separate from AdGuard accounts.
Create the file (root-only, `chmod 600`) with salted SHA‑256 hashes
(`sha256(salt_bytes + password)` — must match `kids-binauth.py`):

```bash
sudo python3 - <<'EOF'
import hashlib, json, secrets

def rec(password, wake, bedtime, max_session_min=180):
    salt = secrets.token_hex(16)
    h = hashlib.sha256(bytes.fromhex(salt) + password.encode()).hexdigest()
    return {"salt": salt, "hash": h, "wake": wake, "bedtime": bedtime,
            "max_session_min": max_session_min}

cfg = {
  "admin": rec("<parent-portal-password>", "0:00", "24:00"),
  "users": {
    "kid1": rec("<kid1-portal-password>", "8:00", "21:00"),
    "kid2": rec("<kid2-portal-password>", "8:00", "21:00"),
  },
}
with open("/etc/nodogsplash/kids.json", "w") as f:
    json.dump(cfg, f, indent=2)
print("written (hashes not shown)")
EOF
sudo chmod 600 /etc/nodogsplash/kids.json
```

Install the auth script and splash page:
```bash
sudo cp deploy/kids-binauth.py /usr/local/bin/kids-binauth.py
sudo chmod +x /usr/local/bin/kids-binauth.py
sudo cp overview/splash.html /etc/nodogsplash/htdocs/splash.html   # backup the original first
sudo cp deploy/pi-config/nodogsplash.conf /etc/nodogsplash/nodogsplash.conf   # adjust GatewayName/Address first
sudo systemctl restart nodogsplash
```
Window semantics: allowed from `wake` until `bedtime`; bedtimes after
midnight (e.g. `"1:00"`) wrap correctly in the bundled script version.
Every attempt is logged to `/var/log/kids-portal.log`
(`ALLOW/DENY … outside-window|bad-credentials`) — the first place to look
when a login “doesn't work.”

## Family Pi Guard first-time setup

Full build/deploy flow is on the [[Build]] page. Short version:

1. On the Windows/WSL workstation: `./deploy/deploy.sh` (see Build) — or run
   `prompt-credentials.ps1` first to create the local `.env` with AdGuard
   credentials (password typed locally, hidden; validated against AdGuard).
2. Edit `config/kids.json` on the Pi: profiles (identifiers: IPs/MACs/host­
names — IP matches win over hostname) and per-kid `limits`
   (daily minutes + quiet window). The deploy preserves an existing Pi
   `kids.json`/` .env`, so first deployment seeds them from this repo.
3. Sign in to the portal with the **AdGuard** username/password (portal
   login is verified against AdGuard by the backend). Set each kid's daily
   limit and quiet hours on their cards.

## Pi Overview first-time setup

```bash
mkdir -p ~/adguard-dash
cp overview/server.py overview/index.html ~/adguard-dash/
# systemd *user* service (no sudo needed): enable linger so it survives logout
loginctl enable-linger "$USER"
systemctl --user enable --now adguard-dash   # unit: ExecStart=/usr/bin/python3 %h/adguard-dash/server.py
```
Env vars: `ADGUARD_DASH_BIND`, `ADGUARD_DASH_PORT` (default 8060),
`ADGUARD_BASE` (default `http://127.0.0.1`), `FAMILY_PI_GUARD_BASE`
(default `http://127.0.0.1:8088`). Sign in there with the same AdGuard
credentials; the **Live** tab then proxies Family Pi Guard sessions server-side.

## Verification checklist

```bash
# On the Pi
sysctl net.ipv4.ip_forward                       # 1
sudo nft list table inet filter | grep 8089      # input accept present
sudo nft list table inet family_guard           # guard tables exist (backend-created)
curl -s http://127.0.0.1:8088/api/health         # Family Pi Guard backend ok (no auth needed)
curl -s http://127.0.0.1:8089/ | grep -o 'Internet closed'
# From a kid device on the AP SSID: join → portal login (lowercase id) →
# welcome page reports Connected; http://neverssl.com/ also works.
```
