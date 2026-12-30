# AdGuard Home dashboard for Pi

A small TelltaleDNS-overview-style dashboard for AdGuard Home, in the spirit of
the TelltaleDNS overview page: plain-number cards (queries, blocked share,
cache hits, average latency, active clients), a queries-vs-blocked chart
(stats period + last-15-minutes views), top domains / top blocked / top
clients, upstreams with average times, and recent queries.

## Run

User systemd service (no sudo; linger is enabled on this Pi):

```sh
systemctl --user enable --now adguard-dash
# open http://192.168.0.221:8060/
journalctl --user -u adguard-dash -f
systemctl --user stop adguard-dash     # stop
systemctl --user disable adguard-dash  # also disable boot start
```

Sign in with the AdGuard Home admin username/password (same as
http://192.168.0.221/). Credentials are kept only in the server process
memory for the dashboard session (12 h) — never written to disk, never
logged. The dashboard page itself is served over plain HTTP on the LAN,
like the AdGuard UI; use it only on a trusted network.

## How it works

`server.py` (Python stdlib only, no dependencies) proxies AdGuard's API:

- `GET /control/status` — version, protection state (also used to validate login)
- `GET /control/stats` — totals, hourly/daily series, top lists, per-upstream averages
- `GET /control/stats/config` — statistics retention interval (labels the period)
- `GET /control/clients` — IP/client-id → name mapping for the clients table
- `GET /control/querylog?limit=1000` — per-query `cached`, `elapsedMs`,
  `upstream`, `reason`, timestamps → cache-hit share, last-15-min buckets,
  recent queries

AdGuard's stats API has no cache-hit counter and no sub-hourly series, so
the cache card is a share of the most recent ≤1000 logged queries and the
15-minute chart is per-minute buckets of that sample — both labelled in
the UI. "Blocked" = filtering + parental + safe-browsing + safe-search
replacements. Overview responses are cached server-side for 10 s, and the
page auto-refreshes every 30 s.

Files: `server.py`, `index.html` (single page, no CDN/external requests),
`adguard-dash.service` (installed to `~/.config/systemd/user/`).
Port: `8060` (override with `ADGUARD_DASH_PORT` in the unit).
AdGuard base URL: `http://127.0.0.1` (override with `ADGUARD_BASE`).
