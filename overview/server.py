#!/usr/bin/env python3
"""AdGuard Home dashboard proxy for Pi.

Serves a TelltaleDNS-overview-style dashboard for AdGuardHome on :8060.
The browser never talks to AdGuard directly (no CORS headers there);
this server does, using the admin credentials typed into its login form.
Credentials live only in this process's memory (per session, 12 h) and
are never written to disk or logged.

Endpoints:
  GET  /              dashboard page (index.html next to this file)
  POST /login         JSON {username, password} -> session cookie
  POST /logout        clear session
  GET  /api/me        session check
  GET  /api/overview  normalised AdGuard data (stats + status + clients + querylog sample)
  GET  /api/kid-sessions  Family Pi Guard sessions+limits, proxied from the Rust
                          backend on :8088 (logs in there with this session's
                          AdGuard credentials, cookies cached per session)

Data sources (AdGuard Home API, Basic auth):
  GET /control/status          version / protection state
  GET /control/stats           totals, series, top lists, per-upstream avg times
  GET /control/stats/config    stats retention interval (for period labelling)
  GET /control/clients         IP -> persistent/auto client name mapping
  GET /control/querylog?limit=1000
                               cached flag, per-query elapsedMs/upstream,
                               timestamps for last-15-minutes buckets

Note on "cache hits": AdGuard's stats API has no cache counter, so cache
share is computed from the most recent <=1000 query-log entries and is
labelled as such in the UI.
"""
import base64
import json
import os
import secrets
import time
import urllib.error
import urllib.request
from datetime import datetime, timedelta, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, urlparse

HERE = Path(__file__).resolve().parent
INDEX_HTML = HERE / "index.html"
BIND = os.environ.get("ADGUARD_DASH_BIND", "0.0.0.0")
PORT = int(os.environ.get("ADGUARD_DASH_PORT", "8060"))
BASE = os.environ.get("ADGUARD_BASE", "http://127.0.0.1").rstrip("/")
SESSION_TTL = 12 * 3600
OVERVIEW_CACHE_TTL = 10
QUERYLOG_LIMIT = 1000
# Family Pi Guard (Rust) on the same Pi; its login validates against AdGuard,
# so this session's AdGuard credentials can establish a Family Pi Guard session.
FAMILY_PI_GUARD_BASE = os.environ.get("FAMILY_PI_GUARD_BASE", "http://127.0.0.1:8088").rstrip("/")
# dash token -> {"cookie": "fpg_session=...", "exp": epoch}
PORTAL_COOKIES = {}

# token -> {"user": str, "pass": str, "exp": float, "cache": (ts, bytes)}
SESSIONS = {}
# ip -> [epoch seconds of recent login attempts]
LOGIN_ATTEMPTS = {}


def parse_top(entries):
    """AdGuard top lists are [{'example.com': 123}, ...]; be defensive about shapes."""
    out = []
    for e in entries or []:
        if not isinstance(e, dict):
            continue
        name = None
        value = None
        # {"domain_or_ip": "<label>", "count": n} style
        if isinstance(e.get("domain_or_ip"), str) and any(k in e for k in ("count", "value", "hits")):
            name = e["domain_or_ip"]
            value = e.get("count", e.get("value", e.get("hits")))
        else:
            # single-key style {'<label>': n}
            for k, v in e.items():
                if k == "domain_or_ip" and isinstance(v, (int, float)):
                    continue
                if isinstance(v, (int, float)):
                    name, value = str(k), v
                    break
        if name is not None and value is not None:
            out.append({"name": name, "value": value})
    out.sort(key=lambda x: x["value"], reverse=True)
    return out


def fetch_json(path, user, password, timeout=6):
    req = urllib.request.Request(BASE + path, headers={"Accept": "application/json"})
    token = base64.b64encode(f"{user}:{password}".encode()).decode()
    req.add_header("Authorization", f"Basic {token}")
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        return json.loads(resp.read().decode("utf-8", "replace"))


def fetch_or_none(path, user, password):
    try:
        return fetch_json(path, user, password)
    except Exception:
        return None


def portal_login(user, password):
    """Log in to Family Pi Guard and return its session cookie pair."""
    data = json.dumps({"username": user, "password": password}).encode()
    req = urllib.request.Request(
        FAMILY_PI_GUARD_BASE + "/api/auth/login",
        data=data,
        headers={"Content-Type": "application/json"},
        method="POST",
    )
    with urllib.request.urlopen(req, timeout=5) as resp:
        set_cookie = resp.headers.get("Set-Cookie") or ""
    for part in set_cookie.split(";"):
        part = part.strip()
        if part.startswith("fpg_session="):
            return part
    raise RuntimeError("Family Pi Guard login did not return a session cookie")


def fetch_portal(path, dash_token, sess):
    """GET JSON from Family Pi Guard, reusing a cached login cookie per
    dashboard session (re-login once on 401). Raises on other errors."""
    for attempt in range(2):
        entry = PORTAL_COOKIES.get(dash_token)
        cookie = entry["cookie"] if entry and entry["exp"] > time.time() else None
        if not cookie:
            cookie = portal_login(sess["user"], sess["pass"])
            PORTAL_COOKIES[dash_token] = {"cookie": cookie, "exp": time.time() + 11 * 3600}
        req = urllib.request.Request(
            FAMILY_PI_GUARD_BASE + path,
            headers={"Accept": "application/json", "Cookie": cookie},
        )
        try:
            with urllib.request.urlopen(req, timeout=8) as resp:
                return json.loads(resp.read().decode("utf-8", "replace"))
        except urllib.error.HTTPError as ex:
            if ex.code == 401 and attempt == 0:
                PORTAL_COOKIES.pop(dash_token, None)
                continue
            raise
    raise RuntimeError("Family Pi Guard request failed after re-login")


def parse_time(s):
    if not s:
        return None
    try:
        txt = s.replace("Z", "+00:00")
        dt = datetime.fromisoformat(txt)
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        return dt.astimezone(timezone.utc)
    except Exception:
        return None


def client_name_map(clients_obj):
    """(ip/client-id -> display name, ip/client-id -> [tags]) from /control/clients."""
    mapping = {}
    tags_map = {}
    if not isinstance(clients_obj, dict):
        return mapping, tags_map
    for c in clients_obj.get("clients") or []:
        if not isinstance(c, dict):
            continue
        name = c.get("name") or ""
        tags = [str(t) for t in (c.get("tags") or []) if t]
        for cid in c.get("ids") or []:
            if name:
                mapping[str(cid)] = name
            if tags:
                tags_map[str(cid)] = tags
    for c in clients_obj.get("auto_clients") or []:
        if not isinstance(c, dict):
            continue
        name = c.get("name") or c.get("hostname") or c.get("host") or ""
        if not name:
            continue
        for key in ("ip", "mac", "id", "client_id"):
            if c.get(key):
                mapping.setdefault(str(c[key]), name)
    return mapping, tags_map


def build_overview(user, password):
    stats = fetch_json("/control/stats", user, password)
    status = fetch_or_none("/control/status", user, password) or {}
    stats_cfg = fetch_or_none("/control/stats/config", user, password) or {}
    clients_obj = fetch_or_none("/control/clients", user, password)
    qlog = fetch_or_none(f"/control/querylog?limit={QUERYLOG_LIMIT}", user, password) or {}
    entries = qlog.get("data") or []
    names, client_tags = client_name_map(clients_obj)

    queries_total = int(stats.get("num_dns_queries") or 0)
    blocked_filtering = int(stats.get("num_blocked_filtering") or 0)
    replaced_sb = int(stats.get("num_replaced_safebrowsing") or 0)
    replaced_parental = int(stats.get("num_replaced_parental") or 0)
    replaced_ss = int(stats.get("num_replaced_safesearch") or 0)
    blocked_total = blocked_filtering + replaced_sb + replaced_parental + replaced_ss

    def series_sum(*arrays):
        n = min((len(a) for a in arrays if a), default=0)
        if n == 0:
            return []
        return [sum(int(a[i] or 0) for a in arrays if a) for i in range(n)]

    blocked_series = series_sum(
        stats.get("blocked_filtering") or [],
        stats.get("replaced_parental") or [],
        stats.get("replaced_safebrowsing") or [],
    )

    # Cache share + last-15-min buckets + recent list, from the query-log sample.
    now = datetime.now(timezone.utc)
    bucket_start = now.replace(second=0, microsecond=0) - timedelta(minutes=14)
    buckets = {}
    for i in range(15):
        buckets[bucket_start + timedelta(minutes=i)] = {"queries": 0, "blocked": 0, "cached": 0}
    cached_n = 0
    sampled = 0
    status_counts = {"blocked": 0, "cached": 0, "forwarded": 0, "rewrite": 0}
    recent = []
    log_names = {}
    for e in entries:
        if not isinstance(e, dict):
            continue
        sampled += 1
        is_cached = bool(e.get("cached"))
        if is_cached:
            cached_n += 1
        reason = str(e.get("reason") or "")
        is_blocked = reason.startswith("Filtered")
        if is_blocked:
            status_counts["blocked"] += 1
        elif is_cached:
            status_counts["cached"] += 1
        elif reason.startswith("Rewrite"):
            status_counts["rewrite"] += 1
        else:
            status_counts["forwarded"] += 1
        q = e.get("question") or {}
        domain = ""
        if isinstance(q, dict):
            domain = q.get("name") or q.get("host") or q.get("domain") or ""
        client_ip = str(e.get("client") or "")
        cinfo = e.get("client_info") or {}
        client_name = ""
        if isinstance(cinfo, dict):
            client_name = cinfo.get("name") or ""
        if client_name and client_ip:
            log_names[client_ip] = client_name
        if len(recent) < 12:
            try:
                elapsed = float(e.get("elapsedMs") or 0)
            except Exception:
                elapsed = 0.0
            recent.append({
                "time": e.get("time") or "",
                "client": client_ip,
                "client_name": client_name or names.get(client_ip, ""),
                "domain": domain,
                "reason": reason,
                "status": e.get("status") or "",
                "cached": is_cached,
                "elapsed_ms": round(elapsed, 1),
                "upstream": e.get("upstream") or "",
            })
        dt = parse_time(e.get("time") or "")
        if dt is not None:
            minute = dt.replace(second=0, microsecond=0)
            if minute in buckets:
                buckets[minute]["queries"] += 1
                if is_blocked:
                    buckets[minute]["blocked"] += 1
                if is_cached:
                    buckets[minute]["cached"] += 1

    last15 = [
        {"minute": m.isoformat(), "queries": v["queries"], "blocked": v["blocked"], "cached": v["cached"]}
        for m, v in sorted(buckets.items())
    ]

    def with_names(top):
        for item in top:
            raw = item["name"]
            item["client_name"] = log_names.get(raw) or names.get(raw) or ""
            item["tags"] = client_tags.get(raw) or []
        return top

    top_clients = with_names(parse_top(stats.get("top_clients")))

    upstreams_by_name = {}
    for item in parse_top(stats.get("top_upstreams_responses")):
        upstreams_by_name[item["name"]] = {"name": item["name"], "responses": item["value"], "avg_ms": None}
    for item in parse_top(stats.get("top_upstreams_avg_time")):
        row = upstreams_by_name.setdefault(item["name"], {"name": item["name"], "responses": None, "avg_ms": None})
        row["avg_ms"] = round(float(item["value"]) * 1000, 1)
    upstreams = sorted(upstreams_by_name.values(), key=lambda r: (r["responses"] or 0), reverse=True)

    avg_ms = stats.get("avg_processing_time")
    avg_ms = round(float(avg_ms) * 1000, 1) if isinstance(avg_ms, (int, float)) else None

    return {
        "generated_at": now.isoformat(),
        "adguard_base": BASE,
        "version": status.get("version") or "",
        "protection_enabled": status.get("protection_enabled"),
        "running": status.get("running"),
        "stats_period": {
            "units": stats.get("time_units") or "",
            "points": len(stats.get("dns_queries") or []),
            "interval_ms": stats_cfg.get("interval"),
        },
        "totals": {
            "queries": queries_total,
            "blocked_filtering": blocked_filtering,
            "replaced_safebrowsing": replaced_sb,
            "replaced_parental": replaced_parental,
            "replaced_safesearch": replaced_ss,
            "blocked_total": blocked_total,
            "blocked_share": round(100.0 * blocked_total / queries_total, 1) if queries_total else 0.0,
            "avg_processing_ms": avg_ms,
        },
        "series": {
            "queries": [int(x or 0) for x in (stats.get("dns_queries") or [])],
            "blocked": blocked_series,
        },
        "cache_sample": {
            "sample_n": sampled,
            "cached_n": cached_n,
            "cached_share": round(100.0 * cached_n / sampled, 1) if sampled else 0.0,
        },
        "last15": last15,
        "status_sample": status_counts,
        "top_domains": parse_top(stats.get("top_queried_domains"))[:10],
        "top_blocked": parse_top(stats.get("top_blocked_domains"))[:10],
        "top_clients": top_clients[:10],
        "active_client_count": len(parse_top(stats.get("top_clients"))),
        "upstreams": upstreams[:10],
        "recent_queries": recent,
        "querylog_oldest": qlog.get("oldest") or "",
    }


def get_session(handler):
    cookie = handler.headers.get("Cookie") or ""
    token = None
    for part in cookie.split(";"):
        part = part.strip()
        if part.startswith("dash_session="):
            token = part[len("dash_session="):]
            break
    if not token:
        return None, None
    sess = SESSIONS.get(token)
    if not sess or sess["exp"] < time.time():
        SESSIONS.pop(token, None)
        return None, None
    return token, sess


class Handler(BaseHTTPRequestHandler):
    server_version = "AdGuardDash/1.0"

    def log_message(self, fmt, *args):  # path/status only, never headers or bodies
        print(f"{self.address_string()} {fmt % args}", flush=True)

    def send_json(self, code, obj):
        body = json.dumps(obj).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("X-Content-Type-Options", "nosniff")
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        path = self.path.split("?", 1)[0]
        if path == "/" or path == "/index.html":
            try:
                body = INDEX_HTML.read_bytes()
            except Exception:
                self.send_json(500, {"error": "index.html missing"})
                return
            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("Cache-Control", "no-store")
            self.end_headers()
            self.wfile.write(body)
            return
        if path == "/api/me":
            _, sess = get_session(self)
            if sess:
                self.send_json(200, {"user": sess["user"]})
            else:
                self.send_json(401, {"error": "not logged in"})
            return
        if path == "/api/kid-sessions":
            token, sess = get_session(self)
            if not sess:
                self.send_json(401, {"error": "not logged in"})
                return
            try:
                hours = int(parse_qs(urlparse(self.path).query).get("hours", ["24"])[0])
            except Exception:
                hours = 24
            hours = max(1, min(168, hours))
            try:
                data = fetch_portal(f"/api/sessions?hours={hours}", token, sess)
                try:
                    limits = fetch_portal("/api/limits/status", token, sess)
                except Exception:
                    limits = []
            except Exception as ex:
                self.send_json(502, {"error": f"Family Pi Guard backend unavailable at {FAMILY_PI_GUARD_BASE}: {ex}"})
                return
            if isinstance(data, dict):
                data = dict(data)
                data["limits"] = limits if isinstance(limits, list) else []
            self.send_json(200, data)
            return
        if path == "/api/overview":
            _, sess = get_session(self)
            if not sess:
                self.send_json(401, {"error": "not logged in"})
                return
            cached = sess.get("cache")
            if cached and time.time() - cached[0] < OVERVIEW_CACHE_TTL:
                body = cached[1]
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.send_header("Cache-Control", "no-store")
                self.end_headers()
                self.wfile.write(body)
                return
            try:
                data = build_overview(sess["user"], sess["pass"])
            except urllib.error.HTTPError as ex:
                self.send_json(502, {"error": f"AdGuard returned HTTP {ex.code}"})
                return
            except Exception as ex:
                self.send_json(502, {"error": f"cannot reach AdGuard at {BASE}: {ex}"})
                return
            body = json.dumps(data).encode()
            sess["cache"] = (time.time(), body)
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Cache-Control", "no-store")
            self.end_headers()
            self.wfile.write(body)
            return
        self.send_json(404, {"error": "not found"})

    def do_POST(self):
        path = self.path.split("?", 1)[0]
        if path == "/login":
            self.handle_login()
            return
        if path == "/logout":
            token, _ = get_session(self)
            if token:
                SESSIONS.pop(token, None)
                PORTAL_COOKIES.pop(token, None)
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header(
                "Set-Cookie",
                "dash_session=; Path=/; HttpOnly; SameSite=Strict; Max-Age=0",
            )
            body = b'{"ok": true}'
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
            return
        self.send_json(404, {"error": "not found"})

    def handle_login(self):
        ip = self.client_address[0]
        now = time.time()
        attempts = [t for t in LOGIN_ATTEMPTS.get(ip, []) if now - t < 60]
        LOGIN_ATTEMPTS[ip] = attempts
        if len(attempts) >= 10:
            self.send_json(429, {"error": "too many login attempts, wait a minute"})
            return
        try:
            length = int(self.headers.get("Content-Length") or 0)
        except Exception:
            length = 0
        if length <= 0 or length > 8192:
            self.send_json(400, {"error": "missing credentials"})
            return
        try:
            payload = json.loads(self.rfile.read(length).decode("utf-8", "replace"))
            user = str(payload.get("username") or "")
            password = str(payload.get("password") or "")
        except Exception:
            self.send_json(400, {"error": "bad request"})
            return
        attempts.append(now)
        if not user or not password:
            self.send_json(400, {"error": "username and password required"})
            return
        try:
            fetch_json("/control/status", user, password, timeout=5)
        except urllib.error.HTTPError:
            self.send_json(401, {"error": "AdGuard rejected those credentials"})
            return
        except Exception as ex:
            self.send_json(502, {"error": f"cannot reach AdGuard at {BASE}: {ex}"})
            return
        token = secrets.token_urlsafe(32)
        SESSIONS[token] = {
            "user": user,
            "pass": password,
            "exp": now + SESSION_TTL,
            "cache": None,
        }
        body = json.dumps({"ok": True, "user": user}).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.send_header(
            "Set-Cookie",
            f"dash_session={token}; Path=/; HttpOnly; SameSite=Strict; Max-Age={SESSION_TTL}",
        )
        self.end_headers()
        self.wfile.write(body)


def main():
    server = ThreadingHTTPServer((BIND, PORT), Handler)
    print(f"AdGuard dashboard listening on {BIND}:{PORT}, AdGuard at {BASE}", flush=True)
    server.serve_forever()


if __name__ == "__main__":
    main()
