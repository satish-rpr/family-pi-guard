#!/usr/bin/env python3
"""Nodogsplash BinAuth for Family Pi Guard portal.

Auth:   kids-binauth.py auth_client <mac> '<username>' '<password>'
        -> prints session seconds (capped at bedtime), exit 0 on success.
Events: kids-binauth.py <event> <in> <out> <start> <end>  (logged only)
Config: /etc/nodogsplash/kids.json {admin:{salt,hash}, users:{name:{salt,hash,wake,bedtime,max_session_min}}}
"""
import hashlib
import hmac
import json
import os
import sys
import time
import urllib.parse
from datetime import datetime, timedelta

CONFIG = "/etc/nodogsplash/kids.json"
STATE = "/run/kids-sessions.json"
LOG = "/var/log/kids-portal.log"


def log(msg):
    try:
        with open(LOG, "a") as f:
            f.write("%s %s\n" % (datetime.now().isoformat(timespec="seconds"), msg))
    except OSError:
        pass


def load_json(path, default):
    try:
        with open(path) as f:
            return json.load(f)
    except (OSError, ValueError):
        return default


def save_state(state):
    tmp = STATE + ".tmp"
    with open(tmp, "w") as f:
        json.dump(state, f, indent=1)
    os.replace(tmp, STATE)


def check_password(rec, password):
    digest = hashlib.sha256(bytes.fromhex(rec["salt"]) + password.encode()).hexdigest()
    return hmac.compare_digest(digest, rec["hash"])


def to_minutes(hhmm):
    h, m = hhmm.split(":")
    return int(h) * 60 + int(m)


def main(argv):
    if len(argv) < 2:
        return 1
    event = argv[1]
    if event == "auth_client" and len(argv) >= 5:
        mac = argv[2].lower()
        username = urllib.parse.unquote(argv[3])
        password = urllib.parse.unquote(argv[4])
        cfg = load_json(CONFIG, {})
        rec = cfg.get("users", {}).get(username)
        if not rec or not check_password(rec, password):
            log("DENY auth_client mac=%s user=%s bad-credentials" % (mac, username))
            print("0")
            return 1
        now = datetime.now()
        now_min = now.hour * 60 + now.minute
        wake_min = to_minutes(rec.get("wake", "06:00"))
        bed_min = to_minutes(rec.get("bedtime", "21:00"))
        # Allowed window is wake..bedtime; when bedtime is after midnight
        # (bed_min <= wake_min, e.g. 01:00) the window wraps past midnight:
        # allowed if now >= wake OR now < bedtime. (The naive check denied
        # every login at every hour for after-midnight bedtimes.)
        if bed_min > wake_min:
            outside = now_min < wake_min or now_min >= bed_min
        else:
            outside = bed_min <= now_min < wake_min
        if outside:
            log("DENY auth_client mac=%s user=%s outside-window wake=%s bedtime=%s" % (mac, username, rec.get("wake"), rec.get("bedtime")))
            print("0")
            return 1
        bed_dt = now.replace(hour=bed_min // 60, minute=bed_min % 60, second=0, microsecond=0)
        if bed_dt <= now:
            bed_dt += timedelta(days=1)
        seconds = int((bed_dt - now).total_seconds())
        max_seconds = int(rec.get("max_session_min", 180)) * 60
        seconds = min(seconds, max_seconds)
        if seconds < 60:
            log("DENY auth_client mac=%s user=%s too-little-time-left" % (mac, username))
            print("0")
            return 1
        state = load_json(STATE, {})
        state[mac] = {"user": username, "login": int(time.time()), "bedtime": rec.get("bedtime")}
        try:
            save_state(state)
        except OSError:
            pass
        log("ALLOW auth_client mac=%s user=%s seconds=%d" % (mac, username, seconds))
        print(seconds)
        return 0
    # Deauthentication / other events: argv = event in out start end (no MAC supplied)
    log("EVENT %s args=%s" % (event, " ".join(argv[2:])))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
