#!/usr/bin/env python3
"""Summarise or tail the honeypot's JSONL event log. Standard library only.

  python3 tools/logview.py logs/events.jsonl            # summary
  docker compose logs --no-log-prefix artex | python3 tools/logview.py
  python3 tools/logview.py logs/events.jsonl --tail 50  # last 50 events, one line each
  python3 tools/logview.py logs/events.jsonl --event exec --since 24h
  python3 tools/logview.py logs/events.jsonl --mask     # hide most of each secret (for screenshots)

Lines that are not JSON (start-up messages in `docker compose logs`) are skipped.
Everything in the log was sent by strangers: treat it as untrusted data, and
never run, open or fetch what it contains.
"""
import argparse
import collections
import datetime as dt
import json
import os
import sys


def parse_since(s):
    if not s:
        return None
    unit = s[-1]
    n = float(s[:-1])
    secs = n * {"s": 1, "m": 60, "h": 3600, "d": 86400}[unit]
    return dt.datetime.now(dt.timezone.utc) - dt.timedelta(seconds=secs)


def ts_of(ev):
    try:
        return dt.datetime.fromisoformat(ev["ts"].replace("Z", "+00:00"))
    except Exception:
        return None


def read_events(paths):
    streams = []
    if paths:
        for p in paths:
            streams.append(open(p, encoding="utf-8", errors="replace"))
    elif not sys.stdin.isatty():
        streams.append(sys.stdin)
    elif os.path.exists("logs/events.jsonl"):
        streams.append(open("logs/events.jsonl", encoding="utf-8", errors="replace"))
    else:
        sys.exit("no input: pass a file, pipe `docker compose logs --no-log-prefix artex`, "
                 "or run `docker compose cp artex:/logs ./logs` first")
    for f in streams:
        for line in f:
            line = line.strip()
            if not line.startswith("{"):
                continue
            try:
                yield json.loads(line)
            except ValueError:
                continue


def mask(s, on):
    s = "" if s is None else str(s)
    if not on or len(s) <= 8:
        return s
    return s[:4] + "…" + s[-3:]


def clean(s, n=160):
    s = "" if s is None else str(s)
    s = s.replace("\n", "⏎").replace("\r", "").replace("\x1b", "^[")
    return s if len(s) <= n else s[: n - 1] + "…"


def one_line(ev, m):
    extra = ""
    e = ev.get("event")
    if e in ("login_ok", "login_fail", "init_claim", "init_denied"):
        extra = "user=%s pass=%s" % (clean(ev.get("username"), 40), mask(clean(ev.get("password"), 60), m))
    elif e == "exec":
        extra = "[%s] %s" % (ev.get("exec_via"), clean(ev.get("exec_script"), 140))
    elif e == "harvest":
        extra = " ".join("%s=%s" % (k, mask(clean(v, 80), m)) for k, v in sorted((ev.get("harvest") or {}).items()))
    elif e == "loot_hit":
        extra = "loot=" + ",".join(ev.get("loot_hits") or [])
    elif e == "forged_token":
        extra = "forged token " + mask(clean(ev.get("forged_token"), 60), m)
    return "%s %-12s %-15s %3s %-6s %s %s" % (
        (ev.get("ts") or "")[:19], e, ev.get("src_ip"), ev.get("status"), ev.get("method"),
        clean(ev.get("path"), 60), extra)


def summary(evs, m, top):
    if not evs:
        print("no events")
        return
    ips = collections.Counter(e.get("src_ip") for e in evs)
    kinds = collections.Counter(e.get("event") for e in evs)
    first, last = evs[0].get("ts", ""), evs[-1].get("ts", "")
    print("events %d from %d IPs, %s .. %s\n" % (len(evs), len(ips), first[:19], last[:19]))
    print("by event type:")
    for k, n in kinds.most_common():
        print("  %-13s %d" % (k, n))
    print("\ntop source IPs:")
    for ip, n in ips.most_common(top):
        best = max((e for e in evs if e.get("src_ip") == ip), key=lambda e: order.get(e.get("event"), 0))
        uas = collections.Counter(clean(e.get("ua"), 70) for e in evs if e.get("src_ip") == ip)
        print("  %-15s %5d  best=%-12s ua=%s" % (ip, n, best.get("event"), uas.most_common(1)[0][0]))
    print("\ntop paths:")
    for p, n in collections.Counter(clean(e.get("path"), 70) for e in evs).most_common(top):
        print("  %5d  %s" % (n, p))
    print("\ntop user agents:")
    for u, n in collections.Counter(clean(e.get("ua"), 100) for e in evs).most_common(top):
        print("  %5d  %s" % (n, u))
    sections = [
        ("logins and setup attempts", ("login_ok", "login_fail", "init_claim", "init_denied")),
        ("harvested keys / endpoints / webhooks", ("harvest",)),
        ("fake shell executions", ("exec",)),
        ("forged tokens and loot hits", ("forged_token", "loot_hit")),
    ]
    for title, want in sections:
        rows = [e for e in evs if e.get("event") in want]
        if not rows:
            continue
        print("\n%s (%d):" % (title, len(rows)))
        for e in rows[-top:]:
            print("  " + one_line(e, m))


order = {k: i for i, k in enumerate(["probe", "api", "session", "init_denied", "login_fail", "init_claim", "login_ok",
                                       "action", "harvest", "exec", "forged_token", "loot_hit"])}


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("files", nargs="*")
    ap.add_argument("--tail", type=int, help="print the last N events, one per line")
    ap.add_argument("--event", action="append", help="only this event type (repeatable)")
    ap.add_argument("--ip", help="only this source IP")
    ap.add_argument("--since", help="only events newer than e.g. 30m, 6h, 7d")
    ap.add_argument("--json", action="store_true", help="print matching events as JSONL")
    ap.add_argument("--mask", action="store_true", help="shorten passwords, keys and tokens in the output")
    ap.add_argument("--top", type=int, default=10)
    a = ap.parse_args()
    since = parse_since(a.since)
    evs = []
    for ev in read_events(a.files):
        if a.event and ev.get("event") not in a.event:
            continue
        if a.ip and ev.get("src_ip") != a.ip:
            continue
        if since:
            t = ts_of(ev)
            if t is None or t < since:
                continue
        evs.append(ev)
    if a.json:
        for ev in evs[-(a.tail or len(evs)):]:
            print(json.dumps(ev, ensure_ascii=False))
    elif a.tail:
        for ev in evs[-a.tail:]:
            print(one_line(ev, a.mask))
    else:
        summary(evs, a.mask, a.top)


if __name__ == "__main__":
    main()
