#!/usr/bin/env python3
"""Analyze Ukemi - DecoyMesh -shadow observation logs for real-client collisions.

Supports Nginx combined logs (default /var/log/nginx/decoy_shadow.log) as well
as JSON access logs emitted by Caddy or Traefik. Python 3 stdlib only.
"""

import argparse
from collections import Counter, defaultdict
import json
import re
import sys

NGINX_RE = re.compile(
    r'^(?P<ip>\S+)\s+\S+\s+\S+\s+\[[^\]]+\]\s+'
    r'"(?P<method>[A-Z]+)\s+(?P<path>\S+)\s+[^"]*"\s+'
    r'(?P<status>\d{3})\s+\S+\s+"[^"]*"\s+"(?P<ua>[^"]*)"'
)


def parse_line(line: str):
    s = line.strip()
    if not s:
        return None
    if s.startswith("{"):
        try:
            obj = json.loads(s)
        except json.JSONDecodeError:
            return None
        req = obj.get("request") if isinstance(obj.get("request"), dict) else obj
        ip = str(req.get("client_ip") or req.get("remote_ip") or obj.get("ClientHost") or "").strip()
        path = str(req.get("uri") or req.get("path") or obj.get("RequestPath") or "").split("?", 1)[0]
        try:
            status = int(obj.get("status") or obj.get("DownstreamStatus") or 0)
        except (ValueError, TypeError):
            return None
        ua = ""
        headers = req.get("headers") if isinstance(req.get("headers"), dict) else {}
        if "User-Agent" in headers and headers["User-Agent"]:
            raw_ua = headers["User-Agent"]
            ua = str(raw_ua[0] if isinstance(raw_ua, list) else raw_ua)
        elif obj.get("request_User-Agent"):
            ua = str(obj["request_User-Agent"])
        if not path:
            return None
        return {"ip": ip, "path": path, "status": status, "ua": ua[:80]}
    m = NGINX_RE.match(s)
    if not m:
        return None
    return {
        "ip": m.group("ip"),
        "path": m.group("path").split("?", 1)[0],
        "status": int(m.group("status")),
        "ua": m.group("ua")[:80],
    }


def analyze_lines(lines) -> dict:
    total = 0
    parsed = 0
    by_path = defaultdict(lambda: {"hits": 0, "ips": set(), "statuses": Counter(), "uas": Counter()})
    for line in lines:
        total += 1
        rec = parse_line(line)
        if rec is None:
            continue
        parsed += 1
        bucket = by_path[rec["path"]]
        bucket["hits"] += 1
        if rec["ip"]:
            bucket["ips"].add(rec["ip"])
        bucket["statuses"][str(rec["status"])] += 1
        if rec["ua"]:
            bucket["uas"][rec["ua"]] += 1

    paths_out = {}
    collision_warnings = []
    for p, b in sorted(by_path.items()):
        ok_hits = sum(cnt for code, cnt in b["statuses"].items() if code.startswith(("2", "3")))
        paths_out[p] = {
            "hits": b["hits"],
            "unique_ips": len(b["ips"]),
            "statuses": dict(sorted(b["statuses"].items())),
            "top_user_agents": b["uas"].most_common(3),
            "collision_risk": ok_hits > 0,
        }
        if ok_hits > 0:
            collision_warnings.append(f"{p}: {ok_hits} HTTP 2xx/3xx responses (possible real-route collision)")

    return {
        "lines_read": total,
        "lines_parsed": parsed,
        "safe_to_enforce": len(collision_warnings) == 0,
        "collision_warnings": collision_warnings,
        "paths": paths_out,
    }


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description="Analyze DecoyMesh -shadow access logs for route collisions.")
    ap.add_argument("log_file", help="Path to shadow log file (or '-' for stdin)")
    args = ap.parse_args(argv)
    if args.log_file == "-":
        report = analyze_lines(sys.stdin)
    else:
        with open(args.log_file, encoding="utf-8") as fh:
            report = analyze_lines(fh)
    print(json.dumps(report, indent=2))
    return 0 if report["safe_to_enforce"] else 2


if __name__ == "__main__":
    raise SystemExit(main())
