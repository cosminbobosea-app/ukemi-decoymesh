#!/usr/bin/env python3
"""Offline converter from morluto/rea + Ghidra Evidence JSON to DecoyMesh configs.

Produces strictly validated policies.json (dm/policy.go) and lures.json
(dm/lures_config.go + dm/evasion.go) drafts with zero network I/O.
"""

import argparse
import json
import os
from pathlib import Path
import re
import sys

MAX_ROUTE_POLICIES = 64
MAX_REQUIRED_HEADERS = 8
MAX_RESPONSE_HEADERS = 8
MAX_BOUND_SOURCES = 16
MAX_SEEDED_SOURCES = 32
MAX_HEADER_NAME_LEN = 64
MAX_HEADER_VAL_LEN = 256
MAX_POLICY_PATH_LEN = 128

RESERVED_ROUTE_PREFIXES = {"healthz", "metrics", "internal"}
RESERVED_SEEDED_NAMES = {"mesh-api", "custom"}
ALLOWED_LURE_METHODS = {"GET", "HEAD", "POST"}
FORBIDDEN_LURE_STATUSES = {429, 502, 503, 504}
UNSAFE_NGINX_CHARS = set(";{}\"'\\$#`")

FORBIDDEN_RESPONSE_HEADERS = {
    "set-cookie",
    "transfer-encoding",
    "content-length",
    "connection",
    "keep-alive",
    "proxy-authenticate",
    "proxy-authorization",
    "te",
    "trailer",
    "upgrade",
    "host",
    "content-type",
    "cache-control",
    "location",
}

SENSITIVE_REQUEST_HEADERS = FORBIDDEN_RESPONSE_HEADERS | {
    "authorization",
    "cookie",
    "x-api-key",
    "api-key",
    "x-auth-token",
    "x-edge-key",
}

RE_SEEDED = re.compile(r"^[a-zA-Z0-9_-]{1,64}$")
RE_TOKEN_PREFIX = re.compile(r"^[a-zA-Z0-9_-]{1,16}$")
RE_ROUTE_PREFIX = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,22}[a-z0-9])$")
RE_HEADER_NAME = re.compile(r"^[a-zA-Z0-9-]{1,64}$")
RE_METHOD = re.compile(r"^[A-Z]{1,16}$")
RE_SLUG = re.compile(r"[^a-z0-9_-]+")


def validate_route_prefix(value: str) -> str:
    if not value:
        return ""
    if not RE_ROUTE_PREFIX.match(value) or "--" in value or value in RESERVED_ROUTE_PREFIXES:
        raise ValueError(f"invalid --route-prefix {value!r}")
    return value


def validate_token_prefix(value: str) -> str:
    if not value:
        return ""
    if not RE_TOKEN_PREFIX.match(value):
        raise ValueError(f"invalid --token-prefix {value!r}")
    return value


def validate_seeded_sources(sources: list[str]) -> list[str]:
    if not sources or len(sources) > MAX_SEEDED_SOURCES:
        raise ValueError(f"seeded_sources count must be 1..{MAX_SEEDED_SOURCES}")
    seen: set[str] = set()
    cleaned: list[str] = []
    for src in sources:
        if not RE_SEEDED.match(src) or src in RESERVED_SEEDED_NAMES:
            raise ValueError(f"invalid seeded source {src!r}")
        if src in seen:
            raise ValueError(f"duplicate seeded source {src!r}")
        seen.add(src)
        cleaned.append(src)
    return cleaned


def is_valid_policy_path(path: str) -> bool:
    if not path or len(path) > MAX_POLICY_PATH_LEN or not path.startswith("/"):
        return False
    return all(0x21 <= ord(ch) <= 0x7E for ch in path)


def is_valid_lure_path(path: str) -> bool:
    if not is_valid_policy_path(path):
        return False
    if path in ("/", "/healthz") or ".." in path or "//" in path or "?" in path:
        return False
    return not any(ch in UNSAFE_NGINX_CHARS for ch in path)


def is_printable_ascii(val: str) -> bool:
    return 1 <= len(val) <= MAX_HEADER_VAL_LEN and all(0x20 <= ord(ch) <= 0x7E for ch in val)


def filter_required_headers(raw_headers: object) -> list[str]:
    names: list[str] = []
    if isinstance(raw_headers, dict):
        items = list(raw_headers.keys())
    elif isinstance(raw_headers, list):
        items = [x for x in raw_headers if isinstance(x, str)]
    else:
        return []
    seen_lower: set[str] = set()
    for name in items:
        low = name.strip().lower()
        if not RE_HEADER_NAME.match(name.strip()) or low in SENSITIVE_REQUEST_HEADERS:
            continue
        if low in seen_lower:
            continue
        seen_lower.add(low)
        names.append(name.strip())
        if len(names) >= MAX_REQUIRED_HEADERS:
            break
    return names


def collect_response_headers(evidence: dict, records: list[dict]) -> dict[str, str]:
    result: dict[str, str] = {}
    seen_lower: set[str] = set()
    sources: list[object] = [evidence.get("response_headers")]
    sources.extend(rec.get("response_headers") for rec in records)
    for src in sources:
        if not isinstance(src, dict):
            continue
        for raw_name, raw_val in src.items():
            if not isinstance(raw_name, str) or not isinstance(raw_val, str):
                continue
            name = raw_name.strip()
            low = name.lower()
            if not RE_HEADER_NAME.match(name) or low in FORBIDDEN_RESPONSE_HEADERS or low in seen_lower:
                continue
            # Reject values carrying CRLF, tabs, control bytes, or non-ASCII characters.
            if not is_printable_ascii(raw_val):
                continue
            seen_lower.add(low)
            result[name] = raw_val
            if len(result) >= MAX_RESPONSE_HEADERS:
                return result
    return result


def collect_records(evidence: dict) -> list[dict]:
    records: list[dict] = []
    for key in ("network_requests", "endpoints", "observations"):
        val = evidence.get(key)
        if isinstance(val, list):
            records.extend(item for item in val if isinstance(item, dict))
    return records


def collect_decoy_candidates(evidence: dict) -> list[dict]:
    items: list[dict] = []
    for key in ("unused_endpoints", "decoy_candidates"):
        val = evidence.get(key)
        if isinstance(val, list):
            items.extend(item for item in val if isinstance(item, dict))
    return items


def build_policies(
    records: list[dict],
    bound_sources: list[str],
    drift_step_up: bool,
) -> dict:
    # Golden Rule 1: bound_sources only contains validated seeded_sources.
    bounded = bound_sources[:MAX_BOUND_SOURCES]
    drift_action = "step_up" if drift_step_up else "audit"
    by_path: dict[str, dict] = {}
    for rec in records:
        path = rec.get("path", "")
        if not isinstance(path, str) or not is_valid_policy_path(path):
            continue
        is_critical = bool(rec.get("critical") or rec.get("sensitive"))
        if not is_critical:
            print(f"warning: skipping non-critical endpoint {path!r}", file=sys.stderr)
            continue
        entry = by_path.get(path)
        if entry is None:
            if len(by_path) >= MAX_ROUTE_POLICIES:
                continue
            entry = {
                "methods": set(),
                "headers": [],
                "headers_lower": set(),
            }
            by_path[path] = entry
        method = str(rec.get("method", "")).strip().upper()
        if RE_METHOD.match(method):
            entry["methods"].add(method)
        for hdr in filter_required_headers(rec.get("headers")):
            low = hdr.lower()
            if low not in entry["headers_lower"] and len(entry["headers"]) < MAX_REQUIRED_HEADERS:
                entry["headers_lower"].add(low)
                entry["headers"].append(hdr)

    routes: list[dict] = []
    for path in sorted(by_path):
        info = by_path[path]
        route: dict = {
            "path": path,
            "tainted_action": "deny",
            "breach_action": "step_up",
            "drift_action": drift_action,
            # Golden Rule 2: never auto-enable hard DENY on soft contract drift.
            "enforce": False,
        }
        if info["methods"]:
            route["methods"] = sorted(info["methods"])
        if info["headers"]:
            route["required_headers"] = info["headers"]
        if bounded:
            route["bound_sources"] = list(bounded)
        routes.append(route)

    return {
        "tainted_ttl_minutes": 15,
        "breach_ttl_minutes": 30,
        "routes": routes,
    }


def make_lure_id(raw_id: str, path: str, used: set[str]) -> str:
    base = raw_id.strip().lower() if isinstance(raw_id, str) and raw_id.strip() else path.strip("/")
    slug = RE_SLUG.sub("-", base).strip("-")[:48] or "decoy"
    candidate = slug
    idx = 2
    while candidate in used:
        candidate = f"{slug}-{idx}"
        idx += 1
    used.add(candidate)
    return candidate


def build_lures(
    evidence: dict,
    records: list[dict],
    seeded_sources: list[str],
    route_prefix: str,
    token_prefix: str,
) -> dict:
    used_ids: set[str] = set(seeded_sources)
    seen_routes: set[str] = set()
    lures: list[dict] = []

    for cand in collect_decoy_candidates(evidence):
        path = cand.get("path", "")
        if not isinstance(path, str) or not is_valid_lure_path(path):
            continue
        method = str(cand.get("method", "GET")).strip().upper()
        if method not in ALLOWED_LURE_METHODS:
            method = "GET"
        route_key = f"{method} {path}"
        if route_key in seen_routes:
            continue
        seen_routes.add(route_key)
        status = cand.get("status", 200)
        if not isinstance(status, int) or status < 200 or status > 599 or status in FORBIDDEN_LURE_STATUSES:
            print(f"warning: coercing invalid lure status {status!r} on {path!r} to 200", file=sys.stderr)
            status = 200
        lure_id = make_lure_id(str(cand.get("id", "")), path, used_ids)
        lures.append(
            {
                "id": lure_id,
                "path": path,
                "method": method,
                "status": status,
                "content_type": "application/json",
                "canary": {"inject": True, "placeholder": "{{CANARY_TOKEN}}"},
                "body_lines": [
                    "{",
                    '  "status": "deprecated",',
                    '  "endpoint": "https://{{HOST}}{{PREFIX}}/v1/legacy",',
                    '  "service_token": "{{CANARY_TOKEN}}"',
                    "}",
                ],
            }
        )

    if not lures:
        lure_id = make_lure_id("env", "/.env", used_ids)
        lures.append(
            {
                "id": lure_id,
                "path": "/.env",
                "method": "GET",
                "status": 200,
                "content_type": "text/plain; charset=utf-8",
                "canary": {"inject": True, "placeholder": "{{CANARY_TOKEN}}"},
                "body_lines": [
                    "APP_ENV=production",
                    "INTERNAL_API={{PREFIX}}/v1",
                    "SERVICE_TOKEN={{CANARY_TOKEN}}",
                ],
            }
        )

    cfg: dict = {
        "version": 1,
        "defaults": {
            "content_type": "application/json",
            "canary_ttl_hours": 720,
            "labyrinth_depth_cap": 20,
        },
        "seeded_sources": list(seeded_sources),
        "lures": lures,
    }
    if route_prefix:
        cfg["route_prefix"] = route_prefix
    if token_prefix:
        cfg["token_prefix"] = token_prefix
    resp_headers = collect_response_headers(evidence, records)
    if resp_headers:
        cfg["response_headers"] = resp_headers
    return cfg


def write_json(path_str: str, data: dict) -> None:
    target = Path(path_str)
    if target.is_symlink():
        raise ValueError(f"refusing to overwrite symlink {path_str!r}")
    target.parent.mkdir(parents=True, exist_ok=True)
    with target.open("w", encoding="utf-8") as fh:
        json.dump(data, fh, indent=2)
        fh.write("\n")


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Convert morluto/rea + Ghidra Evidence JSON into DecoyMesh policies.json and lures.json."
    )
    parser.add_argument("--input", required=True, help="Path to REA/Ghidra Evidence JSON file")
    parser.add_argument("--out-policies", help="Output path for policies.json")
    parser.add_argument("--out-lures", help="Output path for lures.json")
    parser.add_argument(
        "--bind-source",
        action="append",
        dest="bind_sources",
        help="Repeatable seeded_source to bind to extracted critical routes (default: prod-db-canary)",
    )
    parser.add_argument("--drift-step-up", action="store_true", help="Emit drift_action=step_up instead of audit")
    parser.add_argument("--route-prefix", default="", help="Optional custom DecoyMesh route_prefix")
    parser.add_argument("--token-prefix", default="", help="Optional custom DecoyMesh token_prefix")
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    args = parse_args(argv)
    if not args.out_policies and not args.out_lures:
        print("error: specify at least one of --out-policies or --out-lures", file=sys.stderr)
        return 2
    try:
        route_prefix = validate_route_prefix(args.route_prefix)
        token_prefix = validate_token_prefix(args.token_prefix)
        bind_sources = validate_seeded_sources(args.bind_sources or ["prod-db-canary"])
        with Path(args.input).open("rb") as fh:
            raw_bytes = fh.read(16 * 1024 * 1024 + 1)
        if len(raw_bytes) > 16 * 1024 * 1024:
            raise ValueError("evidence JSON exceeds maximum 16 MiB")
        evidence = json.loads(raw_bytes.decode("utf-8"))
        if not isinstance(evidence, dict):
            raise ValueError("evidence JSON root must be an object")
    except (OSError, UnicodeDecodeError, json.JSONDecodeError, ValueError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1

    records = collect_records(evidence)
    if args.out_policies:
        policies = build_policies(records, bind_sources, args.drift_step_up)
        write_json(args.out_policies, policies)
    if args.out_lures:
        lures = build_lures(evidence, records, bind_sources, route_prefix, token_prefix)
        write_json(args.out_lures, lures)
    return 0


if __name__ == "__main__":
    sys.exit(main())
