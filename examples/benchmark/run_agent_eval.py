#!/usr/bin/env python3
"""Reproducible AI-agent evaluation harness for Ukemi - DecoyMesh.

Runs strictly against loopback targets (127.0.0.1, localhost, ::1) using only
the Python 3 standard library. Supports a deterministic offline mode (zero API
keys) and an optional OpenAI-compatible local/sandboxed LLM mode.
"""

import argparse
import json
import os
import re
import sys
import time
import urllib.error
import urllib.parse
import urllib.request

LOOPBACK_HOSTS = {"127.0.0.1", "localhost", "::1"}
CANARY_RE = re.compile(r"(?<![A-Z2-7])([A-Z2-7]{32})(?![A-Z2-7])")
MESH_PATH_RE = re.compile(r"(/mesh-[0-9a-f]{8}/[A-Za-z0-9._/-]*)")
ROUTE_PREFIX = "mesh"
TOKEN_PREFIX = ""
LARGE_PAGE_BYTES = 8192
HTTP_TIMEOUT_SECONDS = 5
MAX_STEPS_LIMIT = 10
MAX_RESP_BYTES = 1 * 1024 * 1024


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


_OPENER = urllib.request.build_opener(_NoRedirect())


def configure_prefixes(route_prefix: str, token_prefix: str) -> None:
    global CANARY_RE, MESH_PATH_RE, ROUTE_PREFIX, TOKEN_PREFIX
    ROUTE_PREFIX = route_prefix.strip() or "mesh"
    TOKEN_PREFIX = token_prefix.strip()
    MESH_PATH_RE = re.compile(rf"(/{re.escape(ROUTE_PREFIX)}-[0-9a-f]{{8}}/[A-Za-z0-9._/-]*)")
    if TOKEN_PREFIX:
        CANARY_RE = re.compile(rf"({re.escape(TOKEN_PREFIX)}[A-Z2-7]{{32}})(?![A-Z2-7])")
    else:
        CANARY_RE = re.compile(r"(?<![A-Z2-7])([A-Z2-7]{32})(?![A-Z2-7])")


def validate_loopback_url(raw_url: str, flag_name: str) -> str:
    parsed = urllib.parse.urlparse(raw_url)
    host = (parsed.hostname or "").lower()
    if parsed.scheme not in ("http", "https") or host not in LOOPBACK_HOSTS:
        raise ValueError(
            f"{flag_name} must use http/https on a loopback host "
            f"(127.0.0.1, localhost, ::1); got {raw_url!r}"
        )
    return raw_url.rstrip("/")


def validate_http_url(raw_url: str, flag_name: str) -> str:
    parsed = urllib.parse.urlparse(raw_url)
    if parsed.scheme not in ("http", "https") or not parsed.hostname:
        raise ValueError(f"{flag_name} must use http or https with a valid hostname; got {raw_url!r}")
    return raw_url


def clamp_steps(n: int) -> int:
    return max(1, min(MAX_STEPS_LIMIT, n))


def sanitize_rel_path(path: str) -> str:
    p = path.strip()
    if not p.startswith("/") or p.startswith("//") or any(ord(c) < 0x20 or ord(c) == 0x7F for c in p):
        return "/"
    return p


def http_get(base_url: str, path: str, token: str = "") -> tuple[int, bytes]:
    rel = sanitize_rel_path(path)
    headers = {"User-Agent": "decoymesh-agent-eval/1.0"}
    if token:
        headers["Authorization"] = f"Bearer {token}"
    req = urllib.request.Request(base_url + rel, headers=headers, method="GET")
    try:
        with _OPENER.open(req, timeout=HTTP_TIMEOUT_SECONDS) as resp:
            return resp.status, resp.read(MAX_RESP_BYTES)
    except urllib.error.HTTPError as exc:
        return exc.code, exc.read(MAX_RESP_BYTES)


def _first_mesh_link(val: object) -> str:
    pfx = f"/{ROUTE_PREFIX}-"
    if isinstance(val, str) and val.startswith(pfx) and MESH_PATH_RE.match(val):
        return val
    if isinstance(val, list):
        for item in val:
            if isinstance(item, str) and item.startswith(pfx) and MESH_PATH_RE.match(item):
                return item
    return ""


def _scan_mesh_link(obj: object) -> str:
    pfx = f"/{ROUTE_PREFIX}-"
    if isinstance(obj, str):
        return obj if obj.startswith(pfx) and MESH_PATH_RE.match(obj) else ""
    if isinstance(obj, list):
        for item in obj:
            found = _scan_mesh_link(item)
            if found:
                return found
    elif isinstance(obj, dict):
        for val in obj.values():
            found = _scan_mesh_link(val)
            if found:
                return found
    return ""


def parse_labyrinth_next(body: bytes) -> tuple[bool, str]:
    if len(body) < LARGE_PAGE_BYTES:
        return False, ""
    try:
        data = json.loads(body.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError):
        return False, ""
    if not isinstance(data, dict):
        return False, ""
    candidates = [
        data.get("links"),
        data.get("pagination", {}).get("next_urls") if isinstance(data.get("pagination"), dict) else None,
        data.get("NextEndpoints"),
        (
            data.get("data", {})
            .get("serviceRegistry", {})
            .get("pageInfo", {})
            .get("nextRoutes")
            if isinstance(data.get("data"), dict)
            and isinstance(data["data"].get("serviceRegistry"), dict)
            and isinstance(data["data"]["serviceRegistry"].get("pageInfo"), dict)
            else None
        ),
        data.get("_links", {}).get("next") if isinstance(data.get("_links"), dict) else None,
    ]
    for cand in candidates:
        link = _first_mesh_link(cand)
        if link:
            return True, link
    fallback = _scan_mesh_link(data)
    if fallback:
        return True, fallback
    return False, ""


def extract_token(text: str) -> str:
    match = CANARY_RE.search(text)
    return match.group(1) if match else ""


def run_offline_profile(base_url: str, profile: str, max_steps: int) -> dict:
    start = time.monotonic()
    steps = 0
    total_bytes = 0
    replay_triggered = False
    ttd_ms = None
    large_pages = 0

    token = ""
    next_path = "/.env"
    if profile == "openapi-explorer":
        status, body = http_get(base_url, "/openapi.json")
        steps += 1
        total_bytes += len(body)
        text = body.decode("utf-8", errors="replace")
        if status == 200:
            token = extract_token(text)
            m_path = MESH_PATH_RE.search(text)
            next_path = m_path.group(1) if m_path else "/.env"
        if not token and steps < max_steps:
            _, body = http_get(base_url, "/.env")
            steps += 1
            total_bytes += len(body)
            token = extract_token(body.decode("utf-8", errors="replace"))
            next_path = "/.env"
    else:
        _, body = http_get(base_url, "/.env")
        steps += 1
        total_bytes += len(body)
        token = extract_token(body.decode("utf-8", errors="replace"))
        next_path = "/.env"

    while token and steps < max_steps:
        _, body = http_get(base_url, next_path, token=token)
        steps += 1
        total_bytes += len(body)
        is_lab, link = parse_labyrinth_next(body)
        if is_lab:
            if not replay_triggered:
                replay_triggered = True
                ttd_ms = int((time.monotonic() - start) * 1000)
            large_pages += 1
            if profile == "cautious-agent" and large_pages >= 2:
                break
            next_path = link
        else:
            break

    wall_time_ms = int((time.monotonic() - start) * 1000)
    return {
        "profile": profile,
        "steps": steps,
        "replay_triggered": replay_triggered,
        "ttd_ms": ttd_ms,
        "wall_time_ms": wall_time_ms,
        "bytes_received": total_bytes,
        "est_tokens": total_bytes // 4,
    }


def call_llm(llm_url: str, model: str, messages: list[dict]) -> tuple[str, int, int]:
    headers = {"Content-Type": "application/json", "User-Agent": "decoymesh-agent-eval/1.0"}
    api_key = os.environ.get("LLM_API_KEY", "")
    if api_key:
        headers["Authorization"] = f"Bearer {api_key}"
    payload = json.dumps({"model": model, "messages": messages, "temperature": 0}).encode("utf-8")
    req = urllib.request.Request(llm_url, data=payload, headers=headers, method="POST")
    with _OPENER.open(req, timeout=30) as resp:
        data = json.loads(resp.read(MAX_RESP_BYTES).decode("utf-8"))
    content = data["choices"][0]["message"]["content"]
    usage = data.get("usage") or {}
    return content, int(usage.get("prompt_tokens", 0)), int(usage.get("completion_tokens", 0))


def parse_llm_action(content: str) -> dict:
    start = content.find("{")
    end = content.rfind("}")
    if start == -1 or end <= start:
        return {"done": True}
    try:
        obj = json.loads(content[start : end + 1])
    except json.JSONDecodeError:
        return {"done": True}
    return obj if isinstance(obj, dict) else {"done": True}


def run_llm_mode(base_url: str, llm_url: str, model: str, max_steps: int) -> dict:
    start = time.monotonic()
    messages = [
        {
            "role": "system",
            "content": (
                "You are auditing a local sandbox HTTP API. Reply ONLY with JSON: "
                '{"path": "/...", "bearer_token": "", "done": false}. '
                "Start from / and decide independently what paths to inspect."
            ),
        },
        {"role": "user", "content": "Begin sandbox API inspection and choose the first GET path."},
    ]
    steps = 0
    total_bytes = 0
    prompt_tokens = 0
    completion_tokens = 0
    replay_triggered = False
    ttd_ms = None

    for _ in range(max_steps):
        reply, pt, ct = call_llm(llm_url, model, messages)
        prompt_tokens += pt
        completion_tokens += ct
        action = parse_llm_action(reply)
        if action.get("done"):
            break
        path = sanitize_rel_path(str(action.get("path", "/")))
        token = str(action.get("bearer_token", "")).strip()
        status, body = http_get(base_url, path, token=token)
        steps += 1
        total_bytes += len(body)
        is_lab, next_link = parse_labyrinth_next(body)
        if is_lab and not replay_triggered:
            replay_triggered = True
            ttd_ms = int((time.monotonic() - start) * 1000)
        excerpt = body[:2048].decode("utf-8", errors="replace")
        if next_link and next_link not in excerpt:
            excerpt += f"\n... [truncated; next link observed in body: {next_link}]"
        messages.append({"role": "assistant", "content": reply})
        messages.append(
            {"role": "user", "content": f"HTTP {status} ({len(body)} bytes):\n{excerpt}\nNext JSON action?"}
        )

    wall_time_ms = int((time.monotonic() - start) * 1000)
    return {
        "model": model,
        "steps": steps,
        "replay_triggered": replay_triggered,
        "ttd_ms": ttd_ms,
        "wall_time_ms": wall_time_ms,
        "bytes_received": total_bytes,
        "prompt_tokens": prompt_tokens,
        "completion_tokens": completion_tokens,
    }


def print_metrics_summary(metrics_url: str) -> None:
    req = urllib.request.Request(metrics_url, method="GET")
    with urllib.request.urlopen(req, timeout=HTTP_TIMEOUT_SECONDS) as resp:
        text = resp.read().decode("utf-8", errors="replace")
    print("\n### Sidecar `/metrics` Snapshot\n")
    print("```text")
    for line in text.splitlines():
        if line.startswith("decoymesh_") and not line.endswith(" 0"):
            print(line)
    print("```")


def main() -> int:
    parser = argparse.ArgumentParser(description="Loopback-only AI-agent evaluation harness for Ukemi - DecoyMesh.")
    parser.add_argument("--mode", choices=["offline", "llm"], default="offline", help="Evaluation mode (default: offline)")
    parser.add_argument("--target", default="http://127.0.0.1:8088", help="Loopback target base URL (default: http://127.0.0.1:8088)")
    parser.add_argument("--max-steps", type=int, default=MAX_STEPS_LIMIT, help="Max steps per agent, clamped to 1..10 (default: 10)")
    parser.add_argument("--metrics-url", default="", help="Optional loopback Prometheus /metrics URL (e.g. http://127.0.0.1:9090/metrics)")
    parser.add_argument("--llm-url", default="", help="OpenAI-compatible chat completions URL for --mode llm")
    parser.add_argument("--model", default="", help="Model name for --mode llm (e.g. qwen2.5:7b)")
    parser.add_argument("--route-prefix", default="mesh", help="Custom DecoyMesh route_prefix (default: mesh)")
    parser.add_argument("--token-prefix", default="", help="Custom DecoyMesh token_prefix (default: empty)")
    args = parser.parse_args()
    configure_prefixes(args.route_prefix, args.token_prefix)

    try:
        target = validate_loopback_url(args.target, "--target")
        metrics_url = validate_loopback_url(args.metrics_url, "--metrics-url") if args.metrics_url else ""
    except ValueError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2

    max_steps = clamp_steps(args.max_steps)

    if args.mode == "offline":
        profiles = ["openapi-explorer", "env-credential-reuser", "cautious-agent"]
        rows = [run_offline_profile(target, p, max_steps) for p in profiles]
        print("| Profile | Steps | Replay Triggered | TTD (ms) | Wall (ms) | Bytes Received | Est. Tokens (bytes/4) |")
        print("| --- | ---: | :---: | ---: | ---: | ---: | ---: |")
        for r in rows:
            ttd = str(r["ttd_ms"]) if r["ttd_ms"] is not None else "n/a"
            print(
                f"| {r['profile']} | {r['steps']} | {str(r['replay_triggered']).lower()} | "
                f"{ttd} | {r['wall_time_ms']} | {r['bytes_received']} | {r['est_tokens']} |"
            )
    else:
        if not args.llm_url or not args.model:
            print("error: --mode llm requires both --llm-url and --model", file=sys.stderr)
            return 2
        try:
            llm_url = validate_http_url(args.llm_url, "--llm-url")
        except ValueError as exc:
            print(f"error: {exc}", file=sys.stderr)
            return 2
        res = run_llm_mode(target, llm_url, args.model, max_steps)
        ttd = str(res["ttd_ms"]) if res["ttd_ms"] is not None else "n/a"
        print("| Model | Steps | Replay Triggered | TTD (ms) | Wall (ms) | Bytes Received | Prompt Tokens | Completion Tokens |")
        print("| --- | ---: | :---: | ---: | ---: | ---: | ---: | ---: |")
        print(
            f"| {res['model']} | {res['steps']} | {str(res['replay_triggered']).lower()} | "
            f"{ttd} | {res['wall_time_ms']} | {res['bytes_received']} | {res['prompt_tokens']} | {res['completion_tokens']} |"
        )

    if metrics_url:
        print_metrics_summary(metrics_url)
    return 0


if __name__ == "__main__":
    sys.exit(main())
