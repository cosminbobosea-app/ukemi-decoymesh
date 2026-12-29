#!/usr/bin/env python3
"""Optional stdlib-only webhook relay for Ukemi - DecoyMesh.

Translates DecoyMesh canary_replay JSON alerts into:
  - Single-line JSON logs on stdout (and optional WAZUH_LOG_PATH for Wazuh/Fail2ban/CrowdSec)
  - Slack Block Kit alerts when SLACK_WEBHOOK_URL is configured (http/https only)
  - Discord Embed alerts when DISCORD_WEBHOOK_URL is configured (http/https only)
  - Optional HMAC-SHA256 verification when WEBHOOK_SIGNING_SECRET (>= 32 chars) is set
"""

from datetime import datetime, timezone
import hashlib
import hmac
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
import sys
import threading
import time
import urllib.error
import urllib.parse
import urllib.request

MAX_BODY_BYTES = 16 * 1024
HTTP_TIMEOUT_SECONDS = 5
MAX_SKEW_SECONDS = 300
MIN_SECRET_BYTES = 32
SIGNATURE_HEADER = "X-DecoyMesh-Signature"
FILE_LOCK = threading.Lock()
FORWARD_SLOTS = threading.BoundedSemaphore(16)


def parse_listen_addr(raw: str) -> tuple[str, int]:
    host, sep, port_str = raw.rpartition(":")
    if not sep or not port_str.isdigit():
        raise ValueError(f"invalid RELAY_LISTEN_ADDR: {raw!r}")
    port = int(port_str)
    if port < 1 or port > 65535:
        raise ValueError(f"invalid RELAY_LISTEN_ADDR port: {port}")
    host = host.strip("[]") or "127.0.0.1"
    return host, port


def validate_http_url(raw: str, env_name: str) -> str:
    if not raw:
        return ""
    parsed = urllib.parse.urlparse(raw)
    if parsed.scheme not in ("http", "https") or not parsed.hostname:
        raise ValueError(f"{env_name} must use http:// or https:// with a valid host")
    return raw


def load_optional_signing_secret() -> bytes:
    raw = os.environ.get("WEBHOOK_SIGNING_SECRET", "")
    if not raw:
        return b""
    if len(raw) < MIN_SECRET_BYTES:
        raise ValueError(f"WEBHOOK_SIGNING_SECRET must be at least {MIN_SECRET_BYTES} characters")
    return raw.encode("utf-8")


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


_OPENER = urllib.request.build_opener(_NoRedirect)
_REPLAY_CACHE: dict[str, int] = {}
_MAX_REPLAY_CACHE = 1024


def verify_signature(secret: bytes, raw_body: bytes, sig_header: str, now_unix: int | None = None, check_replay: bool = False) -> bool:
    if not secret:
        return True
    if not sig_header:
        return False
    ts_str = ""
    v1_hex = ""
    for part in sig_header.split(","):
        item = part.strip()
        if item.startswith("t="):
            if ts_str:
                return False
            ts_str = item[2:]
        elif item.startswith("v1="):
            if v1_hex:
                return False
            v1_hex = item[3:]
    if not ts_str or not v1_hex:
        return False
    try:
        ts_val = int(ts_str)
    except ValueError:
        return False
    current = int(time.time()) if now_unix is None else now_unix
    if abs(current - ts_val) > MAX_SKEW_SECONDS:
        return False
    expected_hex = hmac.new(secret, ts_str.encode("ascii") + b"." + raw_body, hashlib.sha256).hexdigest()
    if not hmac.compare_digest(expected_hex, v1_hex.lower()):
        return False
    if check_replay:
        with FILE_LOCK:
            for k in [k for k, exp in _REPLAY_CACHE.items() if exp < current]:
                _REPLAY_CACHE.pop(k, None)
            sig_key = f"{ts_str}:{v1_hex.lower()}"
            if sig_key in _REPLAY_CACHE:
                return False
            if len(_REPLAY_CACHE) >= _MAX_REPLAY_CACHE:
                _REPLAY_CACHE.pop(next(iter(_REPLAY_CACHE)), None)
            _REPLAY_CACHE[sig_key] = current + MAX_SKEW_SECONDS
    return True


def post_json(url: str, payload: dict) -> None:
    try:
        data = json.dumps(payload).encode("utf-8")
        req = urllib.request.Request(
            url,
            data=data,
            headers={"Content-Type": "application/json", "User-Agent": "decoymesh-webhook-relay/1.0"},
            method="POST",
        )
        with _OPENER.open(req, timeout=HTTP_TIMEOUT_SECONDS) as resp:
            resp.read(4096)
    except (urllib.error.URLError, TimeoutError, OSError) as exc:
        print(f"relay forward error: {exc}", file=sys.stderr, flush=True)
    finally:
        FORWARD_SLOTS.release()


def spawn_forward(url: str, payload: dict) -> None:
    if not url:
        return
    if not FORWARD_SLOTS.acquire(blocking=False):
        print("relay forward dropped: concurrency slots exhausted", file=sys.stderr, flush=True)
        return
    try:
        threading.Thread(target=post_json, args=(url, payload), daemon=True).start()
    except BaseException:
        FORWARD_SLOTS.release()
        raise


def sanitize_slack_mrkdwn(val: object) -> str:
    s = str(val).replace("\r", " ").replace("\n", " ").replace("`", "'")
    return s.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")


def build_slack_payload(record: dict) -> dict:
    ev = sanitize_slack_mrkdwn(record["event"])
    lure = sanitize_slack_mrkdwn(record["lure"])
    cid = sanitize_slack_mrkdwn(record["canary_id"])
    ip = sanitize_slack_mrkdwn(record["ip"])
    ts = sanitize_slack_mrkdwn(record["ts"])
    summary = (
        f"*Ukemi - DecoyMesh Alert*: `{ev}`\n"
        f"Lure: `{lure}` | Canary ID: `{cid}`\n"
        f"Source IP: `{ip}` | Count: `{record['count']}`"
    )
    return {
        "text": f"DecoyMesh {ev} on {lure} from {ip}",
        "blocks": [
            {"type": "header", "text": {"type": "plain_text", "text": "Ukemi - DecoyMesh Canary Replay"}},
            {"type": "section", "text": {"type": "mrkdwn", "text": summary}},
            {"type": "context", "elements": [{"type": "mrkdwn", "text": f"Timestamp: `{ts}`"}]},
        ],
    }


def build_discord_payload(record: dict) -> dict:
    return {
        "embeds": [
            {
                "title": "Ukemi - DecoyMesh Canary Replay",
                "color": 15158332,
                "fields": [
                    {"name": "Event", "value": str(record["event"]), "inline": True},
                    {"name": "Lure", "value": str(record["lure"]), "inline": True},
                    {"name": "Count", "value": str(record["count"]), "inline": True},
                    {"name": "Canary ID", "value": str(record["canary_id"]), "inline": True},
                    {"name": "Source IP", "value": str(record["ip"]), "inline": True},
                ],
                "timestamp": record["ts"],
            }
        ]
    }


def emit_record(record: dict, wazuh_log_path: str) -> None:
    line = json.dumps(record, separators=(",", ":"))
    with FILE_LOCK:
        print(line, flush=True)
        if wazuh_log_path:
            flags = os.O_APPEND | os.O_CREAT | os.O_WRONLY | getattr(os, "O_NOFOLLOW", 0)
            fd = os.open(wazuh_log_path, flags, 0o600)
            with os.fdopen(fd, "a", encoding="utf-8") as fh:
                fh.write(line + "\n")


def make_handler(secret: bytes, slack_url: str, discord_url: str, wazuh_log_path: str = "") -> type[BaseHTTPRequestHandler]:
    class RelayHandler(BaseHTTPRequestHandler):
        timeout = 5

        def log_message(self, fmt: str, *args) -> None:
            return

        def do_POST(self) -> None:
            try:
                length = int(self.headers.get("Content-Length", "0"))
            except ValueError:
                self.send_error(400, "invalid Content-Length")
                return
            if length <= 0 or length > MAX_BODY_BYTES:
                self.send_error(413 if length > MAX_BODY_BYTES else 400, "invalid body size")
                return
            raw = self.rfile.read(length)
            if len(raw) != length:
                self.send_error(400, "truncated request body")
                return
            if not verify_signature(secret, raw, self.headers.get(SIGNATURE_HEADER, ""), check_replay=True):
                self.send_error(401, "invalid or expired webhook signature")
                return
            try:
                data = json.loads(raw.decode("utf-8"))
            except (UnicodeDecodeError, json.JSONDecodeError):
                self.send_error(400, "invalid JSON")
                return
            if not isinstance(data, dict) or not data.get("event") or not data.get("ip"):
                self.send_error(400, "missing required alert fields")
                return
            try:
                count = int(data.get("count", 1))
            except (TypeError, ValueError):
                self.send_error(400, "invalid count field")
                return

            record = {
                "ts": str(data.get("ts") or datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")),
                "source": "decoymesh",
                "event": str(data.get("event", "")),
                "lure": str(data.get("lure", "")),
                "canary_id": str(data.get("canary_id", "")),
                "ip": str(data.get("ip", "")),
                "count": count,
                "severity": str(data.get("severity", "")),
                "method": str(data.get("method", "")),
                "path": str(data.get("path", "")),
                "ua": str(data.get("ua", "")),
            }
            emit_record(record, wazuh_log_path)
            spawn_forward(slack_url, build_slack_payload(record))
            spawn_forward(discord_url, build_discord_payload(record))

            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.end_headers()
            self.wfile.write(b'{"status":"accepted"}\n')

    return RelayHandler


class BoundedThreadingHTTPServer(ThreadingHTTPServer):
    """ThreadingHTTPServer capped at 32 concurrent active requests."""

    def __init__(self, server_address, handler_cls, max_active: int = 32):
        super().__init__(server_address, handler_cls)
        self._slots = threading.BoundedSemaphore(max_active)

    def process_request(self, request, client_address) -> None:
        if not self._slots.acquire(blocking=False):
            try:
                request.sendall(b"HTTP/1.1 503 Service Unavailable\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
            except OSError:
                pass
            self.shutdown_request(request)
            return
        try:
            super().process_request(request, client_address)
        except BaseException:
            self._slots.release()
            raise

    def process_request_thread(self, request, client_address) -> None:
        try:
            super().process_request_thread(request, client_address)
        finally:
            self._slots.release()


def main() -> None:
    try:
        secret = load_optional_signing_secret()
        slack_url = validate_http_url(os.environ.get("SLACK_WEBHOOK_URL", ""), "SLACK_WEBHOOK_URL")
        discord_url = validate_http_url(os.environ.get("DISCORD_WEBHOOK_URL", ""), "DISCORD_WEBHOOK_URL")
        wazuh_log_path = os.environ.get("WAZUH_LOG_PATH", "")
        host, port = parse_listen_addr(os.environ.get("RELAY_LISTEN_ADDR", "127.0.0.1:8090"))
    except ValueError as exc:
        print(f"relay startup error: {exc}", file=sys.stderr, flush=True)
        sys.exit(1)
    if not secret:
        print("WARNING: WEBHOOK_SIGNING_SECRET is unset; accepting unsigned webhooks (loopback only recommended)", file=sys.stderr, flush=True)
    server = BoundedThreadingHTTPServer((host, port), make_handler(secret, slack_url, discord_url, wazuh_log_path))
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()


if __name__ == "__main__":
    main()
