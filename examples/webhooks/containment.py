#!/usr/bin/env python3
"""Reference HMAC-verified webhook containment receiver for Ukemi - DecoyMesh.

Verifies X-DecoyMesh-Signature (t=<unix>,v1=<hex_hmac_sha256(t + "." + raw_body)>)
against the exact raw HTTP request body bytes before parsing JSON.
"""

import hashlib
import hmac
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
import sys
import threading
import time

MAX_BODY_BYTES = 16 * 1024
MAX_SKEW_SECONDS = 300
MIN_SECRET_BYTES = 32
SIGNATURE_HEADER = "X-DecoyMesh-Signature"


def parse_listen_addr(raw: str) -> tuple[str, int]:
    host, sep, port_str = raw.rpartition(":")
    if not sep or not port_str.isdigit():
        raise ValueError(f"invalid CONTAINMENT_LISTEN_ADDR: {raw!r}")
    port = int(port_str)
    if port < 1 or port > 65535:
        raise ValueError(f"invalid CONTAINMENT_LISTEN_ADDR port: {port}")
    return host.strip("[]") or "127.0.0.1", port


def load_signing_secret() -> bytes:
    raw = os.environ.get("WEBHOOK_SIGNING_SECRET", "")
    if len(raw) < MIN_SECRET_BYTES:
        raise ValueError(f"WEBHOOK_SIGNING_SECRET must be at least {MIN_SECRET_BYTES} characters")
    return raw.encode("utf-8")


_REPLAY_CACHE: dict[str, int] = {}
_MAX_REPLAY_CACHE = 1024


def verify_signature(secret: bytes, raw_body: bytes, sig_header: str, now_unix: int | None = None, check_replay: bool = False) -> bool:
    if not secret or not sig_header:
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
    signed_payload = ts_str.encode("ascii") + b"." + raw_body
    expected_hex = hmac.new(secret, signed_payload, hashlib.sha256).hexdigest()
    if not hmac.compare_digest(expected_hex, v1_hex.lower()):
        return False
    if check_replay:
        for k in [k for k, exp in _REPLAY_CACHE.items() if exp < current]:
            _REPLAY_CACHE.pop(k, None)
        sig_key = f"{ts_str}:{v1_hex.lower()}"
        if sig_key in _REPLAY_CACHE:
            return False
        if len(_REPLAY_CACHE) >= _MAX_REPLAY_CACHE:
            _REPLAY_CACHE.pop(next(iter(_REPLAY_CACHE)), None)
        _REPLAY_CACHE[sig_key] = current + MAX_SKEW_SECONDS
    return True


def handle_critical_breach(payload: dict) -> dict:
    # Replace with your incident-response action (revoke session, page on-call, update WAF/bouncer).
    return {
        "action": "containment_triggered",
        "severity": "critical",
        "source": str(payload.get("lure", "")),
        "ip": str(payload.get("ip", "")),
        "canary_id": str(payload.get("canary_id", "")),
        "event": str(payload.get("event", "")),
        "ts": str(payload.get("ts", "")),
    }


import threading

_LOG_LOCK = threading.Lock()


def append_audit_log(log_path: str, decision: dict) -> None:
    line = json.dumps(decision, separators=(",", ":"))
    with _LOG_LOCK:
        print(line, flush=True)
        if log_path and decision.get("action") == "containment_triggered":
            with open(log_path, "a", encoding="utf-8") as fh:
                fh.write(line + "\n")


def make_handler(secret: bytes, log_path: str = "") -> type[BaseHTTPRequestHandler]:
    class ContainmentHandler(BaseHTTPRequestHandler):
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

            raw_body = self.rfile.read(length)
            if len(raw_body) != length:
                self.send_error(400, "truncated request body")
                return
            sig = self.headers.get(SIGNATURE_HEADER, "")
            if not verify_signature(secret, raw_body, sig, check_replay=True):
                self.send_error(401, "invalid or expired webhook signature")
                return

            try:
                payload = json.loads(raw_body.decode("utf-8"))
            except (UnicodeDecodeError, json.JSONDecodeError):
                self.send_error(400, "invalid JSON")
                return
            if not isinstance(payload, dict) or not payload.get("event"):
                self.send_error(400, "missing required event field")
                return

            if payload.get("severity") == "critical":
                decision = handle_critical_breach(payload)
            else:
                decision = {
                    "action": "observe_only",
                    "severity": str(payload.get("severity", "high")),
                    "source": str(payload.get("lure", "")),
                    "event": str(payload.get("event", "")),
                    "ts": str(payload.get("ts", "")),
                }

            append_audit_log(log_path, decision)
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.end_headers()
            self.wfile.write(b'{"status":"verified"}\n')

    return ContainmentHandler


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
        secret = load_signing_secret()
        log_path = os.environ.get("CONTAINMENT_LOG_PATH", "")
        host, port = parse_listen_addr(os.environ.get("CONTAINMENT_LISTEN_ADDR", "127.0.0.1:8091"))
    except ValueError as exc:
        print(f"containment startup error: {exc}", file=sys.stderr, flush=True)
        sys.exit(1)

    server = BoundedThreadingHTTPServer((host, port), make_handler(secret, log_path))
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()


if __name__ == "__main__":
    main()
