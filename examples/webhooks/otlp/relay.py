#!/usr/bin/env python3
"""Relay DecoyMesh canary webhook payloads to an OTLP/HTTP JSON logs endpoint.

Standard library only. Configuration comes from environment variables:
  OTLP_ENDPOINT          required, http:// or https:// e.g. http://localhost:4318/v1/logs
  OTLP_AUTH_HEADER       optional, e.g. "Authorization: Bearer <token>"
  WEBHOOK_SIGNING_SECRET optional (>= 32 chars) to verify X-DecoyMesh-Signature
  RELAY_PORT             optional listen port (default 8899)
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
import urllib.parse
import urllib.request

MAX_BODY = 16 * 1024
TIMEOUT = 5
MAX_SKEW_SECONDS = 300
MIN_SECRET_BYTES = 32
SIGNATURE_HEADER = "X-DecoyMesh-Signature"
SEVERITY = {"low": (9, "INFO"), "medium": (13, "WARN"), "high": (17, "ERROR"), "critical": (21, "FATAL")}


def validate_endpoint(raw: str) -> str:
    parsed = urllib.parse.urlparse(raw)
    if parsed.scheme not in ("http", "https") or not parsed.hostname:
        raise ValueError("OTLP_ENDPOINT must use http:// or https:// with a valid host")
    return raw


def load_optional_secret() -> bytes:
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
    expected = hmac.new(secret, ts_str.encode("ascii") + b"." + raw_body, hashlib.sha256).hexdigest()
    if not hmac.compare_digest(expected, v1_hex.lower()):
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


def attr(key, value):
    if isinstance(value, bool):
        return {"key": key, "value": {"boolValue": value}}
    if isinstance(value, int):
        return {"key": key, "value": {"intValue": str(value)}}
    return {"key": key, "value": {"stringValue": str(value)}}


def to_otlp(payload):
    number, text = SEVERITY.get(str(payload.get("severity", "")).lower(), (9, "INFO"))
    ts = payload.get("ts")
    try:
        nanos = str(int(datetime.fromisoformat(str(ts).replace("Z", "+00:00")).timestamp() * 1e9))
    except (TypeError, ValueError):
        nanos = str(int(datetime.now(timezone.utc).timestamp() * 1e9))
    fields = ("event", "lure", "canary_id", "ip", "count", "severity", "method", "path", "ua")
    record = {
        "timeUnixNano": nanos,
        "severityNumber": number,
        "severityText": text,
        "body": {"stringValue": "DecoyMesh canary replay: " + str(payload.get("event", "canary_replay"))},
        "attributes": [attr(k, payload[k]) for k in fields if k in payload],
    }
    return {"resourceLogs": [{"resource": {"attributes": [attr("service.name", "decoymesh-webhook-relay")]}, "scopeLogs": [{"scope": {"name": "decoymesh.otlp-relay"}, "logRecords": [record]}]}]}


def make_handler(endpoint: str, secret: bytes) -> type[BaseHTTPRequestHandler]:
    class Handler(BaseHTTPRequestHandler):
        timeout = 5

        def do_POST(self):
            try:
                length = int(self.headers.get("Content-Length") or 0)
            except ValueError:
                self.send_response(400)
                self.end_headers()
                return
            if length <= 0 or length > MAX_BODY:
                self.send_response(413 if length > MAX_BODY else 400)
                self.end_headers()
                return
            raw = self.rfile.read(length)
            if len(raw) != length:
                self.send_response(400)
                self.end_headers()
                return
            if not verify_signature(secret, raw, self.headers.get(SIGNATURE_HEADER, ""), check_replay=True):
                self.send_response(401)
                self.end_headers()
                return
            try:
                payload = json.loads(raw.decode("utf-8"))
                body = json.dumps(to_otlp(payload)).encode()
                headers = {"Content-Type": "application/json"}
                auth = os.environ.get("OTLP_AUTH_HEADER", "")
                if auth:
                    if "\r" in auth or "\n" in auth or ":" not in auth:
                        raise ValueError("invalid OTLP_AUTH_HEADER format")
                    name, value = auth.split(":", 1)
                    headers[name.strip()] = value.strip()
                request = urllib.request.Request(endpoint, data=body, headers=headers, method="POST")
                with _OPENER.open(request, timeout=TIMEOUT) as response:
                    response.read()
            except Exception as exc:  # keep the webhook sender retrying
                print("relay failed:", exc, file=sys.stderr)
                self.send_response(502)
                self.end_headers()
                return
            self.send_response(204)
            self.end_headers()

        def log_message(self, *args):
            pass

    return Handler


class BoundedThreadingHTTPServer(ThreadingHTTPServer):
    """ThreadingHTTPServer capped at 32 concurrent active requests."""

    def __init__(self, server_address, handler_cls, max_active=32):
        super().__init__(server_address, handler_cls)
        self._slots = threading.BoundedSemaphore(max_active)

    def process_request(self, request, client_address):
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

    def process_request_thread(self, request, client_address):
        try:
            super().process_request_thread(request, client_address)
        finally:
            self._slots.release()


if __name__ == "__main__":
    try:
        ep = validate_endpoint(os.environ.get("OTLP_ENDPOINT", ""))
        sec = load_optional_secret()
        port = int(os.environ.get("RELAY_PORT", "8899"))
        if port < 1 or port > 65535:
            raise ValueError(f"invalid RELAY_PORT: {port}")
    except ValueError as exc:
        sys.exit(str(exc))
    if not sec:
        print("WARNING: WEBHOOK_SIGNING_SECRET is unset; accepting unsigned webhooks (loopback only recommended)", file=sys.stderr, flush=True)
    BoundedThreadingHTTPServer(("127.0.0.1", port), make_handler(ep, sec)).serve_forever()
