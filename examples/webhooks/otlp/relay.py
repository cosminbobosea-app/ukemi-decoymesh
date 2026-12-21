#!/usr/bin/env python3
"""Relay DecoyMesh canary webhook payloads to an OTLP/HTTP JSON logs endpoint.

Standard library only. Configuration comes from environment variables:
  OTLP_ENDPOINT   required, e.g. http://localhost:4318/v1/logs
  OTLP_AUTH_HEADER optional, e.g. "Authorization: Bearer <token>"
  RELAY_PORT      optional listen port (default 8899)
"""
import json
import os
import sys
import urllib.request
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, HTTPServer

MAX_BODY = 16 * 1024
TIMEOUT = 5
SEVERITY = {"low": (9, "INFO"), "medium": (13, "WARN"), "high": (17, "ERROR"), "critical": (21, "FATAL")}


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


class Handler(BaseHTTPRequestHandler):
    def do_POST(self):
        length = int(self.headers.get("Content-Length") or 0)
        if length <= 0 or length > MAX_BODY:
            self.send_response(413)
            self.end_headers()
            return
        try:
            payload = json.loads(self.rfile.read(length))
            body = json.dumps(to_otlp(payload)).encode()
            headers = {"Content-Type": "application/json"}
            auth = os.environ.get("OTLP_AUTH_HEADER", "")
            if ":" in auth:
                name, value = auth.split(":", 1)
                headers[name.strip()] = value.strip()
            request = urllib.request.Request(os.environ["OTLP_ENDPOINT"], data=body, headers=headers, method="POST")
            with urllib.request.urlopen(request, timeout=TIMEOUT) as response:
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


if __name__ == "__main__":
    if not os.environ.get("OTLP_ENDPOINT"):
        sys.exit("OTLP_ENDPOINT is required, e.g. http://localhost:4318/v1/logs")
    port = int(os.environ.get("RELAY_PORT", "8899"))
    HTTPServer(("127.0.0.1", port), Handler).serve_forever()
