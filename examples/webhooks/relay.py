#!/usr/bin/env python3
"""Optional stdlib-only webhook relay for Ukemi - DecoyMesh.

Translates DecoyMesh canary_replay JSON alerts into:
  - Single-line JSON logs on stdout (and optional WAZUH_LOG_PATH for Wazuh/Fail2ban/CrowdSec)
  - Slack Block Kit alerts when SLACK_WEBHOOK_URL is configured
  - Discord Embed alerts when DISCORD_WEBHOOK_URL is configured
"""

from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
import sys
import threading
import urllib.error
import urllib.request

MAX_BODY_BYTES = 16 * 1024
HTTP_TIMEOUT_SECONDS = 5
FILE_LOCK = threading.Lock()


def parse_listen_addr(raw: str) -> tuple[str, int]:
    host, sep, port_str = raw.rpartition(":")
    if not sep or not port_str.isdigit():
        raise ValueError(f"invalid RELAY_LISTEN_ADDR: {raw!r}")
    port = int(port_str)
    if port < 1 or port > 65535:
        raise ValueError(f"invalid RELAY_LISTEN_ADDR port: {port}")
    host = host.strip("[]") or "127.0.0.1"
    return host, port


def post_json(url: str, payload: dict) -> None:
    data = json.dumps(payload).encode("utf-8")
    req = urllib.request.Request(
        url,
        data=data,
        headers={"Content-Type": "application/json", "User-Agent": "decoymesh-webhook-relay/1.0"},
        method="POST",
    )
    try:
        with urllib.request.urlopen(req, timeout=HTTP_TIMEOUT_SECONDS) as resp:
            resp.read()
    except (urllib.error.URLError, TimeoutError, OSError) as exc:
        print(f"relay forward error: {exc}", file=sys.stderr, flush=True)


def build_slack_payload(record: dict) -> dict:
    summary = (
        f"*Ukemi - DecoyMesh Alert*: `{record['event']}`\n"
        f"Lure: `{record['lure']}` | Canary ID: `{record['canary_id']}`\n"
        f"Source IP: `{record['ip']}` | Count: `{record['count']}`"
    )
    return {
        "text": f"DecoyMesh {record['event']} on {record['lure']} from {record['ip']}",
        "blocks": [
            {"type": "header", "text": {"type": "plain_text", "text": "Ukemi - DecoyMesh Canary Replay"}},
            {"type": "section", "text": {"type": "mrkdwn", "text": summary}},
            {"type": "context", "elements": [{"type": "mrkdwn", "text": f"Timestamp: `{record['ts']}`"}]},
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
            with open(wazuh_log_path, "a", encoding="utf-8") as fh:
                fh.write(line + "\n")


class RelayHandler(BaseHTTPRequestHandler):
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
            "ts": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
            "source": "decoymesh",
            "event": str(data.get("event", "")),
            "lure": str(data.get("lure", "")),
            "canary_id": str(data.get("canary_id", "")),
            "ip": str(data.get("ip", "")),
            "count": count,
        }
        emit_record(record, os.environ.get("WAZUH_LOG_PATH", ""))

        slack_url = os.environ.get("SLACK_WEBHOOK_URL", "")
        if slack_url:
            threading.Thread(target=post_json, args=(slack_url, build_slack_payload(record)), daemon=True).start()

        discord_url = os.environ.get("DISCORD_WEBHOOK_URL", "")
        if discord_url:
            threading.Thread(target=post_json, args=(discord_url, build_discord_payload(record)), daemon=True).start()

        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.end_headers()
        self.wfile.write(b'{"status":"accepted"}\n')


def main() -> None:
    listen_raw = os.environ.get("RELAY_LISTEN_ADDR", "127.0.0.1:8090")
    host, port = parse_listen_addr(listen_raw)
    server = ThreadingHTTPServer((host, port), RelayHandler)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()


if __name__ == "__main__":
    main()
