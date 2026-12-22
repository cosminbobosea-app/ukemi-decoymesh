# Webhook Relay Examples (Slack, Discord, Wazuh)

`relay.py` is an optional Python 3 standard-library-only HTTP relay that accepts **Ukemi - DecoyMesh** `canary_replay` and `canary_replay_summary` webhook POSTs without modifying `dm/alerts.go`.

## Features

- Zero third-party Python dependencies (`http.server`, `urllib.request`, `json`, `os`).
- Enforces a `16 KiB` maximum POST body size and a `5s` outbound HTTP timeout.
- Emits single-line structured JSON to `stdout` and optionally appends to `WAZUH_LOG_PATH` (ready for Wazuh, Fail2ban, or CrowdSec).
- Optionally forwards formatted alerts to **Slack** (Block Kit) and/or **Discord** (Embeds).

## Environment Variables

Keep all webhook URLs out of version control and inject them strictly through environment variables or a secret manager:

| Variable | Default | Description |
| --- | --- | --- |
| `RELAY_LISTEN_ADDR` | `127.0.0.1:8090` | Loopback bind address for incoming DecoyMesh alerts |
| `WAZUH_LOG_PATH` | *(unset)* | Optional file path for appending single-line JSON alerts (for Wazuh, Fail2ban, or CrowdSec) |
| `SLACK_WEBHOOK_URL` | *(unset)* | Optional Slack incoming webhook URL (Block Kit format) |
| `DISCORD_WEBHOOK_URL` | *(unset)* | Optional Discord webhook URL (Embed format) |

## Quick Start

1. Start the relay on loopback:

```bash
export RELAY_LISTEN_ADDR="127.0.0.1:8090"
export WAZUH_LOG_PATH="/var/log/decoymesh/alerts.json"
export SLACK_WEBHOOK_URL="https://hooks.slack.com/services/REPLACE/WITH/ENV"
python3 examples/webhooks/relay.py
```

2. Point DecoyMesh's `WEBHOOK_URL` at the relay:

```bash
export WEBHOOK_URL="http://127.0.0.1:8090/alert"
```

## Wazuh Log Ingestion

Point a Wazuh `<localfile>` block at `WAZUH_LOG_PATH` with `<log_format>json</log_format>`:

```xml
<localfile>
  <log_format>json</log_format>
  <location>/var/log/decoymesh/alerts.json</location>
</localfile>
```

Because DecoyMesh alerts carry raw client IPs for incident response, restrict file permissions on `WAZUH_LOG_PATH` (e.g., `chmod 640`) and enforce a bounded retention/logrotate policy (e.g., 30 days).

## Signed Containment Receiver (`containment.py`)

`containment.py` is a Python 3 stdlib-only reference receiver for **v1.8.0+ signed action webhooks** (with optional append-only JSONL audit logging via `CONTAINMENT_LOG_PATH` added in `v2.0.0`). When `WEBHOOK_SIGNING_SECRET` (`>= 32` chars) is set on the `dm` sidecar, every outbound webhook POST carries:

```text
X-DecoyMesh-Signature: t=<unix_seconds>,v1=<hex_hmac_sha256(t + "." + raw_body)>
```

`containment.py` verifies that signature against the **exact raw request body bytes** (never re-serialized JSON) using `hmac.compare_digest` with a `300s` replay window, rejecting unsigned, tampered, or stale requests with `401 Unauthorized`.

| Variable | Default | Description |
| --- | --- | --- |
| `CONTAINMENT_LISTEN_ADDR` | `127.0.0.1:8091` | Loopback bind address for signed DecoyMesh webhooks |
| `WEBHOOK_SIGNING_SECRET` | *(required)* | Shared secret (`>= 32` chars) matching the `dm` sidecar |

```bash
export WEBHOOK_SIGNING_SECRET="$(openssl rand -hex 32)"
export CONTAINMENT_LISTEN_ADDR="127.0.0.1:8091"
python3 examples/webhooks/containment.py
```

By design, `containment.py` triggers `handle_critical_breach` strictly when `severity == "critical"` (out-of-band `seeded_sources`), and logs `"high"` HTTP lure alerts as `observe_only`.

