# IPS & SOC Integrations (Fail2ban and CrowdSec)

This directory contains ready-to-use templates for automatically banning confirmed canary-replay sources with **Fail2ban** or **CrowdSec**.

## Privacy Architecture (Read First)

By design, **Ukemi - DecoyMesh** enforces a strict separation between operational `stdout` logs and incident-response webhook alerts:

- **`dm` `stdout` (`slog` JSON):** Intentionally emits daily-rotating HMAC-SHA256 `ip_hash` pseudonyms and **never** logs raw client IP addresses, full canary tokens, cursors, or secrets.
- **Webhook payloads (`WEBHOOK_URL`):** Emit raw client IP addresses (`"ip"`) strictly on verified `canary_replay` / `canary_replay_summary` events for incident response.

Because `dm` `stdout` does not contain raw IPs, IP-banning tools **must consume the JSON log file written by `examples/webhooks/relay.py` (`WAZUH_LOG_PATH`, e.g., `/var/log/decoymesh/alerts.json`)** rather than `dm` `stdout`.

## Fail2ban

1. Run `examples/webhooks/relay.py` with `WAZUH_LOG_PATH=/var/log/decoymesh/alerts.json` and point `WEBHOOK_URL=http://127.0.0.1:8090/alert`.
2. Copy the filter and jail files:

```bash
sudo cp examples/integrations/fail2ban/filter.d/decoymesh-webhook.conf /etc/fail2ban/filter.d/
sudo cp examples/integrations/fail2ban/jail.d/decoymesh.local /etc/fail2ban/jail.d/
```

3. Verify the regex against a sample log and reload Fail2ban:

```bash
sudo fail2ban-regex /var/log/decoymesh/alerts.json /etc/fail2ban/filter.d/decoymesh-webhook.conf
sudo systemctl reload fail2ban
```

## CrowdSec

1. Copy the parser and scenario into your local CrowdSec configuration:

```bash
sudo cp examples/integrations/crowdsec/parsers/s01-parse/decoymesh-webhook.yaml /etc/crowdsec/parsers/s01-parse/
sudo cp examples/integrations/crowdsec/scenarios/decoymesh-canary-replay.yaml /etc/crowdsec/scenarios/
```

2. Add an acquisition entry (e.g., `/etc/crowdsec/acquis.d/decoymesh.yaml`) pointing to your webhook relay log with `type: decoymesh`:

```yaml
filenames:
  - /var/log/decoymesh/alerts.json
labels:
  type: decoymesh
```

3. Reload CrowdSec and inspect decisions (`cscli decisions list`). Restrict permissions on `/var/log/decoymesh/alerts.json` (`chmod 640`) and rotate logs on a bounded retention schedule.
