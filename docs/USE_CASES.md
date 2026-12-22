# Real-World Production Use Cases

This guide provides six copy-paste-ready deployment playbooks for **Ukemi - DecoyMesh** (`v2.1.0`). Every scenario operates strictly defensively, uses only the Go standard library sidecar (`0` external dependencies), and keeps real application traffic untouched.

- [Scenario 1: Catching Autonomous AI Recon Agents on a Public SaaS API](#scenario-1-catching-autonomous-ai-recon-agents-on-a-public-saas-api)
- [Scenario 2: Detecting Silent SQL Injection or Stolen Database Backups](#scenario-2-detecting-silent-sql-injection-or-stolen-database-backups)
- [Scenario 3: Detecting Compromised Git Repos, CI/CD Pipelines, or Developer Machines](#scenario-3-detecting-compromised-git-repos-cicd-pipelines-or-developer-machines)
- [Scenario 4: Zero-False-Positive Auto-Banning with relay.py, Fail2ban, and CrowdSec](#scenario-4-zero-false-positive-auto-banning-with-relaypy-fail2ban-and-crowdsec)
- [Scenario 5: Hardened Kubernetes Sidecar with Prometheus Alerting and Zero-Downtime Rotation](#scenario-5-hardened-kubernetes-sidecar-with-prometheus-alerting-and-zero-downtime-rotation)
- [Scenario 6: Machine-Speed Containment and Real-Route Protection (X) with morluto/rea + Ghidra](#scenario-6-machine-speed-containment-and-real-route-protection-x-with-morlutorea--ghidra)

---

## Scenario 1: Catching Autonomous AI Recon Agents on a Public SaaS API

### Who Uses It

API platform teams, SaaS startups, and DevSecOps engineers operating public REST or GraphQL APIs that face automated discovery scanners and autonomous AI reconnaissance agents.

### What Threat It Catches

Multi-step agents that enumerate exposed specification and configuration files (`/openapi.json`, `/.well-known/openid-configuration`, `/.aws/credentials`, `/actuator/env`, `/.env`, `/.git/config`), extract discovered bearer tokens, and immediately replay them against internal API endpoints.

### Setup Steps

1. **Generate secrets and select the AI-agent OpenAPI lure pack (from `dm/`):**

```bash
export DECOY_SECRET="$(openssl rand -hex 32)"
export EDGE_KEY="$(openssl rand -hex 32)"
export LISTEN_ADDR="127.0.0.1:8080"
export WEBHOOK_URL="https://your-siem.example/hooks/decoymesh"
export LURES_CONFIG="$(pwd)/../examples/lures/ai-agent-openapi.json"
```

The pack in [`examples/lures/ai-agent-openapi.json`](../examples/lures/ai-agent-openapi.json) configures polymorphic JSON schemas, neutral state-machine breadcrumbs, and a bounded replay micro-tarpit:

```json
"schema_style": "auto",
"breadcrumbs": true,
"replay_delay_ms": 400
```

2. **Validate for 7 days in `-shadow` mode before enforcing:**

```bash
export APP_ADDR="127.0.0.1:3000" DECOY_ADDR="127.0.0.1:8080" LISTEN_PORT="80"
./dm -nginx -shadow | envsubst '${APP_ADDR} ${DECOY_ADDR} ${LISTEN_PORT} ${EDGE_KEY}' > /etc/nginx/conf.d/decoy-shadow.conf
chmod 600 /etc/nginx/conf.d/decoy-shadow.conf
nginx -t && nginx -s reload
```

Inspect `/var/log/nginx/decoy_shadow.log` over 7 days to confirm zero legitimate clients request any path defined in `lures.json`. (The same `-shadow` workflow works with `./dm -caddy -shadow` and `./dm -traefik -shadow`.)

3. **Switch to enforce mode and start the sidecar:**

```bash
./dm -nginx | envsubst '${APP_ADDR} ${DECOY_ADDR} ${LISTEN_PORT} ${EDGE_KEY}' > /etc/nginx/conf.d/decoy.conf
chmod 600 /etc/nginx/conf.d/decoy.conf
nginx -t && nginx -s reload
./dm
```

### What Happens When Triggered

1. The agent fetches `/openapi.json` (served by DecoyMesh with HTTP `200`, zero alert noise, and no tarpit delay).
2. Inside the spec, it finds the synthetic `serviceBearer` token (`{{CANARY_TOKEN}}`) and the installation-unique internal prefix `/mesh-<8-hex>/v1`.
3. The agent replays that Bearer token against `/mesh-<8-hex>/v1/accounts/export` (or any path under `/mesh-<8-hex>/`).
4. DecoyMesh verifies the HMAC-SHA256 signature and 30-day TTL, immediately queues a `canary_replay` webhook alert (`"lure": "openapi-spec"`), waits a deterministic jittered delay in `[200 ms, 400 ms]` inside the bounded 32-slot micro-tarpit (releasing instantly if the client disconnects), and returns an `8-32 KiB` polymorphic JSON node with `2-3` AES-256-GCM cursor links (`classic`, `rest_cursor`, `cloud_list`, `graphql_relay`, or `hal_links` selected deterministically via HMAC).
5. Because background noise scanners never replay valid tokens, your webhook channel stays silent on port scans while catching multi-step agent exploitation in real time and making the agent spend tool calls and wall-clock time traversing synthetic state-machine records (zero prompt injection, capped at 20 steps and `8 MiB/min` global egress).

---

## Scenario 2: Detecting Silent SQL Injection or Stolen Database Backups

### Who Uses It

Backend engineering, DBA, and security teams protecting relational databases (PostgreSQL, MySQL) that store API keys, service accounts, or integration tokens.

### What Threat It Catches

Silent SQL injection exfiltration, compromised read replicas, leaked database snapshots, or insider access to production backups where an attacker dumps credential tables without triggering WAF rules or application errors.

### Setup Steps

1. **Declare a dedicated seeded source in `lures.json`:**

```json
{
  "version": 1,
  "seeded_sources": [
    "prod-db-api-keys"
  ],
  "lures": [
    {
      "id": "env-prod",
      "path": "/.env",
      "method": "GET",
      "status": 200,
      "canary": {"inject": true, "placeholder": "{{CANARY_TOKEN}}"},
      "body_lines": ["SERVICE_TOKEN={{CANARY_TOKEN}}"]
    }
  ]
}
```

2. **Mint a stateless out-of-band canary token for that source:**

```bash
export DECOY_SECRET="$(openssl rand -hex 32)"
export LURES_CONFIG="$(pwd)/lures.json"
./dm -mint prod-db-api-keys -host api.example.com
```

Example JSON output (no database lookup or `EDGE_KEY` required at mint time):

```json
{
  "source": "prod-db-api-keys",
  "token": "<minted-canary-token>",
  "auth_header": "Authorization: Bearer <minted-canary-token>",
  "internal_url": "https://api.example.com/mesh-<8-hex>/v1/token/verify",
  "ttl_days": 30
}
```

3. **Plant the synthetic row in a dummy service account record:**

```sql
-- PostgreSQL / MySQL example (use the real minted token and internal_url)
INSERT INTO api_keys (name, owner_email, api_endpoint, token_value, is_active)
VALUES (
  'legacy-billing-sync',
  'svc-billing-internal@example.com',
  'https://api.example.com/mesh-<8-hex>/v1/token/verify',
  '<minted-canary-token>',
  true
);
```

No real user or automated job should ever query or use this row. Set `defaults.canary_ttl_hours` up to `2160` (90 days) in `lures.json` if you want longer-lived backup tripwires.

### Why Planted DB Canaries Stay Stable

DecoyMesh allocates byte codes deterministically in opposite directions within the `252`-slot combined budget (`custom lures + seeded_sources <= 252`):

- Built-in lures occupy fixed low codes (`1=env`, `2=git-config`, `3=mesh-api`).
- Custom HTTP lures grow **bottom-up** (`4, 5, ...`).
- `seeded_sources` grow **top-down** (`255, 254, ...`).

Because `prod-db-api-keys` receives code `255` from the top end, adding new HTTP lures to `lures.json` later never shifts the byte code or breaks attribution of canary rows already planted in your database.

> **Append-only rule:** Always **append** new entries at the end of `seeded_sources` (and custom `lures`). Never reorder or delete an earlier `seeded_sources` entry while tokens minted from it remain live—shifting indices reassigns byte codes (`255, 254, ...`) and breaks attribution for already-planted tokens. If you retire a source, leave its name in place as a reserved slot or rotate `DECOY_SECRET` after all old tokens expire.

### What Happens When Triggered

When an attacker extracts the table via SQLi or a stolen dump and tests the credential against `internal_url` (or any `/mesh-<8-hex>/` endpoint), DecoyMesh verifies the HMAC signature and immediately fires a high-confidence webhook alert attributing the exact table source:

```json
{
  "event": "canary_replay",
  "lure": "prod-db-api-keys",
  "canary_id": "<12-hex-id>",
  "ip": "203.0.113.42",
  "count": 1
}
```

If Prometheus `/metrics` is enabled, `decoymesh_canary_replays_total{lure="prod-db-api-keys"}` increments immediately, while `dm` `stdout` records only the daily-rotating `ip_hash` pseudonym.

---

## Scenario 3: Detecting Compromised Git Repos, CI/CD Pipelines, or Developer Machines

### Who Uses It

Platform security and engineering teams protecting source repositories, GitHub Actions / GitLab CI runners, and developer workstations where credentials often live in environment variables or local `.env` files.

### What Threat It Catches

Leaked repository secrets, compromised CI/CD runner environments, supply-chain dependency attacks that harvest `process.env` / `.env.*` files, or stolen developer laptops.

### Setup Steps

1. **Register one seeded source per blast radius in `lures.json`:**

```json
"seeded_sources": [
  "github-ci-runner",
  "dev-env-canary"
]
```

2. **Mint a unique token for each environment:**

```bash
export DECOY_SECRET="$(openssl rand -hex 32)"
export LURES_CONFIG="$(pwd)/lures.json"

./dm -mint github-ci-runner -host api.example.com
./dm -mint dev-env-canary -host api.example.com
```

3. **Plant the synthetic credentials with zero database state:**

- **GitHub Actions / GitLab CI:** Store the minted `token` and `internal_url` as repository/group variables (e.g., `INTERNAL_AUDIT_API_URL` and `INTERNAL_AUDIT_TOKEN`) that no legitimate workflow step calls.
- **Developer machines / staging repos:** Place a decoy `.env.staging` file containing realistic variable names pointing to `internal_url` and `token`. Ensure legitimate scripts never load `.env.staging`.

```text
# .env.staging (decoy credential — never used by application code)
INTERNAL_AUDIT_API_URL=https://api.example.com/mesh-<8-hex>/v1/token/verify
INTERNAL_AUDIT_TOKEN=<minted-canary-token>
```

Keep `DECOY_SECRET` exclusively in your running `dm` sidecar and secret manager (never on developer laptops or CI runners).

### What Happens When Triggered

Because verification is entirely stateless via HMAC-SHA256, you do not maintain any token database or sync job. The moment an attacker exfiltrates the CI environment or `.env.staging` file and replays the token against your edge:

- A compromised runner triggers `"lure": "github-ci-runner"` in webhooks and `decoymesh_canary_replays_total{lure="github-ci-runner"}`.
- A leaked workstation or repo triggers `"lure": "dev-env-canary"` in webhooks and `decoymesh_canary_replays_total{lure="dev-env-canary"}`.

Your incident-response team knows immediately which blast radius was breached and can rotate real secrets in that scope without guessing.

---

## Scenario 4: Zero-False-Positive Auto-Banning with relay.py, Fail2ban, and CrowdSec

### Who Uses It

Linux infrastructure administrators, SREs, and SOC engineers who want automated IP banning without accidentally locking out legitimate customers, search engines, or office NAT gateways.

### What Threat It Catches

Persistent attackers and automated agents who cross the cryptographic replay threshold. Unlike noisy `404`-based Fail2ban jails (which frequently ban users clicking stale links or aggressive corporate scanners), DecoyMesh `canary_replay` events require two deliberate actions on unused decoy routes plus a valid HMAC-SHA256 signature within the active TTL.

### Privacy & Data Flow

By design, `dm` enforces a strict boundary between operational logs and incident-response alerts:

```text
Verified HMAC canary_replay
  |-- dm stdout (slog JSON) ------------> daily-rotating ip_hash ONLY (safe for general log shipping)
  |-- dm WEBHOOK_URL POST --------------> examples/webhooks/relay.py (carries raw client "ip")
                                            |-- Slack / Discord notifications (optional)
                                            |-- WAZUH_LOG_PATH=/var/log/decoymesh/alerts.json (chmod 640)
                                                  |-- Fail2ban filter & jail -> firewall ban
                                                  |-- CrowdSec parser & scenario -> bouncer ban
```

### Setup Steps

1. **Start the stdlib-only webhook relay writing to a restricted log file:**

```bash
sudo mkdir -p /var/log/decoymesh
sudo touch /var/log/decoymesh/alerts.json
sudo chmod 640 /var/log/decoymesh/alerts.json

export RELAY_LISTEN_ADDR="127.0.0.1:8090"
export WAZUH_LOG_PATH="/var/log/decoymesh/alerts.json"
# Optional: forward to SOC chat in parallel
# export SLACK_WEBHOOK_URL="https://hooks.slack.com/services/..."
# export DISCORD_WEBHOOK_URL="https://discord.com/api/webhooks/..."
python3 examples/webhooks/relay.py
```

2. **Point DecoyMesh to the relay and enable a short replay delay:**

```bash
export WEBHOOK_URL="http://127.0.0.1:8090/alert"
```

Setting `"replay_delay_ms": 400` (or up to `2500` ms) in `lures.json` queues the webhook alert **before** waiting inside the bounded 32-slot micro-tarpit. That window gives `relay.py` and your Fail2ban/CrowdSec bouncer extra wall-clock time to apply the ban before the attacker's next request arrives.

3. **Enable Fail2ban using the shipped templates:**

```bash
sudo cp examples/integrations/fail2ban/filter.d/decoymesh-webhook.conf /etc/fail2ban/filter.d/
sudo cp examples/integrations/fail2ban/jail.d/decoymesh.local /etc/fail2ban/jail.d/
sudo fail2ban-regex /var/log/decoymesh/alerts.json /etc/fail2ban/filter.d/decoymesh-webhook.conf
sudo systemctl reload fail2ban
```

4. **Or enable CrowdSec using the shipped templates:**

```bash
sudo cp examples/integrations/crowdsec/parsers/s01-parse/decoymesh-webhook.yaml /etc/crowdsec/parsers/s01-parse/
sudo cp examples/integrations/crowdsec/scenarios/decoymesh-canary-replay.yaml /etc/crowdsec/scenarios/
sudo tee /etc/crowdsec/acquis.d/decoymesh.yaml > /dev/null <<'EOF'
filenames:
  - /var/log/decoymesh/alerts.json
labels:
  type: decoymesh
EOF
sudo systemctl reload crowdsec
cscli decisions list
```

See [`examples/integrations/README.md`](../examples/integrations/README.md) and [`examples/webhooks/README.md`](../examples/webhooks/README.md) for log-retention guidance.

### What Happens When Triggered

`dm` logs only `ip_hash` to `stdout`, posts the verified `canary_replay` JSON payload with raw `"ip"` to `relay.py`, and holds the confirmed replay briefly via `replay_delay_ms`. `relay.py` appends one JSON line to `/var/log/decoymesh/alerts.json`, Fail2ban or CrowdSec matches the verified event immediately, and the bouncer drops subsequent packets from the offending IP before it can finish traversing the labyrinth.

---

## Scenario 5: Hardened Kubernetes Sidecar with Prometheus Alerting and Zero-Downtime Rotation

### Who Uses It

Kubernetes platform engineers and security teams deploying hardened multi-container Pods with strict PodSecurity policies, Prometheus alerting, and compliance-driven quarterly secret rotation.

### What Threat It Catches

Credential harvesting and internal-mesh probing across microservices running in Kubernetes, with verified supply-chain container provenance, non-root isolation, and continuous alerting without exposing extra public ports.

### Setup Steps

1. **Create the Kubernetes Secret out-of-band and deploy the hardened sidecar:**

The manifest [`examples/k8s/deployment-sidecar.yaml`](../examples/k8s/deployment-sidecar.yaml) runs `ghcr.io/cosminbobosea-app/ukemi-decoymesh:v2.1.0` with `runAsNonRoot: true`, `runAsUser: 65532`, `readOnlyRootFilesystem: true`, `allowPrivilegeEscalation: false`, `capabilities.drop: ["ALL"]`, `seccompProfile: RuntimeDefault`, `automountServiceAccountToken: false`, and loopback `exec` probes invoking `["/dm", "-healthcheck"]`.

```bash
kubectl create secret generic decoymesh-secrets \
  --from-literal=DECOY_SECRET="$(openssl rand -hex 32)" \
  --from-literal=EDGE_KEY="$(openssl rand -hex 32)" \
  --from-literal=WEBHOOK_URL="https://your-siem.example/hooks/decoymesh"

kubectl apply -f examples/k8s/deployment-sidecar.yaml
kubectl rollout status deployment/app-with-decoymesh
```

2. **Enable loopback-only Prometheus metrics and add an alert rule:**

Set `METRICS_ADDR=127.0.0.1:9090` on the `decoymesh` container env (non-loopback hosts fail fast at startup unless `METRICS_ALLOW_NON_LOOPBACK=1` is explicitly set). Scrape `/metrics` from an in-pod collector or restricted scrape path and configure a `PrometheusRule`:

```yaml
groups:
  - name: decoymesh.rules
    rules:
      - alert: DecoyMeshCanaryReplayDetected
        expr: increase(decoymesh_canary_replays_total[5m]) > 0
        for: 0m
        labels:
          severity: critical
        annotations:
          summary: "Verified canary replay on lure {{ $labels.lure }}"
          description: "Ukemi - DecoyMesh confirmed a valid HMAC canary replay in the last 5 minutes."
      - alert: DecoyMeshTarpitSaturated
        expr: increase(decoymesh_tarpit_bypassed_total[5m]) > 0
        for: 1m
        labels:
          severity: warning
        annotations:
          summary: "Replay micro-tarpit reached 32-slot cap"
          description: "Verified replays are bypassing tarpit delay to keep memory bounded."
```

Metrics use strictly bounded lure and seeded-source labels and never expose client IPs, `ip_hash`, raw paths, `canary_id`, or secrets.

3. **Rotate `DECOY_SECRET` and `EDGE_KEY` quarterly with zero downtime:**

- **Step 1 (Introduce overlap):** Copy the current `DECOY_SECRET` into `DECOY_SECRET_PREVIOUS` (and current `EDGE_KEY` into `EDGE_KEY_PREVIOUS`). Set new distinct 32+ character values for `DECOY_SECRET` and `EDGE_KEY`. (Startup fails fast if either `*_PREVIOUS` value is shorter than 32 characters or identical to the active secret.)
- **Step 2 (Re-render proxy config and roll Pods):** Re-render Nginx, Caddy, or Traefik routes (`./dm -nginx`, `./dm -caddy`, or `./dm -traefik` automatically emit both `/mesh-<new8>/` and `/mesh-<old8>/` when `DECOY_SECRET_PREVIOUS` is set) and trigger `kubectl rollout restart deployment/app-with-decoymesh`. Previously minted canaries, old-prefix requests, in-flight AES-256-GCM cursors, and the previous `X-Edge-Key` remain accepted while all newly minted tokens use the active secret.
- **Step 3 (Close the rotation window):** After the canary TTL or rollover window completes, remove `DECOY_SECRET_PREVIOUS` and `EDGE_KEY_PREVIOUS`, re-render your proxy config to restore single-prefix routing, and restart the Deployment.

### What Happens When Triggered

Any confirmed canary replay inside the cluster increments `decoymesh_canary_replays_total{lure="..."}` immediately, firing `DecoyMeshCanaryReplayDetected` within one scrape interval while `WEBHOOK_URL` delivers the incident-response alert. During quarterly rotations, live alerts and labyrinth sessions continue uninterrupted without dropping real traffic.

---

## Scenario 6: Machine-Speed Containment and Real-Route Protection (X) with morluto/rea + Ghidra

### Who Uses It

AppSec, backend, and incident-response teams that want critical real routes (`X`, e.g., `/api/v1/export` or `/api/v1/payouts`) to react in sub-millisecond time to stolen `seeded_sources` credentials while keeping `0 ms` overhead on valid authenticated traffic and `0` non-Go dependencies inside `dm/`.

### What Threat It Catches

Stolen database or CI/CD canary tokens replayed directly against **real** API endpoints (without ever touching `/mesh-<8-hex>/`), followed by automated probing of sensitive endpoints `X` and tampered/replayed webhook delivery attempts.

### Setup Steps

1. **Generate `policies.json` and REA-aware `lures.json` offline (`morluto/rea` + Ghidra stay outside `dm/`):**

```bash
python3 examples/rea-ghidra/rea_to_decoymesh.py \
  --input examples/rea-ghidra/sample_evidence.json \
  --out-policies policies.json \
  --out-lures lures.json \
  --bind-source prod-db-canary \
  --route-prefix svc-edge \
  --token-prefix sk_live_
```

See [`examples/rea-ghidra/README.md`](../examples/rea-ghidra/README.md) for capturing real Evidence JSON snapshots from authorized binaries, APKs, or web bundles via `npx rea-agents analyze ... --json`. Every extracted route defaults to `"enforce": false` (soft drift yields `ALLOW` with `audit: "policy_drift"` or `STEP_UP`, never hard `DENY` unless opted in).

2. **Start the signed containment receiver and the `dm` sidecar:**

```bash
export DECOY_SECRET="$(openssl rand -hex 32)"
export EDGE_KEY="$(openssl rand -hex 32)"
export WEBHOOK_SIGNING_SECRET="$(openssl rand -hex 32)"
export LISTEN_ADDR="127.0.0.1:8080"
export WEBHOOK_URL="http://127.0.0.1:8091/containment"
export POLICIES_CONFIG="$(pwd)/policies.json"
export LURES_CONFIG="$(pwd)/lures.json"
export BLOCKLIST_IGNORE_CIDRS="127.0.0.1/32,10.0.0.0/8"

# Terminal 1: verify X-DecoyMesh-Signature on raw body bytes (300s replay window)
CONTAINMENT_LISTEN_ADDR="127.0.0.1:8091" python3 examples/webhooks/containment.py

# Terminal 2: run sidecar with internal PDP enabled (never expose /internal/* publicly)
./dm
```

3. **Wire your real application's `401` path and critical route `X`:**

- **Only on `401 Unauthorized` (`0 ms` impact on valid sessions):** send the rejected credential asynchronously to `POST /internal/verify-token` with `X-Edge-Key`:

```bash
curl -sS -X POST http://127.0.0.1:8080/internal/verify-token \
  -H "X-Edge-Key: ${EDGE_KEY}" \
  -H "Content-Type: application/json" \
  -d '{"token":"<rejected-token>","ip":"203.0.113.42","path":"/api/v1/export"}'
```

- **Before serving critical route `X` (`< 0.5 ms` in-memory check):** query `POST /internal/decide` and act on the returned verdict (`ALLOW`, `STEP_UP`, `DENY`, or `DECEIVE`):

```bash
curl -sS -X POST http://127.0.0.1:8080/internal/decide \
  -H "X-Edge-Key: ${EDGE_KEY}" \
  -H "Content-Type: application/json" \
  -d '{"ip":"203.0.113.42","method":"POST","path":"/api/v1/export","headers":{"X-Client-Version":"2.4"}}'
```

- **Manual circuit-breaker reset after remediation:**

```bash
curl -sS -X POST http://127.0.0.1:8080/internal/reset-breach \
  -H "X-Edge-Key: ${EDGE_KEY}" \
  -H "Content-Type: application/json" \
  -d '{"source":"prod-db-canary","all":false}'
```

### What Happens When Triggered

1. Valid authenticated requests bypass `/internal/verify-token` completely (`0 ms` overhead).
2. When an attacker replays a stolen `seeded_sources` token on a real endpoint and hits `401`, `/internal/verify-token` validates the HMAC in pure memory (`< 0.2 ms`), increments `decoymesh_verify_token_hits_total{result="valid"}`, taints the caller IP (unless listed in `BLOCKLIST_IGNORE_CIDRS`), opens `BREACH_ACTIVE` for that `seeded_source` (public HTTP lures such as `/.env` never open `BREACH_ACTIVE`), and dispatches a priority webhook signed with `X-DecoyMesh-Signature: t=<unix>,v1=<hex>`.
3. `examples/webhooks/containment.py` validates the signature against the **exact raw body bytes** using constant-time `hmac.compare_digest` (rejecting unsigned or stale `> 300 s` requests with `401`) and triggers containment hooks strictly for `severity == "critical"`.
4. Subsequent requests to critical route `X` receive `DENY` or `DECEIVE` (for tainted actors) or `STEP_UP` / `DENY` with `reason: "breach_active"` (bound `seeded_source`), while `decoymesh_decide_verdicts_total{verdict="allow|step_up|deny|deceive"}` tracks verdicts with zero PII.


<!-- workspace-sync: 2026-12-22 -->
