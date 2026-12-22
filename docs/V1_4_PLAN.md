# Ukemi - DecoyMesh v1.4 Technical Plan

## 1. Goal & Principles

Ukemi - DecoyMesh v1.4 lowers the adoption and contribution barrier so operators can evaluate the full proxy-to-sidecar architecture locally in under 30 seconds and route custom `lures.json` endpoints through Nginx without hand-editing server blocks.

All v1.4 work strictly preserves core invariants:

- **Zero external dependencies:** Go standard library only (`dm/go.mod` contains zero `require` directives and no `dm/go.sum` exists).
- **Strict fail-fast validation:** Invalid configuration fails at startup with a non-zero exit code before serving traffic.
- **Fail-open Nginx routing:** Real application routes remain untouched; decoy traffic excess (`429`) terminates statically at Nginx (`@devnull`), and sidecar outages (`502`–`504`) fall back to `@app`.
- **Defensive scope only:** No runtime LLM, no Proof-of-Work, no prompt injection, no default secrets, and no attacker-side execution.

## 2. Pillar 1: Multi-stage Dockerfile + Isolated `docker-compose.yml` (30-Second Local Demo)

### Multi-stage Dockerfile (`dm/Dockerfile`)

- **Stage 1 (`builder`):**
  - Base image: `golang:1.22-alpine`.
  - Static binary build:
    ```dockerfile
    CGO_ENABLED=0 GOOS=linux go build -trimpath -ldflags="-s -w" -o /out/dm .
    ```
  - Copies standard CA certificates from the builder image so outbound HTTPS calls to `WEBHOOK_URL` verify TLS cleanly.
- **Stage 2 (`runtime`):**
  - Base image: `gcr.io/distroless/static-debian12:nonroot` (`USER 65532:65532`).
  - Contains only `/dm` and CA certificates — no shell, no package manager, and no build tools.
- **Container hardening (Compose / runtime defaults):**
  - `read_only: true`
  - `security_opt: ["no-new-privileges:true"]`
  - `cap_drop: [ALL]`

### Local Demo Compose Stack (`docker-compose.yml`, repository root)

- **`app`:** Lightweight mock HTTP service returning `200 OK` on `/` and `404 Not Found` on unknown paths so users can verify real traffic isolation and sidecar-down fallback.
- **`decoymesh`:** Runs on an internal-only Docker network with no host port published. Mounts `./lures.example.json` read-only (`:ro`) at `/etc/decoymesh/lures.json` and runs with `DECOY_SECRET`, `EDGE_KEY`, and `LURES_CONFIG=/etc/decoymesh/lures.json`.
- **`webhook-sink` (optional demo profile, e.g. `profiles: ["demo"]`):** Minimal JSON HTTP receiver logging `canary_replay` and `canary_replay_summary` payloads locally for inspection.
- **`edge`:** Nginx reverse proxy rendering its config via `./dm -nginx` piped through `envsubst`, exposing only `127.0.0.1:8088:80` on the host loopback interface.

## 3. Pillar 2: Automatic Custom Route Generation from `lures.json` in `./dm -nginx` and `-shadow`

### Backward Compatibility

- When `LURES_CONFIG` is unset, `./dm -nginx` and `./dm -nginx -shadow` must emit the **exact** output produced in v1.0–v1.3 (`/.env`, `/.git/config`, and `/mesh-<8-hex>/`).

### Config Loading & Deterministic Nginx Blocks

- When `LURES_CONFIG` is set, `./dm -nginx` (with or without `-shadow`) loads the file via `LoadLuresConfig(path)` and exits non-zero on any decode or validation error.
- **Deduplication:** Deduplicate routes by `lure.Path` so multiple HTTP methods on the same path (e.g., `GET` and `HEAD` on `/probe`) emit a single Nginx `location` block.
- **Deterministic ordering:** Sort unique paths alphabetically before rendering so diffs and unit tests remain deterministic.
- **Exact matching only:** Emit exact-match `location = <path> { ... }` blocks for configured lure paths (never regex `location ~`), while keeping the installation-unique internal prefix route `/mesh-<8-hex>/` intact.
- **Anti-injection path validation:** Before rendering into Nginx configuration, validate each `path` strictly and reject any character that could break or inject directives into an Nginx block:
  - Whitespace (` `, `\t`)
  - Semicolon (`;`)
  - Braces (`{`, `}`)
  - Quotes (`"`, `'`)
  - Backslash (`\`)
  - Carriage return / line feed (`\r`, `\n`)
  - Dollar sign (`$`)

### Enforce vs. Shadow Behavior

- **Enforce mode (`./dm -nginx`):**
  - Applies `limit_req` (`limit_req_status 429`), `client_max_body_size 4k`, `proxy_intercept_errors on`, `error_page 429 = @devnull`, `error_page 502 503 504 = @app`, `proxy_set_header X-Edge-Key "${EDGE_KEY}"`, `proxy_set_header Cookie ""`, `proxy_set_header X-Real-IP $remote_addr`, and proxies to `http://${DECOY_ADDR}` (via the `decoy` upstream).
- **Shadow mode (`./dm -nginx -shadow`):**
  - Logs hits to `/var/log/nginx/decoy_shadow.log` and proxies exclusively to `http://${APP_ADDR}` (via the `app` upstream), never forwarding traffic to the sidecar.

## 4. Pillar 3: Roadmap & Good First Issues (Community Adoption)

Four scoped, contributor-friendly issues are planned to encourage community participation without expanding core runtime risk:

1. **`docs(examples): add Caddy and Traefik reverse-proxy configs`**
   - Document exact path matching, static `429` handling, fail-open fallback to the real app on sidecar outage, and `X-Edge-Key` / `X-Real-IP` forwarding.
2. **`feat(metrics): add optional Prometheus /metrics endpoint on loopback METRICS_ADDR`**
   - Expose basic operational counters (e.g., hits, replays, labyrinth bytes served, dropped alerts) in Prometheus text exposition format using Go standard library only (zero external dependencies), disabled unless `METRICS_ADDR` is explicitly configured.
3. **`docs(integrations): add Fail2ban / CrowdSec parser for canary_replay logs`**
   - Provide parser examples and explicitly document the privacy caveat that `stdout` JSON logs emit daily-rotating `ip_hash` pseudonyms (not raw IPs), whereas raw client IPs appear only in webhook alert payloads.
4. **`docs(webhooks): add Slack, Discord, and Wazuh webhook payload templates`**
   - Provide ready-to-use adapter/mapping examples for common SIEM and chatops receivers without modifying `dm/alerts.go`.

## 5. Implementation Phases & File-Lock Boundaries

### Phases

- **Phase 1 — Nginx route generation from `lures.json`:**
  - Scope: `dm/lures_config.go` (Nginx path anti-injection validator & sorted unique path helper), `dm/main.go` (load `LURES_CONFIG` in `-nginx` flow and render deterministic `location = <path>` blocks), `dm/nginx_test.go` (backward-compatibility, deduplication, sorting, anti-injection, enforce/shadow tests).
- **Phase 2 — Containerized local demo:**
  - Scope: `dm/Dockerfile`, `docker-compose.yml`, and optional `examples/docker/README.md`.
- **Phase 3 — Community roadmap:**
  - Scope: Add Roadmap & Good First Issues section to `README.md` and open the 4 corresponding GitHub issues.
- **Phase 4 — Verification & `v1.4.0` release:**
  - Verification gates:
    - `gofmt -l .` (empty, exit `0`)
    - `go vet ./...` (empty, exit `0`)
    - `go test -race -v -count=1 ./...` (all tests green, zero data races)
    - `go build -o dm . && bash e2e.sh` (followed by removing `dm/dm`)
    - `docker compose up --build` local smoke test verifying real route `200`, custom lure hit, `canary_replay` webhook, labyrinth traversal, and `429 @devnull`
    - Confirm `dm/go.mod` has zero `require` entries and `dm/go.sum` does not exist.

### Protected Files Throughout All Phases

The following files remain strictly untouched across all v1.4 phases:

- `dm/go.mod` (zero `require` entries; no `dm/go.sum`)
- `dm/canary.go`
- `dm/cursor.go`
- `dm/labyrinth.go`
- `dm/alerts.go`
- `dm/logagg.go`
- `.github/workflows/ci.yml`
- `SECURITY.md`
- `LICENSE`



<!-- workspace-sync: 2026-12-22 -->
