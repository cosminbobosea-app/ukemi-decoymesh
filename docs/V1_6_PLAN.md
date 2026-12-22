# Ukemi - DecoyMesh v1.6.0 Technical Plan

## 1. Goal & Core Invariants

Ukemi - DecoyMesh v1.6.0 elevates the project from a production-ready Nginx sidecar (`v1.5.0`) to a multi-proxy, cloud-native, supply-chain-attested, observability-ready release (`v1.6.0`).

All v1.6.0 changes strictly preserve core invariants:

- **Zero external Go dependencies:** Go standard library only (`dm/go.mod` contains `0` `require` directives and `dm/go.sum` never exists).
- **Small, modular Go files:** Every `.go` source and test file stays `<= 250` lines with a single clear responsibility.
- **Strict fail-fast validation & fail-open proxy routing:** Invalid environment variables, conflicting CLI flags, or unsafe route configurations fail at startup before serving traffic. Real application routes remain untouched; `-shadow` mode never proxies traffic to the decoy sidecar.
- **100% byte-for-byte backward compatibility:** `./dm -nginx` and `./dm -nginx -shadow` output remains identical to v1.5.0 across all default, custom-lure, and dual-prefix combinations.
- **Defensive scope only:** No runtime LLM inside `dm/`, no Proof-of-Work, no prompt injection, no default secrets, and zero offensive actions against attacker infrastructure.

## 2. Pillar 1: Native Multi-Proxy Generators (`-caddy`, `-traefik`), `dm/nginx.go` Refactor & Kubernetes Sidecar Manifest

### Pure Nginx Extraction & Backtick Anti-Injection Hardening

- **`dm/nginx.go` (pure refactor):** Extract Nginx config rendering from `dm/main.go` into `dm/nginx.go` with zero behavior change, preserving exact v1.5.0 output and freeing line headroom in `dm/main.go`.
- **Route path validation (`dm/lures_config.go`):** Extend the printable-ASCII path anti-injection validator to also reject backtick (`` ` ``), protecting Traefik ``Path(`/...`)`` rules and Caddyfile quoting alongside Nginx exact-match locations.

### Mutually Exclusive Multi-Proxy CLI Flags

- Support `-nginx`, `-caddy`, and `-traefik` as mutually exclusive generation flags; combining more than one fails fast with a non-zero exit code.
- All three generators support `-shadow`, custom `LURES_CONFIG`, and `DECOY_SECRET_PREVIOUS` dual `/mesh-<8-hex>/` prefixes, and never expose `/healthz`.
- **`dm/caddy.go` (`-caddy` / `-caddy -shadow`):**
  - Emits Caddyfile configuration with exact path matchers plus `/mesh-<8-hex>/*`, `request_body { max_size 4KB }`, `header_up X-Edge-Key {$EDGE_KEY}`, `header_up X-Real-IP {remote_host}`, `header_up -Cookie`, and explicit dial/response timeouts.
  - Configures `handle_errors` for fail-open fallback (`502 503 504 -> {$APP_ADDR}`) and static `429` JSON response.
  - `-shadow` proxies exclusively to `{$APP_ADDR}` and never references `DECOY_ADDR` or `EDGE_KEY`.
- **`dm/traefik.go` (`-traefik` / `-traefik -shadow`):**
  - Emits valid Traefik v3 dynamic file-provider YAML with a high-priority exact `Path(...)` plus `PathPrefix('/mesh-<8-hex>/')` decoy router.
  - Applies `headers` middleware (`X-Edge-Key` injection, strip `Cookie`), `buffering` (`maxRequestBodyBytes: 4096`), `rateLimit` (`average: 5`, `burst: 20`), `/healthz` service `healthCheck`, and a low-priority `app` catch-all router.
  - `-shadow` routes exclusively to `app` and never mentions `DECOY_ADDR`, `EDGE_KEY`, or `rateLimit`.

### Kubernetes Production Sidecar Example

- **New files:** `examples/k8s/deployment-sidecar.yaml` and `examples/k8s/README.md`.
- **Hardened multi-container Pod:** Runs `app` alongside `decoymesh` on loopback `127.0.0.1:8080` using the multi-arch GHCR image, with `readOnlyRootFilesystem: true`, `runAsNonRoot: true`, `runAsUser: 65532`, `allowPrivilegeEscalation: false`, `capabilities.drop: [ALL]`, `seccompProfile: RuntimeDefault`, `livenessProbe` and `readinessProbe` on `/healthz`, `ConfigMap` mount for `lures.json`, and `Secret` env bindings for keys.

## 3. Pillar 2: Stdlib-Only Prometheus `/metrics` & Plug-and-Play SOC/SIEM Integrations

### Opt-In Loopback Prometheus Exporter (`dm/metrics.go`)

- **100% Go standard library:** Built exclusively with `sync/atomic` and `net/http`, emitting Prometheus text exposition format `0.0.4`.
- **Disabled by default:** Starts only when `METRICS_ADDR` is explicitly set (for example `127.0.0.1:9090`).
- **Fail-fast loopback guard:** Rejects any non-loopback `METRICS_ADDR` host at startup unless `METRICS_ALLOW_NON_LOOPBACK=1` is explicitly set.
- **Dedicated isolated server:** Runs a separate `http.Server` with strict timeouts serving ONLY `GET /metrics` (returning `404` on all other paths and methods).
- **Strictly bounded label cardinality:** Pre-registers configured lure IDs plus `mesh-api` and `custom`. Never places raw paths, client IPs, `ip_hash`, `canary_id`, cursors, or secrets in metric labels:
  - `decoymesh_hits_total{lure}`
  - `decoymesh_canary_replays_total{lure}`
  - `decoymesh_canary_expired_total{lure}`
  - `decoymesh_labyrinth_pages_total`
  - `decoymesh_labyrinth_bytes_total`
  - `decoymesh_labyrinth_budget_exhausted_total`
  - `decoymesh_alerts_sent_total`
  - `decoymesh_alerts_dropped_total`
  - `decoymesh_info{version}`
- **Non-invasive runtime hooks:** Adds optional nil-safe counter hooks in `dm/alerts.go` and `dm/labyrinth.go` without altering the webhook JSON payload schema or alert rate-limit behavior.

### Plug-and-Play SOC/SIEM & IPS Templates

- **Webhook relay (`examples/webhooks/relay.py` + `examples/webhooks/README.md`):** Python 3 standard-library-only relay reading destination URLs/tokens exclusively from environment variables, translating DecoyMesh `canary_replay` webhooks into Slack Block Kit, Discord Embeds, and Wazuh JSON alerts without modifying `dm/alerts.go`.
- **IPS integrations (`examples/integrations/fail2ban/*`, `examples/integrations/crowdsec/*`, `examples/integrations/README.md`):** Filter and parser templates explicitly documenting the privacy boundary: `stdout` JSON logs emit daily-rotating `ip_hash` pseudonyms (never raw IPs), so IP banning consumes webhook relay logs that carry raw client IPs for incident response.

## 4. Pillar 3: Supply-Chain Trust (SLSA Provenance + SBOM) & Reproducible AI-Agent Benchmark Harness

### SLSA Build Provenance & Container SBOM

- **`.github/workflows/release.yml`:**
  - Grants minimal job-scoped `id-token: write` and `attestations: write` on the `binaries` and `docker` jobs only.
  - Runs `actions/attest-build-provenance@v2` over cross-compiled `dist/dm_*` binaries and the pushed GHCR image digest (`gh attestation verify` compatible).
  - Enables Buildx native `provenance: mode=max` and `sbom: true` in `docker/build-push-action@v6`.
- **`.github/workflows/ci.yml`:**
  - Adds `python3 -m py_compile` syntax validation across Python examples (`examples/webhooks/relay.py`, `examples/benchmark/run_agent_eval.py`).

### External AI-Agent Benchmark Harness

- **New files:** `examples/benchmark/run_agent_eval.py` and `examples/benchmark/README.md` (Python 3 standard library only, targeting `http://127.0.0.1:8088` configured with `examples/lures/ai-agent-openapi.json`; zero runtime LLM code ever enters `dm/`).
- **Offline deterministic mode (default, zero API keys):** Simulates three realistic agent profiles (`openapi-explorer`, `env-credential-reuser`, `cautious-agent`) and summarizes requests, bytes consumed, `canary_replay` detection step, and sidecar `/metrics` deltas.
- **Optional local/sandboxed LLM mode:** Activated via `--llm-url` and `--model`, enforcing a hard `max_steps=10` cap and a loopback-only `http_get` tool to measure actual prompt/completion tokens burned, steps to first `canary_replay`, and sidecar bytes/metrics.

## 5. Pillar 4: Visual Demo, Docs Polish & Public Launch (`v1.6.0`)

- **Terminal demo GIF:** Render an optimized `examples/demo/demo.gif` (`< 1.5 MB`) from `examples/demo/demo.tape` and embed it near the top of `README.md` with meaningful alt text and full copy-paste text equivalents preserved per `ACCESSIBILITY.md`.
- **`README.md` updates:** Document `-caddy`, `-traefik`, Kubernetes sidecar deployment, opt-in Prometheus `/metrics`, `gh attestation verify` supply-chain verification, SOC/SIEM relay and Fail2ban/CrowdSec examples, and AI-agent benchmark results, while preserving the concise `Why "Ukemi"?` blockquote and all existing sections.
- **`.env.example`:** Add commented `# METRICS_ADDR=127.0.0.1:9090` (empty/commented by default, zero hardcoded secrets).
- **Community roadmap refresh:** Open follow-up Good First Issues (`#5`–`#8`: Grafana dashboard JSON, Helm chart, Envoy/HAProxy proxy templates, OTLP relay) once `#1`–`#4` are closed.

## 6. Implementation Phases (Phases 0–5), File-Lock Boundaries, Verification Gates & Risk Matrix

### Implementation Phases & File-Lock Boundaries

- **Phase 0 — Technical Plan (this document):**
  - *Allowed:* create `docs/V1_6_PLAN.md`, modify `.gitignore` (+1 line `!docs/V1_6_PLAN.md`).
  - *Protected:* all other files untouched.
- **Phase 1 — `dm/nginx.go` Refactor, `-caddy` & `-traefik` Generators, K8s Sidecar:**
  - *Allowed:* create `dm/nginx.go`, `dm/caddy.go`, `dm/traefik.go`, `dm/caddy_test.go`, `dm/traefik_test.go`, `examples/k8s/deployment-sidecar.yaml`, `examples/k8s/README.md`; modify `dm/main.go`, `dm/lures_config.go`, `dm/lures_config_test.go`, `dm/nginx_test.go`, `dm/main_test.go`.
  - *Protected:* `dm/go.mod`, `dm/canary.go`, `dm/cursor.go`, `dm/labyrinth.go`, `dm/labyrinth_config.go`, `dm/alerts.go`, `dm/logagg.go`, `dm/health.go`, `dm/e2e.sh`, `dm/Dockerfile`, `docker-compose.yml`, `.github/*`, `README.md`.
- **Phase 2 — Stdlib Prometheus `/metrics` & SOC/SIEM Templates:**
  - *Allowed:* create `dm/metrics.go`, `dm/metrics_test.go`, `examples/webhooks/relay.py`, `examples/webhooks/README.md`, `examples/integrations/fail2ban/*`, `examples/integrations/crowdsec/*`, `examples/integrations/README.md`; modify `dm/main.go`, `dm/alerts.go`, `dm/labyrinth.go`, `dm/main_test.go`, `.env.example`.
  - *Protected:* `dm/go.mod`, `dm/canary.go`, `dm/cursor.go`, `dm/lures_config.go`, `dm/nginx.go`, `dm/caddy.go`, `dm/traefik.go`, `dm/logagg.go`, `dm/health.go`, `dm/Dockerfile`, `docker-compose.yml`, `.github/*`, `README.md`.
- **Phase 3 — SLSA Provenance, SBOM, CI Hardening & AI-Agent Benchmark Harness:**
  - *Allowed:* create `examples/benchmark/run_agent_eval.py`, `examples/benchmark/README.md`; modify `.github/workflows/release.yml`, `.github/workflows/ci.yml`.
  - *Protected:* all `dm/*` files, `docker-compose.yml`, `README.md`, `lures.example.json`, `.env.example`, `examples/k8s/*`, `examples/webhooks/*`, `examples/integrations/*`.
- **Phase 4 — Visual Demo & `README.md` Launch Polish:**
  - *Allowed:* create `examples/demo/demo.gif`; modify `README.md`.
  - *Protected:* all `dm/*` files, `docker-compose.yml`, `.github/*`, `SECURITY.md`, `LICENSE`, `CONTRIBUTING.md`, `CODE_OF_CONDUCT.md`, `ACCESSIBILITY.md`, `docs/*`.
- **Phase 5 — Final Verification & `v1.6.0` Release Gate:**
  - Run full verification suite, live Docker smoke (`-metrics` + `ai-agent-openapi.json` + `run_agent_eval.py`), hygiene audit, and `v1.6.0` release verification (`gh attestation verify`).

### Permanently Protected Files Across v1.6.0

- `dm/go.mod` (`0` `require` directives; `dm/go.sum` must never exist)
- `dm/canary.go`, `dm/cursor.go`, `dm/logagg.go`, `dm/logagg_test.go`, `dm/lab_bench_test.go`, `dm/labyrinth_config.go`, `dm/health.go`
- `lures.example.json`, `examples/lures/ai-agent-openapi.json`
- `docs/V1_4_PLAN.md`, `docs/V1_5_PLAN.md`
- `SECURITY.md`, `LICENSE`, `CODE_OF_CONDUCT.md`, `CONTRIBUTING.md`, `ACCESSIBILITY.md`

### Mandatory Verification Gates

1. Every `.go` file in `dm/` is `<= 250` lines.
2. `gofmt -l .` returns empty output; `go vet ./...` exits `0`.
3. `go test -race -v -count=1 ./...` passes with zero data races.
4. `go build -o dm . && bash e2e.sh && rm -f dm` passes cleanly.
5. `python3 -m py_compile examples/webhooks/relay.py examples/benchmark/run_agent_eval.py` exits `0`.
6. Live Docker smoke with `METRICS_ADDR`, `examples/lures/ai-agent-openapi.json`, and `examples/benchmark/run_agent_eval.py` verifies `/metrics` counters and `canary_replay` detection.
7. Confirm `dm/go.mod` has `0` `require` lines and `dm/go.sum` does not exist.

### Risk & Mitigation Matrix

| Risk | Impact | Mitigation | Verification |
| --- | --- | --- | --- |
| Metrics label cardinality DoS from attacker paths/tokens | Unbounded memory growth in sidecar | Pre-register fixed lure IDs (`mesh-api`, `custom`, configured IDs); never label by path, IP, `ip_hash`, or `canary_id` | Unit tests in `dm/metrics_test.go` firing random paths & checking constant series count |
| Accidental public exposure of `/metrics` | Leaks operational decoy counts externally | Disabled by default; fail-fast reject non-loopback `METRICS_ADDR` unless `METRICS_ALLOW_NON_LOOPBACK=1`; never routed by proxy generators | Unit tests for loopback rejection + `-nginx`/`-caddy`/`-traefik` exclusion checks |
| Backtick or quote injection in Caddyfile / Traefik rules | Malformed or hijacked proxy route matchers | Extend `dm/lures_config.go` path validator to reject backtick (`` ` ``) alongside existing quote/control-char bans | Table tests in `dm/lures_config_test.go`, `dm/caddy_test.go`, and `dm/traefik_test.go` |
| `dm/nginx.go` extraction alters `-nginx` output | Breaks existing v1.0–v1.5 deployments | Pure move without template edits; keep byte-for-byte snapshot assertions for single/dual prefix & shadow modes | Existing + snapshot tests in `dm/nginx_test.go` and `bash e2e.sh` |
| Oversized `examples/demo/demo.gif` bloats repo clones | Slow fetches and poor mobile/screen-reader UX | Cap `demo.gif` strictly `< 1.5 MB` via palette/fps optimization; keep full text walkthrough per `ACCESSIBILITY.md` | File-size check (`< 1572864` bytes) + `README.md` link check |
| Over-broad workflow permissions for SLSA attestations | Violates least-privilege GitHub Actions posture | Keep top-level `permissions: contents: read`; elevate `id-token: write` and `attestations: write` strictly per `binaries` and `docker` jobs | Static YAML audit of `.github/workflows/release.yml` + `gh attestation verify` on tag |



<!-- workspace-sync: 2026-12-22 -->
