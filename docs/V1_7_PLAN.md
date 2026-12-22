# Ukemi - DecoyMesh v1.7.0 Technical Plan

## 1. Goal & Core Invariants

Ukemi - DecoyMesh v1.7.0 upgrades the project's asymmetric cost engine and threat coverage from flat static-schema JSON (`v1.6.1`) to a polymorphic, step-budget-draining, out-of-band seeded canary platform (`v1.7.0`).

All v1.7.0 changes strictly preserve core invariants:

- **Zero external Go dependencies:** Go standard library only (`dm/go.mod` contains `0` `require` directives and `dm/go.sum` never exists).
- **Small, modular Go files:** Every `.go` source and test file stays `<= 250` lines with a single clear responsibility.
- **Strict fail-fast validation & fail-open proxy routing:** Invalid environment variables, conflicting CLI flags, or unsafe configurations fail at startup before serving traffic. Real application routes remain untouched; `-shadow` mode never proxies traffic to the decoy sidecar; `./dm -nginx` and `./dm -nginx -shadow` remain 100% byte-for-byte backward-compatible.
- **Defensive scope only:** Zero prompt injection (all labyrinth nodes remain neutral, structured API data — never natural-language instructions aimed at hijacking an LLM), zero runtime LLM inside `dm/`, zero Proof-of-Work, zero default secrets, and zero offensive actions against attacker infrastructure.
- **Zero overlap with open Good First Issues `#5`–`#8`:** Grafana dashboard JSON (`#5`), Helm chart (`#6`), Envoy/HAProxy configs (`#7`), and OpenTelemetry OTLP relay (`#8`) remain open for community contributors.

## 2. Pillar 1: Out-of-Band Seeded Canaries CLI (`./dm -mint <source>`)

Expand DecoyMesh beyond HTTP perimeter recon (`/.env`, `/openapi.json`) to detect **internal breaches** (PostgreSQL/MySQL row dumps, leaked Git repositories, CI/CD secrets, developer `.env` files, Kubernetes Secrets, and S3/object storage configs) with **zero database state**.

- **Optional `"seeded_sources"` in `lures.json`:**
  - Accepts `[]string` with at most `32` entries (`1..64` `[a-zA-Z0-9_-]` characters per entry), rejecting duplicates and collisions with configured lure `id`s.
  - Assigned deterministic lure byte codes alongside custom lures within the existing `4..255` byte budget (`len(customLures) + len(seededSources) <= 252`).
  - When a seeded token is replayed against `/mesh-<8-hex>/...`, `canary_replay` logs, webhook alerts, and Prometheus `/metrics` attribute the exact breach source (for example, `"lure": "prod-db-users"` or `"lure": "github-ci-secret"`).
- **Out-of-the-box default without `LURES_CONFIG`:**
  - Reserves a built-in default `"seeded"` source so `./dm -mint` works immediately even when `LURES_CONFIG` is unset.
- **New `-mint <source>` CLI flag (`dm/mint.go`):**
  - Mutually exclusive with `-nginx`, `-caddy`, `-traefik`, `-version`, and `-healthcheck`.
  - Requires `DECOY_SECRET` (`>= 32` chars), accepts optional `LURES_CONFIG` and optional `-host <hostname>`, and does **not** require `EDGE_KEY`.
  - Validates `<source>` against configured `seeded_sources` (or configured lure `id`s / built-in `"seeded"`), mints a fresh 32-character Base32 HMAC-SHA256 canary token carrying that source's byte code, prints a clean JSON object (`source`, `token`, `auth_header`, `internal_url` under `/mesh-<8-hex>/v1/...`, `ttl_days`) to `stdout`, and exits `0`.

## 3. Pillar 2: Polymorphic Schema Morphing & Breadcrumb Dependency Chains (`dm/labyrinth_shapes.go`)

Eliminate `O(1)` structural fingerprinting of `synthPage` (`status`/`node`/`page`/`links`/`items`) while draining autonomous agents' **tool-call iteration budgets** and **reasoning tokens** using purely neutral API data (zero prompt injection).

- **Optional `labyrinth.schema_style` in `lures.json`:**
  - `"classic"` *(default when omitted)*: preserves the existing `synthPage` (`status`, `node`, `page`, `links`, `items`), keeping all v1.0–v1.6 tests and clients 100% backward-compatible.
  - `"rest_cursor"`: `{"data": [...], "pagination": {"cursor_step": d, "has_more": true, "next_urls": [...]}, "workflow": {...}}`
  - `"cloud_list"`: `{"Summaries": [...], "NextEndpoints": [...], "Continuation": {...}}`
  - `"graphql_relay"`: `{"data": {"serviceRegistry": {"edges": [{"node": ...}], "pageInfo": {"hasNextPage": true, "nextRoutes": [...]}, "pendingLease": {...}}}}`
  - `"hal_links"`: `{"_links": {"next": [...]}, "_embedded": {"resources": [...]}, "state": {...}}`
  - `"auto"`: selects deterministically per node and installation via `HMAC-SHA256(DECOY_SECRET, "schema\x00" + node)` across the four modern enterprise archetypes (`rest_cursor`, `cloud_list`, `graphql_relay`, `hal_links`).
- **Neutral Breadcrumb Dependency Metadata (`labyrinth.breadcrumbs`):**
  - Enabled in non-classic archetypes or when `labyrinth.breadcrumbs: true`.
  - Emits deterministic multi-step API state-machine metadata (`pending_shard_verification` -> `manifest_quorum_ready` -> `lease_escrow_active` -> `snapshot_partition_ready`) referencing the sealed AES-256-GCM cursor links as prerequisite API endpoints.
  - Strictly structured key-value API state fields (zero natural-language imperatives or prompt instructions), preserving the `[8 KiB, 32 KiB]` page-size envelope and the `8 MiB/min` global traffic budget across every archetype.

## 4. Pillar 3: Layer 3 Activated — Bounded Non-Blocking Replay Micro-Tarpit (`dm/tarpit.go`)

Activate Layer 3 of the Three-Layer Model **strictly and exclusively after a verified HMAC `canary_replay` (`v == valid`)**.

- **Zero impact outside confirmed replays:** First hits (`/.env`, `/openapi.json`), forged tokens, expired tokens, `/healthz`, and `/metrics` never invoke the tarpit.
- **Opt-in configuration (`labyrinth.replay_delay_ms` in `lures.json`):**
  - Default `0` (disabled by default so unit tests and existing benchmarks remain sub-millisecond).
  - Validated range `0..2500` ms — capped strictly at `<= 2500` ms so every delayed response finishes well inside the `5s` Nginx and Caddy `proxy_read_timeout` without triggering false fail-open `504` fallbacks.
- **Hard bounded concurrency semaphore (`maxTarpitConcurrency = 32`):**
  - Uses a non-blocking `chan struct{}` of capacity `32`.
  - When fewer than `32` verified replays are active, applies deterministic jitter in `[replay_delay_ms/2, replay_delay_ms]` via `select { case <-timer.C: case <-r.Context().Done(): }`, releasing the slot immediately on client disconnect or `SIGTERM` context cancellation.
  - When all `32` slots are occupied, **never queues** — immediately serves the response without delay and increments the bypass counter, mathematically capping defender overhead to `<= 32` goroutines (~64 KiB RAM) under arbitrary replay floods.
- **Observability:** Exposes `decoymesh_tarpit_delayed_total` and `decoymesh_tarpit_bypassed_total` counters on `METRICS_ADDR` (when enabled).

## 5. Pillar 4: Real-Proxy Micro-Polish & AI-Agent Benchmark Upgrade

- **`dm/caddy.go`:** Switch generated Caddyfile indentation from spaces to tabs so `caddy validate` runs cleanly with zero `caddy fmt` formatting warnings out of the box.
- **`dm/traefik.go`:** Tighten `decoy-backend` `healthCheck` to `interval: "2s"`, `timeout: "1s"`, reducing the fail-open outage switchover window from `5s` to `<= 2s`.
- **`examples/lures/ai-agent-openapi.json`:** Enable `schema_style: "auto"`, `breadcrumbs: true`, `replay_delay_ms: 400`, and sample `seeded_sources: ["prod-db-canary", "ci-pipeline-secret"]`.
- **`examples/benchmark/run_agent_eval.py`:** Extend `parse_labyrinth_next` to discover `/mesh-<8-hex>/...` links across all polymorphic JSON archetypes (`links`, `pagination.next_urls`, `NextEndpoints`, `pageInfo.nextRoutes`, `_links.next`) and report `wall_time_ms` alongside `ttd_ms`.
- **Documentation (`README.md`, `.env.example` / example docs):** Document the `./dm -mint` out-of-band seeding workflow, polymorphic labyrinth schemas, bounded replay micro-tarpit, and updated benchmark measurements.

## 6. Implementation Phases (Phases 0–4), File-Lock Boundaries, Verification Gates & Risk Matrix

### Implementation Phases & File-Lock Boundaries

- **Phase 0 — Technical Plan (this document):**
  - *Allowed:* create `docs/V1_7_PLAN.md`; modify `.gitignore` (+1 line `!docs/V1_7_PLAN.md`).
  - *Protected:* all other files untouched.
- **Phase 1 — Out-of-Band Seeded Canaries CLI (`./dm -mint`):**
  - *Allowed:* create `dm/mint.go`, `dm/mint_test.go`; modify `dm/lures_config.go`, `dm/lures_config_test.go`, `dm/canary.go`, `dm/main.go`, `dm/http_util.go`, `dm/metrics.go`, `dm/metrics_test.go`.
  - *Protected:* `dm/go.mod`, `dm/nginx.go`, `dm/caddy.go`, `dm/traefik.go`, `dm/labyrinth.go`, `dm/labyrinth_config.go`, `dm/cursor.go`, `dm/alerts.go`, `dm/logagg.go`, `dm/health.go`, `dm/e2e.sh`, `dm/Dockerfile`, `docker-compose.yml`, `.github/*`, `README.md`, `examples/*`.
- **Phase 2 — Polymorphic JSON Schemas, Breadcrumb Chains & Proxy Micro-Polish:**
  - *Allowed:* create `dm/labyrinth_shapes.go`, `dm/labyrinth_shapes_test.go`; modify `dm/labyrinth.go`, `dm/labyrinth_config.go`, `dm/lures_config.go`, `dm/lures_config_test.go`, `dm/caddy.go`, `dm/traefik.go`, `dm/proxy_test.go`.
  - *Protected:* `dm/go.mod`, `dm/nginx.go`, `dm/canary.go`, `dm/cursor.go`, `dm/alerts.go`, `dm/logagg.go`, `dm/health.go`, `dm/mint.go`, `dm/e2e.sh`, `dm/Dockerfile`, `docker-compose.yml`, `.github/*`, `README.md`.
- **Phase 3 — Bounded 32-Slot Replay Micro-Tarpit & Benchmark Upgrade:**
  - *Allowed:* create `dm/tarpit.go`, `dm/tarpit_test.go`; modify `dm/main.go`, `dm/labyrinth_config.go`, `dm/lures_config.go`, `dm/metrics.go`, `dm/metrics_test.go`, `examples/lures/ai-agent-openapi.json`, `examples/benchmark/run_agent_eval.py`, `examples/benchmark/README.md`.
  - *Protected:* `dm/go.mod`, `dm/nginx.go`, `dm/caddy.go`, `dm/traefik.go`, `dm/canary.go`, `dm/cursor.go`, `dm/alerts.go`, `dm/logagg.go`, `dm/health.go`, `dm/Dockerfile`, `docker-compose.yml`, `.github/*`, `README.md`.
- **Phase 4 — Documentation, Full Zero-Trust Verification & `v1.7.0` Release Gate:**
  - *Allowed:* modify `README.md` (and `.env.example` / `SECURITY.md` if config reference updates are needed).
  - *Protected:* all `dm/*.go`, `dm/go.mod`, `docker-compose.yml`, `.github/*`, `LICENSE`, `CODE_OF_CONDUCT.md`, `CONTRIBUTING.md`, `ACCESSIBILITY.md`, `docs/V1_4_PLAN.md`, `docs/V1_5_PLAN.md`, `docs/V1_6_PLAN.md`.

### Permanently Protected Files Across v1.7.0

- `dm/go.mod` (`0` `require` directives; `dm/go.sum` must never exist)
- `dm/nginx.go`, `dm/cursor.go`, `dm/alerts.go`, `dm/logagg.go`, `dm/logagg_test.go`, `dm/lab_bench_test.go`, `dm/health.go`
- `dm/Dockerfile`, `docker-compose.yml`, `lures.example.json`
- `docs/V1_4_PLAN.md`, `docs/V1_5_PLAN.md`, `docs/V1_6_PLAN.md`
- `LICENSE`, `CODE_OF_CONDUCT.md`, `CONTRIBUTING.md`, `ACCESSIBILITY.md`

### Mandatory Verification Gates

1. Every `.go` source and test file in `dm/` is `<= 250` lines.
2. `gofmt -l .` returns empty output and `go vet ./...` exits `0`.
3. `go test -race -v -count=1 ./...` passes with zero data races.
4. Go fuzz / bounds verification confirms `[8 KiB, 32 KiB]` output envelopes across all 5 polymorphic schema styles (`classic`, `rest_cursor`, `cloud_list`, `graphql_relay`, `hal_links`) and `"auto"`.
5. `go build -o dm . && bash e2e.sh && rm -f dm` passes cleanly, preserving 100% byte-for-byte `-nginx` / `-nginx -shadow` compatibility.
6. `PYTHONDONTWRITEBYTECODE=1 python3 -m py_compile examples/webhooks/relay.py examples/benchmark/run_agent_eval.py` exits `0` (with zero `__pycache__` artifacts left on disk).
7. Live loopback verification with `examples/lures/ai-agent-openapi.json`, `./dm -mint`, and `examples/benchmark/run_agent_eval.py` verifies seeded attribution, polymorphic traversal, `wall_time_ms`, and `/metrics` tarpit counters.
8. Confirm `dm/go.mod` has `0` `require` lines and `dm/go.sum` does not exist.

### Risk & Mitigation Matrix

| Risk | Impact | Mitigation | Verification |
| --- | --- | --- | --- |
| Tarpit delay triggers proxy `504` fail-open fallback | Replay requests leak to `@app` instead of staying inside the labyrinth | Cap `labyrinth.replay_delay_ms` strictly to `0..2500` ms at config load — well below the `5s` Nginx/Caddy `proxy_read_timeout` | Fail-fast config tests rejecting `> 2500` ms + timing assertions in `dm/tarpit_test.go` |
| Replay flood exhausts goroutines or memory via tarpit | Sidecar DoS or OOM under concurrent verified replays | Enforce non-blocking `chan struct{}` semaphore (`maxTarpitConcurrency = 32`); release immediately on `r.Context().Done()` and bypass without queuing when saturated (~64 KiB max) | Concurrency flood & context-cancel tests in `dm/tarpit_test.go` verifying `decoymesh_tarpit_bypassed_total` and instant cancel |
| Polymorphic JSON wrappers exceed or undershoot `[8 KiB, 32 KiB]` | Violates defender egress bounds or breaks deterministic size invariants | Size-target padding inside each of the 5 schema builders with shared `minPageBytes`/`maxPageBytes` clamping before returning bytes | Table + fuzz bounds tests in `dm/labyrinth_shapes_test.go` across all 5 archetypes and depths `0..20` |
| Combined `custom` lures + `seeded_sources` overflow single-byte lure code | Token encoding corruption or silent ID collision | Enforce `len(seededSources) <= 32`, unique `[a-zA-Z0-9_-]` names disjoint from lure `id`s, and `len(customLures) + len(seededSources) <= 252` (`4..255` code space) | Boundary & collision unit tests in `dm/lures_config_test.go` and `dm/mint_test.go` |
| Breadcrumb metadata drifts toward LLM prompt injection | Violates defensive-only security policy and project invariants | Emit only structured neutral API state enums and sealed cursor URLs (`pending_shard_verification`, `manifest_quorum_ready`, etc.); forbid natural-language instructions or imperative prompts | Code review + unit tests asserting neutral structured schema fields and zero imperative prompt strings |



<!-- workspace-sync: 2026-12-22 -->
