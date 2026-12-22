# Ukemi - DecoyMesh v1.5.0 Technical Plan

## 1. Goal & Core Invariants

Ukemi - DecoyMesh v1.5.0 advances the project from a local demo-ready v1.4 sidecar to a production-ready, anti-fingerprinting, one-pull GHCR release (`v1.5.0`).

All v1.5.0 changes strictly preserve core invariants:

- **Zero external dependencies:** Go standard library only (`dm/go.mod` contains zero `require` directives and no `dm/go.sum` exists).
- **Strict fail-fast validation:** Invalid environment variables or JSON configuration fail at startup with a non-zero exit code before serving traffic.
- **Fail-open Nginx routing:** Real application routes remain untouched; excess decoy traffic (`429`) terminates statically at Nginx (`@devnull`), sidecar outages (`502`–`504`) fall back to `@app`, and shadow mode never proxies traffic to the decoy sidecar.
- **100% backward compatibility (v1.0–v1.4):** When optional v1.5 settings (`DECOY_SECRET_PREVIOUS`, `EDGE_KEY_PREVIOUS`, and the `labyrinth` block in `lures.json`) are unset, runtime behavior and `-nginx` / `-nginx -shadow` output remain identical to v1.4.
- **Defensive scope only:** No runtime LLM, no Proof-of-Work, no prompt injection, no default secrets, and no attacker-side execution.
- **No overlap with community Good First Issues `#1`–`#4`:** Caddy/Traefik configs (`#1`), optional Prometheus `/metrics` (`#2`), Fail2ban/CrowdSec log parsers (`#3`), and Slack/Discord/Wazuh webhook templates (`#4`) remain open for community contributors.

## 2. Pillar 1: Zero-Downtime Secret Rotation & Active `LureDefaults`

### Dual-Secret Rotation (`DECOY_SECRET_PREVIOUS`, `EDGE_KEY_PREVIOUS`)

- **Environment validation (fail-fast):**
  - `DECOY_SECRET_PREVIOUS` and `EDGE_KEY_PREVIOUS` are optional.
  - When set, each must be at least 32 characters long and strictly distinct from its primary counterpart (`DECOY_SECRET` / `EDGE_KEY`); otherwise startup fails non-zero before binding or rendering Nginx config.
- **Canary & prefix fallback (`dm/canary.go`):**
  - Primary key always mints new canaries, derives the active internal route prefix, and computes `ipHash`.
  - `check()` verifies incoming tokens against the primary key first and falls back to `DECOY_SECRET_PREVIOUS` when configured, preserving `expired` vs `valid` verdicts.
  - `prefixes()` returns `[currentPrefix]` when no previous secret is set, or `[currentPrefix, previousPrefix]` during rotation.
- **Labyrinth cursor fallback (`dm/cursor.go`):**
  - `cursorCodec` always seals new cursors with the primary AES-256-GCM AEAD derived from `DECOY_SECRET`.
  - When `DECOY_SECRET_PREVIOUS` is set, `cursorCodec` initializes an optional `prevAEAD` and `open()` falls back to `prevAEAD` if primary decryption fails, allowing in-flight labyrinth sessions to finish cleanly.
- **Edge authentication & Nginx routing (`dm/main.go`):**
  - Sidecar accepts `X-Edge-Key` matching either primary `EDGE_KEY` or `prevEdgeKey` using constant-time comparison (`crypto/subtle`).
  - Sidecar routes both active and previous `/mesh-<8-hex>/` prefixes during rotation.
  - `RenderNginxConf` emits the previous `/mesh-<8-hex>/` location block **only** when `DECOY_SECRET_PREVIOUS` is configured (keeping output byte-identical when unset).

### Active `LureDefaults` & Reserved `/healthz` Protection

- **Enforced `LureDefaults` in `dm/lures_config.go`:**
  - `canary_ttl_hours`: `0` defaults to `720` (30 days); non-zero values must be in `24..2160` (1–90 days) and map to `maxAgeDays = ceil(canary_ttl_hours / 24)` when checking canary age.
  - `labyrinth_depth_cap`: `0` defaults to `20`; non-zero values must be in `1..20` and cap both cursor sealing/opening and labyrinth traversal depth.
  - Out-of-range values fail fast in `LuresConfig.Validate()`.
- **Reserved path rejection:**
  - `validateLure()` rejects `"/healthz"` so a custom lure can never collide with or expose the internal healthcheck endpoint.

## 3. Pillar 2: Anti-Fingerprinting Configurable Labyrinth & AI-Agent Honey-OpenAPI Pack

### Optional `"labyrinth"` Block in `lures.json`

- **Schema & strict validation:**
  - Add an optional top-level `"labyrinth"` object on `LuresConfig` decoded with `DisallowUnknownFields()`.
  - Supported string-slice overrides: `cursor_params`, `node_routes`, `services`, `regions`, and `owner_teams` (any omitted or empty list inherits the built-in defaults from `dm/labyrinth.go`).
  - Fail-fast bounds: maximum `32` entries per list, each entry `1..64` printable ASCII characters, validated against strict character allowlists (URL-safe path segments for `node_routes`, query-safe identifiers for `cursor_params`, hostname/slug-safe identifiers for `services`, `regions`, and `owner_teams`).
- **Preserved runtime bounds:**
  - Every generated labyrinth node remains strictly deterministic, stays within `[8 KiB, 32 KiB]`, emits 2–3 encrypted cursor links, respects `labyrinth_depth_cap <= 20`, and obeys the `8 MiB/min` global traffic budget with fallback to `/dev/null`.

### Curated AI-Agent Honey-OpenAPI Pack

- **New file:** `examples/lures/ai-agent-openapi.json` (kept separate; `lures.example.json` remains untouched).
- **Lure coverage:** Curated explicit lures tailored for autonomous coding/recon agents and cloud scanners: `/openapi.json`, `/.well-known/openid-configuration`, `/.aws/credentials`, `/actuator/env`, `/.env`, and `/.git/config`, paired with a domain-specific `"labyrinth"` vocabulary.
- **Automated validation:** Loaded, validated, and rendered through `LoadLuresConfig` and `RenderNginxConf` in Go unit tests so the example pack can never drift out of schema compliance.

## 4. Pillar 3: Distroless Healthcheck, `-version`, & Automated Release Pipeline

### Runtime Healthcheck & Version Flag

- **Internal `/healthz` endpoint:**
  - Handles `GET` and `HEAD /healthz` on the sidecar listener, returning `200 OK` with `{"status":"ok"}\n` (`HEAD` without body).
  - Bypasses `X-Edge-Key` enforcement, emits zero `decoy_hit` logs and zero webhook alerts, and is never routed by generated Nginx templates.
- **CLI flags (`dm/main.go`):**
  - `-version`: prints the build version string (`var version = "dev"`, injected via `-ldflags`) and exits `0` without reading secrets.
  - `-healthcheck`: evaluated before secret validation; performs an HTTP `GET` to `http://127.0.0.1:<port>/healthz` (derived from `LISTEN_ADDR`, defaulting to `127.0.0.1:8080`) with a short timeout and exits `0` on `200 OK`, `1` otherwise.

### Container & Compose Integration

- **`dm/Dockerfile`:**
  - Adds `ARG VERSION=dev` and injects `-X main.version=${VERSION}` into the static `CGO_ENABLED=0` build.
  - Adds a distroless-compatible `HEALTHCHECK` invoking `["/dm", "-healthcheck"]` (no shell or `curl` required in `gcr.io/distroless/static-debian12:nonroot`).
- **`docker-compose.yml`:**
  - Updates `edge.depends_on.decoymesh` to `condition: service_healthy` so Nginx starts only after the sidecar passes `/healthz`.

### CI & Automated Release Workflows

- **`.github/workflows/release.yml` (triggered on `v*.*.*` tags):**
  - Verifies zero `require` directives in `dm/go.mod`, runs `go vet` and `go test -race ./...`.
  - Cross-compiles static binaries for `linux/amd64`, `linux/arm64`, `darwin/amd64`, and `darwin/arm64` with `-ldflags="-s -w -X main.version=${GITHUB_REF_NAME}"`, generates `SHA256SUMS.txt`, and publishes a GitHub Release.
  - Builds and pushes multi-arch (`linux/amd64`, `linux/arm64`) images to `ghcr.io/cosminbobosea-app/ukemi-decoymesh` tagged with `${VERSION}`, minor, and `latest`.
- **`.github/workflows/ci.yml` upgrade:**
  - Runs `go test -race -count=1 ./...`, asserts `0` `require` directives in `dm/go.mod` and absence of `dm/go.sum`, and validates Compose syntax via `docker compose --profile demo config --quiet`.

## 5. Pillar 4: GitHub Growth, Comparison Table & Launch Polish

- **`README.md`:**
  - Add CI, Release, Go stdlib-only, and GHCR badges.
  - Add an honest, factual comparison table positioning Ukemi - DecoyMesh alongside **Thinkst Canarytokens**, **Cloudflare AI Labyrinth**, **Nepenthes / Iocaine**, **OpenCanary / T-Pot**, and **CrowdSec** (architecture, runtime cost, AI-agent diversion, self-hosting, and trade-offs).
  - Document one-pull GHCR usage, zero-downtime secret rotation procedure, and the `examples/lures/ai-agent-openapi.json` pack.
- **`examples/demo/demo.tape`:**
  - Reproducible VHS tape script demonstrating the 30-second Docker Compose stack (`/` `200`, custom lure hit, `canary_replay` alert, labyrinth traversal, and `429 @devnull`).
- **`.env.example`:**
  - Add commented, empty-value examples for optional `DECOY_SECRET_PREVIOUS` and `EDGE_KEY_PREVIOUS` (zero default secrets).

## 6. Implementation Phases, File-Lock Boundaries & Verification

### Phases & Modular File Limits

Because `dm/main.go` and `dm/lures_config.go` are currently at the 250-line readability ceiling, Phases 1–3 will keep each file under 250 lines by extracting focused helper files (for example `dm/nginx.go` or `dm/labyrinth_config.go`) strictly within the Go `main` package where needed.

- **Phase 0 — Technical Plan (this document):** `docs/V1_5_PLAN.md` (and `!docs/V1_5_PLAN.md` in `.gitignore`). Zero code changes.
- **Phase 1 — Secret Rotation & Active `LureDefaults`:** `dm/canary.go`, `dm/cursor.go`, `dm/lures_config.go`, `dm/main.go` (plus focused helper split if >250 lines), and unit tests (`dm/main_test.go`, `dm/labyrinth_test.go`, `dm/lures_config_test.go`, `dm/nginx_test.go`).
- **Phase 2 — Configurable Labyrinth & Honey-OpenAPI Pack:** `dm/labyrinth.go`, `dm/lures_config.go` / `dm/labyrinth_config.go`, `examples/lures/ai-agent-openapi.json`, and dedicated unit tests.
- **Phase 3 — `/healthz`, `-healthcheck`, `-version`, Container & CI/Release:** `dm/main.go`, `dm/Dockerfile`, `docker-compose.yml`, `.github/workflows/ci.yml`, `.github/workflows/release.yml`, and tests (including `dm/e2e.sh` `/healthz` check).
- **Phase 4 — Growth & Launch Polish:** `README.md`, `examples/demo/demo.tape`, `.env.example`.
- **Phase 5 — Final Verification & `v1.5.0` Tagging:** Full verification gate run, hygiene audit, and `v1.5.0` release verification.

### Protected Files Across v1.5.0

The following files remain strictly untouched across all v1.5.0 phases:

- `dm/go.mod` (zero `require` entries; no `dm/go.sum`)
- `dm/alerts.go`
- `dm/logagg.go`
- `dm/logagg_test.go`
- `dm/lab_bench_test.go`
- `lures.example.json`
- `docs/V1_4_PLAN.md`
- `SECURITY.md`
- `LICENSE`

### Mandatory Verification Gates (Every Code Phase)

1. `gofmt -l .` (empty output, exit `0`)
2. `go vet ./...` (empty output, exit `0`)
3. `go test -race -v -count=1 ./...` (all tests green, zero data races)
4. `go build -o dm . && bash e2e.sh` (followed by removing `dm/dm`)
5. Confirm `dm/go.mod` has `0` `require` lines and `dm/go.sum` does not exist
6. Compose & workflow syntax checks (`docker compose --profile demo config --quiet` in CI, `nginx -t` on generated configs)

### Risk & Regression Matrix

| Risk | Impact | Mitigation | Verification |
| --- | --- | --- | --- |
| Secret rotation breaks active sessions or alters default `-nginx` output | Dropped canary alerts or Nginx diff regression when unset | Dual-key fallback only when `*_PREVIOUS` is set; reject identical/short keys at startup | Unit tests for rotation overlap + byte-identical v1.4 `-nginx` snapshot test |
| Custom `"labyrinth"` vocabulary injects invalid URLs or blows response size | Malformed links or breach of `[8 KiB, 32 KiB]` / `8 MiB/min` bounds | Strict char allowlists, max 32 items & 64 chars, keep existing size/budget clamps | Fuzz/table tests for invalid strings + size & budget invariant tests |
| `/healthz` exposed through Nginx or logs noisy `decoy_hit` events | Internal probe leaks externally or pollutes defender telemetry | Never emit `/healthz` in Nginx templates; reject `"/healthz"` in `validateLure()`; bypass logger/alerts | `dm/nginx_test.go`, `dm/lures_config_test.go`, and `dm/main_test.go` assertions |
| `LureDefaults` changes break existing `lures.example.json` | Existing v1.3/v1.4 deployments fail startup | Map `0` to v1.4 defaults (`720` hours, `20` depth); validate bounds `24..2160` and `1..20` | Load & test `lures.example.json` + boundary tests in `dm/lures_config_test.go` |
| Release workflow ships unsigned/broken multi-arch image or dirty deps | Broken GHCR pulls or supply-chain hygiene regression | Gate `release.yml` on `0 require`, `go test -race`, `SHA256SUMS.txt`, and `-healthcheck` smoke | CI check + post-tag GHCR pull & `-version` verification |



<!-- workspace-sync: 2026-12-22 -->
