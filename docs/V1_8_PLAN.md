# Ukemi - DecoyMesh v1.8.0 Technical Plan

## 1. Goal & Core Invariants

Ukemi - DecoyMesh v1.8.0 upgrades the sidecar from a passive cryptographic tripwire and polymorphic labyrinth (`v1.7.1`) to a closed-loop, machine-speed detection, decision, and containment platform (`v1.8.0`) with an external `morluto/rea` + Ghidra Evidence bridge.

All v1.8.0 changes preserve existing repository invariants:

- **Zero external Go dependencies:** Go standard library only (`dm/go.mod` contains `0` `require` directives and `dm/go.sum` never exists).
- **Small, modular Go files:** Every `.go` source and test file stays `<= 250` lines with one clear responsibility. Because `dm/lures_config.go` (`248` lines) and `dm/main.go` (`248` lines) sit near the ceiling, new logic is extracted into dedicated modules rather than grown inline.
- **Strict fail-fast validation & fail-open proxy safety:** Invalid environment variables, malformed configs, or unsafe headers fail at startup before serving traffic. Real application routes remain untouched; `-shadow` mode never proxies traffic to the decoy sidecar.
- **100% backward compatibility:** When optional v1.8.0 configuration and environment variables are unset, `./dm -nginx`, `./dm -nginx -shadow`, `./dm -caddy`, `./dm -traefik`, and existing webhook consumers behave identically to `v1.7.1`.
- **Zero overlap with open Good First Issues `#5`–`#8`:** Grafana dashboard JSON (`#5`), Helm chart (`#6`), Envoy/HAProxy configs (`#7`), and OpenTelemetry OTLP relay (`#8`) remain open for community contributors.

### Three Non-Negotiable v1.8.0 Safety Rules

1. **Golden Rule 1 — Anti-Self-DoS (`BREACH_ACTIVE` scope):** The `BREACH_ACTIVE` circuit-breaker state may **only** be triggered by out-of-band `seeded_sources` (internal DB, CI/CD, or secret-store canaries), **never** by public HTTP lures such as `/.env` or `/openapi.json`.
2. **Golden Rule 2 — Preserve 0% False Positives:** Hard cryptographic proof (`canary_replay`, `/internal/verify-token` hit, or `BREACH_ACTIVE` on `seeded_sources`) may yield `DENY`, `DECEIVE`, or `STEP_UP`. Soft policy drift against REA-derived contracts (`policies.json`) **must** default to `AUDIT` or `STEP_UP` and must **never** return hard `DENY` unless `enforce: true` is explicitly configured for that rule.
3. **Golden Rule 3 — Zero Bloat in `dm/`:** `morluto/rea` (Node.js) and Ghidra (JVM) **never** enter `dm/`. They live strictly outside `dm/` under `examples/rea-ghidra/` and integrate exclusively via clean JSON contracts (`policies.json`, `lures.json`, and signed webhooks).

## 2. Pillar 1: Machine-Speed Anti-Evasion & Priority Alerting

Harden decoy presentation before replay, accept tokens across realistic API transport vectors, and guarantee critical breach alerts survive high-volume noise floods.

- **Pre-replay anti-fingerprinting in `lures.json` (extracted to `dm/evasion.go`):**
  - Optional `route_prefix`: replaces the hardcoded `/mesh-` prefix segment when configured, validated against a strict safe path-segment allowlist (`[a-z0-9-]`, length `2..24`, no slashes or reserved segments) and reflected consistently in generated proxy configs (`-nginx`, `-caddy`, `-traefik`) and `-mint` URLs.
  - Optional `token_prefix`: prepends a realistic prefix (e.g. `sk_live_`, `pk_live_`, max `16` chars, `[a-zA-Z0-9_-]`) deterministically on mint and strips it before HMAC verification.
  - Optional `response_headers`: map of up to `8` safe HTTP response headers mirrored from the real app stack (strictly rejecting CR/LF, `Set-Cookie`, `Transfer-Encoding`, `Content-Length`, `Connection`, and hop-by-hop headers).
- **Multi-vector token extraction (`dm/http_util.go`):**
  - Inspect request credentials in deterministic priority order: `Authorization: Bearer`, `X-API-Key`, `Api-Key`, `X-Auth-Token`, then query parameters `api_key` and `token`.
  - Keep request parsing bounded (`4 KiB` body limit) and never log extracted token values to `stdout`.
- **Alert-starvation defense (`dm/alerts.go`):**
  - Reserve a dedicated priority webhook rate-limit budget for `seeded_sources` (top-down byte codes `255..224`) separate from the shared public-lure budget so a sustained flood against `/.env` can **never** suppress or drop a critical DB/CI breach alert.
- **Nginx rate-limit zone separation (`dm/nginx.go`):**
  - When opt-in anti-evasion/replay settings are enabled, isolate replay-path rate limiting (`/<route_prefix>-<8-hex>/`) from public lure rate limiting (`/.env`, `/openapi.json`, etc.) so an edge `429` flood on public lures cannot mask a confirmed `canary_replay` before it reaches `dm`.
  - Preserve byte-for-byte default `./dm -nginx` and `./dm -nginx -shadow` output when no v1.8.0 options are configured.

## 3. Pillar 2: Machine-Speed Decision Engine (`dm/decide.go`, `dm/policy.go`)

Add loopback/internal-only decision endpoints so real applications can react in sub-millisecond time without touching legitimate authenticated traffic. Both endpoints require `X-Edge-Key` authentication and are **never** emitted as public routes by proxy generators.

- **`POST /internal/verify-token` (`< 0.2 ms` pure HMAC path):**
  - Designed to be called asynchronously by the real application **only** on its `401 Unauthorized` error path (`0 ms` overhead on valid authenticated requests).
  - Verifies the supplied token (after optional `token_prefix` stripping) against active and `*_PREVIOUS` HMAC keys without writing to disk or calling external services.
  - Detects stolen `seeded_sources` credentials replayed directly against real API endpoints (e.g. `/api/v1/users`) even when the attacker never visits `/mesh-<8-hex>/`, updates tainted-actor / `BREACH_ACTIVE` state (for `seeded_sources` only), and queues a priority webhook alert.
- **`POST /internal/decide` (`< 0.5 ms` in-memory PDP):**
  - Evaluates critical real routes `X` (e.g. `/api/v1/export`, `/api/v1/payouts`) against verified breach state and optional REA-derived route contracts.
  - Returns a structured JSON verdict: `ALLOW`, `STEP_UP`, `DENY`, or `DECEIVE`, along with machine-readable `reason` and optional `source` attribution (never echoing raw tokens or secrets).
- **Bounded in-memory state (`dm/decide.go`):**
  - Tainted-actor LRU/TTL map capped at `4,096` IPs (default TTL `15m`, bounded memory, no unbounded map growth).
  - Strict `BLOCKLIST_IGNORE_CIDRS` allowlist parsed fail-fast at startup so internal health checks, reverse proxies, and office NATs can never be tainted or blocked.
  - `BREACH_ACTIVE` per-`seeded_source` circuit breaker with configurable TTL, automatic expiry, and authenticated manual reset support (`POST /internal/reset-breach` or expiry window); strictly ignores HTTP lures per Golden Rule 1.
- **Optional `POLICIES_CONFIG` (`policies.json`, parsed by `dm/policy.go`):**
  - Strict `encoding/json` decoding (`DisallowUnknownFields()` and trailing-data rejection).
  - Declares critical routes `X`, expected HTTP methods/headers/preconditions, bound `seeded_sources`, and explicit `enforce` boolean (`false` by default — yielding `AUDIT`/`STEP_UP` only per Golden Rule 2).
- **Prometheus metrics (`dm/metrics.go`):**
  - Pre-registered, strictly bounded counters: `decoymesh_decide_verdicts_total{verdict="allow|step_up|deny|deceive"}` and `decoymesh_verify_token_hits_total{result="valid|invalid|expired"}`.
  - Zero PII: never exposes client IPs, `ip_hash`, raw paths, tokens, `canary_id`, or secrets.

## 4. Pillar 3: Cryptographically Signed Action Webhooks & Forensic Context

Make outbound incident-response webhooks tamper-proof, replay-resistant, and immediately actionable by automated containment receivers.

- **HMAC-SHA256 webhook signatures (`WEBHOOK_SIGNING_SECRET`):**
  - Optional env var (`>= 32` chars when set; fail fast if shorter).
  - Signs every outbound webhook POST with `X-DecoyMesh-Signature: t=<unix>,v1=<hex_hmac_sha256(t + "." + body)>` (Stripe-style anti-replay scheme covering timestamp and exact raw JSON bytes).
- **Enriched, backward-compatible webhook JSON (`dm/alerts.go`):**
  - Preserves all existing keys (`event`, `lure`, `canary_id`, `ip`, `count`) unchanged.
  - Adds `severity` (`"critical"` for `seeded_sources`, `"high"` for HTTP lures), `ts` (RFC3339 UTC), and bounded sanitized forensic context: `method`, `path`, and `ua` (truncated to `128` printable ASCII chars with control characters stripped; never request bodies, cookies, headers containing credentials, or full canary tokens).
- **Reference containment receiver (`examples/webhooks/containment.py`):**
  - Python 3 standard-library-only HTTP listener verifying `X-DecoyMesh-Signature` with constant-time `hmac.compare_digest` and a `5`-minute timestamp replay window.
  - Demonstrates structured handling and automated containment hooks strictly when `severity == "critical"`, rejecting unsigned or stale requests with `401`.

## 5. Pillar 4: Defensive `morluto/rea` + Ghidra Evidence Bridge (`examples/rea-ghidra/`)

Connect offline static/binary reverse-engineering evidence to DecoyMesh contracts without adding any non-Go runtime dependency to `dm/`.

- **External CLI converter (`examples/rea-ghidra/rea_to_decoymesh.py`, Python 3 stdlib only):**
  - Ingests `morluto/rea` (`npx rea-agents ... --json`, including Ghidra native/APK Evidence providers) JSON snapshots from disk.
  - Outputs:
    1. A validated `policies.json` draft mapping real client call contracts for critical routes `X` (methods, expected headers, precondition keys) with `enforce: false` (`AUDIT`/`STEP_UP` safe default per Golden Rule 2).
    2. A REA-aware `lures.json` overlay aligning decoy `route_prefix`, `token_prefix`, and safe `response_headers` with observed client stack conventions (never injecting real secrets).
  - Strictly validates output schemas, rejects unsafe headers/paths, and ships with a synthetic sample fixture and stdlib `unittest` suite.
- **Documentation (`examples/rea-ghidra/README.md`):**
  - End-to-end guide covering three workflows: (1) pre-deploy CI contract extraction with `morluto/rea` + Ghidra, (2) REA-aware decoy overlay generation, and (3) asynchronous post-capture analysis loop plus CI red-team verification.

## 6. Phased Execution Plan, Verification Gates & Risk Matrix

### Phases & Strict File-Lock Boundaries

- **Phase 0 — Technical Plan (this document):**
  - *Allowed:* create `docs/V1_8_PLAN.md`; modify `.gitignore` (+1 line `!docs/V1_8_PLAN.md`).
  - *Protected:* all other files untouched.
- **Phase 1 — Pillar 1 (Anti-Evasion, Multi-Vector Extraction, Priority Alerts & Nginx Zones):**
  - *Allowed:* create `dm/evasion.go`, `dm/evasion_test.go`; modify `dm/lures_config.go`, `dm/seeded.go`, `dm/http_util.go`, `dm/alerts.go`, `dm/nginx.go`, `dm/caddy.go`, `dm/traefik.go`, `dm/main.go`, and corresponding `*_test.go` files (keeping every file `<= 250` lines).
  - *Protected:* `dm/go.mod`, `dm/cursor.go`, `dm/labyrinth.go`, `dm/labyrinth_shapes.go`, `dm/tarpit.go`, `dm/health.go`, `examples/*`, `README.md`, `SECURITY.md`, `.github/*`.
- **Phase 2 — Pillar 2 (Decision Engine, `/internal/verify-token`, `/internal/decide`, `BREACH_ACTIVE` & Metrics):**
  - *Allowed:* create `dm/decide.go`, `dm/policy.go`, `dm/decide_test.go`, `dm/policy_test.go`; modify `dm/main.go`, `dm/metrics.go`, `dm/metrics_test.go`, `dm/http_util.go`.
  - *Protected:* `dm/go.mod`, `dm/nginx.go`, `dm/caddy.go`, `dm/traefik.go`, `dm/labyrinth*.go`, `dm/tarpit.go`, `dm/health.go`, `examples/*`, `README.md`, `SECURITY.md`.
- **Phase 3 — Pillar 3 (Signed Webhooks, Forensic Fields & `containment.py`):**
  - *Allowed:* create `dm/webhook_sign.go`, `dm/webhook_sign_test.go`, `examples/webhooks/containment.py`; modify `dm/alerts.go`, `dm/main.go`, `examples/webhooks/README.md`, `.github/workflows/ci.yml` (`py_compile` step only).
  - *Protected:* `dm/go.mod`, `dm/nginx.go`, `dm/caddy.go`, `dm/traefik.go`, `dm/labyrinth*.go`, `dm/decide.go`, `dm/policy.go`, `README.md`.
- **Phase 4 — Pillar 4 (`examples/rea-ghidra/` Evidence Bridge):**
  - *Allowed:* create `examples/rea-ghidra/rea_to_decoymesh.py`, `examples/rea-ghidra/test_rea_to_decoymesh.py`, `examples/rea-ghidra/sample_evidence.json`, `examples/rea-ghidra/README.md`; modify `.github/workflows/ci.yml` (`py_compile` + `unittest` step only).
  - *Protected:* all `dm/*`, `README.md`, `SECURITY.md`, `docs/V1_*_PLAN.md`.
- **Phase 5 — Documentation Alignment & `v1.8.0` Release Gate:**
  - *Allowed:* modify `README.md`, `docs/USE_CASES.md`, `SECURITY.md`, `.env.example`.
  - *Protected:* all `dm/*.go`, `dm/go.mod`, `docker-compose.yml`, `LICENSE`, `CONTRIBUTING.md`, `CODE_OF_CONDUCT.md`, `ACCESSIBILITY.md`, `docs/V1_4_PLAN.md`–`docs/V1_7_PLAN.md`.

### Mandatory Verification Gates

1. Every `.go` source and test file in `dm/` is `<= 250` lines (`wc -l dm/*.go`).
2. `gofmt -l dm` is empty and `go vet -C dm ./...` exits `0`.
3. `go test -C dm -race -v -count=1 ./...` passes with zero data races.
4. `go build -C dm -o dm . && bash dm/e2e.sh && rm -f dm/dm` passes cleanly, verifying backward-compatible `-nginx` / `-nginx -shadow` output when v1.8.0 options are unset.
5. `PYTHONDONTWRITEBYTECODE=1 python3 -m py_compile` passes for `examples/webhooks/containment.py` and `examples/rea-ghidra/rea_to_decoymesh.py` (plus `unittest` for the REA converter), with zero `__pycache__` artifacts left on disk.
6. Confirm `dm/go.mod` has `0` `require` lines and `dm/go.sum` does not exist.
7. Hygiene audit on all changed files confirms `0` Romanian diacritics, `0` hardcoded secrets, `0` forbidden terms, and `0` unexpected tabs.

### Risk & Regression Matrix

| Risk | Impact | Mitigation | Verification |
| --- | --- | --- | --- |
| Public lure hit trips `BREACH_ACTIVE` circuit breaker | Self-DoS blocking legitimate users on critical routes `X` | Gate `BREACH_ACTIVE` strictly to `seeded_sources` byte codes (`255..224`); ignore HTTP lures completely (Golden Rule 1) | Unit tests in `dm/decide_test.go` asserting `/.env` replay never opens `BREACH_ACTIVE` |
| Uncalibrated REA policy drift causes false-positive `DENY` | Legitimate client requests rejected on real routes | Default every `policies.json` rule to `enforce: false` (`AUDIT`/`STEP_UP` only) unless explicitly opted in (Golden Rule 2) | Schema + verdict tests in `dm/policy_test.go` and `test_rea_to_decoymesh.py` |
| `/.env` flood starves DB/CI breach webhook alerts | Delayed incident response during active breach | Dedicated reserved priority rate-limit budget in `dm/alerts.go` for `seeded_sources` + separate Nginx replay rate-limit zone | Flood simulation test in `dm/alerts_test.go` / `dm/evasion_test.go` verifying seeded alert delivery |
| Tainted-actor cache grows unbounded or bans internal NAT | OOM risk or internal outage | Hard LRU cap (`4,096` IPs), finite TTL (`15m`), and fail-fast `BLOCKLIST_IGNORE_CIDRS` allowlist | Eviction, expiry, and CIDR-allowlist tests in `dm/decide_test.go` |
| Header injection via `response_headers` or forged webhook | HTTP response splitting or spoofed containment bans | Reject CR/LF and unsafe headers at startup; sign webhooks with `t=<unix>,v1=<hmac>` and enforce 5m replay window | Negative config tests in `dm/evasion_test.go` and signature/skew tests in `dm/webhook_sign_test.go` |
| Adding logic pushes `dm/lures_config.go` or `dm/main.go` past `250` lines | Violates modularity invariant | Extract anti-evasion, decision engine, policy parser, and webhook signing into dedicated modules (`evasion.go`, `decide.go`, `policy.go`, `webhook_sign.go`) | Mandatory `wc -l dm/*.go` gate at every phase |


<!-- workspace-sync: 2026-12-22 -->
