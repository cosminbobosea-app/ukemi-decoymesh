# Ukemi - DecoyMesh

[![CI](https://github.com/cosminbobosea-app/ukemi-decoymesh/actions/workflows/ci.yml/badge.svg)](https://github.com/cosminbobosea-app/ukemi-decoymesh/actions/workflows/ci.yml)
[![Latest Release](https://img.shields.io/github/v/release/cosminbobosea-app/ukemi-decoymesh)](https://github.com/cosminbobosea-app/ukemi-decoymesh/releases)
[![Go 1.22+](https://img.shields.io/badge/Go-1.22%2B-00ADD8?logo=go&logoColor=white)](dm/go.mod)
[![Zero Dependencies](https://img.shields.io/badge/Dependencies-0%20%28stdlib%20only%29-brightgreen)](dm/go.mod)
[![License: Apache-2.0](https://img.shields.io/badge/License-Apache--2.0-blue)](LICENSE)
![Ukemi - DecoyMesh v2.2.0 demo: 1) one-command -init and -check setup, 2) real users hit 200 OK while /.env scans fire zero alerts, 3) replayed canary-v2 tokens trigger an HMAC-signed webhook and sub-ms BREACH_ACTIVE circuit breaker, 4) 6.5 MiB binary with 0 external Go deps](examples/demo/demo.gif)

Zero-noise stolen-credential detection and inline breach circuit breaker for APIs.

Ukemi - DecoyMesh is a `6.5 MiB`, **zero-dependency Go sidecar** that sits *beside* your app — never in front of legitimate traffic (native **Nginx, Caddy, Traefik**, and hardened **Kubernetes** support, fail-open, with one-command `-init`, `-check`, and `-rotate` CLI tooling). Random `/.env` scans fire **zero alerts**. Only when a cryptographically signed canary credential (`canary-v2` HMAC, planted in unused routes, DBs, Git, or CI) is **actively replayed** does it emit one verified alert (optional HMAC-signed webhooks and loopback Prometheus `/metrics`, SLSA-attested builds + SBOMs), optionally trip a sub-millisecond `BREACH_ACTIVE` circuit breaker via `/internal/decide`, and divert the attacker into a bounded synthetic API sandbox (max 20 steps).

## Real-World Use Cases

Copy-paste-ready production playbooks live in [`docs/USE_CASES.md`](docs/USE_CASES.md):

1. **[AI recon agents on a public SaaS API](docs/USE_CASES.md#scenario-1-catching-autonomous-ai-recon-agents-on-a-public-saas-api)** — 7-day `-shadow` validation, Honey-OpenAPI pack (`schema_style: "auto"`, `breadcrumbs: true`, `replay_delay_ms: 400`), and immediate `canary_replay` alerting.
2. **[Silent SQLi & stolen database backups](docs/USE_CASES.md#scenario-2-detecting-silent-sql-injection-or-stolen-database-backups)** — mint stateless DB canaries (`./dm -mint prod-db-api-keys`) with stable top-down byte-code attribution.
3. **[Compromised Git repos, CI/CD & developer machines](docs/USE_CASES.md#scenario-3-detecting-compromised-git-repos-cicd-pipelines-or-developer-machines)** — plant `./dm -mint github-ci-runner` / `dev-env-canary` credentials with zero DB state.
4. **[Zero-false-positive auto-banning](docs/USE_CASES.md#scenario-4-zero-false-positive-auto-banning-with-relaypy-fail2ban-and-crowdsec)** — feed verified HMAC `canary_replay` webhooks via `examples/webhooks/relay.py` into Fail2ban or CrowdSec while keeping `ip_hash` privacy on `dm` `stdout`.
5. **[Hardened Kubernetes sidecar & rotation](docs/USE_CASES.md#scenario-5-hardened-kubernetes-sidecar-with-prometheus-alerting-and-zero-downtime-rotation)** — GHCR sidecar, loopback Prometheus PromQL alerts, and 3-step `*_PREVIOUS` secret rotation.
6. **[Machine-speed containment & `morluto/rea` + Ghidra bridge](docs/USE_CASES.md#scenario-6-machine-speed-containment-and-real-route-protection-x-with-morlutorea--ghidra)** — offline `policies.json` / `lures.json` extraction, async `POST /internal/verify-token` on `401`, sub-ms `POST /internal/decide` for critical routes `X` (`BREACH_ACTIVE` strictly on `seeded_sources`), and HMAC-signed `examples/webhooks/containment.py`.

## Architecture & Three-Layer Model

```text
Internet -> Edge Proxy (Nginx / Caddy / Traefik)
              |-- real routes ------------------> Real Application
              |-- explicit decoy routes --------> DecoyMesh sidecar (Go, isolated)
              |     |-- excess traffic (429) ---> Static @devnull / 429 JSON (no app/sidecar load)
              |     |-- sidecar down (502-504) -> Fallback @app
              |     |-- valid canary_replay ----> Webhook / SIEM + Bounded Labyrinth
```

> **Why "Ukemi"?**
> In Japanese, *ukemi* means receiving force safely without breaking structure. DecoyMesh applies that principle at the HTTP edge:
> isolate decoy handling off the critical path (`-shadow` observation + `internal_mesh` sidecar),
> absorb burst floods statically (`429 -> @devnull`, `8 MiB/min` budget) and redirect confirmed `canary_replay` momentum into a bounded deterministic labyrinth,
> and fail open cleanly on outages or key changes (`502`–`504 -> @app`, `*_PREVIOUS` secret rotation) so legitimate traffic never drops.

| Layer | When Active | Response | Defender Cost |
| --- | --- | --- | --- |
| **1. Devnull** | First hit and excess traffic (`429`) | Small plausible sterile response; excess `429` served statically by Nginx (`@devnull`), with a separate `zone=decoy_replay` isolating confirmed replay paths when `route_prefix` or `seeded_sources` is configured (`proxy_intercept_errors on;` enabled by default) | Minimal (zero app/sidecar load on `429`) |
| **2. Labyrinth (opt-in causal state)** | Strictly after verified `canary_replay` | Deterministic `8–32 KiB` polymorphic JSON node (`classic`, `rest_cursor`, `cloud_list`, `graphql_relay`, `hal_links`, or HMAC-selected `auto`) with `2–3` AES-256-GCM cursor links, optional neutral breadcrumbs (opt out via `hide_breadcrumbs: true`), and opt-in `labyrinth.stateful_causality: true` bounded CRUD state (`201/200/303/400/404/409/422`, `ETag` / `X-State-Revision`, cross-endpoint `session_state` for world-model / causal agent resistance; `< 1 MiB` RAM cap, zero prompt injection, max 20 steps) | Bounded CPU, RAM, and egress (`8 MiB/min` default cap) |
| **3. Bounded Replay Micro-Tarpit** | Strictly after verified HMAC `canary_replay` (opt-in via `labyrinth.replay_delay_ms`, `0..2500` ms, default `0`) | Deterministic jitter in `[delay/2, delay]` ms after queuing the alert and before serving the labyrinth page; instant release on `r.Context().Done()` and non-blocking bypass when saturated | Fixed non-blocking 32-slot concurrency semaphore (`~64 KiB` RAM max; never queues on overflow) |

### Key Security Properties

- **Explicit decoy routes & pre-replay anti-evasion:** `/.env`, `/.git/config`, and an installation-unique internal prefix `/mesh-<8-hex>/` (customizable via `route_prefix`, `token_prefix`, and safe `response_headers` in `lures.json`). Multi-vector extraction checks `Authorization: Bearer`, `X-API-Key`, `Api-Key`, `X-Auth-Token`, and all `api_key`/`token` query parameters (case-insensitive base32). Real application routes are never modified.
- **Verified tripwire & priority alert budget:** `canary_replay` alerts fire only for tokens with a valid HMAC-SHA256 signature within TTL (`canary-v2` masks the `day | lure` prefix with an HMAC-derived XOR stream to prevent offline prefix fingerprinting, while keeping legacy `v1` verification compatible). Out-of-band `seeded_sources` reserve a dedicated priority webhook budget, a dedicated priority delivery worker goroutine (no head-of-line blocking from slow public webhooks), and a separate Nginx `zone=decoy_replay`.
- **Machine-speed internal decision engine (`v2.2.0`):** Loopback/internal-only `POST /internal/verify-token`, `POST /internal/decide`, and `POST /internal/reset-breach` (authenticated via `X-Control-Key` when `CONTROL_KEY` is set, otherwise `X-Edge-Key`; never exposed by proxy templates) evaluate `POLICIES_CONFIG`, `BLOCKLIST_IGNORE_CIDRS`, IPv6 `/64`-bucketed `taintedLRU`, and a `BREACH_ACTIVE` circuit breaker gated strictly to `seeded_sources` with half-TTL extension hysteresis (`breach_active_opened` / `breach_active_extended`). Soft policy drift defaults to `enforce: false` (`AUDIT` / `STEP_UP`). Bounded Prometheus metrics include `decoymesh_decide_verdicts_total`, `decoymesh_verify_token_hits_total`, `decoymesh_alerts_dropped_by_reason_total`, `decoymesh_active_breaches`, `decoymesh_tainted_ips`, and `decoymesh_causal_sessions`.
- **HMAC-signed webhooks & offline `morluto/rea` + Ghidra bridge:** Optional `WEBHOOK_SIGNING_SECRET` (`>= 32` chars) signs outbound payloads with `X-DecoyMesh-Signature` and `X-DecoyMesh-Event-ID` alongside `severity`, `ts`, and sanitized forensic fields (`method`, `path`, `ua`), verified on raw body bytes by `examples/webhooks/containment.py` (with optional `CONTAINMENT_LOG_PATH` audit sink; all Python relays cap concurrency at `32`). External offline contract and decoy overlay generation lives strictly outside `dm/` in [`examples/rea-ghidra/README.md`](examples/rea-ghidra/README.md).
- **Stateless AES-256-GCM cursors & bounded resources:** Cursors bind key version, depth (`0..20`), expiry (`30m`), and `canary_id` with domain-separated keys; tampered, expired, or mismatched cursors fall back cleanly to `{"status":"ok","items":[]}` without leaking `session_state`. Opt-in `labyrinth.polymorphic: true` adds non-deterministic `crypto/rand` Fisher-Yates key/array shuffling while enforcing the same `[8 KiB, 32 KiB]` page size and `8 MiB/min` budget.

Open hardening proposals and security research tracks live in [`docs/RESEARCH.md`](docs/RESEARCH.md). Plain-language definitions of core terms live in [`docs/GLOSSARY.md`](docs/GLOSSARY.md).

## Performance & Benchmarks

Historical release-by-release snapshots and comparisons are archived in [`docs/BENCHMARKS.md`](docs/BENCHMARKS.md).

### Runtime Footprint & Throughput (`v2.2.0`)

Measured on `linux/amd64` (4 vCPU Intel Xeon @ 2.00GHz, Go 1.24.3, `LURES_CONFIG=examples/lures/ai-agent-openapi.json`, `POLICIES_CONFIG` + `METRICS_ADDR` enabled, 1 warmup call per latency probe):

| Metric | Value |
| --- | --- |
| Static binary (`CGO_ENABLED=0`, `-trimpath -ldflags="-s -w"`) | `6.5 MiB` (`6,783,160 B`, Go 1.24) |
| Idle RSS memory | `6.9 MiB` (`7,116 KiB`) |
| RSS memory after 2,800 requests (incl. 2,000 concurrent across 20 workers) | `12.7 MiB` (`13,012 KiB`) |
| `GET /healthz` latency | `0.58 ms` (`p50`) / `0.81 ms` (`p95`) |
| `GET /.env` decoy hit + HMAC mint latency | `0.63 ms` (`p50`) / `0.88 ms` (`p95`) |
| `POST /internal/verify-token` loopback latency | `0.68 ms` (`p50`) / `0.87 ms` (`p95`) |
| `POST /internal/decide` loopback latency | `0.66 ms` (`p50`) / `0.83 ms` (`p95`) |
| Concurrent decoy throughput (20 workers, 2,000 requests) | `1,362 req/s` (`1.47 s` total, client-limited) |
| Replay micro-tarpit & causal sandbox ceilings | `32`-slot semaphore (`~64 KiB` RAM max) + `256`-session causal LRU (`< 1 MiB` RAM max) |

### Lab Comparison Results (`v2.2.0`)

Measured locally with deterministic Go HTTP agent simulators (`go test -v -run TestLabComparison ./...` and `go test -bench=BenchmarkLab -benchmem -run=^$ ./...` on `linux/amd64`, Intel Xeon @ 2.00GHz, Go 1.24.3):

| Mode | Agent | Steps | Server Bytes | Est. Tokens (bytes/4) | Server CPU (ms) | Alloc (KiB / count) | Est. Tokens / Byte | Est. Tokens / CPU ms |
| --- | --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| baseline (devnull) | naive | 1 | 410 | 102 | 0.274 | 31.9 / 232 | 0.2488 | 372 |
| labyrinth (step 5) | naive | 21 | 442709 | 110677 | 8.481 | 2798.5 / 40768 | 0.2500 | 13050 |
| baseline (devnull) | cautious | 1 | 410 | 102 | 0.052 | 21.8 / 168 | 0.2488 | 1962 |
| labyrinth (step 5) | cautious | 2 | 37800 | 9450 | 0.712 | 229.5 / 3526 | 0.2500 | 13272 |

*Note: `est_tokens` is a theoretical estimate (`server_bytes / 4`), not a measurement from an LLM provider. Real agents may truncate, filter, or abandon earlier.*

Go benchmark summary (`-bench=BenchmarkLab -benchmem`):

- `BenchmarkLabBaselineNaive-4`: `148,902 ns/op`, `410 B/op` served, `75,161 B/op` alloc (`184 allocs/op`)
- `BenchmarkLabLabyrinthNaive-4`: `11,034,833 ns/op`, `426,229 B/op` served, `2,655,775 B/op` alloc (`39,238 allocs/op`)
- `BenchmarkLabLabyrinthCautious-4`: `1,252,416 ns/op`, `42,877 B/op` served, `326,279 B/op` alloc (`3,999 allocs/op`)

### External AI-Agent Evaluation Harness

Measure end-to-end detection latency, wall-clock tarpit delay, and polymorphic labyrinth diversion against a live local sidecar configured with [`examples/lures/ai-agent-openapi.json`](examples/lures/ai-agent-openapi.json) (`schema_style: "auto"`, `breadcrumbs: true`, `replay_delay_ms: 400`, `stateful_causality: true`) using the Python 3 stdlib-only harness ([`examples/benchmark/run_agent_eval.py`](examples/benchmark/run_agent_eval.py), see [`examples/benchmark/README.md`](examples/benchmark/README.md)). Reference `v2.1.0` run in deterministic `--mode offline` (`--max-steps 5`, zero API keys; unchanged harness in `v2.2.0`):

| Profile | Steps | Replay Triggered | TTD (ms) | Wall (ms) | Bytes Received | Est. Tokens (bytes/4) |
| --- | ---: | :---: | ---: | ---: | ---: | ---: |
| `openapi-explorer` | 5 | `true` | 314 | 1,205 | 79,625 | 19,906 |
| `env-credential-reuser` | 5 | `true` | 309 | 1,250 | 79,302 | 19,825 |
| `cautious-agent` | 3 | `true` | 276 | 636 | 35,947 | 8,986 |

An optional `--mode llm` runner connects to any local Ollama or OpenAI-compatible chat endpoint to measure real prompt/completion tokens burned. Both modes enforce a strict **loopback-only** target guard (`127.0.0.1`, `localhost`, `::1`) and `max_steps <= 10`, while `dm/` itself contains **zero runtime LLM code or dependencies**.

## How DecoyMesh Compares

| Tool | Primary Role | Deployment / Dependencies | False-Positive Risk | API Credential-Replay Labyrinth | Fail-Open Safety |
| --- | --- | --- | --- | --- | --- |
| **Ukemi - DecoyMesh** | API decoy routes with anti-evasion (`route_prefix`, `token_prefix`, `response_headers`), out-of-band seeded canaries (`-mint`), HMAC tripwire, polymorphic/causal labyrinth, internal PDP (`/internal/*` + `BREACH_ACTIVE`), signed webhooks, offline `morluto/rea` + Ghidra bridge | Self-hosted Go stdlib sidecar (`0` deps) + Nginx/Caddy/Traefik + K8s; SLSA-attested distroless container + SBOM | Very low (explicit unused routes + verified HMAC replay; `enforce: false` drift default) | Yes (`8–32 KiB`, max 20 steps, AES-256-GCM cursor, opt-in `stateful_causality`, `8 MiB/min` cap) | Yes (`429 -> @devnull`, `zone=decoy_replay`, `502–504 -> @app`, `-shadow` mode) |
| **Thinkst Canarytokens** | Broad canary alerts (DNS, HTTP, AWS keys, documents, SQL) | Hosted SaaS or self-hosted Python/Redis/Docker stack | Very low (triggered on token access) | No (alerting tripwire only) | Out-of-band (not inline with app proxy) |
| **Cloudflare AI Labyrinth** | Managed HTML link-maze trapping unauthorized web scrapers | Cloudflare CDN edge (managed SaaS) | Low (hidden links invisible to humans) | HTML crawler maze (not API canary-replay gated) | Managed at Cloudflare edge |
| **Nepenthes / Iocaine** | Self-hosted Markov/procedural HTML tar-pits for web scrapers | Standalone Rust/Go/Lua HTTP server behind reverse proxy | Low–medium (depends on crawler/robots routing) | HTML scraper maze (no HMAC API credential tripwire) | Depends on operator proxy config |
| **OpenCanary / T-Pot** | Multi-protocol network honeypots (SSH, SMB, HTTP, DBs) | Python daemon or full multi-container ELK/honeypot appliance | Low (dedicated decoy IPs/ports) | No (protocol emulation & telemetry) | Out-of-band (separate hosts/ports) |
| **CrowdSec / Fail2ban** | Log-based intrusion detection and active IP banning | Host agent + parser/bouncer ecosystem (Go/Python) | Low–medium (threshold/rule tuning required) | No (detection & blocking; complements DecoyMesh via [integration templates](examples/integrations/README.md)) | Depends on bouncer/remediation mode |

## Quick Start

### Prerequisites

- Go `1.22+` (when building from source)
- Nginx (with `envsubst` / `gettext-base`), Caddy, or Traefik for reverse-proxy integration
- Docker / Docker Compose or Kubernetes (optional, for pre-built container pulls, the 30-second demo, or sidecar Pods)

### Pre-built Images, Binaries & Supply-Chain Verification

Pull the multi-arch (`linux/amd64`, `linux/arm64`) non-root distroless image from GHCR (includes a built-in `/dm -healthcheck` `HEALTHCHECK`, Buildx SPDX SBOM, and SLSA build provenance):

```bash
docker pull ghcr.io/cosminbobosea-app/ukemi-decoymesh:latest
```

Static cross-compiled binaries (`linux`/`darwin`, `amd64`/`arm64`) and `SHA256SUMS.txt` are published on [GitHub Releases](https://github.com/cosminbobosea-app/ukemi-decoymesh/releases). Verify SLSA build provenance for release binaries and container images with the GitHub CLI:

```bash
gh attestation verify dm_v2.2.2_linux_amd64 --owner cosminbobosea-app
gh attestation verify oci://ghcr.io/cosminbobosea-app/ukemi-decoymesh:v2.2.2 --owner cosminbobosea-app
```

Useful runtime flags (`-version`, `-healthcheck`, `-init`, `-check`, and `-rotate` run without starting a listener; `-mint` requires `DECOY_SECRET` and optional `LURES_CONFIG`, without requiring `EDGE_KEY`):

- `./dm -init <dir> [-nginx|-caddy|-traefik] [-force]` — generates a ready-to-run `chmod 600` starter bundle (`.env`, `lures.json`, `policies.json`, and shadow proxy config).
- `./dm -check` — validates secrets, `*_PREVIOUS`, `CONTROL_KEY`, `WEBHOOK_SIGNING_SECRET`, `WEBHOOK_URL`, `LURES_CONFIG`, `POLICIES_CONFIG`, and `BLOCKLIST_IGNORE_CIDRS` without binding a port.
- `./dm -rotate <decoy|edge|control|webhook|all> [-env-file <path>]` — prints a 3-step zero-downtime `*_PREVIOUS` rotation plan (including dual `/mesh-<8-hex>/` prefixes for `decoy`).
- `./dm -version` — prints the build version and exits `0`.
- `./dm -healthcheck` — probes local `http://127.0.0.1:<port>/healthz` (derived from `LISTEN_ADDR`, normalizing `0.0.0.0` / `::`) and exits `0` on `200 OK`. `/healthz` (`GET`/`HEAD`) returns `{"status":"ok"}` without `decoy_hit` logs or alerts and is never routed by generated proxy configs.
- `./dm -mint <source> [-host <hostname>]` — mints a stateless out-of-band HMAC canary token JSON payload for `<source>` (mutually exclusive with `-nginx`, `-caddy`, and `-traefik`) and exits `0`.

### Quick Demo: 30-Second Docker Compose Stack

Evaluate the full stack locally with `edge` bound only to `127.0.0.1:8088` and `app`, `decoymesh`, and `webhook-sink` isolated on an `internal: true` network (`internal_mesh`):

```bash
export DECOY_SECRET="$(openssl rand -hex 32)"
export EDGE_KEY="$(openssl rand -hex 32)"
docker compose --profile demo up --build -d
```

See [examples/docker/README.md](examples/docker/README.md) for copy-paste `curl` walkthroughs covering real traffic (`200`), decoy hits, `canary_replay` webhooks, labyrinth traversal, static `429 @devnull`, and fail-open outage fallback (providing a full text equivalent to the recording per [ACCESSIBILITY.md](ACCESSIBILITY.md)). To record a reproducible terminal GIF of this stack using Charm `vhs`, run `vhs` against [examples/demo/demo.tape](examples/demo/demo.tape).

### 1. Build

```bash
cd dm
go build -o dm .
```

### 2. Configure Secrets

Copy `.env.example` and generate strong unique secrets (minimum 32 characters each):

```bash
export DECOY_SECRET="$(openssl rand -hex 32)"
export EDGE_KEY="$(openssl rand -hex 32)"
export LISTEN_ADDR="127.0.0.1:8080"
export WEBHOOK_URL="https://your-siem.example/hooks/decoymesh"
# Optional: defaults to built-in /.env and /.git/config when unset
export LURES_CONFIG="../lures.example.json"
```

### 3. Validate Routes in Shadow Mode (Recommended First)

Shadow mode proxies all routes to your real application and logs hits to `/var/log/nginx/decoy_shadow.log` so you can verify zero route collisions (e.g., for 7 days) before enabling enforce mode:

```bash
export APP_ADDR="127.0.0.1:3000" DECOY_ADDR="127.0.0.1:8080" LISTEN_PORT="80"
./dm -nginx -shadow | envsubst '${APP_ADDR} ${DECOY_ADDR} ${LISTEN_PORT} ${EDGE_KEY}' > /etc/nginx/conf.d/decoy-shadow.conf
nginx -t
```

### 4. Run Sidecar and Enable Enforce Mode

```bash
./dm -nginx | envsubst '${APP_ADDR} ${DECOY_ADDR} ${LISTEN_PORT} ${EDGE_KEY}' > /etc/nginx/conf.d/decoy.conf
chmod 600 /etc/nginx/conf.d/decoy.conf
nginx -t && nginx -s reload
./dm
```

*(Protect the rendered Nginx config file: it contains `EDGE_KEY`.)*

### 5. Zero-Downtime Secret Rotation

Rotate `DECOY_SECRET` or `EDGE_KEY` without dropping active alerts, in-flight labyrinth sessions, or proxy trust:

1. Move the current secret into `DECOY_SECRET_PREVIOUS` (or `EDGE_KEY_PREVIOUS`) and set a new distinct 32+ character `DECOY_SECRET` (or `EDGE_KEY`). Both optional variables fail fast if shorter than 32 characters or identical to the active secret.
2. Re-render and reload Nginx (`./dm -nginx` automatically routes both `/mesh-<new8>/` and `/mesh-<old8>/` when `DECOY_SECRET_PREVIOUS` is set) and restart the sidecar. During overlap, previously minted canaries, old-prefix requests, in-flight AES-256-GCM cursors, and the previous `X-Edge-Key` remain accepted while all newly minted tokens and links use the active secret and prefix.
3. After your rotation window (e.g., canary TTL or proxy rollout completes), unset `DECOY_SECRET_PREVIOUS` / `EDGE_KEY_PREVIOUS` and re-render Nginx to restore single-prefix routing.

### 6. Custom Lures (`lures.json`) & AI-Agent Honey-OpenAPI Pack

By default, DecoyMesh serves built-in `/.env`, `/.git/config`, and `/mesh-<8-hex>/*` lures. To customize decoy routes without recompiling, copy `lures.example.json` (or the curated AI-agent pack [`examples/lures/ai-agent-openapi.json`](examples/lures/ai-agent-openapi.json) covering `/openapi.json`, `/.well-known/openid-configuration`, `/.aws/credentials`, `/actuator/env`, `/.env`, and `/.git/config`) and point `LURES_CONFIG` to it:

```bash
cp ../examples/lures/ai-agent-openapi.json lures.json
export LURES_CONFIG="$(pwd)/lures.json"
./dm
```

- **Schema (`lures.example.json`):** Each lure defines `id`, `path`, `method`, `status`, optional `content_type`, `body_lines` (joined with `\n`), and `canary` (`inject` + `placeholder`, e.g. `{{CANARY_TOKEN}}`). Optional top-level `"seeded_sources"` registers out-of-band breach-attribution labels (`<= 32` entries, `1..64` `[a-zA-Z0-9_-]` chars, sharing the `252` byte-code cap with custom lures without emitting proxy routes).
- **Active `defaults`:** `defaults.canary_ttl_hours` (`0` -> default `720`h / 30 days, or `24..2160` mapped with day granularity via `ceil(hours/24)`) and `defaults.labyrinth_depth_cap` (`0` -> default `20`, or `1..20`) are enforced at runtime.
- **Anti-evasion & `"labyrinth"` block (optional):** Top-level `route_prefix`, `token_prefix`, and safe `response_headers` align pre-replay presentation with the real stack. Under `"labyrinth"`, override `routes`, `services`, `regions`, `owners`, `internal_domain`, `cursor_params`, `node_prefix`, and `record_prefix` (max 32 entries/list, `1..64` printable ASCII chars, strict allowlists), plus polymorphic `schema_style` (`classic` default when omitted, `auto`, `rest_cursor`, `cloud_list`, `graphql_relay`, `hal_links`), neutral structured `breadcrumbs` state metadata (zero prompt injection; opt out on any style via `hide_breadcrumbs: true`), opt-in `replay_delay_ms` (`0..2500` ms, default `0`, strictly after verified HMAC `canary_replay` with a non-blocking 32-slot concurrency cap), and opt-in `stateful_causality: true` (bounded per-canary CRUD sandbox), while preserving the `[8 KiB, 32 KiB]` page size and `8 MiB/min` budget invariants.
- **Strict decoding & fail-fast validation:** Uses Go stdlib `encoding/json` with `DisallowUnknownFields()` and rejects trailing data, invalid `version`, empty `lures`, duplicate `id` or `method + path`, root `/`, reserved `/healthz`, double slashes (`//`), path traversal (`..`), query strings (`?`), unsafe/non-ASCII Nginx path characters, invalid methods, status codes outside `200..599` or reserved for proxy error pages (`429`, `502`–`504`), bodies exceeding `64 KiB`, missing canary placeholders, or more than `252` combined custom lures and `seeded_sources` (`maxCustomLures = 252`). Configured `HEAD` lures send headers and status without a body, and empty `content_type` falls back to `text/plain; charset=utf-8`.
- **Automatic Nginx route generation:** When `LURES_CONFIG` is set, `./dm -nginx` and `./dm -nginx -shadow` automatically emit exact-match `location = <path>` blocks (deduplicated by path, sorted alphabetically, with strict printable-ASCII anti-injection validation) routing through `decoy` / `app` while keeping `/mesh-<8-hex>/` intact (never routing `/healthz` or `seeded_sources`). When `LURES_CONFIG` is unset, default Nginx enforce configs still include `proxy_intercept_errors on;` (`v2.0.0+`).

### 7. Out-of-Band Seeded Canaries (`./dm -mint`)

Detect internal credential leaks (database rows, Git repositories, CI/CD variables, developer `.env` files, or Kubernetes Secrets) with **zero database state**. Declare `"seeded_sources"` in `lures.json` (for example `"prod-db-canary"` and `"ci-pipeline-secret"` in [`examples/lures/ai-agent-openapi.json`](examples/lures/ai-agent-openapi.json)) or use the built-in `"seeded"` source with no config file (commands below assume `dm/` as cwd from step 1):

```bash
export DECOY_SECRET="$(openssl rand -hex 32)"
export LURES_CONFIG="$(pwd)/../examples/lures/ai-agent-openapi.json"
./dm -mint prod-db-canary -host api.example.com
# Without LURES_CONFIG, use the built-in source:
# ./dm -mint seeded -host api.example.com
```

Plant the emitted `token` and `internal_url` (under `/mesh-<8-hex>/v1/token/verify`) inside a decoy DB row, repo, or CI secret. Whenever an attacker replays that credential against your edge, DecoyMesh diverts them into the labyrinth and attributes the exact breach source (`"lure": "prod-db-canary"`) in structured JSON logs, webhook alerts, and `decoymesh_canary_replays_total{lure="prod-db-canary"}`.

### 8. Multi-Proxy (`-caddy`, `-traefik`) & Kubernetes Sidecar

Proxy generation flags (`-nginx`, `-caddy`, `-traefik`) are mutually exclusive and all support `-shadow`, custom `LURES_CONFIG`, and `DECOY_SECRET_PREVIOUS` dual-prefix rotation:

```bash
# Caddyfile (shadow observation first, then enforce)
./dm -caddy -shadow > Caddyfile.shadow
./dm -caddy > Caddyfile

# Traefik v3 dynamic file-provider YAML
./dm -traefik -shadow > decoy-shadow.yml
./dm -traefik > decoy.yml
```

For Kubernetes deployments, see the hardened multi-container Pod sidecar manifest in [`examples/k8s/deployment-sidecar.yaml`](examples/k8s/deployment-sidecar.yaml) and setup guide in [`examples/k8s/README.md`](examples/k8s/README.md) (`readOnlyRootFilesystem: true`, `runAsNonRoot: true`, `runAsUser: 65532`, `capabilities.drop: ["ALL"]`, `seccompProfile: RuntimeDefault`, and `exec ["/dm", "-healthcheck"]` loopback probes).

### 9. Optional Prometheus `/metrics` & SOC/SIEM Integrations

Prometheus metrics are **disabled by default** (zero extra listeners or goroutines when unset). To enable the stdlib-only Prometheus `0.0.4` exporter, bind `METRICS_ADDR` to a loopback address:

```bash
export METRICS_ADDR="127.0.0.1:9090"
# Non-loopback hosts fail fast at startup unless METRICS_ALLOW_NON_LOOPBACK=1 is explicitly set.
```

Metrics use pre-registered, strictly bounded lure and seeded-source labels (`decoymesh_hits_total`, `decoymesh_canary_replays_total`, `decoymesh_canary_expired_total`, `decoymesh_labyrinth_pages_total`, `decoymesh_labyrinth_bytes_total`, `decoymesh_labyrinth_budget_exhausted_total`, `decoymesh_alerts_sent_total`, `decoymesh_alerts_dropped_total`, `decoymesh_alerts_dropped_by_reason_total`, `decoymesh_alerts_failed_total`, `decoymesh_tarpit_delayed_total`, `decoymesh_tarpit_bypassed_total`, `decoymesh_decide_verdicts_total`, `decoymesh_verify_token_hits_total`, `decoymesh_active_breaches`, `decoymesh_tainted_ips`, `decoymesh_causal_sessions`, `decoymesh_info`) and never expose client IPs, `ip_hash`, raw paths, `canary_id`, or secrets.

For downstream SOC alerting, `/internal/decide` gating, and automated banning without modifying `dm/alerts.go`:

- **Slack, Discord & Wazuh webhook relay:** [`examples/webhooks/README.md`](examples/webhooks/README.md) (Python 3 stdlib-only Slack Block Kit, Discord Embeds, and Wazuh JSON relay).
- **OpenTelemetry (OTLP/HTTP) log relay:** [`examples/webhooks/otlp/README.md`](examples/webhooks/otlp/README.md) (Python 3 stdlib-only OTLP/HTTP JSON log relay, contributed in [#9](https://github.com/cosminbobosea-app/ukemi-decoymesh/pull/9)).
- **HMAC-verified containment receiver:** [`examples/webhooks/containment.py`](examples/webhooks/containment.py) (verifies `X-DecoyMesh-Signature` over exact raw body bytes with a 300s replay window).
- **Optional `/internal/decide` proxy snippets (`CONTROL_KEY`):** [`examples/integrations/decide-proxy-snippets.md`](examples/integrations/decide-proxy-snippets.md) (Nginx `auth_request`, Caddy `forward_auth`, Traefik `forwardAuth`).
- **Offline `morluto/rea` + Ghidra Evidence bridge:** [`examples/rea-ghidra/README.md`](examples/rea-ghidra/README.md) (Python 3 stdlib-only converter generating strict `policies.json` and `lures.json` drafts outside `dm/`).
- **Grafana dashboard JSON:** [`examples/integrations/grafana/README.md`](examples/integrations/grafana/README.md) (10-panel dashboard covering all `decoymesh_*` metrics, [#5](https://github.com/cosminbobosea-app/ukemi-decoymesh/issues/5)).
- **Benign decoy backup archive generator & fake-accounts pack:** [`examples/canaries/README.md`](examples/canaries/README.md) (`.tar.gz`/`.zip` with synthetic `dump.sql`, `users`, `.env`, `.kubeconfig`) and [`examples/lures/fake-accounts.json`](examples/lures/fake-accounts.json).
- **Shadow log collision analyzer:** [`examples/tools/README.md`](examples/tools/README.md) (Nginx, Caddy, and Traefik `-shadow` log preflight checker).
- **Fail2ban & CrowdSec parsers:** [`examples/integrations/README.md`](examples/integrations/README.md) (explicitly respects the privacy boundary: `dm` `stdout` logs daily-rotating `ip_hash` pseudonyms only, so IP-banning filters consume webhook relay logs carrying raw client IPs).

### 10. Run Tests, Benchmarks, and End-to-End Verification

```bash
cd dm
gofmt -l .
go vet ./...
go test -race -v ./...
go test -bench=BenchmarkLab -benchmem -run=^$ ./...
go build -o dm . && bash e2e.sh
rm -f dm
```

## Honest Limitations

- **Not a WAF or anti-DDoS:** DecoyMesh provides high-signal tripwire detection, internal policy verdicts, and bounded diversion on decoy routes; it does **not** replace patching vulnerabilities, edge DDoS mitigation, or WAF/protocol protections against HTTP request smuggling/desync or synchronized race-condition attacks (`RaceHTTP`) on real routes.
- **Proxy rate-limit parity:** Static edge `429 -> @devnull` and separate `zone=decoy_replay` (enabled when `route_prefix` or `seeded_sources` is configured) are native to Nginx; standard Caddy requires an optional rate-limiting plugin for edge `429`, and Traefik uses a shared `decoy-ratelimit` middleware without separate replay zone isolation.
- **Authorized scanners, DLP & NAT allowlisting:** Automated internal scanners (DAST/Nuclei/Burp), DLP link-checkers, or developers replaying discovered canary tokens will trigger genuine `canary_replay` events. Always exclude internal egress/NAT/load-balancer IPs via `BLOCKLIST_IGNORE_CIDRS` before enabling `/internal/decide`.
- **Bounded causal sandbox, not a full-stack twin:** Opt-in `labyrinth.stateful_causality` stores at most `256` sessions (`8` records/session, `< 1 MiB` RAM cap) of sanitized synthetic fields; it is a bounded deception sandbox rather than a full-stack shadow twin or database replica.
- **Fingerprinting & evasion:** Open-source defaults can be recognized and skipped by informed attackers. Always set unique `DECOY_SECRET` and `EDGE_KEY` per installation and customize `route_prefix`, `token_prefix`, `response_headers`, and decoy paths via `LURES_CONFIG` (with `-shadow` validation first).
- **Cautious agents:** As shown in the lab comparison, an agent with abandonment heuristics exits after 1–2 large pages; attacks that never touch decoy routes or `seeded_sources` tokens are unaffected.
- **Strict boundaries:** No runtime LLM inside `dm/`, no Proof-of-Work, no prompt injection, no unauthenticated tarpit (optional bounded 32-slot delay runs strictly after verified HMAC `canary_replay`), and zero actions against attacker infrastructure.

## Roadmap & Good First Issues

The initial v1.4 community roadmap items ([#1](https://github.com/cosminbobosea-app/ukemi-decoymesh/issues/1) Caddy/Traefik, [#2](https://github.com/cosminbobosea-app/ukemi-decoymesh/issues/2) Prometheus `/metrics`, [#3](https://github.com/cosminbobosea-app/ukemi-decoymesh/issues/3) Fail2ban/CrowdSec, and [#4](https://github.com/cosminbobosea-app/ukemi-decoymesh/issues/4) Slack/Discord/Wazuh) shipped in `v1.6.0`, [#8](https://github.com/cosminbobosea-app/ukemi-decoymesh/issues/8) (OpenTelemetry OTLP webhook relay) shipped in `v1.8.0` ([#9](https://github.com/cosminbobosea-app/ukemi-decoymesh/pull/9)), and [#5](https://github.com/cosminbobosea-app/ukemi-decoymesh/issues/5) (Grafana dashboard JSON) shipped in `v2.2.0`.

Contributions are welcome within the zero-dependency Go stdlib and defensive-only scope. Open scoped community contribution ideas:

- **Kubernetes Helm chart** ([#6](https://github.com/cosminbobosea-app/ukemi-decoymesh/issues/6)): wraps [`examples/k8s/deployment-sidecar.yaml`](examples/k8s/deployment-sidecar.yaml) with configurable `lures.json` values, optional `ServiceMonitor`, and strict PodSecurity defaults.
- **Envoy and HAProxy reverse-proxy configs** ([#7](https://github.com/cosminbobosea-app/ukemi-decoymesh/issues/7)): exact decoy path matching, static `429` handling, fail-open outage fallback, and `-shadow` observation mode.

For the complete backlog of remaining technical items, hardening proposals, out-of-band canary generators, and research frontiers (built only if validated by community demand), see [`docs/ROADMAP.md`](docs/ROADMAP.md).

Before contributing, review [CONTRIBUTING.md](CONTRIBUTING.md), [CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md), [SECURITY.md](SECURITY.md), and [ACCESSIBILITY.md](ACCESSIBILITY.md).

## License

Licensed under the Apache License, Version 2.0. See [LICENSE](LICENSE).
