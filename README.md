# Ukemi - DecoyMesh

[![CI](https://github.com/cosminbobosea-app/ukemi-decoymesh/actions/workflows/ci.yml/badge.svg)](https://github.com/cosminbobosea-app/ukemi-decoymesh/actions/workflows/ci.yml)
[![Latest Release](https://img.shields.io/github/v/release/cosminbobosea-app/ukemi-decoymesh)](https://github.com/cosminbobosea-app/ukemi-decoymesh/releases)
[![Go 1.22+](https://img.shields.io/badge/Go-1.22%2B-00ADD8?logo=go&logoColor=white)](dm/go.mod)
[![Zero Dependencies](https://img.shields.io/badge/Dependencies-0%20%28stdlib%20only%29-brightgreen)](dm/go.mod)
[![License: Apache-2.0](https://img.shields.io/badge/License-Apache--2.0-blue)](LICENSE)

Out-of-band deception, cryptographic canary tripwire, and asymmetric cost engine for APIs and autonomous AI agents.

Ukemi - DecoyMesh runs as a lightweight sidecar next to your real application using **only the Go standard library** (zero external dependencies) and **Nginx** routing. It handles only explicit decoy routes that legitimate clients never call, mints verifiable HMAC canary tokens, alerts on confirmed replay, and diverts persistent agents into a bounded deterministic labyrinth while keeping real application traffic untouched.

## Architecture & Three-Layer Model

```text
Internet -> Nginx
              |-- real routes ------------------> Real Application
              |-- explicit decoy routes --------> DecoyMesh sidecar (Go, isolated)
              |     |-- excess traffic (429) ---> Static Nginx @devnull (no app/sidecar load)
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
| **1. Devnull** | First hit and excess traffic (`429`) | Small plausible sterile response; excess `429` served statically by Nginx (`@devnull`) | Minimal (zero app/sidecar load on `429`) |
| **2. Labyrinth** | Strictly after verified `canary_replay` | Deterministic `8–32 KiB` neutral JSON node with `2–3` AES-256-GCM stateless cursor links (max 20 steps, global byte budget falling back to `/dev/null`) | Bounded CPU and egress (`8 MiB/min` default cap) |
| **3. Optional Delay** | Disabled in early stages | Only considered after measurements, with a strict fixed concurrent connection cap | Sockets & memory (off by default) |

### Key Security Properties

- **Explicit decoy routes only:** `/.env`, `/.git/config`, and an installation-unique internal prefix `/mesh-<8-hex>/` derived from `DECOY_SECRET`. Real application routes are never modified.
- **Verified tripwire:** `canary_replay` alerts fire only for tokens with a valid HMAC-SHA256 signature within the 30-day TTL. First hits, forged tokens, and expired tokens never trigger replay alerts or enter the labyrinth.
- **Stateless AES-256-GCM cursors:** Encrypted with a domain-separated key (`HMAC-SHA256(DECOY_SECRET, "labyrinth\x00")`), binding key version, step depth (`0..20`), expiry (`30m`), and `canary_id`. Any tampered, expired, or mismatched cursor silently falls back to `{"status":"ok","items":[]}`.
- **Bounded defender resources:** Global pre-allocation traffic budget (`8 MiB/min`), bounded LRU caches for webhook alerts (`60/min`) and `decoy_hit`/`alert_dropped` logs (`60/min`), `4 KiB` request body limit, and explicit HTTP timeouts.

## Lab Comparison Results

Measured locally with deterministic Go HTTP agent simulators (`go test -v -run TestLabComparison ./...` and `go test -bench=BenchmarkLab -benchmem -run=^$ ./...` on `linux/amd64`, AMD EPYC 7B13, Go 1.27.5):

| Mode | Agent | Steps | Server Bytes | Est. Tokens (bytes/4) | Server CPU (ms) | Alloc (KiB / count) | Est. Tokens / Byte | Est. Tokens / CPU ms |
| --- | --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| baseline (devnull) | naive | 1 | 105 | 26 | 0.278 | 27.8 / 185 | 0.2476 | 94 |
| labyrinth (step 5) | naive | 21 | 435535 | 108883 | 9.879 | 2369.0 / 28041 | 0.2500 | 11022 |
| baseline (devnull) | cautious | 1 | 105 | 26 | 0.040 | 17.0 / 118 | 0.2476 | 650 |
| labyrinth (step 5) | cautious | 2 | 31356 | 7839 | 0.667 | 168.1 / 2105 | 0.2500 | 11753 |

*Note: `est_tokens` is a theoretical estimate (`server_bytes / 4`), not a measurement from an LLM provider. Real agents may truncate, filter, or abandon earlier.*

Go benchmark summary (`-bench=BenchmarkLab -benchmem`):

- `BenchmarkLabBaselineNaive`: `120,927 ns/op`, `105 B/op` served, `37,191 B/op` alloc (`130 allocs/op`)
- `BenchmarkLabLabyrinthNaive`: `9,271,020 ns/op`, `423,404 B/op` served, `2,237,331 B/op` alloc (`27,180 allocs/op`)
- `BenchmarkLabLabyrinthCautious`: `963,781 ns/op`, `42,987 B/op` served, `253,321 B/op` alloc (`2,817 allocs/op`)

## How DecoyMesh Compares

| Tool | Primary Role | Deployment / Dependencies | False-Positive Risk | API Credential-Replay Labyrinth | Fail-Open Safety |
| --- | --- | --- | --- | --- | --- |
| **Ukemi - DecoyMesh** | API decoy routes, HMAC canary tripwire, and post-replay bounded JSON labyrinth | Self-hosted Go stdlib sidecar (`0` deps) + Nginx; distroless multi-arch container | Very low (explicit unused routes + verified HMAC replay) | Yes (`8–32 KiB`, max 20 steps, AES-256-GCM cursor, `8 MiB/min` cap) | Yes (`429 -> @devnull`, `502–504 -> @app`, `-shadow` mode) |
| **Thinkst Canarytokens** | Broad canary alerts (DNS, HTTP, AWS keys, documents, SQL) | Hosted SaaS or self-hosted Python/Redis/Docker stack | Very low (triggered on token access) | No (alerting tripwire only) | Out-of-band (not inline with app proxy) |
| **Cloudflare AI Labyrinth** | Managed HTML link-maze trapping unauthorized web scrapers | Cloudflare CDN edge (managed SaaS) | Low (hidden links invisible to humans) | HTML crawler maze (not API canary-replay gated) | Managed at Cloudflare edge |
| **Nepenthes / Iocaine** | Self-hosted Markov/procedural HTML tar-pits for web scrapers | Standalone Rust/Go/Lua HTTP server behind reverse proxy | Low–medium (depends on crawler/robots routing) | HTML scraper maze (no HMAC API credential tripwire) | Depends on operator proxy config |
| **OpenCanary / T-Pot** | Multi-protocol network honeypots (SSH, SMB, HTTP, DBs) | Python daemon or full multi-container ELK/honeypot appliance | Low (dedicated decoy IPs/ports) | No (protocol emulation & telemetry) | Out-of-band (separate hosts/ports) |
| **CrowdSec / Fail2ban** | Log-based intrusion detection and active IP banning | Host agent + parser/bouncer ecosystem (Go/Python) | Low–medium (threshold/rule tuning required) | No (detection & blocking; complements DecoyMesh via `#3`) | Depends on bouncer/remediation mode |

## Quick Start

### Prerequisites

- Go `1.22+` (when building from source)
- Nginx and `envsubst` (`gettext-base`) for reverse-proxy integration
- Docker and Docker Compose (optional, for pre-built container pulls or the 30-second local demo)

### Pre-built Images & Binaries

Pull the multi-arch (`linux/amd64`, `linux/arm64`) non-root distroless image from GHCR (includes a built-in `/dm -healthcheck` `HEALTHCHECK`):

```bash
docker pull ghcr.io/cosminbobosea-app/ukemi-decoymesh:latest
```

Static cross-compiled binaries (`linux`/`darwin`, `amd64`/`arm64`) and `SHA256SUMS.txt` are published on [GitHub Releases](https://github.com/cosminbobosea-app/ukemi-decoymesh/releases). Useful runtime flags (both evaluated before secret checks):

- `./dm -version` — prints the build version and exits `0`.
- `./dm -healthcheck` — probes local `http://127.0.0.1:<port>/healthz` (derived from `LISTEN_ADDR`, normalizing `0.0.0.0` / `::`) and exits `0` on `200 OK`. `/healthz` (`GET`/`HEAD`) returns `{"status":"ok"}` without `decoy_hit` logs or alerts and is never routed by Nginx.

### Quick Demo: 30-Second Docker Compose Stack

Evaluate the full stack locally with `edge` bound only to `127.0.0.1:8088` and `app`, `decoymesh`, and `webhook-sink` isolated on an `internal: true` network (`internal_mesh`):

```bash
export DECOY_SECRET="$(openssl rand -hex 32)"
export EDGE_KEY="$(openssl rand -hex 32)"
docker compose --profile demo up --build -d
```

See [examples/docker/README.md](examples/docker/README.md) for copy-paste `curl` walkthroughs covering real traffic (`200`), decoy hits, `canary_replay` webhooks, labyrinth traversal, static `429 @devnull`, and fail-open outage fallback. To record a reproducible terminal GIF of this stack using Charm `vhs`, run `vhs` against [examples/demo/demo.tape](examples/demo/demo.tape).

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
cp examples/lures/ai-agent-openapi.json lures.json
export LURES_CONFIG="$(pwd)/lures.json"
./dm
```

- **Schema (`lures.example.json`):** Each lure defines `id`, `path`, `method`, `status`, optional `content_type`, `body_lines` (joined with `\n`), and `canary` (`inject` + `placeholder`, e.g. `{{CANARY_TOKEN}}`).
- **Active `defaults`:** `defaults.canary_ttl_hours` (`0` -> default `720`h / 30 days, or `24..2160` mapped with day granularity via `ceil(hours/24)`) and `defaults.labyrinth_depth_cap` (`0` -> default `20`, or `1..20`) are enforced at runtime.
- **Anti-fingerprinting `"labyrinth"` block (optional):** Override `routes`, `services`, `regions`, `owners`, `internal_domain`, `cursor_params`, `node_prefix`, and `record_prefix` (max 32 entries/list, `1..64` printable ASCII chars, strict allowlists) while preserving the `[8 KiB, 32 KiB]` page size and `8 MiB/min` budget invariants.
- **Strict decoding & fail-fast validation:** Uses Go stdlib `encoding/json` with `DisallowUnknownFields()` and rejects trailing data, invalid `version`, empty `lures`, duplicate `id` or `method + path`, root `/`, reserved `/healthz`, double slashes (`//`), path traversal (`..`), query strings (`?`), unsafe/non-ASCII Nginx path characters, invalid methods, status codes outside `200..599` or reserved for proxy error pages (`429`, `502`–`504`), bodies exceeding `64 KiB`, missing canary placeholders, or more than `252` custom lures (`maxCustomLures = 252`). Configured `HEAD` lures send headers and status without a body, and empty `content_type` falls back to `text/plain; charset=utf-8`.
- **Automatic Nginx route generation:** When `LURES_CONFIG` is set, `./dm -nginx` and `./dm -nginx -shadow` automatically emit exact-match `location = <path>` blocks (deduplicated by path, sorted alphabetically, with strict printable-ASCII anti-injection validation) routing through `decoy` / `app` while keeping `/mesh-<8-hex>/` intact (never routing `/healthz`). When `LURES_CONFIG` is unset, exact v1.0–v1.3 output is preserved.

### 7. Run Tests, Benchmarks, and End-to-End Verification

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

- **Not a WAF or anti-DDoS:** DecoyMesh provides high-signal tripwire detection and bounded diversion on decoy routes; it does not replace patching vulnerabilities or edge DDoS mitigation.
- **Fingerprinting & evasion:** Open-source defaults can be recognized and skipped by informed attackers. Always set unique `DECOY_SECRET` and `EDGE_KEY` per installation (which randomizes the `/mesh-<8-hex>/` prefix). Customizable JSON lure templates (`lures.json` via `LURES_CONFIG` using Go stdlib `encoding/json`) and custom decoy paths (e.g., `/.aws/credentials`, `/actuator/env`, `/wp-login.php`) are supported and wired automatically via `./dm -nginx -shadow` and `./dm -nginx`.
- **Cautious agents:** As shown in the lab comparison, an agent with abandonment heuristics exits after 1–2 large pages; attacks that never touch decoy routes are unaffected.
- **Strict boundaries:** No runtime LLM, no Proof-of-Work, no prompt injection, no tarpit in early stages, and zero actions against attacker infrastructure.

## Roadmap & Good First Issues

Contributions are welcome within the zero-dependency Go stdlib and defensive-only scope:

- **Caddy and Traefik reverse-proxy configs** (`docs(examples)`, [#1](https://github.com/cosminbobosea-app/ukemi-decoymesh/issues/1)): exact path matching, static `429` handling, fail-open fallback on sidecar outage, and `X-Edge-Key` / `X-Real-IP` forwarding.
- **Optional Prometheus `/metrics` endpoint** (`feat(metrics)`, [#2](https://github.com/cosminbobosea-app/ukemi-decoymesh/issues/2)): loopback-only `METRICS_ADDR`, disabled by default unless explicitly configured, Go standard library only (zero external dependencies).
- **Fail2ban / CrowdSec parser** (`docs(integrations)`, [#3](https://github.com/cosminbobosea-app/ukemi-decoymesh/issues/3)): parse `canary_replay` events, explicitly noting the privacy caveat that `stdout` JSON logs emit daily-rotating `ip_hash` pseudonyms (not raw IPs), whereas raw client IPs appear only in webhook alert payloads.
- **Slack, Discord, and Wazuh webhook payload templates** (`docs(webhooks)`, [#4](https://github.com/cosminbobosea-app/ukemi-decoymesh/issues/4)): lightweight relay/adapter examples without modifying `dm/alerts.go`.

## License

Licensed under the Apache License, Version 2.0. See [LICENSE](LICENSE).
