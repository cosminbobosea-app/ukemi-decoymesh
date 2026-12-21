# Ukemi - DecoyMesh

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

## Quick Start

### Prerequisites

- Go `1.22+`
- Nginx and `envsubst` (`gettext-base`) for reverse-proxy integration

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

### 5. Custom Lures (`lures.json`)

By default, DecoyMesh serves built-in `/.env`, `/.git/config`, and `/mesh-<8-hex>/*` lures. To customize decoy routes without recompiling, copy `lures.example.json` and point `LURES_CONFIG` to it:

```bash
cp lures.example.json lures.json
export LURES_CONFIG="$(pwd)/lures.json"
./dm
```

- **Schema (`lures.example.json`):** Each lure defines `id`, `path`, `method`, `status`, optional `content_type`, `body_lines` (joined with `\n`), and `canary` (`inject` + `placeholder`, e.g. `{{CANARY_TOKEN}}`).
- **Strict decoding:** Uses Go stdlib `encoding/json` with `DisallowUnknownFields()` and rejects any trailing non-whitespace data after the root JSON object.
- **Fail-fast validation:** Startup exits non-zero on invalid `version`, empty `lures`, duplicate `id` or `method + path`, path traversal (`..`), query strings (`?`), invalid methods/statuses, bodies exceeding `64 KiB` per lure, missing canary placeholders, or more than `252` custom lures (`maxCustomLures = 252`). Configured `HEAD` lures send headers and status without writing a body, and lures omitting `content_type` (with empty `defaults.content_type`) fall back to `text/plain; charset=utf-8`. Make sure custom paths are also routed through Nginx after shadow-mode verification.

### 6. Run Tests, Benchmarks, and End-to-End Verification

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
- **Fingerprinting & evasion:** Open-source defaults can be recognized and skipped by informed attackers. Always set unique `DECOY_SECRET` and `EDGE_KEY` per installation (which randomizes the `/mesh-<8-hex>/` prefix). Customizable JSON lure templates (`lures.json` via `LURES_CONFIG` using Go stdlib `encoding/json`) are now supported; candidate routes (`/.aws/credentials`, `/actuator/env`, `/wp-login.php`, gated by shadow mode) are planned next.
- **Cautious agents:** As shown in the lab comparison, an agent with abandonment heuristics exits after 1–2 large pages; attacks that never touch decoy routes are unaffected.
- **Strict v1.0 boundaries:** No runtime LLM, no Proof-of-Work, no prompt injection, no tarpit in early stages, and zero actions against attacker infrastructure.

## License

Licensed under the Apache License, Version 2.0. See [LICENSE](LICENSE).
