# Open Hardening Proposals & Research Directions

This document tracks remaining adversarial findings from the **`v2.0.0`/`v2.1.0`** threat model that are intentionally open for future releases (`v2.2+`) and independent security research.

Already resolved in **`v2.1.0`**:

- **Masked `canary-v2` token prefix** (`dm/canary.go`) — eliminates the plaintext `day | lure` (`KFEQ...`) offline fingerprint while preserving legacy `v1` verification.
- **Dedicated priority webhook delivery worker** (`dm/alerts_deliver.go`) — prevents slow public-lure webhook retries from head-of-line blocking critical `seeded_sources` alerts.
- **Normalized prefix matching** (`dm/main.go`) — applies `normalizePolicyPath` consistently to both `routeKey` and `hasAnyPrefix` in `ServeHTTP`.

---

## Remaining Vectors, Proposals & Research Tracks

### 1. `BREACH_ACTIVE` Self-DoS Resistance
- **Risk:** A leaked `seeded_sources` token can refresh `BREACH_ACTIVE` with one request every `breach_ttl_minutes`, locking out legitimate users on routes configured with `breach_action: "deny"`.
- **Practical proposal (`v2.2+`):** Add cooldown/hysteresis on breach re-activation, separate alerts on TTL extension, and keep `breach_action: "step_up"` as the recommended default.
- **Research direction:** **Risk-adaptive circuit breakers** — scope containment dynamically by ASN, client fingerprint, or session risk score rather than a binary global route latch.

### 2. Verified Client Identity Behind CDNs & Load Balancers
- **Risk:** Behind ALB, Cloudflare, or Kubernetes Ingress, `X-Real-IP $remote_addr` (Nginx) or `X-Forwarded-For` (Traefik) can resolve to the proxy IP instead of the client IP if `ngx_http_realip_module` is not configured.
- **Practical proposal (`v2.2+`):** Document `TRUSTED_PROXY_CIDRS` + `set_real_ip_from` snippets and log a startup warning when tainted IPs repeatedly match private/proxy addresses.
- **Research direction:** **PROXY Protocol v2, mTLS, and JA4 TLS fingerprinting** as stronger actor-bucketing primitives than raw IPv4/IPv6 addresses.

### 3. Alert-Cap Bypass & Flood Visibility (`canary_cap` / `public_budget`)
- **Risk:** Five burner replays from rotating IPs exhaust `maxPerCanaryPriority = 5` for that `canary_id`, and 60 public replays exhaust `maxPerMin = 60` (`public_budget`).
- **Practical proposal (`v2.2+`):** Split alerting into one summary per `canary_id` plus bounded alerts per `(canary_id, prefix/ASN)` with adaptive sampling.
- **Research direction:** **Heavy-hitter sketching (Count-Min Sketch)** in fixed `O(1)` memory to preserve statistical visibility under distributed floods without webhook storms.

### 4. IPv6 `/64` LRU Eviction & Per-Canary Egress Fairness
- **Risk:** Rotating across 4,096 IPv6 addresses from a single `/64` can evict earlier entries in `taintedLRU`; ~350 pages/min can exhaust the global `8 MiB/min` labyrinth budget.
- **Practical proposal (`v2.2+`):** Bucket IPv6 addresses by `/56` or `/64` inside `taintedLRU` and enforce a per-`canary_id` labyrinth budget alongside the global cap.
- **Research direction:** **Dynamic IPv6 prefix bucketing and Deficit Round Robin (DRR) / fair-queuing egress** for distributed botnet resistance.

### 5. Edge Proxy Side-Channel Indistinguishability (`413` / `Location`)
- **Risk:** Nginx `client_max_body_size 4k;` returns `413` before `dm` inspects the request, creating both a silent replay bypass for bodies `> 4 KiB` and a fingerprinting oracle against real endpoints.
- **Practical proposal (`v2.2+`):** Raise proxy `client_max_body_size` on decoy routes (e.g., `64k`) while letting `dm` bound body reads internally, and offer opt-in case-insensitive path matching (`location ~* ^/\.env$`).
- **Research direction:** **Automated HTTP fingerprint-parity testing in CI** comparing status codes, header order, body size, and latency distributions between real and decoy routes.

### 6. Bounded, Zero-Trust Python Webhook Relays
- **Risk:** `relay.py`, `containment.py`, and `otlp/relay.py` use `ThreadingHTTPServer` without a bounded worker cap; omitting `WEBHOOK_SIGNING_SECRET` on an exposed port allows forged alerts to poison Fail2ban/CrowdSec.
- **Practical proposal (`v2.2+`):** Add a bounded concurrency semaphore (`32` active connections), emit loud startup warnings when `WEBHOOK_SIGNING_SECRET` is empty, and offer optional SQLite-backed replay cache persistence across restarts.
- **Research direction:** **Ed25519 / mTLS signed telemetry pipelines** and distributed replay-proof nonce windows.

### 7. Silent `fail-open` Detection & Real-Route Correlation
- **Risk:** Direct attacks on real routes never touch `dm`, and a crashed sidecar silently falls back to `@app` (`502–504 -> @app`) without emitting a webhook alert.
- **Practical proposal (`v2.2+`):** Ship Prometheus/Alertmanager rules for `absent(up{job="decoymesh"}) == 1` and pair DecoyMesh with host/edge rate limiters on real endpoints.
- **Research direction:** **Deception-assisted correlation with eBPF / OpenTelemetry traces**, linking reconnaissance anomalies on real routes (`401`/`403`/`404` bursts) to subsequent canary interactions.

### 8. Deception Fidelity & Adversarial Indistinguishability
- **Risk:** The default 2-line `/.env` lure (`INTERNAL_API`, `SERVICE_TOKEN`) is easy for experienced operators or LLMs to identify as a decoy unless replaced with a rich custom `lures.json`.
- **Practical proposal (`v2.2+`):** Ship a realistic, benign default `.env` template (15–20 non-secret variables) and support optional `content_variants` per lure.
- **Research direction:** **LLM-evaluated deception fidelity benchmarks** — measure how often diverse small local models distinguish synthetic lures and labyrinth responses from real production APIs.

---

## Contributing

If you want to explore one of the engineering proposals or research tracks above, open a discussion or issue referencing the section number, keeping the core sidecar invariants intact (`0` external Go dependencies in `dm/go.mod`, `<= 250` lines per `.go` file, and fail-open real-route safety).
