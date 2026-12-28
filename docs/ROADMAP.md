# Exhaustive Future Technical Roadmap (Community-Gated)

> **Status:** Conditional backlog — **not a committed schedule.**
>
> **Ukemi - DecoyMesh `v2.2.0`** delivers the zero-dependency Go sidecar core, `-init`/`-check`/`-rotate` onboarding CLI, verified `canary-v2` HMAC tripwire, polymorphic/causal labyrinth (with opt-in `crypto/rand` non-deterministic generator), internal decision engine (IPv6 `/64` bucketing + `BREACH_ACTIVE` hysteresis), signed webhooks & bounded relays, Grafana dashboard JSON (#5), benign decoy archive generator, `-shadow` log analyzer, Go native fuzz suite, multi-proxy templates, Kubernetes sidecar manifest, and `morluto/rea` + Ghidra offline bridge.
>
> Every item below represents **remaining technical work, hardening, ecosystem expansion, or research**. It will be built **only if validated by real community interest, operator deployment needs, contributor PRs, or direct demand for the maintainer's engineering experience** (see [Demand Gates](#community-demand-gates)).

---

## Non-Negotiable Core Invariants

Any future work accepted into this repository must preserve:

1. **Zero external Go dependencies in `dm/`** (`dm/go.mod` stays `0` `require` lines; no `dm/go.sum`).
2. **Small, auditable Go modules** (`<= 250` lines per `dm/*.go` file).
3. **Fail-open real-route safety** (`502`–`504 -> @app`, `-shadow` validation before enforce, `enforce: false` default for soft policy drift).
4. **Defensive-only boundaries:** no runtime LLMs inside `dm/`, no Proof-of-Work, no prompt injection, no unauthenticated tarpits, and zero actions against attacker infrastructure.
5. **Non-HTTP, heavy, or AI-assisted tooling lives outside `dm/`** (under `examples/` or separate companion repos).

---

## Track A — Onboarding, Automation & Operator Experience (`v2.2.0` Candidates)

*Goal: collapse initial setup and ongoing maintenance effort from manual multi-step configuration to a single repeatable workflow.*

| ID | Item | Technical Scope | Target Location |
| --- | --- | --- | --- |
| A1 | **`./dm -init` bootstrap CLI** | Generate unique `DECOY_SECRET`, `EDGE_KEY`, `CONTROL_KEY`, `WEBHOOK_SIGNING_SECRET`, starter `lures.json`, `policies.json`, and initial `-shadow` proxy config with strict `chmod 600` file permissions and zero external deps. | `dm/` (flag + dedicated helper `<= 250` lines) |
| A2 | **`./dm -rotate` rotation helper** | Automate the 3-step `*_PREVIOUS` secret rotation plan: promote active secret to `*_PREVIOUS`, mint fresh 32+ byte secret, re-render dual-prefix proxy config, and emit step-by-step rollback/cleanup commands. | `dm/` (flag + helper) |
| A3 | **`./dm -check` dry-run validator** | Parse and validate `LURES_CONFIG`, `POLICIES_CONFIG`, `BLOCKLIST_IGNORE_CIDRS`, and secret entropy/distinctness without binding a listening port (for CI/CD pre-flight checks). | `dm/` |
| A4 | **Offline AI-assisted config generator** | Read an OpenAPI / Swagger / route inventory and generate realistic, validated `lures.json` + `policies.json` drafts using a local Ollama model or bring-your-own API key. Zero runtime connection to `dm/`. | `examples/init-ai/` |
| A5 | **`-shadow` log collision analyzer** | Parse 7-day Nginx (`decoy_shadow.log`), Caddy, and Traefik access logs and report exact real-client path collisions, user agents, and suggested exclusions before enabling enforce mode. | `examples/tools/` |

---

## Track B — Adversarial Hardening (Summary of [`docs/RESEARCH.md`](RESEARCH.md))

*Goal: close the remaining threat-model gaps documented for `v2.2+`. Full risk descriptions and research references live in [`docs/RESEARCH.md`](RESEARCH.md).*

| ID | Vector | Practical Engineering Scope (`v2.2+`) | Research Direction |
| --- | --- | --- | --- |
| B1 | `BREACH_ACTIVE` self-DoS resistance | Cooldown/hysteresis on re-activation, separate alerts for TTL extension, keep `breach_action: "step_up"` as recommended default. | Risk-adaptive circuit breakers (ASN / fingerprint / session scope). |
| B2 | Verified client identity behind CDNs/LBs | `TRUSTED_PROXY_CIDRS` + `set_real_ip_from` snippets; startup warning when tainted IPs repeatedly match private/proxy ranges. | PROXY Protocol v2, mTLS, and JA4 TLS fingerprinting. |
| B3 | Alert-cap bypass & flood visibility | Split alerting into one summary per `canary_id` plus bounded alerts per `(canary_id, prefix/ASN)` with adaptive sampling. | Count-Min Sketch heavy-hitter visibility in fixed `O(1)` memory. |
| B4 | IPv6 `/64` LRU eviction & egress fairness | Bucket IPv6 by `/56` or `/64` in `taintedLRU`; add per-`canary_id` labyrinth budget alongside global `8 MiB/min`. | Dynamic IPv6 prefix bucketing + Deficit Round Robin (DRR) fair queuing. |
| B5 | Edge proxy side-channel parity (`413` / case) | Raise proxy `client_max_body_size` on decoy routes (e.g. `64k`) while capping internally in `dm`; opt-in case-insensitive `location ~*`. | Automated CI HTTP fingerprint-parity suite (status, headers, size, latency). |
| B6 | Bounded, zero-trust Python webhook relays | Bounded concurrency semaphore (`32` active connections) in `relay.py`, `containment.py`, and `otlp/relay.py`; loud startup warning if `WEBHOOK_SIGNING_SECRET` is empty; optional SQLite replay cache. | Ed25519 / mTLS signed telemetry pipelines and distributed nonce windows. |
| B7 | Silent `fail-open` detection & correlation | Ship Prometheus/Alertmanager rules for `absent(up{job="decoymesh"}) == 1`; pair with edge rate limits on real routes. | Deception-assisted correlation with eBPF / OpenTelemetry traces. |
| B8 | Deception fidelity & indistinguishability | Richer benign default `/.env` (15–20 realistic non-secret keys) and optional `content_variants` per lure. | LLM-evaluated deception fidelity benchmarks across small local models. |

---

## Track C — Out-of-Band & Multi-Protocol Canary Generators

*Goal: extend reach beyond HTTP APIs while keeping `dm/` strictly a pure HTTP sidecar.*

| ID | Surface | Scope | Target Location |
| --- | --- | --- | --- |
| C1 | **Document canaries** | Stdlib-only generators for `.docx`, `.xlsx`, and `.pdf` artifacts embedding `internal_url` callbacks from `./dm -mint` (zero macros, zero exploits). | `examples/canaries/` |
| C2 | **Cloud & DevOps artifacts** | Templates/generators for `.kubeconfig`, `~/.aws/credentials`, Terraform `.tfvars`, `.docker/config.json`, and CI secret stubs containing verifiable `seeded_sources` tokens. | `examples/canaries/` |
| C3 | **Network & DB credential lures** | Generators for WireGuard `.conf` stubs, SSH `config`/comment tokens, and `.pgpass` / database connection URI lures routed to decoy endpoints. | `examples/canaries/` |
| C4 | **Companion non-HTTP listeners** | Separate optional listeners (outside `dm/`) for DNS callback tripwires (A/TXT/NXDOMAIN) and lightweight SSH/SMB/RDP/DB credential-capture relays emitting HMAC-signed DecoyMesh webhooks. | Separate companion repo or `examples/` |
| C5 | **Benign decoy backup archives** | Stdlib-only generator (`tarfile` / `zipfile`) building realistic small `.tar.gz` / `.zip` decoys (`dump.sql`, `.env`, `.kubeconfig`) with embedded `canary-v2` / `seeded_sources` tokens for delayed offline exfiltration attribution. Strictly non-destructive (no tar/zip bombs). | `examples/canaries/` |

---

## Track D — Ecosystem, Proxy Parity & Good First Issues

*Goal: drop-in integrations for common production stacks. Issues `#5`–`#7` are already open for community contributors.*

| ID | Item | Technical Scope | Status / Reference |
| --- | --- | --- | --- |
| D1 | **Grafana dashboard JSON** | Prebuilt dashboard for all `decoymesh_*` metrics (hits, confirmed `canary_replay` rate, labyrinth bytes vs. `8 MiB/min`, alert drops by reason, active gauges). | Open Issue [#5](https://github.com/cosminbobosea-app/ukemi-decoymesh/issues/5) |
| D2 | **Kubernetes Helm chart** | Wraps `examples/k8s/deployment-sidecar.yaml` with `values.yaml`, `lures.json` / `policies.json` ConfigMaps, Secret hooks, optional `ServiceMonitor`, and strict PodSecurity defaults. | Open Issue [#6](https://github.com/cosminbobosea-app/ukemi-decoymesh/issues/6) |
| D3 | **Envoy & HAProxy proxy configs** | Exact decoy path matching, static `429` handling, fail-open outage fallback, and `-shadow` observation mode. | Open Issue [#7](https://github.com/cosminbobosea-app/ukemi-decoymesh/issues/7) |
| D4 | **Caddy & Traefik parity recipes** | Optional `caddy-ratelimit` plugin template, global `handle_errors` 429 parity, Traefik separate replay-router isolation, and strict `X-Real-IP` header stripping. | Future PR / docs |
| D5 | **SIEM / SOAR playbook packs** | Ready-to-import templates for Elastic/Kibana, Splunk, Microsoft Sentinel, Datadog, n8n, and Shuffle consuming HMAC-signed webhooks (`X-DecoyMesh-Signature`, `X-DecoyMesh-Event-ID`). | `examples/integrations/` |

---

## Track E — Verification, Fuzzing & Benchmark Rigor

*Goal: replace synthetic proxy estimates with reproducible adversarial evidence.*

| ID | Item | Technical Scope |
| --- | --- | --- |
| E1 | **Full CI live-proxy matrix** | Automated CI jobs running real `nginx`, `caddy`, `traefik`, and full `crowdsec` daemon (`cscli explain`), plus cached/GHCR-backed `docker compose --build` smoke testing (eliminating anonymous Docker Hub `429` flakiness). |
| E2 | **Go native fuzzing suite** | `testing.F` fuzz targets covering `canary-v2` / legacy `v1` token decode, AES-256-GCM cursor parsing, `normalizePolicyPath`, strict `lures.json` / `policies.json` decoders, and HMAC webhook verification. |
| E3 | **Cross-proxy normalization matrix** | Automated tests comparing Nginx, Caddy, and Traefik handling of percent-encoding, double slashes, dot segments (`..`), matrix params, trailing dots, and case variations against `dm` routing rules. |
| E4 | **Real LLM agent-eval benchmarks** | Publish reproducible evaluation runs against real local and API LLMs (exact tokenizer prompt/completion counts, real RTT latency, abandonment rates, and evasion detection), clearly separated from theoretical `bytes / 4` lab estimates. |
| E5 | **Sustained load & soak testing** | Multi-hour `pprof` memory/goroutine leak checks under mixed valid replay, expired token, LRU churn, and slow webhook sink conditions verifying flat RSS and bounded queue behavior. |

---

## Track F — Long-Term Research Frontiers

*High-complexity or compute-bound tracks — pursued only as collaborative research or funded engineering.*

| ID | Research Track | Core Question / Deliverable |
| --- | --- | --- |
| F1 | **Bounded causal deception fidelity** | How far can synthetic state machines increase attacker/world-model prediction error per KiB of RAM without prompt injection or running a full-stack shadow twin? |
| F2 | **Cost-asymmetry empirical study** | Reproducible measurement comparing total defender cost (setup, maintenance, infra, missed routes) against autonomous AI pentesting agents (e.g., ARTEX-style planners) — including honest negative results. |
| F3 | **Privacy-preserving signal sharing** | Opt-in protocol for sharing anonymized behavioral fingerprints / replay timing patterns across consenting operators without exposing raw `canary_id`, client IPs, or internal route maps. |
| F4 | **Formal contract / invariant verification** | Lightweight TLA+ or property-based specification for `BREACH_ACTIVE` latch transitions, `*_PREVIOUS` key rotation windows, and `fail-open` state guarantees. |

---

## Track G — Auto-Generated Non-Deterministic Polymorphic Labyrinth (Design)

*Goal: evolve beyond the current 4 fixed JSON struct templates in `dm/labyrinth_shapes.go` (which are deterministic from `HMAC(seed)` and Go struct field order) into a truly auto-generated, non-deterministic deception surface — with zero runtime LLMs and zero external Go dependencies.*

### Separation of Verification vs. Representation

- **Strictly cryptographic & bounded (unchanged):** AES-256-GCM cursor verification (`canary_id`, `depth <= 20`, TTL), global egress cap (`8 MiB/min`), per-response cap (`<= 32 KiB`), and `dm/` invariants (`0` deps, `<= 250` lines/file).
- **Non-deterministic (`crypto/rand`):** response structure, key naming/ordering, array ordering, formatting, size distribution, and navigation placement.

### Five Variation Axes

| ID | Axis | Design Scope |
| --- | --- | --- |
| G1 | **Structural / grammar generation** | Procedural AST/node generator producing variable nesting (`1..4`), mixed value types (`string`, `int`, `float`, `bool`, `null`, nested objects/arrays), and domain-derived or auto-composed key names instead of the 4 fixed templates (`rest_cursor`, `cloud_list`, `graphql_relay`, `hal_links`). |
| G2 | **Non-deterministic ordering** | Custom ordered serializer using **Fisher-Yates shuffling seeded from `crypto/rand`** for object keys, array items, and continuation links — eliminating byte-for-byte identical replays and fixed Go `struct` serialization signatures. |
| G3 | **Format, spacing & size jitter** | Alternate between compact and indented JSON, `NDJSON`, `application/problem+json` (RFC 7807), and minimal YAML/XML with variable response sizes rather than a fixed `[8 KiB, 32 KiB]` envelope profile, plus plausible error shapes (`403`/`429`/`503` with `Retry-After`). |
| G4 | **Multi-vector navigation** | Rotate cursor placement dynamically across `Link:` headers (RFC 8288), `Location:` redirects (`303`/`307`), RESTful path segments, relative/absolute URLs, and variable body field names (`next`, `href`, `continuation`, etc.), with variable branching factor and controlled cycles/dead-ends. |
| G5 | **Behavioral & ephemeral variance** | Vary responses coherently with query parameters (`limit`, `offset`, `filter`, `sort`) and HTTP methods; mint fresh ephemeral `request_id`, jittered timestamps, and weak/strong `ETag` values per response. |

### Entropy Modes (Consistency vs. Anti-Fingerprinting Trade-Off)

| Mode | Behavior | Best For |
| --- | --- | --- |
| **`entropy: "request"`** | Full schema, key order, and formatting generated fresh from `crypto/rand` on every HTTP request. | Maximum resistance against response hashing, caching, and static scanner fingerprinting. |
| **`entropy: "session"`** | Generated from `crypto/rand` once per `canary_id` (unique across installs and sessions) and cached briefly in bounded session memory (`TTL` + LRU cap). | Agents/world-models performing `GET(url) == GET(url)` consistency checks inside the same session. |

### Proposed Module Boundary & Opt-In Config

- `dm/poly_gen.go` (`<= 250` lines): procedural AST generator + `crypto/rand` Fisher-Yates ordered serializer (`json`, `ndjson`, `problem`, optional minimal `yaml`/`xml`).
- `dm/poly_nav.go` (`<= 250` lines): variable cursor-carrier encoder (`Link:`, `Location:`, REST paths, dynamic body keys).
- Opt-in schema in `lures.json` (disabled by default to preserve 100% compatibility with existing tests and contracts):

```json
"polymorphic": {
  "enabled": true,
  "entropy": "session",
  "formats": ["json", "ndjson", "problem"],
  "max_depth": 3
}
```

### Honest Limit

Without runtime LLMs or heavy compute, procedural non-deterministic polymorphism defeats static signature detectors, hash-based deduplication, and shallow crawlers — it still does **not** synthesize arbitrary real-world business logic across dozens of free-form steps by a frontier AI agent.

---

## Community Demand Gates

Work is pulled from this roadmap only when at least one concrete signal exists:

| Track | Minimum Trigger to Start |
| --- | --- |
| **Track A (`v2.2` DX)** | Repeated user questions/issues on initial setup friction, or active adoption reports requesting one-command bootstrap/rotation. |
| **Track B (Hardening)** | Real production deployment encountering the specific edge case, or an external security report / researcher interest. |
| **Track C (Out-of-Band)** | Community requests/upvotes for non-HTTP canary formats, or contributor ownership under `examples/canaries/`. |
| **Track D (Ecosystem)** | Contributors picking up Issues `#5`–`#7`, or explicit operator requests for a specific proxy/SIEM. |
| **Track E (Verification)** | Before any major architectural release (`v2.2+` / `v3.0`) or upon sponsorship of compute/LLM benchmark runs. |
| **Track F (Research)** | Academic/practitioner collaboration, speaking/case-study invitation, or dedicated research sponsorship. |
| **Track G (Polymorphic Labyrinth)** | Red-team/community evidence of template fingerprinting on `labyrinth_shapes.go`, or demand for stronger anti-evasion against autonomous agents. |

If you want to sponsor, collaborate on, or claim any item above, open a GitHub issue or discussion referencing its ID (for example, `A1`, `B3`, `C1`, or `G1`).
