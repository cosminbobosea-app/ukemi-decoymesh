# Glossary of Terms

Plain-language definitions for core concepts, configuration fields, and security primitives used in **Ukemi - DecoyMesh (`v2.2.2`)**.

## Core Concepts

- **Ukemi:** Japanese martial-arts term meaning *receiving force safely without breaking structure*. Applied here at the HTTP edge: isolate decoy traffic off the critical path, absorb bursts statically (`429`), divert confirmed replays into bounded sandboxes, and fail open on sidecar outages.
- **Out-of-band decoy route:** An explicit, unused endpoint (such as `/.env`, `/.git/config`, or `/openapi.json`) routed by your reverse proxy to DecoyMesh while real user traffic goes directly to your application.
- **Shadow mode (`-shadow`):** Observation-only proxy configuration where candidate decoy paths still forward to your real application and log access statuses so you can verify zero route collisions before enabling enforce mode.
- **Fail-open (`502`–`504 -> @app`):** Safety fallback where reverse proxies route requests back to the real application if the DecoyMesh sidecar stops or times out.
- **Devnull (`@devnull`):** Static `429` JSON response returned directly by Nginx when decoy rate limits are exceeded, protecting both the application and the sidecar from flood load.
- **Zero-noise tripwire:** Design choice where simple unauthenticated scans (`GET /.env`) emit **zero** webhook alerts; alerts fire only when a cryptographically signed canary token is actively replayed.

## Cryptography & Attribution

- **`canary-v2` token:** A 32-character base32 HMAC-SHA256 credential whose `day | lure` prefix is XOR-masked with an HMAC-derived stream to avoid offline prefix fingerprinting. Legacy `v1` verification remains compatible.
- **`canary_id`:** A short hex identifier derived from a token's random nonce, used to correlate replays without logging raw secrets.
- **`canary_replay`:** Verified security event fired only when a valid, non-expired HMAC canary token is presented back to a decoy route or `POST /internal/verify-token`.
- **`seeded_sources`:** Operator-defined out-of-band labels (for example `prod-db-canary` or `ci-pipeline-secret`) minted with `./dm -mint` for planting in databases, Git repos, CI variables, or benign backup archives. Triggers priority alerting and may open `BREACH_ACTIVE`.
- **`DECOY_SECRET` / `EDGE_KEY` / `CONTROL_KEY`:** Distinct 32+ character runtime secrets. `DECOY_SECRET` signs tokens and cursors; `EDGE_KEY` authenticates proxy-to-sidecar forwarding; optional `CONTROL_KEY` isolates `/internal/*` calls (`X-Control-Key`).
- **`*_PREVIOUS` rotation:** Zero-downtime 3-step key rotation pattern (`DECOY_SECRET_PREVIOUS`, `EDGE_KEY_PREVIOUS`) allowing old and new secrets/prefixes to coexist during rollout.
- **`WEBHOOK_SIGNING_SECRET` / `X-DecoyMesh-Signature`:** Optional HMAC-SHA256 anti-replay signature (`t=<unix>,v1=<hex>`) computed over `<unix>.<raw_body>` with a 5-minute replay window.
- **`ip_hash`:** Daily-rotating HMAC pseudonym written to `dm` `stdout` logs instead of raw client IPs. Raw client IPs are sent only to configured outbound webhook sinks.

## Decision Engine & Policy

- **`POST /internal/verify-token`:** Loopback/internal-only endpoint called asynchronously (for example on real-app `401` failures) to verify whether a presented credential is a DecoyMesh canary token.
- **`POST /internal/decide`:** Loopback/internal-only policy decision endpoint returning `ALLOW`, `STEP_UP`, `DENY`, or `DECEIVE` based on tainted actors, `BREACH_ACTIVE`, and `POLICIES_CONFIG`.
- **`BREACH_ACTIVE`:** Circuit-breaker state opened strictly by a confirmed replay of a `seeded_sources` token (never by public HTTP lures like `/.env`), with half-TTL extension hysteresis (`breach_active_opened` / `breach_active_extended`).
- **`taintedLRU`:** Bounded in-memory LRU cache (`4,096` entries max, TTL-expiring) tracking actors who replayed a canary token. IPv6 addresses are bucketed by `/64` prefix to resist subnet rotation eviction.
- **`BLOCKLIST_IGNORE_CIDRS`:** Explicit CIDR/IP allowlist excluding internal NATs, load balancers, DAST scanners, and DLP probes from tainting and `DENY` verdicts.
- **`POLICIES_CONFIG` (`policies.json`):** Optional strict JSON policy file defining TTLs, route bindings to `seeded_sources`, and soft contract checks. Defaults to `enforce: false` (`AUDIT` / `STEP_UP`).

## Labyrinth & Anti-Evasion

- **AES-256-GCM cursor:** Stateless encrypted pagination token binding key version, depth (`0..20`), expiry (`30m`), and `canary_id`. Tampered or mismatched cursors fall back silently to `{"status":"ok","items":[]}`.
- **Polymorphic labyrinth:** Post-replay synthetic API sandbox (`8–32 KiB`, max 20 steps, `8 MiB/min` global cap) that varies JSON schemas across `rest_cursor`, `cloud_list`, `graphql_relay`, and `hal_links` (`schema_style: "auto"`).
- **Non-deterministic polymorphic mode (`labyrinth.polymorphic: true`):** Opt-in generator using `crypto/rand` Fisher-Yates shuffling for object keys, arrays, and continuation links so identical URLs do not return byte-for-byte identical payloads.
- **`stateful_causality`:** Opt-in bounded CRUD sandbox (`256` sessions, `8` records/session, TTL `15m`, `< 1 MiB` RAM) returning consistent `201`/`200`/`303`/`400`/`404`/`409`/`422` transitions, `ETag`, and `X-State-Revision` per `canary_id`.
- **Micro-tarpit (`labyrinth.replay_delay_ms`):** Opt-in post-replay delay (`0..2500` ms) guarded by a non-blocking 32-slot semaphore; never delays unauthenticated hits.
- **`route_prefix` / `token_prefix` / `response_headers`:** Pre-replay customization options in `lures.json` to align decoy prefixes, token formatting, and safe HTTP headers with the real application stack.
- **`zone=decoy_replay`:** Separate Nginx `limit_req_zone` isolating confirmed replay/seeded-source paths from high-volume public decoy scans when `route_prefix` or `seeded_sources` is configured.

## Verification, Configuration & Generators

- **`LURES_CONFIG` (`lures.json`):** Strict JSON configuration defining custom decoy routes, `seeded_sources`, `route_prefix`, `token_prefix`, `response_headers`, and `labyrinth` settings. Optional (defaults to built-in `/.env`, `/.git/config`, and `/mesh-<8-hex>/`) and can be generated with `./dm -init` or `examples/rea-ghidra/rea_to_decoymesh.py`.
- **`fake-accounts.json` (`examples/lures/`):** Ready-to-use `LURES_CONFIG` pack serving synthetic service accounts (`@internal.example`) on `/admin/service-accounts.json` and `/api/v1/users/export` with verifiable `{{CANARY_TOKEN}}` credentials.
- **`make_decoy_archive.py` (`examples/canaries/`):** Stdlib-only generator producing small, strictly benign `.tar.gz` or `.zip` decoy backup archives (`backup/dump.sql` with synthetic `api_tokens` and `users` tables, `backup/.env`, and `backup/.kubeconfig`) embedding a canary token from `./dm -mint`.
- **`analyze_shadow_log.py` (`examples/tools/`):** Stdlib-only preflight analyzer parsing Nginx, Caddy, and Traefik `-shadow` access logs to flag `2xx`/`3xx` real-route collisions before enabling enforce mode.
- **`rea_to_decoymesh.py` (`examples/rea-ghidra/`):** Offline converter turning `morluto/rea` + Ghidra Evidence JSON snapshots into strictly validated `policies.json` and `lures.json` drafts outside `dm/`.
- **`-init` / `-check` / `-rotate`:** Built-in onboarding CLI commands generating `chmod 600` starter bundles (`-init`, including `lures.json` and `policies.json`), validating env/configs without binding a port (`-check`), and emitting safe single-quoted 3-step rotation commands (`-rotate`).
- **`SLSA` build provenance / `SPDX SBOM`:** Cryptographic build attestation and Software Bill of Materials attached to release binaries and multi-arch GHCR container images.
- **`govulncheck`:** Go vulnerability scanner checking reachable known CVEs across the standard library and module graph.
