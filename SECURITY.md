# Security Policy

## Supported Versions

| Version | Supported |
| --- | --- |
| 1.8.x (latest `v1.8.0`) | Yes |
| < 1.8.0 | No — upgrade to `v1.8.0` |

## Defensive Scope

Ukemi - DecoyMesh is strictly a defensive deception and tripwire service:

- No hack-back, exploitation, malware delivery, reverse shells, or code execution on attacker systems.
- No prompt injection, no runtime LLM calls, and no Proof-of-Work.
- Real application traffic is never modified; decoy handling is restricted to explicit unused routes verified in shadow mode.
- Only test against systems you own or have explicit written authorization to test.

## Reporting a Vulnerability

Please do **not** open a public GitHub issue for security vulnerabilities.

Report security issues privately via GitHub Security Advisories on this repository (or contact the maintainers through the repository security contact) with:

- A clear description of the vulnerability and reproduction steps.
- Potential impact (e.g., bypass of `X-Edge-Key`, `lures.json` validation bypass, cursor forgery, DoS/amplification, or secret/PII leak).

We aim to acknowledge reports within 72 hours and coordinate a fix before public disclosure.

## Operational Security Requirements

### No Default Secrets

The service refuses to start unless both `DECOY_SECRET` and `EDGE_KEY` are explicitly provided and at least 32 characters long. Generate cryptographically random values unique to every installation. Never commit secrets to version control.

### Protecting Rendered Proxy Configurations

Rendering Nginx, Caddy, or Traefik templates with environment expansion (`./dm -nginx | envsubst`, `./dm -caddy`, or `./dm -traefik`) embeds or references `EDGE_KEY` (`X-Edge-Key`). Treat any rendered proxy configuration file containing an expanded `EDGE_KEY` value as a secret:

- Set strict filesystem permissions (`chmod 600`, owned by the reverse-proxy service user).
- Never commit rendered proxy configuration files (`.conf`, `Caddyfile`, or dynamic `.yml` with expanded secrets) to Git or bake them into container images.

### Process & Network Isolation

Run the `dm` sidecar with least privilege:

- Non-root user with a read-only root filesystem.
- Bind `LISTEN_ADDR` to loopback (`127.0.0.1:8080`) or an isolated internal container network with no public port.
- Restrict outbound egress exclusively to your configured `WEBHOOK_URL`.

### Logging & Privacy

Structured JSON logs (`stdout`) never include full canary tokens, cursors, secrets, passwords, request bodies, or raw client IP addresses (`ip_hash` uses daily-rotating HMAC-SHA256 pseudonymization). Raw client IPs appear only in webhook alert payloads for incident response and should be governed by a bounded retention policy (e.g., 30 days).

### Custom Lures Configuration (`LURES_CONFIG` / `lures.json`)

When using a custom JSON lures configuration file:

- Mount `lures.json` read-only with restricted filesystem permissions (e.g., `chmod 640`).
- Never place real credentials, API keys, or production tokens inside `body_lines`; use placeholders with `canary.inject: true` so canary tokens are minted dynamically.
- Strict decoding (`DisallowUnknownFields` and trailing data rejection) and fail-fast validation are enforced at startup (`version: 1`, no `..` or `?` in `path`, `maxCustomLures = 252`, and a `64 KiB` body cap per lure).

### Decision Engine, Signed Webhooks & Security Invariants

- **Keep `/internal/*` strictly internal (and set `CONTROL_KEY`):** `POST /internal/verify-token`, `POST /internal/decide`, and `POST /internal/reset-breach` are **never** exposed as public routes by generated Nginx, Caddy, or Traefik templates. Set `CONTROL_KEY` (`>= 32` chars, distinct from `EDGE_KEY`) so compromising a rendered proxy config containing `EDGE_KEY` cannot reset `BREACH_ACTIVE` or query `/internal/decide` (`X-Control-Key` required; `X-Edge-Key` returns `401`).
- **Sign automated containment webhooks:** Set `WEBHOOK_SIGNING_SECRET` (minimum `32` characters; fails fast if shorter) whenever connecting automated receivers such as `examples/webhooks/containment.py`, which verifies `X-DecoyMesh-Signature` over the exact raw request body bytes within a 5-minute replay window.
- **Prevent self-lockout and false positives:** Configure `BLOCKLIST_IGNORE_CIDRS` for internal reverse proxies, health checkers, and office NATs (the sidecar warns at startup if `POLICIES_CONFIG` is set without `BLOCKLIST_IGNORE_CIDRS`). Keep `policies.json` rules at default `enforce: false` (`AUDIT` / `STEP_UP` only) until verified against real traffic, and rely on `BREACH_ACTIVE` strictly for out-of-band `seeded_sources`.
- **High-entropy secrets:** Startup warns on low-entropy secrets (`< 8` distinct characters); always generate secrets with `openssl rand -hex 32`.
