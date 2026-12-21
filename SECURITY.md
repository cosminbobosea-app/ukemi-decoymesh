# Security Policy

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
- Potential impact (e.g., bypass of `X-Edge-Key`, cursor forgery, DoS/amplification, or secret/PII leak).

We aim to acknowledge reports within 72 hours and coordinate a fix before public disclosure.

## Operational Security Requirements

### No Default Secrets

The service refuses to start unless both `DECOY_SECRET` and `EDGE_KEY` are explicitly provided and at least 32 characters long. Generate cryptographically random values unique to every installation. Never commit secrets to version control.

### Protecting the Generated Nginx Configuration

Running `./dm -nginx | envsubst` writes `EDGE_KEY` into the rendered Nginx configuration (`proxy_set_header X-Edge-Key "..."`). Treat the rendered configuration file as a secret:

- Set strict filesystem permissions (`chmod 600`, owned by the Nginx configuration user).
- Never commit rendered `.conf` files to Git or expose them in container images.

### Process & Network Isolation

Run the `dm` sidecar with least privilege:

- Non-root user with a read-only root filesystem.
- Bind `LISTEN_ADDR` to loopback (`127.0.0.1:8080`) or an isolated internal container network with no public port.
- Restrict outbound egress exclusively to your configured `WEBHOOK_URL`.

### Logging & Privacy

Structured JSON logs (`stdout`) never include full canary tokens, cursors, secrets, passwords, request bodies, or raw client IP addresses (`ip_hash` uses daily-rotating HMAC-SHA256 pseudonymization). Raw client IPs appear only in webhook alert payloads for incident response and should be governed by a bounded retention policy (e.g., 30 days).
