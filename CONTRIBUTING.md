# Contributing to Ukemi - DecoyMesh

Thank you for your interest in contributing to **Ukemi - DecoyMesh**. Every contribution must follow our [Code of Conduct](CODE_OF_CONDUCT.md) and respect the security and architectural invariants below.

> **Security Vulnerabilities:** Never open a public GitHub issue for a security vulnerability. Follow the private reporting process in [SECURITY.md](SECURITY.md).

## Good First Issues

If you are looking for a concrete place to start, see our scoped starter issues:

- [#1 — Caddy and Traefik reverse-proxy configs](https://github.com/cosminbobosea-app/ukemi-decoymesh/issues/1)
- [#2 — Optional loopback-only Prometheus `/metrics` endpoint](https://github.com/cosminbobosea-app/ukemi-decoymesh/issues/2)
- [#3 — Fail2ban / CrowdSec parser for `canary_replay` events](https://github.com/cosminbobosea-app/ukemi-decoymesh/issues/3)
- [#4 — Slack, Discord, and Wazuh webhook payload templates](https://github.com/cosminbobosea-app/ukemi-decoymesh/issues/4)

## Project Invariants (Required for Every PR)

1. **Zero external Go dependencies:** Use the Go standard library only. `dm/go.mod` must have `0` `require` lines and `dm/go.sum` must never be created or committed.
2. **Fail-fast config validation & fail-open proxy safety:** Reject invalid secrets, routes, or JSON configurations at startup (`DisallowUnknownFields`, strict path allowlists). Never modify real application routes; `-shadow` mode must never proxy traffic to the decoy sidecar, and enforce mode must preserve `429 -> @devnull` and `502`–`504 -> @app`.
3. **Defensive scope only:** No runtime LLM calls, no Proof-of-Work, no prompt injection, no default or hardcoded secrets, and zero offensive actions against attacker infrastructure. Never log full canary tokens, cursors, secrets, passwords, request bodies, or raw client IPs to `stdout`.
4. **Small, modular Go files:** Keep responsibilities focused and aim for `<= 250` lines per Go source or test file, with clear names and tests covering every behavior change.

## Local Development & Verification

Before opening a pull request, run the full verification suite from the `dm/` directory:

```bash
cd dm
gofmt -l .
go vet ./...
go test -race -v -count=1 ./...
go build -o dm . && bash e2e.sh && rm -f dm
```

Expected results:

- `gofmt -l .` produces no output.
- `go vet ./...`, `go test -race -v -count=1 ./...`, and `bash e2e.sh` all exit `0`.
- No build artifacts (`dm/dm`), temporary files, or secrets are left in the working tree.

## Pull Request & Commit Guidelines

- Keep each pull request focused on one cohesive change and link the relevant issue when applicable.
- Use [Conventional Commits](https://www.conventionalcommits.org/) for commit messages and PR titles:
  - `feat(scope): ...` for new backward-compatible capabilities
  - `fix(scope): ...` for bug or security fixes
  - `docs(scope): ...` for documentation and configuration examples
  - `test(scope): ...` or `chore(scope): ...` for tests and maintenance
- Update documentation (`README.md`, `.env.example`, or examples) whenever CLI flags, environment variables, or schema fields change.
