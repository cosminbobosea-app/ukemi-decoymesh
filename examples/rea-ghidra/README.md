# Defensive `morluto/rea` + Ghidra Evidence Bridge

This directory provides a **100% offline, Python 3 standard-library-only** bridge (`rea_to_decoymesh.py`) that converts `morluto/rea` (including Ghidra native/APK/JS/web providers) Evidence JSON snapshots into strictly validated DecoyMesh configuration drafts (`policies.json` and `lures.json`).

**Architecture boundary (Golden Rule 3):** `morluto/rea` (Node.js) and Ghidra (JVM) **never** run inside `dm/`. The Go sidecar keeps `0` external dependencies and consumes only static JSON contracts (`POLICIES_CONFIG`, `LURES_CONFIG`) plus cryptographically signed webhooks.

> **Schema note:** `sample_evidence.json` is a reference Evidence contract; map your installed `morluto/rea` / Ghidra JSON output keys to this shape before automating CI runs.

## 1. Pre-Deploy CI Contract Extraction

Run `morluto/rea` offline against your own client artifact (binary, APK, or web bundle) in CI, then convert the Evidence JSON snapshot:

```bash
# Example: capture Evidence JSON from an authorized build artifact
npx rea-agents analyze ./dist/client-binary --json > evidence.json

# Convert Evidence JSON into strict DecoyMesh configs
python3 examples/rea-ghidra/rea_to_decoymesh.py \
  --input evidence.json \
  --out-policies policies.json \
  --out-lures lures.json \
  --bind-source prod-db-canary \
  --route-prefix svc-edge \
  --token-prefix sk_live_
```

Load both outputs in the `dm` sidecar:

```bash
export POLICIES_CONFIG="$(pwd)/policies.json"
export LURES_CONFIG="$(pwd)/lures.json"
./dm
```

Every extracted route in `policies.json` defaults safely to:

- `"enforce": false` (**Golden Rule 2:** soft contract drift emits `audit: "policy_drift"` or `STEP_UP` when `--drift-step-up` is passed, never hard `DENY` unless you explicitly opt in).
- `"breach_action": "step_up"` bound strictly to `seeded_sources` (**Golden Rule 1:** public HTTP lures never open `BREACH_ACTIVE`).
- Sensitive or unsafe headers (`Authorization`, `Cookie`, `Set-Cookie`, `Transfer-Encoding`, `Host`, CRLF, control bytes) are stripped automatically.

## 2. REA-Aware Decoy Generation

Use `--route-prefix`, `--token-prefix`, and observed safe `response_headers` to align DecoyMesh's pre-replay presentation with your real application stack:

- `unused_endpoints` / `decoy_candidates` from Ghidra dead-code or legacy symbol analysis are rendered as active JSON canary lures (never copying real secrets).
- Proxy templates (`./dm -nginx`, `./dm -caddy`, `./dm -traefik`) and `./dm -mint` automatically adopt the generated `route_prefix` and `token_prefix`.

## 3. Asynchronous Post-Capture Analysis Loop & CI Red-Team Check

1. Route DecoyMesh's signed webhooks (`WEBHOOK_SIGNING_SECRET`, header `X-DecoyMesh-Signature`) to `examples/webhooks/containment.py` or an isolated SOC queue.
2. In an offline sandbox outside production, feed attacker-supplied artifacts (never inside `dm/`) into `morluto/rea` + Ghidra for forensic triage.
3. Re-run `rea_to_decoymesh.py` in CI against your fixture (`sample_evidence.json`) and verify with `unittest` and `dm`:

```bash
PYTHONDONTWRITEBYTECODE=1 python3 -m unittest discover -s examples/rea-ghidra -p "test_*.py" -v
```
