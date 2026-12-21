#!/usr/bin/env python3
"""Unit tests for offline morluto/rea + Ghidra Evidence bridge."""

import importlib.util
import json
from pathlib import Path
import tempfile
import unittest

SCRIPT_DIR = Path(__file__).resolve().parent
FIXTURE = SCRIPT_DIR / "sample_evidence.json"

SPEC = importlib.util.spec_from_file_location("rea_to_decoymesh", SCRIPT_DIR / "rea_to_decoymesh.py")
MOD = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(MOD)


class TestReaToDecoyMesh(unittest.TestCase):
    def test_end_to_end_sample_conversion(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            pol_path = Path(tmp) / "policies.json"
            lure_path = Path(tmp) / "lures.json"
            rc = MOD.main(
                [
                    "--input",
                    str(FIXTURE),
                    "--out-policies",
                    str(pol_path),
                    "--out-lures",
                    str(lure_path),
                    "--bind-source",
                    "prod-db-canary",
                    "--bind-source",
                    "ci-secret-canary",
                    "--route-prefix",
                    "svc-edge",
                    "--token-prefix",
                    "sk_live_",
                ]
            )
            self.assertEqual(rc, 0)

            policies = json.loads(pol_path.read_text(encoding="utf-8"))
            self.assertEqual(policies["tainted_ttl_minutes"], 15)
            self.assertEqual(policies["breach_ttl_minutes"], 30)
            routes = {r["path"]: r for r in policies["routes"]}
            self.assertEqual(set(routes.keys()), {"/api/v1/export", "/api/v1/payouts"})

            export_r = routes["/api/v1/export"]
            self.assertFalse(export_r["enforce"])
            self.assertEqual(export_r["drift_action"], "audit")
            self.assertEqual(export_r["breach_action"], "step_up")
            self.assertEqual(export_r["tainted_action"], "deny")
            self.assertEqual(export_r["methods"], ["POST"])
            self.assertEqual(export_r["bound_sources"], ["prod-db-canary", "ci-secret-canary"])
            self.assertEqual(export_r["required_headers"], ["X-Client-Version", "X-CSRF-Token"])
            self.assertNotIn("Authorization", export_r["required_headers"])
            self.assertNotIn("Cookie", export_r["required_headers"])

            payout_r = routes["/api/v1/payouts"]
            self.assertFalse(payout_r["enforce"])
            self.assertEqual(payout_r["required_headers"], ["X-Client-Version", "X-Idempotency-Key"])

            lures_cfg = json.loads(lure_path.read_text(encoding="utf-8"))
            self.assertEqual(lures_cfg["version"], 1)
            self.assertEqual(lures_cfg["route_prefix"], "svc-edge")
            self.assertEqual(lures_cfg["token_prefix"], "sk_live_")
            self.assertEqual(lures_cfg["seeded_sources"], ["prod-db-canary", "ci-secret-canary"])
            self.assertEqual(
                lures_cfg["response_headers"],
                {
                    "X-App-Region": "eu-north-1",
                    "X-Request-Id": "req-00000000",
                    "X-Edge-Cluster": "eu-a",
                },
            )
            self.assertEqual(len(lures_cfg["lures"]), 2)
            # Invalid proxy error status (502) normalized to 200.
            statuses = {l["path"]: l["status"] for l in lures_cfg["lures"]}
            self.assertEqual(statuses["/legacy/debug/config"], 200)

    def test_drift_step_up_never_enforces_hard_deny(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            pol_path = Path(tmp) / "policies.json"
            rc = MOD.main(
                [
                    "--input",
                    str(FIXTURE),
                    "--out-policies",
                    str(pol_path),
                    "--drift-step-up",
                ]
            )
            self.assertEqual(rc, 0)
            policies = json.loads(pol_path.read_text(encoding="utf-8"))
            for route in policies["routes"]:
                self.assertFalse(route["enforce"])
                self.assertEqual(route["drift_action"], "step_up")

    def test_rejects_malformed_json_and_invalid_prefixes(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            bad = Path(tmp) / "bad.json"
            bad.write_text("{not-json", encoding="utf-8")
            out = Path(tmp) / "out.json"
            self.assertNotEqual(MOD.main(["--input", str(bad), "--out-policies", str(out)]), 0)
            for bad_rp in ("healthz", "BAD", "a", "a--b"):
                self.assertNotEqual(
                    MOD.main(["--input", str(FIXTURE), "--out-lures", str(out), "--route-prefix", bad_rp]),
                    0,
                )
            for bad_tp in ("sk.live", "x" * 17):
                self.assertNotEqual(
                    MOD.main(["--input", str(FIXTURE), "--out-lures", str(out), "--token-prefix", bad_tp]),
                    0,
                )
            self.assertNotEqual(
                MOD.main(["--input", str(FIXTURE), "--out-policies", str(out), "--bind-source", "mesh-api"]),
                0,
            )


if __name__ == "__main__":
    unittest.main()
