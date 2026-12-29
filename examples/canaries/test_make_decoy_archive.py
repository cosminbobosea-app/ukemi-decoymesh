import io
import json
import os
import tarfile
import tempfile
import unittest
import zipfile

import make_decoy_archive as gen


class TestMakeDecoyArchive(unittest.TestCase):
    def test_tar_gz_contains_benign_files_and_token(self):
        with tempfile.TemporaryDirectory() as tmp:
            out = os.path.join(tmp, "backup.tar.gz")
            rc = gen.main([
                "--format", "tar.gz",
                "--output", out,
                "--token", "sk_live_TESTTOKEN123",
                "--internal-url", "https://api.example.com/mesh-01234567/v1/token/verify",
                "--source", "prod-backup-canary",
            ])
            self.assertEqual(rc, 0)
            self.assertLess(os.path.getsize(out), 16 * 1024)
            with tarfile.open(out, "r:gz") as tf:
                names = tf.getnames()
                self.assertEqual(sorted(names), ["backup/.env", "backup/.kubeconfig", "backup/dump.sql"])
                for n in names:
                    body = tf.extractfile(n).read().decode("utf-8")
                    self.assertIn("sk_live_TESTTOKEN123", body)

    def test_zip_from_mint_json(self):
        with tempfile.TemporaryDirectory() as tmp:
            mj = os.path.join(tmp, "mint.json")
            out = os.path.join(tmp, "backup.zip")
            with open(mj, "w", encoding="utf-8") as fh:
                json.dump({
                    "token": "sk_live_FROMMINT999",
                    "internal_url": "https://api.example.com/svc/v1/token/verify",
                    "source": "ci-backup",
                }, fh)
            rc = gen.main(["--format", "zip", "--output", out, "--mint-json", mj])
            self.assertEqual(rc, 0)
            self.assertLess(os.path.getsize(out), 16 * 1024)
            with zipfile.ZipFile(out, "r") as zf:
                names = zf.namelist()
                self.assertEqual(sorted(names), ["backup/.env", "backup/.kubeconfig", "backup/dump.sql"])
                sql = zf.read("backup/dump.sql").decode("utf-8")
                self.assertIn("sk_live_FROMMINT999", sql)
                self.assertIn("CREATE TABLE IF NOT EXISTS users", sql)
                self.assertIn("svc_ci@internal.example", sql)

    def test_rejects_control_chars_and_quotes(self):
        with tempfile.TemporaryDirectory() as tmp:
            out = os.path.join(tmp, "bad.zip")
            with self.assertRaises(SystemExit):
                gen.main([
                    "--format", "zip",
                    "--output", out,
                    "--token", "bad'token",
                    "--internal-url", "https://api.example.com/x",
                ])

    def test_rejects_oversized_mint_json(self):
        with tempfile.TemporaryDirectory() as tmp:
            big = os.path.join(tmp, "big.json")
            with open(big, "w", encoding="utf-8") as fh:
                fh.write(" " * (gen.MAX_MINT_JSON_BYTES + 10))
            with self.assertRaises(ValueError):
                gen.load_mint_json(big)


if __name__ == "__main__":
    unittest.main()
