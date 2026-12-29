#!/usr/bin/env python3
"""Generate small, strictly benign decoy backup archives (.tar.gz or .zip).

Embeds a verifiable Ukemi - DecoyMesh canary token (e.g. from `./dm -mint`)
inside synthetic backup files (dump.sql, .env, .kubeconfig) to attribute
delayed offline exfiltration. Strictly non-destructive: no compression bombs,
no macros, no exploits, zero network I/O, Python 3 stdlib only.
"""

import argparse
import io
import json
import re
import sys
import tarfile
import time
import zipfile

MAX_MINT_JSON_BYTES = 16 * 1024
SOURCE_RE = re.compile(r"^[a-zA-Z0-9_-]{1,64}$")
TOKEN_RE = re.compile(r"^[a-zA-Z0-9_-]{8,128}$")
HOST_RE = re.compile(r"^[a-zA-Z0-9.\[\]:-]{1,253}$")
URL_RE = re.compile(r"^https?://[a-zA-Z0-9.\[\]:/_-]{1,256}$")


def build_decoy_files(token: str, internal_url: str, source: str, host: str) -> dict[str, bytes]:
    env_body = "\n".join([
        "APP_ENV=production",
        f"BACKUP_SOURCE={source}",
        f"INTERNAL_API={internal_url}",
        f"SERVICE_TOKEN={token}",
        "DB_HOST=db-primary.internal",
        "DB_PORT=5432",
        "DB_NAME=app_prod",
        "DB_SSLMODE=require",
        "LOG_LEVEL=info",
        "",
    ])
    sql_body = "\n".join([
        "-- Synthetic backup export (benign decoy canary artifact)",
        f"-- Source label: {source}",
        "CREATE TABLE IF NOT EXISTS api_tokens (",
        "  id INTEGER PRIMARY KEY,",
        "  label TEXT NOT NULL,",
        "  token TEXT NOT NULL",
        ");",
        f"INSERT INTO api_tokens (id, label, token) VALUES (1, '{source}', '{token}');",
        "",
        "CREATE TABLE IF NOT EXISTS users (",
        "  id INTEGER PRIMARY KEY,",
        "  username TEXT NOT NULL,",
        "  email TEXT NOT NULL,",
        "  role TEXT NOT NULL,",
        "  service_password TEXT NOT NULL",
        ");",
        f"INSERT INTO users (id, username, email, role, service_password) VALUES (1, 'svc_ci', 'svc_ci@internal.example', 'deployer', '{token}');",
        f"INSERT INTO users (id, username, email, role, service_password) VALUES (2, 'billing_sync', 'billing_sync@internal.example', 'billing_admin', '{token}');",
        f"INSERT INTO users (id, username, email, role, service_password) VALUES (3, 'audit_readonly', 'audit_readonly@internal.example', 'auditor', '{token}');",
        "",
    ])
    kube_body = "\n".join([
        "apiVersion: v1",
        "kind: Config",
        "clusters:",
        "- name: prod-cluster",
        "  cluster:",
        f"    server: https://{host}",
        "users:",
        f"- name: {source}",
        "  user:",
        f"    token: {token}",
        "contexts:",
        "- name: prod",
        "  context:",
        "    cluster: prod-cluster",
        f"    user: {source}",
        "current-context: prod",
        "",
    ])
    return {
        "backup/.env": env_body.encode("utf-8"),
        "backup/dump.sql": sql_body.encode("utf-8"),
        "backup/.kubeconfig": kube_body.encode("utf-8"),
    }


def write_tar_gz(out_path: str, files: dict[str, bytes]) -> None:
    now = int(time.time())
    with tarfile.open(out_path, mode="w:gz") as tf:
        for name, data in files.items():
            info = tarfile.TarInfo(name=name)
            info.size = len(data)
            info.mode = 0o644
            info.mtime = now
            tf.addfile(info, io.BytesIO(data))


def write_zip(out_path: str, files: dict[str, bytes]) -> None:
    with zipfile.ZipFile(out_path, mode="w", compression=zipfile.ZIP_DEFLATED) as zf:
        for name, data in files.items():
            zi = zipfile.ZipInfo(name)
            zi.external_attr = 0o644 << 16
            zf.writestr(zi, data)


def load_mint_json(path: str) -> tuple[str, str, str]:
    if path == "-":
        raw_bytes = sys.stdin.buffer.read(MAX_MINT_JSON_BYTES + 1)
    else:
        with open(path, "rb") as fh:
            raw_bytes = fh.read(MAX_MINT_JSON_BYTES + 1)
    if len(raw_bytes) > MAX_MINT_JSON_BYTES:
        raise ValueError(f"mint JSON exceeds maximum {MAX_MINT_JSON_BYTES} bytes")
    payload = json.loads(raw_bytes.decode("utf-8"))
    tok = str(payload.get("token", "")).strip()
    url = str(payload.get("internal_url", "")).strip()
    src = str(payload.get("source", "backup-archive-canary")).strip()
    if not tok or not url:
        raise ValueError("mint JSON must contain non-empty 'token' and 'internal_url'")
    return tok, url, src


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description="Build a small benign decoy backup archive with embedded canary tokens.")
    ap.add_argument("--format", choices=["tar.gz", "zip"], default="tar.gz")
    ap.add_argument("--output", required=True, help="Output archive path")
    ap.add_argument("--mint-json", default="", help="Path to JSON output from './dm -mint' (or '-' for stdin)")
    ap.add_argument("--token", default="", help="Canary token string (if --mint-json is not provided)")
    ap.add_argument("--internal-url", default="", help="Canary internal_url (if --mint-json is not provided)")
    ap.add_argument("--source", default="backup-archive-canary", help="Attribution label")
    ap.add_argument("--host", default="api.example.com", help="Hostname for synthetic kubeconfig")
    args = ap.parse_args(argv)

    if args.mint_json:
        tok, url, src = load_mint_json(args.mint_json)
    else:
        tok, url, src = args.token.strip(), args.internal_url.strip(), args.source.strip()
    host = args.host.strip()
    if not tok or not url:
        ap.error("provide either --mint-json or both --token and --internal-url")
    if not TOKEN_RE.match(tok) or not SOURCE_RE.match(src) or not HOST_RE.match(host) or not URL_RE.match(url):
        ap.error("token, source, host, or internal_url contains disallowed characters")

    files = build_decoy_files(tok, url, src, host)
    if args.format == "tar.gz":
        write_tar_gz(args.output, files)
    else:
        write_zip(args.output, files)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
