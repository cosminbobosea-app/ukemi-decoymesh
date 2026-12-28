# Out-of-Band Benign Canary Generators

`make_decoy_archive.py` builds small, strictly benign `.tar.gz` or `.zip` backup decoys (`backup/.env`, `backup/dump.sql`, `backup/.kubeconfig`) embedding a verifiable Ukemi - DecoyMesh canary token from `./dm -mint` for delayed offline exfiltration attribution.

> **Defensive-only boundary:** these archives contain only synthetic text stubs (a few KiB). They contain no compression bombs (no tar/zip bombs), no macros, and no exploits.

## Usage (Python 3 stdlib only)

```bash
cd dm
./dm -mint prod-db-canary -host api.example.com > /tmp/mint.json
cd ..
python3 examples/canaries/make_decoy_archive.py --format tar.gz --mint-json /tmp/mint.json --output /tmp/backup.tar.gz
rm -f /tmp/mint.json
```

Run tests:

```bash
PYTHONDONTWRITEBYTECODE=1 python3 -m unittest discover -s examples/canaries -p "test_*.py" -v
```
