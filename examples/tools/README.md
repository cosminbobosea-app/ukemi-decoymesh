# Shadow Log Collision Analyzer (`A5`)

Analyze Nginx combined (`decoy_shadow.log`), Caddy JSON, or Traefik JSON shadow-mode access logs before switching Ukemi - DecoyMesh to enforce mode.

Exits `0` when all observed hits returned non-`2xx`/`3xx` statuses, and `2` if any candidate decoy route served real `2xx`/`3xx` traffic.

```bash
python3 examples/tools/analyze_shadow_log.py /var/log/nginx/decoy_shadow.log
```

Run tests:

```bash
PYTHONDONTWRITEBYTECODE=1 python3 -m unittest discover -s examples/tools -p "test_*.py" -v
```
