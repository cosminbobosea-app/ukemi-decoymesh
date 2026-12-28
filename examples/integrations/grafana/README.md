# Grafana Dashboard for Ukemi - DecoyMesh

Import [`decoymesh-dashboard.json`](decoymesh-dashboard.json) in Grafana (**Dashboards -> New -> Import -> Upload JSON file**) and select your Prometheus data source scraping DecoyMesh `/metrics` (`METRICS_ADDR`).

## Panels Included

- **Top stats:** `decoymesh_active_breaches`, `decoymesh_tainted_ips`, `decoymesh_causal_sessions`, and total `decoymesh_canary_replays_total`.
- **Detection signal:** decoy hits, verified HMAC replays, and expired canary observations by `lure`.
- **Labyrinth budget:** egress bytes/min vs. the `8 MiB/min` cap (`8388608` B/min), pages/s, and budget exhaustion rate.
- **Webhook reliability:** sent, failed, total dropped, and `decoymesh_alerts_dropped_by_reason_total`.
- **Control plane & tarpit:** `/internal/decide` verdicts, `/internal/verify-token` results, and micro-tarpit delayed/bypassed counters.

All metrics are strictly bounded with zero client IPs, `ip_hash`, raw paths, `canary_id`, or secrets.
