# OTLP webhook relay example

`relay.py` receives DecoyMesh `canary_replay` / `canary_replay_summary` webhook JSON and forwards each payload as one OpenTelemetry OTLP/HTTP JSON log record to a collector's `/v1/logs` endpoint. Python 3 standard library only; request bodies are capped at 16 KiB and the collector call times out after 5 seconds.

## Run

```bash
export OTLP_ENDPOINT=http://localhost:4318/v1/logs
# Optional, only from the environment — never hardcode secrets:
# export OTLP_AUTH_HEADER="Authorization: Bearer <token>"
# export WEBHOOK_SIGNING_SECRET="<32+ char shared HMAC secret>"
python3 relay.py            # listens on 127.0.0.1:8899 (RELAY_PORT to change)
```

Point DecoyMesh's webhook URL at `http://127.0.0.1:8899/`.

## Mapping

Payload fields `event`, `lure`, `canary_id`, `ip`, `count`, `severity`, `method`, `path`, and `ua` become log-record attributes; `ts` becomes `timeUnixNano`, and `severity` maps to the OTLP severity number/text (low=INFO, medium=WARN, high=ERROR, critical=FATAL). A failed collector call returns HTTP 502 so the sender can retry.
