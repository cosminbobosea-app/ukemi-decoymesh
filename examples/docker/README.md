# Ukemi - DecoyMesh Local Docker Demo

Run the full isolated reverse-proxy, sidecar, mock app, and webhook receiver locally in ~30 seconds.

- `edge` publishes only `127.0.0.1:8088:80` and generates its Nginx configuration at boot via `/usr/local/bin/dm -nginx` using `lures.example.json`.
- `app`, `decoymesh`, and `webhook-sink` run exclusively on `internal_mesh` (`internal: true`) with no host ports.
- Note: `lures.example.json` emits `API_KEY=sk_live_<CANARY_TOKEN>` on `/.env` (not `INTERNAL_API`).

## 1. Export Ephemeral Secrets and Start the Stack

From the repository root:

```bash
export DECOY_SECRET="$(openssl rand -hex 32)"
export EDGE_KEY="$(openssl rand -hex 32)"
docker compose --profile demo up --build -d
```

*(Never commit real secrets. Both `DECOY_SECRET` and `EDGE_KEY` are mandatory and fail fast if unset.)*

## 2. Verify Real Application Traffic (`200 OK`)

```bash
curl -i http://127.0.0.1:8088/
```

Expected: `HTTP/1.1 200 OK` with body `APP OK`.

## 3. Hit a Decoy Lure and Extract the Canary Token

```bash
ENV_BODY="$(curl -sf http://127.0.0.1:8088/.env)"
printf '%s\n' "$ENV_BODY"
TOKEN="$(printf '%s\n' "$ENV_BODY" | sed -n 's/^API_KEY=sk_live_//p')"
echo "Extracted token (${#TOKEN} chars): $TOKEN"
```

Expected: fake `.env` lines from `lures.example.json` and a 32-character Base32 canary token.

## 4. Trigger `canary_replay`, Inspect Webhook, and Traverse the Labyrinth

Replay the extracted canary token on `/.env`:

```bash
curl -sf -H "Authorization: Bearer ${TOKEN}" http://127.0.0.1:8088/.env -o /tmp/step0.json
wc -c /tmp/step0.json
```

Expected: an `8–32 KiB` deterministic neutral JSON page containing `links` under `/mesh-<8-hex>/...`.

Inspect the immediate `canary_replay` alert received by `webhook-sink`:

```bash
docker compose --profile demo logs webhook-sink
```

Follow the first labyrinth link using the same Bearer token:

```bash
NEXT_LINK="$(python3 -c 'import json; print(json.load(open("/tmp/step0.json"))["links"][0])')"
echo "Next link: $NEXT_LINK"
curl -sf -H "Authorization: Bearer ${TOKEN}" "http://127.0.0.1:8088${NEXT_LINK}" -o /tmp/step1.json
wc -c /tmp/step1.json
rm -f /tmp/step0.json /tmp/step1.json
```

## 5. Verify Static `@devnull` Rate Limiting (`429`)

Send 30 parallel requests to exceed `limit_req zone=decoy burst=20 nodelay`:

```bash
seq 1 30 | xargs -P 30 -I{} curl -s -w ' %{http_code}\n' http://127.0.0.1:8088/.env | sort | uniq -c
```

Expected: a mix of `200` and `429` responses where every `429` returns the static Nginx `@devnull` JSON body `{"status":"rate_limited","items":[]}` without hitting `decoymesh` or `app`.

## 6. Verify Fail-Open Sidecar Outage Fallback (`502` -> `@app`)

Stop the sidecar and send a single request to `/.env`:

```bash
docker compose stop decoymesh
sleep 1
curl -i http://127.0.0.1:8088/.env
```

Expected: `HTTP/1.1 404 Not Found` with body `NOT FOUND` served directly by `app` via `@app`.

## 7. Clean Teardown

```bash
docker compose --profile demo down
```
