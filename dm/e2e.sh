#!/usr/bin/env bash
set -euo pipefail

DIR="$(dirname "$(readlink -f "$0")")"
cd "$DIR"

if [ -d "$HOME/.local/go/bin" ]; then
  export PATH="$HOME/.local/go/bin:$PATH"
fi

WORK="$(mktemp -d)"
A=""
D=""
NGINX_STARTED=0

cleanup() {
  if [ "$NGINX_STARTED" -eq 1 ] && [ -f "$WORK/n.pid" ]; then
    nginx -p "$WORK" -e "$WORK/nginx-error.log" -c "$WORK/t-enforce.conf" -s stop 2>/dev/null || true
  fi
  if [ -n "$D" ]; then kill "$D" 2>/dev/null || true; fi
  if [ -n "$A" ]; then kill "$A" 2>/dev/null || true; fi
  rm -rf "$WORK"
}
trap cleanup EXIT

DM_BIN="$DIR/dm"
if [ ! -x "$DM_BIN" ]; then
  DM_BIN="$WORK/dm"
  go build -o "$DM_BIN" .
fi

export DECOY_SECRET=0123456789abcdef0123456789abcdef
export EDGE_KEY=edgeedgeedgeedgeedgeedgeedgeedge
export APP_ADDR=127.0.0.1:18080
export DECOY_ADDR=127.0.0.1:18081
export LISTEN_ADDR=127.0.0.1:18081
export LISTEN_PORT=18082
export WEBHOOK_URL=http://127.0.0.1:18083/

cat > "$WORK/srv.py" <<'P'
import http.server as h, threading
class App(h.BaseHTTPRequestHandler):
    def do_GET(s):
        s.send_response(200 if s.path == "/" else 404)
        s.end_headers()
        s.wfile.write(b"APP\n")
    def log_message(s, *a): pass
class Hook(h.BaseHTTPRequestHandler):
    def do_POST(s):
        body = s.rfile.read(int(s.headers["Content-Length"])).decode()
        print("WEBHOOK", body, flush=True)
        s.send_response(200)
        s.end_headers()
    def log_message(s, *a): pass
threading.Thread(target=h.ThreadingHTTPServer(("127.0.0.1", 18083), Hook).serve_forever, daemon=True).start()
h.ThreadingHTTPServer(("127.0.0.1", 18080), App).serve_forever()
P

python3 "$WORK/srv.py" > "$WORK/hook.log" 2>&1 &
A=$!
"$DM_BIN" > "$WORK/dm.log" 2>&1 &
D=$!

mkdir -p "$WORK/body" "$WORK/proxy" "$WORK/fastcgi" "$WORK/uwsgi" "$WORK/scgi"

for mode in enforce shadow; do
  F=""
  [ "$mode" = "shadow" ] && F="-shadow"
  "$DM_BIN" -nginx $F | envsubst '${APP_ADDR} ${DECOY_ADDR} ${LISTEN_PORT} ${EDGE_KEY}' > "$WORK/$mode.conf"
  if [ "$(id -u)" -ne 0 ] && [ "$mode" = "shadow" ]; then
    sed -i "s|/var/log/nginx/decoy_shadow.log|$WORK/decoy_shadow.log|g" "$WORK/$mode.conf"
  fi
  cat > "$WORK/t-$mode.conf" <<EOF
pid $WORK/n.pid;
error_log $WORK/nginx-error.log;
events {}
http {
    access_log $WORK/nginx-access.log;
    client_body_temp_path $WORK/body;
    proxy_temp_path $WORK/proxy;
    fastcgi_temp_path $WORK/fastcgi;
    uwsgi_temp_path $WORK/uwsgi;
    scgi_temp_path $WORK/scgi;
    include $WORK/$mode.conf;
}
EOF
  nginx -p "$WORK" -e "$WORK/nginx-error.log" -t -q -c "$WORK/t-$mode.conf"
  echo "$mode: syntax ok"
done

nginx -p "$WORK" -e "$WORK/nginx-error.log" -c "$WORK/t-enforce.conf"
NGINX_STARTED=1
sleep 1

B="http://127.0.0.1:${LISTEN_PORT}"

REAL_CODE="$(curl -s -o "$WORK/real.out" -w '%{http_code}' "$B/")"
echo "real: $REAL_CODE"
if [ "$REAL_CODE" != "200" ]; then
  echo "FAIL: real route returned $REAL_CODE (expected 200)" >&2
  exit 1
fi

ENV="$(curl -sf "$B/.env")"
echo "$ENV"
T="$(printf '%s\n' "$ENV" | sed -n 's/^SERVICE_TOKEN=//p')"
P="$(printf '%s\n' "$ENV" | sed -n 's/^INTERNAL_API=//p')"
if [ -z "$T" ] || [ "${#T}" -ne 32 ] || [ -z "$P" ]; then
  echo "FAIL: /.env did not return a valid SERVICE_TOKEN and INTERNAL_API" >&2
  exit 1
fi

for i in 1 2 3; do
  curl -sf -H "Authorization: Bearer $T" "$B$P/users" -o "$WORK/replay-$i.json"
done
sleep 1

ALERT_COUNT="$(grep -c '^WEBHOOK ' "$WORK/hook.log" || true)"
echo "webhook alerts: $ALERT_COUNT"
if [ "$ALERT_COUNT" -ne 1 ]; then
  echo "FAIL: replays produced $ALERT_COUNT immediate alerts (expected exactly 1)" >&2
  exit 1
fi

LAB_OUT="$(python3 - "$WORK/replay-1.json" "$B" "$T" "${P%/v1}" <<'PY'
import json, sys, urllib.request
body = open(sys.argv[1], "rb").read()
base, tok, prefix = sys.argv[2], sys.argv[3], sys.argv[4]
if not (8192 <= len(body) <= 32768):
    sys.exit(f"FAIL: labyrinth replay size {len(body)} outside [8192, 32768]")
data = json.loads(body)
links = data.get("links", [])
if not (2 <= len(links) <= 3) or not all(l.startswith(prefix + "/") for l in links):
    sys.exit(f"FAIL: unexpected labyrinth links: {links!r}")
req = urllib.request.Request(base + links[0], headers={"Authorization": "Bearer " + tok})
step1 = urllib.request.urlopen(req, timeout=5).read()
if not (8192 <= len(step1) <= 32768) or step1 == body:
    sys.exit(f"FAIL: step 1 invalid or identical ({len(step1)} bytes)")
bad_req = urllib.request.Request(base + prefix + "/v1/users?cursor=tampered-invalid", headers={"Authorization": "Bearer " + tok})
bad = urllib.request.urlopen(bad_req, timeout=5).read().decode().strip()
if bad != '{"status":"ok","items":[]}':
    sys.exit(f"FAIL: tampered cursor returned {bad!r}")
print(f"labyrinth step0={len(body)}B links={len(links)} step1={len(step1)}B tampered=devnull")
PY
)"
echo "$LAB_OUT"

BURST_OUT="$(python3 - "$B/.env" <<'PY'
import concurrent.futures, sys, urllib.error, urllib.request
url = sys.argv[1]
want = '{"status":"rate_limited","items":[]}'
def hit(_):
    try:
        with urllib.request.urlopen(url, timeout=5) as r:
            return r.status, r.read().decode()
    except urllib.error.HTTPError as e:
        return e.code, e.read().decode()
with concurrent.futures.ThreadPoolExecutor(max_workers=30) as pool:
    res = list(pool.map(hit, range(30)))
rl = [b for c, b in res if c == 429]
if not rl:
    print(f"FAIL: burst did not trigger HTTP 429 (codes={[c for c, _ in res]})", file=sys.stderr)
    sys.exit(1)
bad = [b for b in rl if b != want or "APP" in b]
if bad:
    print(f"FAIL: unexpected 429 body: {bad[0]!r}", file=sys.stderr)
    sys.exit(1)
print(f"burst 429 static devnull: {len(rl)}/30")
PY
)"
echo "$BURST_OUT"

kill "$D"
wait "$D" 2>/dev/null || true
D=""
sleep 1

STOPPED_CODE="$(curl -s -o "$WORK/stopped.out" -w '%{http_code}' "$B/.env")"
STOPPED_BODY="$(tr -d '\r\n' < "$WORK/stopped.out")"
echo "sidecar stopped: $STOPPED_BODY $STOPPED_CODE"
if [ "$STOPPED_BODY" != "APP" ] || [ "$STOPPED_CODE" != "404" ]; then
  echo "FAIL: with sidecar stopped, /.env returned '$STOPPED_BODY' ($STOPPED_CODE), expected 'APP' (404)" >&2
  exit 1
fi

echo "sidecar stopped POST prefix: $(curl -s -o /dev/null -w '%{http_code}' -X POST -d a "$B$P/auth")"

nginx -p "$WORK" -e "$WORK/nginx-error.log" -c "$WORK/t-enforce.conf" -s stop
NGINX_STARTED=0
kill "$A"
wait "$A" 2>/dev/null || true
A=""

echo "---"
cat "$WORK/hook.log"
cat "$WORK/dm.log"

# Extended v1.9.0 E2E: CONTROL_KEY, POLICIES_CONFIG, signed webhook, verify-token, decide, reset-breach & gauges
CTRL_KEY="ctrlctrlctrlctrlctrlctrlctrlctrl"
SIGN_SEC="signsignsignsignsignsignsignsign"
cat > "$WORK/lures.json" <<'J'
{"version":1,"defaults":{"content_type":"application/json","canary_ttl_hours":720,"labyrinth_depth_cap":20},"seeded_sources":["prod-db-canary"],"labyrinth":{"stateful_causality":true},"lures":[{"id":"env","path":"/.env","method":"GET","status":200,"content_type":"text/plain","canary":{"inject":true,"placeholder":"{{CANARY_TOKEN}}"},"body_lines":["TOKEN={{CANARY_TOKEN}}"]}]}
J
cat > "$WORK/policies.json" <<'J'
{"tainted_ttl_minutes":15,"breach_ttl_minutes":30,"routes":[{"path":"/api/v1/export","methods":["POST"],"bound_sources":["prod-db-canary"],"breach_action":"step_up","enforce":false}]}
J
cat > "$WORK/sig_hook.py" <<'P'
import hashlib, hmac, http.server as h, os, sys
SEC = os.environ["SIGN_SEC"].encode("utf-8")
class H(h.BaseHTTPRequestHandler):
    def do_POST(s):
        body = s.rfile.read(int(s.headers.get("Content-Length", "0")))
        sig = s.headers.get("X-DecoyMesh-Signature", "")
        ev_id = s.headers.get("X-DecoyMesh-Event-ID", "")
        parts = dict(p.strip().split("=", 1) for p in sig.split(",") if "=" in p)
        want = hmac.new(SEC, parts.get("t", "").encode() + b"." + body, hashlib.sha256).hexdigest()
        ok = bool(ev_id) and hmac.compare_digest(want, parts.get("v1", ""))
        print("SIG_OK=" + ("1" if ok else "0"), flush=True)
        s.send_response(200); s.end_headers()
    def log_message(s, *a): pass
h.ThreadingHTTPServer(("127.0.0.1", 18086), H).serve_forever()
P
SIGN_SEC="$SIGN_SEC" python3 "$WORK/sig_hook.py" > "$WORK/sig.log" 2>&1 &
A=$!
MINT_JSON="$(LURES_CONFIG="$WORK/lures.json" "$DM_BIN" -mint prod-db-canary -host 127.0.0.1:18084)"
SEED_TOK="$(printf '%s' "$MINT_JSON" | python3 -c 'import json,sys; print(json.load(sys.stdin)["token"])')"
SEED_PREF="$(printf '%s' "$MINT_JSON" | python3 -c 'import json,sys,urllib.parse; print(urllib.parse.urlparse(json.load(sys.stdin)["internal_url"]).path.rsplit("/v1/",1)[0])')"
LISTEN_ADDR="127.0.0.1:18084" METRICS_ADDR="127.0.0.1:18085" WEBHOOK_URL="http://127.0.0.1:18086/" \
  CONTROL_KEY="$CTRL_KEY" WEBHOOK_SIGNING_SECRET="$SIGN_SEC" \
  LURES_CONFIG="$WORK/lures.json" POLICIES_CONFIG="$WORK/policies.json" \
  "$DM_BIN" > "$WORK/dm2.log" 2>&1 &
D=$!
sleep 0.5
# EDGE_KEY must be rejected (401) when CONTROL_KEY is configured.
C401="$(curl -s -o /dev/null -w '%{http_code}' -X POST -H "X-Edge-Key: $EDGE_KEY" -d '{"ip":"198.51.100.7","path":"/api/v1/export"}' http://127.0.0.1:18084/internal/decide)"
[ "$C401" = "401" ] || { echo "FAIL: expected 401 with EDGE_KEY when CONTROL_KEY set, got $C401" >&2; exit 1; }
# verify-token catches seeded canary and opens BREACH_ACTIVE.
VT="$(curl -sf -X POST -H "X-Control-Key: $CTRL_KEY" -d "{\"token\":\"$SEED_TOK\",\"ip\":\"203.0.113.50\",\"path\":\"/api/v1/users\"}" http://127.0.0.1:18084/internal/verify-token)"
echo "$VT" | grep -q '"seeded":true' || { echo "FAIL: verify-token unexpected: $VT" >&2; exit 1; }
# Different clean IP requesting /api/v1/export/ (trailing slash!) must receive STEP_UP.
DC="$(curl -sf -X POST -H "X-Control-Key: $CTRL_KEY" -d '{"ip":"198.51.100.99","method":"POST","path":"/api/v1/export/"}' http://127.0.0.1:18084/internal/decide)"
echo "$DC" | grep -q '"verdict":"STEP_UP"' || { echo "FAIL: decide unexpected: $DC" >&2; exit 1; }
# Live causalStore CRUD check: 201 -> dup 409 (rev unchanged) -> GET -> DELETE 200 -> DELETE 404.
python3 - "http://127.0.0.1:18084" "$SEED_PREF" "$SEED_TOK" <<'PY'
import sys, urllib.error, urllib.request
base, pref, tok = sys.argv[1], sys.argv[2], sys.argv[3]
def req(method, path, body=None):
    data = body.encode() if body is not None else None
    r = urllib.request.Request(base + pref + path, data=data, method=method, headers={"Authorization": "Bearer " + tok})
    try:
        with urllib.request.urlopen(r, timeout=5) as resp:
            return resp.status, resp.headers, resp.read().decode()
    except urllib.error.HTTPError as e:
        return e.code, e.headers, e.read().decode()
st, h1, _ = req("POST", "/v1/records", '{"id":"e2e-1","tier":"gold"}')
assert st == 201 and h1.get("X-State-Revision") == "1", (st, h1.get("X-State-Revision"))
st, h2, _ = req("POST", "/v1/records/e2e-1", '{"tier":"silver"}')
assert st == 409 and h2.get("X-State-Revision") == "1" and h2.get("ETag") == h1.get("ETag"), (st, h2.get("X-State-Revision"))
st, _, gb = req("GET", "/v1/catalog/items")
assert st == 200 and "e2e-1" in gb and "session_state" in gb, (st, len(gb))
st, _, _ = req("DELETE", "/v1/records/e2e-1")
assert st == 200, st
st, _, _ = req("DELETE", "/v1/records/e2e-1")
assert st == 404, st
print("causal CRUD e2e: OK")
PY
# Prometheus gauges reflect live breach state.
METRICS="$(curl -sf http://127.0.0.1:18085/metrics)"
echo "$METRICS" | grep -q '^decoymesh_active_breaches 1$' || { echo "FAIL: missing active_breaches gauge" >&2; exit 1; }
# reset-breach clears BREACH_ACTIVE back to ALLOW.
curl -sf -X POST -H "X-Control-Key: $CTRL_KEY" -d '{"all":true}' http://127.0.0.1:18084/internal/reset-breach > /dev/null
DC2="$(curl -sf -X POST -H "X-Control-Key: $CTRL_KEY" -d '{"ip":"198.51.100.99","method":"POST","path":"/api/v1/export"}' http://127.0.0.1:18084/internal/decide)"
echo "$DC2" | grep -q '"verdict":"ALLOW"' || { echo "FAIL: decide after reset unexpected: $DC2" >&2; exit 1; }
sleep 0.4
grep -q '^SIG_OK=1$' "$WORK/sig.log" || { echo "FAIL: HMAC webhook signature or Event-ID verification failed" >&2; cat "$WORK/sig.log" >&2; exit 1; }
echo "v1.9.1 control-plane & HMAC e2e: OK"
kill "$D" "$A" 2>/dev/null || true
wait "$D" "$A" 2>/dev/null || true
D=""
A=""
