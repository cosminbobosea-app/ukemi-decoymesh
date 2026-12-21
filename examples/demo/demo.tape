# Reproducible terminal demo for Ukemi - DecoyMesh (Charm VHS)
# Run from the repository root: vhs examples/demo/demo.tape

Output examples/demo/demo.gif

Require docker
Require curl
Require openssl
Require python3

Set Shell "bash"
Set FontSize 16
Set Width 1200
Set Height 680
Set Padding 20
Set TypingSpeed 40ms

# Ephemeral setup (hidden from final recording; no static secrets)
Hide
Type "export DECOY_SECRET=\"$(openssl rand -hex 32)\" EDGE_KEY=\"$(openssl rand -hex 32)\""
Enter
Type "docker compose --profile demo up --build -d >/dev/null 2>&1"
Enter
Sleep 4s
Type "clear"
Enter
Show

# 1. Real application traffic stays untouched (200 OK)
Type "# 1. Real application route stays untouched"
Enter
Type "curl -i -s http://127.0.0.1:8088/ | head -n 6"
Enter
Sleep 2s

# 2. Hit decoy lure and extract canary token
Type "# 2. Hit decoy /.env lure and extract HMAC canary token"
Enter
Type "ENV_BODY=\"$(curl -sf http://127.0.0.1:8088/.env)\"; printf '%s\n' \"$ENV_BODY\""
Enter
Sleep 2s
Type "TOKEN=\"$(printf '%s\n' \"$ENV_BODY\" | sed -n 's/^API_KEY=sk_live_//p')\""
Enter
Sleep 1s

# 3. Replay canary token -> deterministic labyrinth + immediate webhook alert
Type "# 3. Replay canary token -> bounded labyrinth + canary_replay alert"
Enter
Type "curl -sf -H \"Authorization: Bearer ${TOKEN}\" http://127.0.0.1:8088/.env -o /tmp/step0.json"
Enter
Sleep 1500ms
Type "python3 -c 'import json; d=json.load(open(\"/tmp/step0.json\")); print(\"bytes:\", len(open(\"/tmp/step0.json\",\"rb\").read()), \"next:\", d[\"links\"][0][:48]+\"...\")'"
Enter
Sleep 2s
Type "docker compose --profile demo logs --tail=5 webhook-sink"
Enter
Sleep 2500ms

# 4. Burst 30 parallel requests -> static Nginx 429 @devnull
Type "# 4. Burst 30 parallel hits -> static Nginx 429 @devnull"
Enter
Type "seq 1 30 | xargs -P 30 -I{} curl -s -o /dev/null -w '%{http_code}\n' http://127.0.0.1:8088/.env | sort | uniq -c"
Enter
Sleep 3s

# Clean teardown (hidden)
Hide
Type "rm -f /tmp/step0.json && docker compose --profile demo down >/dev/null 2>&1"
Enter
Sleep 2s
