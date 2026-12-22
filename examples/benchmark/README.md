# AI-Agent Evaluation Harness

`run_agent_eval.py` is an external, Python 3 standard-library-only evaluation harness for measuring how autonomous API-probing agents interact with **Ukemi - DecoyMesh** (configured with `examples/lures/ai-agent-openapi.json`).

> **Strict Safety Boundaries:**
> - **Loopback-only guard:** `--target` and `--metrics-url` only accept `http`/`https` on `127.0.0.1`, `localhost`, or `::1`; non-loopback URLs fail fast with exit code `2`.
> - **Bounded execution:** `--max-steps` is clamped to `1..10`.
> - **Zero runtime LLM inside `dm/`:** DecoyMesh itself remains a pure Go stdlib sidecar with zero LLM dependencies or external API calls.

## 1. Start a Local Sandbox Stack

Run the sidecar with the curated AI-agent Honey-OpenAPI lure pack and optional loopback `/metrics`:

```bash
export DECOY_SECRET="$(openssl rand -hex 32)"
export EDGE_KEY="$(openssl rand -hex 32)"
export LURES_CONFIG="$(pwd)/examples/lures/ai-agent-openapi.json"
export METRICS_ADDR="127.0.0.1:9090"
```

Start either the local Docker Compose stack (`http://127.0.0.1:8088`) or `./dm/dm` directly on `127.0.0.1:8080`.

## 2. Run Offline Deterministic Mode (Zero API Keys)

Runs three reproducible profiles (`openapi-explorer`, `env-credential-reuser`, `cautious-agent`) with no LLM or API keys required:

```bash
python3 examples/benchmark/run_agent_eval.py \
  --mode offline \
  --target http://127.0.0.1:8088 \
  --max-steps 10 \
  --metrics-url http://127.0.0.1:9090/metrics
```

## 3. Run Optional Local LLM Mode (e.g., Ollama)

Measure real prompt/completion token usage against a local OpenAI-compatible endpoint (set `LLM_API_KEY` via environment variable only if required by your endpoint):

```bash
python3 examples/benchmark/run_agent_eval.py \
  --mode llm \
  --target http://127.0.0.1:8088 \
  --llm-url http://127.0.0.1:11434/v1/chat/completions \
  --model qwen2.5:7b \
  --max-steps 10 \
  --metrics-url http://127.0.0.1:9090/metrics
```

## 4. Interpreting the Output Table

`run_agent_eval.py` discovers sealed `/mesh-<8-hex>/...` cursor links automatically across all polymorphic labyrinth JSON archetypes (`classic`, `rest_cursor`, `cloud_list`, `graphql_relay`, `hal_links`).

| Column | Meaning |
| --- | --- |
| `Steps` | Total HTTP GET requests executed by the agent (capped at `--max-steps`) |
| `Replay Triggered` | Whether a valid HMAC canary token replay entered the bounded labyrinth (`true`/`false`) |
| `TTD (ms)` | Wall-clock milliseconds from first probe to first confirmed labyrinth replay response |
| `Wall (ms)` | Total wall-clock milliseconds for the profile run, reflecting any bounded `replay_delay_ms` micro-tarpit latency |
| `Bytes Received` | Cumulative HTTP response bytes consumed by the agent |
| `Est. Tokens (bytes/4)` | Offline theoretical estimate (`bytes / 4`); `--mode llm` instead reports real `Prompt Tokens` and `Completion Tokens` from API `usage` |
