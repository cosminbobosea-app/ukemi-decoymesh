# Benchmark History

Versioned performance snapshots for **Ukemi - DecoyMesh**. All measurements below were captured on `linux/amd64` (4 vCPU Intel Xeon @ 2.00GHz, Go 1.24.3, `LURES_CONFIG=examples/lures/ai-agent-openapi.json`, `POLICIES_CONFIG` + `METRICS_ADDR` enabled).

---

## `v1.8.0` vs `v2.0.0` Comparison

### 1. Runtime Footprint & Throughput

| Metric | `v1.8.0` | `v2.0.0` | Delta |
| --- | ---: | ---: | ---: |
| Static binary (`CGO_ENABLED=0`, `-trimpath -ldflags="-s -w"`, Go 1.24) | `6.4 MiB` | `6.4 MiB` (`6,725,816 B`) | ~unchanged |
| Idle RSS memory | `6.7 MiB` (`6,848 KiB`) | `6.3 MiB` (`6,492 KiB`) | `-5.2%` |
| RSS after 2,800 requests (incl. 2,000 concurrent across 20 workers) | `12.7 MiB` (`13,000 KiB`) | `12.6 MiB` (`12,904 KiB`) | `-0.7%` |
| `GET /healthz` (`p50` / `p95`) | `0.65 ms` / `0.79 ms` | `0.67 ms` / `3.65 ms` | `p50` `+0.02 ms`; cold warmup spike on `p95` |
| `GET /.env` (`p50` / `p95`) | `0.69 ms` / `0.84 ms` | `0.67 ms` / `0.87 ms` | ~unchanged |
| `POST /internal/verify-token` (`p50` / `p95`) | `0.69 ms` / `0.88 ms` | `0.72 ms` / `1.03 ms` | `+0.03 ms` / `+0.15 ms` |
| `POST /internal/decide` (`p50` / `p95`) | `0.70 ms` / `0.90 ms` | `0.75 ms` / `0.96 ms` | `+0.05 ms` / `+0.06 ms` |
| Concurrent decoy throughput (20 workers, 2,000 requests) | `1,388 req/s` (`1.44 s`) | `1,163 req/s` (`1.72 s`) | `-16.2%` (client-limited Python runner) |

### 2. Lab Comparison (`TestLabComparison` & `BenchmarkLab`)

| Test / Benchmark | `v1.8.0` | `v2.0.0` | Delta |
| --- | ---: | ---: | ---: |
| `naive` baseline (`TestLabComparison`) | `105 B` / `0.282 ms` CPU | `105 B` / `0.262 ms` CPU | `-7.1%` CPU |
| `naive` labyrinth (`TestLabComparison`, 21 steps) | `405,777 B` / `7.838 ms` CPU | `437,385 B` / `9.033 ms` CPU | `+7.8%` bytes / `+15.2%` CPU |
| `cautious` baseline (`TestLabComparison`) | `105 B` / `0.053 ms` CPU | `105 B` / `0.045 ms` CPU | `-15.1%` CPU |
| `cautious` labyrinth (`TestLabComparison`, 2 steps) | `41,703 B` / `0.730 ms` CPU | `57,398 B` / `0.975 ms` CPU | `+37.6%` bytes / `+33.6%` CPU |
| `BenchmarkLabBaselineNaive` | `131,636 ns/op` (`163 allocs/op`) | `178,002 ns/op` (`169 allocs/op`) | `+35.2%` (`normalizePolicyPath` + hardening) |
| `BenchmarkLabLabyrinthNaive` | `11,146,692 ns/op` (`38,929 allocs/op`) | `11,872,315 ns/op` (`39,212 allocs/op`) | `+6.5%` |
| `BenchmarkLabLabyrinthCautious` | `1,340,507 ns/op` (`3,974 allocs/op`) | `1,447,505 ns/op` (`3,984 allocs/op`) | `+8.0%` |

### 3. External AI-Agent Evaluation Harness (`--mode offline --max-steps 5`)

| Profile | `v1.8.0` TTD / Wall / Bytes | `v2.0.0` TTD / Wall / Bytes | Notes |
| --- | ---: | ---: | --- |
| `openapi-explorer` | `425 ms` / `1,335 ms` / `78,355 B` | `319 ms` / `1,242 ms` / `88,778 B` | Fresh `DECOY_SECRET` per run varies labyrinth seed and `[200, 400] ms` jitter |
| `env-credential-reuser` | `210 ms` / `1,117 ms` / `79,484 B` | `258 ms` / `1,267 ms` / `100,260 B` | Fresh `DECOY_SECRET` per run |
| `cautious-agent` | `275 ms` / `672 ms` / `39,258 B` | `235 ms` / `627 ms` / `35,279 B` | Fresh `DECOY_SECRET` per run |

*Note: `est_tokens` is a theoretical estimate (`bytes / 4`), not a measurement from an LLM provider.*

---

## `v2.0.0` vs `v2.1.0` Comparison

Measured on the same `linux/amd64` host (4 vCPU Intel Xeon @ 2.00GHz, Go 1.24.3, `LURES_CONFIG=examples/lures/ai-agent-openapi.json`, `POLICIES_CONFIG` + `METRICS_ADDR` enabled, with 1 warmup call per latency probe).

### 1. Runtime Footprint & Throughput

| Metric | `v2.0.0` | `v2.1.0` | Delta |
| --- | ---: | ---: | ---: |
| Static binary (`CGO_ENABLED=0`, `-trimpath -ldflags="-s -w"`, Go 1.24) | `6.4 MiB` (`6,725,816 B`) | `6.4 MiB` (`6,729,912 B`) | `+4 KiB` (`canary-v2` + worker) |
| Idle RSS memory | `6.3 MiB` (`6,492 KiB`) | `6.5 MiB` (`6,648 KiB`) | `+2.4%` |
| RSS after 2,800 requests (incl. 2,000 concurrent across 20 workers) | `12.6 MiB` (`12,904 KiB`) | `13.4 MiB` (`13,684 KiB`) | `+6.0%` |
| `GET /healthz` (`p50` / `p95`) | `0.67 ms` / `3.65 ms` | `0.65 ms` / `0.86 ms` | warmup spike gone |
| `GET /.env` (`p50` / `p95`) | `0.67 ms` / `0.87 ms` | `0.69 ms` / `0.91 ms` | ~unchanged |
| `POST /internal/verify-token` (`p50` / `p95`) | `0.72 ms` / `1.03 ms` | `0.68 ms` / `0.95 ms` | `-5.6%` / `-7.8%` |
| `POST /internal/decide` (`p50` / `p95`) | `0.75 ms` / `0.96 ms` | `0.66 ms` / `0.83 ms` | `-12.0%` / `-13.5%` |
| Concurrent decoy throughput (20 workers, 2,000 requests) | `1,163 req/s` (`1.72 s`) | `1,328 req/s` (`1.51 s`) | `+14.2%` |

### 2. Lab Comparison (`TestLabComparison` & `BenchmarkLab`)

| Test / Benchmark | `v2.0.0` | `v2.1.0` | Delta |
| --- | ---: | ---: | ---: |
| `naive` baseline (`TestLabComparison`) | `105 B` / `0.262 ms` CPU | `105 B` / `0.550 ms` CPU | jitter on 1-shot run |
| `naive` labyrinth (`TestLabComparison`, 21 steps) | `437,385 B` / `9.033 ms` CPU | `450,424 B` / `8.917 ms` CPU | `+3.0%` bytes / `-1.3%` CPU |
| `cautious` baseline (`TestLabComparison`) | `105 B` / `0.045 ms` CPU | `105 B` / `0.050 ms` CPU | ~unchanged |
| `cautious` labyrinth (`TestLabComparison`, 2 steps) | `57,398 B` / `0.975 ms` CPU | `32,819 B` / `0.573 ms` CPU | deterministic seed variance |
| `BenchmarkLabBaselineNaive-4` | `178,002 ns/op` (`169 allocs/op`) | `144,572 ns/op` (`184 allocs/op`) | `-18.8%` |
| `BenchmarkLabLabyrinthNaive-4` | `11,872,315 ns/op` (`39,212 allocs/op`) | `10,755,082 ns/op` (`39,475 allocs/op`) | `-9.4%` |
| `BenchmarkLabLabyrinthCautious-4` | `1,447,505 ns/op` (`3,984 allocs/op`) | `1,325,597 ns/op` (`3,998 allocs/op`) | `-8.4%` |

### 3. External AI-Agent Evaluation Harness (`--mode offline --max-steps 5`)

| Profile | `v2.0.0` TTD / Wall / Bytes | `v2.1.0` TTD / Wall / Bytes |
| --- | ---: | ---: |
| `openapi-explorer` | `319 ms` / `1,242 ms` / `88,778 B` | `314 ms` / `1,205 ms` / `79,625 B` |
| `env-credential-reuser` | `258 ms` / `1,267 ms` / `100,260 B` | `309 ms` / `1,250 ms` / `79,302 B` |
| `cautious-agent` | `235 ms` / `627 ms` / `35,279 B` | `276 ms` / `636 ms` / `35,947 B` |

---

## `v2.1.0` vs `v2.2.0` Comparison

Measured on the same `linux/amd64` host (4 vCPU Intel Xeon @ 2.00GHz, Go 1.24.3, `LURES_CONFIG=examples/lures/ai-agent-openapi.json`, `POLICIES_CONFIG` + `METRICS_ADDR` enabled, with 1 warmup call per latency probe).

### 1. Runtime Footprint & Throughput

| Metric | `v2.1.0` | `v2.2.0` | Delta |
| --- | ---: | ---: | ---: |
| Static binary (`CGO_ENABLED=0`, `-trimpath -ldflags="-s -w"`, Go 1.24) | `6.4 MiB` (`6,729,912 B`) | `6.5 MiB` (`6,783,160 B`) | `+52 KiB` (`-init`/`-check`/`-rotate` + `poly_gen`) |
| Idle RSS memory | `6.5 MiB` (`6,648 KiB`) | `6.9 MiB` (`7,116 KiB`) | `+7.0%` |
| RSS after 2,800 requests (incl. 2,000 concurrent across 20 workers) | `13.4 MiB` (`13,684 KiB`) | `12.7 MiB` (`13,012 KiB`) | `-4.9%` |
| `GET /healthz` (`p50` / `p95`) | `0.65 ms` / `0.86 ms` | `0.58 ms` / `0.81 ms` | `-10.8%` / `-5.8%` |
| `GET /.env` (`p50` / `p95`) | `0.69 ms` / `0.91 ms` | `0.63 ms` / `0.88 ms` | `-8.7%` / `-3.3%` |
| `POST /internal/verify-token` (`p50` / `p95`) | `0.68 ms` / `0.95 ms` | `0.68 ms` / `0.87 ms` | `0%` / `-8.4%` |
| `POST /internal/decide` (`p50` / `p95`) | `0.66 ms` / `0.83 ms` | `0.66 ms` / `0.83 ms` | unchanged |
| Concurrent decoy throughput (20 workers, 2,000 requests) | `1,328 req/s` (`1.51 s`) | `1,362 req/s` (`1.47 s`) | `+2.6%` |

### 2. Lab Comparison (`TestLabComparison` & `BenchmarkLab`)

| Test / Benchmark | `v2.1.0` | `v2.2.0` | Delta |
| --- | ---: | ---: | ---: |
| `naive` baseline (`TestLabComparison`) | `105 B` / `0.550 ms` CPU | `410 B` / `0.274 ms` CPU | realistic 18-line default `/.env` (`B8`) |
| `naive` labyrinth (`TestLabComparison`, 21 steps) | `450,424 B` / `8.917 ms` CPU | `442,709 B` / `8.481 ms` CPU | `-1.7%` bytes / `-4.9%` CPU |
| `cautious` baseline (`TestLabComparison`) | `105 B` / `0.050 ms` CPU | `410 B` / `0.052 ms` CPU | realistic 18-line default `/.env` (`B8`) |
| `cautious` labyrinth (`TestLabComparison`, 2 steps) | `32,819 B` / `0.573 ms` CPU | `37,800 B` / `0.712 ms` CPU | deterministic seed variance |
| `BenchmarkLabBaselineNaive-4` | `144,572 ns/op` (`184 allocs/op`) | `148,902 ns/op` (`184 allocs/op`) | `+3.0%` |
| `BenchmarkLabLabyrinthNaive-4` | `10,755,082 ns/op` (`39,475 allocs/op`) | `11,034,833 ns/op` (`39,238 allocs/op`) | `+2.6%` |
| `BenchmarkLabLabyrinthCautious-4` | `1,325,597 ns/op` (`3,998 allocs/op`) | `1,252,416 ns/op` (`3,999 allocs/op`) | `-5.5%` |

---

## Reproducing Locally

```bash
CGO_ENABLED=0 go build -C dm -trimpath -ldflags="-s -w" -o dm .
go test -C dm -v -run TestLabComparison -count=1 ./...
go test -C dm -bench=BenchmarkLab -benchmem -run=^$ -benchtime=1s ./...
python3 examples/benchmark/run_agent_eval.py --mode offline --target http://127.0.0.1:8088 --max-steps 5
```

Append a new section to this file on each major or minor release before updating `README.md`.
