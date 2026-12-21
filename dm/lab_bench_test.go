package main

import (
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"runtime"
	"strings"
	"testing"
	"time"
)

type labStats struct {
	steps        int
	labPages     int
	serverBytes  int
	maxRespBytes int
	serverCPU    time.Duration
	allocBytes   uint64
	allocs       uint64
}

func newLabServer(withLabyrinth bool) server {
	discard := slog.New(slog.NewJSONHandler(io.Discard, nil))
	g := newAggregator()
	g.log = discard
	var l *labyrinth
	if withLabyrinth {
		l = newLabyrinth(k)
	}
	return server{
		keys:    k,
		edgeKey: "edge-edge-edge-edge-edge-edge-edge",
		alerts:  g,
		hits:    newHitAggregator(discard),
		lab:     l,
	}
}

func doLabReq(s server, target, token string) (*httptest.ResponseRecorder, time.Duration) {
	r := httptest.NewRequest(http.MethodGet, target, nil)
	r.RemoteAddr = "10.0.0.42:54321"
	if token != "" {
		r.Header.Set("Authorization", "Bearer "+token)
	}
	w := httptest.NewRecorder()
	start := time.Now()
	s.ServeHTTP(w, r)
	return w, time.Since(start)
}

func parseEnvLure(body string) (string, string) {
	var api, tok string
	for _, line := range strings.Split(body, "\n") {
		if v, ok := strings.CutPrefix(line, "INTERNAL_API="); ok {
			api = strings.TrimSpace(v)
		}
		if v, ok := strings.CutPrefix(line, "SERVICE_TOKEN="); ok {
			tok = strings.TrimSpace(v)
		}
	}
	return api, tok
}

func runLabSession(s server, cautious bool) (labStats, error) {
	var st labStats
	var m0, m1 runtime.MemStats
	runtime.ReadMemStats(&m0)

	envRes, d0 := doLabReq(s, "/.env", "")
	st.serverBytes += envRes.Body.Len()
	st.serverCPU += d0
	api, tok := parseEnvLure(envRes.Body.String())
	if api == "" || len(tok) != 32 {
		return st, fmt.Errorf("invalid /.env lure response")
	}

	next := api + "/users"
	largePages := 0
	for step := 0; step < 30; step++ {
		res, d := doLabReq(s, next, tok)
		st.serverCPU += d
		st.steps++
		n := res.Body.Len()
		st.serverBytes += n
		if n > st.maxRespBytes {
			st.maxRespBytes = n
		}
		var page struct {
			Status string   `json:"status"`
			Links  []string `json:"links"`
		}
		if err := json.Unmarshal(res.Body.Bytes(), &page); err != nil {
			return st, fmt.Errorf("step %d invalid json: %w", step, err)
		}
		if len(page.Links) == 0 {
			break
		}
		if n >= minLabyrinthBytes {
			st.labPages++
			largePages++
		}
		if cautious && largePages >= 2 {
			// Cautious agent detects repeated large paginated responses and abandons early.
			break
		}
		next = page.Links[0]
	}

	runtime.ReadMemStats(&m1)
	st.allocBytes = m1.TotalAlloc - m0.TotalAlloc
	st.allocs = m1.Mallocs - m0.Mallocs
	return st, nil
}

func TestLabComparison(t *testing.T) {
	prev := slog.Default()
	slog.SetDefault(slog.New(slog.NewJSONHandler(io.Discard, nil)))
	defer slog.SetDefault(prev)

	scenarios := []struct {
		mode     string
		agent    string
		withLab  bool
		cautious bool
	}{
		{"baseline (devnull)", "naive", false, false},
		{"labyrinth (step 5)", "naive", true, false},
		{"baseline (devnull)", "cautious", false, true},
		{"labyrinth (step 5)", "cautious", true, true},
	}

	var rows []string
	rows = append(rows, "| Mode | Agent | Steps | Server Bytes | Est. Tokens (bytes/4) | Server CPU (ms) | Alloc (KiB / count) | Est. Tokens / Byte | Est. Tokens / CPU ms |")
	rows = append(rows, "| --- | --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |")

	results := make([]labStats, len(scenarios))
	for i, sc := range scenarios {
		srv := newLabServer(sc.withLab)
		st, err := runLabSession(srv, sc.cautious)
		if err != nil {
			t.Fatalf("%s / %s failed: %v", sc.mode, sc.agent, err)
		}
		if len(srv.alerts.out) != 1 {
			t.Fatalf("%s / %s expected 1 immediate replay alert, got %d", sc.mode, sc.agent, len(srv.alerts.out))
		}
		if st.maxRespBytes > maxLabyrinthBytes {
			t.Fatalf("%s / %s exceeded 32 KiB cap: %d", sc.mode, sc.agent, st.maxRespBytes)
		}
		results[i] = st

		estTok := st.serverBytes / 4
		cpuMs := float64(st.serverCPU.Microseconds()) / 1000.0
		tokPerByte := float64(estTok) / float64(st.serverBytes)
		tokPerCPU := 0.0
		if cpuMs > 0 {
			tokPerCPU = float64(estTok) / cpuMs
		}
		rows = append(rows, fmt.Sprintf(
			"| %s | %s | %d | %d | %d | %.3f | %.1f / %d | %.4f | %.0f |",
			sc.mode, sc.agent, st.steps, st.serverBytes, estTok, cpuMs,
			float64(st.allocBytes)/1024.0, st.allocs, tokPerByte, tokPerCPU,
		))
	}

	// Assert comparative invariants across baseline vs labyrinth and naive vs cautious.
	if results[0].steps != 1 || results[1].labPages != maxLabyrinthDepth || results[1].steps != maxLabyrinthDepth+1 {
		t.Fatalf("unexpected naive step progression: baseline=%+v labyrinth=%+v", results[0], results[1])
	}
	if results[1].serverBytes <= results[0].serverBytes*100 {
		t.Fatalf("expected significant byte amplification for naive agent: baseline=%d labyrinth=%d", results[0].serverBytes, results[1].serverBytes)
	}
	if results[2].steps != 1 || results[3].steps != 2 {
		t.Fatalf("unexpected cautious abandonment steps: baseline=%d labyrinth=%d", results[2].steps, results[3].steps)
	}

	table := strings.Join(rows, "\n") +
		"\n\n*Note: `est_tokens` is a theoretical estimate (`server_bytes / 4`), not a measurement from an LLM provider. Real agents may truncate, filter, or abandon earlier.*"
	t.Logf("\n%s", table)
}

func runLabBench(b *testing.B, withLab, cautious bool) {
	prev := slog.Default()
	slog.SetDefault(slog.New(slog.NewJSONHandler(io.Discard, nil)))
	defer slog.SetDefault(prev)

	var totalBytes, totalSteps int64
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		srv := newLabServer(withLab)
		st, err := runLabSession(srv, cautious)
		if err != nil {
			b.Fatal(err)
		}
		totalBytes += int64(st.serverBytes)
		totalSteps += int64(st.steps)
	}
	b.StopTimer()
	n := float64(b.N)
	b.ReportMetric(float64(totalBytes)/n, "server_bytes/op")
	b.ReportMetric(float64(totalBytes/4)/n, "est_tokens/op")
	b.ReportMetric(float64(totalSteps)/n, "steps/op")
}

func BenchmarkLabBaselineNaive(b *testing.B)     { runLabBench(b, false, false) }
func BenchmarkLabLabyrinthNaive(b *testing.B)    { runLabBench(b, true, false) }
func BenchmarkLabLabyrinthCautious(b *testing.B) { runLabBench(b, true, true) }
