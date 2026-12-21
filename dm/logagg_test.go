package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"log/slog"
	"strings"
	"testing"
	"time"
)

func parseJSONLogs(t *testing.T, buf *bytes.Buffer) []map[string]any {
	t.Helper()
	var out []map[string]any
	for _, line := range strings.Split(strings.TrimSpace(buf.String()), "\n") {
		if line == "" {
			continue
		}
		var rec map[string]any
		if err := json.Unmarshal([]byte(line), &rec); err != nil {
			t.Fatalf("invalid json log line %q: %v", line, err)
		}
		out = append(out, rec)
	}
	return out
}

func TestHitAggregatorDedup(t *testing.T) {
	var buf bytes.Buffer
	h := newHitAggregator(slog.New(slog.NewJSONHandler(&buf, nil)))
	now := time.Now()
	for i := 0; i < 1000; i++ {
		h.record("env", "/.env", "a1b2c3d4e5f60708", now)
	}
	logs := parseJSONLogs(t, &buf)
	if len(logs) != 1 {
		t.Fatalf("expected 1 immediate decoy_hit log, got %d", len(logs))
	}
	if logs[0]["msg"] != "decoy_hit" || logs[0]["lure"] != "env" || logs[0]["ip_hash"] != "a1b2c3d4e5f60708" {
		t.Fatalf("unexpected immediate log: %v", logs[0])
	}
	h.flush(now.Add(hitWindow))
	logs = parseJSONLogs(t, &buf)
	if len(logs) != 2 {
		t.Fatalf("expected 2 total decoy_hit logs after flush, got %d", len(logs))
	}
	if logs[1]["count"] != float64(999) {
		t.Fatalf("expected summary count 999, got %v", logs[1]["count"])
	}
}

func TestHitAggregatorFloodCap(t *testing.T) {
	var buf bytes.Buffer
	h := newHitAggregator(slog.New(slog.NewJSONHandler(&buf, nil)))
	now := time.Now()
	for i := 0; i < 20000; i++ {
		h.record("mesh-api", fmt.Sprintf("/mesh-00000000/p-%d", i), "hash01", now)
	}
	if h.lru.Len() > maxHitEntries {
		t.Fatalf("hit cache exceeded bound: %d > %d", h.lru.Len(), maxHitEntries)
	}
	logs := parseJSONLogs(t, &buf)
	if len(logs) != maxHitLogsPerMin {
		t.Fatalf("expected %d immediate logs under flood, got %d", maxHitLogsPerMin, len(logs))
	}
	h.flush(now.Add(hitWindow))
	logs = parseJSONLogs(t, &buf)
	if len(logs) != maxHitLogsPerMin+1 {
		t.Fatalf("expected %d logs after flush, got %d", maxHitLogsPerMin+1, len(logs))
	}
	wantSuppressed := float64(20000 - maxHitLogsPerMin)
	if logs[len(logs)-1]["suppressed"] != wantSuppressed {
		t.Fatalf("expected suppressed=%v, got %v", wantSuppressed, logs[len(logs)-1]["suppressed"])
	}
}

func TestAlertDroppedRateLimit(t *testing.T) {
	var buf bytes.Buffer
	g := newAggregator()
	g.log = slog.New(slog.NewJSONHandler(&buf, nil))
	now := time.Now()
	for i := 0; i < 20000; i++ {
		g.add(alert{Canary: fmt.Sprintf("c%d", i), IP: "10.0.0.1"}, now)
	}
	logs := parseJSONLogs(t, &buf)
	if len(logs) != 1 {
		t.Fatalf("expected 1 immediate alert_dropped log during flood, got %d", len(logs))
	}
	if logs[0]["msg"] != "alert_dropped" {
		t.Fatalf("unexpected log event: %v", logs[0]["msg"])
	}
	if strings.Contains(buf.String(), "10.0.0.1") {
		t.Fatal("raw IP leaked into alert_dropped log")
	}
	g.flush(now.Add(window))
	logs = parseJSONLogs(t, &buf)
	if len(logs) != 2 {
		t.Fatalf("expected 2 alert_dropped logs after flush, got %d", len(logs))
	}
	wantDropped := float64(20000 - maxPerMin - 1)
	if logs[1]["dropped_alerts"] != wantDropped {
		t.Fatalf("expected dropped_alerts=%v, got %v", wantDropped, logs[1]["dropped_alerts"])
	}
}
