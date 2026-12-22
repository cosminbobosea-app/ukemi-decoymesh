package main

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func TestWave1PriorityQueueNotStarvedByFullPublicQueue(t *testing.T) {
	var prioSeen atomic.Bool
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	g := newAggregator()
	g.budget = 0
	// Fill public queue completely to simulate a slow webhook + flood.
	for i := 0; i < cap(g.out); i++ {
		g.out <- alert{Event: "canary_replay", Lure: "env", Canary: "pub", IP: "198.51.100.1", Count: 1}
	}
	now := time.Now()
	g.add(alert{Event: "canary_replay", Lure: "prod-db-canary", Canary: "prio1", IP: "203.0.113.9", priority: true}, now)
	select {
	case got := <-g.priorityOut:
		if got.Lure == "prod-db-canary" && got.Severity == "critical" {
			prioSeen.Store(true)
		}
	default:
	}
	if !prioSeen.Load() {
		t.Fatal("expected priority alert in dedicated priorityOut queue even when public queue is full")
	}
}

func TestWave1WebhookRetryAndFailedMetric(t *testing.T) {
	var calls atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		w.WriteHeader(http.StatusInternalServerError)
	}))
	defer srv.Close()

	m := newMetrics(compileLures(nil), "test")
	g := newAggregator()
	g.metrics = m
	g.deliverOne(srv.Client(), srv.URL, alert{Event: "canary_replay", Lure: "env", Canary: "c1", IP: "203.0.113.1", Count: 1})
	if calls.Load() != 3 {
		t.Fatalf("expected 3 delivery attempts (1 + 2 retries), got %d", calls.Load())
	}
	if got := m.alertsFailed.Load(); got != 1 {
		t.Fatalf("expected alertsFailed=1, got %d", got)
	}
}

func TestWave1ValidateWebhookURL(t *testing.T) {
	for _, ok := range []string{"", "http://127.0.0.1:8080/hook", "https://siem.example.com/alerts"} {
		if err := validateWebhookURL(ok); err != nil {
			t.Fatalf("expected %q valid, got %v", ok, err)
		}
	}
	for _, bad := range []string{"ftp://example.com/hook", "file:///etc/passwd", "not-a-url", "https://"} {
		if err := validateWebhookURL(bad); err == nil {
			t.Fatalf("expected %q rejected", bad)
		}
	}
}

func TestWave1MatchRouteNormalizationAndPrefix(t *testing.T) {
	pol := &PolicyConfig{
		Routes: []RoutePolicy{
			{Path: "/api/v1/export", BoundSources: []string{"prod-db-canary"}},
			{Path: "/api/v1/admin/*", BoundSources: []string{"prod-db-canary"}},
		},
	}
	if pol.matchRoute("/api/v1/export/") == nil {
		t.Fatal("expected trailing slash path to match /api/v1/export")
	}
	if pol.matchRoute("/api/v1/export?format=csv") == nil {
		t.Fatal("expected query-suffixed path to match /api/v1/export")
	}
	if pol.matchRoute("/api/v1/admin/users/42") == nil {
		t.Fatal("expected prefix rule /api/v1/admin/* to match nested path")
	}
	if pol.matchRoute("/api/v1/public") != nil {
		t.Fatal("unexpected match for unrelated route")
	}
}

func TestWave1MultiHeaderCanaryReplayDetection(t *testing.T) {
	keys := keyring{secret: []byte(strings.Repeat("k", 32))}
	tok := keys.mint(1, time.Now())
	req := httptest.NewRequest(http.MethodGet, keys.prefix()+"/v1/users", nil)
	req.Header.Set("Authorization", "Bearer dummy-non-canary")
	req.Header.Set("X-API-Key", tok)
	cands := extractRequestTokens(req)
	if len(cands) != 2 || cands[1] != tok {
		t.Fatalf("expected both dummy and canary candidates, got %v", cands)
	}
}

func TestWave1NginxSplitsZonesWithRoutePrefix(t *testing.T) {
	cfg := DefaultLuresConfig()
	cfg.RoutePrefix = "gw-api"
	out, err := RenderNginxConf("/mesh-01020304", cfg, false)
	if err != nil {
		t.Fatalf("RenderNginxConf: %v", err)
	}
	if !strings.Contains(out, "zone=decoy_replay:4m") {
		t.Fatalf("expected zone=decoy_replay with custom route_prefix:\n%s", out)
	}
}
