package main

import (
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestValidateMetricsAddr(t *testing.T) {
	okLoopback := []string{"127.0.0.1:9090", "[::1]:9090", "localhost:9090", "LOCALHOST:9100"}
	for _, addr := range okLoopback {
		if err := validateMetricsAddr(addr, false); err != nil {
			t.Errorf("validateMetricsAddr(%q, false) unexpected error: %v", addr, err)
		}
	}
	badLoopback := []string{":9090", "0.0.0.0:9090", "[::]:9090", "192.0.2.1:9090", "example.com:9090", "127.0.0.1", "127.0.0.1:0", "127.0.0.1:70000"}
	for _, addr := range badLoopback {
		if err := validateMetricsAddr(addr, false); err == nil {
			t.Errorf("validateMetricsAddr(%q, false) expected error, got nil", addr)
		}
	}
	for _, addr := range []string{"0.0.0.0:9090", ":9090", "192.0.2.1:9090"} {
		if err := validateMetricsAddr(addr, true); err != nil {
			t.Errorf("validateMetricsAddr(%q, true) unexpected error: %v", addr, err)
		}
	}
}

func TestMetricsBoundedCardinalityEscapingAndHTTP(t *testing.T) {
	cl := compileLures(nil)
	m := newMetrics(cl, "v1.6.0-rc\"1\\test\nline")
	initialLen := len(m.hits)

	// Concurrent increments with unknown lure names must collapse to "custom" and pass -race.
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := 0; j < 25; j++ {
				m.incHit("env")
				m.incHit("unregistered-attacker-path")
				m.incCanaryReplay("nonexistent-lure")
				m.incCanaryExpired("unknown-origin")
				m.incLabyrinthPage(1024)
				m.incLabyrinthBudgetExhausted()
				m.incAlertSent()
				m.incAlertDropped()
				m.incDecideVerdict("allow")
				m.incDecideVerdict("unknown-verdict")
				m.incVerifyTokenHit("valid")
				m.incVerifyTokenHit("unknown-result")
			}
		}()
	}
	wg.Wait()

	if len(m.hits) != initialLen || len(m.replays) != initialLen || len(m.expired) != initialLen {
		t.Fatalf("cardinality grew unexpectedly: hits=%d want=%d", len(m.hits), initialLen)
	}

	// Non-/metrics paths and non-GET methods must return 404.
	for _, tc := range []struct{ method, path string }{
		{http.MethodGet, "/"},
		{http.MethodGet, "/healthz"},
		{http.MethodPost, "/metrics"},
		{http.MethodHead, "/metrics"},
	} {
		w := httptest.NewRecorder()
		m.ServeHTTP(w, httptest.NewRequest(tc.method, tc.path, nil))
		if w.Code != http.StatusNotFound {
			t.Fatalf("%s %s = %d, want 404", tc.method, tc.path, w.Code)
		}
	}

	w := httptest.NewRecorder()
	m.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/metrics", nil))
	if w.Code != http.StatusOK {
		t.Fatalf("GET /metrics = %d, want 200", w.Code)
	}
	if ct := w.Header().Get("Content-Type"); ct != "text/plain; version=0.0.4; charset=utf-8" {
		t.Fatalf("unexpected Content-Type: %q", ct)
	}
	body := w.Body.String()
	for _, want := range []string{
		`decoymesh_hits_total{lure="env"} 200`,
		`decoymesh_hits_total{lure="custom"} 200`,
		`decoymesh_canary_replays_total{lure="custom"} 200`,
		`decoymesh_canary_expired_total{lure="custom"} 200`,
		`decoymesh_labyrinth_pages_total 200`,
		`decoymesh_labyrinth_bytes_total 204800`,
		`decoymesh_labyrinth_budget_exhausted_total 200`,
		`decoymesh_alerts_sent_total 200`,
		`decoymesh_alerts_dropped_total 200`,
		`decoymesh_decide_verdicts_total{verdict="allow"} 200`,
		`decoymesh_decide_verdicts_total{verdict="deny"} 0`,
		`decoymesh_verify_token_hits_total{result="valid"} 200`,
		`decoymesh_verify_token_hits_total{result="invalid"} 0`,
		`decoymesh_info{version="v1.6.0-rc\"1\\test\nline"} 1`,
	} {
		if !strings.Contains(body, want) {
			t.Fatalf("GET /metrics missing %q\n%s", want, body)
		}
	}
	for _, bad := range []string{"unregistered-attacker-path", "unknown-verdict", "unknown-result"} {
		if strings.Contains(body, bad) {
			t.Fatalf("unbounded label leaked into /metrics:\n%s", body)
		}
	}
}

func TestMetricsEndToEndAndZeroPII(t *testing.T) {
	cl := compileLures(nil)
	m := newMetrics(cl, "v1.6.0-test")

	delivered := make(chan struct{}, 4)
	hookSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		delivered <- struct{}{}
	}))
	defer hookSrv.Close()

	g := newAggregator()
	g.log = slog.New(slog.NewTextHandler(io.Discard, nil))
	g.metrics = m
	done := make(chan struct{})
	go func() {
		g.deliver(hookSrv.URL)
		close(done)
	}()

	lab := newLabyrinth(k)
	lab.metrics = m

	edgeKey := "edge-key-edge-key-edge-key-edge-key"
	srv := server{
		keys:    k,
		edgeKey: edgeKey,
		alerts:  g,
		lab:     lab,
		lures:   cl,
		metrics: m,
	}
	attackerIP := "198.51.100.42"

	// 1. First hit on /.env mints a canary token.
	w1 := httptest.NewRecorder()
	r1 := httptest.NewRequest(http.MethodGet, "/.env", nil)
	r1.RemoteAddr = "127.0.0.1:4321"
	r1.Header.Set("X-Edge-Key", edgeKey)
	r1.Header.Set("X-Real-IP", attackerIP)
	srv.ServeHTTP(w1, r1)
	if w1.Code != http.StatusOK {
		t.Fatalf("first /.env hit = %d", w1.Code)
	}
	var tok string
	for _, line := range strings.Split(w1.Body.String(), "\n") {
		if strings.HasPrefix(line, "SERVICE_TOKEN=") {
			tok = strings.TrimPrefix(line, "SERVICE_TOKEN=")
		}
	}
	if len(tok) != 32 {
		t.Fatalf("expected 32-char canary token, got %q", tok)
	}
	_, _, canaryID := k.check(tok, time.Now())

	// 2. Replay valid token on /mesh-prefix -> labyrinth page + webhook 200 delivery.
	w2 := httptest.NewRecorder()
	r2 := httptest.NewRequest(http.MethodGet, k.prefix()+"/v1/items", nil)
	r2.RemoteAddr = "127.0.0.1:4322"
	r2.Header.Set("X-Edge-Key", edgeKey)
	r2.Header.Set("X-Real-IP", attackerIP)
	r2.Header.Set("Authorization", "Bearer "+tok)
	srv.ServeHTTP(w2, r2)
	if w2.Body.Len() < minLabyrinthBytes {
		t.Fatalf("expected labyrinth page, got %d bytes", w2.Body.Len())
	}
	select {
	case <-delivered:
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for webhook delivery")
	}

	// 3. Expired token hit increments decoymesh_canary_expired_total.
	expTok := k.mint(2, time.Now().Add(-35*24*time.Hour))
	w3 := httptest.NewRecorder()
	r3 := httptest.NewRequest(http.MethodGet, "/.git/config", nil)
	r3.RemoteAddr = "127.0.0.1:4323"
	r3.Header.Set("Authorization", "Bearer "+expTok)
	srv.ServeHTTP(w3, r3)

	// 4. Exhaust labyrinth budget and trigger an alert drop.
	lab.budget.limit = minLabyrinthBytes - 1
	w4 := httptest.NewRecorder()
	r4 := httptest.NewRequest(http.MethodGet, k.prefix()+"/v1/more", nil)
	r4.RemoteAddr = "127.0.0.1:4324"
	r4.Header.Set("X-Edge-Key", edgeKey)
	r4.Header.Set("X-Real-IP", attackerIP)
	r4.Header.Set("Authorization", "Bearer "+tok)
	srv.ServeHTTP(w4, r4)

	g.mu.Lock()
	g.budget = 0
	g.reset = time.Now()
	g.emit(alert{Event: "canary_replay", Lure: "env", Canary: canaryID, IP: attackerIP, Count: 1}, time.Now())
	g.mu.Unlock()

	close(g.out)
	<-done

	wMet := httptest.NewRecorder()
	m.ServeHTTP(wMet, httptest.NewRequest(http.MethodGet, "/metrics", nil))
	body := wMet.Body.String()
	for _, want := range []string{
		`decoymesh_hits_total{lure="env"} 1`,
		`decoymesh_hits_total{lure="git-config"} 1`,
		`decoymesh_hits_total{lure="mesh-api"} 2`,
		`decoymesh_canary_replays_total{lure="env"} 2`,
		`decoymesh_canary_expired_total{lure="git-config"} 1`,
		`decoymesh_labyrinth_pages_total 1`,
		`decoymesh_labyrinth_budget_exhausted_total 1`,
		`decoymesh_alerts_sent_total 1`,
		`decoymesh_alerts_dropped_total 1`,
		`decoymesh_info{version="v1.6.0-test"} 1`,
	} {
		if !strings.Contains(body, want) {
			t.Fatalf("end-to-end /metrics missing %q\n%s", want, body)
		}
	}
	for _, pii := range []string{attackerIP, "/.env", "/.git/config", canaryID, tok, edgeKey, k.prefix()} {
		if strings.Contains(body, pii) {
			t.Fatalf("/metrics leaked sensitive value %q\n%s", pii, body)
		}
	}
}
