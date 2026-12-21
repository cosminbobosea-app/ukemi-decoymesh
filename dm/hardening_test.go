package main

import (
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func TestSafeHostAndJSONInjection(t *testing.T) {
	cases := map[string]string{
		"api.example.com:8443":     "api.example.com:8443",
		"[::1]:8080":               "[::1]:8080",
		"":                         "localhost",
		`evil.com","x":1`:          "localhost",
		"evil.com\r\nX-Injected:1": "localhost",
		strings.Repeat("a", 254):   "localhost",
	}
	for in, want := range cases {
		if got := safeHost(in); got != want {
			t.Errorf("safeHost(%q) = %q, want %q", in, got, want)
		}
	}

	cfg, err := LoadLuresConfig("../examples/lures/ai-agent-openapi.json")
	if err != nil {
		t.Fatalf("load ai-agent-openapi.json: %v", err)
	}
	srv := server{keys: k, alerts: newAggregator(), lures: compileLures(cfg)}
	w := httptest.NewRecorder()
	r := httptest.NewRequest(http.MethodGet, "/openapi.json", nil)
	r.Host = `evil.com","x":1`
	r.RemoteAddr = "127.0.0.1:5000"
	srv.ServeHTTP(w, r)
	if w.Code != http.StatusOK {
		t.Fatalf("/openapi.json status = %d", w.Code)
	}
	if !json.Valid(w.Body.Bytes()) {
		t.Fatalf("malicious Host broke JSON validity:\n%s", w.Body.String())
	}
	if strings.Contains(w.Body.String(), "evil.com") || !strings.Contains(w.Body.String(), "localhost") {
		t.Fatalf("expected sanitized localhost fallback:\n%s", w.Body.String())
	}
}

func TestCaseInsensitiveBearerReplay(t *testing.T) {
	srv := server{keys: k, alerts: newAggregator(), lab: newLabyrinth(k)}
	tok := k.mint(1, time.Now())
	for _, hdr := range []string{"bearer " + tok, "BEARER " + tok, "  BeArEr   " + tok} {
		w := httptest.NewRecorder()
		r := httptest.NewRequest(http.MethodGet, k.prefix()+"/v1/items", nil)
		r.RemoteAddr = "10.0.0.5:1234"
		r.Header.Set("Authorization", hdr)
		srv.ServeHTTP(w, r)
		if w.Body.Len() < minLabyrinthBytes {
			t.Fatalf("header %q did not trigger labyrinth replay (got %d bytes)", hdr, w.Body.Len())
		}
	}
}

func TestClientIPTraefikXFFRightmost(t *testing.T) {
	edge := "edge-secret-key-minimum-32-chars!"
	srv := server{keys: k, edgeKey: edge}

	// Valid X-Edge-Key + empty X-Real-IP uses strictly the rightmost X-Forwarded-For IP.
	r1 := httptest.NewRequest(http.MethodGet, "/.env", nil)
	r1.RemoteAddr = "172.18.0.2:4444"
	r1.Header.Set("X-Edge-Key", edge)
	r1.Header.Set("X-Real-IP", "")
	r1.Header.Set("X-Forwarded-For", "198.51.100.99, 203.0.113.42")
	if got := srv.clientIP(r1); got != "203.0.113.42" {
		t.Fatalf("trusted Traefik XFF got %q, want 203.0.113.42", got)
	}

	// Untrusted request without valid X-Edge-Key ignores X-Forwarded-For completely.
	r2 := httptest.NewRequest(http.MethodGet, "/.env", nil)
	r2.RemoteAddr = "10.9.8.7:5555"
	r2.Header.Set("X-Forwarded-For", "198.51.100.99, 203.0.113.42")
	if got := srv.clientIP(r2); got != "10.9.8.7" {
		t.Fatalf("untrusted XFF got %q, want 10.9.8.7", got)
	}

	// Valid X-Edge-Key + valid X-Real-IP keeps X-Real-IP priority over XFF.
	r3 := httptest.NewRequest(http.MethodGet, "/.env", nil)
	r3.RemoteAddr = "172.18.0.2:4444"
	r3.Header.Set("X-Edge-Key", edge)
	r3.Header.Set("X-Real-IP", "192.0.2.10")
	r3.Header.Set("X-Forwarded-For", "198.51.100.99, 203.0.113.42")
	if got := srv.clientIP(r3); got != "192.0.2.10" {
		t.Fatalf("trusted X-Real-IP got %q, want 192.0.2.10", got)
	}
}

func TestWebhookNoRedirectAndBodyDrain(t *testing.T) {
	var targetHits atomic.Int32
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		targetHits.Add(1)
		w.WriteHeader(http.StatusOK)
	}))
	defer target.Close()

	var redirHits atomic.Int32
	redir := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		redirHits.Add(1)
		w.Header().Set("Location", target.URL)
		w.WriteHeader(http.StatusFound)
		_, _ = w.Write([]byte(strings.Repeat("x", 5<<10)))
	}))
	defer redir.Close()

	m := newMetrics(compileLures(nil), "test")
	g := newAggregator()
	g.log = slog.New(slog.NewTextHandler(io.Discard, nil))
	g.metrics = m
	done := make(chan struct{})
	go func() {
		g.deliver(redir.URL)
		close(done)
	}()
	g.add(alert{Event: "canary_replay", Lure: "env", Canary: "abc123", IP: "203.0.113.5"}, time.Now())
	close(g.out)
	<-done

	if redirHits.Load() != 1 {
		t.Fatalf("expected 1 hit on redirect server, got %d", redirHits.Load())
	}
	if targetHits.Load() != 0 {
		t.Fatalf("webhook client must not follow 302 redirect (target hits=%d)", targetHits.Load())
	}
	if m.alertsSent.Load() != 0 {
		t.Fatalf("302 response must not increment alertsSent (got %d)", m.alertsSent.Load())
	}
}

func TestGracefulShutdownFlushesAlerts(t *testing.T) {
	var mu sync.Mutex
	var events []string
	hook := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var a alert
		if err := json.NewDecoder(r.Body).Decode(&a); err == nil {
			mu.Lock()
			events = append(events, a.Event)
			mu.Unlock()
		}
		w.WriteHeader(http.StatusOK)
	}))
	defer hook.Close()

	cl := compileLures(nil)
	m := newMetrics(cl, "v1.6.1-test")
	g := newAggregator()
	g.log = slog.New(slog.NewTextHandler(io.Discard, nil))
	g.metrics = m
	h := newHitAggregator(slog.New(slog.NewTextHandler(io.Discard, nil)))
	deliverDone := make(chan struct{})
	go func() {
		g.deliver(hook.URL)
		close(deliverDone)
	}()

	srv := server{keys: k, alerts: g, hits: h, lab: newLabyrinth(k), lures: cl, metrics: m}
	mainLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	metricsLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	mainSrv := &http.Server{Handler: srv}
	metricsSrv := newMetricsServer(metricsLn.Addr().String(), m)

	ctx, cancel := context.WithCancel(context.Background())
	errCh := make(chan error, 1)
	go func() {
		errCh <- serveGraceful(ctx, mainSrv, mainLn, metricsSrv, metricsLn, g, h, deliverDone)
	}()

	tok := k.mint(1, time.Now())
	client := &http.Client{Timeout: 2 * time.Second}
	for i := 0; i < 2; i++ {
		req, _ := http.NewRequest(http.MethodGet, "http://"+mainLn.Addr().String()+k.prefix()+"/v1/items", nil)
		req.Header.Set("Authorization", "bearer "+tok)
		res, err := client.Do(req)
		if err != nil {
			t.Fatalf("request %d failed: %v", i, err)
		}
		_, _ = io.Copy(io.Discard, res.Body)
		res.Body.Close()
	}
	client.CloseIdleConnections()

	cancel()
	if err := <-errCh; err != nil {
		t.Fatalf("serveGraceful returned error: %v", err)
	}

	mu.Lock()
	defer mu.Unlock()
	if len(events) != 2 || events[0] != "canary_replay" || events[1] != "canary_replay_summary" {
		t.Fatalf("expected [canary_replay canary_replay_summary] on graceful shutdown, got %v", events)
	}
}
