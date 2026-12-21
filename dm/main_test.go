package main

import (
	"bytes"
	"encoding/json"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

var k = keyring{secret: []byte("0123456789abcdef0123456789abcdef")}

func TestCanary(t *testing.T) {
	now := time.Now()
	a, b := k.mint(1, now), k.mint(3, now)
	if v, l, _ := k.check(a, now); v != valid || l != 1 {
		t.Fatal("valid key rejected")
	}
	if v, l, _ := k.check(b, now); v != valid || l != 3 || a == b {
		t.Fatal("wrong lure attribution")
	}
	if v, _, _ := k.check(a, now.AddDate(0, 0, 30)); v != valid {
		t.Fatal("day 30 must be accepted")
	}
	if v, _, _ := k.check(a, now.AddDate(0, 0, 31)); v != expired {
		t.Fatal("day 31 must be expired")
	}
	if v, _, _ := (keyring{secret: []byte("other-secret-other-secret-other-secret")}).check(a, now); v != invalid {
		t.Fatal("other secret accepted")
	}
}

func TestFlood(t *testing.T) {
	g, now := newAggregator(), time.Now()
	for i := 0; i < 5000; i++ {
		g.add(alert{Canary: "c", IP: "1.2.3.4"}, now)
	}
	g.flush(now.Add(window))
	if len(g.out) != 2 {
		t.Fatal("expected 2 alerts, got", len(g.out))
	}
	<-g.out
	if s := <-g.out; s.Count != 4999 {
		t.Fatal("wrong summary count", s.Count)
	}
	for i := 0; i < 20000; i++ {
		g.add(alert{Canary: string(rune(i + 100)), IP: "x"}, now)
	}
	if g.lru.Len() > maxEntries {
		t.Fatal("unbounded cache")
	}
}

func TestSpoofedIP(t *testing.T) {
	s := server{keys: k, edgeKey: "edge-edge-edge-edge-edge-edge-edge"}
	r := httptest.NewRequest("GET", "/.env", nil)
	r.RemoteAddr = "10.0.0.9:1234"
	r.Header.Set("X-Real-IP", "127.0.0.1")
	if s.clientIP(r) != "10.0.0.9" {
		t.Fatal("spoofed header accepted")
	}
	r.Header.Set("X-Edge-Key", s.edgeKey)
	if s.clientIP(r) != "127.0.0.1" {
		t.Fatal("legitimate proxy ignored")
	}
}

func TestSecretRotationCanaryReplayAndTTL(t *testing.T) {
	now := time.Now().UTC()
	oldKeys := keyring{secret: []byte("old-secret-0123456789abcdef01234567")}
	rotKeys := keyring{
		secret:     []byte("new-secret-fedcba9876543210fedcba98"),
		prevSecret: oldKeys.secret,
		maxAgeDays: 1, // corresponds to canary_ttl_hours: 24
	}
	if ps := rotKeys.prefixes(); len(ps) != 2 || ps[0] != rotKeys.prefix() || ps[1] != oldKeys.prefix() {
		t.Fatalf("unexpected rotated prefixes: %v", ps)
	}
	oldTok := oldKeys.mint(1, now)
	if v, l, _ := rotKeys.check(oldTok, now); v != valid || l != 1 {
		t.Fatalf("expected valid old canary after rotation, got v=%v l=%d", v, l)
	}
	if v, _, _ := rotKeys.check(oldTok, now.AddDate(0, 0, 1)); v != valid {
		t.Fatal("canary_ttl_hours=24 should remain valid on day 1")
	}
	if v, _, _ := rotKeys.check(oldTok, now.AddDate(0, 0, 2)); v != expired {
		t.Fatal("canary_ttl_hours=24 must expire after 2 days")
	}

	g := newAggregator()
	s := server{keys: rotKeys, edgeKey: "edge-cur-0123456789abcdef0123456789", alerts: g, lab: newLabyrinth(rotKeys)}
	r := httptest.NewRequest(http.MethodGet, oldKeys.prefix()+"/v1/users", nil)
	r.RemoteAddr = "10.0.0.9:1234"
	r.Header.Set("Authorization", "Bearer "+oldTok)
	w := httptest.NewRecorder()
	s.ServeHTTP(w, r)
	if w.Code != http.StatusOK || w.Body.Len() < minLabyrinthBytes {
		t.Fatalf("expected labyrinth replay on old prefix, got code=%d bytes=%d", w.Code, w.Body.Len())
	}
	if len(g.out) != 1 {
		t.Fatalf("expected immediate canary_replay alert, got %d", len(g.out))
	}
	var page synthPage
	if err := json.Unmarshal(w.Body.Bytes(), &page); err != nil || len(page.Links) == 0 {
		t.Fatalf("invalid labyrinth page: err=%v links=%d", err, len(page.Links))
	}
	for _, lnk := range page.Links {
		if !strings.HasPrefix(lnk, rotKeys.prefix()+"/") {
			t.Fatalf("expected link under active prefix %s, got %q", rotKeys.prefix(), lnk)
		}
	}
}

func TestEdgeKeyRotationAndValidation(t *testing.T) {
	curEdge := "edge-cur-0123456789abcdef0123456789"
	oldEdge := "edge-old-fedcba9876543210fedcba9876"
	s := server{keys: k, edgeKey: curEdge, prevEdgeKey: oldEdge}
	r := httptest.NewRequest("GET", "/.env", nil)
	r.RemoteAddr = "10.0.0.9:1234"
	r.Header.Set("X-Real-IP", "203.0.113.7")
	r.Header.Set("X-Edge-Key", oldEdge)
	if got := s.clientIP(r); got != "203.0.113.7" {
		t.Fatalf("expected prevEdgeKey to trust X-Real-IP, got %q", got)
	}
	r.Header.Set("X-Edge-Key", "wrong-key")
	if got := s.clientIP(r); got != "10.0.0.9" {
		t.Fatalf("expected wrong edge key to be rejected, got %q", got)
	}

	for _, name := range []string{"DECOY_SECRET_PREVIOUS", "EDGE_KEY_PREVIOUS"} {
		if err := validatePrevSecret(name, curEdge, ""); err != nil {
			t.Fatalf("%s empty must pass: %v", name, err)
		}
		if err := validatePrevSecret(name, curEdge, oldEdge); err != nil {
			t.Fatalf("%s distinct 32+ must pass: %v", name, err)
		}
		if err := validatePrevSecret(name, curEdge, "too-short"); err == nil {
			t.Fatalf("%s shorter than 32 chars must fail", name)
		}
		if err := validatePrevSecret(name, curEdge, curEdge); err == nil {
			t.Fatalf("%s identical to current must fail", name)
		}
	}
}

func TestHealthzEndpointAndIsolation(t *testing.T) {
	var logBuf bytes.Buffer
	logger := slog.New(slog.NewJSONHandler(&logBuf, nil))
	g := newAggregator()
	s := server{keys: k, edgeKey: "edge-cur-0123456789abcdef0123456789", alerts: g, hits: newHitAggregator(logger), lab: newLabyrinth(k)}

	// GET /healthz returns 200 JSON without X-Edge-Key, decoy_hit logs, or alerts.
	wGet := httptest.NewRecorder()
	s.ServeHTTP(wGet, httptest.NewRequest(http.MethodGet, "/healthz", nil))
	if wGet.Code != http.StatusOK || wGet.Header().Get("Content-Type") != "application/json" || wGet.Body.String() != "{\"status\":\"ok\"}\n" {
		t.Fatalf("unexpected GET /healthz: code=%d ct=%q body=%q", wGet.Code, wGet.Header().Get("Content-Type"), wGet.Body.String())
	}

	// HEAD /healthz returns 200 JSON with empty body.
	wHead := httptest.NewRecorder()
	s.ServeHTTP(wHead, httptest.NewRequest(http.MethodHead, "/healthz", nil))
	if wHead.Code != http.StatusOK || wHead.Header().Get("Content-Type") != "application/json" || wHead.Body.Len() != 0 {
		t.Fatalf("unexpected HEAD /healthz: code=%d ct=%q bodyLen=%d", wHead.Code, wHead.Header().Get("Content-Type"), wHead.Body.Len())
	}

	// Non-GET/HEAD falls through to 404.
	wPost := httptest.NewRecorder()
	s.ServeHTTP(wPost, httptest.NewRequest(http.MethodPost, "/healthz", nil))
	if wPost.Code != http.StatusNotFound {
		t.Fatalf("expected 404 for POST /healthz, got %d", wPost.Code)
	}
	if logBuf.Len() != 0 || len(g.out) != 0 {
		t.Fatalf("/healthz must not emit decoy_hit logs or alerts: logs=%q alerts=%d", logBuf.String(), len(g.out))
	}

	// RenderNginxConf must never route /healthz.
	for _, cfg := range []*LuresConfig{nil, DefaultLuresConfig()} {
		for _, shadow := range []bool{false, true} {
			out, err := RenderNginxConf(k.prefix(), cfg, shadow)
			if err != nil || strings.Contains(out, "/healthz") {
				t.Fatalf("RenderNginxConf unexpectedly referenced /healthz (err=%v)", err)
			}
		}
	}
}

func TestHealthzURLAndProbe(t *testing.T) {
	urlCases := [][2]string{
		{"", "http://127.0.0.1:8080/healthz"},
		{"0.0.0.0:8080", "http://127.0.0.1:8080/healthz"},
		{":8080", "http://127.0.0.1:8080/healthz"},
		{"127.0.0.1:8080", "http://127.0.0.1:8080/healthz"},
		{"[::]:8080", "http://[::1]:8080/healthz"},
		{"[::1]:9090", "http://[::1]:9090/healthz"},
	}
	for _, tc := range urlCases {
		if got := healthzURL(tc[0]); got != tc[1] {
			t.Errorf("healthzURL(%q) = %q, want %q", tc[0], got, tc[1])
		}
	}

	srv := httptest.NewServer(server{keys: k, edgeKey: "edge-cur-0123456789abcdef0123456789"})
	defer srv.Close()
	addr := strings.TrimPrefix(srv.URL, "http://")
	if err := runHealthcheck(addr); err != nil {
		t.Fatalf("runHealthcheck against healthy server failed: %v", err)
	}

	unhealthy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusServiceUnavailable)
	}))
	defer unhealthy.Close()
	if err := runHealthcheck(strings.TrimPrefix(unhealthy.URL, "http://")); err == nil {
		t.Fatal("expected error for 503 healthcheck response")
	}
}
