package main

import (
	"encoding/json"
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
