package main

import (
	"net/http/httptest"
	"testing"
	"time"
)

var k = keyring{[]byte("0123456789abcdef0123456789abcdef")}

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
	if v, _, _ := (keyring{[]byte("other-secret-other-secret-other-secret")}).check(a, now); v != invalid {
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
