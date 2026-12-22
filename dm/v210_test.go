package main

import (
	"encoding/binary"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func TestV210MaskedTokenPrefixAndLegacyV1Compatibility(t *testing.T) {
	now := time.Now()
	prefixes := make(map[string]struct{})
	for i := 0; i < 20; i++ {
		tok := k.mint(1, now)
		if len(tok) != 32 {
			t.Fatalf("expected 32-char token, got %d (%q)", len(tok), tok)
		}
		prefixes[tok[:4]] = struct{}{}
		v, origin, id := k.check(tok, now)
		if v != valid || origin != 1 || len(id) != 14 {
			t.Fatalf("v2 token check failed: v=%v origin=%d id=%q", v, origin, id)
		}
	}
	if len(prefixes) < 10 {
		t.Fatalf("token prefixes are not pseudorandom: only %d unique 4-char prefixes in 20 mints", len(prefixes))
	}

	// Build a legacy v1 unmasked token and confirm backward compatibility.
	legacy := make([]byte, 10, 20)
	binary.BigEndian.PutUint16(legacy, day(now))
	legacy[2] = 2
	copy(legacy[3:10], []byte{1, 2, 3, 4, 5, 6, 7})
	legacyTok := b32.EncodeToString(append(legacy, k.mac("canary", legacy)[:10]...))
	if v, origin, _ := k.check(legacyTok, now); v != valid || origin != 2 {
		t.Fatalf("legacy v1 fallback failed: v=%v origin=%d", v, origin)
	}
}

func TestV210PriorityWorkerNotBlockedBySlowPublicWebhook(t *testing.T) {
	var prioReceived atomic.Bool
	releaseSlow := make(chan struct{})
	var pubHits atomic.Int32
	hook := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var buf [512]byte
		n, _ := r.Body.Read(buf[:])
		if strings.Contains(string(buf[:n]), `"severity":"critical"`) {
			prioReceived.Store(true)
			close(releaseSlow)
		} else {
			pubHits.Add(1)
			select {
			case <-releaseSlow:
			case <-time.After(2 * time.Second):
			}
		}
		w.WriteHeader(http.StatusOK)
	}))
	defer hook.Close()

	g := newAggregator()
	done := make(chan struct{})
	go func() {
		g.deliver(hook.URL)
		close(done)
	}()

	now := time.Now()
	g.emit(alert{Event: "canary_replay", Lure: "env", Canary: "pub1", IP: "1.2.3.4", Count: 1, priority: false}, now)
	time.Sleep(50 * time.Millisecond) // let public goroutine block inside hook
	g.emit(alert{Event: "canary_replay", Lure: "prod-db", Canary: "pri1", IP: "5.6.7.8", Count: 1, priority: true}, now)

	deadline := time.Now().Add(1500 * time.Millisecond)
	for time.Now().Before(deadline) && !prioReceived.Load() {
		time.Sleep(20 * time.Millisecond)
	}
	close(g.out)
	close(g.priorityOut)
	<-done
	if !prioReceived.Load() {
		t.Fatal("priority alert was head-of-line blocked by slow public webhook")
	}
	if pubHits.Load() < 1 {
		t.Fatal("expected public alert attempt")
	}
}

func TestV210ServeHTTPNormalizesPrefixMatch(t *testing.T) {
	srv := newLabServer(false)
	p := k.prefix()
	for _, path := range []string{"/./" + strings.TrimPrefix(p, "/") + "/v1/users", "/" + p + "/v1/users"} {
		r := httptest.NewRequest(http.MethodGet, path, nil)
		r.RemoteAddr = "10.0.0.42:1234"
		w := httptest.NewRecorder()
		srv.ServeHTTP(w, r)
		if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), `"access_token"`) {
			t.Fatalf("path %q got status=%d body=%s, want 200 access_token", path, w.Code, w.Body.String())
		}
	}
}
