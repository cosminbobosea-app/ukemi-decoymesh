package main

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestReplayDelayConfigValidation(t *testing.T) {
	var nilCfg *LuresConfig
	if nilCfg.EffectiveReplayDelayMS() != 0 {
		t.Fatalf("nil config EffectiveReplayDelayMS = %d, want 0", nilCfg.EffectiveReplayDelayMS())
	}
	if newReplayTarpit(0, nil) != nil || newReplayTarpit(-10, nil) != nil {
		t.Fatal("disabled or negative replay_delay_ms must return nil tarpit")
	}
	for _, okMS := range []int{0, 1, 400, maxReplayDelayMS} {
		lc := &LabyrinthConfig{ReplayDelayMS: okMS}
		if err := lc.Validate(); err != nil {
			t.Errorf("replay_delay_ms=%d expected valid, got: %v", okMS, err)
		}
		cfg := &LuresConfig{Version: 1, Labyrinth: lc}
		if got := cfg.EffectiveReplayDelayMS(); got != okMS {
			t.Errorf("EffectiveReplayDelayMS(%d) = %d", okMS, got)
		}
	}
	for _, badMS := range []int{-1, maxReplayDelayMS + 1, 10000} {
		lc := &LabyrinthConfig{ReplayDelayMS: badMS}
		if err := lc.Validate(); err == nil {
			t.Errorf("replay_delay_ms=%d expected validation error, got nil", badMS)
		}
	}
	if clamped := newReplayTarpit(9999, nil); clamped.maxDelay != maxReplayDelayMS*time.Millisecond {
		t.Fatalf("expected clamp to %dms, got %v", maxReplayDelayMS, clamped.maxDelay)
	}
}

func TestDeterministicDelayBounds(t *testing.T) {
	maxD := 200 * time.Millisecond
	half := maxD / 2
	for i := 0; i < 32; i++ {
		path := fmt.Sprintf("/mesh-01234567/v1/node/%d", i)
		d1 := deterministicDelay(maxD, "aabbccddeeff00", path)
		d2 := deterministicDelay(maxD, "aabbccddeeff00", path)
		if d1 != d2 {
			t.Fatalf("deterministicDelay not deterministic: %v vs %v", d1, d2)
		}
		if d1 < half || d1 > maxD {
			t.Fatalf("delay %v outside [%v, %v]", d1, half, maxD)
		}
	}
}

func TestTarpitOnlyTriggersOnVerifiedReplay(t *testing.T) {
	cl := compileLures(nil)
	m := newMetrics(cl, "v1.7.0-test")
	tp := newReplayTarpit(120, m)
	lab := newLabyrinth(k)
	lab.metrics = m
	srv := server{
		keys:    k,
		edgeKey: "edge-key-edge-key-edge-key-edge-key",
		alerts:  newAggregator(),
		lab:     lab,
		lures:   cl,
		metrics: m,
		tarpit:  tp,
	}

	// Non-replay requests (/healthz, first hit /.env, forged token, expired token) must NEVER delay.
	expTok := k.mint(1, time.Now().Add(-35*24*time.Hour))
	fastReqs := []struct {
		name, path, auth string
	}{
		{"healthz", "/healthz", ""},
		{"first_hit_env", "/.env", ""},
		{"forged_token", k.prefix() + "/v1/items", "Bearer AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"},
		{"expired_token", k.prefix() + "/v1/items", "Bearer " + expTok},
	}
	for _, tc := range fastReqs {
		start := time.Now()
		w := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodGet, tc.path, nil)
		req.RemoteAddr = "127.0.0.1:4444"
		if tc.auth != "" {
			req.Header.Set("Authorization", tc.auth)
		}
		srv.ServeHTTP(w, req)
		if elapsed := time.Since(start); elapsed >= 45*time.Millisecond {
			t.Fatalf("%s unexpectedly delayed (%v)", tc.name, elapsed)
		}
	}
	if got := m.tarpitDelayed.Load(); got != 0 {
		t.Fatalf("non-replay requests incremented tarpitDelayed to %d", got)
	}

	// Verified HMAC canary_replay MUST trigger tarpit delay and still serve labyrinth page.
	validTok := k.mint(1, time.Now())
	start := time.Now()
	w := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, k.prefix()+"/v1/items", nil)
	req.RemoteAddr = "127.0.0.1:4445"
	req.Header.Set("Authorization", "Bearer "+validTok)
	srv.ServeHTTP(w, req)
	elapsed := time.Since(start)
	if elapsed < 50*time.Millisecond {
		t.Fatalf("verified replay completed too fast (%v), expected >= 50ms", elapsed)
	}
	if w.Body.Len() < minLabyrinthBytes {
		t.Fatalf("expected labyrinth body after tarpit, got %d bytes", w.Body.Len())
	}
	if got := m.tarpitDelayed.Load(); got != 1 {
		t.Fatalf("tarpitDelayed = %d, want 1", got)
	}
}

func TestTarpitContextCancelInstantRelease(t *testing.T) {
	tp := newReplayTarpit(2000, nil)
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Millisecond)
	defer cancel()

	start := time.Now()
	delayed := tp.wait(ctx, "cid123", "/mesh/v1/cancel")
	elapsed := time.Since(start)
	if delayed {
		t.Fatal("expected wait to return false on context cancellation")
	}
	if elapsed > 200*time.Millisecond {
		t.Fatalf("canceled wait took too long: %v", elapsed)
	}
	if len(tp.slots) != 0 {
		t.Fatalf("slot leaked after cancel: len=%d", len(tp.slots))
	}
}

func TestTarpitConcurrencyCap32BypassNoQueueAndMetrics(t *testing.T) {
	cl := compileLures(nil)
	m := newMetrics(cl, "v1.7.0-test")
	tpHold := newReplayTarpit(2000, m)

	holdCtx, cancelHold := context.WithCancel(context.Background())
	defer cancelHold()

	var holdWG sync.WaitGroup
	for i := 0; i < maxTarpitConcurrency; i++ {
		holdWG.Add(1)
		go func(idx int) {
			defer holdWG.Done()
			tpHold.wait(holdCtx, "cid-hold", fmt.Sprintf("/mesh/v1/h/%d", idx))
		}(i)
	}
	deadline := time.Now().Add(time.Second)
	for len(tpHold.slots) < maxTarpitConcurrency && time.Now().Before(deadline) {
		time.Sleep(2 * time.Millisecond)
	}
	if len(tpHold.slots) != maxTarpitConcurrency {
		t.Fatalf("failed to fill %d tarpit slots, got %d", maxTarpitConcurrency, len(tpHold.slots))
	}

	// 8 overflow replays must bypass immediately without queuing.
	const overflow = 8
	start := time.Now()
	var overWG sync.WaitGroup
	for i := 0; i < overflow; i++ {
		overWG.Add(1)
		go func(idx int) {
			defer overWG.Done()
			if tpHold.wait(context.Background(), "cid-over", fmt.Sprintf("/mesh/v1/o/%d", idx)) {
				t.Errorf("overflow call %d unexpectedly acquired slot", idx)
			}
		}(i)
	}
	overWG.Wait()
	if elapsed := time.Since(start); elapsed > 100*time.Millisecond {
		t.Fatalf("overflow calls queued instead of bypassing immediately (%v)", elapsed)
	}

	cancelHold()
	holdWG.Wait()
	if len(tpHold.slots) != 0 {
		t.Fatalf("slots not empty after hold release: %d", len(tpHold.slots))
	}

	// Complete one short delayed replay so both counters are > 0 in /metrics.
	tpFast := newReplayTarpit(20, m)
	if !tpFast.wait(context.Background(), "cid-fast", "/mesh/v1/ok") {
		t.Fatal("expected short tarpit wait to complete")
	}

	w := httptest.NewRecorder()
	m.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/metrics", nil))
	body := w.Body.String()
	for _, want := range []string{
		"decoymesh_tarpit_delayed_total 1",
		"decoymesh_tarpit_bypassed_total 8",
	} {
		if !strings.Contains(body, want) {
			t.Fatalf("/metrics missing %q\n%s", want, body)
		}
	}
}

func TestTarpitCanceledClientSkipsLabyrinth(t *testing.T) {
	cl := compileLures(nil)
	m := newMetrics(cl, "v1.7.1-test")
	lab := newLabyrinth(k)
	lab.metrics = m
	srv := server{
		keys: k, edgeKey: "edge-key-edge-key-edge-key-edge-key",
		alerts: newAggregator(), lab: lab, lures: cl, metrics: m,
		tarpit: newReplayTarpit(2000, m),
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Millisecond)
	defer cancel()

	w := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, k.prefix()+"/v1/items", nil).WithContext(ctx)
	req.RemoteAddr = "127.0.0.1:4455"
	req.Header.Set("Authorization", "Bearer "+k.mint(1, time.Now()))
	srv.ServeHTTP(w, req)

	if w.Body.Len() != 0 {
		t.Fatalf("canceled replay must not write labyrinth body, got %d bytes", w.Body.Len())
	}
	if m.labPages.Load() != 0 || lab.budget.used != 0 {
		t.Fatalf("canceled replay wasted labyrinth resources: pages=%d budget=%d", m.labPages.Load(), lab.budget.used)
	}
}
