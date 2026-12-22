package main

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestTier1ControlKeySeparation(t *testing.T) {
	edge := strings.Repeat("e", 32)
	ctrl := strings.Repeat("c", 32)

	t.Setenv("CONTROL_KEY", "short")
	if _, err := loadControlKey(edge); err == nil {
		t.Fatal("expected short CONTROL_KEY rejected")
	}
	t.Setenv("CONTROL_KEY", edge)
	if _, err := loadControlKey(edge); err == nil {
		t.Fatal("expected CONTROL_KEY equal to EDGE_KEY rejected")
	}
	t.Setenv("CONTROL_KEY", ctrl)
	got, err := loadControlKey(edge)
	if err != nil || got != ctrl {
		t.Fatalf("unexpected loadControlKey result: %q, %v", got, err)
	}

	srv := server{edgeKey: edge, controlKey: ctrl, decide: newDecisionEngine(nil, nil, nil)}
	// EDGE_KEY must NOT authorize /internal/* when CONTROL_KEY is configured.
	rEdge := httptest.NewRequest(http.MethodPost, "/internal/decide", strings.NewReader(`{"ip":"203.0.113.5","path":"/x"}`))
	rEdge.Header.Set("X-Edge-Key", edge)
	wEdge := httptest.NewRecorder()
	srv.handleInternal(wEdge, rEdge)
	if wEdge.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 when EDGE_KEY used with CONTROL_KEY set, got %d", wEdge.Code)
	}
	// X-Control-Key must succeed.
	rCtrl := httptest.NewRequest(http.MethodPost, "/internal/decide", strings.NewReader(`{"ip":"203.0.113.5","path":"/x"}`))
	rCtrl.Header.Set("X-Control-Key", ctrl)
	wCtrl := httptest.NewRecorder()
	srv.handleInternal(wCtrl, rCtrl)
	if wCtrl.Code != http.StatusOK {
		t.Fatalf("expected 200 with valid X-Control-Key, got %d", wCtrl.Code)
	}
}

func TestTier1PerCanaryPriorityCap(t *testing.T) {
	now := time.Now().UTC()
	g := newAggregator()
	for i := 0; i < 15; i++ {
		g.add(alert{Event: "canary_replay", Lure: "prod-db-canary", Canary: "same-id", IP: fmt.Sprintf("203.0.113.%d", i+1), priority: true}, now)
	}
	g.add(alert{Event: "canary_replay", Lure: "ci-secret", Canary: "other-id", IP: "198.51.100.1", priority: true}, now)

	sameCount, otherSeen := 0, false
	for {
		select {
		case a := <-g.priorityOut:
			if a.Canary == "same-id" {
				sameCount++
			} else if a.Canary == "other-id" {
				otherSeen = true
			}
		default:
			if sameCount != maxPerCanaryPriority {
				t.Fatalf("expected %d priority alerts for same canary_id, got %d", maxPerCanaryPriority, sameCount)
			}
			if !otherSeen {
				t.Fatal("expected distinct canary_id alert to still be delivered")
			}
			return
		}
	}
}

func TestTier1RuntimePrometheusGauges(t *testing.T) {
	now := time.Now().UTC()
	d := newDecisionEngine(nil, nil, nil)
	d.recordReplay("203.0.113.10", "prod-db-canary", true, now)
	keys := keyring{secret: []byte(strings.Repeat("k", 32))}
	l := newLabyrinthWithConfig(keys, 20, &LabyrinthConfig{StatefulCausality: true})
	l.causal.bumpRev("cid-1", now)

	m := newMetrics(compileLures(nil), "v1.9.0-test")
	wireRuntimeGauges(m, d, l)

	rec := httptest.NewRecorder()
	m.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/metrics", nil))
	body := rec.Body.String()
	for _, want := range []string{
		"decoymesh_active_breaches 1",
		"decoymesh_tainted_ips 1",
		"decoymesh_causal_sessions 1",
		"decoymesh_alerts_failed_total 0",
	} {
		if !strings.Contains(body, want) {
			t.Fatalf("missing metric %q in:\n%s", want, body)
		}
	}
}
