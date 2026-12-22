package main

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"
)

func TestV191TaintedIPCountPrunesExpired(t *testing.T) {
	now := time.Now()
	d := newDecisionEngine(&PolicyConfig{TaintedTTLMinutes: 1}, nil, nil)
	d.recordReplay("203.0.113.10", "env", false, now.Add(-2*time.Minute))
	if got := d.taintedIPCount(); got != 0 {
		t.Fatalf("taintedIPCount() = %d after expiry, want 0", got)
	}
}

func TestV191LowercaseCanaryAndDuplicateQueryParams(t *testing.T) {
	now := time.Now()
	tok := k.mint(1, now)
	if v, origin, _ := k.check(strings.ToLower(tok), now); v != valid || origin != 1 {
		t.Fatalf("lowercase canary check got v=%v origin=%d, want valid/1", v, origin)
	}
	req := httptest.NewRequest(http.MethodGet, "/mesh/v1/items?token=dummy&token="+strings.ToLower(tok), nil)
	if v, origin, _ := checkRequestTokens(req, k, "", now); v != valid || origin != 1 {
		t.Fatalf("duplicate query param bypassed canary check: v=%v origin=%d", v, origin)
	}
}

func TestV191BreadcrumbUsesConfiguredDepthCap(t *testing.T) {
	now := time.Now()
	lab := newLabyrinthWithConfig(k, 5, &LabyrinthConfig{SchemaStyle: "rest_cursor", Breadcrumbs: true})
	body := lab.respond(k.prefix(), k.prefix()+"/v1/items", "aabbccddeeff00", url.Values{}, now)
	var page struct {
		Workflow *breadcrumbState `json:"workflow"`
	}
	if err := json.Unmarshal(body, &page); err != nil {
		t.Fatalf("unmarshal failed: %v", err)
	}
	if page.Workflow == nil || page.Workflow.RemainingPartitions != 5 {
		t.Fatalf("remaining_partitions = %+v, want 5", page.Workflow)
	}
}

func TestV191EntropyAndDuplicateWebhookSig(t *testing.T) {
	if !hasLowEntropy("0123456789ab0123456789ab") {
		t.Fatal("expected repeating halves to be flagged as low entropy")
	}
	if !hasLowEntropy("01234567890123456789012345678901") {
		t.Fatal("expected < 12 unique chars to be flagged as low entropy")
	}
	sec := []byte("0123456789abcdef0123456789abcdef")
	body := []byte(`{"event":"canary_replay"}`)
	now := time.Now()
	sig := signWebhookPayload(sec, body, now)
	if !verifyWebhookSignature(sec, body, sig, now, 5*time.Minute) {
		t.Fatal("valid signature rejected")
	}
	if verifyWebhookSignature(sec, body, sig+",t=123", now, 5*time.Minute) {
		t.Fatal("duplicate t= signature accepted")
	}
}

func TestV191VerifyTokenSanitizesIPAndPopulatesPath(t *testing.T) {
	now := time.Now()
	tok := k.mint(1, now)
	g := newAggregator()
	d := newDecisionEngine(nil, nil, nil)
	srv := server{keys: k, alerts: g, decide: d}
	w := httptest.NewRecorder()
	srv.handleVerifyToken(w, verifyTokenRequest{Token: tok, IP: "not-an-ip", Path: "/api/v1/export\r\n"}, now)
	select {
	case a := <-g.out:
		if a.IP != "" || a.Path != "/api/v1/export" {
			t.Fatalf("unexpected alert ip=%q path=%q", a.IP, a.Path)
		}
	default:
		t.Fatal("expected alert on handleVerifyToken valid hit")
	}
	if d.taintedIPCount() != 0 {
		t.Fatalf("invalid IP should not taint LRU, got %d", d.taintedIPCount())
	}
}

func TestV191LogaggPathTruncated(t *testing.T) {
	h := newHitAggregator(nil)
	longPath := "/" + strings.Repeat("a", 500)
	h.record("mesh-api", longPath, "hash1", time.Now())
	if h.lru.Len() != 1 {
		t.Fatalf("expected 1 entry, got %d", h.lru.Len())
	}
	e := h.lru.Front().Value.(*hitEntry)
	if len(e.key) > len("mesh-api||hash1")+128 {
		t.Fatalf("key was not truncated: len=%d", len(e.key))
	}
}

func TestV191SummaryDoesNotConsumeCanaryPriorityCap(t *testing.T) {
	now := time.Now()
	g := newAggregator()
	for i := 0; i < maxPerCanaryPriority; i++ {
		g.emit(alert{Event: "canary_replay_summary", Lure: "prod-db", Canary: "cid-sum", IP: "198.51.100.1", Count: 2, priority: true}, now)
	}
	g.emit(alert{Event: "canary_replay", Lure: "prod-db", Canary: "cid-sum", IP: "198.51.100.2", Count: 1, priority: true}, now)
	if got := len(g.priorityOut); got != maxPerCanaryPriority+1 {
		t.Fatalf("priorityOut len = %d, want %d", got, maxPerCanaryPriority+1)
	}
}

func TestV192HideBreadcrumbsCustomCausalAndDropReasons(t *testing.T) {
	now := time.Now()
	lab := newLabyrinthWithConfig(k, 5, &LabyrinthConfig{SchemaStyle: "rest_cursor", HideBreadcrumbs: true})
	body := lab.respond(k.prefix(), k.prefix()+"/v1/items", "aabbccddeeff00", url.Values{}, now)
	if strings.Contains(string(body), `"workflow"`) {
		t.Fatalf("hide_breadcrumbs failed to suppress workflow field")
	}
	if got := pathRecordID("/mesh-01020304/v1/orders/ord-9"); got != "ord-9" {
		t.Fatalf("pathRecordID custom route got %q, want ord-9", got)
	}
	if got := causalLocation("/mesh-01020304", "/mesh-01020304/v1/orders", "ord-9"); got != "/mesh-01020304/v1/orders/ord-9" {
		t.Fatalf("causalLocation got %q", got)
	}
	m := newMetrics(defaultLures, "test")
	g := newAggregator()
	g.metrics = m
	for i := 0; i < maxPerMin+2; i++ {
		g.emit(alert{Event: "canary_replay", Lure: "env", Canary: "c1", IP: "1.2.3.4", Count: 1}, now)
	}
	if got := m.alertDropsByReason["public_budget"].Load(); got != 2 {
		t.Fatalf("public_budget drop counter = %d, want 2", got)
	}
}
