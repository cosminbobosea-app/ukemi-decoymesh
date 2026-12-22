package main

import (
	"bytes"
	"fmt"
	"log/slog"
	"strings"
	"testing"
	"time"
)

func TestTier2ValidateLureMeta(t *testing.T) {
	if err := validateLureMeta("openapi-spec", "application/json; charset=utf-8"); err != nil {
		t.Fatalf("unexpected error for valid meta: %v", err)
	}
	if err := validateLureMeta("bad id with spaces", "text/plain"); err == nil {
		t.Fatal("expected invalid lure id rejected")
	}
	if err := validateLureMeta("ok-id", "text/plain\r\nX-Injected: 1"); err == nil {
		t.Fatal("expected CRLF in content_type rejected")
	}
	if err := validateLureMeta(strings.Repeat("a", 65), "text/plain"); err == nil {
		t.Fatal("expected >64 char lure id rejected")
	}
}

func TestTier2LowEntropySecretCheck(t *testing.T) {
	if !hasLowEntropy(strings.Repeat("a", 32)) {
		t.Fatal("expected repeated single-char secret flagged low entropy")
	}
	if hasLowEntropy("0123456789abcdeffedcba9876543210") {
		t.Fatal("expected diverse 16-char-alphabet secret accepted")
	}
}

func TestTier2HitAggregatorPerLureSuppressed(t *testing.T) {
	var buf bytes.Buffer
	h := newHitAggregator(slog.New(slog.NewJSONHandler(&buf, nil)))
	now := time.Now().UTC()
	h.record("env", "/.env", "ip0", now)
	h.budget = 0
	h.record("env", "/.env", "ip1", now)
	h.record("openapi-spec", "/openapi.json", "ip2", now)
	h.flush(now.Add(hitWindow + time.Second))
	out := buf.String()
	if !strings.Contains(out, `"lure":"env","suppressed":1`) || !strings.Contains(out, `"lure":"openapi-spec","suppressed":1`) {
		t.Fatalf("expected per-lure suppressed counts, got:\n%s", out)
	}
}

func TestTier2PruneExpiredTaintedBeforeEviction(t *testing.T) {
	now := time.Now().UTC()
	d := newDecisionEngine(nil, nil, nil)
	// Fill LRU with expired entries.
	for i := 0; i < maxTaintedIPs; i++ {
		d.recordReplay(fmt.Sprintf("198.51.100.%d", i%250), fmt.Sprintf("s%d", i), false, now.Add(-time.Hour))
	}
	// Make room deterministically via expired-entry pruning.
	d.tainted["expired-1"] = d.taintedLRU.PushBack(&taintedEntry{ip: "expired-1", expires: now.Add(-time.Minute)})
	pruneExpiredTaintedLocked(d, now)
	if _, ok := d.tainted["expired-1"]; ok {
		t.Fatal("expected expired entry pruned from taintedLRU")
	}
}
