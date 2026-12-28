package main

import (
	"bytes"
	"encoding/json"
	"net/url"
	"testing"
	"time"
)

func TestPolymorphicPageNonDeterministicAndBounded(t *testing.T) {
	v := resolveLabyrinthVocab(nil)
	links := []string{"/mesh-abc/v1/a?cursor=tok1", "/mesh-abc/v1/b?cursor=tok2"}
	p1, ok1 := marshalPolymorphicPage(v, "/mesh-abc/v1/users", 1, links)
	p2, ok2 := marshalPolymorphicPage(v, "/mesh-abc/v1/users", 1, links)
	if !ok1 || !ok2 {
		t.Fatal("expected polymorphic generation to succeed")
	}
	if len(p1) < minLabyrinthBytes || len(p1) > maxLabyrinthBytes {
		t.Fatalf("p1 size %d outside [%d, %d]", len(p1), minLabyrinthBytes, maxLabyrinthBytes)
	}
	if bytes.Equal(p1, p2) {
		t.Fatal("expected two polymorphic generations to differ (non-deterministic)")
	}
	var m map[string]any
	if err := json.Unmarshal(p1, &m); err != nil {
		t.Fatalf("invalid JSON generated: %v", err)
	}
	if len(m) != 3 {
		t.Fatalf("expected 3 top-level keys, got %d", len(m))
	}
}

func TestLabyrinthPolymorphicOptInIntegration(t *testing.T) {
	now := time.Now().UTC()
	keys := keyring{secret: []byte("0123456789abcdeffedcba9876543210")}
	cfg := &LabyrinthConfig{Polymorphic: true}
	if err := cfg.Validate(); err != nil {
		t.Fatalf("config validate failed: %v", err)
	}
	lab := newLabyrinthWithConfig(keys, 5, cfg)
	b1 := lab.respond("/mesh-01234567", "/mesh-01234567/v1/users", "0123456789abcd", url.Values{}, now)
	b2 := lab.respond("/mesh-01234567", "/mesh-01234567/v1/users", "0123456789abcd", url.Values{}, now)
	if bytes.Equal(b1, devnullBody) || bytes.Equal(b2, devnullBody) {
		t.Fatal("expected polymorphic labyrinth pages, got devnull")
	}
	if bytes.Equal(b1, b2) {
		t.Fatal("expected non-deterministic bytes across identical requests when polymorphic: true")
	}
}
