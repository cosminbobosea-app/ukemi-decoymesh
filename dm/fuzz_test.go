package main

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"
	"time"
)

func FuzzCanaryCheck(f *testing.F) {
	now := time.Unix(1700000000, 0).UTC()
	keys := keyring{secret: []byte("0123456789abcdeffedcba9876543210"), prevSecret: []byte("fedcba98765432100123456789abcdef")}
	validTok := keys.mint(1, now)
	f.Add(validTok)
	f.Add(strings.ToLower(validTok))
	f.Add("")
	f.Add("INVALID!!!")
	f.Add(strings.Repeat("A", 200))
	f.Fuzz(func(t *testing.T, tok string) {
		v, _, id := keys.check(tok, now)
		if v == valid && id == "" {
			t.Fatalf("valid token returned empty canary_id for %q", tok)
		}
	})
}

func FuzzCursorOpen(f *testing.F) {
	now := time.Unix(1700000000, 0).UTC()
	keys := keyring{secret: []byte("0123456789abcdeffedcba9876543210")}
	cc := newCursorCodec(keys)
	tok, _ := cc.seal("abc123def456", 2, now)
	f.Add(tok, "abc123def456")
	f.Add(tok, "wrong-id")
	f.Add("", "abc123def456")
	f.Add("!!!notbase64!!!", "abc123def456")
	f.Fuzz(func(t *testing.T, raw, canaryID string) {
		depth, ok := cc.open(raw, canaryID, now)
		if ok && depth > maxLabyrinthDepth {
			t.Fatalf("decoded cursor depth %d exceeds max %d", depth, maxLabyrinthDepth)
		}
	})
}

func FuzzNormalizePolicyPath(f *testing.F) {
	for _, seed := range []string{"", "/", "/api//v1/./users", "/api/%2e%2e/admin", "/a/b/c/", "relative/path", "/api\x00test"} {
		f.Add(seed)
	}
	f.Fuzz(func(t *testing.T, raw string) {
		once := normalizePolicyPath(raw)
		if !strings.HasPrefix(once, "/") {
			t.Fatalf("normalizePolicyPath(%q) = %q missing leading slash", raw, once)
		}
		twice := normalizePolicyPath(once)
		if twice != once {
			t.Fatalf("normalizePolicyPath not idempotent: %q -> %q -> %q", raw, once, twice)
		}
	})
}

func FuzzVerifyWebhookSignature(f *testing.F) {
	now := time.Unix(1700000000, 0).UTC()
	sec := []byte("0123456789abcdeffedcba9876543210")
	body := []byte(`{"event":"canary_replay","lure":"env"}`)
	sig := signWebhookPayload(sec, body, now)
	f.Add(sec, body, sig)
	f.Add(sec, body, "t=1700000000,v1=deadbeef,v1=deadbeef")
	f.Add(sec, body, "t=-9223372036854775808,v1=deadbeef")
	f.Add(sec, body, "t=9223372036854775807,v1=deadbeef")
	f.Add([]byte{}, body, sig)
	f.Add(sec, []byte("{}"), "")
	f.Fuzz(func(t *testing.T, secret, payload []byte, header string) {
		ok := verifyWebhookSignature(secret, payload, header, now, 5*time.Minute)
		if ok && len(secret) == 0 {
			t.Fatal("empty secret must never verify webhook signature")
		}
	})
}

func FuzzShellQuote(f *testing.F) {
	for _, s := range []string{"", "plain", "$(id)", "`whoami`", "a'b'c", "a\"b$HOME"} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, s string) {
		q := shellQuote(s)
		if len(q) < 2 || q[0] != '\'' || q[len(q)-1] != '\'' {
			t.Fatalf("shellQuote(%q) = %q not single-quoted", s, q)
		}
	})
}

func FuzzStrictConfigDecoders(f *testing.F) {
	f.Add([]byte(`{"version":1,"lures":[{"id":"env","path":"/.env","method":"GET","status":200,"canary":{"inject":true,"placeholder":"{{CANARY_TOKEN}}"},"body_lines":["K={{CANARY_TOKEN}}"]}]}`))
	f.Add([]byte(`{"tainted_ttl_minutes":15,"breach_ttl_minutes":30,"routes":[{"path":"/api/v1/export","methods":["POST"],"bound_sources":["prod-db-canary"]}]}`))
	f.Add([]byte(`{"unknown":true}`))
	f.Add([]byte(`{`))
	f.Fuzz(func(t *testing.T, data []byte) {
		if len(data) > 64<<10 {
			return
		}
		var lc LuresConfig
		ld := json.NewDecoder(bytes.NewReader(data))
		ld.DisallowUnknownFields()
		if err := ld.Decode(&lc); err == nil {
			_ = lc.Validate()
		}
		var pc PolicyConfig
		pd := json.NewDecoder(bytes.NewReader(data))
		pd.DisallowUnknownFields()
		if err := pd.Decode(&pc); err == nil {
			_ = pc.Validate()
		}
	})
}
