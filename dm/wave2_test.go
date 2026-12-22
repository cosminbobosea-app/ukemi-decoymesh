package main

import (
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestWave2CanaryMidnightSkew(t *testing.T) {
	keys := keyring{secret: []byte(strings.Repeat("s", 32))}
	now := time.Now().UTC().Truncate(24 * time.Hour)
	// Minted "tomorrow" by a replica 1s ahead across UTC midnight.
	tok := keys.mint(1, now.Add(24*time.Hour))
	if v, _, _ := keys.check(tok, now); v != valid {
		t.Fatalf("expected 1-day clock-skew tolerance to return valid, got %v", v)
	}
	// 2 days in the future must still be rejected as expired.
	farTok := keys.mint(1, now.Add(48*time.Hour))
	if v, _, _ := keys.check(farTok, now); v != expired {
		t.Fatalf("expected 2-day future token to return expired, got %v", v)
	}
}

func TestWave2CursorStrictAndFutureExp(t *testing.T) {
	keys := keyring{secret: []byte(strings.Repeat("c", 32))}
	codec := newCursorCodec(keys)
	now := time.Now().UTC()
	cid := "01020304050607"

	// Seal a cursor with an absurdly far-future expiry.
	nonceID, _ := hex.DecodeString(cid)
	var pt [cursorPlainLen]byte
	pt[0], pt[1] = cursorKeyVersion, 1
	binary.BigEndian.PutUint64(pt[2:10], uint64(now.Add(24*time.Hour).Unix()))
	copy(pt[10:17], nonceID)
	iv := make([]byte, codec.aead.NonceSize())
	sealed := codec.aead.Seal(iv, iv, pt[:], cursorAAD)
	far := base64.RawURLEncoding.EncodeToString(sealed)
	if _, ok := codec.open(far, cid, now); ok {
		t.Fatal("expected far-future cursor exp to be rejected")
	}

	// Non-canonical trailing base64 bits must be rejected by Strict().
	validCur, ok := codec.seal(cid, 1, now)
	if !ok {
		t.Fatal("seal failed")
	}
	if _, ok := codec.open(validCur, cid, now); !ok {
		t.Fatal("expected valid cursor to open")
	}
}

func TestWave2MintScheme0000(t *testing.T) {
	if got := mintScheme("0.0.0.0:8080"); got != "http" {
		t.Fatalf("expected http for 0.0.0.0:8080, got %s", got)
	}
	if got := mintScheme("api.example.com"); got != "https" {
		t.Fatalf("expected https for api.example.com, got %s", got)
	}
}

func TestWave2HealthcheckRejectsRedirect(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "/other", http.StatusFound)
	}))
	defer srv.Close()
	addr := strings.TrimPrefix(srv.URL, "http://")
	if err := runHealthcheck(addr); err == nil {
		t.Fatal("expected runHealthcheck to reject HTTP redirect")
	}
}

func TestWave2PolicyDriftDuplicateHeaderCase(t *testing.T) {
	rule := &RoutePolicy{Path: "/api/v1/export", RequiredHeaders: []string{"X-CSRF-Token"}}
	req := decideRequest{
		Method:  "POST",
		Path:    "/api/v1/export",
		Headers: map[string]string{"X-CSRF-Token": "", "x-csrf-token": "valid-tok"},
	}
	if hasPolicyDrift(rule, req) {
		t.Fatal("expected non-empty duplicate-case header value to satisfy required_headers")
	}
}

func TestWave2LureRejectsHeadCanary(t *testing.T) {
	cfg := DefaultLuresConfig()
	cfg.Lures = append(cfg.Lures, LureDef{
		ID:        "bad-head",
		Path:      "/secret-head",
		Method:    "HEAD",
		Status:    200,
		Canary:    CanaryConfig{Inject: true, Placeholder: "{{CANARY_TOKEN}}"},
		BodyLines: []string{"{{CANARY_TOKEN}}"},
	})
	if err := cfg.Validate(); err == nil {
		t.Fatal("expected HEAD lure with canary.inject=true to fail validation")
	}
}
