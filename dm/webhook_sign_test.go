package main

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestLoadWebhookSigningSecret(t *testing.T) {
	t.Setenv("WEBHOOK_SIGNING_SECRET", "")
	sec, err := loadWebhookSigningSecret()
	if err != nil || sec != nil {
		t.Fatalf("empty secret want (nil, nil), got (%v, %v)", sec, err)
	}
	t.Setenv("WEBHOOK_SIGNING_SECRET", "too-short")
	if _, err := loadWebhookSigningSecret(); err == nil {
		t.Fatal("expected error for secret shorter than 32 bytes")
	}
	valid := "0123456789abcdef0123456789abcdef"
	t.Setenv("WEBHOOK_SIGNING_SECRET", valid)
	sec, err = loadWebhookSigningSecret()
	if err != nil || string(sec) != valid {
		t.Fatalf("expected valid secret, got (%q, %v)", string(sec), err)
	}
}

func TestSignAndVerifyWebhookSignature(t *testing.T) {
	secret := []byte("0123456789abcdef0123456789abcdef")
	wrong := []byte("fedcba9876543210fedcba9876543210")
	body := []byte(`{"event":"canary_replay","lure":"prod-db-canary","count":1}`)
	now := time.Unix(1700000000, 0).UTC()

	sig := signWebhookPayload(secret, body, now)
	if !strings.HasPrefix(sig, "t=1700000000,v1=") {
		t.Fatalf("unexpected signature format: %q", sig)
	}
	if !verifyWebhookSignature(secret, body, sig, now.Add(2*time.Minute), 5*time.Minute) {
		t.Fatal("expected valid signature within 5m skew")
	}
	if verifyWebhookSignature(secret, append(body, ' '), sig, now, 5*time.Minute) {
		t.Fatal("tampered body must fail verification")
	}
	if verifyWebhookSignature(secret, body, sig, now.Add(6*time.Minute), 5*time.Minute) {
		t.Fatal("stale timestamp (>5m) must fail verification")
	}
	if verifyWebhookSignature(secret, body, sig, now.Add(-6*time.Minute), 5*time.Minute) {
		t.Fatal("future timestamp (>5m) must fail verification")
	}
	if verifyWebhookSignature(wrong, body, sig, now, 5*time.Minute) {
		t.Fatal("wrong secret must fail verification")
	}
}

func TestSanitizeForensicField(t *testing.T) {
	got := sanitizeForensicField("  Agent/1.0\r\nX-Injected: 1\x00\x7f\u00e9  ", 128)
	if got != "Agent/1.0X-Injected: 1" {
		t.Fatalf("unexpected sanitized value: %q", got)
	}
	long := sanitizeForensicField(strings.Repeat("a", 200), 128)
	if len(long) != 128 {
		t.Fatalf("expected truncated length 128, got %d", len(long))
	}
}

func TestSignedWebhookDeliveryAndForensicFields(t *testing.T) {
	secret := []byte("0123456789abcdef0123456789abcdef")
	type captured struct {
		body []byte
		sig  string
	}
	ch := make(chan captured, 2)
	hookSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		ch <- captured{body: b, sig: r.Header.Get(webhookSigHeader)}
		w.WriteHeader(http.StatusOK)
	}))
	defer hookSrv.Close()

	g := newAggregator()
	g.signingSecret = secret
	done := make(chan struct{})
	go func() { g.deliver(hookSrv.URL); close(done) }()

	now := time.Now().UTC()
	rSeed := httptest.NewRequest(http.MethodPost, "/mesh-11223344/v1/verify", nil)
	rSeed.Header.Set("User-Agent", "BadBot/1.0\r\nInjected: yes")
	g.add(newReplayAlert("prod-db-canary", "cid-seed", "198.51.100.1", true, rSeed), now)

	rHTTP := httptest.NewRequest(http.MethodGet, "/mesh-11223344/v1/items", nil)
	rHTTP.Header.Set("User-Agent", strings.Repeat("u", 160))
	g.add(newReplayAlert("env", "cid-http", "198.51.100.2", false, rHTTP), now)

	close(g.out)
	<-done

	seen := map[string]alert{}
	for i := 0; i < 2; i++ {
		c := <-ch
		if !verifyWebhookSignature(secret, c.body, c.sig, time.Now().UTC(), 5*time.Minute) {
			t.Fatalf("received webhook failed HMAC verification: sig=%q body=%s", c.sig, string(c.body))
		}
		var a alert
		if err := json.Unmarshal(c.body, &a); err != nil {
			t.Fatal(err)
		}
		if _, err := time.Parse(time.RFC3339, a.TS); err != nil {
			t.Fatalf("invalid RFC3339 ts %q: %v", a.TS, err)
		}
		seen[a.Lure] = a
	}

	seed := seen["prod-db-canary"]
	if seed.Severity != "critical" || seed.Method != "POST" || seed.Path != "/mesh-11223344/v1/verify" || seed.UA != "BadBot/1.0Injected: yes" {
		t.Fatalf("unexpected seeded alert: %+v", seed)
	}
	httpA := seen["env"]
	if httpA.Severity != "high" || httpA.Method != "GET" || len(httpA.UA) != 128 {
		t.Fatalf("unexpected http alert: %+v", httpA)
	}
}
