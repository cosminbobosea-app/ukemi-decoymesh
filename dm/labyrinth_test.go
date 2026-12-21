package main

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"
)

func TestCursorSealOpenAndTamper(t *testing.T) {
	now := time.Now().UTC()
	codec := newCursorCodec(k)
	cid := "0123456789abcd"

	tok, ok := codec.seal(cid, 5, now)
	if !ok || tok == "" {
		t.Fatal("failed to seal valid cursor")
	}
	depth, ok := codec.open(tok, cid, now)
	if !ok || depth != 5 {
		t.Fatalf("expected depth=5, got depth=%d ok=%v", depth, ok)
	}

	// Tampered character must fail silently without panic.
	bad := []byte(tok)
	bad[len(bad)-2] ^= 0x01
	if _, ok := codec.open(string(bad), cid, now); ok {
		t.Fatal("tampered cursor accepted")
	}
	// Expired cursor must fail.
	if _, ok := codec.open(tok, cid, now.Add(cursorTTL+time.Second)); ok {
		t.Fatal("expired cursor accepted")
	}
	// Cross-canary reuse must fail.
	if _, ok := codec.open(tok, "fedcba98765432", now); ok {
		t.Fatal("cursor accepted for wrong canary_id")
	}
	// Different secret must fail.
	other := newCursorCodec(keyring{secret: []byte("other-secret-other-secret-other-secret")})
	if _, ok := other.open(tok, cid, now); ok {
		t.Fatal("cursor accepted with different secret")
	}
	// Malicious / malformed inputs must never panic.
	for _, junk := range []string{"", "not-base64!!!", strings.Repeat("A", 500), "AAAA"} {
		if _, ok := codec.open(junk, cid, now); ok {
			t.Fatalf("malformed cursor accepted: %q", junk)
		}
	}
}

func TestLabyrinthDepthBoundsAndVariation(t *testing.T) {
	now := time.Now().UTC()
	lab := newLabyrinth(k)
	prefix := k.prefix()
	cid := "aabbccddeeff00"
	forbidden := []string{"decoy", "canary", "honeypot", "labyrinth", "ukemi", "aikido"}

	path := prefix + "/v1/users"
	query := url.Values{}
	var prev []byte

	for step := 0; step < maxLabyrinthDepth; step++ {
		body := lab.respond(prefix, path, cid, query, now)
		if len(body) < minLabyrinthBytes || len(body) > maxLabyrinthBytes {
			t.Fatalf("step %d body size %d outside [%d, %d]", step, len(body), minLabyrinthBytes, maxLabyrinthBytes)
		}
		if prev != nil && bytes.Equal(prev, body) {
			t.Fatalf("step %d produced byte-identical payload to previous step", step)
		}
		prev = body
		lower := strings.ToLower(string(body))
		for _, w := range forbidden {
			if strings.Contains(lower, w) {
				t.Fatalf("step %d response contains forbidden word %q", step, w)
			}
		}
		var p synthPage
		if err := json.Unmarshal(body, &p); err != nil {
			t.Fatalf("step %d invalid json: %v", step, err)
		}
		if len(p.Links) < 2 || len(p.Links) > 3 {
			t.Fatalf("step %d expected 2-3 links, got %d", step, len(p.Links))
		}
		u, err := url.Parse(p.Links[0])
		if err != nil || !strings.HasPrefix(u.Path, prefix+"/") {
			t.Fatalf("step %d invalid link %q", step, p.Links[0])
		}
		path, query = u.Path, u.Query()
	}

	// Step 20 (depth >= maxLabyrinthDepth) must return sterile /dev/null with no links.
	end := lab.respond(prefix, path, cid, query, now)
	if !bytes.Equal(end, devnullBody) {
		t.Fatalf("depth %d expected sterile devnull body, got %d bytes", maxLabyrinthDepth, len(end))
	}
}

func TestLabyrinthInvalidCursorAndBudget(t *testing.T) {
	now := time.Now().UTC()
	lab := newLabyrinth(k)
	prefix := k.prefix()
	cid := "11223344556677"

	// Invalid, empty, or tampered cursors return sterile /dev/null.
	for _, q := range []url.Values{
		{"cursor": {""}},
		{"cursor": {"tampered-token"}},
		{"page_token": {"bad"}},
	} {
		if got := lab.respond(prefix, prefix+"/v1/users", cid, q, now); !bytes.Equal(got, devnullBody) {
			t.Fatalf("invalid cursor %v expected devnull, got %d bytes", q, len(got))
		}
	}

	// Tight global budget must fall back to /dev/null once exhausted and recover after 1m.
	lab.budget = &trafficBudget{limit: 40 << 10}
	hits := 0
	fellBack := false
	for i := 0; i < 10; i++ {
		got := lab.respond(prefix, prefix+"/v1/users", cid, url.Values{}, now)
		if bytes.Equal(got, devnullBody) {
			fellBack = true
			break
		}
		hits++
	}
	if hits == 0 || !fellBack {
		t.Fatalf("expected budget exhaustion fallback after >=1 hits (hits=%d, fellBack=%v)", hits, fellBack)
	}
	if got := lab.respond(prefix, prefix+"/v1/users", cid, url.Values{}, now.Add(time.Minute)); len(got) < minLabyrinthBytes {
		t.Fatalf("expected budget recovery after 1m, got %d bytes", len(got))
	}
}

func TestNonReplayNeverEntersLabyrinth(t *testing.T) {
	now := time.Now().UTC()
	s := server{keys: k, edgeKey: "edge-edge-edge-edge-edge-edge-edge", alerts: newAggregator(), lab: newLabyrinth(k)}
	expiredTok := k.mint(1, now.AddDate(0, 0, -40))

	cases := []struct {
		path string
		auth string
	}{
		{"/.env", ""},
		{"/.git/config", "Bearer invalid-token"},
		{k.prefix() + "/v1/users", ""},
		{k.prefix() + "/v1/users", "Bearer " + expiredTok},
	}
	for _, tc := range cases {
		r := httptest.NewRequest(http.MethodGet, tc.path, nil)
		r.RemoteAddr = "10.0.0.5:4321"
		if tc.auth != "" {
			r.Header.Set("Authorization", tc.auth)
		}
		w := httptest.NewRecorder()
		s.ServeHTTP(w, r)
		if w.Body.Len() >= minLabyrinthBytes {
			t.Fatalf("non-replay %s (auth=%q) unexpectedly entered labyrinth (%d bytes)", tc.path, tc.auth, w.Body.Len())
		}
	}
}

func TestLabyrinthRotationCursorFallback(t *testing.T) {
	now := time.Now().UTC()
	oldKeys := keyring{secret: []byte("old-secret-0123456789abcdef01234567")}
	newOnly := keyring{secret: []byte("new-secret-fedcba9876543210fedcba98")}
	rotKeys := keyring{secret: newOnly.secret, prevSecret: oldKeys.secret}
	cid := "0123456789abcd"

	oldCursor, ok := newCursorCodec(oldKeys).seal(cid, 2, now)
	if !ok {
		t.Fatal("failed to seal cursor with old secret")
	}
	rotLab := newLabyrinth(rotKeys)
	body := rotLab.respond(rotKeys.prefix(), oldKeys.prefix()+"/v1/items", cid, url.Values{"cursor": {oldCursor}}, now)
	if len(body) < minLabyrinthBytes || len(body) > maxLabyrinthBytes {
		t.Fatalf("expected valid labyrinth page from rotated cursor, got %d bytes", len(body))
	}
	var page synthPage
	if err := json.Unmarshal(body, &page); err != nil || page.Depth != 2 || len(page.Links) < 2 {
		t.Fatalf("unexpected rotated page: err=%v depth=%d links=%d", err, page.Depth, len(page.Links))
	}
	u, err := url.Parse(page.Links[0])
	if err != nil || !strings.HasPrefix(u.Path, rotKeys.prefix()+"/") {
		t.Fatalf("expected active prefix link, got %q", page.Links[0])
	}
	nextTok, has := extractCursor(u.Query())
	if !has {
		t.Fatal("expected cursor param in rotated link")
	}
	// Next link must be sealed with the NEW secret only.
	if d, ok := newCursorCodec(newOnly).open(nextTok, cid, now); !ok || d != 3 {
		t.Fatalf("expected next cursor sealed with current secret at depth 3, got d=%d ok=%v", d, ok)
	}
}

func TestLabyrinthDepthCapEnforced(t *testing.T) {
	now := time.Now().UTC()
	lab := newLabyrinthWithDepth(k, 3)
	prefix := k.prefix()
	cid := "aabbccddeeff11"
	path := prefix + "/v1/users"
	query := url.Values{}

	for step := 0; step < 3; step++ {
		body := lab.respond(prefix, path, cid, query, now)
		if len(body) < minLabyrinthBytes || len(body) > maxLabyrinthBytes {
			t.Fatalf("step %d expected labyrinth body, got %d bytes", step, len(body))
		}
		var page synthPage
		if err := json.Unmarshal(body, &page); err != nil || len(page.Links) < 2 {
			t.Fatalf("step %d invalid page: %v", step, err)
		}
		u, err := url.Parse(page.Links[0])
		if err != nil {
			t.Fatal(err)
		}
		path, query = u.Path, u.Query()
	}
	if end := lab.respond(prefix, path, cid, query, now); !bytes.Equal(end, devnullBody) {
		t.Fatalf("expected devnull at depthCap=3, got %d bytes", len(end))
	}
	if _, ok := lab.codec.seal(cid, 4, now); ok {
		t.Fatal("codec must refuse sealing depth above depthCap=3")
	}
}
