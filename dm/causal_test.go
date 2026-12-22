package main

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func newCausalTestLab(t *testing.T, enabled bool) *labyrinth {
	t.Helper()
	keys := keyring{secret: []byte("0123456789abcdef0123456789abcdef")}
	cfg := &LabyrinthConfig{StatefulCausality: enabled}
	return newLabyrinthWithConfig(keys, 20, cfg)
}

func doCausalReq(lab *labyrinth, method, path, body, canaryID string, now time.Time) *httptest.ResponseRecorder {
	req := httptest.NewRequest(method, path, strings.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	lab.serveReplay(rec, req, "/decoy", canaryID, now)
	return rec
}

func TestCausalDisabledByDefault(t *testing.T) {
	var nilCfg *LuresConfig
	if nilCfg.EffectiveStatefulCausality() {
		t.Fatal("nil config must default stateful_causality to false")
	}
	lab := newCausalTestLab(t, false)
	if lab.causal != nil {
		t.Fatal("expected nil causal store when stateful_causality is false")
	}
	rec := doCausalReq(lab, http.MethodGet, "/decoy/v1/items", "", "cid-default", time.Now())
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200", rec.Code)
	}
	if rec.Header().Get("X-State-Revision") != "" {
		t.Fatal("unexpected X-State-Revision header when stateful_causality is disabled")
	}
}

func TestCausalCRUDLifecycle(t *testing.T) {
	lab := newCausalTestLab(t, true)
	now := time.Now()
	cid := "a1b2c3d4e5f601"

	bad := doCausalReq(lab, http.MethodPost, "/decoy/v1/records", "{bad", cid, now)
	if bad.Code != http.StatusBadRequest || bad.Header().Get("X-State-Revision") != "0" {
		t.Fatalf("bad JSON status=%d rev=%q, want 400/0", bad.Code, bad.Header().Get("X-State-Revision"))
	}
	empty := doCausalReq(lab, http.MethodPost, "/decoy/v1/records", "{}", cid, now)
	if empty.Code != http.StatusUnprocessableEntity || empty.Header().Get("X-State-Revision") != "0" {
		t.Fatalf("empty JSON status=%d rev=%q, want 422/0", empty.Code, empty.Header().Get("X-State-Revision"))
	}

	created := doCausalReq(lab, http.MethodPost, "/decoy/v1/records", `{"id":"ord-1","service":"billing","tier":"gold"}`, cid, now)
	if created.Code != http.StatusCreated {
		t.Fatalf("POST status = %d, want 201 (%s)", created.Code, created.Body.String())
	}
	if !strings.Contains(created.Body.String(), `"links":["/decoy/`) {
		t.Fatalf("expected sealed cursor links in 201 response: %s", created.Body.String())
	}
	if loc := created.Header().Get("Location"); loc != "/decoy/v1/records/ord-1" {
		t.Fatalf("Location = %q, want /decoy/v1/records/ord-1", loc)
	}
	etag1 := created.Header().Get("ETag")
	if etag1 == "" || created.Header().Get("X-State-Revision") != "1" {
		t.Fatalf("missing initial state headers: ETag=%q rev=%q", etag1, created.Header().Get("X-State-Revision"))
	}

	dup := doCausalReq(lab, http.MethodPost, "/decoy/v1/records", `{"id":"ord-1","service":"billing"}`, cid, now)
	if dup.Code != http.StatusConflict || dup.Header().Get("X-State-Revision") != "1" || dup.Header().Get("ETag") != etag1 {
		t.Fatalf("duplicate POST status=%d rev=%q etag=%q, want 409/1/%q", dup.Code, dup.Header().Get("X-State-Revision"), dup.Header().Get("ETag"), etag1)
	}

	get1 := doCausalReq(lab, http.MethodGet, "/decoy/v1/catalog", "", cid, now)
	if get1.Code != http.StatusOK || !strings.Contains(get1.Body.String(), `"billing"`) || !strings.Contains(get1.Body.String(), `"ord-1"`) {
		t.Fatalf("cross-endpoint GET missing persisted state: %d %s", get1.Code, get1.Body.String())
	}

	tampered := doCausalReq(lab, http.MethodGet, "/decoy/v1/catalog?cursor=invalid-tampered", "", cid, now)
	if tampered.Body.String() != string(devnullBody) || strings.Contains(tampered.Body.String(), `"session_state"`) {
		t.Fatalf("tampered cursor leaked state: %s", tampered.Body.String())
	}

	head := doCausalReq(lab, http.MethodHead, "/decoy/v1/catalog", "", cid, now)
	if head.Code != http.StatusOK || head.Body.Len() != 0 || head.Header().Get("ETag") != etag1 || head.Header().Get("X-State-Revision") != "1" {
		t.Fatalf("HEAD failed: status=%d len=%d ETag=%q rev=%q", head.Code, head.Body.Len(), head.Header().Get("ETag"), head.Header().Get("X-State-Revision"))
	}

	patched := doCausalReq(lab, http.MethodPatch, "/decoy/v1/records/ord-1", `{"service":"billing","tier":"platinum"}`, cid, now)
	if patched.Code != http.StatusOK {
		t.Fatalf("PATCH status = %d, want 200", patched.Code)
	}
	if patched.Header().Get("ETag") == etag1 || patched.Header().Get("X-State-Revision") != "2" {
		t.Fatalf("PATCH failed to advance ETag/rev: %q / %q", patched.Header().Get("ETag"), patched.Header().Get("X-State-Revision"))
	}

	del1 := doCausalReq(lab, http.MethodDelete, "/decoy/v1/records/ord-1", "", cid, now)
	if del1.Code != http.StatusOK || !strings.Contains(del1.Body.String(), `"deleted":true`) {
		t.Fatalf("DELETE status/body = %d %s", del1.Code, del1.Body.String())
	}
	if del2 := doCausalReq(lab, http.MethodDelete, "/decoy/v1/records/ord-1", "", cid, now); del2.Code != http.StatusNotFound {
		t.Fatalf("second DELETE status = %d, want 404", del2.Code)
	}
	get2 := doCausalReq(lab, http.MethodGet, "/decoy/v1/catalog", "", cid, now)
	if strings.Contains(get2.Body.String(), `"ord-1"`) || !strings.Contains(get2.Body.String(), `"session_state":{"rev":3,"records":[]}`) {
		t.Fatalf("GET after last delete mismatch: %s", get2.Body.String())
	}
}

func TestCausalRedirect303AndIsolation(t *testing.T) {
	lab := newCausalTestLab(t, true)
	now := time.Now()
	if rec := doCausalReq(lab, http.MethodPost, "/decoy/v1/records", `{"id":"sec-1","team":"vault"}`, "01020304050607", now); rec.Code != http.StatusCreated {
		t.Fatalf("setup POST status = %d", rec.Code)
	}
	other := doCausalReq(lab, http.MethodGet, "/decoy/v1/catalog", "", "11121314151617", now)
	if strings.Contains(other.Body.String(), "sec-1") || strings.Contains(other.Body.String(), "vault") {
		t.Fatal("session isolation broken: second session saw first session state")
	}
	var redirDepth uint8
	for d := uint8(0); d < 16; d++ {
		if shouldRedirectCausal("01020304050607", 1, d, "/decoy/v1/catalog") {
			redirDepth = d
			break
		}
	}
	tok, ok := lab.codec.seal("01020304050607", redirDepth, now)
	if !ok {
		t.Fatal("failed to seal test cursor")
	}
	redir := doCausalReq(lab, http.MethodGet, "/decoy/v1/catalog?cursor="+tok, "", "01020304050607", now)
	if redir.Code != http.StatusSeeOther {
		t.Fatalf("expected 303 redirect at depth=%d, got %d", redirDepth, redir.Code)
	}
	if loc := redir.Header().Get("Location"); !strings.HasPrefix(loc, "/decoy/") || !strings.Contains(loc, "=") {
		t.Fatalf("invalid 303 Location header: %q", loc)
	}
}

func TestCausalBoundsAndSanitization(t *testing.T) {
	lab := newCausalTestLab(t, true)
	now := time.Now()
	for i := 0; i < maxCausalSessions+20; i++ {
		cid := fmt.Sprintf("cid-%03d", i)
		doCausalReq(lab, http.MethodPost, "/decoy/v1/records", `{"id":"r1","svc":"core"}`, cid, now)
	}
	lab.causal.mu.Lock()
	sessCount := len(lab.causal.sessions)
	_, oldestAlive := lab.causal.sessions["cid-000"]
	lab.causal.mu.Unlock()
	if sessCount > maxCausalSessions {
		t.Fatalf("session cap exceeded: %d > %d", sessCount, maxCausalSessions)
	}
	if oldestAlive {
		t.Fatal("expected LRU eviction to drop cid-000")
	}
	for i := 0; i < maxCausalRecordsPerSession+4; i++ {
		body := fmt.Sprintf(`{"id":"item-%d","name":"n\r\nInjected"}`, i)
		doCausalReq(lab, http.MethodPost, "/decoy/v1/records", body, "cid-cap", now)
	}
	_, recs := lab.causal.snapshot("cid-cap", now)
	if len(recs) > maxCausalRecordsPerSession {
		t.Fatalf("record cap exceeded: %d > %d", len(recs), maxCausalRecordsPerSession)
	}
	if strings.ContainsAny(recs[len(recs)-1].Fields["name"], "\r\n") {
		t.Fatalf("control chars not stripped: %q", recs[len(recs)-1].Fields["name"])
	}
}

func TestCausalOpenAPIExampleConfig(t *testing.T) {
	cfg, err := LoadLuresConfig("../examples/lures/ai-agent-openapi.json")
	if err != nil {
		t.Fatalf("LoadLuresConfig failed: %v", err)
	}
	if !cfg.EffectiveStatefulCausality() {
		t.Fatal("expected examples/lures/ai-agent-openapi.json to enable stateful_causality")
	}
	lab := newLabyrinthWithConfig(keyring{secret: []byte("0123456789abcdef0123456789abcdef")}, 20, cfg.EffectiveLabyrinth())
	now := time.Now()
	doCausalReq(lab, http.MethodPost, "/decoy/v1/records", `{"service":"vault"}`, "21222324252627", now)
	get := doCausalReq(lab, http.MethodGet, "/decoy/v1/catalog", "", "21222324252627", now)
	var parsed map[string]any
	if err := json.Unmarshal(get.Body.Bytes(), &parsed); err != nil {
		t.Fatalf("GET response invalid JSON: %v", err)
	}
	if _, ok := parsed["session_state"]; !ok {
		t.Fatal("expected session_state in GET response")
	}
}
