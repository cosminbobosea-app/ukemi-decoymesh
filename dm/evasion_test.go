package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func testEvasionLuresCfg(rp, tp string, hdrs map[string]string) *LuresConfig {
	return &LuresConfig{
		Version:         1,
		Defaults:        LureDefaults{ContentType: "text/plain", CanaryTTLHours: 720, LabyrinthDepthCap: 20},
		SeededSources:   []string{"prod-db-canary"},
		RoutePrefix:     rp,
		TokenPrefix:     tp,
		ResponseHeaders: hdrs,
		Lures: []LureDef{
			{ID: "env", Path: "/.env", Method: "GET", Status: 200, Canary: CanaryConfig{Inject: true, Placeholder: "{{CANARY_TOKEN}}"}, BodyLines: []string{"API={{PREFIX}}/v1", "TOK={{CANARY_TOKEN}}"}},
		},
	}
}

func TestValidateEvasionConfig(t *testing.T) {
	if err := validateEvasionConfig("edge-gw2", "sk_live_", map[string]string{"X-Powered-By": "Express", "Server": "nginx"}); err != nil {
		t.Fatalf("expected valid config, got: %v", err)
	}
	badRoutes := []string{"a", strings.Repeat("a", 25), "Mesh", "-gw", "gw-", "a--b", "healthz", "metrics", "internal", "a/b"}
	for _, rp := range badRoutes {
		if err := validateEvasionConfig(rp, "", nil); err == nil {
			t.Errorf("expected route_prefix %q to fail", rp)
		}
	}
	badTokens := []string{strings.Repeat("k", 17), "sk.live", "sk live", "sk:live"}
	for _, tp := range badTokens {
		if err := validateEvasionConfig("", tp, nil); err == nil {
			t.Errorf("expected token_prefix %q to fail", tp)
		}
	}
	tooMany := map[string]string{}
	for i := 0; i < 9; i++ {
		tooMany["X-H-"+string(rune('a'+i))] = "v"
	}
	if err := validateEvasionConfig("", "", tooMany); err == nil {
		t.Error("expected >8 response_headers to fail")
	}
	badHeaders := []map[string]string{
		{"Set-Cookie": "a=b"}, {"Transfer-Encoding": "chunked"},
		{"Content-Length": "10"}, {"Connection": "close"},
		{"Host": "evil.example"}, {"Content-Type": "text/html"},
		{"Cache-Control": "no-store"}, {"Location": "https://evil.example"},
		{"X-Bad": "ok\r\nX-Injected: 1"}, {"X-Bad": "ok\nval"},
		{"X-Bad": "ok\tval"}, {"X-Bad": ""},
		{"X-Bad": strings.Repeat("x", 257)}, {"Bad Name": "val"},
	}
	for _, h := range badHeaders {
		if err := validateEvasionConfig("", "", h); err == nil {
			t.Errorf("expected response_headers %v to fail", h)
		}
	}
}

func TestExtractRequestTokenPriority(t *testing.T) {
	req := httptest.NewRequest("GET", "/mesh-abcd1234/v1?api_key=qapi&token=qtok", nil)
	req.Header.Set("Authorization", "Bearer bearer-tok")
	req.Header.Set("X-API-Key", "x-api")
	req.Header.Set("Api-Key", "api")
	req.Header.Set("X-Auth-Token", "x-auth")
	if got := extractRequestToken(req); got != "bearer-tok" {
		t.Fatalf("priority 1 want bearer-tok, got %q", got)
	}
	req.Header.Del("Authorization")
	if got := extractRequestToken(req); got != "x-api" {
		t.Fatalf("priority 2 want x-api, got %q", got)
	}
	req.Header.Del("X-API-Key")
	if got := extractRequestToken(req); got != "api" {
		t.Fatalf("priority 3 want api, got %q", got)
	}
	req.Header.Del("Api-Key")
	if got := extractRequestToken(req); got != "x-auth" {
		t.Fatalf("priority 4 want x-auth, got %q", got)
	}
	req.Header.Del("X-Auth-Token")
	if got := extractRequestToken(req); got != "qapi" {
		t.Fatalf("priority 5 want qapi, got %q", got)
	}
	req.URL.RawQuery = "token=qtok"
	if got := extractRequestToken(req); got != "qtok" {
		t.Fatalf("priority 6 want qtok, got %q", got)
	}
	oversized := strings.Repeat("a", 129)
	req.Header.Set("X-API-Key", oversized)
	if got := extractRequestToken(req); got != "qtok" {
		t.Fatalf("expected oversized header to be skipped, got %q", got)
	}
}

func TestEvasionServeHTTPMintAndHeaders(t *testing.T) {
	now := time.Now().UTC()
	keys := keyring{secret: []byte("0123456789abcdef0123456789abcdef"), maxAgeDays: 30}
	cfg := testEvasionLuresCfg("svc-gw", "sk_live_", map[string]string{"X-App": "billing", "Server": "gunicorn"})
	if err := cfg.Validate(); err != nil {
		t.Fatal(err)
	}
	cl := compileLures(cfg)
	g := newAggregator()
	srv := server{keys: keys, edgeKey: "fedcba9876543210fedcba9876543210", alerts: g, lures: cl}

	// Healthz must not carry decoy response_headers.
	hw := httptest.NewRecorder()
	srv.ServeHTTP(hw, httptest.NewRequest("GET", "/healthz", nil))
	if hw.Header().Get("X-App") != "" {
		t.Fatalf("healthz must not include decoy headers, got %q", hw.Header().Get("X-App"))
	}

	// First hit on /.env emits custom prefix, prefixed token, and headers.
	rw := httptest.NewRecorder()
	srv.ServeHTTP(rw, httptest.NewRequest("GET", "/.env", nil))
	body := rw.Body.String()
	wantPref := effectivePrefix(keys.prefix(), "svc-gw")
	if !strings.Contains(body, "API="+wantPref+"/v1") || !strings.Contains(body, "TOK=sk_live_") {
		t.Fatalf("unexpected /.env body: %q", body)
	}
	if rw.Header().Get("X-App") != "billing" || rw.Header().Get("Server") != "gunicorn" {
		t.Fatalf("missing custom response_headers: %v", rw.Header())
	}
	// Old /mesh- prefix must return 404 when route_prefix overrides it.
	ow := httptest.NewRecorder()
	srv.ServeHTTP(ow, httptest.NewRequest("GET", keys.prefix()+"/v1/x", nil))
	if ow.Code != http.StatusNotFound {
		t.Fatalf("expected 404 on old /mesh- prefix, got %d", ow.Code)
	}

	// Mint seeded canary and verify prefix + token_prefix.
	var mbuf bytes.Buffer
	if err := runMintCLI(&mbuf, keys, cl, "prod-db-canary", "api.example.com", now); err != nil {
		t.Fatal(err)
	}
	var mo mintOutput
	if err := json.Unmarshal(mbuf.Bytes(), &mo); err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(mo.Token, "sk_live_") || !strings.Contains(mo.InternalURL, wantPref+"/v1/token/verify") {
		t.Fatalf("unexpected mint output: %+v", mo)
	}

	// Replay via X-API-Key (prefixed), ?token= (prefixed), and raw unprefixed token.
	cases := []struct {
		name string
		req  *http.Request
	}{
		{"x-api-key", func() *http.Request {
			r := httptest.NewRequest("GET", wantPref+"/v1/a", nil)
			r.Header.Set("X-API-Key", mo.Token)
			return r
		}()},
		{"query-token", httptest.NewRequest("GET", wantPref+"/v1/b?token="+mo.Token, nil)},
		{"raw-unprefixed", httptest.NewRequest("GET", wantPref+"/v1/c?api_key="+strings.TrimPrefix(mo.Token, "sk_live_"), nil)},
	}
	for _, tc := range cases {
		w := httptest.NewRecorder()
		srv.ServeHTTP(w, tc.req)
		if w.Code != http.StatusOK || w.Header().Get("X-App") != "billing" {
			t.Fatalf("%s: unexpected status=%d headers=%v", tc.name, w.Code, w.Header())
		}
	}
	select {
	case a := <-g.priorityOut:
		if a.Lure != "prod-db-canary" || !a.priority {
			t.Fatalf("expected priority prod-db-canary alert, got %+v", a)
		}
	default:
		t.Fatal("expected canary_replay alert")
	}
}

func TestEvasionProxyConfigGeneration(t *testing.T) {
	raw := []string{"/mesh-11223344"}
	baseCfg := DefaultLuresConfig()
	baseOut, err := renderProxyConfig("nginx", raw, baseCfg, false)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(baseOut, "decoy_replay") {
		t.Fatalf("default nginx config must not emit decoy_replay zone:\n%s", baseOut)
	}

	customCfg := testEvasionLuresCfg("svc-gw", "sk_live_", nil)
	ngOut, err := renderProxyConfig("nginx", raw, customCfg, false)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(ngOut, "zone=decoy_replay:4m rate=10r/s;") ||
		!strings.Contains(ngOut, "location ^~ /svc-gw-11223344/ {\n        limit_req zone=decoy_replay") ||
		!strings.Contains(ngOut, "location = /.env {\n        limit_req zone=decoy ") {
		t.Fatalf("unexpected nginx split-zone config:\n%s", ngOut)
	}
	shOut, err := renderProxyConfig("nginx", raw, customCfg, true)
	if err != nil || strings.Contains(shOut, "decoy_replay") || !strings.Contains(shOut, "/svc-gw-11223344/") {
		t.Fatalf("unexpected nginx shadow config (err=%v):\n%s", err, shOut)
	}
	cadOut, err := renderProxyConfig("caddy", raw, customCfg, false)
	if err != nil || !strings.Contains(cadOut, "/svc-gw-11223344/*") {
		t.Fatalf("unexpected caddy config (err=%v):\n%s", err, cadOut)
	}
	trOut, err := renderProxyConfig("traefik", raw, customCfg, false)
	if err != nil || !strings.Contains(trOut, "PathPrefix(`/svc-gw-11223344/`)") {
		t.Fatalf("unexpected traefik config (err=%v):\n%s", err, trOut)
	}
}

func TestAlertPriorityBudgetPreventsStarvation(t *testing.T) {
	now := time.Now().UTC()
	g := newAggregator()
	for i := 0; i < maxPerMin+5; i++ {
		g.add(alert{Event: "canary_replay", Lure: "env", Canary: fmt.Sprintf("pub-%03d", i), IP: fmt.Sprintf("198.51.100.%d", i+1)}, now)
	}
	g.add(alert{Event: "canary_replay", Lure: "prod-db-canary", Canary: "seed-1", IP: "203.0.113.9", priority: true}, now)

	publicCount, priorityFound := 0, false
	for {
		select {
		case a := <-g.priorityOut:
			if a.priority && a.Lure == "prod-db-canary" {
				priorityFound = true
			}
		case a := <-g.out:
			if !a.priority {
				publicCount++
			}
		default:
			if publicCount != maxPerMin {
				t.Fatalf("expected %d public alerts, got %d", maxPerMin, publicCount)
			}
			if !priorityFound {
				t.Fatal("critical seeded priority alert was starved by public flood")
			}
			return
		}
	}
}
