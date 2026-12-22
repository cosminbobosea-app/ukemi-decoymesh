package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"
)

func TestValidateSeededSources(t *testing.T) {
	base := func() *LuresConfig {
		return &LuresConfig{
			Version: 1,
			Lures: []LureDef{{
				ID: "env-prod", Path: "/.env", Method: "GET", Status: 200,
				Canary: CanaryConfig{Inject: true, Placeholder: "{{TOK}}"}, BodyLines: []string{"K={{TOK}}"},
			}},
		}
	}
	okCfg := base()
	okCfg.SeededSources = []string{"prod-db-users", "github_ci_secret"}
	if err := okCfg.Validate(); err != nil {
		t.Fatalf("expected valid seeded_sources, got: %v", err)
	}

	tooMany := make([]string, maxSeededSources+1)
	for i := range tooMany {
		tooMany[i] = fmt.Sprintf("src-%d", i)
	}
	cases := []struct {
		name   string
		mutate func(*LuresConfig)
	}{
		{"explicit_empty_slice", func(c *LuresConfig) { c.SeededSources = []string{} }},
		{"exceeds_32", func(c *LuresConfig) { c.SeededSources = tooMany }},
		{"empty_name", func(c *LuresConfig) { c.SeededSources = []string{""} }},
		{"too_long_65", func(c *LuresConfig) { c.SeededSources = []string{strings.Repeat("a", 65)} }},
		{"spaces_disallowed", func(c *LuresConfig) { c.SeededSources = []string{"prod db"} }},
		{"slash_disallowed", func(c *LuresConfig) { c.SeededSources = []string{"prod/db"} }},
		{"dollar_disallowed", func(c *LuresConfig) { c.SeededSources = []string{"prod$db"} }},
		{"dots_disallowed", func(c *LuresConfig) { c.SeededSources = []string{"prod..db"} }},
		{"reserved_mesh_api", func(c *LuresConfig) { c.SeededSources = []string{"mesh-api"} }},
		{"reserved_custom", func(c *LuresConfig) { c.SeededSources = []string{"custom"} }},
		{"duplicate_source", func(c *LuresConfig) { c.SeededSources = []string{"db-a", "db-a"} }},
		{"collides_with_lure_id", func(c *LuresConfig) { c.SeededSources = []string{"env-prod"} }},
		{"combined_exceeds_252", func(c *LuresConfig) {
			for i := 0; i < maxCustomLures-1; i++ {
				c.Lures = append(c.Lures, LureDef{
					ID: fmt.Sprintf("c-%d", i), Path: fmt.Sprintf("/c/%d", i),
					Method: "GET", Status: 200, BodyLines: []string{"ok"},
				})
			}
			c.SeededSources = []string{"s1", "s2"}
		}},
	}
	for _, tc := range cases {
		cfg := base()
		tc.mutate(cfg)
		if err := cfg.Validate(); err == nil {
			t.Errorf("%s: expected validation error, got nil", tc.name)
		}
	}
}

func TestSeededSourcesProxyIsolation(t *testing.T) {
	lures := []LureDef{
		{ID: "env", Path: "/.env", Method: "GET", Status: 200, BodyLines: []string{"ok"}},
		{ID: "openapi", Path: "/openapi.json", Method: "GET", Status: 200, BodyLines: []string{"{}"}},
	}
	cfgPlain := &LuresConfig{Version: 1, Lures: lures}
	cfgSeeded := &LuresConfig{Version: 1, SeededSources: []string{"prod-db-users", "github-ci-secret"}, Lures: lures}
	if err := cfgSeeded.Validate(); err != nil {
		t.Fatal(err)
	}
	renderers := []struct {
		name string
		fn   func(string, *LuresConfig, bool) (string, error)
	}{{"nginx", RenderNginxConf}, {"caddy", RenderCaddyConf}, {"traefik", RenderTraefikConf}}
	for _, shadow := range []bool{false, true} {
		for _, r := range renderers {
			a, err1 := r.fn(k.prefix(), cfgPlain, shadow)
			b, err2 := r.fn(k.prefix(), cfgSeeded, shadow)
			if err1 != nil || err2 != nil {
				t.Fatalf("%s shadow=%v render error: %v / %v", r.name, shadow, err1, err2)
			}
			if r.name == "nginx" && !shadow && !strings.Contains(b, "zone=decoy_replay") {
				t.Fatalf("nginx enforce with seeded_sources must emit zone=decoy_replay\n%s", b)
			} else if !(r.name == "nginx" && !shadow) && a != b {
				t.Fatalf("%s shadow=%v changed with seeded_sources", r.name, shadow)
			}
			if strings.Contains(b, "prod-db-users") || strings.Contains(b, "github-ci-secret") {
				t.Fatalf("%s leaked seeded source into proxy config", r.name)
			}
		}
	}
}
func TestValidateCLIModesMutualExclusivity(t *testing.T) {
	for _, pm := range []string{"nginx", "caddy", "traefik"} {
		if err := validateCLIModes(pm, "seeded"); err == nil {
			t.Errorf("expected error for proxyMode=%q with -mint", pm)
		}
		if err := validateCLIModes(pm, ""); err != nil {
			t.Errorf("proxyMode=%q alone should succeed: %v", pm, err)
		}
	}
	if err := validateCLIModes("", "seeded"); err != nil {
		t.Errorf("-mint alone should succeed: %v", err)
	}
}

func mustMint(t *testing.T, keys keyring, cl compiledLures, src, host string, now time.Time) mintOutput {
	t.Helper()
	var buf bytes.Buffer
	if err := runMintCLI(&buf, keys, cl, src, host, now); err != nil {
		t.Fatalf("runMintCLI(%q, %q): %v", src, host, err)
	}
	var out mintOutput
	if err := json.Unmarshal(buf.Bytes(), &out); err != nil {
		t.Fatalf("invalid mint JSON: %v\n%s", err, buf.String())
	}
	return out
}

func TestRunMintCLIAndHostSanitization(t *testing.T) {
	now := time.Unix(1700000000, 0)
	clDefault := compileLures(nil)

	out := mustMint(t, k, clDefault, "seeded", "localhost", now)
	wantLocal := "http://localhost" + k.prefix() + "/v1/token/verify"
	if out.Source != "seeded" || len(out.Token) != 32 || out.TTLDays != 30 || out.AuthHeader != "Authorization: Bearer "+out.Token || out.InternalURL != wantLocal {
		t.Fatalf("unexpected default mintOutput: %+v", out)
	}
	if v, code, _ := k.check(out.Token, now); v != valid || code != 255 {
		t.Fatalf("default seeded token check failed: verdict=%v code=%d", v, code)
	}
	if err := runMintCLI(io.Discard, k, clDefault, "nonexistent", "localhost", now); err == nil || !strings.Contains(err.Error(), "seeded") {
		t.Fatalf("expected unknown source error listing valid sources, got: %v", err)
	}
	// Malicious -host falls back to safeHost("localhost"); non-loopback and lookalike hosts use https.
	if badHost := mustMint(t, k, clDefault, "seeded", "evil.test/inject\r\nX: 1", now); badHost.InternalURL != wantLocal {
		t.Fatalf("malicious host not sanitized: got %q, want %q", badHost.InternalURL, wantLocal)
	}
	if prodHost := mustMint(t, k, clDefault, "seeded", "api.corp.example", now); prodHost.InternalURL != "https://api.corp.example"+k.prefix()+"/v1/token/verify" {
		t.Fatalf("non-loopback internal_url = %q", prodHost.InternalURL)
	}
	if mintScheme("127.0.0.1.nip.io") != "https" || mintScheme("[::1].evil.test") != "https" ||
		mintScheme("127.0.0.1:8088") != "http" || mintScheme("[::1]:8088") != "http" {
		t.Fatalf("mintScheme loopback matching failed")
	}
}

func TestSeededByteCodeStabilityAcrossLureAdditions(t *testing.T) {
	baseLures := []LureDef{{ID: "env", Path: "/.env", Method: "GET", Status: 200, BodyLines: []string{"ok"}}}
	sources := []string{"prod-db-canary", "ci-pipeline-secret"}
	clBefore := compileLures(&LuresConfig{Version: 1, SeededSources: sources, Lures: baseLures})
	minted := mustMint(t, k, clBefore, "prod-db-canary", "api.corp.example", time.Now())

	// Adding new HTTP lures must not shift already-planted seeded_sources byte codes (255, 254, ...).
	clAfter := compileLures(&LuresConfig{
		Version: 1, SeededSources: sources,
		Lures: append(baseLures,
			LureDef{ID: "openapi", Path: "/openapi.json", Method: "GET", Status: 200, BodyLines: []string{"{}"}},
			LureDef{ID: "actuator", Path: "/actuator/env", Method: "GET", Status: 200, BodyLines: []string{"{}"}},
		),
	})
	if clBefore.bySource["prod-db-canary"] != 255 || clAfter.bySource["prod-db-canary"] != 255 {
		t.Fatalf("seeded byte code shifted: before=%d after=%d", clBefore.bySource["prod-db-canary"], clAfter.bySource["prod-db-canary"])
	}
	v, origin, _ := k.check(minted.Token, time.Now())
	if v != valid || (server{keys: k, lures: clAfter}).lureName(origin) != "prod-db-canary" {
		t.Fatalf("attribution drifted after adding HTTP lures: verdict=%v lure=%q", v, (server{keys: k, lures: clAfter}).lureName(origin))
	}
}

func TestSeededCanaryEndToEndReplayAttribution(t *testing.T) {
	cfg := &LuresConfig{
		Version:       1,
		Defaults:      LureDefaults{CanaryTTLHours: 168},
		SeededSources: []string{"prod-db-users"},
		Lures:         []LureDef{{ID: "env", Path: "/.env", Method: "GET", Status: 200, BodyLines: []string{"ok"}}},
	}
	if err := cfg.Validate(); err != nil {
		t.Fatal(err)
	}
	cl := compileLures(cfg)
	keys := keyring{secret: k.secret, maxAgeDays: cfg.CanaryMaxAgeDays()}
	minted := mustMint(t, keys, cl, "prod-db-users", "api.internal.example", time.Now())
	if minted.TTLDays != 7 {
		t.Fatalf("ttl_days = %d, want 7", minted.TTLDays)
	}
	u, err := url.Parse(minted.InternalURL)
	if err != nil {
		t.Fatal(err)
	}

	gotAlert := make(chan alert, 1)
	hookSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var a alert
		_ = json.NewDecoder(r.Body).Decode(&a)
		gotAlert <- a
		w.WriteHeader(http.StatusOK)
	}))
	defer hookSrv.Close()

	m := newMetrics(cl, "v1.7.0-test")
	g := newAggregator()
	g.log, g.metrics = slog.New(slog.NewTextHandler(io.Discard, nil)), m
	done := make(chan struct{})
	go func() { g.deliver(hookSrv.URL); close(done) }()

	lab := newLabyrinth(keys)
	lab.metrics = m
	edgeKey := "edge-key-edge-key-edge-key-edge-key"
	srv := server{keys: keys, edgeKey: edgeKey, alerts: g, lab: lab, lures: cl, metrics: m}

	w := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, u.Path, nil)
	req.RemoteAddr = "127.0.0.1:9999"
	req.Header.Set("X-Edge-Key", edgeKey)
	req.Header.Set("X-Real-IP", "203.0.113.77")
	req.Header.Set("Authorization", "Bearer "+minted.Token)
	srv.ServeHTTP(w, req)

	if w.Body.Len() < minLabyrinthBytes {
		t.Fatalf("expected labyrinth response on seeded replay, got %d bytes", w.Body.Len())
	}
	select {
	case a := <-gotAlert:
		if a.Event != "canary_replay" || a.Lure != "prod-db-users" {
			t.Fatalf("unexpected alert attribution: %+v", a)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for seeded canary webhook alert")
	}
	close(g.out)
	<-done

	wMet := httptest.NewRecorder()
	m.ServeHTTP(wMet, httptest.NewRequest(http.MethodGet, "/metrics", nil))
	if !strings.Contains(wMet.Body.String(), `decoymesh_canary_replays_total{lure="prod-db-users"} 1`) {
		t.Fatalf("/metrics missing seeded replay attribution:\n%s", wMet.Body.String())
	}
}
