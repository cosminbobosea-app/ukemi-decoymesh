package main

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func writeTempConfig(t *testing.T, content string) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "lures.json")
	if err := os.WriteFile(p, []byte(content), 0600); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestLoadLuresConfigValidAndInheritance(t *testing.T) {
	raw := `{
		"version": 1,
		"defaults": {"content_type": "text/plain; charset=utf-8", "canary_ttl_hours": 720, "labyrinth_depth_cap": 20},
		"lures": [
			{
				"id": "env-prod",
				"path": "/.env",
				"method": "GET",
				"status": 200,
				"canary": {"inject": true, "placeholder": "{{CANARY_TOKEN}}"},
				"body_lines": ["A={{CANARY_TOKEN}}", "B={{CANARY_TOKEN}}"]
			},
			{
				"id": "static-probe",
				"path": "/status.txt",
				"method": "HEAD",
				"status": 204,
				"content_type": "text/plain",
				"canary": {"inject": false},
				"body_lines": ["ok"]
			}
		]
	}   `
	cfg, err := LoadLuresConfig(writeTempConfig(t, raw))
	if err != nil {
		t.Fatalf("expected valid config, got: %v", err)
	}
	if cfg.Lures[0].ContentType != "text/plain; charset=utf-8" {
		t.Fatalf("expected inherited content_type, got %q", cfg.Lures[0].ContentType)
	}
	got := cfg.Lures[0].RenderBody("TOK123")
	if got != "A=TOK123\nB=TOK123" {
		t.Fatalf("unexpected rendered body: %q", got)
	}
	if cfg.Lures[1].RenderBody("IGNORED") != "ok" {
		t.Fatalf("inject=false should not alter body")
	}
}

func TestLoadLuresConfigDecodeErrors(t *testing.T) {
	validObj := `{"version":1,"lures":[{"id":"a","path":"/.env","method":"GET","status":200,"body_lines":["x"]}]}`
	cases := []struct {
		name string
		raw  string
	}{
		{"unknown_root_field", `{"version":1,"unknown":true,"lures":[{"id":"a","path":"/.env","method":"GET","status":200,"body_lines":["x"]}]}`},
		{"unknown_lure_field", `{"version":1,"lures":[{"id":"a","path":"/.env","method":"GET","status":200,"extra":1,"body_lines":["x"]}]}`},
		{"truncated_json", `{"version":1,"lures":[{"id":"a"`},
		{"trailing_garbage", validObj + ` garbage`},
		{"trailing_second_object", validObj + `{}`},
	}
	for _, tc := range cases {
		if _, err := LoadLuresConfig(writeTempConfig(t, tc.raw)); err == nil {
			t.Errorf("%s: expected error, got nil", tc.name)
		}
	}
}

func TestLuresConfigValidationErrors(t *testing.T) {
	base := func() *LuresConfig {
		return &LuresConfig{
			Version: 1,
			Lures: []LureDef{{
				ID: "a", Path: "/.env", Method: "GET", Status: 200,
				Canary: CanaryConfig{Inject: true, Placeholder: "{{TOK}}"}, BodyLines: []string{"K={{TOK}}"},
			}},
		}
	}
	cases := []struct {
		name   string
		mutate func(*LuresConfig)
	}{
		{"version_0", func(c *LuresConfig) { c.Version = 0 }},
		{"version_2", func(c *LuresConfig) { c.Version = 2 }},
		{"empty_lures", func(c *LuresConfig) { c.Lures = nil }},
		{"empty_id", func(c *LuresConfig) { c.Lures[0].ID = "" }},
		{"duplicate_id", func(c *LuresConfig) {
			b := c.Lures[0]
			b.Path = "/other"
			c.Lures = append(c.Lures, b)
		}},
		{"duplicate_method_path", func(c *LuresConfig) {
			b := c.Lures[0]
			b.ID = "b"
			c.Lures = append(c.Lures, b)
		}},
		{"path_missing_slash", func(c *LuresConfig) { c.Lures[0].Path = "env" }},
		{"path_traversal", func(c *LuresConfig) { c.Lures[0].Path = "/a/../b" }},
		{"path_query_string", func(c *LuresConfig) { c.Lures[0].Path = "/.env?x=1" }},
		{"path_backtick", func(c *LuresConfig) { c.Lures[0].Path = "/a`b" }},
		{"path_healthz_reserved", func(c *LuresConfig) { c.Lures[0].Path = "/healthz" }},
		{"ttl_negative", func(c *LuresConfig) { c.Defaults.CanaryTTLHours = -1 }},
		{"ttl_too_small_1", func(c *LuresConfig) { c.Defaults.CanaryTTLHours = 1 }},
		{"ttl_too_small_23", func(c *LuresConfig) { c.Defaults.CanaryTTLHours = 23 }},
		{"ttl_too_large", func(c *LuresConfig) { c.Defaults.CanaryTTLHours = 2161 }},
		{"depth_negative", func(c *LuresConfig) { c.Defaults.LabyrinthDepthCap = -1 }},
		{"depth_too_large", func(c *LuresConfig) { c.Defaults.LabyrinthDepthCap = 21 }},
		{"method_delete", func(c *LuresConfig) { c.Lures[0].Method = "DELETE" }},
		{"method_lowercase", func(c *LuresConfig) { c.Lures[0].Method = "get" }},
		{"status_199", func(c *LuresConfig) { c.Lures[0].Status = 199 }},
		{"status_600", func(c *LuresConfig) { c.Lures[0].Status = 600 }},
		{"empty_body_lines", func(c *LuresConfig) { c.Lures[0].BodyLines = nil }},
		{"empty_placeholder", func(c *LuresConfig) { c.Lures[0].Canary.Placeholder = "" }},
		{"missing_placeholder_in_body", func(c *LuresConfig) { c.Lures[0].BodyLines = []string{"NO_TOKEN_HERE"} }},
		{"body_exceeds_64kib", func(c *LuresConfig) {
			c.Lures[0].Canary.Inject = false
			c.Lures[0].BodyLines = []string{strings.Repeat("x", maxLureBodyBytes+1)}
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

func TestLuresConfigCustomCapAndEmptyContentType(t *testing.T) {
	cfg := &LuresConfig{Version: 1}
	for i := 0; i < maxCustomLures+1; i++ {
		cfg.Lures = append(cfg.Lures, LureDef{
			ID: fmt.Sprintf("custom-%d", i), Path: fmt.Sprintf("/c/%d", i),
			Method: "GET", Status: 200, BodyLines: []string{"ok"},
		})
	}
	if err := cfg.Validate(); err == nil {
		t.Fatal("expected error when custom lures exceed 252")
	}

	// Omitting both Defaults.ContentType and Lure.ContentType must succeed.
	minimal := &LuresConfig{
		Version: 1,
		Lures: []LureDef{{
			ID: "min", Path: "/probe", Method: "GET", Status: 200, BodyLines: []string{"ok"},
		}},
	}
	if err := minimal.Validate(); err != nil {
		t.Fatalf("minimal config without content_type should be valid: %v", err)
	}
}

func TestServeHTTPCustomLuresAndHead(t *testing.T) {
	cfg := &LuresConfig{
		Version: 1,
		Lures: []LureDef{
			{
				ID: "aws-creds", Path: "/.aws/credentials", Method: "GET", Status: 200,
				ContentType: "text/plain; charset=utf-8",
				Canary:      CanaryConfig{Inject: true, Placeholder: "{{CANARY_TOKEN}}"},
				BodyLines:   []string{"[default]", "aws_secret_access_key={{CANARY_TOKEN}}"},
			},
			{
				ID: "head-probe", Path: "/health-internal", Method: "HEAD", Status: 200,
				ContentType: "application/json",
				BodyLines:   []string{"{}"},
			},
		},
	}
	if err := cfg.Validate(); err != nil {
		t.Fatal(err)
	}
	srv := server{
		keys:    k,
		edgeKey: "edge-edge-edge-edge-edge-edge-edge",
		alerts:  newAggregator(),
		lab:     newLabyrinth(k),
		lures:   compileLures(cfg),
	}

	// Custom GET lure injects valid canary token that triggers replay + labyrinth.
	w := httptest.NewRecorder()
	r := httptest.NewRequest(http.MethodGet, "/.aws/credentials", nil)
	r.RemoteAddr = "10.0.0.8:1234"
	srv.ServeHTTP(w, r)
	if w.Code != 200 || !strings.Contains(w.Header().Get("Content-Type"), "text/plain") {
		t.Fatalf("unexpected custom GET response: code=%d ct=%q", w.Code, w.Header().Get("Content-Type"))
	}
	tok := strings.TrimSpace(strings.TrimPrefix(strings.Split(w.Body.String(), "\n")[1], "aws_secret_access_key="))
	if len(tok) != 32 {
		t.Fatalf("expected 32-char canary token, got %q", tok)
	}
	wReplay := httptest.NewRecorder()
	rReplay := httptest.NewRequest(http.MethodGet, k.prefix()+"/v1/users", nil)
	rReplay.RemoteAddr = "10.0.0.8:1234"
	rReplay.Header.Set("Authorization", "Bearer "+tok)
	srv.ServeHTTP(wReplay, rReplay)
	if wReplay.Body.Len() < minLabyrinthBytes {
		t.Fatalf("expected labyrinth response on replay, got %d bytes", wReplay.Body.Len())
	}

	// HEAD lure sets Content-Type and Status without writing any response body.
	wHead := httptest.NewRecorder()
	rHead := httptest.NewRequest(http.MethodHead, "/health-internal", nil)
	rHead.RemoteAddr = "10.0.0.8:1234"
	srv.ServeHTTP(wHead, rHead)
	if wHead.Code != 200 || wHead.Header().Get("Content-Type") != "application/json" || wHead.Body.Len() != 0 {
		t.Fatalf("unexpected HEAD response: code=%d ct=%q bodyLen=%d", wHead.Code, wHead.Header().Get("Content-Type"), wHead.Body.Len())
	}
}

func TestLureDefaultsHelpersAndBounds(t *testing.T) {
	var nilCfg *LuresConfig
	if nilCfg.CanaryMaxAgeDays() != 30 || nilCfg.EffectiveDepthCap() != 20 {
		t.Fatalf("nil config defaults mismatch: days=%d depth=%d", nilCfg.CanaryMaxAgeDays(), nilCfg.EffectiveDepthCap())
	}
	cases := []struct {
		ttl, wantDays, cap int
		wantCap            uint8
	}{{0, 30, 0, 20}, {24, 1, 1, 1}, {25, 2, 3, 3}, {720, 30, 20, 20}, {2160, 90, 10, 10}}
	for _, tc := range cases {
		cfg := &LuresConfig{
			Version:  1,
			Defaults: LureDefaults{CanaryTTLHours: tc.ttl, LabyrinthDepthCap: tc.cap},
			Lures:    []LureDef{{ID: "a", Path: "/probe", Method: "GET", Status: 200, BodyLines: []string{"ok"}}},
		}
		if err := cfg.Validate(); err != nil {
			t.Fatalf("ttl=%d cap=%d expected valid, got: %v", tc.ttl, tc.cap, err)
		}
		if cfg.CanaryMaxAgeDays() != tc.wantDays || cfg.EffectiveDepthCap() != tc.wantCap {
			t.Fatalf("ttl=%d cap=%d got days=%d depth=%d", tc.ttl, tc.cap, cfg.CanaryMaxAgeDays(), cfg.EffectiveDepthCap())
		}
	}
}
