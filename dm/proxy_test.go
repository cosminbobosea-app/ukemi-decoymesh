package main

import (
	"strings"
	"testing"
)

func TestSelectProxyMode(t *testing.T) {
	okCases := []struct {
		nginx, caddy, traefik bool
		want                  string
	}{
		{false, false, false, ""},
		{true, false, false, "nginx"},
		{false, true, false, "caddy"},
		{false, false, true, "traefik"},
	}
	for _, tc := range okCases {
		got, err := selectProxyMode(tc.nginx, tc.caddy, tc.traefik)
		if err != nil || got != tc.want {
			t.Fatalf("selectProxyMode(%v,%v,%v) = (%q, %v), want (%q, nil)", tc.nginx, tc.caddy, tc.traefik, got, err, tc.want)
		}
	}
	errCases := [][3]bool{
		{true, true, false},
		{true, false, true},
		{false, true, true},
		{true, true, true},
	}
	for _, tc := range errCases {
		if got, err := selectProxyMode(tc[0], tc[1], tc[2]); err == nil {
			t.Fatalf("selectProxyMode(%v,%v,%v) = %q, expected mutual exclusivity error", tc[0], tc[1], tc[2], got)
		}
	}
}

func TestRenderCaddyConfEnforceShadowAndRotation(t *testing.T) {
	newP, oldP := "/mesh-new11111", "/mesh-old22222"
	cfg := &LuresConfig{
		Version: 1,
		Lures: []LureDef{
			{ID: "wp", Path: "/wp-login.php", Method: "GET", Status: 200, BodyLines: []string{"x"}},
			{ID: "env", Path: "/.env", Method: "GET", Status: 200, BodyLines: []string{"x"}},
			{ID: "aws-get", Path: "/.aws/credentials", Method: "GET", Status: 200, BodyLines: []string{"x"}},
			{ID: "aws-head", Path: "/.aws/credentials", Method: "HEAD", Status: 200, BodyLines: []string{"x"}},
			{ID: "under-new", Path: newP + "/sub", Method: "GET", Status: 200, BodyLines: []string{"x"}},
			{ID: "under-old", Path: oldP + "/sub", Method: "GET", Status: 200, BodyLines: []string{"x"}},
		},
	}

	// Default nil config enforce mode.
	defEnforce, err := RenderCaddyConf(newP, nil, false)
	if err != nil {
		t.Fatalf("RenderCaddyConf(nil, enforce) failed: %v", err)
	}
	for _, want := range []string{
		":{$LISTEN_PORT} {",
		"rate-limiting plugin for edge 429",
		"path /.env /.git/config " + newP + "/*",
		"max_size 64KB",
		"reverse_proxy {$DECOY_ADDR}",
		"header_up X-Edge-Key {$EDGE_KEY}",
		"header_up X-Real-IP {remote_host}",
		"header_up -Cookie",
		"dial_timeout 1s",
		"response_header_timeout 5s",
		"handle_errors {",
		"@upstream_err {",
		"in [502, 503, 504]",
		"== 429",
		`{"status":"rate_limited","items":[]}`,
		"reverse_proxy {$APP_ADDR}",
	} {
		if !strings.Contains(defEnforce, want) {
			t.Fatalf("caddy enforce missing %q\n%s", want, defEnforce)
		}
	}
	if strings.Count(defEnforce, "path /.env /.git/config "+newP+"/*") != 3 {
		t.Fatalf("expected decoy path matcher in @decoy, @upstream_err, and @rate_limited\n%s", defEnforce)
	}
	if strings.Contains(defEnforce, "/healthz") {
		t.Fatalf("caddy config must never route /healthz\n%s", defEnforce)
	}
	if !strings.Contains(defEnforce, "\thandle @decoy {") || strings.Contains(defEnforce, "\n    ") {
		t.Fatalf("caddy config must use canonical tab indentation\n%s", defEnforce)
	}

	// Custom config + dual prefixes enforce mode (deduplicated, sorted, skipping subpaths).
	rotEnforce, err := renderCaddyConfWithPrefixes([]string{newP, oldP}, cfg, false)
	if err != nil {
		t.Fatalf("renderCaddyConfWithPrefixes(custom, enforce) failed: %v", err)
	}
	wantMatcher := "path /.aws/credentials /.env /wp-login.php " + newP + "/* " + oldP + "/*"
	if !strings.Contains(rotEnforce, wantMatcher) {
		t.Fatalf("caddy dual-prefix matcher mismatch, want %q\n%s", wantMatcher, rotEnforce)
	}

	// Shadow mode with dual prefixes must never leak DECOY_ADDR, EDGE_KEY, or @rate_limited.
	rotShadow, err := renderCaddyConfWithPrefixes([]string{newP, oldP}, cfg, true)
	if err != nil {
		t.Fatalf("renderCaddyConfWithPrefixes(custom, shadow) failed: %v", err)
	}
	for _, want := range []string{wantMatcher, "log_append decoy_shadow true", "reverse_proxy {$APP_ADDR}"} {
		if !strings.Contains(rotShadow, want) {
			t.Fatalf("caddy shadow missing %q\n%s", want, rotShadow)
		}
	}
	for _, forbid := range []string{"DECOY_ADDR", "EDGE_KEY", "@rate_limited", "handle_errors"} {
		if strings.Contains(rotShadow, forbid) {
			t.Fatalf("caddy shadow must not contain %q\n%s", forbid, rotShadow)
		}
	}

	// Fail-fast on empty prefixes or unsafe config.
	if _, err := renderCaddyConfWithPrefixes(nil, nil, false); err == nil {
		t.Fatal("expected error for empty prefixes")
	}
	badCfg := &LuresConfig{Version: 1, Lures: []LureDef{{ID: "b", Path: "/a`b", Method: "GET", Status: 200, BodyLines: []string{"x"}}}}
	if _, err := RenderCaddyConf(newP, badCfg, false); err == nil {
		t.Fatal("expected error for unsafe backtick path in RenderCaddyConf")
	}
}

func TestRenderTraefikConfEnforceShadowRotationAndYAML(t *testing.T) {
	newP, oldP := "/mesh-new11111", "/mesh-old22222"
	cfg := &LuresConfig{
		Version: 1,
		Lures: []LureDef{
			{ID: "wp", Path: "/wp-login.php", Method: "GET", Status: 200, BodyLines: []string{"x"}},
			{ID: "env", Path: "/.env", Method: "GET", Status: 200, BodyLines: []string{"x"}},
			{ID: "aws-get", Path: "/.aws/credentials", Method: "GET", Status: 200, BodyLines: []string{"x"}},
			{ID: "aws-head", Path: "/.aws/credentials", Method: "HEAD", Status: 200, BodyLines: []string{"x"}},
			{ID: "under-new", Path: newP + "/sub", Method: "GET", Status: 200, BodyLines: []string{"x"}},
		},
	}

	defEnforce, err := RenderTraefikConf(newP, nil, false)
	if err != nil {
		t.Fatalf("RenderTraefikConf(nil, enforce) failed: %v", err)
	}
	for _, want := range []string{
		"rule: \"Path(`/.env`) || Path(`/.git/config`) || PathPrefix(`" + newP + "/`)\"",
		"priority: 100",
		"- decoy-ratelimit",
		"- decoy-buffering",
		"- decoy-headers",
		"service: decoy",
		"priority: 1",
		"average: 5",
		"burst: 20",
		"maxRequestBodyBytes: 65536",
		`X-Edge-Key: "${EDGE_KEY}"`,
		`X-Real-IP: ""`,
		`Cookie: ""`,
		`url: "http://${APP_ADDR}"`,
		"failover:",
		"service: decoy-backend",
		"fallback: app",
		"decoy-backend:",
		`url: "http://${DECOY_ADDR}"`,
		`path: "/healthz"`,
		`interval: "2s"`,
		`timeout: "1s"`,
	} {
		if !strings.Contains(defEnforce, want) {
			t.Fatalf("traefik enforce missing %q\n%s", want, defEnforce)
		}
	}

	rotEnforce, err := renderTraefikConfWithPrefixes([]string{newP, oldP}, cfg, false)
	if err != nil {
		t.Fatalf("renderTraefikConfWithPrefixes(custom, enforce) failed: %v", err)
	}
	wantRule := "rule: \"Path(`/.aws/credentials`) || Path(`/.env`) || Path(`/wp-login.php`) || PathPrefix(`" + newP + "/`) || PathPrefix(`" + oldP + "/`)\""
	if !strings.Contains(rotEnforce, wantRule) {
		t.Fatalf("traefik dual-prefix rule mismatch, want %q\n%s", wantRule, rotEnforce)
	}

	rotShadow, err := renderTraefikConfWithPrefixes([]string{newP, oldP}, cfg, true)
	if err != nil {
		t.Fatalf("renderTraefikConfWithPrefixes(custom, shadow) failed: %v", err)
	}
	if !strings.Contains(rotShadow, wantRule) || !strings.Contains(rotShadow, "service: app") {
		t.Fatalf("traefik shadow missing expected router/service\n%s", rotShadow)
	}
	for _, forbid := range []string{"DECOY_ADDR", "EDGE_KEY", "rateLimit", "middlewares:", "service: decoy", "failover:", "decoy-backend", "/healthz"} {
		if strings.Contains(rotShadow, forbid) {
			t.Fatalf("traefik shadow must not contain %q\n%s", forbid, rotShadow)
		}
	}

	// Verify 0 tabs and valid 2-space YAML indentation on all rendered Traefik configs.
	for name, doc := range map[string]string{"default": defEnforce, "rotEnforce": rotEnforce, "rotShadow": rotShadow} {
		if strings.Contains(doc, "\t") {
			t.Fatalf("traefik %s contains tab character", name)
		}
		for i, line := range strings.Split(strings.TrimSuffix(doc, "\n"), "\n") {
			spaces := len(line) - len(strings.TrimLeft(line, " "))
			if spaces%2 != 0 {
				t.Fatalf("traefik %s line %d has odd indentation (%d): %q", name, i+1, spaces, line)
			}
		}
	}

	if _, err := renderTraefikConfWithPrefixes(nil, nil, false); err == nil {
		t.Fatal("expected error for empty prefixes")
	}
	badCfg := &LuresConfig{Version: 1, Lures: []LureDef{{ID: "b", Path: "/a`b", Method: "GET", Status: 200, BodyLines: []string{"x"}}}}
	if _, err := RenderTraefikConf(newP, badCfg, false); err == nil {
		t.Fatal("expected error for unsafe backtick path in RenderTraefikConf")
	}
}
