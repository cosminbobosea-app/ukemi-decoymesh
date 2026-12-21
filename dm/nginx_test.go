package main

import (
	"strings"
	"testing"
)

func TestNginxConfEnforceDevnull(t *testing.T) {
	conf := nginxConf("/mesh-deadbeef", false)
	want := []string{
		`location @devnull { default_type application/json; return 429 '{"status":"rate_limited","items":[]}'; }`,
		`error_page 429 = @devnull;   # excess decoy traffic: static Nginx response`,
		`error_page 502 503 504 = @app;   # sidecar down: fall back to app`,
		`location ~ ^(/\.env$|/\.git/config$|/mesh-deadbeef/)`,
	}
	for _, line := range want {
		if !strings.Contains(conf, line) {
			t.Fatalf("enforce config missing %q\n%s", line, conf)
		}
	}
	if strings.Contains(conf, "error_page 429 502") {
		t.Fatalf("enforce config must not route 429 to @app\n%s", conf)
	}
	// Verify @devnull never proxies to app or decoy.
	for _, line := range strings.Split(conf, "\n") {
		if strings.Contains(line, "location @devnull") && strings.Contains(line, "proxy_pass") {
			t.Fatalf("@devnull must return statically without proxy_pass: %q", line)
		}
	}
}

func TestNginxConfShadowUnchanged(t *testing.T) {
	conf := nginxConf("/mesh-deadbeef", true)
	if !strings.Contains(conf, "access_log /var/log/nginx/decoy_shadow.log combined;") {
		t.Fatalf("shadow config missing shadow access_log\n%s", conf)
	}
	if strings.Contains(conf, "@devnull") || strings.Contains(conf, "limit_req zone=decoy") {
		t.Fatalf("shadow config must not enable @devnull or limit_req\n%s", conf)
	}
}

func TestRenderNginxConfBackwardCompatible(t *testing.T) {
	prefix := "/mesh-deadbeef"
	for _, shadow := range []bool{false, true} {
		if got, want := RenderNginxConf(prefix, nil, shadow), nginxConf(prefix, shadow); got != want {
			t.Fatalf("nil cfg (shadow=%v) changed default output", shadow)
		}
	}
}

func TestRenderNginxConfCustomDedupSortAndModes(t *testing.T) {
	prefix := "/mesh-deadbeef"
	cfg := &LuresConfig{
		Version: 1,
		Lures: []LureDef{
			{ID: "wp", Path: "/wp-login.php", Method: "GET", Status: 200, BodyLines: []string{"x"}},
			{ID: "aws-get", Path: "/.aws/credentials", Method: "GET", Status: 200, BodyLines: []string{"x"}},
			{ID: "aws-head", Path: "/.aws/credentials", Method: "HEAD", Status: 200, BodyLines: []string{"x"}},
			{ID: "inside-prefix", Path: prefix + "/custom", Method: "GET", Status: 200, BodyLines: []string{"x"}},
		},
	}
	if err := cfg.Validate(); err != nil {
		t.Fatalf("unexpected validation error: %v", err)
	}

	enforce := RenderNginxConf(prefix, cfg, false)
	if strings.Count(enforce, "location = /.aws/credentials {") != 1 {
		t.Fatalf("expected exactly one deduplicated location for /.aws/credentials\n%s", enforce)
	}
	if strings.Contains(enforce, "location ~ ") {
		t.Fatalf("custom config must use exact-match locations, not regex ~\n%s", enforce)
	}
	if strings.Contains(enforce, "location = "+prefix+"/custom") {
		t.Fatalf("paths under built-in prefix must not emit duplicate exact blocks\n%s", enforce)
	}
	iAWS := strings.Index(enforce, "location = /.aws/credentials {")
	iWP := strings.Index(enforce, "location = /wp-login.php {")
	if iAWS < 0 || iWP < 0 || iAWS > iWP {
		t.Fatalf("expected deterministic alphabetical order (/.aws/credentials before /wp-login.php)\n%s", enforce)
	}
	for _, want := range []string{
		"proxy_intercept_errors on;",
		"error_page 429 = @devnull;",
		"error_page 502 503 504 = @app;",
		`proxy_set_header X-Edge-Key "${EDGE_KEY}";`,
		"proxy_pass http://${DECOY_ADDR};",
		"location ^~ /mesh-deadbeef/ {",
	} {
		if !strings.Contains(enforce, want) {
			t.Fatalf("enforce custom config missing %q\n%s", want, enforce)
		}
	}

	shadow := RenderNginxConf(prefix, cfg, true)
	for _, want := range []string{
		"location = /.aws/credentials {",
		"location = /wp-login.php {",
		"access_log /var/log/nginx/decoy_shadow.log combined;",
		"proxy_pass http://${APP_ADDR};",
	} {
		if !strings.Contains(shadow, want) {
			t.Fatalf("shadow custom config missing %q\n%s", want, shadow)
		}
	}
	if strings.Contains(shadow, "DECOY_ADDR") || strings.Contains(shadow, "http://decoy") || strings.Contains(shadow, "@devnull") {
		t.Fatalf("shadow custom config must never proxy to DECOY_ADDR or enable @devnull\n%s", shadow)
	}
}

func TestLuresConfigRejectsNginxInjectionPaths(t *testing.T) {
	badPaths := []string{
		"/a;return 200;",
		"/a{b}",
		"/a}b",
		"/a$var",
		`/a"b`,
		"/a'b",
		`/a\b`,
		"/a b",
		"/a\tb",
		"/a\nb",
		"/a\rb",
	}
	for _, p := range badPaths {
		cfg := &LuresConfig{
			Version: 1,
			Lures:   []LureDef{{ID: "bad", Path: p, Method: "GET", Status: 200, BodyLines: []string{"x"}}},
		}
		if err := cfg.Validate(); err == nil {
			t.Errorf("expected Validate() to reject unsafe Nginx path %q", p)
		}
	}
}
