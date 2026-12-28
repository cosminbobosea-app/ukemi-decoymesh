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
		got, err := RenderNginxConf(prefix, nil, shadow)
		if err != nil {
			t.Fatalf("nil cfg (shadow=%v) unexpected error: %v", shadow, err)
		}
		if want := nginxConf(prefix, shadow); got != want {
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
			{ID: "env", Path: "/.env", Method: "GET", Status: 200, BodyLines: []string{"x"}},
			{ID: "git", Path: "/.git/config", Method: "GET", Status: 200, BodyLines: []string{"x"}},
			{ID: "aws-get", Path: "/.aws/credentials", Method: "GET", Status: 200, BodyLines: []string{"x"}},
			{ID: "aws-head", Path: "/.aws/credentials", Method: "HEAD", Status: 200, BodyLines: []string{"x"}},
			{ID: "exact-prefix", Path: prefix, Method: "GET", Status: 200, BodyLines: []string{"x"}},
			{ID: "inside-prefix", Path: prefix + "/custom", Method: "GET", Status: 200, BodyLines: []string{"x"}},
		},
	}

	enforce, err := RenderNginxConf(prefix, cfg, false)
	if err != nil {
		t.Fatalf("enforce render failed: %v", err)
	}
	if strings.Count(enforce, "location = /.aws/credentials {") != 1 {
		t.Fatalf("expected exactly one deduplicated location for /.aws/credentials\n%s", enforce)
	}
	if strings.Contains(enforce, "location ~ ") {
		t.Fatalf("custom config must use exact-match locations, not regex ~\n%s", enforce)
	}
	if strings.Contains(enforce, "location = "+prefix+"/custom") {
		t.Fatalf("paths under built-in prefix must not emit duplicate exact blocks\n%s", enforce)
	}
	order := []string{
		"location = /.aws/credentials {",
		"location = /.env {",
		"location = /.git/config {",
		"location = " + prefix + " {",
		"location = /wp-login.php {",
	}
	prev := -1
	for _, blk := range order {
		idx := strings.Index(enforce, blk)
		if idx <= prev {
			t.Fatalf("expected alphabetical order at %q\n%s", blk, enforce)
		}
		prev = idx
	}
	for _, want := range []string{
		"upstream app   { server ${APP_ADDR}; }",
		"upstream decoy { server ${DECOY_ADDR}; }",
		"limit_req_zone $binary_remote_addr zone=decoy:10m rate=5r/s;",
		"limit_req zone=decoy burst=20 nodelay;",
		"limit_req_status 429;",
		"client_max_body_size 64k;",
		"proxy_intercept_errors on;",
		"error_page 429 = @devnull;",
		"error_page 502 503 504 = @app;",
		`proxy_set_header Cookie "";`,
		"proxy_set_header X-Real-IP $remote_addr;",
		`proxy_set_header X-Edge-Key "${EDGE_KEY}";`,
		"proxy_pass http://decoy;",
		"location ^~ /mesh-deadbeef/ {",
	} {
		if !strings.Contains(enforce, want) {
			t.Fatalf("enforce custom config missing %q\n%s", want, enforce)
		}
	}

	shadow, err := RenderNginxConf(prefix, cfg, true)
	if err != nil {
		t.Fatalf("shadow render failed: %v", err)
	}
	for _, want := range []string{
		"upstream app   { server ${APP_ADDR}; }",
		"location = /.aws/credentials {",
		"location = /.env {",
		"location = /.git/config {",
		"location = /wp-login.php {",
		"location ^~ /mesh-deadbeef/ {",
		"access_log /var/log/nginx/decoy_shadow.log combined;",
		"proxy_pass http://app;",
	} {
		if !strings.Contains(shadow, want) {
			t.Fatalf("shadow custom config missing %q\n%s", want, shadow)
		}
	}
	for _, forbid := range []string{
		"DECOY_ADDR", "http://decoy", "@devnull",
		"limit_req_zone", "limit_req zone=decoy", "X-Edge-Key", "proxy_intercept_errors",
	} {
		if strings.Contains(shadow, forbid) {
			t.Fatalf("shadow custom config must not contain %q\n%s", forbid, shadow)
		}
	}
}

func TestLuresConfigRejectsUnsafePathsStatusesAndUnvalidatedRender(t *testing.T) {
	badPaths := []string{
		"/", "//env", "/a//b",
		"/a;return 200;", "/a{b}", "/a}b", "/a$var",
		`/a"b`, "/a'b", `/a\b`, "/a#b",
		"/a b", "/a\tb", "/a\nb", "/a\rb",
		"/a\x00b", "/a\x1bb", "/a\x7fb", "/a\u200bb",
	}
	for _, p := range badPaths {
		cfg := &LuresConfig{
			Version: 1,
			Lures:   []LureDef{{ID: "bad", Path: p, Method: "GET", Status: 200, BodyLines: []string{"x"}}},
		}
		if err := cfg.Validate(); err == nil {
			t.Errorf("expected Validate() to reject unsafe path %q", p)
		}
		if _, err := RenderNginxConf("/mesh-deadbeef", cfg, false); err == nil {
			t.Errorf("expected RenderNginxConf() to reject unvalidated unsafe path %q", p)
		}
	}
	for _, st := range []int{429, 502, 503, 504} {
		cfg := &LuresConfig{
			Version: 1,
			Lures:   []LureDef{{ID: "bad-st", Path: "/probe", Method: "GET", Status: st, BodyLines: []string{"x"}}},
		}
		if err := cfg.Validate(); err == nil {
			t.Errorf("expected Validate() to reject proxy-reserved status %d", st)
		}
	}
}

func TestRenderNginxConfRotationDualPrefixes(t *testing.T) {
	newP, oldP := "/mesh-new11111", "/mesh-old22222"
	cfg := &LuresConfig{
		Version: 1,
		Lures: []LureDef{
			{ID: "env", Path: "/.env", Method: "GET", Status: 200, BodyLines: []string{"x"}},
			{ID: "under-new", Path: newP + "/sub", Method: "GET", Status: 200, BodyLines: []string{"x"}},
			{ID: "under-old", Path: oldP + "/sub", Method: "GET", Status: 200, BodyLines: []string{"x"}},
		},
	}

	for _, shadow := range []bool{false, true} {
		// Single prefix remains byte-for-byte identical to v1.4.0 for both nil and custom cfg.
		gotNil, err := renderNginxConfWithPrefixes([]string{newP}, nil, shadow)
		if err != nil || gotNil != nginxConf(newP, shadow) {
			t.Fatalf("1-prefix nil cfg (shadow=%v) changed output: err=%v", shadow, err)
		}
		wantCfg, err := RenderNginxConf(newP, cfg, shadow)
		if err != nil {
			t.Fatal(err)
		}
		gotCfg, err := renderNginxConfWithPrefixes([]string{newP}, cfg, shadow)
		if err != nil || gotCfg != wantCfg {
			t.Fatalf("1-prefix custom cfg (shadow=%v) changed output: err=%v", shadow, err)
		}

		// Two prefixes with cfg == nil route both prefixes in the regex location.
		rotNil, err := renderNginxConfWithPrefixes([]string{newP, oldP}, nil, shadow)
		if err != nil {
			t.Fatalf("2-prefix nil cfg (shadow=%v) failed: %v", shadow, err)
		}
		wantRegex := "location ~ ^(/\\.env$|/\\.git/config$|" + newP + "/|" + oldP + "/) {"
		if !strings.Contains(rotNil, wantRegex) {
			t.Fatalf("2-prefix nil cfg (shadow=%v) missing %q\n%s", shadow, wantRegex, rotNil)
		}

		// Two prefixes with cfg != nil emit both ^~ blocks and skip exact duplicates under either prefix.
		rotCfg, err := renderNginxConfWithPrefixes([]string{newP, oldP}, cfg, shadow)
		if err != nil {
			t.Fatalf("2-prefix custom cfg (shadow=%v) failed: %v", shadow, err)
		}
		for _, want := range []string{
			"location = /.env {",
			"location ^~ " + newP + "/ {",
			"location ^~ " + oldP + "/ {",
		} {
			if !strings.Contains(rotCfg, want) {
				t.Fatalf("2-prefix custom cfg (shadow=%v) missing %q\n%s", shadow, want, rotCfg)
			}
		}
		for _, dup := range []string{"location = " + newP + "/sub", "location = " + oldP + "/sub"} {
			if strings.Contains(rotCfg, dup) {
				t.Fatalf("2-prefix custom cfg (shadow=%v) emitted duplicate exact block %q\n%s", shadow, dup, rotCfg)
			}
		}
	}
}
