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
