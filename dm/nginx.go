package main

import (
	"fmt"
	"strings"
)

func resolveProxyPaths(prefixes []string, cfg *LuresConfig) ([]string, error) {
	if len(prefixes) == 0 {
		return nil, fmt.Errorf("at least one internal prefix is required")
	}
	for _, pref := range prefixes {
		if !strings.HasPrefix(pref, "/") || len(pref) < 2 {
			return nil, fmt.Errorf("invalid internal prefix %q", pref)
		}
	}
	if cfg == nil {
		return []string{"/.env", "/.git/config"}, nil
	}
	if err := cfg.Validate(); err != nil {
		return nil, err
	}
	unique := cfg.UniquePaths()
	paths := make([]string, 0, len(unique))
	for _, p := range unique {
		if !hasAnyPrefix(p, prefixes) {
			paths = append(paths, p)
		}
	}
	return paths, nil
}

func nginxLocationBody(shadow, intercept bool) string {
	return nginxLocationBodyWithZone(shadow, intercept, "decoy")
}

func nginxLocationBodyWithZone(shadow, intercept bool, zone string) string {
	if shadow {
		return "        access_log /var/log/nginx/decoy_shadow.log combined;\n        proxy_pass http://app;\n        proxy_set_header Host $host;\n    }\n"
	}
	ic := ""
	if intercept {
		ic = "        proxy_intercept_errors on;\n"
	}
	return fmt.Sprintf("        limit_req zone=%s burst=20 nodelay;\n        limit_req_status 429;\n        client_max_body_size 64k;\n", zone) + ic +
		"        error_page 429 = @devnull;   # excess decoy traffic: static Nginx response\n        error_page 502 503 504 = @app;   # sidecar down: fall back to app\n" +
		"        proxy_pass http://decoy;\n        proxy_set_header Host $host;\n        proxy_set_header Cookie \"\";\n        proxy_set_header X-Real-IP $remote_addr;\n" +
		"        proxy_set_header X-Edge-Key \"${EDGE_KEY}\";\n        proxy_connect_timeout 1s;\n        proxy_read_timeout 5s;\n    }\n"
}

// nginxConf: in shadow mode routes still go to the app; only status is logged.
func nginxConf(prefix string, shadow bool) string {
	return nginxConfWithPrefixes([]string{prefix}, shadow)
}

func nginxConfWithPrefixes(prefixes []string, shadow bool) string {
	loc := fmt.Sprintf("    location ~ ^(/\\.env$|/\\.git/config$|%s/) {\n%s", strings.Join(prefixes, "/|"), nginxLocationBody(shadow, !shadow))
	devnull := ""
	if !shadow {
		devnull = "    location @devnull { default_type application/json; return 429 '{\"status\":\"rate_limited\",\"items\":[]}'; }\n"
	}
	return "limit_req_zone $binary_remote_addr zone=decoy:10m rate=5r/s;\nupstream app   { server ${APP_ADDR}; }\nupstream decoy { server ${DECOY_ADDR}; }\nserver {\n    listen ${LISTEN_PORT};\n    location / { proxy_pass http://app; proxy_set_header Host $host; }\n    location @app { proxy_pass http://app; proxy_set_header Host $host; }\n" + devnull + loc + "}\n"
}

// RenderNginxConf renders Nginx config; nil cfg preserves v1.0-v1.3 output verbatim except proxy_intercept_errors.
func RenderNginxConf(prefix string, cfg *LuresConfig, shadow bool) (string, error) {
	return renderNginxConfWithPrefixes([]string{prefix}, cfg, shadow)
}

func renderNginxConfWithPrefixes(prefixes []string, cfg *LuresConfig, shadow bool) (string, error) {
	if len(prefixes) == 0 {
		return "", fmt.Errorf("at least one internal prefix is required")
	}
	if cfg == nil {
		return nginxConfWithPrefixes(prefixes, shadow), nil
	}
	if err := cfg.Validate(); err != nil {
		return "", err
	}
	eff := effectivePrefixes(prefixes, cfg.EffectiveRoutePrefix())
	splitZones := (cfg.RoutePrefix != "" || len(cfg.SeededSources) > 0) && !shadow
	var b strings.Builder
	hdr := "upstream app   { server ${APP_ADDR}; }\nserver {\n    listen ${LISTEN_PORT};\n    location / { proxy_pass http://app; proxy_set_header Host $host; }\n    location @app { proxy_pass http://app; proxy_set_header Host $host; }\n"
	if !shadow {
		zones := "limit_req_zone $binary_remote_addr zone=decoy:10m rate=5r/s;\n"
		if splitZones {
			zones += "limit_req_zone $binary_remote_addr zone=decoy_replay:4m rate=10r/s;\n"
		}
		hdr = zones + "upstream decoy { server ${DECOY_ADDR}; }\n" + hdr +
			"    location @devnull { default_type application/json; return 429 '{\"status\":\"rate_limited\",\"items\":[]}'; }\n"
	}
	b.WriteString(hdr)
	body := nginxLocationBody(shadow, true)
	replayBody := body
	if splitZones {
		replayBody = nginxLocationBodyWithZone(shadow, true, "decoy_replay")
	}
	for _, p := range cfg.UniquePaths() {
		if !hasAnyPrefix(p, eff) {
			fmt.Fprintf(&b, "    location = %s {\n%s", p, body)
		}
	}
	for _, pref := range eff {
		fmt.Fprintf(&b, "    location ^~ %s/ {\n%s", pref, replayBody)
	}
	b.WriteString("}\n")
	return b.String(), nil
}
