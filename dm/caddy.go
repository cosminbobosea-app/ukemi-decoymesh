package main

import (
	"fmt"
	"strings"
)

// RenderCaddyConf renders a Caddyfile template for a single active internal prefix.
func RenderCaddyConf(prefix string, cfg *LuresConfig, shadow bool) (string, error) {
	return renderCaddyConfWithPrefixes([]string{prefix}, cfg, shadow)
}

func renderCaddyConfWithPrefixes(prefixes []string, cfg *LuresConfig, shadow bool) (string, error) {
	paths, err := resolveProxyPaths(prefixes, cfg)
	if err != nil {
		return "", err
	}
	matchers := make([]string, 0, len(paths)+len(prefixes))
	matchers = append(matchers, paths...)
	for _, pref := range prefixes {
		matchers = append(matchers, pref+"/*")
	}

	var b strings.Builder
	b.WriteString(":{$LISTEN_PORT} {\n")
	if shadow {
		b.WriteString("    log {\n        output file /var/log/caddy/decoy_shadow.log\n    }\n")
	}
	fmt.Fprintf(&b, "    @decoy {\n        path %s\n    }\n", strings.Join(matchers, " "))
	if shadow {
		b.WriteString("    handle @decoy {\n")
		b.WriteString("        log_append decoy_shadow true\n")
		b.WriteString("        reverse_proxy {$APP_ADDR}\n")
		b.WriteString("    }\n")
		b.WriteString("    handle {\n")
		b.WriteString("        reverse_proxy {$APP_ADDR}\n")
		b.WriteString("    }\n")
		b.WriteString("}\n")
		return b.String(), nil
	}

	b.WriteString("    # Note: standard Caddy requires an optional rate-limiting plugin for edge 429 enforcement.\n")
	b.WriteString("    handle @decoy {\n")
	b.WriteString("        request_body {\n")
	b.WriteString("            max_size 4KB\n")
	b.WriteString("        }\n")
	b.WriteString("        reverse_proxy {$DECOY_ADDR} {\n")
	b.WriteString("            header_up X-Edge-Key {$EDGE_KEY}\n")
	b.WriteString("            header_up X-Real-IP {remote_host}\n")
	b.WriteString("            header_up -Cookie\n")
	b.WriteString("            transport http {\n")
	b.WriteString("                dial_timeout 1s\n")
	b.WriteString("                response_header_timeout 5s\n")
	b.WriteString("            }\n")
	b.WriteString("        }\n")
	b.WriteString("    }\n")
	b.WriteString("    handle_errors {\n")
	b.WriteString("        @upstream_err {\n")
	fmt.Fprintf(&b, "            path %s\n", strings.Join(matchers, " "))
	b.WriteString("            expression {err.status_code} in [502, 503, 504]\n")
	b.WriteString("        }\n")
	b.WriteString("        handle @upstream_err {\n")
	b.WriteString("            reverse_proxy {$APP_ADDR}\n")
	b.WriteString("        }\n")
	b.WriteString("        @rate_limited expression {err.status_code} == 429\n")
	b.WriteString("        handle @rate_limited {\n")
	b.WriteString("            header Content-Type application/json\n")
	b.WriteString("            respond `{\"status\":\"rate_limited\",\"items\":[]}` 429\n")
	b.WriteString("        }\n")
	b.WriteString("    }\n")
	b.WriteString("    handle {\n")
	b.WriteString("        reverse_proxy {$APP_ADDR}\n")
	b.WriteString("    }\n")
	b.WriteString("}\n")
	return b.String(), nil
}
