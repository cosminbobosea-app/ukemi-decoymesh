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
	eff := effectivePrefixes(prefixes, cfg.EffectiveRoutePrefix())
	paths, err := resolveProxyPaths(eff, cfg)
	if err != nil {
		return "", err
	}
	matchers := make([]string, 0, len(paths)+len(eff))
	matchers = append(matchers, paths...)
	for _, pref := range eff {
		matchers = append(matchers, pref+"/*")
	}

	var b strings.Builder
	b.WriteString(":{$LISTEN_PORT} {\n")
	if shadow {
		b.WriteString("\tlog {\n\t\toutput file /var/log/caddy/decoy_shadow.log\n\t}\n")
	}
	fmt.Fprintf(&b, "\t@decoy {\n\t\tpath %s\n\t}\n", strings.Join(matchers, " "))
	if shadow {
		b.WriteString("\thandle @decoy {\n")
		b.WriteString("\t\tlog_append decoy_shadow true\n")
		b.WriteString("\t\treverse_proxy {$APP_ADDR}\n")
		b.WriteString("\t}\n")
		b.WriteString("\thandle {\n")
		b.WriteString("\t\treverse_proxy {$APP_ADDR}\n")
		b.WriteString("\t}\n")
		b.WriteString("}\n")
		return b.String(), nil
	}

	b.WriteString("\t# Note: standard Caddy requires an optional rate-limiting plugin for edge 429 enforcement.\n")
	b.WriteString("\thandle @decoy {\n")
	b.WriteString("\t\trequest_body {\n")
	b.WriteString("\t\t\tmax_size 64KB\n")
	b.WriteString("\t\t}\n")
	b.WriteString("\t\treverse_proxy {$DECOY_ADDR} {\n")
	b.WriteString("\t\t\theader_up X-Edge-Key {$EDGE_KEY}\n")
	b.WriteString("\t\t\theader_up X-Real-IP {remote_host}\n")
	b.WriteString("\t\t\theader_up -Cookie\n")
	b.WriteString("\t\t\ttransport http {\n")
	b.WriteString("\t\t\t\tdial_timeout 1s\n")
	b.WriteString("\t\t\t\tresponse_header_timeout 5s\n")
	b.WriteString("\t\t\t}\n")
	b.WriteString("\t\t}\n")
	b.WriteString("\t}\n")
	b.WriteString("\thandle_errors {\n")
	b.WriteString("\t\t@upstream_err {\n")
	fmt.Fprintf(&b, "\t\t\tpath %s\n", strings.Join(matchers, " "))
	b.WriteString("\t\t\texpression {err.status_code} in [502, 503, 504]\n")
	b.WriteString("\t\t}\n")
	b.WriteString("\t\thandle @upstream_err {\n")
	b.WriteString("\t\t\treverse_proxy {$APP_ADDR}\n")
	b.WriteString("\t\t}\n")
	b.WriteString("\t\t@rate_limited {\n")
	fmt.Fprintf(&b, "\t\t\tpath %s\n", strings.Join(matchers, " "))
	b.WriteString("\t\t\texpression {err.status_code} == 429\n")
	b.WriteString("\t\t}\n")
	b.WriteString("\t\thandle @rate_limited {\n")
	b.WriteString("\t\t\theader Content-Type application/json\n")
	b.WriteString("\t\t\trespond `{\"status\":\"rate_limited\",\"items\":[]}` 429\n")
	b.WriteString("\t\t}\n")
	b.WriteString("\t}\n")
	b.WriteString("\thandle {\n")
	b.WriteString("\t\treverse_proxy {$APP_ADDR}\n")
	b.WriteString("\t}\n")
	b.WriteString("}\n")
	return b.String(), nil
}
