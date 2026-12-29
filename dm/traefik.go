package main

import (
	"fmt"
	"strings"
)

// RenderTraefikConf renders a Traefik v3 dynamic file-provider YAML template.
func RenderTraefikConf(prefix string, cfg *LuresConfig, shadow bool) (string, error) {
	return renderTraefikConfWithPrefixes([]string{prefix}, cfg, shadow)
}

func renderTraefikConfWithPrefixes(prefixes []string, cfg *LuresConfig, shadow bool) (string, error) {
	eff := effectivePrefixes(prefixes, cfg.EffectiveRoutePrefix())
	paths, err := resolveProxyPaths(eff, cfg)
	if err != nil {
		return "", err
	}
	parts := make([]string, 0, len(paths)+len(eff))
	for _, p := range paths {
		parts = append(parts, fmt.Sprintf("Path(`%s`)", p))
	}
	for _, pref := range eff {
		parts = append(parts, fmt.Sprintf("PathPrefix(`%s/`)", pref))
	}
	rule := strings.Join(parts, " || ")

	var b strings.Builder
	b.WriteString("http:\n")
	b.WriteString("  routers:\n")
	b.WriteString("    decoy:\n")
	fmt.Fprintf(&b, "      rule: \"%s\"\n", rule)
	b.WriteString("      priority: 100\n")
	if shadow {
		b.WriteString("      # Shadow mode: filter Traefik access logs by router=decoy@file.\n")
		b.WriteString("      service: app\n")
		b.WriteString("    app:\n")
		b.WriteString("      rule: \"PathPrefix(`/`)\"\n")
		b.WriteString("      priority: 1\n")
		b.WriteString("      service: app\n")
		b.WriteString("  services:\n")
		b.WriteString("    app:\n")
		b.WriteString("      loadBalancer:\n")
		b.WriteString("        servers:\n")
		b.WriteString("          - url: \"http://${APP_ADDR}\"\n")
		return b.String(), nil
	}

	b.WriteString("      middlewares:\n")
	b.WriteString("        - decoy-ratelimit\n")
	b.WriteString("        - decoy-buffering\n")
	b.WriteString("        - decoy-headers\n")
	b.WriteString("      service: decoy\n")
	b.WriteString("    app:\n")
	b.WriteString("      rule: \"PathPrefix(`/`)\"\n")
	b.WriteString("      priority: 1\n")
	b.WriteString("      service: app\n")
	b.WriteString("  middlewares:\n")
	b.WriteString("    decoy-ratelimit:\n")
	b.WriteString("      rateLimit:\n")
	b.WriteString("        average: 5\n")
	b.WriteString("        burst: 20\n")
	b.WriteString("    decoy-buffering:\n")
	b.WriteString("      buffering:\n")
	b.WriteString("        maxRequestBodyBytes: 65536\n")
	b.WriteString("    decoy-headers:\n")
	b.WriteString("      headers:\n")
	b.WriteString("        customRequestHeaders:\n")
	b.WriteString("          X-Edge-Key: \"${EDGE_KEY}\"\n")
	b.WriteString("          X-Real-IP: \"\"\n")
	b.WriteString("          Cookie: \"\"\n")
	b.WriteString("  services:\n")
	b.WriteString("    app:\n")
	b.WriteString("      loadBalancer:\n")
	b.WriteString("        servers:\n")
	b.WriteString("          - url: \"http://${APP_ADDR}\"\n")
	b.WriteString("    decoy:\n")
	b.WriteString("      failover:\n")
	b.WriteString("        service: decoy-backend\n")
	b.WriteString("        fallback: app\n")
	b.WriteString("    decoy-backend:\n")
	b.WriteString("      loadBalancer:\n")
	b.WriteString("        healthCheck:\n")
	b.WriteString("          path: \"/healthz\"\n")
	b.WriteString("          interval: \"2s\"\n")
	b.WriteString("          timeout: \"1s\"\n")
	b.WriteString("        servers:\n")
	b.WriteString("          - url: \"http://${DECOY_ADDR}\"\n")
	return b.String(), nil
}
