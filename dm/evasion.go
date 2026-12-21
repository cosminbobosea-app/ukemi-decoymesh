package main

import (
	"fmt"
	"net/http"
	"sort"
	"strings"
)

const (
	maxRoutePrefixLen  = 24
	maxTokenPrefixLen  = 16
	maxResponseHeaders = 8
	maxHeaderNameLen   = 64
	maxHeaderValLen    = 256
	maxRequestTokenLen = 128
)

var reservedRoutePrefixes = map[string]bool{
	"healthz":  true,
	"metrics":  true,
	"internal": true,
}

var forbiddenResponseHeaders = map[string]bool{
	"set-cookie":          true,
	"transfer-encoding":   true,
	"content-length":      true,
	"connection":          true,
	"keep-alive":          true,
	"proxy-authenticate":  true,
	"proxy-authorization": true,
	"te":                  true,
	"trailer":             true,
	"upgrade":             true,
	"host":                true,
	"content-type":        true,
	"cache-control":       true,
	"location":            true,
}

type evasionConfig struct {
	routePrefix string
	tokenPrefix string
	respHeaders map[string]string
}

func (c *LuresConfig) EffectiveRoutePrefix() string {
	if c == nil {
		return ""
	}
	return c.RoutePrefix
}

func (c *LuresConfig) evasion() evasionConfig {
	if c == nil {
		return evasionConfig{}
	}
	var hdrs map[string]string
	if len(c.ResponseHeaders) > 0 {
		hdrs = make(map[string]string, len(c.ResponseHeaders))
		for k, v := range c.ResponseHeaders {
			hdrs[k] = v
		}
	}
	return evasionConfig{
		routePrefix: c.RoutePrefix,
		tokenPrefix: c.TokenPrefix,
		respHeaders: hdrs,
	}
}

func hasUnsafeNginxChar(p string) bool {
	for _, r := range p {
		if r < 0x21 || r > 0x7e || strings.ContainsRune(";{}\"'\\$#`", r) {
			return true
		}
	}
	return false
}

func validateRoutePrefix(rp string) error {
	if rp == "" {
		return nil
	}
	if len(rp) < 2 || len(rp) > maxRoutePrefixLen {
		return fmt.Errorf("route_prefix length %d out of range (2..%d)", len(rp), maxRoutePrefixLen)
	}
	if reservedRoutePrefixes[rp] || strings.Contains(rp, "--") {
		return fmt.Errorf("route_prefix %q is reserved or contains '--'", rp)
	}
	for i := 0; i < len(rp); i++ {
		c := rp[i]
		isAlnum := (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9')
		if (i == 0 || i == len(rp)-1) && !isAlnum {
			return fmt.Errorf("route_prefix %q must start and end with [a-z0-9]", rp)
		}
		if !isAlnum && c != '-' {
			return fmt.Errorf("route_prefix %q contains invalid character %q", rp, c)
		}
	}
	return nil
}

func validateTokenPrefix(tp string) error {
	if tp == "" {
		return nil
	}
	if len(tp) > maxTokenPrefixLen {
		return fmt.Errorf("token_prefix length %d exceeds maximum of %d", len(tp), maxTokenPrefixLen)
	}
	for i := 0; i < len(tp); i++ {
		c := tp[i]
		ok := (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
			(c >= '0' && c <= '9') || c == '_' || c == '-'
		if !ok {
			return fmt.Errorf("token_prefix %q contains invalid character %q", tp, c)
		}
	}
	return nil
}

func validateResponseHeaders(headers map[string]string) error {
	if len(headers) > maxResponseHeaders {
		return fmt.Errorf("response_headers exceeds maximum of %d entries", maxResponseHeaders)
	}
	for name, val := range headers {
		if len(name) == 0 || len(name) > maxHeaderNameLen {
			return fmt.Errorf("response_headers: invalid header name length %q", name)
		}
		for i := 0; i < len(name); i++ {
			c := name[i]
			ok := (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
				(c >= '0' && c <= '9') || c == '-'
			if !ok {
				return fmt.Errorf("response_headers: invalid header name %q", name)
			}
		}
		if forbiddenResponseHeaders[strings.ToLower(name)] {
			return fmt.Errorf("response_headers: header %q is not allowed", name)
		}
		if len(val) == 0 || len(val) > maxHeaderValLen {
			return fmt.Errorf("response_headers: header %q value length %d out of range (1..%d)", name, len(val), maxHeaderValLen)
		}
		for i := 0; i < len(val); i++ {
			if val[i] < 0x20 || val[i] > 0x7e {
				return fmt.Errorf("response_headers: header %q contains non-printable or control byte", name)
			}
		}
	}
	return nil
}

// validateEvasionConfig enforces strict allowlists on pre-replay anti-fingerprinting settings.
func validateEvasionConfig(routePrefix, tokenPrefix string, headers map[string]string) error {
	if err := validateRoutePrefix(routePrefix); err != nil {
		return err
	}
	if err := validateTokenPrefix(tokenPrefix); err != nil {
		return err
	}
	return validateResponseHeaders(headers)
}

func validateLuresExtensions(c *LuresConfig, seenID map[string]struct{}, customCount int) error {
	if err := validateEvasionConfig(c.RoutePrefix, c.TokenPrefix, c.ResponseHeaders); err != nil {
		return err
	}
	return validateSeededSources(c.SeededSources, seenID, customCount)
}

func effectivePrefix(rawPrefix, routePrefix string) string {
	if routePrefix != "" && strings.HasPrefix(rawPrefix, "/mesh-") {
		return "/" + routePrefix + "-" + rawPrefix[len("/mesh-"):]
	}
	return rawPrefix
}

func effectivePrefixes(rawPrefixes []string, routePrefix string) []string {
	if routePrefix == "" {
		return rawPrefixes
	}
	out := make([]string, len(rawPrefixes))
	for i, p := range rawPrefixes {
		out[i] = effectivePrefix(p, routePrefix)
	}
	return out
}

func formatCanaryToken(raw, tokenPrefix string) string {
	if raw == "" || tokenPrefix == "" {
		return raw
	}
	return tokenPrefix + raw
}

func stripTokenPrefix(tok, tokenPrefix string) string {
	if tokenPrefix != "" && strings.HasPrefix(tok, tokenPrefix) {
		return tok[len(tokenPrefix):]
	}
	return tok
}

func applyResponseHeaders(w http.ResponseWriter, headers map[string]string) {
	if len(headers) == 0 {
		return
	}
	keys := make([]string, 0, len(headers))
	for k := range headers {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	h := w.Header()
	for _, k := range keys {
		h.Set(k, headers[k])
	}
}

func renderProxyConfig(mode string, prefixes []string, cfg *LuresConfig, shadow bool) (string, error) {
	switch mode {
	case "nginx":
		return renderNginxConfWithPrefixes(prefixes, cfg, shadow)
	case "caddy":
		return renderCaddyConfWithPrefixes(prefixes, cfg, shadow)
	case "traefik":
		return renderTraefikConfWithPrefixes(prefixes, cfg, shadow)
	default:
		return "", fmt.Errorf("unknown proxy mode %q", mode)
	}
}
