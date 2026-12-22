package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"sort"
	"strings"
	"time"
)

const (
	maxSeededSources    = 32
	defaultSeededSource = "seeded"
)

func isValidSeededName(s string) bool {
	if len(s) == 0 || len(s) > 64 {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		ok := (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
			(c >= '0' && c <= '9') || c == '_' || c == '-'
		if !ok {
			return false
		}
	}
	return true
}

// validateSeededSources enforces fail-fast bounds, naming, uniqueness, and byte-code budget.
func validateSeededSources(sources []string, seenID map[string]struct{}, customLureCount int) error {
	if sources == nil {
		return nil
	}
	if len(sources) == 0 {
		return errors.New("seeded_sources must not be empty when specified")
	}
	if len(sources) > maxSeededSources {
		return fmt.Errorf("seeded_sources exceeds maximum of %d entries", maxSeededSources)
	}
	if customLureCount+len(sources) > maxCustomLures {
		return fmt.Errorf("combined custom lures and seeded_sources exceed maximum of %d", maxCustomLures)
	}
	seen := make(map[string]struct{}, len(sources))
	for _, s := range sources {
		if !isValidSeededName(s) {
			return fmt.Errorf("seeded_sources: invalid source name %q", s)
		}
		if s == "mesh-api" || s == "custom" {
			return fmt.Errorf("seeded_sources: reserved source name %q", s)
		}
		if _, dup := seen[s]; dup {
			return fmt.Errorf("seeded_sources: duplicate source %q", s)
		}
		if _, clash := seenID[s]; clash {
			return fmt.Errorf("seeded_sources: source %q collides with lure id", s)
		}
		seen[s] = struct{}{}
	}
	return nil
}

// registerSeededSources assigns stable top-down byte codes (255, 254, ...) for seeded sources
// so adding new HTTP lures (4, 5, ...) never shifts existing planted canary codes.
func registerSeededSources(res *compiledLures, sources []string, nextCode int) {
	if res.seeded == nil {
		res.seeded = make(map[byte]bool, len(sources)+1)
	}
	seedCode := 255
	for _, s := range sources {
		if seedCode < nextCode {
			break
		}
		code := byte(seedCode)
		seedCode--
		res.names[code] = s
		res.bySource[s] = code
		res.seeded[code] = true
	}
	if _, exists := res.bySource[defaultSeededSource]; !exists && seedCode >= nextCode {
		code := byte(seedCode)
		res.names[code] = defaultSeededSource
		res.bySource[defaultSeededSource] = code
		res.seeded[code] = true
	}
}

func (c compiledLures) isSeededCode(code byte) bool {
	return c.seeded[code]
}

func validateCLIModes(proxyMode, mintSrc string) error {
	if mintSrc != "" && proxyMode != "" {
		return errors.New("flag -mint cannot be combined with -nginx, -caddy, or -traefik")
	}
	return nil
}

type mintOutput struct {
	Source      string `json:"source"`
	Token       string `json:"token"`
	AuthHeader  string `json:"auth_header"`
	InternalURL string `json:"internal_url"`
	TTLDays     int    `json:"ttl_days"`
}

func mintScheme(h string) string {
	if h == "localhost" || strings.HasPrefix(h, "localhost:") ||
		h == "127.0.0.1" || strings.HasPrefix(h, "127.0.0.1:") ||
		h == "0.0.0.0" || strings.HasPrefix(h, "0.0.0.0:") ||
		h == "[::1]" || strings.HasPrefix(h, "[::1]:") {
		return "http"
	}
	return "https"
}

// runMintCLI validates source, mints a stateless HMAC canary token, and writes JSON to w.
func runMintCLI(w io.Writer, keys keyring, cl compiledLures, source, host string, now time.Time) error {
	code, ok := cl.bySource[source]
	if !ok {
		valid := make([]string, 0, len(cl.bySource))
		for name := range cl.bySource {
			valid = append(valid, name)
		}
		sort.Strings(valid)
		return fmt.Errorf("unknown mint source %q (valid sources: %s)", source, strings.Join(valid, ", "))
	}
	tok := formatCanaryToken(keys.mint(code, now), cl.evasion.tokenPrefix)
	pref := effectivePrefix(keys.prefix(), cl.evasion.routePrefix)
	h := safeHost(host)
	out := mintOutput{
		Source:      source,
		Token:       tok,
		AuthHeader:  "Authorization: Bearer " + tok,
		InternalURL: fmt.Sprintf("%s://%s%s/v1/token/verify", mintScheme(h), h, pref),
		TTLDays:     keys.effectiveMaxAgeDays(),
	}
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	enc.SetEscapeHTML(false)
	return enc.Encode(out)
}
