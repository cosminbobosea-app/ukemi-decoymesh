package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"strings"
	"time"
)

const (
	defaultTaintedTTLMin = 15
	defaultBreachTTLMin  = 30
	maxPolicyTTLMin      = 1440
	maxRoutePolicies     = 64
	maxPolicyPathLen     = 128
	maxPolicyHeaders     = 8
	maxBoundSources      = 16
)

// PolicyConfig defines optional runtime decision policies loaded from POLICIES_CONFIG.
type PolicyConfig struct {
	TaintedTTLMinutes int           `json:"tainted_ttl_minutes,omitempty"`
	BreachTTLMinutes  int           `json:"breach_ttl_minutes,omitempty"`
	Routes            []RoutePolicy `json:"routes,omitempty"`
}

// RoutePolicy binds breach state and optional soft contract checks to a real route X.
type RoutePolicy struct {
	Path            string   `json:"path"`
	Methods         []string `json:"methods,omitempty"`
	RequiredHeaders []string `json:"required_headers,omitempty"`
	BoundSources    []string `json:"bound_sources,omitempty"`
	TaintedAction   string   `json:"tainted_action,omitempty"`
	BreachAction    string   `json:"breach_action,omitempty"`
	DriftAction     string   `json:"drift_action,omitempty"`
	Enforce         bool     `json:"enforce,omitempty"`
}

// LoadPolicyConfig strictly decodes and validates a policies JSON configuration file.
func LoadPolicyConfig(path string) (*PolicyConfig, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, fmt.Errorf("open policies config: %w", err)
	}
	defer f.Close()
	dec := json.NewDecoder(f)
	dec.DisallowUnknownFields()
	var cfg PolicyConfig
	if err := dec.Decode(&cfg); err != nil {
		return nil, fmt.Errorf("decode policies config: %w", err)
	}
	var extra any
	if err := dec.Decode(&extra); err != io.EOF {
		return nil, errors.New("decode policies config: unexpected trailing data")
	}
	if err := cfg.Validate(); err != nil {
		return nil, err
	}
	return &cfg, nil
}

func isValidHeaderName(name string) bool {
	if len(name) == 0 || len(name) > maxHeaderNameLen {
		return false
	}
	for i := 0; i < len(name); i++ {
		c := name[i]
		if !((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '-') {
			return false
		}
	}
	return true
}

func isValidHTTPMethod(m string) bool {
	if len(m) == 0 || len(m) > 16 {
		return false
	}
	for i := 0; i < len(m); i++ {
		if m[i] < 'A' || m[i] > 'Z' {
			return false
		}
	}
	return true
}

func isValidPolicyPath(p string) bool {
	if len(p) == 0 || len(p) > maxPolicyPathLen || p[0] != '/' {
		return false
	}
	for i := 0; i < len(p); i++ {
		if p[i] < 0x21 || p[i] > 0x7e {
			return false
		}
	}
	return true
}

func validateRoutePolicy(r RoutePolicy) error {
	if !isValidPolicyPath(r.Path) {
		return fmt.Errorf("policy route: invalid path %q", r.Path)
	}
	for _, m := range r.Methods {
		if !isValidHTTPMethod(m) {
			return fmt.Errorf("policy route %q: invalid method %q", r.Path, m)
		}
	}
	if len(r.RequiredHeaders) > maxPolicyHeaders || len(r.BoundSources) > maxBoundSources {
		return fmt.Errorf("policy route %q: exceeds max required_headers (%d) or bound_sources (%d)", r.Path, maxPolicyHeaders, maxBoundSources)
	}
	for _, h := range r.RequiredHeaders {
		if !isValidHeaderName(h) {
			return fmt.Errorf("policy route %q: invalid header name %q", r.Path, h)
		}
	}
	for _, s := range r.BoundSources {
		if s != "*" && !isValidSeededName(s) {
			return fmt.Errorf("policy route %q: invalid bound_source %q", r.Path, s)
		}
	}
	if r.TaintedAction != "" && r.TaintedAction != "deny" && r.TaintedAction != "deceive" {
		return fmt.Errorf("policy route %q: invalid tainted_action %q", r.Path, r.TaintedAction)
	}
	if r.BreachAction != "" && r.BreachAction != "step_up" && r.BreachAction != "deny" {
		return fmt.Errorf("policy route %q: invalid breach_action %q", r.Path, r.BreachAction)
	}
	if r.DriftAction != "" && r.DriftAction != "audit" && r.DriftAction != "step_up" {
		return fmt.Errorf("policy route %q: invalid drift_action %q", r.Path, r.DriftAction)
	}
	return nil
}

// Validate enforces fail-fast schema bounds on PolicyConfig.
func (c *PolicyConfig) Validate() error {
	if c == nil {
		return nil
	}
	if c.TaintedTTLMinutes < 0 || c.TaintedTTLMinutes > maxPolicyTTLMin {
		return fmt.Errorf("tainted_ttl_minutes %d out of range (0..%d)", c.TaintedTTLMinutes, maxPolicyTTLMin)
	}
	if c.BreachTTLMinutes < 0 || c.BreachTTLMinutes > maxPolicyTTLMin {
		return fmt.Errorf("breach_ttl_minutes %d out of range (0..%d)", c.BreachTTLMinutes, maxPolicyTTLMin)
	}
	if len(c.Routes) > maxRoutePolicies {
		return fmt.Errorf("routes exceeds maximum of %d entries", maxRoutePolicies)
	}
	seen := make(map[string]struct{}, len(c.Routes))
	for _, r := range c.Routes {
		if err := validateRoutePolicy(r); err != nil {
			return err
		}
		if _, dup := seen[r.Path]; dup {
			return fmt.Errorf("policy route: duplicate path %q", r.Path)
		}
		seen[r.Path] = struct{}{}
	}
	return nil
}

func (c *PolicyConfig) taintedTTL() time.Duration {
	if c == nil || c.TaintedTTLMinutes <= 0 {
		return defaultTaintedTTLMin * time.Minute
	}
	return time.Duration(c.TaintedTTLMinutes) * time.Minute
}

func (c *PolicyConfig) breachTTL() time.Duration {
	if c == nil || c.BreachTTLMinutes <= 0 {
		return defaultBreachTTLMin * time.Minute
	}
	return time.Duration(c.BreachTTLMinutes) * time.Minute
}

func (c *PolicyConfig) matchRoute(path string) *RoutePolicy {
	if c == nil {
		return nil
	}
	for i := range c.Routes {
		if c.Routes[i].Path == path {
			return &c.Routes[i]
		}
	}
	return nil
}

func hasPolicyDrift(rule *RoutePolicy, req decideRequest) bool {
	if len(rule.Methods) > 0 {
		m, found := strings.ToUpper(strings.TrimSpace(req.Method)), false
		for _, okMethod := range rule.Methods {
			if m == okMethod {
				found = true
				break
			}
		}
		if !found {
			return true
		}
	}
	if len(rule.RequiredHeaders) > 0 {
		lower := make(map[string]string, len(req.Headers))
		for k, v := range req.Headers {
			lower[strings.ToLower(k)] = strings.TrimSpace(v)
		}
		for _, h := range rule.RequiredHeaders {
			if lower[strings.ToLower(h)] == "" {
				return true
			}
		}
	}
	return false
}

// parseIgnoreCIDRs parses comma-separated CIDRs or single IPs (converted to /32 or /128).
func parseIgnoreCIDRs(raw string) ([]*net.IPNet, error) {
	if strings.TrimSpace(raw) == "" {
		return nil, nil
	}
	parts := strings.Split(raw, ",")
	out := make([]*net.IPNet, 0, len(parts))
	for _, part := range parts {
		item := strings.TrimSpace(part)
		if item == "" {
			return nil, fmt.Errorf("invalid BLOCKLIST_IGNORE_CIDRS entry %q", part)
		}
		if strings.Contains(item, "/") {
			_, ipNet, err := net.ParseCIDR(item)
			if err != nil {
				return nil, fmt.Errorf("invalid CIDR %q: %w", item, err)
			}
			out = append(out, ipNet)
			continue
		}
		ip := net.ParseIP(item)
		if ip == nil {
			return nil, fmt.Errorf("invalid IP %q in BLOCKLIST_IGNORE_CIDRS", item)
		}
		bits := 128
		if v4 := ip.To4(); v4 != nil {
			ip, bits = v4, 32
		}
		out = append(out, &net.IPNet{IP: ip, Mask: net.CIDRMask(bits, bits)})
	}
	return out, nil
}
