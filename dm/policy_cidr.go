package main

import (
	"crypto/hmac"
	"fmt"
	"log"
	"log/slog"
	"net"
	"net/http"
	"os"
	"strings"
	"time"
)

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

// loadControlKey reads optional CONTROL_KEY (>= 32 chars) to separate /internal/* auth from EDGE_KEY.
func loadControlKey(edgeKey string) (string, error) {
	raw := os.Getenv("CONTROL_KEY")
	if raw == "" {
		return "", nil
	}
	if len(raw) < 32 {
		return "", fmt.Errorf("CONTROL_KEY is shorter than 32 characters")
	}
	if hmac.Equal([]byte(raw), []byte(edgeKey)) {
		return "", fmt.Errorf("CONTROL_KEY must differ from EDGE_KEY")
	}
	return raw, nil
}

func mustLoadControlKey(edgeKey string) string {
	ck, err := loadControlKey(edgeKey)
	if err != nil {
		log.Fatal(err)
	}
	return ck
}

func (s server) validInternalAuth(r *http.Request) bool {
	if s.controlKey != "" {
		got := r.Header.Get("X-Control-Key")
		return len(got) > 0 && hmac.Equal([]byte(got), []byte(s.controlKey))
	}
	return s.validEdgeKey(r.Header.Get("X-Edge-Key"))
}

// wireRuntimeGauges attaches live, lock-bounded state callbacks for Prometheus scrape time.
func wireRuntimeGauges(m *metrics, d *decisionEngine, l *labyrinth) {
	if m == nil {
		return
	}
	if d != nil {
		m.breachesFn = d.activeBreachCount
		m.taintedFn = d.taintedIPCount
	}
	if l != nil && l.causal != nil {
		m.causalFn = l.causal.sessionCount
	}
}

func (d *decisionEngine) activeBreachCount() int {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.pruneBreachesLocked(time.Now())
	return len(d.breaches)
}

func (d *decisionEngine) taintedIPCount() int {
	d.mu.Lock()
	defer d.mu.Unlock()
	pruneExpiredTaintedLocked(d, time.Now())
	return d.taintedLRU.Len()
}

func (cs *causalStore) sessionCount() int {
	cs.mu.Lock()
	defer cs.mu.Unlock()
	cs.evictLocked(time.Now())
	return len(cs.sessions)
}

func validateLureMeta(id, contentType string) error {
	if len(id) == 0 || len(id) > 64 {
		return fmt.Errorf("lure id length %d out of range (1..64)", len(id))
	}
	for i := 0; i < len(id); i++ {
		c := id[i]
		if !((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '-' || c == '_' || c == '.') {
			return fmt.Errorf("lure id %q contains invalid character %q", id, c)
		}
	}
	if len(contentType) > 128 {
		return fmt.Errorf("lure %q: content_type exceeds 128 bytes", id)
	}
	for i := 0; i < len(contentType); i++ {
		if contentType[i] < 0x20 || contentType[i] > 0x7e {
			return fmt.Errorf("lure %q: content_type contains non-printable or control byte", id)
		}
	}
	return nil
}

func hasLowEntropy(s string) bool {
	if len(s) == 0 {
		return false
	}
	if len(s)%2 == 0 && s[:len(s)/2] == s[len(s)/2:] {
		return true
	}
	var seen [256]bool
	uniq := 0
	for i := 0; i < len(s); i++ {
		if !seen[s[i]] {
			seen[s[i]] = true
			uniq++
		}
	}
	return uniq < 12
}

func warnWeakSecret(name, val string) {
	if hasLowEntropy(val) {
		slog.Warn("low_entropy_secret", "env", name, "hint", "generate with openssl rand -hex 32")
	}
}

func evictTaintedSlotLocked(d *decisionEngine, now time.Time) {
	pruneExpiredTaintedLocked(d, now)
	for d.taintedLRU.Len() >= maxTaintedIPs {
		back := d.taintedLRU.Back()
		if back == nil {
			return
		}
		e := d.taintedLRU.Remove(back).(*taintedEntry)
		delete(d.tainted, e.ip)
	}
}

func pruneExpiredTaintedLocked(d *decisionEngine, now time.Time) {
	for el := d.taintedLRU.Back(); el != nil; {
		prev := el.Prev()
		e := el.Value.(*taintedEntry)
		if !now.Before(e.expires) {
			d.taintedLRU.Remove(el)
			delete(d.tainted, e.ip)
		}
		el = prev
	}
}

func warnRuntimeConfig(edge, prevEdge, secret, prevSecret, ctrl string) {
	warnWeakSecret("DECOY_SECRET", secret)
	warnWeakSecret("DECOY_SECRET_PREVIOUS", prevSecret)
	warnWeakSecret("EDGE_KEY", edge)
	warnWeakSecret("EDGE_KEY_PREVIOUS", prevEdge)
	warnWeakSecret("CONTROL_KEY", ctrl)
	if os.Getenv("POLICIES_CONFIG") != "" && strings.TrimSpace(os.Getenv("BLOCKLIST_IGNORE_CIDRS")) == "" {
		slog.Warn("missing_ignore_cidrs", "hint", "set BLOCKLIST_IGNORE_CIDRS for internal proxies/NATs when using POLICIES_CONFIG")
	}
}

type verifyTokenRequest struct {
	Token string `json:"token"`
	IP    string `json:"ip"`
	Path  string `json:"path"`
}

type decideRequest struct {
	IP      string            `json:"ip"`
	Method  string            `json:"method"`
	Path    string            `json:"path"`
	Headers map[string]string `json:"headers"`
}

type decideResponse struct {
	Verdict string `json:"verdict"`
	Reason  string `json:"reason"`
	Source  string `json:"source,omitempty"`
	Audit   string `json:"audit,omitempty"`
}

type resetBreachRequest struct {
	Source string `json:"source"`
	All    bool   `json:"all"`
}

func recordReplayLocked(d *decisionEngine, ip, source string, isSeeded bool, ttl time.Duration, now time.Time) (opened, extended bool) {
	if ip = strings.TrimSpace(ip); ip != "" && !d.isIgnored(ip) {
		exp := now.Add(d.policy.taintedTTL())
		if el, ok := d.tainted[ip]; ok {
			el.Value.(*taintedEntry).expires = exp
			d.taintedLRU.MoveToFront(el)
		} else {
			evictTaintedSlotLocked(d, now)
			d.tainted[ip] = d.taintedLRU.PushFront(&taintedEntry{ip: ip, expires: exp})
		}
	}
	if isSeeded && source != "" {
		d.pruneBreachesLocked(now)
		if curExp, exists := d.breaches[source]; exists {
			if curExp.Sub(now) < ttl/2 {
				d.breaches[source], extended = now.Add(ttl), true
			}
		} else if len(d.breaches) < maxActiveBreaches {
			d.breaches[source], opened = now.Add(ttl), true
		}
	}
	return opened, extended
}
