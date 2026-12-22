package main

import (
	"crypto/hmac"
	"fmt"
	"log"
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
	return d.taintedLRU.Len()
}

func (cs *causalStore) sessionCount() int {
	cs.mu.Lock()
	defer cs.mu.Unlock()
	cs.evictLocked(time.Now())
	return len(cs.sessions)
}
