package main

import (
	"container/list"
	"log"
	"log/slog"
	"net"
	"net/http"
	"os"
	"sort"
	"strings"
	"sync"
	"time"
)

const (
	maxTaintedIPs     = 4096
	maxActiveBreaches = 64
)

type taintedEntry struct {
	ip      string
	expires time.Time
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

type decisionEngine struct {
	mu          sync.Mutex
	policy      *PolicyConfig
	ignoreCIDRs []*net.IPNet
	taintedLRU  *list.List
	tainted     map[string]*list.Element
	breaches    map[string]time.Time
	metrics     *metrics
}

func newDecisionEngine(pol *PolicyConfig, ignore []*net.IPNet, m *metrics) *decisionEngine {
	return &decisionEngine{policy: pol, ignoreCIDRs: ignore, taintedLRU: list.New(), tainted: make(map[string]*list.Element), breaches: make(map[string]time.Time), metrics: m}
}

func initDecisionEngine(m *metrics) (*decisionEngine, error) {
	var pol *PolicyConfig
	var err error
	if p := os.Getenv("POLICIES_CONFIG"); p != "" {
		if pol, err = LoadPolicyConfig(p); err != nil {
			return nil, err
		}
	}
	ignore, err := parseIgnoreCIDRs(os.Getenv("BLOCKLIST_IGNORE_CIDRS"))
	if err != nil {
		return nil, err
	}
	return newDecisionEngine(pol, ignore, m), nil
}

func mustInitDecisionEngine(m *metrics) *decisionEngine {
	d, err := initDecisionEngine(m)
	if err != nil {
		log.Fatal(err)
	}
	return d
}

func (d *decisionEngine) isIgnored(rawIP string) bool {
	if len(d.ignoreCIDRs) == 0 {
		return false
	}
	ip := net.ParseIP(strings.TrimSpace(rawIP))
	if ip == nil {
		return false
	}
	for _, n := range d.ignoreCIDRs {
		if n.Contains(ip) {
			return true
		}
	}
	return false
}

func (d *decisionEngine) pruneBreachesLocked(now time.Time) {
	for src, exp := range d.breaches {
		if !now.Before(exp) {
			delete(d.breaches, src)
		}
	}
}

// recordReplay taints the source IP (unless allowlisted) and opens BREACH_ACTIVE strictly for seeded_sources.
func (d *decisionEngine) recordReplay(ip, source string, isSeeded bool, now time.Time) {
	if d == nil {
		return
	}
	ttl := d.policy.breachTTL()
	d.mu.Lock()
	opened, extended := recordReplayLocked(d, ip, source, isSeeded, ttl, now)
	d.mu.Unlock()
	if opened {
		slog.Warn("breach_active_opened", "source", source, "ttl_minutes", int(ttl.Minutes()))
	} else if extended {
		slog.Info("breach_active_extended", "source", source, "ttl_minutes", int(ttl.Minutes()))
	}
}

func (d *decisionEngine) resetBreach(source string, all bool) {
	if d == nil {
		return
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	if all {
		clear(d.breaches)
	} else if source != "" {
		delete(d.breaches, source)
	}
}

func (d *decisionEngine) matchActiveBreachLocked(bound []string) string {
	for _, src := range bound {
		if src == "*" && len(d.breaches) > 0 {
			keys := make([]string, 0, len(d.breaches))
			for k := range d.breaches {
				keys = append(keys, k)
			}
			sort.Strings(keys)
			return keys[0]
		}
		if _, ok := d.breaches[src]; ok {
			return src
		}
	}
	return ""
}

func (d *decisionEngine) evaluate(req decideRequest, now time.Time) decideResponse {
	if d == nil {
		return decideResponse{Verdict: "ALLOW", Reason: "clean"}
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	rule := d.policy.matchRoute(req.Path)
	if ip := strings.TrimSpace(req.IP); ip != "" && !d.isIgnored(ip) {
		key := taintedKey(ip)
		if el, ok := d.tainted[key]; ok {
			if now.Before(el.Value.(*taintedEntry).expires) {
				if rule != nil && rule.TaintedAction == "deceive" {
					return decideResponse{Verdict: "DECEIVE", Reason: "tainted_actor"}
				}
				return decideResponse{Verdict: "DENY", Reason: "tainted_actor"}
			}
			d.taintedLRU.Remove(el)
			delete(d.tainted, key)
		}
	}
	if rule != nil && len(rule.BoundSources) > 0 {
		d.pruneBreachesLocked(now)
		if matched := d.matchActiveBreachLocked(rule.BoundSources); matched != "" {
			if rule.BreachAction == "deny" {
				return decideResponse{Verdict: "DENY", Reason: "breach_active", Source: matched}
			}
			return decideResponse{Verdict: "STEP_UP", Reason: "breach_active", Source: matched}
		}
	}
	if rule != nil && hasPolicyDrift(rule, req) {
		// Golden Rule 2: soft drift never hard-DENYs unless enforce: true.
		if rule.Enforce {
			return decideResponse{Verdict: "DENY", Reason: "policy_drift"}
		}
		if rule.DriftAction == "step_up" {
			return decideResponse{Verdict: "STEP_UP", Reason: "policy_drift"}
		}
		return decideResponse{Verdict: "ALLOW", Reason: "policy_drift", Audit: "policy_drift"}
	}
	return decideResponse{Verdict: "ALLOW", Reason: "clean"}
}

func (s server) handleInternal(w http.ResponseWriter, r *http.Request) bool {
	if r.URL.Path != "/internal/verify-token" && r.URL.Path != "/internal/decide" && r.URL.Path != "/internal/reset-breach" {
		return false
	}
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return true
	}
	if !s.validInternalAuth(r) {
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return true
	}
	now := time.Now()
	switch r.URL.Path {
	case "/internal/verify-token":
		var req verifyTokenRequest
		if decodeStrictJSON(w, r, &req) {
			s.handleVerifyToken(w, req, now)
		}
	case "/internal/decide":
		var req decideRequest
		if decodeStrictJSON(w, r, &req) {
			resp := s.decide.evaluate(req, now)
			s.metrics.incDecideVerdict(strings.ToLower(resp.Verdict))
			writeJSON(w, http.StatusOK, resp)
		}
	case "/internal/reset-breach":
		var req resetBreachRequest
		if decodeStrictJSON(w, r, &req) {
			s.decide.resetBreach(req.Source, req.All)
			writeJSON(w, http.StatusOK, map[string]bool{"reset": true})
		}
	}
	return true
}

func (s server) handleVerifyToken(w http.ResponseWriter, req verifyTokenRequest, now time.Time) {
	cl := s.activeLures()
	tok := stripTokenPrefix(strings.TrimSpace(req.Token), cl.evasion.tokenPrefix)
	v, origin, id := s.keys.check(tok, now)
	if v != valid {
		if v == expired {
			s.metrics.incVerifyTokenHit("expired")
		} else {
			s.metrics.incVerifyTokenHit("invalid")
		}
		writeJSON(w, http.StatusOK, map[string]any{"canary": false, "expired": v == expired})
		return
	}
	originName, isSeeded := s.lureName(origin), cl.isSeededCode(origin)
	cleanIP := ""
	if parsed := net.ParseIP(strings.TrimSpace(req.IP)); parsed != nil {
		cleanIP = parsed.String()
	}
	s.metrics.incVerifyTokenHit("valid")
	s.metrics.incCanaryReplay(originName)
	s.decide.recordReplay(cleanIP, originName, isSeeded, now)
	slog.Warn("canary_replay", "lure", originName, "canary_id", id, "ip_hash", s.keys.ipHash(cleanIP, now))
	if s.alerts != nil {
		s.alerts.add(alert{Event: "canary_replay", Lure: originName, Canary: id, IP: cleanIP, Path: sanitizeForensicField(req.Path, maxForensicLen), priority: isSeeded}, now)
	}
	writeJSON(w, http.StatusOK, map[string]any{"canary": true, "source": originName, "seeded": isSeeded})
}
