package main

import (
	"fmt"
	"net"
	"net/http"
	"sort"
	"strconv"
	"strings"
	"sync/atomic"
)

// validateMetricsAddr enforces loopback-only binding unless explicitly overridden.
func validateMetricsAddr(addr string, allowNonLoopback bool) error {
	host, portStr, err := net.SplitHostPort(addr)
	if err != nil {
		return fmt.Errorf("invalid METRICS_ADDR %q: %w", addr, err)
	}
	port, err := strconv.Atoi(portStr)
	if err != nil || port < 1 || port > 65535 {
		return fmt.Errorf("invalid METRICS_ADDR port %q", portStr)
	}
	if allowNonLoopback {
		return nil
	}
	if strings.EqualFold(host, "localhost") {
		return nil
	}
	if ip := net.ParseIP(host); ip != nil && ip.IsLoopback() {
		return nil
	}
	return fmt.Errorf("METRICS_ADDR host %q must be loopback (set METRICS_ALLOW_NON_LOOPBACK=1 to override)", host)
}

type metrics struct {
	lures              []string
	hits               map[string]*atomic.Uint64
	replays            map[string]*atomic.Uint64
	expired            map[string]*atomic.Uint64
	labPages           atomic.Uint64
	labBytes           atomic.Uint64
	labBudgetExhausted atomic.Uint64
	alertsSent         atomic.Uint64
	alertsDropped      atomic.Uint64
	alertsFailed       atomic.Uint64
	alertDropsByReason map[string]*atomic.Uint64
	tarpitDelayed      atomic.Uint64
	tarpitBypassed     atomic.Uint64
	decideVerdicts     map[string]*atomic.Uint64
	verifyHits         map[string]*atomic.Uint64
	breachesFn         func() int
	taintedFn          func() int
	causalFn           func() int
	version            string
}

var (
	decideVerdictLabels = []string{"allow", "deceive", "deny", "step_up"}
	verifyHitLabels     = []string{"expired", "invalid", "valid"}
	alertDropReasons    = []string{"canary_cap", "priority_budget", "public_budget", "queue_full"}
)

func newMetrics(cl compiledLures, ver string) *metrics {
	seen := map[string]struct{}{"mesh-api": {}, "custom": {}}
	for _, name := range cl.names {
		if name != "" {
			seen[name] = struct{}{}
		}
	}
	lures := make([]string, 0, len(seen))
	for name := range seen {
		lures = append(lures, name)
	}
	sort.Strings(lures)
	m := &metrics{
		lures:              lures,
		hits:               make(map[string]*atomic.Uint64, len(lures)),
		replays:            make(map[string]*atomic.Uint64, len(lures)),
		expired:            make(map[string]*atomic.Uint64, len(lures)),
		alertDropsByReason: make(map[string]*atomic.Uint64, len(alertDropReasons)),
		decideVerdicts:     make(map[string]*atomic.Uint64, len(decideVerdictLabels)),
		verifyHits:         make(map[string]*atomic.Uint64, len(verifyHitLabels)),
		version:            ver,
	}
	for _, name := range lures {
		m.hits[name] = &atomic.Uint64{}
		m.replays[name] = &atomic.Uint64{}
		m.expired[name] = &atomic.Uint64{}
	}
	for _, r := range alertDropReasons {
		m.alertDropsByReason[r] = &atomic.Uint64{}
	}
	for _, v := range decideVerdictLabels {
		m.decideVerdicts[v] = &atomic.Uint64{}
	}
	for _, r := range verifyHitLabels {
		m.verifyHits[r] = &atomic.Uint64{}
	}
	return m
}

func incLureCounter(dst map[string]*atomic.Uint64, lure string) {
	if c, ok := dst[lure]; ok {
		c.Add(1)
		return
	}
	if c, ok := dst["custom"]; ok {
		c.Add(1)
	}
}

func (m *metrics) incHit(lure string) {
	if m != nil {
		incLureCounter(m.hits, lure)
	}
}

func (m *metrics) incCanaryReplay(lure string) {
	if m != nil {
		incLureCounter(m.replays, lure)
	}
}

func (m *metrics) incCanaryExpired(lure string) {
	if m != nil {
		incLureCounter(m.expired, lure)
	}
}

func (m *metrics) incLabyrinthPage(n int) {
	if m == nil {
		return
	}
	m.labPages.Add(1)
	if n > 0 {
		m.labBytes.Add(uint64(n))
	}
}

func (m *metrics) incLabyrinthBytes(n int) {
	if m != nil && n > 0 {
		m.labBytes.Add(uint64(n))
	}
}

func (m *metrics) incLabyrinthBudgetExhausted() {
	if m != nil {
		m.labBudgetExhausted.Add(1)
	}
}

func (m *metrics) incAlertSent() {
	if m != nil {
		m.alertsSent.Add(1)
	}
}

func (m *metrics) incAlertDropped() {
	if m != nil {
		m.alertsDropped.Add(1)
	}
}

func (m *metrics) incAlertDroppedReason(reason string) {
	if m != nil {
		if c, ok := m.alertDropsByReason[reason]; ok {
			c.Add(1)
		}
	}
}

func (m *metrics) incAlertFailed() {
	if m != nil {
		m.alertsFailed.Add(1)
	}
}

func (m *metrics) incTarpitDelayed() {
	if m != nil {
		m.tarpitDelayed.Add(1)
	}
}

func (m *metrics) incTarpitBypassed() {
	if m != nil {
		m.tarpitBypassed.Add(1)
	}
}

func (m *metrics) incDecideVerdict(verdict string) {
	if m != nil {
		if c, ok := m.decideVerdicts[verdict]; ok {
			c.Add(1)
		}
	}
}

func (m *metrics) incVerifyTokenHit(result string) {
	if m != nil {
		if c, ok := m.verifyHits[result]; ok {
			c.Add(1)
		}
	}
}

func (m *metrics) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path != "/metrics" || r.Method != http.MethodGet {
		http.NotFound(w, r)
		return
	}
	var b strings.Builder
	writeLureSeries(&b, "decoymesh_hits_total", "Total decoy route requests handled.", m.lures, m.hits)
	writeLureSeries(&b, "decoymesh_canary_replays_total", "Total verified HMAC canary replays.", m.lures, m.replays)
	writeLureSeries(&b, "decoymesh_canary_expired_total", "Total expired HMAC canary tokens observed.", m.lures, m.expired)
	fmt.Fprintf(&b, "# HELP decoymesh_labyrinth_pages_total Total labyrinth pages served.\n# TYPE decoymesh_labyrinth_pages_total counter\ndecoymesh_labyrinth_pages_total %d\n", m.labPages.Load())
	fmt.Fprintf(&b, "# HELP decoymesh_labyrinth_bytes_total Total labyrinth response bytes served.\n# TYPE decoymesh_labyrinth_bytes_total counter\ndecoymesh_labyrinth_bytes_total %d\n", m.labBytes.Load())
	fmt.Fprintf(&b, "# HELP decoymesh_labyrinth_budget_exhausted_total Total labyrinth requests rejected by traffic budget.\n# TYPE decoymesh_labyrinth_budget_exhausted_total counter\ndecoymesh_labyrinth_budget_exhausted_total %d\n", m.labBudgetExhausted.Load())
	fmt.Fprintf(&b, "# HELP decoymesh_alerts_sent_total Total webhook alerts delivered with HTTP 2xx.\n# TYPE decoymesh_alerts_sent_total counter\ndecoymesh_alerts_sent_total %d\n", m.alertsSent.Load())
	fmt.Fprintf(&b, "# HELP decoymesh_alerts_dropped_total Total webhook alerts dropped by rate cap or queue limit.\n# TYPE decoymesh_alerts_dropped_total counter\ndecoymesh_alerts_dropped_total %d\n", m.alertsDropped.Load())
	writeLabelSeries(&b, "decoymesh_alerts_dropped_by_reason_total", "Total webhook alerts dropped by specific reason.", "reason", alertDropReasons, m.alertDropsByReason)
	fmt.Fprintf(&b, "# HELP decoymesh_alerts_failed_total Total webhook alerts that failed HTTP/network delivery.\n# TYPE decoymesh_alerts_failed_total counter\ndecoymesh_alerts_failed_total %d\n", m.alertsFailed.Load())
	fmt.Fprintf(&b, "# HELP decoymesh_tarpit_delayed_total Total verified canary replays delayed by the bounded micro-tarpit.\n# TYPE decoymesh_tarpit_delayed_total counter\ndecoymesh_tarpit_delayed_total %d\n", m.tarpitDelayed.Load())
	fmt.Fprintf(&b, "# HELP decoymesh_tarpit_bypassed_total Total verified canary replays that bypassed the tarpit when concurrency cap was saturated.\n# TYPE decoymesh_tarpit_bypassed_total counter\ndecoymesh_tarpit_bypassed_total %d\n", m.tarpitBypassed.Load())
	writeLabelSeries(&b, "decoymesh_decide_verdicts_total", "Total /internal/decide verdicts returned.", "verdict", decideVerdictLabels, m.decideVerdicts)
	writeLabelSeries(&b, "decoymesh_verify_token_hits_total", "Total /internal/verify-token checks by result.", "result", verifyHitLabels, m.verifyHits)
	writeGauge(&b, "decoymesh_active_breaches", "Active BREACH_ACTIVE seeded sources.", m.breachesFn)
	writeGauge(&b, "decoymesh_tainted_ips", "Current tainted actor IPs in decision LRU.", m.taintedFn)
	writeGauge(&b, "decoymesh_causal_sessions", "Active bounded causal labyrinth sessions.", m.causalFn)
	fmt.Fprintf(&b, "# HELP decoymesh_info Static build metadata for DecoyMesh.\n# TYPE decoymesh_info gauge\ndecoymesh_info{version=\"%s\"} 1\n", escapePromLabel(m.version))
	w.Header().Set("Content-Type", "text/plain; version=0.0.4; charset=utf-8")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write([]byte(b.String()))
}
