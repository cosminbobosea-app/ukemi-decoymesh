package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func postInternal(s server, path, edgeKey, body string) *httptest.ResponseRecorder {
	req := httptest.NewRequest(http.MethodPost, path, strings.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	if edgeKey != "" {
		req.Header.Set("X-Edge-Key", edgeKey)
	}
	w := httptest.NewRecorder()
	s.ServeHTTP(w, req)
	return w
}

func TestGoldenRule1BreachActiveSeededOnlyAndReset(t *testing.T) {
	now := time.Now().UTC()
	pol := &PolicyConfig{
		TaintedTTLMinutes: 15,
		BreachTTLMinutes:  30,
		Routes: []RoutePolicy{
			{Path: "/api/v1/export", BoundSources: []string{"prod-db-canary"}, BreachAction: "step_up"},
			{Path: "/api/v1/payouts", BoundSources: []string{"*"}, BreachAction: "deny", TaintedAction: "deceive"},
		},
	}
	ignore, err := parseIgnoreCIDRs("10.0.0.0/8")
	if err != nil {
		t.Fatal(err)
	}
	d := newDecisionEngine(pol, ignore, nil)

	// Public HTTP lure replay taints attacker IP but MUST NOT open BREACH_ACTIVE.
	d.recordReplay("198.51.100.5", "env", false, now)
	if r := d.evaluate(decideRequest{IP: "198.51.100.5", Path: "/api/v1/payouts"}, now); r.Verdict != "DECEIVE" || r.Reason != "tainted_actor" {
		t.Fatalf("expected DECEIVE for tainted actor, got %+v", r)
	}
	if r := d.evaluate(decideRequest{IP: "203.0.113.99", Path: "/api/v1/export"}, now); r.Verdict != "ALLOW" {
		t.Fatalf("public lure must NEVER open BREACH_ACTIVE, got %+v", r)
	}

	// Allowlisted internal/office NAT IP must never be tainted.
	d.recordReplay("10.2.3.4", "env", false, now)
	if r := d.evaluate(decideRequest{IP: "10.2.3.4", Path: "/api/v1/export"}, now); r.Verdict != "ALLOW" {
		t.Fatalf("allowlisted IP must stay ALLOW, got %+v", r)
	}

	// Seeded canary replay opens BREACH_ACTIVE even for a completely different clean IP.
	d.recordReplay("198.51.100.7", "prod-db-canary", true, now)
	if r := d.evaluate(decideRequest{IP: "203.0.113.99", Path: "/api/v1/export"}, now); r.Verdict != "STEP_UP" || r.Source != "prod-db-canary" {
		t.Fatalf("expected STEP_UP from BREACH_ACTIVE, got %+v", r)
	}
	if r := d.evaluate(decideRequest{IP: "203.0.113.99", Path: "/api/v1/payouts"}, now); r.Verdict != "DENY" || r.Source != "prod-db-canary" {
		t.Fatalf("expected DENY from wildcard BREACH_ACTIVE, got %+v", r)
	}

	// Reset clears BREACH_ACTIVE.
	d.resetBreach("prod-db-canary", false)
	if r := d.evaluate(decideRequest{IP: "203.0.113.99", Path: "/api/v1/export"}, now); r.Verdict != "ALLOW" {
		t.Fatalf("expected ALLOW after reset, got %+v", r)
	}
}

func TestInternalEndpointsAuthVerifyDecideReset(t *testing.T) {
	now := time.Now().UTC()
	keys := keyring{secret: []byte("0123456789abcdef0123456789abcdef"), maxAgeDays: 30}
	cfg := &LuresConfig{
		Version:       1,
		Defaults:      LureDefaults{ContentType: "text/plain", CanaryTTLHours: 720, LabyrinthDepthCap: 20},
		SeededSources: []string{"prod-db-canary"},
		TokenPrefix:   "sk_live_",
		Lures:         []LureDef{{ID: "env", Path: "/.env", Method: "GET", Status: 200, Canary: CanaryConfig{Inject: true, Placeholder: "{{CANARY_TOKEN}}"}, BodyLines: []string{"T={{CANARY_TOKEN}}"}}},
	}
	cl := compileLures(cfg)
	pol := &PolicyConfig{Routes: []RoutePolicy{{Path: "/api/v1/export", BoundSources: []string{"prod-db-canary"}, BreachAction: "step_up"}}}
	m := newMetrics(cl, "v1.8.0-test")
	g := newAggregator()
	d := newDecisionEngine(pol, nil, m)
	edgeKey := "edge-key-edge-key-edge-key-edge-key"
	srv := server{keys: keys, edgeKey: edgeKey, alerts: g, lures: cl, metrics: m, decide: d}

	// 405 and 401 enforcement
	getW := httptest.NewRecorder()
	srv.ServeHTTP(getW, httptest.NewRequest(http.MethodGet, "/internal/decide", nil))
	if getW.Code != http.StatusMethodNotAllowed {
		t.Fatalf("GET /internal/decide = %d, want 405", getW.Code)
	}
	if w := postInternal(srv, "/internal/decide", "wrong", `{"ip":"1.2.3.4"}`); w.Code != http.StatusUnauthorized {
		t.Fatalf("bad edge key = %d, want 401", w.Code)
	}

	// Mint seeded token with prefix and replay against real API via /internal/verify-token
	var mbuf bytes.Buffer
	if err := runMintCLI(&mbuf, keys, cl, "prod-db-canary", "api.example.com", now); err != nil {
		t.Fatal(err)
	}
	var mo mintOutput
	if err := json.Unmarshal(mbuf.Bytes(), &mo); err != nil {
		t.Fatal(err)
	}
	vw := postInternal(srv, "/internal/verify-token", edgeKey, fmt.Sprintf(`{"token":%q,"ip":"198.51.100.42","path":"/api/v1/users"}`, mo.Token))
	if vw.Code != http.StatusOK || !strings.Contains(vw.Body.String(), `"canary":true`) || !strings.Contains(vw.Body.String(), `"seeded":true`) {
		t.Fatalf("unexpected verify-token valid resp=%d body=%s", vw.Code, vw.Body.String())
	}
	if strings.Contains(vw.Body.String(), mo.Token) {
		t.Fatalf("verify-token must never echo raw token: %s", vw.Body.String())
	}
	select {
	case a := <-g.priorityOut:
		if a.Lure != "prod-db-canary" || !a.priority {
			t.Fatalf("expected priority prod-db-canary alert, got %+v", a)
		}
	default:
		t.Fatal("expected priority alert on /internal/verify-token seeded hit")
	}

	// Invalid & expired checks
	expTok := formatCanaryToken(keys.mint(cl.bySource["prod-db-canary"], now.Add(-40*24*time.Hour)), "sk_live_")
	if w := postInternal(srv, "/internal/verify-token", edgeKey, fmt.Sprintf(`{"token":%q}`, expTok)); !strings.Contains(w.Body.String(), `"expired":true`) {
		t.Fatalf("expected expired:true, got %s", w.Body.String())
	}
	if w := postInternal(srv, "/internal/verify-token", edgeKey, `{"token":"not-a-canary"}`); !strings.Contains(w.Body.String(), `"canary":false`) {
		t.Fatalf("expected canary:false, got %s", w.Body.String())
	}

	// /internal/decide sees BREACH_ACTIVE on clean IP, then /internal/reset-breach clears it.
	dw := postInternal(srv, "/internal/decide", edgeKey, `{"ip":"203.0.113.55","method":"POST","path":"/api/v1/export"}`)
	if dw.Code != http.StatusOK || !strings.Contains(dw.Body.String(), `"verdict":"STEP_UP"`) {
		t.Fatalf("expected STEP_UP decide resp=%d body=%s", dw.Code, dw.Body.String())
	}
	rw := postInternal(srv, "/internal/reset-breach", edgeKey, `{"all":true}`)
	if rw.Code != http.StatusOK || !strings.Contains(rw.Body.String(), `"reset":true`) {
		t.Fatalf("unexpected reset resp=%d body=%s", rw.Code, rw.Body.String())
	}
	dw2 := postInternal(srv, "/internal/decide", edgeKey, `{"ip":"203.0.113.55","method":"POST","path":"/api/v1/export"}`)
	if !strings.Contains(dw2.Body.String(), `"verdict":"ALLOW"`) {
		t.Fatalf("expected ALLOW after reset, got %s", dw2.Body.String())
	}
	if m.decideVerdicts["step_up"].Load() != 1 || m.decideVerdicts["allow"].Load() != 1 ||
		m.verifyHits["valid"].Load() != 1 || m.verifyHits["expired"].Load() != 1 || m.verifyHits["invalid"].Load() != 1 {
		t.Fatalf("unexpected phase 2 metric counters")
	}
}

func TestTaintedLRUCapAndTTLExpiry(t *testing.T) {
	base := time.Now().UTC()
	pol := &PolicyConfig{TaintedTTLMinutes: 5}
	d := newDecisionEngine(pol, nil, nil)
	for i := 0; i < maxTaintedIPs+10; i++ {
		ip := fmt.Sprintf("198.51.%d.%d", i/250, (i%250)+1)
		d.recordReplay(ip, "env", false, base)
	}
	if d.taintedLRU.Len() != maxTaintedIPs {
		t.Fatalf("expected LRU cap %d, got %d", maxTaintedIPs, d.taintedLRU.Len())
	}
	if r := d.evaluate(decideRequest{IP: "198.51.0.1", Path: "/api/a"}, base); r.Verdict != "ALLOW" {
		t.Fatalf("expected evicted oldest IP to be ALLOW, got %+v", r)
	}
	newest := fmt.Sprintf("198.51.%d.%d", (maxTaintedIPs+9)/250, ((maxTaintedIPs+9)%250)+1)
	if r := d.evaluate(decideRequest{IP: newest, Path: "/api/a"}, base.Add(6*time.Minute)); r.Verdict != "ALLOW" {
		t.Fatalf("expected expired IP to be ALLOW, got %+v", r)
	}
}

func TestBreachActiveHysteresisAndDefaultEnv(t *testing.T) {
	base := time.Now().UTC()
	pol := &PolicyConfig{BreachTTLMinutes: 30}
	d := newDecisionEngine(pol, nil, nil)
	d.recordReplay("203.0.113.10", "prod-db-canary", true, base)
	exp1 := d.breaches["prod-db-canary"]
	// Within the first half of TTL (remaining > 15m): must NOT extend.
	d.recordReplay("203.0.113.11", "prod-db-canary", true, base.Add(10*time.Minute))
	if !d.breaches["prod-db-canary"].Equal(exp1) {
		t.Fatalf("expected hysteresis to hold expiry %v, got %v", exp1, d.breaches["prod-db-canary"])
	}
	// Past half-TTL (remaining < 15m): must extend to base+20m+30m.
	d.recordReplay("203.0.113.12", "prod-db-canary", true, base.Add(20*time.Minute))
	wantExp2 := base.Add(50 * time.Minute)
	if !d.breaches["prod-db-canary"].Equal(wantExp2) {
		t.Fatalf("expected extended expiry %v, got %v", wantExp2, d.breaches["prod-db-canary"])
	}
	envBody := DefaultLuresConfig().Lures[0].RenderBody("TOK")
	if len(strings.Split(envBody, "\n")) < 15 || !strings.Contains(envBody, "SERVICE_TOKEN=TOK") {
		t.Fatalf("expected realistic >= 15-line default /.env lure with SERVICE_TOKEN, got:\n%s", envBody)
	}
}

func TestIPv6Slash64Bucketing(t *testing.T) {
	base := time.Now().UTC()
	d := newDecisionEngine(&PolicyConfig{TaintedTTLMinutes: 15}, nil, nil)
	for i := 1; i <= 50; i++ {
		d.recordReplay(fmt.Sprintf("2001:db8:abcd:0001::%x", i), "env", false, base)
	}
	if d.taintedLRU.Len() != 1 {
		t.Fatalf("expected 50 IPv6 addresses in same /64 to occupy 1 bucket, got %d", d.taintedLRU.Len())
	}
	if r := d.evaluate(decideRequest{IP: "2001:db8:abcd:1::ffff", Path: "/api/x"}, base); r.Verdict != "DENY" {
		t.Fatalf("expected sibling IPv6 in same /64 to be DENY, got %+v", r)
	}
	if r := d.evaluate(decideRequest{IP: "2001:db8:abcd:2::1", Path: "/api/x"}, base); r.Verdict != "ALLOW" {
		t.Fatalf("expected different /64 IPv6 to be ALLOW, got %+v", r)
	}
}
