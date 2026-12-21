package main

import (
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestLoadPolicyConfigValidAndErrors(t *testing.T) {
	dir := t.TempDir()
	validPath := filepath.Join(dir, "policies.json")
	validJSON := `{
		"tainted_ttl_minutes": 10,
		"breach_ttl_minutes": 20,
		"routes": [{
			"path": "/api/v1/export",
			"methods": ["POST"],
			"required_headers": ["X-Client-Version"],
			"bound_sources": ["prod-db-canary"],
			"tainted_action": "deceive",
			"breach_action": "deny",
			"drift_action": "step_up",
			"enforce": false
		}]
	}`
	if err := os.WriteFile(validPath, []byte(validJSON), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := LoadPolicyConfig(validPath)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if cfg.taintedTTL() != 10*time.Minute || cfg.breachTTL() != 20*time.Minute || len(cfg.Routes) != 1 {
		t.Fatalf("unexpected parsed config: %+v", cfg)
	}

	badFiles := map[string]string{
		"unknown.json":   `{"extra":true}`,
		"trailing.json":  `{"routes":[]}{}`,
		"bad_ttl.json":   `{"tainted_ttl_minutes":1441}`,
		"bad_path.json":  `{"routes":[{"path":"no-slash"}]}`,
		"bad_meth.json":  `{"routes":[{"path":"/a","methods":["post"]}]}`,
		"bad_hdr.json":   `{"routes":[{"path":"/a","required_headers":["Bad Header"]}]}`,
		"bad_src.json":   `{"routes":[{"path":"/a","bound_sources":["bad source"]}]}`,
		"bad_taint.json": `{"routes":[{"path":"/a","tainted_action":"ban"}]}`,
		"bad_br.json":    `{"routes":[{"path":"/a","breach_action":"block"}]}`,
		"bad_drift.json": `{"routes":[{"path":"/a","drift_action":"deny"}]}`,
		"dup_path.json":  `{"routes":[{"path":"/a"},{"path":"/a"}]}`,
	}
	for name, body := range badFiles {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := LoadPolicyConfig(p); err == nil {
			t.Errorf("%s: expected validation/decode error, got nil", name)
		}
	}
}

func TestParseIgnoreCIDRs(t *testing.T) {
	nets, err := parseIgnoreCIDRs("")
	if err != nil || len(nets) != 0 {
		t.Fatalf("expected empty nil result, got %v err=%v", nets, err)
	}
	nets, err = parseIgnoreCIDRs("10.0.0.0/8, 192.0.2.5, 2001:db8::1, ::1/128")
	if err != nil || len(nets) != 4 {
		t.Fatalf("expected 4 nets, got %d err=%v", len(nets), err)
	}
	for _, bad := range []string{"not-an-ip", "10.0.0.0/99", "10.0.0.1,,10.0.0.2"} {
		if _, err := parseIgnoreCIDRs(bad); err == nil {
			t.Errorf("parseIgnoreCIDRs(%q) expected error, got nil", bad)
		}
	}
}

func TestGoldenRule2SoftDriftDefault(t *testing.T) {
	now := time.Now().UTC()
	pol := &PolicyConfig{
		Routes: []RoutePolicy{
			{Path: "/api/audit", Methods: []string{"POST"}, RequiredHeaders: []string{"X-Client"}, Enforce: false},
			{Path: "/api/stepup", Methods: []string{"POST"}, DriftAction: "step_up", Enforce: false},
			{Path: "/api/enforce", Methods: []string{"POST"}, Enforce: true},
		},
	}
	d := newDecisionEngine(pol, nil, nil)

	// Default enforce:false with no drift_action => ALLOW + audit:"policy_drift"
	r1 := d.evaluate(decideRequest{IP: "203.0.113.10", Method: "GET", Path: "/api/audit"}, now)
	if r1.Verdict != "ALLOW" || r1.Audit != "policy_drift" || r1.Reason != "policy_drift" {
		t.Fatalf("expected ALLOW+audit, got %+v", r1)
	}
	// drift_action:step_up with enforce:false => STEP_UP
	r2 := d.evaluate(decideRequest{IP: "203.0.113.10", Method: "GET", Path: "/api/stepup"}, now)
	if r2.Verdict != "STEP_UP" || r2.Reason != "policy_drift" {
		t.Fatalf("expected STEP_UP, got %+v", r2)
	}
	// enforce:true => DENY
	r3 := d.evaluate(decideRequest{IP: "203.0.113.10", Method: "GET", Path: "/api/enforce"}, now)
	if r3.Verdict != "DENY" || r3.Reason != "policy_drift" {
		t.Fatalf("expected DENY, got %+v", r3)
	}
	// Matching contract => ALLOW clean
	r4 := d.evaluate(decideRequest{IP: "203.0.113.10", Method: "POST", Path: "/api/audit", Headers: map[string]string{"x-client": "1.0"}}, now)
	if r4.Verdict != "ALLOW" || r4.Reason != "clean" || r4.Audit != "" {
		t.Fatalf("expected clean ALLOW, got %+v", r4)
	}
}
