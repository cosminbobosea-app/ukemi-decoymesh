package main

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestParseOpsModeMutualExclusion(t *testing.T) {
	cases := []struct {
		name    string
		flags   opsFlags
		want    string
		wantErr bool
	}{
		{"none", opsFlags{}, "", false},
		{"init default", opsFlags{initDir: "/tmp/x"}, "init", false},
		{"init with nginx", opsFlags{initDir: "/tmp/x", proxyMode: "nginx"}, "init", false},
		{"check only", opsFlags{check: true}, "check", false},
		{"rotate only", opsFlags{rotate: "decoy"}, "rotate", false},
		{"init and check", opsFlags{initDir: "/tmp/x", check: true}, "", true},
		{"rotate and init", opsFlags{initDir: "/tmp/x", rotate: "all"}, "", true},
		{"check and mint", opsFlags{check: true, mintSrc: "db"}, "", true},
		{"rotate and caddy", opsFlags{rotate: "edge", proxyMode: "caddy"}, "", true},
	}
	for _, tc := range cases {
		got, err := parseOpsMode(tc.flags)
		if (err != nil) != tc.wantErr {
			t.Fatalf("%s: err=%v wantErr=%v", tc.name, err, tc.wantErr)
		}
		if err == nil && got != tc.want {
			t.Fatalf("%s: got=%q want=%q", tc.name, got, tc.want)
		}
	}
}

func TestRunInitCLICreatesValidStrictFiles(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "bundle")
	var out bytes.Buffer
	if err := runInitCLI(&out, dir, "nginx", false); err != nil {
		t.Fatalf("runInitCLI failed: %v", err)
	}
	for _, name := range []string{".env", "lures.json", "policies.json", "decoy-shadow.conf"} {
		info, err := os.Stat(filepath.Join(dir, name))
		if err != nil {
			t.Fatalf("missing %s: %v", name, err)
		}
		if info.Mode().Perm() != 0o600 {
			t.Fatalf("%s mode=%o want 0600", name, info.Mode().Perm())
		}
	}
	if _, err := LoadLuresConfig(filepath.Join(dir, "lures.json")); err != nil {
		t.Fatalf("generated lures.json invalid: %v", err)
	}
	if _, err := LoadPolicyConfig(filepath.Join(dir, "policies.json")); err != nil {
		t.Fatalf("generated policies.json invalid: %v", err)
	}
	shadowBytes, err := os.ReadFile(filepath.Join(dir, "decoy-shadow.conf"))
	if err != nil || !strings.Contains(string(shadowBytes), "decoy_shadow.log") {
		t.Fatalf("generated decoy-shadow.conf missing shadow log directive")
	}
	// Refuse overwrite without -force
	if err := runInitCLI(&out, dir, "nginx", false); err == nil {
		t.Fatal("expected overwrite refusal without -force")
	}
	// Allow overwrite with -force and caddy proxy target
	out.Reset()
	if err := runInitCLI(&out, dir, "caddy", true); err != nil {
		t.Fatalf("runInitCLI -force -caddy failed: %v", err)
	}
	if _, err := os.Stat(filepath.Join(dir, "Caddyfile.shadow")); err != nil {
		t.Fatalf("missing Caddyfile.shadow: %v", err)
	}
}

func TestRunCheckCLIPassAndCollectsErrors(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "check")
	var initOut bytes.Buffer
	if err := runInitCLI(&initOut, dir, "nginx", false); err != nil {
		t.Fatalf("runInitCLI failed: %v", err)
	}
	envMap, err := readEnvMap(filepath.Join(dir, ".env"))
	if err != nil {
		t.Fatalf("readEnvMap failed: %v", err)
	}
	var out bytes.Buffer
	if err := runCheckCLI(&out, func(k string) string { return envMap[k] }); err != nil {
		t.Fatalf("expected valid -init bundle to pass -check: %v\n%s", err, out.String())
	}
	var okRep checkReport
	if err := json.Unmarshal(out.Bytes(), &okRep); err != nil {
		t.Fatalf("decode report: %v", err)
	}
	if okRep.Status != "ok" || len(okRep.Errors) != 0 || len(okRep.Warnings) == 0 {
		t.Fatalf("unexpected report: %+v", okRep)
	}
	// Multiple errors collected in one run + low-entropy warning
	bad := map[string]string{
		"DECOY_SECRET":           "short",
		"EDGE_KEY":               "0123456789abcdef0123456789abcdef",
		"EDGE_KEY_PREVIOUS":      "0123456789abcdef0123456789abcdef",
		"CONTROL_KEY":            "0123456789abcdef0123456789abcdef",
		"WEBHOOK_SIGNING_SECRET": "tiny",
		"WEBHOOK_URL":            "ftp://invalid.example/hook",
		"BLOCKLIST_IGNORE_CIDRS": "not-a-cidr",
	}
	out.Reset()
	if err := runCheckCLI(&out, func(k string) string { return bad[k] }); err == nil {
		t.Fatal("expected error report")
	}
	var errRep checkReport
	if err := json.Unmarshal(out.Bytes(), &errRep); err != nil {
		t.Fatalf("decode error report: %v", err)
	}
	if errRep.Status != "error" || len(errRep.Errors) < 6 {
		t.Fatalf("expected >= 6 collected errors, got %+v", errRep)
	}
	if len(errRep.Warnings) == 0 {
		t.Fatalf("expected low-entropy warning, got %+v", errRep)
	}
}

func TestRunRotateCLIAllTargets(t *testing.T) {
	dir := t.TempDir()
	envPath := filepath.Join(dir, ".env")
	oldDecoy, err := randomHex(32)
	if err != nil {
		t.Fatal(err)
	}
	oldEdge, err := randomHex(32)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(envPath, []byte("DECOY_SECRET="+oldDecoy+"\nEDGE_KEY="+oldEdge+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	if err := runRotateCLI(&out, "decoy", envPath); err != nil {
		t.Fatalf("rotate decoy failed: %v", err)
	}
	s := out.String()
	if !strings.Contains(s, "export DECOY_SECRET_PREVIOUS='"+oldDecoy+"'") {
		t.Fatalf("missing single-quoted DECOY_SECRET_PREVIOUS promotion: %s", s)
	}
	if !strings.Contains(s, "Dual decoy prefixes during overlap:") {
		t.Fatalf("missing dual prefix notice: %s", s)
	}
	if !strings.Contains(s, "unset DECOY_SECRET_PREVIOUS") {
		t.Fatalf("missing cleanup unset command: %s", s)
	}
	// Shell metacharacters must be single-quoted, never double-quoted.
	evilEnv := filepath.Join(dir, "evil.env")
	if err := os.WriteFile(evilEnv, []byte("DECOY_SECRET=$(id)'bad\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	out.Reset()
	if err := runRotateCLI(&out, "decoy", evilEnv); err != nil {
		t.Fatalf("rotate evil env failed: %v", err)
	}
	if !strings.Contains(out.String(), "export DECOY_SECRET_PREVIOUS='$(id)'\\''bad'") {
		t.Fatalf("expected POSIX single-quoted escape, got: %s", out.String())
	}
	// Symlink target must be rejected even with -force.
	symDir := filepath.Join(t.TempDir(), "sym")
	if err := os.MkdirAll(symDir, 0o700); err != nil {
		t.Fatal(err)
	}
	victim := filepath.Join(dir, "victim.txt")
	if err := os.WriteFile(victim, []byte("keep"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(victim, filepath.Join(symDir, ".env")); err != nil {
		t.Fatal(err)
	}
	if err := runInitCLI(&out, symDir, "nginx", true); err == nil {
		t.Fatal("expected -init -force to refuse symlink target")
	}
	out.Reset()
	if err := runRotateCLI(&out, "all", envPath); err != nil {
		t.Fatalf("rotate all failed: %v", err)
	}
	for _, want := range []string{"DECOY_SECRET=", "EDGE_KEY=", "CONTROL_KEY=", "WEBHOOK_SIGNING_SECRET=", "unset DECOY_SECRET_PREVIOUS EDGE_KEY_PREVIOUS"} {
		if !strings.Contains(out.String(), want) {
			t.Fatalf("rotate all missing %q: %s", want, out.String())
		}
	}
	if err := runRotateCLI(&out, "unknown", envPath); err == nil {
		t.Fatal("expected error for unknown rotate target")
	}
}
