package main

import (
	"bufio"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
)

func randomHex(bytesLen int) (string, error) {
	buf := make([]byte, bytesLen)
	if _, err := rand.Read(buf); err != nil {
		return "", err
	}
	return hex.EncodeToString(buf), nil
}

func parseOpsMode(f opsFlags) (string, error) {
	count, mode := 0, ""
	if f.initDir != "" {
		count, mode = count+1, "init"
	}
	if f.rotate != "" {
		count, mode = count+1, "rotate"
	}
	if f.check {
		count, mode = count+1, "check"
	}
	if count > 1 {
		return "", errors.New("-init, -rotate, and -check are mutually exclusive")
	}
	if mode == "" {
		return "", nil
	}
	if f.mintSrc != "" {
		return "", fmt.Errorf("-%s cannot be combined with -mint", mode)
	}
	if (mode == "rotate" || mode == "check") && f.proxyMode != "" {
		return "", fmt.Errorf("-%s cannot be combined with -%s", mode, f.proxyMode)
	}
	return mode, nil
}

func maybeRunOpsCLI(f opsFlags, w io.Writer) (bool, error) {
	mode, err := parseOpsMode(f)
	if err != nil {
		return true, err
	}
	switch mode {
	case "init":
		return true, runInitCLI(w, f.initDir, f.proxyMode, f.force)
	case "check":
		return true, runCheckCLI(w, os.Getenv)
	case "rotate":
		return true, runRotateCLI(w, f.rotate, f.envFile)
	default:
		return false, nil
	}
}

func runInitCLI(w io.Writer, dir, proxyMode string, force bool) error {
	if proxyMode == "" {
		proxyMode = "nginx"
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return fmt.Errorf("create init dir: %w", err)
	}
	proxyFile := "decoy-shadow.conf"
	if proxyMode == "caddy" {
		proxyFile = "Caddyfile.shadow"
	} else if proxyMode == "traefik" {
		proxyFile = "decoy-shadow.yml"
	}
	envPath := filepath.Join(dir, ".env")
	luresPath := filepath.Join(dir, "lures.json")
	policiesPath := filepath.Join(dir, "policies.json")
	proxyPath := filepath.Join(dir, proxyFile)
	targets := []string{envPath, luresPath, policiesPath, proxyPath}
	secrets := make([]string, 4)
	for i := range secrets {
		s, err := randomHex(32)
		if err != nil {
			return err
		}
		secrets[i] = s
	}
	luresCfg, polCfg := starterLuresConfig(), starterPolicyConfig()
	if err := luresCfg.Validate(); err != nil {
		return err
	}
	if err := polCfg.Validate(); err != nil {
		return err
	}
	luresJSON, err := json.MarshalIndent(luresCfg, "", "  ")
	if err != nil {
		return err
	}
	polJSON, err := json.MarshalIndent(polCfg, "", "  ")
	if err != nil {
		return err
	}
	keys := keyring{secret: []byte(secrets[0]), maxAgeDays: luresCfg.CanaryMaxAgeDays()}
	proxyOut, err := renderProxyConfig(proxyMode, keys.prefixes(), luresCfg, true)
	if err != nil {
		return err
	}
	absDir, _ := filepath.Abs(dir)
	envBody := strings.Join([]string{
		"LISTEN_ADDR=127.0.0.1:8080",
		"METRICS_ADDR=127.0.0.1:9090",
		"LURES_CONFIG=" + filepath.Join(absDir, "lures.json"),
		"POLICIES_CONFIG=" + filepath.Join(absDir, "policies.json"),
		"DECOY_SECRET=" + secrets[0],
		"EDGE_KEY=" + secrets[1],
		"CONTROL_KEY=" + secrets[2],
		"WEBHOOK_SIGNING_SECRET=" + secrets[3],
		"WEBHOOK_URL=",
		"BLOCKLIST_IGNORE_CIDRS=",
		"",
	}, "\n")
	files := []struct {
		path string
		data []byte
	}{
		{envPath, []byte(envBody)},
		{luresPath, append(luresJSON, '\n')},
		{policiesPath, append(polJSON, '\n')},
		{proxyPath, []byte(proxyOut)},
	}
	for _, f := range files {
		if err := writeSecureFile(f.path, f.data, force); err != nil {
			return err
		}
	}
	fmt.Fprintf(w, "Initialized Ukemi - DecoyMesh bundle in %s (chmod 600):\n", dir)
	for _, p := range targets {
		fmt.Fprintf(w, "  - %s\n", p)
	}
	fmt.Fprintf(w, "Next: set -a && source %s && set +a && ./dm -check\n", envPath)
	return nil
}

func readEnvMap(path string) (map[string]string, error) {
	out := map[string]string{}
	if path == "" {
		return out, nil
	}
	if info, err := os.Lstat(path); err == nil && info.Mode()&os.ModeSymlink != 0 {
		return nil, fmt.Errorf("env file %s is a symlink; refusing to read", path)
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, fmt.Errorf("open env file: %w", err)
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		line = strings.TrimPrefix(line, "export ")
		k, v, ok := strings.Cut(line, "=")
		if !ok {
			continue
		}
		v = strings.TrimSpace(v)
		if len(v) >= 2 && ((v[0] == '"' && v[len(v)-1] == '"') || (v[0] == '\'' && v[len(v)-1] == '\'')) {
			v = v[1 : len(v)-1]
		}
		out[strings.TrimSpace(k)] = v
	}
	return out, sc.Err()
}

func runRotateCLI(w io.Writer, target, envFile string) error {
	envMap, err := readEnvMap(envFile)
	if err != nil {
		return err
	}
	getVal := func(k string) string {
		if v, ok := envMap[k]; ok {
			return v
		}
		return os.Getenv(k)
	}
	type item struct{ name, prev string }
	var items []item
	switch strings.ToLower(strings.TrimSpace(target)) {
	case "decoy":
		items = []item{{"DECOY_SECRET", "DECOY_SECRET_PREVIOUS"}}
	case "edge":
		items = []item{{"EDGE_KEY", "EDGE_KEY_PREVIOUS"}}
	case "control":
		items = []item{{"CONTROL_KEY", ""}}
	case "webhook":
		items = []item{{"WEBHOOK_SIGNING_SECRET", ""}}
	case "all":
		items = []item{
			{"DECOY_SECRET", "DECOY_SECRET_PREVIOUS"},
			{"EDGE_KEY", "EDGE_KEY_PREVIOUS"},
			{"CONTROL_KEY", ""},
			{"WEBHOOK_SIGNING_SECRET", ""},
		}
	default:
		return fmt.Errorf("invalid -rotate target %q (use decoy, edge, control, webhook, or all)", target)
	}
	fmt.Fprintln(w, "# Step 1: Export new secret(s) and keep previous value(s) during overlap")
	var unsets []string
	for _, it := range items {
		fresh, err := randomHex(32)
		if err != nil {
			return err
		}
		cur := getVal(it.name)
		if hasControlBytes(cur) {
			return fmt.Errorf("%s contains control characters; refusing to emit shell export", it.name)
		}
		if it.prev != "" && cur != "" {
			fmt.Fprintf(w, "export %s=%s\n", it.prev, shellQuote(cur))
			unsets = append(unsets, it.prev)
		}
		fmt.Fprintf(w, "export %s=%s\n", it.name, shellQuote(fresh))
		if it.name == "DECOY_SECRET" && len(cur) >= 32 {
			ps := (keyring{secret: []byte(fresh), prevSecret: []byte(cur)}).prefixes()
			fmt.Fprintf(w, "# Dual decoy prefixes during overlap: active=%s previous=%s\n", ps[0], ps[1])
		}
	}
	fmt.Fprintln(w, "# Step 2: Re-render and reload your proxy config, then restart ./dm")
	fmt.Fprintln(w, "# Step 3: After canary TTL / rollout completes, remove overlap variables:")
	if len(unsets) > 0 {
		fmt.Fprintf(w, "unset %s\n", strings.Join(unsets, " "))
	} else {
		fmt.Fprintln(w, "# (no *_PREVIOUS overlap variable needed for this target)")
	}
	return nil
}
