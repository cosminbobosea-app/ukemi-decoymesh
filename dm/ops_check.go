package main

import (
	"encoding/json"
	"fmt"
	"io"
	"os"
	"strings"
)

type opsFlags struct {
	initDir   string
	rotate    string
	check     bool
	force     bool
	envFile   string
	proxyMode string
	mintSrc   string
}

func envOr(k, fallback string) string {
	if v := strings.TrimSpace(k); v != "" {
		return v
	}
	return fallback
}

func hasControlBytes(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] < 0x20 || s[i] == 0x7f {
			return true
		}
	}
	return false
}

func shellQuote(s string) string {
	return "'" + strings.ReplaceAll(s, "'", "'\\''") + "'"
}

func writeSecureFile(path string, data []byte, force bool) error {
	if info, err := os.Lstat(path); err == nil {
		if info.Mode()&os.ModeSymlink != 0 {
			return fmt.Errorf("%s is a symlink; refusing to overwrite", path)
		}
		if !force {
			return fmt.Errorf("%s already exists (pass -force to overwrite)", path)
		}
	} else if !os.IsNotExist(err) {
		return fmt.Errorf("stat %s: %w", path, err)
	}
	flags := os.O_CREATE | os.O_WRONLY
	if force {
		flags |= os.O_TRUNC
	} else {
		flags |= os.O_EXCL
	}
	f, err := os.OpenFile(path, flags, 0o600)
	if err != nil {
		return fmt.Errorf("write %s: %w", path, err)
	}
	if err := f.Chmod(0o600); err != nil {
		_ = f.Close()
		return fmt.Errorf("chmod %s: %w", path, err)
	}
	if _, err := f.Write(data); err != nil {
		_ = f.Close()
		return fmt.Errorf("write %s: %w", path, err)
	}
	return f.Close()
}

func starterLuresConfig() *LuresConfig {
	return &LuresConfig{
		Version: 1,
		Defaults: LureDefaults{
			ContentType:       "text/plain; charset=utf-8",
			CanaryTTLHours:    720,
			LabyrinthDepthCap: 20,
		},
		Labyrinth: &LabyrinthConfig{
			SchemaStyle: "auto",
			Breadcrumbs: true,
		},
		SeededSources: []string{"prod-db-canary", "ci-pipeline-secret"},
		RoutePrefix:   "svc-gw",
		TokenPrefix:   "sk_live_",
		Lures: []LureDef{
			{
				ID:          "env",
				Path:        "/.env",
				Method:      "GET",
				Status:      200,
				ContentType: "text/plain; charset=utf-8",
				Canary:      CanaryConfig{Inject: true, Placeholder: "{{CANARY_TOKEN}}"},
				BodyLines: []string{
					"INTERNAL_API=https://{{HOST}}{{PREFIX}}/v1/token/verify",
					"SERVICE_TOKEN={{CANARY_TOKEN}}",
				},
			},
			{
				ID:          "git-config",
				Path:        "/.git/config",
				Method:      "GET",
				Status:      200,
				ContentType: "text/plain; charset=utf-8",
				Canary:      CanaryConfig{Inject: true, Placeholder: "{{CANARY_TOKEN}}"},
				BodyLines: []string{
					"[core]",
					"repositoryformatversion = 0",
					"[remote \"origin\"]",
					"url = https://ci:{{CANARY_TOKEN}}@{{HOST}}{{PREFIX}}/repo.git",
				},
			},
			{
				ID:          "openapi",
				Path:        "/openapi.json",
				Method:      "GET",
				Status:      200,
				ContentType: "application/json",
				Canary:      CanaryConfig{Inject: true, Placeholder: "{{CANARY_TOKEN}}"},
				BodyLines: []string{
					`{"openapi":"3.0.3","info":{"title":"Internal API","version":"1.0.0"},"servers":[{"url":"https://{{HOST}}{{PREFIX}}"}],"components":{"securitySchemes":{"bearer":{"type":"http","scheme":"bearer","bearerFormat":"{{CANARY_TOKEN}}"}}}}`,
				},
			},
		},
	}
}

func starterPolicyConfig() *PolicyConfig {
	return &PolicyConfig{
		TaintedTTLMinutes: 15,
		BreachTTLMinutes:  30,
		Routes: []RoutePolicy{
			{
				Path:          "/api/v1/export",
				Methods:       []string{"POST"},
				BoundSources:  []string{"prod-db-canary"},
				TaintedAction: "deny",
				BreachAction:  "step_up",
				DriftAction:   "audit",
				Enforce:       false,
			},
		},
	}
}

type checkReport struct {
	Status   string   `json:"status"`
	Checks   int      `json:"checks"`
	Warnings []string `json:"warnings,omitempty"`
	Errors   []string `json:"errors,omitempty"`
}

func runCheckCLI(w io.Writer, getenv func(string) string) error {
	var errs, warns []string
	checks := 0
	checkSecret := func(name, val string, required bool) {
		checks++
		if val == "" {
			if required {
				errs = append(errs, name+" is missing")
			}
			return
		}
		if len(val) < 32 {
			errs = append(errs, name+" is shorter than 32 characters")
		} else if hasLowEntropy(val) {
			warns = append(warns, name+" appears low-entropy; generate with crypto/rand or openssl rand -hex 32")
		}
	}
	secret, prevSecret := getenv("DECOY_SECRET"), getenv("DECOY_SECRET_PREVIOUS")
	edge, prevEdge := getenv("EDGE_KEY"), getenv("EDGE_KEY_PREVIOUS")
	checkSecret("DECOY_SECRET", secret, true)
	checkSecret("EDGE_KEY", edge, true)
	checks++
	if err := validatePrevSecret("DECOY_SECRET_PREVIOUS", secret, prevSecret); err != nil {
		errs = append(errs, err.Error())
	}
	checks++
	if err := validatePrevSecret("EDGE_KEY_PREVIOUS", edge, prevEdge); err != nil {
		errs = append(errs, err.Error())
	}
	checks++
	ctrl := getenv("CONTROL_KEY")
	if ctrl != "" {
		if len(ctrl) < 32 {
			errs = append(errs, "CONTROL_KEY is shorter than 32 characters")
		} else if ctrl == edge {
			errs = append(errs, "CONTROL_KEY must differ from EDGE_KEY")
		} else if hasLowEntropy(ctrl) {
			warns = append(warns, "CONTROL_KEY appears low-entropy")
		}
	} else if edge != "" {
		warns = append(warns, "CONTROL_KEY unset; /internal/* falls back to X-Edge-Key")
	}
	checks++
	if whs := getenv("WEBHOOK_SIGNING_SECRET"); whs != "" && len(whs) < 32 {
		errs = append(errs, "WEBHOOK_SIGNING_SECRET is shorter than 32 characters")
	} else if whs == "" {
		warns = append(warns, "WEBHOOK_SIGNING_SECRET unset; outbound webhooks will be unsigned")
	}
	checks++
	if err := validateWebhookURL(getenv("WEBHOOK_URL")); err != nil {
		errs = append(errs, err.Error())
	}
	if lp := getenv("LURES_CONFIG"); lp != "" {
		checks++
		if _, err := LoadLuresConfig(lp); err != nil {
			errs = append(errs, "LURES_CONFIG: "+err.Error())
		}
	}
	if pp := getenv("POLICIES_CONFIG"); pp != "" {
		checks++
		if _, err := LoadPolicyConfig(pp); err != nil {
			errs = append(errs, "POLICIES_CONFIG: "+err.Error())
		}
		if strings.TrimSpace(getenv("BLOCKLIST_IGNORE_CIDRS")) == "" {
			warns = append(warns, "POLICIES_CONFIG set without BLOCKLIST_IGNORE_CIDRS; exclude internal scanners/NAT before enforcing")
		}
	}
	if raw := getenv("BLOCKLIST_IGNORE_CIDRS"); raw != "" {
		checks++
		if _, err := parseIgnoreCIDRs(raw); err != nil {
			errs = append(errs, err.Error())
		}
	}
	rep := checkReport{Status: "ok", Checks: checks, Warnings: warns, Errors: errs}
	if len(errs) > 0 {
		rep.Status = "error"
	}
	raw, _ := json.MarshalIndent(rep, "", "  ")
	_, _ = fmt.Fprintf(w, "%s\n", raw)
	if len(errs) > 0 {
		return fmt.Errorf("configuration check failed with %d error(s)", len(errs))
	}
	return nil
}
