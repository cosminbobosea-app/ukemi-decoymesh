package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"sort"
	"strings"
)

const (
	maxLureBodyBytes = 64 * 1024
	maxCustomLures   = 252 // byte codes 4..255 (1=env, 2=git-config, 3=mesh-api)
)

// LuresConfig defines the top-level JSON schema for dynamic decoy lures.
type LuresConfig struct {
	Version         int               `json:"version"`
	Defaults        LureDefaults      `json:"defaults"`
	Labyrinth       *LabyrinthConfig  `json:"labyrinth,omitempty"`
	SeededSources   []string          `json:"seeded_sources,omitempty"`
	RoutePrefix     string            `json:"route_prefix,omitempty"`
	TokenPrefix     string            `json:"token_prefix,omitempty"`
	ResponseHeaders map[string]string `json:"response_headers,omitempty"`
	Lures           []LureDef         `json:"lures"`
}

// LureDefaults holds default properties inherited by individual lures.
type LureDefaults struct {
	ContentType       string `json:"content_type"`
	CanaryTTLHours    int    `json:"canary_ttl_hours"`
	LabyrinthDepthCap int    `json:"labyrinth_depth_cap"`
}

// LureDef describes a single explicit decoy HTTP endpoint.
type LureDef struct {
	ID          string       `json:"id"`
	Path        string       `json:"path"`
	Method      string       `json:"method"`
	Status      int          `json:"status"`
	ContentType string       `json:"content_type"`
	Canary      CanaryConfig `json:"canary"`
	BodyLines   []string     `json:"body_lines"`
}

// CanaryConfig controls optional canary token injection into a lure body.
type CanaryConfig struct {
	Inject      bool   `json:"inject"`
	Placeholder string `json:"placeholder"`
}

// LoadLuresConfig strictly decodes and validates a lures JSON configuration file.
func LoadLuresConfig(path string) (*LuresConfig, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, fmt.Errorf("open lures config: %w", err)
	}
	defer f.Close()
	dec := json.NewDecoder(io.LimitReader(f, 2<<20))
	dec.DisallowUnknownFields()
	var cfg LuresConfig
	if err := dec.Decode(&cfg); err != nil {
		return nil, fmt.Errorf("decode lures config: %w", err)
	}
	var extra any
	if err := dec.Decode(&extra); err != io.EOF {
		return nil, errors.New("decode lures config: unexpected trailing data")
	}
	if err := cfg.Validate(); err != nil {
		return nil, err
	}
	return &cfg, nil
}

// Validate enforces fail-fast invariants and inherits default ContentType.
func (c *LuresConfig) Validate() error {
	if c == nil {
		return errors.New("lures config is nil")
	}
	if c.Version != 1 {
		return fmt.Errorf("unsupported lures config version: %d", c.Version)
	}
	if h := c.Defaults.CanaryTTLHours; h < 0 || (h > 0 && h < 24) || h > 2160 {
		return fmt.Errorf("defaults.canary_ttl_hours %d out of range (0 or 24..2160)", h)
	}
	if d := c.Defaults.LabyrinthDepthCap; d < 0 || d > maxLabyrinthDepth {
		return fmt.Errorf("defaults.labyrinth_depth_cap %d out of range (0..%d)", d, maxLabyrinthDepth)
	}
	if err := c.Labyrinth.Validate(); err != nil {
		return err
	}
	if len(c.Lures) == 0 {
		return errors.New("lures config must define at least one lure")
	}
	seenID, seenRoute := make(map[string]struct{}, len(c.Lures)), make(map[string]struct{}, len(c.Lures))
	var hasEnv, hasGit bool
	customCount := 0
	for i := range c.Lures {
		l := &c.Lures[i]
		if err := validateLure(l, c.Defaults.ContentType, seenID, seenRoute); err != nil {
			return err
		}
		if l.Path == "/.env" && !hasEnv {
			hasEnv = true
		} else if l.Path == "/.git/config" && !hasGit {
			hasGit = true
		} else if customCount++; customCount > maxCustomLures {
			return fmt.Errorf("too many custom lures: maximum %d supported", maxCustomLures)
		}
	}
	return validateLuresExtensions(c, seenID, customCount)
}

func validateLure(l *LureDef, defaultCT string, seenID, seenRoute map[string]struct{}) error {
	if err := validateLureMeta(l.ID, l.ContentType); err != nil {
		return err
	}
	if _, dup := seenID[l.ID]; dup {
		return fmt.Errorf("duplicate lure id: %q", l.ID)
	}
	seenID[l.ID] = struct{}{}
	if l.Method != "GET" && l.Method != "HEAD" && l.Method != "POST" {
		return fmt.Errorf("lure %q: invalid method %q", l.ID, l.Method)
	}
	if l.Path == "/" || l.Path == "/healthz" || !strings.HasPrefix(l.Path, "/") || strings.Contains(l.Path, "..") || strings.Contains(l.Path, "//") || strings.Contains(l.Path, "?") || hasUnsafeNginxChar(l.Path) {
		return fmt.Errorf("lure %q: invalid path %q", l.ID, l.Path)
	}
	key := l.Method + " " + l.Path
	if _, dup := seenRoute[key]; dup {
		return fmt.Errorf("duplicate lure route: %q", key)
	}
	seenRoute[key] = struct{}{}
	if l.Status < 200 || l.Status > 599 {
		return fmt.Errorf("lure %q: status %d out of range 200..599", l.ID, l.Status)
	}
	if l.Status == 429 || (l.Status >= 502 && l.Status <= 504) {
		return fmt.Errorf("lure %q: status %d conflicts with proxy error_page", l.ID, l.Status)
	}
	if len(l.BodyLines) == 0 {
		return fmt.Errorf("lure %q: body_lines must not be empty", l.ID)
	}
	joined := strings.Join(l.BodyLines, "\n")
	if len(joined) > maxLureBodyBytes {
		return fmt.Errorf("lure %q: body exceeds %d bytes", l.ID, maxLureBodyBytes)
	}
	if l.ContentType == "" {
		l.ContentType = defaultCT
	}
	if l.Canary.Inject {
		if l.Method == "HEAD" {
			return fmt.Errorf("lure %q: canary.inject cannot be true for HEAD method", l.ID)
		}
		if l.Canary.Placeholder == "" {
			return fmt.Errorf("lure %q: canary.placeholder must not be empty when inject is true", l.ID)
		}
		if !strings.Contains(joined, l.Canary.Placeholder) {
			return fmt.Errorf("lure %q: canary.placeholder %q not found in body_lines", l.ID, l.Canary.Placeholder)
		}
	}
	return nil
}

// UniquePaths returns deduplicated lure paths sorted alphabetically.
func (c *LuresConfig) UniquePaths() []string {
	if c == nil || len(c.Lures) == 0 {
		return nil
	}
	seen := make(map[string]struct{}, len(c.Lures))
	paths := make([]string, 0, len(c.Lures))
	for _, l := range c.Lures {
		if _, ok := seen[l.Path]; !ok {
			seen[l.Path] = struct{}{}
			paths = append(paths, l.Path)
		}
	}
	sort.Strings(paths)
	return paths
}

// CanaryMaxAgeDays returns effective canary validity in days (ceil(hours/24), default 30).
func (c *LuresConfig) CanaryMaxAgeDays() int {
	if c == nil || c.Defaults.CanaryTTLHours <= 0 {
		return maxAgeDays
	}
	return (c.Defaults.CanaryTTLHours + 23) / 24
}

// RenderBody joins BodyLines with "\n" and injects token when enabled.
func (l LureDef) RenderBody(token string) string {
	body := strings.Join(l.BodyLines, "\n")
	if l.Canary.Inject {
		body = strings.ReplaceAll(body, l.Canary.Placeholder, token)
	}
	return body
}

// DefaultLuresConfig returns the built-in /.env and /.git/config lures.
func DefaultLuresConfig() *LuresConfig {
	return &LuresConfig{
		Version:  1,
		Defaults: LureDefaults{ContentType: "text/plain", CanaryTTLHours: 720, LabyrinthDepthCap: 20},
		Lures: []LureDef{
			{ID: "env", Path: "/.env", Method: "GET", Status: 200, ContentType: "text/plain", Canary: CanaryConfig{Inject: true, Placeholder: "{{CANARY_TOKEN}}"}, BodyLines: []string{"APP_ENV=production", "APP_NAME=core-api", "PORT=8080", "LOG_LEVEL=info", "DB_HOST=db-primary.internal", "DB_PORT=5432", "DB_NAME=app_prod", "DB_SSLMODE=require", "REDIS_HOST=redis.internal", "REDIS_PORT=6379", "CACHE_DRIVER=redis", "SESSION_LIFETIME=120", "SMTP_HOST=smtp.internal", "SMTP_PORT=587", "QUEUE_CONNECTION=redis", "INTERNAL_API={{PREFIX}}/v1", "SERVICE_TOKEN={{CANARY_TOKEN}}", "FEATURE_AUDIT_LOG=true"}},
			{ID: "git-config", Path: "/.git/config", Method: "GET", Status: 200, ContentType: "text/plain", Canary: CanaryConfig{Inject: true, Placeholder: "{{CANARY_TOKEN}}"}, BodyLines: []string{"[core]", "\tbare = false", "[http]", "\textraHeader = Authorization: Bearer {{CANARY_TOKEN}}", "[remote \"origin\"]", "\turl = https://{{HOST}}{{PREFIX}}/repo.git"}},
		},
	}
}

type compiledLures struct {
	byRoute  map[string]LureDef
	codes    map[string]byte
	names    map[byte]string
	bySource map[string]byte
	seeded   map[byte]bool
	evasion  evasionConfig
}

func compileLures(cfg *LuresConfig) compiledLures {
	if cfg == nil {
		cfg = DefaultLuresConfig()
	}
	res := compiledLures{
		byRoute:  make(map[string]LureDef, len(cfg.Lures)),
		codes:    make(map[string]byte, len(cfg.Lures)),
		names:    map[byte]string{1: "env", 2: "git-config", 3: "mesh-api"},
		bySource: make(map[string]byte, len(cfg.Lures)+len(cfg.SeededSources)+1),
		seeded:   make(map[byte]bool, len(cfg.SeededSources)+1),
		evasion:  cfg.evasion(),
	}
	hasEnv, hasGit, nextCode := false, false, 4
	for _, l := range cfg.Lures {
		key := l.Method + " " + l.Path
		res.byRoute[key] = l
		var code byte
		switch {
		case l.Path == "/.env" && !hasEnv:
			code, hasEnv = 1, true
		case l.Path == "/.git/config" && !hasGit:
			code, hasGit = 2, true
		default:
			code, nextCode = byte(nextCode), nextCode+1
		}
		res.codes[key], res.names[code], res.bySource[l.ID] = code, l.ID, code
	}
	registerSeededSources(&res, cfg.SeededSources, nextCode)
	return res
}
