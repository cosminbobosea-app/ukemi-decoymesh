package main

import (
	"fmt"
	"strings"
)

const (
	maxLabyrinthListItems = 32
	maxLabyrinthTokenLen  = 64
)

// LabyrinthConfig defines optional anti-fingerprinting vocabulary and schema overrides.
type LabyrinthConfig struct {
	Routes            []string `json:"routes"`
	Services          []string `json:"services"`
	Regions           []string `json:"regions"`
	Owners            []string `json:"owners"`
	InternalDomain    string   `json:"internal_domain"`
	CursorParams      []string `json:"cursor_params"`
	NodePrefix        string   `json:"node_prefix"`
	RecordPrefix      string   `json:"record_prefix"`
	SchemaStyle       string   `json:"schema_style,omitempty"`
	Breadcrumbs       bool     `json:"breadcrumbs,omitempty"`
	HideBreadcrumbs   bool     `json:"hide_breadcrumbs,omitempty"`
	ReplayDelayMS     int      `json:"replay_delay_ms,omitempty"`
	StatefulCausality bool     `json:"stateful_causality,omitempty"`
	Polymorphic       bool     `json:"polymorphic,omitempty"`
}

type labyrinthVocab struct {
	routes          []string
	services        []string
	regions         []string
	owners          []string
	internalDomain  string
	cursorParams    []string
	nodePrefix      string
	recordPrefix    string
	schemaStyle     string
	breadcrumbs     bool
	hideBreadcrumbs bool
	polymorphic     bool
}

// Validate enforces fail-fast bounds and strict character allowlists.
func (c *LabyrinthConfig) Validate() error {
	if c == nil {
		return nil
	}
	lists := []struct {
		name  string
		vals  []string
		check func(string) bool
	}{
		{"routes", c.Routes, isValidRoute},
		{"services", c.Services, isValidIdent},
		{"regions", c.Regions, isValidIdent},
		{"owners", c.Owners, isValidIdent},
		{"cursor_params", c.CursorParams, isValidParam},
	}
	for _, l := range lists {
		if err := validateVocabList(l.name, l.vals, l.check); err != nil {
			return err
		}
	}
	if c.InternalDomain != "" && !isValidDomain(c.InternalDomain) {
		return fmt.Errorf("labyrinth.internal_domain invalid: %q", c.InternalDomain)
	}
	if c.NodePrefix != "" && !isValidIdent(c.NodePrefix) {
		return fmt.Errorf("labyrinth.node_prefix invalid: %q", c.NodePrefix)
	}
	if c.RecordPrefix != "" && !isValidIdent(c.RecordPrefix) {
		return fmt.Errorf("labyrinth.record_prefix invalid: %q", c.RecordPrefix)
	}
	if !isValidSchemaStyle(c.SchemaStyle) {
		return fmt.Errorf("labyrinth.schema_style invalid: %q", c.SchemaStyle)
	}
	if c.ReplayDelayMS < 0 || c.ReplayDelayMS > maxReplayDelayMS {
		return fmt.Errorf("labyrinth.replay_delay_ms %d out of range (0..%d)", c.ReplayDelayMS, maxReplayDelayMS)
	}
	return nil
}

func validateVocabList(name string, vals []string, check func(string) bool) error {
	if vals == nil {
		return nil
	}
	if len(vals) == 0 {
		return fmt.Errorf("labyrinth.%s must not be empty when specified", name)
	}
	if len(vals) > maxLabyrinthListItems {
		return fmt.Errorf("labyrinth.%s exceeds maximum %d entries", name, maxLabyrinthListItems)
	}
	for _, v := range vals {
		if !check(v) {
			return fmt.Errorf("labyrinth.%s contains invalid value %q", name, v)
		}
	}
	return nil
}

func isAlphaNum(b byte) bool {
	return (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z') || (b >= '0' && b <= '9')
}

func validVocabLen(s string) bool {
	return len(s) >= 1 && len(s) <= maxLabyrinthTokenLen
}

func isValidRoute(s string) bool {
	if !validVocabLen(s) || strings.HasPrefix(s, "/") || strings.HasSuffix(s, "/") ||
		strings.Contains(s, "..") || strings.Contains(s, "//") {
		return false
	}
	for i := 0; i < len(s); i++ {
		if b := s[i]; !isAlphaNum(b) && b != '/' && b != '_' && b != '-' {
			return false
		}
	}
	return true
}

func isValidIdent(s string) bool {
	if !validVocabLen(s) {
		return false
	}
	for i := 0; i < len(s); i++ {
		if b := s[i]; !isAlphaNum(b) && b != '.' && b != '_' && b != '-' {
			return false
		}
	}
	return true
}

func isValidDomain(s string) bool {
	return isValidIdent(s) && !strings.HasPrefix(s, ".") && !strings.HasSuffix(s, ".") && !strings.Contains(s, "..")
}

func isValidParam(s string) bool {
	if !validVocabLen(s) {
		return false
	}
	for i := 0; i < len(s); i++ {
		if b := s[i]; !isAlphaNum(b) && b != '_' && b != '-' {
			return false
		}
	}
	return true
}

func copyOrDefault(src, fallback []string) []string {
	if len(src) == 0 {
		return fallback
	}
	out := make([]string, len(src))
	copy(out, src)
	return out
}

func resolveLabyrinthVocab(cfg *LabyrinthConfig) labyrinthVocab {
	v := labyrinthVocab{
		routes:         nodeRoutes,
		services:       svcNames,
		regions:        regionNames,
		owners:         ownerTeams,
		internalDomain: "svc.internal",
		cursorParams:   cursorParams,
		nodePrefix:     "node",
		recordPrefix:   "rec",
		schemaStyle:    "classic",
	}
	if cfg == nil {
		return v
	}
	v.routes = copyOrDefault(cfg.Routes, v.routes)
	v.services = copyOrDefault(cfg.Services, v.services)
	v.regions = copyOrDefault(cfg.Regions, v.regions)
	v.owners = copyOrDefault(cfg.Owners, v.owners)
	v.cursorParams = copyOrDefault(cfg.CursorParams, v.cursorParams)
	if cfg.InternalDomain != "" {
		v.internalDomain = cfg.InternalDomain
	}
	if cfg.NodePrefix != "" {
		v.nodePrefix = cfg.NodePrefix
	}
	if cfg.RecordPrefix != "" {
		v.recordPrefix = cfg.RecordPrefix
	}
	if cfg.SchemaStyle != "" {
		v.schemaStyle = cfg.SchemaStyle
	}
	v.breadcrumbs = cfg.Breadcrumbs
	v.hideBreadcrumbs = cfg.HideBreadcrumbs
	v.polymorphic = cfg.Polymorphic
	return v
}

// EffectiveDepthCap returns the configured labyrinth depth cap (default 20).
func (c *LuresConfig) EffectiveDepthCap() uint8 {
	if c == nil || c.Defaults.LabyrinthDepthCap <= 0 || c.Defaults.LabyrinthDepthCap > maxLabyrinthDepth {
		return maxLabyrinthDepth
	}
	return uint8(c.Defaults.LabyrinthDepthCap)
}

// EffectiveLabyrinth returns the optional labyrinth config block (nil-safe).
func (c *LuresConfig) EffectiveLabyrinth() *LabyrinthConfig {
	if c == nil {
		return nil
	}
	return c.Labyrinth
}

// EffectiveReplayDelayMS returns the configured verified-replay delay in ms (default 0).
func (c *LuresConfig) EffectiveReplayDelayMS() int {
	if c == nil || c.Labyrinth == nil || c.Labyrinth.ReplayDelayMS <= 0 {
		return 0
	}
	if c.Labyrinth.ReplayDelayMS > maxReplayDelayMS {
		return maxReplayDelayMS
	}
	return c.Labyrinth.ReplayDelayMS
}

// EffectiveStatefulCausality returns whether bounded per-session replay causality is enabled (default false).
func (c *LuresConfig) EffectiveStatefulCausality() bool {
	return c != nil && c.Labyrinth != nil && c.Labyrinth.StatefulCausality
}
