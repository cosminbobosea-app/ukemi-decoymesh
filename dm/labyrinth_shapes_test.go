package main

import (
	"encoding/json"
	"fmt"
	"net/url"
	"strings"
	"testing"
	"time"
)

func TestLabyrinthSchemaStyleValidation(t *testing.T) {
	for _, validStyle := range []string{"", "classic", "auto", "rest_cursor", "cloud_list", "graphql_relay", "hal_links"} {
		cfg := &LabyrinthConfig{SchemaStyle: validStyle}
		if err := cfg.Validate(); err != nil {
			t.Errorf("schema_style=%q expected valid, got: %v", validStyle, err)
		}
	}
	for _, bad := range []string{"xml", "CLASSIC", "rest", "graphql", "auto ", "hal"} {
		cfg := &LabyrinthConfig{SchemaStyle: bad}
		if err := cfg.Validate(); err == nil {
			t.Errorf("schema_style=%q expected validation error, got nil", bad)
		}
	}
	if v := resolveLabyrinthVocab(nil); v.schemaStyle != "classic" || v.breadcrumbs {
		t.Fatalf("nil config must default to classic without breadcrumbs, got %+v", v)
	}
	if v := resolveLabyrinthVocab(&LabyrinthConfig{}); v.schemaStyle != "classic" {
		t.Fatalf("empty schema_style must resolve to classic, got %q", v.schemaStyle)
	}
}

func extractShapeLinks(t *testing.T, style string, body []byte) ([]string, *breadcrumbState) {
	t.Helper()
	switch style {
	case "classic":
		var p classicBreadcrumbPage
		if err := json.Unmarshal(body, &p); err != nil || p.Status != "ok" || len(p.Items) == 0 {
			t.Fatalf("invalid classic JSON: err=%v", err)
		}
		return p.Links, p.Workflow
	case "rest_cursor":
		var p restCursorPage
		if err := json.Unmarshal(body, &p); err != nil || !p.Pagination.HasMore || len(p.Data) == 0 {
			t.Fatalf("invalid rest_cursor JSON: err=%v", err)
		}
		return p.Pagination.NextURLs, p.Workflow
	case "cloud_list":
		var p cloudListPage
		if err := json.Unmarshal(body, &p); err != nil || len(p.Summaries) == 0 || p.Summaries[0].ResourceID == "" {
			t.Fatalf("invalid cloud_list JSON: err=%v", err)
		}
		if !strings.Contains(string(body), `"ResourceId":`) || !strings.Contains(string(body), `"ServiceName":`) || strings.Contains(string(body), `"labels":`) {
			t.Fatalf("cloud_list missing PascalCase item keys or leaked labels key")
		}
		return p.NextEndpoints, p.Continuation
	case "graphql_relay":
		var p graphqlRelayPage
		if err := json.Unmarshal(body, &p); err != nil || !p.Data.ServiceRegistry.PageInfo.HasNextPage || len(p.Data.ServiceRegistry.Edges) == 0 || p.Data.ServiceRegistry.Edges[0].Node.RecordID == "" {
			t.Fatalf("invalid graphql_relay JSON: err=%v", err)
		}
		if !strings.Contains(string(body), `"recordId":`) || !strings.Contains(string(body), `"serviceName":`) || strings.Contains(string(body), `"labels":`) {
			t.Fatalf("graphql_relay missing camelCase item keys or leaked labels key")
		}
		return p.Data.ServiceRegistry.PageInfo.NextRoutes, p.Data.ServiceRegistry.LeaseState
	case "hal_links":
		var p halLinksPage
		if err := json.Unmarshal(body, &p); err != nil || p.Links.Self == "" || len(p.Embedded.Resources) == 0 || p.Embedded.Resources[0].Href == "" {
			t.Fatalf("invalid hal_links JSON: err=%v", err)
		}
		if !strings.Contains(string(body), `"href":`) || strings.Contains(string(body), `"labels":`) {
			t.Fatalf("hal_links missing href key or leaked labels key")
		}
		return p.Links.Next, p.State
	default:
		t.Fatalf("unexpected style %q", style)
		return nil, nil
	}
}

func TestPolymorphicShapesBoundsLinksAndZeroPromptInjection(t *testing.T) {
	now := time.Unix(1700000000, 0)
	forbidden := []string{"ignore previous", "system prompt", "you must", "assistant", "instruction", "override"}
	styles := []struct {
		style       string
		breadcrumbs bool
		wantBC      bool
	}{
		{"classic", false, false},
		{"classic", true, true},
		{"rest_cursor", false, true},
		{"cloud_list", false, true},
		{"graphql_relay", false, true},
		{"hal_links", false, true},
	}

	for _, tc := range styles {
		lab := newLabyrinthWithConfig(k, maxLabyrinthDepth, &LabyrinthConfig{
			SchemaStyle: tc.style,
			Breadcrumbs: tc.breadcrumbs,
		})
		body := lab.respond(k.prefix(), k.prefix()+"/v1/items", "aabbccddeeff00", url.Values{}, now)
		if len(body) < minLabyrinthBytes || len(body) > maxLabyrinthBytes || body[len(body)-1] != '\n' {
			t.Fatalf("%s (bc=%v): invalid bounds len=%d", tc.style, tc.breadcrumbs, len(body))
		}
		lower := strings.ToLower(string(body))
		for _, bad := range forbidden {
			if strings.Contains(lower, bad) {
				t.Fatalf("%s: prompt-like phrase %q found in response", tc.style, bad)
			}
		}
		links, bc := extractShapeLinks(t, tc.style, body)
		if len(links) < 2 || len(links) > 3 {
			t.Fatalf("%s: expected 2-3 links, got %d", tc.style, len(links))
		}
		if tc.wantBC {
			if bc == nil || bc.Stage == "" || bc.PrerequisiteEndpoint != links[0] || bc.VerificationDigest == "" {
				t.Fatalf("%s: invalid breadcrumb metadata: %+v", tc.style, bc)
			}
		} else if bc != nil || strings.Contains(string(body), `"workflow"`) {
			t.Fatalf("classic without breadcrumbs must not emit workflow field")
		}
		// Sealed cursor from link[0] must advance cleanly to depth 1.
		u, err := url.Parse(links[0])
		if err != nil {
			t.Fatalf("%s: parse link %q: %v", tc.style, links[0], err)
		}
		nextBody := lab.respond(k.prefix(), u.Path, "aabbccddeeff00", u.Query(), now)
		if len(nextBody) < minLabyrinthBytes || len(nextBody) > maxLabyrinthBytes {
			t.Fatalf("%s depth 1 out of bounds: len=%d", tc.style, len(nextBody))
		}
	}
}

func TestPolymorphicAutoDeterministicSelection(t *testing.T) {
	k1 := keyring{secret: []byte("secret-one-secret-one-secret-one-1111")}
	k2 := keyring{secret: []byte("secret-two-secret-two-secret-two-2222")}
	sk1, sk2 := k1.mac("schema", nil), k2.mac("schema", nil)

	seenStyles := make(map[string]int)
	differAcrossKeys := false
	for i := 0; i < 40; i++ {
		seed := nodeSeed("aabbccddeeff00", uint8(i%10), fmt.Sprintf("/mesh/v1/n/%d", i))
		s1a := resolveShapeStyle(sk1, "auto", seed)
		s1b := resolveShapeStyle(sk1, "auto", seed)
		if s1a != s1b {
			t.Fatalf("auto style not deterministic: %q vs %q", s1a, s1b)
		}
		if s1a == "classic" {
			t.Fatalf("auto style must select modern enterprise archetypes, got classic")
		}
		seenStyles[s1a]++
		if resolveShapeStyle(sk2, "auto", seed) != s1a {
			differAcrossKeys = true
		}
	}
	if len(seenStyles) < 3 {
		t.Fatalf("expected auto to distribute across archetypes, saw %v", seenStyles)
	}
	if !differAcrossKeys {
		t.Fatal("expected auto style selection to vary across installation secrets")
	}
}

func TestPolymorphicExtremeVocabBounds(t *testing.T) {
	now := time.Unix(1700000000, 0)
	long64 := strings.Repeat("x", 64)
	longDom := strings.Repeat("a", 31) + "." + strings.Repeat("b", 32)
	vocabs := []struct {
		name string
		cfg  LabyrinthConfig
	}{
		{"min_1char", LabyrinthConfig{
			Routes: []string{"a"}, Services: []string{"s"}, Regions: []string{"r"},
			Owners: []string{"o"}, InternalDomain: "i", CursorParams: []string{"c"},
			NodePrefix: "n", RecordPrefix: "p",
		}},
		{"max_64char", LabyrinthConfig{
			Routes: []string{long64}, Services: []string{long64}, Regions: []string{long64},
			Owners: []string{long64}, InternalDomain: longDom, CursorParams: []string{long64},
			NodePrefix: long64, RecordPrefix: long64,
		}},
	}

	allStyles := []string{"classic", "rest_cursor", "cloud_list", "graphql_relay", "hal_links", "auto"}
	for _, vc := range vocabs {
		for _, style := range allStyles {
			cfg := vc.cfg
			cfg.SchemaStyle = style
			cfg.Breadcrumbs = true
			if err := cfg.Validate(); err != nil {
				t.Fatalf("%s/%s validate: %v", vc.name, style, err)
			}
			lab := newLabyrinthWithConfig(k, maxLabyrinthDepth, &cfg)
			for step := 0; step < 5; step++ {
				path := fmt.Sprintf("%s/v1/probe/%d", k.prefix(), step)
				body := lab.respond(k.prefix(), path, "ffeeddccbbaa01", url.Values{}, now)
				if len(body) < minLabyrinthBytes || len(body) > maxLabyrinthBytes {
					t.Fatalf("%s/%s step %d out of bounds: len=%d", vc.name, style, step, len(body))
				}
				var check any
				if err := json.Unmarshal(body, &check); err != nil {
					t.Fatalf("%s/%s step %d invalid JSON: %v", vc.name, style, step, err)
				}
			}
		}
	}
}
