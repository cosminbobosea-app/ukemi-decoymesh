package main

import (
	"bytes"
	"encoding/json"
	"net/url"
	"strings"
	"testing"
	"time"
)

func TestLabyrinthConfigValidation(t *testing.T) {
	var nilCfg *LabyrinthConfig
	if err := nilCfg.Validate(); err != nil {
		t.Fatalf("nil config should validate: %v", err)
	}
	if err := (&LabyrinthConfig{}).Validate(); err != nil {
		t.Fatalf("empty config should validate: %v", err)
	}
	full := &LabyrinthConfig{
		Routes: []string{"v2/a/b", "api_1/items-list"}, Services: []string{"svc-a.1"},
		Regions: []string{"eu-north-1"}, Owners: []string{"team_ops"},
		InternalDomain: "mesh.corp.internal", CursorParams: []string{"page_cursor", "next-id"},
		NodePrefix: "shard.1", RecordPrefix: "ent_1",
	}
	if err := full.Validate(); err != nil {
		t.Fatalf("valid full config failed: %v", err)
	}

	tooMany := make([]string, maxLabyrinthListItems+1)
	for i := range tooMany {
		tooMany[i] = "a"
	}
	long65 := strings.Repeat("a", maxLabyrinthTokenLen+1)

	bad := []struct {
		name string
		cfg  *LabyrinthConfig
	}{
		{"empty_routes_slice", &LabyrinthConfig{Routes: []string{}}},
		{"empty_services_slice", &LabyrinthConfig{Services: []string{}}},
		{"empty_params_slice", &LabyrinthConfig{CursorParams: []string{}}},
		{"too_many_routes", &LabyrinthConfig{Routes: tooMany}},
		{"too_many_services", &LabyrinthConfig{Services: tooMany}},
		{"route_65_chars", &LabyrinthConfig{Routes: []string{long65}}},
		{"route_empty_elem", &LabyrinthConfig{Routes: []string{""}}},
		{"route_leading_slash", &LabyrinthConfig{Routes: []string{"/v1/items"}}},
		{"route_trailing_slash", &LabyrinthConfig{Routes: []string{"v1/items/"}}},
		{"route_dotdot", &LabyrinthConfig{Routes: []string{"v1/../items"}}},
		{"route_doubleslash", &LabyrinthConfig{Routes: []string{"v1//items"}}},
		{"route_space", &LabyrinthConfig{Routes: []string{"v1/a b"}}},
		{"route_dollar", &LabyrinthConfig{Routes: []string{"v1/$var"}}},
		{"route_semicolon", &LabyrinthConfig{Routes: []string{"v1/a;b"}}},
		{"route_hash", &LabyrinthConfig{Routes: []string{"v1/a#b"}}},
		{"service_65_chars", &LabyrinthConfig{Services: []string{long65}}},
		{"service_ctrl", &LabyrinthConfig{Services: []string{"svc\x00a"}}},
		{"service_newline", &LabyrinthConfig{Services: []string{"svc\na"}}},
		{"region_space", &LabyrinthConfig{Regions: []string{"eu west"}}},
		{"owner_semicolon", &LabyrinthConfig{Owners: []string{"ops;1"}}},
		{"domain_leading_dot", &LabyrinthConfig{InternalDomain: ".corp.internal"}},
		{"domain_trailing_dot", &LabyrinthConfig{InternalDomain: "corp.internal."}},
		{"domain_dotdot", &LabyrinthConfig{InternalDomain: "corp..internal"}},
		{"domain_dollar", &LabyrinthConfig{InternalDomain: "corp.$a"}},
		{"param_dot", &LabyrinthConfig{CursorParams: []string{"page.token"}}},
		{"param_hash", &LabyrinthConfig{CursorParams: []string{"next#1"}}},
		{"node_prefix_space", &LabyrinthConfig{NodePrefix: "node 1"}},
		{"record_prefix_65", &LabyrinthConfig{RecordPrefix: long65}},
	}
	for _, tc := range bad {
		if err := tc.cfg.Validate(); err == nil {
			t.Errorf("%s: expected validation error, got nil", tc.name)
		}
	}

	rawUnknown := `{"version":1,"labyrinth":{"unknown_key":["x"]},"lures":[{"id":"a","path":"/probe","method":"GET","status":200,"body_lines":["ok"]}]}`
	if _, err := LoadLuresConfig(writeTempConfig(t, rawUnknown)); err == nil {
		t.Fatal("expected DisallowUnknownFields to reject unknown labyrinth field")
	}
}

func TestLabyrinthCustomVocabAndDefaults(t *testing.T) {
	now := time.Now().UTC()
	prefix := k.prefix()
	cid := "0123456789abcd"

	// nil LabyrinthConfig must match built-in defaults identically (items, node, routes).
	defA := newLabyrinth(k)
	defB := newLabyrinthWithConfig(k, maxLabyrinthDepth, nil)
	var pA, pB synthPage
	if err := json.Unmarshal(defA.respond(prefix, prefix+"/v1/a", cid, url.Values{}, now), &pA); err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(defB.respond(prefix, prefix+"/v1/a", cid, url.Values{}, now), &pB); err != nil {
		t.Fatal(err)
	}
	if pA.Node != pB.Node || len(pA.Items) != len(pB.Items) || pA.Items[0].Endpoint != pB.Items[0].Endpoint {
		t.Fatalf("nil labyrinth config diverged from built-in defaults")
	}

	custom := &LabyrinthConfig{
		Routes: []string{"v9/custom/feed"}, Services: []string{"vault-gw"},
		Regions: []string{"eu-north-1"}, Owners: []string{"sec-eng"},
		InternalDomain: "mesh.corp.internal", CursorParams: []string{"cont_tok"},
		NodePrefix: "shard", RecordPrefix: "ent",
	}
	lab := newLabyrinthWithConfig(k, 5, custom)
	b0 := lab.respond(prefix, prefix+"/v9/entry", cid, url.Values{}, now)
	if len(b0) < minLabyrinthBytes || len(b0) > maxLabyrinthBytes {
		t.Fatalf("custom vocab step 0 size %d out of bounds", len(b0))
	}
	var p0 synthPage
	if err := json.Unmarshal(b0, &p0); err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(p0.Node, "shard-") || len(p0.Items) == 0 {
		t.Fatalf("expected shard- node prefix, got %q", p0.Node)
	}
	it := p0.Items[0]
	if !strings.HasPrefix(it.ID, "ent-00-") || it.Service != "vault-gw" || it.Region != "eu-north-1" ||
		it.Owner != "sec-eng" || !strings.Contains(it.Endpoint, "vault-gw.eu-north-1.mesh.corp.internal") {
		t.Fatalf("custom vocab item mismatch: %+v", it)
	}
	u, err := url.Parse(p0.Links[0])
	if err != nil || !strings.Contains(u.Path, "/v9/custom/feed/") || !u.Query().Has("cont_tok") {
		t.Fatalf("custom vocab link mismatch: %q", p0.Links[0])
	}
	// Follow step 0 -> step 1 using the custom cursor parameter.
	b1 := lab.respond(prefix, u.Path, cid, u.Query(), now)
	var p1 synthPage
	if err := json.Unmarshal(b1, &p1); err != nil || p1.Depth != 1 || len(b1) < minLabyrinthBytes {
		t.Fatalf("custom vocab step 1 failed: err=%v depth=%d bytes=%d", err, p1.Depth, len(b1))
	}
}

func TestLabyrinthExtremeVocabBounds(t *testing.T) {
	now := time.Now().UTC()
	prefix := k.prefix()
	s1 := "a"
	s64 := strings.Repeat("x", maxLabyrinthTokenLen)

	cases := []struct {
		name string
		cfg  *LabyrinthConfig
	}{
		{"min_1char", &LabyrinthConfig{
			Routes: []string{s1}, Services: []string{s1}, Regions: []string{s1}, Owners: []string{s1},
			InternalDomain: s1, CursorParams: []string{s1}, NodePrefix: s1, RecordPrefix: s1,
		}},
		{"max_64char", &LabyrinthConfig{
			Routes: []string{s64}, Services: []string{s64}, Regions: []string{s64}, Owners: []string{s64},
			InternalDomain: s64, CursorParams: []string{s64}, NodePrefix: s64, RecordPrefix: s64,
		}},
	}
	for _, tc := range cases {
		if err := tc.cfg.Validate(); err != nil {
			t.Fatalf("%s: expected valid config, got: %v", tc.name, err)
		}
		lab := newLabyrinthWithConfig(k, 5, tc.cfg)
		for i := 0; i < 6; i++ {
			cid := "aabbccddeeff0" + string(rune('0'+i))
			body := lab.respond(prefix, prefix+"/probe/"+string(rune('a'+i)), cid, url.Values{}, now)
			if bytes.Equal(body, devnullBody) || len(body) < minLabyrinthBytes || len(body) > maxLabyrinthBytes {
				t.Fatalf("%s iter %d: size %d outside [%d, %d]", tc.name, i, len(body), minLabyrinthBytes, maxLabyrinthBytes)
			}
		}
	}
}

func TestAIAgentOpenAPILurePack(t *testing.T) {
	cfg, err := LoadLuresConfig("../examples/lures/ai-agent-openapi.json")
	if err != nil {
		t.Fatalf("failed to load ai-agent-openapi.json: %v", err)
	}
	if cfg.Labyrinth == nil || len(cfg.Labyrinth.Routes) == 0 {
		t.Fatal("expected custom labyrinth block in ai-agent-openapi.json")
	}
	prefix := k.prefix()
	enforce, err := RenderNginxConf(prefix, cfg, false)
	if err != nil {
		t.Fatalf("enforce RenderNginxConf failed: %v", err)
	}
	if strings.Contains(enforce, "location ~ ") {
		t.Fatal("enforce config must use exact location = blocks")
	}
	shadow, err := RenderNginxConf(prefix, cfg, true)
	if err != nil {
		t.Fatalf("shadow RenderNginxConf failed: %v", err)
	}
	if strings.Contains(shadow, "DECOY_ADDR") || strings.Contains(shadow, "@devnull") {
		t.Fatal("shadow config must not reference DECOY_ADDR or @devnull")
	}

	wantPaths := []string{"/openapi.json", "/.well-known/openid-configuration", "/.aws/credentials", "/actuator/env", "/.env", "/.git/config"}
	for _, p := range wantPaths {
		if !strings.Contains(enforce, "location = "+p+" {") || !strings.Contains(shadow, "location = "+p+" {") {
			t.Fatalf("missing location = %s in rendered Nginx config", p)
		}
	}

	tok := k.mint(4, time.Now().UTC())
	jsonPaths := map[string]bool{"/openapi.json": true, "/.well-known/openid-configuration": true, "/actuator/env": true}
	for _, l := range cfg.Lures {
		body := strings.ReplaceAll(strings.ReplaceAll(l.RenderBody(tok), "{{PREFIX}}", prefix), "{{HOST}}", "api.example.com")
		if strings.Contains(body, "{{") {
			t.Fatalf("lure %q left unsubstituted placeholder in body", l.ID)
		}
		if jsonPaths[l.Path] && !json.Valid([]byte(body)) {
			t.Fatalf("lure %q (%s) rendered invalid JSON:\n%s", l.ID, l.Path, body)
		}
	}
}
