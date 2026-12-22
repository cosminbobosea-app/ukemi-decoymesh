package main

import (
	"encoding/hex"
	"encoding/json"
)

var (
	polymorphicStyles = []string{"rest_cursor", "cloud_list", "graphql_relay", "hal_links"}
	breadcrumbStages  = []string{
		"shard_manifest_pending",
		"quorum_verification_ready",
		"escrow_lease_active",
		"partition_snapshot_ready",
	}
)

func isValidSchemaStyle(s string) bool {
	switch s {
	case "", "classic", "auto", "rest_cursor", "cloud_list", "graphql_relay", "hal_links":
		return true
	default:
		return false
	}
}

func resolveShapeStyle(schemaKey []byte, style string, seed [32]byte) string {
	if style == "auto" {
		idx := int(macWith(schemaKey, "node-shape", seed[:])[0]) % len(polymorphicStyles)
		return polymorphicStyles[idx]
	}
	if style == "" {
		return "classic"
	}
	return style
}

// breadcrumbState holds purely neutral API state-machine metadata (zero prompt instructions).
type breadcrumbState struct {
	Stage                string `json:"stage"`
	PrerequisiteEndpoint string `json:"prerequisite_endpoint"`
	RemainingPartitions  int    `json:"remaining_partitions"`
	VerificationDigest   string `json:"verification_digest"`
}

func buildBreadcrumb(seed [32]byte, depth, depthCap uint8, links []string) *breadcrumbState {
	prereq := ""
	if len(links) > 0 {
		prereq = links[0]
	}
	rem := int(clampDepthCap(depthCap)) - int(depth)
	if rem < 1 {
		rem = 1
	}
	return &breadcrumbState{
		Stage:                breadcrumbStages[(int(depth)+int(seed[7]))%len(breadcrumbStages)],
		PrerequisiteEndpoint: prereq,
		RemainingPartitions:  rem,
		VerificationDigest:   hex.EncodeToString(seed[8:16]),
	}
}

type classicBreadcrumbPage struct {
	Status   string           `json:"status"`
	Node     string           `json:"node"`
	Depth    uint8            `json:"page"`
	Links    []string         `json:"links"`
	Items    []synthItem      `json:"items"`
	Workflow *breadcrumbState `json:"workflow,omitempty"`
}

type restPagination struct {
	Step     uint8    `json:"step"`
	HasMore  bool     `json:"has_more"`
	NextURLs []string `json:"next_urls"`
}

type restCursorPage struct {
	Data       []synthItem      `json:"data"`
	Pagination restPagination   `json:"pagination"`
	Workflow   *breadcrumbState `json:"workflow,omitempty"`
}

type cloudSummaryItem struct {
	ResourceID  string `json:"ResourceId"`
	ServiceName string `json:"ServiceName"`
	Region      string `json:"Region"`
	OwnerTeam   string `json:"OwnerTeam"`
	Revision    string `json:"Revision"`
	Digest      string `json:"Digest"`
	Endpoint    string `json:"Endpoint"`
}

type cloudListPage struct {
	Summaries     []cloudSummaryItem `json:"Summaries"`
	NextEndpoints []string           `json:"NextEndpoints"`
	Continuation  *breadcrumbState   `json:"Continuation,omitempty"`
}

type graphqlNodeItem struct {
	RecordID    string `json:"recordId"`
	ServiceName string `json:"serviceName"`
	Region      string `json:"region"`
	OwnerTeam   string `json:"ownerTeam"`
	Revision    string `json:"revision"`
	Digest      string `json:"digest"`
	Endpoint    string `json:"endpoint"`
}

type graphqlEdge struct {
	Cursor string          `json:"cursor"`
	Node   graphqlNodeItem `json:"node"`
}

type graphqlPageInfo struct {
	HasNextPage bool     `json:"hasNextPage"`
	Step        uint8    `json:"step"`
	NextRoutes  []string `json:"nextRoutes"`
}

type graphqlRegistry struct {
	Edges      []graphqlEdge    `json:"edges"`
	PageInfo   graphqlPageInfo  `json:"pageInfo"`
	LeaseState *breadcrumbState `json:"leaseState,omitempty"`
}

type graphqlRelayPage struct {
	Data struct {
		ServiceRegistry graphqlRegistry `json:"serviceRegistry"`
	} `json:"data"`
}

type halLinks struct {
	Self string   `json:"self"`
	Next []string `json:"next"`
}

type halResourceItem struct {
	Href     string `json:"href"`
	ID       string `json:"id"`
	Service  string `json:"service"`
	Region   string `json:"region"`
	Owner    string `json:"owner"`
	Revision string `json:"revision"`
	Digest   string `json:"digest"`
}

type halEmbedded struct {
	Resources []halResourceItem `json:"resources"`
}

type halLinksPage struct {
	Links    halLinks         `json:"_links"`
	Embedded halEmbedded      `json:"_embedded"`
	State    *breadcrumbState `json:"state,omitempty"`
}

func encodeShape(style, path, node string, depth uint8, links []string, items []synthItem, bc *breadcrumbState) ([]byte, error) {
	switch style {
	case "rest_cursor":
		return json.Marshal(restCursorPage{
			Data: items, Pagination: restPagination{Step: depth, HasMore: true, NextURLs: links}, Workflow: bc,
		})
	case "cloud_list":
		sums := make([]cloudSummaryItem, len(items))
		for i, it := range items {
			sums[i] = cloudSummaryItem{it.ID, it.Service, it.Region, it.Owner, it.Revision, it.Digest, it.Endpoint}
		}
		return json.Marshal(cloudListPage{Summaries: sums, NextEndpoints: links, Continuation: bc})
	case "graphql_relay":
		edges := make([]graphqlEdge, len(items))
		for i, it := range items {
			edges[i] = graphqlEdge{Cursor: node, Node: graphqlNodeItem{it.ID, it.Service, it.Region, it.Owner, it.Revision, it.Digest, it.Endpoint}}
		}
		var page graphqlRelayPage
		page.Data.ServiceRegistry = graphqlRegistry{
			Edges: edges, PageInfo: graphqlPageInfo{HasNextPage: true, Step: depth, NextRoutes: links}, LeaseState: bc,
		}
		return json.Marshal(page)
	case "hal_links":
		res := make([]halResourceItem, len(items))
		for i, it := range items {
			res[i] = halResourceItem{it.Endpoint, it.ID, it.Service, it.Region, it.Owner, it.Revision, it.Digest}
		}
		return json.Marshal(halLinksPage{Links: halLinks{Self: path, Next: links}, Embedded: halEmbedded{Resources: res}, State: bc})
	default:
		if bc != nil {
			return json.Marshal(classicBreadcrumbPage{Status: "ok", Node: node, Depth: depth, Links: links, Items: items, Workflow: bc})
		}
		return json.Marshal(synthPage{Status: "ok", Node: node, Depth: depth, Links: links, Items: items})
	}
}

func marshalLabyrinthShape(schemaKey []byte, v labyrinthVocab, path, node string, depth, depthCap uint8, seed [32]byte, links []string, items []synthItem) ([]byte, bool) {
	style := resolveShapeStyle(schemaKey, v.schemaStyle, seed)
	var bc *breadcrumbState
	if (style != "classic" || v.breadcrumbs) && !v.hideBreadcrumbs {
		bc = buildBreadcrumb(seed, depth, depthCap, links)
	}
	out, err := encodeShape(style, path, node, depth, links, items, bc)
	if err != nil {
		return nil, false
	}
	for len(out)+1 < minLabyrinthBytes && len(items) < maxLabyrinthItems {
		for j := 0; j < 4 && len(items) < maxLabyrinthItems; j++ {
			items = append(items, buildItem(seed, depth, len(items), v))
		}
		if out, err = encodeShape(style, path, node, depth, links, items, bc); err != nil {
			return nil, false
		}
	}
	for len(out)+1 > maxLabyrinthBytes && len(items) > 1 {
		step := 4
		if len(items) <= 8 {
			step = 1
		}
		next := len(items) - step
		if next < 1 {
			next = 1
		}
		items = items[:next]
		if out, err = encodeShape(style, path, node, depth, links, items, bc); err != nil {
			return nil, false
		}
	}
	out = append(out, '\n')
	if len(out) < minLabyrinthBytes || len(out) > maxLabyrinthBytes {
		return nil, false
	}
	return out, true
}
