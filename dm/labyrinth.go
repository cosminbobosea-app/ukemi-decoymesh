package main

import (
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/url"
	"sync"
	"time"
)

const (
	minLabyrinthBytes       = 8 << 10  // 8 KiB
	maxLabyrinthBytes       = 32 << 10 // 32 KiB hard cap
	maxLabyrinthBytesPerMin = 8 << 20  // 8 MiB/min global traffic budget
)

var (
	devnullBody  = []byte("{\"status\":\"ok\",\"items\":[]}\n")
	cursorParams = []string{"cursor", "page_token", "next", "after"}
	nodeRoutes   = []string{"v1/catalog/items", "v1/inventory/shards", "v1/registry/nodes", "v1/config/snapshots", "v1/services/endpoints"}
	svcNames     = []string{"billing-sync", "order-ledger", "search-index", "cache-router", "metrics-ingest", "asset-store", "notify-worker", "session-proxy"}
	regionNames  = []string{"eu-west-1", "eu-central-1", "us-east-1", "us-west-2", "ap-south-1", "ap-northeast-1"}
	ownerTeams   = []string{"platform-core", "data-ops", "infra-net", "edge-team", "storage-eng", "compute-ops"}
)

type trafficBudget struct {
	mu    sync.Mutex
	limit int
	used  int
	reset time.Time
}

func (b *trafficBudget) roll(now time.Time) {
	if b.reset.IsZero() || now.Sub(b.reset) >= time.Minute {
		b.reset, b.used = now, 0
	}
}

// hasRoom checks global capacity before allocating or serializing a node response.
func (b *trafficBudget) hasRoom(minNeed int, now time.Time) bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.roll(now)
	return b.used+minNeed <= b.limit
}

func (b *trafficBudget) consume(n int, now time.Time) bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.roll(now)
	if b.used+n > b.limit {
		return false
	}
	b.used += n
	return true
}

type labyrinth struct {
	codec    *cursorCodec
	budget   *trafficBudget
	depthCap uint8
}

func newLabyrinth(keys keyring) *labyrinth {
	return newLabyrinthWithDepth(keys, maxLabyrinthDepth)
}

func newLabyrinthWithDepth(keys keyring, depthCap uint8) *labyrinth {
	cap := clampDepthCap(depthCap)
	return &labyrinth{
		codec:    newCursorCodecWithDepth(keys, cap),
		budget:   &trafficBudget{limit: maxLabyrinthBytesPerMin},
		depthCap: cap,
	}
}

type synthItem struct {
	ID       string            `json:"id"`
	Service  string            `json:"service"`
	Region   string            `json:"region"`
	Owner    string            `json:"owner"`
	Revision string            `json:"revision"`
	Digest   string            `json:"digest"`
	Endpoint string            `json:"endpoint"`
	Labels   map[string]string `json:"labels"`
}

type synthPage struct {
	Status string      `json:"status"`
	Node   string      `json:"node"`
	Depth  uint8       `json:"page"`
	Links  []string    `json:"links"`
	Items  []synthItem `json:"items"`
}

func extractCursor(q url.Values) (string, bool) {
	for _, k := range cursorParams {
		if q.Has(k) {
			return q.Get(k), true
		}
	}
	return "", false
}

func nodeSeed(canaryID string, depth uint8, path string) [32]byte {
	return sha256.Sum256([]byte(fmt.Sprintf("%s|%d|%s", canaryID, depth, path)))
}

func buildLinks(codec *cursorCodec, prefix, canaryID string, nextDepth uint8, seed [32]byte, now time.Time) ([]string, bool) {
	count := 2 + int(seed[0]%2) // 2 or 3 links per response
	links := make([]string, 0, count)
	for i := 0; i < count; i++ {
		tok, ok := codec.seal(canaryID, nextDepth, now)
		if !ok {
			return nil, false
		}
		h := sha256.Sum256(append(seed[:], byte(i+1)))
		route := nodeRoutes[int(h[0])%len(nodeRoutes)]
		param := cursorParams[int(h[1])%len(cursorParams)]
		shard := fmt.Sprintf("shard-%02x", h[2])
		links = append(links, fmt.Sprintf("%s/%s/%s?%s=%s", prefix, route, shard, param, tok))
	}
	return links, true
}

func buildItems(seed [32]byte, depth uint8, target int) []synthItem {
	// Roughly 250-300 JSON bytes per item; build deterministically up to target size.
	est := target/260 + 4
	items := make([]synthItem, 0, est)
	for i := 0; i < est; i++ {
		var in [36]byte
		copy(in[:32], seed[:])
		binary.BigEndian.PutUint32(in[32:], uint32(i))
		h := sha256.Sum256(in[:])
		svc := svcNames[int(h[0])%len(svcNames)]
		reg := regionNames[int(h[1])%len(regionNames)]
		own := ownerTeams[int(h[2])%len(ownerTeams)]
		rev := hex.EncodeToString(h[3:9])
		dig := hex.EncodeToString(h[9:25])
		items = append(items, synthItem{
			ID:       fmt.Sprintf("rec-%02d-%s", depth, hex.EncodeToString(h[25:29])),
			Service:  svc,
			Region:   reg,
			Owner:    own,
			Revision: "r-" + rev,
			Digest:   dig,
			Endpoint: fmt.Sprintf("https://%s.%s.svc.internal/v1/state/%s", svc, reg, hex.EncodeToString(h[29:32])),
			Labels:   map[string]string{"tier": "internal", "zone": reg, "pool": fmt.Sprintf("p%02d", h[3]%16)},
		})
	}
	return items
}

func (l *labyrinth) respond(prefix, path, canaryID string, q url.Values, now time.Time) []byte {
	var depth uint8
	cap := clampDepthCap(l.depthCap)
	if raw, has := extractCursor(q); has {
		d, ok := l.codec.open(raw, canaryID, now)
		if !ok || d >= cap {
			return devnullBody
		}
		depth = d
	}
	// Pre-check global traffic budget before allocating or serializing node payloads.
	if !l.budget.hasRoom(minLabyrinthBytes, now) {
		return devnullBody
	}
	seed := nodeSeed(canaryID, depth, path)
	links, ok := buildLinks(l.codec, prefix, canaryID, depth+1, seed, now)
	if !ok {
		return devnullBody
	}
	// Vary target size deterministically across [10 KiB, 24 KiB], well inside [8 KiB, 32 KiB].
	target := (10 << 10) + int(binary.BigEndian.Uint16(seed[1:3]))%(14<<10)
	page := synthPage{
		Status: "ok",
		Node:   fmt.Sprintf("node-%s", hex.EncodeToString(seed[3:7])),
		Depth:  depth,
		Links:  links,
		Items:  buildItems(seed, depth, target),
	}
	out, err := json.Marshal(page)
	if err != nil {
		return devnullBody
	}
	for len(out)+1 > maxLabyrinthBytes && len(page.Items) > 1 {
		page.Items = page.Items[:len(page.Items)-4]
		out, err = json.Marshal(page)
		if err != nil {
			return devnullBody
		}
	}
	out = append(out, '\n')
	if len(out) < minLabyrinthBytes || len(out) > maxLabyrinthBytes {
		return devnullBody
	}
	if !l.budget.consume(len(out), now) {
		return devnullBody
	}
	return out
}
