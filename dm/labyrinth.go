package main

import (
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"
)

const (
	minLabyrinthBytes       = 8 << 10  // 8 KiB
	maxLabyrinthBytes       = 32 << 10 // 32 KiB hard cap
	maxLabyrinthBytesPerMin = 8 << 20  // 8 MiB/min global traffic budget
	maxLabyrinthItems       = 256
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
	codec     *cursorCodec
	budget    *trafficBudget
	depthCap  uint8
	vocab     labyrinthVocab
	schemaKey []byte
	metrics   *metrics
	causal    *causalStore
}

func newLabyrinth(keys keyring) *labyrinth {
	return newLabyrinthWithConfig(keys, maxLabyrinthDepth, nil)
}

func newLabyrinthWithDepth(keys keyring, depthCap uint8) *labyrinth {
	return newLabyrinthWithConfig(keys, depthCap, nil)
}

func newLabyrinthWithConfig(keys keyring, depthCap uint8, cfg *LabyrinthConfig) *labyrinth {
	cap := clampDepthCap(depthCap)
	var cs *causalStore
	if cfg != nil && cfg.StatefulCausality {
		cs = newCausalStore()
	}
	return &labyrinth{
		codec:     newCursorCodecWithDepth(keys, cap),
		budget:    &trafficBudget{limit: maxLabyrinthBytesPerMin},
		depthCap:  cap,
		vocab:     resolveLabyrinthVocab(cfg),
		schemaKey: keys.mac("schema", nil),
		causal:    cs,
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
	return extractCursorWithParams(q, cursorParams)
}

func extractCursorWithParams(q url.Values, params []string) (string, bool) {
	for _, k := range params {
		if q.Has(k) {
			return q.Get(k), true
		}
	}
	return "", false
}

func nodeSeed(canaryID string, depth uint8, path string) [32]byte {
	return sha256.Sum256([]byte(fmt.Sprintf("%s|%d|%s", canaryID, depth, path)))
}

func buildLinks(codec *cursorCodec, prefix, canaryID string, nextDepth uint8, seed [32]byte, now time.Time, v labyrinthVocab) ([]string, bool) {
	count := 2 + int(seed[0]%2) // 2 or 3 links per response
	links := make([]string, 0, count)
	for i := 0; i < count; i++ {
		tok, ok := codec.seal(canaryID, nextDepth, now)
		if !ok {
			return nil, false
		}
		h := sha256.Sum256(append(seed[:], byte(i+1)))
		route := v.routes[int(h[0])%len(v.routes)]
		param := v.cursorParams[int(h[1])%len(v.cursorParams)]
		shard := fmt.Sprintf("shard-%02x", h[2])
		links = append(links, fmt.Sprintf("%s/%s/%s?%s=%s", prefix, route, shard, param, tok))
	}
	return links, true
}

func buildItem(seed [32]byte, depth uint8, idx int, v labyrinthVocab) synthItem {
	var in [36]byte
	copy(in[:32], seed[:])
	binary.BigEndian.PutUint32(in[32:], uint32(idx))
	h := sha256.Sum256(in[:])
	svc := v.services[int(h[0])%len(v.services)]
	reg := v.regions[int(h[1])%len(v.regions)]
	own := v.owners[int(h[2])%len(v.owners)]
	return synthItem{
		ID:       fmt.Sprintf("%s-%02d-%s", v.recordPrefix, depth, hex.EncodeToString(h[25:29])),
		Service:  svc,
		Region:   reg,
		Owner:    own,
		Revision: "r-" + hex.EncodeToString(h[3:9]),
		Digest:   hex.EncodeToString(h[9:25]),
		Endpoint: fmt.Sprintf("https://%s.%s.%s/v1/state/%s", svc, reg, v.internalDomain, hex.EncodeToString(h[29:32])),
		Labels:   map[string]string{"tier": "internal", "zone": reg, "pool": fmt.Sprintf("p%02d", h[3]%16)},
	}
}

func buildItems(seed [32]byte, depth uint8, target int, v labyrinthVocab) []synthItem {
	est := target/260 + 4
	items := make([]synthItem, 0, est)
	for i := 0; i < est; i++ {
		items = append(items, buildItem(seed, depth, i, v))
	}
	return items
}

func (l *labyrinth) respond(prefix, path, canaryID string, q url.Values, now time.Time) []byte {
	var depth uint8
	cap := clampDepthCap(l.depthCap)
	if raw, has := extractCursorWithParams(q, l.vocab.cursorParams); has {
		d, ok := l.codec.open(raw, canaryID, now)
		if !ok || d >= cap {
			return devnullBody
		}
		depth = d
	}
	// Pre-check global traffic budget before allocating or serializing node payloads.
	if !l.budget.hasRoom(minLabyrinthBytes, now) {
		l.metrics.incLabyrinthBudgetExhausted()
		return devnullBody
	}
	seed := nodeSeed(canaryID, depth, path)
	links, ok := buildLinks(l.codec, prefix, canaryID, depth+1, seed, now, l.vocab)
	if !ok {
		return devnullBody
	}
	// Vary target size deterministically across [10 KiB, 24 KiB], well inside [8 KiB, 32 KiB].
	target := (10 << 10) + int(binary.BigEndian.Uint16(seed[1:3]))%(14<<10)
	node := fmt.Sprintf("%s-%s", l.vocab.nodePrefix, hex.EncodeToString(seed[3:7]))
	items := buildItems(seed, depth, target, l.vocab)
	out, ok := marshalLabyrinthShape(l.schemaKey, l.vocab, path, node, depth, cap, seed, links, items)
	if !ok {
		return devnullBody
	}
	if !l.budget.consume(len(out), now) {
		l.metrics.incLabyrinthBudgetExhausted()
		return devnullBody
	}
	l.metrics.incLabyrinthPage(len(out))
	return out
}

func (l *labyrinth) serveReplay(w http.ResponseWriter, r *http.Request, prefix, canaryID string, now time.Time) {
	if l == nil {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write(devnullBody)
		return
	}
	if l.causal != nil {
		l.serveCausalReplay(w, r, prefix, canaryID, now)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_, _ = w.Write(l.respond(prefix, r.URL.Path, canaryID, r.URL.Query(), now))
}

func sanitizeCausalID(raw string) string {
	var b strings.Builder
	for i := 0; i < len(raw) && b.Len() < maxCausalKeyLen; i++ {
		if c := raw[i]; isAlphaNum(c) || c == '-' || c == '_' || c == '.' {
			b.WriteByte(c)
		}
	}
	return strings.Trim(b.String(), ".")
}

func pathRecordID(path string) string {
	i := strings.LastIndex(path, "/records/")
	if i < 0 {
		return ""
	}
	seg := path[i+len("/records/"):]
	if j := strings.IndexByte(seg, '/'); j >= 0 {
		seg = seg[:j]
	}
	return sanitizeCausalID(seg)
}
