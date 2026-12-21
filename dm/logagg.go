package main

import (
	"container/list"
	"log/slog"
	"sync"
	"time"
)

const (
	hitWindow        = time.Minute
	maxHitEntries    = 4096
	maxHitLogsPerMin = 60 // global decoy_hit log budget per minute
)

type hitEntry struct {
	key    string
	lure   string
	path   string
	ipHash string
	start  time.Time
	extra  int
}

type hitAggregator struct {
	mu         sync.Mutex
	log        *slog.Logger
	lru        *list.List
	byKey      map[string]*list.Element
	budget     int
	reset      time.Time
	suppressed int
}

func newHitAggregator(logger *slog.Logger) *hitAggregator {
	return &hitAggregator{
		log:   logger,
		lru:   list.New(),
		byKey: map[string]*list.Element{},
	}
}

func (h *hitAggregator) logger() *slog.Logger {
	if h.log != nil {
		return h.log
	}
	return slog.Default()
}

// rollWindow resets the per-minute budget and reports any suppressed hits.
func (h *hitAggregator) rollWindow(now time.Time) {
	if h.reset.IsZero() {
		h.reset, h.budget = now, maxHitLogsPerMin
		return
	}
	if now.Sub(h.reset) >= hitWindow {
		if h.suppressed > 0 {
			h.logger().Info("decoy_hit", "suppressed", h.suppressed)
			h.suppressed = 0
		}
		h.reset, h.budget = now, maxHitLogsPerMin
	}
}

func (h *hitAggregator) remove(el *list.Element) {
	e := h.lru.Remove(el).(*hitEntry)
	delete(h.byKey, e.key)
	if e.extra == 0 {
		return
	}
	if h.budget > 0 {
		h.logger().Info("decoy_hit", "lure", e.lure, "path", e.path, "ip_hash", e.ipHash, "count", e.extra)
		h.budget--
		return
	}
	h.suppressed += e.extra
}

// record logs the first hit per key immediately and aggregates repeats within hitWindow.
func (h *hitAggregator) record(lure, path, ipHash string, now time.Time) {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.rollWindow(now)
	key := lure + "|" + path + "|" + ipHash
	if el, ok := h.byKey[key]; ok {
		if now.Sub(el.Value.(*hitEntry).start) < hitWindow {
			el.Value.(*hitEntry).extra++
			h.lru.MoveToFront(el)
			return
		}
		h.remove(el)
	}
	if h.budget <= 0 {
		// Global log budget exhausted: count in O(1) without growing LRU under floods.
		h.suppressed++
		return
	}
	if h.lru.Len() >= maxHitEntries {
		h.remove(h.lru.Back())
	}
	e := &hitEntry{key: key, lure: lure, path: path, ipHash: ipHash, start: now}
	h.byKey[key] = h.lru.PushFront(e)
	h.logger().Info("decoy_hit", "lure", lure, "path", path, "ip_hash", ipHash)
	h.budget--
}

func (h *hitAggregator) flush(now time.Time) {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.rollWindow(now)
	for el := h.lru.Front(); el != nil; {
		next := el.Next()
		if now.Sub(el.Value.(*hitEntry).start) >= hitWindow {
			h.remove(el)
		}
		el = next
	}
}
