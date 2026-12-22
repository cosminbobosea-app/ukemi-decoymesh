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
	mu               sync.Mutex
	log              *slog.Logger
	lru              *list.List
	byKey            map[string]*list.Element
	budget           int
	reset            time.Time
	suppressed       int
	suppressedByLure map[string]int
}

func newHitAggregator(logger *slog.Logger) *hitAggregator {
	return &hitAggregator{
		log:              logger,
		lru:              list.New(),
		byKey:            map[string]*list.Element{},
		suppressedByLure: map[string]int{},
	}
}

func (h *hitAggregator) logger() *slog.Logger {
	if h.log != nil {
		return h.log
	}
	return slog.Default()
}

type hitLogEvent struct {
	lure       string
	path       string
	ipHash     string
	count      int
	suppressed int
}

func (h *hitAggregator) emitEvents(events []hitLogEvent) {
	if len(events) == 0 {
		return
	}
	lg := h.logger()
	for _, ev := range events {
		switch {
		case ev.suppressed > 0 && ev.lure != "":
			lg.Info("decoy_hit", "lure", ev.lure, "suppressed", ev.suppressed)
		case ev.suppressed > 0:
			lg.Info("decoy_hit", "suppressed", ev.suppressed)
		case ev.count > 0:
			lg.Info("decoy_hit", "lure", ev.lure, "path", ev.path, "ip_hash", ev.ipHash, "count", ev.count)
		default:
			lg.Info("decoy_hit", "lure", ev.lure, "path", ev.path, "ip_hash", ev.ipHash)
		}
	}
}

func (h *hitAggregator) addSuppressed(lure string, n int) {
	h.suppressed += n
	if lure == "" {
		return
	}
	if h.suppressedByLure == nil {
		h.suppressedByLure = map[string]int{}
	}
	if _, ok := h.suppressedByLure[lure]; ok || len(h.suppressedByLure) < maxHitEntries {
		h.suppressedByLure[lure] += n
	}
}

// rollWindow resets the per-minute budget and appends any suppressed summary event.
func (h *hitAggregator) rollWindow(now time.Time, out *[]hitLogEvent) {
	if h.reset.IsZero() {
		h.reset, h.budget = now, maxHitLogsPerMin
		return
	}
	if now.Sub(h.reset) >= hitWindow {
		if len(h.suppressedByLure) > 0 {
			for lure, n := range h.suppressedByLure {
				*out = append(*out, hitLogEvent{lure: lure, suppressed: n})
			}
			clear(h.suppressedByLure)
			h.suppressed = 0
		} else if h.suppressed > 0 {
			*out = append(*out, hitLogEvent{suppressed: h.suppressed})
			h.suppressed = 0
		}
		h.reset, h.budget = now, maxHitLogsPerMin
	}
}

func (h *hitAggregator) remove(el *list.Element, out *[]hitLogEvent) {
	e := h.lru.Remove(el).(*hitEntry)
	delete(h.byKey, e.key)
	if e.extra == 0 {
		return
	}
	if h.budget > 0 {
		*out = append(*out, hitLogEvent{lure: e.lure, path: e.path, ipHash: e.ipHash, count: e.extra})
		h.budget--
		return
	}
	h.addSuppressed(e.lure, e.extra)
}

// record logs the first hit per key immediately (outside mutex) and aggregates repeats.
func (h *hitAggregator) record(lure, path, ipHash string, now time.Time) {
	var events []hitLogEvent
	h.mu.Lock()
	h.rollWindow(now, &events)
	if len(path) > 128 {
		path = path[:128]
	}
	key := lure + "|" + path + "|" + ipHash
	if el, ok := h.byKey[key]; ok {
		if now.Sub(el.Value.(*hitEntry).start) < hitWindow {
			el.Value.(*hitEntry).extra++
			h.lru.MoveToFront(el)
			h.mu.Unlock()
			h.emitEvents(events)
			return
		}
		h.remove(el, &events)
	}
	if h.budget <= 0 {
		// Global log budget exhausted: count in O(1) without growing LRU under floods.
		h.addSuppressed(lure, 1)
		h.mu.Unlock()
		h.emitEvents(events)
		return
	}
	if h.lru.Len() >= maxHitEntries {
		h.remove(h.lru.Back(), &events)
	}
	e := &hitEntry{key: key, lure: lure, path: path, ipHash: ipHash, start: now}
	h.byKey[key] = h.lru.PushFront(e)
	events = append(events, hitLogEvent{lure: lure, path: path, ipHash: ipHash})
	h.budget--
	h.mu.Unlock()
	h.emitEvents(events)
}

func (h *hitAggregator) flush(now time.Time) {
	var events []hitLogEvent
	h.mu.Lock()
	h.rollWindow(now, &events)
	for el := h.lru.Front(); el != nil; {
		next := el.Next()
		if now.Sub(el.Value.(*hitEntry).start) >= hitWindow {
			h.remove(el, &events)
		}
		el = next
	}
	h.mu.Unlock()
	h.emitEvents(events)
}
