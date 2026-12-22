package main

import (
	"container/list"
	"log/slog"
	"sync"
	"time"
)

const (
	window               = time.Minute
	maxEntries           = 10000
	maxPerMin            = 60 // global public-lure webhook rate cap
	maxPriorityPerMin    = 60 // reserved priority budget for seeded_sources
	maxPerCanaryPriority = 5  // max priority alerts per canary_id per minute across rotating IPs
)

type alert struct {
	Event    string `json:"event"`
	Lure     string `json:"lure"`
	Canary   string `json:"canary_id"`
	IP       string `json:"ip"`
	Count    int    `json:"count"`
	Severity string `json:"severity,omitempty"`
	TS       string `json:"ts,omitempty"`
	Method   string `json:"method,omitempty"`
	Path     string `json:"path,omitempty"`
	UA       string `json:"ua,omitempty"`
	priority bool
}

type entry struct {
	a     alert
	start time.Time
	extra int
}

type aggregator struct {
	mu             sync.Mutex
	lru            *list.List
	byKey          map[string]*list.Element
	out            chan alert
	priorityOut    chan alert
	budget         int
	reset          time.Time
	priorityBudget int
	priorityReset  time.Time
	canaryHits     map[string]int
	log            *slog.Logger
	dropReset      time.Time
	dropLogged     bool
	droppedAlerts  int
	droppedCount   int
	lastDropCanary string
	metrics        *metrics
	signingSecret  []byte
}

func newAggregator() *aggregator {
	return &aggregator{
		lru:         list.New(),
		byKey:       map[string]*list.Element{},
		out:         make(chan alert, 256),
		priorityOut: make(chan alert, 64),
		canaryHits:  map[string]int{},
	}
}

func (g *aggregator) logger() *slog.Logger {
	if g.log != nil {
		return g.log
	}
	return slog.Default()
}

// flushDrops collects one summary event for suppressed drop logs in the finished window.
func (g *aggregator) flushDrops(now time.Time, out *[]dropLogEvent) {
	if g.droppedAlerts > 0 {
		*out = append(*out, dropLogEvent{canary: g.lastDropCanary, count: g.droppedCount, dropped: g.droppedAlerts})
	}
	g.dropReset, g.dropLogged, g.droppedAlerts, g.droppedCount, g.lastDropCanary = now, false, 0, 0, ""
}

// recordDrop records drop metrics and aggregates drop log events without holding I/O under g.mu.
func (g *aggregator) recordDrop(a alert, reason string, now time.Time, out *[]dropLogEvent) {
	g.metrics.incAlertDropped()
	g.metrics.incAlertDroppedReason(reason)
	if g.dropReset.IsZero() {
		g.dropReset = now
	} else if now.Sub(g.dropReset) >= window {
		g.flushDrops(now, out)
	}
	if !g.dropLogged {
		*out = append(*out, dropLogEvent{canary: a.Canary, count: a.Count})
		g.dropLogged = true
		return
	}
	g.droppedAlerts++
	g.droppedCount += a.Count
	g.lastDropCanary = a.Canary
}

// emit assumes mu is held; never blocks on network or logging I/O.
func (g *aggregator) emit(a alert, now time.Time) {
	var drops []dropLogEvent
	g.emitLocked(a, now, &drops)
	g.emitDrops(drops)
}

func (g *aggregator) emitLocked(a alert, now time.Time, out *[]dropLogEvent) {
	if a.Severity == "" {
		if a.priority {
			a.Severity = "critical"
		} else {
			a.Severity = "high"
		}
	}
	if a.TS == "" {
		a.TS = now.UTC().Format(time.RFC3339)
	}
	budget, reset, capLimit, ch, budgetReason := &g.budget, &g.reset, maxPerMin, g.out, "public_budget"
	if a.priority {
		budget, reset, capLimit, ch, budgetReason = &g.priorityBudget, &g.priorityReset, maxPriorityPerMin, g.priorityOut, "priority_budget"
	}
	if now.Sub(*reset) >= time.Minute {
		*reset, *budget = now, capLimit
		if a.priority {
			clear(g.canaryHits)
		}
	}
	if a.priority && a.Event != "canary_replay_summary" && a.Canary != "" && g.canaryHits[a.Canary] >= maxPerCanaryPriority {
		g.recordDrop(a, "canary_cap", now, out)
		return
	}
	if *budget > 0 {
		select {
		case ch <- a:
			*budget--
			if a.priority && a.Event != "canary_replay_summary" && a.Canary != "" {
				if g.canaryHits == nil {
					g.canaryHits = map[string]int{}
				}
				g.canaryHits[a.Canary]++
			}
			return
		default:
			g.recordDrop(a, "queue_full", now, out)
			return
		}
	}
	g.recordDrop(a, budgetReason, now, out)
}

func (g *aggregator) remove(el *list.Element, now time.Time, out *[]dropLogEvent) {
	e := g.lru.Remove(el).(*entry)
	delete(g.byKey, e.a.Canary+"|"+e.a.IP)
	if e.extra > 0 {
		s := e.a
		s.Event, s.Count = "canary_replay_summary", e.extra
		g.emitLocked(s, now, out)
	}
}

// add alerts immediately on first use and counts repeats.
func (g *aggregator) add(a alert, now time.Time) {
	var drops []dropLogEvent
	g.mu.Lock()
	key := a.Canary + "|" + a.IP
	if el, ok := g.byKey[key]; ok {
		if now.Sub(el.Value.(*entry).start) < window {
			el.Value.(*entry).extra++
			g.lru.MoveToFront(el)
			g.mu.Unlock()
			return
		}
		g.remove(el, now, &drops)
	}
	if g.lru.Len() >= maxEntries {
		g.remove(g.lru.Back(), now, &drops)
	}
	a.Count = 1
	g.byKey[key] = g.lru.PushFront(&entry{a: a, start: now})
	g.emitLocked(a, now, &drops)
	g.mu.Unlock()
	g.emitDrops(drops)
}

func (g *aggregator) flush(now time.Time) {
	var drops []dropLogEvent
	g.mu.Lock()
	for el := g.lru.Front(); el != nil; {
		next := el.Next()
		if now.Sub(el.Value.(*entry).start) >= window {
			g.remove(el, now, &drops)
		}
		el = next
	}
	if !g.dropReset.IsZero() && now.Sub(g.dropReset) >= window {
		g.flushDrops(now, &drops)
	}
	g.mu.Unlock()
	g.emitDrops(drops)
}

// flushPending drains all remaining summary entries and suppressed drop logs on shutdown.
func (g *aggregator) flushPending(now time.Time) {
	var drops []dropLogEvent
	g.mu.Lock()
	for el := g.lru.Front(); el != nil; {
		next := el.Next()
		g.remove(el, now, &drops)
		el = next
	}
	if g.droppedAlerts > 0 {
		g.flushDrops(now, &drops)
	}
	g.mu.Unlock()
	g.emitDrops(drops)
}
