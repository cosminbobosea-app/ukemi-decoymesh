package main

import (
	"bytes"
	"container/list"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"sync"
	"time"
)

const (
	window            = time.Minute
	maxEntries        = 10000
	maxPerMin         = 60 // global public-lure webhook rate cap
	maxPriorityPerMin = 60 // reserved priority budget for seeded_sources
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
	budget         int
	reset          time.Time
	priorityBudget int
	priorityReset  time.Time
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
	return &aggregator{lru: list.New(), byKey: map[string]*list.Element{}, out: make(chan alert, 256)}
}

func (g *aggregator) logger() *slog.Logger {
	if g.log != nil {
		return g.log
	}
	return slog.Default()
}

// flushDrops emits one summary line for suppressed drop logs in the finished window.
func (g *aggregator) flushDrops(now time.Time) {
	if g.droppedAlerts > 0 {
		g.logger().Warn("alert_dropped",
			"canary_id", g.lastDropCanary,
			"count", g.droppedCount,
			"dropped_alerts", g.droppedAlerts,
		)
	}
	g.dropReset = now
	g.dropLogged = false
	g.droppedAlerts = 0
	g.droppedCount = 0
	g.lastDropCanary = ""
}

// recordDrop logs the first dropped alert per window and aggregates the rest.
func (g *aggregator) recordDrop(a alert, now time.Time) {
	g.metrics.incAlertDropped()
	if g.dropReset.IsZero() {
		g.dropReset = now
	} else if now.Sub(g.dropReset) >= window {
		g.flushDrops(now)
	}
	if !g.dropLogged {
		g.logger().Warn("alert_dropped", "canary_id", a.Canary, "count", a.Count)
		g.dropLogged = true
		return
	}
	g.droppedAlerts++
	g.droppedCount += a.Count
	g.lastDropCanary = a.Canary
}

// emit assumes mu is held; never blocks on network.
func (g *aggregator) emit(a alert, now time.Time) {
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
	budget, reset, capLimit := &g.budget, &g.reset, maxPerMin
	if a.priority {
		budget, reset, capLimit = &g.priorityBudget, &g.priorityReset, maxPriorityPerMin
	}
	if now.Sub(*reset) >= time.Minute {
		*reset, *budget = now, capLimit
	}
	if *budget > 0 {
		select {
		case g.out <- a:
			*budget--
			return
		default:
		}
	}
	g.recordDrop(a, now)
}

func (g *aggregator) remove(el *list.Element, now time.Time) {
	e := g.lru.Remove(el).(*entry)
	delete(g.byKey, e.a.Canary+"|"+e.a.IP)
	if e.extra > 0 {
		s := e.a
		s.Event, s.Count = "canary_replay_summary", e.extra
		g.emit(s, now)
	}
}

// add alerts immediately on first use and counts repeats.
func (g *aggregator) add(a alert, now time.Time) {
	g.mu.Lock()
	defer g.mu.Unlock()
	key := a.Canary + "|" + a.IP
	if el, ok := g.byKey[key]; ok {
		if now.Sub(el.Value.(*entry).start) < window {
			el.Value.(*entry).extra++
			g.lru.MoveToFront(el)
			return
		}
		g.remove(el, now)
	}
	if g.lru.Len() >= maxEntries {
		g.remove(g.lru.Back(), now)
	}
	a.Count = 1
	g.byKey[key] = g.lru.PushFront(&entry{a: a, start: now})
	g.emit(a, now)
}

func (g *aggregator) flush(now time.Time) {
	g.mu.Lock()
	defer g.mu.Unlock()
	for el := g.lru.Front(); el != nil; {
		next := el.Next()
		if now.Sub(el.Value.(*entry).start) >= window {
			g.remove(el, now)
		}
		el = next
	}
	if !g.dropReset.IsZero() && now.Sub(g.dropReset) >= window {
		g.flushDrops(now)
	}
}

// flushPending drains all remaining summary entries and suppressed drop logs on shutdown.
func (g *aggregator) flushPending(now time.Time) {
	g.mu.Lock()
	defer g.mu.Unlock()
	for el := g.lru.Front(); el != nil; {
		next := el.Next()
		g.remove(el, now)
		el = next
	}
	if g.droppedAlerts > 0 {
		g.flushDrops(now)
	}
}

func (g *aggregator) deliver(url string) {
	client := &http.Client{
		Timeout: 3 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
	for a := range g.out {
		if url == "" {
			continue
		}
		body, _ := json.Marshal(a)
		req, err := http.NewRequest(http.MethodPost, url, bytes.NewReader(body))
		if err != nil {
			slog.Error("webhook_failed", "canary_id", a.Canary)
			continue
		}
		req.Header.Set("Content-Type", "application/json")
		if len(g.signingSecret) > 0 {
			req.Header.Set(webhookSigHeader, signWebhookPayload(g.signingSecret, body, time.Now()))
		}
		res, err := client.Do(req)
		if err != nil {
			slog.Error("webhook_failed", "canary_id", a.Canary)
			continue
		}
		_, _ = io.Copy(io.Discard, io.LimitReader(res.Body, 4<<10))
		res.Body.Close()
		if res.StatusCode >= 300 {
			slog.Error("webhook_failed", "status", res.StatusCode)
		} else if res.StatusCode >= 200 {
			g.metrics.incAlertSent()
		}
	}
}
