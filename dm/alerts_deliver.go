package main

import (
	"net/http"
	"sync"
	"time"
)

type dropLogEvent struct {
	canary  string
	count   int
	dropped int
}

func (g *aggregator) emitDrops(evs []dropLogEvent) {
	if len(evs) == 0 {
		return
	}
	lg := g.logger()
	for _, ev := range evs {
		if ev.dropped > 0 {
			lg.Warn("alert_dropped", "canary_id", ev.canary, "count", ev.count, "dropped_alerts", ev.dropped)
		} else {
			lg.Warn("alert_dropped", "canary_id", ev.canary, "count", ev.count)
		}
	}
}

func (g *aggregator) deliver(url string) {
	newClient := func() *http.Client {
		return &http.Client{
			Timeout:       3 * time.Second,
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		}
	}
	var wg sync.WaitGroup
	outClosed := make(chan struct{})
	// Dedicated goroutine for priorityOut so slow public-lure retries never head-of-line block seeded alerts.
	if g.priorityOut != nil {
		wg.Add(1)
		go func() {
			defer wg.Done()
			c := newClient()
			for {
				select {
				case a, ok := <-g.priorityOut:
					if !ok {
						return
					}
					g.deliverOne(c, url, a)
				case <-outClosed:
					for {
						select {
						case a, ok := <-g.priorityOut:
							if !ok {
								return
							}
							g.deliverOne(c, url, a)
						default:
							return
						}
					}
				}
			}
		}()
	}
	c := newClient()
	for a := range g.out {
		g.deliverOne(c, url, a)
	}
	close(outClosed)
	wg.Wait()
}
