package main

import (
	"net/http"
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
	client := &http.Client{
		Timeout:       3 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	outCh, prioCh := g.out, g.priorityOut
	for outCh != nil || prioCh != nil {
		if outCh == nil {
			select {
			case a, ok := <-prioCh:
				if !ok {
					return
				}
				g.deliverOne(client, url, a)
			default:
				return
			}
			continue
		}
		a, ok, fromPrio := recvAlert(prioCh, outCh)
		if !ok {
			if fromPrio {
				prioCh = nil
			} else {
				outCh = nil
			}
			continue
		}
		g.deliverOne(client, url, a)
	}
}
