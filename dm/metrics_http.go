package main

import (
	"fmt"
	"net"
	"net/http"
	"os"
	"strings"
	"sync/atomic"
	"time"
)

func initMetricsServer(cl compiledLures, ver string) (*metrics, *http.Server, net.Listener, error) {
	metricsAddr := os.Getenv("METRICS_ADDR")
	if metricsAddr == "" {
		return nil, nil, nil, nil
	}
	if err := validateMetricsAddr(metricsAddr, os.Getenv("METRICS_ALLOW_NON_LOOPBACK") == "1"); err != nil {
		return nil, nil, nil, err
	}
	ln, err := net.Listen("tcp", metricsAddr)
	if err != nil {
		return nil, nil, nil, fmt.Errorf("METRICS_ADDR: %w", err)
	}
	m := newMetrics(cl, ver)
	return m, newMetricsServer(metricsAddr, m), ln, nil
}

func escapePromLabel(s string) string {
	s = strings.ReplaceAll(s, `\`, `\\`)
	s = strings.ReplaceAll(s, `"`, `\"`)
	s = strings.ReplaceAll(s, "\r", "")
	return strings.ReplaceAll(s, "\n", `\n`)
}

func writeLureSeries(b *strings.Builder, name, help string, lures []string, src map[string]*atomic.Uint64) {
	fmt.Fprintf(b, "# HELP %s %s\n# TYPE %s counter\n", name, help, name)
	for _, lure := range lures {
		fmt.Fprintf(b, "%s{lure=\"%s\"} %d\n", name, escapePromLabel(lure), src[lure].Load())
	}
}

func writeLabelSeries(b *strings.Builder, name, help, label string, keys []string, src map[string]*atomic.Uint64) {
	fmt.Fprintf(b, "# HELP %s %s\n# TYPE %s counter\n", name, help, name)
	for _, k := range keys {
		fmt.Fprintf(b, "%s{%s=\"%s\"} %d\n", name, label, escapePromLabel(k), src[k].Load())
	}
}

func writeGauge(b *strings.Builder, name, help string, fn func() int) {
	val := 0
	if fn != nil {
		val = fn()
	}
	fmt.Fprintf(b, "# HELP %s %s\n# TYPE %s gauge\n%s %d\n", name, help, name, name, val)
}

func newMetricsServer(addr string, m *metrics) *http.Server {
	return &http.Server{
		Addr:              addr,
		Handler:           m,
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       5 * time.Second,
		WriteTimeout:      5 * time.Second,
		IdleTimeout:       30 * time.Second,
		MaxHeaderBytes:    4 << 10,
	}
}
