package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
	"time"
)

func selectProxyMode(nginx, caddy, traefik bool) (string, error) {
	n := 0
	mode := ""
	if nginx {
		n++
		mode = "nginx"
	}
	if caddy {
		n++
		mode = "caddy"
	}
	if traefik {
		n++
		mode = "traefik"
	}
	if n > 1 {
		return "", fmt.Errorf("flags -nginx, -caddy, and -traefik are mutually exclusive")
	}
	return mode, nil
}

// safeHost restricts Host header values interpolated into lure bodies to safe hostname/port chars.
func safeHost(h string) string {
	h = strings.TrimSpace(h)
	if h == "" || len(h) > 253 {
		return "localhost"
	}
	for i := 0; i < len(h); i++ {
		c := h[i]
		ok := (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') ||
			c == '.' || c == ':' || c == '-' || c == '[' || c == ']'
		if !ok {
			return "localhost"
		}
	}
	return h
}

// parseBearerToken extracts a Bearer token case-insensitively per RFC 6750 / RFC 9110.
func parseBearerToken(auth string) string {
	auth = strings.TrimSpace(auth)
	if len(auth) >= 7 && strings.EqualFold(auth[:7], "bearer ") {
		return strings.TrimSpace(auth[7:])
	}
	return auth
}

// extractRequestToken checks common API credential vectors in deterministic priority order.
func extractRequestToken(r *http.Request) string {
	candidates := []string{
		parseBearerToken(r.Header.Get("Authorization")),
		r.Header.Get("X-API-Key"),
		r.Header.Get("Api-Key"),
		r.Header.Get("X-Auth-Token"),
	}
	if r.URL != nil {
		q := r.URL.Query()
		candidates = append(candidates, q.Get("api_key"), q.Get("token"))
	}
	for _, c := range candidates {
		c = strings.TrimSpace(c)
		if c != "" && len(c) <= maxRequestTokenLen {
			return c
		}
	}
	return ""
}

// extractRightmostIP returns the rightmost valid IP from X-Forwarded-For (appended by the trusted proxy).
func extractRightmostIP(xff string) string {
	if xff == "" {
		return ""
	}
	if i := strings.LastIndexByte(xff, ','); i >= 0 {
		xff = xff[i+1:]
	}
	if ip := net.ParseIP(strings.TrimSpace(xff)); ip != nil {
		return ip.String()
	}
	return ""
}

func decodeStrictJSON(w http.ResponseWriter, r *http.Request, dst any) bool {
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4<<10))
	dec.DisallowUnknownFields()
	if err := dec.Decode(dst); err != nil {
		http.Error(w, "invalid json", http.StatusBadRequest)
		return false
	}
	var extra any
	if err := dec.Decode(&extra); err != io.EOF {
		http.Error(w, "unexpected trailing data", http.StatusBadRequest)
		return false
	}
	return true
}

func writeJSON(w http.ResponseWriter, status int, payload any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(payload)
}

type verifyTokenRequest struct {
	Token string `json:"token"`
	IP    string `json:"ip"`
	Path  string `json:"path"`
}

type decideRequest struct {
	IP      string            `json:"ip"`
	Method  string            `json:"method"`
	Path    string            `json:"path"`
	Headers map[string]string `json:"headers"`
}

type decideResponse struct {
	Verdict string `json:"verdict"`
	Reason  string `json:"reason"`
	Source  string `json:"source,omitempty"`
	Audit   string `json:"audit,omitempty"`
}

type resetBreachRequest struct {
	Source string `json:"source"`
	All    bool   `json:"all"`
}

// serveGraceful runs HTTP servers and periodic flushers until ctx is canceled or a serve error occurs.
func serveGraceful(
	ctx context.Context,
	mainSrv *http.Server,
	mainLn net.Listener,
	metricsSrv *http.Server,
	metricsLn net.Listener,
	g *aggregator,
	h *hitAggregator,
	deliverDone <-chan struct{},
) error {
	errCh := make(chan error, 2)
	go func() {
		if err := mainSrv.Serve(mainLn); err != nil && !errors.Is(err, http.ErrServerClosed) {
			errCh <- err
		}
	}()
	if metricsSrv != nil && metricsLn != nil {
		go func() {
			if err := metricsSrv.Serve(metricsLn); err != nil && !errors.Is(err, http.ErrServerClosed) {
				errCh <- err
			}
		}()
	}

	ticker := time.NewTicker(5 * time.Second)
	stopTick, tickDone := make(chan struct{}), make(chan struct{})
	go func() {
		defer close(tickDone)
		for {
			select {
			case now := <-ticker.C:
				if g != nil {
					g.flush(now)
				}
				if h != nil {
					h.flush(now)
				}
			case <-stopTick:
				return
			}
		}
	}()

	var serveErr error
	select {
	case <-ctx.Done():
	case serveErr = <-errCh:
	}

	shutCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	_ = mainSrv.Shutdown(shutCtx)
	if metricsSrv != nil {
		_ = metricsSrv.Shutdown(shutCtx)
	}
	ticker.Stop()
	close(stopTick)
	<-tickDone

	now := time.Now()
	if g != nil {
		g.flushPending(now)
		close(g.out)
	}
	if h != nil {
		h.flush(now)
	}
	if deliverDone != nil {
		select {
		case <-deliverDone:
		case <-time.After(5 * time.Second):
		}
	}
	return serveErr
}
