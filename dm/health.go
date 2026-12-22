package main

import (
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"strings"
	"time"
)

// handleHealthz serves internal GET/HEAD /healthz probes without decoy logging or alerts.
func handleHealthz(w http.ResponseWriter, r *http.Request) bool {
	if r.URL.Path != "/healthz" || (r.Method != http.MethodGet && r.Method != http.MethodHead) {
		return false
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	if r.Method == http.MethodGet {
		_, _ = io.WriteString(w, `{"status":"ok"}`+"\n")
	}
	return true
}

// healthzURL resolves LISTEN_ADDR into a loopback probe URL for distroless healthchecks.
func healthzURL(listenAddr string) string {
	if listenAddr == "" {
		listenAddr = "127.0.0.1:8080"
	}
	host, port, err := net.SplitHostPort(listenAddr)
	if err != nil {
		return "http://" + listenAddr + "/healthz"
	}
	switch host {
	case "", "0.0.0.0":
		host = "127.0.0.1"
	case "::":
		host = "::1"
	}
	return "http://" + net.JoinHostPort(host, port) + "/healthz"
}

// runHealthcheck performs an HTTP GET against the local /healthz endpoint.
func runHealthcheck(listenAddr string) error {
	client := &http.Client{
		Timeout:       2 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	resp, err := client.Get(healthzURL(listenAddr))
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 4<<10))
	if err != nil {
		return err
	}
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("healthcheck returned status %d", resp.StatusCode)
	}
	if !strings.Contains(string(body), `"ok"`) {
		return fmt.Errorf("healthcheck returned unexpected body")
	}
	return nil
}

// handleMetaFlags processes -version and -healthcheck before secret validation.
func handleMetaFlags(showVer, health bool) bool {
	if showVer {
		fmt.Println(version)
		return true
	}
	if health {
		if err := runHealthcheck(os.Getenv("LISTEN_ADDR")); err != nil {
			log.Fatal(err)
		}
		return true
	}
	return false
}
