package main

import (
	"crypto/hmac"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"log"
	"log/slog"
	"net"
	"net/http"
	"os"
	"strings"
	"time"
)

var lureNames = map[byte]string{1: "env", 2: "git-config", 3: "mesh-api"}

type server struct {
	keys    keyring
	edgeKey string
	alerts  *aggregator
	hits    *hitAggregator
	lab     *labyrinth
}

// clientIP trusts X-Real-IP only when the request comes from our proxy.
func (s server) clientIP(r *http.Request) string {
	if hmac.Equal([]byte(r.Header.Get("X-Edge-Key")), []byte(s.edgeKey)) {
		if ip := net.ParseIP(r.Header.Get("X-Real-IP")); ip != nil {
			return ip.String()
		}
	}
	host, _, _ := net.SplitHostPort(r.RemoteAddr)
	return host
}

func (s server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	now, ip, p := time.Now(), s.clientIP(r), s.keys.prefix()
	var lure byte
	switch {
	case r.URL.Path == "/.env":
		lure = 1
	case r.URL.Path == "/.git/config":
		lure = 2
	case strings.HasPrefix(r.URL.Path, p+"/"):
		lure = 3
	default:
		http.NotFound(w, r)
		return
	}
	tok := strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")
	v, origin, id := s.keys.check(tok, now)
	ipHash := s.keys.ipHash(ip, now)
	if s.hits != nil {
		s.hits.record(lureNames[lure], r.URL.Path, ipHash, now)
	} else {
		slog.Info("decoy_hit", "lure", lureNames[lure], "path", r.URL.Path, "ip_hash", ipHash)
	}
	if v == expired {
		slog.Info("canary_expired", "lure", lureNames[origin], "canary_id", id)
	}
	if v == valid { // do not mint a new key on replay
		slog.Warn("canary_replay", "lure", lureNames[origin], "canary_id", id, "ip_hash", ipHash)
		s.alerts.add(alert{Event: "canary_replay", Lure: lureNames[origin], Canary: id, IP: ip}, now)
		w.Header().Set("Content-Type", "application/json")
		if s.lab != nil {
			w.Write(s.lab.respond(p, r.URL.Path, id, r.URL.Query(), now))
			return
		}
		io.WriteString(w, `{"status":"ok","items":[]}`+"\n")
		return
	}
	switch lure {
	case 1:
		w.Header().Set("Content-Type", "text/plain")
		fmt.Fprintf(w, "INTERNAL_API=%s/v1\nSERVICE_TOKEN=%s\n", p, s.keys.mint(1, now))
	case 2:
		w.Header().Set("Content-Type", "text/plain")
		fmt.Fprintf(w, "[core]\n\tbare = false\n[http]\n\textraHeader = Authorization: Bearer %s\n[remote \"origin\"]\n\turl = https://%s%s/repo.git\n", s.keys.mint(2, now), r.Host, p)
	case 3:
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(map[string]string{"access_token": s.keys.mint(3, now)})
	}
}

// nginxConf: in shadow mode routes still go to the app; only status is logged.
func nginxConf(prefix string, shadow bool) string {
	loc := fmt.Sprintf("    location ~ ^(/\\.env$|/\\.git/config$|%s/) {\n", prefix)
	devnull := ""
	if shadow {
		loc += "        access_log /var/log/nginx/decoy_shadow.log combined;\n        proxy_pass http://app;\n        proxy_set_header Host $host;\n    }\n"
	} else {
		devnull = "    location @devnull { default_type application/json; return 429 '{\"status\":\"rate_limited\",\"items\":[]}'; }\n"
		loc += `        limit_req zone=decoy burst=20 nodelay;
        limit_req_status 429;
        client_max_body_size 4k;
        error_page 429 = @devnull;   # excess decoy traffic: static Nginx response
        error_page 502 503 504 = @app;   # sidecar down: fall back to app
        proxy_pass http://decoy;
        proxy_set_header Host $host;
        proxy_set_header Cookie "";
        proxy_set_header X-Real-IP $remote_addr;
        proxy_set_header X-Edge-Key "${EDGE_KEY}";
        proxy_connect_timeout 1s;
        proxy_read_timeout 5s;
    }
`
	}
	return `limit_req_zone $binary_remote_addr zone=decoy:10m rate=5r/s;
upstream app   { server ${APP_ADDR}; }
upstream decoy { server ${DECOY_ADDR}; }
server {
    listen ${LISTEN_PORT};
    location / { proxy_pass http://app; proxy_set_header Host $host; }
    location @app { proxy_pass http://app; proxy_set_header Host $host; }
` + devnull + loc + "}\n"
}

func main() {
	gen := flag.Bool("nginx", false, "print the Nginx template and exit")
	shadow := flag.Bool("shadow", false, "with -nginx: observation mode")
	flag.Parse()
	secret := os.Getenv("DECOY_SECRET")
	if len(secret) < 32 {
		log.Fatal("DECOY_SECRET is missing or shorter than 32 characters")
	}
	keys := keyring{[]byte(secret)}
	if *gen {
		fmt.Print(nginxConf(keys.prefix(), *shadow))
		return
	}
	edge := os.Getenv("EDGE_KEY")
	if len(edge) < 32 {
		log.Fatal("EDGE_KEY is missing or shorter than 32 characters")
	}
	addr := os.Getenv("LISTEN_ADDR")
	if addr == "" {
		addr = "127.0.0.1:8080"
	}
	slog.SetDefault(slog.New(slog.NewJSONHandler(os.Stdout, nil)))
	g := newAggregator()
	h := newHitAggregator(nil)
	l := newLabyrinth(keys)
	go g.deliver(os.Getenv("WEBHOOK_URL"))
	go func() {
		for now := range time.Tick(5 * time.Second) {
			g.flush(now)
			h.flush(now)
		}
	}()
	s := &http.Server{
		Addr:              addr,
		Handler:           http.MaxBytesHandler(server{keys: keys, edgeKey: edge, alerts: g, hits: h, lab: l}, 4<<10),
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       10 * time.Second,
		WriteTimeout:      10 * time.Second,
		IdleTimeout:       30 * time.Second,
		MaxHeaderBytes:    8 << 10,
	}
	log.Fatal(s.ListenAndServe())
}
