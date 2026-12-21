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

var (
	version      = "dev"
	lureNames    = map[byte]string{1: "env", 2: "git-config", 3: "mesh-api"}
	defaultLures = compileLures(DefaultLuresConfig())
)

type server struct {
	keys        keyring
	edgeKey     string
	prevEdgeKey string
	alerts      *aggregator
	hits        *hitAggregator
	lab         *labyrinth
	lures       compiledLures
	metrics     *metrics
}

func (s server) activeLures() compiledLures {
	if s.lures.byRoute != nil {
		return s.lures
	}
	return defaultLures
}

func (s server) lureName(code byte) string {
	if name, ok := s.activeLures().names[code]; ok {
		return name
	}
	if name, ok := lureNames[code]; ok {
		return name
	}
	return "custom"
}

func (s server) validEdgeKey(got string) bool {
	return (len(s.edgeKey) > 0 && hmac.Equal([]byte(got), []byte(s.edgeKey))) ||
		(len(s.prevEdgeKey) > 0 && hmac.Equal([]byte(got), []byte(s.prevEdgeKey)))
}

// clientIP trusts X-Real-IP only when the request comes from our proxy.
func (s server) clientIP(r *http.Request) string {
	if s.validEdgeKey(r.Header.Get("X-Edge-Key")) {
		if ip := net.ParseIP(r.Header.Get("X-Real-IP")); ip != nil {
			return ip.String()
		}
	}
	host, _, _ := net.SplitHostPort(r.RemoteAddr)
	return host
}

func (s server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if handleHealthz(w, r) {
		return
	}
	now, ip, p := time.Now(), s.clientIP(r), s.keys.prefix()
	cl := s.activeLures()
	routeKey := r.Method + " " + r.URL.Path
	lureDef, isConfigLure := cl.byRoute[routeKey]
	lure, lureName := byte(0), ""
	switch {
	case isConfigLure:
		lure, lureName = cl.codes[routeKey], lureDef.ID
	case hasAnyPrefix(r.URL.Path, s.keys.prefixes()):
		lure, lureName = 3, lureNames[3]
	default:
		http.NotFound(w, r)
		return
	}
	tok := strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")
	v, origin, id := s.keys.check(tok, now)
	ipHash := s.keys.ipHash(ip, now)
	s.metrics.incHit(lureName)
	if s.hits != nil {
		s.hits.record(lureName, r.URL.Path, ipHash, now)
	} else {
		slog.Info("decoy_hit", "lure", lureName, "path", r.URL.Path, "ip_hash", ipHash)
	}
	if v == expired {
		originName := s.lureName(origin)
		s.metrics.incCanaryExpired(originName)
		slog.Info("canary_expired", "lure", originName, "canary_id", id)
	}
	if v == valid { // do not mint a new key on replay
		originName := s.lureName(origin)
		s.metrics.incCanaryReplay(originName)
		slog.Warn("canary_replay", "lure", originName, "canary_id", id, "ip_hash", ipHash)
		s.alerts.add(alert{Event: "canary_replay", Lure: originName, Canary: id, IP: ip}, now)
		w.Header().Set("Content-Type", "application/json")
		if s.lab != nil {
			w.Write(s.lab.respond(p, r.URL.Path, id, r.URL.Query(), now))
			return
		}
		io.WriteString(w, `{"status":"ok","items":[]}`+"\n")
		return
	}
	if isConfigLure {
		ct := lureDef.ContentType
		if ct == "" {
			ct = "text/plain; charset=utf-8"
		}
		w.Header().Set("Content-Type", ct)
		w.WriteHeader(lureDef.Status)
		if lureDef.Method == http.MethodHead {
			return
		}
		var minted string
		if lureDef.Canary.Inject {
			minted = s.keys.mint(lure, now)
		}
		body := strings.ReplaceAll(strings.ReplaceAll(lureDef.RenderBody(minted), "{{PREFIX}}", p), "{{HOST}}", r.Host)
		io.WriteString(w, body+"\n")
		return
	}
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(map[string]string{"access_token": s.keys.mint(3, now)})
}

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

func main() {
	genNginx := flag.Bool("nginx", false, "print the Nginx template and exit")
	genCaddy := flag.Bool("caddy", false, "print the Caddyfile template and exit")
	genTraefik := flag.Bool("traefik", false, "print the Traefik v3 dynamic YAML template and exit")
	shadow := flag.Bool("shadow", false, "with -nginx, -caddy, or -traefik: observation mode")
	showVer, health := flag.Bool("version", false, "print version and exit"), flag.Bool("healthcheck", false, "probe local /healthz endpoint and exit")
	flag.Parse()
	if handleMetaFlags(*showVer, *health) {
		return
	}
	proxyMode, err := selectProxyMode(*genNginx, *genCaddy, *genTraefik)
	if err != nil {
		log.Fatal(err)
	}
	secret, prevSecret := os.Getenv("DECOY_SECRET"), os.Getenv("DECOY_SECRET_PREVIOUS")
	if len(secret) < 32 {
		log.Fatal("DECOY_SECRET is missing or shorter than 32 characters")
	}
	if err := validatePrevSecret("DECOY_SECRET_PREVIOUS", secret, prevSecret); err != nil {
		log.Fatal(err)
	}
	var cfg *LuresConfig
	if p := os.Getenv("LURES_CONFIG"); p != "" {
		if cfg, err = LoadLuresConfig(p); err != nil {
			log.Fatalf("LURES_CONFIG: %v", err)
		}
	}
	keys := keyring{secret: []byte(secret), prevSecret: []byte(prevSecret), maxAgeDays: cfg.CanaryMaxAgeDays()}
	if proxyMode != "" {
		var out string
		switch proxyMode {
		case "nginx":
			out, err = renderNginxConfWithPrefixes(keys.prefixes(), cfg, *shadow)
		case "caddy":
			out, err = renderCaddyConfWithPrefixes(keys.prefixes(), cfg, *shadow)
		case "traefik":
			out, err = renderTraefikConfWithPrefixes(keys.prefixes(), cfg, *shadow)
		}
		if err != nil {
			log.Fatalf("LURES_CONFIG: %v", err)
		}
		fmt.Print(out)
		return
	}
	edge, prevEdge := os.Getenv("EDGE_KEY"), os.Getenv("EDGE_KEY_PREVIOUS")
	if len(edge) < 32 {
		log.Fatal("EDGE_KEY is missing or shorter than 32 characters")
	}
	if err := validatePrevSecret("EDGE_KEY_PREVIOUS", edge, prevEdge); err != nil {
		log.Fatal(err)
	}
	addr := os.Getenv("LISTEN_ADDR")
	if addr == "" {
		addr = "127.0.0.1:8080"
	}
	slog.SetDefault(slog.New(slog.NewJSONHandler(os.Stdout, nil)))
	cl := compileLures(cfg)
	var m *metrics
	if metricsAddr := os.Getenv("METRICS_ADDR"); metricsAddr != "" {
		if err := validateMetricsAddr(metricsAddr, os.Getenv("METRICS_ALLOW_NON_LOOPBACK") == "1"); err != nil {
			log.Fatal(err)
		}
		m = newMetrics(cl, version)
		go func() { log.Fatal(newMetricsServer(metricsAddr, m).ListenAndServe()) }()
	}
	g, h, l := newAggregator(), newHitAggregator(nil), newLabyrinthWithConfig(keys, cfg.EffectiveDepthCap(), cfg.EffectiveLabyrinth())
	g.metrics, l.metrics = m, m
	go g.deliver(os.Getenv("WEBHOOK_URL"))
	go func() {
		for now := range time.Tick(5 * time.Second) {
			g.flush(now)
			h.flush(now)
		}
	}()
	srv := server{keys: keys, edgeKey: edge, prevEdgeKey: prevEdge, alerts: g, hits: h, lab: l, lures: cl, metrics: m}
	s := &http.Server{
		Addr: addr, Handler: http.MaxBytesHandler(srv, 4<<10),
		ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 10 * time.Second, WriteTimeout: 10 * time.Second, IdleTimeout: 30 * time.Second, MaxHeaderBytes: 8 << 10,
	}
	log.Fatal(s.ListenAndServe())
}
