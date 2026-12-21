package main

import (
	"context"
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
	"os/signal"
	"strings"
	"syscall"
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
	tarpit      *replayTarpit
	decide      *decisionEngine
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

// clientIP trusts X-Real-IP or rightmost X-Forwarded-For only when X-Edge-Key is valid.
func (s server) clientIP(r *http.Request) string {
	if s.validEdgeKey(r.Header.Get("X-Edge-Key")) {
		if ip := net.ParseIP(strings.TrimSpace(r.Header.Get("X-Real-IP"))); ip != nil {
			return ip.String()
		}
		if ip := extractRightmostIP(r.Header.Get("X-Forwarded-For")); ip != "" {
			return ip
		}
	}
	if host, _, err := net.SplitHostPort(r.RemoteAddr); err == nil {
		return host
	}
	return r.RemoteAddr
}

func (s server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if handleHealthz(w, r) {
		return
	}
	if s.handleInternal(w, r) {
		return
	}
	cl := s.activeLures()
	now, ip, p := time.Now(), s.clientIP(r), effectivePrefix(s.keys.prefix(), cl.evasion.routePrefix)
	routeKey := r.Method + " " + r.URL.Path
	lureDef, isConfigLure := cl.byRoute[routeKey]
	lure, lureName := byte(0), ""
	switch {
	case isConfigLure:
		lure, lureName = cl.codes[routeKey], lureDef.ID
	case hasAnyPrefix(r.URL.Path, effectivePrefixes(s.keys.prefixes(), cl.evasion.routePrefix)):
		lure, lureName = 3, lureNames[3]
	default:
		http.NotFound(w, r)
		return
	}
	tok := stripTokenPrefix(extractRequestToken(r), cl.evasion.tokenPrefix)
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
		isSeeded := cl.isSeededCode(origin)
		s.decide.recordReplay(ip, originName, isSeeded, now)
		s.alerts.add(newReplayAlert(originName, id, ip, isSeeded, r), now)
		s.tarpit.wait(r.Context(), id, r.URL.Path)
		if r.Context().Err() != nil {
			return
		}
		applyResponseHeaders(w, cl.evasion.respHeaders)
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
		applyResponseHeaders(w, cl.evasion.respHeaders)
		w.Header().Set("Content-Type", ct)
		w.WriteHeader(lureDef.Status)
		if lureDef.Method == http.MethodHead {
			return
		}
		var minted string
		if lureDef.Canary.Inject {
			minted = formatCanaryToken(s.keys.mint(lure, now), cl.evasion.tokenPrefix)
		}
		body := strings.ReplaceAll(strings.ReplaceAll(lureDef.RenderBody(minted), "{{PREFIX}}", p), "{{HOST}}", safeHost(r.Host))
		io.WriteString(w, body+"\n")
		return
	}
	applyResponseHeaders(w, cl.evasion.respHeaders)
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(map[string]string{"access_token": formatCanaryToken(s.keys.mint(3, now), cl.evasion.tokenPrefix)})
}

func main() {
	genNginx := flag.Bool("nginx", false, "print the Nginx template and exit")
	genCaddy := flag.Bool("caddy", false, "print the Caddyfile template and exit")
	genTraefik := flag.Bool("traefik", false, "print the Traefik v3 dynamic YAML template and exit")
	shadow := flag.Bool("shadow", false, "with -nginx, -caddy, or -traefik: observation mode")
	mintSrc := flag.String("mint", "", "mint an out-of-band seeded canary token for <source> and exit")
	mintHost := flag.String("host", "localhost", "with -mint: target hostname for internal_url")
	showVer, health := flag.Bool("version", false, "print version and exit"), flag.Bool("healthcheck", false, "probe local /healthz endpoint and exit")
	flag.Parse()
	if handleMetaFlags(*showVer, *health) {
		return
	}
	proxyMode, err := selectProxyMode(*genNginx, *genCaddy, *genTraefik)
	if err != nil {
		log.Fatal(err)
	}
	if err := validateCLIModes(proxyMode, *mintSrc); err != nil {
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
		out, err := renderProxyConfig(proxyMode, keys.prefixes(), cfg, *shadow)
		if err != nil {
			log.Fatalf("LURES_CONFIG: %v", err)
		}
		fmt.Print(out)
		return
	}
	if *mintSrc != "" {
		if err := runMintCLI(os.Stdout, keys, compileLures(cfg), *mintSrc, *mintHost, time.Now()); err != nil {
			log.Fatal(err)
		}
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
	var metricsSrv *http.Server
	var metricsLn net.Listener
	if metricsAddr := os.Getenv("METRICS_ADDR"); metricsAddr != "" {
		if err := validateMetricsAddr(metricsAddr, os.Getenv("METRICS_ALLOW_NON_LOOPBACK") == "1"); err != nil {
			log.Fatal(err)
		}
		if metricsLn, err = net.Listen("tcp", metricsAddr); err != nil {
			log.Fatalf("METRICS_ADDR: %v", err)
		}
		m = newMetrics(cl, version)
		metricsSrv = newMetricsServer(metricsAddr, m)
	}
	mainLn, err := net.Listen("tcp", addr)
	if err != nil {
		log.Fatal(err)
	}
	g, h, l := newAggregator(), newHitAggregator(nil), newLabyrinthWithConfig(keys, cfg.EffectiveDepthCap(), cfg.EffectiveLabyrinth())
	g.metrics, g.signingSecret, l.metrics = m, mustLoadWebhookSigningSecret(), m
	deliverDone := make(chan struct{})
	go func() { g.deliver(os.Getenv("WEBHOOK_URL")); close(deliverDone) }()
	tp, d := newReplayTarpit(cfg.EffectiveReplayDelayMS(), m), mustInitDecisionEngine(m)
	srv := server{keys: keys, edgeKey: edge, prevEdgeKey: prevEdge, alerts: g, hits: h, lab: l, lures: cl, metrics: m, tarpit: tp, decide: d}
	s := &http.Server{
		Addr: addr, Handler: http.MaxBytesHandler(srv, 4<<10),
		ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 10 * time.Second, WriteTimeout: 10 * time.Second, IdleTimeout: 30 * time.Second, MaxHeaderBytes: 8 << 10,
	}
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGTERM, syscall.SIGINT)
	defer stop()
	if err := serveGraceful(ctx, s, mainLn, metricsSrv, metricsLn, g, h, deliverDone); err != nil {
		log.Fatal(err)
	}
}
