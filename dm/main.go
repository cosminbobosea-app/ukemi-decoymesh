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
	if s.hits != nil {
		s.hits.record(lureName, r.URL.Path, ipHash, now)
	} else {
		slog.Info("decoy_hit", "lure", lureName, "path", r.URL.Path, "ip_hash", ipHash)
	}
	if v == expired {
		slog.Info("canary_expired", "lure", s.lureName(origin), "canary_id", id)
	}
	if v == valid { // do not mint a new key on replay
		originName := s.lureName(origin)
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

func nginxLocationBody(shadow, intercept bool) string {
	if shadow {
		return "        access_log /var/log/nginx/decoy_shadow.log combined;\n        proxy_pass http://app;\n        proxy_set_header Host $host;\n    }\n"
	}
	ic := ""
	if intercept {
		ic = "        proxy_intercept_errors on;\n"
	}
	return "        limit_req zone=decoy burst=20 nodelay;\n        limit_req_status 429;\n        client_max_body_size 4k;\n" + ic +
		"        error_page 429 = @devnull;   # excess decoy traffic: static Nginx response\n        error_page 502 503 504 = @app;   # sidecar down: fall back to app\n" +
		"        proxy_pass http://decoy;\n        proxy_set_header Host $host;\n        proxy_set_header Cookie \"\";\n        proxy_set_header X-Real-IP $remote_addr;\n" +
		"        proxy_set_header X-Edge-Key \"${EDGE_KEY}\";\n        proxy_connect_timeout 1s;\n        proxy_read_timeout 5s;\n    }\n"
}

// nginxConf: in shadow mode routes still go to the app; only status is logged.
func nginxConf(prefix string, shadow bool) string {
	return nginxConfWithPrefixes([]string{prefix}, shadow)
}

func nginxConfWithPrefixes(prefixes []string, shadow bool) string {
	loc := fmt.Sprintf("    location ~ ^(/\\.env$|/\\.git/config$|%s/) {\n%s", strings.Join(prefixes, "/|"), nginxLocationBody(shadow, false))
	devnull := ""
	if !shadow {
		devnull = "    location @devnull { default_type application/json; return 429 '{\"status\":\"rate_limited\",\"items\":[]}'; }\n"
	}
	return "limit_req_zone $binary_remote_addr zone=decoy:10m rate=5r/s;\nupstream app   { server ${APP_ADDR}; }\nupstream decoy { server ${DECOY_ADDR}; }\nserver {\n    listen ${LISTEN_PORT};\n    location / { proxy_pass http://app; proxy_set_header Host $host; }\n    location @app { proxy_pass http://app; proxy_set_header Host $host; }\n" + devnull + loc + "}\n"
}

// RenderNginxConf renders Nginx config; nil cfg preserves v1.0-v1.3 output verbatim.
func RenderNginxConf(prefix string, cfg *LuresConfig, shadow bool) (string, error) {
	return renderNginxConfWithPrefixes([]string{prefix}, cfg, shadow)
}

func renderNginxConfWithPrefixes(prefixes []string, cfg *LuresConfig, shadow bool) (string, error) {
	if len(prefixes) == 0 {
		return "", fmt.Errorf("at least one internal prefix is required")
	}
	if cfg == nil {
		return nginxConfWithPrefixes(prefixes, shadow), nil
	}
	if err := cfg.Validate(); err != nil {
		return "", err
	}
	var b strings.Builder
	hdr := "upstream app   { server ${APP_ADDR}; }\nserver {\n    listen ${LISTEN_PORT};\n    location / { proxy_pass http://app; proxy_set_header Host $host; }\n    location @app { proxy_pass http://app; proxy_set_header Host $host; }\n"
	if !shadow {
		hdr = "limit_req_zone $binary_remote_addr zone=decoy:10m rate=5r/s;\nupstream decoy { server ${DECOY_ADDR}; }\n" + hdr +
			"    location @devnull { default_type application/json; return 429 '{\"status\":\"rate_limited\",\"items\":[]}'; }\n"
	}
	b.WriteString(hdr)
	body := nginxLocationBody(shadow, true)
	for _, p := range cfg.UniquePaths() {
		if !hasAnyPrefix(p, prefixes) {
			fmt.Fprintf(&b, "    location = %s {\n%s", p, body)
		}
	}
	for _, pref := range prefixes {
		fmt.Fprintf(&b, "    location ^~ %s/ {\n%s", pref, body)
	}
	b.WriteString("}\n")
	return b.String(), nil
}

func main() {
	gen, shadow := flag.Bool("nginx", false, "print the Nginx template and exit"), flag.Bool("shadow", false, "with -nginx: observation mode")
	showVer, health := flag.Bool("version", false, "print version and exit"), flag.Bool("healthcheck", false, "probe local /healthz endpoint and exit")
	flag.Parse()
	if handleMetaFlags(*showVer, *health) {
		return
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
		var err error
		if cfg, err = LoadLuresConfig(p); err != nil {
			log.Fatalf("LURES_CONFIG: %v", err)
		}
	}
	keys := keyring{secret: []byte(secret), prevSecret: []byte(prevSecret), maxAgeDays: cfg.CanaryMaxAgeDays()}
	if *gen {
		out, err := renderNginxConfWithPrefixes(keys.prefixes(), cfg, *shadow)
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
	g, h, l := newAggregator(), newHitAggregator(nil), newLabyrinthWithConfig(keys, cfg.EffectiveDepthCap(), cfg.EffectiveLabyrinth())
	go g.deliver(os.Getenv("WEBHOOK_URL"))
	go func() {
		for now := range time.Tick(5 * time.Second) {
			g.flush(now)
			h.flush(now)
		}
	}()
	srv := server{keys: keys, edgeKey: edge, prevEdgeKey: prevEdge, alerts: g, hits: h, lab: l, lures: compileLures(cfg)}
	s := &http.Server{
		Addr: addr, Handler: http.MaxBytesHandler(srv, 4<<10),
		ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 10 * time.Second, WriteTimeout: 10 * time.Second, IdleTimeout: 30 * time.Second, MaxHeaderBytes: 8 << 10,
	}
	log.Fatal(s.ListenAndServe())
}
