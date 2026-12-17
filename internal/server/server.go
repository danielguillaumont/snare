// Package server wires tokens, store, alert pipeline and listeners into one process.
package server

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"log/slog"
	mrand "math/rand/v2"
	"net"
	"net/http"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/miekg/dns"

	"github.com/danielguillaumont/snare/internal/admin"
	"github.com/danielguillaumont/snare/internal/alert"
	"github.com/danielguillaumont/snare/internal/dashboard"
	"github.com/danielguillaumont/snare/internal/egress"
	"github.com/danielguillaumont/snare/internal/listener"
	"github.com/danielguillaumont/snare/internal/metrics"
	"github.com/danielguillaumont/snare/internal/relay"
	"github.com/danielguillaumont/snare/internal/seal"
	"github.com/danielguillaumont/snare/internal/store"
	"github.com/danielguillaumont/snare/internal/token"
)

type Config struct {
	Key           []byte   // token HMAC key: signs new tokens
	PreviousKeys  [][]byte // retired token keys that still verify (SNARE_KEY_PREVIOUS)
	AdminKey      []byte
	HTTPAddr      string // public callback listener, e.g. ":8080"
	DNSAddr       string // public DNS listener (UDP+TCP), e.g. ":53"; empty disables DNS
	AdminAddr     string // admin API, e.g. "127.0.0.1:8081"
	Zone          string
	AnswerIP      net.IP
	PublicURL     string
	URLPath       string // path before the token in minted URLs (SNARE_URL_PATH, default /v1/)
	DBPath        string
	WebhookURL    string
	WebhookSecret []byte
	TrustProxy    bool
	DedupWindow   time.Duration
	// Token format for newly minted tokens (docs/M3a-fix-antifingerprint.md). Empty prefix and
	// b32 by default. Old tokens verify whatever this is set to.
	TokenPrefix   string
	TokenEncoding token.Encoding

	// M4 (docs/M4-saas.md). SealKey enables per-tenant sinks; DashboardAddr enables the
	// dashboard. SinkAllowPrivate relaxes the SSRF guard (tests, single-team installs).
	SealKey          []byte
	SinkAllowPrivate bool
	DashboardAddr    string
	DashboardDev     bool // cookies without Secure, for http://localhost

	// EventRetention deletes closed and muted events older than this (SNARE_EVENT_RETENTION,
	// in days; docs/M4f-distribution.md §2). Zero keeps events forever.
	EventRetention time.Duration

	// Heartbeat is the server probe interval (SNARE_HEARTBEAT; docs/M11-heartbeat.md). Zero
	// is off. HeartbeatStale is when a channel counts as stale (SNARE_HEARTBEAT_STALE);
	// zero means three intervals, or 45 minutes with the probe off.
	Heartbeat      time.Duration
	HeartbeatStale time.Duration

	// Notify "desktop" adds desktop notifications as an operator sink (SNARE_NOTIFY;
	// docs/M19-solo-mode.md); "log" records them without showing them. NotifyLog is where each notification is recorded first
	// (SNARE_NOTIFY_LOG).
	Notify    string
	NotifyLog string

	// Relay (docs/M25-relay.md): RelayURL is the relay's origin plus its poll path, polled
	// every RelayEvery (SNARE_RELAY_URL, SNARE_RELAY_KEY, SNARE_RELAY_POLL; default 20s).
	// PublicURL is then the relay's origin, and Snare's own components call the local listener.
	RelayURL   string
	RelayKey   string
	RelayEvery time.Duration

	// Tests: a clock for the pipeline, API, dashboard and metrics, and a resolver for the
	// DNS probe (it is given the started server, so it can dial its DNS listener).
	now      func() time.Time
	resolver func(*Server) *net.Resolver
}

// FromEnv reads the SNARE_* variables documented in docs/M1-callback.md.
func FromEnv() (Config, error) {
	get := func(k, def string) string {
		if v := os.Getenv(k); v != "" {
			return v
		}
		return def
	}
	key, err := hex.DecodeString(os.Getenv("SNARE_KEY"))
	if err != nil || len(key) < token.MinKeyBytes {
		return Config{}, errors.New("SNARE_KEY must be hex, at least 32 bytes (run: snare keygen)")
	}
	var previous [][]byte
	if v := strings.TrimSpace(os.Getenv("SNARE_KEY_PREVIOUS")); v != "" {
		for _, part := range strings.Split(v, ",") {
			k, err := hex.DecodeString(strings.TrimSpace(part))
			if err != nil {
				return Config{}, errors.New("SNARE_KEY_PREVIOUS must be comma-separated hex keys")
			}
			previous = append(previous, k)
		}
		base, _ := token.NewSigner(key)
		if _, err := base.WithPrevious(previous...); err != nil {
			return Config{}, fmt.Errorf("SNARE_KEY_PREVIOUS: %w", err)
		}
	}
	adminKey := os.Getenv("SNARE_ADMIN_KEY")
	if len(adminKey) < 24 {
		return Config{}, errors.New("SNARE_ADMIN_KEY must be at least 24 characters (run: snare keygen)")
	}
	c := Config{
		Key:           key,
		PreviousKeys:  previous,
		AdminKey:      []byte(adminKey),
		HTTPAddr:      get("SNARE_HTTP_ADDR", ":8080"),
		DNSAddr:       os.Getenv("SNARE_DNS_ADDR"),
		AdminAddr:     get("SNARE_ADMIN_ADDR", "127.0.0.1:8081"),
		Zone:          os.Getenv("SNARE_ZONE"),
		AnswerIP:      net.ParseIP(get("SNARE_ANSWER_IP", "127.0.0.1")),
		PublicURL:     os.Getenv("SNARE_PUBLIC_URL"),
		URLPath:       os.Getenv("SNARE_URL_PATH"),
		DBPath:        get("SNARE_DB", "snare.db"),
		WebhookURL:    os.Getenv("SNARE_WEBHOOK_URL"),
		WebhookSecret: []byte(os.Getenv("SNARE_WEBHOOK_SECRET")),
		TrustProxy:    os.Getenv("SNARE_TRUST_PROXY") == "1",
		TokenPrefix:   os.Getenv("SNARE_TOKEN_PREFIX"),
		TokenEncoding: token.Encoding(get("SNARE_TOKEN_ENCODING", string(token.B32))),
	}
	if v := os.Getenv("SNARE_SEAL_KEY"); v != "" {
		k, err := hex.DecodeString(v)
		if err != nil || len(k) != 32 {
			return Config{}, errors.New("SNARE_SEAL_KEY must be 32 bytes of hex (run: snare keygen)")
		}
		c.SealKey = k
	}
	if c.EventRetention, err = retentionFromEnv(os.Getenv("SNARE_EVENT_RETENTION")); err != nil {
		return Config{}, err
	}
	if c.Heartbeat, c.HeartbeatStale, err = heartbeatFromEnv(os.Getenv("SNARE_HEARTBEAT"), os.Getenv("SNARE_HEARTBEAT_STALE")); err != nil {
		return Config{}, err
	}
	if c.Heartbeat > 0 && c.PublicURL == "" {
		return Config{}, errors.New("SNARE_HEARTBEAT needs SNARE_PUBLIC_URL: the probe goes through the public URL")
	}
	c.Notify, c.NotifyLog = os.Getenv("SNARE_NOTIFY"), os.Getenv("SNARE_NOTIFY_LOG")
	if c.Notify != "" && c.Notify != "desktop" && c.Notify != "log" {
		return Config{}, fmt.Errorf("SNARE_NOTIFY=%q: want desktop, or log (record without showing)", c.Notify)
	}
	if c.RelayURL = os.Getenv("SNARE_RELAY_URL"); c.RelayURL != "" {
		c.RelayKey = os.Getenv("SNARE_RELAY_KEY")
		if len(c.RelayKey) < relay.MinKeyLen {
			return Config{}, errors.New("SNARE_RELAY_URL needs SNARE_RELAY_KEY, at least 32 characters")
		}
		if _, err := relay.Origin(c.RelayURL); err != nil {
			return Config{}, fmt.Errorf("SNARE_RELAY_URL: %w", err)
		}
		if v := os.Getenv("SNARE_RELAY_POLL"); v != "" {
			if c.RelayEvery, err = time.ParseDuration(v); err != nil || c.RelayEvery < 50*time.Millisecond {
				return Config{}, fmt.Errorf("SNARE_RELAY_POLL=%q: want a duration such as 20s", v)
			}
		}
	}
	c.SinkAllowPrivate = os.Getenv("SNARE_SINK_ALLOW_PRIVATE") == "1"
	c.DashboardAddr = os.Getenv("SNARE_DASHBOARD_ADDR")
	c.DashboardDev = os.Getenv("SNARE_DASHBOARD_DEV") == "1"
	if c.DashboardAddr != "" && c.DashboardDev && !strings.HasPrefix(c.DashboardAddr, "127.0.0.1:") && !strings.HasPrefix(c.DashboardAddr, "localhost:") {
		return Config{}, errors.New("SNARE_DASHBOARD_DEV=1 (cookies without Secure) is only allowed on a loopback address")
	}
	if c.DNSAddr != "" && c.Zone == "" {
		return Config{}, errors.New("SNARE_ZONE is required when SNARE_DNS_ADDR is set")
	}
	if c.WebhookURL != "" && len(c.WebhookSecret) < 16 {
		return Config{}, errors.New("SNARE_WEBHOOK_SECRET must be at least 16 characters when a webhook is set")
	}
	return c, nil
}

type Server struct {
	cfg    Config
	log    *slog.Logger
	st     *store.Store
	outbox *alert.Outbox

	httpSrv, adminSrv, dashSrv *http.Server
	dnsUDP, dnsTCP             *dns.Server
	retention                  *retention
	probe                      *prober      // heartbeat (M11); nil when off
	relayPoll                  *relayPoller // M25; nil without a relay

	// Bound addresses, useful when configured with port 0.
	HTTPAddr, AdminAddr, DNSAddr, DashboardAddr string
}

// Start opens the store and starts all listeners. It returns once they are accepting.
func Start(cfg Config, log *slog.Logger) (*Server, error) {
	base, err := token.NewSigner(cfg.Key)
	if err != nil {
		return nil, err
	}
	signer, err := base.WithFormat(cfg.TokenPrefix, cfg.TokenEncoding)
	if err != nil {
		return nil, err
	}
	if signer, err = signer.WithPrevious(cfg.PreviousKeys...); err != nil {
		return nil, err
	}
	st, err := store.Open(cfg.DBPath)
	if err != nil {
		return nil, err
	}
	// Operator sinks. Refs are stable names: rows queued under them survive a restart.
	ops := []alert.Target{{Ref: "op:log", Sink: alert.LogSink{Log: log}}}
	if cfg.WebhookURL != "" {
		ops = append(ops, alert.Target{Ref: "op:webhook", Sink: alert.WebhookSink{URL: cfg.WebhookURL, Secret: cfg.WebhookSecret}})
	}
	var onMute func(store.Token)
	var onRelayDrop func(context.Context, int64) error
	if cfg.Notify == "desktop" || cfg.Notify == "log" {
		desk := alert.DesktopSink{LogPath: cfg.NotifyLog, LogOnly: cfg.Notify == "log"}
		ops = append(ops, alert.Target{Ref: "op:desktop", Sink: desk})
		onRelayDrop = func(ctx context.Context, n int64) error { return desk.Notice(ctx, alert.RelayDropNotice(n)) }
		// Muting is never silent (docs/M19-solo-mode.md, Snare's own keys).
		onMute = func(tok store.Token) {
			go func() {
				ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
				defer cancel()
				if err := desk.Notice(ctx, alert.MuteNotice(tok.Label, tok.ID)); err != nil {
					log.Warn("mute notification", "token", tok.ID, "err", err)
				}
			}()
		}
	}
	policy := egress.Policy{AllowPrivate: cfg.SinkAllowPrivate}
	reg := metrics.New()
	am := alert.NewMetrics(reg, st)
	ob := &alert.Outbox{Store: st, Operator: ops, Log: log, Metrics: am}
	var sealer *seal.Sealer
	var resolver *alert.TenantResolver
	if cfg.SealKey != nil {
		if sealer, err = seal.New(cfg.SealKey); err != nil {
			st.Close()
			return nil, err
		}
		// Token labels say where tripwires are planted: sealed at rest (docs/M4d-operations.md §2).
		n, err := st.SealLabels(context.Background(), sealer)
		if err != nil {
			st.Close()
			return nil, fmt.Errorf("sealing token labels: %w", err)
		}
		if n > 0 {
			log.Info("sealed plaintext token labels", "tokens", n)
		}
		resolver = &alert.TenantResolver{Store: st, Sealer: sealer, Client: policy.Client(10 * time.Second), Log: log}
		ob.Resolver = resolver // only when non-nil: a nil *TenantResolver in the interface is not nil
	}
	ob.Start()
	ret := newRetention(st, cfg.EventRetention, reg, log)
	window := cfg.DedupWindow
	if window == 0 {
		window = time.Minute
	}
	pipe := &alert.Pipeline{Store: st, Outbox: ob, Dedup: alert.NewDedup(window), Log: log, Metrics: am, Now: cfg.now}
	beats := beatPolicy(cfg)
	registerBeatMetrics(reg, st, beats, cfg.now)
	s := &Server{cfg: cfg, log: log, st: st, outbox: ob, retention: ret}
	ret.start()

	cleanup := func(e error) (*Server, error) { s.Shutdown(context.Background()); return nil, e }

	httpLn, err := net.Listen("tcp", cfg.HTTPAddr)
	if err != nil {
		return cleanup(fmt.Errorf("http listen: %w", err))
	}
	s.HTTPAddr = httpLn.Addr().String()
	httpListener := &listener.HTTP{Signer: signer, Recorder: pipe, Log: log, TrustProxy: cfg.TrustProxy}
	s.httpSrv = &http.Server{
		Handler:           httpListener,
		ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 10 * time.Second, WriteTimeout: 10 * time.Second,
		MaxHeaderBytes: 16 << 10,
	}
	go s.serveHTTP(s.httpSrv, httpLn, "callback")

	adminLn, err := net.Listen("tcp", cfg.AdminAddr)
	if err != nil {
		return cleanup(fmt.Errorf("admin listen: %w", err))
	}
	s.AdminAddr = adminLn.Addr().String()
	api := &admin.API{Key: cfg.AdminKey, Signer: signer, Store: st, PublicURL: cfg.PublicURL, URLPath: cfg.URLPath, Zone: cfg.Zone, Log: log,
		Sealer: sealer, Egress: policy, Resolver: resolver, Metrics: reg, Wake: ob.Notify, Beats: beats, Now: cfg.now,
		OnMute: onMute}
	if cfg.RelayURL != "" {
		every := cfg.RelayEvery
		if every == 0 {
			every = 20 * time.Second
		}
		origin, _ := relay.Origin(cfg.RelayURL)
		api.Relay = &admin.RelayInfo{Host: strings.TrimPrefix(strings.TrimPrefix(origin, "https://"), "http://"), Every: every}
		api.LocalCallbackURL = "http://" + s.HTTPAddr
		s.relayPoll = startRelayPoller(relay.Client{URL: cfg.RelayURL, Key: cfg.RelayKey}, httpListener, st, every, log, onRelayDrop)
	}
	s.adminSrv = &http.Server{Handler: api.Handler(), ReadHeaderTimeout: 5 * time.Second}
	go s.serveHTTP(s.adminSrv, adminLn, "admin")

	if cfg.DashboardAddr != "" {
		d := &dashboard.Dashboard{Store: st, SessionKey: deriveKey(cfg.Key, "snare-dashboard-session-key-v1"), Dev: cfg.DashboardDev, TrustProxy: cfg.TrustProxy, Log: log,
			Beats: beats, Now: cfg.now}
		h, err := d.Handler()
		if err != nil {
			return cleanup(err)
		}
		dashLn, err := net.Listen("tcp", cfg.DashboardAddr)
		if err != nil {
			return cleanup(fmt.Errorf("dashboard listen: %w", err))
		}
		s.DashboardAddr = dashLn.Addr().String()
		s.dashSrv = &http.Server{Handler: h, ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 10 * time.Second,
			WriteTimeout: 15 * time.Second, MaxHeaderBytes: 16 << 10}
		go s.serveHTTP(s.dashSrv, dashLn, "dashboard")
	}

	if cfg.DNSAddr != "" {
		h := &listener.DNS{Zone: cfg.Zone, AnswerIP: cfg.AnswerIP, Signer: signer, Recorder: pipe, Log: log}
		pc, tl, err := listenDNS(cfg.DNSAddr)
		if err != nil {
			return cleanup(err)
		}
		s.DNSAddr = pc.LocalAddr().String()
		started := make(chan struct{}, 2)
		notify := func() { started <- struct{}{} }
		s.dnsUDP = &dns.Server{PacketConn: pc, Handler: h, NotifyStartedFunc: notify}
		s.dnsTCP = &dns.Server{Listener: tl, Handler: h, NotifyStartedFunc: notify}
		go func() { _ = s.dnsUDP.ActivateAndServe() }()
		go func() { _ = s.dnsTCP.ActivateAndServe() }()
		<-started
		<-started
	}

	if cfg.Heartbeat > 0 {
		if err := s.startHeartbeat(signer); err != nil {
			return cleanup(err)
		}
	}

	log.Info("snare started", "callback", s.HTTPAddr, "admin", s.AdminAddr, "dns", s.DNSAddr, "dashboard", s.DashboardAddr,
		"tenant_sinks", sealer != nil, "zone", cfg.Zone, "webhook", cfg.WebhookURL != "")
	return s, nil
}

// listenDNS binds UDP and TCP on the same address. With port 0 the OS picks the UDP port, and
// the same TCP port can be unavailable (Windows reserves port ranges), so retry a few times.
func listenDNS(addr string) (net.PacketConn, net.Listener, error) {
	_, port, _ := net.SplitHostPort(addr)
	if port != "0" {
		return bindPair(addr, false)
	}
	// Port 0 (tests): DNS needs the same port on UDP and TCP, and Windows reserves blocks of
	// ephemeral ports per protocol (Hyper-V/WSL), so a port free on one may be refused on the
	// other. Alternate which protocol picks the port, then fall back to explicit ports below
	// the ephemeral range.
	host, _, _ := net.SplitHostPort(addr)
	var lastErr error
	for i := 0; i < 40; i++ {
		a, udpFirst := addr, i%2 == 1
		if i >= 10 {
			a = net.JoinHostPort(host, strconv.Itoa(20000+mrand.IntN(20000)))
		}
		pc, tl, err := bindPair(a, udpFirst)
		if err == nil {
			return pc, tl, nil
		}
		lastErr = err
	}
	return nil, nil, lastErr
}

// bindPair binds UDP and TCP on one port; the first protocol picks it when the port is 0.
func bindPair(addr string, udpFirst bool) (net.PacketConn, net.Listener, error) {
	if udpFirst {
		pc, err := net.ListenPacket("udp", addr)
		if err != nil {
			return nil, nil, fmt.Errorf("dns udp listen: %w", err)
		}
		tl, err := net.Listen("tcp", pc.LocalAddr().String())
		if err != nil {
			pc.Close()
			return nil, nil, fmt.Errorf("dns tcp listen: %w", err)
		}
		return pc, tl, nil
	}
	tl, err := net.Listen("tcp", addr)
	if err != nil {
		return nil, nil, fmt.Errorf("dns tcp listen: %w", err)
	}
	pc, err := net.ListenPacket("udp", tl.Addr().String())
	if err != nil {
		tl.Close()
		return nil, nil, fmt.Errorf("dns udp listen: %w", err)
	}
	return pc, tl, nil
}

func (s *Server) serveHTTP(srv *http.Server, ln net.Listener, name string) {
	if err := srv.Serve(ln); err != nil && !errors.Is(err, http.ErrServerClosed) {
		s.log.Error("listener stopped", "listener", name, "err", err)
	}
}

// Shutdown stops listeners and the delivery loop, then closes the store.
func (s *Server) Shutdown(ctx context.Context) {
	if s.probe != nil {
		s.probe.close() // before the listeners and the store it probes
	}
	if s.relayPoll != nil {
		s.relayPoll.close() // before the store it writes
	}
	for _, h := range []*http.Server{s.httpSrv, s.adminSrv, s.dashSrv} {
		if h != nil {
			_ = h.Shutdown(ctx)
		}
	}
	for _, d := range []*dns.Server{s.dnsUDP, s.dnsTCP} {
		if d != nil {
			_ = d.Shutdown()
		}
	}
	if s.retention != nil {
		s.retention.close()
	}
	if s.outbox != nil {
		s.outbox.Close() // in-flight attempts finish; pending rows wait for the next start
	}
	if s.st != nil {
		_ = s.st.Close()
	}
}

// deriveKey gives each use of the master key its own subkey, so the dashboard's session MAC can
// never be confused with a token MAC even though both come from SNARE_KEY.
func deriveKey(master []byte, label string) []byte {
	m := hmac.New(sha256.New, master)
	m.Write([]byte(label))
	return m.Sum(nil)
}
