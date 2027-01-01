// Command swiftdns is a local DNS-over-HTTPS resolver with a cache, local
// rules and a Cloudflare best-edge-IP rewrite.
package main

import (
	"context"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/netip"
	"os"
	"os/signal"
	"path/filepath"
	"sync"
	"syscall"
	"time"

	"github.com/khanhicetea/swiftdns/internal/cache"
	"github.com/khanhicetea/swiftdns/internal/cfrewrite"
	"github.com/khanhicetea/swiftdns/internal/config"
	"github.com/khanhicetea/swiftdns/internal/rules"
	"github.com/khanhicetea/swiftdns/internal/server"
	"github.com/khanhicetea/swiftdns/internal/upstream"
	"github.com/miekg/dns"
)

var version = "dev"

func main() {
	cfgPath := flag.String("config", defaultConfigPath(), "config file")
	logPath := flag.String("log", "", "append logs to this file instead of stderr")
	check := flag.Bool("check", false, "validate the config and rule files, then exit")
	probeOnly := flag.Bool("probe-only", false, "run one Cloudflare edge-IP probe, print the ranking and exit")
	showVersion := flag.Bool("version", false, "print version and exit")
	flag.Usage = func() {
		fmt.Fprint(flag.CommandLine.Output(), `Usage:
  swiftdns [flags]                  run the resolver
  swiftdns [flags] flush [domain]   clear the running resolver's cache, or only domain and its subdomains
  swiftdns [flags] stats            show the running resolver's stats

Flags:
`)
		flag.PrintDefaults()
	}
	flag.Parse()

	if *showVersion {
		fmt.Println("swiftdns", version)
		return
	}
	switch args := flag.Args(); {
	case len(args) == 0:
	case args[0] == "flush" && len(args) <= 2:
		if err := flush(*cfgPath, flag.Arg(1)); err != nil {
			fmt.Fprintln(os.Stderr, "swiftdns:", err)
			os.Exit(1)
		}
		return
	case args[0] == "stats" && len(args) == 1:
		if err := printStats(*cfgPath); err != nil {
			fmt.Fprintln(os.Stderr, "swiftdns:", err)
			os.Exit(1)
		}
		return
	default:
		flag.Usage()
		os.Exit(2)
	}
	o := opts{cfgPath: *cfgPath, check: *check, probeOnly: *probeOnly, logPath: *logPath}
	if err := start(o); err != nil {
		slog.Error("fatal", "err", err)
		os.Exit(1)
	}
}

type opts struct {
	cfgPath, logPath string
	check, probeOnly bool
}

// setupLog sends logs to stderr, or to logPath when set (needed for the
// Windows service, which has no console).
func setupLog(logPath string) (*slog.Logger, func(), error) {
	out, closeFn := io.Writer(os.Stderr), func() {}
	if logPath != "" {
		if err := os.MkdirAll(filepath.Dir(logPath), 0o755); err != nil {
			return nil, nil, err
		}
		f, err := os.OpenFile(logPath, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o644)
		if err != nil {
			return nil, nil, err
		}
		out, closeFn = f, func() { _ = f.Close() }
	}
	log := slog.New(slog.NewTextHandler(out, nil))
	slog.SetDefault(log)
	return log, closeFn, nil
}

// runConsole runs until SIGINT/SIGTERM (Ctrl+C on Windows).
func runConsole(o opts) error {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	return run(ctx, o)
}

func run(ctx context.Context, o opts) error {
	log, closeLog, err := setupLog(o.logPath)
	if err != nil {
		return err
	}
	defer closeLog()
	cfgPath, check, probeOnly := o.cfgPath, o.check, o.probeOnly

	cfg, err := config.Load(cfgPath)
	if err != nil {
		return err
	}

	var ups []upstream.Resolver
	for _, u := range cfg.Upstreams {
		// Half of the request budget per upstream, so the pool can still fail over once.
		d, err := upstream.NewDoH(upstream.DoHConfig{Name: u.Name, URL: u.URL, Bootstrap: u.Bootstrap}, cfg.Timeout.D()/2)
		if err != nil {
			return fmt.Errorf("upstream %s: %w", u.Name, err)
		}
		ups = append(ups, d)
	}
	pool := upstream.NewPool(ups...)

	resolveA := func(ctx context.Context, host string) ([]netip.Addr, error) {
		req := new(dns.Msg)
		req.SetQuestion(dns.Fqdn(host), dns.TypeA)
		resp, err := pool.Exchange(ctx, req)
		if err != nil {
			return nil, err
		}
		var addrs []netip.Addr
		for _, rr := range resp.Answer {
			if a, ok := rr.(*dns.A); ok {
				if ip, ok := netip.AddrFromSlice(a.A); ok {
					addrs = append(addrs, ip.Unmap())
				}
			}
		}
		return addrs, nil
	}

	var rws []*cfrewrite.Rewriter
	addRewriter := func(provider *cfrewrite.Provider, c config.Cloudflare) {
		if !c.Enabled {
			return
		}
		rws = append(rws, cfrewrite.New(cfrewrite.Options{
			Provider:  provider,
			Initial:   netip.MustParseAddr(c.Initial),
			Interval:  c.ProbeInterval.D(),
			TTLCap:    c.TTLCap,
			StripV6:   c.StripV6,
			Excludes:  c.Excludes,
			StatePath: cfg.Path(c.StateFile),
			Logger:    log,
			Resolve:   resolveA,
		}))
	}
	addRewriter(&cfrewrite.CloudflareProvider, cfg.Cloudflare)
	addRewriter(&cfrewrite.CloudFrontProvider, cfg.CloudFront)
	addRewriter(&cfrewrite.BunnyProvider, cfg.Bunny)

	// Register early: until Notify is called, SIGHUP/SIGUSR1/SIGUSR2 kill the process.
	// (Windows has no such signals; there, rules hot-reload and stats are logged hourly.)
	sigs := make(chan os.Signal, 4)
	if cs := controlSignals(); len(cs) > 0 {
		signal.Notify(sigs, cs...)
		defer signal.Stop(sigs)
	}

	if probeOnly {
		if len(rws) == 0 {
			return fmt.Errorf("no CDN rewriters are enabled in %s", cfgPath)
		}
		for i, rw := range rws {
			if i > 0 {
				fmt.Println()
			}
			fmt.Printf("=== %s ===\n", rw.Name())
			fmt.Printf("%-16s %10s %10s %6s\n", "IP", "score", "avg_ping", "fails")
			for _, r := range rw.Probe(ctx) {
				fmt.Printf("%-16s %10s %10s %3d/%d\n", r.Addr, r.Score.Round(time.Millisecond), r.Ping.Round(time.Millisecond), r.Fails, r.N)
			}
			fmt.Println("best:", rw.Best())
		}
		return nil
	}

	c := cfg.Cache
	dnsCache := cache.New(cache.Options{
		Size: c.Size, MinTTL: c.MinTTL.D(), MaxTTL: c.MaxTTL.D(),
		NegMinTTL: c.NegMinTTL.D(), NegMaxTTL: c.NegMaxTTL.D(),
		StaleFor: max(c.ServeStale.D(), c.ServeStaleOnError.D()),
	})
	started := time.Now()
	var srv *server.Server
	srv = server.New(server.Options{
		Upstream:          pool,
		Cache:             dnsCache,
		ServeStale:        c.ServeStale.D(),
		ServeStaleOnError: c.ServeStaleOnError.D(),
		Rewriters:         rws,
		Timeout:           cfg.Timeout.D(),
		CloakTTL:          cfg.CloakTTL,
		BlockUnqualified:  cfg.BlockUnqualified,
		BlockUndelegated:  cfg.BlockUndelegated,
		LogQueries:        cfg.LogQueries,
		Logger:            log,
		FlushOS:           flushOSCache,
		StatsText: func() []string {
			return statsText(time.Since(started), srv.Stats(), dnsCache.Len(), pool.Stats(), rws)
		},
	})

	reloadRules := func() error {
		if p := cfg.Path(cfg.CloakingFile); p != "" {
			cl, err := rules.LoadCloakingFile(p)
			if err != nil {
				return fmt.Errorf("cloaking rules: %w", err)
			}
			srv.SetCloaking(cl)
		}
		if p := cfg.Path(cfg.ForwardingFile); p != "" {
			fw, err := rules.LoadForwardingFile(p)
			if err != nil {
				return fmt.Errorf("forwarding rules: %w", err)
			}
			srv.SetForwarding(fw)
		}
		return nil
	}
	if err := reloadRules(); err != nil {
		return err
	}
	if check {
		fmt.Println("config OK:", cfgPath)
		return nil
	}

	// Two file watchers and SIGHUP may reload at once; serialise them so an
	// older rule set can never be stored after a newer one.
	var reloadMu sync.Mutex
	reload := func() {
		reloadMu.Lock()
		defer reloadMu.Unlock()
		if err := reloadRules(); err != nil {
			log.Warn("rules reload failed, keeping previous rules", "err", err)
		} else {
			log.Info("rules reloaded")
		}
	}
	for _, p := range []string{cfg.Path(cfg.CloakingFile), cfg.Path(cfg.ForwardingFile)} {
		if p != "" {
			go rules.Watch(ctx, p, 2*time.Second, reload)
		}
	}

	errs := make(chan error, 2*len(cfg.Listen))
	var servers []*dns.Server
	for _, addr := range cfg.Listen {
		// Bind synchronously, so a busy port fails startup before "started" is logged.
		pc, err := net.ListenPacket("udp", addr)
		if err != nil {
			return fmt.Errorf("udp %s: %w", addr, err)
		}
		ln, err := net.Listen("tcp", addr)
		if err != nil {
			pc.Close()
			return fmt.Errorf("tcp %s: %w", addr, err)
		}
		for _, s := range []*dns.Server{
			{PacketConn: pc, Net: "udp", Handler: srv, UDPSize: dns.DefaultMsgSize},
			{Listener: ln, Net: "tcp", Handler: srv},
		} {
			servers = append(servers, s)
			go func() { errs <- fmt.Errorf("%s %s: %w", s.Net, addr, s.ActivateAndServe()) }()
		}
	}
	log.Info("swiftdns started", "version", version, "listen", cfg.Listen, "upstreams", len(ups),
		"cloudflare_rewrite", cfg.Cloudflare.Enabled, "cloudfront_rewrite", cfg.CloudFront.Enabled, "bunny_rewrite", cfg.Bunny.Enabled)

	go pool.Warmup(ctx)

	kicks := make([]chan struct{}, len(rws))
	for i, rw := range rws {
		kicks[i] = make(chan struct{}, 1)
		go rw.Run(ctx, kicks[i])
	}

	logStats := func() {
		st := srv.Stats()
		log.Info("stats", "queries", st.Queries, "cache_hits", st.CacheHits, "stale", st.Stale, "upstream", st.Upstream,
			"errors", st.Errors, "cdn_rewritten", st.Rewritten, "local", st.Local)
		for _, rw := range rws {
			log.Info(rw.Name(), "best", rw.Best())
		}
		for _, u := range pool.Stats() {
			log.Info("upstream", "name", u.Name, "ewma", u.EWMA.Round(time.Millisecond), "queries", u.Queries, "errors", u.Errors)
		}
	}
	hourly := time.NewTicker(time.Hour)
	defer hourly.Stop()

	for {
		select {
		case <-hourly.C:
			logStats()
		case <-ctx.Done():
			for _, s := range servers {
				_ = s.Shutdown()
			}
			log.Info("swiftdns stopped")
			return nil
		case err := <-errs:
			return err
		case sig := <-sigs:
			switch controlAction(sig) {
			case actReload:
				reload()
			case actProbe:
				for _, ch := range kicks {
					select {
					case ch <- struct{}{}:
					default:
					}
				}
			case actStats:
				logStats()
			}
		}
	}
}
