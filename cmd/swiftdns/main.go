// Command swiftdns is a local DNS-over-HTTPS resolver with a cache, local
// rules and a Cloudflare best-edge-IP rewrite.
package main

import (
	"context"
	"flag"
	"fmt"
	"log/slog"
	"net"
	"net/netip"
	"os"
	"os/signal"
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
	cfgPath := flag.String("config", "/opt/homebrew/etc/swiftdns/swiftdns.json", "config file")
	check := flag.Bool("check", false, "validate the config and rule files, then exit")
	probeOnly := flag.Bool("probe-only", false, "run one Cloudflare edge-IP probe, print the ranking and exit")
	showVersion := flag.Bool("version", false, "print version and exit")
	flag.Parse()

	if *showVersion {
		fmt.Println("swiftdns", version)
		return
	}
	log := slog.New(slog.NewTextHandler(os.Stderr, nil))
	slog.SetDefault(log)

	if err := run(*cfgPath, *check, *probeOnly, log); err != nil {
		log.Error("fatal", "err", err)
		os.Exit(1)
	}
}

func run(cfgPath string, check, probeOnly bool, log *slog.Logger) error {
	cfg, err := config.Load(cfgPath)
	if err != nil {
		return err
	}

	var rw *cfrewrite.Rewriter
	if cfg.Cloudflare.Enabled {
		c := cfg.Cloudflare
		rw = cfrewrite.New(cfrewrite.Options{
			Initial:    netip.MustParseAddr(c.Initial),
			ProbeHosts: c.ProbeHosts,
			Interval:   c.ProbeInterval.D(),
			TTLCap:     c.TTLCap,
			StripV6:    c.StripV6,
			Excludes:   c.Excludes,
			StatePath:  cfg.Path(c.StateFile),
			Logger:     log,
		})
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	// Register early: until Notify is called, SIGHUP/SIGUSR1/SIGUSR2 kill the process.
	sigs := make(chan os.Signal, 4)
	signal.Notify(sigs, syscall.SIGHUP, syscall.SIGUSR1, syscall.SIGUSR2)
	defer signal.Stop(sigs)

	if probeOnly {
		if rw == nil {
			return fmt.Errorf("cloudflare rewrite is disabled in %s", cfgPath)
		}
		fmt.Printf("%-16s %10s %6s\n", "IP", "score", "fails")
		for _, r := range rw.Probe(ctx) {
			fmt.Printf("%-16s %10s %3d/%d\n", r.Addr, r.Score.Round(time.Millisecond), r.Fails, r.N)
		}
		fmt.Println("best:", rw.Best())
		return nil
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

	c := cfg.Cache
	srv := server.New(server.Options{
		Upstream: pool,
		Cache: cache.New(cache.Options{
			Size: c.Size, MinTTL: c.MinTTL.D(), MaxTTL: c.MaxTTL.D(),
			NegMinTTL: c.NegMinTTL.D(), NegMaxTTL: c.NegMaxTTL.D(),
		}),
		Rewriter:         rw,
		Timeout:          cfg.Timeout.D(),
		CloakTTL:         cfg.CloakTTL,
		BlockUnqualified: cfg.BlockUnqualified,
		BlockUndelegated: cfg.BlockUndelegated,
		LogQueries:       cfg.LogQueries,
		Logger:           log,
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
	log.Info("swiftdns started", "version", version, "listen", cfg.Listen, "upstreams", len(ups), "cloudflare_rewrite", rw != nil)

	go pool.Warmup(ctx)

	kick := make(chan struct{}, 1)
	if rw != nil {
		go rw.Run(ctx, kick)
	}

	for {
		select {
		case <-ctx.Done():
			for _, s := range servers {
				_ = s.Shutdown()
			}
			log.Info("swiftdns stopped")
			return nil
		case err := <-errs:
			return err
		case sig := <-sigs:
			switch sig {
			case syscall.SIGHUP:
				reload()
			case syscall.SIGUSR1:
				select {
				case kick <- struct{}{}:
				default:
				}
			case syscall.SIGUSR2:
				st := srv.Stats()
				log.Info("stats", "queries", st.Queries, "cache_hits", st.CacheHits, "upstream", st.Upstream,
					"errors", st.Errors, "cf_rewritten", st.Rewritten, "local", st.Local)
				if rw != nil {
					log.Info("cloudflare", "best", rw.Best())
				}
				for _, u := range pool.Stats() {
					log.Info("upstream", "name", u.Name, "ewma", u.EWMA.Round(time.Millisecond), "queries", u.Queries, "errors", u.Errors)
				}
			}
		}
	}
}
