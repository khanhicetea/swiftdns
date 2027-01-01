package main

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os/exec"
	"strings"
	"time"

	"github.com/khanhicetea/swiftdns/internal/config"
	"github.com/khanhicetea/swiftdns/internal/server"
	"github.com/miekg/dns"
)

// flush asks the running daemon to drop its cache, or only domain and its
// subdomains when domain is not empty.
func flush(cfgPath, domain string) error {
	req := server.FlushQuery(domain)
	if _, ok := dns.IsDomainName(req.Question[0].Name); !ok {
		return fmt.Errorf("%q is not a valid domain name", domain)
	}
	resp, addr, err := control(cfgPath, req)
	if err != nil {
		return err
	}
	res, ok := server.ParseFlushReply(resp)
	if !ok {
		return fmt.Errorf("the server on %s refused the flush (%s); if it is an older swiftdns, upgrade and restart it",
			addr, dns.RcodeToString[resp.Rcode])
	}

	what := "all"
	if domain != "" {
		what = strings.Trim(domain, ".")
	}
	fmt.Printf("swiftdns cache: flushed %s (%d entries)\n", what, res.Entries)
	if res.OSError != "" {
		// The daemon may lack the rights this user has.
		if err := flushOSCache(); err != nil {
			fmt.Printf("system DNS cache: not flushed (%s)\n", res.OSError)
			return nil
		}
	}
	fmt.Println("system DNS cache: flushed")
	return nil
}

// control sends a control query to the running daemon and returns its reply and
// the address it was sent to.
func control(cfgPath string, req *dns.Msg) (resp *dns.Msg, addr string, err error) {
	cfg, err := config.Load(cfgPath)
	if err != nil {
		return nil, "", err
	}
	// Every listen address is the same daemon, so the first one is enough.
	addr = dialAddr(cfg.Listen[0])
	c := &dns.Client{Net: "tcp", Timeout: 10 * time.Second}
	if resp, _, err = c.Exchange(req, addr); err != nil {
		return nil, addr, fmt.Errorf("cannot reach swiftdns on %s, is it running? %w", addr, err)
	}
	return resp, addr, nil
}

// dialAddr turns a listen address into one to connect to (0.0.0.0 → 127.0.0.1).
func dialAddr(listen string) string {
	host, port, err := net.SplitHostPort(listen)
	if err != nil {
		return listen
	}
	if ip, err := netip.ParseAddr(host); host == "" || err == nil && ip == netip.IPv4Unspecified() {
		host = "127.0.0.1"
	} else if err == nil && ip == netip.IPv6Unspecified() {
		host = "::1"
	}
	return net.JoinHostPort(host, port)
}

// runQuiet runs a short command and folds its output into the error.
func runQuiet(name string, args ...string) error {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	out, err := exec.CommandContext(ctx, name, args...).CombinedOutput()
	if err == nil {
		return nil
	}
	if msg := strings.TrimSpace(string(out)); msg != "" {
		return errors.New(msg)
	}
	return fmt.Errorf("%s: %w", name, err)
}
