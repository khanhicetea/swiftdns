package upstream

import (
	"bytes"
	"cmp"
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"mime"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"slices"
	"strings"
	"time"

	"github.com/miekg/dns"
)

const (
	dohMediaType = "application/dns-message"
	// maxDoHBody caps the response body. A DNS message is at most 65535 bytes.
	maxDoHBody = 64 << 10
	// ednsUDPSize is advertised when the query has no OPT record, so upstreams
	// do not truncate large answers (DNS Flag Day 2020 value).
	ednsUDPSize = 1232
	// dialStagger is how long a bootstrap dial gets before the next bootstrap
	// IP is tried in parallel (Happy Eyeballs style, RFC 8305 §5).
	dialStagger = 250 * time.Millisecond

	defaultDoHTimeout = 5 * time.Second
)

// DoHConfig describes one DNS-over-HTTPS upstream.
type DoHConfig struct {
	Name      string   // e.g. "quad9"
	URL       string   // e.g. "https://dns.quad9.net/dns-query"
	Bootstrap []string // IPs to dial for URL's host, so no DNS is needed to reach it
}

// DoH is an RFC 8484 DNS-over-HTTPS resolver. It keeps one HTTP/2 client per
// upstream and dials the URL's host only through the bootstrap IPs, so reaching
// the upstream never needs a DNS lookup. Safe for concurrent use.
type DoH struct {
	name      string
	url       string
	timeout   time.Duration
	bootstrap []netip.Addr
	client    *http.Client
	dialer    net.Dialer
}

var _ Resolver = (*DoH)(nil)

// NewDoH validates cfg and builds the HTTP client. timeout bounds each
// Exchange (0 means 5s); the caller's ctx deadline still applies when shorter.
func NewDoH(cfg DoHConfig, timeout time.Duration) (*DoH, error) {
	return newDoH(cfg, timeout, nil)
}

// newDoH is NewDoH with an optional root CA pool; tests use it to trust a
// local TLS server. nil means the system roots.
func newDoH(cfg DoHConfig, timeout time.Duration, rootCAs *x509.CertPool) (*DoH, error) {
	u, err := url.Parse(cfg.URL)
	if err != nil {
		return nil, fmt.Errorf("doh %q: bad URL: %w", cfg.Name, err)
	}
	if u.Scheme != "https" || u.Hostname() == "" {
		return nil, fmt.Errorf("doh %q: URL must be https://host/path, got %q", cfg.Name, cfg.URL)
	}
	host := u.Hostname()

	var boot []netip.Addr
	for _, s := range cfg.Bootstrap {
		ip, err := netip.ParseAddr(strings.TrimSpace(s))
		if err != nil {
			return nil, fmt.Errorf("doh %q: bad bootstrap IP %q: %w", cfg.Name, s, err)
		}
		boot = append(boot, ip.Unmap())
	}
	if len(boot) == 0 {
		// Without bootstrap IPs we would need DNS to find the host, and the
		// system resolver may well be us. Only an IP-literal host is allowed.
		ip, err := netip.ParseAddr(host)
		if err != nil {
			return nil, fmt.Errorf("doh %q: no bootstrap IPs for host %q", cfg.Name, host)
		}
		boot = []netip.Addr{ip.Unmap()}
	}

	d := &DoH{
		name:      cmp.Or(cfg.Name, host),
		url:       u.String(),
		timeout:   cmp.Or(timeout, defaultDoHTimeout),
		bootstrap: boot,
		dialer:    net.Dialer{Timeout: 5 * time.Second, KeepAlive: 30 * time.Second},
	}
	tr := &http.Transport{
		Proxy:       nil, // never route DNS through an HTTP proxy
		DialContext: d.dial,
		TLSClientConfig: &tls.Config{
			ServerName: host, // SNI and certificate check use the URL host, not the bootstrap IP
			RootCAs:    rootCAs,
			MinVersion: tls.VersionTLS12,
		},
		ForceAttemptHTTP2:     true,
		MaxIdleConns:          4,
		MaxIdleConnsPerHost:   4,
		IdleConnTimeout:       90 * time.Second,
		TLSHandshakeTimeout:   5 * time.Second,
		ExpectContinueTimeout: 0,
		HTTP2: &http.HTTP2Config{
			// Detect connections that died silently (e.g. after the Mac sleeps
			// or switches networks) instead of waiting for a request timeout.
			SendPingTimeout: 30 * time.Second,
			PingTimeout:     5 * time.Second,
		},
	}
	d.client = &http.Client{
		Transport: tr,
		// Never follow redirects: a DoH endpoint must answer directly.
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	return d, nil
}

// Name returns the configured upstream name.
func (d *DoH) Name() string { return d.name }

// Close releases idle connections.
func (d *DoH) Close() { d.client.CloseIdleConnections() }

// dial connects to the bootstrap IPs instead of resolving addr's host.
//
// The IPs are raced with a stagger: the first starts at once, and each next one
// starts when the previous attempt fails or after dialStagger, whichever comes
// first. The first connection wins and the rest are closed. Strictly in-order
// dialing would make an unreachable first IP (e.g. IPv6 on an IPv4-only
// network, where SYNs are often silently dropped) cost a full dial timeout on
// every new connection; a full parallel race would open needless connections
// to every IP. The stagger keeps the configured preference order while
// bounding the cost of a dead IP to ~250ms.
func (d *DoH) dial(ctx context.Context, network, addr string) (net.Conn, error) {
	_, port, err := net.SplitHostPort(addr)
	if err != nil {
		return nil, err
	}
	if len(d.bootstrap) == 1 {
		return d.dialer.DialContext(ctx, network, net.JoinHostPort(d.bootstrap[0].String(), port))
	}

	ctx, cancel := context.WithCancel(ctx)
	defer cancel()

	type result struct {
		conn net.Conn
		err  error
	}
	results := make(chan result, len(d.bootstrap)) // buffered: losers never block
	next, pending := 0, 0
	launch := func() {
		target := net.JoinHostPort(d.bootstrap[next].String(), port)
		next++
		pending++
		go func() {
			c, err := d.dialer.DialContext(ctx, network, target)
			results <- result{c, err}
		}()
	}

	launch()
	stagger := time.NewTimer(dialStagger)
	defer stagger.Stop()
	var errs []error
	for pending > 0 {
		select {
		case r := <-results:
			pending--
			if r.err == nil {
				// Close any attempt that still connects after we picked a winner.
				if pending > 0 {
					go func(n int) {
						for range n {
							if r := <-results; r.conn != nil {
								r.conn.Close()
							}
						}
					}(pending)
				}
				return r.conn, nil
			}
			errs = append(errs, r.err)
			if next < len(d.bootstrap) {
				launch()
				stagger.Reset(dialStagger)
			}
		case <-stagger.C:
			if next < len(d.bootstrap) {
				launch()
				stagger.Reset(dialStagger)
			}
		}
	}
	return nil, errors.Join(errs...)
}

// Exchange sends req over DoH (POST, RFC 8484 §4.1). req is not modified; the
// response carries req.Id. An EDNS0 OPT record (UDP size 1232, no padding) is
// added to the wire query when req has none, and stripped from the response
// again so the caller sees a reply that matches what its client asked.
func (d *DoH) Exchange(ctx context.Context, req *dns.Msg) (*dns.Msg, error) {
	if len(req.Question) == 0 {
		return nil, fmt.Errorf("doh %s: query has no question", d.name)
	}
	ctx, cancel := context.WithTimeout(ctx, d.timeout)
	defer cancel()

	q := req.Copy()
	q.Id = 0 // RFC 8484 §4.1: use ID 0 for cache friendliness
	addedOPT := q.IsEdns0() == nil
	if addedOPT {
		q.SetEdns0(ednsUDPSize, false)
	}
	wire, err := q.Pack()
	if err != nil {
		return nil, fmt.Errorf("doh %s: pack: %w", d.name, err)
	}

	hreq, err := http.NewRequestWithContext(ctx, http.MethodPost, d.url, bytes.NewReader(wire))
	if err != nil {
		return nil, fmt.Errorf("doh %s: %w", d.name, err)
	}
	hreq.Header.Set("Content-Type", dohMediaType)
	hreq.Header.Set("Accept", dohMediaType)

	hresp, err := d.client.Do(hreq)
	if err != nil {
		return nil, fmt.Errorf("doh %s: %w", d.name, err)
	}
	defer hresp.Body.Close()

	if hresp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("doh %s: HTTP status %s", d.name, hresp.Status)
	}
	if mt, _, err := mime.ParseMediaType(hresp.Header.Get("Content-Type")); err != nil || mt != dohMediaType {
		return nil, fmt.Errorf("doh %s: unexpected content type %q", d.name, hresp.Header.Get("Content-Type"))
	}
	body, err := io.ReadAll(io.LimitReader(hresp.Body, maxDoHBody+1))
	if err != nil {
		return nil, fmt.Errorf("doh %s: read body: %w", d.name, err)
	}
	if len(body) > maxDoHBody {
		return nil, fmt.Errorf("doh %s: response body exceeds %d bytes", d.name, maxDoHBody)
	}

	resp := new(dns.Msg)
	if err := resp.Unpack(body); err != nil {
		return nil, fmt.Errorf("doh %s: unpack: %w", d.name, err)
	}
	if !resp.Response {
		return nil, fmt.Errorf("doh %s: reply is not a response", d.name)
	}
	if !sameQuestion(q.Question, resp.Question) {
		return nil, fmt.Errorf("doh %s: question mismatch in reply", d.name)
	}
	resp.Id = req.Id
	if addedOPT {
		resp.Extra = slices.DeleteFunc(resp.Extra, func(rr dns.RR) bool {
			_, ok := rr.(*dns.OPT)
			return ok
		})
	}
	return resp, nil
}

// sameQuestion reports whether the reply echoes the query's question. An empty
// question section in the reply is tolerated (some servers omit it on errors).
func sameQuestion(q, r []dns.Question) bool {
	if len(r) == 0 {
		return true
	}
	return slices.EqualFunc(q, r, func(a, b dns.Question) bool {
		return a.Qtype == b.Qtype && a.Qclass == b.Qclass && strings.EqualFold(a.Name, b.Name)
	})
}
