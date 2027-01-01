// Package server implements the swiftdns request pipeline:
// local rules → cache → DoH upstream pool → Cloudflare rewrite.
package server

import (
	"cmp"
	"context"
	"log/slog"
	"net"
	"net/netip"
	"runtime/debug"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/khanhicetea/swiftdns/internal/cache"
	"github.com/khanhicetea/swiftdns/internal/cfrewrite"
	"github.com/khanhicetea/swiftdns/internal/rules"
	"github.com/khanhicetea/swiftdns/internal/upstream"
	"github.com/miekg/dns"
)

// Source says where an answer came from (used for logs and stats).
type Source string

const (
	SrcCache       Source = "cache"
	SrcStale       Source = "stale" // expired cache entry (RFC 8767)
	SrcUpstream    Source = "upstream"
	SrcCloak       Source = "cloak"
	SrcCloakCNAME  Source = "cloak-cname"
	SrcForward     Source = "forward"
	SrcBlocked     Source = "blocked"
	SrcLocalhost   Source = "localhost"
	SrcError       Source = "error"
	SrcUndelegated Source = "undelegated"
)

// staleWait is how long a client waits for the upstreams before it gets an
// expired answer instead (the "client response timer" of RFC 8767 section 5).
const staleWait = 1800 * time.Millisecond

type Options struct {
	Upstream upstream.Resolver // required: DoH pool
	Cache    *cache.Cache      // optional
	// Expired entries answer address queries at once for ServeStale after they
	// expire (and are refreshed in the background), and any query for
	// ServeStaleOnError when the upstreams fail. Needs cache.Options.StaleFor.
	ServeStale, ServeStaleOnError time.Duration
	Rewriter                      *cfrewrite.Rewriter   // optional: single CDN best-IP rewrite (deprecated in favour of Rewriters)
	Rewriters                     []*cfrewrite.Rewriter // optional: CDN best-IP rewrites applied in order
	Timeout                       time.Duration         // per query; default 5s
	CloakTTL                      uint32
	BlockUnqualified              bool // NXDOMAIN for single-label A/AAAA queries
	BlockUndelegated              bool // NXDOMAIN for private-use TLDs and private reverse zones
	LogQueries                    bool
	Logger                        *slog.Logger
	// FlushOS flushes the OS resolver cache after a flush command; optional.
	FlushOS func() error
	// StatsText returns the lines `swiftdns stats` prints; optional.
	StatsText func() []string
	// NewPlain builds a classic-DNS resolver for forwarding rules.
	// Default: upstream.NewPlain(addr, addr, Timeout).
	NewPlain func(addr string) upstream.Resolver
}

type Server struct {
	o         Options
	rewriters []*cfrewrite.Rewriter
	log       *slog.Logger
	cloak     atomic.Pointer[rules.Cloaking]
	fwd       atomic.Pointer[rules.Forwarding]
	plains    sync.Map // addr -> upstream.Resolver
	flight    group
	refreshes sync.Map // flight key -> struct{}: background refreshes in progress

	queries, cacheHits, stale, upstreamQ, errs, rewritten, local atomic.Uint64
}

func New(o Options) *Server {
	o.Timeout = cmp.Or(o.Timeout, 5*time.Second)
	if o.NewPlain == nil {
		// Short per-address timeout so a dead first forward address still
		// leaves time to try the next one within the request budget.
		o.NewPlain = func(addr string) upstream.Resolver {
			return upstream.NewPlain(addr, addr, min(2*time.Second, o.Timeout/2))
		}
	}
	var rws []*cfrewrite.Rewriter
	if o.Rewriter != nil {
		rws = append(rws, o.Rewriter)
	}
	for _, rw := range o.Rewriters {
		if rw != nil {
			rws = append(rws, rw)
		}
	}
	return &Server{o: o, rewriters: rws, log: cmp.Or(o.Logger, slog.Default())}
}

func (s *Server) SetCloaking(c *rules.Cloaking)     { s.cloak.Store(c) }
func (s *Server) SetForwarding(f *rules.Forwarding) { s.fwd.Store(f) }

type Stats struct {
	Queries, CacheHits, Stale, Upstream, Errors, Rewritten, Local uint64
}

func (s *Server) Stats() Stats {
	return Stats{
		Queries: s.queries.Load(), CacheHits: s.cacheHits.Load(), Stale: s.stale.Load(), Upstream: s.upstreamQ.Load(),
		Errors: s.errs.Load(), Rewritten: s.rewritten.Load(), Local: s.local.Load(),
	}
}

func (s *Server) ServeDNS(w dns.ResponseWriter, req *dns.Msg) {
	start := time.Now()
	s.queries.Add(1)
	defer func() {
		// One bad query must never take down the machine's only resolver.
		if p := recover(); p != nil {
			s.errs.Add(1)
			s.log.Error("panic while serving query", "panic", p, "stack", string(debug.Stack()))
			m := new(dns.Msg)
			m.SetRcode(req, dns.RcodeServerFailure)
			_ = w.WriteMsg(m)
		}
	}()

	if req.Opcode != dns.OpcodeQuery || len(req.Question) != 1 {
		rcode := dns.RcodeFormatError
		if req.Opcode != dns.OpcodeQuery {
			rcode = dns.RcodeNotImplemented
		}
		m := new(dns.Msg)
		m.SetRcode(req, rcode)
		_ = w.WriteMsg(m)
		return
	}

	if domain, ok := flushDomain(req.Question[0]); ok {
		s.serveFlush(w, req, domain)
		return
	}
	if isStatsQuery(req.Question[0]) {
		s.serveStats(w, req)
		return
	}

	ctx, cancel := context.WithTimeout(context.Background(), s.o.Timeout)
	defer cancel()

	resp, src := s.Resolve(ctx, req)

	rewritten := false
	if len(s.rewriters) > 0 && src != SrcCloak && resp.Rcode == dns.RcodeSuccess {
		for _, rw := range s.rewriters {
			if rw.Rewrite(resp) {
				rewritten = true
			}
		}
		if rewritten {
			s.rewritten.Add(1)
		}
	}

	resp.Id = req.Id
	resp.Response = true
	resp.RecursionDesired = req.RecursionDesired
	resp.RecursionAvailable = true
	mirrorEDNS(req, resp)
	if _, isTCP := w.RemoteAddr().(*net.TCPAddr); !isTCP {
		size := dns.MinMsgSize
		if opt := req.IsEdns0(); opt != nil {
			// Cap at 4096: a larger datagram can exceed the OS limit (9216 on
			// macOS), the send fails and the client gets no answer at all.
			size = min(max(int(opt.UDPSize()), dns.MinMsgSize), dns.DefaultMsgSize)
		}
		resp.Truncate(size)
	}
	_ = w.WriteMsg(resp)

	if s.o.LogQueries {
		q := req.Question[0]
		s.log.Info("query", "name", q.Name, "type", dns.TypeToString[q.Qtype], "src", string(src),
			"rcode", dns.RcodeToString[resp.Rcode], "cf", rewritten,
			"ms", time.Since(start).Milliseconds(), "client", w.RemoteAddr().String())
	}
}

// Resolve answers req without the Cloudflare rewrite. The returned message is
// owned by the caller.
func (s *Server) Resolve(ctx context.Context, req *dns.Msg) (*dns.Msg, Source) {
	return s.resolve(ctx, req, 0)
}

func (s *Server) resolve(ctx context.Context, req *dns.Msg, depth int) (*dns.Msg, Source) {
	q := req.Question[0]
	name := strings.ToLower(dns.Fqdn(q.Name))

	if name == "localhost." || strings.HasSuffix(name, ".localhost.") {
		s.local.Add(1)
		return rules.Answer(req, rules.Target{IPs: []netip.Addr{netip.MustParseAddr("127.0.0.1"), netip.IPv6Loopback()}}, s.o.CloakTTL), SrcLocalhost
	}

	// User rules come before the built-in blocks (as in dnscrypt-proxy), so
	// "=myapp.test 127.0.0.1" or "lan 192.168.1.1" work.
	if c := s.cloak.Load(); c != nil {
		if t, ok := c.Match(name); ok {
			if t.Name == "" || len(t.IPs) > 0 {
				s.local.Add(1)
				return rules.Answer(req, t, s.o.CloakTTL), SrcCloak
			}
			if depth == 0 {
				return s.cloakCNAME(ctx, req, t.Name), SrcCloakCNAME
			}
		}
	}

	if f := s.fwd.Load(); f != nil {
		if addrs, ok := f.Match(name); ok {
			return s.forward(ctx, req, addrs), SrcForward
		}
	}

	if s.o.BlockUnqualified && (q.Qtype == dns.TypeA || q.Qtype == dns.TypeAAAA) && dns.CountLabel(name) == 1 {
		s.local.Add(1)
		return reply(req, dns.RcodeNameError), SrcBlocked
	}
	if s.o.BlockUndelegated && isUndelegated(name) {
		s.local.Add(1)
		return reply(req, dns.RcodeNameError), SrcUndelegated
	}

	var stale *dns.Msg // expired answer to fall back on
	if s.o.Cache != nil {
		m, expired, ok := s.o.Cache.Lookup(req)
		switch {
		case ok && expired < 0:
			s.cacheHits.Add(1)
			return m, SrcCache
		case ok && expired < s.o.ServeStale && isAddressAnswer(m):
			s.stale.Add(1)
			s.refresh(req, name)
			return m, SrcStale
		case ok && expired < s.o.ServeStaleOnError:
			stale = m
		}
	}

	var m *dns.Msg
	var err error
	if stale == nil {
		m, err = s.fetch(ctx, req, name)
	} else if m, err = s.fetchWithin(req, name, staleWait); err != nil {
		s.stale.Add(1)
		return stale, SrcStale
	}
	if err != nil {
		return reply(req, dns.RcodeServerFailure), SrcError
	}
	m.Question = []dns.Question{q}
	return m, SrcUpstream
}

// fetch asks the upstreams and caches the answer. Identical concurrent calls
// share one exchange. Failures are logged and counted here.
func (s *Server) fetch(ctx context.Context, req *dns.Msg, name string) (*dns.Msg, error) {
	m, err := s.flight.do(flightKey(req, name), func() (*dns.Msg, error) {
		s.upstreamQ.Add(1)
		up := req.Copy()
		up.RecursionDesired = true
		r, err := s.o.Upstream.Exchange(ctx, up)
		if err == nil && s.o.Cache != nil {
			s.o.Cache.Set(req, r)
		}
		return r, err
	})
	if err != nil {
		q := req.Question[0]
		s.errs.Add(1)
		s.log.Warn("upstream failed", "name", q.Name, "type", dns.TypeToString[q.Qtype], "err", err)
	}
	return m, err
}

// fetchWithin is fetch for a caller that stops waiting after d. The exchange
// itself goes on in the background, so a late answer still reaches the cache.
func (s *Server) fetchWithin(req *dns.Msg, name string, d time.Duration) (*dns.Msg, error) {
	type result struct {
		m   *dns.Msg
		err error
	}
	done := make(chan result, 1) // buffered: fetch never blocks when we left
	req = req.Copy()
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), s.o.Timeout)
		defer cancel()
		m, err := s.fetch(ctx, req, name)
		done <- result{m, err}
	}()
	select {
	case r := <-done:
		return r.m, r.err
	case <-time.After(d):
		return nil, context.DeadlineExceeded
	}
}

// refresh renews the cache entry for req in the background, unless a refresh
// of it is already running.
func (s *Server) refresh(req *dns.Msg, name string) {
	key := flightKey(req, name)
	if _, running := s.refreshes.LoadOrStore(key, struct{}{}); running {
		return
	}
	req = req.Copy()
	go func() {
		defer s.refreshes.Delete(key)
		ctx, cancel := context.WithTimeout(context.Background(), s.o.Timeout)
		defer cancel()
		_, _ = s.fetch(ctx, req, name)
	}()
}

// isAddressAnswer reports whether m is a positive answer to an address lookup.
// Only those are served stale without asking upstream first: an old NXDOMAIN
// would hide a new name, and TXT, MX etc. are mostly queried to see changes.
func isAddressAnswer(m *dns.Msg) bool {
	if m.Rcode != dns.RcodeSuccess || len(m.Answer) == 0 {
		return false
	}
	switch m.Question[0].Qtype {
	case dns.TypeA, dns.TypeAAAA, dns.TypeHTTPS:
		return true
	}
	return false
}

// cloakCNAME answers "name → target" cloaks: a synthetic CNAME plus the
// resolved records of the target.
func (s *Server) cloakCNAME(ctx context.Context, req *dns.Msg, target string) *dns.Msg {
	q := req.Question[0]
	sub := new(dns.Msg)
	sub.SetQuestion(dns.Fqdn(target), q.Qtype)
	if opt := req.IsEdns0(); opt != nil {
		sub.SetEdns0(opt.UDPSize(), opt.Do())
	}
	r, _ := s.resolve(ctx, sub, 1)

	m := reply(req, r.Rcode)
	m.Answer = append([]dns.RR{&dns.CNAME{
		Hdr:    dns.RR_Header{Name: q.Name, Rrtype: dns.TypeCNAME, Class: dns.ClassINET, Ttl: s.o.CloakTTL},
		Target: dns.Fqdn(target),
	}}, r.Answer...)
	m.Ns = r.Ns
	return m
}

func (s *Server) forward(ctx context.Context, req *dns.Msg, addrs []string) *dns.Msg {
	var lastErr error
	for _, a := range addrs {
		if strings.HasPrefix(a, "$") { // $BOOTSTRAP / $DHCP keywords are not supported
			continue
		}
		r, _ := s.plains.LoadOrStore(a, sync.OnceValue(func() upstream.Resolver { return s.o.NewPlain(a) }))
		m, err := r.(func() upstream.Resolver)().Exchange(ctx, req.Copy())
		if err == nil {
			m.Question = req.Question
			return m
		}
		lastErr = err
	}
	s.errs.Add(1)
	s.log.Warn("forward failed", "name", req.Question[0].Name, "addrs", addrs, "err", lastErr)
	return reply(req, dns.RcodeServerFailure)
}

// mirrorEDNS makes resp carry an OPT record exactly when req did (RFC 6891
// §7). Replies shared through singleflight, or built by an upstream for a
// query with different EDNS, may have the wrong one.
func mirrorEDNS(req, resp *dns.Msg) {
	reqOpt, respOpt := req.IsEdns0(), resp.IsEdns0()
	switch {
	case reqOpt == nil && respOpt != nil:
		resp.Extra = slices.DeleteFunc(resp.Extra, func(rr dns.RR) bool { return rr.Header().Rrtype == dns.TypeOPT })
		if resp.Rcode > 0xF { // extended RCODE cannot be sent without OPT
			resp.Rcode = dns.RcodeServerFailure
		}
	case reqOpt != nil && respOpt == nil:
		resp.SetEdns0(dns.DefaultMsgSize, reqOpt.Do())
	}
}

func reply(req *dns.Msg, rcode int) *dns.Msg {
	m := new(dns.Msg)
	m.SetRcode(req, rcode)
	m.RecursionAvailable = true
	if opt := req.IsEdns0(); opt != nil {
		m.SetEdns0(dns.DefaultMsgSize, opt.Do())
	}
	return m
}

func flightKey(req *dns.Msg, lname string) string {
	q := req.Question[0]
	do := false
	if opt := req.IsEdns0(); opt != nil {
		do = opt.Do()
	}
	return lname + "/" + strconv.Itoa(int(q.Qtype)) + "/" + strconv.Itoa(int(q.Qclass)) +
		"/" + strconv.FormatBool(do) + "/" + strconv.FormatBool(req.CheckingDisabled)
}

// Private-use names that must never leak to public resolvers (RFC 6761/6762/8375
// plus common de-facto TLDs and private reverse zones).
var undelegated = func() []string {
	l := []string{
		"local.", "lan.", "home.", "home.arpa.", "internal.", "intranet.", "private.",
		"corp.", "localdomain.", "invalid.", "test.",
		"10.in-addr.arpa.", "168.192.in-addr.arpa.", "127.in-addr.arpa.", "254.169.in-addr.arpa.",
		"8.e.f.ip6.arpa.", "9.e.f.ip6.arpa.", "a.e.f.ip6.arpa.", "b.e.f.ip6.arpa.",
		"c.f.ip6.arpa.", "d.f.ip6.arpa.",
	}
	for i := 16; i <= 31; i++ {
		l = append(l, strconv.Itoa(i)+".172.in-addr.arpa.")
	}
	return l
}()

func isUndelegated(name string) bool {
	for _, z := range undelegated {
		if name == z || strings.HasSuffix(name, "."+z) {
			return true
		}
	}
	return false
}
