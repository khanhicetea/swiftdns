package server

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/khanhicetea/swiftdns/internal/cache"
	"github.com/khanhicetea/swiftdns/internal/cfrewrite"
	"github.com/khanhicetea/swiftdns/internal/rules"
	"github.com/miekg/dns"
)

var (
	quiet       = slog.New(slog.DiscardHandler)
	initialBest = netip.MustParseAddr("104.18.32.47")
	fasterBest  = netip.MustParseAddr("104.18.33.33")
)

// ------------------------------------------------------------ fake upstream --

// fakeUpstream is an in-memory upstream.Resolver serving a tiny fixed zone.
type fakeUpstream struct {
	calls atomic.Int64
	gate  atomic.Pointer[chan struct{}] // when set, Exchange blocks until it is closed
	mu    sync.Mutex
	seen  []string // lower-cased qnames, in call order
}

func (f *fakeUpstream) Name() string { return "fake" }

func (f *fakeUpstream) Exchange(ctx context.Context, req *dns.Msg) (*dns.Msg, error) {
	f.calls.Add(1)
	f.mu.Lock()
	f.seen = append(f.seen, strings.ToLower(req.Question[0].Name))
	f.mu.Unlock()
	if g := f.gate.Load(); g != nil {
		select {
		case <-*g:
		case <-ctx.Done():
			return nil, context.Cause(ctx)
		}
	}
	return answer(req)
}

// hold makes Exchange block until the returned channel is closed.
func (f *fakeUpstream) hold() chan struct{} {
	g := make(chan struct{})
	f.gate.Store(&g)
	return g
}

func (f *fakeUpstream) saw(name string) bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	return slices.Contains(f.seen, name)
}

func mustRR(s string) dns.RR {
	rr, err := dns.NewRR(s)
	if err != nil {
		panic(fmt.Sprintf("NewRR(%q): %v", s, err))
	}
	return rr
}

// answer is the fake zone. Owner names keep the query's case, like real servers.
func answer(req *dns.Msg) (*dns.Msg, error) {
	q := req.Question[0]
	m := new(dns.Msg)
	m.SetReply(req)
	m.RecursionAvailable = true
	add := func(rdata string) { m.Answer = append(m.Answer, mustRR(q.Name+" "+rdata)) }
	name := strings.ToLower(q.Name)
	switch {
	case name == "fail.example.":
		return nil, errors.New("upstream exploded")
	case name == "cf.example.":
		switch q.Qtype {
		case dns.TypeA:
			add("3600 IN A 104.16.1.1")
			add("3600 IN A 104.16.1.2")
		case dns.TypeAAAA:
			add("3600 IN AAAA 2606:4700::1")
			add("3600 IN AAAA 2606:4700::2")
		case dns.TypeHTTPS:
			add(`3600 IN HTTPS 1 . alpn="h2,h3" ipv4hint="104.16.1.1,104.16.1.2" ipv6hint="2606:4700::1"`)
		}
	case name == "plain.example.":
		switch q.Qtype {
		case dns.TypeA:
			add("3600 IN A 203.0.113.10")
		case dns.TypeAAAA:
			add("3600 IN AAAA 2001:db8::10")
		}
	case name == "big.example.", name == "huge.example.":
		n := 30 // about 3.5 KB
		if name == "huge.example." {
			n = 100 // about 12 KB: more than macOS's 9216-byte UDP datagram limit
		}
		for i := range n {
			add(fmt.Sprintf(`300 IN TXT "%02d-%s"`, i, strings.Repeat("x", 90)))
		}
	case strings.HasPrefix(name, "host") && strings.HasSuffix(name, ".example."):
		add("300 IN A 198.51.100.7")
	default:
		m.Rcode = dns.RcodeNameError
		m.Ns = []dns.RR{mustRR("example. 300 IN SOA ns.example. host.example. 1 7200 3600 1209600 300")}
	}
	if opt := req.IsEdns0(); opt != nil {
		m.SetEdns0(1232, opt.Do())
	}
	return m, nil
}

// --------------------------------------------------------------- fake probe --

// fakeDial makes every address answer in 100ms, except fast (1ms) when set.
type fakeDial struct{ fast atomic.Pointer[netip.Addr] }

func (d *fakeDial) dial(_ context.Context, addr netip.Addr, _ string) (time.Duration, error) {
	if f := d.fast.Load(); f != nil && *f == addr {
		return time.Millisecond, nil
	}
	return 100 * time.Millisecond, nil
}

// ----------------------------------------------------------- DNS test server --

// startDNS serves h on fresh UDP and TCP ports of 127.0.0.1.
func startDNS(t *testing.T, h dns.Handler) (udpAddr, tcpAddr string) {
	t.Helper()
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	for _, s := range []*dns.Server{
		{PacketConn: pc, Handler: h, UDPSize: dns.DefaultMsgSize},
		{Listener: ln, Handler: h},
	} {
		started := make(chan struct{})
		s.NotifyStartedFunc = func() { close(started) }
		go func() { _ = s.ActivateAndServe() }()
		<-started
		t.Cleanup(func() { _ = s.Shutdown() })
	}
	return pc.LocalAddr().String(), ln.Addr().String()
}

// forwardTarget is a plain DNS server used as a forwarding-rule target.
type forwardTarget struct {
	calls atomic.Int64
	udp   string
}

func startForwardTarget(t *testing.T) *forwardTarget {
	ft := &forwardTarget{}
	ft.udp, _ = startDNS(t, dns.HandlerFunc(func(w dns.ResponseWriter, r *dns.Msg) {
		ft.calls.Add(1)
		m := new(dns.Msg)
		m.SetReply(r)
		if r.Question[0].Qtype == dns.TypeA {
			m.Answer = append(m.Answer, mustRR(r.Question[0].Name+" 60 IN A 10.1.2.3"))
		}
		_ = w.WriteMsg(m)
	}))
	return ft
}

// closedUDPPort returns a 127.0.0.1 UDP address nobody listens on.
func closedUDPPort(t *testing.T) string {
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := pc.LocalAddr().String()
	pc.Close()
	return addr
}

// ------------------------------------------------------------------ harness --

type harness struct {
	srv      *Server
	up       *fakeUpstream
	cache    *cache.Cache
	rw       *cfrewrite.Rewriter
	dial     *fakeDial
	fwd      *forwardTarget
	udp, tcp string
}

type setup struct {
	noCache bool
	cloak   string // cloaking rules; "%FWD%" in fwd is replaced by the forward target
	fwd     string
	mod     func(*Options)
}

func newHarness(t *testing.T, s setup) *harness {
	t.Helper()
	h := &harness{up: &fakeUpstream{}, dial: &fakeDial{}, fwd: startForwardTarget(t)}
	if !s.noCache {
		h.cache = cache.New(cache.Options{Size: 1024, MinTTL: time.Minute, MaxTTL: 24 * time.Hour,
			NegMinTTL: time.Minute, NegMaxTTL: 10 * time.Minute})
	}
	h.rw = cfrewrite.New(cfrewrite.Options{
		Initial:    initialBest,
		ProbeHosts: []string{"probe.example"},
		Interval:   0,
		TTLCap:     300,
		StripV6:    true,
		Logger:     quiet,
		Dial:       h.dial.dial,
		Candidates: func(netip.Addr) []netip.Addr { return []netip.Addr{initialBest, fasterBest} },
	})
	o := Options{
		Upstream:         h.up,
		Cache:            h.cache,
		Rewriter:         h.rw,
		Timeout:          2 * time.Second,
		CloakTTL:         600,
		BlockUnqualified: true,
		BlockUndelegated: true,
		Logger:           quiet,
	}
	if s.mod != nil {
		s.mod(&o)
	}
	h.srv = New(o)
	if s.cloak != "" {
		c, err := rules.ParseCloaking(strings.NewReader(s.cloak))
		if err != nil {
			t.Fatal(err)
		}
		h.srv.SetCloaking(c)
	}
	if s.fwd != "" {
		f, err := rules.ParseForwarding(strings.NewReader(strings.ReplaceAll(s.fwd, "%FWD%", h.fwd.udp)))
		if err != nil {
			t.Fatal(err)
		}
		h.srv.SetForwarding(f)
	}
	h.udp, h.tcp = startDNS(t, h.srv)
	return h
}

// switchBest runs a fake probe that makes fasterBest win.
func (h *harness) switchBest(t *testing.T) {
	t.Helper()
	h.dial.fast.Store(new(fasterBest))
	h.rw.Probe(t.Context())
	if got := h.rw.Best(); got != fasterBest {
		t.Fatalf("Best after probe = %v, want %v", got, fasterBest)
	}
}

func query(name string, qtype uint16, edns uint16) *dns.Msg {
	m := new(dns.Msg)
	m.SetQuestion(name, qtype)
	if edns > 0 {
		m.SetEdns0(edns, false)
	}
	return m
}

// ask sends m over netw ("udp" or "tcp") and fails the test on transport errors.
func (h *harness) ask(t *testing.T, netw string, m *dns.Msg) *dns.Msg {
	t.Helper()
	r, err := h.exchange(netw, m)
	if err != nil {
		t.Fatalf("%s %s %s: %v", netw, m.Question[0].Name, dns.TypeToString[m.Question[0].Qtype], err)
	}
	return r
}

func (h *harness) exchange(netw string, m *dns.Msg) (*dns.Msg, error) {
	c := &dns.Client{Net: netw, Timeout: 5 * time.Second, UDPSize: dns.MaxMsgSize}
	addr := h.udp
	if netw == "tcp" {
		addr = h.tcp
	}
	r, _, err := c.Exchange(m, addr)
	return r, err
}

// rawUDP sends m and returns the reply plus its exact size on the wire.
func rawUDP(t *testing.T, addr string, m *dns.Msg) (*dns.Msg, int) {
	t.Helper()
	wire, err := m.Pack()
	if err != nil {
		t.Fatal(err)
	}
	conn, err := net.Dial("udp", addr)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
	if _, err := conn.Write(wire); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 65535)
	n, err := conn.Read(buf)
	if err != nil {
		t.Fatal(err)
	}
	r := new(dns.Msg)
	if err := r.Unpack(buf[:n]); err != nil {
		t.Fatalf("unpack %d-byte reply: %v", n, err)
	}
	return r, n
}

func aIPs(m *dns.Msg) []string {
	var out []string
	for _, rr := range m.Answer {
		switch v := rr.(type) {
		case *dns.A:
			out = append(out, v.A.String())
		case *dns.AAAA:
			out = append(out, v.AAAA.String())
		}
	}
	return out
}

func wantRcode(t *testing.T, m *dns.Msg, rcode int) {
	t.Helper()
	if m.Rcode != rcode {
		t.Fatalf("%s rcode = %s, want %s\n%v", m.Question[0].Name, dns.RcodeToString[m.Rcode], dns.RcodeToString[rcode], m)
	}
}

func wantIPs(t *testing.T, m *dns.Msg, want ...string) {
	t.Helper()
	if got := aIPs(m); !slices.Equal(got, want) {
		t.Fatalf("%s answers = %v, want %v\n%v", m.Question[0].Name, got, want, m)
	}
}

// -------------------------------------------------------------------- tests --

func TestCacheHitStillRewritten(t *testing.T) {
	h := newHarness(t, setup{})
	for i, netw := range []string{"udp", "tcp", "udp"} {
		r := h.ask(t, netw, query("cf.example.", dns.TypeA, 1232))
		wantRcode(t, r, dns.RcodeSuccess)
		wantIPs(t, r, initialBest.String())
		if ttl := r.Answer[0].Header().Ttl; ttl > 300 {
			t.Errorf("query %d: TTL %d exceeds the 300s rewrite cap", i, ttl)
		}
	}
	if n := h.up.calls.Load(); n != 1 {
		t.Errorf("upstream calls = %d, want 1", n)
	}
	st := h.srv.Stats()
	if st.CacheHits != 2 || st.Rewritten != 3 {
		t.Errorf("stats = %+v, want 2 cache hits and 3 rewrites", st)
	}
}

func TestCachedCopyStaysUnrewritten(t *testing.T) {
	h := newHarness(t, setup{})
	wantIPs(t, h.ask(t, "udp", query("cf.example.", dns.TypeA, 0)), initialBest.String())

	// The cache must hold the original upstream addresses.
	cached, ok := h.cache.Get(query("cf.example.", dns.TypeA, 0))
	if !ok {
		t.Fatal("answer was not cached")
	}
	wantIPs(t, cached, "104.16.1.1", "104.16.1.2")

	h.switchBest(t)
	wantIPs(t, h.ask(t, "udp", query("cf.example.", dns.TypeA, 0)), fasterBest.String())
	if n := h.up.calls.Load(); n != 1 {
		t.Errorf("upstream calls = %d, want 1 (second answer must come from cache)", n)
	}
}

func TestCloudflareAAAAAndHTTPS(t *testing.T) {
	h := newHarness(t, setup{})
	r := h.ask(t, "udp", query("cf.example.", dns.TypeAAAA, 1232))
	wantRcode(t, r, dns.RcodeSuccess)
	wantIPs(t, r) // stripped

	r = h.ask(t, "udp", query("cf.example.", dns.TypeHTTPS, 1232))
	if len(r.Answer) != 1 {
		t.Fatalf("HTTPS answer = %v", r.Answer)
	}
	https := r.Answer[0].(*dns.HTTPS)
	var v4 []string
	for _, kv := range https.Value {
		switch v := kv.(type) {
		case *dns.SVCBIPv4Hint:
			for _, ip := range v.Hint {
				v4 = append(v4, ip.String())
			}
		case *dns.SVCBIPv6Hint:
			t.Errorf("ipv6hint not stripped: %v", v)
		}
	}
	if !slices.Equal(v4, []string{initialBest.String()}) {
		t.Errorf("ipv4hint = %v, want [%v]", v4, initialBest)
	}

	// A non-Cloudflare name is untouched.
	wantIPs(t, h.ask(t, "udp", query("plain.example.", dns.TypeAAAA, 0)), "2001:db8::10")
	wantIPs(t, h.ask(t, "udp", query("plain.example.", dns.TypeA, 0)), "203.0.113.10")
}

func TestCloakIPNotRewritten(t *testing.T) {
	h := newHarness(t, setup{cloak: "=cloak-cf.example 104.16.5.5\n=cloak-cf.example 2606:4700::5\n"})
	r := h.ask(t, "udp", query("cloak-cf.example.", dns.TypeA, 0))
	wantRcode(t, r, dns.RcodeSuccess)
	wantIPs(t, r, "104.16.5.5")
	if ttl := r.Answer[0].Header().Ttl; ttl != 600 {
		t.Errorf("cloak TTL = %d, want 600", ttl)
	}
	wantIPs(t, h.ask(t, "udp", query("cloak-cf.example.", dns.TypeAAAA, 0)), "2606:4700::5")
	if n := h.up.calls.Load(); n != 0 {
		t.Errorf("upstream calls = %d, want 0", n)
	}
}

func TestCloakCNAME(t *testing.T) {
	h := newHarness(t, setup{cloak: "alias-cf.example cf.example\n=alias-plain.example plain.example\n=alias-loop.example alias-loop2.example\n=alias-loop2.example alias-loop.example\n"})

	r := h.ask(t, "udp", query("www.Alias-CF.example.", dns.TypeA, 1232))
	wantRcode(t, r, dns.RcodeSuccess)
	cn, ok := r.Answer[0].(*dns.CNAME)
	if !ok || cn.Hdr.Name != "www.Alias-CF.example." || cn.Target != "cf.example." {
		t.Fatalf("first answer = %v, want CNAME www.Alias-CF.example. -> cf.example.", r.Answer[0])
	}
	wantIPs(t, r, initialBest.String()) // target is on Cloudflare: rewritten

	r = h.ask(t, "udp", query("alias-plain.example.", dns.TypeA, 0))
	wantIPs(t, r, "203.0.113.10")
	if r.Answer[0].Header().Rrtype != dns.TypeCNAME {
		t.Fatalf("want CNAME first, got %v", r.Answer)
	}

	// A cloak loop must terminate (the target is resolved upstream at depth 1).
	r = h.ask(t, "udp", query("alias-loop.example.", dns.TypeA, 0))
	wantRcode(t, r, dns.RcodeNameError)
	if !h.up.saw("alias-loop2.example.") {
		t.Errorf("loop target not resolved upstream")
	}
}

func TestForwardingSkipsCacheAndPool(t *testing.T) {
	h := newHarness(t, setup{fwd: "fwd.example %FWD%\n"})
	for range 3 {
		r := h.ask(t, "udp", query("a.fwd.example.", dns.TypeA, 0))
		wantRcode(t, r, dns.RcodeSuccess)
		wantIPs(t, r, "10.1.2.3")
	}
	if n := h.fwd.calls.Load(); n != 3 {
		t.Errorf("forward target calls = %d, want 3 (forwarded answers must not be cached)", n)
	}
	if n := h.up.calls.Load(); n != 0 {
		t.Errorf("DoH pool calls = %d, want 0", n)
	}
	if n := h.cache.Len(); n != 0 {
		t.Errorf("cache has %d entries, want 0", n)
	}
}

func TestForwardingFailover(t *testing.T) {
	dead := closedUDPPort(t)
	h := newHarness(t, setup{fwd: "fwd.example " + dead + ",%FWD%\nallbad.example " + dead + "\n"})
	r := h.ask(t, "udp", query("fwd.example.", dns.TypeA, 0))
	wantIPs(t, r, "10.1.2.3")

	r = h.ask(t, "udp", query("allbad.example.", dns.TypeA, 0))
	wantRcode(t, r, dns.RcodeServerFailure)
}

func TestLocalAnswers(t *testing.T) {
	h := newHarness(t, setup{})
	cases := []struct {
		name  string
		qtype uint16
		rcode int
		ips   []string
	}{
		{"localhost.", dns.TypeA, dns.RcodeSuccess, []string{"127.0.0.1"}},
		{"LocalHost.", dns.TypeAAAA, dns.RcodeSuccess, []string{"::1"}},
		{"foo.localhost.", dns.TypeA, dns.RcodeSuccess, []string{"127.0.0.1"}},
		{"localhost.", dns.TypeMX, dns.RcodeSuccess, nil},
		{"myhost.", dns.TypeA, dns.RcodeNameError, nil},
		{"MYHOST.", dns.TypeAAAA, dns.RcodeNameError, nil},
		{"printer.local.", dns.TypeA, dns.RcodeNameError, nil},
		{"nas.home.arpa.", dns.TypeA, dns.RcodeNameError, nil},
		{"router.lan.", dns.TypeA, dns.RcodeNameError, nil},
		{"x.corp.", dns.TypeA, dns.RcodeNameError, nil},
		{"4.3.2.10.in-addr.arpa.", dns.TypePTR, dns.RcodeNameError, nil},
		{"1.1.168.192.in-addr.arpa.", dns.TypePTR, dns.RcodeNameError, nil},
		{"1.0.0.127.in-addr.arpa.", dns.TypePTR, dns.RcodeNameError, nil},
		{"1.0.254.169.in-addr.arpa.", dns.TypePTR, dns.RcodeNameError, nil},
		{"1.0.16.172.in-addr.arpa.", dns.TypePTR, dns.RcodeNameError, nil},
		{"1.0.24.172.in-addr.arpa.", dns.TypePTR, dns.RcodeNameError, nil},
		{"1.0.31.172.in-addr.arpa.", dns.TypePTR, dns.RcodeNameError, nil},
		{"16.172.in-addr.arpa.", dns.TypeSOA, dns.RcodeNameError, nil},
		{"1.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.d.f.ip6.arpa.", dns.TypePTR, dns.RcodeNameError, nil},
		{"1.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.8.e.f.ip6.arpa.", dns.TypePTR, dns.RcodeNameError, nil},
	}
	for _, c := range cases {
		r := h.ask(t, "udp", query(c.name, c.qtype, 0))
		wantRcode(t, r, c.rcode)
		wantIPs(t, r, c.ips...)
		if r.Question[0].Name != c.name {
			t.Errorf("question name %q, want %q", r.Question[0].Name, c.name)
		}
	}
	if n := h.up.calls.Load(); n != 0 {
		t.Errorf("upstream calls = %d, want 0 (local names leaked: %v)", n, h.up.seen)
	}

	// Neighbours of the blocked zones and non-address types go upstream.
	for _, q := range []struct {
		name  string
		qtype uint16
	}{
		{"1.0.15.172.in-addr.arpa.", dns.TypePTR},
		{"1.0.32.172.in-addr.arpa.", dns.TypePTR},
		{"1.0.0.1.in-addr.arpa.", dns.TypePTR},
		{"myhost.", dns.TypeMX},
		{"notlocal.", dns.TypeNS},
		{"local.example.", dns.TypeA},
	} {
		h.ask(t, "udp", query(q.name, q.qtype, 0))
		if !h.up.saw(q.name) {
			t.Errorf("%s %s was not sent upstream", q.name, dns.TypeToString[q.qtype])
		}
	}
}

func TestBlockingDisabled(t *testing.T) {
	h := newHarness(t, setup{mod: func(o *Options) { o.BlockUnqualified, o.BlockUndelegated = false, false }})
	for _, name := range []string{"myhost.", "printer.local.", "1.0.16.172.in-addr.arpa."} {
		h.ask(t, "udp", query(name, dns.TypeA, 0))
		if !h.up.saw(name) {
			t.Errorf("%s was blocked with blocking disabled", name)
		}
	}
}

// User rules must win over the built-in blocks, as in dnscrypt-proxy: the
// shipped cloaking-rules.txt even suggests "=myapp.test 127.0.0.1".
func TestRulesBeatBuiltinBlocks(t *testing.T) {
	h := newHarness(t, setup{
		cloak: "=myapp.test 127.0.0.1\n=nas 192.168.1.20\n",
		fwd:   "lan %FWD%\n168.192.in-addr.arpa %FWD%\n",
	})
	wantIPs(t, h.ask(t, "udp", query("myapp.test.", dns.TypeA, 0)), "127.0.0.1")
	wantIPs(t, h.ask(t, "udp", query("nas.", dns.TypeA, 0)), "192.168.1.20")
	wantIPs(t, h.ask(t, "udp", query("router.lan.", dns.TypeA, 0)), "10.1.2.3")
	wantRcode(t, h.ask(t, "udp", query("1.1.168.192.in-addr.arpa.", dns.TypePTR, 0)), dns.RcodeSuccess)
	if n := h.fwd.calls.Load(); n != 2 {
		t.Errorf("forward target calls = %d, want 2", n)
	}
	// Names without a rule are still blocked.
	wantRcode(t, h.ask(t, "udp", query("other.test.", dns.TypeA, 0)), dns.RcodeNameError)
	wantRcode(t, h.ask(t, "udp", query("other.", dns.TypeA, 0)), dns.RcodeNameError)
	if n := h.up.calls.Load(); n != 0 {
		t.Errorf("upstream calls = %d, want 0", n)
	}
}

func TestUpstreamErrorIsServfail(t *testing.T) {
	h := newHarness(t, setup{})
	for range 2 {
		r := h.ask(t, "udp", query("fail.example.", dns.TypeA, 0))
		wantRcode(t, r, dns.RcodeServerFailure)
	}
	if n := h.up.calls.Load(); n != 2 {
		t.Errorf("upstream calls = %d, want 2 (SERVFAIL must not be cached)", n)
	}
	if st := h.srv.Stats(); st.Errors != 2 {
		t.Errorf("errors = %d, want 2", st.Errors)
	}
}

func TestUpstreamTimeout(t *testing.T) {
	h := newHarness(t, setup{mod: func(o *Options) { o.Timeout = 200 * time.Millisecond }})
	h.up.hold() // never released: upstream hangs
	start := time.Now()
	r := h.ask(t, "udp", query("plain.example.", dns.TypeA, 0))
	wantRcode(t, r, dns.RcodeServerFailure)
	if d := time.Since(start); d > 2*time.Second {
		t.Errorf("hung upstream took %v to SERVFAIL, want about the 200ms timeout", d)
	}
}

func TestSingleflight(t *testing.T) {
	for _, withCache := range []bool{false, true} {
		t.Run(fmt.Sprintf("cache=%v", withCache), func(t *testing.T) {
			h := newHarness(t, setup{noCache: !withCache})
			gate := h.up.hold()
			const n = 25
			var wg sync.WaitGroup
			results := make([]*dns.Msg, n)
			errs := make([]error, n)
			for i := range n {
				wg.Go(func() {
					netw := []string{"udp", "tcp"}[i%2]
					// Mixed case: the flight key is case-insensitive.
					name := "cf.example."
					if i%3 == 0 {
						name = "CF.Example."
					}
					results[i], errs[i] = h.exchange(netw, query(name, dns.TypeA, 1232))
				})
			}
			time.Sleep(300 * time.Millisecond) // let every query join the flight
			close(gate)
			wg.Wait()
			for i := range n {
				if errs[i] != nil {
					t.Fatalf("query %d: %v", i, errs[i])
				}
				wantIPs(t, results[i], initialBest.String())
			}
			if c := h.up.calls.Load(); c != 1 {
				t.Errorf("upstream calls = %d, want 1", c)
			}
		})
	}
}

func TestUDPTruncation(t *testing.T) {
	h := newHarness(t, setup{})

	r, size := rawUDP(t, h.udp, query("big.example.", dns.TypeTXT, 0))
	if !r.Truncated || size > dns.MinMsgSize {
		t.Errorf("no EDNS: TC=%v size=%d, want TC and <= 512", r.Truncated, size)
	}
	if r.IsEdns0() != nil {
		t.Errorf("no EDNS in query but OPT in reply")
	}

	r, size = rawUDP(t, h.udp, query("big.example.", dns.TypeTXT, 1232))
	if !r.Truncated || size > 1232 {
		t.Errorf("EDNS 1232: TC=%v size=%d, want TC and <= 1232", r.Truncated, size)
	}
	if r.IsEdns0() == nil {
		t.Errorf("EDNS query but no OPT in reply")
	}

	r, size = rawUDP(t, h.udp, query("big.example.", dns.TypeTXT, 4096))
	if r.Truncated || len(r.Answer) != 30 || size > 4096 {
		t.Errorf("EDNS 4096: TC=%v answers=%d size=%d, want the full answer", r.Truncated, len(r.Answer), size)
	}

	// EDNS sizes below 512 are treated as 512.
	r, size = rawUDP(t, h.udp, query("big.example.", dns.TypeTXT, 100))
	if !r.Truncated || size > dns.MinMsgSize {
		t.Errorf("EDNS 100: TC=%v size=%d", r.Truncated, size)
	}

	// A huge advertised buffer is capped, so the reply still fits a datagram.
	// A huge advertised buffer is capped, so the reply still fits a datagram
	// (uncapped, a 12 KB reply fails with EMSGSIZE and the client times out).
	r, size = rawUDP(t, h.udp, query("huge.example.", dns.TypeTXT, 65000))
	if !r.Truncated || size > dns.DefaultMsgSize {
		t.Errorf("EDNS 65000: TC=%v size=%d, want TC and <= %d", r.Truncated, size, dns.DefaultMsgSize)
	}

	for _, edns := range []uint16{0, 1232} {
		r := h.ask(t, "tcp", query("big.example.", dns.TypeTXT, edns))
		if r.Truncated || len(r.Answer) != 30 {
			t.Errorf("TCP edns=%d: TC=%v answers=%d, want full answer", edns, r.Truncated, len(r.Answer))
		}
	}
	if n := h.up.calls.Load(); n != 2 {
		t.Errorf("upstream calls = %d, want 2 (big and huge, each once)", n)
	}
}

func TestIDAndQuestionCasePreserved(t *testing.T) {
	h := newHarness(t, setup{cloak: "=cloaked.example 192.0.2.1\n"})
	names := []string{"Cf.ExAmPle.", "cF.eXaMpLe.", "PLAIN.example.", "CLOAKED.Example.", "LocalHost.", "nope.EXAMPLE.", "Fail.Example."}
	for i, name := range names {
		for _, netw := range []string{"udp", "tcp"} {
			m := query(name, dns.TypeA, 0)
			m.Id = uint16(0xBE00 + i)
			r := h.ask(t, netw, m) // the client itself rejects a mismatched Id
			if r.Id != m.Id {
				t.Errorf("Id = %#x, want %#x", r.Id, m.Id)
			}
			if len(r.Question) != 1 || r.Question[0].Name != name {
				t.Errorf("%s: question = %v, want %q", netw, r.Question, name)
			}
			if !r.Response || !r.RecursionAvailable || !r.RecursionDesired {
				t.Errorf("%s %s: flags QR=%v RA=%v RD=%v", netw, name, r.Response, r.RecursionAvailable, r.RecursionDesired)
			}
		}
	}
}

func TestOpcodeAndFormat(t *testing.T) {
	h := newHarness(t, setup{})

	// Through the real server (miekg filters some of these itself).
	for _, op := range []int{dns.OpcodeNotify, dns.OpcodeUpdate, dns.OpcodeStatus, dns.OpcodeIQuery} {
		m := query("cf.example.", dns.TypeSOA, 0)
		m.Opcode = op
		r := h.ask(t, "udp", m)
		if r.Rcode != dns.RcodeNotImplemented {
			t.Errorf("opcode %s: rcode %s, want NOTIMP", dns.OpcodeToString[op], dns.RcodeToString[r.Rcode])
		}
	}
	m := new(dns.Msg)
	m.Id = 77
	r, _ := rawUDP(t, h.udp, m)
	if r.Rcode != dns.RcodeFormatError {
		t.Errorf("no question: rcode %s, want FORMERR", dns.RcodeToString[r.Rcode])
	}

	// ServeDNS directly, bypassing miekg's accept filter.
	w := &recorder{}
	h.srv.ServeDNS(w, &dns.Msg{MsgHdr: dns.MsgHdr{Id: 9}})
	if w.msg == nil || w.msg.Rcode != dns.RcodeFormatError || w.msg.Id != 9 {
		t.Errorf("no question via ServeDNS: %v", w.msg)
	}
	two := query("a.example.", dns.TypeA, 0)
	two.Question = append(two.Question, dns.Question{Name: "b.example.", Qtype: dns.TypeA, Qclass: dns.ClassINET})
	w = &recorder{}
	h.srv.ServeDNS(w, two)
	if w.msg == nil || w.msg.Rcode != dns.RcodeFormatError {
		t.Errorf("two questions via ServeDNS: %v", w.msg)
	}
	notify := query("a.example.", dns.TypeSOA, 0)
	notify.Opcode = dns.OpcodeNotify
	w = &recorder{}
	h.srv.ServeDNS(w, notify)
	if w.msg == nil || w.msg.Rcode != dns.RcodeNotImplemented {
		t.Errorf("NOTIFY via ServeDNS: %v", w.msg)
	}
	if n := h.up.calls.Load(); n != 0 {
		t.Errorf("upstream calls = %d, want 0", n)
	}
}

// An EDNS-less client must never see an OPT record, even when it shares an
// in-flight upstream query with an EDNS client, and vice versa.
func TestEDNSMirrorsEachClient(t *testing.T) {
	h := newHarness(t, setup{})
	gate := h.up.hold()
	type res struct {
		r   *dns.Msg
		err error
	}
	leader := make(chan res, 1)
	go func() {
		r, err := h.exchange("udp", query("plain.example.", dns.TypeA, 1232))
		leader <- res{r, err}
	}()
	for h.up.calls.Load() == 0 {
		time.Sleep(time.Millisecond)
	}
	follower := make(chan res, 1)
	go func() {
		r, err := h.exchange("udp", query("plain.example.", dns.TypeA, 0))
		follower <- res{r, err}
	}()
	time.Sleep(100 * time.Millisecond)
	close(gate)
	l, f := <-leader, <-follower
	if l.err != nil || f.err != nil {
		t.Fatal(l.err, f.err)
	}
	if l.r.IsEdns0() == nil {
		t.Errorf("EDNS client got no OPT")
	}
	if f.r.IsEdns0() != nil {
		t.Errorf("EDNS-less client got an OPT record: %v", f.r)
	}
	if n := h.up.calls.Load(); n != 1 {
		t.Errorf("upstream calls = %d, want 1", n)
	}

	// Leader without EDNS, follower with EDNS (different name, fresh flight).
	gate = h.up.hold()
	h.up.calls.Store(0)
	go func() {
		r, err := h.exchange("udp", query("host1.example.", dns.TypeA, 0))
		leader <- res{r, err}
	}()
	for h.up.calls.Load() == 0 {
		time.Sleep(time.Millisecond)
	}
	go func() {
		r, err := h.exchange("udp", query("host1.example.", dns.TypeA, 1232))
		follower <- res{r, err}
	}()
	time.Sleep(100 * time.Millisecond)
	close(gate)
	l, f = <-leader, <-follower
	if l.err != nil || f.err != nil {
		t.Fatal(l.err, f.err)
	}
	if l.r.IsEdns0() != nil {
		t.Errorf("EDNS-less client got an OPT record")
	}
	if f.r.IsEdns0() == nil {
		t.Errorf("EDNS client got no OPT")
	}
}

// Resolve must hand out messages the caller owns: mutating one must not leak
// into the cache or into later answers.
func TestResolveReturnsPrivateCopies(t *testing.T) {
	h := newHarness(t, setup{})
	req := query("plain.example.", dns.TypeA, 0)
	m1, src := h.srv.Resolve(t.Context(), req)
	if src != SrcUpstream {
		t.Fatalf("src = %s", src)
	}
	m1.Answer[0].(*dns.A).A = net.IPv4(6, 6, 6, 6)
	m2, src := h.srv.Resolve(t.Context(), req)
	if src != SrcCache {
		t.Fatalf("src = %s", src)
	}
	wantIPs(t, m2, "203.0.113.10")
	m2.Answer[0].(*dns.A).A = net.IPv4(7, 7, 7, 7)
	wantIPs(t, h.ask(t, "udp", query("plain.example.", dns.TypeA, 0)), "203.0.113.10")
}

// Mixed concurrent traffic over UDP and TCP while rules are swapped and the
// best IP changes. Run with -race.
func TestConcurrentStress(t *testing.T) {
	h := newHarness(t, setup{
		cloak: "=cloak-cf.example 104.16.5.5\nalias.example cf.example\n",
		fwd:   "fwd.example %FWD%\n",
	})
	type tc struct {
		name  string
		qtype uint16
		check func(*dns.Msg) error
	}
	ipIs := func(ips ...string) func(*dns.Msg) error {
		return func(m *dns.Msg) error {
			if m.Rcode != dns.RcodeSuccess {
				return fmt.Errorf("rcode %s", dns.RcodeToString[m.Rcode])
			}
			got := aIPs(m)
			if len(ips) == 0 && len(got) == 0 {
				return nil
			}
			for _, ip := range ips {
				if slices.Equal(got, []string{ip}) {
					return nil
				}
			}
			return fmt.Errorf("answers %v, want one of %v", got, ips)
		}
	}
	rcodeIs := func(rc int) func(*dns.Msg) error {
		return func(m *dns.Msg) error {
			if m.Rcode != rc {
				return fmt.Errorf("rcode %s, want %s", dns.RcodeToString[m.Rcode], dns.RcodeToString[rc])
			}
			return nil
		}
	}
	cf := ipIs(initialBest.String(), fasterBest.String())
	cases := []tc{
		{"cf.example.", dns.TypeA, cf},
		{"CF.example.", dns.TypeA, cf},
		{"www.alias.example.", dns.TypeA, cf},
		{"cf.example.", dns.TypeAAAA, ipIs()},
		{"cf.example.", dns.TypeHTTPS, rcodeIs(dns.RcodeSuccess)},
		{"plain.example.", dns.TypeA, ipIs("203.0.113.10")},
		{"cloak-cf.example.", dns.TypeA, ipIs("104.16.5.5")},
		{"x.fwd.example.", dns.TypeA, ipIs("10.1.2.3")},
		{"localhost.", dns.TypeA, ipIs("127.0.0.1")},
		{"printer.local.", dns.TypeA, rcodeIs(dns.RcodeNameError)},
		{"fail.example.", dns.TypeA, rcodeIs(dns.RcodeServerFailure)},
		{"nope.example.", dns.TypeA, rcodeIs(dns.RcodeNameError)},
		{"big.example.", dns.TypeTXT, rcodeIs(dns.RcodeSuccess)},
	}
	for i := range 20 {
		cases = append(cases, tc{fmt.Sprintf("host%d.example.", i), dns.TypeA, ipIs("198.51.100.7")})
	}

	ctx, cancel := context.WithCancel(t.Context())
	var bg sync.WaitGroup
	bg.Go(func() { // swap rule sets continuously
		c, _ := rules.ParseCloaking(strings.NewReader("=cloak-cf.example 104.16.5.5\nalias.example cf.example\n"))
		for ctx.Err() == nil {
			h.srv.SetCloaking(c)
			time.Sleep(time.Millisecond)
		}
	})
	bg.Go(func() {
		h.dial.fast.Store(new(fasterBest))
		h.rw.Probe(t.Context())
	})

	const workers, perWorker = 50, 60
	var wg sync.WaitGroup
	var failures atomic.Int64
	for w := range workers {
		wg.Go(func() {
			netw := []string{"udp", "tcp"}[w%2]
			for i := range perWorker {
				c := cases[(w*7+i)%len(cases)]
				edns := uint16(0)
				if i%2 == 0 {
					edns = 1232
				}
				n := netw
				if c.qtype == dns.TypeTXT {
					n = "tcp"
				}
				m := query(c.name, c.qtype, edns)
				r, err := h.exchange(n, m)
				if err == nil {
					err = c.check(r)
				}
				if err != nil {
					if failures.Add(1) <= 10 {
						t.Errorf("%s %s %s: %v", n, c.name, dns.TypeToString[c.qtype], err)
					}
				}
			}
		})
	}
	wg.Wait()
	cancel()
	bg.Wait()
	// Answers after the probe must use the new IP.
	wantIPs(t, h.ask(t, "udp", query("cf.example.", dns.TypeA, 0)), fasterBest.String())
	if got := h.rw.Best(); got != fasterBest {
		t.Errorf("Best = %v, want %v after the concurrent probe", got, fasterBest)
	}
	if st := h.srv.Stats(); st.Queries != workers*perWorker+1 {
		t.Errorf("queries = %d, want %d", st.Queries, workers*perWorker+1)
	}
}

// recorder is a dns.ResponseWriter that keeps the written message.
type recorder struct{ msg *dns.Msg }

func (r *recorder) LocalAddr() net.Addr       { return &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 53} }
func (r *recorder) RemoteAddr() net.Addr      { return &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 5353} }
func (r *recorder) WriteMsg(m *dns.Msg) error { r.msg = m; return nil }
func (r *recorder) Write([]byte) (int, error) { return 0, errors.New("not supported") }
func (r *recorder) Close() error              { return nil }
func (r *recorder) TsigStatus() error         { return nil }
func (r *recorder) TsigTimersOnly(bool)       {}
func (r *recorder) Hijack()                   {}
