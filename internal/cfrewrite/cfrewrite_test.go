package cfrewrite

import (
	"context"
	"errors"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/miekg/dns"
)

var (
	bestAddr = netip.MustParseAddr("104.18.32.47")
	quiet    = slog.New(slog.DiscardHandler)
)

func newTest(o Options) *Rewriter {
	if !o.Initial.IsValid() {
		o.Initial = bestAddr
	}
	o.Logger = quiet
	r := New(o)
	r.gap = 0
	return r
}

func rr(t *testing.T, s string) dns.RR {
	t.Helper()
	x, err := dns.NewRR(s)
	if err != nil {
		t.Fatalf("NewRR(%q): %v", s, err)
	}
	return x
}

func msg(t *testing.T, qname string, qtype uint16, answers ...string) *dns.Msg {
	t.Helper()
	m := new(dns.Msg)
	m.SetQuestion(dns.Fqdn(qname), qtype)
	m.Response = true
	for _, a := range answers {
		m.Answer = append(m.Answer, rr(t, a))
	}
	return m
}

func aRecords(m *dns.Msg) []*dns.A {
	var out []*dns.A
	for _, x := range m.Answer {
		if a, ok := x.(*dns.A); ok {
			out = append(out, a)
		}
	}
	return out
}

func TestRewritePlainA(t *testing.T) {
	r := newTest(Options{})
	m := msg(t, "example.com", dns.TypeA, "example.com. 600 IN A 104.21.1.1")
	if !r.Rewrite(m) {
		t.Fatal("expected change")
	}
	as := aRecords(m)
	if len(as) != 1 || !as[0].A.Equal(net.IP(bestAddr.AsSlice())) {
		t.Fatalf("got %v", m.Answer)
	}
	if as[0].Hdr.Ttl != DefaultTTLCap {
		t.Fatalf("ttl = %d, want %d", as[0].Hdr.Ttl, DefaultTTLCap)
	}
}

func TestRewriteCollapsesMultipleA(t *testing.T) {
	r := newTest(Options{})
	m := msg(t, "example.com", dns.TypeA,
		"example.com. 60 IN A 104.21.1.1",
		"example.com. 60 IN A 172.67.2.2",
		"EXAMPLE.com. 60 IN A 104.21.3.3",
	)
	if !r.Rewrite(m) {
		t.Fatal("expected change")
	}
	as := aRecords(m)
	if len(as) != 1 || as[0].A.String() != bestAddr.String() || as[0].Hdr.Ttl != 60 {
		t.Fatalf("got %v", m.Answer)
	}
}

func TestRewriteCNAMEChain(t *testing.T) {
	r := newTest(Options{})
	m := msg(t, "www.example.com", dns.TypeA,
		"www.example.com. 300 IN CNAME cdn.example.net.",
		"cdn.example.net. 300 IN CNAME edge.example.org.",
		"edge.example.org. 300 IN A 104.21.1.1",
		"edge.example.org. 300 IN A 104.21.1.2",
	)
	if !r.Rewrite(m) {
		t.Fatal("expected change")
	}
	if len(m.Answer) != 3 {
		t.Fatalf("answer = %v", m.Answer)
	}
	if c, ok := m.Answer[0].(*dns.CNAME); !ok || c.Target != "cdn.example.net." {
		t.Fatalf("first = %v", m.Answer[0])
	}
	if c, ok := m.Answer[1].(*dns.CNAME); !ok || c.Target != "edge.example.org." {
		t.Fatalf("second = %v", m.Answer[1])
	}
	if a, ok := m.Answer[2].(*dns.A); !ok || a.A.String() != bestAddr.String() || a.Hdr.Name != "edge.example.org." {
		t.Fatalf("third = %v", m.Answer[2])
	}
}

func TestRewriteMixed(t *testing.T) {
	r := newTest(Options{})
	m := msg(t, "example.com", dns.TypeA,
		"example.com. 600 IN A 104.21.1.1",
		"example.com. 600 IN A 93.184.216.34",
	)
	if !r.Rewrite(m) {
		t.Fatal("expected change")
	}
	as := aRecords(m)
	if len(as) != 2 {
		t.Fatalf("got %v", m.Answer)
	}
	if as[0].A.String() != bestAddr.String() || as[0].Hdr.Ttl != DefaultTTLCap {
		t.Fatalf("cf record = %v", as[0])
	}
	if as[1].A.String() != "93.184.216.34" || as[1].Hdr.Ttl != 600 {
		t.Fatalf("non-cf record = %v", as[1])
	}
}

func TestRewriteNonCFUntouched(t *testing.T) {
	r := newTest(Options{StripV6: true})
	m := msg(t, "example.com", dns.TypeA,
		"example.com. 600 IN A 93.184.216.34",
		"example.com. 600 IN AAAA 2001:db8::1",
		"example.com. 600 IN RRSIG A 13 2 600 20300101000000 20200101000000 12345 example.com. AAAA",
	)
	m.AuthenticatedData = true
	before := m.String()
	if r.Rewrite(m) {
		t.Fatal("expected no change")
	}
	if m.String() != before || !m.AuthenticatedData {
		t.Fatalf("message mutated:\n%s", m)
	}
}

func TestRewriteNoQuestion(t *testing.T) {
	r := newTest(Options{})
	m := new(dns.Msg)
	m.Answer = []dns.RR{rr(t, "example.com. 600 IN A 104.21.1.1")}
	if r.Rewrite(m) || r.Rewrite(nil) {
		t.Fatal("expected no change")
	}
}

func TestRewriteAAAA(t *testing.T) {
	answers := []string{
		"example.com. 600 IN AAAA 2606:4700::6810:1",
		"example.com. 600 IN AAAA 2001:db8::1",
	}
	t.Run("strip", func(t *testing.T) {
		r := newTest(Options{StripV6: true})
		m := msg(t, "example.com", dns.TypeAAAA, answers...)
		if !r.Rewrite(m) {
			t.Fatal("expected change")
		}
		if len(m.Answer) != 1 || m.Answer[0].(*dns.AAAA).AAAA.String() != "2001:db8::1" {
			t.Fatalf("got %v", m.Answer)
		}
	})
	t.Run("keep", func(t *testing.T) {
		r := newTest(Options{StripV6: false})
		m := msg(t, "example.com", dns.TypeAAAA, answers...)
		if r.Rewrite(m) {
			t.Fatal("expected no change")
		}
		if len(m.Answer) != 2 {
			t.Fatalf("got %v", m.Answer)
		}
	})
}

func TestRewriteHTTPS(t *testing.T) {
	const rec = `example.com. 3600 IN HTTPS 1 . alpn="h3,h2" ipv4hint="104.21.1.1,172.67.2.2" ipv6hint="2606:4700::1"`
	hints := func(m *dns.Msg) (v4 []net.IP, v6 []net.IP, ttl uint32) {
		h := m.Answer[0].(*dns.HTTPS)
		for _, kv := range h.Value {
			switch v := kv.(type) {
			case *dns.SVCBIPv4Hint:
				v4 = v.Hint
			case *dns.SVCBIPv6Hint:
				v6 = v.Hint
			}
		}
		return v4, v6, h.Hdr.Ttl
	}
	t.Run("strip", func(t *testing.T) {
		r := newTest(Options{StripV6: true, TTLCap: 120})
		m := msg(t, "example.com", dns.TypeHTTPS, rec)
		if !r.Rewrite(m) {
			t.Fatal("expected change")
		}
		v4, v6, ttl := hints(m)
		if len(v4) != 1 || v4[0].String() != bestAddr.String() || v6 != nil || ttl != 120 {
			t.Fatalf("got %v", m.Answer[0])
		}
	})
	t.Run("keep-v6", func(t *testing.T) {
		r := newTest(Options{TTLCap: 120})
		m := msg(t, "example.com", dns.TypeHTTPS, rec)
		if !r.Rewrite(m) {
			t.Fatal("expected change")
		}
		v4, v6, _ := hints(m)
		if len(v4) != 1 || v4[0].String() != bestAddr.String() || len(v6) != 1 {
			t.Fatalf("got %v", m.Answer[0])
		}
	})
	t.Run("non-cf", func(t *testing.T) {
		r := newTest(Options{StripV6: true})
		m := msg(t, "example.com", dns.TypeHTTPS, `example.com. 3600 IN HTTPS 1 . ipv4hint="93.184.216.34"`)
		if r.Rewrite(m) {
			t.Fatal("expected no change")
		}
	})
}

func TestRewriteDropsRRSIGAndAD(t *testing.T) {
	r := newTest(Options{})
	m := msg(t, "example.com", dns.TypeA,
		"example.com. 600 IN A 104.21.1.1",
		"example.com. 600 IN RRSIG A 13 2 600 20300101000000 20200101000000 12345 example.com. AAAA",
	)
	m.AuthenticatedData = true
	if !r.Rewrite(m) {
		t.Fatal("expected change")
	}
	if m.AuthenticatedData {
		t.Fatal("AD bit still set")
	}
	for _, x := range m.Answer {
		if x.Header().Rrtype == dns.TypeRRSIG {
			t.Fatalf("RRSIG kept: %v", m.Answer)
		}
	}
}

func TestRewriteExcluded(t *testing.T) {
	r := newTest(Options{Excludes: []string{"Example.ORG."}})
	for _, name := range []string{"cloudflare-dns.com", "mozilla.cloudflare-dns.com", "example.org", "a.b.example.org"} {
		m := msg(t, name, dns.TypeA, dns.Fqdn(name)+" 600 IN A 104.21.1.1")
		if r.Rewrite(m) {
			t.Errorf("%s: rewritten", name)
		}
		if m.Answer[0].(*dns.A).A.String() != "104.21.1.1" {
			t.Errorf("%s: mutated", name)
		}
	}
	// Suffix match is on label boundaries.
	m := msg(t, "notexample.org", dns.TypeA, "notexample.org. 600 IN A 104.21.1.1")
	if !r.Rewrite(m) {
		t.Error("notexample.org: not rewritten")
	}
}

func TestRewriteKeepsDedicatedIPs(t *testing.T) {
	r := newTest(Options{StripV6: true})
	for name, ip := range map[string]string{
		"gitlab.com":                "172.65.251.78", // Spectrum, bare A record
		"region1.v2.argotunnel.com": "198.41.192.7",
		"route1.mx.cloudflare.net":  "162.159.205.11",
		"ada.ns.cloudflare.com":     "108.162.192.54",
		"time.cloudflare.com":       "162.159.200.1",
		"turn.cloudflare.com":       "141.101.90.1",
		"live.cloudflare.com":       "141.101.90.0",
	} {
		m := msg(t, name, dns.TypeA, dns.Fqdn(name)+" 600 IN A "+ip)
		if r.Rewrite(m) || m.Answer[0].(*dns.A).A.String() != ip {
			t.Errorf("%s: rewritten: %v", name, m.Answer)
		}
	}
	m := msg(t, "gitlab.com", dns.TypeHTTPS, `gitlab.com. 600 IN HTTPS 1 . alpn="h2" ipv4hint="172.65.251.78"`)
	if r.Rewrite(m) {
		t.Errorf("Spectrum ipv4hint rewritten: %v", m.Answer)
	}
	// Neighbouring shared ranges are still rewritten.
	for _, ip := range []string{"172.64.1.1", "172.66.0.218"} {
		if !r.Rewrite(msg(t, "a.com", dns.TypeA, "a.com. 600 IN A "+ip)) {
			t.Errorf("%s: not rewritten", ip)
		}
	}
}

func TestRewriteExcludedCNAMETarget(t *testing.T) {
	r := newTest(Options{StripV6: true})
	m := msg(t, "acme-v02.api.letsencrypt.org", dns.TypeA,
		"acme-v02.api.letsencrypt.org. 300 IN CNAME prod.api.letsencrypt.org.",
		"prod.api.letsencrypt.org. 300 IN CNAME ca80a1adb12a4fbdac5ffcbc944e9a61.pacloudflare.com.",
		"ca80a1adb12a4fbdac5ffcbc944e9a61.pacloudflare.com. 300 IN A 172.65.32.248",
	)
	if r.Rewrite(m) {
		t.Fatalf("pacloudflare.com CNAME chain should not be rewritten: %v", m.Answer)
	}
	as := aRecords(m)
	if len(as) != 1 || as[0].A.String() != "172.65.32.248" {
		t.Fatalf("A record mutated: %v", m.Answer)
	}

	// Custom exclude also applies to CNAME targets.
	rCustom := newTest(Options{Excludes: []string{"custom-edge.example.net"}})
	mCustom := msg(t, "app.example.com", dns.TypeA,
		"app.example.com. 300 IN CNAME tenant.custom-edge.example.net.",
		"tenant.custom-edge.example.net. 300 IN A 104.21.1.1",
	)
	if rCustom.Rewrite(mCustom) {
		t.Fatalf("custom excluded CNAME target should not be rewritten: %v", mCustom.Answer)
	}
}

func TestRewriteTTLCap(t *testing.T) {
	r := newTest(Options{TTLCap: 30})
	m := msg(t, "a.com", dns.TypeA, "a.com. 600 IN A 104.21.1.1")
	r.Rewrite(m)
	if ttl := m.Answer[0].Header().Ttl; ttl != 30 {
		t.Fatalf("ttl = %d", ttl)
	}
	m = msg(t, "b.com", dns.TypeA, "b.com. 10 IN A 104.21.1.1")
	r.Rewrite(m)
	if ttl := m.Answer[0].Header().Ttl; ttl != 10 {
		t.Fatalf("low ttl raised to %d", ttl)
	}
}

func TestIsCloudflare(t *testing.T) {
	cases := map[string]bool{
		"104.16.0.0":        true,
		"104.23.255.255":    true, // end of 104.16.0.0/13
		"104.15.255.255":    false,
		"104.24.0.0":        true, // 104.24.0.0/14
		"104.27.255.255":    true,
		"104.28.0.0":        false,
		"172.64.0.0":        true,
		"172.71.255.255":    true,
		"172.72.0.0":        false,
		"173.245.48.0":      true,
		"173.245.63.255":    true,
		"173.245.64.0":      false,
		"131.0.72.0":        true,
		"131.0.75.255":      true,
		"131.0.76.0":        false,
		"1.1.1.1":           false,
		"93.184.216.34":     false,
		"::ffff:104.21.1.1": true,
		"2606:4700::":       true,
		"2606:4700:ffff:ffff:ffff:ffff:ffff:ffff": true,
		"2606:4701::":       false,
		"2a06:98c0::":       true,
		"2a06:98c7:ffff::1": true, // end of /29
		"2a06:98c8::":       false,
		"2001:db8::1":       false,
	}
	for s, want := range cases {
		if got := IsCloudflare(net.ParseIP(s)); got != want {
			t.Errorf("IsCloudflare(%s) = %v, want %v", s, got, want)
		}
	}
	if IsCloudflare(nil) {
		t.Error("IsCloudflare(nil) = true")
	}
}

// fakeNet scores each address with a fixed handshake latency; addresses in
// fail always fail. Unknown addresses fail.
type fakeNet struct {
	lat   map[netip.Addr]time.Duration
	fail  map[netip.Addr]bool
	calls atomic.Int64
	mu    sync.Mutex
	hosts map[string]int
}

func (f *fakeNet) dial(_ context.Context, a netip.Addr, host string) (time.Duration, error) {
	f.calls.Add(1)
	f.mu.Lock()
	if f.hosts == nil {
		f.hosts = map[string]int{}
	}
	f.hosts[host]++
	f.mu.Unlock()
	if d, ok := f.lat[a]; ok && !f.fail[a] {
		return d, nil
	}
	return 0, errors.New("unreachable")
}

func (f *fakeNet) cands(cur netip.Addr) []netip.Addr {
	out := []netip.Addr{cur}
	for a := range f.lat {
		if a != cur {
			out = append(out, a)
		}
	}
	return out
}

var (
	ipA = netip.MustParseAddr("104.16.0.10")
	ipB = netip.MustParseAddr("104.16.0.20")
	ipC = netip.MustParseAddr("162.158.0.30")
	ipD = netip.MustParseAddr("188.114.96.40")
)

func probeRewriter(t *testing.T, f *fakeNet, cur netip.Addr, state string) *Rewriter {
	t.Helper()
	return newTest(Options{
		Initial:    cur,
		ProbeHosts: []string{"h1.example", "h2.example"},
		Dial:       f.dial,
		Candidates: f.cands,
		StatePath:  state,
	})
}

func TestProbePicksFastest(t *testing.T) {
	f := &fakeNet{lat: map[netip.Addr]time.Duration{
		ipA: 200 * time.Millisecond,
		ipB: 50 * time.Millisecond,
		ipC: 100 * time.Millisecond,
	}}
	r := probeRewriter(t, f, ipA, "")
	res := r.Probe(t.Context())
	if got := r.Best(); got != ipB {
		t.Fatalf("best = %v, want %v (results %v)", got, ipB, res)
	}
	if res[0].Addr != ipB || res[0].Score != 50*time.Millisecond || res[0].N != stage2Rounds {
		t.Fatalf("results = %v", res)
	}
	if f.hosts["h1.example"] == 0 || f.hosts["h2.example"] == 0 {
		t.Fatalf("SNI not rotated: %v", f.hosts)
	}
}

func TestProbeHysteresisKeeps(t *testing.T) {
	f := &fakeNet{lat: map[netip.Addr]time.Duration{
		ipA: 100 * time.Millisecond,
		ipB: 95 * time.Millisecond, // only 5% better
	}}
	r := probeRewriter(t, f, ipA, "")
	var fired atomic.Bool
	r.OnChange(func(_, _ netip.Addr) { fired.Store(true) })
	res := r.Probe(t.Context())
	if r.Best() != ipA {
		t.Fatalf("switched to %v despite <10%% improvement (%v)", r.Best(), res)
	}
	if res[0].Addr != ipB {
		t.Fatalf("expected challenger ranked first: %v", res)
	}
	if fired.Load() {
		t.Fatal("OnChange fired without a change")
	}
}

func TestProbeSwitchesWhenClearlyBetter(t *testing.T) {
	f := &fakeNet{lat: map[netip.Addr]time.Duration{
		ipA: 100 * time.Millisecond,
		ipB: 80 * time.Millisecond, // 20% better
	}}
	r := probeRewriter(t, f, ipA, "")
	r.Probe(t.Context())
	if r.Best() != ipB {
		t.Fatalf("best = %v, want %v", r.Best(), ipB)
	}
}

func TestProbeFailuresPenalised(t *testing.T) {
	// ipC fails every handshake, so it must never be chosen or reach stage 2.
	f := &fakeNet{
		lat: map[netip.Addr]time.Duration{
			ipA: 500 * time.Millisecond,
			ipB: 300 * time.Millisecond,
			ipC: 1 * time.Millisecond,
		},
		fail: map[netip.Addr]bool{ipC: true},
	}
	r := probeRewriter(t, f, ipA, "")
	res := r.Probe(t.Context())
	if r.Best() != ipB {
		t.Fatalf("best = %v, want %v", r.Best(), ipB)
	}
	for _, x := range res {
		if x.Addr == ipC {
			t.Fatalf("failing address reached stage 2: %v", res)
		}
	}

	// A failing current IP scores the penalty and loses to anything working.
	f2 := &fakeNet{
		lat:  map[netip.Addr]time.Duration{ipA: time.Millisecond, ipD: 900 * time.Millisecond},
		fail: map[netip.Addr]bool{ipA: true},
	}
	r2 := probeRewriter(t, f2, ipA, "")
	res = r2.Probe(t.Context())
	if r2.Best() != ipD {
		t.Fatalf("best = %v, want %v (%v)", r2.Best(), ipD, res)
	}
	for _, x := range res {
		if x.Addr == ipA && (x.Fails != stage2Rounds || x.Score != failPenalty) {
			t.Fatalf("current result = %+v", x)
		}
	}
}

func TestProbeCancelledDoesNotSwitch(t *testing.T) {
	f := &fakeNet{lat: map[netip.Addr]time.Duration{ipA: time.Second, ipB: time.Millisecond}}
	r := probeRewriter(t, f, ipA, "")
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	r.Probe(ctx)
	if r.Best() != ipA {
		t.Fatalf("switched on cancelled probe")
	}
}

func TestStateRoundTripAndOnChange(t *testing.T) {
	state := filepath.Join(t.TempDir(), "best")
	f := &fakeNet{lat: map[netip.Addr]time.Duration{ipA: 100 * time.Millisecond, ipC: 10 * time.Millisecond}}
	r := probeRewriter(t, f, ipA, state)
	if r.Best() != ipA {
		t.Fatalf("initial = %v", r.Best())
	}

	type change struct{ old, new netip.Addr }
	var got []change
	r.OnChange(func(o, n netip.Addr) { got = append(got, change{o, n}) })
	r.Probe(t.Context())
	if len(got) != 1 || got[0] != (change{ipA, ipC}) {
		t.Fatalf("OnChange calls = %v", got)
	}

	b, err := os.ReadFile(state)
	if err != nil || string(b) != ipC.String()+"\n" {
		t.Fatalf("state = %q, %v", b, err)
	}

	// A fresh Rewriter loads the persisted IP instead of Initial.
	r2 := newTest(Options{Initial: ipA, StatePath: state})
	if r2.Best() != ipC {
		t.Fatalf("loaded = %v, want %v", r2.Best(), ipC)
	}

	// Garbage and IPv6 state are ignored.
	for _, bad := range []string{"garbage", "2606:4700::1"} {
		if err := os.WriteFile(state, []byte(bad), 0o644); err != nil {
			t.Fatal(err)
		}
		if got := newTest(Options{Initial: ipA, StatePath: state}).Best(); got != ipA {
			t.Fatalf("state %q: best = %v", bad, got)
		}
	}
	// Missing file is fine.
	if got := newTest(Options{Initial: ipA, StatePath: state + ".missing"}).Best(); got != ipA {
		t.Fatalf("missing state: best = %v", got)
	}
}

func TestDefaults(t *testing.T) {
	r := New(Options{Logger: quiet})
	if r.Best() != DefaultInitial || r.ttlCap != DefaultTTLCap || len(r.hosts) == 0 || r.dial == nil || r.candidates == nil {
		t.Fatalf("defaults not applied: %+v", r)
	}
}

func TestRandomCandidates(t *testing.T) {
	cs := randomCandidates(ipA)
	if len(cs) < 20 || cs[0] != ipA {
		t.Fatalf("candidates = %v", cs)
	}
	seen := map[netip.Addr]bool{}
	for _, a := range cs {
		if seen[a] {
			t.Fatalf("duplicate %v", a)
		}
		seen[a] = true
		if !IsCloudflare(net.IP(a.AsSlice())) {
			t.Fatalf("%v not in a Cloudflare range", a)
		}
	}
}

func TestRunKickAndCancel(t *testing.T) {
	probes := make(chan struct{}, 10)
	f := &fakeNet{lat: map[netip.Addr]time.Duration{ipA: time.Millisecond}}
	r := newTest(Options{
		Initial: ipA,
		Dial:    f.dial,
		Candidates: func(cur netip.Addr) []netip.Addr {
			probes <- struct{}{}
			return []netip.Addr{cur}
		},
	})

	ctx, cancel := context.WithCancel(t.Context())
	kick := make(chan struct{})
	done := make(chan struct{})
	go func() {
		r.Run(ctx, kick)
		close(done)
	}()

	wait := func(what string) {
		t.Helper()
		select {
		case <-probes:
		case <-time.After(5 * time.Second):
			t.Fatalf("timed out waiting for %s", what)
		}
	}
	wait("initial probe")
	select {
	case <-probes:
		t.Fatal("probed again without kick (Interval 0)")
	case <-time.After(50 * time.Millisecond):
	}
	kick <- struct{}{}
	wait("kicked probe")

	cancel()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("Run did not return after cancel")
	}
}

func TestRunInterval(t *testing.T) {
	probes := make(chan struct{}, 100)
	f := &fakeNet{lat: map[netip.Addr]time.Duration{ipA: time.Millisecond}}
	r := newTest(Options{
		Initial:  ipA,
		Interval: 5 * time.Millisecond,
		Dial:     f.dial,
		Candidates: func(cur netip.Addr) []netip.Addr {
			select {
			case probes <- struct{}{}:
			default:
			}
			return []netip.Addr{cur}
		},
	})
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan struct{})
	go func() {
		r.Run(ctx, nil)
		close(done)
	}()
	for i := range 3 {
		select {
		case <-probes:
		case <-time.After(5 * time.Second):
			t.Fatalf("timed out waiting for probe %d", i)
		}
	}
	cancel()
	<-done
}

// A probe that cannot reach the best IP is retried long before Interval.
func TestRunRetriesSoonerWhenUnreachable(t *testing.T) {
	for _, c := range []struct {
		name string
		lat  map[netip.Addr]time.Duration
		want bool
	}{
		{"unreachable", nil, true},
		{"healthy", map[netip.Addr]time.Duration{ipA: time.Millisecond}, false},
	} {
		t.Run(c.name, func(t *testing.T) {
			probes := make(chan struct{}, 100)
			f := &fakeNet{lat: c.lat}
			r := newTest(Options{
				Initial:  ipA,
				Interval: time.Hour,
				Dial:     f.dial,
				Candidates: func(cur netip.Addr) []netip.Addr {
					select {
					case probes <- struct{}{}:
					default:
					}
					return []netip.Addr{cur}
				},
			})
			r.retryMin = time.Millisecond
			ctx, cancel := context.WithCancel(t.Context())
			done := make(chan struct{})
			go func() { r.Run(ctx, nil); close(done) }()
			defer func() { cancel(); <-done }()

			<-probes
			wait := 100 * time.Millisecond
			if c.want {
				wait = 5 * time.Second
			}
			select {
			case <-probes:
				if !c.want {
					t.Error("probed again before Interval")
				}
			case <-time.After(wait):
				if c.want {
					t.Error("no early retry")
				}
			}
		})
	}
}

func TestProbeHTTP(t *testing.T) {
	var status atomic.Int32
	status.Store(http.StatusOK)

	ts := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet || r.URL.Path != "/cdn-cgi/trace" || r.Host != "example.com" {
			http.Error(w, "unexpected request", http.StatusBadRequest)
			return
		}
		code := int(status.Load())
		w.WriteHeader(code)
		if code == http.StatusForbidden {
			_, _ = w.Write([]byte("error code: 1034"))
		} else if code == http.StatusOK {
			_, _ = w.Write([]byte("fl=test\n"))
		}
	}))
	defer ts.Close()

	target := netip.MustParseAddrPort(ts.Listener.Addr().String())
	roots := ts.Client().Transport.(*http.Transport).TLSClientConfig.RootCAs

	d, err := probeHTTP(t.Context(), target, "example.com", roots)
	if err != nil || d < 0 {
		t.Fatalf("200 probe = (%v, %v), want nil error", d, err)
	}

	for _, code := range []int{http.StatusForbidden, http.StatusNotFound, http.StatusInternalServerError} {
		status.Store(int32(code))
		if _, err := probeHTTP(t.Context(), target, "example.com", roots); err == nil {
			t.Fatalf("HTTP %d probe succeeded, want error", code)
		}
	}

	status.Store(http.StatusOK)
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if _, err := probeHTTP(ctx, target, "example.com", roots); err == nil {
		t.Fatal("cancelled probe succeeded, want error")
	}
}

func TestPingTCP(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	target := netip.MustParseAddrPort(ln.Addr().String())
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			_ = c.Close()
		}
	}()

	d, err := pingTCP(t.Context(), target)
	if err != nil || d < 0 {
		t.Fatalf("pingTCP = (%v, %v), want nil error", d, err)
	}

	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if _, err := pingTCP(ctx, target); err == nil {
		t.Fatal("cancelled pingTCP succeeded, want error")
	}

	_ = ln.Close()
	if _, err := pingTCP(t.Context(), target); err == nil {
		t.Fatal("closed port pingTCP succeeded, want error")
	}
}

func TestProbeResolveCandidates(t *testing.T) {
	nonCF := netip.MustParseAddr("76.76.21.123")
	v6 := netip.MustParseAddr("2606:4700::1")

	r := newTest(Options{
		Initial:    ipA,
		ProbeHosts: []string{"h1.example", "h2.example", "h3.example"},
		Resolve: func(_ context.Context, host string) ([]netip.Addr, error) {
			switch host {
			case "h1.example":
				return []netip.Addr{ipB, nonCF, v6, ipA}, nil
			case "h2.example":
				return []netip.Addr{ipB, ipC}, nil
			default:
				return nil, errors.New("dns failure")
			}
		},
	})
	got := r.resolveCandidates(t.Context(), ipA)
	want := []netip.Addr{ipA, ipB, ipC}
	if len(got) != len(want) {
		t.Fatalf("resolveCandidates = %v, want %v", got, want)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("resolveCandidates = %v, want %v", got, want)
		}
	}

	// Falls back to random CIDR samples when Resolve returns no usable Cloudflare IPv4s.
	rFallback := newTest(Options{
		Initial:    ipA,
		ProbeHosts: []string{"h1.example"},
		Resolve: func(_ context.Context, _ string) ([]netip.Addr, error) {
			return []netip.Addr{nonCF}, nil
		},
	})
	fb := rFallback.resolveCandidates(t.Context(), ipA)
	if len(fb) < 20 || fb[0] != ipA {
		t.Fatalf("fallback candidates = %v", fb)
	}
}

func TestProbePingThenHTTP(t *testing.T) {
	// ipC has the fastest TCP ping, but fails HTTP (e.g. Error 1034).
	// Stage 1 uses Ping, Stage 2 uses Dial and must pick ipB instead of ipC.
	var pingCalls, dialCalls atomic.Int64
	r := newTest(Options{
		Initial:    ipA,
		ProbeHosts: []string{"h1.example", "h2.example"},
		Resolve: func(_ context.Context, host string) ([]netip.Addr, error) {
			if host == "h1.example" {
				return []netip.Addr{ipB}, nil
			}
			return []netip.Addr{ipC}, nil
		},
		Ping: func(_ context.Context, addr netip.Addr) (time.Duration, error) {
			pingCalls.Add(1)
			switch addr {
			case ipA:
				return 100 * time.Millisecond, nil
			case ipB:
				return 50 * time.Millisecond, nil
			case ipC:
				return 10 * time.Millisecond, nil
			default:
				return 0, errors.New("unknown")
			}
		},
		Dial: func(_ context.Context, addr netip.Addr, _ string) (time.Duration, error) {
			dialCalls.Add(1)
			switch addr {
			case ipA:
				return 150 * time.Millisecond, nil
			case ipB:
				return 70 * time.Millisecond, nil
			case ipC:
				return 0, errors.New("HTTP 403")
			default:
				return 0, errors.New("unknown")
			}
		},
	})

	res := r.Probe(t.Context())
	if r.Best() != ipB {
		t.Fatalf("best = %v, want %v (results %v)", r.Best(), ipB, res)
	}
	// stage 1 pings A, B, C; stage 3 re-pings only the HTTPS survivors A and B.
	if want := int64(3*stage1Rounds + 2*stage3Rounds); pingCalls.Load() != want {
		t.Fatalf("ping calls = %d, want %d", pingCalls.Load(), want)
	}
	if dialCalls.Load() != 3*stage2Rounds {
		t.Fatalf("dial calls = %d, want %d", dialCalls.Load(), 3*stage2Rounds)
	}
}

func TestProbeRanksHealthyByPing(t *testing.T) {
	// ipB has the better HTTPS score but ipC has the better ping; both pass
	// the HTTPS filter, so ping decides. ipD has the best ping but fails HTTPS.
	ping := map[netip.Addr]time.Duration{
		ipA: 100 * time.Millisecond, ipB: 60 * time.Millisecond,
		ipC: 30 * time.Millisecond, ipD: 5 * time.Millisecond,
	}
	dial := map[netip.Addr]time.Duration{
		ipA: 300 * time.Millisecond, ipB: 150 * time.Millisecond, ipC: 200 * time.Millisecond,
	}
	r := newTest(Options{
		Initial:    ipA,
		ProbeHosts: []string{"h1.example"},
		Candidates: func(cur netip.Addr) []netip.Addr { return []netip.Addr{cur, ipB, ipC, ipD} },
		Ping:       func(_ context.Context, a netip.Addr) (time.Duration, error) { return ping[a], nil },
		Dial: func(_ context.Context, a netip.Addr, _ string) (time.Duration, error) {
			if d, ok := dial[a]; ok {
				return d, nil
			}
			return 0, errors.New("HTTP 403")
		},
	})
	res := r.Probe(t.Context())
	if r.Best() != ipC {
		t.Fatalf("best = %v, want %v (results %v)", r.Best(), ipC, res)
	}
	if res[0].Addr != ipC || res[0].Ping != 30*time.Millisecond {
		t.Fatalf("results = %v", res)
	}
}

func TestCloudFrontProviderRewrite(t *testing.T) {
	if !IsCloudFront(net.ParseIP("13.249.231.29")) {
		t.Fatal("13.249.231.29 should match CloudFront v4")
	}
	if !IsCloudFront(net.ParseIP("2600:9000:2000::1")) {
		t.Fatal("2600:9000:2000::1 should match CloudFront v6")
	}
	if IsCloudFront(net.ParseIP("104.18.32.47")) {
		t.Fatal("104.18.32.47 (Cloudflare) must not match CloudFront")
	}

	best := netip.MustParseAddr("13.35.36.15")
	rw := New(Options{
		Provider: &CloudFrontProvider,
		Initial:  best,
		StripV6:  true,
		Logger:   slog.New(slog.DiscardHandler),
	})
	if rw.Name() != "cloudfront" {
		t.Fatalf("Name() = %q, want cloudfront", rw.Name())
	}

	// Rewrites CloudFront A and strips CloudFront AAAA.
	m := new(dns.Msg)
	m.SetQuestion("www.figma.com.", dns.TypeA)
	m.Answer = []dns.RR{
		&dns.A{Hdr: dns.RR_Header{Name: "www.figma.com.", Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 600}, A: net.ParseIP("99.86.18.28")},
		&dns.A{Hdr: dns.RR_Header{Name: "www.figma.com.", Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 600}, A: net.ParseIP("99.86.18.30")},
		&dns.AAAA{Hdr: dns.RR_Header{Name: "www.figma.com.", Rrtype: dns.TypeAAAA, Class: dns.ClassINET, Ttl: 600}, AAAA: net.ParseIP("2600:9000:2000::1")},
	}
	if !rw.Rewrite(m) {
		t.Fatal("expected CloudFront message to be rewritten")
	}
	if len(m.Answer) != 1 {
		t.Fatalf("len(Answer) = %d, want 1", len(m.Answer))
	}
	if got := m.Answer[0].(*dns.A).A.String(); got != best.String() {
		t.Fatalf("rewritten A = %s, want %s", got, best)
	}

	// Does not touch Cloudflare IPs.
	cfMsg := new(dns.Msg)
	cfMsg.SetQuestion("bun.sh.", dns.TypeA)
	cfMsg.Answer = []dns.RR{
		&dns.A{Hdr: dns.RR_Header{Name: "bun.sh.", Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 300}, A: net.ParseIP("104.18.32.47")},
	}
	if rw.Rewrite(cfMsg) {
		t.Fatal("CloudFront rewriter must not rewrite Cloudflare IPs")
	}

	// Fallback random candidate sampling is bounded for large prefix lists.
	cands := randomCandidatesFor(cloudfrontV4, best)
	if len(cands) == 0 || cands[0] != best || len(cands) > 100 {
		t.Fatalf("unexpected CloudFront random candidate count: %d (first=%v)", len(cands), cands[0])
	}
}

func TestBunnyProviderRewrite(t *testing.T) {
	if !IsBunnyCDN(net.ParseIP("138.199.46.68")) {
		t.Fatal("138.199.46.68 should match BunnyCDN v4")
	}
	if !IsBunnyCDN(net.ParseIP("2400:52e0:1500::714:1")) {
		t.Fatal("2400:52e0:1500::714:1 should match BunnyCDN v6")
	}
	if IsBunnyCDN(net.ParseIP("104.18.32.47")) {
		t.Fatal("104.18.32.47 (Cloudflare) must not match BunnyCDN")
	}

	best := netip.MustParseAddr("169.150.207.215")
	rw := New(Options{
		Provider: &BunnyProvider,
		Initial:  best,
		StripV6:  true,
		Logger:   slog.New(slog.DiscardHandler),
	})
	if rw.Name() != "bunny" {
		t.Fatalf("Name() = %q, want bunny", rw.Name())
	}

	m := new(dns.Msg)
	m.SetQuestion("fonts.bunny.net.", dns.TypeA)
	m.Answer = []dns.RR{
		&dns.A{Hdr: dns.RR_Header{Name: "fonts.bunny.net.", Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 600}, A: net.ParseIP("84.17.38.250")},
		&dns.AAAA{Hdr: dns.RR_Header{Name: "fonts.bunny.net.", Rrtype: dns.TypeAAAA, Class: dns.ClassINET, Ttl: 600}, AAAA: net.ParseIP("2400:52e0:1500::714:1")},
	}
	if !rw.Rewrite(m) {
		t.Fatal("expected BunnyCDN message to be rewritten")
	}
	if len(m.Answer) != 1 || m.Answer[0].(*dns.A).A.String() != best.String() {
		t.Fatalf("rewritten Answer = %v, want single A %s", m.Answer, best)
	}

	// Fallback random candidate sampling works on /32 edge IP lists too.
	cands := randomCandidatesFor(bunnyV4, best)
	if len(cands) == 0 || cands[0] != best || len(cands) > 100 {
		t.Fatalf("unexpected BunnyCDN random candidate count: %d (first=%v)", len(cands), cands[0])
	}
}
