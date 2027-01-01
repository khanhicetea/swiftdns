package cache

import (
	"fmt"
	"net"
	"slices"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/miekg/dns"
)

type fakeClock struct {
	mu sync.Mutex
	t  time.Time
}

func newClock() *fakeClock { return &fakeClock{t: time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)} }

func (f *fakeClock) Now() time.Time {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.t
}

func (f *fakeClock) Advance(d time.Duration) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.t = f.t.Add(d)
}

func newCache(clk *fakeClock) *Cache {
	return New(Options{
		Size:      100,
		MinTTL:    10 * time.Second,
		MaxTTL:    time.Hour,
		NegMinTTL: 5 * time.Second,
		NegMaxTTL: 10 * time.Minute,
		Now:       clk.Now,
	})
}

func query(name string, qtype uint16) *dns.Msg {
	m := new(dns.Msg)
	m.SetQuestion(name, qtype)
	return m
}

func rr(t testing.TB, s string) dns.RR {
	t.Helper()
	r, err := dns.NewRR(s)
	if err != nil {
		t.Fatalf("NewRR(%q): %v", s, err)
	}
	return r
}

func answer(t testing.TB, req *dns.Msg, rrs ...string) *dns.Msg {
	t.Helper()
	m := new(dns.Msg)
	m.SetReply(req)
	for _, s := range rrs {
		m.Answer = append(m.Answer, rr(t, s))
	}
	return m
}

func soa(t testing.TB, ttl, minttl uint32) dns.RR {
	return rr(t, fmt.Sprintf("example.com. %d IN SOA ns.example.com. hostmaster.example.com. 1 7200 3600 1209600 %d", ttl, minttl))
}

func ttls(m *dns.Msg) []uint32 {
	var out []uint32
	for _, sec := range [][]dns.RR{m.Answer, m.Ns, m.Extra} {
		for _, r := range sec {
			if r.Header().Rrtype != dns.TypeOPT {
				out = append(out, r.Header().Ttl)
			}
		}
	}
	return out
}

func mustGet(t *testing.T, c *Cache, req *dns.Msg) *dns.Msg {
	t.Helper()
	m, ok := c.Get(req)
	if !ok {
		t.Fatalf("Get(%s): miss, want hit", req.Question[0].Name)
	}
	return m
}

func mustMiss(t *testing.T, c *Cache, req *dns.Msg) {
	t.Helper()
	if _, ok := c.Get(req); ok {
		t.Fatalf("Get(%s): hit, want miss", req.Question[0].Name)
	}
}

func TestHitAndMiss(t *testing.T) {
	clk := newClock()
	c := newCache(clk)
	req := query("example.com.", dns.TypeA)

	mustMiss(t, c, req)
	c.Set(req, answer(t, req, "example.com. 300 IN A 192.0.2.1"))
	if c.Len() != 1 {
		t.Fatalf("Len = %d, want 1", c.Len())
	}

	req2 := query("example.com.", dns.TypeA)
	req2.Id = 4242
	got := mustGet(t, c, req2)
	if got.Id != 4242 {
		t.Errorf("Id = %d, want 4242", got.Id)
	}
	if len(got.Answer) != 1 || got.Answer[0].(*dns.A).A.String() != "192.0.2.1" {
		t.Errorf("Answer = %v", got.Answer)
	}
	if !got.Response {
		t.Error("Response bit not set")
	}

	mustMiss(t, c, query("example.com.", dns.TypeAAAA))
	mustMiss(t, c, query("example.org.", dns.TypeA))
}

func TestNotCacheableRequests(t *testing.T) {
	c := newCache(newClock())
	req := new(dns.Msg)
	c.Set(req, new(dns.Msg))
	if _, ok := c.Get(req); ok {
		t.Fatal("hit for request with no question")
	}
	req.Question = []dns.Question{
		{Name: "a.example.", Qtype: dns.TypeA, Qclass: dns.ClassINET},
		{Name: "b.example.", Qtype: dns.TypeA, Qclass: dns.ClassINET},
	}
	resp := new(dns.Msg)
	resp.SetReply(req)
	c.Set(req, resp)
	if c.Len() != 0 {
		t.Fatalf("Len = %d, want 0", c.Len())
	}
}

func TestTTLDecrement(t *testing.T) {
	clk := newClock()
	c := newCache(clk)
	req := query("example.com.", dns.TypeA)
	resp := answer(t, req, "example.com. 300 IN A 192.0.2.1", "example.com. 120 IN A 192.0.2.2")
	resp.Ns = []dns.RR{rr(t, "example.com. 600 IN NS ns.example.com.")}
	resp.Extra = []dns.RR{rr(t, "ns.example.com. 100 IN A 192.0.2.53")}
	c.Set(req, resp)

	// Entry TTL = 120 (min of answers); every RR is capped to that.
	if got, want := ttls(mustGet(t, c, req)), []uint32{120, 120, 120, 100}; !slices.Equal(got, want) {
		t.Errorf("TTLs at t=0: %v, want %v", got, want)
	}

	clk.Advance(30*time.Second + 500*time.Millisecond)
	if got, want := ttls(mustGet(t, c, req)), []uint32{90, 90, 90, 70}; !slices.Equal(got, want) {
		t.Errorf("TTLs at t=30.5s: %v, want %v", got, want)
	}

	clk.Advance(80 * time.Second) // t=110.5: extra RR (100) is past its own TTL but the entry is fresh
	if got, want := ttls(mustGet(t, c, req)), []uint32{10, 10, 10, 1}; !slices.Equal(got, want) {
		t.Errorf("TTLs at t=110.5s: %v, want %v", got, want)
	}

	clk.Advance(9 * time.Second) // t=119.5: still fresh, never below 1
	if got, want := ttls(mustGet(t, c, req)), []uint32{1, 1, 1, 1}; !slices.Equal(got, want) {
		t.Errorf("TTLs at t=119.5s: %v, want %v", got, want)
	}
}

func TestExpiry(t *testing.T) {
	clk := newClock()
	c := newCache(clk)
	req := query("example.com.", dns.TypeA)
	c.Set(req, answer(t, req, "example.com. 60 IN A 192.0.2.1"))

	clk.Advance(59 * time.Second)
	mustGet(t, c, req)
	clk.Advance(time.Second)
	mustMiss(t, c, req)
	if c.Len() != 0 {
		t.Fatalf("expired entry not removed, Len = %d", c.Len())
	}
}

func TestLookupStale(t *testing.T) {
	clk := newClock()
	c := New(Options{Size: 10, StaleFor: time.Hour, Now: clk.Now})
	q := query("example.com.", dns.TypeA)
	c.Set(q, answer(t, q, "example.com. 300 IN A 192.0.2.1"))

	clk.Advance(299 * time.Second)
	if _, expired, ok := c.Lookup(q); !ok || expired != -time.Second {
		t.Fatalf("fresh: expired = %v, ok = %v", expired, ok)
	}
	clk.Advance(time.Second) // exactly at expiry
	mustMiss(t, c, q)
	m, expired, ok := c.Lookup(q)
	if !ok || expired != 0 || !slices.Equal(ttls(m), []uint32{StaleTTL}) {
		t.Fatalf("stale: expired = %v, ok = %v, msg = %v", expired, ok, m)
	}
	clk.Advance(time.Hour)
	if _, _, ok := c.Lookup(q); ok || c.Len() != 0 {
		t.Fatalf("entry still there after StaleFor (ok = %v, len = %d)", ok, c.Len())
	}
}

// An answer that must not be cached still replaces an older cached one.
func TestUncacheableAnswerDropsStale(t *testing.T) {
	clk := newClock()
	c := New(Options{Size: 10, StaleFor: time.Hour, Now: clk.Now})
	q := query("example.com.", dns.TypeA)
	c.Set(q, answer(t, q, "example.com. 300 IN A 192.0.2.1"))
	clk.Advance(301 * time.Second)

	fail := answer(t, q)
	fail.Rcode = dns.RcodeServerFailure
	c.Set(q, fail)
	if _, _, ok := c.Lookup(q); !ok {
		t.Fatal("SERVFAIL removed the stale entry")
	}
	c.Set(q, answer(t, q, "example.com. 0 IN A 192.0.2.2"))
	if _, _, ok := c.Lookup(q); ok {
		t.Fatal("old answer is still served after a TTL 0 answer")
	}
}

func TestClampPositive(t *testing.T) {
	clk := newClock()
	c := newCache(clk)

	low := query("low.example.", dns.TypeA)
	c.Set(low, answer(t, low, "low.example. 2 IN A 192.0.2.1"))
	clk.Advance(5 * time.Second)
	// MinTTL=10s keeps it alive past its own 2s TTL; TTL floors at 1.
	if got := ttls(mustGet(t, c, low)); !slices.Equal(got, []uint32{1}) {
		t.Errorf("low TTLs = %v, want [1]", got)
	}
	clk.Advance(5 * time.Second)
	mustMiss(t, c, low)

	high := query("high.example.", dns.TypeA)
	c.Set(high, answer(t, high, "high.example. 86400 IN A 192.0.2.1"))
	if got := ttls(mustGet(t, c, high)); !slices.Equal(got, []uint32{3600}) {
		t.Errorf("high TTLs = %v, want [3600]", got)
	}
	clk.Advance(time.Hour - time.Second)
	mustGet(t, c, high)
	clk.Advance(time.Second)
	mustMiss(t, c, high)
}

func TestZeroTTLNotCachedWithoutMin(t *testing.T) {
	c := New(Options{Size: 10, Now: newClock().Now})
	req := query("zero.example.", dns.TypeA)
	c.Set(req, answer(t, req, "zero.example. 0 IN A 192.0.2.1"))
	if c.Len() != 0 {
		t.Fatalf("Len = %d, want 0", c.Len())
	}
}

func TestNXDomainWithSOA(t *testing.T) {
	clk := newClock()
	c := newCache(clk)
	req := query("nope.example.com.", dns.TypeA)
	resp := new(dns.Msg)
	resp.SetRcode(req, dns.RcodeNameError)
	resp.Ns = []dns.RR{soa(t, 3600, 60)} // RFC 2308: min(3600, 60) = 60
	c.Set(req, resp)

	got := mustGet(t, c, req)
	if got.Rcode != dns.RcodeNameError {
		t.Errorf("Rcode = %s", dns.RcodeToString[got.Rcode])
	}
	if g := ttls(got); !slices.Equal(g, []uint32{60}) {
		t.Errorf("SOA TTL = %v, want [60]", g)
	}
	clk.Advance(59 * time.Second)
	mustGet(t, c, req)
	clk.Advance(time.Second)
	mustMiss(t, c, req)
}

func TestNegativeClamp(t *testing.T) {
	clk := newClock()
	c := newCache(clk)

	// Above NegMaxTTL (10m).
	big := query("big.example.com.", dns.TypeA)
	resp := new(dns.Msg)
	resp.SetRcode(big, dns.RcodeNameError)
	resp.Ns = []dns.RR{soa(t, 86400, 86400)}
	c.Set(big, resp)

	// Below NegMinTTL (5s).
	small := query("small.example.com.", dns.TypeA)
	resp = new(dns.Msg)
	resp.SetRcode(small, dns.RcodeNameError)
	resp.Ns = []dns.RR{soa(t, 1, 300)}
	c.Set(small, resp)

	// No SOA: NegMinTTL.
	nosoa := query("nosoa.example.com.", dns.TypeA)
	resp = new(dns.Msg)
	resp.SetRcode(nosoa, dns.RcodeNameError)
	c.Set(nosoa, resp)

	if g := ttls(mustGet(t, c, big)); !slices.Equal(g, []uint32{600}) {
		t.Errorf("big SOA TTL = %v, want [600]", g)
	}
	clk.Advance(4 * time.Second)
	mustGet(t, c, small)
	mustGet(t, c, nosoa)
	clk.Advance(time.Second)
	mustMiss(t, c, small)
	mustMiss(t, c, nosoa)
	clk.Advance(10*time.Minute - 5*time.Second - time.Second)
	mustGet(t, c, big)
	clk.Advance(time.Second)
	mustMiss(t, c, big)
}

func TestNODATA(t *testing.T) {
	clk := newClock()
	c := newCache(clk)
	req := query("example.com.", dns.TypeAAAA)
	resp := new(dns.Msg)
	resp.SetReply(req)
	resp.Ns = []dns.RR{soa(t, 120, 300)} // min = 120
	c.Set(req, resp)

	got := mustGet(t, c, req)
	if got.Rcode != dns.RcodeSuccess || len(got.Answer) != 0 {
		t.Errorf("got rcode %d, %d answers", got.Rcode, len(got.Answer))
	}
	clk.Advance(119 * time.Second)
	mustGet(t, c, req)
	clk.Advance(time.Second)
	mustMiss(t, c, req)
}

func TestNotCached(t *testing.T) {
	c := newCache(newClock())
	cases := map[string]func(req *dns.Msg) *dns.Msg{
		"servfail": func(req *dns.Msg) *dns.Msg {
			m := new(dns.Msg)
			return m.SetRcode(req, dns.RcodeServerFailure)
		},
		"refused": func(req *dns.Msg) *dns.Msg {
			m := new(dns.Msg)
			return m.SetRcode(req, dns.RcodeRefused)
		},
		"formerr": func(req *dns.Msg) *dns.Msg {
			m := new(dns.Msg)
			return m.SetRcode(req, dns.RcodeFormatError)
		},
		"truncated": func(req *dns.Msg) *dns.Msg {
			m := answer(t, req, req.Question[0].Name+" 300 IN A 192.0.2.1")
			m.Truncated = true
			return m
		},
		"wrong name": func(req *dns.Msg) *dns.Msg {
			return answer(t, query("other.example.", dns.TypeA), "other.example. 300 IN A 192.0.2.1")
		},
		"wrong type": func(req *dns.Msg) *dns.Msg {
			return answer(t, query(req.Question[0].Name, dns.TypeAAAA), req.Question[0].Name+" 300 IN AAAA 2001:db8::1")
		},
		"no question": func(req *dns.Msg) *dns.Msg {
			m := answer(t, req, req.Question[0].Name+" 300 IN A 192.0.2.1")
			m.Question = nil
			return m
		},
	}
	for name, mk := range cases {
		t.Run(name, func(t *testing.T) {
			req := query("example.com.", dns.TypeA)
			c.Set(req, mk(req))
			mustMiss(t, c, req)
			if c.Len() != 0 {
				t.Fatalf("Len = %d, want 0", c.Len())
			}
		})
	}
}

func TestCaseInsensitiveKeyKeepsClientCase(t *testing.T) {
	c := newCache(newClock())
	req := query("Example.COM.", dns.TypeA)
	c.Set(req, answer(t, req, "Example.COM. 300 IN A 192.0.2.1"))

	req2 := query("eXaMpLe.CoM.", dns.TypeA)
	got := mustGet(t, c, req2)
	if got.Question[0].Name != "eXaMpLe.CoM." {
		t.Errorf("Question name = %q, want client's case", got.Question[0].Name)
	}
	if c.Len() != 1 {
		t.Errorf("Len = %d, want 1", c.Len())
	}

	// A response echoing a differently-cased question still matches.
	req3 := query("FOO.example.", dns.TypeA)
	c.Set(req3, answer(t, query("foo.EXAMPLE.", dns.TypeA), "foo.example. 300 IN A 192.0.2.2"))
	mustGet(t, c, query("foo.example.", dns.TypeA))
}

func TestDOBitSeparatesEntries(t *testing.T) {
	c := newCache(newClock())
	plain := query("example.com.", dns.TypeA)
	do := query("example.com.", dns.TypeA)
	do.SetEdns0(1232, true)

	c.Set(plain, answer(t, plain, "example.com. 300 IN A 192.0.2.1"))
	mustMiss(t, c, do)

	c.Set(do, answer(t, do, "example.com. 300 IN A 192.0.2.2"))
	if c.Len() != 2 {
		t.Fatalf("Len = %d, want 2", c.Len())
	}
	if a := mustGet(t, c, plain).Answer[0].(*dns.A).A.String(); a != "192.0.2.1" {
		t.Errorf("plain answer = %s", a)
	}
	if a := mustGet(t, c, do).Answer[0].(*dns.A).A.String(); a != "192.0.2.2" {
		t.Errorf("DO answer = %s", a)
	}

	// EDNS without DO shares the plain entry.
	noDO := query("example.com.", dns.TypeA)
	noDO.SetEdns0(4096, false)
	mustGet(t, c, noDO)

	// CD bit is part of the key too.
	cd := query("example.com.", dns.TypeA)
	cd.CheckingDisabled = true
	mustMiss(t, c, cd)
}

func TestLRUEviction(t *testing.T) {
	c := New(Options{Size: 3, MinTTL: time.Minute, Now: newClock().Now})
	reqs := make([]*dns.Msg, 5)
	for i := range reqs {
		name := fmt.Sprintf("h%d.example.", i)
		reqs[i] = query(name, dns.TypeA)
	}
	set := func(i int) {
		c.Set(reqs[i], answer(t, reqs[i], reqs[i].Question[0].Name+" 300 IN A 192.0.2.1"))
	}
	set(0)
	set(1)
	set(2)
	mustGet(t, c, reqs[0]) // order (MRU first): 0 2 1
	set(3)                 // evicts 1
	mustMiss(t, c, reqs[1])
	set(2) // re-set refreshes 2: order 2 3 0
	set(4) // evicts 0
	mustMiss(t, c, reqs[0])
	for _, i := range []int{2, 3, 4} {
		mustGet(t, c, reqs[i])
	}
	if c.Len() != 3 {
		t.Fatalf("Len = %d, want 3", c.Len())
	}
}

func TestReturnedCopyIsIndependent(t *testing.T) {
	c := newCache(newClock())
	req := query("example.com.", dns.TypeA)
	resp := answer(t, req, "example.com. 300 IN A 192.0.2.1")
	c.Set(req, resp)

	// Mutating the caller's original after Set must not affect the cache.
	resp.Answer[0].(*dns.A).A = net.IPv4(203, 0, 113, 9)
	resp.Answer[0].Header().Ttl = 7

	got := mustGet(t, c, req)
	got.Answer[0].(*dns.A).A[len(got.Answer[0].(*dns.A).A)-1] = 99
	got.Answer[0].Header().Ttl = 1
	got.Answer = append(got.Answer, rr(t, "example.com. 300 IN A 192.0.2.77"))
	got.Question[0].Name = "mutated."
	got.Rcode = dns.RcodeServerFailure

	again := mustGet(t, c, req)
	if len(again.Answer) != 1 {
		t.Fatalf("answers = %d, want 1", len(again.Answer))
	}
	a := again.Answer[0].(*dns.A)
	if a.A.String() != "192.0.2.1" || a.Hdr.Ttl != 300 {
		t.Errorf("cached answer changed: %v", a)
	}
	if again.Rcode != dns.RcodeSuccess || again.Question[0].Name != "example.com." {
		t.Errorf("cached header changed: rcode=%d q=%s", again.Rcode, again.Question[0].Name)
	}
	if req.Question[0].Name != "example.com." {
		t.Errorf("request question mutated through response: %s", req.Question[0].Name)
	}
}

func TestEDNSMirroring(t *testing.T) {
	c := newCache(newClock())
	req := query("example.com.", dns.TypeA)
	req.SetEdns0(1232, true)
	resp := answer(t, req, "example.com. 300 IN A 192.0.2.1")
	up := new(dns.OPT)
	up.Hdr.Name = "."
	up.Hdr.Rrtype = dns.TypeOPT
	up.SetUDPSize(4096)
	up.SetDo()
	up.Option = []dns.EDNS0{&dns.EDNS0_PADDING{Padding: make([]byte, 16)}}
	resp.Extra = append(resp.Extra, up)
	c.Set(req, resp)

	// A client with EDNS gets an OPT mirroring its own, not the upstream's.
	got := mustGet(t, c, req)
	opt := got.IsEdns0()
	if opt == nil {
		t.Fatal("no OPT in response to EDNS request")
	}
	if opt.UDPSize() != 1232 || !opt.Do() || len(opt.Option) != 0 {
		t.Errorf("OPT = size %d do %v opts %d, want 1232 true 0", opt.UDPSize(), opt.Do(), len(opt.Option))
	}
	if n := countOPT(got); n != 1 {
		t.Errorf("OPT count = %d, want 1", n)
	}

	// Same key with a tiny advertised buffer: the mirrored UDP size is floored at 512.
	small := query("example.com.", dns.TypeA)
	small.SetEdns0(100, true)
	if opt := mustGet(t, c, small).IsEdns0(); opt == nil || opt.UDPSize() != dns.MinMsgSize {
		t.Errorf("small OPT = %v, want UDP size %d", opt, dns.MinMsgSize)
	}

	// A client without EDNS gets no OPT.
	plainReq := query("example.org.", dns.TypeA)
	plainResp := answer(t, plainReq, "example.org. 300 IN A 192.0.2.2")
	plainResp.Extra = append(plainResp.Extra, dns.Copy(up))
	c.Set(plainReq, plainResp)
	if n := countOPT(mustGet(t, c, plainReq)); n != 0 {
		t.Errorf("OPT count for non-EDNS client = %d, want 0", n)
	}
}

func countOPT(m *dns.Msg) int {
	n := 0
	for _, r := range m.Extra {
		if r.Header().Rrtype == dns.TypeOPT {
			n++
		}
	}
	return n
}

func TestPurge(t *testing.T) {
	c := newCache(newClock())
	for i := range 10 {
		req := query(fmt.Sprintf("h%d.example.", i), dns.TypeA)
		c.Set(req, answer(t, req, req.Question[0].Name+" 300 IN A 192.0.2.1"))
	}
	if c.Len() != 10 {
		t.Fatalf("Len = %d, want 10", c.Len())
	}
	c.Purge()
	if c.Len() != 0 {
		t.Fatalf("Len after Purge = %d, want 0", c.Len())
	}
	mustMiss(t, c, query("h0.example.", dns.TypeA))
	req := query("h0.example.", dns.TypeA)
	c.Set(req, answer(t, req, "h0.example. 300 IN A 192.0.2.1"))
	mustGet(t, c, req)
}

func TestDefaultsAndRealClock(t *testing.T) {
	c := New(Options{})
	if c.opts.Size != DefaultSize {
		t.Errorf("Size = %d, want %d", c.opts.Size, DefaultSize)
	}
	req := query("example.com.", dns.TypeA)
	c.Set(req, answer(t, req, "example.com. 300 IN A 192.0.2.1"))
	mustGet(t, c, req)
}

func TestConcurrent(t *testing.T) {
	clk := newClock()
	c := New(Options{Size: 64, MinTTL: time.Second, MaxTTL: time.Minute, NegMinTTL: time.Second, Now: clk.Now})
	const names = 200
	reqs := make([]*dns.Msg, names)
	resps := make([]*dns.Msg, names)
	for i := range names {
		reqs[i] = query(fmt.Sprintf("h%d.example.", i), dns.TypeA)
		reqs[i].SetEdns0(1232, i%2 == 0)
		resps[i] = answer(t, reqs[i], fmt.Sprintf("h%d.example. %d IN A 192.0.2.%d", i, 5+i%60, i%250))
	}

	var hits atomic.Int64
	var wg sync.WaitGroup
	for g := range 16 {
		wg.Go(func() {
			for n := range 2000 {
				i := (g*7919 + n*31) % names
				switch n % 10 {
				case 0, 1:
					c.Set(reqs[i], resps[i])
				case 2:
					clk.Advance(100 * time.Millisecond)
				case 3:
					if n%500 == 3 {
						c.Purge()
					}
					_ = c.Len()
				default:
					r := reqs[i].Copy()
					r.Id = uint16(n)
					if m, ok := c.Get(r); ok {
						hits.Add(1)
						if m.Id != r.Id || m.Question[0].Name != r.Question[0].Name {
							t.Errorf("bad hit: id %d q %s", m.Id, m.Question[0].Name)
						}
						m.Answer[0].Header().Ttl = 0 // mutate the private copy
					}
				}
			}
		})
	}
	wg.Wait()
	if c.Len() > 64 {
		t.Errorf("Len = %d exceeds Size 64", c.Len())
	}
	if hits.Load() == 0 {
		t.Error("no cache hits during stress test")
	}
}

func BenchmarkGetHit(b *testing.B) {
	c := New(Options{Size: 1024, MinTTL: time.Minute, MaxTTL: time.Hour})
	req := query("www.example.com.", dns.TypeA)
	req.SetEdns0(1232, false)
	c.Set(req, answer(b, req,
		"www.example.com. 300 IN CNAME cdn.example.net.",
		"cdn.example.net. 60 IN A 192.0.2.1",
		"cdn.example.net. 60 IN A 192.0.2.2",
	))
	b.ReportAllocs()
	for b.Loop() {
		if _, ok := c.Get(req); !ok {
			b.Fatal("miss")
		}
	}
}

func BenchmarkGetHitParallel(b *testing.B) {
	c := New(Options{Size: 1024, MinTTL: time.Minute, MaxTTL: time.Hour})
	req := query("www.example.com.", dns.TypeA)
	c.Set(req, answer(b, req, "www.example.com. 300 IN A 192.0.2.1"))
	b.ReportAllocs()
	b.RunParallel(func(pb *testing.PB) {
		for pb.Next() {
			if _, ok := c.Get(req); !ok {
				b.Fatal("miss")
			}
		}
	})
}
