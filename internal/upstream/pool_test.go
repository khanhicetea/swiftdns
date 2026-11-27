package upstream

import (
	"context"
	"errors"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/miekg/dns"
)

// fakeResolver answers after delay with rcode, or fails with err.
type fakeResolver struct {
	name  string
	delay time.Duration
	rcode int
	err   error
	hang  bool // block until ctx is done
	calls atomic.Int32
}

func (f *fakeResolver) Name() string { return f.name }

func (f *fakeResolver) Exchange(ctx context.Context, req *dns.Msg) (*dns.Msg, error) {
	f.calls.Add(1)
	if f.hang {
		<-ctx.Done()
		return nil, ctx.Err()
	}
	select {
	case <-time.After(f.delay):
	case <-ctx.Done():
		return nil, ctx.Err()
	}
	if f.err != nil {
		return nil, f.err
	}
	m := new(dns.Msg)
	m.SetRcode(req, f.rcode)
	return m, nil
}

func statByName(p *Pool, name string) Stat {
	for _, s := range p.Stats() {
		if s.Name == name {
			return s
		}
	}
	return Stat{}
}

func TestPoolFailover(t *testing.T) {
	bad := &fakeResolver{name: "bad", err: errors.New("boom")}
	good := &fakeResolver{name: "good", delay: time.Millisecond}
	p := NewPool(bad, good)

	for range 20 {
		req := query("example.com", dns.TypeA)
		resp, err := p.Exchange(t.Context(), req)
		if err != nil {
			t.Fatal(err)
		}
		if resp.Id != req.Id || resp.Rcode != dns.RcodeSuccess {
			t.Fatalf("resp = %v", resp)
		}
	}
	if bs := statByName(p, "bad"); bs.Errors != uint64(bad.calls.Load()) || bs.Errors == 0 {
		t.Errorf("bad stats = %+v, calls %d", bs, bad.calls.Load())
	}
	if gs := statByName(p, "good"); gs.Errors != 0 || gs.Queries != 20 {
		t.Errorf("good stats = %+v", gs)
	}
	if b, g := statByName(p, "bad").EWMA, statByName(p, "good").EWMA; b <= g {
		t.Errorf("failing upstream EWMA %v should exceed healthy %v", b, g)
	}
}

func TestPoolServfailFailover(t *testing.T) {
	for _, rcode := range []int{dns.RcodeServerFailure, dns.RcodeRefused} {
		sf := &fakeResolver{name: "sf", rcode: rcode}
		good := &fakeResolver{name: "good", delay: 2 * time.Millisecond}
		p := NewPool(sf, good)
		for range 20 {
			resp, err := p.Exchange(t.Context(), query("example.com", dns.TypeA))
			if err != nil || resp.Rcode != dns.RcodeSuccess {
				t.Fatalf("rcode %d: resp=%v err=%v", rcode, resp, err)
			}
		}
		// sf is unmeasured at first, so it is tried before good at least once.
		if st := statByName(p, "sf"); st.Errors == 0 || st.Errors != uint64(sf.calls.Load()) {
			t.Errorf("rcode %d: sf stats = %+v, calls %d", rcode, st, sf.calls.Load())
		}
	}
}

func TestPoolNXDOMAINIsAnswer(t *testing.T) {
	nx := &fakeResolver{name: "nx", rcode: dns.RcodeNameError}
	p := NewPool(nx)
	resp, err := p.Exchange(t.Context(), query("nope.example", dns.TypeA))
	if err != nil || resp.Rcode != dns.RcodeNameError {
		t.Fatalf("resp=%v err=%v", resp, err)
	}
	if st := p.Stats()[0]; st.Errors != 0 || st.Queries != 1 {
		t.Errorf("stats = %+v", st)
	}
}

func TestPoolAllFail(t *testing.T) {
	a := &fakeResolver{name: "a", err: errors.New("a down")}
	b := &fakeResolver{name: "b", rcode: dns.RcodeServerFailure}
	p := NewPool(a, b)
	_, err := p.Exchange(t.Context(), query("example.com", dns.TypeA))
	if err == nil {
		t.Fatal("want error")
	}
	rerr, ok := errors.AsType[*RcodeError](err)
	if !ok || rerr.Rcode != dns.RcodeServerFailure || rerr.Msg == nil {
		t.Errorf("err = %v, want an *RcodeError inside", err)
	}
	if a.calls.Load() != 1 || b.calls.Load() != 1 {
		t.Errorf("calls a=%d b=%d, want 1 each", a.calls.Load(), b.calls.Load())
	}

	if _, err := NewPool().Exchange(t.Context(), query("x", dns.TypeA)); !errors.Is(err, ErrNoUpstreams) {
		t.Errorf("empty pool err = %v", err)
	}
}

func TestPoolPrefersFaster(t *testing.T) {
	slow := &fakeResolver{name: "slow", delay: 20 * time.Millisecond}
	fast := &fakeResolver{name: "fast", delay: time.Millisecond}
	p := NewPool(slow, fast)
	p.Warmup(t.Context())
	if slow.calls.Load() != 1 || fast.calls.Load() != 1 {
		t.Fatalf("warmup calls slow=%d fast=%d", slow.calls.Load(), fast.calls.Load())
	}
	for _, s := range p.Stats() {
		if s.EWMA == 0 || s.Queries != 1 {
			t.Fatalf("warmup did not seed %+v", s)
		}
	}

	const n = 200
	for range n {
		if _, err := p.Exchange(t.Context(), query("example.com", dns.TypeA)); err != nil {
			t.Fatal(err)
		}
	}
	got := fast.calls.Load() - 1
	// Expected share is ~97.5% (95% P2C + half of the 5% exploration).
	if got < n*85/100 {
		t.Errorf("fast upstream got %d/%d queries", got, n)
	}
	// Exploration should still occasionally probe the slow one.
	if slow.calls.Load() == 1 {
		t.Log("slow upstream was never explored (possible but unlikely)")
	}
}

func TestPoolRespectsDeadline(t *testing.T) {
	a := &fakeResolver{name: "a", hang: true}
	b := &fakeResolver{name: "b", hang: true}
	p := NewPool(a, b)
	ctx, cancel := context.WithTimeout(t.Context(), 50*time.Millisecond)
	defer cancel()
	start := time.Now()
	if _, err := p.Exchange(ctx, query("example.com", dns.TypeA)); err == nil {
		t.Fatal("want error")
	}
	if el := time.Since(start); el > 500*time.Millisecond {
		t.Errorf("took %v", el)
	}
	// The second upstream is not tried once the deadline has passed.
	if total := a.calls.Load() + b.calls.Load(); total != 1 {
		t.Errorf("tried %d upstreams after deadline, want 1", total)
	}
}

func TestPoolCallerCancelNotPenalized(t *testing.T) {
	a := &fakeResolver{name: "a", hang: true}
	p := NewPool(a)
	ctx, cancel := context.WithCancel(t.Context())
	time.AfterFunc(20*time.Millisecond, cancel)
	if _, err := p.Exchange(ctx, query("example.com", dns.TypeA)); err == nil {
		t.Fatal("want error")
	}
	if st := p.Stats()[0]; st.Errors != 0 || st.Queries != 0 || st.EWMA != 0 {
		t.Errorf("caller cancel recorded as upstream failure: %+v", st)
	}
}

func TestPoolConcurrent(t *testing.T) {
	rs := []*fakeResolver{
		{name: "a"},
		{name: "b", err: errors.New("flaky")},
		{name: "c", rcode: dns.RcodeServerFailure},
		{name: "d", delay: time.Millisecond},
	}
	p := NewPool(rs[0], rs[1], rs[2], rs[3])
	var wg sync.WaitGroup
	for range 16 {
		wg.Go(func() {
			for range 50 {
				if _, err := p.Exchange(t.Context(), query("example.com", dns.TypeA)); err != nil {
					t.Error(err)
					return
				}
				_ = p.Stats()
			}
		})
	}
	wg.Wait()
	var total uint64
	for i, s := range p.Stats() {
		if s.Queries != uint64(rs[i].calls.Load()) {
			t.Errorf("%s: Queries %d != calls %d", s.Name, s.Queries, rs[i].calls.Load())
		}
		total += s.Queries - s.Errors
	}
	if total != 16*50 {
		t.Errorf("successful queries = %d, want %d", total, 16*50)
	}
}

func TestEWMA(t *testing.T) {
	var m member
	m.observe(100*time.Millisecond, false)
	if got := time.Duration(m.ewma.Load()); got != 100*time.Millisecond {
		t.Fatalf("first sample: %v", got)
	}
	m.observe(0, false)
	if got := time.Duration(m.ewma.Load()); got != 70*time.Millisecond {
		t.Fatalf("after 0 sample: %v, want 70ms", got)
	}
	m.observe(0, true)
	want := time.Duration(0.3*float64(failPenalty) + 0.7*float64(70*time.Millisecond))
	if got := time.Duration(m.ewma.Load()); got != want {
		t.Fatalf("after failure: %v, want %v", got, want)
	}
	if m.queries.Load() != 3 || m.errors.Load() != 1 {
		t.Fatalf("counters q=%d e=%d", m.queries.Load(), m.errors.Load())
	}
}
