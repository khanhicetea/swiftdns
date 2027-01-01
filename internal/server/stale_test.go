package server

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/khanhicetea/swiftdns/internal/cache"
	"github.com/khanhicetea/swiftdns/internal/upstream"
	"github.com/miekg/dns"
)

// downUpstream fails every query once down is set.
type downUpstream struct {
	*fakeUpstream
	down bool
}

func (d *downUpstream) Exchange(ctx context.Context, req *dns.Msg) (*dns.Msg, error) {
	if d.down {
		return nil, errors.New("offline")
	}
	return d.fakeUpstream.Exchange(ctx, req)
}

// staleServer has a cache on a fake clock. Entries of plain.example. and
// cf.example. live 1h.
func staleServer(up upstream.Resolver, now *time.Time) *Server {
	return New(Options{
		Upstream: up,
		Cache: cache.New(cache.Options{NegMinTTL: time.Minute, StaleFor: 24 * time.Hour,
			Now: func() time.Time { return *now }}),
		ServeStale: time.Hour, ServeStaleOnError: 24 * time.Hour,
		Logger: quiet,
	})
}

func waitRefreshed(t *testing.T, s *Server) {
	t.Helper()
	for deadline := time.Now().Add(5 * time.Second); ; time.Sleep(time.Millisecond) {
		running := false
		s.refreshes.Range(func(any, any) bool { running = true; return false })
		if !running {
			return
		}
		if time.Now().After(deadline) {
			t.Fatal("refresh did not finish")
		}
	}
}

func TestServeStaleAndRefresh(t *testing.T) {
	now := time.Now()
	up := &fakeUpstream{}
	s := staleServer(up, &now)
	q := query("plain.example.", dns.TypeA, 0)
	s.Resolve(t.Context(), q)
	now = now.Add(90 * time.Minute) // expired 30 minutes ago

	gate := up.hold()
	for range 3 { // answered although the upstream hangs
		r, src := s.Resolve(t.Context(), q)
		if src != SrcStale || len(r.Answer) != 1 || r.Answer[0].Header().Ttl != cache.StaleTTL {
			t.Fatalf("src = %s, answer = %v", src, r.Answer)
		}
	}
	close(gate)
	waitRefreshed(t, s)
	if n := up.calls.Load(); n != 2 {
		t.Errorf("upstream calls = %d, want 2 (one refresh for 3 stale answers)", n)
	}
	if _, src := s.Resolve(t.Context(), q); src != SrcCache {
		t.Errorf("after refresh src = %s, want cache", src)
	}
	if st := s.Stats(); st.Stale != 3 || st.CacheHits != 1 {
		t.Errorf("stats = %+v", st)
	}
}

func TestStaleOnlyForRecentAddressAnswers(t *testing.T) {
	for _, c := range []struct {
		name  string
		qtype uint16
		age   time.Duration
	}{
		{"plain.example.", dns.TypeA, 3 * time.Hour},        // expired too long ago
		{"big.example.", dns.TypeTXT, 10 * time.Minute},     // not an address type
		{"missing.example.", dns.TypeA, 10 * time.Minute},   // NXDOMAIN
		{"plain.example.", dns.TypeHTTPS, 10 * time.Minute}, // NODATA
	} {
		now := time.Now()
		s := staleServer(&fakeUpstream{}, &now)
		q := query(c.name, c.qtype, 0)
		s.Resolve(t.Context(), q)
		now = now.Add(c.age)
		if _, src := s.Resolve(t.Context(), q); src != SrcUpstream {
			t.Errorf("%s %s: src = %s, want upstream", c.name, dns.TypeToString[c.qtype], src)
		}
	}
}

func TestStaleWhenUpstreamsFail(t *testing.T) {
	now := time.Now()
	up := &downUpstream{fakeUpstream: &fakeUpstream{}}
	s := staleServer(up, &now)
	q := query("plain.example.", dns.TypeA, 0)
	s.Resolve(t.Context(), q)

	up.down = true
	now = now.Add(20 * time.Hour) // expired 19h ago
	if r, src := s.Resolve(t.Context(), q); src != SrcStale || len(r.Answer) != 1 {
		t.Errorf("src = %s, answer = %v; want stale", src, r.Answer)
	}
	now = now.Add(6 * time.Hour) // expired 25h ago
	if r, src := s.Resolve(t.Context(), q); src != SrcError || r.Rcode != dns.RcodeServerFailure {
		t.Errorf("src = %s, rcode = %d; want SERVFAIL", src, r.Rcode)
	}
}

// A hanging upstream must not hold the client until its own timeout.
func TestStaleWhenUpstreamsHang(t *testing.T) {
	now := time.Now()
	up := &fakeUpstream{}
	s := staleServer(up, &now)
	q := query("plain.example.", dns.TypeA, 0)
	s.Resolve(t.Context(), q)
	now = now.Add(20 * time.Hour)
	defer close(up.hold())

	start := time.Now()
	_, src := s.Resolve(t.Context(), q)
	if d := time.Since(start); src != SrcStale || d > staleWait+time.Second {
		t.Errorf("src = %s after %v, want stale after %v", src, d, staleWait)
	}
}
