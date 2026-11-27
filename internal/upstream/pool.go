package upstream

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"math/rand/v2"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	"github.com/miekg/dns"
)

const (
	// ewmaAlpha weights the newest latency sample.
	ewmaAlpha = 0.3
	// failPenalty is added to the elapsed time of a failed query before it is
	// fed into the EWMA, so a failing upstream quickly loses preference.
	failPenalty = 500 * time.Millisecond
	// exploreProb is the chance of picking a uniformly random first upstream
	// instead of the power-of-two-choices winner, so stale estimates refresh.
	exploreProb = 0.05
)

// ErrNoUpstreams is returned by a Pool with no resolvers.
var ErrNoUpstreams = errors.New("upstream: pool has no resolvers")

// Stat is a snapshot of one pool member's health.
type Stat struct {
	Name    string
	EWMA    time.Duration // 0 until the first query completes
	Queries uint64
	Errors  uint64
}

type member struct {
	r       Resolver
	ewma    atomic.Int64 // nanoseconds; 0 = no sample yet
	queries atomic.Uint64
	errors  atomic.Uint64
}

// observe folds one sample into the EWMA. Failed queries count as errors and
// carry failPenalty on top of their elapsed time.
func (m *member) observe(elapsed time.Duration, failed bool) {
	m.queries.Add(1)
	if failed {
		m.errors.Add(1)
		elapsed += failPenalty
	}
	sample := max(int64(elapsed), 1) // keep 0 reserved for "unmeasured"
	for {
		old := m.ewma.Load()
		next := sample
		if old != 0 {
			next = max(int64(ewmaAlpha*float64(sample)+(1-ewmaAlpha)*float64(old)), 1)
		}
		if m.ewma.CompareAndSwap(old, next) {
			return
		}
	}
}

// Pool load-balances queries over several resolvers by latency and fails over
// on errors. Safe for concurrent use.
//
// Selection: the first upstream is chosen by power-of-two-choices on the EWMA
// latency (lower wins; an unmeasured upstream counts as fastest so it gets
// measured), or, with 5% probability, uniformly at random. On error the
// remaining upstreams are tried in EWMA order, all within the caller's ctx.
// SERVFAIL and REFUSED replies count as errors; NXDOMAIN is a valid answer.
type Pool struct {
	members []*member
}

var _ Resolver = (*Pool)(nil)

// NewPool returns a pool over rs, in the given order (which Stats keeps).
func NewPool(rs ...Resolver) *Pool {
	p := &Pool{members: make([]*member, len(rs))}
	for i, r := range rs {
		p.members[i] = &member{r: r}
	}
	return p
}

// Name returns "pool".
func (p *Pool) Name() string { return "pool" }

// Stats returns a snapshot per upstream, in NewPool order.
func (p *Pool) Stats() []Stat {
	out := make([]Stat, len(p.members))
	for i, m := range p.members {
		out[i] = Stat{
			Name:    m.r.Name(),
			EWMA:    time.Duration(m.ewma.Load()),
			Queries: m.queries.Load(),
			Errors:  m.errors.Load(),
		}
	}
	return out
}

// Exchange resolves req on the preferred upstream and fails over to the others
// on error. req is never modified (members must not modify it either; all
// resolvers in this package comply). The reply's Id equals req.Id.
//
// If every upstream fails, the error joins each upstream's error; an upstream
// that answered SERVFAIL/REFUSED contributes an *RcodeError, which carries
// the reply.
func (p *Pool) Exchange(ctx context.Context, req *dns.Msg) (*dns.Msg, error) {
	if len(p.members) == 0 {
		return nil, ErrNoUpstreams
	}
	var errs []error
	for _, m := range p.order() {
		if err := ctx.Err(); err != nil {
			errs = append(errs, context.Cause(ctx))
			break
		}
		resp, err := p.try(ctx, m, req)
		if err == nil {
			return resp, nil
		}
		errs = append(errs, err)
	}
	return nil, fmt.Errorf("upstream: all upstreams failed: %w", errors.Join(errs...))
}

// try runs one exchange on m and records the outcome.
func (p *Pool) try(ctx context.Context, m *member, req *dns.Msg) (*dns.Msg, error) {
	start := time.Now()
	resp, err := m.r.Exchange(ctx, req)
	elapsed := time.Since(start)
	if err == nil && resp == nil {
		err = fmt.Errorf("upstream %s: nil response", m.r.Name())
	}
	if err == nil && isFailureRcode(resp.Rcode) {
		err = &RcodeError{Upstream: m.r.Name(), Rcode: resp.Rcode, Msg: resp}
	}
	if err != nil && errors.Is(ctx.Err(), context.Canceled) {
		// The caller gave up; that says nothing about the upstream.
		return nil, err
	}
	m.observe(elapsed, err != nil)
	if err != nil {
		return nil, err
	}
	return resp, nil
}

// order returns the members to try: the chosen first one, then the rest by
// ascending EWMA.
func (p *Pool) order() []*member {
	n := len(p.members)
	if n == 1 {
		return p.members
	}
	// Snapshot the EWMAs so sorting sees consistent values.
	type cand struct {
		m    *member
		ewma int64
	}
	cands := make([]cand, n)
	for i, m := range p.members {
		cands[i] = cand{m, m.ewma.Load()}
	}

	var first int
	if rand.Float64() < exploreProb {
		first = rand.IntN(n)
	} else {
		a := rand.IntN(n)
		b := rand.IntN(n - 1)
		if b >= a {
			b++ // distinct from a
		}
		first = a
		if cands[b].ewma < cands[a].ewma {
			first = b
		}
	}

	out := make([]*member, 0, n)
	out = append(out, cands[first].m)
	rest := slices.Delete(cands, first, first+1)
	slices.SortStableFunc(rest, func(x, y cand) int { return cmp.Compare(x.ewma, y.ewma) })
	for _, c := range rest {
		out = append(out, c.m)
	}
	return out
}

// Warmup sends one ". NS" query to every upstream concurrently, which opens
// their HTTP/2 connections and seeds the latency estimates. It returns when
// all queries finish or ctx ends.
func (p *Pool) Warmup(ctx context.Context) {
	var wg sync.WaitGroup
	for _, m := range p.members {
		wg.Go(func() {
			req := new(dns.Msg)
			req.SetQuestion(".", dns.TypeNS)
			_, _ = p.try(ctx, m, req)
		})
	}
	wg.Wait()
}
