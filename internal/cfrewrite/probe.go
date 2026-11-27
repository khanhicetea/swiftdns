package cfrewrite

import (
	"cmp"
	"context"
	"crypto/tls"
	"net"
	"net/netip"
	"slices"
	"sync"
	"time"
)

// tlsDial does one TCP+TLS handshake to addr:443 with host as SNI, verifying
// the certificate, so the IP must really serve that zone.
func tlsDial(ctx context.Context, addr netip.Addr, host string) (time.Duration, error) {
	d := tls.Dialer{
		NetDialer: &net.Dialer{Timeout: dialTimeout},
		Config:    &tls.Config{ServerName: host},
	}
	start := time.Now()
	conn, err := d.DialContext(ctx, "tcp", netip.AddrPortFrom(addr, 443).String())
	if err != nil {
		return 0, err
	}
	elapsed := time.Since(start)
	_ = conn.Close()
	return elapsed, nil
}

// measure does up to n handshakes to addr, rotating through the probe hosts.
func (r *Rewriter) measure(ctx context.Context, addr netip.Addr, n int) ProbeResult {
	res := ProbeResult{Addr: addr}
	var total time.Duration
	for i := range n {
		if i > 0 && r.gap > 0 {
			select {
			case <-ctx.Done():
			case <-time.After(r.gap):
			}
		}
		if ctx.Err() != nil {
			break
		}
		res.N++
		d, err := r.dial(ctx, addr, r.hosts[i%len(r.hosts)])
		if err != nil {
			res.Fails++
			total += failPenalty
		} else {
			total += d
		}
	}
	if res.N == 0 {
		res.Score = failPenalty
	} else {
		res.Score = total / time.Duration(res.N)
	}
	return res
}

// measureAll measures every address with at most parallel in flight and
// returns the results sorted by score (fastest first).
func (r *Rewriter) measureAll(ctx context.Context, addrs []netip.Addr, n, parallel int) []ProbeResult {
	results := make([]ProbeResult, len(addrs))
	sem := make(chan struct{}, parallel)
	var wg sync.WaitGroup
	for i, a := range addrs {
		wg.Go(func() {
			sem <- struct{}{}
			defer func() { <-sem }()
			results[i] = r.measure(ctx, a, n)
		})
	}
	wg.Wait()
	slices.SortStableFunc(results, func(a, b ProbeResult) int { return cmp.Compare(a.Score, b.Score) })
	return results
}

// Probe finds the fastest Cloudflare edge IP and switches Best to it when it
// scores below 85% of the current IP (hysteresis against flapping).
//
// Stage 1 measures random samples from every Cloudflare v4 range plus the
// current best (3 handshakes each, 8 in parallel). Stage 2 re-measures the 8
// fastest candidates with no failures plus the current best (10 handshakes
// each). It returns the stage-2 results, fastest first. Concurrent calls are
// serialised. A cancelled ctx never switches the best IP.
func (r *Rewriter) Probe(ctx context.Context) []ProbeResult {
	r.probeMu.Lock()
	defer r.probeMu.Unlock()

	cur := r.Best()
	cands := r.candidates(cur)
	if !slices.Contains(cands, cur) {
		cands = append([]netip.Addr{cur}, cands...)
	}
	stage1 := r.measureAll(ctx, cands, stage1Rounds, stage1Parallel)

	top := []netip.Addr{cur}
	for _, res := range stage1 {
		if len(top) > stage2Top {
			break
		}
		if res.Fails == 0 && res.Addr != cur {
			top = append(top, res.Addr)
		}
	}
	final := r.measureAll(ctx, top, stage2Rounds, stage2Parallel)
	if ctx.Err() != nil {
		return final
	}

	winner := final[0]
	curRes := final[slices.IndexFunc(final, func(res ProbeResult) bool { return res.Addr == cur })]
	switch {
	case winner.Addr == cur:
		r.log.Info("cfrewrite: keeping best IP", "ip", cur,
			"score", curRes.Score.Round(time.Millisecond), "fails", curRes.Fails)
	case float64(winner.Score) < switchRatio*float64(curRes.Score):
		r.log.Info("cfrewrite: switching best IP",
			"from", cur, "from_score", curRes.Score.Round(time.Millisecond),
			"to", winner.Addr, "to_score", winner.Score.Round(time.Millisecond))
		r.best.Store(new(winner.Addr))
		r.saveState(winner.Addr)
		r.cbMu.Lock()
		fn := r.onChange
		r.cbMu.Unlock()
		if fn != nil {
			fn(cur, winner.Addr)
		}
	default:
		r.log.Info("cfrewrite: keeping best IP (challenger not 15% faster)", "ip", cur,
			"score", curRes.Score.Round(time.Millisecond), "challenger", winner.Addr,
			"challenger_score", winner.Score.Round(time.Millisecond))
	}
	return final
}

// Run probes immediately, then again every Interval (if > 0) and whenever
// kick receives. kick may be nil. Run returns when ctx is done.
func (r *Rewriter) Run(ctx context.Context, kick <-chan struct{}) {
	for {
		r.Probe(ctx)
		var tick <-chan time.Time
		if r.interval > 0 {
			tick = time.After(r.interval)
		}
		select {
		case <-ctx.Done():
			return
		case <-tick:
		case <-kick:
			r.log.Info("cfrewrite: probe triggered by kick")
		}
	}
}
