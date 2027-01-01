package cfrewrite

import (
	"bufio"
	"cmp"
	"context"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"slices"
	"sync"
	"time"
)

// httpProbe performs a TCP+TLS handshake and provider HTTP probe to addr:443
// with host as SNI and Host, verifying the TLS certificate and status code.
func (r *Rewriter) httpProbe(ctx context.Context, addr netip.Addr, host string) (time.Duration, error) {
	return probeHTTPWith(ctx, netip.AddrPortFrom(addr, 443), host, r.probeMethod, r.probePath, r.acceptStatus, nil)
}

func probeHTTP(ctx context.Context, target netip.AddrPort, host string, roots *x509.CertPool) (time.Duration, error) {
	return probeHTTPWith(ctx, target, host, http.MethodGet, "/cdn-cgi/trace", nil, roots)
}

func probeHTTPWith(ctx context.Context, target netip.AddrPort, host, method, path string, acceptStatus func(int) bool, roots *x509.CertPool) (time.Duration, error) {
	ctx, cancel := context.WithTimeout(ctx, dialTimeout)
	defer cancel()

	d := tls.Dialer{
		Config: &tls.Config{
			ServerName: host,
			NextProtos: []string{"http/1.1"},
			RootCAs:    roots,
		},
	}
	start := time.Now()
	conn, err := d.DialContext(ctx, "tcp", target.String())
	if err != nil {
		return 0, err
	}
	defer conn.Close()

	if dl, ok := ctx.Deadline(); ok {
		_ = conn.SetDeadline(dl)
	}
	stop := context.AfterFunc(ctx, func() { _ = conn.SetDeadline(time.Now()) })
	defer stop()

	req, err := http.NewRequestWithContext(ctx, method, "https://"+host+path, nil)
	if err != nil {
		return 0, err
	}
	req.Header.Set("Connection", "close")
	if err := req.Write(conn); err != nil {
		return 0, err
	}
	resp, err := http.ReadResponse(bufio.NewReader(conn), req)
	if err != nil {
		return 0, err
	}
	_ = resp.Body.Close()
	ok := resp.StatusCode == http.StatusOK
	if acceptStatus != nil {
		ok = acceptStatus(resp.StatusCode)
	}
	if !ok {
		return 0, fmt.Errorf("probe %s via %s: HTTP %d", host, target.Addr(), resp.StatusCode)
	}
	return time.Since(start), nil
}

// tcpPing measures TCP connect RTT to addr:443 without needing raw socket privileges.
func tcpPing(ctx context.Context, addr netip.Addr) (time.Duration, error) {
	return pingTCP(ctx, netip.AddrPortFrom(addr, 443))
}

func pingTCP(ctx context.Context, target netip.AddrPort) (time.Duration, error) {
	d := net.Dialer{Timeout: dialTimeout}
	start := time.Now()
	conn, err := d.DialContext(ctx, "tcp", target.String())
	if err != nil {
		return 0, err
	}
	elapsed := time.Since(start)
	_ = conn.Close()
	return elapsed, nil
}

// resolveCandidates resolves r.hosts concurrently and collects unique
// Cloudflare IPv4 addresses (with cur first), falling back to randomCandidates
// if resolution fails or yields no Cloudflare IPs.
func (r *Rewriter) resolveCandidates(ctx context.Context, cur netip.Addr) []netip.Addr {
	rctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()

	resolved := make([][]netip.Addr, len(r.hosts))
	var wg sync.WaitGroup
	for i, host := range r.hosts {
		wg.Go(func() {
			addrs, err := r.resolve(rctx, host)
			if err != nil {
				r.log.Debug("cfrewrite: resolve probe host failed", "host", host, "err", err)
				return
			}
			resolved[i] = addrs
		})
	}
	wg.Wait()

	seen := map[netip.Addr]bool{}
	var out []netip.Addr
	add := func(a netip.Addr, mustMatch bool) {
		a = a.Unmap()
		if !a.Is4() || seen[a] {
			return
		}
		if mustMatch && !r.rewritable(net.IP(a.AsSlice())) {
			return
		}
		seen[a] = true
		out = append(out, a)
	}
	add(cur, false)
	for _, list := range resolved {
		for _, a := range list {
			add(a, true)
		}
	}
	if len(out) <= 1 {
		r.log.Warn("cfrewrite: probe host resolution yielded no CDN IPs, falling back to random CIDR samples", "provider", r.name)
		return r.candidates(cur)
	}
	return out
}

type probeStepFunc func(ctx context.Context, addr netip.Addr, round int) (time.Duration, error)

// measure does up to n probes to addr using step.
func (r *Rewriter) measure(ctx context.Context, addr netip.Addr, n int, step probeStepFunc) ProbeResult {
	res := ProbeResult{Addr: addr}
	var total, okTotal time.Duration
	var oks int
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
		d, err := step(ctx, addr, i)
		if err != nil {
			res.Fails++
			total += failPenalty
		} else {
			total += d
			okTotal += d
			oks++
		}
	}
	if oks > 0 {
		res.Ping = okTotal / time.Duration(oks)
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
func (r *Rewriter) measureAll(ctx context.Context, addrs []netip.Addr, n, parallel int, step probeStepFunc) []ProbeResult {
	results := make([]ProbeResult, len(addrs))
	sem := make(chan struct{}, parallel)
	var wg sync.WaitGroup
	for i, a := range addrs {
		wg.Go(func() {
			sem <- struct{}{}
			defer func() { <-sem }()
			results[i] = r.measure(ctx, a, n, step)
		})
	}
	wg.Wait()
	slices.SortStableFunc(results, func(a, b ProbeResult) int { return cmp.Compare(a.Score, b.Score) })
	return results
}

// ranked reports whether res passed the HTTPS filter and has a ping to rank by.
func (res ProbeResult) ranked() bool { return res.Fails == 0 && res.Ping > 0 }

// key is the value candidates are compared on: ping for ranked results,
// otherwise the HTTPS score.
func (res ProbeResult) key() time.Duration {
	if res.ranked() {
		return res.Ping
	}
	return res.Score
}

// Probe finds the fastest Cloudflare edge IP and switches Best to it when it
// has a ping (or score) below 90% of the current IP (hysteresis against flapping).
//
// Candidates come from resolving ProbeHosts (when Resolve is configured) or
// random CIDR sampling, plus the current best IP. Stage 1 runs fast TCP
// connect latency checks (5 rounds each, 8 in parallel) to shortlist the 8
// fastest reachable candidates with no failures. Stage 2 verifies those
// candidates plus the current best using full TLS + HTTP GET /cdn-cgi/trace
// probes (10 rounds each, rotating ProbeHosts); any IP with a failure is out.
// Stage 3 re-pings the survivors (10 rounds) and ranks them by average ping.
// Without a Ping function, stage 2 scores rank instead. It returns the results,
// best first. Concurrent calls are serialised. A cancelled ctx never
// switches the best IP.
func (r *Rewriter) Probe(ctx context.Context) []ProbeResult {
	r.probeMu.Lock()
	defer r.probeMu.Unlock()

	cur := r.Best()
	var cands []netip.Addr
	if r.resolve != nil && !r.customCands {
		cands = r.resolveCandidates(ctx, cur)
	} else {
		cands = r.candidates(cur)
	}
	if !slices.Contains(cands, cur) {
		cands = append([]netip.Addr{cur}, cands...)
	}

	dialStep := func(ctx context.Context, addr netip.Addr, round int) (time.Duration, error) {
		return r.dial(ctx, addr, r.hosts[round%len(r.hosts)])
	}
	stage1Step := dialStep
	if r.ping != nil {
		stage1Step = func(ctx context.Context, addr netip.Addr, _ int) (time.Duration, error) {
			return r.ping(ctx, addr)
		}
	}
	stage1 := r.measureAll(ctx, cands, stage1Rounds, stage1Parallel, stage1Step)

	top := []netip.Addr{cur}
	for _, res := range stage1 {
		if len(top) > stage2Top {
			break
		}
		if res.Fails == 0 && res.Addr != cur {
			top = append(top, res.Addr)
		}
	}
	final := r.measureAll(ctx, top, stage2Rounds, stage2Parallel, dialStep)
	if ctx.Err() != nil {
		return final
	}

	// Stage 3: HTTPS only filters (Fails == 0 means the IP really serves
	// traffic); the survivors are ranked by TCP ping, which is far less noisy
	// than full handshake time.
	if r.ping != nil {
		var healthy []netip.Addr
		for _, res := range final {
			if res.Fails == 0 {
				healthy = append(healthy, res.Addr)
			}
		}
		pingStep := func(ctx context.Context, addr netip.Addr, _ int) (time.Duration, error) {
			return r.ping(ctx, addr)
		}
		pings := r.measureAll(ctx, healthy, stage3Rounds, stage2Parallel, pingStep)
		for i := range final {
			if j := slices.IndexFunc(pings, func(p ProbeResult) bool { return p.Addr == final[i].Addr }); j >= 0 {
				final[i].Ping = pings[j].Ping
			}
		}
		slices.SortStableFunc(final, func(a, b ProbeResult) int {
			if a.ranked() != b.ranked() {
				if a.ranked() {
					return -1
				}
				return 1
			}
			return cmp.Compare(a.key(), b.key())
		})
	}

	winner := final[0]
	curRes := final[slices.IndexFunc(final, func(res ProbeResult) bool { return res.Addr == cur })]
	switch {
	case winner.Addr == cur:
		r.log.Info("cfrewrite: keeping best IP", "provider", r.name, "ip", cur,
			"score", curRes.Score.Round(time.Millisecond), "avg_ping", curRes.Ping.Round(time.Millisecond), "fails", curRes.Fails)
	case winner.ranked() && !curRes.ranked() || float64(winner.key()) < switchRatio*float64(curRes.key()):
		r.log.Info("cfrewrite: switching best IP", "provider", r.name,
			"from", cur, "from_score", curRes.Score.Round(time.Millisecond),
			"from_avg_ping", curRes.Ping.Round(time.Millisecond),
			"to", winner.Addr, "to_score", winner.Score.Round(time.Millisecond),
			"to_avg_ping", winner.Ping.Round(time.Millisecond))
		r.best.Store(new(winner.Addr))
		r.saveState(winner.Addr)
		r.cbMu.Lock()
		fn := r.onChange
		r.cbMu.Unlock()
		if fn != nil {
			fn(cur, winner.Addr)
		}
	default:
		r.log.Info("cfrewrite: keeping best IP (challenger not 10% faster)", "provider", r.name, "ip", cur,
			"score", curRes.Score.Round(time.Millisecond), "avg_ping", curRes.Ping.Round(time.Millisecond),
			"challenger", winner.Addr, "challenger_score", winner.Score.Round(time.Millisecond),
			"challenger_avg_ping", winner.Ping.Round(time.Millisecond))
	}
	return final
}

// Run probes immediately, then again every Interval (if > 0) and whenever
// kick receives. After a probe that could not reach the best IP (e.g. offline)
// it retries sooner: after retryMin, then doubling up to Interval. kick may be
// nil. Run returns when ctx is done.
func (r *Rewriter) Run(ctx context.Context, kick <-chan struct{}) {
	retry := r.retryMin
	for {
		results := r.Probe(ctx)
		var tick <-chan time.Time
		if r.interval > 0 {
			wait := r.interval
			if r.unreachable(results) {
				wait = min(retry, r.interval)
				retry = min(2*retry, r.interval)
			} else {
				retry = r.retryMin
			}
			tick = time.After(wait)
		}
		select {
		case <-ctx.Done():
			return
		case <-tick:
		case <-kick:
			r.log.Info("cfrewrite: probe triggered by kick", "provider", r.name)
		}
	}
}

// unreachable reports whether most handshakes to the best IP failed.
func (r *Rewriter) unreachable(results []ProbeResult) bool {
	best := r.Best()
	return slices.ContainsFunc(results, func(p ProbeResult) bool { return p.Addr == best && 2*p.Fails > p.N })
}
