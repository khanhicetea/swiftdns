// Package cfrewrite rewrites DNS answers that point at Cloudflare's anycast
// network to the Cloudflare edge IP that is currently fastest from this
// machine. Every Cloudflare edge IP serves every HTTP-proxied zone (routing is
// by SNI / Host header), so the rewrite only changes the network path, not the
// site that is reached. Services bound to specific IPs (Spectrum, tunnels,
// mail, NTP, ...) are left alone: see KeepV4 and defaultExcludes.
//
// A Rewriter holds the current best IP (read lock-free on every response) and
// a two-stage TLS prober that periodically picks a new one.
package cfrewrite

import (
	"cmp"
	"context"
	"errors"
	"io/fs"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/miekg/dns"
)

// Provider describes a CDN whose edge IP ranges support cross-domain SNI/Host
// routing and can be rewritten to a single probed best IP.
type Provider struct {
	Name            string
	V4              []netip.Prefix
	V6              []netip.Prefix
	KeepV4          []netip.Prefix // parts of V4 with dedicated services; never rewritten or probed
	DefaultInitial  netip.Addr
	DefaultHosts    []string
	DefaultExcludes []string
	ProbeMethod     string              // HTTP method for stage-2 probe (default GET)
	ProbePath       string              // HTTP path for stage-2 probe (default "/cdn-cgi/trace")
	AcceptStatus    func(code int) bool // nil = code == 200
}

// Defaults applied by New for zero-valued Options fields.
// DefaultProbeHosts uses standard (non-Enterprise) Cloudflare-proxied zones so
// probing catches Edge IP Restricted (HTTP 403 Error 1034) addresses.
var (
	DefaultInitial    = netip.MustParseAddr("104.18.32.47")
	DefaultProbeHosts = []string{
		"cdnjs.com", "esm.sh", "getbootstrap.com", "pen.org",
		"d3js.org", "tailwindcss.com", "bun.sh", "hono.dev",
		"pydantic.dev", "astral.sh", "fastapi.tiangolo.com", "neovim.io",
	}

	DefaultCloudFrontInitial    = netip.MustParseAddr("13.249.231.29")
	DefaultCloudFrontProbeHosts = []string{
		"d1.awsstatic.com", "d0.awsstatic.com", "a0.awsstatic.com", "s0.awsstatic.com",
		"www.figma.com", "download.docker.com", "m.media-amazon.com",
		"images-na.ssl-images-amazon.com", "aws.amazon.com",
	}

	DefaultBunnyInitial    = netip.MustParseAddr("169.150.207.215")
	DefaultBunnyProbeHosts = []string{
		"bunny.net", "fonts.bunny.net", "bunnycdn.com",
		"docs.bunny.net", "dash.bunny.net", "panel.bunny.net",
	}
)

// DefaultTTLCap is used when Options.TTLCap is 0.
const DefaultTTLCap uint32 = 300

// Names that must keep their real Cloudflare IPs (WARP, 1.1.1.1 DoH,
// Cloudflare dedicated/Spectrum CNAMEs under pacloudflare.com, ...).
// They are always excluded, in addition to Options.Excludes.
var defaultExcludes = []string{
	"cloudflareclient.com", "cloudflare-dns.com", "one.one.one.one",
	"cloudflare-gateway.com", "cloudflareaccess.com",
	"pacloudflare.com",
	// Non-HTTP services that only listen on their own IPs.
	"argotunnel.com",                             // cloudflared tunnels (7844)
	"mx.cloudflare.net",                          // Email Routing (25)
	"ns.cloudflare.com",                          // authoritative DNS (53)
	"time.cloudflare.com",                        // NTP (123)
	"stun.cloudflare.com", "turn.cloudflare.com", // Realtime (3478)
	"live.cloudflare.com", // Stream live ingest (1935)
}

// Built-in CDN provider profiles.
var (
	CloudflareProvider = Provider{
		Name:            "cloudflare",
		V4:              cfV4,
		V6:              cfV6,
		KeepV4:          cfKeepV4,
		DefaultInitial:  DefaultInitial,
		DefaultHosts:    DefaultProbeHosts,
		DefaultExcludes: defaultExcludes,
		ProbeMethod:     http.MethodGet,
		ProbePath:       "/cdn-cgi/trace",
		AcceptStatus:    func(code int) bool { return code == http.StatusOK },
	}
	CloudFrontProvider = Provider{
		Name:           "cloudfront",
		V4:             cloudfrontV4,
		V6:             cloudfrontV6,
		DefaultInitial: DefaultCloudFrontInitial,
		DefaultHosts:   DefaultCloudFrontProbeHosts,
		ProbeMethod:    http.MethodHead,
		ProbePath:      "/",
		AcceptStatus:   func(code int) bool { return code >= 200 && code < 400 },
	}
	BunnyProvider = Provider{
		Name:           "bunny",
		V4:             bunnyV4,
		V6:             bunnyV6,
		DefaultInitial: DefaultBunnyInitial,
		DefaultHosts:   DefaultBunnyProbeHosts,
		ProbeMethod:    http.MethodHead,
		ProbePath:      "/",
		AcceptStatus:   func(code int) bool { return code >= 200 && code < 400 },
	}
)

// DialFunc performs one probe (TCP+TLS+HTTP GET /cdn-cgi/trace) to addr:443
// using host as the TLS SNI and HTTP Host, returning how long it took.
type DialFunc func(ctx context.Context, addr netip.Addr, host string) (time.Duration, error)

// PingFunc performs one stage-1 latency check to addr:443.
type PingFunc func(ctx context.Context, addr netip.Addr) (time.Duration, error)

// ResolveFunc resolves a probe host to IPv4 addresses (typically via DoH).
type ResolveFunc func(ctx context.Context, host string) ([]netip.Addr, error)

// Options configures a Rewriter. Zero values pick sensible defaults.
type Options struct {
	Provider   *Provider     // CDN profile; nil = CloudflareProvider
	Initial    netip.Addr    // best IP until a probe or the state file says otherwise; default Provider.DefaultInitial
	ProbeHosts []string      // SNI/Host names used for HTTPS probes; default Provider.DefaultHosts
	Interval   time.Duration // 0 = never probe automatically (only on kick)
	TTLCap     uint32        // max TTL of rewritten records; 0 = DefaultTTLCap
	StripV6    bool          // drop provider AAAA answers and ipv6hints
	Excludes   []string      // extra domain suffixes never to rewrite (provider defaults are built in)
	StatePath  string        // file persisting the chosen best IP; "" = no persistence
	Logger     *slog.Logger  // nil = slog.Default()

	// Resolve resolves ProbeHosts to candidate CDN IPv4 addresses.
	// nil = random samples from the provider's v4 ranges.
	Resolve ResolveFunc
	// Ping overrides stage-1 TCP connect latency probing (tests).
	// nil = TCP connect to addr:443 when Dial is nil.
	Ping PingFunc
	// Dial overrides the stage-2 HTTP probe call (tests). nil = real
	// TCP+TLS+HTTP/1.1 probe to addr:443 with certificate verification and a 2 s timeout.
	Dial DialFunc
	// Candidates overrides stage-1 candidate generation (tests). It must
	// include current. When set, takes precedence over Resolve.
	Candidates func(current netip.Addr) []netip.Addr
}

// ProbeResult is the outcome of probing one address.
type ProbeResult struct {
	Addr  netip.Addr
	Score time.Duration // mean handshake time; each failure counts as failPenalty
	Ping  time.Duration // mean TCP connect RTT over successful stage-3 pings (0 = unknown)
	Fails int
	N     int // handshakes attempted
}

// Rewriter rewrites CDN answers and probes for the fastest edge IP.
type Rewriter struct {
	best atomic.Pointer[netip.Addr]

	name         string
	v4           []netip.Prefix
	v6           []netip.Prefix
	keepV4       []netip.Prefix
	probeMethod  string
	probePath    string
	acceptStatus func(int) bool
	hosts        []string
	interval     time.Duration
	ttlCap       uint32
	stripV6      bool
	excludes     []string
	statePath    string
	log          *slog.Logger
	resolve      ResolveFunc
	ping         PingFunc
	dial         DialFunc
	candidates   func(netip.Addr) []netip.Addr
	customCands  bool
	gap          time.Duration // pause between handshakes to the same address
	retryMin     time.Duration // first delay after a probe that could not reach the best IP

	probeMu sync.Mutex // serialises Probe

	cbMu     sync.Mutex
	onChange func(old, new netip.Addr)
}

const (
	dialTimeout = 2 * time.Second
	failPenalty = 3 * time.Second

	stage1Rounds, stage1Parallel = 5, 8
	stage2Rounds, stage2Parallel = 10, 3
	stage2Top                    = 8
	stage3Rounds                 = 10
	switchRatio                  = 0.90 // challenger must rank below 90% of current
)

// New builds a Rewriter. If StatePath names a readable file holding an IPv4
// address, that address becomes the initial best IP.
func New(o Options) *Rewriter {
	p := o.Provider
	if p == nil {
		p = &CloudflareProvider
	}
	r := &Rewriter{
		name:         cmp.Or(p.Name, "cloudflare"),
		v4:           p.V4,
		v6:           p.V6,
		keepV4:       p.KeepV4,
		probeMethod:  cmp.Or(p.ProbeMethod, http.MethodGet),
		probePath:    cmp.Or(p.ProbePath, "/cdn-cgi/trace"),
		acceptStatus: p.AcceptStatus,
		hosts:        slices.Clone(o.ProbeHosts),
		interval:     o.Interval,
		ttlCap:       cmp.Or(o.TTLCap, DefaultTTLCap),
		stripV6:      o.StripV6,
		excludes:     slices.Clone(p.DefaultExcludes),
		statePath:    o.StatePath,
		log:          cmp.Or(o.Logger, slog.Default()),
		resolve:      o.Resolve,
		ping:         o.Ping,
		dial:         o.Dial,
		candidates:   o.Candidates,
		customCands:  o.Candidates != nil,
		gap:          50 * time.Millisecond,
		retryMin:     time.Minute,
	}
	if len(r.hosts) == 0 {
		r.hosts = slices.Clone(p.DefaultHosts)
	}
	if r.dial == nil {
		r.dial = r.httpProbe
		if r.ping == nil {
			r.ping = tcpPing
		}
	}
	if r.candidates == nil {
		v4 := r.v4
		r.candidates = func(cur netip.Addr) []netip.Addr {
			return randomCandidatesFor(v4, cur)
		}
	}
	for _, s := range o.Excludes {
		if s = normalize(s); s != "" {
			r.excludes = append(r.excludes, s)
		}
	}
	initial := o.Initial
	if !initial.Is4() {
		initial = p.DefaultInitial
	}
	r.best.Store(new(initial.Unmap()))
	r.loadState()
	return r
}

// Name returns the CDN provider name (e.g. "cloudflare", "cloudfront").
func (r *Rewriter) Name() string { return r.name }

// Best returns the current best CDN IPv4 address. It is lock-free.
func (r *Rewriter) Best() netip.Addr { return *r.best.Load() }

// OnChange registers fn to be called (synchronously, from the probing
// goroutine) after the best IP changes. A later call replaces the previous
// callback; nil removes it. The server uses this to purge cached responses.
func (r *Rewriter) OnChange(fn func(old, new netip.Addr)) {
	r.cbMu.Lock()
	r.onChange = fn
	r.cbMu.Unlock()
}

// ---------------------------------------------------------------- rewrite --

func normalize(s string) string {
	return strings.ToLower(strings.Trim(strings.TrimSpace(s), "."))
}

func (r *Rewriter) excluded(qname string) bool {
	name := normalize(qname)
	return slices.ContainsFunc(r.excludes, func(s string) bool {
		return name == s || strings.HasSuffix(name, "."+s)
	})
}

// rewritable reports whether ip is a shared edge address of the provider, i.e.
// one that any other edge IP can stand in for.
func (r *Rewriter) rewritable(ip net.IP) bool {
	return inAny(r.v4, ip) && !inAny(r.keepV4, ip)
}

// Rewrite replaces Cloudflare A records and HTTPS/SVCB ipv4hints in m.Answer
// with Best(), and (with StripV6) drops Cloudflare AAAA records and
// ipv6hints. It reports whether m changed. m is mutated in place, so the
// caller must pass a private copy.
func (r *Rewriter) Rewrite(m *dns.Msg) bool {
	if m == nil || len(m.Question) == 0 || r.excluded(m.Question[0].Name) {
		return false
	}
	for _, rr := range m.Answer {
		if c, ok := rr.(*dns.CNAME); ok && r.excluded(c.Target) {
			return false
		}
	}
	bestIP := net.IP(r.Best().AsSlice())
	changed := false
	seenA := map[string]bool{}
	out := make([]dns.RR, 0, len(m.Answer))

	for _, rr := range m.Answer {
		switch v := rr.(type) {
		case *dns.A:
			if r.rewritable(v.A) {
				changed = true
				owner := strings.ToLower(v.Hdr.Name)
				if seenA[owner] {
					continue // collapse the CDN address set into one A record
				}
				seenA[owner] = true
				v.A = bestIP
				v.Hdr.Ttl = min(v.Hdr.Ttl, r.ttlCap)
			}
		case *dns.AAAA:
			if r.stripV6 && inAny(r.v6, v.AAAA) {
				changed = true
				continue
			}
		case *dns.HTTPS:
			if r.rewriteSVCB(&v.SVCB, bestIP) {
				changed = true
				v.Hdr.Ttl = min(v.Hdr.Ttl, r.ttlCap)
			}
		case *dns.SVCB:
			if r.rewriteSVCB(v, bestIP) {
				changed = true
				v.Hdr.Ttl = min(v.Hdr.Ttl, r.ttlCap)
			}
		}
		out = append(out, rr)
	}

	if !changed {
		return false
	}
	// Signatures no longer match the rewritten records.
	m.Answer = slices.DeleteFunc(out, func(rr dns.RR) bool { return rr.Header().Rrtype == dns.TypeRRSIG })
	m.AuthenticatedData = false
	return true
}

func (r *Rewriter) rewriteSVCB(s *dns.SVCB, bestIP net.IP) bool {
	changed := false
	vals := make([]dns.SVCBKeyValue, 0, len(s.Value))
	for _, kv := range s.Value {
		switch v := kv.(type) {
		case *dns.SVCBIPv4Hint:
			if slices.ContainsFunc(v.Hint, r.rewritable) {
				v.Hint = []net.IP{bestIP}
				changed = true
			}
		case *dns.SVCBIPv6Hint:
			if r.stripV6 && slices.ContainsFunc(v.Hint, func(ip net.IP) bool { return inAny(r.v6, ip) }) {
				changed = true
				continue
			}
		}
		vals = append(vals, kv)
	}
	s.Value = vals
	return changed
}

// ------------------------------------------------------------------ state --

func (r *Rewriter) loadState() {
	if r.statePath == "" {
		return
	}
	b, err := os.ReadFile(r.statePath)
	if err != nil {
		if !errors.Is(err, fs.ErrNotExist) {
			r.log.Warn("cfrewrite: cannot read state", "provider", r.name, "path", r.statePath, "err", err)
		}
		return
	}
	a, err := netip.ParseAddr(strings.TrimSpace(string(b)))
	if err != nil || !a.Is4() {
		r.log.Warn("cfrewrite: ignoring invalid state", "provider", r.name, "path", r.statePath)
		return
	}
	r.best.Store(new(a))
	r.log.Info("cfrewrite: loaded best IP from state", "provider", r.name, "ip", a)
}

// saveState writes the best IP atomically (temp file + rename).
func (r *Rewriter) saveState(a netip.Addr) {
	if r.statePath == "" {
		return
	}
	err := func() error {
		f, err := os.CreateTemp(filepath.Dir(r.statePath), ".cfrewrite-state-*")
		if err != nil {
			return err
		}
		defer os.Remove(f.Name()) // no-op after a successful rename
		if _, err := f.WriteString(a.String() + "\n"); err != nil {
			f.Close()
			return err
		}
		if err := f.Chmod(0o644); err != nil {
			f.Close()
			return err
		}
		if err := f.Close(); err != nil {
			return err
		}
		return os.Rename(f.Name(), r.statePath)
	}()
	if err != nil {
		r.log.Warn("cfrewrite: cannot save state", "path", r.statePath, "err", err)
	}
}
