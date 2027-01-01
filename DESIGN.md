# swiftdns — design

A single-binary local DNS resolver for macOS that replaces `dnscrypt-proxy` + `cfdns`:

- listens on `127.0.0.1:53` (UDP + TCP),
- answers from a local cache,
- applies local rules (cloaking, forwarding),
- resolves everything else over **DNS-over-HTTPS** (RFC 8484) to a pool of upstreams,
- rewrites any answer that points at Cloudflare's anycast network to the
  Cloudflare IP that is currently fastest from this machine (probed periodically).

Language: Go 1.27. Dependencies: standard library + `github.com/miekg/dns` only.
No other third-party modules.

## Request pipeline (`internal/server`)

```
query ─► rules.Cloaking match? ──yes──► synthesized answer ───────────────┐
      │                                                                    │
      ├► rules.Forwarding match? ──yes──► upstream.Plain (no cache) ───────┤
      │                                                                    │
      ├► cache.Get hit? ──yes──────────────────────────────────────────────┤
      │                                                                    │
      └► upstream.Pool (DoH) ──► cache.Set(original answer) ───────────────┤
                                                                           ▼
                          copy ─► cfrewrite.Rewrite (per response, at serve time)
                                      ─► truncate for UDP ─► write
```

The cache stores the **original** upstream answer. The Cloudflare rewrite is applied
on every response at serve time, so a newly chosen best IP takes effect immediately.

Expired entries stay in the cache for `max(serve_stale, serve_stale_on_error)`
(RFC 8767). A positive A/AAAA/HTTPS answer within `serve_stale` is returned at
once and refreshed in the background (one refresh per question at a time).
Anything else goes upstream first and falls back to the expired answer, within
`serve_stale_on_error`, when the upstreams fail or take longer than 1.8 s.

`swiftdns stats` sends a CHAOS TXT query for `stats.swiftdns.`; the daemon
answers with one TXT record per output line. `swiftdns flush [domain]` talks to the daemon with a CHAOS TXT query for
`[domain.]flush.swiftdns.`, accepted only over TCP from this machine. The daemon
purges its cache, then the OS resolver cache.

## Packages and contracts

Import path prefix: `github.com/khanhicetea/swiftdns/internal/...`.
Each package owns only its own directory. Every exported API below is a contract:
keep the names and signatures; extra helpers are fine.

### `internal/upstream`

```go
// Resolver is satisfied by *DoH, *Plain and *Pool.
type Resolver interface {
    Exchange(ctx context.Context, req *dns.Msg) (*dns.Msg, error)
    Name() string
}

type DoHConfig struct {
    Name      string   // e.g. "quad9"
    URL       string   // e.g. "https://dns.quad9.net/dns-query"
    Bootstrap []string // IPs to dial for URL's host, so no DNS is needed to reach it
}
func NewDoH(cfg DoHConfig, timeout time.Duration) (*DoH, error)

func NewPlain(name, addr string, timeout time.Duration) *Plain // UDP, retry over TCP on TC bit

type Pool struct{ ... }
func NewPool(rs ...Resolver) *Pool
func (p *Pool) Exchange(ctx context.Context, req *dns.Msg) (*dns.Msg, error)
func (p *Pool) Name() string
func (p *Pool) Stats() []Stat           // per upstream: Name, EWMA latency, Queries, Errors
func (p *Pool) Warmup(ctx context.Context) // one query to each upstream (opens HTTP/2 conns, seeds latency)

type Stat struct {
    Name    string
    EWMA    time.Duration
    Queries uint64
    Errors  uint64
}
```

### `internal/cache`

```go
type Options struct {
    Size               int           // max entries, LRU eviction
    MinTTL, MaxTTL     time.Duration // clamp for positive answers
    NegMinTTL, NegMaxTTL time.Duration // clamp for NXDOMAIN / NODATA
    StaleFor           time.Duration // how long expired entries stay available to Lookup
    Now                func() time.Time // nil = time.Now (tests inject a clock)
}
func New(o Options) *Cache
func (c *Cache) Get(req *dns.Msg) (*dns.Msg, bool) // deep copy, TTLs reduced by age, Id = req.Id
func (c *Cache) Lookup(req *dns.Msg) (m *dns.Msg, expired time.Duration, ok bool) // also expired entries; expired < 0 = fresh
func (c *Cache) Set(req, resp *dns.Msg)
func (c *Cache) Len() int
func (c *Cache) Purge() int                    // entries removed
func (c *Cache) PurgeDomain(domain string) int // domain and its subdomains
```

### `internal/cfrewrite`

```go
type Options struct {
    Initial    netip.Addr
    ProbeHosts []string      // SNI hostnames used when probing
    Interval   time.Duration // 0 = never probe automatically
    TTLCap     uint32
    StripV6    bool
    Excludes   []string      // extra domain suffixes never to rewrite (defaults are built in)
    StatePath  string
    Logger     *slog.Logger
}
func New(o Options) *Rewriter
func (r *Rewriter) Rewrite(m *dns.Msg) bool // mutates m (caller passes a private copy); uses m.Question[0] for excludes
func (r *Rewriter) Best() netip.Addr
func (r *Rewriter) Probe(ctx context.Context) []ProbeResult
func (r *Rewriter) Run(ctx context.Context, kick <-chan struct{}) // probe now, then every Interval or on kick; sooner (1m, doubling) while the best IP is unreachable
func IsCloudflare(ip net.IP) bool

type ProbeResult struct {
    Addr  netip.Addr
    Score time.Duration
    Fails int
    N     int
}
```

### `internal/rules`

```go
// Cloaking: dnscrypt-proxy compatible "pattern  target" lines, '#' comments.
type Target struct {
    IPs  []netip.Addr // A/AAAA targets
    Name string       // CNAME-style target (resolved by the server)
}
func ParseCloaking(r io.Reader) (*Cloaking, error)
func (c *Cloaking) Match(qname string) (Target, bool)
func Answer(req *dns.Msg, t Target, ttl uint32) *dns.Msg // synthesize for IP targets

// Forwarding: "domain  addr[,addr...]" lines.
func ParseForwarding(r io.Reader) (*Forwarding, error)
func (f *Forwarding) Match(qname string) ([]string, bool)

func LoadCloakingFile(path string) (*Cloaking, error)
func LoadForwardingFile(path string) (*Forwarding, error)
func Watch(ctx context.Context, path string, every time.Duration, reload func()) // calls reload when mtime/size changes
```

Pattern syntax (same as dnscrypt-proxy):

| Pattern | Meaning |
|---|---|
| `=example.com` | exact name only |
| `example.com` | name and every subdomain |
| `*.example.com` | same as `example.com` (dnscrypt treats a leading `*.` as a suffix) |
| `ads.*` | prefix match |
| `*ads*` | substring match |
| anything with `*`, `?`, `[` elsewhere | glob (`path.Match`) |

### `internal/server` and `cmd/swiftdns`

Written after the packages above land: the request pipeline, a JSON config file
(`encoding/json/v2`), launchd install/uninstall scripts.

## Conventions

- Modern Go 1.27 idioms (run the modern-go-guidelines CLI: `list --go-version 1.27`).
- Every package has `_test.go` unit tests; `go test -race ./internal/<pkg>/...` must pass.
- No network access in unit tests (use `httptest`, in-memory `dns.Server` on 127.0.0.1:0).
- Never touch system DNS settings or port 53 in tests.
- Do not edit `go.mod` / `go.sum`; if a build needs a module change, report it.
