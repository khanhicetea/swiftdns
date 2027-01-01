// Package cache is an in-memory LRU cache of DNS responses.
//
// The cache stores deep copies of upstream answers keyed by the question
// (lowercased name, type, class) plus the request's DNSSEC OK and CD bits.
// Entries live for the minimum answer TTL (positive answers) or the RFC 2308
// negative TTL (NXDOMAIN / NODATA), clamped by Options. Get returns a private
// deep copy whose TTLs are reduced by the entry's age. With Options.StaleFor,
// expired entries are kept for a while longer and Lookup still returns them,
// so the server can answer from them while it refreshes (RFC 8767).
package cache

import (
	"container/list"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/miekg/dns"
)

// DefaultSize is used when Options.Size is zero or negative.
const DefaultSize = 4096

// StaleTTL is the TTL in seconds of every record in a stale answer (the value
// RFC 8767 section 4 recommends).
const StaleTTL = 30

// Options configures a Cache.
type Options struct {
	Size                 int              // max entries, LRU eviction
	MinTTL, MaxTTL       time.Duration    // clamp for positive answers (MaxTTL 0 = no cap)
	NegMinTTL, NegMaxTTL time.Duration    // clamp for NXDOMAIN / NODATA (NegMaxTTL 0 = no cap)
	StaleFor             time.Duration    // how long expired entries stay available to Lookup (0 = not at all)
	Now                  func() time.Time // nil = time.Now (tests inject a clock)
}

// Cache is a concurrency-safe LRU cache of DNS responses.
type Cache struct {
	opts Options
	now  func() time.Time

	mu    sync.Mutex
	items map[key]*list.Element // values are *entry
	lru   *list.List            // front = most recently used
}

type key struct {
	name   string
	qtype  uint16
	qclass uint16
	do     bool
	cd     bool
}

type entry struct {
	key     key
	msg     *dns.Msg // immutable after insertion; OPT stripped
	stored  time.Time
	expires time.Time
}

// New returns an empty cache configured by o.
func New(o Options) *Cache {
	if o.Size <= 0 {
		o.Size = DefaultSize
	}
	if o.MaxTTL > 0 && o.MinTTL > o.MaxTTL {
		o.MinTTL = o.MaxTTL
	}
	if o.NegMaxTTL > 0 && o.NegMinTTL > o.NegMaxTTL {
		o.NegMinTTL = o.NegMaxTTL
	}
	now := o.Now
	if now == nil {
		now = time.Now
	}
	return &Cache{
		opts:  o,
		now:   now,
		items: make(map[key]*list.Element),
		lru:   list.New(),
	}
}

// makeKey builds the cache key for req. ok is false when req is not cacheable
// (it must have exactly one question).
func makeKey(req *dns.Msg) (key, bool) {
	if req == nil || len(req.Question) != 1 {
		return key{}, false
	}
	q := req.Question[0]
	k := key{
		name:   strings.ToLower(q.Name), // no allocation when already lowercase
		qtype:  q.Qtype,
		qclass: q.Qclass,
		cd:     req.CheckingDisabled,
	}
	if opt := req.IsEdns0(); opt != nil {
		k.do = opt.Do()
	}
	return k, true
}

// Get returns a cached response for req that has not expired; see Lookup.
func (c *Cache) Get(req *dns.Msg) (*dns.Msg, bool) {
	m, expired, ok := c.Lookup(req)
	if !ok || expired >= 0 {
		return nil, false
	}
	return m, true
}

// Lookup returns a cached response for req and how long ago it expired
// (negative while it is fresh). The returned message is a private deep copy:
// Id and Question come from req, and an OPT mirroring req's EDNS0 is attached
// when req carried one. Every TTL (except OPT) is reduced by the entry's age
// (never below 1), or set to StaleTTL when the entry has expired. Entries that
// expired StaleFor ago or earlier are removed and reported as a miss.
func (c *Cache) Lookup(req *dns.Msg) (m *dns.Msg, expired time.Duration, ok bool) {
	k, ok := makeKey(req)
	if !ok {
		return nil, 0, false
	}
	now := c.now()

	c.mu.Lock()
	el, ok := c.items[k]
	if !ok {
		c.mu.Unlock()
		return nil, 0, false
	}
	e := el.Value.(*entry)
	expired = now.Sub(e.expires)
	if expired >= max(c.opts.StaleFor, 0) {
		c.lru.Remove(el)
		delete(c.items, k)
		c.mu.Unlock()
		return nil, 0, false
	}
	c.lru.MoveToFront(el)
	msg, stored := e.msg, e.stored
	c.mu.Unlock()

	// e.msg is never mutated after insertion, so copying outside the lock is safe.
	resp := msg.Copy()
	resp.Id = req.Id
	resp.Question = []dns.Question{req.Question[0]}

	elapsed := uint32(max(now.Sub(stored), 0) / time.Second)
	for _, sec := range [...][]dns.RR{resp.Answer, resp.Ns, resp.Extra} {
		for _, rr := range sec {
			h := rr.Header()
			if h.Rrtype == dns.TypeOPT {
				continue
			}
			switch {
			case expired >= 0:
				h.Ttl = StaleTTL
			case h.Ttl > elapsed:
				h.Ttl -= elapsed
			default:
				h.Ttl = 1
			}
		}
	}

	if reqOpt := req.IsEdns0(); reqOpt != nil {
		opt := &dns.OPT{Hdr: dns.RR_Header{Name: ".", Rrtype: dns.TypeOPT}}
		opt.SetUDPSize(max(reqOpt.UDPSize(), dns.MinMsgSize))
		if reqOpt.Do() {
			opt.SetDo()
		}
		resp.Extra = append(resp.Extra, opt)
	}
	return resp, expired, true
}

// Set caches resp as the answer to req if it is cacheable. The cache keeps its
// own deep copy (without the OPT record), so callers may modify resp afterwards.
func (c *Cache) Set(req, resp *dns.Msg) {
	k, ok := makeKey(req)
	if !ok || resp == nil || resp.Truncated || !questionMatches(req.Question[0], resp) {
		return
	}
	ttl := c.ttlFor(resp)
	if ttl <= 0 {
		if resp.Rcode == dns.RcodeSuccess || resp.Rcode == dns.RcodeNameError {
			c.remove(k) // a newer answer exists, so the old one must not be served stale
		}
		return
	}

	m := resp.Copy()
	m.Extra = slices.DeleteFunc(m.Extra, isOPT)
	// Never let an individual RR outlive the entry (e.g. after MaxTTL clamping).
	capTTL := uint32(min((ttl+time.Second-1)/time.Second, 1<<31-1))
	for _, sec := range [...][]dns.RR{m.Answer, m.Ns, m.Extra} {
		for _, rr := range sec {
			if h := rr.Header(); h.Ttl > capTTL {
				h.Ttl = capTTL
			}
		}
	}

	now := c.now()
	e := &entry{key: k, msg: m, stored: now, expires: now.Add(ttl)}

	c.mu.Lock()
	defer c.mu.Unlock()
	if el, ok := c.items[k]; ok {
		el.Value = e
		c.lru.MoveToFront(el)
		return
	}
	c.items[k] = c.lru.PushFront(e)
	for c.lru.Len() > c.opts.Size {
		oldest := c.lru.Back()
		c.lru.Remove(oldest)
		delete(c.items, oldest.Value.(*entry).key)
	}
}

func (c *Cache) remove(k key) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if el, ok := c.items[k]; ok {
		c.lru.Remove(el)
		delete(c.items, k)
	}
}

// Len reports the number of entries, including expired ones not yet removed.
func (c *Cache) Len() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.lru.Len()
}

// Purge removes every entry and returns how many there were.
func (c *Cache) Purge() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	n := c.lru.Len()
	clear(c.items)
	c.lru.Init()
	return n
}

// PurgeDomain removes every entry for domain and its subdomains and returns
// how many there were.
func (c *Cache) PurgeDomain(domain string) int {
	domain = strings.ToLower(dns.Fqdn(domain))
	c.mu.Lock()
	defer c.mu.Unlock()
	n := 0
	for k, el := range c.items {
		if k.name == domain || strings.HasSuffix(k.name, "."+domain) {
			c.lru.Remove(el)
			delete(c.items, k)
			n++
		}
	}
	return n
}

// ttlFor returns how long resp may be cached, or 0 if it must not be cached.
func (c *Cache) ttlFor(resp *dns.Msg) time.Duration {
	switch resp.Rcode {
	case dns.RcodeSuccess:
		if len(resp.Answer) > 0 {
			minTTL := uint32(1<<32 - 1)
			for _, rr := range resp.Answer {
				minTTL = min(minTTL, rr.Header().Ttl)
			}
			return clamp(time.Duration(minTTL)*time.Second, c.opts.MinTTL, c.opts.MaxTTL)
		}
		return c.negativeTTL(resp) // NODATA
	case dns.RcodeNameError:
		return c.negativeTTL(resp)
	default:
		return 0
	}
}

// negativeTTL implements RFC 2308 section 5: min(SOA TTL, SOA MINIMUM).
func (c *Cache) negativeTTL(resp *dns.Msg) time.Duration {
	for _, rr := range resp.Ns {
		if soa, ok := rr.(*dns.SOA); ok {
			ttl := time.Duration(min(soa.Hdr.Ttl, soa.Minttl)) * time.Second
			return clamp(ttl, c.opts.NegMinTTL, c.opts.NegMaxTTL)
		}
	}
	return c.opts.NegMinTTL
}

// clamp bounds d to [lo, hi]; a zero hi means no upper bound.
func clamp(d, lo, hi time.Duration) time.Duration {
	d = max(d, lo)
	if hi > 0 {
		d = min(d, hi)
	}
	return d
}

func questionMatches(q dns.Question, resp *dns.Msg) bool {
	if len(resp.Question) != 1 {
		return false
	}
	r := resp.Question[0]
	return r.Qtype == q.Qtype && r.Qclass == q.Qclass && strings.EqualFold(r.Name, q.Name)
}

func isOPT(rr dns.RR) bool { return rr.Header().Rrtype == dns.TypeOPT }
