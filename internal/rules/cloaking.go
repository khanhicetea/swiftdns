package rules

import (
	"fmt"
	"io"
	"net/netip"
	"os"
	"slices"
	"strings"

	"github.com/miekg/dns"
)

// Target is what a cloaking rule resolves to: either a set of addresses or
// a single CNAME-style name, never both.
//
// Values returned by Match share memory with the rule set; callers must not
// modify IPs.
type Target struct {
	IPs  []netip.Addr // A/AAAA targets; IPv4-mapped IPv6 addresses are stored as IPv4
	Name string       // CNAME-style target, lower case, without trailing dot (resolved by the server)
}

// Cloaking is an immutable set of cloaking rules. A nil *Cloaking matches
// nothing. It is safe for concurrent use.
type Cloaking struct {
	m *matcher[Target]
}

// ParseCloaking reads dnscrypt-proxy style cloaking rules: "pattern target"
// per line, where target is an IPv4 address, an IPv6 address or a hostname.
// Lines with the same pattern accumulate their IP targets. Errors are
// *ParseError values carrying the line number.
func ParseCloaking(r io.Reader) (*Cloaking, error) {
	m := newMatcher[Target]()
	err := scanRules(r, func(line int, f []string) error {
		if len(f) != 2 {
			return lineErr(line, "want \"pattern target\", got %d fields", len(f))
		}
		k, pat, err := parsePattern(f[0])
		if err != nil {
			return lineErr(line, "%v", err)
		}
		var ip netip.Addr
		var name string
		if a, err := netip.ParseAddr(f[1]); err == nil {
			if a.Zone() != "" {
				return lineErr(line, "address %q must not have a zone", f[1])
			}
			ip = a.Unmap()
		} else {
			name = strings.ToLower(strings.TrimSuffix(f[1], "."))
			if _, ok := dns.IsDomainName(name); !ok || name == "" || strings.ContainsAny(name, "*?[ ") {
				return lineErr(line, "target %q is neither an IP address nor a hostname", f[1])
			}
		}
		t := m.add(k, pat)
		switch {
		case name != "" && len(t.IPs) > 0, ip.IsValid() && t.Name != "":
			return lineErr(line, "pattern %q mixes IP and name targets", f[0])
		case name != "" && t.Name != "" && t.Name != name:
			return lineErr(line, "pattern %q has more than one name target", f[0])
		case name != "":
			t.Name = name
		case !slices.Contains(t.IPs, ip):
			t.IPs = append(t.IPs, ip)
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	return &Cloaking{m: m}, nil
}

// Match returns the target of the best rule matching qname.
func (c *Cloaking) Match(qname string) (Target, bool) {
	if c == nil {
		return Target{}, false
	}
	v, ok := c.m.match(qname)
	if !ok {
		return Target{}, false
	}
	return *v, true
}

// Len returns the number of distinct patterns.
func (c *Cloaking) Len() int {
	if c == nil {
		return 0
	}
	return c.m.n
}

// LoadCloakingFile parses the cloaking rules file at path.
func LoadCloakingFile(path string) (*Cloaking, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	c, err := ParseCloaking(f)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	return c, nil
}

// Answer synthesizes a reply to req from an IP target:
//
//   - A questions get the IPv4 addresses of t, AAAA questions the IPv6 ones;
//   - when t has no address of the requested family, or the question is of
//     another type, the reply is NOERROR with an empty answer (NODATA);
//   - the request's EDNS0 OPT (UDP size, DO bit) is mirrored.
//
// The reply is not authoritative and has RA set. Answer returns nil when t
// has no IPs (for example a CNAME-style target in t.Name, which the server
// must resolve itself) or req has no question.
func Answer(req *dns.Msg, t Target, ttl uint32) *dns.Msg {
	if len(t.IPs) == 0 || len(req.Question) == 0 {
		return nil
	}
	m := new(dns.Msg)
	m.SetReply(req)
	m.Authoritative = false
	m.RecursionAvailable = true
	q := req.Question[0]
	hdr := func(rrtype uint16) dns.RR_Header {
		return dns.RR_Header{Name: q.Name, Rrtype: rrtype, Class: q.Qclass, Ttl: ttl}
	}
	for _, ip := range t.IPs {
		switch {
		case q.Qtype == dns.TypeA && ip.Is4():
			m.Answer = append(m.Answer, &dns.A{Hdr: hdr(dns.TypeA), A: ip.AsSlice()})
		case q.Qtype == dns.TypeAAAA && ip.Is6():
			m.Answer = append(m.Answer, &dns.AAAA{Hdr: hdr(dns.TypeAAAA), AAAA: ip.AsSlice()})
		}
	}
	if opt := req.IsEdns0(); opt != nil {
		m.SetEdns0(max(opt.UDPSize(), dns.MinMsgSize), opt.Do())
	}
	return m
}
