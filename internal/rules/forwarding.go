package rules

import (
	"fmt"
	"io"
	"net/netip"
	"os"
	"slices"
	"strings"
)

// DefaultPort is added to forwarding addresses that have no port.
const DefaultPort = 53

// Forwarding is an immutable set of forwarding rules. A nil *Forwarding
// matches nothing. It is safe for concurrent use.
type Forwarding struct {
	m *matcher[[]string]
}

// ParseForwarding reads dnscrypt-proxy style forwarding rules:
// "pattern addr[:port][,addr[:port]...]" per line. Spaces around commas are
// allowed. IPv6 addresses may be bare ("2001:db8::1") or bracketed
// ("[2001:db8::1]", "[2001:db8::1]:5353"). Missing ports default to 53, and
// addresses are returned in host:port form ("192.168.1.1:53", "[::1]:53").
// dnscrypt-proxy keywords starting with '$' ($BOOTSTRAP, $DHCP) are kept
// verbatim. Lines with the same pattern accumulate their addresses. Errors
// are *ParseError values carrying the line number.
func ParseForwarding(r io.Reader) (*Forwarding, error) {
	m := newMatcher[[]string]()
	err := scanRules(r, func(line int, f []string) error {
		if len(f) < 2 {
			return lineErr(line, "want \"pattern addr[,addr...]\", got %d field", len(f))
		}
		k, pat, err := parsePattern(f[0])
		if err != nil {
			return lineErr(line, "%v", err)
		}
		var addrs []string
		for a := range strings.SplitSeq(strings.Join(f[1:], ""), ",") {
			addr, err := parseForwardAddr(a)
			if err != nil {
				return lineErr(line, "%v", err)
			}
			addrs = append(addrs, addr)
		}
		v := m.add(k, pat)
		for _, a := range addrs {
			if !slices.Contains(*v, a) {
				*v = append(*v, a)
			}
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	return &Forwarding{m: m}, nil
}

// parseForwardAddr normalizes one forwarding server address to host:port.
func parseForwardAddr(s string) (string, error) {
	switch {
	case s == "":
		return "", fmt.Errorf("empty server address")
	case strings.HasPrefix(s, "$"):
		return s, nil
	}
	var ap netip.AddrPort
	if inner, ok := strings.CutPrefix(s, "["); ok && strings.HasSuffix(s, "]") {
		a, err := netip.ParseAddr(strings.TrimSuffix(inner, "]"))
		if err != nil {
			return "", fmt.Errorf("invalid server address %q", s)
		}
		ap = netip.AddrPortFrom(a, DefaultPort)
	} else if a, err := netip.ParseAddr(s); err == nil {
		ap = netip.AddrPortFrom(a, DefaultPort)
	} else if ap, err = netip.ParseAddrPort(s); err != nil {
		return "", fmt.Errorf("invalid server address %q", s)
	}
	if ap.Port() == 0 {
		return "", fmt.Errorf("invalid port in server address %q", s)
	}
	return netip.AddrPortFrom(ap.Addr().Unmap(), ap.Port()).String(), nil
}

// Match returns the server addresses of the best rule matching qname.
// The returned slice is shared with the rule set and must not be modified.
func (f *Forwarding) Match(qname string) ([]string, bool) {
	if f == nil {
		return nil, false
	}
	v, ok := f.m.match(qname)
	if !ok {
		return nil, false
	}
	return *v, true
}

// Len returns the number of distinct patterns.
func (f *Forwarding) Len() int {
	if f == nil {
		return 0
	}
	return f.m.n
}

// LoadForwardingFile parses the forwarding rules file at path.
func LoadForwardingFile(path string) (*Forwarding, error) {
	file, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer file.Close()
	fw, err := ParseForwarding(file)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	return fw, nil
}
