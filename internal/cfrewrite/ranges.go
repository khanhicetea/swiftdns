package cfrewrite

import (
	"math/rand/v2"
	"net"
	"net/netip"
	"slices"
)

// Cloudflare ranges from https://www.cloudflare.com/ips/
var (
	cfV4 = mustPrefixes(
		"173.245.48.0/20", "103.21.244.0/22", "103.22.200.0/22", "103.31.4.0/22",
		"141.101.64.0/18", "108.162.192.0/18", "190.93.240.0/20", "188.114.96.0/20",
		"197.234.240.0/22", "198.41.128.0/17", "162.158.0.0/15", "104.16.0.0/13",
		"104.24.0.0/14", "172.64.0.0/13", "131.0.72.0/22",
	)
	cfV6 = mustPrefixes(
		"2400:cb00::/32", "2606:4700::/32", "2803:f800::/32", "2405:b500::/32",
		"2405:8100::/32", "2a06:98c0::/29", "2c0f:f248::/32",
	)
)

// cfKeepV4 is Cloudflare Spectrum: each IP proxies one customer's TCP/UDP
// service (e.g. SSH on gitlab.com), often with no CNAME that gives it away.
var cfKeepV4 = mustPrefixes("172.65.0.0/16")

func mustPrefixes(ss ...string) []netip.Prefix {
	ps := make([]netip.Prefix, 0, len(ss))
	for _, s := range ss {
		ps = append(ps, netip.MustParsePrefix(s))
	}
	return ps
}

func inAny(ps []netip.Prefix, ip net.IP) bool {
	a, ok := netip.AddrFromSlice(ip)
	if !ok {
		return false
	}
	a = a.Unmap()
	return slices.ContainsFunc(ps, func(p netip.Prefix) bool { return p.Contains(a) })
}

// IsCloudflare reports whether ip is in one of Cloudflare's published v4 or
// v6 ranges. IPv4-mapped IPv6 addresses are treated as IPv4.
func IsCloudflare(ip net.IP) bool {
	return inAny(cfV4, ip) || inAny(cfV6, ip)
}

// IsCloudFront reports whether ip is in one of AWS CloudFront's published v4
// or v6 edge ranges. IPv4-mapped IPv6 addresses are treated as IPv4.
func IsCloudFront(ip net.IP) bool {
	return inAny(cloudfrontV4, ip) || inAny(cloudfrontV6, ip)
}

// IsBunnyCDN reports whether ip is in BunnyCDN's published v4 or v6 edge list.
// IPv4-mapped IPv6 addresses are treated as IPv4.
func IsBunnyCDN(ip net.IP) bool {
	return inAny(bunnyV4, ip) || inAny(bunnyV6, ip)
}

// randomCandidates samples random host addresses from every Cloudflare v4
// range, with current first.
func randomCandidates(current netip.Addr) []netip.Addr {
	return randomCandidatesFor(cfV4, current)
}

// randomCandidatesFor samples random host addresses from v4, with current first.
// For large prefix sets (e.g. CloudFront's 200+ prefixes), it samples a random
// subset of prefixes so fallback probing stays bounded.
func randomCandidatesFor(v4 []netip.Prefix, current netip.Addr) []netip.Addr {
	seen := map[netip.Addr]bool{}
	var out []netip.Addr
	add := func(a netip.Addr) {
		if a.IsValid() && !seen[a] {
			seen[a] = true
			out = append(out, a)
		}
	}
	add(current)

	prefixes := v4
	perPrefix := 4
	if len(v4) > 30 {
		perm := rand.Perm(len(v4))
		limit := min(48, len(v4))
		prefixes = make([]netip.Prefix, limit)
		for i := range limit {
			prefixes[i] = v4[perm[i]]
		}
		perPrefix = 2
	}

	for _, pfx := range prefixes {
		n := perPrefix
		if len(v4) <= 30 && pfx.Bits() <= 15 {
			n = 12
		}
		base := pfx.Masked().Addr().As4()
		baseU := uint32(base[0])<<24 | uint32(base[1])<<16 | uint32(base[2])<<8 | uint32(base[3])
		size := uint32(1) << (32 - pfx.Bits())
		for range n {
			u := baseU + rand.Uint32N(size)
			if last := byte(u); last == 0 || last == 255 {
				continue
			}
			add(netip.AddrFrom4([4]byte{byte(u >> 24), byte(u >> 16), byte(u >> 8), byte(u)}))
		}
	}
	return out
}
