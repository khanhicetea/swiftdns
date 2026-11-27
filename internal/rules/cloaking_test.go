package rules

import (
	"errors"
	"net/netip"
	"slices"
	"strings"
	"testing"

	"github.com/miekg/dns"
)

func mustCloak(t *testing.T, src string) *Cloaking {
	t.Helper()
	c, err := ParseCloaking(strings.NewReader(src))
	if err != nil {
		t.Fatalf("ParseCloaking: %v", err)
	}
	return c
}

func addrs(ss ...string) []netip.Addr {
	var out []netip.Addr
	for _, s := range ss {
		out = append(out, netip.MustParseAddr(s))
	}
	return out
}

func TestCloakingMatch(t *testing.T) {
	c := mustCloak(t, `
# comment line
=exact.example        10.0.0.1
example.com           10.0.0.2
*.workers.dev         10.0.0.3
deep.example.com      10.0.0.4   # longer suffix wins
=deep.example.com     10.0.0.5   # exact beats suffix
ads.*                 10.0.0.6
*tracker*             10.0.0.7
img?.cdn.net          10.0.0.8
*.ads.*               10.0.0.9
a[0-9].glob.org       10.0.0.10
*leading.org          10.0.0.11
Mixed.CASE.Org.       10.0.0.12
cname.test            Target.Example.NET.
`)
	tests := []struct {
		qname string
		want  string // "" = no match; otherwise IP or name
	}{
		{"exact.example", "10.0.0.1"},
		{"exact.example.", "10.0.0.1"},
		{"EXACT.Example.", "10.0.0.1"},
		{"sub.exact.example", ""},
		{"example.com", "10.0.0.2"},
		{"www.example.com.", "10.0.0.2"},
		{"a.b.c.example.com", "10.0.0.2"},
		{"notexample.com", ""},
		{"workers.dev", "10.0.0.3"},
		{"foo.workers.dev", "10.0.0.3"},
		{"a.b.workers.dev.", "10.0.0.3"},
		{"myworkers.dev", ""},
		{"deep.example.com", "10.0.0.5"},
		{"x.deep.example.com", "10.0.0.4"},
		{"ads.example.org", "10.0.0.6"},
		{"ads", ""},
		{"my-tracker-host.net", "10.0.0.7"},
		{"img1.cdn.net", "10.0.0.8"},
		{"img12.cdn.net", ""},
		{"x.ads.y", "10.0.0.9"},
		{"a7.glob.org", "10.0.0.10"},
		{"ab.glob.org", ""},
		{"leading.org", "10.0.0.11"},
		{"x.leading.org", "10.0.0.11"},
		{"mixed.case.org", "10.0.0.12"},
		{"WWW.MIXED.case.ORG.", "10.0.0.12"},
		{"cname.test", "target.example.net"},
		{"unrelated.io", ""},
		{"", ""},
		{".", ""},
	}
	for _, tt := range tests {
		t.Run(tt.qname, func(t *testing.T) {
			got, ok := c.Match(tt.qname)
			if tt.want == "" {
				if ok {
					t.Fatalf("Match(%q) = %+v, want no match", tt.qname, got)
				}
				return
			}
			if !ok {
				t.Fatalf("Match(%q): no match, want %s", tt.qname, tt.want)
			}
			if a, err := netip.ParseAddr(tt.want); err == nil {
				if !slices.Equal(got.IPs, []netip.Addr{a}) || got.Name != "" {
					t.Fatalf("Match(%q) = %+v, want IP %s", tt.qname, got, a)
				}
			} else if got.Name != tt.want || len(got.IPs) != 0 {
				t.Fatalf("Match(%q) = %+v, want name %s", tt.qname, got, tt.want)
			}
		})
	}
}

func TestCloakingPrecedence(t *testing.T) {
	tests := []struct {
		name  string
		rules string
		qname string
		want  string
	}{
		{"exact over suffix", "foo.com 1.1.1.1\n=www.foo.com 2.2.2.2", "www.foo.com", "2.2.2.2"},
		{"exact over wildcard", "*foo* 1.1.1.1\n=www.foo.com 2.2.2.2", "www.foo.com", "2.2.2.2"},
		{"longest suffix", "foo.com 1.1.1.1\nwww.foo.com 2.2.2.2\nfoo.com. 1.1.1.1", "a.www.foo.com", "2.2.2.2"},
		{"longest suffix reversed order", "www.foo.com 2.2.2.2\nfoo.com 1.1.1.1", "a.www.foo.com", "2.2.2.2"},
		{"suffix over wildcard", "www.* 1.1.1.1\nfoo.com 2.2.2.2", "www.foo.com", "2.2.2.2"},
		{"wildcards in file order", "*foo* 1.1.1.1\nwww.* 2.2.2.2", "www.foo.com", "1.1.1.1"},
		{"wildcards in file order 2", "www.* 2.2.2.2\n*foo* 1.1.1.1", "www.foo.com", "2.2.2.2"},
		{"repeat keeps first position", "w*.foo.com 1.1.1.1\nwww.* 2.2.2.2\nw*.foo.com 1.1.1.1", "www.foo.com", "1.1.1.1"},
		{"root suffix is fallback", ". 9.9.9.9\nfoo.com 1.1.1.1", "bar.org", "9.9.9.9"},
		{"root suffix loses to longer", ". 9.9.9.9\nfoo.com 1.1.1.1", "a.foo.com", "1.1.1.1"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, ok := mustCloak(t, tt.rules).Match(tt.qname)
			if !ok || !slices.Equal(got.IPs, addrs(tt.want)) {
				t.Fatalf("Match(%q) = %+v, %v; want %s", tt.qname, got, ok, tt.want)
			}
		})
	}
}

func TestCloakingAccumulate(t *testing.T) {
	c := mustCloak(t, `
localhost   127.0.0.1
localhost   ::1
localhost   127.0.0.1   # duplicate ignored
ads.*       192.168.100.1
ads.*       192.168.100.2
ads.*       ::ffff:192.168.100.3
`)
	tests := []struct {
		qname string
		want  []netip.Addr
	}{
		{"localhost", addrs("127.0.0.1", "::1")},
		{"ads.x", addrs("192.168.100.1", "192.168.100.2", "192.168.100.3")},
	}
	for _, tt := range tests {
		got, ok := c.Match(tt.qname)
		if !ok || !slices.Equal(got.IPs, tt.want) {
			t.Errorf("Match(%q) = %+v, %v; want %v", tt.qname, got, ok, tt.want)
		}
	}
	if c.Len() != 2 {
		t.Errorf("Len = %d, want 2", c.Len())
	}
}

func TestCloakingErrors(t *testing.T) {
	tests := []struct {
		name string
		src  string
		line int
	}{
		{"one field", "# c\n\nfoo.com\n", 3},
		{"three fields", "foo.com 1.1.1.1 2.2.2.2", 1},
		{"bad target", "ok.com 1.1.1.1\nfoo.com not_a*host", 2},
		{"bad glob", "\n\n\n\nfoo[.com 1.1.1.1", 5},
		{"empty exact", "= 1.1.1.1", 1},
		{"wildcard in exact", "=*.foo.com 1.1.1.1", 1},
		{"lonely star", "* 1.1.1.1", 1},
		{"double star", "** 1.1.1.1", 1},
		{"zone", "foo.com fe80::1%en0", 1},
		{"mix ip then name", "foo.com 1.1.1.1\nfoo.com bar.com", 2},
		{"mix name then ip", "foo.com bar.com\nfoo.com 1.1.1.1", 2},
		{"two names", "foo.com bar.com\nfoo.com baz.com", 2},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			c, err := ParseCloaking(strings.NewReader(tt.src))
			if err == nil {
				t.Fatalf("ParseCloaking succeeded: %+v", c)
			}
			pe, ok := errors.AsType[*ParseError](err)
			if !ok || pe.Line != tt.line {
				t.Fatalf("err = %v, want ParseError on line %d", err, tt.line)
			}
			if !strings.HasPrefix(err.Error(), "line ") {
				t.Fatalf("error %q lacks line prefix", err)
			}
		})
	}
}

func TestCloakingNil(t *testing.T) {
	var c *Cloaking
	if _, ok := c.Match("foo.com"); ok || c.Len() != 0 {
		t.Fatal("nil Cloaking matched")
	}
}

func TestCloakingReferenceFile(t *testing.T) {
	c, err := LoadCloakingFile("testdata/example-cloaking-rules.txt")
	if err != nil {
		t.Fatal(err)
	}
	tests := []struct {
		qname string
		ips   []netip.Addr
		name  string
	}{
		{"www.google.com", nil, "forcesafesearch.google.com"},
		{"www.google.fr.", nil, "forcesafesearch.google.com"},
		{"duckduckgo.com", nil, "safe.duckduckgo.com"},
		{"yandex.ru", nil, "familysearch.yandex.ru"},
		{"mail.yandex.ru", nil, "familysearch.yandex.ru"},
		{"m.youtube.com", nil, "restrictmoderate.youtube.com"},
		{"localhost", addrs("127.0.0.1", "::1"), ""},
	}
	for _, tt := range tests {
		got, ok := c.Match(tt.qname)
		if !ok || got.Name != tt.name || !slices.Equal(got.IPs, tt.ips) {
			t.Errorf("Match(%q) = %+v, %v; want %v %q", tt.qname, got, ok, tt.ips, tt.name)
		}
	}
	for _, q := range []string{"www.duckduckgo.com", "google.com", "ads.example.com"} {
		if got, ok := c.Match(q); ok {
			t.Errorf("Match(%q) = %+v, want no match", q, got)
		}
	}
}

func TestLoadMissingFile(t *testing.T) {
	if _, err := LoadCloakingFile("testdata/does-not-exist"); err == nil {
		t.Error("LoadCloakingFile: want error")
	}
	if _, err := LoadForwardingFile("testdata/does-not-exist"); err == nil {
		t.Error("LoadForwardingFile: want error")
	}
}

func TestAnswer(t *testing.T) {
	both := Target{IPs: addrs("10.0.0.1", "::1", "10.0.0.2")}
	v4 := Target{IPs: addrs("10.0.0.1")}
	tests := []struct {
		name   string
		qtype  uint16
		target Target
		edns   bool
		want   []string // RR values in order
	}{
		{"A", dns.TypeA, both, false, []string{"10.0.0.1", "10.0.0.2"}},
		{"AAAA", dns.TypeAAAA, both, true, []string{"::1"}},
		{"NODATA AAAA", dns.TypeAAAA, v4, true, nil},
		{"MX", dns.TypeMX, both, false, nil},
		{"TXT", dns.TypeTXT, v4, true, nil},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			req := new(dns.Msg)
			req.SetQuestion("Host.Example.", tt.qtype)
			req.Id = 4242
			if tt.edns {
				req.SetEdns0(1232, true)
			}
			m := Answer(req, tt.target, 60)
			if m == nil {
				t.Fatal("Answer returned nil")
			}
			if m.Id != 4242 || !m.Response || m.Rcode != dns.RcodeSuccess || m.Authoritative || !m.RecursionAvailable || !m.RecursionDesired {
				t.Fatalf("bad header: %+v", m.MsgHdr)
			}
			if len(m.Question) != 1 || m.Question[0] != req.Question[0] {
				t.Fatalf("question = %v", m.Question)
			}
			var got []string
			for _, rr := range m.Answer {
				h := rr.Header()
				if h.Name != "Host.Example." || h.Ttl != 60 || h.Class != dns.ClassINET || h.Rrtype != tt.qtype {
					t.Fatalf("bad RR header: %v", rr)
				}
				switch r := rr.(type) {
				case *dns.A:
					got = append(got, r.A.String())
				case *dns.AAAA:
					got = append(got, r.AAAA.String())
				}
			}
			if !slices.Equal(got, tt.want) {
				t.Fatalf("answers = %v, want %v", got, tt.want)
			}
			opt := m.IsEdns0()
			switch {
			case tt.edns && (opt == nil || opt.UDPSize() != 1232 || !opt.Do()):
				t.Fatalf("EDNS0 not mirrored: %v", opt)
			case !tt.edns && opt != nil:
				t.Fatalf("unexpected EDNS0: %v", opt)
			}
			if _, err := m.Pack(); err != nil {
				t.Fatalf("Pack: %v", err)
			}
		})
	}
}

func TestAnswerNil(t *testing.T) {
	req := new(dns.Msg)
	req.SetQuestion("x.", dns.TypeA)
	if m := Answer(req, Target{Name: "other.example"}, 60); m != nil {
		t.Errorf("CNAME target: got %v, want nil", m)
	}
	if m := Answer(new(dns.Msg), Target{IPs: addrs("1.1.1.1")}, 60); m != nil {
		t.Errorf("no question: got %v, want nil", m)
	}
}
