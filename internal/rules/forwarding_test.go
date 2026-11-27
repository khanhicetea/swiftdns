package rules

import (
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"
)

func TestParseForwardAddr(t *testing.T) {
	tests := []struct {
		in, want string
		bad      bool
	}{
		{in: "192.168.1.1", want: "192.168.1.1:53"},
		{in: "192.168.0.1:1053", want: "192.168.0.1:1053"},
		{in: "[2001:DB8::42]", want: "[2001:db8::42]:53"},
		{in: "[2001:DB8::42]:1053", want: "[2001:db8::42]:1053"},
		{in: "[::1]:53", want: "[::1]:53"},
		{in: "::1", want: "[::1]:53"},
		{in: "2001:db8::1", want: "[2001:db8::1]:53"},
		{in: "::ffff:10.0.0.1", want: "10.0.0.1:53"},
		{in: "$BOOTSTRAP", want: "$BOOTSTRAP"},
		{in: "$DHCP", want: "$DHCP"},
		{in: "", bad: true},
		{in: "dns.example.com", bad: true},
		{in: "1.2.3.4:0", bad: true},
		{in: "1.2.3.4:99999", bad: true},
		{in: "[::1", bad: true},
		{in: "[nope]", bad: true},
	}
	for _, tt := range tests {
		t.Run(tt.in, func(t *testing.T) {
			got, err := parseForwardAddr(tt.in)
			if tt.bad {
				if err == nil {
					t.Fatalf("got %q, want error", got)
				}
				return
			}
			if err != nil || got != tt.want {
				t.Fatalf("got %q, %v; want %q", got, err, tt.want)
			}
		})
	}
}

func TestForwarding(t *testing.T) {
	f, err := ParseForwarding(strings.NewReader(`
## from dnscrypt-proxy example-forwarding-rules.txt, uncommented
lan              192.168.1.1
home.arpa        192.168.1.1
192.in-addr.arpa 192.168.1.1
internal         192.168.1.1,$DHCP,$BOOTSTRAP
example.com      9.9.9.9,8.8.8.8
ipv6.example.com [2001:DB8::42]
x.example.com    192.168.0.1:1053
y.example.com    [2001:DB8::42]:1053   # inline comment
onion            127.0.0.1:9053
spaced.test      10.0.0.1 , 10.0.0.2,  [::1]:5353
multi.test       10.0.0.1
multi.test       10.0.0.2,10.0.0.1
=only.test       10.9.9.9
`))
	if err != nil {
		t.Fatal(err)
	}
	tests := []struct {
		qname string
		want  []string
	}{
		{"printer.lan", []string{"192.168.1.1:53"}},
		{"LAN.", []string{"192.168.1.1:53"}},
		{"1.1.168.192.in-addr.arpa.", []string{"192.168.1.1:53"}},
		{"svc.internal", []string{"192.168.1.1:53", "$DHCP", "$BOOTSTRAP"}},
		{"www.example.com", []string{"9.9.9.9:53", "8.8.8.8:53"}},
		{"a.ipv6.example.com", []string{"[2001:db8::42]:53"}},
		{"x.example.com", []string{"192.168.0.1:1053"}},
		{"Y.Example.Com.", []string{"[2001:db8::42]:1053"}},
		{"abc.onion", []string{"127.0.0.1:9053"}},
		{"spaced.test", []string{"10.0.0.1:53", "10.0.0.2:53", "[::1]:5353"}},
		{"multi.test", []string{"10.0.0.1:53", "10.0.0.2:53"}},
		{"only.test", []string{"10.9.9.9:53"}},
		{"sub.only.test", nil},
		{"google.com", nil},
		{"arpa", nil},
	}
	for _, tt := range tests {
		got, ok := f.Match(tt.qname)
		if ok != (tt.want != nil) || !slices.Equal(got, tt.want) {
			t.Errorf("Match(%q) = %v, %v; want %v", tt.qname, got, ok, tt.want)
		}
	}
}

func TestForwardingErrors(t *testing.T) {
	tests := []struct {
		name string
		src  string
		line int
	}{
		{"no target", "lan 1.1.1.1\nhome\n", 2},
		{"hostname", "# x\nlan dns.local", 2},
		{"empty in list", "lan 1.1.1.1,,2.2.2.2", 1},
		{"trailing comma", "lan 1.1.1.1,", 1},
		{"bad port", "\nlan 1.1.1.1:0", 2},
		{"bad pattern", "lan[ 1.1.1.1", 1},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := ParseForwarding(strings.NewReader(tt.src))
			pe, ok := errors.AsType[*ParseError](err)
			if !ok || pe.Line != tt.line {
				t.Fatalf("err = %v, want ParseError on line %d", err, tt.line)
			}
		})
	}
}

func TestForwardingReferenceFile(t *testing.T) {
	f, err := LoadForwardingFile("testdata/example-forwarding-rules.txt")
	if err != nil {
		t.Fatal(err)
	}
	if f.Len() != 0 {
		t.Fatalf("Len = %d, want 0 (all rules are commented out)", f.Len())
	}
	if _, ok := f.Match("printer.lan"); ok {
		t.Fatal("unexpected match")
	}
}

func TestForwardingNil(t *testing.T) {
	var f *Forwarding
	if _, ok := f.Match("lan"); ok || f.Len() != 0 {
		t.Fatal("nil Forwarding matched")
	}
}

// benchRules builds 5,000 cloaking rules: 2,000 exact, 2,900 suffix and
// 100 wildcard (prefix, substring, glob) rules.
func benchRules() string {
	var sb strings.Builder
	for i := range 2000 {
		fmt.Fprintf(&sb, "=host%d.exact.test 10.0.%d.%d\n", i, i/256, i%256)
	}
	for i := range 2900 {
		fmt.Fprintf(&sb, "domain%d.suffix.test 10.1.%d.%d\n", i, i/256, i%256)
	}
	for i := range 100 {
		switch i % 3 {
		case 0:
			fmt.Fprintf(&sb, "pre%d.* 10.2.0.%d\n", i, i)
		case 1:
			fmt.Fprintf(&sb, "*sub%d* 10.2.0.%d\n", i, i)
		default:
			fmt.Fprintf(&sb, "g%d?.*.glob 10.2.0.%d\n", i, i)
		}
	}
	return sb.String()
}

func BenchmarkCloakingMatch(b *testing.B) {
	c, err := ParseCloaking(strings.NewReader(benchRules()))
	if err != nil {
		b.Fatal(err)
	}
	if c.Len() != 5000 {
		b.Fatalf("Len = %d", c.Len())
	}
	for _, bc := range []struct{ name, qname string }{
		{"exact", "host1234.exact.test."},
		{"suffix", "a.b.c.domain2345.suffix.test."},
		{"wildcard", "x.sub97.example."},
		{"miss", "www.notmatched.example.org."},
	} {
		b.Run(bc.name, func(b *testing.B) {
			for b.Loop() {
				c.Match(bc.qname)
			}
		})
	}
}
