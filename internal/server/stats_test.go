package server

import (
	"slices"
	"testing"

	"github.com/miekg/dns"
)

func TestStatsQuery(t *testing.T) {
	want := []string{"queries 1", "cache 2 hits (4.1%)"}
	h := newHarness(t, setup{mod: func(o *Options) { o.StatsText = func() []string { return want } }})
	if got, ok := ParseStatsReply(h.ask(t, "tcp", StatsQuery())); !ok || !slices.Equal(got, want) {
		t.Errorf("stats = %q, %v; want %q", got, ok, want)
	}
	if r := h.ask(t, "udp", StatsQuery()); r.Rcode != dns.RcodeRefused {
		t.Errorf("over UDP: rcode = %s, want REFUSED", dns.RcodeToString[r.Rcode])
	}
	if n := h.up.calls.Load(); n != 0 {
		t.Errorf("stats query reached the upstream %d times", n)
	}
}
