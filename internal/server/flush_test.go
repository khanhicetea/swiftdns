package server

import (
	"errors"
	"net"
	"testing"

	"github.com/miekg/dns"
)

func TestFlush(t *testing.T) {
	osFlushes := 0
	var osErr error
	h := newHarness(t, setup{mod: func(o *Options) {
		o.FlushOS = func() error { osFlushes++; return osErr }
	}})
	names := []string{"example.com.", "www.example.com.", "notexample.com."}
	fill := func() {
		for _, n := range names {
			h.ask(t, "udp", query(n, dns.TypeA, 0))
		}
	}
	flush := func(domain string) FlushResult {
		t.Helper()
		res, ok := ParseFlushReply(h.ask(t, "tcp", FlushQuery(domain)))
		if !ok {
			t.Fatalf("flush %q was not performed", domain)
		}
		return res
	}

	fill()
	if res := flush("Example.COM"); res != (FlushResult{Entries: 2}) {
		t.Errorf("domain flush = %+v, want 2 entries", res)
	}
	if n := h.cache.Len(); n != 1 {
		t.Errorf("cache has %d entries after domain flush, want 1", n)
	}
	fill()
	osErr = errors.New("no rights")
	if res := flush(""); res != (FlushResult{Entries: 3, OSError: "no rights"}) {
		t.Errorf("full flush = %+v", res)
	}
	if n := h.cache.Len(); n != 0 {
		t.Errorf("cache has %d entries after full flush, want 0", n)
	}
	if osFlushes != 2 {
		t.Errorf("OS flushes = %d, want 2", osFlushes)
	}
}

func TestFlushRefusedOverUDP(t *testing.T) {
	h := newHarness(t, setup{})
	h.ask(t, "udp", query("example.com.", dns.TypeA, 0))
	if r := h.ask(t, "udp", FlushQuery("")); r.Rcode != dns.RcodeRefused {
		t.Errorf("rcode = %s, want REFUSED", dns.RcodeToString[r.Rcode])
	}
	if n := h.cache.Len(); n != 1 {
		t.Errorf("cache has %d entries, want 1", n)
	}
}

func TestIsLocalTCP(t *testing.T) {
	tcp := func(ip string) net.Addr { return &net.TCPAddr{IP: net.ParseIP(ip), Port: 1} }
	for _, c := range []struct {
		remote, local net.Addr
		want          bool
	}{
		{tcp("127.0.0.1"), tcp("127.0.0.1"), true},
		{tcp("::1"), tcp("::1"), true},
		{tcp("192.168.1.10"), tcp("192.168.1.10"), true},
		{tcp("192.168.1.20"), tcp("192.168.1.10"), false},
		{&net.UDPAddr{IP: net.ParseIP("127.0.0.1")}, tcp("127.0.0.1"), false},
	} {
		if got := isLocalTCP(c.remote, c.local); got != c.want {
			t.Errorf("isLocalTCP(%v, %v) = %v, want %v", c.remote, c.local, got, c.want)
		}
	}
}
