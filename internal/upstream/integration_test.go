//go:build integration

package upstream

import (
	"testing"
	"time"

	"github.com/miekg/dns"
)

// Run with: go test -tags integration -run Integration -v ./internal/upstream/
func TestIntegrationRealDoH(t *testing.T) {
	cfgs := []DoHConfig{
		{Name: "quad9", URL: "https://dns.quad9.net/dns-query", Bootstrap: []string{"9.9.9.9", "149.112.112.112"}},
		{Name: "cloudflare", URL: "https://cloudflare-dns.com/dns-query", Bootstrap: []string{"1.1.1.1", "1.0.0.1"}},
		// 192.0.2.1 (TEST-NET-1) black-holes the SYN; the staggered dial must
		// move on to 9.9.9.9 after ~250ms instead of waiting for a timeout.
		{Name: "quad9-stagger", URL: "https://dns.quad9.net/dns-query", Bootstrap: []string{"192.0.2.1", "9.9.9.9"}},
	}
	var rs []Resolver
	for _, cfg := range cfgs {
		d, err := NewDoH(cfg, 5*time.Second)
		if err != nil {
			t.Fatal(err)
		}
		rs = append(rs, d)
		for i := range 2 { // second query reuses the HTTP/2 connection
			start := time.Now()
			resp, err := d.Exchange(t.Context(), query("example.com", dns.TypeA))
			if err != nil {
				t.Fatalf("%s: %v", cfg.Name, err)
			}
			t.Logf("%s #%d: %s in %v, %d answers: %v", cfg.Name, i+1,
				dns.RcodeToString[resp.Rcode], time.Since(start), len(resp.Answer), resp.Answer)
		}
	}

	p := NewPool(rs...)
	p.Warmup(t.Context())
	for range 10 {
		if _, err := p.Exchange(t.Context(), query("example.com", dns.TypeAAAA)); err != nil {
			t.Fatal(err)
		}
	}
	for _, s := range p.Stats() {
		t.Logf("stat %+v", s)
	}
}
