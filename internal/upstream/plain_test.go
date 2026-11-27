package upstream

import (
	"context"
	"net"
	"sync/atomic"
	"testing"
	"time"

	"github.com/miekg/dns"
)

// testDNSServer runs UDP and TCP dns.Servers on the same 127.0.0.1 port.
//
//	big.test.  over UDP: empty reply with TC set; over TCP: 50 A records
//	slow.test. never answered
//	anything else: one A record 192.0.2.53
type testDNSServer struct {
	addr     string
	udpCount atomic.Int32
	tcpCount atomic.Int32
}

func newTestDNSServer(t *testing.T) *testDNSServer {
	t.Helper()
	s := &testDNSServer{}
	var (
		pc  net.PacketConn
		ln  net.Listener
		err error
	)
	for range 20 { // the UDP port may be taken for TCP; retry with a new one
		pc, err = net.ListenPacket("udp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		ln, err = net.Listen("tcp", pc.LocalAddr().String())
		if err == nil {
			break
		}
		pc.Close()
	}
	if err != nil {
		t.Fatal(err)
	}
	s.addr = pc.LocalAddr().String()

	h := dns.HandlerFunc(s.serve)
	for _, srv := range []*dns.Server{{PacketConn: pc, Handler: h}, {Listener: ln, Handler: h}} {
		started := make(chan struct{})
		srv.NotifyStartedFunc = func() { close(started) }
		go srv.ActivateAndServe()
		<-started
		t.Cleanup(func() { srv.Shutdown() })
	}
	return s
}

func (s *testDNSServer) serve(w dns.ResponseWriter, q *dns.Msg) {
	_, isTCP := w.RemoteAddr().(*net.TCPAddr)
	if isTCP {
		s.tcpCount.Add(1)
	} else {
		s.udpCount.Add(1)
	}
	name := q.Question[0].Name
	m := new(dns.Msg)
	m.SetReply(q)
	a := func(i byte) dns.RR {
		return &dns.A{
			Hdr: dns.RR_Header{Name: name, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 60},
			A:   net.IPv4(192, 0, 2, i),
		}
	}
	switch name {
	case "slow.test.":
		return
	case "big.test.":
		if !isTCP {
			m.Truncated = true
			break
		}
		for i := range 50 {
			m.Answer = append(m.Answer, a(byte(i+1)))
		}
	default:
		m.Answer = append(m.Answer, a(53))
	}
	w.WriteMsg(m)
}

func TestPlainUDP(t *testing.T) {
	s := newTestDNSServer(t)
	p := NewPlain("ts", s.addr, time.Second)
	req := query("host.ts.net", dns.TypeA)
	before := req.String()
	resp, err := p.Exchange(t.Context(), req)
	if err != nil {
		t.Fatal(err)
	}
	if resp.Id != req.Id || len(resp.Answer) != 1 {
		t.Fatalf("resp = %v", resp)
	}
	if req.String() != before {
		t.Error("Exchange mutated req")
	}
	if s.udpCount.Load() != 1 || s.tcpCount.Load() != 0 {
		t.Errorf("udp=%d tcp=%d, want 1/0", s.udpCount.Load(), s.tcpCount.Load())
	}
}

func TestPlainTruncationFallsBackToTCP(t *testing.T) {
	s := newTestDNSServer(t)
	p := NewPlain("ts", s.addr, time.Second)
	resp, err := p.Exchange(t.Context(), query("big.test", dns.TypeA))
	if err != nil {
		t.Fatal(err)
	}
	if resp.Truncated || len(resp.Answer) != 50 {
		t.Fatalf("got TC=%v and %d answers, want full TCP answer", resp.Truncated, len(resp.Answer))
	}
	if s.udpCount.Load() != 1 || s.tcpCount.Load() != 1 {
		t.Errorf("udp=%d tcp=%d, want 1/1", s.udpCount.Load(), s.tcpCount.Load())
	}
}

func TestPlainTimeout(t *testing.T) {
	s := newTestDNSServer(t)

	p := NewPlain("ts", s.addr, 100*time.Millisecond)
	start := time.Now()
	if _, err := p.Exchange(t.Context(), query("slow.test", dns.TypeA)); err == nil {
		t.Fatal("want timeout")
	}
	if el := time.Since(start); el > time.Second {
		t.Errorf("took %v", el)
	}

	// Cancellation without a deadline also unblocks the read.
	p = NewPlain("ts", s.addr, 10*time.Second)
	ctx, cancel := context.WithCancel(t.Context())
	time.AfterFunc(100*time.Millisecond, cancel)
	start = time.Now()
	if _, err := p.Exchange(ctx, query("slow.test", dns.TypeA)); err == nil {
		t.Fatal("want cancellation error")
	}
	if el := time.Since(start); el > time.Second {
		t.Errorf("cancel took %v", el)
	}
}

func TestNewPlainDefaultPort(t *testing.T) {
	if p := NewPlain("", "100.100.100.100", 0); p.Addr() != "100.100.100.100:53" || p.Name() != p.Addr() || p.timeout != defaultPlainTimeout {
		t.Errorf("addr=%q name=%q timeout=%v", p.Addr(), p.Name(), p.timeout)
	}
	if p := NewPlain("x", "fd7a:115c:a1e0::53", 0); p.Addr() != "[fd7a:115c:a1e0::53]:53" {
		t.Errorf("addr=%q", p.Addr())
	}
}
