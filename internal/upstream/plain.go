package upstream

import (
	"cmp"
	"context"
	"fmt"
	"net"
	"time"

	"github.com/miekg/dns"
)

const defaultPlainTimeout = 2 * time.Second

// Plain is a classic DNS resolver: UDP first, retried over TCP when the UDP
// reply has the TC bit set. Used for forwarding rules (e.g. ts.net to
// 100.100.100.100:53). Safe for concurrent use.
type Plain struct {
	name    string
	addr    string
	timeout time.Duration
	udp     *dns.Client
	tcp     *dns.Client
}

var _ Resolver = (*Plain)(nil)

// NewPlain returns a resolver for addr (host:port; a bare IP gets port 53).
// timeout bounds each Exchange, UDP and TCP attempts together (0 means 2s).
func NewPlain(name, addr string, timeout time.Duration) *Plain {
	timeout = cmp.Or(timeout, defaultPlainTimeout)
	if _, _, err := net.SplitHostPort(addr); err != nil {
		addr = net.JoinHostPort(addr, "53")
	}
	return &Plain{
		name:    cmp.Or(name, addr),
		addr:    addr,
		timeout: timeout,
		udp:     &dns.Client{Net: "udp", Timeout: timeout},
		tcp:     &dns.Client{Net: "tcp", Timeout: timeout},
	}
}

// Name returns the configured name.
func (p *Plain) Name() string { return p.name }

// Addr returns the server address (host:port).
func (p *Plain) Addr() string { return p.addr }

// Exchange sends req to the server. req is not modified and the reply's Id
// equals req.Id (miekg/dns discards replies with another Id).
func (p *Plain) Exchange(ctx context.Context, req *dns.Msg) (*dns.Msg, error) {
	ctx, cancel := context.WithTimeout(ctx, p.timeout)
	defer cancel()

	resp, err := p.exchange(ctx, p.udp, req)
	if resp != nil && resp.Truncated {
		// A truncated reply may also fail to unpack fully; either way retry
		// over TCP, which has no size limit.
		resp, err = p.exchange(ctx, p.tcp, req)
	}
	if err != nil {
		return nil, fmt.Errorf("plain %s: %w", p.name, err)
	}
	return resp, nil
}

func (p *Plain) exchange(ctx context.Context, c *dns.Client, req *dns.Msg) (*dns.Msg, error) {
	conn, err := c.DialContext(ctx, p.addr)
	if err != nil {
		return nil, err
	}
	defer conn.Close()
	// miekg/dns only honours the ctx deadline; unblock reads on cancellation too.
	stop := context.AfterFunc(ctx, func() { conn.SetDeadline(time.Now()) })
	defer stop()
	resp, _, err := c.ExchangeWithConnContext(ctx, req, conn)
	return resp, err
}
