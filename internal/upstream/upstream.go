// Package upstream resolves DNS queries against remote servers: DNS-over-HTTPS
// (RFC 8484) upstreams, plain UDP/TCP forwarders, and a latency-aware pool
// that load-balances and fails over between them.
//
// Every Resolver in this package treats the request as read-only: it never
// mutates req, and a successful Exchange returns a fresh message whose Id
// equals req.Id.
package upstream

import (
	"context"
	"fmt"

	"github.com/miekg/dns"
)

// Resolver is satisfied by *DoH, *Plain and *Pool.
type Resolver interface {
	Exchange(ctx context.Context, req *dns.Msg) (*dns.Msg, error)
	Name() string
}

// RcodeError reports an upstream response whose RCODE means the upstream could
// not answer (SERVFAIL or REFUSED). The Pool treats it as a failure and fails
// over; Msg is the response as received, for callers that want to relay it.
type RcodeError struct {
	Upstream string
	Rcode    int
	Msg      *dns.Msg
}

func (e *RcodeError) Error() string {
	return fmt.Sprintf("upstream %s: rcode %s", e.Upstream, dns.RcodeToString[e.Rcode])
}

// isFailureRcode reports whether rcode means "try another upstream".
// NXDOMAIN and NOERROR are valid answers.
func isFailureRcode(rcode int) bool {
	return rcode == dns.RcodeServerFailure || rcode == dns.RcodeRefused
}
