package server

import (
	"fmt"
	"sync"

	"github.com/miekg/dns"
)

// group coalesces concurrent identical upstream queries into one exchange.
type group struct {
	mu sync.Mutex
	m  map[string]*flight
}

type flight struct {
	done chan struct{}
	resp *dns.Msg
	err  error
}

// do runs fn once per key at a time. Callers that joined an in-flight call
// get their own copy of the response, so they may mutate it freely.
func (g *group) do(key string, fn func() (*dns.Msg, error)) (*dns.Msg, error) {
	g.mu.Lock()
	if g.m == nil {
		g.m = map[string]*flight{}
	}
	if f, ok := g.m[key]; ok {
		g.mu.Unlock()
		<-f.done
		if f.resp == nil {
			return nil, f.err
		}
		return f.resp.Copy(), f.err
	}
	f := &flight{done: make(chan struct{})}
	g.m[key] = f
	g.mu.Unlock()

	func() {
		// Always release followers, even if fn panics; otherwise they block forever.
		defer func() {
			if p := recover(); p != nil {
				f.resp, f.err = nil, fmt.Errorf("panic in upstream exchange: %v", p)
			}
			g.mu.Lock()
			delete(g.m, key)
			g.mu.Unlock()
			close(f.done)
		}()
		f.resp, f.err = fn()
	}()

	if f.resp == nil {
		return nil, f.err
	}
	return f.resp.Copy(), f.err
}
