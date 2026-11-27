package server

import (
	"sync"
	"testing"
	"time"

	"github.com/miekg/dns"
)

// A panicking leader must release its followers with an error instead of
// blocking them forever.
func TestFlightPanicReleasesFollowers(t *testing.T) {
	var g group
	started := make(chan struct{})
	var wg sync.WaitGroup
	wg.Go(func() {
		defer func() { _ = recover() }()
		_, err := g.do("k", func() (*dns.Msg, error) {
			close(started)
			time.Sleep(50 * time.Millisecond)
			panic("boom")
		})
		if err == nil {
			t.Error("leader: want error after panic")
		}
	})
	<-started
	done := make(chan error, 1)
	go func() {
		_, err := g.do("k", func() (*dns.Msg, error) { return new(dns.Msg), nil })
		done <- err
	}()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("follower blocked after leader panicked")
	}
	wg.Wait()
	if _, err := g.do("k", func() (*dns.Msg, error) { return new(dns.Msg), nil }); err != nil {
		t.Fatalf("key not released after panic: %v", err)
	}
}
