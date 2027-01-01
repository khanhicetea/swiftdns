package main

import (
	"slices"
	"testing"
	"time"

	"github.com/khanhicetea/swiftdns/internal/server"
	"github.com/khanhicetea/swiftdns/internal/upstream"
)

func TestStatsText(t *testing.T) {
	got := statsText(90*time.Second, server.Stats{Queries: 200, CacheHits: 50, Stale: 101, Upstream: 150, Errors: 2, Rewritten: 7, Local: 3},
		42, []upstream.Stat{{Name: "quad9", EWMA: 101 * time.Millisecond, Queries: 9, Errors: 1}}, nil)
	want := []string{
		"swiftdns    dev, up 1m30s",
		"queries     200",
		"cache       50 hits (25.0%), 101 stale (50.5%), 42 entries",
		"local       3",
		"rewritten   7",
		"upstream    150 exchanges, 2 errors",
		"  quad9      101ms, 9 queries, 1 errors",
	}
	if !slices.Equal(got, want) {
		t.Errorf("statsText = %q\nwant %q", got, want)
	}
}
