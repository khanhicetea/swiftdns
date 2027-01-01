package main

import (
	"fmt"
	"time"

	"github.com/khanhicetea/swiftdns/internal/cfrewrite"
	"github.com/khanhicetea/swiftdns/internal/server"
	"github.com/khanhicetea/swiftdns/internal/upstream"
	"github.com/miekg/dns"
)

// printStats asks the running daemon for its stats and prints them.
func printStats(cfgPath string) error {
	resp, addr, err := control(cfgPath, server.StatsQuery())
	if err != nil {
		return err
	}
	lines, ok := server.ParseStatsReply(resp)
	if !ok {
		return fmt.Errorf("the server on %s sent no stats (%s); if it is an older swiftdns, upgrade and restart it",
			addr, dns.RcodeToString[resp.Rcode])
	}
	for _, l := range lines {
		fmt.Println(l)
	}
	return nil
}

// statsText is what `swiftdns stats` prints, one element per line.
func statsText(up time.Duration, st server.Stats, entries int, ups []upstream.Stat, rws []*cfrewrite.Rewriter) []string {
	row := func(label, format string, args ...any) string {
		return fmt.Sprintf("%-12s", label) + fmt.Sprintf(format, args...)
	}
	pct := func(n uint64) float64 { return 100 * float64(n) / float64(max(st.Queries, 1)) }
	lines := []string{
		row("swiftdns", "%s, up %s", version, up.Round(time.Second)),
		row("queries", "%d", st.Queries),
		row("cache", "%d hits (%.1f%%), %d stale (%.1f%%), %d entries",
			st.CacheHits, pct(st.CacheHits), st.Stale, pct(st.Stale), entries),
		row("local", "%d", st.Local),
		row("rewritten", "%d", st.Rewritten),
		row("upstream", "%d exchanges, %d errors", st.Upstream, st.Errors),
	}
	for _, u := range ups {
		lines = append(lines, row("  "+u.Name, " %s, %d queries, %d errors", u.EWMA.Round(time.Millisecond), u.Queries, u.Errors))
	}
	if len(rws) > 0 {
		lines = append(lines, "best edge")
	}
	for _, rw := range rws {
		lines = append(lines, row("  "+rw.Name(), " %s", rw.Best()))
	}
	return lines
}
