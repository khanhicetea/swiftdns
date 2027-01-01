package server

import (
	"strings"

	"github.com/miekg/dns"
)

// statsZone is the control name behind `swiftdns stats`: a CHAOS TXT query for
// it returns one TXT record per line of text.
const statsZone = "stats.swiftdns."

// StatsQuery builds the control query for the daemon's stats. It must be sent
// over TCP.
func StatsQuery() *dns.Msg {
	m := new(dns.Msg)
	m.SetQuestion(statsZone, dns.TypeTXT)
	m.Question[0].Qclass = dns.ClassCHAOS
	return m
}

// ParseStatsReply decodes the reply to a StatsQuery. ok is false when the
// server did not return stats.
func ParseStatsReply(m *dns.Msg) (lines []string, ok bool) {
	if m.Rcode != dns.RcodeSuccess || len(m.Answer) == 0 {
		return nil, false
	}
	for _, rr := range m.Answer {
		t, isTXT := rr.(*dns.TXT)
		if !isTXT || !strings.EqualFold(t.Hdr.Name, statsZone) {
			return nil, false
		}
		lines = append(lines, strings.Join(t.Txt, ""))
	}
	return lines, true
}

func isStatsQuery(q dns.Question) bool {
	return q.Qclass == dns.ClassCHAOS && q.Qtype == dns.TypeTXT && strings.EqualFold(q.Name, statsZone)
}

// serveStats answers a stats query, for this machine only (see serveFlush).
func (s *Server) serveStats(w dns.ResponseWriter, req *dns.Msg) {
	if s.o.StatsText == nil || !isLocalTCP(w.RemoteAddr(), w.LocalAddr()) {
		_ = w.WriteMsg(reply(req, dns.RcodeRefused))
		return
	}
	m := reply(req, dns.RcodeSuccess)
	for _, line := range s.o.StatsText() {
		m.Answer = append(m.Answer, &dns.TXT{
			Hdr: dns.RR_Header{Name: req.Question[0].Name, Rrtype: dns.TypeTXT, Class: dns.ClassCHAOS},
			Txt: []string{line[:min(len(line), 255)]}, // a TXT string holds 255 bytes
		})
	}
	_ = w.WriteMsg(m)
}
