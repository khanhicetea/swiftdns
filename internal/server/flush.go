package server

import (
	"net"
	"net/netip"
	"strconv"
	"strings"

	"github.com/miekg/dns"
)

// flushZone is the control name behind `swiftdns flush`. A CHAOS TXT query for
// it empties the cache; "<domain>.<flushZone>" drops only that domain and its
// subdomains.
const flushZone = "flush.swiftdns."

const flushOK = "flushed"

// FlushQuery builds the control query that flushes domain ("" = everything).
// It must be sent over TCP.
func FlushQuery(domain string) *dns.Msg {
	name := flushZone
	if domain = strings.Trim(domain, "."); domain != "" {
		name = domain + "." + flushZone
	}
	m := new(dns.Msg)
	m.SetQuestion(name, dns.TypeTXT)
	m.Question[0].Qclass = dns.ClassCHAOS
	return m
}

// FlushResult is the daemon's answer to a FlushQuery.
type FlushResult struct {
	Entries int    // cache entries removed
	OSError string // why the OS resolver cache was not flushed; "" = it was
}

// ParseFlushReply decodes the reply to a FlushQuery. ok is false when the
// server did not perform a flush.
func ParseFlushReply(m *dns.Msg) (res FlushResult, ok bool) {
	if m.Rcode != dns.RcodeSuccess || len(m.Answer) != 1 {
		return res, false
	}
	t, isTXT := m.Answer[0].(*dns.TXT)
	if !isTXT || len(t.Txt) != 3 || t.Txt[0] != flushOK {
		return res, false
	}
	n, err := strconv.Atoi(t.Txt[1])
	return FlushResult{Entries: n, OSError: t.Txt[2]}, err == nil
}

// flushDomain reports whether q is a flush command, and for which domain.
func flushDomain(q dns.Question) (domain string, ok bool) {
	if q.Qclass != dns.ClassCHAOS || q.Qtype != dns.TypeTXT {
		return "", false
	}
	name := strings.ToLower(dns.Fqdn(q.Name))
	if name == flushZone {
		return "", true
	}
	return strings.CutSuffix(name, "."+flushZone)
}

// serveFlush runs a flush command. Only this machine may flush, and only over
// TCP, where the client address cannot be spoofed.
func (s *Server) serveFlush(w dns.ResponseWriter, req *dns.Msg, domain string) {
	if !isLocalTCP(w.RemoteAddr(), w.LocalAddr()) {
		_ = w.WriteMsg(reply(req, dns.RcodeRefused))
		return
	}
	n := 0
	if s.o.Cache != nil {
		if domain == "" {
			n = s.o.Cache.Purge()
		} else {
			n = s.o.Cache.PurgeDomain(domain)
		}
	}
	osErr := ""
	if s.o.FlushOS != nil {
		if err := s.o.FlushOS(); err != nil {
			osErr = err.Error()
			osErr = osErr[:min(len(osErr), 200)] // a TXT string holds 255 bytes
		}
	}
	s.log.Info("cache flushed", "domain", domain, "entries", n, "os_error", osErr)

	m := reply(req, dns.RcodeSuccess)
	m.Answer = []dns.RR{&dns.TXT{
		Hdr: dns.RR_Header{Name: req.Question[0].Name, Rrtype: dns.TypeTXT, Class: dns.ClassCHAOS},
		Txt: []string{flushOK, strconv.Itoa(n), osErr},
	}}
	_ = w.WriteMsg(m)
}

func isLocalTCP(remote, local net.Addr) bool {
	r, ok := remote.(*net.TCPAddr)
	if !ok {
		return false
	}
	ip := r.AddrPort().Addr().Unmap()
	if ip.IsLoopback() {
		return true
	}
	// Listening on a LAN address: this machine connects from that same address.
	l, ok := local.(*net.TCPAddr)
	return ok && ip != netip.Addr{} && ip == l.AddrPort().Addr().Unmap()
}
