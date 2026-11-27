package upstream

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/miekg/dns"
)

const testHost = "dns.test"

// selfSigned returns a certificate for testHost and a pool that trusts it.
func selfSigned(t *testing.T) (tls.Certificate, *x509.CertPool) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: testHost},
		DNSNames:              []string{testHost},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	leaf, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	pool := x509.NewCertPool()
	pool.AddCert(leaf)
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key, Leaf: leaf}, pool
}

// fakeDoH serves RFC 8484 POST requests over HTTP/2 on 127.0.0.1.
type fakeDoH struct {
	srv     *httptest.Server
	roots   *x509.CertPool
	port    string
	lastSNI atomic.Pointer[string]
	lastQ   atomic.Pointer[dns.Msg]
}

func newFakeDoH(t *testing.T, h http.HandlerFunc, setup ...func(*httptest.Server)) *fakeDoH {
	t.Helper()
	cert, roots := selfSigned(t)
	f := &fakeDoH{roots: roots}
	if h == nil {
		h = f.serveDNS(t)
	}
	f.srv = httptest.NewUnstartedServer(h)
	f.srv.EnableHTTP2 = true
	f.srv.TLS = &tls.Config{Certificates: []tls.Certificate{cert}}
	for _, fn := range setup {
		fn(f.srv)
	}
	f.srv.StartTLS()
	t.Cleanup(f.srv.Close)
	_, f.port, _ = net.SplitHostPort(f.srv.Listener.Addr().String())
	return f
}

// serveDNS checks the request shape and answers A queries with 192.0.2.1.
func (f *fakeDoH) serveDNS(t *testing.T) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		sni := r.TLS.ServerName
		f.lastSNI.Store(&sni)
		if r.Method != http.MethodPost || r.ProtoMajor != 2 ||
			r.Header.Get("Content-Type") != dohMediaType || r.Header.Get("Accept") != dohMediaType {
			t.Errorf("bad request: %s %s ct=%q accept=%q", r.Method, r.Proto,
				r.Header.Get("Content-Type"), r.Header.Get("Accept"))
			http.Error(w, "bad", http.StatusBadRequest)
			return
		}
		body, _ := io.ReadAll(r.Body)
		q := new(dns.Msg)
		if err := q.Unpack(body); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		f.lastQ.Store(q)
		resp := new(dns.Msg)
		resp.SetReply(q)
		resp.Answer = append(resp.Answer, &dns.A{
			Hdr: dns.RR_Header{Name: q.Question[0].Name, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 60},
			A:   net.IPv4(192, 0, 2, 1),
		})
		if opt := q.IsEdns0(); opt != nil {
			resp.SetEdns0(opt.UDPSize(), false)
		}
		out, err := resp.Pack()
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		w.Header().Set("Content-Type", dohMediaType)
		w.Write(out)
	}
}

func (f *fakeDoH) client(t *testing.T, timeout time.Duration, bootstrap ...string) *DoH {
	t.Helper()
	if len(bootstrap) == 0 {
		bootstrap = []string{"127.0.0.1"}
	}
	d, err := newDoH(DoHConfig{
		Name:      "fake",
		URL:       "https://" + net.JoinHostPort(testHost, f.port) + "/dns-query",
		Bootstrap: bootstrap,
	}, timeout, f.roots)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(d.Close)
	return d
}

func query(name string, qtype uint16) *dns.Msg {
	m := new(dns.Msg)
	m.SetQuestion(dns.Fqdn(name), qtype)
	m.Id = 0xBEEF
	return m
}

func TestDoHExchange(t *testing.T) {
	f := newFakeDoH(t, nil)
	d := f.client(t, time.Second)

	req := query("example.com", dns.TypeA)
	before := req.String()
	resp, err := d.Exchange(t.Context(), req)
	if err != nil {
		t.Fatal(err)
	}
	if resp.Id != 0xBEEF {
		t.Errorf("resp.Id = %#x, want 0xBEEF", resp.Id)
	}
	if len(resp.Answer) != 1 || resp.Answer[0].(*dns.A).A.String() != "192.0.2.1" {
		t.Errorf("unexpected answer: %v", resp.Answer)
	}
	if resp.IsEdns0() != nil {
		t.Error("OPT added by the client must be stripped from the response")
	}
	if req.String() != before || req.Id != 0xBEEF {
		t.Error("Exchange mutated req")
	}

	wire := f.lastQ.Load()
	if wire.Id != 0 {
		t.Errorf("wire Id = %d, want 0", wire.Id)
	}
	opt := wire.IsEdns0()
	if opt == nil || opt.UDPSize() != ednsUDPSize {
		t.Fatalf("wire query OPT = %v, want UDP size %d", opt, ednsUDPSize)
	}
	for _, o := range opt.Option {
		if o.Option() == dns.EDNS0PADDING {
			t.Error("query must not carry EDNS padding")
		}
	}
	if sni := f.lastSNI.Load(); sni == nil || *sni != testHost {
		t.Errorf("SNI = %v, want %q", sni, testHost)
	}
	if d.Name() != "fake" {
		t.Errorf("Name() = %q", d.Name())
	}
}

func TestDoHKeepsExistingOPT(t *testing.T) {
	f := newFakeDoH(t, nil)
	d := f.client(t, time.Second)

	req := query("example.com", dns.TypeAAAA)
	req.SetEdns0(4096, true)
	resp, err := d.Exchange(t.Context(), req)
	if err != nil {
		t.Fatal(err)
	}
	if got := f.lastQ.Load().IsEdns0(); got == nil || got.UDPSize() != 4096 || !got.Do() {
		t.Errorf("wire OPT = %v, want the caller's (4096, DO)", got)
	}
	if resp.IsEdns0() == nil {
		t.Error("response OPT must be kept when the caller sent one")
	}
}

func TestDoHReusesConnection(t *testing.T) {
	var conns atomic.Int32
	f := newFakeDoH(t, nil, func(s *httptest.Server) {
		s.Config.ConnState = func(_ net.Conn, st http.ConnState) {
			if st == http.StateNew {
				conns.Add(1)
			}
		}
	})
	d := f.client(t, time.Second)
	for range 5 {
		if _, err := d.Exchange(t.Context(), query("example.com", dns.TypeA)); err != nil {
			t.Fatal(err)
		}
	}
	if n := conns.Load(); n != 1 {
		t.Errorf("opened %d connections, want 1", n)
	}
}

func TestDoHBootstrapFallback(t *testing.T) {
	f := newFakeDoH(t, nil)
	// The server only listens on 127.0.0.1, so the first IPs are refused
	// (or unreachable) and the dialer must move on.
	d := f.client(t, 2*time.Second, "::1", "127.0.0.1")
	if _, err := d.Exchange(t.Context(), query("example.com", dns.TypeA)); err != nil {
		t.Fatal(err)
	}
}

func TestDoHBootstrapAllFail(t *testing.T) {
	f := newFakeDoH(t, nil)
	f.srv.Close()
	d := f.client(t, time.Second, "127.0.0.1", "::1")
	if _, err := d.Exchange(t.Context(), query("example.com", dns.TypeA)); err == nil {
		t.Fatal("want error when no bootstrap IP accepts")
	}
}

func TestDoHErrors(t *testing.T) {
	big := make([]byte, maxDoHBody+10)
	tests := []struct {
		name string
		h    http.HandlerFunc
		want string
	}{
		{"status", func(w http.ResponseWriter, r *http.Request) {
			http.Error(w, "nope", http.StatusBadGateway)
		}, "status"},
		{"content type", func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "text/html")
			w.Write([]byte("<html>"))
		}, "content type"},
		{"too large", func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", dohMediaType)
			w.Write(big)
		}, "exceeds"},
		{"garbage", func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", dohMediaType)
			w.Write([]byte{1, 2, 3})
		}, "unpack"},
		{"question mismatch", func(w http.ResponseWriter, r *http.Request) {
			m := new(dns.Msg)
			m.SetQuestion("other.example.", dns.TypeA)
			m.Response = true
			out, _ := m.Pack()
			w.Header().Set("Content-Type", dohMediaType)
			w.Write(out)
		}, "mismatch"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			f := newFakeDoH(t, tc.h)
			d := f.client(t, time.Second)
			_, err := d.Exchange(t.Context(), query("example.com", dns.TypeA))
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("err = %v, want containing %q", err, tc.want)
			}
		})
	}
}

func TestDoHTimeout(t *testing.T) {
	f := newFakeDoH(t, func(w http.ResponseWriter, r *http.Request) {
		<-r.Context().Done()
	})

	t.Run("upstream timeout", func(t *testing.T) {
		d := f.client(t, 100*time.Millisecond)
		start := time.Now()
		if _, err := d.Exchange(t.Context(), query("example.com", dns.TypeA)); err == nil {
			t.Fatal("want timeout error")
		}
		if el := time.Since(start); el > time.Second {
			t.Errorf("took %v, want ~100ms", el)
		}
	})
	t.Run("caller ctx", func(t *testing.T) {
		d := f.client(t, 10*time.Second)
		ctx, cancel := context.WithTimeout(t.Context(), 100*time.Millisecond)
		defer cancel()
		start := time.Now()
		if _, err := d.Exchange(ctx, query("example.com", dns.TypeA)); err == nil {
			t.Fatal("want ctx error")
		}
		if el := time.Since(start); el > time.Second {
			t.Errorf("took %v, want ~100ms", el)
		}
	})
}

func TestNewDoHValidation(t *testing.T) {
	bad := []DoHConfig{
		{URL: "http://dns.example/dns-query", Bootstrap: []string{"192.0.2.1"}},
		{URL: "https:///dns-query", Bootstrap: []string{"192.0.2.1"}},
		{URL: "https://dns.example/dns-query", Bootstrap: []string{"not-an-ip"}},
		{URL: "https://dns.example/dns-query"}, // hostname without bootstrap
	}
	for _, cfg := range bad {
		if _, err := NewDoH(cfg, 0); err == nil {
			t.Errorf("NewDoH(%+v) succeeded, want error", cfg)
		}
	}
	d, err := NewDoH(DoHConfig{URL: "https://1.1.1.1/dns-query"}, 0)
	if err != nil {
		t.Fatalf("IP-literal host without bootstrap: %v", err)
	}
	if d.Name() != "1.1.1.1" || d.timeout != defaultDoHTimeout {
		t.Errorf("defaults: name=%q timeout=%v", d.Name(), d.timeout)
	}
	if !slices.Equal(d.bootstrap, []netip.Addr{netip.MustParseAddr("1.1.1.1")}) {
		t.Errorf("bootstrap = %v", d.bootstrap)
	}
}
