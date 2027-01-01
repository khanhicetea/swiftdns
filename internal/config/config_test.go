package config

import (
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
)

func writeConfig(t *testing.T, body string) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "swiftdns.json")
	if err := os.WriteFile(p, []byte(body), 0o644); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestDefaultIsValid(t *testing.T) {
	d := Default()
	if err := d.Validate(); err != nil {
		t.Fatalf("Default().Validate() = %v", err)
	}
	if !slices.Equal(d.Listen, []string{"127.0.0.1:53"}) || len(d.Upstreams) != 2 ||
		d.Timeout.D() != 5*time.Second || d.Cache.Size != 8192 || !d.Cloudflare.Enabled ||
		!d.BlockUnqualified || !d.BlockUndelegated || d.CloakTTL != 600 {
		t.Errorf("unexpected defaults: %+v", d)
	}
}

func TestEmptyFileGivesDefaults(t *testing.T) {
	p := writeConfig(t, `{}`)
	cfg, err := Load(p)
	if err != nil {
		t.Fatal(err)
	}
	want := Default()
	want.Dir = filepath.Dir(p)
	if cfg.Dir != want.Dir || cfg.Timeout != want.Timeout || cfg.Cache != want.Cache ||
		!slices.Equal(cfg.Listen, want.Listen) || cfg.Cloudflare.Initial != want.Cloudflare.Initial {
		t.Errorf("Load({}) = %+v, want defaults %+v", cfg, want)
	}
}

func TestPartialOverrideKeepsOtherDefaults(t *testing.T) {
	cfg, err := Load(writeConfig(t, `{
		"listen": ["127.0.0.1:5399"],
		"cache": {"size": 100},
		"cloudflare": {"ttl_cap": 60},
		"block_unqualified": false
	}`))
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Cache.Size != 100 || cfg.Cache.MaxTTL.D() != 24*time.Hour || cfg.Cache.NegMinTTL.D() != time.Minute {
		t.Errorf("cache = %+v", cfg.Cache)
	}
	if cfg.Cache.ServeStale.D() != time.Hour || cfg.Cache.ServeStaleOnError.D() != 24*time.Hour {
		t.Errorf("stale defaults = %+v", cfg.Cache)
	}
	if cfg.Cloudflare.TTLCap != 60 || !cfg.Cloudflare.Enabled || cfg.Cloudflare.Initial != "104.18.32.47" {
		t.Errorf("cloudflare = %+v", cfg.Cloudflare)
	}
	if cfg.BlockUnqualified || !cfg.BlockUndelegated {
		t.Errorf("block flags = %v %v", cfg.BlockUnqualified, cfg.BlockUndelegated)
	}
	if !slices.Equal(cfg.Listen, []string{"127.0.0.1:5399"}) {
		t.Errorf("listen = %v", cfg.Listen)
	}
}

// A list in the file replaces the default list; elements are not merged with
// the defaults (an upstream without bootstrap must not inherit quad9's IPs).
func TestListsReplaceDefaults(t *testing.T) {
	_, err := Load(writeConfig(t, `{"upstreams": [{"name": "x", "url": "https://dns.example/dns-query"}]}`))
	if err == nil || !strings.Contains(err.Error(), "bootstrap IPs required") {
		t.Fatalf("err = %v, want missing bootstrap", err)
	}
	cfg, err := Load(writeConfig(t, `{"upstreams": [{"name": "x", "url": "https://dns.example/dns-query", "bootstrap": ["192.0.2.1"]}]}`))
	if err != nil {
		t.Fatal(err)
	}
	if len(cfg.Upstreams) != 1 || !slices.Equal(cfg.Upstreams[0].Bootstrap, []string{"192.0.2.1"}) {
		t.Errorf("upstreams = %+v", cfg.Upstreams)
	}
}

func TestUnknownFieldsRejected(t *testing.T) {
	for _, body := range []string{
		`{"listen_addr": ["127.0.0.1:53"]}`,
		`{"cache": {"sizee": 10}}`,
		`{"cloudflare": {"enable": true}}`,
		`{"upstreams": [{"name": "q", "url": "https://q/dns-query", "bootstrap": ["9.9.9.9"], "x": 1}]}`,
		`{"Dir": "/tmp"}`,
	} {
		if _, err := Load(writeConfig(t, body)); err == nil {
			t.Errorf("Load(%s) succeeded, want unknown-field error", body)
		}
	}
}

func TestMalformedJSON(t *testing.T) {
	for _, body := range []string{``, `{`, `{"timeout": "5s",}`, `[]`, `{"listen": "127.0.0.1:53"}`, `{"timeout": "5s", "timeout": "6s"}`} {
		p := writeConfig(t, body)
		_, err := Load(p)
		if err == nil {
			t.Errorf("Load(%q) succeeded", body)
			continue
		}
		if body != `` && !strings.Contains(err.Error(), p) {
			t.Errorf("error %q does not name the file", err)
		}
	}
	if _, err := Load(filepath.Join(t.TempDir(), "missing.json")); err == nil {
		t.Error("missing file: no error")
	}
}

func TestDurations(t *testing.T) {
	cfg, err := Load(writeConfig(t, `{"timeout": "1500ms", "cache": {"min_ttl": "30s", "max_ttl": "2h"}, "cloudflare": {"probe_interval": "1h30m"}}`))
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Timeout.D() != 1500*time.Millisecond || cfg.Cache.MinTTL.D() != 30*time.Second ||
		cfg.Cache.MaxTTL.D() != 2*time.Hour || cfg.Cloudflare.ProbeInterval.D() != 90*time.Minute {
		t.Errorf("durations = %v %v %v %v", cfg.Timeout.D(), cfg.Cache.MinTTL.D(), cfg.Cache.MaxTTL.D(), cfg.Cloudflare.ProbeInterval.D())
	}

	for _, v := range []string{`"5 parsecs"`, `""`, `5`, `"5"`, `null`, `true`} {
		body := `{"cache": {"min_ttl": ` + v + `}}`
		cfg, err := Load(writeConfig(t, body))
		if v == `null` {
			// encoding/json/v2: null resets the field to zero (not the default).
			if err != nil || cfg.Cache.MinTTL.D() != 0 {
				t.Errorf("Load(%s) = %v, %v", body, cfg.Cache.MinTTL.D(), err)
			}
			continue
		}
		if err == nil {
			t.Errorf("Load(%s) succeeded with min_ttl %v", body, cfg.Cache.MinTTL.D())
		}
	}

	b, err := Duration(90 * time.Second).MarshalText()
	if err != nil || string(b) != "1m30s" {
		t.Errorf("MarshalText = %q, %v", b, err)
	}
}

func TestRelativePaths(t *testing.T) {
	// An absolute path in this OS's syntax (on Windows "/etc/x" is not absolute).
	abs := filepath.Join(t.TempDir(), "abs.txt")
	p := writeConfig(t, fmt.Sprintf(`{"cloaking_file": "cloak.txt", "forwarding_file": %q, "cloudflare": {"state_file": "sub/state"}}`, abs))
	// Load through a relative path too: Dir must still be absolute. Chdir next
	// to the file, since filepath.Rel cannot cross drives on Windows.
	t.Chdir(filepath.Dir(p))
	rel := filepath.Base(p)
	for _, path := range []string{p, rel} {
		cfg, err := Load(path)
		if err != nil {
			t.Fatal(err)
		}
		dir := filepath.Dir(p)
		if cfg.Dir != dir || !filepath.IsAbs(cfg.Dir) {
			t.Errorf("Dir = %q, want %q", cfg.Dir, dir)
		}
		if got := cfg.Path(cfg.CloakingFile); got != filepath.Join(dir, "cloak.txt") {
			t.Errorf("cloaking path = %q", got)
		}
		if got := cfg.Path(cfg.ForwardingFile); got != abs {
			t.Errorf("absolute path changed to %q", got)
		}
		if got := cfg.Path(cfg.Cloudflare.StateFile); got != filepath.Join(dir, "sub", "state") {
			t.Errorf("state path = %q", got)
		}
		if got := cfg.Path(""); got != "" {
			t.Errorf(`Path("") = %q`, got)
		}
	}
	// Without Load, relative paths resolve against the working directory.
	if got := (Config{}).Path("x.txt"); got != "x.txt" {
		t.Errorf("Path without Dir = %q", got)
	}
}

func TestValidationErrors(t *testing.T) {
	cases := []struct {
		body string
		want []string
	}{
		{`{"listen": []}`, []string{"listen"}},
		{`{"upstreams": []}`, []string{"upstreams: at least one"}},
		{`{"upstreams": [{"name": "a", "url": "http://dns.example/q", "bootstrap": ["1.2.3.4"]}]}`, []string{"upstreams[0]: url"}},
		{`{"upstreams": [{"name": "a", "url": "https:///q", "bootstrap": ["1.2.3.4"]}]}`, []string{"upstreams[0]: url"}},
		{`{"upstreams": [{"name": "a", "url": "::bad", "bootstrap": ["1.2.3.4"]}]}`, []string{"upstreams[0]: url"}},
		{`{"upstreams": [{"name": "a", "url": "https://dns.example/q", "bootstrap": ["dns.google"]}]}`, []string{`bad bootstrap IP "dns.google"`}},
		{`{"timeout": "0s"}`, []string{"timeout"}},
		{`{"timeout": "-1s"}`, []string{"timeout"}},
		{`{"cloudflare": {"initial": "2606:4700::1"}}`, []string{"cloudflare.initial"}},
		{`{"cloudflare": {"initial": "nope"}}`, []string{"cloudflare.initial"}},
		{`{"cloudfront": {"initial": "nope"}}`, []string{"cloudfront.initial"}},
		{`{"bunny": {"initial": "nope"}}`, []string{"bunny.initial"}},
		// probe_hosts is built-in and cannot be overridden in config.
		{`{"cloudflare": {"probe_hosts": ["example.com"]}}`, []string{"probe_hosts"}},
		// Several problems are all reported.
		{`{"listen": [], "upstreams": [], "timeout": "0s"}`, []string{"listen", "upstreams", "timeout"}},
	}
	for _, c := range cases {
		_, err := Load(writeConfig(t, c.body))
		if err == nil {
			t.Errorf("Load(%s) succeeded", c.body)
			continue
		}
		for _, w := range c.want {
			if !strings.Contains(err.Error(), w) {
				t.Errorf("Load(%s) error %q does not mention %q", c.body, err, w)
			}
		}
	}

	// CDN settings are only checked when the rewrite is enabled.
	if _, err := Load(writeConfig(t, `{"cloudflare": {"enabled": false, "initial": ""}, "cloudfront": {"enabled": false, "initial": ""}, "bunny": {"enabled": false, "initial": ""}}`)); err != nil {
		t.Errorf("disabled cdns: %v", err)
	}
}

func TestShippedConfigsLoad(t *testing.T) {
	for _, name := range []string{"swiftdns.json", "dev.json"} {
		p := filepath.Join("..", "..", "etc", name)
		cfg, err := Load(p)
		if err != nil {
			t.Errorf("%s: %v", name, err)
			continue
		}
		for _, f := range []string{cfg.CloakingFile, cfg.ForwardingFile} {
			if _, err := os.Stat(cfg.Path(f)); err != nil {
				t.Errorf("%s: %v", name, err)
			}
		}
	}
}
