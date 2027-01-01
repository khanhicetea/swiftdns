// Package config loads the swiftdns JSON configuration file.
package config

import (
	"cmp"
	"encoding/json/v2"
	"errors"
	"fmt"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"time"
)

// Duration is a time.Duration written as a Go duration string ("15m", "5s").
type Duration time.Duration

func (d *Duration) UnmarshalText(b []byte) error {
	v, err := time.ParseDuration(string(b))
	if err != nil {
		return err
	}
	*d = Duration(v)
	return nil
}

func (d Duration) MarshalText() ([]byte, error) { return []byte(time.Duration(d).String()), nil }

func (d Duration) D() time.Duration { return time.Duration(d) }

type Upstream struct {
	Name      string   `json:"name"`
	URL       string   `json:"url"`
	Bootstrap []string `json:"bootstrap"`
}

type Cache struct {
	Size      int      `json:"size"`
	MinTTL    Duration `json:"min_ttl"`
	MaxTTL    Duration `json:"max_ttl"`
	NegMinTTL Duration `json:"neg_min_ttl"`
	NegMaxTTL Duration `json:"neg_max_ttl"`
	// Expired answers: served at once (and refreshed in the background) for
	// ServeStale, and when every upstream fails for ServeStaleOnError. 0 = off.
	ServeStale        Duration `json:"serve_stale"`
	ServeStaleOnError Duration `json:"serve_stale_on_error"`
}

type Cloudflare struct {
	Enabled       bool     `json:"enabled"`
	Initial       string   `json:"initial"`
	ProbeInterval Duration `json:"probe_interval"`
	TTLCap        uint32   `json:"ttl_cap"`
	StripV6       bool     `json:"strip_v6"`
	Excludes      []string `json:"excludes"`
	StateFile     string   `json:"state_file"`
}

type Config struct {
	Listen           []string   `json:"listen"`
	Upstreams        []Upstream `json:"upstreams"`
	Timeout          Duration   `json:"timeout"`
	Cache            Cache      `json:"cache"`
	CloakingFile     string     `json:"cloaking_file"`
	ForwardingFile   string     `json:"forwarding_file"`
	CloakTTL         uint32     `json:"cloak_ttl"`
	BlockUnqualified bool       `json:"block_unqualified"`
	BlockUndelegated bool       `json:"block_undelegated"`
	Cloudflare       Cloudflare `json:"cloudflare"`
	CloudFront       Cloudflare `json:"cloudfront"`
	Bunny            Cloudflare `json:"bunny"`
	LogQueries       bool       `json:"log_queries"`

	// Dir is the directory of the config file; relative paths resolve against it.
	Dir string `json:"-"`
}

// Default returns the built-in configuration (used for fields the file omits).
func Default() Config {
	return Config{
		Listen: []string{"127.0.0.1:53"},
		Upstreams: []Upstream{
			{Name: "quad9", URL: "https://dns.quad9.net/dns-query", Bootstrap: []string{"9.9.9.9", "149.112.112.112"}},
			{Name: "cloudflare", URL: "https://cloudflare-dns.com/dns-query", Bootstrap: []string{"1.1.1.1", "1.0.0.1"}},
		},
		Timeout: Duration(5 * time.Second),
		Cache: Cache{
			Size:      8192,
			MinTTL:    Duration(time.Minute),
			MaxTTL:    Duration(24 * time.Hour),
			NegMinTTL: Duration(time.Minute),
			NegMaxTTL: Duration(10 * time.Minute),

			ServeStale:        Duration(time.Hour),
			ServeStaleOnError: Duration(24 * time.Hour),
		},
		CloakTTL:         600,
		BlockUnqualified: true,
		BlockUndelegated: true,
		Cloudflare: Cloudflare{
			Enabled:       true,
			Initial:       "104.18.32.47",
			ProbeInterval: Duration(15 * time.Minute),
			TTLCap:        300,
			StripV6:       true,
		},
		CloudFront: Cloudflare{
			Enabled:       true,
			Initial:       "13.249.231.29",
			ProbeInterval: Duration(15 * time.Minute),
			TTLCap:        300,
			StripV6:       true,
		},
		Bunny: Cloudflare{
			Enabled:       true,
			Initial:       "169.150.207.215",
			ProbeInterval: Duration(15 * time.Minute),
			TTLCap:        300,
			StripV6:       true,
		},
	}
}

// Load reads path on top of Default() and validates the result.
func Load(path string) (Config, error) {
	cfg := Default()
	b, err := os.ReadFile(path)
	if err != nil {
		return cfg, err
	}
	if err := json.Unmarshal(b, &cfg, json.RejectUnknownMembers(true)); err != nil {
		return cfg, fmt.Errorf("%s: %w", path, err)
	}
	abs, err := filepath.Abs(path)
	if err != nil {
		return cfg, err
	}
	cfg.Dir = filepath.Dir(abs)
	return cfg, cfg.Validate()
}

// Path resolves p relative to the config directory ("" stays "").
func (c Config) Path(p string) string {
	if p == "" || filepath.IsAbs(p) {
		return p
	}
	return filepath.Join(cmp.Or(c.Dir, "."), p)
}

func (c Config) Validate() error {
	var errs []error
	if len(c.Listen) == 0 {
		errs = append(errs, errors.New("listen: at least one address required"))
	}
	if len(c.Upstreams) == 0 {
		errs = append(errs, errors.New("upstreams: at least one DoH upstream required"))
	}
	for i, u := range c.Upstreams {
		pu, err := url.Parse(u.URL)
		if err != nil || pu.Scheme != "https" || pu.Host == "" {
			errs = append(errs, fmt.Errorf("upstreams[%d]: url must be https://host/path", i))
		}
		if len(u.Bootstrap) == 0 {
			errs = append(errs, fmt.Errorf("upstreams[%d] %s: bootstrap IPs required", i, u.Name))
		}
		for _, ip := range u.Bootstrap {
			if _, err := netip.ParseAddr(ip); err != nil {
				errs = append(errs, fmt.Errorf("upstreams[%d] %s: bad bootstrap IP %q", i, u.Name, ip))
			}
		}
	}
	if c.Timeout <= 0 {
		errs = append(errs, errors.New("timeout must be > 0"))
	}
	if c.Cache.ServeStale < 0 || c.Cache.ServeStaleOnError < 0 {
		errs = append(errs, errors.New("cache.serve_stale and cache.serve_stale_on_error must be >= 0"))
	}
	validateCDN := func(name string, cdn Cloudflare) {
		if !cdn.Enabled {
			return
		}
		if a, err := netip.ParseAddr(cdn.Initial); err != nil || !a.Is4() {
			errs = append(errs, fmt.Errorf("%s.initial must be an IPv4 address", name))
		}
	}
	validateCDN("cloudflare", c.Cloudflare)
	validateCDN("cloudfront", c.CloudFront)
	validateCDN("bunny", c.Bunny)
	return errors.Join(errs...)
}
