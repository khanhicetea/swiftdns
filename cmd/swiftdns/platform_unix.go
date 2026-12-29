//go:build !windows

package main

import (
	"errors"
	"os"
	"os/exec"
	"runtime"
	"syscall"
)

type action int

const (
	actNone action = iota
	actReload
	actProbe
	actStats
)

// controlSignals: SIGHUP reloads rules, SIGUSR1 re-probes Cloudflare, SIGUSR2 logs stats.
func controlSignals() []os.Signal {
	return []os.Signal{syscall.SIGHUP, syscall.SIGUSR1, syscall.SIGUSR2}
}

func controlAction(s os.Signal) action {
	switch s {
	case syscall.SIGHUP:
		return actReload
	case syscall.SIGUSR1:
		return actProbe
	case syscall.SIGUSR2:
		return actStats
	}
	return actNone
}

func defaultConfigPath() string {
	switch {
	case runtime.GOOS == "darwin" && runtime.GOARCH == "arm64":
		return "/opt/homebrew/etc/swiftdns/swiftdns.json"
	case runtime.GOOS == "darwin":
		return "/usr/local/etc/swiftdns/swiftdns.json"
	default:
		return "/etc/swiftdns/swiftdns.json"
	}
}

// flushOSCache empties the system resolver cache in front of swiftdns.
func flushOSCache() error {
	if runtime.GOOS == "darwin" {
		if os.Geteuid() != 0 {
			return errors.New("needs root: sudo killall -HUP mDNSResponder")
		}
		return errors.Join(
			runQuiet("/usr/bin/dscacheutil", "-flushcache"),
			runQuiet("/usr/bin/killall", "-HUP", "mDNSResponder"),
		)
	}
	if _, err := exec.LookPath("resolvectl"); err != nil {
		return errors.New("resolvectl not found")
	}
	return runQuiet("resolvectl", "flush-caches")
}

func start(o opts) error { return runConsole(o) }
