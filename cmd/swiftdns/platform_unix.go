//go:build !windows

package main

import (
	"os"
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

func start(o opts) error { return runConsole(o) }
