//go:build windows

package main

import (
	"cmp"
	"context"
	"log/slog"
	"os"
	"path/filepath"

	"golang.org/x/sys/windows/svc"
)

const serviceName = "swiftdns"

type action int

const (
	actNone action = iota
	actReload
	actProbe
	actStats
)

// Windows has no SIGHUP/SIGUSR*: rules hot-reload on file change, Cloudflare
// is re-probed on its interval and stats are logged hourly.
func controlSignals() []os.Signal    { return nil }
func controlAction(os.Signal) action { return actNone }
func programData() string            { return cmp.Or(os.Getenv("ProgramData"), `C:\ProgramData`) }
func defaultConfigPath() string      { return filepath.Join(programData(), "swiftdns", "swiftdns.json") }
func defaultServiceLogPath() string  { return filepath.Join(programData(), "swiftdns", "swiftdns.log") }

// flushOSCache empties the Windows DNS client cache in front of swiftdns.
func flushOSCache() error { return runQuiet("ipconfig", "/flushdns") }

// start runs under the Service Control Manager when launched as a service,
// otherwise as a normal console program (Ctrl+C to stop).
func start(o opts) error {
	isService, err := svc.IsWindowsService()
	if err != nil {
		return err
	}
	if !isService {
		return runConsole(o)
	}
	o.logPath = cmp.Or(o.logPath, defaultServiceLogPath())
	return svc.Run(serviceName, &service{o: o})
}

type service struct{ o opts }

func (s *service) Execute(_ []string, req <-chan svc.ChangeRequest, status chan<- svc.Status) (bool, uint32) {
	status <- svc.Status{State: svc.StartPending}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- run(ctx, s.o) }()

	status <- svc.Status{State: svc.Running, Accepts: svc.AcceptStop | svc.AcceptShutdown}
	for {
		select {
		case err := <-done:
			if err != nil {
				slog.Error("fatal", "err", err)
				return true, 1 // service-specific exit code → SCM recovery restarts us
			}
			return false, 0
		case c := <-req:
			switch c.Cmd {
			case svc.Interrogate:
				status <- c.CurrentStatus
			case svc.Stop, svc.Shutdown:
				status <- svc.Status{State: svc.StopPending}
				cancel()
				<-done
				return false, 0
			}
		}
	}
}
