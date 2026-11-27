package rules

import (
	"context"
	"os"
	"time"
)

// DefaultWatchInterval is used by Watch when every is not positive.
const DefaultWatchInterval = 2 * time.Second

// Watch polls path every interval and calls reload when the file's
// modification time or size changes, or when it is replaced by a different
// file (delete then recreate). A file that is missing, or that fails to stat,
// is ignored until it can be stat'ed again; if it was missing when Watch
// started, its appearance counts as a change. reload is never called for an
// unchanged file, and is called from Watch's goroutine. Watch blocks until
// ctx is done.
func Watch(ctx context.Context, path string, every time.Duration, reload func()) {
	watch(ctx, path, every, reload, nil)
}

// watch is Watch with a hook called once the initial state is recorded.
func watch(ctx context.Context, path string, every time.Duration, reload, ready func()) {
	if every <= 0 {
		every = DefaultWatchInterval
	}
	last, _ := os.Stat(path) // nil when missing
	if ready != nil {
		ready()
	}
	tick := time.Tick(every)
	for {
		select {
		case <-ctx.Done():
			return
		case <-tick:
		}
		fi, err := os.Stat(path)
		if err != nil {
			continue
		}
		if last != nil && os.SameFile(last, fi) && fi.ModTime().Equal(last.ModTime()) && fi.Size() == last.Size() {
			continue
		}
		last = fi
		reload()
	}
}
