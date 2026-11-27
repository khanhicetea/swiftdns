package rules

import (
	"context"
	"os"
	"path/filepath"
	"testing"
	"time"
)

const watchEvery = 10 * time.Millisecond

// startWatch runs watch on path and returns a channel that receives one
// value per reload. Watch is stopped and awaited when the test ends.
func startWatch(t *testing.T, path string) <-chan struct{} {
	t.Helper()
	ctx, cancel := context.WithCancel(t.Context())
	reloads := make(chan struct{}, 16)
	ready := make(chan struct{})
	done := make(chan struct{})
	go func() {
		defer close(done)
		watch(ctx, path, watchEvery, func() { reloads <- struct{}{} }, func() { close(ready) })
	}()
	t.Cleanup(func() {
		cancel()
		select {
		case <-done:
		case <-time.After(time.Second):
			t.Error("Watch did not return after cancel")
		}
	})
	<-ready
	return reloads
}

func expectReload(t *testing.T, reloads <-chan struct{}, what string) {
	t.Helper()
	select {
	case <-reloads:
	case <-time.After(2 * time.Second):
		t.Fatalf("%s: no reload", what)
	}
}

func expectNoReload(t *testing.T, reloads <-chan struct{}, what string) {
	t.Helper()
	select {
	case <-reloads:
		t.Fatalf("%s: unexpected reload", what)
	case <-time.After(10 * watchEvery):
	}
}

// writeFile atomically replaces path with content and the given mtime: it
// prepares a temp file in the same directory and renames it into place, so
// the watcher never observes a half-written state (new size, old mtime) that
// would cause an extra reload.
func writeFile(t *testing.T, path, content string, mtime time.Time) {
	t.Helper()
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Chtimes(tmp, mtime, mtime); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(tmp, path); err != nil {
		t.Fatal(err)
	}
}

func TestWatch(t *testing.T) {
	base := time.Now().Add(-time.Hour).Truncate(time.Second)
	tests := []struct {
		name string
		run  func(t *testing.T, path string, reloads <-chan struct{})
	}{
		{"unchanged", func(t *testing.T, path string, reloads <-chan struct{}) {
			expectNoReload(t, reloads, "unchanged file")
		}},
		{"modify content", func(t *testing.T, path string, reloads <-chan struct{}) {
			writeFile(t, path, "a.com 1.1.1.1\nb.com 2.2.2.2\n", base.Add(time.Minute))
			expectReload(t, reloads, "modify")
			expectNoReload(t, reloads, "after modify")
		}},
		{"touch only", func(t *testing.T, path string, reloads <-chan struct{}) {
			if err := os.Chtimes(path, base.Add(time.Minute), base.Add(time.Minute)); err != nil {
				t.Fatal(err)
			}
			expectReload(t, reloads, "mtime change")
		}},
		{"size only", func(t *testing.T, path string, reloads <-chan struct{}) {
			// Modify in place (same file) so only size, then mtime, differ.
			f, err := os.OpenFile(path, os.O_WRONLY|os.O_APPEND, 0)
			if err != nil {
				t.Fatal(err)
			}
			_, err = f.WriteString("b.com 2.2.2.2\n")
			if cerr := f.Close(); err == nil {
				err = cerr
			}
			if err != nil {
				t.Fatal(err)
			}
			if err := os.Chtimes(path, base, base); err != nil {
				t.Fatal(err)
			}
			expectReload(t, reloads, "size change")
		}},
		{"delete then recreate", func(t *testing.T, path string, reloads <-chan struct{}) {
			if err := os.Remove(path); err != nil {
				t.Fatal(err)
			}
			expectNoReload(t, reloads, "missing file")
			writeFile(t, path, "a.com 3.3.3.3\n", base.Add(2*time.Minute))
			expectReload(t, reloads, "recreate")
			expectNoReload(t, reloads, "after recreate")
		}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "rules.txt")
			writeFile(t, path, "a.com 1.1.1.1\n", base)
			reloads := startWatch(t, path)
			tt.run(t, path, reloads)
		})
	}
}

func TestWatchMissingThenCreated(t *testing.T) {
	path := filepath.Join(t.TempDir(), "later.txt")
	reloads := startWatch(t, path)
	expectNoReload(t, reloads, "missing file")
	writeFile(t, path, "a.com 1.1.1.1\n", time.Now())
	expectReload(t, reloads, "created")
	expectNoReload(t, reloads, "after create")
}

func TestWatchPublicReturnsOnCancel(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	path := filepath.Join(t.TempDir(), "x")
	done := make(chan struct{})
	go func() {
		defer close(done)
		Watch(ctx, path, 0, func() {})
	}()
	cancel()
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("Watch did not return")
	}
}
