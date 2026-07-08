package cli

import (
	"fmt"
	"os"
	"sync"
	"time"
)

// spinner renders a live "working…" line to stderr while a scan runs, then
// clears it. It no-ops when stderr is not a terminal (piped/redirected), so it
// never pollutes machine-readable output.
type spinner struct {
	label string
	tty   bool

	mu    sync.Mutex
	done  int
	total int
	found int

	stop chan struct{}
	wg   sync.WaitGroup
}

var spinFrames = []string{"⠋", "⠙", "⠹", "⠸", "⠼", "⠴", "⠦", "⠧", "⠇", "⠏"}

func newSpinner(label string) *spinner {
	fi, err := os.Stderr.Stat()
	tty := err == nil && fi.Mode()&os.ModeCharDevice != 0 && os.Getenv("NO_COLOR") == ""
	return &spinner{label: label, tty: tty, stop: make(chan struct{})}
}

// Start begins the animation (if attached to a terminal).
func (s *spinner) Start() {
	if !s.tty {
		return
	}
	s.wg.Add(1)
	go func() {
		defer s.wg.Done()
		t := time.NewTicker(100 * time.Millisecond)
		defer t.Stop()
		frame := 0
		for {
			select {
			case <-s.stop:
				return
			case <-t.C:
				s.render(spinFrames[frame%len(spinFrames)])
				frame++
			}
		}
	}()
}

// Update records progress; safe to call from multiple goroutines.
func (s *spinner) Update(done, total int, detected bool) {
	s.mu.Lock()
	s.done = done
	s.total = total
	if detected {
		s.found++
	}
	s.mu.Unlock()
}

// Stop ends the animation and clears the line.
func (s *spinner) Stop() {
	if !s.tty {
		return
	}
	close(s.stop)
	s.wg.Wait()
	fmt.Fprint(os.Stderr, "\r\033[K") // carriage return + clear to end of line
}

func (s *spinner) render(frame string) {
	s.mu.Lock()
	done, total, found := s.done, s.total, s.found
	s.mu.Unlock()
	fmt.Fprintf(os.Stderr, "\r\033[K\033[36m%s\033[0m scanning %s — %d/%d checked, %d found",
		frame, s.label, done, total, found)
}
