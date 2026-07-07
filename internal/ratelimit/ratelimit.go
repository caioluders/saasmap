// Package ratelimit provides a global concurrency semaphore combined with a
// per-host minimum-interval limiter, so scans stay bounded and polite.
package ratelimit

import (
	"context"
	"sync"
	"time"
)

// Limiter bounds total in-flight work (semaphore) and enforces a minimum gap
// between consecutive requests to the same host.
type Limiter struct {
	sem         chan struct{}
	minInterval time.Duration

	mu   sync.Mutex
	next map[string]time.Time
}

// New returns a Limiter allowing `concurrency` simultaneous operations and at
// most one request per `minInterval` per host (0 disables per-host spacing).
func New(concurrency int, minInterval time.Duration) *Limiter {
	if concurrency < 1 {
		concurrency = 1
	}
	return &Limiter{
		sem:         make(chan struct{}, concurrency),
		minInterval: minInterval,
		next:        make(map[string]time.Time),
	}
}

// Acquire blocks until a concurrency slot is free and the per-host interval has
// elapsed. Call Release when the operation completes. Returns ctx.Err() if the
// context is cancelled while waiting.
func (l *Limiter) Acquire(ctx context.Context, host string) error {
	select {
	case l.sem <- struct{}{}:
	case <-ctx.Done():
		return ctx.Err()
	}
	wait := l.reserve(host)
	if wait <= 0 {
		return nil
	}
	t := time.NewTimer(wait)
	defer t.Stop()
	select {
	case <-t.C:
		return nil
	case <-ctx.Done():
		<-l.sem // give the slot back; we never actually ran
		return ctx.Err()
	}
}

// reserve computes and records the delay before this host may be hit again.
func (l *Limiter) reserve(host string) time.Duration {
	if l.minInterval <= 0 || host == "" {
		return 0
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	now := time.Now()
	earliest := l.next[host]
	if earliest.Before(now) {
		earliest = now
	}
	l.next[host] = earliest.Add(l.minInterval)
	return earliest.Sub(now)
}

// Release returns a concurrency slot.
func (l *Limiter) Release() { <-l.sem }
