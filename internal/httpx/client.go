// Package httpx wraps net/http with the behaviour saasmap needs: a custom
// User-Agent, per-request timeout, exponential-backoff retries on transient
// failures, and coordination through the shared rate limiter. Redirects are
// NOT followed so detectors can inspect 3xx Location headers.
package httpx

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
	"time"

	"github.com/caioluders/saasmap/internal/ratelimit"
)

// DefaultUserAgent identifies the tool; overridable via Config.
const DefaultUserAgent = "saasmap/0.1 (+https://github.com/caioluders/saasmap)"

// Config tunes the client.
type Config struct {
	Timeout    time.Duration
	Retries    int
	Backoff    time.Duration // base backoff; doubles each retry
	UserAgent  string
	Limiter    *ratelimit.Limiter
	MaxBodyKiB int64             // cap response body read (default 512)
	Transport  http.RoundTripper // override transport (used by tests)
}

// Client is a rate-limited, retrying HTTP client.
type Client struct {
	cfg  Config
	http *http.Client
}

// Response is a lightweight, fully-read HTTP response.
type Response struct {
	Status   int
	Location string
	Body     []byte
	Header   http.Header
}

// New builds a Client, filling in sensible defaults.
func New(cfg Config) *Client {
	if cfg.Timeout <= 0 {
		cfg.Timeout = 10 * time.Second
	}
	if cfg.Retries < 0 {
		cfg.Retries = 0
	}
	if cfg.Backoff <= 0 {
		cfg.Backoff = 300 * time.Millisecond
	}
	if cfg.UserAgent == "" {
		cfg.UserAgent = DefaultUserAgent
	}
	if cfg.MaxBodyKiB <= 0 {
		cfg.MaxBodyKiB = 512
	}
	var transport http.RoundTripper = &http.Transport{
		Proxy:               http.ProxyFromEnvironment,
		MaxIdleConns:        100,
		IdleConnTimeout:     30 * time.Second,
		TLSHandshakeTimeout: cfg.Timeout,
	}
	if cfg.Transport != nil {
		transport = cfg.Transport
	}
	return &Client{
		cfg: cfg,
		http: &http.Client{
			Transport: transport,
			// Do not follow redirects: detectors match on Location.
			CheckRedirect: func(*http.Request, []*http.Request) error {
				return http.ErrUseLastResponse
			},
		},
	}
}

// Do performs an HTTP request with retries and rate limiting, capping the
// response body at the client's configured MaxBodyKiB.
func (c *Client) Do(ctx context.Context, method, url string, headers map[string]string, body string) (*Response, error) {
	return c.doLimited(ctx, method, url, headers, body, c.cfg.MaxBodyKiB)
}

// DoMaxBody is like Do but overrides the response body cap (KiB). Used for
// endpoints such as crt.sh whose JSON can be several megabytes.
func (c *Client) DoMaxBody(ctx context.Context, method, url string, headers map[string]string, body string, maxBodyKiB int64) (*Response, error) {
	if maxBodyKiB <= 0 {
		maxBodyKiB = c.cfg.MaxBodyKiB
	}
	return c.doLimited(ctx, method, url, headers, body, maxBodyKiB)
}

func (c *Client) doLimited(ctx context.Context, method, url string, headers map[string]string, body string, maxBodyKiB int64) (*Response, error) {
	host := hostOf(url)
	var lastErr error
	for attempt := 0; attempt <= c.cfg.Retries; attempt++ {
		if attempt > 0 {
			if err := sleep(ctx, backoff(c.cfg.Backoff, attempt)); err != nil {
				return nil, err
			}
		}
		if c.cfg.Limiter != nil {
			if err := c.cfg.Limiter.Acquire(ctx, host); err != nil {
				return nil, err
			}
		}
		resp, err := c.once(ctx, method, url, headers, body, maxBodyKiB)
		if c.cfg.Limiter != nil {
			c.cfg.Limiter.Release()
		}
		if err == nil {
			return resp, nil
		}
		lastErr = err
		if !retryable(err) {
			return nil, err
		}
	}
	return nil, fmt.Errorf("%s %s: %w", method, url, lastErr)
}

func (c *Client) once(ctx context.Context, method, url string, headers map[string]string, body string, maxBodyKiB int64) (*Response, error) {
	reqCtx, cancel := context.WithTimeout(ctx, c.cfg.Timeout)
	defer cancel()

	var bodyReader io.Reader
	if body != "" {
		bodyReader = strings.NewReader(body)
	}
	req, err := http.NewRequestWithContext(reqCtx, method, url, bodyReader)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", c.cfg.UserAgent)
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	resp, err := c.http.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(io.LimitReader(resp.Body, maxBodyKiB*1024))
	if err != nil {
		return nil, err
	}
	return &Response{
		Status:   resp.StatusCode,
		Location: resp.Header.Get("Location"),
		Body:     data,
		Header:   resp.Header,
	}, nil
}

func hostOf(rawurl string) string {
	s := rawurl
	if i := strings.Index(s, "://"); i >= 0 {
		s = s[i+3:]
	}
	if i := strings.IndexAny(s, "/?#"); i >= 0 {
		s = s[:i]
	}
	if i := strings.Index(s, "@"); i >= 0 {
		s = s[i+1:]
	}
	if h, _, err := net.SplitHostPort(s); err == nil {
		return h
	}
	return s
}

func backoff(base time.Duration, attempt int) time.Duration {
	d := base
	for i := 1; i < attempt; i++ {
		d *= 2
	}
	return d
}

func retryable(err error) bool {
	if err == nil {
		return false
	}
	if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
		// deadline may be the per-request timeout; retry unless parent cancelled
		return !errors.Is(err, context.Canceled)
	}
	var netErr net.Error
	if errors.As(err, &netErr) {
		return true
	}
	return true // treat unknown transport errors as transient
}

func sleep(ctx context.Context, d time.Duration) error {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-t.C:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}
