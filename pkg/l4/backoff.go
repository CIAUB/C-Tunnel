package l4

import (
	"context"
	mrand "math/rand/v2"
	"time"
)

const (
	reconnectBase = time.Second
	reconnectCap  = 30 * time.Second
	acceptErrBase = 50 * time.Millisecond
	acceptErrCap  = time.Second
	readErrBase   = 10 * time.Millisecond
	readErrCap    = 250 * time.Millisecond
)

// retryBackoff returns base * 2^min(attempt, 6) capped at maxDelay with [0, 25%) jitter
// so failing reconnect/accept/read loops never spin or synchronize across workers.
func retryBackoff(attempt int, base, maxDelay time.Duration) time.Duration {
	if attempt < 0 {
		attempt = 0
	}
	if attempt > 6 {
		attempt = 6
	}
	d := base << attempt
	if d > maxDelay || d <= 0 {
		d = maxDelay
	}
	if jitter := d / 4; jitter > 0 {
		d += time.Duration(mrand.Int64N(int64(jitter)))
	}
	if d > maxDelay {
		d = maxDelay
	}
	return d
}

// waitCtx sleeps for d or returns false immediately when ctx is canceled.
func waitCtx(ctx context.Context, d time.Duration) bool {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return false
	case <-t.C:
		return true
	}
}
