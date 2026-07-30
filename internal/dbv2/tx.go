package dbv2

import "time"

// Backoff computes the delay between [Writer.DoTx] retry attempts.
//
// The layer owns the retry loop and ships correct implementations; which curve to
// use is the caller's decision, made with [WithBackoff].
type Backoff interface {
	// Next returns the delay to wait before retry attempt number attempt.
	// attempt is zero-indexed: 0 is the delay before the first retry.
	Next(attempt int) time.Duration
}

// ConstBackoff waits a fixed duration before every retry.
//
// It is the package default (with [DefaultBackoffWait]) and the right choice for
// tests, where a deterministic delay keeps timing assertions stable. It is the
// wrong choice under real concurrency: a constant delay leaves competing clients
// synchronized, so they collide again on every attempt. Use [ExpBackoff] there.
type ConstBackoff struct {
	// Wait is the delay before each retry. A zero value retries immediately.
	Wait time.Duration
}

// Next implements [Backoff], returning Wait regardless of the attempt number.
func (c ConstBackoff) Next(_ int) time.Duration { return c.Wait }

// ExpBackoff implements truncated exponential backoff with full jitter:
//
//	ceiling = min(Cap, Base << attempt)
//	delay   = a random duration in [0, ceiling)
//
// The exponential growth relieves a contended resource; the jitter is the part
// that matters most, because it desynchronizes concurrent retriers that would
// otherwise re-collide in waves.
//
// The production default for anything concurrent.
//
// Reference: https://aws.amazon.com/blogs/architecture/exponential-backoff-and-jitter/
type ExpBackoff struct {
	// Base is the first ceiling, doubling with each attempt.
	// Defaults to [DefaultBackoffWait] when zero.
	Base time.Duration

	// Cap bounds the ceiling, so the delay cannot grow without limit.
	// Defaults to one second when zero.
	Cap time.Duration
}

// Next implements [Backoff] with truncated exponential backoff and full jitter.
// The returned duration is always in [0, Cap].
func (e ExpBackoff) Next(attempt int) time.Duration {
	return 0 // phase 1: not implemented
}

var (
	_ Backoff = ConstBackoff{}
	_ Backoff = ExpBackoff{}
)
