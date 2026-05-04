package db

import "time"

// Backoff controls the delay between [Writer.DoTx] retry attempts.
type Backoff interface {
	// Next returns the duration to wait before retry attempt number attempt.
	// attempt is zero-indexed: 0 means the delay before the first retry.
	Next(attempt int) time.Duration
}

// ConstBackoff retries with a fixed delay between every attempt.
type ConstBackoff struct {
	Wait time.Duration
}

// Next implements [Backoff] by returning c.Wait unconditionally.
func (c ConstBackoff) Next(_ int) time.Duration { return c.Wait }

// ExpBackoff implements truncated exponential backoff with full jitter.
//
//	ceiling = min(Cap, Base << attempt)
//	delay   = random duration in [0, ceiling)
//
// Reference: https://aws.amazon.com/blogs/architecture/exponential-backoff-and-jitter/
type ExpBackoff struct {
	// Base is the starting delay. Defaults to 20ms when zero.
	Base time.Duration
	// Cap is the maximum delay. Defaults to 1s when zero.
	Cap time.Duration
}

// Next implements [Backoff] with truncated exponential backoff and full jitter.
func (e ExpBackoff) Next(attempt int) time.Duration { panic("not implemented") }

var _ Backoff = ConstBackoff{}
var _ Backoff = ExpBackoff{}
