// Package backoff spaces out the retries of a periodic task that failed.
package backoff

import "time"

// First is the first retry's delay.
const First = 10 * time.Second

// Next is the delay before the next retry, given the last one (0: none yet): First, then double,
// never more than interval, the task's period when it succeeds.
func Next(last, interval time.Duration) time.Duration {
	d := First
	if last > 0 {
		d = 2 * last
	}
	return min(d, interval)
}
