package collect

import (
	"testing"
	"time"
)

// TestWarnForgedOncePerHour: a source whose records keep carrying network attributes of their
// own is warned about at most once an hour.
func TestWarnForgedOncePerHour(t *testing.T) {
	now := time.Date(2027, 1, 1, 0, 0, 0, 0, time.UTC)
	r := &runner{}
	r.chk.Now = func() time.Time { return now }
	for _, c := range []struct {
		after time.Duration
		warn  bool
	}{
		{0, true}, {time.Minute, false}, {58 * time.Minute, false}, {time.Minute, true}, {30 * time.Minute, false},
		{30 * time.Minute, true},
	} {
		now = now.Add(c.after)
		if got := r.warnForged(); got != c.warn {
			t.Errorf("at %v: warn %t, want %t", now, got, c.warn)
		}
	}
}
