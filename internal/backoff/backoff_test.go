package backoff

import (
	"testing"
	"time"
)

func TestNext(t *testing.T) {
	var got []time.Duration
	d := time.Duration(0)
	for range 6 {
		d = Next(d, time.Minute+15*time.Second)
		got = append(got, d)
	}
	want := []time.Duration{10 * time.Second, 20 * time.Second, 40 * time.Second, 75 * time.Second, 75 * time.Second, 75 * time.Second}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("delays %v, want %v", got, want)
		}
	}
	if d := Next(0, 5*time.Second); d != 5*time.Second {
		t.Errorf("an interval below First: %v", d)
	}
}
