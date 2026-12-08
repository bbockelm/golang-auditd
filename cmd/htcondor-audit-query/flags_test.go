package main

import (
	"bytes"
	"io"
	"log/slog"
	"os"
	"testing"
	"time"

	"github.com/htcondor/golang-htcondor/config"
)

func TestAgeFlag(t *testing.T) {
	for in, want := range map[string]time.Duration{
		"0":      0,
		"90m":    90 * time.Minute,
		"1h30m":  90 * time.Minute,
		"24h":    24 * time.Hour,
		"7d":     7 * 24 * time.Hour,
		"1.5d":   36 * time.Hour,
		"2w":     14 * 24 * time.Hour,
		"3600":   time.Hour,
		"7D":     7 * 24 * time.Hour,
		"0.5h":   30 * time.Minute,
		"1w":     7 * 24 * time.Hour,
		"120s":   2 * time.Minute,
		"45m":    45 * time.Minute,
		"10d":    240 * time.Hour,
		"100ms":  100 * time.Millisecond,
		"2h0m0s": 2 * time.Hour,
	} {
		var a ageFlag
		if err := a.Set(in); err != nil {
			t.Errorf("Set(%q): %v", in, err)
			continue
		}
		if time.Duration(a) != want {
			t.Errorf("Set(%q) = %v, want %v", in, time.Duration(a), want)
		}
	}
	for _, in := range []string{"", "7x", "d", "-1h", "-2d", "week"} {
		var a ageFlag
		if err := a.Set(in); err == nil {
			t.Errorf("Set(%q) = %v, want an error", in, time.Duration(a))
		}
	}
}

// captureStderr runs f with os.Stderr redirected and returns what it wrote.
func captureStderr(t *testing.T, f func()) string {
	t.Helper()
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	orig := os.Stderr
	os.Stderr = w
	defer func() { os.Stderr = orig }()
	f()
	_ = w.Close()
	var b bytes.Buffer
	_, _ = io.Copy(&b, r)
	return b.String()
}

// TestToolLogging: CEDAR's per-step INFO lines stay off stderr unless TOOL_DEBUG or -debug asks
// for them; its warnings always reach it.
func TestToolLogging(t *testing.T) {
	orig := slog.Default()
	t.Cleanup(func() { slog.SetDefault(orig) })
	newCfg := func(debug string) *config.Config {
		t.Helper()
		cfg, err := config.NewFromReader(bytes.NewBufferString("TOOL_DEBUG = " + debug + "\n"))
		if err != nil {
			t.Fatal(err)
		}
		return cfg
	}
	for _, tc := range []struct {
		name     string
		debugKnb string
		debug    bool
		wantInfo bool
	}{
		{"default", "", false, false},
		{"TOOL_DEBUG cedar:info", "cedar:info", false, true},
		{"-debug", "", true, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got := captureStderr(t, func() {
				if err := toolLogging(newCfg(tc.debugKnb), tc.debug); err != nil {
					t.Fatal(err)
				}
				slog.Info("handshake step", "destination", "cedar")
				slog.Warn("handshake trouble", "destination", "cedar")
			})
			if has := bytes.Contains([]byte(got), []byte("handshake step")); has != tc.wantInfo {
				t.Errorf("cedar INFO on stderr = %t, want %t:\n%s", has, tc.wantInfo, got)
			}
			if !bytes.Contains([]byte(got), []byte("handshake trouble")) {
				t.Errorf("cedar WARN missing from stderr:\n%s", got)
			}
		})
	}
}
