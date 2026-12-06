package dbconn

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/htcondor/golang-htcondor/config"
)

func cfgOf(t *testing.T, text string) *config.Config {
	t.Helper()
	t.Setenv(addressFileKnob, "")
	t.Setenv(hostKnob, "")
	cfg, err := config.NewFromReader(strings.NewReader(text))
	if err != nil {
		t.Fatal(err)
	}
	return cfg
}

func addressFile(t *testing.T, addr string) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "address")
	if err := os.WriteFile(p, []byte(addr+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestLocate(t *testing.T) {
	file := addressFile(t, "<127.0.0.1:9999?sock=htcondordb>")

	cfg := cfgOf(t, addressFileKnob+" = "+file+"\n"+hostKnob+" = db.example.org:9618\n")
	if got, err := Locate(cfg, " audit-db:9618 "); err != nil || got != "audit-db:9618" {
		t.Errorf("explicit: %q %v", got, err)
	}
	if got, err := Locate(cfg, ""); err != nil || got != "<127.0.0.1:9999?sock=htcondordb>" {
		t.Errorf("address file: %q %v", got, err)
	}

	cfg = cfgOf(t, hostKnob+" = db.example.org:9618\n")
	if got, err := Locate(cfg, ""); err != nil || got != "db.example.org:9618" {
		t.Errorf("host: %q %v", got, err)
	}

	// The environment wins over the configuration.
	cfg = cfgOf(t, hostKnob+" = db.example.org:9618\n")
	t.Setenv(hostKnob, "env.example.org:9618")
	if got, err := Locate(cfg, ""); err != nil || got != "env.example.org:9618" {
		t.Errorf("environment: %q %v", got, err)
	}

	cfg = cfgOf(t, "")
	if _, err := Locate(cfg, ""); err == nil {
		t.Error("nothing configured, yet an address")
	}
}
