// Package dbconn connects to an HTCondorDB over CEDAR and opens a dbrpc client on the
// connection, as htcondordb-cli and the history importer do.
package dbconn

import (
	"context"
	"fmt"
	"os"
	"strings"
	"time"

	"github.com/PelicanPlatform/classad/dbrpc"
	cedarclient "github.com/htcondor/cedar/client"
	"github.com/htcondor/cedar/security"
	htcondor "github.com/htcondor/golang-htcondor"
	"github.com/htcondor/golang-htcondor/config"

	"github.com/bbockelm/golang-auditd/store"
)

// DBSessionCommand is the CEDAR command of htcondordb's dbrpc session (command.DBSession).
const DBSessionCommand = 74000

// HTCondorDB's subsystem and the two settings that name a daemon to its clients.
const (
	htcondordbSubsys = "HTCONDORDB"
	addressFileKnob  = htcondordbSubsys + "_ADDRESS_FILE"
	hostKnob         = htcondordbSubsys + "_HOST"
)

// ConnectTimeout bounds connecting and authenticating.
const ConnectTimeout = 30 * time.Second

// Locate returns the HTCondorDB's address: explicit when it is set, else the local daemon the
// way htcondordb-cli finds it -- HTCONDORDB_ADDRESS_FILE or HTCONDORDB_HOST from the
// environment (as a pair), else the configuration's HTCONDORDB_ADDRESS_FILE
// ($(LOG)/.htcondordb_address by default), falling back to HTCONDORDB_HOST.
func Locate(cfg *config.Config, explicit string) (string, error) {
	if a := strings.TrimSpace(explicit); a != "" {
		return a, nil
	}
	envFile := strings.TrimSpace(os.Getenv(addressFileKnob))
	envHost := strings.TrimSpace(os.Getenv(hostKnob))
	if envFile != "" {
		if addr, err := htcondor.ReadAddressFile(envFile); err == nil {
			return addr, nil
		} else if envHost == "" {
			return "", fmt.Errorf("cannot locate the HTCondorDB via %s from the environment: %w", addressFileKnob, err)
		}
	}
	if envHost != "" {
		return envHost, nil
	}
	resolve, source, err := htcondor.LocalDaemonAddress(cfg, htcondordbSubsys)
	if err != nil {
		return "", fmt.Errorf("cannot locate the HTCondorDB: set AUDITD_HTCONDORDB, %s or %s", addressFileKnob, hostKnob)
	}
	addr, err := resolve()
	if err != nil {
		return "", fmt.Errorf("cannot locate the HTCondorDB via %s: %w", source, err)
	}
	return addr, nil
}

// Dial connects to the HTCondorDB at addr and authenticates with cfg's CLIENT security
// settings, as this process's own identity. tokenFile, when set, is the only token offered.
func Dial(ctx context.Context, cfg *config.Config, addr, tokenFile string) (*dbrpc.Client, func(), error) {
	c, closeFn, _, err := DialIdentity(ctx, cfg, addr, tokenFile)
	return c, closeFn, err
}

// DialIdentity is Dial, and also returns the identity the HTCondorDB authenticated this client
// as, as the server reported it ("" when it reported none).
func DialIdentity(ctx context.Context, cfg *config.Config, addr, tokenFile string) (*dbrpc.Client, func(), string, error) {
	sec, err := htcondor.GetSecurityConfig(cfg, DBSessionCommand, "CLIENT")
	if err != nil {
		return nil, nil, "", fmt.Errorf("building client security config: %w", err)
	}
	sec.Command = DBSessionCommand
	// The HTCondorDB grants writes by identity; an anonymous connection is read-only.
	if sec.Authentication == security.SecurityOptional {
		sec.Authentication = security.SecurityPreferred
	}
	if tokenFile != "" {
		sec.TokenFile, sec.TokenDir = tokenFile, ""
	}
	sec.WantSessionAttrs = dbrpc.ClientSessionAttrNames()
	cctx, cancel := context.WithTimeout(ctx, ConnectTimeout)
	defer cancel()
	cl, err := cedarclient.ConnectAndAuthenticate(cctx, addr, sec)
	if err != nil {
		return nil, nil, "", fmt.Errorf("connecting to the HTCondorDB at %s: %w", addr, err)
	}
	var attrs map[string]string
	identity := ""
	if neg := cl.GetSecurityNegotiation(); neg != nil {
		attrs = neg.SessionAttrs
		if neg.Authentication {
			identity = neg.User
		}
	}
	// The connection outlives the dial: its I/O is bounded by each call's context, and the
	// returned func closes it.
	dbc := dbrpc.NewClient(dbrpc.NewCedarConn(context.Background(), cl.GetStream()), dbrpc.WithPeerSessionAttrs(attrs))
	return dbc, func() { _ = dbc.Close(); _ = cl.Close() }, identity, nil
}

// Dialer returns a store.Dialer that locates the HTCondorDB and dials it on each call, with the
// configuration cfg returns at that moment (so a reconfigure applies to the next connection).
// address returns the configured address ("" to locate the local daemon).
func Dialer(cfg func() *config.Config, address func(*config.Config) string) store.Dialer {
	return func(ctx context.Context) (*dbrpc.Client, func(), error) {
		c := cfg()
		addr, err := Locate(c, address(c))
		if err != nil {
			return nil, nil, err
		}
		return Dial(ctx, c, addr, "")
	}
}
