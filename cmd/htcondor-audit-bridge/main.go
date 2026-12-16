// Command htcondor-audit-bridge brings a C++ condor_schedd's audit log into
// the audit trail. It follows SCHEDD_AUDIT_LOG, converts each entry into a
// golang-htcondor audit journal record, and serves its journal over
// AUDIT_READ, so htcondor-auditd collects the schedd as it collects a Go
// daemon. It runs under condor_master as subsystem AUDIT_BRIDGE, or
// standalone.
//
//	htcondor-audit-bridge [-listen ADDR] [-local-name NAME]
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"net"
	"os"
	"sync"
	"time"

	"github.com/PelicanPlatform/classad/classad"
	"github.com/htcondor/cedar/commands"
	cedarserver "github.com/htcondor/cedar/server"
	htcondor "github.com/htcondor/golang-htcondor"
	"github.com/htcondor/golang-htcondor/audit"
	"github.com/htcondor/golang-htcondor/config"
	"github.com/htcondor/golang-htcondor/daemon"

	"github.com/bbockelm/golang-auditd/bridge"
)

func main() {
	listen := flag.String("listen", "127.0.0.1:0", "command socket address when not given one by condor_master")
	localName := flag.String("local-name", "", "HTCondor local name of this instance")
	flag.Parse()
	cfg, err := config.NewWithOptions(config.ConfigOptions{Subsystem: Subsys, LocalName: *localName})
	if err == nil {
		err = run(context.Background(), cfg, *localName, *listen, nil)
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "htcondor-audit-bridge:", err)
		os.Exit(1)
	}
}

// run runs the bridge until ctx ends or the daemon is told to stop. ready,
// when set, receives the command socket's address once it is serving.
func run(ctx context.Context, cfg *config.Config, localName, listen string, ready func(addr string)) error {
	s, err := resolveSettings(cfg)
	if err != nil {
		return err
	}
	// The bridge's journal holds the schedd's stream, so the daemon opens
	// none of its own at the same path: its own connections are logged,
	// not journaled.
	cfg.Set(Subsys+"_AUDIT_LOG", "")
	d, err := daemon.New(daemon.Options{Subsys: Subsys, LocalName: localName, Config: cfg})
	if err != nil {
		return err
	}
	log := d.Slog()

	s.journal.Logger = log
	j, err := audit.Open(s.journal)
	if err != nil {
		return fmt.Errorf("opening the journal %s: %w", s.journal.Path, err)
	}
	defer func() { _ = j.Close() }()

	br, err := bridge.New(bridge.Config{
		Source:      s.source,
		StatePath:   s.statePath,
		Journal:     j,
		JournalPath: s.journal.Path,
		Header:      bridge.NewHeaderParser(s.timeFormat, s.epoch, time.Local),
		Secret:      bridge.SecretAttributes(s.secretAttrs),
		Poll:        s.poll,
		Logger:      log,
	})
	if err != nil {
		return err
	}

	// The command socket: condor_ping, condor_reconfig, condor_off, and
	// AUDIT_READ of the journal, for the identities ALLOW_AUDIT names or,
	// while it is unset, those holding DAEMON.
	sec, err := htcondor.GetServerSecurityConfig(d.Config(), commands.DC_NOP, "DAEMON")
	if err != nil {
		return fmt.Errorf("building security config: %w", err)
	}
	srv := cedarserver.New(sec)
	az, err := d.NewAuthz(daemon.AuthzOptions{})
	if err != nil {
		return fmt.Errorf("building authorization policy: %w", err)
	}
	srv.Authorizer = az.Authorize
	d.RegisterDefaultCommands(srv)
	audit.NewReadServer(j, audit.DefaultMaxReaders).Register(srv, az.Policy)
	ln, err := d.Listener(func() (net.Listener, error) {
		return (&net.ListenConfig{}).Listen(context.Background(), "tcp", listen)
	})
	if err != nil {
		return fmt.Errorf("command socket: %w", err)
	}
	defer func() { _ = ln.Close() }()

	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		if err := br.Run(ctx); err != nil {
			log.Error("audit bridge stopped", "error", err)
		}
	}()
	go func() {
		defer wg.Done()
		d.Advertise(ctx, daemon.AdvertiseConfig{MyType: MyType, Augment: func(ad *classad.ClassAd) {
			augment(ad, j, s)
		}})
	}()
	log.Info("htcondor-audit-bridge ready", "command_address", ln.Addr().String(), "source", s.source,
		"journal", s.journal.Path, "schedd", s.scheddName)
	if ready != nil {
		ready(ln.Addr().String())
	}
	err = d.Serve(ctx, ln, az.Serve(srv, log))
	cancel()
	wg.Wait()
	if errors.Is(err, context.Canceled) {
		err = nil
	}
	return err
}

// augment adds the journal's stream to the daemon ad, so auditd finds it,
// and what the stream is: the schedd's records, converted by this bridge.
func augment(ad *classad.ClassAd, j *audit.Journal, s settings) {
	st := j.Stats()
	if st.StreamID != "" {
		ad.InsertAttrString("AuditStreamId", st.StreamID)
		ad.InsertAttr("AuditSeqHead", st.Seq)
		ad.InsertAttr("AuditSeqOldest", st.OldestSeq)
	}
	ad.InsertAttrBool("AuditBridge", true)
	ad.InsertAttrString("AuditBridgeSubsys", ScheddSubsys)
	ad.InsertAttrString("AuditBridgeDaemonName", s.scheddName)
	ad.InsertAttrString("AuditBridgeSourceLog", s.source)
}
