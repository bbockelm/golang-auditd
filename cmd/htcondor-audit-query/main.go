// Command htcondor-audit-query answers audit questions from the tables htcondor-auditd keeps in
// an HTCondorDB.
//
//	htcondor-audit-query [-db ADDR] failed-auth [-since DUR] [-by peer|user]
//	htcondor-audit-query [-db ADDR] session <SessionRef>
//	htcondor-audit-query [-db ADDR] credential <jti-or-cert-sha256>
//	htcondor-audit-query [-db ADDR] sources
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/PelicanPlatform/classad/classad"
	"github.com/htcondor/golang-htcondor/audit"
	"github.com/htcondor/golang-htcondor/config"

	"github.com/bbockelm/golang-auditd/dbconn"
	"github.com/bbockelm/golang-auditd/ingest"
	"github.com/bbockelm/golang-auditd/query"
	"github.com/bbockelm/golang-auditd/store"
)

const usage = `htcondor-audit-query: audit questions answered from an HTCondorDB

  htcondor-audit-query [-db ADDR] [-token FILE] [-timeout DUR] COMMAND [ARGS]

Commands:
  failed-auth [-since DUR] [-by peer|user]
        counts of failed handshakes (handshake.failed), failed authentication
        attempts (auth.attempt with Outcome "failure") and refused commands
        (authz.denied), by peer host or by user. -since defaults to 24h; 0 is all.
  session <SessionRef>
        every record of one session, across daemons, oldest first
  credential <jti-or-cert-sha256>
        where a token (by its jti) or certificate (by its SHA-256) was used
  sources
        the audit sources and how far each has been collected

-db defaults to AUDITD_HTCONDORDB, else the local HTCondorDB (HTCONDORDB_ADDRESS_FILE,
$(LOG)/.htcondordb_address or HTCONDORDB_HOST). Reading needs READ at the HTCondorDB.
`

func main() {
	if err := run(os.Args[1:], os.Stdout); err != nil {
		fmt.Fprintln(os.Stderr, "htcondor-audit-query:", err)
		os.Exit(1)
	}
}

func run(args []string, out io.Writer) error {
	fs := flag.NewFlagSet("htcondor-audit-query", flag.ContinueOnError)
	fs.Usage = func() { fmt.Fprint(os.Stderr, usage) }
	dbAddr := fs.String("db", "", "HTCondorDB address")
	token := fs.String("token", "", "token file to authenticate with")
	timeout := fs.Duration("timeout", time.Minute, "how long the query may take")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() == 0 {
		fs.Usage()
		return errors.New("no command")
	}
	cfg, err := config.NewWithOptions(config.ConfigOptions{Subsystem: "TOOL"})
	if err != nil {
		return fmt.Errorf("loading config: %w", err)
	}
	explicit := *dbAddr
	if explicit == "" {
		v, _ := cfg.Get("AUDITD_HTCONDORDB")
		explicit = v
	}
	ctx, cancel := context.WithTimeout(context.Background(), *timeout)
	defer cancel()
	connect := func() (query.DB, func(), error) {
		addr, err := dbconn.Locate(cfg, explicit)
		if err != nil {
			return nil, nil, err
		}
		c, closeFn, err := dbconn.Dial(ctx, cfg, addr, *token)
		if err != nil {
			return nil, nil, err
		}
		return c, closeFn, nil
	}
	return dispatch(ctx, fs.Arg(0), fs.Args()[1:], connect, out, time.Now())
}

// dispatch runs one command. connect opens the database once the arguments are known to be good.
func dispatch(ctx context.Context, cmd string, args []string, connect func() (query.DB, func(), error), out io.Writer, now time.Time) error {
	switch cmd {
	case "failed-auth":
		fs := flag.NewFlagSet("failed-auth", flag.ContinueOnError)
		since := fs.Duration("since", 24*time.Hour, "how far back to count (0: everything)")
		by := fs.String("by", "peer", "group by peer or user")
		if err := fs.Parse(args); err != nil {
			return err
		}
		if *by != "peer" && *by != "user" {
			return fmt.Errorf("-by %q: want peer or user", *by)
		}
		var from time.Time
		if *since > 0 {
			from = now.Add(-*since)
		}
		db, done, err := connect()
		if err != nil {
			return err
		}
		defer done()
		rows, err := query.FailedAuth(ctx, db, from, *by)
		if err != nil {
			return err
		}
		return printFailedAuth(out, *by, rows)
	case "session":
		if len(args) != 1 {
			return errors.New("session takes one SessionRef")
		}
		db, done, err := connect()
		if err != nil {
			return err
		}
		defer done()
		ads, err := query.Session(ctx, db, args[0])
		if err != nil {
			return err
		}
		return printSession(out, ads)
	case "credential":
		if len(args) != 1 {
			return errors.New("credential takes one token jti or certificate SHA-256")
		}
		db, done, err := connect()
		if err != nil {
			return err
		}
		defer done()
		uses, err := query.Credential(ctx, db, args[0])
		if err != nil {
			return err
		}
		return printCredential(out, uses)
	case "sources":
		if len(args) != 0 {
			return errors.New("sources takes no arguments")
		}
		db, done, err := connect()
		if err != nil {
			return err
		}
		defer done()
		ads, err := query.Sources(ctx, db)
		if err != nil {
			return err
		}
		return printSources(out, ads, now)
	}
	return fmt.Errorf("unknown command %q (want failed-auth, session, credential or sources)", cmd)
}

// table returns a tabwriter on out. It buffers until Flush, which returns any write error, so the
// rows written into it are not checked one by one.
func table(out io.Writer) *tabwriter.Writer { return tabwriter.NewWriter(out, 0, 0, 2, ' ', 0) }

func orDash(s string) string {
	if s == "" {
		return "-"
	}
	return s
}

func printFailedAuth(out io.Writer, by string, rows []query.FailedAuthRow) error {
	w := table(out)
	_, _ = fmt.Fprintf(w, "%s\tHANDSHAKE\tAUTH\tAUTHZ\tTOTAL\n", strings.ToUpper(by))
	for _, r := range rows {
		_, _ = fmt.Fprintf(w, "%s\t%d\t%d\t%d\t%d\n", orDash(r.Key), r.Handshake, r.Auth, r.Authz, r.Total())
	}
	return w.Flush()
}

func str(ad *classad.ClassAd, name string) string {
	v, _ := ad.EvaluateAttrString(name)
	return v
}

func printSession(out io.Writer, ads []*classad.ClassAd) error {
	w := table(out)
	_, _ = fmt.Fprintln(w, "TIME\tHOST\tSUBSYS\tTYPE\tOUTCOME\tPEER\tUSER\tCOMMAND")
	for _, ad := range ads {
		t := "-"
		if ns, ok := ad.EvaluateAttrInt(audit.AttrTime); ok {
			t = time.Unix(0, ns).UTC().Format(time.RFC3339Nano)
		}
		_, _ = fmt.Fprintf(w, "%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\n", t, orDash(str(ad, audit.AttrHost)), orDash(str(ad, audit.AttrSubsys)),
			orDash(str(ad, audit.AttrType)), orDash(str(ad, audit.AttrOutcome)), orDash(str(ad, audit.AttrPeer)),
			orDash(firstOf(str(ad, audit.AttrUser), str(ad, audit.AttrAuthenticatedAs))), orDash(str(ad, audit.AttrCommandName)))
	}
	return w.Flush()
}

func firstOf(vs ...string) string {
	for _, v := range vs {
		if v != "" {
			return v
		}
	}
	return ""
}

func printCredential(out io.Writer, uses []query.CredentialUse) error {
	w := table(out)
	_, _ = fmt.Fprintln(w, "HOST\tSUBSYS\tDAEMON\tTYPE\tOUTCOME\tCOUNT\tFIRST\tLAST")
	ts := func(t time.Time) string {
		if t.IsZero() {
			return "-"
		}
		return t.UTC().Format(time.RFC3339)
	}
	for _, u := range uses {
		_, _ = fmt.Fprintf(w, "%s\t%s\t%s\t%s\t%s\t%d\t%s\t%s\n", orDash(u.Host), orDash(u.Subsys), orDash(u.DaemonName),
			orDash(u.Type), orDash(u.Outcome), u.Count, ts(u.First), ts(u.Last))
	}
	return w.Flush()
}

func printSources(out io.Writer, ads []*classad.ClassAd, now time.Time) error {
	w := table(out)
	_, _ = fmt.Fprintln(w, "SOURCE\tSTATE\tAPPLIED\tHEAD\tLAG\tBREAKS\tGAPS\tLAST RECORD\tERROR")
	num := func(ad *classad.ClassAd, name string) int64 {
		v, _ := ad.EvaluateAttrInt(name)
		return v
	}
	for _, ad := range ads {
		last := "-"
		if t := num(ad, store.AttrLastRecordTime); t > 0 {
			last = now.Sub(time.Unix(t, 0)).Truncate(time.Second).String() + " ago"
		}
		_, _ = fmt.Fprintf(w, "%s\t%s\t%d\t%d\t%d\t%d\t%d\t%s\t%s\n", str(ad, ingest.AttrSource), orDash(str(ad, store.AttrState)),
			num(ad, store.AttrAppliedSeq), num(ad, store.AttrHeadSeq), num(ad, store.AttrLagRecords),
			num(ad, store.AttrChainBreaks), num(ad, store.AttrGaps), last, orDash(str(ad, store.AttrLastError)))
	}
	return w.Flush()
}
