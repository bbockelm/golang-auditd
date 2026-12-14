package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"strings"
	"time"

	"github.com/bbockelm/golang-auditd/export"
)

// stringList is a repeatable flag.
type stringList []string

func (s *stringList) String() string { return strings.Join(*s, ",") }

func (s *stringList) Set(v string) error {
	*s = append(*s, v)
	return nil
}

// exportCommand is the export command. The policy and the datasets are read before connecting,
// so a bad one fails without touching the HTCondorDB.
func exportCommand(fs *flag.FlagSet) (runner, func() error) {
	since, until := ageFlag(24*time.Hour), ageFlag(0)
	fs.Var(&since, "since", "how far back, e.g. 24h or 7d (0: everything)")
	fs.Var(&until, "until", "how long ago the window ends")
	recipient := fs.String("recipient", "", "who the export is for")
	policyPath := fs.String("policy", "", "the export policy (YAML or JSON)")
	outDir := fs.String("out", "", "the directory to write (must not exist, or be empty)")
	var asnFiles stringList
	fs.Var(&asnFiles, "asn", "an ip2asn dataset (TSV, or .gz); repeat for more")
	dryRun := fs.Bool("dry-run", false, "write REVIEW.txt only, and no table")

	var (
		pol      *export.Compiled
		asn      *export.ASNTable
		datasets []export.Dataset
	)
	check := func() error {
		switch {
		case strings.TrimSpace(*recipient) == "":
			return errors.New("export: -recipient is required")
		case *policyPath == "":
			return errors.New("export: -policy is required")
		case *outDir == "":
			return errors.New("export: -out is required")
		}
		raw, err := os.ReadFile(*policyPath)
		if err != nil {
			return fmt.Errorf("export: %w", err)
		}
		if pol, err = export.ParsePolicy(raw); err != nil {
			return fmt.Errorf("export: %s: %w", *policyPath, err)
		}
		if len(asnFiles) > 0 {
			if asn, datasets, err = export.LoadASN(asnFiles); err != nil {
				return fmt.Errorf("export: %w", err)
			}
		}
		return nil
	}
	return func(ctx context.Context, c call) (any, func(io.Writer) error, error) {
		req := export.Request{Recipient: *recipient, Policy: pol, OutDir: *outDir, ASN: asn, Datasets: datasets,
			DryRun: *dryRun, Who: c.who, Now: func() time.Time { return c.now }}
		if since > 0 {
			req.Since = c.now.Add(-time.Duration(since))
		}
		if until > 0 {
			req.Until = c.now.Add(-time.Duration(until))
		}
		r, err := export.Run(ctx, c.db, req)
		return result(r, err, func(out io.Writer, r *export.Result) error { return printExport(out, r, *outDir) })
	}, check
}

func reidentifyCommand(fs *flag.FlagSet) (runner, func() error) {
	id := fs.String("export", "", "the export the pseudonyms come from")
	reason := fs.String("reason", "", "why, recorded with the lookup")
	check := func() error {
		if strings.TrimSpace(*id) == "" {
			return errors.New("reidentify: -export is required")
		}
		return nil
	}
	return func(ctx context.Context, c call) (any, func(io.Writer) error, error) {
		r, err := export.Reidentify(ctx, c.db, *id, c.pos, c.who, *reason, c.now)
		return result(r, err, printReidentified)
	}, check
}

func printExport(out io.Writer, r *export.Result, dir string) error {
	m := r.Manifest
	if r.DryRun {
		_, _ = fmt.Fprintln(out, "# dry run: nothing stored, no records file written")
	}
	_, _ = fmt.Fprintf(out, "export %s for %s: %d records exported, %d left out (internal peer), %d pseudonyms\n",
		r.ID, m.Recipient, m.Counts.Exported, m.Counts.Excluded, len(r.Mappings))
	for _, f := range r.Files {
		_, _ = fmt.Fprintf(out, "wrote %s/%s\n", strings.TrimSuffix(dir, "/"), f)
	}
	_, err := fmt.Fprintf(out, "# read %s/%s before sending\n", strings.TrimSuffix(dir, "/"), export.FileReview)
	return err
}

func printReidentified(out io.Writer, rs []export.Reidentification) error {
	w := table(out)
	_, _ = fmt.Fprintln(w, "PSEUDONYM\tCLASS\tVALUE")
	for _, r := range rs {
		if !r.Found {
			_, _ = fmt.Fprintf(w, "%s\t-\t(not in export %s)\n", r.Pseudonym, r.ExportID)
			continue
		}
		_, _ = fmt.Fprintf(w, "%s\t%s\t%s\n", r.Pseudonym, r.Class, r.Value)
	}
	return w.Flush()
}

func printExports(out io.Writer, rs []export.Row) error {
	w := table(out)
	_, _ = fmt.Fprintln(w, "EXPORT\tRECIPIENT\tTIME\tSINCE\tUNTIL\tRECORDS\tEXCLUDED\tPSEUDONYMS\tRUN BY")
	for _, r := range rs {
		_, _ = fmt.Fprintf(w, "%s\t%s\t%s\t%s\t%s\t%d\t%d\t%d\t%s (%s)\n", r.ID, r.Recipient, ts(r.Time), ts(r.Since), ts(r.Until),
			r.Records, r.Excluded, r.Pseudonyms, orDash(r.RunBy), orDash(r.RunByOSUser))
	}
	return w.Flush()
}
