package export

import (
	"fmt"
	"sort"
	"strings"
	"text/tabwriter"
	"time"
)

// Review is REVIEW.txt: what an export holds, for a person to check before it is sent. It holds
// nothing the records do not, besides counts and the names of the sources read.
func Review(res *Result, req Request, st *Stats) string {
	var b strings.Builder
	m := res.Manifest
	line := func(format string, a ...any) { fmt.Fprintf(&b, format+"\n", a...) }
	line("EXPORT REVIEW -- read this before %s leaves the site.", FileRecords)
	line("")
	if res.DryRun {
		line("*** DRY RUN: no records file was written and no table was touched. The export id below was not recorded. ***")
		line("")
	}
	line("Export id:     %s", res.ID)
	line("Recipient:     %s", req.Recipient)
	line("Window:        %s to %s", m.Window.Since.Format(time.RFC3339), m.Window.Until.Format(time.RFC3339))
	line("Policy sha256: %s", req.Policy.SHA256)
	line("Run by:        %s (OS user %s)", orNone(req.Who.Identity), orNone(req.Who.OSUser))
	line("Non-attacker addresses: %s", nonAttackerText(req.Policy))
	line("")

	line("SELECTION")
	for _, attr := range req.Policy.Selection.Attrs() {
		line("  %s: %s", attr, strings.Join(req.Policy.Policy.Select[attr], ", "))
	}
	line("")
	line("RECORDS: %d read, %d exported, %d left out because their peer is internal", st.Read, st.Exported, st.Excluded)
	line("")
	line("Exported by source:")
	counts(&b, st.BySource)
	line("Exported by type:")
	counts(&b, st.ByType)

	var free []*AttrStat
	line("ATTRIBUTES EXPORTED")
	tw := tabwriter.NewWriter(&b, 0, 0, 2, ' ', 0)
	_, _ = fmt.Fprintln(tw, "  ATTRIBUTE\tRECORDS\tTREATMENT\tTYPES")
	for _, a := range m.Schema {
		_, _ = fmt.Fprintf(tw, "  %s\t%d\t%s\t%s\n", a.Attribute, a.Records, a.Treatment, strings.Join(a.Types, ","))
		if a.FreeText {
			free = append(free, a)
		}
	}
	_ = tw.Flush()
	line("")

	if len(free) > 0 {
		line("!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!")
		line("!!! FREE TEXT IS EXPORTED. The policy allowlists these attributes, whose      !!!")
		line("!!! values are text a person or a peer wrote. Read them before sending.       !!!")
		line("!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!")
		for _, a := range free {
			line("!!! %s (%s): %d records; up to %d distinct values:", a.Attribute, a.Treatment, a.Records, maxSamples)
			for _, s := range a.samples {
				line("!!!     %s", s)
			}
		}
		line("")
	}

	line("PEERS (distinct values of Peer)")
	addrCounts(&b, st.Peers, true)
	line("ADDRESSES (distinct values of every address attribute, Peer included)")
	addrCounts(&b, st.Addresses, false)

	line("PSEUDONYMS by class (distinct values replaced)")
	if len(st.Pseudonyms) == 0 {
		line("  none")
	}
	counts(&b, st.Pseudonyms)

	if len(st.Withheld) > 0 {
		line("Withheld (attacker_only, on records whose peer is not an attacker):")
		counts(&b, st.Withheld)
	}
	if len(st.NotAddresses) > 0 {
		line("Dropped (truncate, but not an address):")
		counts(&b, st.NotAddresses)
	}
	line("Dropped by the policy's drop rules:")
	counts(&b, st.DroppedByRule)
	line("Dropped because the policy does not name them:")
	counts(&b, st.DroppedUnnamed)

	line("ENRICHMENT")
	if len(req.Datasets) == 0 {
		line("  none")
	}
	for _, d := range req.Datasets {
		line("  %s  sha256 %s  %d ranges  modified %s", d.File, d.SHA256, d.Ranges, d.Modified.Format(time.RFC3339))
	}
	if m.EnrichmentNote != "" {
		line("  %s", m.EnrichmentNote)
	}
	return b.String()
}

func orNone(s string) string {
	if s == "" {
		return "(none)"
	}
	return s
}

func counts(b *strings.Builder, m map[string]int) {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	if len(keys) == 0 {
		fmt.Fprintln(b, "  none")
	}
	for _, k := range keys {
		fmt.Fprintf(b, "  %-40s %d\n", orNone(k), m[k])
	}
	fmt.Fprintln(b)
}

func addrCounts(b *strings.Builder, m map[string]int, withExcluded bool) {
	treatments := []string{TreatClear, TreatTruncated, TreatPseudonymized}
	if withExcluded {
		treatments = append(treatments, TreatExcluded)
	}
	for _, t := range treatments {
		label := t
		switch t {
		case TreatClear:
			label = "in the clear (attackers)"
		case TreatExcluded:
			label = "excluded (internal; their records left out)"
		}
		fmt.Fprintf(b, "  %-45s %d\n", label, m[t])
	}
	fmt.Fprintln(b)
}
