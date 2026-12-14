package collect

import (
	"io"
	"strings"
	"testing"
	"time"

	"github.com/PelicanPlatform/classad/classad"
	"github.com/bbockelm/golang-ccb/asn"
	"github.com/htcondor/golang-htcondor/audit"

	"github.com/bbockelm/golang-auditd/ingest"
	"github.com/bbockelm/golang-auditd/internal/dbtest"
	"github.com/bbockelm/golang-auditd/internal/journaltest"
)

// TestFollowEnriches: records a source sends are stored with the network attributes of the data
// in use, and none of the source's own.
func TestFollowEnriches(t *testing.T) {
	pt, err := asn.ParseTable([]string{"p"}, []io.Reader{strings.NewReader("192.0.2.0\t24\t64496\n")})
	if err != nil {
		t.Fatal(err)
	}
	e := &ingest.ASNEnricher{}
	e.Set(&ingest.ASNData{Prefixes: pt, PrefixData: "pfx"})
	src := &fakeSource{stream: "s1", lines: chain(6, func(seq int64, ad *classad.ClassAd) {
		if seq%2 == 0 {
			ad.InsertAttrString(audit.AttrPeer, "<192.0.2.9:4000>")
		} else {
			ad.InsertAttrString(audit.AttrPeer, "<10.0.0.9:4000>")
			ad.InsertAttrString(ingest.AttrPeerASNs, "15169")
		}
	})}
	srv := dbtest.Start(t)
	db := journaltest.OpenDB(t, srv.Dial)
	followWith(t, srv.Dial, staticFake(), AddrReader(src.Read), time.Hour, e)
	waitApplied(t, db, 6)
	if n := archiveCount(t, db, `PeerASNs == "64496" && ASNPrefixData == "pfx"`); n != 3 {
		t.Errorf("%d enriched records; want 3", n)
	}
	if n := archiveCount(t, db, `PeerASNs is undefined`); n != 3 {
		t.Errorf("%d records without PeerASNs; want 3 (the source's own removed)", n)
	}
}
