package store

import (
	"context"
	"testing"

	"github.com/PelicanPlatform/classad/classad"
	"github.com/PelicanPlatform/classad/db"
	"github.com/PelicanPlatform/classad/dbrpc"
	"github.com/htcondor/golang-htcondor/audit"

	"github.com/bbockelm/golang-auditd/ingest"
	"github.com/bbockelm/golang-auditd/internal/dbtest"
)

// An archive auditd creates has every text index, and textMatch and textMatchAll answer from it.
func TestTextIndexesAtCreation(t *testing.T) {
	st, srv := newStore(t)
	ctx := context.Background()
	status, err := st.CheckTextIndexes(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if len(status.Missing) != 0 || len(status.Present) != len(TextIndexes()) {
		t.Fatalf("status %+v", status)
	}
	row := classad.New()
	row.InsertAttrString(audit.AttrType, "auth.attempt")
	row.InsertAttrString(audit.AttrError, "token signature verification failed")
	row.InsertAttrString(audit.AttrUser, "alice@pool.example")
	cred := classad.New()
	cred.InsertAttrString(audit.CredIssuer, "https://issuer.example")
	row.InsertAttrClassAd(audit.AttrCredential, cred)
	ingest.Derive(row)
	if err := st.Append(ctx, row); err != nil {
		t.Fatal(err)
	}
	c, closeFn, err := srv.Dial(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer closeFn()
	for q, want := range map[string]int{
		// Error is a ClassAd keyword: the attribute is 'Error'.
		TextMatch(TextError, "signature"):           1,
		TextMatch(TextIdentity, "alice"):            1,
		TextMatch(TextCredential, "issuer.example"): 1,
		`textMatchAll("verification fail*")`:        1,
		`textMatchAll("bob")`:                       0,
	} {
		rows, err := c.ArchiveQuery(ctx, TableAudit, q, 0)
		if err != nil || len(rows) != want {
			t.Errorf("%s: %d rows, %v", q, len(rows), err)
		}
	}
}

// An archive created without text indexes reports them missing; an operator adds them.
func TestTextIndexesAdded(t *testing.T) {
	srv := dbtest.Start(t)
	ctx := context.Background()
	c, closeFn, err := srv.Dial(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer closeFn()
	if err := c.CreateArchiveTable(ctx, TableAudit, db.ArchiveConfig{}); err != nil {
		t.Fatal(err)
	}
	status, err := CheckTextIndexes(ctx, c)
	if err != nil || len(status.Missing) != len(TextIndexes()) {
		t.Fatalf("status %+v, %v", status, err)
	}
	// WRITE alone may not add them.
	if err := AddTextIndexes(ctx, c, status.Missing); err == nil {
		t.Error("index.add.text accepted at WRITE")
	}
	srv.Opts = dbrpc.ServeOptions{Administrator: true}
	admin, closeAdmin, err := srv.Dial(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer closeAdmin()
	if err := AddTextIndexes(ctx, admin, status.Missing); err != nil {
		t.Fatal(err)
	}
	if status, err := CheckTextIndexes(ctx, c); err != nil || len(status.Missing) != 0 {
		t.Errorf("after adding: %+v, %v", status, err)
	}
}
