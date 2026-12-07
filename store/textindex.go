package store

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"

	"github.com/PelicanPlatform/classad/dbrpc"
	"github.com/htcondor/golang-htcondor/audit"

	"github.com/bbockelm/golang-auditd/ingest"
)

// The audit archive's full-text indexes, each a set of attributes searched together. TextAll
// serves textMatchAll over every non-private string attribute of a row.
var (
	TextError    = []string{audit.AttrError}
	TextIdentity = []string{audit.AttrUser, audit.AttrAuthenticatedAs, audit.AttrActor, audit.AttrOnBehalfOf,
		audit.AttrTarget, audit.AttrSubject, audit.AttrPeer}
	TextCredential = ingest.CredentialAttrs()
	TextAll        = []string{"*"}
)

// reserved are the ClassAd keywords; an attribute with one of these names is written quoted.
var reserved = map[string]bool{"error": true, "false": true, "true": true, "undefined": true, "is": true, "isnt": true,
	"parent": true}

// AttrRef is an attribute name as an expression refers to it: quoted when it is a keyword
// ('Error'), else as it is.
func AttrRef(name string) string {
	if reserved[strings.ToLower(name)] {
		return "'" + name + "'"
	}
	return name
}

// TextMatch is the constraint matching q against attrs: textMatchAll(q) for TextAll, else
// textMatch over the attributes searched together. q is quoted as a string literal.
func TextMatch(attrs []string, q string) string {
	if len(attrs) == 1 && attrs[0] == "*" {
		return "textMatchAll(" + StringLit(q) + ")"
	}
	refs := make([]string, len(attrs))
	for i, a := range attrs {
		refs[i] = AttrRef(a)
	}
	subject := refs[0]
	if len(refs) > 1 {
		subject = "{" + strings.Join(refs, ", ") + "}"
	}
	return "textMatch(" + subject + ", " + StringLit(q) + ")"
}

// TextIndexes are the audit archive's full-text indexes.
func TextIndexes() [][]string {
	return [][]string{TextError, TextIdentity, TextCredential, TextAll}
}

// textKey identifies a text index regardless of the order and case of its attributes.
func textKey(attrs []string) string {
	folded := make([]string, len(attrs))
	for i, a := range attrs {
		folded[i] = strings.ToLower(strings.TrimSpace(a))
	}
	slices.Sort(folded)
	return strings.Join(folded, "+")
}

// TextIndexStatus is what the audit archive has of TextIndexes.
type TextIndexStatus struct {
	// Missing are the indexes the archive lacks.
	Missing [][]string
	// Present are the indexes the archive reports.
	Present [][]string
}

// TextIndexReader is the part of *dbrpc.Client that reads text indexes.
type TextIndexReader interface {
	DiagnosticsBasicTable(ctx context.Context, table string) (*dbrpc.Diagnostics, error)
}

// TextIndexDB is the part of *dbrpc.Client that reads and adds text indexes.
type TextIndexDB interface {
	TextIndexReader
	AdminTable(ctx context.Context, table, action string, args ...string) (string, error)
}

// CheckTextIndexes reads the audit archive's text indexes. A server that predates text indexes
// reports none.
func CheckTextIndexes(ctx context.Context, db TextIndexReader) (TextIndexStatus, error) {
	var st TextIndexStatus
	d, err := db.DiagnosticsBasicTable(ctx, TableAudit)
	if err != nil {
		return st, fmt.Errorf("reading the text indexes of %s: %w", TableAudit, err)
	}
	st.Present = d.TextIndexes
	have := map[string]bool{}
	for _, p := range st.Present {
		have[textKey(p)] = true
	}
	for _, want := range TextIndexes() {
		if !have[textKey(want)] {
			st.Missing = append(st.Missing, want)
		}
	}
	return st, nil
}

// AddTextIndexes adds text indexes to the audit archive with the dbrpc admin action
// index.add.text, which needs ADMINISTRATOR or DAEMON at the HTCondorDB.
func AddTextIndexes(ctx context.Context, db TextIndexDB, indexes [][]string) error {
	var errs []error
	for _, attrs := range indexes {
		if _, err := db.AdminTable(ctx, TableAudit, "index.add.text", attrs...); err != nil {
			errs = append(errs, fmt.Errorf("index.add.text %s: %w", strings.Join(attrs, " "), err))
		}
	}
	return errors.Join(errs...)
}

// CheckTextIndexes reads the audit archive's text indexes over the store's connection.
func (s *Store) CheckTextIndexes(ctx context.Context) (TextIndexStatus, error) {
	var st TextIndexStatus
	err := s.conn.Do(ctx, func(ctx context.Context, c *dbrpc.Client) error {
		var err error
		st, err = CheckTextIndexes(ctx, c)
		return err
	})
	return st, err
}

// AddTextIndexes adds text indexes over the store's connection.
func (s *Store) AddTextIndexes(ctx context.Context, indexes [][]string) error {
	return s.conn.Do(ctx, func(ctx context.Context, c *dbrpc.Client) error {
		return AddTextIndexes(ctx, c, indexes)
	})
}

// TextIndexCommand is how an operator adds the missing text indexes: htcondor-audit-query's
// text-indexes command, which runs index.add.text with the operator's identity.
func TextIndexCommand() string { return "htcondor-audit-query text-indexes -add" }
