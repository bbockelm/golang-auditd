// Package query answers audit questions from auditd's tables in an HTCondorDB, as dbrpc
// constraint queries and server-side aggregates.
package query

import (
	"context"
	"errors"
	"fmt"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/PelicanPlatform/classad/classad"
	"github.com/PelicanPlatform/classad/dbrpc"
	cedaraudit "github.com/htcondor/cedar/audit"
	"github.com/htcondor/golang-htcondor/audit"

	"github.com/bbockelm/golang-auditd/ingest"
	"github.com/bbockelm/golang-auditd/internal/hostcheck"
	"github.com/bbockelm/golang-auditd/store"
)

// DB is the part of *dbrpc.Client the queries use.
type DB interface {
	ArchiveQuery(ctx context.Context, name, constraint string, limit int) ([]string, error)
	ArchiveAggregate(ctx context.Context, name, constraint string, groupBy []string, aggs []dbrpc.AggSpec) ([]dbrpc.AggRow, error)
	QueryTable(ctx context.Context, table, constraint string, limit int) ([]string, error)
}

// Failure kinds counted by FailedAuth.
const (
	KindHandshake = string(cedaraudit.HandshakeFailed) // the security handshake failed
	KindAuth      = string(cedaraudit.AuthAttempt)     // an authentication method failed
	KindAuthz     = string(cedaraudit.AuthzDenied)     // a command was refused
)

// failedAuthConstraint selects the three kinds of failure.
var failedAuthConstraint = fmt.Sprintf(`(%[1]s == %[2]q || (%[1]s == %[3]q && %[4]s == %[5]q) || %[1]s == %[6]q)`,
	audit.AttrType, KindHandshake, KindAuth, audit.AttrOutcome, string(cedaraudit.Failure), KindAuthz)

// FailedAuthRow is one peer's or user's failures.
type FailedAuthRow struct {
	Key       string // the peer's host, or the user ("" when the record names none)
	Handshake int64
	Auth      int64
	Authz     int64
}

// Total is every failure in the row.
func (r FailedAuthRow) Total() int64 { return r.Handshake + r.Auth + r.Authz }

// FailedAuth counts handshake.failed, failed auth.attempt and authz.denied records since the
// given time, by peer host (by = "peer") or by user (by = "user": the user the record names, else
// the identity authentication established).
func FailedAuth(ctx context.Context, db DB, since time.Time, by string) ([]FailedAuthRow, error) {
	var groups []string
	switch by {
	case "peer", "":
		groups = []string{audit.AttrPeer}
	case "user":
		groups = []string{audit.AttrUser, audit.AttrAuthenticatedAs}
	default:
		return nil, fmt.Errorf("-by %q: want peer or user", by)
	}
	constraint := failedAuthConstraint
	if !since.IsZero() {
		constraint += fmt.Sprintf(" && %s >= %d", audit.AttrTime, since.UnixNano())
	}
	rows, err := db.ArchiveAggregate(ctx, store.TableAudit, constraint, append(groups, audit.AttrType),
		[]dbrpc.AggSpec{{Func: dbrpc.AggCount, Arg: "*"}})
	if err != nil {
		return nil, err
	}
	byKey := map[string]*FailedAuthRow{}
	for _, r := range rows {
		if len(r.Group) != len(groups)+1 || len(r.Values) != 1 {
			return nil, errors.New("unexpected aggregate shape")
		}
		var key string
		switch by {
		case "user":
			key = firstDefined(r.Group[0], r.Group[1])
		default:
			if p := defined(r.Group[0]); p != "" {
				key = hostcheck.PrimaryHost(p)
			}
		}
		n, _ := strconv.ParseInt(strings.TrimSpace(r.Values[0]), 10, 64)
		row := byKey[key]
		if row == nil {
			row = &FailedAuthRow{Key: key}
			byKey[key] = row
		}
		switch defined(r.Group[len(groups)]) {
		case KindHandshake:
			row.Handshake += n
		case KindAuth:
			row.Auth += n
		case KindAuthz:
			row.Authz += n
		}
	}
	out := make([]FailedAuthRow, 0, len(byKey))
	for _, r := range byKey {
		out = append(out, *r)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Total() != out[j].Total() {
			return out[i].Total() > out[j].Total()
		}
		return out[i].Key < out[j].Key
	})
	return out, nil
}

// defined unquotes an aggregate's group value; undefined and error are "".
func defined(v string) string {
	v = strings.TrimSpace(v)
	switch strings.ToLower(v) {
	case "", "undefined", "error":
		return ""
	}
	if s, err := strconv.Unquote(v); err == nil {
		return s
	}
	return v
}

func firstDefined(vs ...string) string {
	for _, v := range vs {
		if d := defined(v); d != "" {
			return d
		}
	}
	return ""
}

// Session returns a session's records across daemons, oldest first. ref is the SessionRef the
// journals record (a keyed hash of the session id, the same on both ends of the session).
func Session(ctx context.Context, db DB, ref string) ([]*classad.ClassAd, error) {
	ads, err := queryAudit(ctx, db, fmt.Sprintf("%s == %s", audit.AttrSessionRef, store.StringLit(ref)))
	if err != nil {
		return nil, err
	}
	sortByTime(ads)
	return ads, nil
}

// CredentialUse is where and how a credential was used: one group of records.
type CredentialUse struct {
	Host, Subsys, DaemonName string
	Type, Outcome            string
	Count                    int64
	First, Last              time.Time
}

// Credential returns where a credential was used: records whose Credential names id as its
// token id (Jti) or certificate fingerprint (CertSHA256), grouped by daemon, type and outcome.
func Credential(ctx context.Context, db DB, id string) ([]CredentialUse, error) {
	return credentialIn(ctx, db, id, "")
}

// credentialIn is Credential over the rows extra (when set) also selects.
func credentialIn(ctx context.Context, db DB, id, extra string) ([]CredentialUse, error) {
	lit := store.StringLit(id)
	constraint := fmt.Sprintf("(%[1]s.%[2]s =?= %[4]s || %[1]s.%[3]s =?= %[5]s)", audit.AttrCredential, audit.CredJti,
		audit.CredCertSHA256, lit, store.StringLit(strings.ToLower(strings.ReplaceAll(id, ":", ""))))
	if extra != "" {
		constraint += " && (" + extra + ")"
	}
	groups := []string{audit.AttrHost, audit.AttrSubsys, audit.AttrDaemonName, audit.AttrType, audit.AttrOutcome}
	rows, err := db.ArchiveAggregate(ctx, store.TableAudit, constraint, groups, []dbrpc.AggSpec{
		{Func: dbrpc.AggCount, Arg: "*"}, {Func: dbrpc.AggMin, Arg: audit.AttrTime}, {Func: dbrpc.AggMax, Arg: audit.AttrTime},
	})
	if err != nil {
		return nil, err
	}
	out := make([]CredentialUse, 0, len(rows))
	for _, r := range rows {
		if len(r.Group) != len(groups) || len(r.Values) != 3 {
			return nil, errors.New("unexpected aggregate shape")
		}
		u := CredentialUse{Host: defined(r.Group[0]), Subsys: defined(r.Group[1]), DaemonName: defined(r.Group[2]),
			Type: defined(r.Group[3]), Outcome: defined(r.Group[4])}
		u.Count, _ = strconv.ParseInt(strings.TrimSpace(r.Values[0]), 10, 64)
		if ns, err := strconv.ParseInt(strings.TrimSpace(r.Values[1]), 10, 64); err == nil {
			u.First = time.Unix(0, ns)
		}
		if ns, err := strconv.ParseInt(strings.TrimSpace(r.Values[2]), 10, 64); err == nil {
			u.Last = time.Unix(0, ns)
		}
		out = append(out, u)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Last.After(out[j].Last) })
	return out, nil
}

// Sources returns the audit_sources rows, by name.
func Sources(ctx context.Context, db DB) ([]*classad.ClassAd, error) {
	texts, err := db.QueryTable(ctx, store.TableSources, "true", 0)
	if err != nil {
		return nil, err
	}
	ads, err := parseAll(texts)
	if err != nil {
		return nil, err
	}
	sort.Slice(ads, func(i, j int) bool {
		a, _ := ads[i].EvaluateAttrString(ingest.AttrSource)
		b, _ := ads[j].EvaluateAttrString(ingest.AttrSource)
		return a < b
	})
	return ads, nil
}

func queryAudit(ctx context.Context, db DB, constraint string) ([]*classad.ClassAd, error) {
	texts, err := db.ArchiveQuery(ctx, store.TableAudit, constraint, 0)
	if err != nil {
		return nil, err
	}
	return parseAll(texts)
}

func parseAll(texts []string) ([]*classad.ClassAd, error) {
	ads := make([]*classad.ClassAd, 0, len(texts))
	for _, t := range texts {
		ad, err := store.ParseAd(t)
		if err != nil {
			return nil, fmt.Errorf("parsing a row: %w", err)
		}
		ads = append(ads, ad)
	}
	return ads, nil
}

func sortByTime(ads []*classad.ClassAd) {
	sort.SliceStable(ads, func(i, j int) bool {
		ti, _ := ads[i].EvaluateAttrInt(audit.AttrTime)
		tj, _ := ads[j].EvaluateAttrInt(audit.AttrTime)
		return ti < tj
	})
}
