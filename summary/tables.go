package summary

import (
	"context"
	"time"

	"github.com/PelicanPlatform/classad/classad"

	"github.com/bbockelm/golang-auditd/ingest"
	"github.com/bbockelm/golang-auditd/store"
)

// Period lengths. Periods are aligned to the Unix epoch: hours, and UTC days.
const (
	HourPeriod = time.Hour
	DayPeriod  = 24 * time.Hour
)

// keyedAd is one summary row and its key.
type keyedAd struct {
	key string
	ad  *classad.ClassAd
}

// Table is one summary table: its name, its period, and how a period's rows are computed from the
// audit archive.
type Table struct {
	Name   string
	Period time.Duration
	// Version numbers the definition of the table's rows: raise it when a change to rows would
	// make the rows already stored wrong, and the rollup recomputes every period the archive
	// still holds (see Rollup).
	Version int
	rows    func(ctx context.Context, db AggDB, w Window) ([]keyedAd, error)
}

// render keys and renders rows of one period.
func render[T any](table string, period int64, rows []T, set func(*T, int64), key func(T) []string) ([]keyedAd, error) {
	out := make([]keyedAd, 0, len(rows))
	for i := range rows {
		set(&rows[i], period)
		ad, err := toAd(rows[i])
		if err != nil {
			return nil, err
		}
		out = append(out, keyedAd{key: rowKey(table, period, key(rows[i])...), ad: ad})
	}
	return out, nil
}

// Tables are the summary tables.
func Tables() []Table {
	return []Table{
		{Name: store.TableHourly, Period: HourPeriod, rows: func(ctx context.Context, db AggDB, w Window) ([]keyedAd, error) {
			rows, err := Hourly(ctx, db, w)
			if err != nil {
				return nil, err
			}
			return render(store.TableHourly, w.From.Unix(), rows, func(r *HourlyRow, p int64) { r.Period = p },
				hourlyParts)
		}},
		{Name: store.TablePeerDaily, Period: DayPeriod, rows: func(ctx context.Context, db AggDB, w Window) ([]keyedAd, error) {
			rows, err := Peers(ctx, db, w)
			if err != nil {
				return nil, err
			}
			return render(store.TablePeerDaily, w.From.Unix(), rows, func(r *PeerRow, p int64) { r.Period = p },
				func(r PeerRow) []string { return []string{r.PeerHost} })
		}},
		// Version 1: rows for identities applications named (Actor), and EstablishedBy.
		{Name: store.TableIdentDaily, Period: DayPeriod, Version: 1, rows: func(ctx context.Context, db AggDB, w Window) ([]keyedAd, error) {
			rows, err := Identities(ctx, db, w)
			if err != nil {
				return nil, err
			}
			return render(store.TableIdentDaily, w.From.Unix(), rows, func(r *IdentityRow, p int64) { r.Period = p },
				identityParts)
		}},
		{Name: store.TableCredDaily, Period: DayPeriod, rows: func(ctx context.Context, db AggDB, w Window) ([]keyedAd, error) {
			rows, err := Credentials(ctx, db, w, "")
			if err != nil {
				return nil, err
			}
			return render(store.TableCredDaily, w.From.Unix(), rows, func(r *CredentialRow, p int64) { r.Period = p },
				func(r CredentialRow) []string { return []string{r.CredKey} })
		}},
		{Name: store.TableSessionIdx, Period: DayPeriod, rows: func(ctx context.Context, db AggDB, w Window) ([]keyedAd, error) {
			rows, err := Sessions(ctx, db, w, "")
			if err != nil {
				return nil, err
			}
			return render(store.TableSessionIdx, w.From.Unix(), rows, func(r *SessionRow, p int64) { r.Period = p },
				func(r SessionRow) []string { return []string{r.SessionRef} })
		}},
		{Name: store.TableActorDaily, Period: DayPeriod, rows: func(ctx context.Context, db AggDB, w Window) ([]keyedAd, error) {
			rows, err := Actors(ctx, db, w)
			if err != nil {
				return nil, err
			}
			return render(store.TableActorDaily, w.From.Unix(), rows, func(r *ActorRow, p int64) { r.Period = p },
				func(r ActorRow) []string { return []string{r.Actor, r.OnBehalfOf, r.Type} })
		}},
	}
}

// identityParts are an identity row's group values. An identity authentication established keeps
// the key its row had before EstablishedBy existed.
func identityParts(r IdentityRow) []string {
	if r.EstablishedBy == ingest.EstablishedByAuthentication {
		return []string{r.Identity}
	}
	return []string{r.Identity, r.EstablishedBy}
}

// TableNamed returns the summary table with this name.
func TableNamed(name string) (Table, bool) {
	for _, t := range Tables() {
		if t.Name == name {
			return t, true
		}
	}
	return Table{}, false
}

// PeriodOf is the start of the period of length p holding t.
func PeriodOf(t time.Time, p time.Duration) time.Time {
	return time.Unix(0, t.UnixNano()-mod(t.UnixNano(), int64(p))).UTC()
}

func mod(a, b int64) int64 {
	m := a % b
	if m < 0 {
		m += b
	}
	return m
}
