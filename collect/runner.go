package collect

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"sync"
	"sync/atomic"
	"time"

	"github.com/PelicanPlatform/classad/classad"
	"github.com/htcondor/golang-htcondor/audit"

	"github.com/bbockelm/golang-auditd/ingest"
	"github.com/bbockelm/golang-auditd/store"
)

// ReadFunc reads src's journal over AUDIT_READ: audit.ReadRemote at src.Address with the
// daemon's client security configuration bound. A seam for tests.
type ReadFunc func(ctx context.Context, src Source, req audit.ReadRequest, cb audit.ReadCallbacks) error

// AddrReader is a ReadFunc that reads at the source's address with read, the same for every
// source.
func AddrReader(read func(ctx context.Context, addr string, req audit.ReadRequest, cb audit.ReadCallbacks) error) ReadFunc {
	return func(ctx context.Context, src Source, req audit.ReadRequest, cb audit.ReadCallbacks) error {
		return read(ctx, src.Address, req, cb)
	}
}

const (
	initialBackoff = 500 * time.Millisecond
	maxBackoff     = 30 * time.Second
	// maxRejections is how many times the HTCondorDB may refuse one row before a stand-in is
	// stored in its place.
	maxRejections = 3
)

var (
	// errRestart ends a session so the next starts from the State the source's new stream set.
	errRestart = errors.New("the source changed streams; restarting the read")
	// errDuplicate ends a session whose stream another source owns.
	errDuplicate = errors.New("the source's stream belongs to another source")
)

// claimFunc claims a stream for the runner's source. It returns the owner when another source
// has it.
type claimFunc func(streamID string) (owner string, ok bool)

// status is a runner's connection state.
type status struct {
	connected     bool
	duplicateOf   string // the source that owns this source's stream; "" when it is this one's
	lastError     string
	lastErrorTime time.Time
	lastConnected time.Time
}

// rejection is the row the HTCondorDB last refused, and how many times in a row.
type rejection struct {
	key string
	n   int
}

// runner follows one source. Its Checker belongs to the goroutine running run; snapshot reads the
// copy published after each batch of rows is stored.
type runner struct {
	read    ReadFunc
	archive *store.Archive
	metrics *Metrics
	log     *slog.Logger
	claim   claimFunc
	idle    time.Duration

	chk      ingest.Checker // run's goroutine only
	rejected rejection      // run's goroutine only
	// forgedWarned is when records carrying network attributes of their own were last logged
	// at warning level (run's goroutine only).
	forgedWarned time.Time

	mu  sync.Mutex
	src Source
	pub ingest.State // the state every stored row covers
	st  status
}

func newRunner(src Source, cursor ingest.State, read ReadFunc, archive *store.Archive, claim claimFunc,
	idle time.Duration, m *Metrics, log *slog.Logger) *runner {
	r := &runner{src: src, read: read, archive: archive, claim: claim, idle: idle, metrics: m, log: log}
	r.chk.ID = src.identity()
	r.chk.State = cursor
	r.pub = cursor
	return r
}

// setSource updates what discovery says about the source (its reported stream and head).
func (r *runner) setSource(src Source) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.src.StreamID, r.src.HeadSeq, r.src.OldestSeq = src.StreamID, src.HeadSeq, src.OldestSeq
}

func (r *runner) source() Source {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.src
}

// snapshot returns the stored state, the status and the lag in records.
func (r *runner) snapshot() (ingest.State, status, int64) {
	r.mu.Lock()
	defer r.mu.Unlock()
	st := r.pub
	head := st.HeadSeq
	// The collector's AuditSeqHead counts only until a read is open: from then on the source's
	// own header and records say where it is.
	if !r.st.connected && r.src.StreamID != "" && r.src.StreamID == st.StreamID {
		head = max(head, r.src.HeadSeq)
	}
	return st, r.st, max(head-st.AppliedSeq(), 0)
}

// stateName is the source's state given its status and lag.
func stateName(s status, lag int64) string {
	switch {
	case s.duplicateOf != "":
		return store.StateDuplicate
	case s.connected && lag > 0:
		return store.StateCatchingUp
	case s.connected:
		return store.StateFollowing
	case s.lastError != "":
		return store.StateError
	}
	return store.StateConnecting
}

// forgedWarnEvery bounds the warnings about a source's records carrying network attributes of
// their own to one an hour; the others are debug lines, and audit_sources counts them all
// (ForgedNetworkAttrs).
const forgedWarnEvery = time.Hour

// warnForged reports whether records carrying network attributes of their own are to be logged
// at warning level now, and if so notes it.
func (r *runner) warnForged() bool {
	now := time.Now()
	if r.chk.Now != nil {
		now = r.chk.Now()
	}
	if !r.forgedWarned.IsZero() && now.Sub(r.forgedWarned) < forgedWarnEvery {
		return false
	}
	r.forgedWarned = now
	return true
}

// run follows the source until ctx ends, reconnecting with capped exponential backoff after
// every session that made no progress, whatever ended it.
func (r *runner) run(ctx context.Context) {
	backoff := initialBackoff
	name := r.chk.ID.Source
	for ctx.Err() == nil {
		progressed, err := r.session(ctx)
		if ctx.Err() != nil {
			return
		}
		if progressed {
			backoff = initialBackoff
		}
		switch {
		case errors.Is(err, errDuplicate):
			r.log.Debug("not reading a stream another source owns", "source", name, "owner", r.status().duplicateOf)
		case errors.Is(err, errRestart):
			r.log.Info("the source started a new stream; reading it", "source", name, "stream", r.chk.State.StreamID,
				"retry_in", backoff.String())
		case err == nil:
			// The server ended the read (its journal closed): reconnect.
		default:
			r.mu.Lock()
			r.st.lastError, r.st.lastErrorTime = err.Error(), time.Now()
			r.mu.Unlock()
			r.log.Warn("reading the source failed; retrying", "source", name, "address", r.source().Address,
				"err", err, "retry_in", backoff.String())
		}
		t := time.NewTimer(backoff)
		select {
		case <-ctx.Done():
			t.Stop()
			return
		case <-t.C:
		}
		backoff = min(backoff*2, maxBackoff)
	}
}

func (r *runner) status() status {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.st
}

// session runs one AUDIT_READ connection with Follow from the cursor. A read that delivers
// neither a batch nor a keepalive for the idle timeout is ended.
func (r *runner) session(ctx context.Context) (progressed bool, err error) {
	st := r.chk.State
	req := audit.ReadRequest{StreamID: st.StreamID, FromSeq: max(st.NextSeq, 1), Follow: true}
	name := r.chk.ID.Source

	sctx, cancel := context.WithCancel(ctx)
	defer cancel()
	var last atomic.Int64
	touch := func() { last.Store(time.Now().UnixNano()) }
	touch()
	var idled atomic.Bool
	watchDone := make(chan struct{})
	stopWatch := make(chan struct{})
	go func() {
		defer close(watchDone)
		t := time.NewTicker(max(r.idle/4, time.Millisecond))
		defer t.Stop()
		for {
			select {
			case <-stopWatch:
				return
			case <-t.C:
				if time.Since(time.Unix(0, last.Load())) > r.idle {
					idled.Store(true)
					cancel()
					return
				}
			}
		}
	}()
	defer func() {
		close(stopWatch)
		<-watchDone
		r.mu.Lock()
		r.st.connected = false
		r.mu.Unlock()
		r.metrics.Connected.WithLabelValues(name).Set(0)
	}()

	err = r.read(sctx, r.source(), req, audit.ReadCallbacks{
		Header: func(h audit.Header) error {
			touch()
			if h.Error != "" {
				return nil // ReadRemote returns the refusal
			}
			before := r.chk.State
			rows, restart, err := r.chk.Header(h)
			if err != nil {
				return err
			}
			if owner, ok := r.claim(r.chk.State.StreamID); !ok {
				r.chk.State = before
				r.mu.Lock()
				r.st.duplicateOf = owner
				r.mu.Unlock()
				return errDuplicate
			}
			if err := r.apply(sctx, rows, before); err != nil {
				return err
			}
			r.mu.Lock()
			r.st.connected, r.st.lastConnected, r.st.lastError, r.st.duplicateOf = true, time.Now(), "", ""
			r.mu.Unlock()
			r.metrics.Connected.WithLabelValues(name).Set(1)
			if restart {
				return errRestart
			}
			return nil
		},
		Batch:     func(int) error { touch(); return nil },
		Keepalive: func() error { touch(); return nil },
		Line: func(raw []byte) error {
			touch()
			before := r.chk.State
			rows, restart := r.chk.Line(raw)
			if err := r.apply(sctx, rows, before); err != nil {
				return err
			}
			if restart {
				return errRestart
			}
			progressed = true
			return nil
		},
	})
	if idled.Load() && ctx.Err() == nil {
		err = fmt.Errorf("no records or keepalive from the source in %v", r.idle)
	}
	return progressed, err
}

// apply stores rows and publishes the state they bring. On failure the state goes back to before,
// so the cursor never passes a row that was not stored.
func (r *runner) apply(ctx context.Context, rows []*classad.ClassAd, before ingest.State) error {
	for _, row := range rows {
		if err := r.put(ctx, row); err != nil {
			r.chk.State = before
			return err
		}
	}
	after := r.chk.State
	r.mu.Lock()
	r.pub = after
	r.mu.Unlock()

	name := r.chk.ID.Source
	if d := after.Records - before.Records; d > 0 {
		r.metrics.Records.WithLabelValues(name).Add(float64(d))
	}
	if d := after.ChainBreaks - before.ChainBreaks; d > 0 {
		r.metrics.ChainBreaks.WithLabelValues(name).Add(float64(d))
		r.log.Warn("an audit record failed an ingest check", "source", name, "stream", after.StreamID, "seq", after.AppliedSeq())
	}
	if d := after.Gaps - before.Gaps; d > 0 {
		r.metrics.Gaps.WithLabelValues(name).Add(float64(d))
		r.metrics.GapRecords.WithLabelValues(name).Add(float64(after.GapRecords - before.GapRecords))
		r.log.Warn("records missing from an audit stream", "source", name, "stream", after.StreamID,
			"records", after.GapRecords-before.GapRecords)
	}
	if d := after.StreamChanges - before.StreamChanges; d > 0 {
		r.metrics.StreamChanges.WithLabelValues(name).Add(float64(d))
	}
	if d := after.ForgedNetworkAttrs - before.ForgedNetworkAttrs; d > 0 {
		log := r.log.Debug
		if r.warnForged() {
			log = r.log.Warn
		}
		log("audit records carried network attributes of their own; removed", "source", name,
			"stream", after.StreamID, "seq", after.AppliedSeq(), "attributes", d, "total", after.ForgedNetworkAttrs)
	}
	return nil
}

// rowKey identifies a row across reads, to count the HTCondorDB's refusals of it.
func rowKey(row *classad.ClassAd) string {
	typ, _ := row.EvaluateAttrString(audit.AttrType)
	seq, _ := row.EvaluateAttrInt(audit.AttrSeq)
	lh, _ := row.EvaluateAttrString(ingest.AttrLineHash)
	ck, _ := row.EvaluateAttrString(ingest.AttrCheckKey)
	return fmt.Sprintf("%s|%d|%s|%s", typ, seq, lh, ck)
}

// put stores one row. A failure of the connection is returned, to be retried. A row the
// HTCondorDB refuses is retried by the next read; refused maxRejections times in a row, a stand-in
// (ingest.Unstorable) is stored in its place, so the stream advances and the record's place in it
// is kept.
func (r *runner) put(ctx context.Context, row *classad.ClassAd) error {
	_, err := r.archive.Put(ctx, row)
	key := rowKey(row)
	if err == nil {
		if r.rejected.key == key {
			r.rejected = rejection{}
		}
		return nil
	}
	if !store.Rejected(err) {
		return err
	}
	if r.rejected.key != key {
		r.rejected = rejection{key: key}
	}
	r.rejected.n++
	if r.rejected.n < maxRejections {
		return fmt.Errorf("the HTCondorDB refused a row (%d of %d tries): %w", r.rejected.n, maxRejections, err)
	}
	if _, perr := r.archive.Put(ctx, ingest.Unstorable(row, err)); perr != nil {
		return fmt.Errorf("the HTCondorDB refused a row and its stand-in: %w", perr)
	}
	r.rejected = rejection{}
	name := r.chk.ID.Source
	seq, _ := row.EvaluateAttrInt(audit.AttrSeq)
	typ, _ := row.EvaluateAttrString(audit.AttrType)
	r.metrics.Unstorable.WithLabelValues(name).Inc()
	r.log.Error("the HTCondorDB refused a row; stored a stand-in for it", "source", name, "seq", seq, "type", typ, "err", err)
	return nil
}
