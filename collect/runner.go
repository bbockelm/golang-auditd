package collect

import (
	"context"
	"errors"
	"log/slog"
	"sync"
	"sync/atomic"
	"time"

	"github.com/PelicanPlatform/classad/classad"
	"github.com/htcondor/golang-htcondor/audit"

	"github.com/bbockelm/golang-auditd/ingest"
	"github.com/bbockelm/golang-auditd/store"
)

// ReadFunc reads a source's journal over AUDIT_READ: audit.ReadRemote with the daemon's client
// security configuration bound. A seam for tests.
type ReadFunc func(ctx context.Context, addr string, req audit.ReadRequest, cb audit.ReadCallbacks) error

const (
	initialBackoff = 500 * time.Millisecond
	maxBackoff     = 30 * time.Second
)

// errRestart ends a session so the next starts at once from the State the header reset.
var errRestart = errors.New("the source changed streams; restarting the read")

// status is a runner's connection state.
type status struct {
	connected     bool
	lastError     string
	lastErrorTime time.Time
	lastConnected time.Time
}

// runner follows one source. Its Checker belongs to the goroutine running run; snapshot reads the
// copy published after each batch of rows is stored.
type runner struct {
	read    ReadFunc
	archive *store.Archive
	metrics *Metrics
	log     *slog.Logger

	chk ingest.Checker // run's goroutine only

	// attempted is set once the first read has had its answer: a header, or an error.
	attempted atomic.Bool

	mu  sync.Mutex
	src Source
	pub ingest.State // the state every stored row covers
	st  status
}

func newRunner(src Source, cursor ingest.State, read ReadFunc, archive *store.Archive, m *Metrics, log *slog.Logger) *runner {
	r := &runner{src: src, read: read, archive: archive, metrics: m, log: log}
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
	if r.src.StreamID != "" && r.src.StreamID == st.StreamID {
		head = max(head, r.src.HeadSeq) // the collector's AuditSeqHead, when it is for this stream
	}
	return st, r.st, max(head-st.AppliedSeq(), 0)
}

// stateName is the source's state given its status and lag.
func stateName(s status, lag int64) string {
	switch {
	case s.connected && lag > 0:
		return store.StateCatchingUp
	case s.connected:
		return store.StateFollowing
	case s.lastError != "":
		return store.StateError
	}
	return store.StateConnecting
}

// run follows the source until ctx ends, reconnecting with capped backoff.
func (r *runner) run(ctx context.Context) {
	backoff := initialBackoff
	for ctx.Err() == nil {
		progressed, err := r.session(ctx)
		switch {
		case ctx.Err() != nil:
			return
		case errors.Is(err, errRestart):
			backoff = initialBackoff
			continue
		case err == nil:
			// The server ended the read (its journal closed): reconnect.
			if progressed {
				backoff = initialBackoff
			}
		default:
			r.mu.Lock()
			r.st.lastError, r.st.lastErrorTime = err.Error(), time.Now()
			r.mu.Unlock()
			r.log.Warn("reading the source failed; retrying", "source", r.chk.ID.Source, "address", r.source().Address,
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

// session runs one AUDIT_READ connection with Follow from the cursor.
func (r *runner) session(ctx context.Context) (progressed bool, err error) {
	st := r.chk.State
	req := audit.ReadRequest{StreamID: st.StreamID, FromSeq: max(st.NextSeq, 1), Follow: true}
	name := r.chk.ID.Source
	defer func() {
		r.mu.Lock()
		r.st.connected = false
		r.mu.Unlock()
		r.metrics.Connected.WithLabelValues(name).Set(0)
	}()
	defer r.attempted.Store(true)
	err = r.read(ctx, r.source().Address, req, audit.ReadCallbacks{
		Header: func(h audit.Header) error {
			r.attempted.Store(true)
			if h.Error != "" {
				return nil // ReadRemote returns the refusal
			}
			before := r.chk.State
			rows, restart := r.chk.Header(h)
			if err := r.apply(ctx, rows, before); err != nil {
				return err
			}
			r.mu.Lock()
			r.st.connected, r.st.lastConnected, r.st.lastError = true, time.Now(), ""
			r.mu.Unlock()
			r.metrics.Connected.WithLabelValues(name).Set(1)
			if restart {
				r.log.Warn("the source started a new stream", "source", name, "stream", h.StreamID)
				return errRestart
			}
			return nil
		},
		Line: func(raw []byte) error {
			before := r.chk.State
			rows := r.chk.Line(raw)
			if err := r.apply(ctx, rows, before); err != nil {
				return err
			}
			progressed = true
			return nil
		},
	})
	return progressed, err
}

// apply stores rows and publishes the state they bring. On failure the state goes back to before,
// so the cursor never passes a row that was not stored.
func (r *runner) apply(ctx context.Context, rows []*classad.ClassAd, before ingest.State) error {
	for _, row := range rows {
		if _, err := r.archive.Put(ctx, row); err != nil {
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
	return nil
}
