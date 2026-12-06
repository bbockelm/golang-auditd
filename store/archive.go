package store

import (
	"context"
	"sync"

	"github.com/PelicanPlatform/classad/classad"
	"github.com/htcondor/golang-htcondor/audit"

	"github.com/bbockelm/golang-auditd/ingest"
)

// maxCheckKeys bounds the check-row keys remembered per stream; past it the archive is asked.
const maxCheckKeys = 1024

// Archive appends rows to the audit archive at most once each. Rows belong to a source's stream,
// keyed by (Source, StreamId): records from one source never affect another source's stream.
//
//   - A record row (or its audit.unstorable stand-in) is identified by its Seq. A source's records
//     of a stream are appended in Seq order, so what the archive holds is everything up to its
//     highest Seq, and a row at or below it is skipped.
//   - A check row is identified by its CheckKey and stored unless the archive already holds that
//     key for the stream. A check row without a key is always stored.
//
// It serializes each stream's appends, and assumes auditd is the archive's only writer.
type Archive struct {
	st *Store

	mu      sync.Mutex
	streams map[streamKey]*streamTail
}

type streamKey struct{ source, stream string }

type streamTail struct {
	mu     sync.Mutex
	loaded bool
	max    int64
	checks map[string]bool // check keys known to be stored
}

// NewArchive returns an Archive writing through st.
func NewArchive(st *Store) *Archive {
	return &Archive{st: st, streams: map[streamKey]*streamTail{}}
}

func (a *Archive) stream(k streamKey) *streamTail {
	a.mu.Lock()
	defer a.mu.Unlock()
	t, ok := a.streams[k]
	if !ok {
		t = &streamTail{checks: map[string]bool{}}
		a.streams[k] = t
	}
	return t
}

// Forget drops what is remembered of a source's streams; the next row reads the archive again.
func (a *Archive) Forget(source string) {
	a.mu.Lock()
	defer a.mu.Unlock()
	for k := range a.streams {
		if k.source == source {
			delete(a.streams, k)
		}
	}
}

// Streams is how many streams the Archive remembers.
func (a *Archive) Streams() int {
	a.mu.Lock()
	defer a.mu.Unlock()
	return len(a.streams)
}

// Put appends row unless the archive already holds it. It reports whether it appended.
func (a *Archive) Put(ctx context.Context, row *classad.ClassAd) (bool, error) {
	src, _ := row.EvaluateAttrString(ingest.AttrSource)
	sid, _ := row.EvaluateAttrString(audit.AttrStreamID)
	seq, _ := row.EvaluateAttrInt(audit.AttrSeq)
	typ, _ := row.EvaluateAttrString(audit.AttrType)
	k := streamKey{src, sid}
	t := a.stream(k)
	t.mu.Lock()
	defer t.mu.Unlock()

	if ingest.IsCheckType(typ) {
		key, _ := row.EvaluateAttrString(ingest.AttrCheckKey)
		if key != "" {
			if t.checks[key] {
				return false, nil
			}
			held, err := a.st.HasCheck(ctx, src, sid, key)
			if err != nil {
				return false, err
			}
			if !held {
				if err := a.st.Append(ctx, row); err != nil {
					return false, err
				}
			}
			if len(t.checks) >= maxCheckKeys {
				t.checks = map[string]bool{}
			}
			t.checks[key] = true
			return !held, nil
		}
		if err := a.st.Append(ctx, row); err != nil {
			return false, err
		}
		return true, nil
	}

	if !t.loaded {
		tail, err := a.st.Tail(ctx, src, sid)
		if err != nil {
			return false, err
		}
		t.max, t.loaded = tail.Max, true
	}
	if seq <= t.max {
		return false, nil
	}
	if err := a.st.Append(ctx, row); err != nil {
		// The append may have landed; read the tail again before the next one.
		t.loaded = false
		return false, err
	}
	t.max = seq
	return true, nil
}
