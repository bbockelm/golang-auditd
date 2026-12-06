package store

import (
	"context"
	"sync"

	"github.com/PelicanPlatform/classad/classad"
	"github.com/htcondor/golang-htcondor/audit"
)

// Archive appends rows to the audit archive at most once each. A record row is identified by
// (StreamId, Seq) and a check row by (StreamId, Seq, Type). Rows of one stream are appended in Seq
// order, so what the archive holds of a stream is everything up to its highest Seq: a row below
// it, or at it with a Type already stored, is skipped.
//
// One Archive is shared by every source auditd follows, and it serializes each stream's appends,
// so two readers of one stream (a daemon reached under two names for a moment) store each row
// once. It assumes auditd is the archive's only writer.
type Archive struct {
	st *Store

	mu      sync.Mutex
	streams map[string]*streamTail
}

type streamTail struct {
	mu     sync.Mutex
	loaded bool
	tail   Tail
}

// NewArchive returns an Archive writing through st.
func NewArchive(st *Store) *Archive {
	return &Archive{st: st, streams: map[string]*streamTail{}}
}

func (a *Archive) stream(sid string) *streamTail {
	a.mu.Lock()
	defer a.mu.Unlock()
	t, ok := a.streams[sid]
	if !ok {
		t = &streamTail{}
		a.streams[sid] = t
	}
	return t
}

// Put appends row unless the archive already holds it. It reports whether it appended.
func (a *Archive) Put(ctx context.Context, row *classad.ClassAd) (bool, error) {
	sid, _ := row.EvaluateAttrString(audit.AttrStreamID)
	seq, _ := row.EvaluateAttrInt(audit.AttrSeq)
	typ, _ := row.EvaluateAttrString(audit.AttrType)
	t := a.stream(sid)
	t.mu.Lock()
	defer t.mu.Unlock()
	if !t.loaded {
		tail, err := a.st.Tail(ctx, sid)
		if err != nil {
			return false, err
		}
		t.tail, t.loaded = tail, true
	}
	if seq < t.tail.Max || (seq == t.tail.Max && t.tail.Types[typ]) {
		return false, nil
	}
	if err := a.st.Append(ctx, row); err != nil {
		// The append may have landed; read the tail again before the next one.
		t.loaded = false
		return false, err
	}
	if seq > t.tail.Max {
		t.tail.Max, t.tail.Types = seq, map[string]bool{}
	}
	t.tail.Types[typ] = true
	return true, nil
}
