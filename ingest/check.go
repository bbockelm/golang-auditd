package ingest

import (
	"crypto/sha256"
	"encoding"
	"encoding/hex"
	"errors"
	"fmt"
	"hash"
	"strings"
	"time"

	"github.com/PelicanPlatform/classad/classad"
	"github.com/htcondor/golang-htcondor/audit"
)

// Types of the rows the collector writes about a stream, beside its records.
const (
	TypeChainBreak    = "audit.chain_break"
	TypeGap           = "audit.gap"
	TypeStreamChanged = "audit.stream_changed"
	// TypeUnstorable stands in for a record the HTCondorDB refused to store, so the source's
	// stream can advance past it. It carries the record's Seq, LineHash and RecordType, and the
	// refusal in Error.
	TypeUnstorable = "audit.unstorable"
)

// IsCheckType reports whether a row Type is one of the check rows auditd writes about a stream
// (not a record, nor a record's stand-in).
func IsCheckType(t string) bool {
	return t == TypeChainBreak || t == TypeGap || t == TypeStreamChanged
}

// Kinds of chain break, listed in a chain_break row's Breaks.
const (
	BreakUnparseable   = "unparseable"    // the line is not a record
	BreakHash          = "hash"           // PrevHash is not the SHA-256 of the previous line
	BreakSeq           = "seq"            // Seq does not follow the previous record's
	BreakStream        = "stream"         // StreamId changes without starting a new stream
	BreakRotationSeq   = "rotation_seq"   // RotationSeq skips or repeats
	BreakRotationRange = "rotation_range" // a closing rotation record's FirstSeq or LastSeq is wrong
	BreakFileHash      = "file_hash"      // a closing rotation record's FileHash is not the file's
)

// Gap reasons, in a gap row's Reason.
const (
	GapExpired    = "expired"     // the source no longer holds the records (the header's Gap)
	GapWriteError = "write_error" // the source lost them to a write error (an audit.discontinuity)
)

// Row attributes the collector adds.
const (
	AttrLineHash   = "LineHash"   // hex SHA-256 of the record's line, newline included
	AttrIngestTime = "IngestTime" // when the collector stored the row, Unix seconds
	AttrSource     = "Source"     // the audit_sources key of the stream's source
	AttrBreaks     = "Breaks"     // a chain_break row's kinds
	AttrDetail     = "Detail"     // a check row's explanation
	AttrRecordSeq  = "RecordSeq"  // the Seq the offending line carried
	AttrRecordType = "RecordType" // the Type the offending line carried
	AttrCheckKey   = "CheckKey"   // identifies a check row among its source's
)

// State is what the checks carry from one line to the next. It is the source's resume cursor and
// is persisted as JSON after the rows it covers.
type State struct {
	StreamID string `json:"streamId,omitempty"`
	// NextSeq is the first Seq not yet applied; 0 before the first.
	NextSeq int64 `json:"nextSeq,omitempty"`
	// PrevHash is the hex SHA-256 of the last applied line; "" when unknown (before the first
	// line, or after a gap).
	PrevHash string `json:"prevHash,omitempty"`
	// RotationSeq is the last RotationSeq seen (0: none yet). ExpectStart is the RotationSeq the
	// next file must open with after a closing rotation record (0: none expected).
	RotationSeq int64 `json:"rotationSeq,omitempty"`
	ExpectStart int64 `json:"expectStart,omitempty"`
	// FileFirstSeq is the Seq of the current file's first record (0: not seen). FileHash is the
	// SHA-256 state of the current file's lines so far, nil when the file cannot be checked (its
	// start was not seen, or a discontinuity put lines into it that were not sent).
	FileFirstSeq int64  `json:"fileFirstSeq,omitempty"`
	FileHash     []byte `json:"fileHash,omitempty"`

	HeadSeq        int64 `json:"headSeq,omitempty"`   // the newest Seq the source has reported or sent
	OldestSeq      int64 `json:"oldestSeq,omitempty"` // the oldest it still retains, from the header
	LastRecordTime int64 `json:"lastRecordTime,omitempty"`

	Records       int64 `json:"records,omitempty"`
	Gaps          int64 `json:"gaps,omitempty"`
	GapRecords    int64 `json:"gapRecords,omitempty"`
	ChainBreaks   int64 `json:"chainBreaks,omitempty"`
	StreamChanges int64 `json:"streamChanges,omitempty"`
	// Events the source counted in audit.dropped records and did not record: dropped by its
	// full queue, lost to failed writes, and kept out by its rate limit.
	QueueDropped int64 `json:"queueDropped,omitempty"`
	WriteLost    int64 `json:"writeLost,omitempty"`
	RateLimited  int64 `json:"rateLimited,omitempty"`
	// ForgedNetworkAttrs counts the network attributes (ASNEnricher) the source's records carried
	// themselves, which were removed: they are auditd's to set.
	ForgedNetworkAttrs int64 `json:"forgedNetworkAttrs,omitempty"`
}

// AppliedSeq is the last Seq applied, 0 before the first.
func (s State) AppliedSeq() int64 { return max(s.NextSeq-1, 0) }

// Lag is the records the source holds past the applied Seq.
func (s State) Lag() int64 { return max(s.HeadSeq-s.AppliedSeq(), 0) }

// Identity is the source identity the collector verified. Its fields replace the record's own
// Host, Subsys and DaemonName; an empty field removes the record's.
type Identity struct {
	Source     string
	Host       string
	Subsys     string
	DaemonName string
}

// Checker runs the ingest checks of one source's stream and turns each line into rows. It is not
// safe for concurrent use.
type Checker struct {
	State State
	ID    Identity
	Now   func() time.Time // nil means time.Now
	// ASN adds the network attributes to each record row; nil adds none (and still removes any
	// the record carried).
	ASN *ASNEnricher
}

func (c *Checker) now() int64 {
	if c.Now != nil {
		return c.Now().Unix()
	}
	return time.Now().Unix()
}

func hashHex(b []byte) string {
	s := sha256.Sum256(b)
	return hex.EncodeToString(s[:])
}

// ErrBadHeader is a header whose fields do not fit together, or do not fit the read that asked
// for them.
var ErrBadHeader = errors.New("the source's header is inconsistent")

// validateHeader checks a header against the read's FromSeq (from) and the stream applied so far.
func (c *Checker) validateHeader(h audit.Header, from int64) error {
	st := &c.State
	bad := func(format string, args ...any) error {
		return fmt.Errorf("%w: %s", ErrBadHeader, fmt.Sprintf(format, args...))
	}
	switch {
	case h.StreamID == "":
		return bad("no StreamId")
	case h.OldestSeq < 0 || h.HeadSeq < 0:
		return bad("OldestSeq %d, HeadSeq %d", h.OldestSeq, h.HeadSeq)
	case h.OldestSeq > h.HeadSeq+1:
		return bad("OldestSeq %d is past HeadSeq %d", h.OldestSeq, h.HeadSeq)
	}
	if st.StreamID != "" && h.StreamID != st.StreamID {
		return nil // a new stream: read again from its start
	}
	switch {
	case h.HeadSeq < st.AppliedSeq():
		return bad("HeadSeq %d is behind Seq %d, already applied", h.HeadSeq, st.AppliedSeq())
	case h.Gap && (h.GapFirstSeq != from || h.GapLastSeq < h.GapFirstSeq || h.GapLastSeq >= h.OldestSeq):
		return bad("Gap %d-%d for a read from Seq %d with OldestSeq %d", h.GapFirstSeq, h.GapLastSeq, from, h.OldestSeq)
	case !h.Gap && h.OldestSeq > from:
		return bad("OldestSeq %d is past the requested Seq %d, with no Gap", h.OldestSeq, from)
	}
	return nil
}

// Header applies the server's header for a read from the cursor. It returns the rows to write and
// whether the read must be restarted from the new State: the server named a different stream than
// the cursor's, so the records it is about to send are numbered in a stream the requested Seq does
// not belong to. A header that fails validation returns an error wrapping ErrBadHeader and
// changes nothing. The header binds the read to its stream: lines of any other stream are not
// stored as records.
func (c *Checker) Header(h audit.Header) (rows []*classad.ClassAd, restart bool, err error) {
	st := &c.State
	from := max(st.NextSeq, 1)
	if err := c.validateHeader(h, from); err != nil {
		return nil, false, err
	}
	if st.StreamID != "" && h.StreamID != st.StreamID {
		row := c.checkRow(TypeStreamChanged, h.StreamID, 1, fmt.Sprintf("stream/%s/%s", st.StreamID, h.StreamID))
		row.InsertAttrString(audit.AttrPrevStreamID, st.StreamID)
		row.InsertAttr(AttrRecordSeq, st.AppliedSeq())
		row.InsertAttrString(AttrDetail, fmt.Sprintf("the source now serves stream %s; stream %s was applied to Seq %d",
			h.StreamID, st.StreamID, st.AppliedSeq()))
		c.newStream(h.StreamID)
		st.StreamChanges++
		st.HeadSeq, st.OldestSeq = h.HeadSeq, h.OldestSeq
		return []*classad.ClassAd{row}, true, nil
	}
	st.StreamID = h.StreamID
	// The header's head replaces the last one: lines raise it as they arrive, and the next
	// header sets it again, so no single value persists.
	st.HeadSeq = max(h.HeadSeq, st.AppliedSeq())
	st.OldestSeq = h.OldestSeq
	if h.Gap {
		rows = append(rows, c.gapRow(st.StreamID, h.GapFirstSeq, h.GapLastSeq, GapExpired,
			fmt.Sprintf("the source no longer holds Seq %d-%d (its oldest is %d)", h.GapFirstSeq, h.GapLastSeq, h.OldestSeq)))
		st.NextSeq = h.GapLastSeq + 1
		st.PrevHash = ""
		// The next record is in a file whose predecessors were not seen: nothing about the
		// rotations before it can be checked.
		st.RotationSeq, st.ExpectStart = 0, 0
		st.FileHash, st.FileFirstSeq = nil, 0
	}
	return rows, false, nil
}

// newStream resets the state for a stream starting at Seq 1. Counts are kept.
func (c *Checker) newStream(id string) {
	st := &c.State
	st.StreamID, st.NextSeq, st.PrevHash = id, 1, ""
	st.RotationSeq, st.ExpectStart, st.FileFirstSeq, st.FileHash = 0, 0, 0, nil
	st.HeadSeq, st.OldestSeq = 0, 0
}

// Line checks one record line and returns the rows it becomes: the record (unless it repeats a
// Seq already applied) and any check rows. A failed check never stops the stream.
//
// The stream is the one the header named (or, with no header, the first line's). A line of
// another stream is never stored as a record: it becomes a chain_break row of the bound stream.
// restart reports a line that starts the stream replacing the bound one; nothing is stored for
// it, and the read should be restarted so the next header names the new stream.
func (c *Checker) Line(raw []byte) (rows []*classad.ClassAd, restart bool) {
	st := &c.State
	lineHash := hashHex(raw)
	ad, err := audit.ParseLine(raw)
	if err != nil {
		at := max(st.NextSeq, 1)
		row := c.breakRow(st.StreamID, at, at, "", lineHash, []string{BreakUnparseable},
			[]string{fmt.Sprintf("the line does not parse: %v", err)})
		st.ChainBreaks++
		st.PrevHash = lineHash
		c.fileWrite(raw)
		return []*classad.ClassAd{row}, false
	}
	seq, _ := ad.EvaluateAttrInt(audit.AttrSeq)
	sid, _ := ad.EvaluateAttrString(audit.AttrStreamID)
	prevHash, _ := ad.EvaluateAttrString(audit.AttrPrevHash)
	typ, _ := ad.EvaluateAttrString(audit.AttrType)
	startsStream := seq == 1 && prevHash == hashHex([]byte(sid))

	var breaks, details []string
	brk := func(kind, format string, args ...any) {
		breaks = append(breaks, kind)
		details = append(details, fmt.Sprintf(format, args...))
	}
	want := max(st.NextSeq, 1)

	switch {
	case st.StreamID != "" && sid != st.StreamID:
		prev, _ := ad.EvaluateAttrString(audit.AttrPrevStreamID)
		if startsStream && typ == audit.TypeDiscontinuity && prev == st.StreamID {
			return nil, true
		}
		row := c.breakRow(st.StreamID, want, seq, typ, lineHash, []string{BreakStream},
			[]string{fmt.Sprintf("a line of stream %s (Seq %d) in a read of stream %s; not stored", sid, seq, st.StreamID)})
		st.ChainBreaks++
		return []*classad.ClassAd{row}, false
	case seq < want:
		// A Seq already applied: storing it would give two rows one (StreamId, Seq).
		row := c.breakRow(sid, want, seq, typ, lineHash, []string{BreakSeq},
			[]string{fmt.Sprintf("Seq %d repeats or goes back; Seq %d was already applied", seq, want-1)})
		st.ChainBreaks++
		return []*classad.ClassAd{row}, false
	default:
		if st.StreamID == "" {
			st.StreamID = sid
		}
		expect := st.PrevHash
		if expect == "" && seq == 1 {
			expect = hashHex([]byte(sid))
		}
		if expect != "" && prevHash != expect {
			brk(BreakHash, "PrevHash %s does not match the previous line (%s)", prevHash, expect)
		}
		if seq != want {
			lf, okf := ad.EvaluateAttrInt(audit.AttrLostFirstSeq)
			ll, okl := ad.EvaluateAttrInt(audit.AttrLostLastSeq)
			if typ == audit.TypeDiscontinuity && okf && okl && lf == want && ll == seq-1 {
				rows = append(rows, c.gapRow(sid, lf, ll, GapWriteError, fmt.Sprintf("the source lost Seq %d-%d to a write error", lf, ll)))
			} else {
				brk(BreakSeq, "Seq %d follows %d", seq, want-1)
			}
		}
		if startsStream {
			c.openFile(seq)
		}
	}

	closing := c.rotation(ad, seq, typ, brk)

	if len(breaks) > 0 {
		rows = append(rows, c.breakRow(sid, seq, seq, typ, lineHash, breaks, details))
		st.ChainBreaks++
	}
	rows = append(rows, c.recordRow(ad, lineHash))
	if closing {
		c.openFile(0) // the next line opens the next file
	} else {
		c.fileWrite(raw)
	}
	st.PrevHash = lineHash
	st.NextSeq = seq + 1
	st.HeadSeq = max(st.HeadSeq, seq)
	st.Records++
	if typ == audit.TypeDropped {
		c.countDrops(ad)
	}
	if t, ok := ad.EvaluateAttrInt(audit.AttrTime); ok {
		st.LastRecordTime = t
	}
	return rows, false
}

// countDrops adds an applied audit.dropped record's counts to the source's.
func (c *Checker) countDrops(ad *classad.ClassAd) {
	reason, _ := ad.EvaluateAttrString(audit.AttrReason)
	var n int64
	for _, d := range DropEntries(ad) {
		n += d.Count
	}
	switch reason {
	case DropQueueFull:
		c.State.QueueDropped += n
	case DropWriteError:
		c.State.WriteLost += n
	case DropRateLimited:
		c.State.RateLimited += n
	}
}

// rotation checks the journal's own records and updates the rotation state. It reports whether
// the line closes its file.
func (c *Checker) rotation(ad *classad.ClassAd, seq int64, typ string, brk func(kind, format string, args ...any)) (closing bool) {
	st := &c.State
	switch typ {
	case audit.TypeRotated:
		r, _ := ad.EvaluateAttrInt(audit.AttrRotationSeq)
		pos, _ := ad.EvaluateAttrString(audit.AttrPosition)
		switch pos {
		case audit.PositionEnd:
			if st.RotationSeq > 0 && r != st.RotationSeq+1 {
				brk(BreakRotationSeq, "RotationSeq %d follows %d", r, st.RotationSeq)
			}
			first, _ := ad.EvaluateAttrInt(audit.AttrFirstSeq)
			if st.FileFirstSeq > 0 && first != st.FileFirstSeq {
				brk(BreakRotationRange, "FirstSeq %d, but the file's first record is %d", first, st.FileFirstSeq)
			}
			if last, _ := ad.EvaluateAttrInt(audit.AttrLastSeq); last != seq {
				brk(BreakRotationRange, "LastSeq %d on record %d", last, seq)
			}
			if got, ok := c.fileSum(); ok {
				if want, _ := ad.EvaluateAttrString(audit.AttrFileHash); want != got {
					brk(BreakFileHash, "the file's lines hash to %s, not the rotation record's %s", got, want)
				}
			}
			st.RotationSeq, st.ExpectStart = r, r
			return true
		case audit.PositionStart:
			switch {
			case st.ExpectStart > 0 && r != st.ExpectStart:
				brk(BreakRotationSeq, "file opens rotation %d after a file closed by rotation %d", r, st.ExpectStart)
			case st.ExpectStart == 0 && st.RotationSeq > 0 && r != st.RotationSeq:
				brk(BreakRotationSeq, "file opens rotation %d after rotation %d", r, st.RotationSeq)
			}
			st.RotationSeq, st.ExpectStart = r, 0
			c.openFile(seq)
		}
	case audit.TypeDiscontinuity:
		if r, ok := ad.EvaluateAttrInt(audit.AttrRotationSeq); ok {
			st.RotationSeq = r
		}
		// Lines the server does not send (skipped bytes) may precede it in the file, unless it
		// is the file's first record, as when it opens a new stream.
		if st.FileFirstSeq != seq {
			st.FileHash = nil
		}
	}
	return false
}

// openFile starts a new file whose first record is seq (0: not yet known).
func (c *Checker) openFile(seq int64) {
	h := sha256.New()
	b, err := h.(encoding.BinaryMarshaler).MarshalBinary()
	if err != nil {
		c.State.FileHash = nil
		return
	}
	c.State.FileHash, c.State.FileFirstSeq = b, seq
}

// fileHasher restores the current file's hash state, or nil.
func (c *Checker) fileHasher() hash.Hash {
	if c.State.FileHash == nil {
		return nil
	}
	h := sha256.New()
	if err := h.(encoding.BinaryUnmarshaler).UnmarshalBinary(c.State.FileHash); err != nil {
		return nil
	}
	return h
}

func (c *Checker) fileWrite(raw []byte) {
	h := c.fileHasher()
	if h == nil {
		c.State.FileHash = nil
		return
	}
	h.Write(raw)
	b, err := h.(encoding.BinaryMarshaler).MarshalBinary()
	if err != nil {
		b = nil
	}
	c.State.FileHash = b
}

func (c *Checker) fileSum() (string, bool) {
	h := c.fileHasher()
	if h == nil {
		return "", false
	}
	return hex.EncodeToString(h.Sum(nil)), true
}

// stamp sets the verified identity and the collector's attributes on a row.
func (c *Checker) stamp(ad *classad.ClassAd) {
	for _, kv := range [][2]string{{audit.AttrHost, c.ID.Host}, {audit.AttrSubsys, c.ID.Subsys}, {audit.AttrDaemonName, c.ID.DaemonName}} {
		if kv[1] == "" {
			ad.Delete(kv[0])
		} else {
			ad.InsertAttrString(kv[0], kv[1])
		}
	}
	if c.ID.Source != "" {
		ad.InsertAttrString(AttrSource, c.ID.Source)
	}
	ad.InsertAttr(AttrIngestTime, c.now())
}

func (c *Checker) recordRow(ad *classad.ClassAd, lineHash string) *classad.ClassAd {
	c.stamp(ad)
	Derive(ad)
	c.State.ForgedNetworkAttrs += int64(c.ASN.Enrich(ad))
	ad.InsertAttrString(AttrLineHash, lineHash)
	return ad
}

// checkRow is a row the collector writes about the stream at (stream, seq). key identifies it
// among the source's check rows (AttrCheckKey): a replay of the same event gives the same key, and
// two events never share one.
func (c *Checker) checkRow(typ, stream string, seq int64, key string) *classad.ClassAd {
	ad := classad.New()
	ad.InsertAttrString(audit.AttrType, typ)
	ad.InsertAttrString(AttrCheckKey, key)
	if stream != "" {
		ad.InsertAttrString(audit.AttrStreamID, stream)
	}
	ad.InsertAttr(audit.AttrSeq, seq)
	ad.InsertAttr(audit.AttrTime, time.Unix(c.now(), 0).UnixNano())
	c.stamp(ad)
	return ad
}

func (c *Checker) gapRow(stream string, first, last int64, reason, detail string) *classad.ClassAd {
	ad := c.checkRow(TypeGap, stream, first, fmt.Sprintf("gap/%d-%d/%s", first, last, reason))
	ad.InsertAttr(audit.AttrFirstSeq, first)
	ad.InsertAttr(audit.AttrLastSeq, last)
	ad.InsertAttrString(audit.AttrReason, reason)
	ad.InsertAttrString(AttrDetail, detail)
	c.State.Gaps++
	c.State.GapRecords += last - first + 1
	return ad
}

func (c *Checker) breakRow(stream string, at, recordSeq int64, recordType, lineHash string, breaks, details []string) *classad.ClassAd {
	// The running break count tells apart two breaks of one line.
	ad := c.checkRow(TypeChainBreak, stream, at, fmt.Sprintf("break/%d/%s/%d", recordSeq, lineHash, c.State.ChainBreaks))
	ad.InsertAttr(AttrRecordSeq, recordSeq)
	if recordType != "" {
		ad.InsertAttrString(AttrRecordType, recordType)
	}
	ad.InsertAttrString(AttrLineHash, lineHash)
	_ = ad.Set(AttrBreaks, breaks)
	ad.InsertAttrString(AttrDetail, strings.Join(details, "; "))
	return ad
}

// Attributes of an unstorable row.
const (
	AttrUnstorable = "Unstorable" // true on a check row stored without its details
	AttrError      = "Error"      // the HTCondorDB's refusal
)

// maxErrorText bounds the refusal kept in an unstorable row.
const maxErrorText = 1024

// Unstorable returns the row stored in place of row when the HTCondorDB refuses row itself: its
// identity (Source, StreamId, Seq, the source identity, LineHash, CheckKey) and the refusal. A
// record becomes an audit.unstorable row carrying its RecordType; a check row keeps its Type and
// key, marked Unstorable, so it is still found and still counted once.
func Unstorable(row *classad.ClassAd, cause error) *classad.ClassAd {
	ad := classad.New()
	for _, name := range []string{AttrSource, audit.AttrStreamID, audit.AttrSeq, audit.AttrTime, audit.AttrHost,
		audit.AttrSubsys, audit.AttrDaemonName, AttrLineHash, AttrIngestTime, AttrCheckKey, AttrRecordSeq} {
		if e, ok := row.Lookup(name); ok {
			ad.InsertExpr(name, e)
		}
	}
	typ, _ := row.EvaluateAttrString(audit.AttrType)
	if IsCheckType(typ) {
		ad.InsertAttrString(audit.AttrType, typ)
		ad.InsertAttrBool(AttrUnstorable, true)
	} else {
		ad.InsertAttrString(audit.AttrType, TypeUnstorable)
		if typ != "" {
			ad.InsertAttrString(AttrRecordType, typ)
		}
	}
	text := "unknown"
	if cause != nil {
		text = strings.ToValidUTF8(cause.Error(), "?")
	}
	if len(text) > maxErrorText {
		text = text[:maxErrorText]
	}
	ad.InsertAttrString(AttrError, text)
	return ad
}
