package store

import (
	"encoding/hex"
	"time"

	"github.com/PelicanPlatform/classad/classad"

	"github.com/bbockelm/golang-auditd/ingest"
)

// Source states, in audit_sources and the sources gauge.
const (
	StateConnecting = "connecting"  // no stream open yet, and no error since the last one
	StateCatchingUp = "catching_up" // a stream is open and the source holds records not yet stored
	StateFollowing  = "following"   // a stream is open and every record the source reported is stored
	StateError      = "error"       // the last attempt failed; retrying with backoff
	StateAbsent     = "absent"      // no longer discovered; its cursor is kept for its return
	// StateDuplicate: the stream the source's header names belongs to another source
	// (DuplicateOf); nothing is stored from this one.
	StateDuplicate = "duplicate"
)

// States lists every source state.
func States() []string {
	return []string{StateConnecting, StateCatchingUp, StateFollowing, StateError, StateDuplicate, StateAbsent}
}

// audit_sources attributes. Source (ingest.AttrSource) is the key.
const (
	AttrAddress       = "Address"
	AttrHost          = "Host"
	AttrSubsys        = "Subsys"
	AttrDaemonName    = "DaemonName"
	AttrStatic        = "Static"
	AttrState         = "State"
	AttrConnected     = "Connected"
	AttrLastError     = "LastError"
	AttrLastErrorTime = "LastErrorTime"
	AttrLastConnected = "LastConnected"
	AttrUpdateTime    = "UpdateTime"
	AttrLagRecords    = "LagRecords"
	AttrDuplicateOf   = "DuplicateOf"

	// The cursor: what auditd needs to resume the stream where it stopped and keep checking it.
	AttrStreamID            = "StreamId"
	AttrAppliedSeq          = "AppliedSeq"   // the last Seq stored (or skipped as a gap)
	AttrLastLineHash        = "LastLineHash" // hex SHA-256 of the last line applied; the next PrevHash
	AttrRotationSeq         = "RotationSeq"  // the last RotationSeq seen
	AttrRotationExpectStart = "RotationExpectStart"
	AttrFileFirstSeq        = "FileFirstSeq"
	AttrFileHashState       = "FileHashState" // hex of the current file's SHA-256 state
	AttrHeadSeq             = "HeadSeq"
	AttrOldestSeq           = "OldestSeq"
	AttrLastRecordTime      = "LastRecordTime" // Unix seconds of the newest record applied

	AttrRecords       = "Records"
	AttrGaps          = "Gaps"
	AttrGapRecords    = "GapRecords"
	AttrChainBreaks   = "ChainBreaks"
	AttrStreamChanges = "StreamChanges"
	// Events the source counted as not recorded (its audit.dropped records), by why.
	AttrQueueDropped = "QueueDropped"
	AttrWriteLost    = "WriteLost"
	AttrRateLimited  = "RateLimited"
	// AttrForgedNetworkAttrs counts the network attributes the source's records carried
	// themselves, which auditd removed.
	AttrForgedNetworkAttrs = "ForgedNetworkAttrs"
)

// PutCursor writes st into a source row.
func PutCursor(ad *classad.ClassAd, st ingest.State) {
	str := func(name, v string) {
		if v != "" {
			ad.InsertAttrString(name, v)
		}
	}
	str(AttrStreamID, st.StreamID)
	ad.InsertAttr(AttrAppliedSeq, st.AppliedSeq())
	str(AttrLastLineHash, st.PrevHash)
	ad.InsertAttr(AttrRotationSeq, st.RotationSeq)
	ad.InsertAttr(AttrRotationExpectStart, st.ExpectStart)
	ad.InsertAttr(AttrFileFirstSeq, st.FileFirstSeq)
	if st.FileHash != nil {
		ad.InsertAttrString(AttrFileHashState, hex.EncodeToString(st.FileHash))
	}
	ad.InsertAttr(AttrHeadSeq, st.HeadSeq)
	ad.InsertAttr(AttrOldestSeq, st.OldestSeq)
	if st.LastRecordTime > 0 {
		ad.InsertAttr(AttrLastRecordTime, st.LastRecordTime/int64(time.Second))
	}
	ad.InsertAttr(AttrRecords, st.Records)
	ad.InsertAttr(AttrGaps, st.Gaps)
	ad.InsertAttr(AttrGapRecords, st.GapRecords)
	ad.InsertAttr(AttrChainBreaks, st.ChainBreaks)
	ad.InsertAttr(AttrStreamChanges, st.StreamChanges)
	ad.InsertAttr(AttrQueueDropped, st.QueueDropped)
	ad.InsertAttr(AttrWriteLost, st.WriteLost)
	ad.InsertAttr(AttrRateLimited, st.RateLimited)
	ad.InsertAttr(AttrForgedNetworkAttrs, st.ForgedNetworkAttrs)
}

// CursorFromRow reads the cursor PutCursor wrote. A row without one gives the zero State: the
// source is read from its oldest record, and the archive skips what it already holds.
func CursorFromRow(ad *classad.ClassAd) ingest.State {
	var st ingest.State
	num := func(name string) int64 {
		v, _ := ad.EvaluateAttrInt(name)
		return v
	}
	st.StreamID, _ = ad.EvaluateAttrString(AttrStreamID)
	if applied := num(AttrAppliedSeq); applied > 0 {
		st.NextSeq = applied + 1
	}
	st.PrevHash, _ = ad.EvaluateAttrString(AttrLastLineHash)
	st.RotationSeq = num(AttrRotationSeq)
	st.ExpectStart = num(AttrRotationExpectStart)
	st.FileFirstSeq = num(AttrFileFirstSeq)
	if s, ok := ad.EvaluateAttrString(AttrFileHashState); ok && s != "" {
		if b, err := hex.DecodeString(s); err == nil {
			st.FileHash = b
		}
	}
	st.HeadSeq = num(AttrHeadSeq)
	st.OldestSeq = num(AttrOldestSeq)
	st.LastRecordTime = num(AttrLastRecordTime) * int64(time.Second)
	st.Records = num(AttrRecords)
	st.Gaps = num(AttrGaps)
	st.GapRecords = num(AttrGapRecords)
	st.ChainBreaks = num(AttrChainBreaks)
	st.StreamChanges = num(AttrStreamChanges)
	st.QueueDropped = num(AttrQueueDropped)
	st.WriteLost = num(AttrWriteLost)
	st.RateLimited = num(AttrRateLimited)
	st.ForgedNetworkAttrs = num(AttrForgedNetworkAttrs)
	return st
}
