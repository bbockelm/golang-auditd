// Package ingest runs the checks auditd applies to one source's audit stream as it arrives, and
// turns each journal line into the rows stored in the audit archive.
//
// Each record row is the record's own attributes, with Host, Subsys and DaemonName overwritten by
// the source identity auditd verified, plus LineHash (the SHA-256 of the line, so the chain can be
// checked again inside the table), Source and IngestTime. A record is identified by
// (StreamId, Seq).
//
// Checks (Checker): each line's PrevHash is the SHA-256 of the previous line; Seq increases by
// one; RotationSeq never skips or repeats; a closing rotation record's FirstSeq, LastSeq and
// FileHash match the file. A failed check writes an audit.chain_break row, counts it, and the
// stream continues. The header's Gap (records the source no longer holds) and a write_error
// discontinuity's LostFirstSeq-LostLastSeq are gaps, not breaks: each writes an audit.gap row. A
// new stream (the header's StreamChanged, or a stream-starting discontinuity in the lines) writes
// audit.stream_changed and resets the cursor to Seq 1 of the new stream.
//
// State is the source's resume cursor. Lag is measured in records: the newest Seq the source has
// reported minus the applied Seq.
package ingest
