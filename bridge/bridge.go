// Package bridge converts a C++ condor_schedd's audit log (SCHEDD_AUDIT_LOG)
// into golang-htcondor audit journal records.
//
// The schedd writes its audit log with dprintf: one header line per message
// ("12/06/26 10:15:02 (cid:42) Command=QMGMT_WRITE_CMD, peer=<...>"), where
// (cid:N) names the connection the message is about. The Processor maps
// each message to a record: connection and authentication lines to cedar's
// authz.allowed, authz.denied and auth.attempt events; job-queue changes,
// job actions, file transfers, credentials and tokens to app.schedd.* and
// app.token.issued events whose Actor is the connection's user. A message
// it does not recognize becomes app.bridge.unparsed, with its hash and
// length and not its text.
//
// The Bridge follows the log across the schedd's rotations (renamed to
// ".old" or to an ISO timestamp, then a new file), truncation and restarts,
// and keeps its place in a state file. Each batch's intent is saved before
// its records are queued, so after a restart the bridge counts what the
// journal holds of the batch and neither repeats nor skips a record. When
// it cannot tell what it missed (the file it was reading was truncated,
// replaced, or rotated away before it was read) it records
// app.bridge.discontinuity.
package bridge

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log/slog"
	"os"
	"strings"
	"time"

	"github.com/htcondor/golang-htcondor/audit"
)

// Defaults for the zero values of Config.
const (
	DefaultPoll     = time.Second
	DefaultMaxBatch = 256
	maxRead         = 1 << 20
)

// Discontinuities: what the bridge found (Details.Found).
const (
	FoundTruncated     = "truncated"      // the file is shorter than the bridge had read
	FoundReplaced      = "replaced"       // the file was rewritten, or the path names a file the bridge cannot place after the one it read
	FoundRotatedAway   = "rotated_away"   // the file the bridge was reading is gone
	FoundSourceChanged = "source_changed" // the configured source log is not the one the state file names
	FoundStateLost     = "state_lost"     // the state file could not be read
)

// Config configures a Bridge.
type Config struct {
	// Source is the C++ audit log (SCHEDD_AUDIT_LOG).
	Source string
	// StatePath is the state file; see DefaultStatePath.
	StatePath string
	// Journal receives the records; JournalPath is its active file, read
	// after a restart to see how much of the last batch it holds.
	Journal     *audit.Journal
	JournalPath string
	// Header parses the log's dprintf headers. Nil means the default time
	// format in local time.
	Header *HeaderParser
	// Secret reports whether a job attribute's value is withheld. Nil means
	// IsSecretAttribute.
	Secret func(string) bool
	// Poll is how often the log is checked for more. Zero means DefaultPoll.
	Poll time.Duration
	// MaxBatch is the most records written per batch. Zero means
	// DefaultMaxBatch.
	MaxBatch int
	Logger   *slog.Logger
	Now      func() time.Time
}

// Bridge follows a C++ audit log and writes its records to a journal.
type Bridge struct {
	cfg  Config
	log  *slog.Logger
	proc *Processor
	st   State
	cur  *openFile
	idle int
	// replay is a batch to read again after a restart; its first Skip
	// records are already in the journal.
	replay *Intent
	// starting holds app.bridge.started (and any discontinuity found on
	// start) until an interrupted batch has been finished.
	starting []Event
	// waiting is set while the source does not exist, so its absence is
	// logged once.
	waiting bool
	// crashAfter, in tests, stops a batch after that many records, as a
	// crash would.
	crashAfter int
}

// errCrash is the error a test's crashAfter stops a batch with.
var errCrash = errors.New("bridge: stopped mid-batch")

// New returns a bridge. Start it with Run, or Start and Step.
func New(cfg Config) (*Bridge, error) {
	if cfg.Source == "" {
		return nil, errors.New("bridge: no source log")
	}
	if cfg.Journal == nil || cfg.JournalPath == "" {
		return nil, errors.New("bridge: no journal")
	}
	if cfg.StatePath == "" {
		cfg.StatePath = DefaultStatePath(cfg.JournalPath)
	}
	if cfg.Header == nil {
		cfg.Header = NewHeaderParser("", false, nil)
	}
	if cfg.Poll <= 0 {
		cfg.Poll = DefaultPoll
	}
	if cfg.MaxBatch <= 0 {
		cfg.MaxBatch = DefaultMaxBatch
	}
	if cfg.Logger == nil {
		cfg.Logger = slog.Default()
	}
	if cfg.Now == nil {
		cfg.Now = time.Now
	}
	return &Bridge{cfg: cfg, log: cfg.Logger, proc: NewProcessor(cfg.Header, cfg.Secret, cfg.Now)}, nil
}

// Run starts the bridge and follows the log until ctx ends.
func (b *Bridge) Run(ctx context.Context) error {
	if err := b.Start(ctx); err != nil {
		return err
	}
	defer b.Close()
	t := time.NewTimer(0)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return nil
		case <-t.C:
		}
		for {
			progressed, err := b.Step(ctx)
			if err != nil {
				b.log.Error("audit bridge step failed", "source", b.cfg.Source, "error", err)
			}
			if !progressed || err != nil || ctx.Err() != nil {
				break
			}
		}
		t.Reset(b.cfg.Poll)
	}
}

// Close releases the source file.
func (b *Bridge) Close() {
	b.cur.close()
	b.cur = nil
}

// Start loads the state file, works out how much of an interrupted batch
// the journal holds, and records app.bridge.started.
func (b *Bridge) Start(ctx context.Context) error {
	var evs []Event
	st, err := LoadState(b.cfg.StatePath)
	if err != nil {
		b.log.Error("audit bridge state unreadable; starting from the active log", "error", err)
		evs = append(evs, b.discontinuity(FoundStateLost, map[string]any{"StateFile": b.cfg.StatePath}))
		st = State{}
	}
	firstRun := st.Source == ""
	if !firstRun && st.Source != b.cfg.Source {
		evs = append(evs, b.discontinuity(FoundSourceChanged, map[string]any{"PreviousSource": st.Source}))
		st = State{}
	}
	st.Source = b.cfg.Source
	if in := st.Intent; in != nil {
		st.Intent = nil
		n, err := countSince(b.cfg.JournalPath, st.JournalStream, st.JournalSeq)
		if err != nil {
			b.log.Warn("audit bridge cannot read its journal; repeating the last batch", "error", err)
			n = 0
		}
		switch {
		case n > 0 && in.End < 0:
			// Records that are not lines (a discontinuity, the start
			// record) are not made again; what the journal holds of
			// them stands.
			st.Cursor = in.Next
		case n <= 0:
			if in.Skip > 0 {
				b.replay = in
			}
		case n >= in.Count:
			st.Cursor = in.Next
		default:
			r := *in
			r.Skip += n
			b.replay = &r
		}
	}
	js := b.cfg.Journal.Stats()
	st.JournalStream, st.JournalSeq = js.StreamID, js.Seq
	b.st = st
	b.proc.Restore(st.Conns, st.LastCommandID)

	d := map[string]any{DetailBridge: true, "Source": b.cfg.Source, "FirstRun": firstRun}
	if !firstRun {
		d["Offset"] = st.Pos.Offset
	}
	started := Event{App: &audit.AppEvent{Time: b.cfg.Now(), Type: TypeStarted, Outcome: audit.OutcomeSuccess, Details: d}}
	evs = append(evs, started)
	b.starting = evs
	if b.replay == nil {
		return b.flushStarting(ctx)
	}
	return nil
}

// flushStarting writes the records Start made.
func (b *Bridge) flushStarting(ctx context.Context) error {
	evs := b.starting
	b.starting = nil
	return b.commit(ctx, evs, b.st.Cursor, -1, false, 0)
}

// Step does one piece of work and reports whether it made progress; when
// it did not, the log has nothing new.
func (b *Bridge) Step(ctx context.Context) (bool, error) {
	if b.cur == nil {
		return b.open(ctx)
	}
	if b.replay != nil {
		if err := b.replayBatch(ctx); err != nil {
			return true, err
		}
		return true, b.flushStarting(ctx)
	}
	if moved, err := b.checkInPlace(ctx); moved || err != nil {
		return moved, err
	}
	lines, err := b.readLines(maxRead, false)
	if err != nil {
		return false, err
	}
	if len(lines) > 0 {
		b.idle = 0
		var evs []Event
		for _, l := range lines {
			evs = append(evs, b.proc.Line(l)...)
			b.cur.read = l.End
			if len(evs) >= b.cfg.MaxBatch {
				break
			}
		}
		return true, b.commit(ctx, evs, b.cursor(), b.cur.read, false, 0)
	}
	if switched, err := b.checkRotated(ctx); switched || err != nil {
		return switched, err
	}
	// Nothing new. A message waiting for continuation lines, or a
	// connection waiting for its "Authorization Denied", is complete once
	// a poll has passed with nothing more: the schedd writes those lines
	// together.
	b.idle++
	if b.idle >= 2 && b.proc.Holding() {
		evs := b.proc.Flush()
		return true, b.commit(ctx, evs, b.cursor(), b.cur.read, true, 0)
	}
	return false, nil
}

// cursor is the state after what the processor has completed.
func (b *Bridge) cursor() Cursor {
	b.cur.refreshHead()
	off := b.cur.read
	if s, ok := b.proc.HeldStart(); ok {
		off = s
	}
	return Cursor{
		Pos:           Position{File: b.cur.id, Offset: off},
		Done:          b.st.Done,
		Conns:         b.proc.Conns(),
		LastCommandID: b.proc.LastCommandID(),
	}
}

// commit writes a batch: it saves the intent, queues the records, flushes
// the journal and saves the new cursor. skip is how many of the batch's
// records were written before a restart; they are not written again.
func (b *Bridge) commit(ctx context.Context, evs []Event, next Cursor, end int64, flush bool, skip int) error {
	evs = evs[min(skip, len(evs)):]
	if len(evs) > 0 {
		st := b.st
		st.Intent = &Intent{Next: next, Count: len(evs), End: end, Flush: flush, Skip: skip}
		if err := SaveState(b.cfg.StatePath, st); err != nil {
			return fmt.Errorf("saving state: %w", err)
		}
		for i, ev := range evs {
			if b.crashAfter > 0 && i == b.crashAfter {
				_ = b.cfg.Journal.Flush(ctx)
				return errCrash
			}
			switch {
			case ev.Cedar != nil:
				b.cfg.Journal.Record(ctx, *ev.Cedar)
			case ev.App != nil:
				b.cfg.Journal.RecordApp(ctx, *ev.App)
			}
		}
		if err := b.cfg.Journal.Flush(ctx); err != nil {
			// The journal records what a failed write lost
			// (audit.discontinuity); writing the batch again would
			// repeat what it did write.
			b.log.Error("audit journal flush failed", "error", err)
		}
		js := b.cfg.Journal.Stats()
		b.st.JournalStream, b.st.JournalSeq = js.StreamID, js.Seq
	}
	b.st.Cursor = next
	b.st.Intent = nil
	if err := SaveState(b.cfg.StatePath, b.st); err != nil {
		return fmt.Errorf("saving state: %w", err)
	}
	return nil
}

// open opens the file the cursor names, or the next one when it is gone.
func (b *Bridge) open(ctx context.Context) (bool, error) {
	pos := b.st.Pos
	if pos.File.IsZero() {
		f, err := os.Open(b.cfg.Source)
		if err != nil {
			b.noteMissing(err)
			return false, nil
		}
		b.waiting = false
		id, err := identify(f)
		if err != nil {
			_ = f.Close()
			return false, err
		}
		b.cur = &openFile{f: f, path: b.cfg.Source, id: id}
		return true, b.commit(ctx, nil, Cursor{Pos: Position{File: id}, Done: b.st.Done, Conns: b.proc.Conns(), LastCommandID: b.proc.LastCommandID()}, -1, false, 0)
	}
	for _, p := range append([]string{b.cfg.Source}, rotatedFiles(b.cfg.Source)...) {
		f, err := os.Open(p) //nolint:gosec // G304: the configured log and its rotations
		if err != nil {
			continue
		}
		if !matches(f, pos.File) {
			_ = f.Close()
			continue
		}
		b.waiting = false
		b.cur = &openFile{f: f, path: p, id: pos.File, read: pos.Offset}
		if fi, err := f.Stat(); err == nil && fi.Size() < pos.Offset {
			return true, b.truncated(ctx, fi.Size())
		}
		return true, nil
	}
	if _, err := os.Stat(b.cfg.Source); err != nil {
		b.noteMissing(err)
		return false, nil
	}
	// The file the bridge was reading is gone: rotated and removed (or
	// overwritten as .old) before it was read to its end.
	if b.replay != nil {
		b.replay = nil
		if err := b.flushStarting(ctx); err != nil {
			return true, err
		}
	}
	disc := b.discontinuity(FoundRotatedAway, map[string]any{"Offset": pos.Offset})
	return true, b.next(ctx, pos.File, []Event{disc})
}

func (b *Bridge) noteMissing(err error) {
	if !b.waiting {
		b.log.Warn("audit bridge waiting for the source log", "source", b.cfg.Source, "error", err)
		b.waiting = true
	}
}

// replayBatch reads again the batch a restart interrupted, up to where it
// stopped, and writes the records the journal does not hold.
func (b *Bridge) replayBatch(ctx context.Context) error {
	in := b.replay
	b.replay = nil
	if fi, err := b.cur.f.Stat(); err != nil || fi.Size() < in.End {
		b.log.Warn("audit bridge cannot read the interrupted batch again; continuing after it")
		b.proc.Restore(in.Next.Conns, in.Next.LastCommandID)
		return b.commit(ctx, nil, in.Next, -1, false, 0)
	}
	var evs []Event
	if in.End > b.cur.read {
		lines, err := b.readLines(in.End-b.cur.read, true)
		if err != nil {
			return err
		}
		for _, l := range lines {
			evs = append(evs, b.proc.Line(l)...)
			b.cur.read = l.End
		}
	}
	if in.Flush {
		evs = append(evs, b.proc.Flush()...)
	}
	return b.commit(ctx, evs, b.cursor(), in.End, in.Flush, in.Skip)
}

// readLines reads up to limit bytes at the read position and returns the
// complete lines. With final, a last line without its newline is returned
// too. A line longer than limit is returned in pieces.
func (b *Bridge) readLines(limit int64, final bool) ([]Line, error) {
	buf := make([]byte, limit)
	n, err := b.cur.f.ReadAt(buf, b.cur.read)
	if err != nil && !errors.Is(err, io.EOF) {
		return nil, err
	}
	buf = buf[:n]
	var lines []Line
	off := b.cur.read
	for len(buf) > 0 {
		i := bytes.IndexByte(buf, '\n')
		if i < 0 {
			if final || int64(n) == limit && len(lines) == 0 {
				lines = append(lines, Line{Offset: off, End: off + int64(len(buf)), Text: strings.TrimSuffix(string(buf), "\r")})
			}
			break
		}
		lines = append(lines, Line{Offset: off, End: off + int64(i) + 1, Text: strings.TrimSuffix(string(buf[:i]), "\r")})
		off += int64(i) + 1
		buf = buf[i+1:]
	}
	return lines, nil
}

// checkInPlace looks for the file being truncated or rewritten under the
// bridge.
func (b *Bridge) checkInPlace(ctx context.Context) (bool, error) {
	fi, err := b.cur.f.Stat()
	if err != nil {
		return false, err
	}
	if fi.Size() < b.cur.read {
		return true, b.truncated(ctx, fi.Size())
	}
	if h, err := headHash(b.cur.f, b.cur.id.HeadLen); err == nil && h != b.cur.id.HeadHash {
		evs := b.proc.Flush()
		if err := b.commit(ctx, evs, b.cursor(), b.cur.read, true, 0); err != nil {
			return true, err
		}
		disc := b.discontinuity(FoundReplaced, map[string]any{"Offset": b.cur.read})
		return true, b.restartFile(ctx, disc)
	}
	return false, nil
}

// truncated records a truncation and reads the file again from its start.
func (b *Bridge) truncated(ctx context.Context, size int64) error {
	evs := b.proc.Flush()
	if len(evs) > 0 {
		if err := b.commit(ctx, evs, b.cursor(), b.cur.read, true, 0); err != nil {
			return err
		}
	}
	disc := b.discontinuity(FoundTruncated, map[string]any{"Offset": b.cur.read, "FoundSize": size})
	return b.restartFile(ctx, disc)
}

// restartFile reads the open file again from its start, after disc.
func (b *Bridge) restartFile(ctx context.Context, disc Event) error {
	id, err := identify(b.cur.f)
	if err != nil {
		return err
	}
	b.cur.id, b.cur.read = id, 0
	next := Cursor{Pos: Position{File: id}, Done: b.st.Done, Conns: b.proc.Conns(), LastCommandID: b.proc.LastCommandID()}
	return b.commit(ctx, []Event{disc}, next, -1, false, 0)
}

// checkRotated runs at the end of the open file. When the source path now
// names another file, the open one was rotated: the bridge finishes it and
// moves to the next.
func (b *Bridge) checkRotated(ctx context.Context) (bool, error) {
	f, err := os.Open(b.cfg.Source)
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			// Between the rename and the new file. A rotated file the
			// bridge was catching up on is finished either way.
			if b.cur.path == b.cfg.Source {
				return false, nil
			}
		} else {
			return false, err
		}
	} else {
		fi, serr := f.Stat()
		_ = f.Close()
		if serr != nil {
			return false, serr
		}
		dev, ino := devIno(fi)
		if dev == b.cur.id.Dev && ino == b.cur.id.Ino {
			return false, nil
		}
	}
	// Finish the open file: a last line without its newline is complete.
	lines, err := b.readLines(maxRead, true)
	if err != nil {
		return false, err
	}
	var evs []Event
	for _, l := range lines {
		evs = append(evs, b.proc.Line(l)...)
		b.cur.read = l.End
	}
	evs = append(evs, b.proc.Flush()...)
	if err := b.commit(ctx, evs, b.cursor(), b.cur.read, true, 0); err != nil {
		return true, err
	}
	return true, b.next(ctx, b.cur.id, nil)
}

// next moves from the finished file prev to the file after it: the rotated
// files after prev that the bridge has not read, oldest first, then the
// active log. When prev is not among the rotated files, the bridge cannot
// tell whether files between were lost, and records that.
func (b *Bridge) next(ctx context.Context, prev FileID, evs []Event) error {
	rotated := rotatedFiles(b.cfg.Source)
	type cand struct {
		f    *os.File
		path string
		id   FileID
	}
	var cands []cand
	idx := -1
	for _, p := range rotated {
		f, err := os.Open(p) //nolint:gosec // G304: the configured log's rotations
		if err != nil {
			continue
		}
		id, err := identify(f)
		if err != nil {
			_ = f.Close()
			continue
		}
		if !prev.IsZero() && matches(f, prev) {
			idx = len(cands)
		}
		cands = append(cands, cand{f, p, id})
	}
	if idx < 0 && !prev.IsZero() && len(evs) == 0 {
		evs = append(evs, b.discontinuity(FoundReplaced, map[string]any{"Offset": b.st.Pos.Offset}))
	}
	var pick *cand
	for i := idx + 1; i < len(cands); i++ {
		c := cands[i]
		if isDone(b.st.Done, func(d FileID) bool { return matches(c.f, d) }) {
			continue
		}
		pick = &cands[i]
		break
	}
	for i := range cands {
		if pick == nil || cands[i].f != pick.f {
			_ = cands[i].f.Close()
		}
	}
	done := b.st.Done
	if !prev.IsZero() {
		done = addDone(done, prev)
	}
	b.st.Done = done
	b.cur.close()
	b.cur = nil
	if pick == nil {
		f, err := os.Open(b.cfg.Source)
		if err != nil {
			// The new file is not there yet; the zero position opens it
			// from its start when it is.
			b.noteMissing(err)
			next := Cursor{Done: done, Conns: b.proc.Conns(), LastCommandID: b.proc.LastCommandID()}
			return b.commit(ctx, evs, next, -1, false, 0)
		}
		id, err := identify(f)
		if err != nil {
			_ = f.Close()
			return err
		}
		pick = &cand{f, b.cfg.Source, id}
	}
	b.cur = &openFile{f: pick.f, path: pick.path, id: pick.id}
	b.idle = 0
	next := Cursor{Pos: Position{File: pick.id}, Done: done, Conns: b.proc.Conns(), LastCommandID: b.proc.LastCommandID()}
	return b.commit(ctx, evs, next, -1, false, 0)
}

func (b *Bridge) discontinuity(found string, extra map[string]any) Event {
	d := map[string]any{DetailBridge: true, "Found": found, "Source": b.cfg.Source}
	for k, v := range extra {
		d[k] = v
	}
	return Event{App: &audit.AppEvent{Time: b.cfg.Now(), Type: TypeDiscontinuity, Details: d}}
}

// countSince counts the records after Seq seq in stream that the bridge
// wrote: every record but the journal's own (audit.*).
func countSince(path, stream string, seq int64) (int, error) {
	if stream == "" {
		return 0, nil
	}
	r, err := audit.NewReader(path, seq+1)
	if err != nil {
		return 0, err
	}
	defer func() { _ = r.Close() }()
	n := 0
	for {
		l, err := r.Next()
		if errors.Is(err, io.EOF) {
			return n, nil
		}
		if err != nil {
			return n, err
		}
		if l.Ad == nil || l.Seq <= seq {
			continue
		}
		if sid, _ := l.Ad.EvaluateAttrString(audit.AttrStreamID); sid != stream {
			continue
		}
		if typ, _ := l.Ad.EvaluateAttrString(audit.AttrType); !strings.HasPrefix(typ, "audit.") {
			n++
		}
	}
}
