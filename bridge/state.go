package bridge

import (
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
)

// stateVersion is the state file's format.
const stateVersion = 1

// maxDone bounds the files remembered as fully read.
const maxDone = 32

// Position is a place in the source log: a file and an offset in it.
type Position struct {
	File   FileID `json:"file"`
	Offset int64  `json:"offset"`
}

// Cursor is what the bridge has turned into records: everything before Pos,
// and the connection table that reading up to Pos built.
type Cursor struct {
	Pos           Position `json:"pos"`
	Done          []FileID `json:"done,omitempty"` // files read to their end, newest last
	Conns         []Conn   `json:"conns,omitempty"`
	LastCommandID uint64   `json:"lastCommandId,omitempty"`
}

// Intent is a batch the bridge is writing. It is saved before the batch's
// records are queued, so a restart can tell how much of the batch the
// journal holds: none (resume at the Cursor), all (resume at Next), or the
// first k records (read the batch again and skip k).
type Intent struct {
	Next  Cursor `json:"next"`
	Count int    `json:"count"`
	// End is where the batch's reading stopped in Cursor.Pos.File, and
	// Flush whether it then completed what the processor held. A batch
	// that is not lines (a discontinuity) has End -1.
	End   int64 `json:"end"`
	Flush bool  `json:"flush,omitempty"`
	// Skip is how many of the batch's records an earlier attempt wrote;
	// Count does not include them.
	Skip int `json:"skip,omitempty"`
}

// State is the bridge's state file.
type State struct {
	Version int    `json:"version"`
	Source  string `json:"source"`
	Cursor
	// JournalStream and JournalSeq are the journal's head when Cursor was
	// saved.
	JournalStream string  `json:"journalStream,omitempty"`
	JournalSeq    int64   `json:"journalSeq,omitempty"`
	Intent        *Intent `json:"intent,omitempty"`
}

// DefaultStatePath is the state file beside the journal at journalPath,
// under a name the journal's rotation never matches.
func DefaultStatePath(journalPath string) string {
	return filepath.Join(filepath.Dir(journalPath), "."+filepath.Base(journalPath)+".bridgestate")
}

// LoadState reads the state file. A missing file is a zero State.
func LoadState(path string) (State, error) {
	b, err := os.ReadFile(path) //nolint:gosec // G304: the configured state file
	if errors.Is(err, fs.ErrNotExist) {
		return State{}, nil
	}
	if err != nil {
		return State{}, err
	}
	var st State
	if err := json.Unmarshal(b, &st); err != nil {
		return State{}, fmt.Errorf("state file %s: %w", path, err)
	}
	if st.Version != stateVersion {
		return State{}, fmt.Errorf("state file %s: version %d, want %d", path, st.Version, stateVersion)
	}
	return st, nil
}

// SaveState writes the state file atomically: a synced temporary file
// renamed over it.
func SaveState(path string, st State) error {
	st.Version = stateVersion
	b, err := json.Marshal(st)
	if err != nil {
		return err
	}
	tmp := path + ".tmp"
	f, err := os.OpenFile(tmp, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o600) //nolint:gosec // G304: as above
	if err != nil {
		return err
	}
	if _, err := f.Write(b); err != nil {
		_ = f.Close()
		return err
	}
	if err := f.Sync(); err != nil {
		_ = f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmp, path); err != nil {
		return err
	}
	if d, err := os.Open(filepath.Dir(path)); err == nil {
		_ = d.Sync()
		_ = d.Close()
	}
	return nil
}

func addDone(done []FileID, id FileID) []FileID {
	for _, d := range done {
		if d == id {
			return done
		}
	}
	done = append(done, id)
	if len(done) > maxDone {
		done = done[len(done)-maxDone:]
	}
	return done
}

func isDone(done []FileID, f func(FileID) bool) bool {
	for _, d := range done {
		if f(d) {
			return true
		}
	}
	return false
}
