package bridge

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
)

// HeadBytes is how much of a file's start its identity hashes.
const HeadBytes = 1024

// FileID identifies a source file across renames: its device and inode, and
// the SHA-256 of its first HeadLen bytes, which tells a file from a later
// one that reuses the inode.
type FileID struct {
	Dev      uint64 `json:"dev"`
	Ino      uint64 `json:"ino"`
	HeadLen  int64  `json:"headLen"`
	HeadHash string `json:"headHash"`
}

// IsZero reports whether id names no file.
func (id FileID) IsZero() bool { return id == FileID{} }

// identify returns f's identity.
func identify(f *os.File) (FileID, error) {
	fi, err := f.Stat()
	if err != nil {
		return FileID{}, err
	}
	dev, ino := devIno(fi)
	id := FileID{Dev: dev, Ino: ino}
	n := min(fi.Size(), HeadBytes)
	h, err := headHash(f, n)
	if err != nil {
		return FileID{}, err
	}
	id.HeadLen, id.HeadHash = n, h
	return id, nil
}

func headHash(f *os.File, n int64) (string, error) {
	buf := make([]byte, n)
	if _, err := f.ReadAt(buf, 0); err != nil && !errors.Is(err, io.EOF) {
		return "", err
	}
	s := sha256.Sum256(buf)
	return hex.EncodeToString(s[:]), nil
}

// matches reports whether f is the file id names: the same inode, holding
// at least id.HeadLen bytes that hash to id.HeadHash.
func matches(f *os.File, id FileID) bool {
	fi, err := f.Stat()
	if err != nil {
		return false
	}
	dev, ino := devIno(fi)
	if dev != id.Dev || ino != id.Ino || fi.Size() < id.HeadLen {
		return false
	}
	h, err := headHash(f, id.HeadLen)
	return err == nil && h == id.HeadHash
}

// rotatedSuffix matches the names C++ dprintf gives a rotated log: ".old",
// or an ISO timestamp (log_rotate.cpp, createRotateFilename).
var rotatedSuffix = regexp.MustCompile(`^\.(old|\d{8}T\d{6})$`)

// rotatedFiles returns the rotated files of the log at path, oldest first:
// ".old" (the oldest when there are several), then by timestamp.
func rotatedFiles(path string) []string {
	dir, base := filepath.Split(path)
	if dir == "" {
		dir = "."
	}
	ents, err := os.ReadDir(dir)
	if err != nil {
		return nil
	}
	var names []string
	for _, e := range ents {
		n := e.Name()
		if !strings.HasPrefix(n, base) || !e.Type().IsRegular() {
			continue
		}
		if rotatedSuffix.MatchString(n[len(base):]) {
			names = append(names, n)
		}
	}
	sort.Slice(names, func(i, j int) bool {
		oi, oj := strings.HasSuffix(names[i], ".old"), strings.HasSuffix(names[j], ".old")
		if oi != oj {
			return oi
		}
		return names[i] < names[j]
	})
	out := make([]string, len(names))
	for i, n := range names {
		out[i] = filepath.Join(dir, n)
	}
	return out
}

// openFile is the source file being read.
type openFile struct {
	f    *os.File
	path string // where it was opened
	id   FileID
	read int64 // bytes consumed
}

func (o *openFile) close() {
	if o != nil && o.f != nil {
		_ = o.f.Close()
	}
}

// refreshHead extends the identity's head hash as the file grows to
// HeadBytes, so the saved identity is as specific as it can be.
func (o *openFile) refreshHead() {
	if o.id.HeadLen >= HeadBytes {
		return
	}
	fi, err := o.f.Stat()
	if err != nil || fi.Size() <= o.id.HeadLen {
		return
	}
	n := min(fi.Size(), HeadBytes)
	if h, err := headHash(o.f, n); err == nil {
		o.id.HeadLen, o.id.HeadHash = n, h
	}
}
