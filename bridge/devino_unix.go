//go:build unix

package bridge

import (
	"os"
	"syscall"
)

// devIno returns a file's device and inode numbers.
func devIno(fi os.FileInfo) (dev, ino uint64) {
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !ok {
		return 0, 0
	}
	return uint64(st.Dev), uint64(st.Ino) //nolint:gosec,unconvert // G115: Dev is int32 on darwin, uint64 on linux
}
