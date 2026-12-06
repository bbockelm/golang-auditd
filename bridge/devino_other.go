//go:build !unix

package bridge

import "os"

// devIno returns zeros where the platform has no inode numbers; the head
// hash alone then identifies a file.
func devIno(os.FileInfo) (dev, ino uint64) { return 0, 0 }
