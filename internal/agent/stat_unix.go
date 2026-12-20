//go:build !windows

package agent

import (
	"os"
	"syscall"
)

// fileGID returns the owning group id of a file (-1 if unknown).
func fileGID(fi os.FileInfo) int {
	if st, ok := fi.Sys().(*syscall.Stat_t); ok {
		return int(st.Gid)
	}
	return -1
}

// fileUID returns the owning user id of a file (-1 if unknown).
func fileUID(fi os.FileInfo) int {
	if st, ok := fi.Sys().(*syscall.Stat_t); ok {
		return int(st.Uid)
	}
	return -1
}

// fileBlocksBytes returns the bytes actually allocated on disk for a file (st_blocks × 512; -1 if unknown).
func fileBlocksBytes(fi os.FileInfo) int64 {
	if st, ok := fi.Sys().(*syscall.Stat_t); ok {
		return int64(st.Blocks) * 512
	}
	return -1
}

// fsUsage returns total, available (to unprivileged users) and used bytes of the filesystem holding path.
func fsUsage(path string) (total, avail, used int64, ok bool) {
	var s syscall.Statfs_t
	if err := syscall.Statfs(path, &s); err != nil {
		return 0, 0, 0, false
	}
	bs := int64(s.Bsize)
	total = int64(s.Blocks) * bs
	avail = int64(s.Bavail) * bs
	used = (int64(s.Blocks) - int64(s.Bfree)) * bs
	return total, avail, used, total > 0
}
