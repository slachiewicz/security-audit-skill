//go:build unix

package promote

import (
	"errors"
	"os"
	"syscall"
)

const (
	openNoFollow         = syscall.O_NOFOLLOW
	openNoFollowNonBlock = syscall.O_NOFOLLOW | syscall.O_NONBLOCK
)

func linkCount(_ *os.File, info os.FileInfo) (uint64, error) {
	stat, ok := info.Sys().(*syscall.Stat_t)
	if !ok {
		return 0, errors.New("no link count")
	}
	return uint64(stat.Nlink), nil
}
