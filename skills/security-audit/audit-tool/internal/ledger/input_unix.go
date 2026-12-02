//go:build unix

package ledger

import (
	"errors"
	"syscall"
)

// openFlags refuses to follow a final symlink and never blocks on a special
// file that slipped in after the Lstat.
const openFlags = syscall.O_NOFOLLOW | syscall.O_NONBLOCK

func isSymlinkOpenError(err error) bool {
	return errors.Is(err, syscall.ELOOP) || errors.Is(err, syscall.EMLINK)
}
