//go:build unix

package findings

import "syscall"

// openFlags refuse to follow a final symlink and never block on a FIFO.
const openFlags = syscall.O_NOFOLLOW | syscall.O_NONBLOCK
