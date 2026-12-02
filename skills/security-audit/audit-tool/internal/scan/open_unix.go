//go:build unix

package scan

import "syscall"

// openFlags refuse to follow a final symlink and never block on a FIFO.
const openFlags = syscall.O_NOFOLLOW | syscall.O_NONBLOCK
