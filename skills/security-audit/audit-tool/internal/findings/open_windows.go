//go:build windows

package findings

// The Lstat and fstat identity comparison in readInput rejects a link on
// Windows, where there is no O_NOFOLLOW and no FIFO to block on.
const openFlags = 0
