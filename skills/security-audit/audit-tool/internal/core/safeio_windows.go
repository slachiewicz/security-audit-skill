//go:build windows

package core

// Windows has no O_NOFOLLOW; the Lstat and identity comparison in OpenRegular
// reject a link instead.
const openFlags = 0

func isSymlinkOpenError(error) bool { return false }
