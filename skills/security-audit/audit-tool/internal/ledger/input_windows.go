//go:build windows

package ledger

// Windows has no O_NOFOLLOW; the Lstat/Fstat identity comparison in
// readLedgerFile rejects a link instead.
const openFlags = 0

func isSymlinkOpenError(error) bool { return false }
