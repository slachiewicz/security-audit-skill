package ledger

import (
	"errors"
	"fmt"
	"io"
	"os"
	"unicode/utf8"
)

// safeInputError carries a message that is safe to print.
type safeInputError string

func (e safeInputError) Error() string { return string(e) }

const genericReadFailure = "input could not be opened or read safely"

// readFileWithinLimit reads a regular, non-symlink file of at most
// maxInputBytes that is strictly valid UTF-8. The Lstat before the open and the
// os.SameFile comparison after it make the check hold on every platform; on
// unix the open adds O_NOFOLLOW and O_NONBLOCK.
func readFileWithinLimit(file string) (string, error) {
	pre, err := os.Lstat(file)
	if err != nil {
		return "", errors.New(genericReadFailure)
	}
	if pre.Mode()&os.ModeSymlink != 0 {
		return "", safeInputError("input must not be a symlink")
	}
	if !pre.Mode().IsRegular() {
		return "", safeInputError("input must be a regular file")
	}
	f, err := os.OpenFile(file, os.O_RDONLY|openFlags, 0)
	if err != nil {
		if isSymlinkOpenError(err) {
			return "", safeInputError("input must not be a symlink")
		}
		return "", errors.New(genericReadFailure)
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil {
		return "", errors.New(genericReadFailure)
	}
	if !st.Mode().IsRegular() {
		return "", safeInputError("input must be a regular file")
	}
	if !os.SameFile(pre, st) {
		return "", errors.New(genericReadFailure)
	}
	if st.Size() > maxInputBytes {
		return "", safeInputError(fmt.Sprintf("input exceeds %d byte limit", maxInputBytes))
	}
	data, err := io.ReadAll(io.LimitReader(f, maxInputBytes+1))
	if err != nil {
		return "", errors.New(genericReadFailure)
	}
	if len(data) > maxInputBytes {
		return "", safeInputError(fmt.Sprintf("input exceeds %d byte limit", maxInputBytes))
	}
	if !utf8.Valid(data) {
		return "", safeInputError("input is not valid UTF-8")
	}
	return string(data), nil
}

func readFailureReason(err error) string {
	var s safeInputError
	if errors.As(err, &s) {
		return string(s)
	}
	return genericReadFailure
}
