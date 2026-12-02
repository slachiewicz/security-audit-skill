package core

import (
	"errors"
	"fmt"
	"io"
	"os"
	"unicode/utf8"
)

// MaxInputBytes bounds every JSON input.
const MaxInputBytes = 5 * 1024 * 1024

// ReadError is a failure whose text is safe to print.
type ReadError string

func (e ReadError) Error() string { return string(e) }

const genericReadFailure = "input could not be opened or read safely"

var errGeneric = errors.New(genericReadFailure)

// ReadReason is the printable reason of an error from OpenRegular or ReadFile.
func ReadReason(err error) string {
	var safe ReadError
	if errors.As(err, &safe) {
		return string(safe)
	}
	return genericReadFailure
}

// OpenRegular opens a regular file that is not a symlink. The Lstat before the
// open and the os.SameFile comparison after it make the check hold on every
// platform; on unix the open also refuses a final symlink and never blocks on
// a special file that replaced the entry after the Lstat. It does not bound
// the size.
func OpenRegular(name string) (*os.File, os.FileInfo, error) {
	pre, err := os.Lstat(name)
	if err != nil {
		return nil, nil, errGeneric
	}
	if pre.Mode()&os.ModeSymlink != 0 {
		return nil, nil, ReadError("input must not be a symlink")
	}
	if !pre.Mode().IsRegular() {
		return nil, nil, ReadError("input must be a regular file")
	}
	f, err := os.OpenFile(name, os.O_RDONLY|openFlags, 0)
	if err != nil {
		if isSymlinkOpenError(err) {
			return nil, nil, ReadError("input must not be a symlink")
		}
		return nil, nil, errGeneric
	}
	st, err := f.Stat()
	switch {
	case err != nil:
		f.Close()
		return nil, nil, errGeneric
	case !st.Mode().IsRegular():
		f.Close()
		return nil, nil, ReadError("input must be a regular file")
	case !os.SameFile(pre, st):
		f.Close()
		return nil, nil, errGeneric
	}
	return f, st, nil
}

// ReadFile reads a regular, non-symlink file of at most max bytes that is
// valid UTF-8.
func ReadFile(name string, max int64) ([]byte, error) {
	f, st, err := OpenRegular(name)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	tooBig := ReadError(fmt.Sprintf("input exceeds %d byte limit", max))
	if st.Size() > max {
		return nil, tooBig
	}
	data, err := io.ReadAll(io.LimitReader(f, max+1))
	switch {
	case err != nil:
		return nil, errGeneric
	case int64(len(data)) > max:
		return nil, tooBig
	case !utf8.Valid(data):
		return nil, ReadError("input is not valid UTF-8")
	}
	return data, nil
}
