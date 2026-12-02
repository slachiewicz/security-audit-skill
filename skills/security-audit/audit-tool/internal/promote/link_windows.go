//go:build windows

package promote

import (
	"os"
	"syscall"
)

// os.Root refuses to follow a link out of the root on Windows, and the
// Lstat/Stat identity comparison rejects a link inside it.
const (
	openNoFollow         = 0
	openNoFollowNonBlock = 0
)

func linkCount(file *os.File, _ os.FileInfo) (uint64, error) {
	var data syscall.ByHandleFileInformation
	if err := syscall.GetFileInformationByHandle(syscall.Handle(file.Fd()), &data); err != nil {
		return 0, err
	}
	return uint64(data.NumberOfLinks), nil
}
