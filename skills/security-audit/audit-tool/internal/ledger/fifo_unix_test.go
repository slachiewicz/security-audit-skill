//go:build unix

package ledger

import (
	"path/filepath"
	"strings"
	"syscall"
	"testing"
)

func TestFIFOInputIsRefusedWithoutBlocking(t *testing.T) {
	fifo := filepath.Join(t.TempDir(), "fifo.json")
	if err := syscall.Mkfifo(fifo, 0o600); err != nil {
		t.Skip("mkfifo:", err)
	}
	code, _, stderr := runValidateFile(fifo)
	if code != 1 || !strings.Contains(stderr, "input must be a regular file") {
		t.Fatalf("got %d %q", code, stderr)
	}
}
