package scan

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
)

var scannerPath = filepath.Join("..", "..", "..", "scan-formal-artifacts.cjs")

func nodeOrSkip(t *testing.T) string {
	t.Helper()
	node, err := exec.LookPath("node")
	if err != nil {
		t.Skip("node is not on PATH")
	}
	if _, err := os.Stat(scannerPath); err != nil {
		t.Skip("scan-formal-artifacts.cjs is not present")
	}
	return node
}

func runNodeScanner(t *testing.T, node, target string) (int, string, string) {
	t.Helper()
	// The reference scanner calls process.exit right after console.log, which
	// cuts the output at the 64 KiB pipe buffer; a file is written synchronously.
	sink, err := os.CreateTemp(t.TempDir(), "stdout")
	if err != nil {
		t.Fatal(err)
	}
	defer sink.Close()
	var stderr bytes.Buffer
	cmd := exec.Command(node, scannerPath, target)
	cmd.Stdout, cmd.Stderr = sink, &stderr
	status := 0
	var exit *exec.ExitError
	switch err := cmd.Run(); {
	case errors.As(err, &exit):
		status = exit.ExitCode()
	case err != nil:
		t.Fatal(err)
	}
	stdout, err := os.ReadFile(sink.Name())
	if err != nil {
		t.Fatal(err)
	}
	return status, string(stdout), stderr.String()
}

func runGoScanner(target string) (int, string, string) {
	var stdout, stderr bytes.Buffer
	status := Run("scan-formal", []string{target}, nil, &stdout, &stderr)
	return status, stdout.String(), stderr.String()
}

func compareWithNode(t *testing.T, node, target string) {
	t.Helper()
	wantStatus, wantOut, wantErr := runNodeScanner(t, node, target)
	gotStatus, gotOut, gotErr := runGoScanner(target)
	if gotStatus != wantStatus || gotOut != wantOut || gotErr != wantErr {
		t.Fatalf("differs from scan-formal-artifacts.cjs\nnode exit %d stderr %q\n  go exit %d stderr %q\nstdout differs at %s", wantStatus, wantErr, gotStatus, gotErr, firstDifference(wantOut, gotOut))
	}
}

// TestMatchesNodeScanner scans the trees built for the other tests, the
// repository's own formal directory and some bad targets with both scanners
// and requires byte-identical output and the same exit status.
func TestMatchesNodeScanner(t *testing.T) {
	node := nodeOrSkip(t)
	for _, tr := range trees {
		t.Run(tr.name, func(t *testing.T) {
			compareWithNode(t, node, tr.build(t))
		})
	}
	t.Run("repository-formal-directory", func(t *testing.T) {
		formal := filepath.Join("..", "..", "..", "..", "..", "formal")
		if _, err := os.Stat(formal); err != nil {
			t.Skip("no formal directory in this checkout")
		}
		compareWithNode(t, node, formal)
	})
	t.Run("skill-directory", func(t *testing.T) {
		compareWithNode(t, node, filepath.Join("..", "..", ".."))
	})
	t.Run("bad-targets", func(t *testing.T) {
		root := tree{files: map[string]string{"A.lean": "sorry\n"}}.build(t)
		compareWithNode(t, node, filepath.Join(root, "A.lean"))
		compareWithNode(t, node, filepath.Join(root, "missing\x1b[31m"))
		compareWithNode(t, node, filepath.Join(root, "missing"))
		if err := os.Symlink(root, filepath.Join(t.TempDir(), "unused")); err == nil {
			link := filepath.Join(t.TempDir(), "link")
			if err := os.Symlink(root, link); err == nil {
				compareWithNode(t, node, link)
				compareWithNode(t, node, link+string(filepath.Separator))
			}
		}
		compareWithNode(t, node, root+string(filepath.Separator))
		compareWithNode(t, node, filepath.Join(root, ".", "..", filepath.Base(root)))
	})
}

// firstDifference describes where two outputs first differ.
func firstDifference(want, got string) string {
	i := 0
	for i < len(want) && i < len(got) && want[i] == got[i] {
		i++
	}
	from := max(0, i-120)
	return fmt.Sprintf("byte %d (node %d bytes, go %d bytes)\nnode ...%.300s\n  go ...%.300s", i, len(want), len(got), want[from:min(len(want), i+180)], got[from:min(len(got), i+180)])
}
