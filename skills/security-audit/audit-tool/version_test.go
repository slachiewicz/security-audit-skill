package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"flag"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

var updateSourceHash = flag.Bool("update-source-hash", false, "rewrite SOURCE-HASH from the current sources")

// hashSources digests every file that ends up in the binary: go.mod, the
// non-test Go files, and the embedded schema. goldentest is only for tests. Paths use forward slashes and
// line endings are normalized, so the digest is the same on every platform.
func hashSources(t *testing.T) string {
	t.Helper()
	var paths []string
	err := filepath.WalkDir(".", func(path string, entry fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		name := entry.Name()
		if entry.IsDir() {
			if name == "testdata" || name == "goldentest" {
				return filepath.SkipDir
			}
			return nil
		}
		source := strings.HasSuffix(name, ".go") && !strings.HasSuffix(name, "_test.go")
		if source || name == "go.mod" || name == "report-schema.json" {
			paths = append(paths, filepath.ToSlash(path))
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	slices.Sort(paths)
	digest := sha256.New()
	for _, path := range paths {
		data, err := os.ReadFile(filepath.FromSlash(path))
		if err != nil {
			t.Fatal(err)
		}
		data = bytes.ReplaceAll(data, []byte("\r\n"), []byte("\n"))
		fmt.Fprintf(digest, "%s\x00%d\x00", path, len(data))
		digest.Write(data)
	}
	return hex.EncodeToString(digest.Sum(nil))
}

// SOURCE-HASH must describe the sources beside it; otherwise a binary built
// from changed sources would still report the old digest.
func TestSourceHash(t *testing.T) {
	want := hashSources(t)
	if *updateSourceHash {
		if err := os.WriteFile("SOURCE-HASH", []byte(want+"\n"), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	got, err := os.ReadFile("SOURCE-HASH")
	if err != nil {
		t.Fatal(err)
	}
	if strings.TrimSpace(string(got)) != want {
		t.Fatalf("SOURCE-HASH is stale: run `go test -run TestSourceHash -update-source-hash .` in audit-tool")
	}
}

func TestVersionPrintsTheEmbeddedSourceHash(t *testing.T) {
	var stdout, stderr bytes.Buffer
	if status := dispatch([]string{"version"}, strings.NewReader(""), &stdout, &stderr); status != 0 {
		t.Fatalf("exit %d: %s", status, stderr.String())
	}
	if got := strings.TrimSpace(stdout.String()); got != strings.TrimSpace(sourceHash) || len(got) != 64 {
		t.Fatalf("version printed %q", got)
	}
	if status := dispatch([]string{"version", "extra"}, strings.NewReader(""), &stdout, &stderr); status != 2 {
		t.Fatalf("extra argument: exit %d", status)
	}
}
