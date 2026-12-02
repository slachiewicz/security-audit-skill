package core

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestReadFile(t *testing.T) {
	dir := t.TempDir()
	write := func(name string, data []byte) string {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, data, 0o600); err != nil {
			t.Fatal(err)
		}
		return p
	}
	good := write("good.json", []byte("[\"café\"]"))
	if data, err := ReadFile(good, 100); err != nil || string(data) != "[\"café\"]" {
		t.Fatalf("%q %v", data, err)
	}
	exact := write("exact", []byte(strings.Repeat("a", 100)))
	if _, err := ReadFile(exact, 100); err != nil {
		t.Errorf("a file of exactly the limit: %v", err)
	}
	over := write("over", []byte(strings.Repeat("a", 101)))
	for _, c := range []struct{ name, path, want string }{
		{"over the limit", over, "input exceeds 100 byte limit"},
		{"invalid UTF-8", write("bad", []byte("[\"\xff\"]")), "input is not valid UTF-8"},
		{"a surrogate encoding", write("sur", []byte("\xed\xa0\x80")), "input is not valid UTF-8"},
		{"a directory", dir, "input must be a regular file"},
		{"missing", filepath.Join(dir, "missing"), genericReadFailure},
	} {
		_, err := ReadFile(c.path, 100)
		if err == nil || ReadReason(err) != c.want {
			t.Errorf("%s: got %v", c.name, err)
		}
	}
	link := filepath.Join(dir, "link")
	if err := os.Symlink(good, link); err != nil {
		t.Skip("symlinks:", err)
	}
	if _, err := ReadFile(link, 100); ReadReason(err) != "input must not be a symlink" {
		t.Errorf("symlink: %v", err)
	}
	dirLink := filepath.Join(dir, "dirlink")
	if err := os.Symlink(dir, dirLink); err == nil {
		if _, err := ReadFile(dirLink, 100); ReadReason(err) != "input must not be a symlink" {
			t.Errorf("directory symlink: %v", err)
		}
	}
	if got := ReadReason(errors.New("secret detail")); got != genericReadFailure {
		t.Errorf("an unsafe error must not be printed: %q", got)
	}
}

func TestOpenRegularReturnsAnOpenFile(t *testing.T) {
	p := filepath.Join(t.TempDir(), "f")
	if err := os.WriteFile(p, []byte("12345"), 0o600); err != nil {
		t.Fatal(err)
	}
	f, info, err := OpenRegular(p)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	if info.Size() != 5 {
		t.Errorf("size %d", info.Size())
	}
}
