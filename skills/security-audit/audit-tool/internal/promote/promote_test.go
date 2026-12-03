package promote

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

type dirs struct{ scratch, artifacts string }

func setup(t *testing.T) dirs {
	t.Helper()
	base := t.TempDir()
	d := dirs{filepath.Join(base, "scratch"), filepath.Join(base, "artifacts")}
	for _, dir := range []string{d.scratch, d.artifacts} {
		if err := os.Mkdir(dir, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	return d
}

func write(t *testing.T, root, relative, contents string) string {
	t.Helper()
	full := filepath.Join(root, filepath.FromSlash(relative))
	if err := os.MkdirAll(filepath.Dir(full), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(full, []byte(contents), 0o600); err != nil {
		t.Fatal(err)
	}
	return full
}

func promote(t *testing.T, d dirs, perFile, total string, paths ...string) (int, report, string) {
	t.Helper()
	var stdout, stderr bytes.Buffer
	args := append([]string{"-scratch", d.scratch, "-artifacts", d.artifacts, "-max-file-bytes", perFile, "-max-total-bytes", total}, paths...)
	code := run(args, strings.NewReader(""), &stdout, &stderr)
	var result report
	if stdout.Len() > 0 {
		if err := json.Unmarshal(stdout.Bytes(), &result); err != nil {
			t.Fatalf("output is not JSON: %q", stdout.String())
		}
	}
	return code, result, stderr.String()
}

func wantRejected(t *testing.T, d dirs, path, reason string) {
	t.Helper()
	code, result, _ := promote(t, d, "1024", "4096", path)
	if code != exitRejected || len(result.Promoted) != 0 || len(result.Rejected) != 1 {
		t.Fatalf("%q: code %d, result %+v", path, code, result)
	}
	if !strings.Contains(result.Rejected[0].Reason, reason) {
		t.Fatalf("%q: reason %q does not contain %q", path, result.Rejected[0].Reason, reason)
	}
	if entries, _ := os.ReadDir(d.artifacts); len(entries) != 0 && !strings.Contains(path, "/") {
		t.Fatalf("%q: artifacts directory is not empty", path)
	}
}

func TestPromotesNestedFileWithDigest(t *testing.T) {
	d := setup(t)
	write(t, d.scratch, "out/run/result.txt", "observed: 403 became 200\n")
	code, result, _ := promote(t, d, "1024", "4096", "out/run/result.txt")
	if code != exitPromoted || len(result.Promoted) != 1 || len(result.Rejected) != 0 {
		t.Fatalf("code %d, result %+v", code, result)
	}
	got, err := os.ReadFile(filepath.Join(d.artifacts, "out", "run", "result.txt"))
	if err != nil || string(got) != "observed: 403 became 200\n" {
		t.Fatalf("promoted contents %q, %v", got, err)
	}
	sum := sha256.Sum256(got)
	if result.Promoted[0].SHA256 != hex.EncodeToString(sum[:]) || result.Promoted[0].Bytes != int64(len(got)) {
		t.Fatalf("wrong digest or size: %+v", result.Promoted[0])
	}
	info, _ := os.Stat(filepath.Join(d.artifacts, "out", "run", "result.txt"))
	if runtime.GOOS != "windows" && info.Mode().Perm() != 0o600 {
		t.Fatalf("mode %v", info.Mode())
	}
}

func TestRejectsUnsafeDeclaredPaths(t *testing.T) {
	d := setup(t)
	write(t, d.scratch, "a.txt", "x")
	for path, reason := range map[string]string{
		"/etc/passwd":     "absolute",
		"../a.txt":        "'..'",
		"out/../a.txt":    "'..'",
		"./a.txt":         "'.'",
		"out//a.txt":      "empty",
		"a.txt/":          "empty",
		`out\a.txt`:       "backslash",
		"C:a.txt":         "colon",
		"a\x1b[31m.txt":   "control",
		"a\x00.txt":       "control",
		"bad\xff\xfe.txt": "UTF-8",
	} {
		wantRejected(t, d, path, reason)
	}
	code, _, _ := promote(t, d, "1024", "4096", "")
	if code != exitRejected {
		t.Fatalf("empty path: code %d", code)
	}
}

func TestRejectsMissingDirectoryAndExistingDestination(t *testing.T) {
	d := setup(t)
	wantRejected(t, d, "missing.txt", "does not exist")
	if err := os.Mkdir(filepath.Join(d.scratch, "dir"), 0o700); err != nil {
		t.Fatal(err)
	}
	wantRejected(t, d, "dir", "not a regular file")

	write(t, d.scratch, "twice.txt", "new")
	write(t, d.artifacts, "twice.txt", "old")
	code, result, _ := promote(t, d, "1024", "4096", "twice.txt")
	if code != exitRejected || !strings.Contains(result.Rejected[0].Reason, "already exists") {
		t.Fatalf("code %d, result %+v", code, result)
	}
	if got, _ := os.ReadFile(filepath.Join(d.artifacts, "twice.txt")); string(got) != "old" {
		t.Fatalf("existing artifact was overwritten: %q", got)
	}
}

func TestEnforcesPerFileAndCumulativeLimits(t *testing.T) {
	d := setup(t)
	write(t, d.scratch, "a.txt", strings.Repeat("a", 60))
	write(t, d.scratch, "b.txt", strings.Repeat("b", 60))
	write(t, d.scratch, "c.txt", strings.Repeat("c", 30))
	write(t, d.scratch, "big.txt", strings.Repeat("x", 101))
	code, result, _ := promote(t, d, "100", "100", "big.txt", "a.txt", "b.txt", "c.txt", "a.txt")
	if code != exitRejected || len(result.Promoted) != 2 || len(result.Rejected) != 3 {
		t.Fatalf("code %d, result %+v", code, result)
	}
	if result.Promoted[0].Path != "a.txt" || result.Promoted[1].Path != "c.txt" {
		t.Fatalf("promoted %+v", result.Promoted)
	}
	for _, name := range []string{"big.txt", "b.txt"} {
		if _, err := os.Lstat(filepath.Join(d.artifacts, name)); err == nil {
			t.Fatalf("%s was promoted past a limit", name)
		}
	}
	if !strings.Contains(result.Rejected[2].Reason, "more than once") {
		t.Fatalf("duplicate reason %q", result.Rejected[2].Reason)
	}
}

// The skill promotes an agent's result file with a 1048576-byte limit.
func TestPromotesAResultFileAtTheResultLimit(t *testing.T) {
	d := setup(t)
	body := strings.Repeat("r", 1048576)
	write(t, d.scratch, "result.json", body)
	write(t, d.scratch, "result-2.json", body+"r")
	code, result, _ := promote(t, d, "1048576", "1048576", "result.json", "result-2.json")
	if code != exitRejected || len(result.Promoted) != 1 || len(result.Rejected) != 1 {
		t.Fatalf("code %d, result %+v", code, result)
	}
	sum := sha256.Sum256([]byte(body))
	if p := result.Promoted[0]; p.Path != "result.json" || p.Bytes != 1048576 || p.SHA256 != hex.EncodeToString(sum[:]) {
		t.Fatalf("promoted %+v", p)
	}
	if result.Rejected[0].Path != "result-2.json" {
		t.Fatalf("rejected %+v", result.Rejected)
	}
}

func TestRejectsLinksAndSpecialFiles(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("needs POSIX links and FIFOs")
	}
	d := setup(t)
	outside := write(t, filepath.Dir(d.scratch), "outside/secret.txt", "secret")
	inside := write(t, d.scratch, "real/data.txt", "data")

	// A symlink as the leaf, to a file outside and to a file inside scratch.
	os.Symlink(outside, filepath.Join(d.scratch, "leak.txt"))
	os.Symlink(inside, filepath.Join(d.scratch, "alias.txt"))
	wantRejected(t, d, "leak.txt", "not a regular file")
	wantRejected(t, d, "alias.txt", "not a regular file")

	// A symlink as a parent component, outside and inside scratch.
	os.Symlink(filepath.Dir(outside), filepath.Join(d.scratch, "out"))
	os.Symlink(filepath.Join(d.scratch, "real"), filepath.Join(d.scratch, "loop"))
	wantRejected(t, d, "out/secret.txt", "not a real directory")
	wantRejected(t, d, "loop/data.txt", "not a real directory")

	// A hard link to a file outside scratch.
	if err := os.Link(outside, filepath.Join(d.scratch, "hard.txt")); err != nil {
		t.Fatal(err)
	}
	wantRejected(t, d, "hard.txt", "more than one hard link")

	// A FIFO must be rejected without blocking.
	mkfifo(t, filepath.Join(d.scratch, "pipe"))
	wantRejected(t, d, "pipe", "not a regular file")
}

func TestRejectsSymlinkedDestinationParent(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("needs POSIX symlinks")
	}
	d := setup(t)
	write(t, d.scratch, "out/result.txt", "data")
	elsewhere := filepath.Join(filepath.Dir(d.artifacts), "elsewhere")
	os.Mkdir(elsewhere, 0o700)
	os.Symlink(elsewhere, filepath.Join(d.artifacts, "out"))
	code, result, _ := promote(t, d, "1024", "4096", "out/result.txt")
	if code != exitRejected || !strings.Contains(result.Rejected[0].Reason, "destination: parent component is not a real directory") {
		t.Fatalf("code %d, result %+v", code, result)
	}
	if entries, _ := os.ReadDir(elsewhere); len(entries) != 0 {
		t.Fatal("wrote through a symlinked destination parent")
	}
}

func TestRejectsSymlinkedRootsAndBadUsage(t *testing.T) {
	d := setup(t)
	write(t, d.scratch, "a.txt", "x")
	if runtime.GOOS != "windows" {
		link := filepath.Join(filepath.Dir(d.scratch), "scratch-link")
		os.Symlink(d.scratch, link)
		for _, name := range []string{link, link + "/", link + "/."} {
			code, _, stderr := promote(t, dirs{name, d.artifacts}, "1024", "4096", "a.txt")
			if code != exitUsage || !strings.Contains(stderr, "scratch directory: not a real directory") {
				t.Fatalf("%q: code %d, stderr %q", name, code, stderr)
			}
		}
	}
	for _, args := range [][]string{
		{},
		{"-scratch", d.scratch, "-artifacts", d.artifacts, "-max-file-bytes", "10", "-max-total-bytes", "10"},
		{"-scratch", d.scratch, "-artifacts", d.artifacts, "-max-file-bytes", "0", "-max-total-bytes", "10", "a.txt"},
		{"-scratch", d.scratch, "-artifacts", d.artifacts, "-max-file-bytes", "20", "-max-total-bytes", "10", "a.txt"},
		{"-scratch", filepath.Join(d.scratch, "missing"), "-artifacts", d.artifacts, "-max-file-bytes", "10", "-max-total-bytes", "10", "a.txt"},
	} {
		if code := run(args, strings.NewReader(""), io.Discard, io.Discard); code != exitUsage {
			t.Fatalf("args %v: code %d", args, code)
		}
	}
}

func TestHoldKeepsTheDirectoriesOpenedBeforeExecution(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("an open directory cannot be renamed on Windows")
	}
	d := setup(t)
	write(t, d.scratch, "result.txt", "genuine")
	reader, writer := io.Pipe()
	var stdout bytes.Buffer
	ready := make(chan struct{})
	done := make(chan int)
	go func() {
		out := &signalWriter{buffer: &stdout, signal: ready}
		done <- run([]string{"-hold", "-scratch", d.scratch, "-artifacts", d.artifacts, "-max-file-bytes", "64", "-max-total-bytes", "64", "result.txt"}, reader, out, io.Discard)
	}()
	<-ready

	// After the handles are held, swap both paths for decoys.
	os.Rename(d.scratch, d.scratch+".moved")
	os.Rename(d.artifacts, d.artifacts+".moved")
	write(t, d.scratch, "result.txt", "decoy")
	os.Mkdir(d.artifacts, 0o700)
	writer.Write([]byte("promote\n"))

	if code := <-done; code != exitPromoted {
		t.Fatalf("code %d, output %q", code, stdout.String())
	}
	if got, _ := os.ReadFile(filepath.Join(d.artifacts+".moved", "result.txt")); string(got) != "genuine" {
		t.Fatalf("held destination has %q", got)
	}
	if entries, _ := os.ReadDir(d.artifacts); len(entries) != 0 {
		t.Fatal("promotion followed the swapped path")
	}

	if code := run([]string{"-hold", "-scratch", d.scratch, "-artifacts", d.artifacts, "-max-file-bytes", "64", "-max-total-bytes", "64", "result.txt"}, strings.NewReader(""), io.Discard, io.Discard); code != exitUsage {
		t.Fatalf("closed stdin: code %d", code)
	}
}

type signalWriter struct {
	buffer *bytes.Buffer
	signal chan struct{}
	sent   bool
}

func (w *signalWriter) Write(p []byte) (int, error) {
	n, err := w.buffer.Write(p)
	if !w.sent {
		w.sent = true
		close(w.signal)
	}
	return n, err
}

func TestOutputIsOneLineOfASCII(t *testing.T) {
	d := setup(t)
	code, _, _ := promote(t, d, "1024", "4096", "missing-‮\U0001F600.txt")
	if code != exitRejected {
		t.Fatalf("code %d", code)
	}
	line := asciiJSON(report{Promoted: []promoted{}, Rejected: []rejected{{Path: "a‮\U0001F600<", Reason: "r"}}})
	for _, b := range []byte(line) {
		if b < 0x20 || b > 0x7e {
			t.Fatalf("non-ASCII byte %#x in %q", b, line)
		}
	}
	var decoded report
	if err := json.Unmarshal([]byte(line), &decoded); err != nil || decoded.Rejected[0].Path != "a‮\U0001F600<" {
		t.Fatalf("round trip failed: %v %+v", err, decoded)
	}
}

func TestRejectsOverlongPathsReservedNamesAndNestedRoots(t *testing.T) {
	d := setup(t)
	wantRejected(t, d, strings.Repeat("a/", maxComponents)+"f", "too many components")
	wantRejected(t, d, strings.Repeat("a", maxPathBytes+1), "too long")
	for _, name := range []string{"NUL", "con.txt", "out/Com1", "lpt9.log", "trail.", "trail "} {
		wantRejected(t, d, name, "reserved or ends in a dot or space")
	}
	write(t, d.scratch, "a.txt", "x")
	nested := filepath.Join(d.scratch, "art")
	os.Mkdir(nested, 0o700)
	for _, pair := range []dirs{{d.scratch, nested}, {nested, d.scratch}, {d.scratch, d.scratch}, {d.scratch + string(filepath.Separator), nested}} {
		code, _, stderr := promote(t, pair, "1024", "4096", "a.txt")
		if code != exitUsage || !strings.Contains(stderr, "same or nested") {
			t.Fatalf("%+v: code %d, stderr %q", pair, code, stderr)
		}
	}
}

// Each case changes scratch after the source was verified and before the copy.
func TestRejectsASourceThatChangesAfterVerification(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("an open file cannot be replaced on Windows")
	}
	cases := map[string]struct {
		change func(path, outside string)
		reason string
	}{
		"grows": {func(p, _ string) {
			f, _ := os.OpenFile(p, os.O_APPEND|os.O_WRONLY, 0)
			f.WriteString("more")
			f.Close()
		}, "changed during the copy"},
		"truncated": {func(p, _ string) { os.Truncate(p, 1) }, "changed during the copy"},
		"rewritten": {func(p, _ string) {
			os.WriteFile(p, []byte("XXXXXXX"), 0o600)
			os.Chtimes(p, time.Unix(1, 0), time.Unix(1, 0))
		}, "changed during the copy"},
		"replaced": {func(p, o string) {
			os.Rename(p, p+".moved")
			os.WriteFile(p, []byte("decoy!!"), 0o600)
		}, "changed during the copy"},
		"unlinked": {func(p, _ string) { os.Remove(p) }, "unlinked"},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			d := setup(t)
			outside := write(t, filepath.Dir(d.scratch), "outside.txt", "SECRET!")
			path := write(t, d.scratch, "deep/er/result.txt", "genuine")
			testHookAfterSourceVerified = func() { c.change(path, outside) }
			defer func() { testHookAfterSourceVerified = nil }()
			code, result, _ := promote(t, d, "1024", "4096", "deep/er/result.txt")
			if code != exitRejected || len(result.Rejected) != 1 || !strings.Contains(result.Rejected[0].Reason, c.reason) {
				t.Fatalf("code %d, result %+v", code, result)
			}
			if entries, _ := os.ReadDir(d.artifacts); len(entries) != 0 {
				t.Fatalf("rejected promotion left %d entries in artifacts", len(entries))
			}
		})
	}
}

// A declared name is a generic slot the parent chooses, so plain ASCII is
// enough: any non-ASCII byte or percent sign is refused, even when the file
// exists under exactly that name.
func TestRejectsNonASCIIAndPercentDeclaredNames(t *testing.T) {
	d := setup(t)
	for _, name := range []string{"café.txt", "a%41.txt", "a%.txt", "100%25.txt", "out/日/x.txt", "out/%E6%97%A5.txt", "a b.txt"} {
		if runtime.GOOS != "windows" || !strings.Contains(name, "%") {
			write(t, d.scratch, name, "x")
		}
		wantRejected(t, d, name, "plain ASCII without a percent sign")
	}
	if entries, _ := os.ReadDir(d.artifacts); len(entries) != 0 {
		t.Fatalf("something was promoted: %v", entries)
	}
	write(t, d.scratch, "evidence/check-1.txt", "x")
	if code, result, _ := promote(t, d, "1024", "4096", "evidence/check-1.txt"); code != exitPromoted || len(result.Promoted) != 1 {
		t.Fatalf("an ASCII slot must still promote: %d %+v", code, result)
	}
}
