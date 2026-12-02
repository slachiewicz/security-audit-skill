package scan

import (
	"bytes"
	"encoding/json"
	"flag"
	"os"
	"path/filepath"
	"testing"
)

// testdata/trees.golden.json holds the exact output for each tree built by
// trees_test.go.

type goldenRecord struct {
	Name   string `json:"name"`
	Exit   int    `json:"exit"`
	Stdout string `json:"stdout"`
	Stderr string `json:"stderr"`
}

func runGoScanner(target string) (int, string, string) {
	var stdout, stderr bytes.Buffer
	status := Run("scan-formal", []string{target}, nil, &stdout, &stderr)
	return status, stdout.String(), stderr.String()
}

// update rewrites the golden file from the current output: go test -update.
var update = flag.Bool("update", false, "rewrite testdata/trees.golden.json")

func TestTreesGolden(t *testing.T) {
	if *update {
		var records []goldenRecord
		for _, tr := range trees {
			status, stdout, stderr := runGoScanner(tr.build(t))
			records = append(records, goldenRecord{tr.name, status, stdout, stderr})
		}
		out, err := json.MarshalIndent(records, "", " ")
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile("testdata/trees.golden.json", append(out, '\n'), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	data, err := os.ReadFile("testdata/trees.golden.json")
	if err != nil {
		t.Fatal(err)
	}
	var records []goldenRecord
	if err := json.Unmarshal(data, &records); err != nil {
		t.Fatal(err)
	}
	byName := map[string]goldenRecord{}
	for _, r := range records {
		byName[r.Name] = r
	}
	if len(byName) != len(records) || len(records) != len(trees) {
		t.Fatalf("%d golden records (%d distinct) for %d trees", len(records), len(byName), len(trees))
	}
	for _, tr := range trees {
		want, ok := byName[tr.name]
		if !ok {
			t.Fatalf("no golden record for tree %q", tr.name)
		}
		t.Run(tr.name, func(t *testing.T) {
			status, stdout, stderr := runGoScanner(tr.build(t))
			if status != want.Exit || stdout != want.Stdout || stderr != want.Stderr {
				t.Fatalf("output differs from the golden record\nwant exit %d stderr %q\n got exit %d stderr %q\nstdout differs at byte %d (want %d bytes, got %d)",
					want.Exit, want.Stderr, status, stderr, firstDifference(want.Stdout, stdout), len(want.Stdout), len(stdout))
			}
		})
	}
}

func firstDifference(want, got string) int {
	i := 0
	for i < len(want) && i < len(got) && want[i] == got[i] {
		i++
	}
	return i
}

// TestTargetSpellingsGiveTheSameReport requires a trailing separator and a
// path with dot segments to produce exactly the output of the plain path, and
// a symlink to the target to be refused.
func TestTargetSpellingsGiveTheSameReport(t *testing.T) {
	root := tree{files: map[string]string{"A.lean": "sorry\n"}}.build(t)
	status, want, stderr := runGoScanner(root)
	if status != 0 || stderr != "" || want == "" {
		t.Fatalf("plain path: exit %d stderr %q", status, stderr)
	}
	spellings := map[string]string{
		"trailing separator": root + string(filepath.Separator),
		"dot segments":       filepath.Join(root, ".", "..", filepath.Base(root)),
	}
	for name, target := range spellings {
		status, got, stderr := runGoScanner(target)
		if status != 0 || stderr != "" || got != want {
			t.Errorf("%s: exit %d stderr %q stdout %q, want %q", name, status, stderr, got, want)
		}
	}
	link := filepath.Join(t.TempDir(), "link")
	if err := os.Symlink(root, link); err != nil {
		return
	}
	for _, target := range []string{link, link + string(filepath.Separator)} {
		status, stdout, stderr := runGoScanner(target)
		if status != 1 || stdout != "" || stderr != "ERROR: target must be a directory, not a symlink or file\n" {
			t.Errorf("symlink %q: exit %d stdout %q stderr %q", target, status, stdout, stderr)
		}
	}
}

// TestRepositoryFormalDirectory pins what the scanner reports for the
// repository's own formal models. Update the numbers with the models.
func TestRepositoryFormalDirectory(t *testing.T) {
	formal := filepath.Join("..", "..", "..", "..", "..", "formal")
	if _, err := os.Stat(formal); err != nil {
		t.Skip("no formal directory in this checkout")
	}
	status, stdout, stderr := runGoScanner(formal)
	if status != 0 || stderr != "" {
		t.Fatalf("exit %d stderr %q", status, stderr)
	}
	var got struct {
		Files     map[string]int `json:"files"`
		Counts    map[string]int `json:"counts"`
		Truncated bool           `json:"truncated"`
	}
	if err := json.Unmarshal([]byte(stdout), &got); err != nil {
		t.Fatal(err)
	}
	wantFiles := map[string]int{"lean": 3, "lake": 3, "tla": 1, "tlc_cfg": 3, "other_formal": 0}
	wantCounts := map[string]int{"lean-sorry": 2, "tla-assumption": 1, "tlc-deadlock-off": 3}
	if got.Truncated || !equalCounts(got.Files, wantFiles) || !equalCounts(got.Counts, wantCounts) {
		t.Errorf("files %v counts %v truncated %v", got.Files, got.Counts, got.Truncated)
	}
}

func equalCounts(a, b map[string]int) bool {
	if len(a) != len(b) {
		return false
	}
	for k, v := range a {
		if w, ok := b[k]; !ok || w != v {
			return false
		}
	}
	return true
}
