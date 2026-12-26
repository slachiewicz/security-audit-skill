package scan

import (
	"bytes"
	"encoding/json"
	"maps"
	"os"
	"path/filepath"
	"testing"

	"audit-tool/internal/goldentest"
)

func runGoScanner(target string) (int, string, string) {
	var stdout, stderr bytes.Buffer
	status := Run("scan-formal", []string{target}, nil, &stdout, &stderr)
	return status, stdout.String(), stderr.String()
}

// TestTreesGolden requires the exact exit status and output for each tree
// built by trees_test.go.
func TestTreesGolden(t *testing.T) {
	var cases []goldentest.Case
	for _, tr := range trees {
		cases = append(cases, goldentest.Case{Name: tr.name, Run: func(t *testing.T) (int, string, string) {
			return runGoScanner(tr.build(t))
		}})
	}
	goldentest.Compare(t, "testdata/trees.golden.json", cases)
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
	if got.Truncated || !maps.Equal(got.Files, wantFiles) || !maps.Equal(got.Counts, wantCounts) {
		t.Errorf("files %v counts %v truncated %v", got.Files, got.Counts, got.Truncated)
	}
}
