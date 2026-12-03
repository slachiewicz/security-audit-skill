package scan

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"testing"
	"time"
	"unicode/utf8"
)

func rulesAt(r *result, file string) []string {
	out := []string{}
	for _, h := range r.Hits {
		if h.Path == file {
			out = append(out, itoa(h.Line)+":"+h.Rule)
		}
	}
	return out
}

func itoa(n int) string {
	b, _ := json.Marshal(n)
	return string(b)
}

func scanTree(t *testing.T, tr tree) *result {
	t.Helper()
	r, err := scanTarget(tr.build(t))
	if err != nil {
		t.Fatal(err)
	}
	return r
}

func equalStrings(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

func expectRules(t *testing.T, r *result, file string, want ...string) {
	t.Helper()
	if want == nil {
		want = []string{}
	}
	if got := rulesAt(r, file); !equalStrings(got, want) {
		t.Errorf("%s: got %v, want %v", file, got, want)
	}
}

func TestReportsLeanTrustWideningConstructsWithTheirLines(t *testing.T) {
	r := scanTree(t, leanConstructs)
	if r.Files.Lean != 1 || r.Files.Lake+r.Files.TLA+r.Files.TLCCfg+r.Files.OtherFormal != 0 {
		t.Errorf("files %+v", r.Files)
	}
	expectRules(t, r, "Proofs/Main.lean",
		"1:lean-sorry", "2:lean-axiom", "3:lean-native-eval", "4:lean-compiled-substitution",
		"5:lean-unsafe", "6:lean-kernel-bypass", "7:lean-opaque-partial", "8:lean-build-exec", "9:lean-statement-surface")
	if r.Counts["lean-sorry"] != 1 || r.Truncated {
		t.Errorf("counts %v truncated %v", r.Counts, r.Truncated)
	}
}

func TestIgnoresKeywordsInCommentsAndStringLiterals(t *testing.T) {
	r := scanTree(t, commentsAndStrings)
	expectRules(t, r, "A.lean", "5:lean-sorry")
	expectRules(t, r, "Spec.tla", "5:tla-io-exec")
}

func TestStrippingKeepsLineNumbersStable(t *testing.T) {
	text := "a /- x\ny -/ b\n\"s\ntail"
	stripped := stripCommentsAndStrings(text, "lean")
	if len(stripped) != len(text) {
		t.Fatalf("length %d, want %d", len(stripped), len(text))
	}
	parts := strings.Split(stripped, "\n")
	if len(parts) != 4 || strings.TrimSpace(parts[1]) != "b" || parts[3] != "tail" {
		t.Fatalf("lines %q", parts)
	}
}

func TestReportsTLAEscapesTLCPruningVacuousConfigurationsAndJavaOverrides(t *testing.T) {
	r := scanTree(t, tlaAndCfg)
	if r.Files.Lean != 0 || r.Files.Lake != 0 || r.Files.TLA != 1 || r.Files.TLCCfg != 2 || r.Files.OtherFormal != 0 {
		t.Errorf("files %+v", r.Files)
	}
	expectRules(t, r, "spec/Proto.tla", "3:tla-assumption", "4:tla-io-env", "5:tla-io-file", "7:tla-proof-omitted")
	expectRules(t, r, "spec/Proto.cfg", "2:tlc-state-pruning", "3:tlc-symmetry-view", "4:tlc-deadlock-off")
	expectRules(t, r, "spec/Smoke.cfg", "1:tlc-no-property")
	expectRules(t, r, "spec/TLCOverrides.class", "1:tlc-java-override")
	expectRules(t, r, "app/setup.cfg")
	expectRules(t, r, "app/Tool.class")
}

func TestReportsLakeConfigurationCodeAndNetworkDependencies(t *testing.T) {
	r := scanTree(t, lake)
	if r.Files.Lake != 3 || r.Files.Lean != 1 || r.Files.OtherFormal != 1 {
		t.Errorf("files %+v", r.Files)
	}
	got := rulesAt(r, "lakefile.lean")
	for _, want := range []string{"1:lake-config-code", "3:lake-network-dependency"} {
		if !contains(got, want) {
			t.Errorf("lakefile.lean lacks %s: %v", want, got)
		}
	}
	expectRules(t, r, "lake-manifest.json", "1:lake-network-dependency")
	expectRules(t, r, "lean-toolchain")
}

func contains(list []string, want string) bool {
	for _, item := range list {
		if item == want {
			return true
		}
	}
	return false
}

func TestSkipsSymlinksDependencyDirectoriesAndOversizedFiles(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("symlinks")
	}
	root := linksAndLimits.build(t)
	r, err := scanTarget(root)
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, h := range r.Hits {
		got = append(got, h.Path+":"+h.Rule)
	}
	want := []string{".lake:lake-build-directory", "exact.lean:lean-sorry", "real/A.lean:lean-sorry"}
	if !equalStrings(got, want) {
		t.Errorf("hits %v, want %v", got, want)
	}
	if !r.Truncated || r.Skipped.Symlinks != 3 || r.Skipped.Directories != 4 || r.Skipped.Unreadable != 1 {
		t.Errorf("skipped %+v", r.Skipped)
	}
	if _, err := scanTarget(filepath.Join(root, "linked") + string(filepath.Separator)); err == nil || !strings.Contains(err.Error(), "must be a directory") {
		t.Errorf("a symlinked target must be refused, got %v", err)
	}
}

func TestCapsRetainedHitsAndKeepsExactCounts(t *testing.T) {
	r := scanTree(t, manyHits)
	if len(r.Hits) != limitHits || r.Counts["lean-sorry"] != limitHits+5 || !r.Truncated {
		t.Errorf("hits %d counts %v truncated %v", len(r.Hits), r.Counts, r.Truncated)
	}
	if r.Counts["lean-axiom"] != 1 {
		t.Errorf("a hit past the cap must still be counted: %v", r.Counts)
	}
}

func TestClipsLongLinesAndEmitsASCIIOnlyJSONForHostileNamesAndText(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("names")
	}
	root := hostileNames.build(t)
	r, err := scanTarget(root)
	if err != nil {
		t.Fatal(err)
	}
	if len(r.Hits) != 5 {
		t.Fatalf("hits %d", len(r.Hits))
	}
	for _, h := range r.Hits {
		if utf8.RuneCountInString(h.Text) > limitTextLength+3 {
			t.Errorf("text %q is too long", h.Text)
		}
	}
	output := serialize(r)
	if !regexp.MustCompile(`^[\x20-\x7e]*$`).MatchString(output) {
		t.Fatalf("output is not printable ASCII: %q", output)
	}
	var decoded struct {
		Hits []struct {
			Path string `json:"path"`
			Line int    `json:"line"`
			Rule string `json:"rule"`
			Text string `json:"text"`
		} `json:"hits"`
		Counts map[string]int `json:"counts"`
	}
	if err := json.Unmarshal([]byte(output), &decoded); err != nil {
		t.Fatal(err)
	}
	if len(decoded.Hits) != len(r.Hits) || decoded.Counts["lean-sorry"] != 1 || decoded.Counts["lean-axiom"] != 4 {
		t.Errorf("round trip %+v", decoded)
	}
}

func TestDocumentsEveryRuleItCanReport(t *testing.T) {
	var source strings.Builder
	for _, name := range []string{"scan.go", "rules.go"} {
		data, err := os.ReadFile(name)
		if err != nil {
			t.Fatal(err)
		}
		source.Write(data)
	}
	reported := map[string]bool{}
	for _, m := range regexp.MustCompile(`"((?:lean|lake|tla|tlc)-[a-z-]+)"`).FindAllStringSubmatch(source.String(), -1) {
		reported[m[1]] = true
	}
	delete(reported, "lean-toolchain")
	var got, want []string
	for id := range reported {
		got = append(got, id)
	}
	for id := range ruleDescriptions {
		want = append(want, id)
	}
	sort.Strings(got)
	sort.Strings(want)
	if !equalStrings(got, want) {
		t.Fatalf("rule ids in the source differ from the table\n source %v\n  table %v", got, want)
	}
	if len(want) != 22 {
		t.Fatalf("%d rules, want 22", len(want))
	}
	companion, err := os.ReadFile(filepath.Join("..", "..", "..", "FORMAL-MODELS-AND-PROOFS.md"))
	if err != nil {
		t.Fatal(err)
	}
	for _, id := range want {
		if !bytes.Contains(companion, []byte("`"+id+"`")) {
			t.Errorf("companion does not explain %s", id)
		}
	}
}

func TestRunPrintsOneJSONLineAndFailsCleanlyOnABadTarget(t *testing.T) {
	root := tree{files: map[string]string{"A.lean": "theorem a : True := by sorry\n"}}.build(t)
	var stdout, stderr bytes.Buffer
	if status := Run("scan-formal", []string{root}, nil, &stdout, &stderr); status != 0 {
		t.Fatalf("status %d: %s", status, stderr.String())
	}
	if strings.Count(strings.TrimSuffix(stdout.String(), "\n"), "\n") != 0 || !strings.HasSuffix(stdout.String(), "\n") {
		t.Errorf("output is not one line: %q", stdout.String())
	}
	var decoded struct {
		Counts map[string]int `json:"counts"`
	}
	if err := json.Unmarshal(stdout.Bytes(), &decoded); err != nil || decoded.Counts["lean-sorry"] != 1 {
		t.Errorf("counts %v err %v", decoded, err)
	}

	stdout.Reset()
	stderr.Reset()
	if status := Run("scan-formal", []string{filepath.Join(root, "A.lean")}, nil, &stdout, &stderr); status != 1 ||
		!strings.HasPrefix(stderr.String(), "ERROR: target must be a directory") || stdout.Len() != 0 {
		t.Errorf("file target: %d %q %q", status, stdout.String(), stderr.String())
	}
	stderr.Reset()
	if status := Run("scan-formal", []string{filepath.Join(root, "missing\x1b[31m")}, nil, &stdout, &stderr); status != 1 ||
		stderr.String() != "ERROR: target directory is not readable\n" {
		t.Errorf("missing target: %d %q", status, stderr.String())
	}
	stderr.Reset()
	if status := Run("scan-formal", nil, nil, &stdout, &stderr); status != 1 || !strings.HasPrefix(stderr.String(), "Usage:") {
		t.Errorf("usage: %d %q", status, stderr.String())
	}
	stderr.Reset()
	if status := Run("scan-formal", []string{""}, nil, &stdout, &stderr); status != 1 || !strings.HasPrefix(stderr.String(), "Usage:") {
		t.Errorf("empty target: %d %q", status, stderr.String())
	}
}

func TestReportsFormsThatAreNotAtTheStartOfALineOrUseOtherSpellings(t *testing.T) {
	r := scanTree(t, otherSpellings)
	expectRules(t, r, "A.lean",
		"1:lean-sorry", "2:lean-compiled-substitution", "3:lean-sorry", "4:lean-native-eval",
		"5:lean-axiom", "6:lean-build-exec", "7:lean-native-eval")
	expectRules(t, r, "one-line.cfg", "1:tlc-state-pruning", "1:tlc-deadlock-off")
	expectRules(t, r, "P.tla", "5:tla-assumption")
	if got := rulesAt(r, "lakefile.lean"); !contains(got, "2:lake-network-dependency") {
		t.Errorf("lakefile.lean: %v", got)
	}
	expectRules(t, r, "lake-manifest.json", "1:lake-network-dependency")
}

func TestStaysFastOnInputsBuiltToMakePatternMatchingBacktrack(t *testing.T) {
	root := backtracking.build(t)
	started := time.Now()
	if _, err := scanTarget(root); err != nil {
		t.Fatal(err)
	}
	if elapsed := time.Since(started); elapsed > 2*time.Second {
		t.Fatalf("scan took %s", elapsed)
	}
}

func TestAssumeLookaheadIsReproducedInCode(t *testing.T) {
	cases := map[string]bool{
		"ASSUME NEW x":          false,
		"ASSUME\tNEW x":         false,
		"ASSUME \u00a0 NEW":     false,
		"ASSUME         NEW":    true, // nine spaces: the lookahead allows one to eight
		"ASSUME        NEW":     false,
		"ASSUME NEWx":           true,
		"ASSUME NEW_x":          true,
		"ASSUME NEW":            false,
		"ASSUME NEW\u00e9":      false,
		"ASSUMENEW":             false, // no word boundary after ASSUME
		"ASSUME":                true,
		"ASSUME ASSUME NEW":     true,
		"ASSUME NEW ASSUME":     true,
		"xASSUME":               false,
		"ASSUME\u180eNEW":       true,
		"ASSUME\ufeffNEW":       true,
		"ASSUME \u3000NEW":      false,
		"ASSUME\u2028NEW":       false,
		"ASSUME N":              true,
		"ASSUME NE":             true,
		"assume":                false,
		"ASSUME NEW ASSUME NEW": false,
	}
	for line, want := range cases {
		if got := assumeNotNew(line); got != want {
			t.Errorf("assumeNotNew(%q) = %v, want %v", line, got, want)
		}
	}
}

func TestFileTextIsValidUTF8WithoutABOM(t *testing.T) {
	cases := []struct{ in, want string }{
		{"abc", "abc"},
		{"\xef\xbb\xbfabc", "abc"},
		{"\xef\xbb\xbf\xef\xbb\xbfabc", "\ufeffabc"},
		{"a\xe2\x82", "a\ufffd"},
		{"a\xe2\x82b", "a\ufffdb"},
		{"\xed\xa0\x80x", "\ufffdx"},
		{"\xff\xfe", "\ufffd"},
		{"\xf0\x9f\x98\x80", "\U0001F600"},
	}
	dir := t.TempDir()
	for i, c := range cases {
		name := filepath.Join(dir, "f"+strconv.Itoa(i))
		if err := os.WriteFile(name, []byte(c.in), 0o600); err != nil {
			t.Fatal(err)
		}
		if got, ok := readBounded(name); !ok || got != c.want {
			t.Errorf("readBounded(%q) = %q, %v, want %q", c.in, got, ok, c.want)
		}
	}
}

func TestExtensionFollowsPathExtname(t *testing.T) {
	cases := map[string]string{
		"a.lean": ".lean", "A.LEAN": ".lean", ".lean": "", "..lean": ".lean", "a": "", "a.": ".", "a.b.tla": ".tla", ".v": "", "x.V": ".v",
	}
	for name, want := range cases {
		if got := extension(name); got != want {
			t.Errorf("extension(%q) = %q, want %q", name, got, want)
		}
	}
}

func TestClipCountsRunes(t *testing.T) {
	if got, want := clip(strings.Repeat("a", 159)+"\U0001F600tail"), strings.Repeat("a", 159)+"\U0001F600..."; got != want {
		t.Errorf("got %q", got)
	}
	if got := clip(strings.Repeat("a", 160)); got != strings.Repeat("a", 160) {
		t.Errorf("a line of exactly the limit is not cut: %q", got)
	}
	if got := clip("  a \t\u00a0 b  "); got != "a b" {
		t.Errorf("collapsed %q", got)
	}
	if got := serialize(&result{Hits: []hit{{Text: clip(strings.Repeat("a", 159) + "\U0001F600tail")}}}); !strings.Contains(got, `"`+strings.Repeat("a", 159)+`\ud83d\ude00..."`) {
		t.Errorf("serialized %s", got)
	}
}

func TestRulesNeedWordBoundaries(t *testing.T) {
	all := map[string][]rule{"lean": leanRules, "tla": tlaRules, "cfg": cfgRules}
	keywords := map[string]string{
		"lean-sorry": "sorry", "lean-axiom": "axiom", "lean-native-eval": "native_decide",
		"lean-compiled-substitution": "extern", "lean-unsafe": "unsafe", "lean-kernel-bypass": "modifyEnv",
		"lean-opaque-partial": "partial", "lean-build-exec": "run_cmd", "lean-statement-surface": "macro",
		"tla-io-exec": "IOExec", "tla-io-file": "Serialize", "tla-io-env": "IOEnv", "tla-proof-omitted": "OMITTED",
		"tla-assumption": "AXIOM", "tlc-state-pruning": "CONSTRAINT", "tlc-symmetry-view": "SYMMETRY",
	}
	for _, rules := range all {
		for _, r := range rules {
			keyword, ok := keywords[r.id]
			if !ok {
				continue
			}
			if !r.match(keyword) || !r.match("("+keyword+")") {
				t.Errorf("%s must match %q", r.id, keyword)
			}
			for _, miss := range []string{"x" + keyword, keyword + "x", "_" + keyword, keyword + "_", "9" + keyword} {
				if r.match(miss) {
					t.Errorf("%s must not match %q", r.id, miss)
				}
			}
		}
	}
}

func TestDepthLimitStopsTheWalk(t *testing.T) {
	for _, tr := range trees {
		if tr.name != "depth-limit" {
			continue
		}
		r := scanTree(t, tr)
		if !r.Truncated || r.Files.Lean != limitDepth {
			t.Errorf("lean files %d truncated %v, want %d and true", r.Files.Lean, r.Truncated, limitDepth)
		}
	}
}

func TestScannedFileLimit(t *testing.T) {
	for _, tr := range trees {
		if tr.name != "scanned-file-limit" {
			continue
		}
		r := scanTree(t, tr)
		if !r.Truncated || r.Files.Lean != limitScannedFiles || r.Files.OtherFormal != 1 {
			t.Errorf("files %+v truncated %v", r.Files, r.Truncated)
		}
	}
}

// The limit tests and their golden trees run with small limits; the
// production values are the defaults in scan.go.
func init() {
	limitScannedFiles = 5000
	limitDepth = 32
}

func TestTruncationIsReportedOnStderr(t *testing.T) {
	root := t.TempDir()
	lines := strings.Repeat("example : True := by sorry\n", limitHits+1)
	if err := os.WriteFile(filepath.Join(root, "Many.lean"), []byte(lines), 0o600); err != nil {
		t.Fatal(err)
	}
	var stdout, stderr bytes.Buffer
	if status := Run("scan-formal", []string{root}, strings.NewReader(""), &stdout, &stderr); status != 0 {
		t.Fatalf("exit %d", status)
	}
	if want := "WARNING: scan truncated: more than 1000 hits; counts stay exact\n"; stderr.String() != want {
		t.Fatalf("stderr %q, want %q", stderr.String(), want)
	}
	stdout.Reset()
	stderr.Reset()
	clean := t.TempDir()
	os.WriteFile(filepath.Join(clean, "A.lean"), []byte("theorem a : True := trivial\n"), 0o600)
	if Run("scan-formal", []string{clean}, strings.NewReader(""), &stdout, &stderr); stderr.Len() != 0 {
		t.Fatalf("clean scan wrote to stderr: %q", stderr.String())
	}
}

// A tree far wider than the old 50,000-entry cap is scanned in full.
func TestWalkHasNoEntryLimit(t *testing.T) {
	root := t.TempDir()
	const directories, perDirectory = 60, 1000
	for d := 0; d < directories; d++ {
		dir := filepath.Join(root, fmt.Sprintf("d%02d", d))
		if err := os.Mkdir(dir, 0o700); err != nil {
			t.Fatal(err)
		}
		for f := 0; f < perDirectory; f++ {
			if err := os.WriteFile(filepath.Join(dir, fmt.Sprintf("f%04d.txt", f)), nil, 0o600); err != nil {
				t.Fatal(err)
			}
		}
	}
	if err := os.WriteFile(filepath.Join(root, "zz-last.lean"), []byte("theorem t : True := by sorry\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	r, err := scanTarget(root)
	if err != nil {
		t.Fatal(err)
	}
	if r.Truncated || r.Files.Lean != 1 || r.Counts["lean-sorry"] != 1 {
		t.Fatalf("truncated %v, lean %d, counts %v", r.Truncated, r.Files.Lean, r.Counts)
	}
}

func TestUnreadableOrOversizedFormalEntriesMakeTheResultPartial(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("names")
	}
	invalidFile := "bad\xff.lean"
	invalidDir := "dir\xfe"
	tests := []struct {
		name           string
		build          func(t *testing.T, root string)
		wantHits       []string
		wantUnreadable int
		wantTruncated  bool
	}{
		{
			name: "oversized formal file",
			build: func(t *testing.T, root string) {
				big := strings.Repeat("-- padding\n", limitFileBytes/10) + "theorem a : True := sorry\n"
				if err := os.WriteFile(filepath.Join(root, "Big.lean"), []byte(big), 0o600); err != nil {
					t.Fatal(err)
				}
			},
			wantHits:       []string{},
			wantUnreadable: 1,
			wantTruncated:  true,
		},
		{
			name: "oversized file that is not a formal file",
			build: func(t *testing.T, root string) {
				big := strings.Repeat("x", limitFileBytes+1)
				if err := os.WriteFile(filepath.Join(root, "big.txt"), []byte(big), 0o600); err != nil {
					t.Fatal(err)
				}
			},
			wantHits: []string{},
		},
		{
			name: "symlinked formal file",
			build: func(t *testing.T, root string) {
				must(t, os.WriteFile(filepath.Join(root, "real.txt"), []byte("sorry\n"), 0o600))
				must(t, os.Symlink(filepath.Join(root, "real.txt"), filepath.Join(root, "Alias.lean")))
			},
			wantHits:      []string{},
			wantTruncated: true,
		},
		{
			name: "symlinked Lake file",
			build: func(t *testing.T, root string) {
				must(t, os.Symlink(filepath.Join(root, "nowhere"), filepath.Join(root, "lakefile.toml")))
			},
			wantHits:      []string{},
			wantTruncated: true,
		},
		{
			name: "symlink that is not a formal file",
			build: func(t *testing.T, root string) {
				must(t, os.Symlink(filepath.Join(root, "nowhere"), filepath.Join(root, "notes.txt")))
			},
			wantHits: []string{},
		},
		{
			name: "FIFO with a formal name",
			build: func(t *testing.T, root string) {
				if err := makeFIFO(filepath.Join(root, "pipe.tla")); err != nil {
					t.Skipf("no FIFO: %v", err)
				}
			},
			wantHits:       []string{},
			wantUnreadable: 1,
			wantTruncated:  true,
		},
		{
			name: "FIFO that is not a formal file",
			build: func(t *testing.T, root string) {
				if err := makeFIFO(filepath.Join(root, "pipe.txt")); err != nil {
					t.Skipf("no FIFO: %v", err)
				}
			},
			wantHits: []string{},
		},
		{
			name: "invalid UTF-8 file name is opened by its on-disk name",
			build: func(t *testing.T, root string) {
				if err := os.WriteFile(filepath.Join(root, invalidFile), []byte("theorem a : True := sorry\n"), 0o600); err != nil {
					t.Skipf("file system rejects invalid UTF-8 names: %v", err)
				}
			},
			wantHits: []string{"bad�.lean:lean-sorry"},
		},
		{
			name: "invalid UTF-8 directory name is opened by its on-disk name",
			build: func(t *testing.T, root string) {
				dir := filepath.Join(root, invalidDir)
				if err := os.Mkdir(dir, 0o700); err != nil {
					t.Skipf("file system rejects invalid UTF-8 names: %v", err)
				}
				if err := os.WriteFile(filepath.Join(dir, "A.lean"), []byte("theorem a : True := sorry\n"), 0o600); err != nil {
					t.Fatal(err)
				}
			},
			wantHits: []string{"dir�/A.lean:lean-sorry"},
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			root := t.TempDir()
			tc.build(t, root)
			r, err := scanTarget(root)
			if err != nil {
				t.Fatal(err)
			}
			got := []string{}
			for _, h := range r.Hits {
				got = append(got, h.Path+":"+h.Rule)
			}
			if !equalStrings(got, tc.wantHits) {
				t.Errorf("hits %v, want %v", got, tc.wantHits)
			}
			if r.Skipped.Unreadable != tc.wantUnreadable || r.Truncated != tc.wantTruncated {
				t.Errorf("unreadable %d truncated %v, want %d %v", r.Skipped.Unreadable, r.Truncated, tc.wantUnreadable, tc.wantTruncated)
			}
			var stdout, stderr bytes.Buffer
			Run("scan-formal", []string{root}, strings.NewReader(""), &stdout, &stderr)
			if warned := strings.Contains(stderr.String(), "WARNING: scan truncated"); warned != tc.wantTruncated {
				t.Errorf("stderr %q, want warning %v", stderr.String(), tc.wantTruncated)
			}
		})
	}
}

func TestClipsLongReportedPaths(t *testing.T) {
	tests := []struct {
		name      string
		runes     int
		wantClips bool
	}{
		{"short path", 10, false},
		{"path at the limit", limitPathLength, false},
		{"path over the limit", limitPathLength + 200, true},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			s := &scanner{result: result{Hits: []hit{}, Counts: map[string]int{}}}
			path := strings.Repeat("é", tc.runes)
			s.addHit(path, 1, "lean-sorry", "sorry")
			got := s.result.Hits[0].Path
			if tc.wantClips {
				if want := strings.Repeat("é", limitPathLength) + "..."; got != want {
					t.Errorf("path %d runes, want clipped to %d plus ellipsis", utf8.RuneCountInString(got), limitPathLength)
				}
			} else if got != path {
				t.Errorf("path changed: %d runes", utf8.RuneCountInString(got))
			}
			if again := clipPath(path); again != got {
				t.Error("clipping is not deterministic")
			}
		})
	}
}
