package scan

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"sort"
	"strings"
	"testing"
	"time"
	"unicode/utf16"
)

func rulesAt(r *result, file string) []string {
	out := []string{}
	for _, h := range r.hits {
		if h.path == file {
			out = append(out, itoa(h.line)+":"+h.rule)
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
	if r.files.lean != 1 || r.files.lake+r.files.tla+r.files.tlcCfg+r.files.otherFormal != 0 {
		t.Errorf("files %+v", r.files)
	}
	expectRules(t, r, "Proofs/Main.lean",
		"1:lean-sorry", "2:lean-axiom", "3:lean-native-eval", "4:lean-compiled-substitution",
		"5:lean-unsafe", "6:lean-kernel-bypass", "7:lean-opaque-partial", "8:lean-build-exec", "9:lean-statement-surface")
	if r.counts["lean-sorry"] != 1 || r.truncated {
		t.Errorf("counts %v truncated %v", r.counts, r.truncated)
	}
}

func TestIgnoresKeywordsInCommentsAndStringLiterals(t *testing.T) {
	r := scanTree(t, commentsAndStrings)
	expectRules(t, r, "A.lean", "5:lean-sorry")
	expectRules(t, r, "Spec.tla", "5:tla-io-exec")
}

func TestStrippingKeepsLineNumbersStable(t *testing.T) {
	text := units("a /- x\ny -/ b\n\"s\ntail")
	stripped := stripCommentsAndStrings(text, "lean")
	if len(stripped) != len(text) {
		t.Fatalf("length %d, want %d", len(stripped), len(text))
	}
	parts := strings.Split(wtf8(stripped), "\n")
	if len(parts) != 4 || strings.TrimSpace(parts[1]) != "b" || parts[3] != "tail" {
		t.Fatalf("lines %q", parts)
	}
}

func TestReportsTLAEscapesTLCPruningVacuousConfigurationsAndJavaOverrides(t *testing.T) {
	r := scanTree(t, tlaAndCfg)
	if r.files.lean != 0 || r.files.lake != 0 || r.files.tla != 1 || r.files.tlcCfg != 2 || r.files.otherFormal != 0 {
		t.Errorf("files %+v", r.files)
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
	if r.files.lake != 3 || r.files.lean != 1 || r.files.otherFormal != 1 {
		t.Errorf("files %+v", r.files)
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
	for _, h := range r.hits {
		got = append(got, h.path+":"+h.rule)
	}
	want := []string{".lake:lake-build-directory", "exact.lean:lean-sorry", "real/A.lean:lean-sorry"}
	if !equalStrings(got, want) {
		t.Errorf("hits %v, want %v", got, want)
	}
	if r.skipped.symlinks != 3 || r.skipped.directories != 4 || r.skipped.unreadable != 1 {
		t.Errorf("skipped %+v", r.skipped)
	}
	if _, err := scanTarget(filepath.Join(root, "linked") + string(filepath.Separator)); err == nil || !strings.Contains(err.Error(), "must be a directory") {
		t.Errorf("a symlinked target must be refused, got %v", err)
	}
}

func TestCapsRetainedHitsAndKeepsExactCounts(t *testing.T) {
	r := scanTree(t, manyHits)
	if len(r.hits) != limitHits || r.counts["lean-sorry"] != limitHits+5 || !r.truncated {
		t.Errorf("hits %d counts %v truncated %v", len(r.hits), r.counts, r.truncated)
	}
	if r.counts["lean-axiom"] != 1 {
		t.Errorf("a hit past the cap must still be counted: %v", r.counts)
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
	if len(r.hits) != 5 {
		t.Fatalf("hits %d", len(r.hits))
	}
	for _, h := range r.hits {
		if len(utf16.Encode([]rune(h.text))) > limitTextLength+3 {
			t.Errorf("text %q is too long", h.text)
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
	if len(decoded.Hits) != len(r.hits) || decoded.Counts["lean-sorry"] != 1 || decoded.Counts["lean-axiom"] != 4 {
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
		"ASSUME\ufeffNEW":       false,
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

func TestDecodeLossyFollowsTheWHATWGDecoder(t *testing.T) {
	cases := []struct {
		in   string
		want string
	}{
		{"abc", "abc"},
		{"\xef\xbb\xbfabc", "abc"},
		{"\xef\xbb\xbf\xef\xbb\xbfabc", "\ufeffabc"},
		{"a\xe2\x82", "a\ufffd"},
		{"a\xe2\x82b", "a\ufffdb"},
		{"\xf0\x90\x28", "\ufffd("},
		{"\xed\xa0\x80", "\ufffd\ufffd\ufffd"},
		{"\xc0\xaf", "\ufffd\ufffd"},
		{"\xf4\x90\x80\x80", "\ufffd\ufffd\ufffd\ufffd"},
		{"\xe0\x80\x80", "\ufffd\ufffd\ufffd"},
		{"\xe2\x82\xe2\x82\xac", "\ufffd\u20ac"},
		{"\xf0\x9f\x98\x80", "\U0001F600"},
		{"\xf0\x9f\x98", "\ufffd"},
		{"\xff", "\ufffd"},
	}
	for _, c := range cases {
		if got := string(utf16.Decode(decodeLossy([]byte(c.in), true))); got != c.want {
			t.Errorf("decode %q = %q, want %q", c.in, got, c.want)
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

func TestClipCutsInsideASurrogatePairLikeJavaScript(t *testing.T) {
	line := units(strings.Repeat("a", 159) + "\U0001F600tail")
	got := clip(line)
	if want := strings.Repeat("a", 159) + "\xed\xa0\xbd" + "..."; got != want {
		t.Errorf("got %q", got)
	}
	var b strings.Builder
	writeString(&b, got)
	if want := `"` + strings.Repeat("a", 159) + `\ud83d..."`; b.String() != want {
		t.Errorf("serialized %s", b.String())
	}
	if got := clip(units("  a \t\u00a0 b  ")); got != "a b" {
		t.Errorf("collapsed %q", got)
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
		if !r.truncated || r.files.lean != limitDepth {
			t.Errorf("lean files %d truncated %v, want %d and true", r.files.lean, r.truncated, limitDepth)
		}
	}
}

func TestScannedFileLimit(t *testing.T) {
	for _, tr := range trees {
		if tr.name != "scanned-file-limit" {
			continue
		}
		r := scanTree(t, tr)
		if !r.truncated || r.files.lean != limitScannedFiles || r.files.otherFormal != 1 {
			t.Errorf("files %+v truncated %v", r.files, r.truncated)
		}
	}
}
