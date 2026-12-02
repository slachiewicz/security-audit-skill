package findings

import (
	"encoding/json"
	"os"
	"strings"
	"testing"
)

// The expected values in this file and in testdata were recorded from the
// reference implementation the Go validator was ported from. The commit that
// removed that implementation is where to find it. They pin the observable
// behavior without needing it.

type goldenRecord struct {
	Name   string `json:"name"`
	Exit   int    `json:"exit"`
	Stdout string `json:"stdout"`
	Stderr string `json:"stderr"`
}

// TestFixturesGolden requires the exact exit status and output for every
// fixture. The records equal the reference validator's output, except for the
// fixtures about evidence_basis and source_proof, which postdate it, three
// fixtures without evidence_basis, which no longer also report a missing
// execution result, and the fixtures whose confirmed records pair a basis with
// the wrong proof field, which the schema's two confirmed branches now also
// reject.
func TestFixturesGolden(t *testing.T) {
	data, err := os.ReadFile("testdata/fixtures.golden.json")
	if err != nil {
		t.Fatal(err)
	}
	var records []goldenRecord
	if err := json.Unmarshal(data, &records); err != nil {
		t.Fatal(err)
	}
	// Some fixtures are built from map iteration, so look records up by name.
	byName := map[string]goldenRecord{}
	for _, r := range records {
		if _, dup := byName[r.Name]; dup {
			t.Fatalf("duplicate golden record %q", r.Name)
		}
		byName[r.Name] = r
	}
	if len(byName) != len(fixtureList) {
		t.Fatalf("%d golden records for %d fixtures", len(byName), len(fixtureList))
	}
	for _, f := range fixtureList {
		want, ok := byName[f.name]
		if !ok {
			t.Fatalf("no golden record for fixture %q", f.name)
		}
		t.Run(f.name, func(t *testing.T) {
			status, stdout, stderr := runFile(materialize(t, f))
			if status != want.Exit || stdout != want.Stdout || stderr != want.Stderr {
				t.Fatalf("output differs from the golden record\nwant exit %d stdout %q stderr %q\n got exit %d stdout %q stderr %q",
					want.Exit, truncate(want.Stdout), truncate(want.Stderr), status, truncate(stdout), truncate(stderr))
			}
		})
	}
}

func rangesOf(limit rune, in func(rune) bool) [][2]rune {
	var ranges [][2]rune
	start := rune(-1)
	for r := rune(0); r <= limit; r++ {
		hit := r < limit && in(r)
		if hit && start < 0 {
			start = r
		}
		if !hit && start >= 0 {
			ranges = append(ranges, [2]rune{start, r - 1})
			start = -1
		}
	}
	return ranges
}

func codePointString(r rune) string {
	var b strings.Builder
	appendCodePoint(&b, r)
	return b.String()
}

// TestUnicodeClassesGolden compares, for every code point, the character
// classes the validator builds from Go's tables with the ranges recorded from
// the reference implementation's regular expressions.
func TestUnicodeClassesGolden(t *testing.T) {
	data, err := os.ReadFile("testdata/unicode-classes.golden.json")
	if err != nil {
		t.Fatal(err)
	}
	var want map[string][][2]rune
	if err := json.Unmarshal(data, &want); err != nil {
		t.Fatal(err)
	}
	got := map[string][][2]rune{
		"visible":       rangesOf(0x110000, func(r rune) bool { return hasVisibleContent(codePointString(r)) }),
		"unsafe":        rangesOf(0x110000, isUnsafeDiagnostic),
		"pathForbidden": rangesOf(0x110000, isPathForbidden),
		"space":         rangesOf(0x10000, func(r rune) bool { return !isSurrogate(r) && isJSSpace(r) }),
	}
	if len(want) != len(got) {
		t.Fatalf("golden file has %d classes, want %d", len(want), len(got))
	}
	for name, ranges := range want {
		if !equalRanges(ranges, got[name]) {
			t.Errorf("%s differs\n want %x\n  got %x", name, ranges, got[name])
		}
	}
}

func equalRanges(a, b [][2]rune) bool {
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

// helperCases pins the path and prose predicates on a corpus that includes the
// cases the reference test suite pins. {{HI}} and {{LO}} stand for lone
// surrogates, which a Go string literal cannot carry.
var helperCases = []struct {
	input         string
	safePath, vis bool
}{
	{"src/handler.js", true, true},
	{"src/caf\u00e9/handler.js", true, true},
	{"src/\u65e5\u672c\u8a9e/\u0444\u0430\u0439\u043b.ts", true, true},
	{"src/cloc\u212a$.txt", false, true},
	{"src/CLOCK$.txt", false, true},
	{"src/con.txt", false, true},
	{"CON", false, true},
	{"src/COM\u00b9.log", false, true},
	{"src/lpt\u00b3", false, true},
	{"/etc/passwd", false, true},
	{"../src/file.c", false, true},
	{"src/../file.c", false, true},
	{"src//file.c", false, true},
	{"src\\file.c", false, true},
	{"src/file:name.c", false, true},
	{"~home/file.c", false, true},
	{"C:/file.c", false, true},
	{"src/file.c ", false, true},
	{"src/file.c.", false, true},
	{"src/file\u202ename.c", false, true},
	{"src/file\u200b.js", false, true},
	{"src/file\u034f.js", false, true},
	{"src/file\ufe0f.js", false, true},
	{"src/file{{HI}}name.c", false, false},
	{"src/file{{LO}}name.c", false, false},
	{"Valid prose.", false, true},
	{"caf\u00e9", true, true},
	{"", false, false},
	{" \t\r\n", false, false},
	{"\u200b", false, false},
	{"\u034f", false, false},
	{"\ufe0f", false, false},
	{"{{HI}}", false, false},
	{"{{LO}}", false, false},
	{"visible{{HI}}", false, false},
	{"\U0001f600", true, true},
	{"src/\U0001f600", true, true},
	{"a\u0085", false, true},
	{"\u00a0a", false, true},
	{"a\u3000", false, true},
	{"\ufeffa", false, true},
	{"src/aux", false, true},
	{"src/AUX.x", false, true},
	{"src/auxiliary", true, true},
	{"src/com0", true, true},
	{"src/com1", false, true},
	{"src/COM9.", false, true},
	{"src/lpt1.txt", false, true},
	{"src/lpt\u00b2", false, true},
	{"src/NUL.tar.gz", false, true},
	{"src/nul1", true, true},
	{"src/prn.", false, true},
	{"src/conin$", false, true},
	{"src/conout$.x", false, true},
	{"src/clock$", false, true},
	{"src/clock$x", true, true},
	{"src/CLOCK$", false, true},
	{"\u1680a", false, true},
	{"a\u180e", false, true},
	{"a\u180f", false, true},
	{"a\u2065", false, true},
	{"a\u2064", false, true},
	{"\U000e0100", false, false},
	{"\U0001d173x", false, true},
	{"x\U0001bca0", false, true},
}

func TestHelpersGolden(t *testing.T) {
	for _, c := range helperCases {
		s := strings.NewReplacer("{{HI}}", "\xed\xa0\x80", "{{LO}}", "\xed\xb0\x80").Replace(c.input)
		if got := isSafeRelativeSourcePath(&value{kind: kindString, s: s}); got != c.safePath {
			t.Errorf("isSafeRelativeSourcePath(%+q) = %v, want %v", c.input, got, c.safePath)
		}
		if got := hasVisibleProse(s); got != c.vis {
			t.Errorf("hasVisibleProse(%+q) = %v, want %v", c.input, got, c.vis)
		}
	}
}
