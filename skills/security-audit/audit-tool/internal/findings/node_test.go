package findings

import (
	"bytes"
	"encoding/json"
	"errors"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

var validatorPath = filepath.Join("..", "..", "..", "validate-findings.cjs")

func nodeOrSkip(t *testing.T) string {
	t.Helper()
	node, err := exec.LookPath("node")
	if err != nil {
		t.Skip("node is not on PATH")
	}
	if _, err := exec.LookPath(validatorPath); err != nil {
		// LookPath needs an executable bit; fall back to a plain stat.
		if _, statErr := statFile(validatorPath); statErr != nil {
			t.Skip("validate-findings.cjs is not present")
		}
	}
	return node
}

func statFile(path string) (bool, error) {
	cmd := exec.Command("test", "-f", path)
	return true, cmd.Run()
}

func runNode(t *testing.T, node string, args ...string) (int, string, string) {
	t.Helper()
	cmd := exec.Command(node, args...)
	var stdout, stderr bytes.Buffer
	cmd.Stdout, cmd.Stderr = &stdout, &stderr
	err := cmd.Run()
	status := 0
	var exit *exec.ExitError
	switch {
	case errors.As(err, &exit):
		status = exit.ExitCode()
	case err != nil:
		t.Fatal(err)
	}
	return status, stdout.String(), stderr.String()
}

// TestMatchesNodeValidator runs every fixture through the reference validator
// and through Run and requires the same exit status and the same output.
func TestMatchesNodeValidator(t *testing.T) {
	node := nodeOrSkip(t)
	slots := make(chan struct{}, 4)
	for _, f := range fixtureList {
		t.Run(f.name, func(t *testing.T) {
			if strings.HasPrefix(f.name, "basis-") || strings.HasPrefix(f.name, "source-") || f.name == "both-bases" ||
				f.name == "duplicate-key-last-wins" || f.name == "odd-confirmed-shapes" || f.name == "enum-diagnostics" {
				t.Skip("evidence_basis postdates the Node validator")
			}
			path := materialize(t, f)
			t.Parallel()
			slots <- struct{}{}
			defer func() { <-slots }()
			wantStatus, wantOut, wantErr := runNode(t, node, validatorPath, path)
			gotStatus, gotOut, gotErr := runFile(path)
			if gotStatus != wantStatus || gotOut != wantOut || gotErr != wantErr {
				t.Fatalf("differs from validate-findings.cjs\nnode exit %d stdout %q stderr %q\n  go exit %d stdout %q stderr %q",
					wantStatus, truncate(wantOut), truncate(wantErr), gotStatus, truncate(gotOut), truncate(gotErr))
			}
		})
	}
}

const classScript = `
const m = require(process.argv[1]);
const flags = (re) => re.flags.replace("g", "");
const classes = {
  visible: new RegExp(m.VISIBLE_CONTENT.source, flags(m.VISIBLE_CONTENT)),
  unsafe: new RegExp(m.UNSAFE_DIAGNOSTIC_CHARACTER.source, flags(m.UNSAFE_DIAGNOSTIC_CHARACTER)),
  pathForbidden: new RegExp(m.PATH_FORBIDDEN_CHARACTER.source, flags(m.PATH_FORBIDDEN_CHARACTER)),
};
const out = {};
for (const [name, re] of Object.entries(classes)) {
  const ranges = [];
  let start = -1;
  for (let cp = 0; cp <= 0x110000; cp++) {
    const hit = cp < 0x110000 && re.test(String.fromCodePoint(cp));
    if (hit && start < 0) start = cp;
    if (!hit && start >= 0) { ranges.push([start, cp - 1]); start = -1; }
  }
  out[name] = ranges;
}
const space = [];
let start = -1;
for (let cp = 0; cp <= 0x10000; cp++) {
  const hit = cp < 0x10000 && !(cp >= 0xd800 && cp <= 0xdfff) && /\s/.test(String.fromCodePoint(cp));
  if (hit && start < 0) start = cp;
  if (!hit && start >= 0) { space.push([start, cp - 1]); start = -1; }
}
out.space = space;
console.log(JSON.stringify(out));
`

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

// TestUnicodeClassesMatchNode compares, for every code point, the character
// classes the validator builds from regular expressions with Go's tables.
func TestUnicodeClassesMatchNode(t *testing.T) {
	node := nodeOrSkip(t)
	status, stdout, stderr := runNode(t, node, "-e", classScript, mustAbs(t, validatorPath))
	if status != 0 {
		t.Fatalf("node failed: %s", stderr)
	}
	var want map[string][][2]rune
	if err := json.Unmarshal([]byte(stdout), &want); err != nil {
		t.Fatal(err)
	}
	got := map[string][][2]rune{
		"visible":       rangesOf(0x110000, func(r rune) bool { return hasVisibleContent(codePointString(r)) }),
		"unsafe":        rangesOf(0x110000, isUnsafeDiagnostic),
		"pathForbidden": rangesOf(0x110000, isPathForbidden),
		"space":         rangesOf(0x10000, func(r rune) bool { return !isSurrogate(r) && isJSSpace(r) }),
	}
	for name, ranges := range want {
		if !equalRanges(ranges, got[name]) {
			t.Errorf("%s differs\n node %x\n   go %x", name, ranges, got[name])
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

func mustAbs(t *testing.T, path string) string {
	t.Helper()
	abs, err := filepath.Abs(path)
	if err != nil {
		t.Fatal(err)
	}
	return abs
}

const helperScript = `
const m = require(process.argv[1]);
const cases = JSON.parse(process.argv[2]);
console.log(JSON.stringify(cases.map((value) => [m.isSafeRelativeSourcePath(value), m.hasVisibleProse(value)])));
`

// TestHelpersMatchNode compares the path and prose predicates on a corpus
// that includes the cases the reference test suite pins.
func TestHelpersMatchNode(t *testing.T) {
	node := nodeOrSkip(t)
	corpus := []string{
		"src/handler.js", "src/caf\u00e9/handler.js", "src/\u65e5\u672c\u8a9e/\u0444\u0430\u0439\u043b.ts",
		"src/cloc\u212a$.txt", "src/CLOCK$.txt", "src/con.txt", "CON", "src/COM\u00b9.log", "src/lpt\u00b3",
		"/etc/passwd", "../src/file.c", "src/../file.c", "src//file.c", `src\file.c`, "src/file:name.c",
		"~home/file.c", "C:/file.c", "src/file.c ", "src/file.c.", "src/file\u202ename.c", "src/file\u200b.js",
		"src/file\u034f.js", "src/file\ufe0f.js", "src/file{{HI}}name.c", "src/file{{LO}}name.c",
		"Valid prose.", "caf\u00e9", "", " \t\r\n", "\u200b", "\u034f", "\ufe0f", "{{HI}}", "{{LO}}", "visible{{HI}}",
		"\U0001F600", "src/\U0001F600", "a\u0085", "\u00a0a", "a\u3000", "\ufeffa", "src/aux", "src/AUX.x", "src/auxiliary",
		"src/com0", "src/com1", "src/COM9.", "src/lpt1.txt", "src/lpt\u00b2", "src/NUL.tar.gz", "src/nul1", "src/prn.", "src/conin$", "src/conout$.x",
		"src/clock$", "src/clock$x", "src/CLOCK\u0024", "\u1680a", "a\u180e", "a\u180f", "a\u2065", "a\u2064", "\U000e0100", "\U0001d173x", "x\U0001bca0",
	}
	// JSON cannot carry a lone surrogate, so send code units as numbers.
	type unitList [][]uint16
	var units unitList
	for i, s := range corpus {
		s = strings.NewReplacer("{{HI}}", "\xed\xa0\x80", "{{LO}}", "\xed\xb0\x80").Replace(s)
		corpus[i] = s
		units = append(units, toUTF16(s))
	}
	encoded, err := json.Marshal(units)
	if err != nil {
		t.Fatal(err)
	}
	script := strings.Replace(helperScript, "JSON.parse(process.argv[2])", "JSON.parse(process.argv[2]).map((u) => String.fromCharCode(...u))", 1)
	status, stdout, stderr := runNode(t, node, "-e", script, mustAbs(t, validatorPath), string(encoded))
	if status != 0 {
		t.Fatalf("node failed: %s", stderr)
	}
	var want [][2]bool
	if err := json.Unmarshal([]byte(stdout), &want); err != nil {
		t.Fatal(err)
	}
	for i, s := range corpus {
		str := &value{kind: kindString, s: s}
		if got := isSafeRelativeSourcePath(str); got != want[i][0] {
			t.Errorf("isSafeRelativeSourcePath(%q): go %v, node %v", s, got, want[i][0])
		}
		if got := hasVisibleProse(s); got != want[i][1] {
			t.Errorf("hasVisibleProse(%q): go %v, node %v", s, got, want[i][1])
		}
	}
}
