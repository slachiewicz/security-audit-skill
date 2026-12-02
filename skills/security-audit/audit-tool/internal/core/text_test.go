package core

import (
	"bytes"
	"math"
	"strings"
	"testing"
)

func TestIsProse(t *testing.T) {
	for _, s := range []string{
		"Valid prose.", "caf\u00e9", "\u65e5\u672c\u8a9e", "\U0001F600", "e\u0301", "line one\nline two\r\n\tindented", "x\u2028y\u2029z", "$", "7", "\u00a0a",
	} {
		if !IsProse(s) {
			t.Errorf("%+q rejected", s)
		}
	}
	for _, s := range []string{
		"", " \t\r\n", "\u200b", "\u034f", "\ufe0f", "\ufeff", "\u3164", "\u0301", "\ue000",
		"a\x00b", "a\x1bb", "a\x7fb", "a\u0085b", "visible\u202e", "a\u2066b", "a\u200db", "a\u200eb", "a\u00adb", "a\u2060b", "a\U000e0001b", "a\ufe0fb",
		"\xff", "a\xc0\xafb", "\xed\xa0\x80", "abc\xe2\x82",
	} {
		if IsProse(s) {
			t.Errorf("%+q accepted", s)
		}
	}
}

func TestIsVisibleText(t *testing.T) {
	for _, v := range []any{"a", "a b", strings.Repeat("x", 10), "\U0001F600\U0001F600"} {
		if !IsVisibleText(v, 10) {
			t.Errorf("%v rejected", v)
		}
	}
	for _, v := range []any{"", " a", "a ", "\ta", "a\n", "\u3000a", "a\u00a0", strings.Repeat("x", 11), strings.Repeat("\U0001F600", 11), nil, 1.0, Undefined} {
		if IsVisibleText(v, 10) {
			t.Errorf("%v accepted", v)
		}
	}
	if !IsVisibleText(strings.Repeat("\U0001F600", 10), 10) {
		t.Error("lengths count runes")
	}
}

func TestIsASCIIRef(t *testing.T) {
	for _, s := range []string{
		"a", "src/router.ts#POST /users/:id", "a b", "caf%C3%A9", "100%25", "%E6%97%A5", "%E2%84%AA", "~x", "%7E", strings.Repeat("a", 64),
	} {
		if !IsASCIIRef(s, 64, true) {
			t.Errorf("%q rejected", s)
		}
	}
	for _, s := range []string{
		"", " a", "a ", "caf\u00e9", "\u212a", "a\x7f", "a\x00", "a\tb", "a\nb", "\u200b", "a\x80b",
		"caf%e9", "caf%E9", "100%", "100%2", "a%2", "%", "%zz", "%GG", "a%c3%a9", "a%C3%a9", "a%00b", "a%1Fb", "a%7Fb", "a%E2%80%AE", "a%EF%BB%BF", "a%C3", "a%FF", "a%ED%A0%80",
		strings.Repeat("a", 65),
	} {
		if IsASCIIRef(s, 64, true) {
			t.Errorf("%q accepted", s)
		}
	}
	if IsASCIIRef("a b", 64, false) || !IsASCIIRef("a%20b", 64, false) {
		t.Error("space is allowed only on request")
	}
	if !IsASCIIRef(strings.Repeat("a", 5000), 0, false) {
		t.Error("no limit when the limit is zero")
	}
	for _, v := range []any{nil, 1.0, Undefined, []any{}} {
		if IsASCIIRef(v, 64, true) {
			t.Errorf("%v accepted", v)
		}
	}
}

func TestIsSafeRelativePath(t *testing.T) {
	for _, s := range []string{
		"src/handler.js", "src/caf%C3%A9/handler.js", "src/a b/c.go", "src/100%25.txt", "a", "a/.hidden", "src/com0", "src/com10", "src/comx", "src/cons",
		"src/auxiliary", "src/nul1", "src/communist.go", "src/console.go", "src/clock$x", "src/COM%C2%B9.log", "src/-x",
	} {
		if !IsSafeRelativePath(s) {
			t.Errorf("%q rejected", s)
		}
	}
	for _, s := range []string{
		"", "/etc/passwd", "../src/file.c", "src/../file.c", "src//file.c", "src/./file.c", ".", "..", "src/", "/", "~home/file.c", "~",
		`src\file.c`, "src/file:name.c", "C:/file.c", "src/file\n.c", "src/file\u0085.c", "src/file\u202e.c", "src/file\u200b.js", "src/file%00.c",
		"src /file.c", "src./file.c", "src/file.c ", "src/file.c.", " src/file.c", "src/file.c\u00a0",
		"src/con.txt", "CON", "src/PRN", "src/AUX.c", "src/NUL", "src/NUL.tar.gz", "src/COM1.log", "src/com9", "src/lpt9", "src/LPT1.x",
		"src/CLOCK$.txt", "src/conin$", "src/CONOUT$.x", "src/COM\u00b9.log", "src/lpt\u00b3", "src/cloc\u212a$", "src/caf\u00e9", "src/\u0130",
		"src/caf%e9", "src/100%", "src/a%zz",
	} {
		if IsSafeRelativePath(s) {
			t.Errorf("%q accepted", s)
		}
	}
	if IsSafeRelativePath(nil) || IsSafeRelativePath(Number{F: 1}) {
		t.Error("a non-string must be rejected")
	}
}

func TestIsReservedName(t *testing.T) {
	for _, s := range []string{"con", "CON", "Prn.txt", "aux", "nul", "NUL.tar.gz", "clock$", "CONIN$", "conout$.x", "com1", "COM9.log", "lpt1", "LPT9"} {
		if !IsReservedName(s) {
			t.Errorf("%q", s)
		}
	}
	for _, s := range []string{"", "com0", "com10", "lpt0", "comx", "cons", "nul1", "auxiliary", "clock$x", "xcon", "con-x"} {
		if IsReservedName(s) {
			t.Errorf("%q", s)
		}
	}
}

func TestIsSafeAgentID(t *testing.T) {
	for _, id := range []string{"hunter-1", "verifier_2", "a0", "0a", strings.Repeat("a", 64), "console", "com0", "com10"} {
		if !IsSafeAgentID(id) {
			t.Errorf("%q rejected", id)
		}
	}
	for _, id := range []string{"Hunter-1", "hunter.1", "hunter-1.", "hunter ", "con", "prn", "aux", "nul", "com1", "lpt9", "../hunter", "", "-a", "_a", "a/b", "caf\u00e9", strings.Repeat("a", 65)} {
		if IsSafeAgentID(id) {
			t.Errorf("%q accepted", id)
		}
	}
	if IsSafeAgentID(nil) || IsSafeAgentID(1.0) || IsSafeAgentID(Undefined) {
		t.Error("a non-string must be rejected")
	}
}

func TestIsFingerprint(t *testing.T) {
	for _, s := range []string{"a", "A1", "src-handler-missing-check", "a.b_c:d/e@f+g-h", "9x"} {
		if !IsFingerprint(s) {
			t.Errorf("%q rejected", s)
		}
	}
	for _, s := range []string{"", "-a", ".a", "a b", "a\n", "a#b", "caf\u00e9", "a%20b"} {
		if IsFingerprint(s) {
			t.Errorf("%q accepted", s)
		}
	}
}

func TestEscapeDiagnostic(t *testing.T) {
	for in, want := range map[string]string{
		"plain text \u00e9\U0001F600":          "plain text \u00e9\U0001F600",
		"a\u001b\u202e\U000e0001\ud7ff":        `a\u001b\u202e\u{e0001}` + "\ud7ff",
		"\x00\x07\x7f\u0085\u2028\u2029":       `\u0000\u0007\u007f\u0085\u2028\u2029`,
		"\u200b\u034f\ufe0f\ufeff\u00ad\u3164": `\u200b\u034f\ufe0f\ufeff\u00ad\u3164`,
		"line\nbreak\ttab":                     `line\u000abreak\u0009tab`,
		"bad\xffbyte\xc0\xaf":                  `bad\xffbyte\xc0\xaf`,
		"\ue000\uffff":                         `\ue000\uffff`,
	} {
		if got := EscapeDiagnostic(in); got != want {
			t.Errorf("EscapeDiagnostic(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestQuote(t *testing.T) {
	long := strings.Repeat("x", 255) + "\U0001F600tail"
	for _, c := range []struct {
		in   any
		want string
	}{
		{"a\x7f\u2028b", `"a\u007f\u2028b"`},
		{"\U000E0001", `"\u{e0001}"`},
		{`q"\`, `"q\"\\"`},
		{long, `"` + strings.Repeat("x", 255) + "\U0001F600" + `..."`},
		{strings.Repeat("y", 256), `"` + strings.Repeat("y", 256) + `"`},
		{strings.Repeat("y", 257), `"` + strings.Repeat("y", 256) + `..."`},
		{nil, "null"}, {true, "true"}, {Number{F: 1.5}, "1.5"}, {Number{F: 1e21}, "1e+21"}, {Number{F: -0.000001}, "-0.000001"}, {Number{F: 1e-7}, "1e-7"},
		{Number{F: math.Inf(1)}, `"<number>"`},
		{[]any{}, `"<array>"`}, {NewObject(), `"<object>"`}, {Undefined, `"<undefined>"`},
	} {
		if got := Quote(c.in); got != c.want {
			t.Errorf("Quote(%v) = %s, want %s", c.in, got, c.want)
		}
	}
}

func TestQuoteASCII(t *testing.T) {
	for in, want := range map[string]string{
		"plain":         `"plain"`,
		"caf\u00e9":     `"caf\u00e9"`,
		"\U0001F600":    `"\ud83d\ude00"`,
		"a\x7f\x1b\n\"": `"a\u007f\u001b\n\""`,
		"\u202e":        `"\u202e"`,
		"bad\xff":       `"bad\ufffd"`,
	} {
		if got := QuoteASCII(in); got != want {
			t.Errorf("QuoteASCII(%q) = %s, want %s", in, got, want)
		}
	}
	if got := ASCIIOnly(`{"a":"\u00e9"}`); got != `{"a":"\u00e9"}` {
		t.Errorf("text that is already ASCII must stay: %s", got)
	}
}

func TestErrListCapsAndEscapes(t *testing.T) {
	var e ErrList
	for i := 0; i < 150; i++ {
		e.Push("bad \u202e value")
	}
	e.Pushf("%d", 1)
	if e.Len() != MaxErrors || strings.ContainsRune(e.Msgs[0], '\u202e') || !strings.Contains(e.Msgs[0], `\u202e`) {
		t.Fatalf("%d %q", e.Len(), e.Msgs[0])
	}
	var b bytes.Buffer
	PrintErrors(&b, nil)
	if b.Len() != 0 {
		t.Error("nothing to print")
	}
	PrintErrors(&b, []string{"one", "two"})
	if b.String() != "ERROR: one\nERROR: two\nFAIL: 2 validation error(s)\n" {
		t.Errorf("%q", b.String())
	}
	b.Reset()
	PrintErrors(&b, e.Msgs)
	if !strings.HasSuffix(b.String(), "FAIL: 100 validation error(s); output capped at 100\n") {
		t.Errorf("%q", b.String()[len(b.String())-80:])
	}
}

func TestClipRunes(t *testing.T) {
	for _, c := range []struct {
		in  string
		n   int
		out string
		cut bool
	}{{"abc", 3, "abc", false}, {"abc", 2, "ab", true}, {"\U0001F600\U0001F600", 1, "\U0001F600", true}, {"", 0, "", false}, {"a", 0, "", true}} {
		if out, cut := ClipRunes(c.in, c.n); out != c.out || cut != c.cut {
			t.Errorf("ClipRunes(%q, %d) = %q, %v", c.in, c.n, out, cut)
		}
	}
}
