package core

import (
	"bytes"
	"errors"
	"flag"
	"math"
	"strings"
	"testing"
)

func TestIsProse(t *testing.T) {
	for _, s := range []string{
		"Valid prose.", "caf\u00e9", "\u65e5\u672c\u8a9e", "\U0001F600", "e\u0301", "line one\nline two\r\n\tindented", "$", "7", "\u00a0a",
		// Joiners between letters or marks, as Persian and Devanagari need.
		"\u0645\u06cc\u200c\u062e\u0648\u0627\u0647\u0645", "\u0915\u094d\u200d\u0937", "\u0915\u094d\u200c\u0937", "a\u200cb", "a\u0301\u200db",
	} {
		if !IsProse(s) {
			t.Errorf("%+q rejected", s)
		}
	}
	for _, s := range []string{
		"", " \t\r\n", "\u200b", "\u034f", "\ufe0f", "\ufeff", "\u3164", "\u0301", "\ue000",
		"a\x00b", "a\x1bb", "a\x7fb", "a\u0085b", "visible\u202e", "a\u2066b", "a\u200eb", "a\u00adb", "a\u2060b", "a\U000e0001b", "a\ufe0fb",
		"\xff", "a\xc0\xafb", "\xed\xa0\x80", "abc\xe2\x82",
		// Line and paragraph separators, private use, noncharacters, unassigned.
		"x\u2028y", "x\u2029y", "x\ue000y", "x\U000f0000y", "x\ufffey", "x\uffffy", "x\U0001fffey", "x\ufdd0y", "x\u0378y", "x\U000e0080y",
		// A joiner anywhere but between two letters or marks.
		"\u200dab", "\u200cab", "ab\u200d", "ab\u200c", "a\u200d", "a\u200c\u200cb", "a\u200c\u200db", "a \u200db", "a\u200d b", "1\u200c2", "a\u200d$", "$\u200db",
		"\U0001F468\u200d\U0001F469\u200d\U0001F467", "\u2764\ufe0f", "\U0001F44D\U0001F3FD\u200d\u2642\ufe0f", "a\u200d\U0001F600",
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
		"a", "src/router.ts#POST /users/:id", "a b", "caf%C3%A9", "100%25", "100%2525", "%E6%97%A5", "%E2%84%AA", "~x", "%25", "%25%25", strings.Repeat("a", 64),
	} {
		if !IsASCIIRef(s, 64) {
			t.Errorf("%q rejected", s)
		}
	}
	for _, s := range []string{
		"", " a", "a ", "caf\u00e9", "\u212a", "a\x7f", "a\x00", "a\tb", "a\nb", "\u200b", "a\x80b",
		"caf%e9", "caf%E9", "100%", "100%2", "a%2", "%", "%zz", "%GG", "a%c3%a9", "a%C3%a9", "a%00b", "a%1Fb", "a%7Fb", "a%E2%80%AE", "a%EF%BB%BF", "a%C3", "a%FF", "a%ED%A0%80",
		// Separators, private use, noncharacters, and unassigned code points never decode into an identifier.
		"a%E2%80%A8", "a%E2%80%A9", "a%EE%80%80", "a%EF%BF%BE", "a%EF%BF%BF", "a%F3%A0%80%81", "a%EF%B7%90",
		// An ASCII character has one spelling: itself.
		"%2E", "%2e", "a%2Fb", "%41", "x%20", "%20x", "a%20b", "%7E", "%7e", "a%5Cb", "a%3Ab", "%00", "%7F", "%1B", "%24", "a%25%2E",
		strings.Repeat("a", 65),
	} {
		if IsASCIIRef(s, 64) {
			t.Errorf("%q accepted", s)
		}
	}
	if !IsASCIIRef(strings.Repeat("a", 5000), 0) {
		t.Error("no limit when the limit is zero")
	}
	for _, v := range []any{nil, 1.0, Undefined, []any{}} {
		if IsASCIIRef(v, 64) {
			t.Errorf("%v accepted", v)
		}
	}
}

func TestIsEncodedID(t *testing.T) {
	for _, s := range []string{"a", "src%2Frouter.ts%23POST%20%2Fusers", "caf%C3%A9", "100%2525", "a::b", "%7E"} {
		if !IsEncodedID(s, 64) {
			t.Errorf("%q rejected", s)
		}
	}
	for _, s := range []string{"", "a b", " a", "a ", "caf\u00e9", "100%", "a%2", "a%2f", "a%00", "a%E2%80%AE", "a%C3", "a\tb", strings.Repeat("a", 65)} {
		if IsEncodedID(s, 64) {
			t.Errorf("%q accepted", s)
		}
	}
	if IsEncodedID(nil, 64) || IsEncodedID(1.0, 64) {
		t.Error("a non-string must be rejected")
	}
}

func TestDecodeRef(t *testing.T) {
	for in, want := range map[string]string{"a": "a", "caf%C3%A9": "caf\u00e9", "100%25": "100%", "%E6%97%A5/x": "\u65e5/x", "%25C3": "%C3"} {
		if got := DecodeRef(in); got != want {
			t.Errorf("DecodeRef(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestIsSafeRelativePath(t *testing.T) {
	for _, s := range []string{
		"src/handler.js", "src/caf%C3%A9/handler.js", "src/a b/c.go", "src/100%25.txt", "a", "a/.hidden", "src/com0", "src/com10", "src/comx", "src/cons",
		"src/auxiliary", "src/nul1", "src/communist.go", "src/console.go", "src/clock$x", "src/-x", "src/~x", "src/a~", "src/a%25",
		strings.Repeat("a/", 2047) + "a",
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
		// The device names with a superscript digit, as the escapes of their UTF-8 bytes.
		"src/com%C2%B9", "src/COM%C2%B9.log", "src/com%C2%B2", "src/com%C2%B3", "src/lpt%C2%B9", "src/LPT%C2%B2.x", "src/lpt%C2%B3",
		// A kelvin sign lowers to k, so it spells a reserved name.
		"src/cloc%E2%84%AA$",
		// An escape of an ASCII byte never spells a segment.
		"src/%2E%2E/%2E%2E/etc/passwd", "%2E%2E/x", "src%2F..%2Fx", "%2Fetc/passwd", "%7E/.ssh/id", "C%3A/x", "a%5Cb", "src/con%2Etxt", "src/%63on",
		"src/x%2E", "src/x%20", "src/%41.c", "src/%2E", "src/a%2Fb",
		strings.Repeat("a/", 2048) + "a",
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
	for _, s := range []string{
		"con", "CON", "Prn.txt", "aux", "nul", "NUL.tar.gz", "clock$", "CONIN$", "conout$.x", "com1", "COM9.log", "lpt1", "LPT9",
		"com\u00b9", "COM\u00b2.txt", "lpt\u00b3", "LPT\u00b9",
	} {
		if !IsReservedName(s) {
			t.Errorf("%q", s)
		}
	}
	for _, s := range []string{"", "com0", "com10", "lpt0", "comx", "cons", "nul1", "auxiliary", "clock$x", "xcon", "con-x", "com\u00b9\u00b9", "com\u00b9x"} {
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
		"a\u001b\u202e\U000e0001\ud7ff":        `a\u001b\u202e\u{e0001}\ud7ff`,
		"\x00\x07\x7f\u0085\u2028\u2029":       `\u0000\u0007\u007f\u0085\u2028\u2029`,
		"\u200b\u034f\ufe0f\ufeff\u00ad\u3164": `\u200b\u034f\ufe0f\ufeff\u00ad\u3164`,
		"line\nbreak\ttab":                     `line\u000abreak\u0009tab`,
		"bad\xffbyte\xc0\xaf":                  `bad\xffbyte\xc0\xaf`,
		"\ue000\uffff":                         `\ue000\uffff`,
		"\u0378x\U000e0080":                    `\u0378x\u{e0080}`,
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

func TestParseFlagsEscapesTheError(t *testing.T) {
	fs := flag.NewFlagSet("tool", flag.ContinueOnError)
	fs.String("known", "", "a known flag")
	var out bytes.Buffer
	err := ParseFlags(fs, []string{"-bad\x1b[2J\x07\u202e\u0085name", "x"}, &out, "Usage: tool [-known v]\n")
	if err == nil {
		t.Fatal("an undefined flag must fail")
	}
	for _, c := range out.Bytes() {
		if c != '\n' && (c < 0x20 || c > 0x7e) {
			t.Fatalf("byte %#x in %q", c, out.String())
		}
	}
	for _, want := range []string{`tool: flag provided but not defined: -bad\u001b[2J\u0007\u202e\u0085name`, "Usage: tool [-known v]", "  -known string"} {
		if !strings.Contains(out.String(), want) {
			t.Errorf("%q lacks %q", out.String(), want)
		}
	}
	out.Reset()
	if err := ParseFlags(fs, []string{"-known", "v"}, &out, "usage"); err != nil || out.Len() != 0 {
		t.Errorf("a valid command line prints nothing: %v %q", err, out.String())
	}
	if err := ParseFlags(fs, []string{"-h"}, &out, "usage\n"); !errors.Is(err, flag.ErrHelp) || !strings.HasPrefix(out.String(), "usage\n") {
		t.Errorf("%v %q", err, out.String())
	}
}
