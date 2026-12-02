package core

import (
	"encoding/json/jsontext"
	"fmt"
	"io"
	"math"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"
)

// MaxErrors caps the validation messages a validator reports.
const MaxErrors = 100

// proseBlocked are the characters prose may not hold: controls, format and
// bidirectional controls, and the characters that render as nothing (default
// ignorable, variation selectors).
var proseBlocked = []*unicode.RangeTable{
	unicode.Cc, unicode.Cf, unicode.Other_Default_Ignorable_Code_Point,
	unicode.Variation_Selector, unicode.Bidi_Control,
}

// unsafeRunes add what no diagnostic or identifier may carry raw: line and
// paragraph separators, private use, surrogates, and noncharacters.
var unsafeRunes = append([]*unicode.RangeTable{
	unicode.Co, unicode.Cs, unicode.Zl, unicode.Zp, unicode.Noncharacter_Code_Point,
}, proseBlocked...)

func isUnsafe(r rune) bool { return unicode.IsOneOf(unsafeRunes, r) }

// isProseUnsafe is a blocked character other than tab, line feed, and carriage
// return, which multi-line prose may hold.
func isProseUnsafe(r rune) bool {
	return r != '\t' && r != '\n' && r != '\r' && unicode.IsOneOf(proseBlocked, r)
}

var visibleRunes = []*unicode.RangeTable{unicode.L, unicode.N, unicode.P, unicode.S}

// IsProse reports whether s is valid UTF-8 prose: no control, format,
// bidirectional, or otherwise invisible character (tab, line feed, and carriage
// return excepted) and at least one letter, number, punctuation, or symbol.
func IsProse(s string) bool {
	if !utf8.ValidString(s) {
		return false
	}
	visible := false
	for _, r := range s {
		if isProseUnsafe(r) {
			return false
		}
		visible = visible || unicode.IsOneOf(visibleRunes, r)
	}
	return visible
}

// IsVisibleText is a ledger text field: prose of at most maxRunes runes that
// neither starts nor ends with white space.
func IsVisibleText(v any, maxRunes int) bool {
	s, ok := v.(string)
	if !ok || !IsProse(s) || utf8.RuneCountInString(s) > maxRunes {
		return false
	}
	first, _ := utf8.DecodeRuneInString(s)
	last, _ := utf8.DecodeLastRuneInString(s)
	return !unicode.IsSpace(first) && !unicode.IsSpace(last)
}

// IsASCIIRef is the rule for every identifier, reference, and path: printable
// ASCII (a space only when allowSpace), at most maxLen bytes when maxLen is
// positive, no leading or trailing space, and every percent sign the start of
// %XX with two uppercase hex digits. A character outside ASCII is written as
// the %XX escapes of its UTF-8 bytes and a literal percent sign as %25; the
// escaped bytes must spell valid text with no control or invisible character.
func IsASCIIRef(v any, maxLen int, allowSpace bool) bool {
	s, ok := v.(string)
	if !ok || s == "" || (maxLen > 0 && len(s) > maxLen) || s[0] == ' ' || s[len(s)-1] == ' ' {
		return false
	}
	var decoded []byte
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case c == '%':
			if i+2 >= len(s) || !isUpperHex(s[i+1]) || !isUpperHex(s[i+2]) {
				return false
			}
			b, _ := strconv.ParseUint(s[i+1:i+3], 16, 8)
			decoded = append(decoded, byte(b))
			i += 2
		case c == ' ' && allowSpace, c > ' ' && c < 0x7F:
			decoded = append(decoded, c)
		default:
			return false
		}
	}
	if !utf8.Valid(decoded) {
		return false
	}
	for _, r := range string(decoded) {
		if isUnsafe(r) {
			return false
		}
	}
	return true
}

func isUpperHex(c byte) bool { return c >= '0' && c <= '9' || c >= 'A' && c <= 'F' }

var reservedNames = func() []string {
	names := []string{"con", "prn", "aux", "nul", "clock$", "conin$", "conout$"}
	for _, p := range []string{"com", "lpt"} {
		for d := '1'; d <= '9'; d++ {
			names = append(names, p+string(d))
		}
	}
	return names
}()

// IsReservedName reports whether a path segment is a Windows device name,
// alone or followed by an extension, in any ASCII case.
func IsReservedName(segment string) bool {
	lower := strings.ToLower(segment)
	for _, name := range reservedNames {
		if lower == name || strings.HasPrefix(lower, name+".") {
			return true
		}
	}
	return false
}

// IsSafeRelativePath reports whether v is a repository- or output-relative
// path that names one portable location: ASCII per IsASCIIRef, no backslash or
// colon, not absolute or home-relative, no empty, dot, or dot-dot segment, no
// segment that ends in a space or dot, and no Windows device name.
func IsSafeRelativePath(v any) bool {
	if !IsASCIIRef(v, 0, true) {
		return false
	}
	s := v.(string)
	if strings.ContainsAny(s, `\:`) || s[0] == '/' || s[0] == '~' {
		return false
	}
	for seg := range strings.SplitSeq(s, "/") {
		if seg == "" || seg == "." || seg == ".." || seg[len(seg)-1] == ' ' || seg[len(seg)-1] == '.' || IsReservedName(seg) {
			return false
		}
	}
	return true
}

// IsSafeAgentID reports whether v is a lowercase agent ID: 1 to 64 characters
// of a-z, 0-9, underscore, and hyphen, not starting with either of the last
// two, and no Windows device name.
func IsSafeAgentID(v any) bool {
	s, ok := v.(string)
	if !ok || s == "" || len(s) > 64 || IsReservedName(s) {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !(c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || i > 0 && (c == '_' || c == '-')) {
			return false
		}
	}
	return true
}

// IsFingerprint matches [A-Za-z0-9][A-Za-z0-9._:/@+-]*.
func IsFingerprint(s string) bool {
	for i := 0; i < len(s); i++ {
		c := s[i]
		alnum := c >= 'A' && c <= 'Z' || c >= 'a' && c <= 'z' || c >= '0' && c <= '9'
		if !alnum && (i == 0 || !strings.ContainsRune("._:/@+-", rune(c))) {
			return false
		}
	}
	return s != ""
}

// ClipRunes cuts s to at most n runes.
func ClipRunes(s string, n int) (string, bool) {
	for i := range s {
		if n == 0 {
			return s[:i], true
		}
		n--
	}
	return s, false
}

const maxDiagnosticRunes = 256

// EscapeDiagnostic replaces every unsafe character of s with a \uXXXX (or
// \u{X}) escape and every invalid byte with \xXX, so a diagnostic holds no raw
// terminal control.
func EscapeDiagnostic(s string) string {
	var b strings.Builder
	for i, r := range s {
		switch {
		case r == utf8.RuneError && invalidAt(s, i):
			fmt.Fprintf(&b, `\x%02x`, s[i])
		case !isUnsafe(r):
			b.WriteRune(r)
		case r <= 0xFFFF:
			fmt.Fprintf(&b, `\u%04x`, r)
		default:
			fmt.Fprintf(&b, `\u{%x}`, r)
		}
	}
	return b.String()
}

// Quote renders a parsed value for a diagnostic: strings as JSON clipped to
// 256 runes, containers and undefined by type name.
func Quote(v any) string {
	var out string
	switch t := v.(type) {
	case string:
		clipped, cut := ClipRunes(strings.ToValidUTF8(t, "�"), maxDiagnosticRunes)
		q, _ := jsontext.AppendQuote(nil, clipped)
		out = string(q)
		if cut {
			out = out[:len(out)-1] + `..."`
		}
	case nil:
		out = "null"
	case bool:
		out = strconv.FormatBool(t)
	case Number:
		out = `"<number>"`
		if !math.IsInf(t.F, 0) {
			out = string(jsontext.AppendFloat(nil, t.F, 64))
		}
	default:
		out = `"<` + TypeName(v) + `>"`
	}
	return EscapeDiagnostic(out)
}

func invalidAt(s string, i int) bool {
	_, size := utf8.DecodeRuneInString(s[i:])
	return size == 1
}

// QuoteASCII renders s as a JSON string in which every character from U+007F
// up is a \uXXXX escape, so it cannot put a raw control or bidirectional
// character on a terminal.
func QuoteASCII(s string) string {
	q, _ := jsontext.AppendQuote(nil, strings.ToValidUTF8(s, "�"))
	return ASCIIOnly(string(q))
}

// ASCIIOnly rewrites every character from U+007F up in encoded JSON as one or
// two \uXXXX escapes.
func ASCIIOnly(s string) string {
	var b strings.Builder
	for _, r := range s {
		switch {
		case r < 0x7F:
			b.WriteRune(r)
		case r > 0xFFFF:
			r -= 0x10000
			fmt.Fprintf(&b, `\u%04x\u%04x`, 0xD800+(r>>10), 0xDC00+(r&0x3FF))
		default:
			fmt.Fprintf(&b, `\u%04x`, r)
		}
	}
	return b.String()
}

// ErrList collects validation messages, escaped, up to MaxErrors.
type ErrList struct{ Msgs []string }

func (e *ErrList) Len() int { return len(e.Msgs) }

func (e *ErrList) Push(msgs ...string) {
	for _, m := range msgs {
		if len(e.Msgs) >= MaxErrors {
			return
		}
		e.Msgs = append(e.Msgs, EscapeDiagnostic(m))
	}
}

func (e *ErrList) Pushf(format string, args ...any) { e.Push(fmt.Sprintf(format, args...)) }

// PrintErrors writes the ERROR lines and the closing FAIL line of a rejected
// document. It writes nothing for an empty list.
func PrintErrors(w io.Writer, errs []string) {
	if len(errs) == 0 {
		return
	}
	for _, m := range errs {
		fmt.Fprintln(w, "ERROR:", m)
	}
	note := ""
	if len(errs) == MaxErrors {
		note = fmt.Sprintf("; output capped at %d", MaxErrors)
	}
	fmt.Fprintf(w, "FAIL: %d validation error(s)%s\n", len(errs), note)
}
