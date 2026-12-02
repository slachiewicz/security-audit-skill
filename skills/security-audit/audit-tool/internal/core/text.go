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

// proseBlocked are the characters prose may not hold even when they are
// graphic: the characters that render as nothing or change the rendering of
// their neighbours (default ignorable, variation selectors, bidirectional
// controls), line and paragraph separators, private use, and noncharacters.
// Controls, other format characters, surrogates, and unassigned code points
// are not graphic and fail the graphic test already.
var proseBlocked = []*unicode.RangeTable{
	unicode.Cc, unicode.Cf, unicode.Other_Default_Ignorable_Code_Point,
	unicode.Variation_Selector, unicode.Bidi_Control,
	unicode.Zl, unicode.Zp, unicode.Co, unicode.Noncharacter_Code_Point,
}

// unsafeRunes add what no diagnostic or identifier may carry raw: private use,
// surrogates, and noncharacters, besides the prose set.
var unsafeRunes = append([]*unicode.RangeTable{unicode.Cs}, proseBlocked...)

func isUnsafe(r rune) bool { return unicode.IsOneOf(unsafeRunes, r) }

// isJoiner is U+200C or U+200D, which scripts such as Persian and Devanagari
// need between letters.
func isJoiner(r rune) bool { return r == '\u200c' || r == '\u200d' }

func isLetterOrMark(r rune) bool {
	return unicode.IsOneOf([]*unicode.RangeTable{unicode.L, unicode.M}, r)
}

// isProseRune reports whether r may appear in prose, apart from the joiner
// exception: tab, line feed, carriage return, or a graphic character that is
// not blocked.
func isProseRune(r rune) bool {
	if r == '\t' || r == '\n' || r == '\r' {
		return true
	}
	return unicode.IsGraphic(r) && !unicode.IsOneOf(proseBlocked, r)
}

var visibleRunes = []*unicode.RangeTable{unicode.L, unicode.N, unicode.P, unicode.S}

// IsProse reports whether s is valid UTF-8 prose: every character is graphic
// (or tab, line feed, or carriage return) and not invisible, a control, a
// separator of lines or paragraphs, private use, a noncharacter, or unassigned,
// and at least one is a letter, number, punctuation, or symbol. The one
// exception is U+200C and U+200D, allowed where a letter or mark stands on both
// sides, so that Persian and Devanagari text is writable; an emoji sequence
// joined by U+200D, or a variation selector, is rejected.
func IsProse(s string) bool {
	if !utf8.ValidString(s) {
		return false
	}
	visible := false
	prev := rune(-1)
	for i, r := range s {
		if isJoiner(r) {
			after, size := utf8.DecodeRuneInString(s[i+utf8.RuneLen(r):])
			if size == 0 || prev < 0 || !isLetterOrMark(prev) || !isLetterOrMark(after) {
				return false
			}
		} else if !isProseRune(r) {
			return false
		}
		visible = visible || unicode.IsOneOf(visibleRunes, r)
		prev = r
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

// RefHint is the closing clause of every message about a rejected identifier
// or path.
const RefHint = "ASCII characters are written literally; any other character as the uppercase %XX escapes of its UTF-8 bytes, and a literal % as %25"

// MaxPathBytes bounds a repository- or output-relative path, as written.
const MaxPathBytes = 4096

// IsASCIIRef is the rule for every identifier, reference, and path: printable
// ASCII with spaces allowed inside, at most maxLen bytes when maxLen is
// positive, no leading or trailing space, and one spelling for each text.
// ASCII characters are written literally. A character outside ASCII is written
// as the %XX escapes of its UTF-8 bytes in uppercase hex, and a literal percent
// sign as %25; every other % is rejected, so is an escape of any other ASCII
// byte (%2E, %2F, %41, %20), and the escaped bytes must spell valid text with
// no control or invisible character.
func IsASCIIRef(v any, maxLen int) bool {
	s, ok := v.(string)
	if !ok || s == "" || (maxLen > 0 && len(s) > maxLen) || s[0] == ' ' || s[len(s)-1] == ' ' {
		return false
	}
	return decodesToSafeText(s, true)
}

// IsEncodedID is the rule for a coverage ID, which is built from references by
// percent-encoding every byte but A-Z a-z 0-9 - . _ ~: printable ASCII without
// a space, at most maxLen bytes, every % the start of %XX with two uppercase
// hex digits, and the escaped bytes valid text with no control or invisible
// character. Unlike IsASCIIRef it allows an escape of any byte.
func IsEncodedID(v any, maxLen int) bool {
	s, ok := v.(string)
	if !ok || s == "" || (maxLen > 0 && len(s) > maxLen) || strings.IndexByte(s, ' ') >= 0 {
		return false
	}
	return decodesToSafeText(s, false)
}

// decodesToSafeText checks the characters and escapes of s and the text the
// escapes spell. With canonical set, an escape of an ASCII byte other than %
// is a violation.
func decodesToSafeText(s string, canonical bool) bool {
	decoded := make([]byte, 0, len(s))
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case c == '%':
			if i+2 >= len(s) || !isUpperHex(s[i+1]) || !isUpperHex(s[i+2]) {
				return false
			}
			b, _ := strconv.ParseUint(s[i+1:i+3], 16, 8)
			if canonical && b < 0x80 && b != '%' {
				return false
			}
			decoded = append(decoded, byte(b))
			i += 2
		case c >= ' ' && c < 0x7F:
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

// DecodeRef returns the text a reference spells: its %XX escapes replaced by
// the bytes they stand for. s must have passed IsASCIIRef; a malformed escape
// is left as written.
func DecodeRef(s string) string {
	if !strings.Contains(s, "%") {
		return s
	}
	out := make([]byte, 0, len(s))
	for i := 0; i < len(s); i++ {
		if s[i] == '%' && i+2 < len(s) && isUpperHex(s[i+1]) && isUpperHex(s[i+2]) {
			b, _ := strconv.ParseUint(s[i+1:i+3], 16, 8)
			out = append(out, byte(b))
			i += 2
			continue
		}
		out = append(out, s[i])
	}
	return string(out)
}

var reservedNames = func() []string {
	names := []string{"con", "prn", "aux", "nul", "clock$", "conin$", "conout$"}
	for _, p := range []string{"com", "lpt"} {
		for d := '1'; d <= '9'; d++ {
			names = append(names, p+string(d))
		}
		// Windows also treats the superscript digits as device numbers.
		names = append(names, p+"\u00b9", p+"\u00b2", p+"\u00b3")
	}
	return names
}()

// IsReservedName reports whether a decoded path segment is a Windows device
// name, alone or followed by an extension, in any case.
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
// path that names one portable location: an IsASCIIRef of at most MaxPathBytes
// bytes whose every segment, decoded, is not empty, ".", or "..", holds no
// backslash or colon, does not end in a space or dot, and is no Windows device
// name, and which is not absolute or home-relative.
func IsSafeRelativePath(v any) bool {
	if !IsASCIIRef(v, MaxPathBytes) {
		return false
	}
	for i, seg := range strings.Split(v.(string), "/") {
		seg = DecodeRef(seg)
		if seg == "" || seg == "." || seg == ".." || (i == 0 && seg[0] == '~') || strings.ContainsAny(seg, `\:`) ||
			seg[len(seg)-1] == ' ' || seg[len(seg)-1] == '.' || IsReservedName(seg) {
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

// EscapeDiagnostic replaces every unsafe or unassigned character of s with a \uXXXX (or
// \u{X}) escape and every invalid byte with \xXX, so a diagnostic holds no raw
// terminal control.
func EscapeDiagnostic(s string) string {
	var b strings.Builder
	for i, r := range s {
		switch {
		case r == utf8.RuneError && invalidAt(s, i):
			fmt.Fprintf(&b, `\x%02x`, s[i])
		case !isUnsafe(r) && unicode.IsGraphic(r):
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
