package findings

import (
	"fmt"
	"math"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"
)

// Strings parsed from JSON are held as WTF-8: ordinary UTF-8, except that a
// lone UTF-16 surrogate (which JSON.parse preserves and Go's decoder would
// replace) is stored as its three-byte generalized encoding. A valid surrogate
// pair is always stored as the one four-byte scalar, so equal JS strings are
// equal Go strings.

const maxDiagnosticStringLength = 256

// nextCodePoint decodes one code point of a WTF-8 string, reporting a lone
// surrogate as its own code point.
func nextCodePoint(s string, i int) (rune, int) {
	if s[i] == 0xED && i+2 < len(s) && s[i+1] >= 0xA0 && s[i+1] <= 0xBF && s[i+2]&0xC0 == 0x80 {
		return rune(0xD000) | rune(s[i+1]&0x3F)<<6 | rune(s[i+2]&0x3F), 3
	}
	return utf8.DecodeRuneInString(s[i:])
}

func isSurrogate(r rune) bool { return r >= 0xD800 && r <= 0xDFFF }

// appendCodePoint appends r, encoding a surrogate in the generalized form.
func appendCodePoint(b *strings.Builder, r rune) {
	if isSurrogate(r) {
		b.WriteByte(byte(0xE0 | r>>12))
		b.WriteByte(byte(0x80 | (r>>6)&0x3F))
		b.WriteByte(byte(0x80 | r&0x3F))
		return
	}
	b.WriteRune(r)
}

func toUTF16(s string) []uint16 {
	units := make([]uint16, 0, len(s))
	for i := 0; i < len(s); {
		r, size := nextCodePoint(s, i)
		i += size
		if r >= 0x10000 {
			r -= 0x10000
			units = append(units, uint16(0xD800+(r>>10)), uint16(0xDC00+(r&0x3FF)))
		} else {
			units = append(units, uint16(r))
		}
	}
	return units
}

func fromUTF16(units []uint16) string {
	var b strings.Builder
	for i := 0; i < len(units); i++ {
		u := rune(units[i])
		if u >= 0xD800 && u <= 0xDBFF && i+1 < len(units) && units[i+1] >= 0xDC00 && units[i+1] <= 0xDFFF {
			b.WriteRune(0x10000 + (u-0xD800)<<10 + (rune(units[i+1]) - 0xDC00))
			i++
			continue
		}
		appendCodePoint(&b, u)
	}
	return b.String()
}

func isASCII(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] >= 0x80 {
			return false
		}
	}
	return true
}

// compareUTF16 orders strings by UTF-16 code units, as JavaScript's default
// sort and relational operators do.
func compareUTF16(a, b string) int {
	if isASCII(a) && isASCII(b) {
		return strings.Compare(a, b)
	}
	ua, ub := toUTF16(a), toUTF16(b)
	for i := 0; i < len(ua) && i < len(ub); i++ {
		if ua[i] != ub[i] {
			if ua[i] < ub[i] {
				return -1
			}
			return 1
		}
	}
	switch {
	case len(ua) < len(ub):
		return -1
	case len(ua) > len(ub):
		return 1
	}
	return 0
}

// codePointLength counts code points, a valid pair as one and a lone
// surrogate as one.
func codePointLength(s string) int {
	n := 0
	for i := 0; i < len(s); {
		_, size := nextCodePoint(s, i)
		i += size
		n++
	}
	return n
}

// hasValidUnicodeScalarValues reports whether s holds no lone surrogate.
func hasValidUnicodeScalarValues(s string) bool {
	for i := 0; i < len(s); {
		r, size := nextCodePoint(s, i)
		if isSurrogate(r) {
			return false
		}
		i += size
	}
	return true
}

// quote is JSON.stringify for a string: well-formed, so lone surrogates are
// escaped in lowercase hex.
func quote(s string) string {
	var b strings.Builder
	b.WriteByte('"')
	for i := 0; i < len(s); {
		r, size := nextCodePoint(s, i)
		switch {
		case r == '"':
			b.WriteString(`\"`)
		case r == '\\':
			b.WriteString(`\\`)
		case r == '\b':
			b.WriteString(`\b`)
		case r == '\f':
			b.WriteString(`\f`)
		case r == '\n':
			b.WriteString(`\n`)
		case r == '\r':
			b.WriteString(`\r`)
		case r == '\t':
			b.WriteString(`\t`)
		case r < 0x20 || isSurrogate(r):
			fmt.Fprintf(&b, `\u%04x`, r)
		default:
			b.WriteString(s[i : i+size])
		}
		i += size
	}
	b.WriteByte('"')
	return b.String()
}

// jsNumber formats a float64 as Number.prototype.toString does.
func jsNumber(f float64) string {
	switch {
	case math.IsNaN(f):
		return "NaN"
	case math.IsInf(f, 1):
		return "Infinity"
	case math.IsInf(f, -1):
		return "-Infinity"
	case f == 0:
		return "0"
	}
	sign := ""
	if f < 0 {
		sign = "-"
		f = -f
	}
	formatted := strconv.FormatFloat(f, 'e', -1, 64)
	mantissa, exponent, _ := strings.Cut(formatted, "e")
	digits := strings.Replace(mantissa, ".", "", 1)
	e, _ := strconv.Atoi(exponent)
	n := e + 1
	k := len(digits)
	switch {
	case k <= n && n <= 21:
		return sign + digits + strings.Repeat("0", n-k)
	case 0 < n && n <= 21:
		return sign + digits[:n] + "." + digits[n:]
	case -6 < n && n <= 0:
		return sign + "0." + strings.Repeat("0", -n) + digits
	}
	expSign := "+"
	if n-1 < 0 {
		expSign = "-"
	}
	abs := n - 1
	if abs < 0 {
		abs = -abs
	}
	if k == 1 {
		return sign + digits + "e" + expSign + strconv.Itoa(abs)
	}
	return sign + digits[:1] + "." + digits[1:] + "e" + expSign + strconv.Itoa(abs)
}

// defaultIgnorable lists Default_Ignorable_Code_Point, which Go's unicode
// package does not expose as one table.
var defaultIgnorable = [][2]rune{
	{0x00AD, 0x00AD}, {0x034F, 0x034F}, {0x061C, 0x061C}, {0x115F, 0x1160},
	{0x17B4, 0x17B5}, {0x180B, 0x180F}, {0x200B, 0x200F}, {0x202A, 0x202E},
	{0x2060, 0x206F}, {0x3164, 0x3164}, {0xFE00, 0xFE0F}, {0xFEFF, 0xFEFF},
	{0xFFA0, 0xFFA0}, {0xFFF0, 0xFFF8}, {0x1BCA0, 0x1BCA3}, {0x1D173, 0x1D17A},
	{0xE0000, 0xE0FFF},
}

func isDefaultIgnorable(r rune) bool {
	for _, span := range defaultIgnorable {
		if r >= span[0] && r <= span[1] {
			return true
		}
	}
	return false
}

func isControl(r rune) bool { return r < 0x20 || (r >= 0x7F && r <= 0x9F) }

// isUnsafeDiagnostic is UNSAFE_DIAGNOSTIC_CHARACTER: Cc, Cf, Cs, Zl, Zp or a
// default-ignorable code point.
func isUnsafeDiagnostic(r rune) bool {
	return isControl(r) || isSurrogate(r) || r == 0x2028 || r == 0x2029 ||
		unicode.Is(unicode.Cf, r) || isDefaultIgnorable(r)
}

// isPathForbidden is PATH_FORBIDDEN_CHARACTER: Cc, Cf, Zl, Zp or a
// default-ignorable code point.
func isPathForbidden(r rune) bool {
	return isControl(r) || r == 0x2028 || r == 0x2029 ||
		unicode.Is(unicode.Cf, r) || isDefaultIgnorable(r)
}

// isInvisible is the complement of VISIBLE_CONTENT for one code point.
func isInvisible(r rune) bool {
	return unicode.Is(unicode.White_Space, r) || isControl(r) ||
		unicode.Is(unicode.Cf, r) || isDefaultIgnorable(r)
}

func hasVisibleContent(s string) bool {
	for i := 0; i < len(s); {
		r, size := nextCodePoint(s, i)
		i += size
		if !isInvisible(r) {
			return true
		}
	}
	return false
}

// escapeUnsafeDiagnosticCharacters replaces each unsafe code point with a
// \uXXXX or \u{X} escape, so no terminal control reaches the output.
func escapeUnsafeDiagnosticCharacters(s string) string {
	var b strings.Builder
	for i := 0; i < len(s); {
		r, size := nextCodePoint(s, i)
		switch {
		case !isUnsafeDiagnostic(r):
			b.WriteString(s[i : i+size])
		case r <= 0xFFFF:
			fmt.Fprintf(&b, `\u%04x`, r)
		default:
			fmt.Fprintf(&b, `\u{%x}`, r)
		}
		i += size
	}
	return b.String()
}

// isJSSpace is the set matched by JavaScript's \s and removed by trim().
func isJSSpace(r rune) bool {
	switch r {
	case '\t', '\n', '\v', '\f', '\r', ' ', 0xA0, 0x1680, 0x2028, 0x2029, 0x202F, 0x205F, 0x3000, 0xFEFF:
		return true
	}
	return r >= 0x2000 && r <= 0x200A
}

func jsTrimmed(s string) bool {
	if s == "" {
		return true
	}
	first, _ := nextCodePoint(s, 0)
	last, _ := utf8.DecodeLastRuneInString(s)
	return !isJSSpace(first) && !isJSSpace(last)
}
