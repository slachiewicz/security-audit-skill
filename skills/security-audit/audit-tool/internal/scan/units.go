package scan

import (
	"strings"
	"unicode/utf16"
)

// The reference scanner works on JavaScript strings, which are UTF-16: line
// lengths, clipping and the comment stripper all count code units, and a clip
// can end in half a surrogate pair. The scanner therefore holds file text as
// []uint16, and turns a result string into WTF-8 (a lone surrogate encoded as
// its three bytes) only to serialize it.

// decodeLossy is the WHATWG UTF-8 decoder behind TextDecoder in its default,
// non-fatal mode: one U+FFFD per maximal invalid subsequence. When stripBOM is
// set a leading byte order mark is dropped, as TextDecoder does.
func decodeLossy(b []byte, stripBOM bool) []uint16 {
	if stripBOM && len(b) >= 3 && b[0] == 0xEF && b[1] == 0xBB && b[2] == 0xBF {
		b = b[3:]
	}
	out := make([]uint16, 0, len(b))
	var cp rune
	needed, seen := 0, 0
	lower, upper := byte(0x80), byte(0xBF)
	for i := 0; i < len(b); {
		c := b[i]
		if needed == 0 {
			i++
			switch {
			case c <= 0x7F:
				out = append(out, uint16(c))
			case c >= 0xC2 && c <= 0xDF:
				needed, cp = 1, rune(c&0x1F)
			case c >= 0xE0 && c <= 0xEF:
				if c == 0xE0 {
					lower = 0xA0
				}
				if c == 0xED {
					upper = 0x9F
				}
				needed, cp = 2, rune(c&0x0F)
			case c >= 0xF0 && c <= 0xF4:
				if c == 0xF0 {
					lower = 0x90
				}
				if c == 0xF4 {
					upper = 0x8F
				}
				needed, cp = 3, rune(c&0x07)
			default:
				out = append(out, 0xFFFD)
			}
			continue
		}
		if c < lower || c > upper {
			cp, needed, seen = 0, 0, 0
			lower, upper = 0x80, 0xBF
			out = append(out, 0xFFFD)
			continue // reprocess the byte as a lead byte
		}
		lower, upper = 0x80, 0xBF
		cp = cp<<6 | rune(c&0x3F)
		seen++
		i++
		if seen == needed {
			out = appendRune(out, cp)
			cp, needed, seen = 0, 0, 0
		}
	}
	if needed != 0 {
		out = append(out, 0xFFFD)
	}
	return out
}

func appendRune(units []uint16, r rune) []uint16 {
	if r >= 0x10000 {
		r1, r2 := utf16.EncodeRune(r)
		return append(units, uint16(r1), uint16(r2))
	}
	return append(units, uint16(r))
}

// wtf8 converts UTF-16 to a Go string, pairing surrogates and encoding a lone
// one as the three-byte generalized form.
func wtf8(units []uint16) string {
	var b strings.Builder
	for i := 0; i < len(units); i++ {
		u := rune(units[i])
		switch {
		case u >= 0xD800 && u <= 0xDBFF && i+1 < len(units) && units[i+1] >= 0xDC00 && units[i+1] <= 0xDFFF:
			b.WriteRune(utf16.DecodeRune(u, rune(units[i+1])))
			i++
		case u >= 0xD800 && u <= 0xDFFF:
			b.WriteByte(byte(0xE0 | u>>12))
			b.WriteByte(byte(0x80 | (u>>6)&0x3F))
			b.WriteByte(byte(0x80 | u&0x3F))
		default:
			b.WriteRune(u)
		}
	}
	return b.String()
}

// matchable converts a line to a string for the rule patterns; a lone
// surrogate becomes U+FFFD, which no pattern distinguishes from it.
func matchable(units []uint16) string { return string(utf16.Decode(units)) }

// compareUTF16 orders strings by UTF-16 code units, as JavaScript's relational
// operators do.
func compareUTF16(a, b string) int {
	ua, ub := utf16.Encode([]rune(a)), utf16.Encode([]rune(b))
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

func units(s string) []uint16 { return utf16.Encode([]rune(s)) }
