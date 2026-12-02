package scan

import (
	"strconv"
	"strings"
	"unicode/utf8"
)

// serialize renders the result as one line of ASCII JSON: target-controlled
// names and text cannot reach the terminal or a prompt as raw control or
// bidirectional characters. Keys keep the order the reference scanner uses.
func serialize(r *result) string {
	var b strings.Builder
	number := func(n int) { b.WriteString(strconv.Itoa(n)) }

	b.WriteString(`{"files":{"lean":`)
	number(r.files.lean)
	b.WriteString(`,"lake":`)
	number(r.files.lake)
	b.WriteString(`,"tla":`)
	number(r.files.tla)
	b.WriteString(`,"tlc_cfg":`)
	number(r.files.tlcCfg)
	b.WriteString(`,"other_formal":`)
	number(r.files.otherFormal)
	b.WriteString(`},"hits":[`)
	for i, h := range r.hits {
		if i > 0 {
			b.WriteByte(',')
		}
		b.WriteString(`{"path":`)
		writeString(&b, h.path)
		b.WriteString(`,"line":`)
		number(h.line)
		b.WriteString(`,"rule":`)
		writeString(&b, h.rule)
		b.WriteString(`,"text":`)
		writeString(&b, h.text)
		b.WriteByte('}')
	}
	b.WriteString(`],"counts":{`)
	for i, key := range r.sortedRules() {
		if i > 0 {
			b.WriteByte(',')
		}
		writeString(&b, key)
		b.WriteByte(':')
		number(r.counts[key])
	}
	b.WriteString(`},"skipped":{"symlinks":`)
	number(r.skipped.symlinks)
	b.WriteString(`,"directories":`)
	number(r.skipped.directories)
	b.WriteString(`,"unreadable_or_oversized":`)
	number(r.skipped.unreadable)
	b.WriteString(`},"truncated":`)
	b.WriteString(strconv.FormatBool(r.truncated))
	b.WriteByte('}')
	return b.String()
}

const hexDigits = "0123456789abcdef"

func writeUnit(b *strings.Builder, u rune) {
	b.WriteString(`\u`)
	b.WriteByte(hexDigits[u>>12&0xF])
	b.WriteByte(hexDigits[u>>8&0xF])
	b.WriteByte(hexDigits[u>>4&0xF])
	b.WriteByte(hexDigits[u&0xF])
}

// writeString writes s, a WTF-8 string, as a JSON string in which every code
// point from U+007F up is a \uXXXX escape of its UTF-16 units.
func writeString(b *strings.Builder, s string) {
	b.WriteByte('"')
	for i := 0; i < len(s); {
		r, size := decodeWTF8(s, i)
		i += size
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
		case r < 0x20:
			writeUnit(b, r)
		case r < 0x7F:
			b.WriteByte(byte(r))
		case r < 0x10000:
			writeUnit(b, r)
		default:
			r -= 0x10000
			writeUnit(b, 0xD800+r>>10)
			writeUnit(b, 0xDC00+r&0x3FF)
		}
	}
	b.WriteByte('"')
}

func decodeWTF8(s string, i int) (rune, int) {
	if s[i] == 0xED && i+2 < len(s) && s[i+1] >= 0xA0 && s[i+1] <= 0xBF && s[i+2]&0xC0 == 0x80 {
		return 0xD000 | rune(s[i+1]&0x3F)<<6 | rune(s[i+2]&0x3F), 3
	}
	return utf8.DecodeRuneInString(s[i:])
}
