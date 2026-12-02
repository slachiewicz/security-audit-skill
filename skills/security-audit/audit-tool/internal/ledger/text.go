package ledger

import (
	"sort"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"
)

// Strings are WTF-8 (see jsontree.go); these helpers reproduce the JS string
// operations the validator relies on, which count and compare UTF-16 code
// units.

// runesOf decodes s, keeping surrogate code points.
func runesOf(s string) []rune {
	out := make([]rune, 0, len(s))
	for i := 0; i < len(s); {
		r, n := decodeWTF8(s[i:])
		out = append(out, r)
		i += n
	}
	return out
}

func isSurrogate(r rune) bool { return r >= 0xD800 && r <= 0xDFFF }

// utf16Len is String.prototype.length.
func utf16Len(s string) int {
	n := 0
	for i := 0; i < len(s); {
		r, size := decodeWTF8(s[i:])
		if r >= 0x10000 {
			n += 2
		} else {
			n++
		}
		i += size
	}
	return n
}

// utf16Units is the UTF-16 code unit sequence of s.
func utf16Units(s string) []uint16 {
	out := make([]uint16, 0, len(s))
	for i := 0; i < len(s); {
		r, size := decodeWTF8(s[i:])
		if r >= 0x10000 {
			r -= 0x10000
			out = append(out, uint16(0xD800+(r>>10)), uint16(0xDC00+(r&0x3FF)))
		} else {
			out = append(out, uint16(r))
		}
		i += size
	}
	return out
}

// compareUTF16 orders strings the way the JS relational operators do.
func compareUTF16(a, b string) int {
	ua, ub := utf16Units(a), utf16Units(b)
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

// clipUTF16 is value.slice(0, n) for the first n code units.
func clipUTF16(s string, n int) string {
	u := utf16Units(s)
	if len(u) <= n {
		return s
	}
	var b []byte
	for i := 0; i < n; i++ {
		c := rune(u[i])
		if c >= 0xD800 && c <= 0xDBFF && i+1 < n && u[i+1] >= 0xDC00 && u[i+1] <= 0xDFFF {
			b = appendWTF8(b, 0x10000+(c-0xD800)<<10+rune(u[i+1])-0xDC00)
			i++
			continue
		}
		b = appendWTF8(b, c)
	}
	return string(b)
}

// hasValidScalarValues reports whether s has no lone surrogate.
func hasValidScalarValues(s string) bool {
	for i := 0; i < len(s); {
		r, n := decodeWTF8(s[i:])
		if isSurrogate(r) {
			return false
		}
		i += n
	}
	return true
}

// isJSTrimSpace is WhiteSpace or LineTerminator in ECMAScript.
func isJSTrimSpace(r rune) bool {
	switch r {
	case '\t', '\n', '\v', '\f', '\r', ' ', 0xA0, 0x1680, 0x2028, 0x2029, 0x202F, 0x205F, 0x3000, 0xFEFF:
		return true
	}
	return r >= 0x2000 && r <= 0x200A
}

// isTrimmed is value.trim() === value.
func isTrimmed(s string) bool {
	if s == "" {
		return true
	}
	first, _ := decodeWTF8(s)
	last := lastRune(s)
	return !isJSTrimSpace(first) && !isJSTrimSpace(last)
}

func lastRune(s string) rune {
	if len(s) >= 3 {
		if r, n := decodeWTF8(s[len(s)-3:]); n == 3 && isSurrogate(r) {
			return r
		}
	}
	r, _ := utf8.DecodeLastRuneInString(s)
	return r
}

// isDefaultIgnorable is Default_Ignorable_Code_Point without the Cf members,
// which every caller tests separately.
func isDefaultIgnorable(r rune) bool {
	return unicode.In(r, unicode.Other_Default_Ignorable_Code_Point, unicode.Variation_Selector)
}

// unsafeDiagnostic is [\p{Cc}\p{Cf}\p{Cs}\p{Zl}\p{Zp}\p{DICP}].
func unsafeDiagnostic(r rune) bool {
	return isSurrogate(r) || unicode.In(r, unicode.Cc, unicode.Cf, unicode.Zl, unicode.Zp) || isDefaultIgnorable(r)
}

// pathForbidden is [\p{Cc}\p{Cf}\p{Zl}\p{Zp}\p{DICP}] with the u flag, under
// which a lone surrogate is a code point of no listed class.
func pathForbidden(r rune) bool {
	return !isSurrogate(r) && unsafeDiagnostic(r)
}

func hasPathForbidden(s string) bool {
	for i := 0; i < len(s); {
		r, n := decodeWTF8(s[i:])
		if pathForbidden(r) {
			return true
		}
		i += n
	}
	return false
}

// hasVisibleProse is hasValidUnicodeScalarValues(value) && VISIBLE_CONTENT.test(value).
func hasVisibleProse(s string) bool {
	if !hasValidScalarValues(s) {
		return false
	}
	for i := 0; i < len(s); {
		r, n := decodeWTF8(s[i:])
		if !unicode.Is(unicode.White_Space, r) && !unicode.In(r, unicode.Cc, unicode.Cf) && !isDefaultIgnorable(r) {
			return true
		}
		i += n
	}
	return false
}

func isVisibleTextN(v any, maxLength int) bool {
	s, ok := v.(string)
	return ok && s != "" && utf16Len(s) <= maxLength && isTrimmed(s) && hasVisibleProse(s)
}

func isVisibleText(v any) bool { return isVisibleTextN(v, 4096) }

func isCanonicalRef(v any) bool {
	s, ok := v.(string)
	return ok && isVisibleTextN(s, 1024) && !hasPathForbidden(s) && isNFC(s)
}

func encodeCanonicalRef(s string) string {
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c >= 'A' && c <= 'Z' || c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '-' || c == '.' || c == '_' || c == '~' {
			b.WriteByte(c)
		} else {
			b.WriteByte('%')
			b.WriteByte("0123456789ABCDEF"[c>>4])
			b.WriteByte("0123456789ABCDEF"[c&15])
		}
	}
	return b.String()
}

func isAgentIDChar(c byte, first bool) bool {
	if c >= 'a' && c <= 'z' || c >= '0' && c <= '9' {
		return true
	}
	return !first && (c == '_' || c == '-')
}

var windowsReservedAgent = map[string]bool{"con": true, "prn": true, "aux": true, "nul": true}

// isSafeAgentID is AGENT_ID_PATTERN plus the Windows device-name exclusion.
func isSafeAgentID(v any) bool {
	s, ok := v.(string)
	if !ok || len(s) == 0 || len(s) > 64 {
		return false
	}
	for i := 0; i < len(s); i++ {
		if !isAgentIDChar(s[i], i == 0) {
			return false
		}
	}
	if windowsReservedAgent[s] {
		return false
	}
	if len(s) == 4 && (s[:3] == "com" || s[:3] == "lpt") && s[3] >= '1' && s[3] <= '9' {
		return false
	}
	return true
}

var reservedNames = func() []string {
	names := []string{"con", "prn", "aux", "nul", "clock$", "conin$", "conout$"}
	for _, p := range []string{"com", "lpt"} {
		for _, d := range []string{"1", "2", "3", "4", "5", "6", "7", "8", "9", "¹", "²", "³"} {
			names = append(names, p+d)
		}
	}
	return names
}()

// foldCase applies the simple case folding of /i with the u flag to the
// characters that can match the ASCII reserved names: ASCII letters, the
// Kelvin sign and the long s.
func foldCase(r rune) rune {
	switch {
	case r >= 'A' && r <= 'Z':
		return r + 'a' - 'A'
	case r == 0x212A:
		return 'k'
	case r == 0x17F:
		return 's'
	}
	return r
}

// isWindowsReservedComponent is WINDOWS_RESERVED_COMPONENT.test(segment).
func isWindowsReservedComponent(seg string) bool {
	rs := runesOf(seg)
	for i, r := range rs {
		rs[i] = foldCase(r)
	}
	folded := string(rs)
	for _, name := range reservedNames {
		if strings.HasPrefix(folded, name) {
			rest := folded[len(name):]
			if rest == "" || rest[0] == '.' {
				return true
			}
		}
	}
	return false
}

func isSafeRelativePath(v any) bool {
	s, ok := v.(string)
	if !ok || s == "" || !hasValidScalarValues(s) || !isTrimmed(s) || hasPathForbidden(s) ||
		strings.ContainsAny(s, "\\:") {
		return false
	}
	if strings.HasPrefix(s, "/") || strings.HasPrefix(s, "~") {
		return false
	}
	for _, seg := range strings.Split(s, "/") {
		if seg == "" || seg == "." || seg == ".." {
			return false
		}
		if last := seg[len(seg)-1]; last == ' ' || last == '.' {
			return false
		}
		if isWindowsReservedComponent(seg) {
			return false
		}
	}
	return true
}

func isOwnedArtifactPath(v any, agentID any) bool {
	if !isSafeAgentID(agentID) || !isSafeRelativePath(v) {
		return false
	}
	prefix := "agents/" + agentID.(string) + "/artifacts/"
	s := v.(string)
	return strings.HasPrefix(s, prefix) && len(s) > len(prefix)
}

func isFingerprint(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		alnum := c >= 'A' && c <= 'Z' || c >= 'a' && c <= 'z' || c >= '0' && c <= '9'
		if i == 0 {
			if !alnum {
				return false
			}
			continue
		}
		if !alnum && !strings.ContainsRune("._:/@+-", rune(c)) {
			return false
		}
	}
	return true
}

// ---- diagnostics ----

func escapeUnsafeDiagnostic(s string) string {
	clean := true
	for i := 0; i < len(s); {
		r, n := decodeWTF8(s[i:])
		if unsafeDiagnostic(r) {
			clean = false
			break
		}
		i += n
	}
	if clean {
		return s
	}
	var b strings.Builder
	for i := 0; i < len(s); {
		r, n := decodeWTF8(s[i:])
		switch {
		case !unsafeDiagnostic(r):
			b.WriteString(s[i : i+n])
		case r <= 0xFFFF:
			b.WriteString("\\u")
			b.WriteString(pad4(strconv.FormatInt(int64(r), 16)))
		default:
			b.WriteString("\\u{" + strconv.FormatInt(int64(r), 16) + "}")
		}
		i += n
	}
	return b.String()
}

func pad4(s string) string {
	for len(s) < 4 {
		s = "0" + s
	}
	return s
}

const maxDiagnosticStringLength = 256

// safeQuote renders any parsed value for a diagnostic.
func safeQuote(v any) string {
	var serialized string
	switch t := v.(type) {
	case string:
		clipped := t
		if utf16Len(t) > maxDiagnosticStringLength {
			clipped = clipUTF16(t, maxDiagnosticStringLength) + "..."
		}
		serialized = string(appendJSONString(nil, clipped))
	case nil:
		serialized = "null"
	case bool:
		serialized = strconv.FormatBool(t)
	case number:
		if isFinite(t.f) {
			serialized = jsNumberString(t.f)
		} else {
			serialized = `"<number>"`
		}
	case float64:
		serialized = jsNumberString(t)
	case []any:
		serialized = `"<array>"`
	case *object:
		serialized = `"<object>"`
	default:
		serialized = `"<undefined>"`
	}
	return escapeUnsafeDiagnostic(serialized)
}

// ---- NFC ----

var (
	decompIndex map[rune]int
	composeMap  map[[2]rune]rune
)

func init() {
	decompIndex = make(map[rune]int, len(nfcDecomp))
	composeMap = map[[2]rune]rune{}
	for i, d := range nfcDecomp {
		decompIndex[d.c] = i
		if d.primary {
			composeMap[[2]rune{d.a, d.b}] = d.c
		}
	}
}

func combiningClass(r rune) uint8 {
	if r < 0x300 {
		return 0
	}
	i := sort.Search(len(nfcCCC), func(i int) bool { return nfcCCC[i].hi >= r })
	if i < len(nfcCCC) && nfcCCC[i].lo <= r {
		return nfcCCC[i].class
	}
	return 0
}

const (
	hangulSBase  = 0xAC00
	hangulLBase  = 0x1100
	hangulVBase  = 0x1161
	hangulTBase  = 0x11A7
	hangulLCount = 19
	hangulVCount = 21
	hangulTCount = 28
	hangulNCount = hangulVCount * hangulTCount
	hangulSCount = hangulLCount * hangulNCount
)

func decomposeInto(out []rune, r rune) []rune {
	if r >= hangulSBase && r < hangulSBase+hangulSCount {
		s := r - hangulSBase
		out = append(out, hangulLBase+s/hangulNCount, hangulVBase+(s%hangulNCount)/hangulTCount)
		if t := s % hangulTCount; t != 0 {
			out = append(out, hangulTBase+t)
		}
		return out
	}
	if i, ok := decompIndex[r]; ok {
		d := nfcDecomp[i]
		out = decomposeInto(out, d.a)
		if d.b != 0 {
			out = decomposeInto(out, d.b)
		}
		return out
	}
	return append(out, r)
}

func composePair(a, b rune) (rune, bool) {
	if a >= hangulLBase && a < hangulLBase+hangulLCount && b >= hangulVBase && b < hangulVBase+hangulVCount {
		return hangulSBase + ((a-hangulLBase)*hangulVCount+(b-hangulVBase))*hangulTCount, true
	}
	if a >= hangulSBase && a < hangulSBase+hangulSCount && (a-hangulSBase)%hangulTCount == 0 &&
		b > hangulTBase && b < hangulTBase+hangulTCount {
		return a + (b - hangulTBase), true
	}
	c, ok := composeMap[[2]rune{a, b}]
	return c, ok
}

// isNFC is value.normalize("NFC") === value for a string of valid scalars.
func isNFC(s string) bool {
	ascii := true
	for i := 0; i < len(s); i++ {
		if s[i] >= 0xCC { // first lead byte of U+0300 is 0xCC
			ascii = false
			break
		}
	}
	if ascii {
		return true
	}
	in := []rune(s)
	var d []rune
	for _, r := range in {
		d = decomposeInto(d, r)
	}
	// Canonical ordering: stable insertion sort of each run of non-starters.
	for i := 1; i < len(d); i++ {
		cc := combiningClass(d[i])
		if cc == 0 {
			continue
		}
		for j := i; j > 0; j-- {
			prev := combiningClass(d[j-1])
			if prev <= cc {
				break
			}
			d[j-1], d[j] = d[j], d[j-1]
		}
	}
	// Canonical composition.
	out := make([]rune, 0, len(d))
	starter := -1
	lastCC := 0
	for _, r := range d {
		cc := int(combiningClass(r))
		if starter >= 0 && (len(out)-1 == starter || (lastCC != 0 && lastCC < cc)) {
			if c, ok := composePair(out[starter], r); ok {
				out[starter] = c
				continue
			}
		}
		if cc == 0 {
			starter = len(out)
		}
		out = append(out, r)
		lastCC = cc
	}
	if len(out) != len(in) {
		return false
	}
	for i := range out {
		if out[i] != in[i] {
			return false
		}
	}
	return true
}
