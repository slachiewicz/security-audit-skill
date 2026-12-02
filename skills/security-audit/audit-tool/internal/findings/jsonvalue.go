package findings

import (
	"errors"
	"math"
	"sort"
	"strconv"
	"strings"
	"unicode/utf8"
)

type kind uint8

const (
	kindNull kind = iota
	kindBool
	kindNumber
	kindString
	kindArray
	kindObject
)

// value is a parsed JSON value. A nil *value stands for JavaScript's
// undefined. Objects keep their own keys in the order Object.keys reports.
type value struct {
	kind  kind
	b     bool
	n     float64
	s     string
	arr   []*value
	keys  []string
	props map[string]*value
}

func (v *value) isObject() bool { return v != nil && v.kind == kindObject }
func (v *value) isArray() bool  { return v != nil && v.kind == kindArray }
func (v *value) isString() bool { return v != nil && v.kind == kindString }

// has is hasOwn: only an object's own properties count.
func (v *value) has(key string) bool {
	if !v.isObject() {
		return false
	}
	_, ok := v.props[key]
	return ok
}

// get is property access: nil (undefined) unless v is an object holding key.
func (v *value) get(key string) *value {
	if !v.isObject() {
		return nil
	}
	return v.props[key]
}

// truthy is JavaScript truthiness.
func (v *value) truthy() bool {
	if v == nil {
		return false
	}
	switch v.kind {
	case kindNull:
		return false
	case kindBool:
		return v.b
	case kindNumber:
		return v.n != 0 && !math.IsNaN(v.n)
	case kindString:
		return v.s != ""
	}
	return true
}

func (v *value) isInteger() bool {
	return v != nil && v.kind == kindNumber && !math.IsInf(v.n, 0) && v.n == math.Trunc(v.n)
}

func (v *value) isStringEqual(s string) bool { return v.isString() && v.s == s }

// typeOf mirrors the validator's typeOf, with "undefined" for nil.
func typeOf(v *value) string {
	if v == nil {
		return "undefined"
	}
	switch v.kind {
	case kindNull:
		return "null"
	case kindBool:
		return "boolean"
	case kindNumber:
		return "number"
	case kindString:
		return "string"
	case kindArray:
		return "array"
	}
	return "object"
}

var errSyntax = errors.New("invalid JSON syntax")

// parseJSON parses text with JSON.parse semantics: strict grammar, the last
// duplicate key wins at the first key's position, lone surrogate escapes are
// preserved, and keys are ordered as Object.keys orders them.
func parseJSON(text string) (*value, error) {
	p := &parser{s: text}
	p.skipSpace()
	v, err := p.value(0)
	if err != nil {
		return nil, err
	}
	p.skipSpace()
	if p.i != len(p.s) {
		return nil, errSyntax
	}
	return v, nil
}

const maxParseDepth = 4096

type parser struct {
	s string
	i int
}

func (p *parser) skipSpace() {
	for p.i < len(p.s) {
		switch p.s[p.i] {
		case ' ', '\t', '\n', '\r':
			p.i++
		default:
			return
		}
	}
}

func (p *parser) value(depth int) (*value, error) {
	if depth > maxParseDepth || p.i >= len(p.s) {
		return nil, errSyntax
	}
	switch c := p.s[p.i]; {
	case c == '{':
		return p.object(depth)
	case c == '[':
		return p.array(depth)
	case c == '"':
		s, err := p.str()
		if err != nil {
			return nil, err
		}
		return &value{kind: kindString, s: s}, nil
	case c == '-' || (c >= '0' && c <= '9'):
		return p.number()
	case strings.HasPrefix(p.s[p.i:], "true"):
		p.i += 4
		return &value{kind: kindBool, b: true}, nil
	case strings.HasPrefix(p.s[p.i:], "false"):
		p.i += 5
		return &value{kind: kindBool}, nil
	case strings.HasPrefix(p.s[p.i:], "null"):
		p.i += 4
		return &value{kind: kindNull}, nil
	}
	return nil, errSyntax
}

func (p *parser) object(depth int) (*value, error) {
	p.i++
	v := &value{kind: kindObject, props: map[string]*value{}}
	p.skipSpace()
	if p.i < len(p.s) && p.s[p.i] == '}' {
		p.i++
		return v, nil
	}
	for {
		p.skipSpace()
		if p.i >= len(p.s) || p.s[p.i] != '"' {
			return nil, errSyntax
		}
		key, err := p.str()
		if err != nil {
			return nil, err
		}
		p.skipSpace()
		if p.i >= len(p.s) || p.s[p.i] != ':' {
			return nil, errSyntax
		}
		p.i++
		p.skipSpace()
		item, err := p.value(depth + 1)
		if err != nil {
			return nil, err
		}
		if _, seen := v.props[key]; !seen {
			v.keys = append(v.keys, key)
		}
		v.props[key] = item
		p.skipSpace()
		if p.i >= len(p.s) {
			return nil, errSyntax
		}
		switch p.s[p.i] {
		case ',':
			p.i++
		case '}':
			p.i++
			v.keys = orderKeys(v.keys)
			return v, nil
		default:
			return nil, errSyntax
		}
	}
}

func (p *parser) array(depth int) (*value, error) {
	p.i++
	v := &value{kind: kindArray}
	p.skipSpace()
	if p.i < len(p.s) && p.s[p.i] == ']' {
		p.i++
		return v, nil
	}
	for {
		p.skipSpace()
		item, err := p.value(depth + 1)
		if err != nil {
			return nil, err
		}
		v.arr = append(v.arr, item)
		p.skipSpace()
		if p.i >= len(p.s) {
			return nil, errSyntax
		}
		switch p.s[p.i] {
		case ',':
			p.i++
		case ']':
			p.i++
			return v, nil
		default:
			return nil, errSyntax
		}
	}
}

func (p *parser) number() (*value, error) {
	start := p.i
	if p.s[p.i] == '-' {
		p.i++
	}
	digits := func() int {
		n := 0
		for p.i < len(p.s) && p.s[p.i] >= '0' && p.s[p.i] <= '9' {
			p.i++
			n++
		}
		return n
	}
	if p.i >= len(p.s) {
		return nil, errSyntax
	}
	if p.s[p.i] == '0' {
		p.i++
	} else if digits() == 0 {
		return nil, errSyntax
	}
	if p.i < len(p.s) && p.s[p.i] == '.' {
		p.i++
		if digits() == 0 {
			return nil, errSyntax
		}
	}
	if p.i < len(p.s) && (p.s[p.i] == 'e' || p.s[p.i] == 'E') {
		p.i++
		if p.i < len(p.s) && (p.s[p.i] == '+' || p.s[p.i] == '-') {
			p.i++
		}
		if digits() == 0 {
			return nil, errSyntax
		}
	}
	f, err := strconv.ParseFloat(p.s[start:p.i], 64)
	if err != nil && !errors.Is(err, strconv.ErrRange) {
		return nil, errSyntax
	}
	return &value{kind: kindNumber, n: f}, nil
}

func hexValue(c byte) int {
	switch {
	case c >= '0' && c <= '9':
		return int(c - '0')
	case c >= 'a' && c <= 'f':
		return int(c-'a') + 10
	case c >= 'A' && c <= 'F':
		return int(c-'A') + 10
	}
	return -1
}

func (p *parser) hex4() (rune, bool) {
	if p.i+4 > len(p.s) {
		return 0, false
	}
	var r rune
	for _, c := range []byte(p.s[p.i : p.i+4]) {
		h := hexValue(c)
		if h < 0 {
			return 0, false
		}
		r = r<<4 | rune(h)
	}
	p.i += 4
	return r, true
}

func (p *parser) str() (string, error) {
	p.i++
	var b strings.Builder
	for {
		if p.i >= len(p.s) {
			return "", errSyntax
		}
		c := p.s[p.i]
		switch {
		case c == '"':
			p.i++
			return b.String(), nil
		case c < 0x20:
			return "", errSyntax
		case c != '\\':
			b.WriteByte(c)
			p.i++
			continue
		}
		p.i++
		if p.i >= len(p.s) {
			return "", errSyntax
		}
		e := p.s[p.i]
		p.i++
		switch e {
		case '"', '\\', '/':
			b.WriteByte(e)
		case 'b':
			b.WriteByte('\b')
		case 'f':
			b.WriteByte('\f')
		case 'n':
			b.WriteByte('\n')
		case 'r':
			b.WriteByte('\r')
		case 't':
			b.WriteByte('\t')
		case 'u':
			r, ok := p.hex4()
			if !ok {
				return "", errSyntax
			}
			if r >= 0xD800 && r <= 0xDBFF && strings.HasPrefix(p.s[p.i:], `\u`) {
				save := p.i
				p.i += 2
				if low, ok := p.hex4(); ok && low >= 0xDC00 && low <= 0xDFFF {
					r = 0x10000 + (r-0xD800)<<10 + (low - 0xDC00)
				} else {
					p.i = save
				}
			}
			appendCodePoint(&b, r)
		default:
			return "", errSyntax
		}
	}
}

// arrayIndex reports whether key is a canonical array index (0 to 2^32-2),
// which Object.keys lists first, in numeric order.
func arrayIndex(key string) (uint64, bool) {
	if key == "" || len(key) > 10 || (len(key) > 1 && key[0] == '0') {
		return 0, false
	}
	for i := 0; i < len(key); i++ {
		if key[i] < '0' || key[i] > '9' {
			return 0, false
		}
	}
	n, err := strconv.ParseUint(key, 10, 64)
	if err != nil || n >= 1<<32-1 {
		return 0, false
	}
	return n, true
}

func orderKeys(keys []string) []string {
	hasIndex := false
	for _, k := range keys {
		if _, ok := arrayIndex(k); ok {
			hasIndex = true
			break
		}
	}
	if !hasIndex {
		return keys
	}
	var indexed, named []string
	for _, k := range keys {
		if _, ok := arrayIndex(k); ok {
			indexed = append(indexed, k)
		} else {
			named = append(named, k)
		}
	}
	sort.SliceStable(indexed, func(i, j int) bool {
		a, _ := arrayIndex(indexed[i])
		b, _ := arrayIndex(indexed[j])
		return a < b
	})
	return append(indexed, named...)
}

// jsonStructureError reports a limit the text scan enforces before parsing.
type jsonStructureError string

func (e jsonStructureError) Error() string { return string(e) }

type textContainer struct {
	array       bool
	expectsItem bool
	items       int
}

// enforceJSONTextLimits scans the raw text, whether or not it is valid JSON,
// for the array item and nesting limits, exactly as the reference validator does.
func enforceJSONTextLimits(contents string) error {
	var containers []textContainer
	inString, escaped := false, false

	markArrayItem := func() error {
		if len(containers) == 0 {
			return nil
		}
		top := &containers[len(containers)-1]
		if !top.array || !top.expectsItem {
			return nil
		}
		top.expectsItem = false
		top.items++
		if top.items > limitArrayItems {
			return jsonStructureError("input exceeds " + strconv.Itoa(limitArrayItems) + " item array limit")
		}
		return nil
	}

	for i := 0; i < len(contents); {
		c, size := utf8.DecodeRuneInString(contents[i:])
		i += size
		if inString {
			switch {
			case escaped:
				escaped = false
			case c == '\\':
				escaped = true
			case c == '"':
				inString = false
			}
			continue
		}
		switch {
		case c == '"':
			if err := markArrayItem(); err != nil {
				return err
			}
			inString = true
		case c == '[' || c == '{':
			if err := markArrayItem(); err != nil {
				return err
			}
			if len(containers) >= limitNestingDepth {
				return jsonStructureError("input exceeds " + strconv.Itoa(limitNestingDepth) + " level nesting depth limit")
			}
			containers = append(containers, textContainer{array: c == '[', expectsItem: c == '['})
		case c == ']' || c == '}':
			if len(containers) > 0 {
				containers = containers[:len(containers)-1]
			}
		case c == ',':
			if len(containers) > 0 && containers[len(containers)-1].array {
				containers[len(containers)-1].expectsItem = true
			}
		case !isJSSpace(c):
			if err := markArrayItem(); err != nil {
				return err
			}
		}
	}
	return nil
}
