// Package core holds what the validators share: bounded JSON parsing, the
// text checks for prose, identifiers, and paths, diagnostic escaping, and safe
// bounded file reads.
//
// Text rule used everywhere: a string is valid UTF-8 text, lengths count runes,
// and strings compare as Go strings, that is byte by byte. A lone surrogate
// escape or an invalid UTF-8 byte makes a document unparseable.
package core

import (
	"bytes"
	"encoding/json/jsontext"
	"errors"
	"fmt"
	"io"
	"math"
)

// Number is a parsed JSON number: its float64 value and its source text.
type Number struct {
	F   float64
	Raw string
}

// Object is a parsed JSON object. Keys keeps first-appearance order. A
// repeated key keeps its first slot and takes the last value; Dup records the
// first repeated key so a caller can reject the document.
type Object struct {
	Keys   []string
	Vals   map[string]any
	Dup    string
	HasDup bool
}

func NewObject() *Object { return &Object{Vals: map[string]any{}} }

func (o *Object) Has(key string) bool { _, ok := o.Vals[key]; return ok }

// Get returns the value of key, or Undefined when the object lacks it.
func (o *Object) Get(key string) any {
	if v, ok := o.Vals[key]; ok {
		return v
	}
	return Undefined
}

func (o *Object) Set(key string, v any) {
	if _, ok := o.Vals[key]; !ok {
		o.Keys = append(o.Keys, key)
	}
	o.Vals[key] = v
}

type undefinedType struct{}

// Undefined is what reading a missing property yields. It is distinct from a
// JSON null, which parses to nil.
var Undefined any = undefinedType{}

// Get reads key from v when v is an object, and yields Undefined otherwise.
func Get(v any, key string) any {
	if o, ok := v.(*Object); ok {
		return o.Get(key)
	}
	return Undefined
}

// TypeName names the JSON type of a parsed value.
func TypeName(v any) string {
	switch v.(type) {
	case nil:
		return "null"
	case bool:
		return "boolean"
	case Number:
		return "number"
	case string:
		return "string"
	case []any:
		return "array"
	case *Object:
		return "object"
	}
	return "undefined"
}

// IsInteger reports whether v is a finite number with no fractional part.
func IsInteger(v any) bool {
	n, ok := v.(Number)
	return ok && !math.IsInf(n.F, 0) && n.F == math.Trunc(n.F)
}

// Equal is deep JSON equality: numbers by value, objects by key set.
func Equal(a, b any) bool {
	switch x := a.(type) {
	case Number:
		y, ok := b.(Number)
		return ok && x.F == y.F
	case []any:
		y, ok := b.([]any)
		if !ok || len(x) != len(y) {
			return false
		}
		for i := range x {
			if !Equal(x[i], y[i]) {
				return false
			}
		}
		return true
	case *Object:
		y, ok := b.(*Object)
		if !ok || len(x.Keys) != len(y.Keys) {
			return false
		}
		for _, k := range x.Keys {
			if !y.Has(k) || !Equal(x.Vals[k], y.Vals[k]) {
				return false
			}
		}
		return true
	}
	return a == b
}

// Limits bound a document while it is parsed. Zero means no limit.
type Limits struct {
	Depth    int // nested arrays and objects
	Items    int // elements of any array
	TopItems int // elements of the top-level array, instead of Items
	Fields   int // member names of any object, repeated names included
	Values   int // values in the whole document, member names excluded
}

// ErrSyntax is the error of a text that is not one JSON value.
var ErrSyntax = errors.New("invalid JSON syntax")

// LimitError is the error of a document that exceeds a Limits bound.
type LimitError string

func (e LimitError) Error() string { return string(e) }

type parser struct {
	d      *jsontext.Decoder
	lim    Limits
	values int
}

// Parse decodes data as exactly one JSON value, enforcing lim while it builds
// the tree, so an oversized document never becomes an unbounded one.
func Parse(data []byte, lim Limits) (any, error) {
	p := &parser{d: jsontext.NewDecoder(bytes.NewReader(data), jsontext.AllowDuplicateNames(true)), lim: lim}
	v, err := p.value(0)
	if err != nil {
		return nil, err
	}
	if _, err := p.d.ReadToken(); err != io.EOF {
		return nil, ErrSyntax
	}
	return v, nil
}

func (p *parser) value(depth int) (any, error) {
	if p.values++; p.lim.Values > 0 && p.values > p.lim.Values {
		return nil, LimitError(fmt.Sprintf("input exceeds %d total value limit", p.lim.Values))
	}
	tok, err := p.d.ReadToken()
	if err != nil {
		return nil, ErrSyntax
	}
	switch tok.Kind() {
	case 'n':
		return nil, nil
	case 't', 'f':
		return tok.Bool(), nil
	case '"':
		return tok.String(), nil
	case '0':
		f, _ := tok.Float() // a value out of range is an infinity, as before
		return Number{F: f, Raw: tok.String()}, nil
	case '[':
		return p.array(depth)
	case '{':
		return p.object(depth)
	}
	return nil, ErrSyntax
}

func (p *parser) enter(depth int) error {
	if p.lim.Depth > 0 && depth >= p.lim.Depth {
		return LimitError(fmt.Sprintf("input exceeds nesting depth limit %d", p.lim.Depth))
	}
	return nil
}

func (p *parser) array(depth int) (any, error) {
	if err := p.enter(depth); err != nil {
		return nil, err
	}
	limit := p.lim.Items
	if depth == 0 && p.lim.TopItems > 0 {
		limit = p.lim.TopItems
	}
	out := []any{}
	for p.d.PeekKind() != ']' {
		if len(out) >= limit && limit > 0 {
			return nil, LimitError(fmt.Sprintf("input exceeds %d item array limit", limit))
		}
		v, err := p.value(depth + 1)
		if err != nil {
			return nil, err
		}
		out = append(out, v)
	}
	p.d.ReadToken()
	return out, nil
}

func (p *parser) object(depth int) (any, error) {
	if err := p.enter(depth); err != nil {
		return nil, err
	}
	o := NewObject()
	fields := 0
	for p.d.PeekKind() != '}' {
		if fields++; p.lim.Fields > 0 && fields > p.lim.Fields {
			return nil, LimitError(fmt.Sprintf("input exceeds %d field object limit", p.lim.Fields))
		}
		name, err := p.d.ReadToken()
		if err != nil || name.Kind() != '"' {
			return nil, ErrSyntax
		}
		key := name.String() // a token is void after the next decoder call
		v, err := p.value(depth + 1)
		if err != nil {
			return nil, err
		}
		if o.Has(key) && !o.HasDup {
			o.Dup, o.HasDup = key, true
		}
		o.Set(key, v)
	}
	p.d.ReadToken()
	return o, nil
}

// Marshal writes v with a two-space indent, keys in their parsed order, and
// numbers as they were written. The result ends with a newline.
func Marshal(v any) []byte {
	var b bytes.Buffer
	e := jsontext.NewEncoder(&b, jsontext.Multiline(true), jsontext.WithIndent("  "), jsontext.EscapeForHTML(false))
	var write func(v any)
	write = func(v any) {
		switch t := v.(type) {
		case bool:
			e.WriteToken(jsontext.Bool(t))
		case Number:
			e.WriteValue(jsontext.Value(t.Raw))
		case string:
			e.WriteToken(jsontext.String(t))
		case []any:
			e.WriteToken(jsontext.BeginArray)
			for _, item := range t {
				write(item)
			}
			e.WriteToken(jsontext.EndArray)
		case *Object:
			e.WriteToken(jsontext.BeginObject)
			for _, k := range t.Keys {
				e.WriteToken(jsontext.String(k))
				write(t.Vals[k])
			}
			e.WriteToken(jsontext.EndObject)
		default:
			e.WriteToken(jsontext.Null)
		}
	}
	write(v)
	return b.Bytes()
}
