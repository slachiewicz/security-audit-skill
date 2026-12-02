package findings

import (
	"encoding/json/jsontext"
	"errors"
	"fmt"
	"math"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"unicode/utf8"

	"audit-tool/internal/core"
)

const (
	limitNestingDepth      = 64
	limitArrayItems        = 1000
	limitCanonicalKeyBytes = 1024 * 1024
	limitUniqueSetBytes    = 5 * 1024 * 1024
)

// parseLimits bound a findings document while it is parsed.
var parseLimits = core.Limits{Depth: limitNestingDepth, Items: limitArrayItems, TopItems: limitArrayItems}

var supportedTypes = map[string]bool{
	"object": true, "array": true, "string": true, "integer": true,
	"number": true, "boolean": true, "null": true,
}

var supportedKeywords = map[string]bool{
	"$comment": true, "additionalProperties": true, "const": true, "description": true,
	"enum": true, "items": true, "minimum": true, "minItems": true, "minLength": true,
	"oneOf": true, "pattern": true, "properties": true, "required": true, "type": true,
	"uniqueItems": true, "visibleContent": true,
}

// Parsed values are core's tree: nil, bool, core.Number, string, []any, and
// *core.Object, with core.Undefined for a property that is not there.

func isObject(v any) bool { _, ok := v.(*core.Object); return ok }
func isArray(v any) bool  { _, ok := v.([]any); return ok }
func isString(v any) bool { _, ok := v.(string); return ok }

func has(v any, key string) bool {
	o, ok := v.(*core.Object)
	return ok && o.Has(key)
}

func get(v any, key string) any { return core.Get(v, key) }

func str(v any) string { s, _ := v.(string); return s }

func num(v any) float64 { n, _ := v.(core.Number); return n.F }

// truthy is false for null, false, 0, the empty string, and a missing value:
// an optional object that is absent or empty is not checked.
func truthy(v any) bool {
	switch t := v.(type) {
	case nil:
		return false
	case bool:
		return t
	case core.Number:
		return t.F != 0
	case string:
		return t != ""
	}
	return v != core.Undefined
}

func fmtNum(f float64) string { return string(jsontext.AppendFloat(nil, f, 64)) }

func isIdentifier(key string) bool {
	if key == "" {
		return false
	}
	for i := 0; i < len(key); i++ {
		c := key[i]
		letter := c == '_' || (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z')
		if !letter && (i == 0 || c < '0' || c > '9') {
			return false
		}
	}
	return true
}

func propertyPath(base, key string) string {
	if isIdentifier(key) {
		return base + "." + key
	}
	return base + "[" + core.Quote(key) + "]"
}

var errCanonicalKeyTooLarge = errors.New("canonical key exceeds " + strconv.Itoa(limitCanonicalKeyBytes) + " byte limit")

// canonicalKey is the order-independent encoding used to compare values for
// uniqueness, bounded to limitCanonicalKeyBytes.
func canonicalKey(v any) (string, int, error) {
	var b strings.Builder
	chunk := func(parts ...string) error {
		for _, p := range parts {
			b.WriteString(p)
		}
		if b.Len() > limitCanonicalKeyBytes {
			return errCanonicalKeyTooLarge
		}
		return nil
	}
	var encode func(item any) error
	encode = func(item any) error {
		switch t := item.(type) {
		case nil:
			return chunk("null")
		case string:
			q, _ := jsontext.AppendQuote(nil, t)
			return chunk("string:", string(q))
		case core.Number:
			return chunk("number:", fmtNum(t.F))
		case bool:
			return chunk("boolean:", strconv.FormatBool(t))
		case []any:
			if err := chunk("array:["); err != nil {
				return err
			}
			for i, entry := range t {
				if i > 0 {
					if err := chunk(","); err != nil {
						return err
					}
				}
				if err := encode(entry); err != nil {
					return err
				}
			}
			return chunk("]")
		case *core.Object:
			if err := chunk("object:{"); err != nil {
				return err
			}
			for i, key := range slices.Sorted(slices.Values(t.Keys)) {
				if i > 0 {
					if err := chunk(","); err != nil {
						return err
					}
				}
				q, _ := jsontext.AppendQuote(nil, key)
				if err := chunk(string(q), ":"); err != nil {
					return err
				}
				if err := encode(t.Vals[key]); err != nil {
					return err
				}
			}
			return chunk("}")
		}
		return chunk("undefined")
	}
	if err := encode(v); err != nil {
		return "", 0, err
	}
	return b.String(), b.Len(), nil
}

var patternCache sync.Map

// compilePattern compiles a schema pattern with Go's RE2 engine.
func compilePattern(pattern string) (*regexp.Regexp, error) {
	if cached, ok := patternCache.Load(pattern); ok {
		return cached.(*regexp.Regexp), nil
	}
	re, err := regexp.Compile(pattern)
	if err != nil {
		return nil, err
	}
	patternCache.Store(pattern, re)
	return re, nil
}

// collectSchemaErrors checks that the schema uses only what validate supports.
func collectSchemaErrors(schema any, location string) []string {
	errs := &core.ErrList{}
	var check func(n any, p string)
	check = func(n any, p string) {
		node, ok := n.(*core.Object)
		if !ok {
			errs.Push(p + ": schema must be an object")
			return
		}
		for _, key := range node.Keys {
			if !supportedKeywords[key] {
				errs.Push(p + ": unsupported schema keyword " + core.Quote(key))
			}
		}
		for _, keyword := range []string{"$comment", "description"} {
			if node.Has(keyword) && !isString(node.Vals[keyword]) {
				errs.Push(p + "." + keyword + ": expected string")
			}
		}
		if node.Has("type") {
			if t, ok := node.Vals["type"].(string); !ok || !supportedTypes[t] {
				errs.Push(p + ".type: unsupported type " + core.Quote(node.Vals["type"]))
			}
		}
		if node.Has("properties") {
			props, ok := node.Vals["properties"].(*core.Object)
			if !ok {
				errs.Push(p + ".properties: expected object")
			} else {
				for _, key := range props.Keys {
					check(props.Vals[key], propertyPath(p+".properties", key))
				}
			}
		}
		if node.Has("required") {
			req, _ := node.Vals["required"].([]any)
			names := map[string]bool{}
			allStrings := isArray(node.Vals["required"])
			for _, item := range req {
				allStrings = allStrings && isString(item)
				names[str(item)] = true
			}
			switch {
			case !allStrings:
				errs.Push(p + ".required: expected an array of strings")
			case len(names) != len(req):
				errs.Push(p + ".required: entries must be unique")
			}
		}
		for _, keyword := range []string{"additionalProperties", "uniqueItems"} {
			if _, ok := node.Get(keyword).(bool); node.Has(keyword) && !ok {
				errs.Push(p + "." + keyword + ": expected boolean")
			}
		}
		if node.Has("enum") {
			enum, _ := node.Vals["enum"].([]any)
			if len(enum) == 0 {
				errs.Push(p + ".enum: expected a non-empty array")
			} else {
				seen := map[string]bool{}
				for _, item := range enum {
					key, _, err := canonicalKey(item)
					if err != nil {
						errs.Push(p + ".enum: " + err.Error())
						break
					}
					if seen[key] {
						errs.Push(p + ".enum: entries must be unique")
						break
					}
					seen[key] = true
				}
			}
		}
		if node.Has("items") {
			check(node.Vals["items"], p+".items")
		}
		for _, keyword := range []string{"minItems", "minLength"} {
			if node.Has(keyword) && (!core.IsInteger(node.Vals[keyword]) || num(node.Vals[keyword]) < 0) {
				errs.Push(p + "." + keyword + ": expected a non-negative integer")
			}
		}
		if node.Has("minimum") {
			if n, ok := node.Vals["minimum"].(core.Number); !ok || math.IsInf(n.F, 0) {
				errs.Push(p + ".minimum: expected a finite number")
			}
		}
		if node.Has("pattern") {
			if pattern, ok := node.Vals["pattern"].(string); !ok {
				errs.Push(p + ".pattern: expected string")
			} else if _, err := compilePattern(pattern); err != nil {
				errs.Push(p + ".pattern: invalid regular expression")
			}
		}
		if node.Has("visibleContent") {
			visible, ok := node.Vals["visibleContent"].(bool)
			switch {
			case !ok:
				errs.Push(p + ".visibleContent: expected boolean")
			case visible && node.Get("type") != "string":
				errs.Push(p + `.visibleContent: requires type "string"`)
			}
		}
		if node.Has("oneOf") {
			branches, _ := node.Vals["oneOf"].([]any)
			if len(branches) == 0 {
				errs.Push(p + ".oneOf: expected a non-empty array")
			}
			for i, branch := range branches {
				check(branch, fmt.Sprintf("%s.oneOf[%d]", p, i))
			}
		}
	}
	check(schema, location)
	return errs.Msgs
}

type discriminator struct {
	key   string
	value any
}

func findDiscriminator(schema any) *discriminator {
	props, ok := get(schema, "properties").(*core.Object)
	if !ok {
		return nil
	}
	for _, key := range props.Keys {
		if sub, ok := props.Vals[key].(*core.Object); ok && sub.Has("const") {
			return &discriminator{key, sub.Vals["const"]}
		}
	}
	return nil
}

// narrowByEnum picks, among branches that share a discriminator value, the
// ones whose single-value enum property equals the value's own. When none does,
// the value names no branch and every candidate stays.
func narrowByEnum(v any, branches []any, candidates []int) []int {
	if len(candidates) < 2 {
		return candidates
	}
	var narrowed []int
	for _, i := range candidates {
		props, ok := get(branches[i], "properties").(*core.Object)
		if !ok {
			continue
		}
		for _, key := range props.Keys {
			enum, _ := get(props.Vals[key], "enum").([]any)
			if len(enum) == 1 && has(v, key) && core.Equal(get(v, key), enum[0]) {
				narrowed = append(narrowed, i)
				break
			}
		}
	}
	if len(narrowed) > 0 {
		return narrowed
	}
	return candidates
}

// commonErrors keeps the errors that every listed branch reports, in the
// order of the first branch, for a value that does not say which branch it
// means.
func commonErrors(results []*core.ErrList, indexes []int) []string {
	var common []string
	for _, msg := range results[indexes[0]].Msgs {
		if !slices.ContainsFunc(indexes[1:], func(i int) bool { return !slices.Contains(results[i].Msgs, msg) }) {
			common = append(common, msg)
		}
	}
	return common
}

func collectUnchecked(v, schema any, p string) *core.ErrList {
	errs := &core.ErrList{}
	validate(v, schema.(*core.Object), p, errs)
	return errs
}

func validate(v any, schema *core.Object, p string, errs *core.ErrList) {
	if errs.Len() >= core.MaxErrors {
		return
	}
	if branches, ok := schema.Vals["oneOf"].([]any); ok {
		results := make([]*core.ErrList, len(branches))
		var passing []int
		for i, branch := range branches {
			results[i] = collectUnchecked(v, branch, p)
			if results[i].Len() == 0 {
				passing = append(passing, i)
			}
		}
		if len(passing) != 1 {
			errs.Pushf("%s: must match exactly one schema in oneOf; matched %d", p, len(passing))
			if len(passing) == 0 && isObject(v) {
				var matching []int
				for i, branch := range branches {
					if d := findDiscriminator(branch); d != nil && has(v, d.key) && core.Equal(get(v, d.key), d.value) {
						matching = append(matching, i)
					}
				}
				matching = narrowByEnum(v, branches, matching)
				switch {
				case len(matching) == 1:
					errs.Push(results[matching[0]].Msgs...)
				case len(matching) > 1:
					errs.Push(commonErrors(results, matching)...)
				}
			}
		}
	}

	if schema.Has("const") && !core.Equal(v, schema.Vals["const"]) {
		errs.Push(p + ": must equal " + core.Quote(schema.Vals["const"]) + ", got " + core.Quote(v))
	}
	if allowed, ok := schema.Vals["enum"].([]any); ok {
		if !slices.ContainsFunc(allowed, func(a any) bool { return core.Equal(v, a) }) {
			parts := make([]string, len(allowed))
			for i, a := range allowed {
				parts[i] = core.Quote(a)
			}
			errs.Push(p + ": invalid value " + core.Quote(v) + " (expected one of " + strings.Join(parts, ", ") + ")")
		}
	}

	if want, ok := schema.Vals["type"].(string); ok {
		got := core.TypeName(v)
		if got != want && !(want == "integer" && core.IsInteger(v)) {
			errs.Pushf("%s: expected %s, got %s", p, want, got)
			return
		}
	}

	if o, ok := v.(*core.Object); ok {
		required, _ := schema.Vals["required"].([]any)
		for _, req := range required {
			if !o.Has(req.(string)) {
				errs.Push(p + ": missing required field " + core.Quote(req))
			}
		}
		props, _ := schema.Vals["properties"].(*core.Object)
		for _, key := range o.Keys {
			if props != nil && props.Has(key) {
				validate(o.Vals[key], props.Vals[key].(*core.Object), propertyPath(p, key), errs)
			} else if schema.Get("additionalProperties") == false {
				errs.Push(p + ": unexpected field " + core.Quote(key))
			}
		}
	}

	if arr, ok := v.([]any); ok {
		if schema.Has("minItems") && float64(len(arr)) < num(schema.Vals["minItems"]) {
			errs.Pushf("%s: must have at least %s item(s), got %d", p, fmtNum(num(schema.Vals["minItems"])), len(arr))
		}
		if schema.Get("uniqueItems") == true {
			checkUnique(arr, p, errs)
		}
		if items, ok := schema.Vals["items"].(*core.Object); ok {
			for i, item := range arr {
				validate(item, items, fmt.Sprintf("%s[%d]", p, i), errs)
			}
		}
	}

	if s, ok := v.(string); ok {
		if schema.Has("minLength") && float64(utf8.RuneCountInString(s)) < num(schema.Vals["minLength"]) {
			errs.Pushf("%s: must have at least %s character(s)", p, fmtNum(num(schema.Vals["minLength"])))
		}
		if schema.Get("visibleContent") == true && !core.IsProse(s) {
			errs.Push(p + ": must contain visible text without control or invisible characters")
		}
		if pattern, ok := schema.Vals["pattern"].(string); ok {
			re, err := compilePattern(pattern)
			if err != nil {
				panic("invalid pattern")
			}
			if !re.MatchString(s) {
				errs.Push(p + ": must match pattern " + core.Quote(pattern))
			}
		}
	}

	if n, ok := v.(core.Number); ok && schema.Has("minimum") && n.F < num(schema.Vals["minimum"]) {
		errs.Push(p + ": must be at least " + fmtNum(num(schema.Vals["minimum"])) + ", got " + fmtNum(n.F))
	}
}

// checkUnique reports a repeated array item, bounded in the size of each
// canonical key and of the set of them.
func checkUnique(arr []any, p string, errs *core.ErrList) {
	seen := map[string]bool{}
	setBytes := 0
	for i, item := range arr {
		key, size, err := canonicalKey(item)
		if err != nil {
			errs.Pushf("%s[%d]: %s", p, i, err.Error())
			return
		}
		if seen[key] {
			errs.Pushf("%s: items must be unique; duplicate at index %d", p, i)
			continue
		}
		if setBytes += size; setBytes > limitUniqueSetBytes {
			errs.Pushf("%s: canonical uniqueness set exceeds %d byte limit", p, limitUniqueSetBytes)
			return
		}
		seen[key] = true
	}
}

func validateDocument(findings any, schema *core.Object) []string {
	if schemaErrors := collectSchemaErrors(schema, "schema"); len(schemaErrors) > 0 {
		return schemaErrors
	}
	errs := collectUnchecked(findings, schema, "$")
	if errs.Len() < core.MaxErrors {
		errs.Push(collectFindingSemanticErrors(findings).Msgs...)
	}
	return errs.Msgs
}
