package findings

import (
	"errors"
	"fmt"
	"math"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
)

const (
	limitInputBytes        = 5 * 1024 * 1024
	limitNestingDepth      = 64
	limitArrayItems        = 1000
	limitCanonicalKeyBytes = 1024 * 1024
	limitUniqueSetBytes    = 5 * 1024 * 1024
	limitValidationErrors  = 100
)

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

// errList is an error list that caps its length and escapes what it keeps.
type errList struct{ msgs []string }

func (e *errList) len() int { return len(e.msgs) }

func (e *errList) push(msgs ...string) {
	remaining := limitValidationErrors - len(e.msgs)
	if remaining <= 0 {
		return
	}
	if len(msgs) > remaining {
		msgs = msgs[:remaining]
	}
	for _, m := range msgs {
		e.msgs = append(e.msgs, escapeUnsafeDiagnosticCharacters(m))
	}
}

func safeQuote(v *value) string {
	var serialized string
	switch {
	case v != nil && v.kind == kindString:
		units := toUTF16(v.s)
		clipped := v.s
		if len(units) > maxDiagnosticStringLength {
			clipped = fromUTF16(units[:maxDiagnosticStringLength]) + "..."
		}
		serialized = quote(clipped)
	case v != nil && v.kind == kindNull:
		serialized = "null"
	case v != nil && v.kind == kindBool:
		serialized = strconv.FormatBool(v.b)
	case v != nil && v.kind == kindNumber && !math.IsInf(v.n, 0) && !math.IsNaN(v.n):
		serialized = jsNumber(v.n)
	default:
		serialized = `"<` + typeOf(v) + `>"`
	}
	return escapeUnsafeDiagnosticCharacters(serialized)
}

func safeQuoteString(s string) string { return safeQuote(&value{kind: kindString, s: s}) }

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
	return base + "[" + safeQuoteString(key) + "]"
}

func deepEqual(left, right *value) bool {
	if left == right {
		return true
	}
	if left == nil || right == nil || typeOf(left) != typeOf(right) {
		return false
	}
	switch left.kind {
	case kindNull:
		return true
	case kindBool:
		return left.b == right.b
	case kindNumber:
		return left.n == right.n
	case kindString:
		return left.s == right.s
	case kindArray:
		if len(left.arr) != len(right.arr) {
			return false
		}
		for i := range left.arr {
			if !deepEqual(left.arr[i], right.arr[i]) {
				return false
			}
		}
		return true
	}
	if len(left.keys) != len(right.keys) {
		return false
	}
	for _, key := range left.keys {
		if !right.has(key) || !deepEqual(left.props[key], right.props[key]) {
			return false
		}
	}
	return true
}

func hasVisibleProse(s string) bool {
	return hasValidUnicodeScalarValues(s) && hasVisibleContent(s)
}

var errCanonicalKeyTooLarge = errors.New("canonical key exceeds " + strconv.Itoa(limitCanonicalKeyBytes) + " byte limit")

// canonicalKey is the order-independent encoding used to compare values for
// uniqueness, bounded to limitCanonicalKeyBytes.
func canonicalKey(v *value) (string, int, error) {
	var b strings.Builder
	bytes := 0
	appendChunk := func(chunk string) error {
		bytes += len(chunk)
		if bytes > limitCanonicalKeyBytes {
			return errCanonicalKeyTooLarge
		}
		b.WriteString(chunk)
		return nil
	}
	var encode func(item *value) error
	encode = func(item *value) error {
		switch item.kind {
		case kindNull:
			return appendChunk("null")
		case kindString:
			return appendChunk("string:" + quote(item.s))
		case kindNumber:
			return appendChunk("number:" + jsNumber(item.n))
		case kindBool:
			return appendChunk("boolean:" + strconv.FormatBool(item.b))
		case kindArray:
			if err := appendChunk("array:["); err != nil {
				return err
			}
			for i, entry := range item.arr {
				if i > 0 {
					if err := appendChunk(","); err != nil {
						return err
					}
				}
				if err := encode(entry); err != nil {
					return err
				}
			}
			return appendChunk("]")
		}
		if err := appendChunk("object:{"); err != nil {
			return err
		}
		keys := append([]string(nil), item.keys...)
		sort.SliceStable(keys, func(i, j int) bool { return compareUTF16(keys[i], keys[j]) < 0 })
		for i, key := range keys {
			if i > 0 {
				if err := appendChunk(","); err != nil {
					return err
				}
			}
			if err := appendChunk(quote(key)); err != nil {
				return err
			}
			if err := appendChunk(":"); err != nil {
				return err
			}
			if err := encode(item.props[key]); err != nil {
				return err
			}
		}
		return appendChunk("}")
	}
	if err := encode(v); err != nil {
		return "", 0, err
	}
	return b.String(), bytes, nil
}

func collectDataLimitErrors(root *value, location string) []string {
	type entry struct {
		v     *value
		loc   string
		depth int
	}
	depth := 0
	if root.isObject() || root.isArray() {
		depth = 1
	}
	stack := []entry{{root, location, depth}}
	seen := map[*value]bool{}
	for len(stack) > 0 {
		cur := stack[len(stack)-1]
		stack = stack[:len(stack)-1]
		if !cur.v.isObject() && !cur.v.isArray() {
			continue
		}
		if cur.depth > limitNestingDepth {
			return []string{escapeUnsafeDiagnosticCharacters(fmt.Sprintf("%s: exceeds %d level nesting depth limit", cur.loc, limitNestingDepth))}
		}
		if seen[cur.v] {
			return []string{escapeUnsafeDiagnosticCharacters(cur.loc + ": input must not contain repeated or cyclic object references")}
		}
		seen[cur.v] = true
		if cur.v.isArray() {
			if len(cur.v.arr) > limitArrayItems {
				return []string{escapeUnsafeDiagnosticCharacters(fmt.Sprintf("%s: exceeds %d item array limit", cur.loc, limitArrayItems))}
			}
			for i := len(cur.v.arr) - 1; i >= 0; i-- {
				if child := cur.v.arr[i]; child.isObject() || child.isArray() {
					stack = append(stack, entry{child, fmt.Sprintf("%s[%d]", cur.loc, i), cur.depth + 1})
				}
			}
			continue
		}
		for i := len(cur.v.keys) - 1; i >= 0; i-- {
			key := cur.v.keys[i]
			if child := cur.v.props[key]; child.isObject() || child.isArray() {
				stack = append(stack, entry{child, propertyPath(cur.loc, key), cur.depth + 1})
			}
		}
	}
	return nil
}

var patternCache sync.Map

// compilePattern compiles a schema pattern with Go's RE2 engine; the schema's
// own pattern is in the subset the two dialects share.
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

func collectSchemaErrors(schema *value, location string) []string {
	errs := &errList{}
	var check func(node *value, p string)
	check = func(node *value, p string) {
		if !node.isObject() {
			errs.push(p + ": schema must be an object")
			return
		}
		for _, key := range node.keys {
			if !supportedKeywords[key] {
				errs.push(p + ": unsupported schema keyword " + safeQuoteString(key))
			}
		}
		if node.has("$comment") && !node.props["$comment"].isString() {
			errs.push(p + ".$comment: expected string")
		}
		if node.has("description") && !node.props["description"].isString() {
			errs.push(p + ".description: expected string")
		}
		if node.has("type") {
			t := node.props["type"]
			if !t.isString() || !supportedTypes[t.s] {
				errs.push(p + ".type: unsupported type " + safeQuote(t))
			}
		}
		if node.has("properties") {
			props := node.props["properties"]
			if !props.isObject() {
				errs.push(p + ".properties: expected object")
			} else {
				for _, key := range props.keys {
					check(props.props[key], propertyPath(p+".properties", key))
				}
			}
		}
		if node.has("required") {
			req := node.props["required"]
			allStrings := req.isArray()
			if allStrings {
				for _, item := range req.arr {
					if !item.isString() {
						allStrings = false
					}
				}
			}
			if !allStrings {
				errs.push(p + ".required: expected an array of strings")
			} else {
				unique := map[string]bool{}
				for _, item := range req.arr {
					unique[item.s] = true
				}
				if len(unique) != len(req.arr) {
					errs.push(p + ".required: entries must be unique")
				}
			}
		}
		if node.has("additionalProperties") && node.props["additionalProperties"].kind != kindBool {
			errs.push(p + ".additionalProperties: only boolean values are supported")
		}
		if node.has("enum") {
			enum := node.props["enum"]
			if !enum.isArray() || len(enum.arr) == 0 {
				errs.push(p + ".enum: expected a non-empty array")
			} else {
				seen := map[string]bool{}
				for _, item := range enum.arr {
					key, _, err := canonicalKey(item)
					if err != nil {
						errs.push(p + ".enum: " + err.Error())
						break
					}
					if seen[key] {
						errs.push(p + ".enum: entries must be unique")
						break
					}
					seen[key] = true
				}
			}
		}
		if node.has("items") {
			check(node.props["items"], p+".items")
		}
		for _, keyword := range []string{"minItems", "minLength"} {
			if node.has(keyword) {
				item := node.props[keyword]
				if !item.isInteger() || item.n < 0 {
					errs.push(p + "." + keyword + ": expected a non-negative integer")
				}
			}
		}
		if node.has("minimum") {
			item := node.props["minimum"]
			if item.kind != kindNumber || math.IsInf(item.n, 0) {
				errs.push(p + ".minimum: expected a finite number")
			}
		}
		if node.has("pattern") {
			pattern := node.props["pattern"]
			if !pattern.isString() {
				errs.push(p + ".pattern: expected string")
			} else if _, err := compilePattern(pattern.s); err != nil {
				errs.push(p + ".pattern: invalid regular expression")
			}
		}
		if node.has("uniqueItems") && node.props["uniqueItems"].kind != kindBool {
			errs.push(p + ".uniqueItems: expected boolean")
		}
		if node.has("visibleContent") {
			item := node.props["visibleContent"]
			if item.kind != kindBool {
				errs.push(p + ".visibleContent: expected boolean")
			} else if item.b && !node.get("type").isStringEqual("string") {
				errs.push(p + `.visibleContent: requires type "string"`)
			}
		}
		if node.has("oneOf") {
			branches := node.props["oneOf"]
			if !branches.isArray() || len(branches.arr) == 0 {
				errs.push(p + ".oneOf: expected a non-empty array")
			} else {
				for i, branch := range branches.arr {
					check(branch, fmt.Sprintf("%s.oneOf[%d]", p, i))
				}
			}
		}
	}
	check(schema, location)
	return errs.msgs
}

type discriminator struct {
	key   string
	value *value
}

func findDiscriminator(schema *value) *discriminator {
	if !schema.has("properties") || !schema.props["properties"].isObject() {
		return nil
	}
	props := schema.props["properties"]
	for _, key := range props.keys {
		sub := props.props[key]
		if sub.isObject() && sub.has("const") {
			return &discriminator{key, sub.props["const"]}
		}
	}
	return nil
}

// narrowByEnum picks, among branches that share a discriminator value, the
// ones whose single-value enum property equals the value's own. When none does,
// the value names no branch and every candidate stays.
func narrowByEnum(v *value, branches []*value, candidates []int) []int {
	if len(candidates) < 2 {
		return candidates
	}
	var narrowed []int
	for _, i := range candidates {
		props := branches[i].get("properties")
		if !props.isObject() {
			continue
		}
		for _, key := range props.keys {
			enum := props.props[key].get("enum")
			if enum.isArray() && len(enum.arr) == 1 && v.has(key) && deepEqual(v.props[key], enum.arr[0]) {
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
func commonErrors(results []*errList, indexes []int) []string {
	var common []string
	for _, msg := range results[indexes[0]].msgs {
		inAll := true
		for _, i := range indexes[1:] {
			found := false
			for _, other := range results[i].msgs {
				if other == msg {
					found = true
					break
				}
			}
			inAll = inAll && found
		}
		if inAll {
			common = append(common, msg)
		}
	}
	return common
}

func collectUnchecked(v, schema *value, p string) *errList {
	errs := &errList{}
	validate(v, schema, p, errs)
	return errs
}

func validate(v, schema *value, p string, errs *errList) {
	if errs.len() >= limitValidationErrors {
		return
	}
	if schema.has("oneOf") {
		branches := schema.props["oneOf"].arr
		results := make([]*errList, len(branches))
		var passing []int
		for i, branch := range branches {
			results[i] = collectUnchecked(v, branch, p)
			if results[i].len() == 0 {
				passing = append(passing, i)
			}
		}
		if len(passing) != 1 {
			errs.push(fmt.Sprintf("%s: must match exactly one schema in oneOf; matched %d", p, len(passing)))
			if len(passing) == 0 && v.isObject() {
				var matching []int
				for i, branch := range branches {
					if d := findDiscriminator(branch); d != nil && v.has(d.key) && deepEqual(v.props[d.key], d.value) {
						matching = append(matching, i)
					}
				}
				matching = narrowByEnum(v, branches, matching)
				switch {
				case len(matching) == 1:
					errs.push(results[matching[0]].msgs...)
				case len(matching) > 1:
					errs.push(commonErrors(results, matching)...)
				}
			}
		}
	}

	if schema.has("const") && !deepEqual(v, schema.props["const"]) {
		errs.push(p + ": must equal " + safeQuote(schema.props["const"]) + ", got " + safeQuote(v))
	}
	if schema.has("enum") {
		matched := false
		for _, allowed := range schema.props["enum"].arr {
			if deepEqual(v, allowed) {
				matched = true
				break
			}
		}
		if !matched {
			parts := make([]string, 0, len(schema.props["enum"].arr))
			for _, allowed := range schema.props["enum"].arr {
				parts = append(parts, safeQuote(allowed))
			}
			errs.push(p + ": invalid value " + safeQuote(v) + " (expected one of " + strings.Join(parts, ", ") + ")")
		}
	}

	if schema.has("type") {
		want := schema.props["type"].s
		if typeOf(v) != want && !(want == "integer" && typeOf(v) == "number" && v.isInteger()) {
			errs.push(fmt.Sprintf("%s: expected %s, got %s", p, want, typeOf(v)))
			return
		}
	}

	if v.isObject() {
		if schema.has("required") {
			for _, req := range schema.props["required"].arr {
				if !v.has(req.s) {
					errs.push(p + ": missing required field " + safeQuote(req))
				}
			}
		}
		for _, key := range v.keys {
			if schema.has("properties") && schema.props["properties"].has(key) {
				validate(v.props[key], schema.props["properties"].props[key], propertyPath(p, key), errs)
			} else if schema.has("additionalProperties") && schema.props["additionalProperties"].kind == kindBool && !schema.props["additionalProperties"].b {
				errs.push(p + ": unexpected field " + safeQuoteString(key))
			}
		}
	}

	if v.isArray() {
		if schema.has("minItems") && float64(len(v.arr)) < schema.props["minItems"].n {
			errs.push(fmt.Sprintf("%s: must have at least %s item(s), got %d", p, jsNumber(schema.props["minItems"].n), len(v.arr)))
		}
		if schema.has("uniqueItems") && schema.props["uniqueItems"].kind == kindBool && schema.props["uniqueItems"].b {
			seen := map[string]bool{}
			setBytes := 0
			for i, item := range v.arr {
				key, size, err := canonicalKey(item)
				if err != nil {
					errs.push(fmt.Sprintf("%s[%d]: %s", p, i, err.Error()))
					break
				}
				if seen[key] {
					errs.push(fmt.Sprintf("%s: items must be unique; duplicate at index %d", p, i))
					continue
				}
				setBytes += size
				if setBytes > limitUniqueSetBytes {
					errs.push(fmt.Sprintf("%s: canonical uniqueness set exceeds %d byte limit", p, limitUniqueSetBytes))
					break
				}
				seen[key] = true
			}
		}
		if schema.has("items") {
			for i, item := range v.arr {
				validate(item, schema.props["items"], fmt.Sprintf("%s[%d]", p, i), errs)
			}
		}
	}

	if v != nil && v.kind == kindString {
		if schema.has("minLength") && float64(codePointLength(v.s)) < schema.props["minLength"].n {
			errs.push(fmt.Sprintf("%s: must have at least %s character(s)", p, jsNumber(schema.props["minLength"].n)))
		}
		if visible := schema.get("visibleContent"); visible != nil && visible.kind == kindBool && visible.b {
			if !hasValidUnicodeScalarValues(v.s) {
				errs.push(p + ": must contain only valid Unicode scalar values")
			} else if !hasVisibleContent(v.s) {
				errs.push(p + ": must contain a visible character")
			}
		}
		if schema.has("pattern") {
			re, err := compilePattern(schema.props["pattern"].s)
			if err != nil {
				panic("invalid pattern")
			}
			if !re.MatchString(v.s) {
				errs.push(p + ": must match pattern " + quote(schema.props["pattern"].s))
			}
		}
	}

	if v != nil && v.kind == kindNumber && schema.has("minimum") && v.n < schema.props["minimum"].n {
		errs.push(p + ": must be at least " + jsNumber(schema.props["minimum"].n) + ", got " + jsNumber(v.n))
	}
}

// collect validates v against schema after the data limits, as the reference
// validator's collect does.
func collect(v, schema *value, p string) []string {
	if limit := collectDataLimitErrors(v, p); len(limit) > 0 {
		return limit
	}
	return collectUnchecked(v, schema, p).msgs
}

func validateDocument(findings, schema *value) []string {
	if schemaErrors := collectSchemaErrors(schema, "schema"); len(schemaErrors) > 0 {
		return schemaErrors
	}
	if limit := collectDataLimitErrors(findings, "$"); len(limit) > 0 {
		return limit
	}
	errs := collectUnchecked(findings, schema, "$")
	if errs.len() < limitValidationErrors {
		errs.push(collectFindingSemanticErrors(findings).msgs...)
	}
	return errs.msgs
}
