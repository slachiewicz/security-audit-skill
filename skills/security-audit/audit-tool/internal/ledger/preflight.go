package ledger

import (
	"fmt"
	"strconv"
)

// Conservative bounds apply before parsing and again to the parsed document.
const (
	maxInputBytes    = 5 * 1024 * 1024
	maxUnits         = 10000
	maxListItems     = 1000
	maxObjectFields  = 1000
	maxNestingDepth  = 64
	maxPreflight     = 500000
	maxValidationErr = 100
	maxTextLength    = 4096
)

// jsonStructureError carries the message of a failed text preflight.
type jsonStructureError string

func (e jsonStructureError) Error() string { return string(e) }

type container struct {
	array    bool
	state    int
	items    int
	fields   int
	topLevel bool
}

const (
	stFirstValueOrEnd = iota
	stValue
	stCommaOrEnd
	stFirstKeyOrEnd
	stKey
	stColon
)

func isWS(c byte) bool { return c == ' ' || c == '\t' || c == '\r' || c == '\n' }

func isTokenDelimiter(c byte) bool {
	switch c {
	case ',', ':', '[', ']', '{', '}', '"':
		return true
	}
	return isWS(c)
}

// preflightJSONText applies the structural limits to the raw text without
// building the document, so hostile nesting never reaches the parser.
func preflightJSONText(s string) (err error) {
	var containers []container
	rootValue := true
	inString, escaped := false, false
	total := 0

	fail := func(msg string) { panic(jsonStructureError("input " + msg)) }
	defer func() {
		if r := recover(); r != nil {
			if e, ok := r.(jsonStructureError); ok {
				err = e
				return
			}
			panic(r)
		}
	}()

	cur := func() *container {
		if len(containers) == 0 {
			return nil
		}
		return &containers[len(containers)-1]
	}
	countValue := func() {
		total++
		if total > maxPreflight {
			fail(fmt.Sprintf("exceeds %d total value limit", maxPreflight))
		}
	}
	beginValue := func() {
		c := cur()
		switch {
		case c == nil:
			if !rootValue {
				fail("has malformed JSON structure")
			}
			rootValue = false
		case c.array:
			if c.state != stFirstValueOrEnd && c.state != stValue {
				fail("has malformed JSON array structure")
			}
			c.items++
			limit := maxListItems
			if c.topLevel {
				limit = maxUnits
			}
			if c.items > limit {
				if c.topLevel {
					fail(fmt.Sprintf("exceeds %d top-level unit limit", limit))
				}
				fail(fmt.Sprintf("exceeds %d item array limit", limit))
			}
			c.state = stCommaOrEnd
		default:
			if c.state != stValue {
				fail("has malformed JSON object structure")
			}
			c.state = stCommaOrEnd
		}
		countValue()
	}
	beginString := func() {
		c := cur()
		if c != nil && !c.array && (c.state == stFirstKeyOrEnd || c.state == stKey) {
			c.fields++
			if c.fields > maxObjectFields {
				fail(fmt.Sprintf("exceeds %d field object limit", maxObjectFields))
			}
			c.state = stColon
		} else {
			beginValue()
		}
		inString = true
	}
	beginContainer := func(array bool) {
		beginValue()
		if len(containers) >= maxNestingDepth {
			fail(fmt.Sprintf("exceeds nesting depth limit %d", maxNestingDepth))
		}
		if array {
			containers = append(containers, container{array: true, state: stFirstValueOrEnd, topLevel: len(containers) == 0})
		} else {
			containers = append(containers, container{state: stFirstKeyOrEnd})
		}
	}
	closeContainer := func(array bool) {
		c := cur()
		if c == nil || c.array != array {
			fail("has mismatched JSON containers")
		}
		var ok bool
		if array {
			ok = c.state == stFirstValueOrEnd || c.state == stCommaOrEnd
		} else {
			ok = c.state == stFirstKeyOrEnd || c.state == stCommaOrEnd
		}
		if !ok {
			kind := "object"
			if array {
				kind = "array"
			}
			fail("has malformed JSON " + kind + " structure")
		}
		containers = containers[:len(containers)-1]
	}

	for i := 0; i < len(s); i++ {
		c := s[i]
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
		if isWS(c) {
			continue
		}
		switch c {
		case '"':
			beginString()
		case '[':
			beginContainer(true)
		case '{':
			beginContainer(false)
		case ']':
			closeContainer(true)
		case '}':
			closeContainer(false)
		case ':':
			k := cur()
			if k == nil || k.array || k.state != stColon {
				fail("has malformed JSON object structure")
			}
			k.state = stValue
		case ',':
			k := cur()
			if k == nil || k.state != stCommaOrEnd {
				fail("has malformed JSON collection structure")
			}
			if k.array {
				k.state = stValue
			} else {
				k.state = stKey
			}
		default:
			beginValue()
			for i+1 < len(s) && !isTokenDelimiter(s[i+1]) {
				i++
			}
		}
	}

	if inString {
		fail("has an unterminated JSON string")
	}
	if len(containers) > 0 {
		fail("has truncated JSON structure")
	}
	if rootValue {
		fail("has no JSON value")
	}
	return nil
}

// errorList caps and escapes validation messages like createErrorList.
type errorList struct{ msgs []string }

func (e *errorList) push(messages ...string) {
	remaining := maxValidationErr - len(e.msgs)
	if remaining <= 0 {
		return
	}
	if len(messages) > remaining {
		messages = messages[:remaining]
	}
	for _, m := range messages {
		e.msgs = append(e.msgs, escapeUnsafeDiagnostic(m))
	}
}

func (e *errorList) pushf(format string, args ...any) { e.push(fmt.Sprintf(format, args...)) }

func (e *errorList) len() int { return len(e.msgs) }

// preflightDocument walks the parsed document iteratively and applies the
// same limits again, so a document built in memory is bounded too.
func preflightDocument(root any) []string {
	errs := &errorList{}
	type frame struct {
		value    any
		depth    int
		location string
	}
	stack := []frame{{root, 0, "$"}}
	visited := 0
	for len(stack) > 0 {
		f := stack[len(stack)-1]
		stack = stack[:len(stack)-1]
		visited++
		if visited > maxPreflight {
			errs.pushf("$: exceeds %d total values", maxPreflight)
			return errs.msgs
		}
		switch t := f.value.(type) {
		case []any:
			if f.depth >= maxNestingDepth {
				errs.pushf("%s: exceeds nesting depth limit %d", f.location, maxNestingDepth)
				return errs.msgs
			}
			limit := maxListItems
			if f.location == "$" {
				limit = maxUnits
			}
			if len(t) > limit {
				errs.pushf("%s: exceeds %d entries", f.location, limit)
				return errs.msgs
			}
			for i := len(t) - 1; i >= 0; i-- {
				stack = append(stack, frame{t[i], f.depth + 1, f.location + "[" + strconv.Itoa(i) + "]"})
			}
		case *object:
			if f.depth >= maxNestingDepth {
				errs.pushf("%s: exceeds nesting depth limit %d", f.location, maxNestingDepth)
				return errs.msgs
			}
			keys := t.jsKeys()
			if len(keys) > maxObjectFields {
				errs.pushf("%s: exceeds %d object fields", f.location, maxObjectFields)
				return errs.msgs
			}
			for i := len(keys) - 1; i >= 0; i-- {
				stack = append(stack, frame{t.vals[keys[i]], f.depth + 1, f.location + "{" + strconv.Itoa(i) + "}"})
			}
		}
	}
	return errs.msgs
}
