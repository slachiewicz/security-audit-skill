// Package runmeta reads the one field of run-metadata.json that the
// validators consult: execution_policy.
package runmeta

import (
	"errors"

	"audit-tool/internal/core"
)

// ErrMalformed reports metadata that is not a JSON object.
var ErrMalformed = errors.New("run metadata is not a JSON object")

// FormatError reports metadata that parses as an object but is not usable: a
// repeated key, or an execution_policy that is not a string. Its text is safe
// to print.
type FormatError string

func (e FormatError) Error() string { return string(e) }

// parseLimits bound the document while it is parsed, like the other inputs.
var parseLimits = core.Limits{Depth: 64, Items: 1000, Fields: 1000, Values: 500000}

// SourceOnly reports whether the run-metadata file at path declares
// execution_policy "source-only". "pending", "sandboxed-source-and-local-only",
// or no execution_policy is false; any other string is a FormatError, so a
// misspelling fails closed. A failure to read the file is the error of
// core.ReadFile; text that is not a JSON object, or exceeds the limits, is
// ErrMalformed; a repeated key or an execution_policy of another type is a
// FormatError.
func SourceOnly(path string) (bool, error) {
	data, err := core.ReadFile(path, core.MaxInputBytes)
	if err != nil {
		return false, err
	}
	doc, err := core.Parse(data, parseLimits)
	root, ok := doc.(*core.Object)
	if err != nil || !ok {
		return false, ErrMalformed
	}
	if loc, key, dup := core.FirstDuplicate(root); dup {
		return false, FormatError(core.DuplicateMessage(loc, key))
	}
	policy := root.Get("execution_policy")
	if policy == core.Undefined {
		return false, nil
	}
	s, ok := policy.(string)
	if !ok {
		return false, FormatError("$.execution_policy: expected a string, got " + core.TypeName(policy))
	}
	switch s {
	case "source-only":
		return true, nil
	case "pending", "sandboxed-source-and-local-only":
		return false, nil
	}
	return false, FormatError("$.execution_policy: expected \"pending\", \"source-only\", or \"sandboxed-source-and-local-only\"")
}

// Describe is the one-line message for an error of SourceOnly.
func Describe(err error) string {
	var format FormatError
	switch {
	case errors.Is(err, ErrMalformed):
		return "Failed to parse run metadata: expected a JSON object"
	case errors.As(err, &format):
		return "Failed to parse run metadata: " + string(format)
	}
	return "Failed to read run metadata: " + core.ReadReason(err)
}
