// Package runmeta reads the one field of run-metadata.json that the
// validators consult: execution_policy.
package runmeta

import (
	"encoding/json"
	"errors"
)

// ErrMalformed reports metadata that is not a JSON object.
var ErrMalformed = errors.New("run metadata is not a JSON object")

// SourceOnly reports whether the run-metadata file at path declares
// execution_policy "source-only". Any other value, or none, is false. read
// opens the file with the caller's safe file opening and returns its text; a
// failure to read, or text that is not a JSON object, is an error.
func SourceOnly(path string, read func(string) (string, error)) (bool, error) {
	text, err := read(path)
	if err != nil {
		return false, err
	}
	var doc map[string]json.RawMessage
	if err := json.Unmarshal([]byte(text), &doc); err != nil || doc == nil {
		return false, ErrMalformed
	}
	raw, ok := doc["execution_policy"]
	if !ok {
		return false, nil
	}
	var policy string
	if err := json.Unmarshal(raw, &policy); err != nil {
		return false, nil
	}
	return policy == "source-only", nil
}
