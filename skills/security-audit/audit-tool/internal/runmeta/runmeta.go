// Package runmeta reads the one field of run-metadata.json that the
// validators consult: execution_policy.
package runmeta

import (
	"errors"

	"audit-tool/internal/core"
)

// ErrMalformed reports metadata that is not a JSON object.
var ErrMalformed = errors.New("run metadata is not a JSON object")

// SourceOnly reports whether the run-metadata file at path declares
// execution_policy "source-only". Any other value, or none, is false. A
// failure to read the file is the error of core.ReadFile; text that is not a
// JSON object is ErrMalformed.
func SourceOnly(path string) (bool, error) {
	data, err := core.ReadFile(path, core.MaxInputBytes)
	if err != nil {
		return false, err
	}
	doc, err := core.Parse(data, core.Limits{})
	root, ok := doc.(*core.Object)
	if err != nil || !ok {
		return false, ErrMalformed
	}
	return root.Get("execution_policy") == "source-only", nil
}
