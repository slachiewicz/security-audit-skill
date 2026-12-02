package runmeta

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
)

func TestSourceOnly(t *testing.T) {
	dir := t.TempDir()
	for _, c := range []struct {
		name, text string
		want       bool
		err        error
	}{
		{"source-only", `{"execution_policy":"source-only"}`, true, nil},
		{"escaped spelling", `{"execution_policy":"source-only"}`, true, nil},
		{"repeated key keeps the last", `{"execution_policy":"pending","execution_policy":"source-only"}`, true, nil},
		{"sandboxed", `{"execution_policy":"sandboxed-source-and-local-only"}`, false, nil},
		{"pending", `{"execution_policy":"pending"}`, false, nil},
		{"absent", `{}`, false, nil},
		{"not a string", `{"execution_policy":["source-only"]}`, false, nil},
		{"array", `[]`, false, ErrMalformed},
		{"null", `null`, false, ErrMalformed},
		{"truncated", `{"execution_policy"`, false, ErrMalformed},
		{"two values", `{} {}`, false, ErrMalformed},
	} {
		path := filepath.Join(dir, "run-metadata.json")
		if err := os.WriteFile(path, []byte(c.text), 0o600); err != nil {
			t.Fatal(err)
		}
		got, err := SourceOnly(path)
		if got != c.want || !errors.Is(err, c.err) {
			t.Errorf("%s: got %v, %v", c.name, got, err)
		}
	}
	if _, err := SourceOnly(filepath.Join(dir, "missing.json")); err == nil || errors.Is(err, ErrMalformed) {
		t.Errorf("a missing file must be a read error, got %v", err)
	}
}
