package runmeta

import (
	"errors"
	"testing"
)

func TestSourceOnly(t *testing.T) {
	read := func(text string) func(string) (string, error) {
		return func(string) (string, error) { return text, nil }
	}
	for _, c := range []struct {
		name, text string
		want       bool
		err        error
	}{
		{"source-only", `{"execution_policy":"source-only"}`, true, nil},
		{"sandboxed", `{"execution_policy":"sandboxed-source-and-local-only"}`, false, nil},
		{"pending", `{"execution_policy":"pending"}`, false, nil},
		{"absent", `{}`, false, nil},
		{"not a string", `{"execution_policy":["source-only"]}`, false, nil},
		{"array", `[]`, false, ErrMalformed},
		{"null", `null`, false, ErrMalformed},
		{"truncated", `{"execution_policy"`, false, ErrMalformed},
	} {
		got, err := SourceOnly("run-metadata.json", read(c.text))
		if got != c.want || !errors.Is(err, c.err) {
			t.Errorf("%s: got %v, %v", c.name, got, err)
		}
	}
	boom := errors.New("boom")
	if _, err := SourceOnly("x", func(string) (string, error) { return "", boom }); !errors.Is(err, boom) {
		t.Errorf("read error not returned: %v", err)
	}
}
