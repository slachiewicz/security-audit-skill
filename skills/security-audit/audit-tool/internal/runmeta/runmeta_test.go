package runmeta

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestSourceOnly(t *testing.T) {
	dir := t.TempDir()
	for _, c := range []struct {
		name, text string
		want       bool
		err        error
		format     bool // the error is a FormatError
	}{
		{"source-only", `{"execution_policy":"source-only"}`, true, nil, false},
		{"escaped spelling", `{"execution_policy":"source\u002donly"}`, true, nil, false},
		{"sandboxed", `{"execution_policy":"sandboxed-source-and-local-only"}`, false, nil, false},
		{"pending", `{"execution_policy":"pending"}`, false, nil, false},
		{"misspelled source-only", `{"execution_policy":"source_only"}`, false, nil, true},
		{"wrong case", `{"execution_policy":"Source-Only"}`, false, nil, true},
		{"empty string", `{"execution_policy":""}`, false, nil, true},
		{"unknown policy", `{"execution_policy":"anything"}`, false, nil, true},
		{"absent", `{}`, false, nil, false},
		{"other keys are free", `{"sandbox_controls":{"a":[1,2.5]},"note":null}`, false, nil, false},
		{"process records", `{"execution_policy":"source-only","process_deviations":[{"agent_id":"h-a","kind":"redelivery","reason":"result pasted"}],"verifier_batches":[{"agent_id":"v-1","phase":3,"fingerprints":["fp-a","fp-b"]}]}`, true, nil, false},
		{"deviations not an array", `{"process_deviations":{}}`, false, nil, true},
		{"deviation wrong kind", `{"process_deviations":[{"agent_id":"h-a","kind":"retry","reason":"x"}]}`, false, nil, true},
		{"deviation extra field", `{"process_deviations":[{"agent_id":"h-a","kind":"redelivery","reason":"x","n":1}]}`, false, nil, true},
		{"deviation missing reason", `{"process_deviations":[{"agent_id":"h-a","kind":"redelivery"}]}`, false, nil, true},
		{"deviation empty reason", `{"process_deviations":[{"agent_id":"h-a","kind":"redelivery","reason":""}]}`, false, nil, true},
		{"deviation bad agent", `{"process_deviations":[{"agent_id":"H A","kind":"redelivery","reason":"x"}]}`, false, nil, true},
		{"batches not an array", `{"verifier_batches":null}`, false, nil, true},
		{"batch phase 4", `{"verifier_batches":[{"agent_id":"v-1","phase":4,"fingerprints":["fp-a"]}]}`, false, nil, true},
		{"batch phase string", `{"verifier_batches":[{"agent_id":"v-1","phase":"3","fingerprints":["fp-a"]}]}`, false, nil, true},
		{"batch phase 3.0", `{"verifier_batches":[{"agent_id":"v-1","phase":3.0,"fingerprints":["fp-a"]}]}`, false, nil, true},
		{"batch of ten", `{"verifier_batches":[{"agent_id":"v-1","phase":5,"fingerprints":["fp-0","fp-1","fp-2","fp-3","fp-4","fp-5","fp-6","fp-7","fp-8","fp-9"]}]}`, false, nil, false},
		{"batch of eleven", `{"verifier_batches":[{"agent_id":"v-1","phase":3,"fingerprints":["fp-0","fp-1","fp-2","fp-3","fp-4","fp-5","fp-6","fp-7","fp-8","fp-9","fp-10"]}]}`, false, nil, true},
		{"empty batch", `{"verifier_batches":[{"agent_id":"v-1","phase":3,"fingerprints":[]}]}`, false, nil, true},
		{"repeated fingerprint", `{"verifier_batches":[{"agent_id":"v-1","phase":3,"fingerprints":["fp-a","fp-a"]}]}`, false, nil, true},
		{"bad fingerprint", `{"verifier_batches":[{"agent_id":"v-1","phase":3,"fingerprints":["-fp"]}]}`, false, nil, true},
		{"same agent both phases", `{"verifier_batches":[{"agent_id":"v-1","phase":3,"fingerprints":["fp-a"]},{"agent_id":"v-1","phase":5,"fingerprints":["fp-b","fp-a"]}]}`, false, nil, true},
		{"other agent in phase 5", `{"verifier_batches":[{"agent_id":"v-1","phase":3,"fingerprints":["fp-a"]},{"agent_id":"v-2","phase":5,"fingerprints":["fp-a"]}]}`, false, nil, false},
		{"repeated key", `{"execution_policy":"pending","execution_policy":"source-only"}`, false, nil, true},
		{"repeated key, same value", `{"execution_policy":"pending","execution_policy":"pending"}`, false, nil, true},
		{"repeated key elsewhere", `{"execution_policy":"source-only","a":{"k":1,"k":2}}`, false, nil, true},
		{"array policy", `{"execution_policy":["source-only"]}`, false, nil, true},
		{"null policy", `{"execution_policy":null}`, false, nil, true},
		{"number policy", `{"execution_policy":1}`, false, nil, true},
		{"object policy", `{"execution_policy":{}}`, false, nil, true},
		{"array", `[]`, false, ErrMalformed, false},
		{"null", `null`, false, ErrMalformed, false},
		{"truncated", `{"execution_policy"`, false, ErrMalformed, false},
		{"two values", `{} {}`, false, ErrMalformed, false},
		{"too deep", `{"a":` + strings.Repeat("[", 64) + strings.Repeat("]", 64) + `}`, false, ErrMalformed, false},
		{"too many fields", "{" + strings.Repeat(`"a":0,`, 1001) + `"b":0}`, false, ErrMalformed, false},
	} {
		path := filepath.Join(dir, "run-metadata.json")
		if err := os.WriteFile(path, []byte(c.text), 0o600); err != nil {
			t.Fatal(err)
		}
		got, err := SourceOnly(path)
		var format FormatError
		if got != c.want || (err != nil) != (c.err != nil || c.format) || (c.err != nil && !errors.Is(err, c.err)) || errors.As(err, &format) != c.format {
			t.Errorf("%s: got %v, %v", c.name, got, err)
		}
		if c.err != nil || c.format {
			if msg := Describe(err); !strings.HasPrefix(msg, "Failed to parse run metadata: ") {
				t.Errorf("%s: %s", c.name, msg)
			}
		}
	}
	_, err := SourceOnly(filepath.Join(dir, "missing.json"))
	if err == nil || errors.Is(err, ErrMalformed) || !strings.HasPrefix(Describe(err), "Failed to read run metadata: ") {
		t.Errorf("a missing file must be a read error, got %v", err)
	}
}
