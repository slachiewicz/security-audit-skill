// Package runmeta reads the fields of run-metadata.json that the validators
// consult: execution_policy, and the shape of process_deviations and
// verifier_batches.
package runmeta

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"slices"
	"strconv"

	"audit-tool/internal/core"
)

// ErrMalformed reports metadata that is not a JSON object.
var ErrMalformed = errors.New("run metadata is not a JSON object")

// FormatError reports metadata that parses as an object but is not usable: a
// repeated key, an execution_policy that is not one of the known strings, or a
// malformed process_deviations or verifier_batches record. Its text is safe to
// print.
type FormatError string

func (e FormatError) Error() string { return string(e) }

// parseLimits bound the document while it is parsed, like the other inputs.
var parseLimits = core.Limits{Depth: 64, Items: 1000, Fields: 1000, Values: 500000}

// FromFlag is SourceOnly for the file the named flag of a parsed fs gives, or
// false when the flag was not given. On an empty value or unusable metadata it
// prints usage or the reason to stderr, and ok is false.
func FromFlag(fs *flag.FlagSet, name string, stderr io.Writer, usage string) (sourceOnly, ok bool) {
	given := false
	fs.Visit(func(f *flag.Flag) { given = given || f.Name == name })
	if !given {
		return false, true
	}
	path := fs.Lookup(name).Value.String()
	if path == "" {
		fmt.Fprint(stderr, usage)
		return false, false
	}
	sourceOnly, err := SourceOnly(path)
	if err != nil {
		fmt.Fprintln(stderr, Describe(err))
		return false, false
	}
	return sourceOnly, true
}

// SourceOnly reports whether the run-metadata file at path declares
// execution_policy "source-only". It also checks process_deviations and
// verifier_batches, whose bad shape is a FormatError. "pending", "sandboxed-source-and-local-only",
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
	if err := checkProcessRecords(root); err != nil {
		return false, err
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

// maxBatch is the largest number of records one verifier may take.
const maxBatch = 10

// checkProcessRecords checks process_deviations and verifier_batches when
// present: each a list of objects with exactly the documented fields, phase 3
// or 5, 1 to 10 distinct fingerprints per batch, and no fingerprint in both a
// Phase 3 and a Phase 5 batch of one agent.
func checkProcessRecords(root *core.Object) error {
	if v := root.Get("process_deviations"); v != core.Undefined {
		list, ok := v.([]any)
		if !ok {
			return FormatError("$.process_deviations: expected an array")
		}
		for i, e := range list {
			at := "$.process_deviations[" + strconv.Itoa(i) + "]"
			o, err := exactObject(e, at, "agent_id", "kind", "reason")
			if err != nil {
				return err
			}
			if !core.IsSafeAgentID(o.Get("agent_id")) {
				return FormatError(at + ".agent_id: expected a canonical lowercase agent ID")
			}
			if o.Get("kind") != "redelivery" {
				return FormatError(at + ".kind: expected \"redelivery\"")
			}
			if !core.IsVisibleText(o.Get("reason"), 4096) {
				return FormatError(at + ".reason: expected nonempty visible text")
			}
		}
	}
	v := root.Get("verifier_batches")
	if v == core.Undefined {
		return nil
	}
	list, ok := v.([]any)
	if !ok {
		return FormatError("$.verifier_batches: expected an array")
	}
	// phases[agent][fingerprint] is the phase that lists it.
	phases := map[string]map[string]string{}
	for i, e := range list {
		at := "$.verifier_batches[" + strconv.Itoa(i) + "]"
		o, err := exactObject(e, at, "agent_id", "phase", "fingerprints")
		if err != nil {
			return err
		}
		agent, ok := o.Get("agent_id").(string)
		if !ok || !core.IsSafeAgentID(agent) {
			return FormatError(at + ".agent_id: expected a canonical lowercase agent ID")
		}
		n, _ := o.Get("phase").(core.Number)
		if n.Raw != "3" && n.Raw != "5" {
			return FormatError(at + ".phase: expected 3 or 5")
		}
		fps, ok := o.Get("fingerprints").([]any)
		if !ok || len(fps) == 0 || len(fps) > maxBatch {
			return FormatError(at + ".fingerprints: expected an array of 1 to " + strconv.Itoa(maxBatch) + " fingerprints")
		}
		seen := map[string]bool{}
		for j, f := range fps {
			fp, ok := f.(string)
			if !ok || !core.IsFingerprint(fp) || seen[fp] {
				return FormatError(at + ".fingerprints[" + strconv.Itoa(j) + "]: expected a distinct fingerprint")
			}
			seen[fp] = true
			if phases[agent] == nil {
				phases[agent] = map[string]string{}
			}
			if prior, ok := phases[agent][fp]; ok && prior != n.Raw {
				return FormatError(at + ": agent " + strconv.Quote(agent) + " verifies fingerprint " + strconv.Quote(fp) + " in both Phase 3 and Phase 5")
			}
			phases[agent][fp] = n.Raw
		}
	}
	return nil
}

// exactObject returns v as an object that has exactly the given keys.
func exactObject(v any, at string, keys ...string) (*core.Object, error) {
	o, ok := v.(*core.Object)
	if !ok {
		return nil, FormatError(at + ": expected an object")
	}
	for _, k := range keys {
		if !o.Has(k) {
			return nil, FormatError(at + ": missing field " + strconv.Quote(k))
		}
	}
	if len(o.Keys) != len(keys) {
		for _, k := range o.Keys {
			if !slices.Contains(keys, k) {
				return nil, FormatError(at + ": unexpected field " + strconv.Quote(k))
			}
		}
	}
	return o, nil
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
