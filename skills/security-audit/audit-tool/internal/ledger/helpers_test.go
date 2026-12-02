package ledger

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

type M = map[string]any
type A = []any

func marshal(v any) []byte {
	var b bytes.Buffer
	enc := json.NewEncoder(&b)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(v); err != nil {
		panic(err)
	}
	return bytes.TrimRight(b.Bytes(), "\n")
}

func defaultRefs() M {
	return M{
		"surface":      "src/router.ts#POST /users/:id",
		"boundary":     "src/authz.ts#requireOwner",
		"subsystem":    "packages/api",
		"attack_class": "ATTACK-CLASSES.md#Access control",
	}
}

func coverageID(refs M) string {
	parts := []string{}
	for _, f := range []string{"surface", "boundary", "subsystem", "attack_class", "lifecycle"} {
		if v, ok := refs[f]; ok {
			parts = append(parts, encodeCanonicalRef(v.(string)))
		}
	}
	return strings.Join(parts, "::")
}

func unit(over M) M {
	refs, ok := over["canonical_refs"].(M)
	if !ok {
		refs = defaultRefs()
	}
	u := M{
		"coverage_id":                 coverageID(refs),
		"canonical_refs":              refs,
		"surface":                     "Update-user route",
		"boundary":                    "Object ownership",
		"subsystem":                   "API",
		"attack_class":                "Access control",
		"starting_paths":              A{"src/router.ts", "src/authz.ts"},
		"ordinary_attack_class_block": "ATTACK-CLASSES.md#Access control",
		"selected_companion_blocks":   A{},
		"excluded_blocks":             A{M{"block": "WEB-PROTOCOL-AND-AUTH.md#Cache behavior", "reason": "The route is not cached."}},
		"prior_status":                "new",
		"attempts":                    A{},
		"wave":                        1,
		"status":                      "planned",
		"agent_id":                    nil,
		"reviewed_paths":              A{},
		"local_checks":                A{},
		"result_fingerprints":         A{},
		"unresolved":                  A{},
	}
	for k, v := range over {
		if v == deleted {
			delete(u, k)
		} else {
			u[k] = v
		}
	}
	u["canonical_refs"] = refs
	return u
}

const deleted = "\x00deleted"

func sourceCheck(agent string, over ...M) M {
	c := M{
		"agent_id":       agent,
		"reviewed_paths": A{"src/router.ts"},
		"invariant":      "The route checks object ownership.",
		"method":         "source",
		"result":         "The owner check applies before the update.",
		"artifact":       nil,
	}
	for _, o := range over {
		for k, v := range o {
			c[k] = v
		}
	}
	return c
}

func localCheck(agent string, over ...M) M {
	base := M{
		"method":   "local",
		"result":   "The bounded fixture accepted the other owner's object.",
		"artifact": "agents/" + agent + "/artifacts/result.txt",
	}
	return sourceCheck(agent, append([]M{base}, over...)...)
}

func archivedAttempt(over ...M) M {
	a := M{
		"wave":                1,
		"status":              "blocked",
		"agent_id":            "hunter-1",
		"reviewed_paths":      A{"src/router.ts"},
		"local_checks":        A{sourceCheck("hunter-1")},
		"result_fingerprints": A{},
		"unresolved":          A{"The deployed policy is unavailable."},
		"reassignment_reason": "The critic found an unchecked parallel path.",
	}
	for _, o := range over {
		for k, v := range o {
			a[k] = v
		}
	}
	return a
}

func ledgerOf(units ...M) []byte {
	arr := make(A, len(units))
	for i, u := range units {
		arr[i] = u
	}
	return marshal(arr)
}

// runValidate runs validate-ledger on contents and returns status, stdout, stderr.
func runValidateBytes(t testing.TB, contents []byte) (int, string, string) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "coverage-ledger.json")
	if err := os.WriteFile(path, contents, 0o600); err != nil {
		t.Fatal(err)
	}
	return runValidateFile(path)
}

func runValidateFile(path string) (int, string, string) {
	var out, errb bytes.Buffer
	code := Run("validate-ledger", []string{path}, nil, &out, &errb)
	return code, out.String(), errb.String()
}

// errorsOf returns the validation errors of a document, failing on a
// preflight or syntax failure.
func errorsOf(t *testing.T, contents []byte) []string {
	t.Helper()
	_, errs, fail := checkText(string(contents))
	if fail != "" {
		t.Fatalf("unexpected failure: %s", fail)
	}
	return errs
}

func anyContains(errs []string, sub string) bool {
	for _, e := range errs {
		if strings.Contains(e, sub) {
			return true
		}
	}
	return false
}
