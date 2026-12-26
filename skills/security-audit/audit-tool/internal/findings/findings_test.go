package findings

import (
	"audit-tool/internal/core"
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"
)

func materialize(t *testing.T, f fixture) string {
	t.Helper()
	dir := t.TempDir()
	if f.setup != nil {
		return f.setup(t, dir)
	}
	path := filepath.Join(dir, "findings.json")
	if err := os.WriteFile(path, f.data, 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func runFile(path string) (int, string, string) { return runWithMetadata(path) }

func mustParse(t *testing.T, text string) any {
	t.Helper()
	v, err := core.Parse([]byte(text), core.Limits{})
	if err != nil {
		t.Fatalf("parse %q: %v", text, err)
	}
	return v
}

// collect validates v against schema, as validateDocument does after the
// schema check.
func collect(v, schema any, p string) []string { return collectUnchecked(v, schema, p).Msgs }

func skillSchema(t *testing.T) *core.Object {
	t.Helper()
	schema, err := loadSchema()
	if err != nil {
		t.Fatal(err)
	}
	return schema
}

func anyContains(messages []string, want string) bool {
	return slices.ContainsFunc(messages, func(m string) bool { return strings.Contains(m, want) })
}

func TestFixtures(t *testing.T) {
	for _, f := range fixtureList {
		t.Run(f.name, func(t *testing.T) {
			status, stdout, stderr := runFile(materialize(t, f))
			output := stdout + stderr
			if status != f.wantExit {
				t.Fatalf("exit %d, want %d\n%s", status, f.wantExit, truncate(output))
			}
			if !strings.Contains(output, f.wantErr) {
				t.Fatalf("output lacks %q\n%s", f.wantErr, truncate(output))
			}
			for _, raw := range []string{"\x1b", "\x07", "\u0085", "\u202e", "\u034f", "\ufe0f"} {
				if strings.Contains(output, raw) {
					t.Fatalf("raw control %q reached the output\n%s", raw, truncate(output))
				}
			}
			if strings.Contains(output, "panic") || strings.Contains(output, "goroutine") {
				t.Fatalf("output looks like a crash\n%s", truncate(output))
			}
		})
	}
}

func truncate(s string) string {
	if len(s) > 2000 {
		return s[:2000] + "..."
	}
	return s
}

func TestSchemaShape(t *testing.T) {
	schema := skillSchema(t)
	if get(schema, "type") != "array" {
		t.Fatal("schema is not an array")
	}
	branches := get(get(schema, "items"), "oneOf").([]any)
	if len(branches) != 4 {
		t.Fatalf("got %d branches", len(branches))
	}
	for i, want := range []string{"confirmed", "confirmed", "needs_validation", "rejected"} {
		if got := get(get(get(branches[i], "properties"), "verdict"), "const"); got != want {
			t.Fatalf("branch %d verdict %q, want %q", i, got, want)
		}
	}
	// The two confirmed branches split on the evidence basis, and each carries
	// only the proof field of its own basis.
	local, source := branches[0], branches[1]
	if got, _ := get(get(get(local, "properties"), "evidence_basis"), "enum").([]any); len(got) != 1 || got[0] != "local" {
		t.Fatal("first confirmed branch must accept only evidence_basis local")
	}
	if got, _ := get(get(get(source, "properties"), "evidence_basis"), "enum").([]any); len(got) != 1 || got[0] != "source" {
		t.Fatal("second confirmed branch must accept only evidence_basis source")
	}
	if !has(get(local, "properties"), "execution") || has(get(local, "properties"), "source_proof") || !requiredField(local, "execution") || requiredField(local, "source_proof") {
		t.Fatal("local branch must require execution and have no source_proof property")
	}
	if !has(get(source, "properties"), "source_proof") || has(get(source, "properties"), "execution") || !requiredField(source, "source_proof") || requiredField(source, "execution") {
		t.Fatal("source branch must require source_proof and have no execution property")
	}
	confirmedSchema := get(branches[0], "properties")
	if get(get(confirmedSchema, "title"), "visibleContent") != true {
		t.Fatal("title must require visible content")
	}
	payloadItems := get(get(get(get(confirmedSchema, "execution"), "properties"), "payloads"), "items")
	if has(payloadItems, "minLength") || has(payloadItems, "visibleContent") {
		t.Fatal("payload strings must stay exact")
	}
	if has(get(get(get(get(get(confirmedSchema, "remediation"), "properties"), "code_changes"), "items"), "properties"), "fixed_code") && has(get(get(get(get(get(get(confirmedSchema, "remediation"), "properties"), "code_changes"), "items"), "properties"), "fixed_code"), "minLength") {
		t.Fatal("replacement code must stay exact")
	}
}

func requiredField(branch any, name string) bool {
	required, _ := get(branch, "required").([]any)
	return slices.Contains(required, any(name))
}

// TestBasisPairingIsInTheSchema applies the schema alone, without the
// semantic rules, so the pairing holds even if the Go messages are removed.
func TestBasisPairingIsInTheSchema(t *testing.T) {
	schema := skillSchema(t)
	parse := func(f obj) any {
		raw, err := json.Marshal([]any{f})
		if err != nil {
			t.Fatal(err)
		}
		return mustParse(t, string(raw))
	}
	local, source := confirmed(), confirmedSource()
	withProof := confirmed()
	withProof["source_proof"] = source["source_proof"]
	withExecution := confirmedSource()
	withExecution["execution"] = local["execution"]
	noExecution := confirmed()
	delete(noExecution, "execution")
	noProof := confirmedSource()
	delete(noProof, "source_proof")
	for name, f := range map[string]obj{"local": local, "source": source} {
		if errs := collect(parse(f), schema, "$"); len(errs) != 0 {
			t.Errorf("%s basis rejected by the schema: %v", name, errs)
		}
	}
	for name, f := range map[string]obj{
		"local with source_proof":  withProof,
		"source with execution":    withExecution,
		"local without execution":  noExecution,
		"source without the proof": noProof,
	} {
		if errs := collect(parse(f), schema, "$"); len(errs) == 0 {
			t.Errorf("%s accepted by the schema alone", name)
		}
	}
}

func TestEmbeddedSchemaMatchesSkillRoot(t *testing.T) {
	root, err := os.ReadFile(filepath.Join("..", "..", "..", "report-schema.json"))
	if os.IsNotExist(err) {
		t.Skip("skill report-schema.json not present")
	}
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(root, schemaJSON) {
		t.Fatal("internal/findings/report-schema.json differs from the skill's report-schema.json; copy it over")
	}
}

func TestOneOfRequiresExactlyOnePassingBranch(t *testing.T) {
	two := collect(mustParse(t, `"value"`), mustParse(t, `{"oneOf":[{"type":"string"},{"minLength":1}]}`), "$test")
	if !anyContains(two, "matched 2") {
		t.Fatal(two)
	}
	none := collect(mustParse(t, `7`), mustParse(t, `{"oneOf":[{"type":"string"},{"minimum":10}]}`), "$test")
	if !anyContains(none, "matched 0") {
		t.Fatal(none)
	}
}

func TestStructuredUniquenessAtTheArrayLimit(t *testing.T) {
	var unique strings.Builder
	unique.WriteString("[")
	for i := 0; i < limitArrayItems; i++ {
		if i > 0 {
			unique.WriteString(",")
		}
		unique.WriteString(`{"id":` + strconv.Itoa(i) + `,"label":"` + strconv.Itoa(i) + `"}`)
	}
	unique.WriteString("]")
	schema := mustParse(t, `{"type":"array","uniqueItems":true}`)
	if got := collect(mustParse(t, unique.String()), schema, "$data"); len(got) != 0 {
		t.Fatal(got)
	}
	dup := strings.TrimSuffix(unique.String(), `{"id":999,"label":"999"}]`) + `{"label":"0","id":0}]`
	if got := collect(mustParse(t, dup), schema, "$data"); !anyContains(got, "duplicate at index 999") {
		t.Fatal(got)
	}
}

func TestBoundsCanonicalKeysAndSetStorage(t *testing.T) {
	schema := mustParse(t, `{"type":"array","uniqueItems":true}`)
	over := `["` + strings.Repeat("x", limitCanonicalKeyBytes+1) + `"]`
	if got := collect(mustParse(t, over), schema, "$data"); !anyContains(got, "canonical key exceeds") {
		t.Fatal(got)
	}
	var items []string
	for i := 0; i < 6; i++ {
		items = append(items, `"`+strconv.Itoa(i)+strings.Repeat("x", limitUniqueSetBytes/6)+`"`)
	}
	if got := collect(mustParse(t, "["+strings.Join(items, ",")+"]"), schema, "$data"); !anyContains(got, "canonical uniqueness set exceeds") {
		t.Fatal(got)
	}
}

func TestSchemaKeywordChecks(t *testing.T) {
	cases := []struct{ schema, want string }{
		{`{"type":"string","format":"uuid"}`, "format"},
		{`{"type":"string","pattern":"["}`, "regular expression"},
		{`{"type":"string","visibleContent":"yes"}`, "expected boolean"},
		{`{"type":"array","visibleContent":true}`, "requires type"},
		{`[]`, "schema must be an object"},
		{`{"type":"nope"}`, "unsupported type"},
		{`{"type":[1]}`, `"<array>"`},
		{`{"properties":[]}`, "expected object"},
		{`{"required":[1]}`, "expected an array of strings"},
		{`{"required":["a","a"]}`, "entries must be unique"},
		{`{"additionalProperties":{}}`, "expected boolean"},
		{`{"enum":[]}`, "non-empty array"},
		{`{"enum":[1,1]}`, "entries must be unique"},
		{`{"enum":[{"a":1,"b":2},{"b":2,"a":1}]}`, "entries must be unique"},
		{`{"minItems":-1}`, "non-negative integer"},
		{`{"minLength":1.5}`, "non-negative integer"},
		{`{"minimum":"1"}`, "finite number"},
		{`{"minimum":1e999}`, "finite number"},
		{`{"uniqueItems":1}`, "expected boolean"},
		{`{"oneOf":[]}`, "non-empty array"},
		{`{"oneOf":[1]}`, "oneOf[0]: schema must be an object"},
		{`{"$comment":1}`, ".$comment: expected string"},
		{`{"description":1}`, ".description: expected string"},
		{`{"pattern":1}`, ".pattern: expected string"},
		{`{"properties":{"a b":1}}`, `schema.properties["a b"]: schema must be an object`},
	}
	for _, c := range cases {
		if got := collectSchemaErrors(mustParse(t, c.schema), "schema"); !anyContains(got, c.want) {
			t.Errorf("%s: %v lacks %q", c.schema, got, c.want)
		}
	}
	if got := collectSchemaErrors(mustParse(t, `{"type":"array","maxItems":1}`), "schema"); len(got) == 0 {
		t.Fatal("an unsupported keyword must be reported")
	}
	if got := collectSchemaErrors(skillSchema(t), "schema"); len(got) != 0 {
		t.Fatal(got)
	}
}

func TestValidatorKeywords(t *testing.T) {
	cases := []struct{ schema, data, want string }{
		{`{"const":"a"}`, `"b"`, `must equal "a", got "b"`},
		{`{"enum":["a",1,null]}`, `"b"`, `invalid value "b" (expected one of "a", 1, null)`},
		{`{"type":"integer"}`, `1.5`, "expected integer, got number"},
		{`{"type":"integer"}`, `1e30`, "expected integer, got number"},
		{`{"type":"integer"}`, `1.0`, "expected integer, got number"},
		{`{"type":"integer"}`, `10e-1`, "expected integer, got number"},
		{`{"type":"integer"}`, `-1`, "expected integer, got number"},
		{`{"type":"integer"}`, `9007199254740992`, "expected integer, got number"},
		{`{"type":"integer"}`, `9007199254740991`, ""},
		{`{"minimum":5}`, `4`, "must be at least 5, got 4"},
		{`{"minItems":2}`, `[1]`, "must have at least 2 item(s), got 1"},
		{`{"minLength":2}`, `"\ud83d\ude00"`, "must have at least 2 character(s)"},
		{`{"pattern":"^a+$"}`, `"b"`, `must match pattern "^a+$"`},
		{`{"type":"object","required":["a"],"additionalProperties":false}`, `{"b":1}`, `unexpected field "b"`},
		{`{"type":"string","visibleContent":true}`, `"\u200b"`, "must contain visible text without control or invisible characters"},
		{`{"type":"boolean"}`, `null`, "expected boolean, got null"},
		{`{"type":"object","additionalProperties":false}`, `{"a b":1,"c":2}`, `unexpected field "a b"`},
	}
	for _, c := range cases {
		got := collect(mustParse(t, c.data), mustParse(t, c.schema), "$")
		switch {
		case c.want == "" && len(got) != 0:
			t.Errorf("%s on %s: %v", c.schema, c.data, got)
		case c.want != "" && !anyContains(got, c.want):
			t.Errorf("%s on %s: %v lacks %q", c.schema, c.data, got, c.want)
		}
	}
}

func TestInputBoundariesAndStatusLines(t *testing.T) {
	var stdout, stderr bytes.Buffer
	if status := Run("validate-findings", nil, nil, &stdout, &stderr); status != 1 || !strings.HasPrefix(stderr.String(), "Usage: audit-tool validate-findings") {
		t.Fatalf("usage: %d %q", status, stderr.String())
	}
	for name, args := range map[string][]string{
		"empty path":      {""},
		"two paths":       {"a.json", "b.json"},
		"flag after path": {"findings.json", "-run-metadata", "meta.json"},
	} {
		stderr.Reset()
		if status := Run("validate-findings", args, nil, &stdout, &stderr); status != 1 || !strings.HasPrefix(stderr.String(), "Usage:") {
			t.Fatalf("%s: %d %q", name, status, stderr.String())
		}
	}
}

func TestHostileInputsFinishQuickly(t *testing.T) {
	start := time.Now()
	for _, f := range fixtureList {
		switch f.name {
		case "amplified-output", "oversized-input", "uniqueness-set-over-limit", "uniqueness-key-over-limit":
			runFile(materialize(t, f))
		}
	}
	if elapsed := time.Since(start); elapsed > 20*time.Second {
		t.Fatalf("hostile inputs took %s", elapsed)
	}
}

func writeJSONFile(t *testing.T, dir, name string, doc any) string {
	t.Helper()
	p := filepath.Join(dir, name)
	if err := os.WriteFile(p, marshal(doc), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

func runWithMetadata(args ...string) (int, string, string) {
	var stdout, stderr bytes.Buffer
	status := Run("validate-findings", args, nil, &stdout, &stderr)
	return status, stdout.String(), stderr.String()
}

func TestRunMetadataExecutionPolicy(t *testing.T) {
	dir := t.TempDir()
	sourceRecord := confirmedSource()
	sourceRecord["fingerprint"] = "src-handler-missing-check-source"
	findings := writeJSONFile(t, dir, "findings.json", []any{confirmed(), sourceRecord})
	sourceOnly := writeJSONFile(t, dir, "source-only.json", obj{"execution_policy": "source-only"})
	sandboxed := writeJSONFile(t, dir, "sandboxed.json", obj{"execution_policy": "sandboxed-source-and-local-only"})
	pending := writeJSONFile(t, dir, "pending.json", obj{"execution_policy": "pending", "sandbox_controls": nil})
	localOnly := writeJSONFile(t, dir, "local-only.json", []any{confirmed()})
	sourceFindings := writeJSONFile(t, dir, "source-findings.json", []any{sourceRecord, needsValidation(), rejected()})

	status, _, stderr := runWithMetadata("-run-metadata", sourceOnly, findings)
	if status != 1 || !strings.Contains(stderr, "$[0].evidence_basis: a source-only run cannot confirm from a local reproduction") || strings.Contains(stderr, "$[1]") {
		t.Errorf("source-only: %d %q", status, stderr)
	}
	if status, _, stderr := runWithMetadata("-run-metadata", sourceOnly, localOnly); status != 1 || !strings.Contains(stderr, "source-only run") {
		t.Errorf("source-only, local record alone: %d %q", status, stderr)
	}
	if status, stdout, stderr := runWithMetadata("-run-metadata", sourceOnly, sourceFindings); status != 0 || stdout != "PASS: 3 findings valid\n" || stderr != "" {
		t.Errorf("source-only, source records: %d %q %q", status, stdout, stderr)
	}
	for name, meta := range map[string]string{"sandboxed": sandboxed, "pending": pending} {
		if status, stdout, stderr := runWithMetadata("-run-metadata", meta, findings); status != 0 || stdout != "PASS: 2 findings valid\n" || stderr != "" {
			t.Errorf("%s: %d %q %q", name, status, stdout, stderr)
		}
	}
	if status, _, _ := runWithMetadata(findings); status != 0 {
		t.Errorf("no flag: %d", status)
	}
}

func TestRunMetadataFailures(t *testing.T) {
	dir := t.TempDir()
	findings := writeJSONFile(t, dir, "findings.json", []any{confirmedSource()})
	bad := map[string]string{
		"missing":   filepath.Join(dir, "missing.json"),
		"directory": dir,
	}
	for name, content := range map[string]string{
		"not json": "{", "array": "[]", "null": "null", "number": "3",
		"repeated key": `{"execution_policy":"source-only","execution_policy":"source-only"}`, "policy array": `{"execution_policy":["source-only"]}`, "policy null": `{"execution_policy":null}`,
	} {
		p := filepath.Join(dir, name+".json")
		if err := os.WriteFile(p, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
		bad[name] = p
	}
	link := filepath.Join(dir, "link.json")
	good := writeJSONFile(t, dir, "good.json", obj{"execution_policy": "source-only"})
	if err := os.Symlink(good, link); err == nil {
		bad["symlink"] = link
	}
	for name, meta := range bad {
		status, stdout, stderr := runWithMetadata("-run-metadata", meta, findings)
		if status != 1 || stdout != "" || !strings.Contains(stderr, "run metadata") {
			t.Errorf("%s: %d %q %q", name, status, stdout, stderr)
		}
	}
	if status, _, _ := runWithMetadata("-run-metadata", good); status != 1 {
		t.Errorf("flag without a findings file: %d", status)
	}
}

func TestRunMetadataFlagMustNotBeEmpty(t *testing.T) {
	dir := t.TempDir()
	findings := writeJSONFile(t, dir, "findings.json", []any{confirmedSource()})
	meta := writeJSONFile(t, dir, "run-metadata.json", obj{"execution_policy": "source-only"})
	for _, c := range []struct {
		name string
		args []string
		exit int
		want string
	}{
		{"omitted", []string{findings}, 0, "PASS"},
		{"valid file", []string{"-run-metadata", meta, findings}, 0, "PASS"},
		{"empty with equals", []string{"-run-metadata=", findings}, 1, "Usage:"},
		{"empty argument", []string{"-run-metadata", "", findings}, 1, "Usage:"},
	} {
		t.Run(c.name, func(t *testing.T) {
			status, stdout, stderr := runWithMetadata(c.args...)
			if status != c.exit || !strings.Contains(stdout+stderr, c.want) {
				t.Errorf("exit %d stdout %q stderr %q", status, stdout, stderr)
			}
		})
	}
}
