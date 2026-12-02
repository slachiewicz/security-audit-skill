package findings

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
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

func runFile(path string) (int, string, string) {
	var stdout, stderr bytes.Buffer
	status := Run("validate-findings", []string{path}, nil, &stdout, &stderr)
	return status, stdout.String(), stderr.String()
}

func mustParse(t *testing.T, text string) *value {
	t.Helper()
	v, err := parseJSON(text)
	if err != nil {
		t.Fatalf("parse %q: %v", text, err)
	}
	return v
}

func skillSchema(t *testing.T) *value {
	t.Helper()
	schema, err := loadSchema()
	if err != nil {
		t.Fatal(err)
	}
	return schema
}

func errorsFor(t *testing.T, doc any) []string {
	t.Helper()
	return validateDocument(mustParse(t, string(marshal(doc))), skillSchema(t))
}

func anyContains(messages []string, want string) bool {
	for _, m := range messages {
		if strings.Contains(m, want) {
			return true
		}
	}
	return false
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
	if schema.get("type").s != "array" {
		t.Fatal("schema is not an array")
	}
	branches := schema.get("items").get("oneOf")
	if len(branches.arr) != 4 {
		t.Fatalf("got %d branches", len(branches.arr))
	}
	for i, want := range []string{"confirmed", "confirmed", "needs_validation", "rejected"} {
		if got := branches.arr[i].get("properties").get("verdict").get("const").s; got != want {
			t.Fatalf("branch %d verdict %q, want %q", i, got, want)
		}
	}
	// The two confirmed branches split on the evidence basis, and each carries
	// only the proof field of its own basis.
	local, source := branches.arr[0], branches.arr[1]
	if got := local.get("properties").get("evidence_basis").get("enum"); len(got.arr) != 1 || got.arr[0].s != "local" {
		t.Fatal("first confirmed branch must accept only evidence_basis local")
	}
	if got := source.get("properties").get("evidence_basis").get("enum"); len(got.arr) != 1 || got.arr[0].s != "source" {
		t.Fatal("second confirmed branch must accept only evidence_basis source")
	}
	if !local.get("properties").has("execution") || local.get("properties").has("source_proof") || !requiredField(local, "execution") || requiredField(local, "source_proof") {
		t.Fatal("local branch must require execution and have no source_proof property")
	}
	if !source.get("properties").has("source_proof") || source.get("properties").has("execution") || !requiredField(source, "source_proof") || requiredField(source, "execution") {
		t.Fatal("source branch must require source_proof and have no execution property")
	}
	confirmedSchema := branches.arr[0].get("properties")
	if v := confirmedSchema.get("title").get("visibleContent"); v == nil || !v.b {
		t.Fatal("title must require visible content")
	}
	payloadItems := confirmedSchema.get("execution").get("properties").get("payloads").get("items")
	if payloadItems.has("minLength") || payloadItems.has("visibleContent") {
		t.Fatal("payload strings must stay exact")
	}
	if confirmedSchema.get("remediation").get("properties").get("code_changes").get("items").get("properties").get("fixed_code").has("minLength") {
		t.Fatal("replacement code must stay exact")
	}
}

func requiredField(branch *value, name string) bool {
	for _, r := range branch.get("required").arr {
		if r.s == name {
			return true
		}
	}
	return false
}

// TestBasisPairingIsInTheSchema applies the schema alone, without the
// semantic rules, so the pairing holds even if the Go messages are removed.
func TestBasisPairingIsInTheSchema(t *testing.T) {
	schema := skillSchema(t)
	parse := func(f obj) *value {
		raw, err := json.Marshal([]any{f})
		if err != nil {
			t.Fatal(err)
		}
		v, err := parseJSON(string(raw))
		if err != nil {
			t.Fatal(err)
		}
		return v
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

func TestAcceptsAndRejectsDocuments(t *testing.T) {
	if got := errorsFor(t, []any{}); len(got) != 0 {
		t.Fatal(got)
	}
	if got := errorsFor(t, []any{confirmed(), needsValidation(), rejected()}); len(got) != 0 {
		t.Fatal(got)
	}
	if got := errorsFor(t, producerShaped()); len(got) != 0 {
		t.Fatal(got)
	}
}

func TestPreservesLoneSurrogateStrings(t *testing.T) {
	v := mustParse(t, `["\ud800","\udc00","\ud83d\ude00","\ud83d\u0041","a\udc00\ud800b"]`)
	want := []string{"\xed\xa0\x80", "\xed\xb0\x80", "\U0001F600", "\xed\xa0\xbdA", "a\xed\xb0\x80\xed\xa0\x80b"}
	for i, w := range want {
		if v.arr[i].s != w {
			t.Fatalf("string %d is %q, want %q", i, v.arr[i].s, w)
		}
	}
	if got := toUTF16(v.arr[4].s); len(got) != 4 || got[1] != 0xDC00 || got[2] != 0xD800 {
		t.Fatalf("units %x", got)
	}
}

func TestQuotesInputDerivedControlsInDirectValuesAndPaths(t *testing.T) {
	finding := confirmed()
	tracePtr(finding, 0)["kind"] = "invalid-" + terminalControlPayload
	sub(finding, "execution")["extra-"+terminalControlPayload] = "value"

	cyclic := &value{kind: kindObject, props: map[string]*value{}}
	key := "path-" + terminalControlPayload
	cyclic.keys = []string{key}
	cyclic.props[key] = cyclic

	output := strings.Join(errorsFor(t, []any{finding}), "\n") + "\n" +
		strings.Join(collect(cyclic, mustParse(t, `{"type":"object"}`), "$input"), "\n")
	for _, escaped := range []string{`\u001b`, `\u0007`, `\u0085`, `\u202e`, `\u034f`, `\ufe0f`} {
		if !strings.Contains(output, escaped) {
			t.Errorf("missing escaped diagnostic %s in\n%s", escaped, output)
		}
	}
	for _, raw := range []string{"\x1b", "\x07", "\u0085", "\u202e", "\u034f", "\ufe0f"} {
		if strings.Contains(output, raw) {
			t.Errorf("raw control %q in output", raw)
		}
	}
	if !strings.Contains(output, "repeated or cyclic object references") {
		t.Errorf("cycle not reported:\n%s", output)
	}
}

func TestSafeQuoteClipsAtUTF16Units(t *testing.T) {
	s := strings.Repeat("x", 255) + "\U0001F600tail"
	got := safeQuoteString(s)
	if want := `"` + strings.Repeat("x", 255) + `\ud83d..."`; got != want {
		t.Fatalf("got %s", got)
	}
	if got := safeQuoteString(strings.Repeat("y", 256)); got != `"`+strings.Repeat("y", 256)+`"` {
		t.Fatal("a 256-unit string is not clipped")
	}
}

func TestJSNumber(t *testing.T) {
	cases := map[float64]string{
		0: "0", 1: "1", -1: "-1", 1.5: "1.5", 100: "100", 1e21: "1e+21", 1e20: "100000000000000000000",
		1.5e-7: "1.5e-7", 1e-7: "1e-7", 0.000001: "0.000001", 123456789012345680000: "123456789012345680000",
		0.1: "0.1", 1.7976931348623157e308: "1.7976931348623157e+308", 5e-324: "5e-324", 123.456: "123.456",
		-1e21: "-1e+21", 4294967295: "4294967295", 1e300: "1e+300",
	}
	for in, want := range cases {
		if got := jsNumber(in); got != want {
			t.Errorf("jsNumber(%v) = %q, want %q", in, got, want)
		}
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

func TestOwnPropertiesOnly(t *testing.T) {
	schema := mustParse(t, `{"type":"object","properties":{"constructor":{"type":"string"}},"required":["constructor"],"additionalProperties":false}`)
	if !anyContains(collect(mustParse(t, `{}`), schema, "$data"), "missing required") {
		t.Fatal("an absent own property must be reported missing")
	}
	if got := collect(mustParse(t, `{"constructor":"x"}`), schema, "$data"); len(got) != 0 {
		t.Fatal(got)
	}
}

func TestStructuredUniquenessAtTheArrayLimit(t *testing.T) {
	var unique strings.Builder
	unique.WriteString("[")
	for i := 0; i < limitArrayItems; i++ {
		if i > 0 {
			unique.WriteString(",")
		}
		unique.WriteString(`{"id":` + itoa(i) + `,"label":"` + itoa(i) + `"}`)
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

func itoa(i int) string { return jsNumber(float64(i)) }

func TestBoundsCanonicalKeysAndSetStorage(t *testing.T) {
	schema := mustParse(t, `{"type":"array","uniqueItems":true}`)
	over := `["` + strings.Repeat("x", limitCanonicalKeyBytes+1) + `"]`
	if got := collect(mustParse(t, over), schema, "$data"); !anyContains(got, "canonical key exceeds") {
		t.Fatal(got)
	}
	var items []string
	for i := 0; i < 6; i++ {
		items = append(items, `"`+itoa(i)+strings.Repeat("x", limitUniqueSetBytes/6)+`"`)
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
		{`{"additionalProperties":{}}`, "only boolean values"},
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
		{`{"$comment":1}`, "$.comment"[:0] + ".$comment: expected string"},
		{`{"description":1}`, ".description: expected string"},
		{`{"pattern":1}`, ".pattern: expected string"},
		{`{"properties":{"a b":1}}`, `schema.properties["a b"]: schema must be an object`},
	}
	for _, c := range cases {
		if got := collectSchemaErrors(mustParse(t, c.schema), "schema"); !anyContains(got, c.want) {
			t.Errorf("%s: %v lacks %q", c.schema, got, c.want)
		}
	}
	if got := validateDocument(mustParse(t, `[]`), mustParse(t, `{"type":"array","maxItems":1}`)); len(got) == 0 {
		t.Fatal("an unsupported keyword must fail validation")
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
		{`{"type":"integer"}`, `1e30`, ""},
		{`{"minimum":5}`, `4`, "must be at least 5, got 4"},
		{`{"minItems":2}`, `[1]`, "must have at least 2 item(s), got 1"},
		{`{"minLength":2}`, `"\ud83d\ude00"`, "must have at least 2 character(s)"},
		{`{"minLength":2}`, `"\ud800\ud800"`, ""},
		{`{"pattern":"^a+$"}`, `"b"`, `must match pattern "^a+$"`},
		{`{"type":"object","required":["a"],"additionalProperties":false}`, `{"b":1}`, `unexpected field "b"`},
		{`{"type":"string","visibleContent":true}`, `"\u200b"`, "must contain a visible character"},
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

func TestSourcePaths(t *testing.T) {
	for _, bad := range []string{"/etc/passwd", "../x", "a//b", `C:\x`, "a:b", "a\x00b", "CON", "a/nul.txt", "a /b", "a./b", "a/b.", "a/b ", "~x", "", "a/cloc\u212a$"} {
		if isSafeRelativeSourcePath(&value{kind: kindString, s: bad}) {
			t.Errorf("%q accepted", bad)
		}
	}
	for _, good := range []string{"a", "src/a.c", "src/日本語/x.go", "a/b/c", "a/.hidden", "src/com10", "src/lpt0"} {
		if !isSafeRelativeSourcePath(&value{kind: kindString, s: good}) {
			t.Errorf("%q rejected", good)
		}
	}
	if isSafeRelativeSourcePath(&value{kind: kindNumber, n: 1}) || isSafeRelativeSourcePath(nil) {
		t.Error("a non-string must be rejected")
	}
}

func TestUnicodeClassBoundaries(t *testing.T) {
	invisible := []rune{0, 0x20, 0x85, 0xA0, 0xAD, 0x34F, 0x200B, 0x2028, 0x2060, 0xFE0F, 0xFEFF, 0xE0001, 0x3000}
	for _, r := range invisible {
		if hasVisibleContent(string(r)) {
			t.Errorf("U+%04X counted as visible", r)
		}
	}
	for _, r := range []rune{'a', 0xE9, 0x4E00, 0x1F600, 0x1D173 - 1} {
		if !hasVisibleContent(string(r)) {
			t.Errorf("U+%04X counted as invisible", r)
		}
	}
	if got := escapeUnsafeDiagnosticCharacters("a\u001b\u202e\U000e0001\ud7ff"); got != `a\u001b\u202e\u{e0001}`+"\ud7ff" {
		t.Fatalf("got %q", got)
	}
}

func TestInputBoundariesAndStatusLines(t *testing.T) {
	var stdout, stderr bytes.Buffer
	if status := Run("validate-findings", nil, nil, &stdout, &stderr); status != 1 || !strings.HasPrefix(stderr.String(), "Usage: audit-tool validate-findings") {
		t.Fatalf("usage: %d %q", status, stderr.String())
	}
	stderr.Reset()
	if status := Run("validate-findings", []string{""}, nil, &stdout, &stderr); status != 1 || !strings.HasPrefix(stderr.String(), "Usage:") {
		t.Fatalf("empty path: %d %q", status, stderr.String())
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

func TestParserKeyHandling(t *testing.T) {
	v := mustParse(t, `{"a":1,"b":2,"a":3,"10":0,"2":0,"__proto__":5,"4294967295":0,"4294967294":0}`)
	if got := strings.Join(v.keys, ","); got != "2,10,4294967294,a,b,__proto__,4294967295" {
		t.Fatalf("key order %s", got)
	}
	if v.props["a"].n != 3 {
		t.Fatal("the last duplicate key must win")
	}
	for _, bad := range []string{``, `01`, `[1,]`, `{"a":1,}`, "\ufeff1", `"\x"`, "[\"\t\"]", `1e`, `-`, `+1`, `nul`, `[] 1`} {
		if _, err := parseJSON(bad); err == nil {
			t.Errorf("%q parsed", bad)
		}
	}
}

func TestEvidenceBasisPairing(t *testing.T) {
	proof := confirmedSource()["source_proof"]
	exec := confirmed()["execution"]
	cases := []struct {
		name   string
		doc    obj
		wanted []string // substrings that must appear; nil means the record is valid
	}{
		{"local with execution", confirmed(), nil},
		{"source with proof", confirmedSource(), nil},
		{"local with proof and no execution", func() obj {
			f := confirmed()
			delete(f, "execution")
			f["source_proof"] = proof
			return f
		}(), []string{"requires a visible execution observed_result", `evidence_basis "local" must not contain "source_proof"`}},
		{"source with execution and no proof", func() obj {
			f := confirmedSource()
			delete(f, "source_proof")
			f["execution"] = exec
			return f
		}(), []string{`evidence_basis "source" requires "source_proof"`, `evidence_basis "source" must not contain "execution"`}},
		{"local with both", func() obj { f := confirmed(); f["source_proof"] = proof; return f }(),
			[]string{`evidence_basis "local" must not contain "source_proof"`}},
		{"source with both", func() obj { f := confirmedSource(); f["execution"] = exec; return f }(),
			[]string{`evidence_basis "source" must not contain "execution"`}},
		{"missing basis", func() obj { f := confirmed(); delete(f, "evidence_basis"); return f }(),
			[]string{`missing required field "evidence_basis"`}},
		{"invalid basis", func() obj { f := confirmed(); f["evidence_basis"] = "model"; return f }(),
			[]string{"evidence_basis: invalid value"}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			got := errorsFor(t, []any{c.doc})
			if c.wanted == nil {
				if len(got) != 0 {
					t.Fatalf("want valid, got %v", got)
				}
				return
			}
			for _, want := range c.wanted {
				if !anyContains(got, want) {
					t.Errorf("missing %q in %v", want, got)
				}
			}
		})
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
	for name, content := range map[string]string{"not json": "{", "array": "[]", "null": "null", "number": "3"} {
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
