package findings

import (
	"audit-tool/internal/core"
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

type obj = map[string]any

// Placeholders for strings Go's encoder cannot carry: a lone surrogate escape.
var placeholders = map[string]string{
	"{{HI}}": `\ud800`,
	"{{LO}}": `\udc00`,
}

func marshal(v any) []byte {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(v); err != nil {
		panic(err)
	}
	out := bytes.TrimRight(buf.Bytes(), "\n")
	for token, escape := range placeholders {
		out = bytes.ReplaceAll(out, []byte(token), []byte(escape))
	}
	return out
}

const terminalControlPayload = "\u001b\u0007\u0085\u202e\u034f\ufe0f"

func source(kind, file string, line int) obj {
	return obj{"kind": kind, "file": file, "line": line, "scope": "handle", "description": "Attacker data reaches the operation."}
}

func evidence(file string, line int) obj {
	return obj{"file": file, "line": line, "description": "The source performs the operation without the required check."}
}

func confirmed() obj {
	return obj{
		"verdict":           "confirmed",
		"fingerprint":       "src-handler-missing-check",
		"title":             "Missing ownership check",
		"description":       "An attacker can reach an operation without the intended ownership check.",
		"root_cause":        "handle omits the ownership check before changing the object.",
		"intended_behavior": "Only the object's owner can change it.",
		"trace":             []any{source("entrypoint", "src/handler.c", 10), source("propagation", "src/model.c", 20), source("sink", "src/store.c", 30)},
		"evidence":          []any{evidence("src/handler.c", 10)},
		"conditions":        []any{},
		"evidence_basis":    "local",
		"execution": obj{
			"attacker_perspective": "An unprivileged remote user with their own account.",
			"payloads":             []any{"An object identifier owned by another user."},
			"instructions":         []any{"Submit the identifier through the public operation."},
			"observed_result":      "The other user's object changes.",
		},
		"remediation": obj{"strategy": "Check ownership before the state change."},
		"severity": obj{
			"likelihood":       obj{"score": "medium", "reason": "The operation is directly reachable."},
			"impact":           obj{"score": "medium", "reason": "The attacker changes one protected object."},
			"overall_severity": "medium",
		},
		"confidence": obj{"score": "high", "reason": "The source path and result were reproduced."},
	}
}

// confirmedSource is a confirmed record proven from source alone.
func confirmedSource() obj {
	f := confirmed()
	f["evidence_basis"] = "source"
	delete(f, "execution")
	f["source_proof"] = obj{
		"argument":                "handle changes the object at src/store.c:30 on every path that starts at src/handler.c:10.",
		"runtime_facts_ruled_out": []any{"No middleware wraps handle: the router at src/handler.c:5 registers it directly."},
	}
	return f
}

func needsValidation() obj {
	return obj{
		"verdict":            "needs_validation",
		"fingerprint":        "src-parser-size-hypothesis",
		"title":              "Unchecked parsed size",
		"description":        "A parsed size may reach an allocation without a limit.",
		"claimed_root_cause": "parse_size may pass an unbounded value to allocate.",
		"trace":              []any{source("entrypoint", "src/handler.c", 10)},
		"evidence":           []any{evidence("src/handler.c", 10)},
		"blockers":           []any{"The generated parser source is absent from this checkout."},
		"validation_plan": obj{
			"local":      "Generate the parser and submit the smallest input that exceeds the documented limit.",
			"deployment": "In an approved test deployment, confirm the request reaches the generated parser and record the bounded observable result.",
		},
	}
}

func rejected() obj {
	return obj{
		"verdict":            "rejected",
		"fingerprint":        "src-router-auth-bypass",
		"title":              "Authorization bypass in router",
		"description":        "The candidate claimed a route bypassed authorization.",
		"claimed_root_cause": "dispatch was claimed to skip the authorization wrapper.",
		"trace":              []any{source("sink", "src/handler.c", 10)},
		"evidence":           []any{evidence("src/handler.c", 10)},
		"reason":             "All routes pass through the authorization wrapper before dispatch.",
	}
}

func sub(o obj, key string) obj    { return o[key].(obj) }
func list(o obj, key string) []any { return o[key].([]any) }

func producerShaped() []any {
	demonstrated := confirmed()
	demonstrated["conditions"] = []any{obj{"kind": "authentication_level", "description": "The attacker needs a normal account."}}
	sub(demonstrated, "execution")["payloads"] = []any{"", " \t\r\n", "\u0000\u001f\u007f", "\u034f", "\ufe0f", `[{,}]\"`}
	sub(demonstrated, "remediation")["code_changes"] = []any{obj{"file_name": "src/handler.c", "fixed_code": ""}}
	blocked := needsValidation()
	delete(sub(blocked, "validation_plan"), "deployment")
	return []any{demonstrated, blocked, rejected()}
}

// fixture is one input file for the validator, with what a run must show.
// wantExit and wantErr describe the expected outcome; TestFixturesGolden
// compares the full output with a recorded one.
type fixture struct {
	name     string
	data     []byte
	setup    func(t *testing.T, dir string) string // alternative to data: returns the path to validate
	wantExit int
	wantErr  string
}

var fixtureList []fixture

func addFixture(name string, data []byte, wantExit int, wantErr string) {
	fixtureList = append(fixtureList, fixture{name: name, data: data, wantExit: wantExit, wantErr: wantErr})
}

func accept(name string, doc any) { addFixture(name, marshal(doc), 0, "PASS:") }

func reject(name string, doc any, wantErr string) {
	addFixture(name, marshal(doc), 1, wantErr)
}

// mutated returns a one-finding document after applying mutate.
func mutated(factory func() obj, mutate func(obj)) []any {
	finding := factory()
	mutate(finding)
	return []any{finding}
}

func tracePtr(o obj, i int) obj { return list(o, "trace")[i].(obj) }
func evidencePtr(o obj, i int) obj {
	return list(o, "evidence")[i].(obj)
}

func withFingerprint(o obj, fp string) obj {
	o["fingerprint"] = fp
	return o
}

func init() {
	accept("producer-shaped", producerShaped())
	accept("empty", []any{})
	accept("all-three-branches", []any{confirmed(), needsValidation(), rejected()})
	localOnly := needsValidation()
	delete(sub(localOnly, "validation_plan"), "deployment")
	accept("local-plan-only", []any{localOnly})
	deploymentOnly := needsValidation()
	delete(sub(deploymentOnly, "validation_plan"), "local")
	accept("deployment-plan-only", []any{deploymentOnly})
	accept("source-basis", []any{confirmedSource()})
	accept("both-bases", []any{confirmed(), needsValidation(), rejected(), withFingerprint(confirmedSource(), "src-source-proven")})
	oneLine := confirmed()
	oneLine["trace"] = []any{source("entrypoint", "src/handler.c", 10)}
	accept("one-line-trace", []any{oneLine})

	exact := confirmed()
	sub(exact, "execution")["payloads"] = []any{"", " \t\r\n", "\u0000\u001f\u007f", "\u034f", "\ufe0f"}
	sub(exact, "remediation")["code_changes"] = []any{obj{"file_name": "src/handler.c", "fixed_code": "\u0000 \t\r\n\u001f\u007f\u034f\ufe0fx"}}
	accept("exact-payload-strings", []any{exact})

	unicode := confirmed()
	unicode["title"] = "Finding \U0001F600 cafe\u0301"
	tracePtr(unicode, 0)["file"] = "src/%E6%97%A5%E6%9C%AC%E8%AA%9E/cafe%CC%81-%F0%9F%98%80.ts"
	evidencePtr(unicode, 0)["file"] = "src/ma%C3%B1ana/%D1%84%D0%B0%D0%B9%D0%BB.ts"
	sub(unicode, "remediation")["code_changes"] = []any{obj{"file_name": "src/%E4%BF%AE%E6%AD%A3/%C3%A9xito.ts", "fixed_code": "replacement"}}
	accept("legitimate-unicode", []any{unicode})

	// Evidence basis and its paired fields.
	reject("basis-missing", mutated(confirmed, func(f obj) { delete(f, "evidence_basis") }), "evidence_basis")
	reject("basis-unknown", mutated(confirmed, func(f obj) { f["evidence_basis"] = "static" }), "evidence_basis")
	reject("basis-not-a-string", mutated(confirmed, func(f obj) { f["evidence_basis"] = true }), "evidence_basis")
	reject("basis-local-without-execution", mutated(confirmed, func(f obj) { delete(f, "execution") }), "requires a visible execution observed_result")
	reject("basis-local-with-source-proof", mutated(confirmed, func(f obj) { f["source_proof"] = confirmedSource()["source_proof"] }), "evidence_basis \"local\" must not contain \"source_proof\"")
	reject("basis-source-without-proof", mutated(confirmedSource, func(f obj) { delete(f, "source_proof") }), "evidence_basis \"source\" requires \"source_proof\"")
	reject("basis-source-with-execution", mutated(confirmedSource, func(f obj) { f["execution"] = confirmed()["execution"] }), "evidence_basis \"source\" must not contain \"execution\"")
	reject("source-proof-no-ruled-out", mutated(confirmedSource, func(f obj) { sub(f, "source_proof")["runtime_facts_ruled_out"] = []any{} }), "ERROR:")
	reject("source-proof-blank-argument", mutated(confirmedSource, func(f obj) { sub(f, "source_proof")["argument"] = "  " }), "ERROR:")
	reject("source-proof-extra-field", mutated(confirmedSource, func(f obj) { sub(f, "source_proof")["note"] = "x" }), "ERROR:")
	reject("source-proof-on-needs-validation", mutated(needsValidation, func(f obj) { f["source_proof"] = confirmedSource()["source_proof"] }), "ERROR:")

	// Empty required content.
	emptyCases := []struct {
		name    string
		factory func() obj
		mutate  func(obj)
	}{
		{"title-empty", confirmed, func(f obj) { f["title"] = "" }},
		{"title-spaces", confirmed, func(f obj) { f["title"] = "   " }},
		{"evidence-empty", confirmed, func(f obj) { f["evidence"] = []any{} }},
		{"payloads-empty", confirmed, func(f obj) { sub(f, "execution")["payloads"] = []any{} }},
		{"instructions-empty", confirmed, func(f obj) { sub(f, "execution")["instructions"] = []any{} }},
		{"observed-empty", confirmed, func(f obj) { sub(f, "execution")["observed_result"] = "" }},
		{"strategy-empty", confirmed, func(f obj) { sub(f, "remediation")["strategy"] = "" }},
		{"blockers-empty", needsValidation, func(f obj) { f["blockers"] = []any{} }},
		{"plan-empty", needsValidation, func(f obj) { f["validation_plan"] = obj{} }},
		{"plan-blank-local", needsValidation, func(f obj) { f["validation_plan"] = obj{"local": " "} }},
		{"claimed-root-cause-empty", rejected, func(f obj) { f["claimed_root_cause"] = "" }},
	}
	for _, c := range emptyCases {
		reject("empty-"+c.name, mutated(c.factory, c.mutate), "ERROR:")
	}

	// Invisible prose and invalid scalars.
	invisibles := map[string]string{
		"controls": "\u0000\t\r\n\u001f\u007f\u200b",
		"cgj":      "\u034f",
		"vs16":     "\ufe0f",
		"bidi":     "visible\u202e",
		"zwj":      "visible\u200d",
	}
	for label, invisible := range invisibles {
		proseCases := []struct {
			name    string
			factory func() obj
			mutate  func(obj)
		}{
			{"title", confirmed, func(f obj) { f["title"] = invisible }},
			{"scope", confirmed, func(f obj) { tracePtr(f, 0)["scope"] = invisible }},
			{"evidence-description", confirmed, func(f obj) { evidencePtr(f, 0)["description"] = invisible }},
			{"instructions", confirmed, func(f obj) { sub(f, "execution")["instructions"] = []any{invisible} }},
			{"strategy", confirmed, func(f obj) { sub(f, "remediation")["strategy"] = invisible }},
			{"impact-reason", confirmed, func(f obj) { sub(sub(f, "severity"), "impact")["reason"] = invisible }},
			{"confidence-reason", confirmed, func(f obj) { sub(f, "confidence")["reason"] = invisible }},
			{"blockers", needsValidation, func(f obj) { f["blockers"] = []any{invisible} }},
			{"plan-local", needsValidation, func(f obj) { f["validation_plan"] = obj{"local": invisible} }},
			{"reason", rejected, func(f obj) { f["reason"] = invisible }},
		}
		for _, c := range proseCases {
			reject("invisible-"+label+"-"+c.name, mutated(c.factory, c.mutate), "ERROR:")
		}
	}

	reject("line-zero-trace", mutated(confirmed, func(f obj) { tracePtr(f, 0)["line"] = 0 }), "must be a positive integer")
	reject("line-zero-evidence", mutated(rejected, func(f obj) { evidencePtr(f, 0)["line"] = 0 }), "must be a positive integer")
	reject("constructor-key", mutated(confirmed, func(f obj) { f["constructor"] = "not allowed" }), "unexpected field")
	reject("pattern-fingerprint", mutated(rejected, func(f obj) { f["fingerprint"] = "not stable" }), "must match pattern")
	reject("severity-on-needs-validation", mutated(needsValidation, func(f obj) {
		f["severity"] = obj{"impact": obj{"score": "low"}, "overall_severity": "low"}
	}), "ERROR:")

	first, second := confirmed(), rejected()
	second["fingerprint"] = first["fingerprint"]
	reject("duplicate-fingerprint", []any{first, second}, "duplicate of")
	reject("duplicate-blockers", mutated(needsValidation, func(f obj) {
		f["blockers"] = []any{list(f, "blockers")[0], list(f, "blockers")[0]}
	}), "items must be unique")
	reject("unsorted-fingerprints", []any{rejected(), confirmed()}, "sorted lexicographically")
	reject("severity-above-impact", mutated(confirmed, func(f obj) {
		sub(f, "severity")["overall_severity"] = "high"
	}), "cannot exceed demonstrated impact")

	badPaths := []string{
		"/etc/passwd", "../src/file.c", "src/../file.c", "src//file.c", `C:\src\file.c`,
		"src/file:name.c", "src/file\nname.c", "src/file\u0001name.c", "src/file\u0085name.c",
		"src/file\u2028name.c", "src/file\u202ename.c", "src/file\u2066name.c", "src/file\u200dname.c",
		"src/file\u034fname.c", "src/file\ufe0fname.c", "src/caf\u00e9/x.c", "src/\u65e5\u672c\u8a9e.c", "src/caf%e9/x.c", "src/100%", "src/a%2", "src/file%00.c", "src/file%E2%80%AE.c", "src/file%FF.c",
		"CON", "src/con.txt", "src/PRN", "src/AUX.c", "src/NUL", "src/COM1.log", "src/lpt9",
		"src/CONIN$", "src/CONOUT$.txt", "src/CLOCK$.txt", "src/COM\u00b9.log", "src/LPT\u00b2.log",
		"src /file.c", "src./file.c", "src/file.c ", "src/file.c.",
		"src/cloc\u212a$.txt", "~home/file.c", " src/file.c", "src/file\u00a0", "\ufefffile.c", "src/./file.c",
		".", "..", "", "src/", "/", "src\\file.c", "C:/file.c", "src/COM\u00b3", "src/lpt\u00b9.x",
	}
	for i, bad := range badPaths {
		reject(fmt.Sprintf("bad-path-%02d", i), mutated(confirmed, func(f obj) { tracePtr(f, 0)["file"] = bad }), "ERROR:")
	}
	// An ASCII character has one spelling: its escape is rejected, whatever it spells.
	for i, bad := range []string{
		"src/%2E%2E/%2E%2E/etc/passwd", "%2E%2E/x", "src%2F..%2Fx", "%2Fetc/passwd", "%7E/.ssh/id", "C%3A/x", "a%5Cb", "src/con%2Etxt", "src/%63on",
		"src/x%2E", "src/x%20", "src/%41.c", "src/com%C2%B9", "src/COM%C2%B3.log", "src/LPT%C2%B2", "src/cloc%E2%84%AA$.txt",
	} {
		reject(fmt.Sprintf("escaped-ascii-path-%02d", i), mutated(confirmed, func(f obj) { tracePtr(f, 0)["file"] = bad }), "ASCII characters are written literally")
	}
	reject("path-4097-bytes", mutated(confirmed, func(f obj) { tracePtr(f, 0)["file"] = strings.Repeat("a/", 2048) + "a" }), "safe repository-relative")
	accept("path-4096-bytes", mutated(confirmed, func(f obj) { tracePtr(f, 0)["file"] = strings.Repeat("a/", 2047) + "a" }))
	accept("path-100-percent", mutated(confirmed, func(f obj) { tracePtr(f, 0)["file"] = "100%25.txt" }))
	// Prose: a joiner between letters is text; anywhere else it is invisible.
	for name, title := range map[string]string{"persian-zwnj": "\u0645\u06cc\u200c\u062e\u0648\u0627\u0647\u0645", "devanagari-zwj": "\u0915\u094d\u200d\u0937"} {
		accept("title-"+name, mutated(confirmed, func(f obj) { f["title"] = title }))
	}
	for name, title := range map[string]string{
		"leading-zwj": "\u200dtitle", "trailing-zwnj": "title\u200c", "zwj-near-symbol": "title \u200d$", "emoji-zwj": "\U0001F468\u200d\U0001F469",
		"emoji-variation": "ok \u2764\ufe0f", "line-separator": "a\u2028b", "private-use": "a\ue000b", "noncharacter": "a\ufffeb", "unassigned": "a\u0378b",
	} {
		reject("title-"+name, mutated(confirmed, func(f obj) { f["title"] = title }), "must contain visible text without control or invisible characters")
	}
	reject("bad-path-rejected-nul", mutated(rejected, func(f obj) { evidencePtr(f, 0)["file"] = "NUL.txt" }), "safe repository-relative")
	reject("bad-path-code-change", mutated(confirmed, func(f obj) {
		sub(f, "remediation")["code_changes"] = []any{obj{"file_name": "src/file:name.c", "fixed_code": "replacement"}}
	}), "code_changes[0].file_name")
	for i, good := range []string{"src/handler.js", "src/caf%C3%A9/handler.js", "src/100%25.c", "src/a b/c.go", "src/.hidden/x", "a", "src/com10.txt", "src/lpt0", "src/communist.go", "src/console.go"} {
		accept(fmt.Sprintf("good-path-%02d", i), mutated(confirmed, func(f obj) { tracePtr(f, 0)["file"] = good }))
	}

	// Terminal control bytes in input-derived diagnostics.
	controls := confirmed()
	tracePtr(controls, 0)["kind"] = "invalid-" + terminalControlPayload
	sub(controls, "execution")["extra-"+terminalControlPayload] = "value"
	reject("terminal-controls", []any{controls}, `\u001b`)

	// Semantic shapes the schema also reports.
	addFixture("lone-surrogate-title", []byte(`[{"verdict":"rejected","fingerprint":"a","title":"\ud800","description":"d","claimed_root_cause":"c",`+rejectedTail), 1, "invalid JSON syntax")
	reject("format-control-path", func() any { f := producerShaped(); tracePtr(f[0].(obj), 0)["file"] = "src/file\u202ename.c"; return f }(), "safe repository-relative source path")

	// Trace shapes: non-object entries, wrong kinds, odd value kinds in diagnostics.
	traceCases := map[string][]any{
		"scalars":      {5, "x", []any{}, obj{}, nil, 0, false, true},
		"two-scalars":  {5, "x"},
		"wrong-kinds":  {source("sink", "a.c", 1), source("entrypoint", "a.c", 1)},
		"mid-wrong":    {source("entrypoint", "a.c", 1), source("sink", "a.c", 2), source("sink", "a.c", 3)},
		"number-kinds": {obj{"kind": inf}, obj{"kind": negZero}, obj{"kind": 1.5e-7}, obj{"kind": 1e21}, obj{"kind": 123456789012345680000.0}, obj{"kind": 0.000001}, obj{"kind": 1e-7}},
		"nested-kinds": {obj{"kind": []any{1}}, obj{"kind": obj{"a": 1}}, obj{"kind": nil}, obj{"kind": true}, obj{}},
		"long-kind":    {obj{"kind": strings.Repeat("x", 255) + "\U0001F600tail"}, obj{"kind": strings.Repeat("y", 300)}},
		"controls":     {obj{"kind": "a\u0000b\"c\\d\u007f\u0085\u2028\U000e0001"}, obj{"kind": "\U0001F600"}},
		"single-bad":   {5},
		"single-empty": {obj{}},
		"single-false": {false},
	}
	for name, trace := range traceCases {
		reject("trace-"+name, mutated(confirmed, func(f obj) { f["trace"] = trace }), "ERROR:")
	}
	reject("line-forms", mutated(confirmed, func(f obj) {
		f["trace"] = []any{
			obj{"kind": "entrypoint", "file": "a.c", "line": 1.5, "scope": "s", "description": "d"},
			obj{"kind": "propagation", "file": "a.c", "line": "3", "scope": "s", "description": "d"},
			obj{"kind": "sink", "file": "a.c", "line": inf, "scope": "s", "description": "d"},
		}
	}), "must be a positive integer")
	accept("line-integral-float", mutated(confirmed, func(f obj) { tracePtr(f, 0)["line"] = 10.0 }))
	reject("verdict-shapes", []any{obj{}, obj{"verdict": "other"}, obj{"verdict": inf}, obj{"verdict": nil}, 5, "x", nil, []any{}, obj{"verdict": []any{}}, obj{"verdict": obj{"a": 1}}}, "must match exactly one schema")
	reject("odd-confirmed-shapes", []any{
		obj{"verdict": "confirmed", "fingerprint": "a", "execution": []any{}, "remediation": "x", "severity": "high"},
		obj{"verdict": "confirmed", "fingerprint": "b", "execution": "x", "remediation": []any{}, "severity": obj{"overall_severity": "critical", "impact": obj{"score": "low"}}},
		obj{"verdict": "confirmed", "fingerprint": "c", "severity": obj{"overall_severity": "critical", "impact": "low"}, "remediation": obj{"code_changes": []any{nil, 5, "x", obj{"file_name": 5}, obj{"file_name": "ok.c"}}}},
		obj{"verdict": "needs_validation", "fingerprint": "d", "validation_plan": "x"},
		obj{"verdict": "needs_validation", "fingerprint": "e", "validation_plan": []any{}},
		obj{"verdict": "rejected", "fingerprint": "f", "severity": nil},
	}, "ERROR:")
	reject("fingerprint-order-forms", []any{
		obj{"verdict": "rejected", "fingerprint": "b"},
		obj{"verdict": "rejected", "fingerprint": "a"},
		obj{"verdict": "rejected", "fingerprint": "b"},
		obj{"verdict": "rejected", "fingerprint": "\U0001F600"},
		obj{"verdict": "rejected", "fingerprint": "\ue000"},
		obj{"verdict": "rejected", "fingerprint": 5},
	}, "duplicate of")
	reject("top-level-object", obj{"verdict": "confirmed"}, "expected array, got object")
	reject("top-level-null", nil, "expected array, got null")
	reject("top-level-string", "x", "expected array, got string")
	reject("top-level-number", inf, "expected array, got number")

	// Raw documents: syntax, structure, encoding and key handling.
	raw := func(name, text string, exit int, want string) { addFixture(name, []byte(text), exit, want) }
	raw("syntax-trailing-comma", `[{"verdict":"rejected",}]`, 1, "invalid JSON syntax")
	raw("syntax-empty", ``, 1, "invalid JSON syntax")
	raw("syntax-whitespace", " \n\t ", 1, "invalid JSON syntax")
	raw("syntax-controls-in-array", "[\u001b\u0007\u0085\u202e\u034f\ufe0f]", 1, "Failed to parse findings JSON: invalid JSON syntax\n")
	raw("syntax-bom", "\ufeff[]", 1, "invalid JSON syntax")
	raw("syntax-trailing-garbage", `[] x`, 1, "invalid JSON syntax")
	raw("syntax-two-values", `[] []`, 1, "invalid JSON syntax")
	raw("syntax-single-quote", `['a']`, 1, "invalid JSON syntax")
	raw("syntax-leading-zero", `[01]`, 1, "invalid JSON syntax")
	raw("syntax-plus", `[+1]`, 1, "invalid JSON syntax")
	raw("syntax-dot", `[1.]`, 1, "invalid JSON syntax")
	raw("syntax-dot-lead", `[.5]`, 1, "invalid JSON syntax")
	raw("syntax-exp", `[1e]`, 1, "invalid JSON syntax")
	raw("syntax-minus", `[-]`, 1, "invalid JSON syntax")
	raw("syntax-nan", `[NaN]`, 1, "invalid JSON syntax")
	raw("syntax-bad-escape", `["\x"]`, 1, "invalid JSON syntax")
	raw("syntax-bad-unicode-escape", `["\u12"]`, 1, "invalid JSON syntax")
	raw("syntax-raw-control", "[\"a\tb\"]", 1, "invalid JSON syntax")
	raw("syntax-raw-newline", "[\"a\nb\"]", 1, "invalid JSON syntax")
	raw("syntax-unterminated", `["a`, 1, "invalid JSON syntax")
	raw("syntax-unterminated-array", `[1,`, 1, "invalid JSON syntax")
	raw("syntax-missing-colon", `[{"a" 1}]`, 1, "invalid JSON syntax")
	raw("syntax-nonspace-ws", "[\u00a0]", 1, "invalid JSON syntax")
	raw("syntax-vt", "[\v]", 1, "invalid JSON syntax")
	raw("syntax-key-not-string", `[{1:2}]`, 1, "invalid JSON syntax")
	raw("syntax-literal-prefix", `[trueish]`, 1, "invalid JSON syntax")
	raw("syntax-garbage-then-deep", strings.Repeat("[", 70)+"x", 1, "nesting depth limit 64")
	raw("syntax-garbage-then-wide", "[0,0,0,"+strings.Repeat("0,", 1100)+"x", 1, "1000 item array limit")
	raw("whitespace-forms", " \t\r\n[ \t\r\n] \n", 0, "PASS: 0 findings valid")
	raw("number-forms-rejected", `[{"verdict":"rejected","fingerprint":"a","trace":[{"kind":"sink","file":"a.c","line":1E0,"scope":"s","description":"d"}],"evidence":[{"file":"a.c","line":1.0e+0,"description":"d"}],"title":"t","description":"d","claimed_root_cause":"c","reason":"r"}]`, 1, "expected integer, got number")
	raw("duplicate-verdict-key", `[{"verdict":"rejected","verdict":"rejected","fingerprint":"a","title":"t","description":"d","claimed_root_cause":"c",`+rejectedTail, 1, `$[0]: repeats object key "verdict"`)
	raw("duplicate-nested-key", `[{"verdict":"rejected","fingerprint":"a","title":"t","description":"d","claimed_root_cause":"c","trace":[{"kind":"sink","file":"a.c","file":"a.c","line":1,"scope":"s","description":"d"}],"evidence":[{"file":"a.c","line":1,"description":"d"}],"reason":"r"}]`, 1, `$[0].trace[0]: repeats object key "file"`)
	raw("line-1.0", `[{"verdict":"rejected","fingerprint":"a","title":"t","description":"d","claimed_root_cause":"c","trace":[{"kind":"sink","file":"a.c","line":1.0,"scope":"s","description":"d"}],"evidence":[{"file":"a.c","line":1,"description":"d"}],"reason":"r"}]`, 1, "expected integer, got number")
	raw("line-1e0", `[{"verdict":"rejected","fingerprint":"a","title":"t","description":"d","claimed_root_cause":"c","trace":[{"kind":"sink","file":"a.c","line":1e0,"scope":"s","description":"d"}],"evidence":[{"file":"a.c","line":1,"description":"d"}],"reason":"r"}]`, 1, "expected integer, got number")
	raw("line-10e-1", `[{"verdict":"rejected","fingerprint":"a","title":"t","description":"d","claimed_root_cause":"c","trace":[{"kind":"sink","file":"a.c","line":10e-1,"scope":"s","description":"d"}],"evidence":[{"file":"a.c","line":1,"description":"d"}],"reason":"r"}]`, 1, "expected integer, got number")
	raw("line-2^53", `[{"verdict":"rejected","fingerprint":"a","title":"t","description":"d","claimed_root_cause":"c","trace":[{"kind":"sink","file":"a.c","line":9007199254740992,"scope":"s","description":"d"}],"evidence":[{"file":"a.c","line":1,"description":"d"}],"reason":"r"}]`, 1, "expected integer, got number")
	raw("line-2^53-1", `[{"verdict":"rejected","fingerprint":"a","title":"t","description":"d","claimed_root_cause":"c","trace":[{"kind":"sink","file":"a.c","line":9007199254740991,"scope":"s","description":"d"}],"evidence":[{"file":"a.c","line":1,"description":"d"}],"reason":"r"}]`, 0, "PASS:")
	raw("duplicate-key-last-wins", `[{"verdict":"rejected","verdict":"confirmed"}]`, 1, "ERROR:")
	raw("duplicate-key-position", `[{"verdict":"rejected","x":1,"verdict":"rejected","y":2,"x":3}]`, 1, "ERROR:")
	raw("numeric-key-order", `[{"verdict":"rejected","b":1,"10":2,"2":3,"a":4,"4294967294":5,"4294967295":6,"01":7,"-1":8,"1e3":9}]`, 1, "ERROR:")
	raw("proto-key", `[{"__proto__":{"verdict":"confirmed"},"verdict":"rejected"}]`, 1, "ERROR:")
	raw("constructor-proto-keys", `[{"constructor":1,"toString":2,"hasOwnProperty":3,"__proto__":4}]`, 1, "ERROR:")
	raw("escaped-keys", `[{"a\u0000b":1,"\ud83d\ude00":2,"\ud800":3,"x\"y":4,"é":5,"caf\u00e9":6}]`, 1, "invalid JSON syntax")
	raw("lone-surrogate-escapes", `[{"verdict":"rejected","fingerprint":"a","title":"\ud800","description":"\udc00x","claimed_root_cause":"\ud83d\ude00","reason":"\ud83d\u0041"}]`, 1, "invalid JSON syntax")
	raw("pair-escape-title", `[{"verdict":"rejected","fingerprint":"a","title":"\ud83d\ude00","description":"d","claimed_root_cause":"c",`+rejectedTail, 0, "PASS:")
	raw("raw-line-separators", "[{\"verdict\":\"rejected\",\"fingerprint\":\"a\",\"title\":\"x\u2028y\u2029z\",\"description\":\"d\",\"claimed_root_cause\":\"c\","+rejectedTail, 1, "must contain visible text without control or invisible characters")
	raw("brace-in-string", `[{"verdict":"rejected","fingerprint":"a","title":"[[[[{{{{ \" ]]]","description":"d","claimed_root_cause":"c",`+rejectedTail, 0, "PASS:")
	raw("depth-exactly-64", strings.Repeat("[", 64)+strings.Repeat("]", 64), 1, "ERROR:")
	raw("depth-65", strings.Repeat("[", 65)+"0"+strings.Repeat("]", 65), 1, "nesting depth limit 64")
	raw("depth-65-objects", strings.Repeat(`{"a":`, 65)+"0"+strings.Repeat("}", 65), 1, "nesting depth limit 64")
	raw("depth-in-strings-ignored", `["[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[["]`, 1, "ERROR:")
	raw("depth-at-data-limit", `[`+strings.Repeat(`{"a":`, 62)+"0"+strings.Repeat("}", 62)+`]`, 1, "ERROR:")
	raw("array-1000", "["+strings.TrimSuffix(strings.Repeat("null,", 1000), ",")+"]", 1, "output capped at 100")
	raw("array-1001", "["+strings.TrimSuffix(strings.Repeat("null,", 1001), ",")+"]", 1, "1000 item array limit")
	raw("array-1001-nested", `[[`+strings.TrimSuffix(strings.Repeat("0,", 1001), ",")+`]]`, 1, "1000 item array limit")
	raw("array-1001-in-object-after-wide", `[`+strings.TrimSuffix(strings.Repeat("0,", 1000), ",")+`,{"a":[`+strings.TrimSuffix(strings.Repeat("0,", 1001), ",")+`]}]`, 1, "1000 item array limit")
	raw("array-items-count-strings-and-literals", "["+strings.TrimSuffix(strings.Repeat(`"a",true,`, 501), ",")+"]", 1, "1000 item array limit")
	raw("data-limit-object-array", `[{"verdict":"rejected","fingerprint":"a","blockers":[`+strings.TrimSuffix(strings.Repeat("0,", 1000), ",")+`]}]`, 1, "ERROR:")

	// Number and string diagnostics through the schema enum and const.
	raw("enum-diagnostics", `[{"verdict":"confirmed","fingerprint":"a","trace":[{"kind":1e999,"file":"a.c","line":1,"scope":"s","description":"d"}],"conditions":[{"kind":"`+strings.Repeat("z", 300)+`","description":"d"}]}]`, 1, "invalid value")

	// Large inputs.
	addFixture("oversized-input", bytes.Repeat([]byte{' '}, core.MaxInputBytes+1), 1, "input exceeds 5242880 byte limit")
	addFixture("exactly-limit-input", append([]byte("[]"), bytes.Repeat([]byte{' '}, core.MaxInputBytes-2)...), 0, "PASS: 0 findings valid")
	invalid := marshal(func() any {
		f := producerShaped()
		sub(f[0].(obj), "execution")["payloads"] = []any{"INVALID_UTF8"}
		return f
	}())
	addFixture("invalid-utf8", bytes.Replace(invalid, []byte("INVALID_UTF8"), []byte{0x80}, 1), 1, "input is not valid UTF-8")
	addFixture("invalid-utf8-overlong", []byte("[\"\xc0\xaf\"]"), 1, "input is not valid UTF-8")
	addFixture("invalid-utf8-surrogate", []byte("[\"\xed\xa0\x80\"]"), 1, "input is not valid UTF-8")
	addFixture("invalid-utf8-truncated", []byte("[\"\xe2\x82\"]"), 1, "input is not valid UTF-8")
	addFixture("invalid-utf8-above-max", []byte("[\"\xf4\x90\x80\x80\"]"), 1, "input is not valid UTF-8")
	addFixture("utf8-noncharacters-ok", []byte("[\"\xef\xbf\xbe\xf4\x8f\xbf\xbf\"]"), 1, "ERROR:")

	amplified := make([]any, 750)
	for i := range amplified {
		zeros := make([]any, limitArrayItems)
		more := make([]any, limitArrayItems)
		for j := range zeros {
			zeros[j], more[j] = 0, 0
		}
		amplified[i] = obj{"verdict": "confirmed", "trace": zeros, "evidence": more}
	}
	reject("amplified-output", amplified, "output capped at 100")
	reject("caps-1000-nulls", func() any {
		nulls := make([]any, limitArrayItems)
		return nulls
	}(), "output capped at 100")

	big := strings.Repeat("x", limitCanonicalKeyBytes+1)
	reject("uniqueness-key-over-limit", mutated(needsValidation, func(f obj) { f["blockers"] = []any{big} }), "canonical key exceeds")
	// Under the input limit, but each distinct item has a canonical key of about 9 KB.
	large := make([]any, limitArrayItems)
	for i := range large {
		zeros := make([]any, limitArrayItems)
		for j := range zeros {
			zeros[j] = 0
		}
		zeros[0] = i + 1
		large[i] = zeros
	}
	reject("uniqueness-set-over-limit", mutated(needsValidation, func(f obj) { f["blockers"] = large }), "canonical uniqueness set exceeds")
	structured := make([]any, limitArrayItems)
	for i := range structured {
		structured[i] = obj{"id": i, "label": fmt.Sprint(i)}
	}
	reject("uniqueness-structured-at-limit", mutated(needsValidation, func(f obj) { f["blockers"] = structured }), "ERROR:")
	addFixture("uniqueness-key-order", bytes.Replace(marshal([]any{confirmed()}), []byte(`"conditions":[]`), []byte(`"conditions":[{"kind":"data_state","description":"x"},{"description":"x","kind":"data_state"}]`), 1), 1, "items must be unique; duplicate at index 1")
	addFixture("uniqueness-number-forms", []byte(`[{"verdict":"needs_validation","fingerprint":"a","title":"t","description":"d","claimed_root_cause":"c","trace":[{"kind":"sink","file":"a.c","line":1,"scope":"s","description":"d"},{"kind":"sink","file":"a.c","line":1.0,"scope":"s","description":"d"}],"evidence":[{"file":"a.c","line":1,"description":"d"}],"blockers":["b"],"validation_plan":{"local":"l"}}]`), 1, "items must be unique; duplicate at index 1")
	addFixture("uniqueness-surrogate-keys", []byte(`[{"verdict":"needs_validation","fingerprint":"a","title":"t","description":"d","claimed_root_cause":"c","trace":[{"kind":"sink","file":"a.c","line":1,"scope":"s","description":"d","\ud83d\ude00":1,"\ue000":2,"\ud800":3}],"evidence":[{"file":"a.c","line":1,"description":"d"}],"blockers":["b","\ud800","\ud800"],"validation_plan":{"local":"l"}}]`), 1, "invalid JSON syntax")

	// Input path forms.
	fixtureList = append(fixtureList,
		fixture{name: "path-missing", setup: func(t *testing.T, dir string) string {
			return filepath.Join(dir, "missing-"+terminalControlPayload+".json")
		}, wantExit: 1, wantErr: "Failed to read findings JSON: input could not be opened or read safely\n"},
		fixture{name: "path-directory", setup: func(t *testing.T, dir string) string { return dir }, wantExit: 1, wantErr: "input must be a regular file"},
	)
	if runtime.GOOS != "windows" {
		fixtureList = append(fixtureList,
			fixture{name: "path-fifo", setup: func(t *testing.T, dir string) string {
				path := filepath.Join(dir, "findings.json")
				if err := makeFIFO(path); err != nil {
					t.Skipf("mkfifo: %v", err)
				}
				return path
			}, wantExit: 1, wantErr: "input must be a regular file"},
			fixture{name: "path-symlink", setup: func(t *testing.T, dir string) string {
				target := filepath.Join(dir, "target.json")
				link := filepath.Join(dir, "findings.json")
				if err := os.WriteFile(target, marshal(producerShaped()), 0o600); err != nil {
					t.Fatal(err)
				}
				if err := os.Symlink(target, link); err != nil {
					t.Fatal(err)
				}
				return link
			}, wantExit: 1, wantErr: "input must not be a symlink"},
			fixture{name: "path-dangling-symlink", setup: func(t *testing.T, dir string) string {
				link := filepath.Join(dir, "findings.json")
				if err := os.Symlink(filepath.Join(dir, "nowhere"), link); err != nil {
					t.Fatal(err)
				}
				return link
			}, wantExit: 1, wantErr: "input must not be a symlink"},
			fixture{name: "path-symlink-to-dir", setup: func(t *testing.T, dir string) string {
				link := filepath.Join(dir, "findings.json")
				if err := os.Symlink(dir, link); err != nil {
					t.Fatal(err)
				}
				return link
			}, wantExit: 1, wantErr: "input must not be a symlink"},
		)
	}
}

var (
	inf     = json.RawMessage("1e999")
	negZero = json.RawMessage("-0")
)

const rejectedTail = `"trace":[{"kind":"sink","file":"a.c","line":1,"scope":"s","description":"d"}],"evidence":[{"file":"a.c","line":1,"description":"d"}],"reason":"r"}]`
