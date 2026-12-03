package ledger

import (
	"audit-tool/internal/core"
	"bytes"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

// fixture is one input for the validator CLI. exit is the expected status;
// stderr must contain every string in want and none in avoid.
type fixture struct {
	name  string
	data  []byte
	exit  int
	want  []string
	avoid []string
}

func ok(name string, data []byte) fixture { return fixture{name: name, data: data} }

func bad(name string, data []byte, want ...string) fixture {
	return fixture{name: name, data: data, exit: 1, want: want}
}

const controlPayload = "\u001b\u0007\u0085\u202e"

func covered(over M) M {
	base := M{"status": "covered", "agent_id": "hunter-1", "reviewed_paths": A{"src/router.ts"}, "local_checks": A{sourceCheck("hunter-1")}}
	for k, v := range over {
		base[k] = v
	}
	return unit(base)
}

func nested(depth int, leaf string) []byte {
	return []byte(strings.Repeat("[", depth) + leaf + strings.Repeat("]", depth))
}

// corpus holds the validator's fixtures. TestPortedCases checks their
// outcome and TestCorpusGolden their exact output.
func corpus() []fixture {
	var fs []fixture
	add := func(f ...fixture) { fs = append(fs, f...) }

	add(ok("empty ledger", []byte("[]")))
	add(ok("planned unit", ledgerOf(unit(nil))))
	add(bad("missing attempts", ledgerOf(unit(M{"attempts": deleted})), `missing required field "attempts"`))
	add(ok("covered unit", ledgerOf(covered(nil))))
	add(ok("pretty printed", core.Marshal(mustParse(ledgerOf(unit(nil))))))

	add(ok("structural characters in strings", ledgerOf(unit(M{
		"surface": "Route \\ slash [list] {object}, colon: quoted \"value\"",
		"excluded_blocks": A{M{
			"block":  "COMPANION.md#Literal [brackets] {braces}",
			"reason": "The text contains a backslash \\ before an escaped \"quote\".",
		}},
	}))))

	// Preflight limits.
	add(bad("depth 64 reaches validation", nested(64, "0"), "$[0]: expected object"))
	add(bad("depth 65", nested(65, "0"), "exceeds nesting depth limit 64"))
	add(bad("20000 nested", nested(20000, "0"), "exceeds nesting depth limit 64"))
	add(bad("2M open", []byte(strings.Repeat("[", 2000000)), "exceeds nesting depth limit 64"))
	add(bad("2M nested", nested(2000000, "0"), "exceeds nesting depth limit 64"))
	add(bad("too many units", []byte("["+strings.Repeat("null,", 10000)+"null]"), "exceeds 10000 item array limit"))
	add(bad("too many items", []byte("[["+strings.Repeat("null,", 1000)+"null]]"), "exceeds 1000 item array limit"))
	var fields []string
	for i := 0; i <= 1000; i++ {
		fields = append(fields, fmt.Sprintf(`"field%d":null`, i))
	}
	add(bad("too many fields", []byte("[{"+strings.Join(fields, ",")+"}]"), "exceeds 1000 field object limit"))
	full := "[" + strings.Repeat("null,", 999) + "null]"
	arrays := make([]string, 500000/1001+1)
	for i := range arrays {
		arrays[i] = full
	}
	add(bad("too many values", []byte("["+strings.Join(arrays, ",")+"]"), "exceeds 500000 total value limit"))
	add(bad("truncated", []byte("["), "invalid JSON syntax"))
	add(bad("unterminated string", []byte(`["unterminated`), "invalid JSON syntax"))
	add(bad("mismatched containers", []byte(`[{"field":1]`), "invalid JSON syntax"))
	add(bad("no value", []byte("   "), "invalid JSON syntax"))
	add(bad("two roots", []byte("[] []"), "invalid JSON syntax"))
	add(bad("missing colon", []byte(`[{"a" 1}]`), "invalid JSON syntax"))
	add(bad("comma at start", []byte(`[,1]`), "invalid JSON syntax"))
	add(bad("syntax error after preflight", []byte(`[tru]`), "invalid JSON syntax"))
	add(bad("leading zero", []byte(`[01]`), "invalid JSON syntax"))
	add(bad("trailing comma", []byte(`[null,]`), "invalid JSON syntax"))
	add(bad("bom", append([]byte("\xef\xbb\xbf"), []byte("[]")...), "invalid JSON syntax"))
	add(bad("control characters", append(append([]byte("["), controlPayload...), ']'), "Failed to parse coverage ledger: invalid JSON syntax\n"))
	add(bad("not an array", []byte(`{"units": []}`), "$: expected a top-level array"))
	add(bad("10000 nulls capped", []byte("["+strings.Repeat("null,", 9999)+"null]"), "output capped at 100", "$[0]: expected object"))

	// Identity.
	add(bad("noncanonical id", ledgerOf(unit(M{"coverage_id": "display-label-slug"})), "expected canonical ID"))
	add(bad("duplicate id", ledgerOf(unit(nil), unit(nil)), "duplicate coverage ID"))
	add(bad("identity collision", ledgerOf(unit(nil), unit(M{"surface": "Delete-user route"})), "canonical identity collision"))
	add(bad("canonical_refs missing fields", ledgerOf(unit(M{"canonical_refs": M{}})), "missing required field"))
	aliasRefs := defaultRefs()
	aliasRefs["surface"] = "src/alias.ts#updateUser"
	first, alias := unit(nil), unit(M{"canonical_refs": aliasRefs})
	if first["coverage_id"].(string) > alias["coverage_id"].(string) {
		first, alias = alias, first
	}
	add(bad("alias for one tuple", ledgerOf(first, alias), "semantic tuple already uses coverage ID"))
	zzz := defaultRefs()
	zzz["surface"] = "zzz"
	add(bad("unsorted", ledgerOf(unit(M{"canonical_refs": zzz}), unit(nil)), "sorted lexicographically"))
	// Identifiers are ASCII: another character is written as %XX escapes.
	for _, ref := range []string{"caf\u00e9", "e\u0301", "\u212a", "bad\u0000ref", "hidden\u200bref", " padded", "caf%E9", "100%", "a%2", "a%c3%a9", "a%00b", "%C3"} {
		r := defaultRefs()
		r["surface"] = ref
		add(bad("rejected ref "+ref, ledgerOf(unit(M{"canonical_refs": r})), "invalid canonical reference", "ASCII characters are written literally"))
	}
	for _, ref := range []string{"caf%C3%A9", "100%25", "a b", "src/x.ts#POST /users/:id", "%E2%84%AA"} {
		r := defaultRefs()
		r["surface"] = ref
		add(ok("accepted ref "+ref, ledgerOf(unit(M{"canonical_refs": r}))))
	}
	// An ASCII character has one spelling: itself. Its escape is rejected, in
	// references, block references, and paths, and path checks see the decoded
	// segment.
	for _, ref := range []string{"a%41b", "x%20", "%20x", "a%2Fb", "%7E", "a%25%2E"} {
		r := defaultRefs()
		r["surface"] = ref
		add(bad("escaped ASCII in ref "+ref, ledgerOf(unit(M{"canonical_refs": r})), "invalid canonical reference", "ASCII characters are written literally"))
	}
	for _, path := range []string{
		"src/%2E%2E/%2E%2E/etc/passwd", "%2E%2E/x", "src%2F..%2Fx", "%2Fetc/passwd", "%7E/.ssh/id", "C%3A/x", "a%5Cb", "src/con%2Etxt", "src/%63on",
		"src/x%2E", "src/x%20", "src/%41.c", "src/com%C2%B9", "src/COM%C2%B3.log", "src/lpt%C2%B2", "src/cloc%E2%84%AA$",
	} {
		add(bad("escaped ASCII in path "+path, ledgerOf(unit(M{"starting_paths": A{path}})), "starting_paths[0]: invalid repository-relative path", "ASCII characters are written literally"))
	}
	for _, path := range []string{"src/caf%C3%A9/handler.js", "100%25.txt", "src/%E6%97%A5/x.go"} {
		add(ok("accepted path "+path, ledgerOf(unit(M{"starting_paths": A{path}}))))
	}
	add(bad("escaped ASCII in block", ledgerOf(unit(M{"selected_companion_blocks": A{"AI-AND-LLM.md#Tool%20calls"}})), "invalid reference", "ASCII characters are written literally"))
	add(bad("path of 4097 bytes", ledgerOf(unit(M{"starting_paths": A{strings.Repeat("a/", 2048) + "a"}})), "starting_paths[0]: invalid repository-relative path"))
	add(ok("path of 4096 bytes", ledgerOf(unit(M{"starting_paths": A{strings.Repeat("a/", 2047) + "a"}}))))
	add(bad("escaped ASCII in artifact", ledgerOf(unit(M{"status": "covered", "agent_id": "hunter-1", "reviewed_paths": A{"src/router.ts"},
		"local_checks": A{localCheck("hunter-1", M{"artifact": "agents/hunter-1/artifacts/a%41.txt"})}})), "local check requires an artifact owned by agent"))
	for _, name := range []string{"result.json", "result-2.json", "Result.json", "RESULT.JSON", "result-2.JSON"} {
		add(bad("result file as artifact "+name, ledgerOf(unit(M{"status": "covered", "agent_id": "hunter-1", "reviewed_paths": A{"src/router.ts"},
			"local_checks": A{localCheck("hunter-1", M{"artifact": "agents/hunter-1/artifacts/" + name})}})), "a promoted result file is the agent's statement, not evidence"))
	}
	add(ok("nested result name is an ordinary artifact", ledgerOf(unit(M{"status": "covered", "agent_id": "hunter-1", "reviewed_paths": A{"src/router.ts"},
		"local_checks": A{localCheck("hunter-1", M{"artifact": "agents/hunter-1/artifacts/evidence/result.json"})}}))))
	// Prose: invisible, separator, private-use, noncharacter, and unassigned
	// characters, and a joiner that does not stand between letters.
	for _, text := range []string{"update\u2028user", "update\u2029user", "update\ue000user", "update\ufffeuser", "update\u0378user", "\u200dupdate", "update\u200d", "update \u200d1", "\U0001F468\u200d\U0001F469", "\u2764\ufe0f"} {
		add(bad(fmt.Sprintf("prose %+q", text), ledgerOf(unit(M{"surface": text})), "surface: invalid text; must contain visible text without control or invisible characters"))
	}
	for _, text := range []string{"\u0645\u06cc\u200c\u062e\u0648\u0627\u0647\u0645", "\u0915\u094d\u200d\u0937"} {
		add(ok(fmt.Sprintf("prose with a joiner %+q", text), ledgerOf(unit(M{"surface": text}))))
	}

	lifecycle := defaultRefs()
	lifecycle["lifecycle"] = "retry"
	add(fixture{name: "lifecycle mismatch", data: ledgerOf(unit(M{"canonical_refs": lifecycle})), exit: 1, want: []string{"lifecycle and canonical_refs.lifecycle must appear together"}})
	extra := defaultRefs()
	extra["extra"] = "x"
	add(bad("unexpected ref field", ledgerOf(unit(M{"canonical_refs": extra})), "contains unexpected fields"))

	// Block maps.
	add(bad("block selected and excluded", ledgerOf(unit(M{
		"selected_companion_blocks": A{"AI-AND-LLM.md#Tool calls"},
		"excluded_blocks":           A{M{"block": "AI-AND-LLM.md#Tool calls", "reason": "Claimed irrelevant."}},
	})), "also selected"))
	add(bad("excluded without reason", ledgerOf(unit(M{"excluded_blocks": A{M{"block": "AI-AND-LLM.md#Tool calls", "reason": ""}}})), "reason"))
	add(bad("null selected and excluded", ledgerOf(unit(M{
		"selected_companion_blocks": A{nil},
		"excluded_blocks":           A{M{"block": nil, "reason": "x"}},
	})), "also selected"))

	// Owned artifacts and checks.
	add(ok("local check", ledgerOf(covered(M{"local_checks": A{localCheck("hunter-1")}}))))
	add(ok("independent verifier", ledgerOf(covered(M{
		"reviewed_paths": A{"src/router.ts", "src/authz.ts"},
		"local_checks":   A{sourceCheck("hunter-1"), localCheck("verifier-1", M{"reviewed_paths": A{"src/authz.ts"}})},
	}))))
	add(bad("path without check owner", ledgerOf(covered(M{"reviewed_paths": A{"src/router.ts", "src/authz.ts"}})), "has no check owner"))
	add(bad("owned path absent from aggregate", ledgerOf(covered(M{"local_checks": A{sourceCheck("hunter-1", M{"reviewed_paths": A{"src/router.ts", "src/authz.ts"}})}})), "is absent from aggregate reviewed_paths"))
	for i, c := range []struct {
		agent    any
		artifact any
	}{
		{nil, "agents/hunter-1/artifacts/result.txt"},
		{"hunter-1", nil},
		{"hunter-1", "result.txt"},
		{"hunter-1", "agents/hunter-2/artifacts/result.txt"},
		{"../hunter", "agents/../hunter/artifacts/result.txt"},
		{"hunter-1", "agents/hunter-1/artifacts/"},
	} {
		check := localCheck("hunter-1", M{"agent_id": c.agent, "artifact": c.artifact})
		add(fixture{name: fmt.Sprintf("bad local check %d", i), data: ledgerOf(covered(M{"local_checks": A{check}})), exit: 1})
	}
	add(bad("blocked without owner", ledgerOf(unit(M{
		"status": "blocked", "reviewed_paths": A{"src/router.ts"}, "local_checks": A{sourceCheck("hunter-1")},
		"unresolved": A{"The boundary behavior is not source-visible."},
	})), `unit with status "blocked" requires a canonical lowercase agent ID`))
	add(bad("source check with artifact", ledgerOf(covered(M{"local_checks": A{sourceCheck("hunter-1", M{"artifact": "agents/hunter-1/artifacts/source.txt"})}})), "source-only check must use null"))
	add(bad("bad method", ledgerOf(covered(M{"local_checks": A{sourceCheck("hunter-1", M{"method": "remote", "artifact": "a b/.."})}})), `.method: expected "source" or "local"`, "expected null or a safe output-relative path"))
	add(bad("check not object", ledgerOf(covered(M{"local_checks": A{"x"}})), "expected object"))
	add(bad("check missing fields", ledgerOf(covered(M{"local_checks": A{M{}}})), `missing required field "invariant"`))

	// Agent IDs.
	add(bad("uppercase owner", ledgerOf(unit(M{"status": "in_progress", "agent_id": "Hunter-1"})), "canonical lowercase agent ID"))
	for _, id := range []string{"con", "com1", "lpt9", "a.b", "hunter-1."} {
		add(bad("agent "+id, ledgerOf(unit(M{"status": "in_progress", "agent_id": id})), "safe agent ID"))
	}

	// State evidence.
	add(bad("in_progress without owner", ledgerOf(unit(M{"status": "in_progress"})), `unit with status "in_progress" requires`))
	add(bad("blocked unresolved", ledgerOf(unit(M{"status": "blocked"})), "unresolved"))
	add(bad("candidate paths", ledgerOf(unit(M{"status": "candidate"})), "reviewed_paths"))
	add(ok("in_progress owner", ledgerOf(unit(M{"status": "in_progress", "agent_id": "hunter-1"}))))
	add(bad("in_progress with evidence", ledgerOf(unit(M{
		"status": "in_progress", "agent_id": "hunter-1", "reviewed_paths": A{"src/router.ts"}, "local_checks": A{sourceCheck("hunter-1")},
	})), "must keep this array empty"))
	add(bad("assigned planned", ledgerOf(unit(M{"agent_id": "hunter-1", "reviewed_paths": A{"src/router.ts"}, "local_checks": A{sourceCheck("hunter-1")}})), "planned unit must be unassigned"))
	candidate := covered(M{
		"status":              "candidate",
		"local_checks":        A{sourceCheck("hunter-1", M{"invariant": "Ownership is required.", "result": "No check exists."})},
		"result_fingerprints": A{"src-router-missing-owner-check"},
		"unresolved":          A{"validation_budget_exhausted"},
	})
	add(ok("candidate", ledgerOf(candidate)))
	add(bad("candidate bad fingerprint", ledgerOf(covered(M{"status": "candidate", "result_fingerprints": A{"not stable"}})), "invalid fingerprint"))
	add(bad("candidate duplicate fingerprint", ledgerOf(covered(M{"status": "candidate", "result_fingerprints": A{"a", "a"}})), "duplicate entry"))
	blocked := covered(M{"status": "blocked", "unresolved": A{"The deployed policy is unavailable."}})
	add(ok("blocked", ledgerOf(blocked)))
	add(bad("blocked fingerprint", ledgerOf(covered(M{"status": "blocked", "unresolved": A{"x"}, "result_fingerprints": A{"forbidden-fingerprint"}})), "result_fingerprints"))
	for _, s := range []string{"not_applicable", "out_of_scope", "deferred"} {
		add(ok(s, ledgerOf(unit(M{"status": s, "unresolved": A{"Reason recorded."}}))))
		add(bad(s+" invalid", ledgerOf(unit(M{
			"status": s, "agent_id": "hunter-1", "reviewed_paths": A{"src/router.ts"}, "local_checks": A{sourceCheck("hunter-1")},
			"result_fingerprints": A{"forbidden-fingerprint"}, "unresolved": A{"Reason recorded."},
		})), "must be unassigned", "reviewed_paths", "result_fingerprints"))
	}
	add(bad("covered fingerprint", ledgerOf(covered(M{"result_fingerprints": A{"forbidden-fingerprint"}})), "result_fingerprints"))
	add(bad("covered unresolved", ledgerOf(covered(M{"unresolved": A{"Unexpected unresolved claim."}})), "unresolved"))
	add(bad("bad status", ledgerOf(unit(M{"status": "invalid-" + controlPayload, "result_fingerprints": A{"force-state-error"}})), `$[0].status`, `\u001b`, `\u0007`, `\u0085`, `\u202e`))
	add(bad("status types", ledgerOf(unit(M{"status": 12345678901234567890.0, "prior_status": true, "wave": 1e21, "agent_id": 1.5})), "invalid value 12345678901234567000", "invalid value true", "safe agent ID"))
	add(bad("status object", ledgerOf(unit(M{"status": M{}, "prior_status": A{}, "wave": 0.5})), `"<object>"`, `"<array>"`, "wave: expected a positive integer"))
	add(bad("status missing", ledgerOf(unit(M{"status": deleted, "wave": deleted})), `"<undefined>"`))
	add(bad("huge number", []byte(strings.Replace(string(ledgerOf(unit(nil))), `"wave":1`, `"wave":1e400`, 1)), "wave: expected a positive integer"))
	// An integer is written as plain decimal digits of at most 2^53-1.
	for _, c := range [][2]string{{"float wave", "1.0"}, {"exponent wave", "1e0"}, {"capital exponent wave", "1E0"}, {"negative exponent wave", "10e-1"}, {"signed exponent wave", "1e+0"}, {"negative wave", "-1"}, {"wave beyond 2^53-1", "9007199254740992"}} {
		add(bad(c[0], []byte(strings.Replace(string(ledgerOf(unit(nil))), `"wave":1`, `"wave":`+c[1], 1)), "wave: expected a positive integer"))
	}
	add(ok("largest wave", []byte(strings.Replace(string(ledgerOf(unit(nil))), `"wave":1`, `"wave":9007199254740991`, 1))))
	add(bad("duplicate key last wins", []byte(strings.Replace(string(ledgerOf(unit(nil))), `"wave":1`, `"wave":0,"wave":1`, 1)), `$[0]: repeats object key "wave"`))
	add(bad("duplicate key last loses", []byte(strings.Replace(string(ledgerOf(unit(nil))), `"wave":1`, `"wave":1,"wave":0`, 1)), `$[0]: repeats object key "wave"`))
	add(bad("duplicate key in a nested object", []byte(strings.Replace(string(ledgerOf(unit(nil))), `"subsystem":"packages/api"`, `"subsystem":"packages/api","subsystem":"packages/api"`, 1)), `$[0].canonical_refs: repeats object key "subsystem"`))
	add(ok("proto key", []byte(strings.Replace(string(ledgerOf(unit(nil))), `"wave":1`, `"wave":1,"__proto__":{"status":"x"}`, 1))))
	add(bad("integer keys in object", []byte(`[{"2":0,"1":0,"b":0}]`), "missing required field"))

	// Reassignment.
	add(ok("reassigned", ledgerOf(unit(M{"attempts": A{archivedAttempt()}, "wave": 2, "status": "in_progress", "agent_id": "hunter-2"}))))
	add(ok("reassigned final closure", ledgerOf(unit(M{
		"attempts": A{archivedAttempt()}, "wave": 2, "status": "covered", "agent_id": "hunter-2",
		"reviewed_paths": A{"src/authz.ts"}, "local_checks": A{sourceCheck("hunter-2", M{"reviewed_paths": A{"src/authz.ts"}})},
	}))))
	add(ok("candidate provenance deferred", ledgerOf(unit(M{
		"attempts": A{archivedAttempt(M{"status": "candidate", "result_fingerprints": A{"src-router-missing-owner-check"}, "unresolved": A{"validation_budget_exhausted"}})},
		"wave":     2, "status": "deferred", "unresolved": A{"quick_profile_final_critic"},
	}))))
	add(bad("owner reuse", ledgerOf(unit(M{"attempts": A{archivedAttempt()}, "wave": 2, "status": "in_progress", "agent_id": "hunter-1"})), "current assignment owner must be fresh"))
	add(bad("evidence mixing", ledgerOf(unit(M{
		"attempts": A{archivedAttempt(M{"local_checks": A{localCheck("hunter-1")}})}, "wave": 2, "status": "covered", "agent_id": "hunter-2",
		"reviewed_paths": A{"src/router.ts"}, "local_checks": A{localCheck("hunter-1")},
	})), "prior assignment owner evidence must remain", "artifact from an archived attempt cannot be reused"))
	add(bad("history mixing", ledgerOf(unit(M{
		"attempts": A{
			archivedAttempt(M{"local_checks": A{localCheck("hunter-1")}}),
			archivedAttempt(M{"wave": 2, "agent_id": "hunter-2", "local_checks": A{localCheck("hunter-1")}}),
		},
		"wave": 3, "status": "in_progress", "agent_id": "hunter-3",
	})), "prior assignment owner evidence must remain in its earlier attempt", "artifact from an earlier attempt cannot be reused"))
	// Checks of one attempt may share an artifact; a later attempt may not reuse it.
	sharedLive := A{localCheck("hunter-1"), localCheck("hunter-1", M{"reviewed_paths": A{"src/router.ts"}})}
	add(ok("two live local checks share an artifact", ledgerOf(covered(M{"local_checks": sharedLive}))))
	add(ok("archived attempt with two checks sharing an artifact", ledgerOf(unit(M{
		"attempts": A{archivedAttempt(M{"local_checks": sharedLive})}, "wave": 2, "status": "in_progress", "agent_id": "hunter-2",
	}))))
	add(bad("artifact reused across two archived attempts", ledgerOf(unit(M{
		"attempts": A{
			archivedAttempt(M{"local_checks": A{localCheck("hunter-1")}}),
			archivedAttempt(M{"wave": 2, "agent_id": "hunter-2", "local_checks": A{localCheck("hunter-2", M{"artifact": "agents/hunter-1/artifacts/result.txt"})}}),
		},
		"wave": 3, "status": "in_progress", "agent_id": "hunter-3",
	})), "artifact from an earlier attempt cannot be reused"))
	add(bad("live artifact reuses a shared archived artifact", ledgerOf(unit(M{
		"attempts": A{archivedAttempt(M{"local_checks": sharedLive})}, "wave": 2, "status": "covered", "agent_id": "hunter-2",
		"reviewed_paths": A{"src/router.ts"}, "local_checks": A{localCheck("hunter-2", M{"artifact": "agents/hunter-1/artifacts/result.txt"})},
	})), "artifact from an archived attempt cannot be reused"))
	add(bad("unordered attempts", ledgerOf(unit(M{
		"attempts": A{archivedAttempt(), archivedAttempt(M{"wave": 1, "agent_id": "hunter-2", "local_checks": A{sourceCheck("hunter-2")}})},
		"wave":     3, "status": "in_progress", "agent_id": "hunter-3",
	})), "strictly increasing"))
	add(bad("attempt wave not before current", ledgerOf(unit(M{"attempts": A{archivedAttempt(M{"wave": 5})}, "wave": 2, "status": "in_progress", "agent_id": "hunter-2"})), "must precede current wave 2"))
	add(bad("attempt shapes", ledgerOf(unit(M{"attempts": A{"x", M{}, archivedAttempt(M{"status": "planned", "agent_id": "Bad", "reassignment_reason": ""})}, "wave": 9})), "expected object", "missing required field", "archived attempt requires a canonical lowercase agent ID", "reassignment_reason: invalid text", `.status: expected "covered"`))
	verified := archivedAttempt(M{
		"status": "candidate", "local_checks": A{sourceCheck("hunter-1"), sourceCheck("verifier-1")},
		"result_fingerprints": A{"src-router-missing-owner-check"}, "unresolved": A{},
	})
	add(bad("verifier returns as owner", ledgerOf(unit(M{"attempts": A{verified}, "wave": 2, "status": "in_progress", "agent_id": "verifier-1"})), "check owner from an archived attempt cannot own the current assignment"))
	add(bad("verifier returns in live checks", ledgerOf(unit(M{
		"attempts": A{verified}, "wave": 2, "status": "covered", "agent_id": "hunter-2",
		"reviewed_paths": A{"src/router.ts"}, "local_checks": A{sourceCheck("hunter-2"), sourceCheck("verifier-1")},
	})), "check owner from an archived attempt cannot add evidence to the live state"))
	add(bad("verifier returns in history", ledgerOf(unit(M{
		"attempts": A{
			verified,
			archivedAttempt(M{"wave": 2, "agent_id": "verifier-1", "local_checks": A{sourceCheck("hunter-2")}}),
			archivedAttempt(M{"wave": 3, "agent_id": "hunter-3", "local_checks": A{sourceCheck("hunter-3"), sourceCheck("hunter-2")}}),
		},
		"wave": 4, "status": "in_progress", "agent_id": "hunter-4",
	})), "check owner from an earlier attempt cannot own a later attempt", "check owner from an earlier attempt cannot add evidence to a later attempt"))

	// Paths and prose.
	paths := []string{
		"/etc/passwd", "../src/file.js", "src/../file.js", "src/con.txt", "src/PRN", "src/AUX.c", "src/NUL",
		"src/CLOCK$.txt", "src/conin$.txt", "src/conout$", "src/COM1.log", "src/lpt9", "src/COM\u00b9.log",
		"src/lpt\u00b3", "src/caf\u00e9/handler.js", "src/\u0130", "src/file%.js", "src/file%2.js", "src/file%c3%a9.js", "src/file%00.js", "src/file%E2%80%AE.js", "src/file%FF.js", "src/file.js.", "C:/src/file.js", "src/file\n.js", "src/file\u0085.js",
		"src/file\u2028.js", "src/file\u200b.js", "src/file\u034f.js", "src/file\ufe0f.js", "src/cloc\u212A$",
		"src/ConIn$", "~/x", "src//x", "src/./x", "a\\b", "src/x ", " src/x",
	}
	for _, p := range paths {
		add(bad("unsafe path "+p, ledgerOf(unit(M{"starting_paths": A{p}})), "repository-relative path"))
	}
	for _, p := range []string{"src/handler.js", "src/caf%C3%A9/handler.js", "src/100%25.txt", "src/a b.txt", "src/com0.txt", "src/com0", "src/com10", "src/comx", "src/cons"} {
		add(ok("safe path "+p, ledgerOf(unit(M{"starting_paths": A{p}}))))
	}
	add(bad("empty starting paths", ledgerOf(unit(M{"starting_paths": A{}})), "must not be empty"))
	add(bad("duplicate path", ledgerOf(unit(M{"starting_paths": A{"a", "a"}})), "duplicate entry"))
	for i, invisible := range []string{"\u200b", "\u034f", "\ufe0f", " ", "\u00a0", "\u0085", "\ufeff", "\u3164", "\u0301", "\ue000", "\u202e"} {
		surface := ledgerOf(unit(M{"surface": invisible}))
		reason := ledgerOf(unit(M{"excluded_blocks": A{M{"block": "ATTACK-CLASSES.md#Access control", "reason": invisible}}}))
		add(bad(fmt.Sprintf("invisible surface %d", i), surface, "surface"))
		add(bad(fmt.Sprintf("invisible reason %d", i), reason, "reason"))
	}
	add(ok("pair surrogate", bytes.ReplaceAll(ledgerOf(unit(M{"surface": "SURR"})), []byte(`"SURR"`), []byte(`"\ud83d\ude00"`))))
	add(bad("lone surrogate escape", bytes.ReplaceAll(ledgerOf(unit(M{"surface": "SURR"})), []byte(`"SURR"`), []byte(`"\ud800"`)), "invalid JSON syntax"))
	add(ok("unicode prose", ledgerOf(unit(M{"surface": "Aktualizacja u\u017cytkownika \u2014 \u65e5\u672c\u8a9e \U0001F600", "unresolved": A{}}))))
	add(bad("prose with a bidi control", ledgerOf(unit(M{"surface": "update \u202euser"})), "surface: invalid text"))
	add(bad("prose with a control", ledgerOf(unit(M{"surface": "update\x01user"})), "surface: invalid text"))
	add(ok("prose with a newline", ledgerOf(unit(M{"surface": "line one\nline two"}))))
	add(bad("lone high then text", bytes.ReplaceAll(ledgerOf(unit(M{"surface": "SURR"})), []byte(`"SURR"`), []byte(`"\ud83dx"`)), "invalid JSON syntax"))
	add(bad("lone low", bytes.ReplaceAll(ledgerOf(unit(M{"status": "SURR"})), []byte(`"SURR"`), []byte(`"a\ude00b"`)), "invalid JSON syntax"))
	add(bad("lone surrogates in path quote", bytes.ReplaceAll(ledgerOf(unit(M{"status": "in_progress", "agent_id": "a", "reviewed_paths": A{"SURR"}})), []byte(`"SURR"`), []byte(`"src/\ud800.js"`)), "invalid JSON syntax"))
	add(bad("long status clipped", ledgerOf(unit(M{"status": strings.Repeat("x", 300)})), "invalid value"))
	add(bad("long astral status clipped", ledgerOf(unit(M{"status": strings.Repeat("\U0001F600", 200)})), "invalid value"))
	add(bad("odd clip", ledgerOf(unit(M{"status": "\U0001F600" + strings.Repeat("y", 254) + "\U0001F600"})), "invalid value"))
	add(bad("quotes and tabs in status", ledgerOf(unit(M{"status": "a\"b\\c\td\ne\x7f\u2028\U000E0001\u00ad"})), "invalid value"))
	add(bad("noncanonical ordinary block", ledgerOf(unit(M{"ordinary_attack_class_block": ""})), "expected null or a reference"))
	add(bad("bad lifecycle", ledgerOf(unit(M{"lifecycle": ""})), ".lifecycle: invalid text"))
	add(bad("non-object unit", []byte(`[1]`), "$[0]: expected object"))
	add(bad("oversized collection", ledgerOf(unit(M{"extra": make(A, 1001)})), "exceeds 1000 item array limit"))
	add(bad("attempts too many", ledgerOf(unit(M{"attempts": make(A, 1001)})), "exceeds 1000 item array limit"))
	add(bad("long text", ledgerOf(unit(M{"surface": strings.Repeat("x", 4097)})), "surface: invalid text"))
	add(ok("max text", ledgerOf(unit(M{"surface": strings.Repeat("x", 4096)}))))
	add(ok("astral max text", ledgerOf(unit(M{"surface": strings.Repeat("\U0001F600", 4096)}))))
	add(bad("astral too long", ledgerOf(unit(M{"surface": strings.Repeat("\U0001F600", 4097)})), "surface: invalid text"))

	multibyte := M{
		"surface":      strings.Repeat("%E6%BC%A2", 113),
		"boundary":     strings.Repeat("%C3%A9", 170),
		"subsystem":    "packages/api",
		"attack_class": strings.Repeat("%E6%BC%A2", 112) + "%C3%A9",
	}
	add(ok("percent-encoded canonical id", ledgerOf(unit(M{"canonical_refs": multibyte}))))
	tooLong := M{"surface": strings.Repeat("a", 1025), "boundary": "b", "subsystem": "c", "attack_class": "d"}
	add(bad("ref too long", ledgerOf(unit(M{"canonical_refs": tooLong})), "invalid canonical reference"))

	var many []M
	for i := 0; i < 120; i++ {
		many = append(many, unit(M{"status": "bogus"}))
	}
	add(bad("error cap", ledgerOf(many...), "output capped at 100"))
	return fs
}

func mustParse(b []byte) any {
	v, err := core.Parse(b, core.Limits{})
	if err != nil {
		panic(err)
	}
	return v
}

func TestPortedCases(t *testing.T) {
	for _, f := range corpus() {
		t.Run(f.name, func(t *testing.T) {
			code, stdout, stderr := runValidateBytes(t, f.data)
			if f.exit >= 0 && code != f.exit {
				t.Fatalf("exit %d, want %d\nstdout: %s\nstderr: %.2000s", code, f.exit, stdout, stderr)
			}
			if code == 0 && !strings.HasPrefix(stdout, "PASS: ") {
				t.Fatalf("stdout %q", stdout)
			}
			if code == 0 && stderr != "" {
				t.Fatalf("stderr on success: %q", stderr)
			}
			for _, w := range f.want {
				if !strings.Contains(stderr, w) {
					t.Errorf("stderr lacks %q:\n%.2000s", w, stderr)
				}
			}
			for _, b := range []string{"\x1b", "\x07", "\u0085", "\u202e"} {
				if strings.Contains(stderr, b) {
					t.Errorf("stderr holds raw control %q", b)
				}
			}
		})
	}
}

func TestCleanRunOutput(t *testing.T) {
	code, stdout, stderr := runValidateBytes(t, ledgerOf(unit(nil)))
	if code != 0 || stdout != "PASS: 1 coverage units valid\n" || stderr != "" {
		t.Fatalf("got %d %q %q", code, stdout, stderr)
	}
	code, _, stderr = runValidateBytes(t, []byte(`[`+string(controlPayload)+`]`))
	if code != 1 || stderr != "Failed to parse coverage ledger: invalid JSON syntax\n" {
		t.Fatalf("got %d %q", code, stderr)
	}
}

func TestUsage(t *testing.T) {
	var out, errb bytes.Buffer
	for name, args := range map[string][]string{
		"none":                {},
		"empty path":          {""},
		"two paths":           {"a.json", "b.json"},
		"flag after path":     {"ledger.json", "-run-metadata", "meta.json"},
		"flag after two args": {"ledger.json", "extra", "-run-metadata"},
	} {
		errb.Reset()
		if code := Run("validate-ledger", args, nil, &out, &errb); code != 1 || !strings.HasPrefix(errb.String(), "Usage:") {
			t.Errorf("%s: got %d %q", name, code, errb.String())
		}
	}
	errb.Reset()
	if code := Run("validate-ledger", nil, nil, &out, &errb); code != 1 || !strings.Contains(errb.String(), "Usage:") {
		t.Fatalf("got %d %q", code, errb.String())
	}
	if code := Run("bogus", nil, nil, &out, &errb); code != 2 {
		t.Fatalf("got %d", code)
	}
}

func TestInputHandling(t *testing.T) {
	dir := t.TempDir()
	t.Run("missing file reflects no path", func(t *testing.T) {
		code, _, stderr := runValidateFile(filepath.Join(dir, "missing-"+controlPayload+".json"))
		if code != 1 || stderr != "Failed to read coverage ledger: input could not be opened or read safely\n" {
			t.Fatalf("got %d %q", code, stderr)
		}
	})
	t.Run("directory", func(t *testing.T) {
		code, _, stderr := runValidateFile(dir)
		if code != 1 || !strings.Contains(stderr, "input must be a regular file") {
			t.Fatalf("got %d %q", code, stderr)
		}
	})
	t.Run("invalid UTF-8", func(t *testing.T) {
		data := bytes.Replace(ledgerOf(unit(nil)), []byte("Update-user route"), []byte("Update\x80"), 1)
		code, _, stderr := runValidateBytes(t, data)
		if code != 1 || !strings.Contains(stderr, "input is not valid UTF-8") {
			t.Fatalf("got %d %q", code, stderr)
		}
	})
	t.Run("oversized", func(t *testing.T) {
		data := append([]byte("["), bytes.Repeat([]byte(" "), core.MaxInputBytes)...)
		code, _, stderr := runValidateBytes(t, data)
		if code != 1 || !strings.Contains(stderr, "input exceeds 5242880 byte limit") {
			t.Fatalf("got %d %.200q", code, stderr)
		}
	})
	t.Run("exactly at the limit", func(t *testing.T) {
		data := append([]byte("[]"), bytes.Repeat([]byte(" "), core.MaxInputBytes-2)...)
		code, stdout, _ := runValidateBytes(t, data)
		if code != 0 || !strings.HasPrefix(stdout, "PASS") {
			t.Fatalf("got %d %q", code, stdout)
		}
	})
	if runtime.GOOS == "windows" {
		return
	}
	t.Run("symlink", func(t *testing.T) {
		target := filepath.Join(dir, "target.json")
		link := filepath.Join(dir, "link.json")
		if err := os.WriteFile(target, ledgerOf(unit(nil)), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(target, link); err != nil {
			t.Fatal(err)
		}
		code, _, stderr := runValidateFile(link)
		if code != 1 || !strings.Contains(stderr, "input must not be a symlink") {
			t.Fatalf("got %d %q", code, stderr)
		}
	})
}

func TestDocumentLimits(t *testing.T) {
	// The parser enforces every bound while it reads, so each case is text.
	text := func(units, extra string) []byte { return []byte("[" + units + extra + "]") }
	if _, _, fail := checkText(text(strings.Repeat("null,", 9999)+"null", "")); fail != "" {
		t.Errorf("10000 units: %s", fail)
	}
	if _, errs, _ := checkText(text(strings.Repeat("null,", 9999)+"null", "")); len(errs) != core.MaxErrors {
		t.Errorf("got %d errors, want the cap", len(errs))
	}
	if _, _, fail := checkText(text(strings.Repeat("null,", 10000)+"null", "")); !strings.Contains(fail, "10000 item array limit") {
		t.Errorf("10001 units: %q", fail)
	}
	if _, errs, _ := checkText([]byte(`{"units": []}`)); len(errs) != 1 || errs[0] != "$: expected a top-level array" {
		t.Errorf("got %v", errs)
	}
	if _, _, fail := checkText(mustLedgerWith(unit(M{"extra": make(A, 1001)}))); !strings.Contains(fail, "1000 item array limit") {
		t.Errorf("1001 items: %q", fail)
	}
	if _, _, fail := checkText(nested(65, "0")); !strings.Contains(fail, "nesting depth limit 64") {
		t.Errorf("depth 65: %q", fail)
	}
	if _, _, fail := checkText(nested(64, "0")); fail != "" {
		t.Errorf("depth 64: %q", fail)
	}
	for _, text := range []string{"", "]", "[1 2]", `{"a":1,}`, `{"a"}`, `[1,,2]`, "[] []"} {
		if _, _, fail := checkText([]byte(text)); fail == "" {
			t.Errorf("%q accepted", text)
		}
	}
}

func mustLedgerWith(u M) []byte { return ledgerOf(u) }

func TestHelpers(t *testing.T) {
	if got := encodeCanonicalRef("route:POST /users"); got != "route%3APOST%20%2Fusers" {
		t.Errorf("got %s", got)
	}
	if encodeCanonicalRef("route name") == encodeCanonicalRef("route-name") {
		t.Error("collision")
	}
	if id, ok := canonicalCoverageID(mustParse([]byte(`{"surface":"a","boundary":"b","subsystem":"c","attack_class":"d","lifecycle":"retry"}`)).(*core.Object)); !ok || id != "a::b::c::d::retry" {
		t.Errorf("got %q %v", id, ok)
	}
	for _, ref := range []string{"bad\u0000ref", "hidden\u200bref", " padded", "caf\u00e9", "caf%E9", "100%", "a%2", "a%c3%a9", "e\u0301"} {
		if isCanonicalRef(ref) {
			t.Errorf("%q accepted", ref)
		}
	}
	for _, ref := range []string{"src/router.ts#POST /users/:id", "caf%C3%A9", "100%25", "a b"} {
		if !isCanonicalRef(ref) {
			t.Errorf("%q rejected", ref)
		}
	}
}

// update rewrites the golden file from the current output: go test -update.
var update = flag.Bool("update", false, "rewrite testdata/corpus.golden.json")

type goldenRecord struct {
	Name   string `json:"name"`
	Exit   int    `json:"exit"`
	Stdout string `json:"stdout"`
	Stderr string `json:"stderr"`
}

// TestCorpusGolden requires the exact status and output for every corpus
// fixture. testdata/corpus.golden.json pins the output of the Go validator;
// go test -update rewrites it, and the diff is the review. The reassignment
// histories need no records: the exhaustive TestReassignmentHistories states
// which of them are valid.
func TestCorpusGolden(t *testing.T) {
	if *update {
		var records []goldenRecord
		for _, f := range corpus() {
			code, stdout, stderr := runValidateBytes(t, f.data)
			records = append(records, goldenRecord{f.name, code, stdout, stderr})
		}
		out, err := json.MarshalIndent(records, "", " ")
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile("testdata/corpus.golden.json", append(out, '\n'), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	data, err := os.ReadFile("testdata/corpus.golden.json")
	if err != nil {
		t.Fatal(err)
	}
	var records []goldenRecord
	if err := json.Unmarshal(data, &records); err != nil {
		t.Fatal(err)
	}
	byName := map[string]goldenRecord{}
	for _, r := range records {
		byName[r.Name] = r
	}
	fixtures := corpus()
	if len(byName) != len(records) || len(records) != len(fixtures) {
		t.Fatalf("%d golden records (%d distinct) for %d fixtures", len(records), len(byName), len(fixtures))
	}
	for _, f := range fixtures {
		want, ok := byName[f.name]
		if !ok {
			t.Fatalf("no golden record for fixture %q", f.name)
		}
		t.Run(f.name, func(t *testing.T) {
			code, stdout, stderr := runValidateBytes(t, f.data)
			if code != want.Exit || stdout != want.Stdout || stderr != want.Stderr {
				t.Fatalf("output differs from the golden record\nwant exit %d stdout %q stderr %.600q\n got exit %d stdout %q stderr %.600q",
					want.Exit, want.Stdout, want.Stderr, code, stdout, stderr)
			}
		})
	}
}
