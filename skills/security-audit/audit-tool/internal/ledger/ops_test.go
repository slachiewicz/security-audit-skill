package ledger

import (
	"audit-tool/internal/core"
	"bytes"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"strings"
	"testing"
)

// mk builds a unit whose identity differs per surface name, so the ledger
// stays sorted by coverage ID in the order of the names.
func mk(name string, over M) M {
	refs := defaultRefs()
	refs["surface"] = name
	over["canonical_refs"] = refs
	over["surface"] = name
	return unit(over)
}

func fixtureUnits() []M {
	return []M{
		mk("a-planned", M{}),
		mk("b-progress", M{"status": "in_progress", "agent_id": "hunter-1"}),
		mk("c-candidate", M{
			"status": "candidate", "agent_id": "hunter-1", "reviewed_paths": A{"src/router.ts"},
			"local_checks":        A{sourceCheck("hunter-1")},
			"result_fingerprints": A{"src-router-missing-owner-check"}, "unresolved": A{"validation_budget_exhausted"},
		}),
		mk("d-covered", M{"status": "covered", "agent_id": "hunter-1", "reviewed_paths": A{"src/router.ts"}, "local_checks": A{sourceCheck("hunter-1")}}),
		mk("e-blocked", M{
			"status": "blocked", "agent_id": "hunter-1", "reviewed_paths": A{"src/router.ts"}, "local_checks": A{sourceCheck("hunter-1")},
			"unresolved": A{"The deployed policy is unavailable."},
		}),
		mk("f-reopened", M{"attempts": A{archivedAttempt()}, "wave": 2}),
	}
}

func idOf(name string) string { return mk(name, M{})["coverage_id"].(string) }

func ledgerFile(units []M) []byte {
	arr := make(A, len(units))
	for i, u := range units {
		arr[i] = u
	}
	return core.Marshal(mustParse(marshal(arr)))
}

type env struct {
	t    *testing.T
	dir  string
	path string
}

func newEnv(t *testing.T, units []M) *env {
	t.Helper()
	e := &env{t: t, dir: t.TempDir()}
	e.path = filepath.Join(e.dir, "coverage-ledger.json")
	if err := os.WriteFile(e.path, ledgerFile(units), 0o640); err != nil {
		t.Fatal(err)
	}
	return e
}

func (e *env) write(name string, v any) string {
	e.t.Helper()
	p := filepath.Join(e.dir, name)
	if err := os.WriteFile(p, marshal(v), 0o600); err != nil {
		e.t.Fatal(err)
	}
	return p
}

// artifact creates the retained file a local check names, below the
// directory that holds the ledger.
func (e *env) artifact(rel string) {
	e.t.Helper()
	p := filepath.Join(e.dir, filepath.FromSlash(rel))
	if err := os.MkdirAll(filepath.Dir(p), 0o750); err != nil {
		e.t.Fatal(err)
	}
	if err := os.WriteFile(p, []byte("retained evidence\n"), 0o600); err != nil {
		e.t.Fatal(err)
	}
}

func (e *env) read() []byte {
	e.t.Helper()
	b, err := os.ReadFile(e.path)
	if err != nil {
		e.t.Fatal(err)
	}
	return b
}

func (e *env) run(args ...string) (int, string, string) {
	var out, errb bytes.Buffer
	code := Run("ledger", args, nil, &out, &errb)
	return code, out.String(), errb.String()
}

func (e *env) noTempFiles() {
	e.t.Helper()
	entries, err := os.ReadDir(e.dir)
	if err != nil {
		e.t.Fatal(err)
	}
	for _, en := range entries {
		if strings.HasSuffix(en.Name(), ".tmp") || strings.HasSuffix(en.Name(), ".lock") {
			e.t.Errorf("leftover temporary or lock file %s", en.Name())
		}
	}
}

// ok runs an operation that must succeed and returns the new file contents.
func (e *env) ok(op string, args ...string) []byte {
	e.t.Helper()
	id := ""
	for i, a := range args {
		if a == "-id" {
			id = args[i+1]
		}
	}
	code, stdout, stderr := e.run(append([]string{op, "-ledger", e.path}, args...)...)
	if code != 0 || stdout != "OK: "+op+" "+id+"\n" || stderr != "" {
		e.t.Fatalf("%s: exit %d\nstdout: %q\nstderr: %s", op, code, stdout, stderr)
	}
	e.noTempFiles()
	if c, _, stderr := runValidateFile(e.path); c != 0 {
		e.t.Fatalf("result does not validate: %s", stderr)
	}
	return e.read()
}

// refused runs an operation that must be refused and checks the file is untouched.
func (e *env) refused(op string, args ...string) string {
	e.t.Helper()
	before := e.read()
	info, _ := os.Stat(e.path)
	code, stdout, stderr := e.run(append([]string{op, "-ledger", e.path}, args...)...)
	if code != 1 || stdout != "" || !strings.Contains(stderr, "refused: ") {
		e.t.Fatalf("%s: exit %d stdout %q stderr %q, want a refusal", op, code, stdout, stderr)
	}
	if after := e.read(); !bytes.Equal(before, after) {
		e.t.Fatalf("%s: refused operation changed the file", op)
	}
	after, _ := os.Stat(e.path)
	if !os.SameFile(info, after) || !info.ModTime().Equal(after.ModTime()) {
		e.t.Fatalf("%s: refused operation replaced the file", op)
	}
	e.noTempFiles()
	return stderr
}

// expect compares the file with the ledger built from units: equal as
// documents, in the canonical layout, and with every unit outside touched
// byte-identical to the original file.
func (e *env) expect(got []byte, units []M, touched ...int) {
	e.t.Helper()
	var g, w any
	if err := json.Unmarshal(got, &g); err != nil {
		e.t.Fatal(err)
	}
	if err := json.Unmarshal(ledgerFile(units), &w); err != nil {
		e.t.Fatal(err)
	}
	if !reflect.DeepEqual(g, w) {
		e.t.Fatalf("documents differ\n got: %s\nwant: %s", marshal(g), marshal(w))
	}
	if canon := core.Marshal(mustParse(got)); !bytes.Equal(canon, got) {
		e.t.Fatalf("file is not in the canonical layout:\n%s", got)
	}
	orig, now := unitChunks(ledgerFile(fixtureUnitsFor(units))), unitChunks(got)
	if len(orig) != len(now) {
		e.t.Fatalf("unit count changed: %d -> %d", len(orig), len(now))
	}
	for i := range orig {
		isTouched := false
		for _, t := range touched {
			isTouched = isTouched || t == i
		}
		if !isTouched && orig[i] != now[i] {
			e.t.Fatalf("untouched unit %d changed", i)
		}
	}
}

// fixtureUnitsFor returns the pristine fixture units matching the length of units.
func fixtureUnitsFor(units []M) []M { return fixtureUnits()[:len(units)] }

func unitChunks(file []byte) []string {
	arr, _ := asArray(mustParse(file))
	out := make([]string, len(arr))
	for i, u := range arr {
		out[i] = strings.TrimSuffix(string(core.Marshal(u)), "\n")
	}
	return out
}

func TestAssign(t *testing.T) {
	t.Run("legal transition", func(t *testing.T) {
		e := newEnv(t, fixtureUnits())
		got := e.ok("assign", "-id", idOf("a-planned"), "-agent", "hunter-2")
		want := fixtureUnits()
		want[0]["status"], want[0]["agent_id"] = "in_progress", "hunter-2"
		e.expect(got, want, 0)
		info, _ := os.Stat(e.path)
		if runtime.GOOS != "windows" && info.Mode().Perm() != 0o640 {
			t.Errorf("mode %v", info.Mode().Perm())
		}
	})
	t.Run("wrong source state", func(t *testing.T) {
		e := newEnv(t, fixtureUnits())
		for _, name := range []string{"b-progress", "c-candidate", "d-covered", "e-blocked"} {
			msg := e.refused("assign", "-id", idOf(name), "-agent", "hunter-2")
			if !strings.Contains(msg, "needs planned") {
				t.Errorf("%s: %s", name, msg)
			}
		}
	})
	t.Run("unknown unit", func(t *testing.T) {
		newEnv(t, fixtureUnits()).refused("assign", "-id", "nope", "-agent", "hunter-2")
	})
	t.Run("invalid agent", func(t *testing.T) {
		e := newEnv(t, fixtureUnits())
		msg := e.refused("assign", "-id", idOf("a-planned"), "-agent", "Bad Agent")
		if !strings.Contains(msg, "safe agent ID") {
			t.Error(msg)
		}
	})
	t.Run("archived participant", func(t *testing.T) {
		e := newEnv(t, fixtureUnits())
		msg := e.refused("assign", "-id", idOf("f-reopened"), "-agent", "hunter-1")
		if !strings.Contains(msg, "current assignment owner must be fresh") || !strings.Contains(msg, "the assign would make the ledger invalid") {
			t.Error(msg)
		}
		e.ok("assign", "-id", idOf("f-reopened"), "-agent", "hunter-2")
	})
}

func hunterResult(units ...M) M {
	return M{"units": unitsA(units), "candidates": A{}, "hardening": A{}, "uncovered": A{}}
}

func unitsA(units []M) A {
	out := A{}
	for _, u := range units {
		out = append(out, u)
	}
	return out
}

func resultUnit(id, disposition string, over M) M {
	u := M{
		"coverage_id": id, "disposition": disposition, "reviewed_paths": A{"src/router.ts"},
		"checks":                 A{sourceCheck("hunter-1")},
		"candidate_fingerprints": A{}, "unresolved": A{},
	}
	for k, v := range over {
		u[k] = v
	}
	return u
}

func TestClose(t *testing.T) {
	id := idOf("b-progress")
	t.Run("legal covered", func(t *testing.T) {
		e := newEnv(t, fixtureUnits())
		res := e.write("result.json", hunterResult(resultUnit("other", "covered", nil), resultUnit(id, "covered", nil)))
		got := e.ok("close", "-id", id, "-result", res)
		want := fixtureUnits()
		want[1]["status"], want[1]["reviewed_paths"], want[1]["local_checks"] = "covered", A{"src/router.ts"}, A{sourceCheck("hunter-1")}
		e.expect(got, want, 1)
	})
	t.Run("ignores prior_record_status", func(t *testing.T) {
		e := newEnv(t, fixtureUnits())
		result := hunterResult(resultUnit(id, "covered", nil))
		result["prior_record_status"] = A{M{"fingerprint": "fp-prior", "status": "still_present", "evidence": A{M{"file": "src/router.ts", "line": 3}}}}
		got := e.ok("close", "-id", id, "-result", e.write("result.json", result))
		want := fixtureUnits()
		want[1]["status"], want[1]["reviewed_paths"], want[1]["local_checks"] = "covered", A{"src/router.ts"}, A{sourceCheck("hunter-1")}
		e.expect(got, want, 1)
	})
	t.Run("refuses a result file as artifact", func(t *testing.T) {
		e := newEnv(t, fixtureUnits())
		for _, name := range []string{"result.json", "Result.json", "RESULT.JSON", "result-2.JSON"} {
			e.artifact("agents/hunter-1/artifacts/" + name)
			res := e.write("result.json", hunterResult(resultUnit(id, "covered", M{
				"checks": A{localCheck("hunter-1", M{"artifact": "agents/hunter-1/artifacts/" + name})},
			})))
			if msg := e.refused("close", "-id", id, "-result", res); !strings.Contains(msg, "not evidence") {
				t.Errorf("%s: %s", name, msg)
			}
		}
	})
	t.Run("legal candidate and blocked", func(t *testing.T) {
		e := newEnv(t, fixtureUnits())
		e.artifact("agents/hunter-1/artifacts/result.txt")
		res := e.write("result.json", hunterResult(resultUnit(id, "candidate", M{
			"candidate_fingerprints": A{"fp-1"}, "unresolved": A{"optional"},
			"checks":         A{sourceCheck("hunter-1"), localCheck("hunter-1", M{"reviewed_paths": A{"src/authz.ts"}})},
			"reviewed_paths": A{"src/router.ts", "src/authz.ts"},
		})))
		got := e.ok("close", "-id", id, "-result", res)
		want := fixtureUnits()
		want[1]["status"] = "candidate"
		want[1]["reviewed_paths"] = A{"src/router.ts", "src/authz.ts"}
		want[1]["local_checks"] = A{sourceCheck("hunter-1"), localCheck("hunter-1", M{"reviewed_paths": A{"src/authz.ts"}})}
		want[1]["result_fingerprints"], want[1]["unresolved"] = A{"fp-1"}, A{"optional"}
		e.expect(got, want, 1)

		e = newEnv(t, fixtureUnits())
		res = e.write("result.json", hunterResult(resultUnit(id, "blocked", M{"unresolved": A{"blocker"}})))
		e.ok("close", "-id", id, "-result", res)
	})
	t.Run("wrong source state", func(t *testing.T) {
		e := newEnv(t, fixtureUnits())
		for _, name := range []string{"a-planned", "c-candidate", "d-covered"} {
			res := e.write("result.json", hunterResult(resultUnit(idOf(name), "covered", nil)))
			msg := e.refused("close", "-id", idOf(name), "-result", res)
			if !strings.Contains(msg, "needs in_progress") {
				t.Errorf("%s: %s", name, msg)
			}
		}
	})
	refusals := map[string]struct {
		unit M
		want string
	}{
		"covered with unresolved":       {resultUnit(id, "covered", M{"unresolved": A{"x"}}), "unresolved"},
		"candidate without fingerprint": {resultUnit(id, "candidate", nil), "result_fingerprints"},
		"covered with fingerprint":      {resultUnit(id, "covered", M{"candidate_fingerprints": A{"fp"}}), "result_fingerprints"},
		"blocked without unresolved":    {resultUnit(id, "blocked", nil), "unresolved"},
		"no checks":                     {resultUnit(id, "covered", M{"checks": A{}}), "local_checks"},
		"path without owner":            {resultUnit(id, "covered", M{"reviewed_paths": A{"src/router.ts", "src/other.ts"}}), "has no check owner"},
		"bad disposition":               {resultUnit(id, "planned", nil), "disposition"},
		"missing field":                 {resultUnit(id, "covered", M{"checks": nil}), "not an array"},
		"unknown check field":           {resultUnit(id, "covered", M{"checks": A{sourceCheck("hunter-1", M{"extra": 1})}}), "unexpected field"},
		"check not an object":           {resultUnit(id, "covered", M{"checks": A{"x"}}), "expected a check object"},
		"local check without artifact":  {resultUnit(id, "covered", M{"checks": A{localCheck("hunter-1", M{"artifact": nil})}}), "artifact"},
	}
	for name, c := range refusals {
		t.Run("refuses "+name, func(t *testing.T) {
			e := newEnv(t, fixtureUnits())
			res := e.write("result.json", hunterResult(c.unit))
			if msg := e.refused("close", "-id", id, "-result", res); !strings.Contains(msg, c.want) {
				t.Errorf("stderr lacks %q: %s", c.want, msg)
			}
		})
	}
	t.Run("refuses id absent or repeated", func(t *testing.T) {
		e := newEnv(t, fixtureUnits())
		e.refused("close", "-id", id, "-result", e.write("a.json", hunterResult(resultUnit("other", "covered", nil))))
		e.refused("close", "-id", id, "-result", e.write("b.json", hunterResult(resultUnit(id, "covered", nil), resultUnit(id, "covered", nil))))
		e.refused("close", "-id", id, "-result", e.write("c.json", A{}))
		e.refused("close", "-id", id, "-result", e.write("d.json", M{"units": 1}))
		e.refused("close", "-id", id, "-result", filepath.Join(e.dir, "missing.json"))
		if err := os.WriteFile(filepath.Join(e.dir, "e.json"), []byte("{"), 0o600); err != nil {
			t.Fatal(err)
		}
		e.refused("close", "-id", id, "-result", filepath.Join(e.dir, "e.json"))
	})
	t.Run("refuses an archived participant", func(t *testing.T) {
		units := fixtureUnits()
		units[5]["status"], units[5]["agent_id"] = "in_progress", "hunter-2"
		e := newEnv(t, units)
		fid := idOf("f-reopened")
		res := e.write("result.json", hunterResult(resultUnit(fid, "covered", M{"checks": A{sourceCheck("hunter-1")}})))
		if msg := e.refused("close", "-id", fid, "-result", res); !strings.Contains(msg, "is not the assignment owner") {
			t.Error(msg)
		}
		res = e.write("ok.json", hunterResult(resultUnit(fid, "covered", M{"checks": A{sourceCheck("hunter-2")}})))
		e.ok("close", "-id", fid, "-result", res)
	})
}

func TestAddCheck(t *testing.T) {
	id := idOf("c-candidate")
	verifier := localCheck("verifier-1", M{"reviewed_paths": A{"src/authz.ts", "src/router.ts"}})
	t.Run("legal transition", func(t *testing.T) {
		e := newEnv(t, fixtureUnits())
		e.artifact("agents/verifier-1/artifacts/result.txt")
		got := e.ok("add-check", "-id", id, "-check", e.write("check.json", verifier))
		want := fixtureUnits()
		want[2]["local_checks"] = A{sourceCheck("hunter-1"), verifier}
		want[2]["reviewed_paths"] = A{"src/router.ts", "src/authz.ts"}
		e.expect(got, want, 2)
	})
	t.Run("refuses a result file as artifact", func(t *testing.T) {
		e := newEnv(t, fixtureUnits())
		e.artifact("agents/verifier-1/artifacts/result-2.json")
		check := localCheck("verifier-1", M{"reviewed_paths": A{"src/authz.ts", "src/router.ts"}, "artifact": "agents/verifier-1/artifacts/result-2.json"})
		if msg := e.refused("add-check", "-id", id, "-check", e.write("check.json", check)); !strings.Contains(msg, "not evidence") {
			t.Error(msg)
		}
	})
	t.Run("wrong source state", func(t *testing.T) {
		e := newEnv(t, fixtureUnits())
		for _, name := range []string{"a-planned", "b-progress", "d-covered", "e-blocked"} {
			msg := e.refused("add-check", "-id", idOf(name), "-check", e.write("check.json", verifier))
			if !strings.Contains(msg, "needs candidate") {
				t.Errorf("%s: %s", name, msg)
			}
		}
	})
	t.Run("invalid results", func(t *testing.T) {
		e := newEnv(t, fixtureUnits())
		cases := map[string]struct {
			check any
			want  string
		}{
			"bad method":        {sourceCheck("verifier-1", M{"method": "remote"}), "method"},
			"unsafe path":       {sourceCheck("verifier-1", M{"reviewed_paths": A{"../x"}}), "repository-relative path"},
			"unknown field":     {sourceCheck("verifier-1", M{"extra": true}), "unexpected field"},
			"not an object":     {A{}, "expected a check object"},
			"empty paths":       {sourceCheck("verifier-1", M{"reviewed_paths": A{}}), "must not be empty"},
			"foreign artifact":  {localCheck("verifier-1", M{"artifact": "agents/hunter-1/artifacts/x"}), "artifact"},
			"missing invariant": {M{"agent_id": "verifier-1"}, "missing required field"},
		}
		for name, c := range cases {
			msg := e.refused("add-check", "-id", id, "-check", e.write("check.json", c.check))
			if !strings.Contains(msg, c.want) {
				t.Errorf("%s: %s", name, msg)
			}
		}
	})
	t.Run("archived participant", func(t *testing.T) {
		units := fixtureUnits()
		units[5] = mk("f-reopened", M{
			"attempts": A{archivedAttempt()}, "wave": 2, "status": "candidate", "agent_id": "hunter-2",
			"reviewed_paths": A{"src/router.ts"}, "local_checks": A{sourceCheck("hunter-2")}, "result_fingerprints": A{"fp"},
		})
		e := newEnv(t, units)
		fid := idOf("f-reopened")
		msg := e.refused("add-check", "-id", fid, "-check", e.write("check.json", sourceCheck("hunter-1", M{"reviewed_paths": A{"src/authz.ts"}})))
		if !strings.Contains(msg, "prior assignment owner evidence must remain in its archived attempt") {
			t.Error(msg)
		}
		e.ok("add-check", "-id", fid, "-check", e.write("ok.json", sourceCheck("verifier-1", M{"reviewed_paths": A{"src/authz.ts"}})))
	})
}

func TestReopen(t *testing.T) {
	for _, name := range []string{"c-candidate", "d-covered", "e-blocked"} {
		t.Run("legal "+name, func(t *testing.T) {
			e := newEnv(t, fixtureUnits())
			id := idOf(name)
			got := e.ok("reopen", "-id", id, "-reason", "The critic found an unchecked parallel path.")
			want := fixtureUnits()
			var idx int
			for i, u := range want {
				if u["coverage_id"] == id {
					idx = i
				}
			}
			u := want[idx]
			attempt := M{
				"wave": 1, "status": u["status"], "agent_id": u["agent_id"], "reviewed_paths": u["reviewed_paths"],
				"local_checks": u["local_checks"], "result_fingerprints": u["result_fingerprints"], "unresolved": u["unresolved"],
				"reassignment_reason": "The critic found an unchecked parallel path.",
			}
			u["attempts"], u["wave"], u["status"], u["agent_id"] = A{attempt}, 2, "planned", nil
			u["reviewed_paths"], u["local_checks"], u["result_fingerprints"], u["unresolved"] = A{}, A{}, A{}, A{}
			e.expect(got, want, idx)
		})
	}
	t.Run("second reopen appends in order", func(t *testing.T) {
		e := newEnv(t, fixtureUnits())
		fid := idOf("f-reopened")
		e.ok("assign", "-id", fid, "-agent", "hunter-2")
		res := e.write("result.json", hunterResult(resultUnit(fid, "covered", M{"checks": A{sourceCheck("hunter-2")}})))
		e.ok("close", "-id", fid, "-result", res)
		got := string(e.ok("reopen", "-id", fid, "-reason", "Second look."))
		if strings.Count(got, `"reassignment_reason"`) != 2 || !strings.Contains(got, `"wave": 3`) {
			t.Errorf("unexpected content:\n%s", got)
		}
	})
	t.Run("wrong source state", func(t *testing.T) {
		e := newEnv(t, fixtureUnits())
		for _, name := range []string{"a-planned", "b-progress", "f-reopened"} {
			msg := e.refused("reopen", "-id", idOf(name), "-reason", "why")
			if !strings.Contains(msg, "needs covered, candidate, or blocked") {
				t.Errorf("%s: %s", name, msg)
			}
		}
	})
	t.Run("invalid reason", func(t *testing.T) {
		e := newEnv(t, fixtureUnits())
		for _, reason := range []string{" ", "​", " padded", "\u0007", strings.Repeat("x", 4097)} {
			msg := e.refused("reopen", "-id", idOf("d-covered"), "-reason", reason)
			if !strings.Contains(msg, "reassignment_reason: invalid text") {
				t.Errorf("%q: %s", reason, msg)
			}
			if strings.Contains(msg, "\x07") {
				t.Error("raw control in output")
			}
		}
	})
	t.Run("wave cannot be incremented", func(t *testing.T) {
		units := fixtureUnits()
		units[3]["wave"] = 9007199254740991.0
		e := newEnv(t, units)
		e.refused("reopen", "-id", idOf("d-covered"), "-reason", "why")
	})
}

func TestReopenWithSharedArtifact(t *testing.T) {
	t.Run("two local checks of one attempt share an artifact", func(t *testing.T) {
		u := mk("h-shared", M{
			"status": "covered", "agent_id": "hunter-1", "reviewed_paths": A{"src/router.ts"},
			"local_checks": A{localCheck("hunter-1"), localCheck("hunter-1")},
		})
		e := newEnv(t, []M{u})
		e.artifact("agents/hunter-1/artifacts/result.txt")
		if code, _, stderr := runValidateFile(e.path); code != 0 {
			t.Fatalf("live unit does not validate: %s", stderr)
		}
		e.ok("reopen", "-id", idOf("h-shared"), "-reason", "The critic found an unchecked parallel path.")
	})
}

func TestUnassign(t *testing.T) {
	t.Run("legal transition", func(t *testing.T) {
		e := newEnv(t, fixtureUnits())
		got := e.ok("unassign", "-id", idOf("b-progress"))
		want := fixtureUnits()
		want[1]["status"], want[1]["agent_id"] = "planned", nil
		e.expect(got, want, 1)
	})
	t.Run("wrong source state", func(t *testing.T) {
		for _, name := range []string{"a-planned", "c-candidate", "d-covered", "e-blocked"} {
			e := newEnv(t, fixtureUnits())
			if msg := e.refused("unassign", "-id", idOf(name)); !strings.Contains(msg, "needs in_progress") {
				t.Fatalf("%s: %q", name, msg)
			}
		}
	})
	t.Run("unknown unit", func(t *testing.T) {
		e := newEnv(t, fixtureUnits())
		e.refused("unassign", "-id", "no-such-unit")
	})
}

func TestDefer(t *testing.T) {
	t.Run("legal transition", func(t *testing.T) {
		e := newEnv(t, fixtureUnits())
		got := e.ok("defer", "-id", idOf("a-planned"), "-reason", "budget_cannot_reserve_critics_and_validation")
		want := fixtureUnits()
		want[0]["status"], want[0]["unresolved"] = "deferred", A{"budget_cannot_reserve_critics_and_validation"}
		e.expect(got, want, 0)
	})
	t.Run("after a reopen", func(t *testing.T) {
		e := newEnv(t, fixtureUnits())
		got := e.ok("defer", "-id", idOf("f-reopened"), "-reason", "quick_profile_final_critic")
		want := fixtureUnits()
		want[5]["status"], want[5]["unresolved"] = "deferred", A{"quick_profile_final_critic"}
		e.expect(got, want, 5)
	})
	t.Run("wrong source state", func(t *testing.T) {
		e := newEnv(t, fixtureUnits())
		for _, name := range []string{"b-progress", "c-candidate", "d-covered", "e-blocked"} {
			if msg := e.refused("defer", "-id", idOf(name), "-reason", "why"); !strings.Contains(msg, "needs planned") {
				t.Errorf("%s: %s", name, msg)
			}
		}
	})
	t.Run("invalid reason", func(t *testing.T) {
		e := newEnv(t, fixtureUnits())
		for _, reason := range []string{" ", "​", "trailing "} {
			if msg := e.refused("defer", "-id", idOf("a-planned"), "-reason", reason); !strings.Contains(msg, "unresolved[0]: invalid text") {
				t.Errorf("%q: %s", reason, msg)
			}
		}
	})
}

func TestUndefer(t *testing.T) {
	deferred := func() []M {
		units := fixtureUnits()
		units[0]["status"], units[0]["unresolved"] = "deferred", A{"budget_cannot_reserve_critics_and_validation"}
		units[5]["status"], units[5]["unresolved"] = "deferred", A{"quick_profile_final_critic"}
		return units
	}
	t.Run("legal transition", func(t *testing.T) {
		e := newEnv(t, deferred())
		got := e.ok("undefer", "-id", idOf("a-planned"))
		want := deferred()
		want[0]["status"], want[0]["unresolved"] = "planned", A{}
		e.expect(got, want, 0, 5)
	})
	t.Run("keeps the wave and the attempts", func(t *testing.T) {
		e := newEnv(t, deferred())
		got := e.ok("undefer", "-id", idOf("f-reopened"))
		want := deferred()
		want[5]["status"], want[5]["unresolved"] = "planned", A{}
		e.expect(got, want, 0, 5)
	})
	t.Run("defer then undefer round-trips", func(t *testing.T) {
		e := newEnv(t, fixtureUnits())
		e.ok("defer", "-id", idOf("a-planned"), "-reason", "why")
		got := e.ok("undefer", "-id", idOf("a-planned"))
		e.expect(got, fixtureUnits(), 0)
	})
	t.Run("wrong source state", func(t *testing.T) {
		e := newEnv(t, fixtureUnits())
		for _, name := range []string{"a-planned", "b-progress", "c-candidate", "d-covered", "e-blocked"} {
			if msg := e.refused("undefer", "-id", idOf(name)); !strings.Contains(msg, "needs deferred") {
				t.Errorf("%s: %s", name, msg)
			}
		}
	})
	t.Run("rejects a reason", func(t *testing.T) {
		e := newEnv(t, deferred())
		code, _, stderr := e.run("undefer", "-ledger", e.path, "-id", idOf("a-planned"), "-reason", "x")
		if code != 2 || stderr == "" {
			t.Errorf("got %d %q", code, stderr)
		}
	})
}

func TestLifecycle(t *testing.T) {
	e := newEnv(t, fixtureUnits()[:1])
	id := idOf("a-planned")
	e.ok("assign", "-id", id, "-agent", "hunter-1")
	res := e.write("r1.json", hunterResult(resultUnit(id, "candidate", M{"candidate_fingerprints": A{"fp-1"}})))
	e.ok("close", "-id", id, "-result", res)
	e.ok("add-check", "-id", id, "-check", e.write("c.json", sourceCheck("verifier-1", M{"reviewed_paths": A{"src/authz.ts"}})))
	e.ok("reopen", "-id", id, "-reason", "Needs an independent pass.")
	e.refused("assign", "-id", id, "-agent", "verifier-1")
	e.ok("assign", "-id", id, "-agent", "hunter-3")
	res = e.write("r2.json", hunterResult(resultUnit(id, "covered", M{"checks": A{sourceCheck("hunter-3")}})))
	e.ok("close", "-id", id, "-result", res)
	e.ok("reopen", "-id", id, "-reason", "Budget ended.")
	e.ok("defer", "-id", id, "-reason", "quick_profile_final_critic")
	if _, stdout, _ := runValidateFile(e.path); stdout != "PASS: 1 coverage units valid\n" {
		t.Fatal(stdout)
	}
}

func TestInvalidInputsAreRefused(t *testing.T) {
	id := idOf("a-planned")
	t.Run("invalid ledger", func(t *testing.T) {
		units := fixtureUnits()
		units[1]["status"] = "bogus"
		e := newEnv(t, units)
		msg := e.refused("assign", "-id", id, "-agent", "hunter-2")
		if !strings.Contains(msg, "ERROR:") || !strings.Contains(msg, "ledger is invalid") {
			t.Error(msg)
		}
	})
	t.Run("not json", func(t *testing.T) {
		e := newEnv(t, nil)
		if err := os.WriteFile(e.path, []byte("[{"), 0o600); err != nil {
			t.Fatal(err)
		}
		e.refused("assign", "-id", id, "-agent", "hunter-2")
	})
	t.Run("missing ledger is not created", func(t *testing.T) {
		e := newEnv(t, nil)
		missing := filepath.Join(e.dir, "new.json")
		code, _, stderr := e.run("assign", "-ledger", missing, "-id", id, "-agent", "hunter-2")
		if code != 1 || !strings.Contains(stderr, "refused: cannot read ledger") {
			t.Fatalf("got %d %q", code, stderr)
		}
		if _, err := os.Stat(missing); err == nil {
			t.Fatal("ledger was created")
		}
		e.noTempFiles()
	})
	t.Run("duplicate key", func(t *testing.T) {
		e := newEnv(t, fixtureUnits())
		data := bytes.Replace(e.read(), []byte("\"wave\": 1\n"), []byte("\"wave\": 1,\n    \"wave\": 1\n"), 1)
		if err := os.WriteFile(e.path, data, 0o600); err != nil {
			t.Fatal(err)
		}
		if msg := e.refused("assign", "-id", id, "-agent", "hunter-2"); !strings.Contains(msg, "repeats an object key") {
			t.Error(msg)
		}
	})
	t.Run("symlink ledger", func(t *testing.T) {
		if runtime.GOOS == "windows" {
			t.Skip("symlinks need privileges")
		}
		e := newEnv(t, fixtureUnits())
		link := filepath.Join(e.dir, "link.json")
		if err := os.Symlink(e.path, link); err != nil {
			t.Fatal(err)
		}
		before := e.read()
		code, _, stderr := e.run("assign", "-ledger", link, "-id", id, "-agent", "hunter-2")
		if code != 1 || !strings.Contains(stderr, "must not be a symlink") || !bytes.Equal(before, e.read()) {
			t.Fatalf("got %d %q", code, stderr)
		}
	})
	t.Run("directory ledger", func(t *testing.T) {
		e := newEnv(t, nil)
		if code, _, _ := e.run("assign", "-ledger", e.dir, "-id", id, "-agent", "x"); code != 1 {
			t.Fatal(code)
		}
	})
}

func TestUsageErrors(t *testing.T) {
	e := newEnv(t, fixtureUnits())
	id := idOf("a-planned")
	for name, args := range map[string][]string{
		"no operation":       {},
		"unknown operation":  {"merge", "-ledger", e.path},
		"missing ledger":     {"assign", "-id", id, "-agent", "a"},
		"missing id":         {"assign", "-ledger", e.path, "-agent", "a"},
		"missing agent":      {"assign", "-ledger", e.path, "-id", id},
		"missing result":     {"close", "-ledger", e.path, "-id", id},
		"missing check":      {"add-check", "-ledger", e.path, "-id", id},
		"missing reason":     {"reopen", "-ledger", e.path, "-id", id},
		"missing defer":      {"defer", "-ledger", e.path, "-id", id},
		"missing undefer id": {"undefer", "-ledger", e.path},
		"unknown flag":       {"assign", "-ledger", e.path, "-id", id, "-agent", "a", "-force"},
		"flag of other op":   {"assign", "-ledger", e.path, "-id", id, "-reason", "x"},
		"positional":         {"assign", "-ledger", e.path, "-id", id, "-agent", "a", "extra"},
		"empty value":        {"assign", "-ledger", e.path, "-id", id, "-agent", ""},
		"help":               {"assign", "-h"},
	} {
		before := e.read()
		var out, errb bytes.Buffer
		code := Run("ledger", args, nil, &out, &errb)
		if code != 2 || out.Len() != 0 || errb.Len() == 0 {
			t.Errorf("%s: got %d %q %q", name, code, out.String(), errb.String())
		}
		if !bytes.Equal(before, e.read()) {
			t.Errorf("%s: file changed", name)
		}
	}
}

func TestSerializationRoundTrip(t *testing.T) {
	in := `[
  {
    "a": [],
    "b": {},
    "c": "x\u0000\u001f\"\\\n é😀",
    "d": [1, 2.50, 1e3, -0, true, false, null],
    "2": 1
  }
]
`
	want := `[
  {
    "a": [],
    "b": {},
    "c": "x\u0000\u001f\"\\\n é😀",
    "d": [
      1,
      2.50,
      1e3,
      -0,
      true,
      false,
      null
    ],
    "2": 1
  }
]
`
	tree, err := core.Parse([]byte(in), core.Limits{})
	if err != nil {
		t.Fatal(err)
	}
	if got := string(core.Marshal(tree)); got != want {
		t.Fatalf("got:\n%s\nwant:\n%s", got, want)
	}
}

func TestReplaceFileRefusesAChangedLedger(t *testing.T) {
	e := newEnv(t, fixtureUnits())
	before := e.read()
	err := replaceFile(e.path, append(bytes.Clone(before), ' '), []byte("[]\n"))
	var r refusal
	if !errors.As(err, &r) || !bytes.Equal(before, e.read()) {
		t.Fatalf("got %v", err)
	}
	e.noTempFiles()
	if err := replaceFile(e.path, before, []byte("[]\n")); err != nil || string(e.read()) != "[]\n" {
		t.Fatalf("got %v", err)
	}
}

// reopenedCandidate is a unit whose wave 1 attempt is an archived candidate
// (hunter-1 owns it, and verifier-1 already added a check) and whose live
// state, wave 2, is a candidate owned by hunter-2 with a check by verifier-2.
func reopenedCandidate(over ...M) M {
	archived := archivedAttempt(M{
		"status":              "candidate",
		"result_fingerprints": A{"src-router-missing-owner-check"},
		"unresolved":          A{},
		"local_checks":        A{sourceCheck("hunter-1"), sourceCheck("verifier-1", M{"reviewed_paths": A{"src/router.ts"}})},
	})
	u := M{
		"attempts": A{archived}, "wave": 2, "status": "candidate", "agent_id": "hunter-2",
		"reviewed_paths":      A{"src/router.ts", "src/authz.ts"},
		"local_checks":        A{sourceCheck("hunter-2"), sourceCheck("verifier-2", M{"reviewed_paths": A{"src/authz.ts"}})},
		"result_fingerprints": A{"src-router-missing-owner-check"},
	}
	for _, o := range over {
		for k, v := range o {
			u[k] = v
		}
	}
	return mk("g-reopened-candidate", u)
}

func TestAddCheckToArchivedAttempt(t *testing.T) {
	id := idOf("g-reopened-candidate")
	newCheck := func(agent string, paths ...any) M {
		return sourceCheck(agent, M{"reviewed_paths": A(paths)})
	}
	t.Run("legal append", func(t *testing.T) {
		e := newEnv(t, []M{reopenedCandidate()})
		check := newCheck("verifier-3", "src/authz.ts", "src/store.ts")
		got := e.ok("add-check", "-id", id, "-wave", "1", "-check", e.write("check.json", check))
		want := reopenedCandidate()
		a := want["attempts"].(A)[0].(M)
		a["local_checks"] = append(a["local_checks"].(A), check)
		a["reviewed_paths"] = A{"src/router.ts", "src/authz.ts", "src/store.ts"}
		e.expect(got, []M{want}, 0)
	})
	t.Run("live state and other attempt fields stay untouched", func(t *testing.T) {
		e := newEnv(t, []M{reopenedCandidate()})
		got := e.ok("add-check", "-id", id, "-wave", "1", "-check", e.write("check.json", newCheck("verifier-3", "src/router.ts")))
		tree := mustParse(got)
		units, _ := asArray(tree)
		u, _ := asObject(units[0])
		if !core.Equal(u.Get("local_checks"), mustParse(marshal(reopenedCandidate()["local_checks"]))) {
			t.Error("live local_checks changed")
		}
		attempts, _ := asArray(u.Get("attempts"))
		a, _ := asObject(attempts[0])
		for _, k := range []string{"wave", "status", "agent_id", "result_fingerprints", "unresolved", "reassignment_reason"} {
			if !core.Equal(a.Get(k), mustParse(marshal(archivedAttempt(M{"status": "candidate", "result_fingerprints": A{"src-router-missing-owner-check"}, "unresolved": A{}})[k]))) {
				t.Errorf("archived field %s changed", k)
			}
		}
	})
	t.Run("a second check by the same verifier is legal", func(t *testing.T) {
		e := newEnv(t, []M{reopenedCandidate()})
		e.ok("add-check", "-id", id, "-wave", "1", "-check", e.write("check.json", newCheck("verifier-1", "src/authz.ts")))
	})
	t.Run("a local check keeps its artifact under the owner", func(t *testing.T) {
		e := newEnv(t, []M{reopenedCandidate()})
		e.artifact("agents/verifier-3/artifacts/result.txt")
		e.ok("add-check", "-id", id, "-wave", "1", "-check", e.write("check.json", localCheck("verifier-3")))
		msg := e.refused("add-check", "-id", id, "-wave", "1", "-check", e.write("bad.json", localCheck("verifier-4", M{"artifact": "agents/verifier-3/artifacts/result.txt"})))
		if !strings.Contains(msg, "artifact") {
			t.Error(msg)
		}
	})

	refusals := []struct {
		name  string
		unit  M
		wave  string
		check M
		want  string
	}{
		{"non-candidate attempt", reopenedCandidate(M{"attempts": A{archivedAttempt()}}), "1", newCheck("verifier-3", "src/router.ts"), "needs candidate"},
		{"unknown wave", reopenedCandidate(), "5", newCheck("verifier-3", "src/router.ts"), "no archived attempt with wave 5"},
		{"the live wave is not archived", reopenedCandidate(), "2", newCheck("verifier-3", "src/router.ts"), "no archived attempt with wave 2"},
		{"the attempt's own assignment owner", reopenedCandidate(), "1", newCheck("hunter-1", "src/router.ts"), "assignment owner of wave 1"},
		{"the live assignment owner", reopenedCandidate(), "1", newCheck("hunter-2", "src/router.ts"), "another attempt or in the live state"},
		{"a live check owner", reopenedCandidate(), "1", newCheck("verifier-2", "src/router.ts"), "another attempt or in the live state"},
		{"an unsafe path", reopenedCandidate(), "1", newCheck("verifier-3", "../x"), "repository-relative path"},
	}
	for _, c := range refusals {
		t.Run("refuses "+c.name, func(t *testing.T) {
			e := newEnv(t, []M{c.unit})
			msg := e.refused("add-check", "-id", id, "-wave", c.wave, "-check", e.write("check.json", c.check))
			if !strings.Contains(msg, c.want) {
				t.Errorf("want %q in %s", c.want, msg)
			}
		})
	}
	t.Run("refuses an owner from another archived attempt", func(t *testing.T) {
		second := archivedAttempt(M{
			"wave": 2, "agent_id": "hunter-2", "status": "candidate", "result_fingerprints": A{"src-router-missing-owner-check"},
			"unresolved": A{}, "local_checks": A{sourceCheck("hunter-2"), sourceCheck("verifier-2")},
		})
		first := reopenedCandidate()["attempts"].(A)[0]
		u := reopenedCandidate(M{"attempts": A{first, second}, "wave": 3, "agent_id": "hunter-3", "local_checks": A{sourceCheck("hunter-3")}, "reviewed_paths": A{"src/router.ts"}})
		e := newEnv(t, []M{u})
		for _, owner := range []string{"hunter-2", "verifier-2"} {
			msg := e.refused("add-check", "-id", id, "-wave", "1", "-check", e.write("check.json", newCheck(owner, "src/router.ts")))
			if !strings.Contains(msg, "another attempt or in the live state") {
				t.Errorf("%s: %s", owner, msg)
			}
		}
		for _, owner := range []string{"hunter-1", "verifier-1"} {
			msg := e.refused("add-check", "-id", id, "-wave", "2", "-check", e.write("check.json", newCheck(owner, "src/router.ts")))
			if !strings.Contains(msg, "assignment owner of wave 2") && !strings.Contains(msg, "another attempt or in the live state") {
				t.Errorf("%s: %s", owner, msg)
			}
		}
		e.ok("add-check", "-id", id, "-wave", "1", "-check", e.write("ok.json", newCheck("verifier-9", "src/router.ts")))
	})
	t.Run("bad wave flag", func(t *testing.T) {
		e := newEnv(t, []M{reopenedCandidate()})
		for _, w := range []string{"0", "-1", "x", "01", "1.5", "+1", "1.0", "1e0", "1E0", "10e-1", "0x1", " 1", "9007199254740992"} {
			code, _, stderr := e.run("add-check", "-ledger", e.path, "-id", id, "-wave", w, "-check", e.write("check.json", newCheck("verifier-3", "src/router.ts")))
			if code != 2 || !strings.Contains(stderr, "-wave must be a positive integer") {
				t.Errorf("-wave %s: exit %d %s", w, code, stderr)
			}
		}
	})
	t.Run("without wave the live unit is still used", func(t *testing.T) {
		e := newEnv(t, []M{reopenedCandidate()})
		got := e.ok("add-check", "-id", id, "-check", e.write("check.json", newCheck("verifier-3", "src/store.ts")))
		if !strings.Contains(string(got), "src/store.ts") {
			t.Error("live check missing")
		}
	})
}

// The command is stricter than the validator in one respect only: a check
// owned by the archived attempt's own assignment owner is a legal hunter
// check, so the validator accepts it, and the command refuses to append it.
func TestAddCheckRulesMatchValidator(t *testing.T) {
	violations := map[string]string{"hunter-2": "live owner", "verifier-2": "live check owner"}
	for owner, name := range violations {
		u := reopenedCandidate()
		a := u["attempts"].(A)[0].(M)
		a["local_checks"] = append(a["local_checks"].(A), sourceCheck(owner))
		if errs := errorsOf(t, ledgerOf(u)); len(errs) == 0 {
			t.Errorf("validator accepts %s as an archived check owner", name)
		}
	}
	u := reopenedCandidate()
	a := u["attempts"].(A)[0].(M)
	a["local_checks"] = append(a["local_checks"].(A), sourceCheck("hunter-1", M{"reviewed_paths": A{"src/router.ts"}}))
	if errs := errorsOf(t, ledgerOf(u)); len(errs) != 0 {
		t.Errorf("validator rejects the assignment owner's own check: %v", errs)
	}
}
