package ledger

import (
	"audit-tool/internal/core"
	"bytes"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

// A1: close takes only checks owned by the unit's assignment owner.
func TestCloseRefusesChecksOfAnotherAgent(t *testing.T) {
	id := idOf("b-progress") // owned by hunter-1
	e := newEnv(t, fixtureUnits())
	res := e.write("result.json", hunterResult(resultUnit(id, "covered", M{"checks": A{sourceCheck("hunter-1"), sourceCheck("verifier-1")}})))
	if msg := e.refused("close", "-id", id, "-result", res); !strings.Contains(msg, "checks[1]") || !strings.Contains(msg, "is not the assignment owner") {
		t.Error(msg)
	}
	res = e.write("only.json", hunterResult(resultUnit(id, "covered", M{"checks": A{sourceCheck("verifier-1")}})))
	e.refused("close", "-id", id, "-result", res)
	e.ok("close", "-id", id, "-result", e.write("own.json", hunterResult(resultUnit(id, "covered", nil))))
}

// A2: a local artifact must exist, as a regular file, below the ledger's
// directory and be reached through no symlink.
func TestLocalArtifactMustExist(t *testing.T) {
	id := idOf("b-progress")
	local := func() M {
		return resultUnit(id, "covered", M{"checks": A{localCheck("hunter-1")}})
	}
	t.Run("close", func(t *testing.T) {
		e := newEnv(t, fixtureUnits())
		res := e.write("result.json", hunterResult(local()))
		if msg := e.refused("close", "-id", id, "-result", res); !strings.Contains(msg, "agents/hunter-1/artifacts/result.txt") || !strings.Contains(msg, "does not exist") {
			t.Error(msg)
		}
		e.artifact("agents/hunter-1/artifacts/result.txt")
		e.ok("close", "-id", id, "-result", res)
	})
	t.Run("a directory is not a regular file", func(t *testing.T) {
		e := newEnv(t, fixtureUnits())
		if err := os.MkdirAll(filepath.Join(e.dir, "agents", "hunter-1", "artifacts", "result.txt"), 0o750); err != nil {
			t.Fatal(err)
		}
		if msg := e.refused("close", "-id", id, "-result", e.write("result.json", hunterResult(local()))); !strings.Contains(msg, "not a regular file") {
			t.Error(msg)
		}
	})
	t.Run("a symlinked file or component is refused", func(t *testing.T) {
		if runtime.GOOS == "windows" {
			t.Skip("symlinks need privileges")
		}
		e := newEnv(t, fixtureUnits())
		real := filepath.Join(e.dir, "elsewhere.txt")
		if err := os.WriteFile(real, []byte("x"), 0o600); err != nil {
			t.Fatal(err)
		}
		dir := filepath.Join(e.dir, "agents", "hunter-1", "artifacts")
		if err := os.MkdirAll(dir, 0o750); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(real, filepath.Join(dir, "result.txt")); err != nil {
			t.Fatal(err)
		}
		res := e.write("result.json", hunterResult(local()))
		if msg := e.refused("close", "-id", id, "-result", res); !strings.Contains(msg, "symlink") {
			t.Error(msg)
		}
		if err := os.Remove(filepath.Join(dir, "result.txt")); err != nil {
			t.Fatal(err)
		}
		if err := os.Remove(dir); err != nil {
			t.Fatal(err)
		}
		other := filepath.Join(e.dir, "stash")
		if err := os.MkdirAll(other, 0o750); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(other, "result.txt"), []byte("x"), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(other, dir); err != nil {
			t.Fatal(err)
		}
		if msg := e.refused("close", "-id", id, "-result", res); !strings.Contains(msg, "symlink") {
			t.Error(msg)
		}
	})
	t.Run("a source check needs no file", func(t *testing.T) {
		e := newEnv(t, fixtureUnits())
		e.ok("close", "-id", id, "-result", e.write("result.json", hunterResult(resultUnit(id, "covered", nil))))
	})
	t.Run("add-check, live and archived", func(t *testing.T) {
		e := newEnv(t, fixtureUnits())
		check := e.write("check.json", localCheck("verifier-1", M{"reviewed_paths": A{"src/authz.ts"}}))
		cid := idOf("c-candidate")
		if msg := e.refused("add-check", "-id", cid, "-check", check); !strings.Contains(msg, "does not exist") {
			t.Error(msg)
		}
		e.artifact("agents/verifier-1/artifacts/result.txt")
		e.ok("add-check", "-id", cid, "-check", check)

		e = newEnv(t, []M{reopenedCandidate()})
		rid := idOf("g-reopened-candidate")
		check = e.write("check.json", localCheck("verifier-3"))
		if msg := e.refused("add-check", "-id", rid, "-wave", "1", "-check", check); !strings.Contains(msg, "does not exist") {
			t.Error(msg)
		}
		e.artifact("agents/verifier-3/artifacts/result.txt")
		e.ok("add-check", "-id", rid, "-wave", "1", "-check", check)
	})
}

// A3: a live add-check is independent of the assignment owner, and a check
// is never recorded twice.
func TestAddCheckIndependenceAndDuplicates(t *testing.T) {
	id := idOf("c-candidate") // owned by hunter-1
	t.Run("the assignment owner is refused", func(t *testing.T) {
		e := newEnv(t, fixtureUnits())
		msg := e.refused("add-check", "-id", id, "-check", e.write("check.json", sourceCheck("hunter-1", M{"reviewed_paths": A{"src/authz.ts"}})))
		if !strings.Contains(msg, "assignment owner of this unit") {
			t.Error(msg)
		}
	})
	t.Run("an identical check is refused, a variant is not", func(t *testing.T) {
		e := newEnv(t, fixtureUnits())
		check := sourceCheck("verifier-1", M{"reviewed_paths": A{"src/authz.ts", "src/router.ts"}})
		e.ok("add-check", "-id", id, "-check", e.write("check.json", check))
		reordered := sourceCheck("verifier-1", M{"reviewed_paths": A{"src/router.ts", "src/authz.ts"}})
		for _, c := range []M{check, reordered} {
			if msg := e.refused("add-check", "-id", id, "-check", e.write("again.json", c)); !strings.Contains(msg, "duplicates one already recorded") {
				t.Error(msg)
			}
		}
		e.ok("add-check", "-id", id, "-check", e.write("other.json", sourceCheck("verifier-1", M{"reviewed_paths": A{"src/router.ts"}, "result": "A different result."})))
	})
	t.Run("an identical check on an archived attempt is refused", func(t *testing.T) {
		e := newEnv(t, []M{reopenedCandidate()})
		rid := idOf("g-reopened-candidate")
		dup := sourceCheck("verifier-1", M{"reviewed_paths": A{"src/router.ts"}})
		if msg := e.refused("add-check", "-id", rid, "-wave", "1", "-check", e.write("check.json", dup)); !strings.Contains(msg, "duplicates one already recorded") {
			t.Error(msg)
		}
	})
}

// A4: -fingerprint attaches a verifier check and a fingerprint to a unit that
// was already hunted.
func TestAddCheckWithFingerprint(t *testing.T) {
	verifier := func() M { return sourceCheck("verifier-1", M{"reviewed_paths": A{"src/authz.ts"}}) }
	for _, name := range []string{"d-covered", "e-blocked", "c-candidate"} {
		t.Run(name, func(t *testing.T) {
			e := newEnv(t, fixtureUnits())
			id := idOf(name)
			got := string(e.ok("add-check", "-id", id, "-check", e.write("check.json", verifier()), "-fingerprint", "carried-root-cause"))
			units, _ := asArray(mustParse([]byte(got)))
			var u *core.Object
			for _, x := range units {
				if o, _ := asObject(x); isStr(o.Get("coverage_id"), id) {
					u = o
				}
			}
			if !isStr(u.Get("status"), "candidate") {
				t.Errorf("status %v", u.Get("status"))
			}
			prints := stringsIn(u.Get("result_fingerprints"))
			count := 0
			for _, p := range prints {
				if p == "carried-root-cause" {
					count++
				}
			}
			if count != 1 {
				t.Errorf("fingerprints %v", prints)
			}
			if got := stringsIn(u.Get("reviewed_paths")); len(got) < 2 || got[len(got)-1] != "src/authz.ts" {
				t.Errorf("reviewed_paths %v", got)
			}
			if name == "e-blocked" && len(stringsIn(u.Get("unresolved"))) != 1 {
				t.Error("the blocker must stay recorded")
			}
		})
	}
	t.Run("an existing fingerprint is not repeated", func(t *testing.T) {
		e := newEnv(t, fixtureUnits())
		got := string(e.ok("add-check", "-id", idOf("c-candidate"), "-check", e.write("check.json", verifier()), "-fingerprint", "src-router-missing-owner-check"))
		if strings.Count(got, "src-router-missing-owner-check") != 1 {
			t.Error(got)
		}
	})
	t.Run("other states are refused", func(t *testing.T) {
		e := newEnv(t, fixtureUnits())
		for _, name := range []string{"a-planned", "b-progress", "f-reopened"} {
			if msg := e.refused("add-check", "-id", idOf(name), "-check", e.write("check.json", verifier()), "-fingerprint", "fp"); !strings.Contains(msg, "needs covered, candidate, or blocked") {
				t.Errorf("%s: %s", name, msg)
			}
		}
	})
	t.Run("covered still needs the flag", func(t *testing.T) {
		e := newEnv(t, fixtureUnits())
		if msg := e.refused("add-check", "-id", idOf("d-covered"), "-check", e.write("check.json", verifier())); !strings.Contains(msg, "needs candidate") {
			t.Error(msg)
		}
	})
	t.Run("the assignment owner is still refused", func(t *testing.T) {
		e := newEnv(t, fixtureUnits())
		e.refused("add-check", "-id", idOf("d-covered"), "-check", e.write("check.json", sourceCheck("hunter-1", M{"reviewed_paths": A{"src/authz.ts"}})), "-fingerprint", "fp")
	})
	t.Run("an invalid fingerprint is refused", func(t *testing.T) {
		e := newEnv(t, fixtureUnits())
		if msg := e.refused("add-check", "-id", idOf("d-covered"), "-check", e.write("check.json", verifier()), "-fingerprint", "not stable"); !strings.Contains(msg, "invalid fingerprint") {
			t.Error(msg)
		}
	})
	t.Run("not with -wave", func(t *testing.T) {
		e := newEnv(t, []M{reopenedCandidate()})
		code, _, stderr := e.run("add-check", "-ledger", e.path, "-id", idOf("g-reopened-candidate"), "-wave", "1", "-fingerprint", "fp", "-check", e.write("check.json", verifier()))
		if code != 2 || !strings.Contains(stderr, "cannot be combined with -wave") {
			t.Errorf("exit %d %s", code, stderr)
		}
	})
}

// A5: annotate appends a reason to a live candidate.
func TestAnnotate(t *testing.T) {
	id := idOf("c-candidate")
	t.Run("appends once", func(t *testing.T) {
		e := newEnv(t, fixtureUnits())
		got := e.ok("annotate", "-id", id, "-unresolved", "validation_budget_exhausted_again")
		want := fixtureUnits()
		want[2]["unresolved"] = A{"validation_budget_exhausted", "validation_budget_exhausted_again"}
		e.expect(got, want, 2)
		e.ok("annotate", "-id", id, "-unresolved", "validation_budget_exhausted_again")
		if !bytes.Equal(got, e.read()) {
			t.Error("a repeated annotation changed the file")
		}
	})
	t.Run("only a candidate", func(t *testing.T) {
		e := newEnv(t, fixtureUnits())
		for _, name := range []string{"a-planned", "b-progress", "d-covered", "e-blocked", "f-reopened"} {
			if msg := e.refused("annotate", "-id", idOf(name), "-unresolved", "validation_budget_exhausted"); !strings.Contains(msg, "needs candidate") {
				t.Errorf("%s: %s", name, msg)
			}
		}
	})
	t.Run("invalid text", func(t *testing.T) {
		e := newEnv(t, fixtureUnits())
		if msg := e.refused("annotate", "-id", id, "-unresolved", " padded"); !strings.Contains(msg, "unresolved") {
			t.Error(msg)
		}
	})
	t.Run("usage", func(t *testing.T) {
		e := newEnv(t, fixtureUnits())
		if code, _, _ := e.run("annotate", "-ledger", e.path, "-id", id); code != 2 {
			t.Errorf("exit %d", code)
		}
		if !strings.Contains(usageText, "annotate") {
			t.Error("usage text omits annotate")
		}
	})
}

// A6 and A7: validate-ledger.
func TestValidateRejectsDuplicateKeysAnywhere(t *testing.T) {
	text := strings.Replace(string(ledgerOf(covered(nil))), `"invariant":"The route checks object ownership."`, `"invariant":"The route checks object ownership.","invariant":"x"`, 1)
	code, _, stderr := runValidateBytes(t, []byte(text))
	if code != 1 || !strings.Contains(stderr, `$[0].local_checks[0]: repeats object key "invariant"`) || strings.Count(stderr, "ERROR:") != 1 {
		t.Errorf("exit %d %q", code, stderr)
	}
}

func runValidateWith(t *testing.T, metadata string, ledger []byte) (int, string, string) {
	t.Helper()
	dir := t.TempDir()
	path := filepath.Join(dir, "coverage-ledger.json")
	if err := os.WriteFile(path, ledger, 0o600); err != nil {
		t.Fatal(err)
	}
	args := []string{path}
	if metadata != "" {
		meta := filepath.Join(dir, "run-metadata.json")
		if err := os.WriteFile(meta, []byte(metadata), 0o600); err != nil {
			t.Fatal(err)
		}
		args = []string{"-run-metadata", meta, path}
	}
	var out, errb bytes.Buffer
	code := Run("validate-ledger", args, nil, &out, &errb)
	return code, out.String(), errb.String()
}

func TestValidateRunMetadata(t *testing.T) {
	live := covered(M{"local_checks": A{localCheck("hunter-1")}})
	archived := unit(M{"attempts": A{archivedAttempt(M{"local_checks": A{localCheck("hunter-1")}})}, "wave": 2})
	withLocal, archivedLocal, sourceOnlyLedger := ledgerOf(live), ledgerOf(archived), ledgerOf(covered(nil))
	const source = `{"execution_policy":"source-only"}`
	const sandboxed = `{"execution_policy":"sandboxed-source-and-local-only","sandbox_controls":{"no_external_network":true}}`
	for _, c := range []struct {
		name, metadata string
		ledger         []byte
		exit           int
		want           string
	}{
		{"source-only, live local check", source, withLocal, 1, "$[0].local_checks[0].method: a source-only run cannot hold a local check"},
		{"source-only, archived local check", source, archivedLocal, 1, "$[0].attempts[0].local_checks[0].method"},
		{"source-only, source checks", source, sourceOnlyLedger, 0, "PASS"},
		{"full sandbox, local check", sandboxed, withLocal, 0, "PASS"},
		{"pending policy", `{"execution_policy":"pending","sandbox_controls":null}`, withLocal, 0, "PASS"},
		{"no policy", `{}`, withLocal, 0, "PASS"},
		{"no flag", "", withLocal, 0, "PASS"},
		{"malformed metadata", `{`, withLocal, 1, "run metadata"},
		{"metadata array", `[]`, withLocal, 1, "run metadata"},
		{"repeated policy key", `{"execution_policy":"pending","execution_policy":"source-only"}`, withLocal, 1, `Failed to parse run metadata: $: repeats object key "execution_policy"`},
		{"repeated other key", `{"execution_policy":"source-only","a":{"k":1,"k":2}}`, sourceOnlyLedger, 1, `$.a: repeats object key "k"`},
		{"policy is an array", `{"execution_policy":["source-only"]}`, withLocal, 1, "$.execution_policy: expected a string, got array"},
		{"policy is null", `{"execution_policy":null}`, withLocal, 1, "$.execution_policy: expected a string, got null"},
	} {
		t.Run(c.name, func(t *testing.T) {
			code, stdout, stderr := runValidateWith(t, c.metadata, c.ledger)
			if code != c.exit || !strings.Contains(stdout+stderr, c.want) {
				t.Errorf("exit %d stdout %q stderr %q", code, stdout, stderr)
			}
		})
	}
	t.Run("unreadable metadata", func(t *testing.T) {
		dir := t.TempDir()
		path := filepath.Join(dir, "coverage-ledger.json")
		if err := os.WriteFile(path, sourceOnlyLedger, 0o600); err != nil {
			t.Fatal(err)
		}
		var out, errb bytes.Buffer
		if code := Run("validate-ledger", []string{"-run-metadata", filepath.Join(dir, "none.json"), path}, nil, &out, &errb); code != 1 || !strings.Contains(errb.String(), "run metadata") {
			t.Errorf("exit %d %q", code, errb.String())
		}
	})
}

func TestValidateRunMetadataFlagMustNotBeEmpty(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "coverage-ledger.json")
	if err := os.WriteFile(path, ledgerOf(covered(nil)), 0o600); err != nil {
		t.Fatal(err)
	}
	meta := filepath.Join(dir, "run-metadata.json")
	if err := os.WriteFile(meta, []byte(`{"execution_policy":"source-only"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		name string
		args []string
		exit int
		want string
	}{
		{"omitted", []string{path}, 0, "PASS"},
		{"valid file", []string{"-run-metadata", meta, path}, 0, "PASS"},
		{"empty with equals", []string{"-run-metadata=", path}, 1, "Usage:"},
		{"empty argument", []string{"-run-metadata", "", path}, 1, "Usage:"},
	} {
		t.Run(c.name, func(t *testing.T) {
			var out, errb bytes.Buffer
			code := Run("validate-ledger", c.args, nil, &out, &errb)
			if code != c.exit || !strings.Contains(out.String()+errb.String(), c.want) {
				t.Errorf("exit %d stdout %q stderr %q", code, out.String(), errb.String())
			}
		})
	}
}
