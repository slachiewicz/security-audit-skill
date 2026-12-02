package ledger

import (
	"bytes"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"

	"audit-tool/internal/core"
)

func asArrayOf(t *testing.T, ledger []byte) []*core.Object {
	t.Helper()
	arr, ok := asArray(mustParse(ledger))
	if !ok {
		t.Fatal("not an array")
	}
	var out []*core.Object
	for _, u := range arr {
		o, _ := asObject(u)
		out = append(out, o)
	}
	return out
}

// A recorded artifact path spells non-ASCII characters as %XX escapes; the
// file on disk carries the decoded name.
func TestLocalArtifactIsFoundUnderItsDecodedName(t *testing.T) {
	const recorded = "agents/hunter-1/artifacts/caf%C3%A9.txt"
	id := idOf("b-progress")
	closeWith := func(e *env) string {
		res := e.write("result.json", hunterResult(resultUnit(id, "covered", M{"checks": A{localCheck("hunter-1", M{"artifact": recorded})}})))
		return e.refused("close", "-id", id, "-result", res)
	}
	t.Run("close finds café.txt", func(t *testing.T) {
		e := newEnv(t, fixtureUnits())
		e.artifact("agents/hunter-1/artifacts/café.txt")
		res := e.write("result.json", hunterResult(resultUnit(id, "covered", M{"checks": A{localCheck("hunter-1", M{"artifact": recorded})}})))
		got := e.ok("close", "-id", id, "-result", res)
		if !bytes.Contains(got, []byte(recorded)) {
			t.Errorf("the ledger must keep the encoded path:\n%s", got)
		}
	})
	t.Run("close does not look for the encoded name", func(t *testing.T) {
		e := newEnv(t, fixtureUnits())
		e.artifact("agents/hunter-1/artifacts/caf%C3%A9.txt")
		if msg := closeWith(e); !strings.Contains(msg, "does not exist beside the ledger") {
			t.Error(msg)
		}
	})
	t.Run("close refuses a missing file", func(t *testing.T) {
		e := newEnv(t, fixtureUnits())
		if msg := closeWith(e); !strings.Contains(msg, "does not exist beside the ledger") {
			t.Error(msg)
		}
	})
	t.Run("add-check finds café.txt", func(t *testing.T) {
		e := newEnv(t, fixtureUnits())
		cid := idOf("c-candidate")
		check := e.write("check.json", localCheck("verifier-1", M{"artifact": "agents/verifier-1/artifacts/caf%C3%A9.txt", "reviewed_paths": A{"src/authz.ts"}}))
		if msg := e.refused("add-check", "-id", cid, "-check", check); !strings.Contains(msg, "does not exist") {
			t.Error(msg)
		}
		e.artifact("agents/verifier-1/artifacts/café.txt")
		e.ok("add-check", "-id", cid, "-check", check)
	})
	t.Run("a directory component is decoded too", func(t *testing.T) {
		e := newEnv(t, fixtureUnits())
		e.artifact("agents/hunter-1/artifacts/日/x.txt")
		res := e.write("result.json", hunterResult(resultUnit(id, "covered", M{"checks": A{localCheck("hunter-1", M{"artifact": "agents/hunter-1/artifacts/%E6%97%A5/x.txt"})}})))
		e.ok("close", "-id", id, "-result", res)
	})
}

func TestSideInputsRefuseARepeatedKey(t *testing.T) {
	id := idOf("b-progress")
	t.Run("close result", func(t *testing.T) {
		e := newEnv(t, fixtureUnits())
		good := string(marshal(hunterResult(resultUnit(id, "covered", nil))))
		for name, text := range map[string]string{
			"top level": strings.Replace(good, `"units"`, `"extra":1,"extra":2,"units"`, 1),
			"in a unit": strings.Replace(good, `"disposition":"covered"`, `"disposition":"blocked","disposition":"covered"`, 1),
		} {
			p := filepath.Join(e.dir, "dup.json")
			if err := os.WriteFile(p, []byte(text), 0o600); err != nil {
				t.Fatal(err)
			}
			if msg := e.refused("close", "-id", id, "-result", p); !strings.Contains(msg, "repeats object key") {
				t.Errorf("%s: %s", name, msg)
			}
		}
		e.ok("close", "-id", id, "-result", e.write("good.json", hunterResult(resultUnit(id, "covered", nil))))
	})
	t.Run("add-check check", func(t *testing.T) {
		e := newEnv(t, fixtureUnits())
		cid := idOf("c-candidate")
		good := string(marshal(sourceCheck("verifier-1", M{"reviewed_paths": A{"src/authz.ts"}})))
		p := filepath.Join(e.dir, "dup.json")
		if err := os.WriteFile(p, []byte(strings.Replace(good, `"method":"source"`, `"method":"local","method":"source"`, 1)), 0o600); err != nil {
			t.Fatal(err)
		}
		if msg := e.refused("add-check", "-id", cid, "-check", p); !strings.Contains(msg, `repeats object key "method"`) {
			t.Error(msg)
		}
	})
}

func TestLedgerLock(t *testing.T) {
	id := idOf("a-planned")
	t.Run("a held lock refuses every operation and stays", func(t *testing.T) {
		e := newEnv(t, fixtureUnits())
		lock := e.path + ".lock"
		if err := os.WriteFile(lock, nil, 0o600); err != nil {
			t.Fatal(err)
		}
		before := e.read()
		for _, args := range [][]string{
			{"assign", "-id", id, "-agent", "hunter-2"},
			{"defer", "-id", id, "-reason", "why"},
			{"unassign", "-id", idOf("b-progress")},
			{"reopen", "-id", idOf("d-covered"), "-reason", "why"},
			{"annotate", "-id", idOf("c-candidate"), "-unresolved", "why"},
			{"close", "-id", idOf("b-progress"), "-result", e.write("r.json", hunterResult(resultUnit(idOf("b-progress"), "covered", nil)))},
			{"add-check", "-id", idOf("c-candidate"), "-check", e.write("c.json", sourceCheck("verifier-1", M{"reviewed_paths": A{"src/authz.ts"}}))},
		} {
			code, stdout, stderr := e.run(append([]string{args[0], "-ledger", e.path}, args[1:]...)...)
			if code != 1 || stdout != "" || !strings.Contains(stderr, "another ledger operation is running") || !strings.Contains(stderr, "stale lock file may be removed by hand") {
				t.Errorf("%s: exit %d stdout %q stderr %q", args[0], code, stdout, stderr)
			}
			if !bytes.Equal(before, e.read()) {
				t.Fatalf("%s changed the ledger", args[0])
			}
			if _, err := os.Stat(lock); err != nil {
				t.Fatalf("%s removed a lock it does not own", args[0])
			}
		}
		if err := os.Remove(lock); err != nil {
			t.Fatal(err)
		}
		e.ok("assign", "-id", id, "-agent", "hunter-2")
	})
	t.Run("the lock is removed on success, refusal, and a bad ledger", func(t *testing.T) {
		e := newEnv(t, fixtureUnits())
		e.ok("assign", "-id", id, "-agent", "hunter-2")
		e.refused("assign", "-id", id, "-agent", "hunter-3") // wrong state
		e.refused("assign", "-id", "no-such-unit", "-agent", "hunter-3")
		if err := os.WriteFile(e.path, []byte("not json"), 0o600); err != nil {
			t.Fatal(err)
		}
		e.refused("assign", "-id", id, "-agent", "hunter-3")
		missing := filepath.Join(e.dir, "missing.json")
		if code, _, _ := e.run("assign", "-ledger", missing, "-id", id, "-agent", "hunter-3"); code != 1 {
			t.Errorf("exit %d", code)
		}
		e.noTempFiles()
	})
	t.Run("lock file mode", func(t *testing.T) {
		e := newEnv(t, fixtureUnits())
		lock, err := lockLedger(e.path)
		if err != nil {
			t.Fatal(err)
		}
		info, err := os.Stat(e.path + ".lock")
		if err != nil || (runtime.GOOS != "windows" && info.Mode().Perm()&0o077 != 0) {
			t.Errorf("the lock file must be private: %v %v", info, err)
		}
		if _, err := lockLedger(e.path); err == nil {
			t.Error("a second lock must be refused")
		}
		lock()
		if _, err := os.Stat(e.path + ".lock"); err == nil {
			t.Error("unlock must remove the lock")
		}
	})
}

// Thirty concurrent assigns of distinct units end with exactly as many OK
// results as units in progress: no accepted operation is lost, and none that
// was refused is applied.
func TestConcurrentAssignsLoseNothing(t *testing.T) {
	const n = 30
	var units []M
	for i := 0; i < n; i++ {
		units = append(units, mk(fmt.Sprintf("unit-%02d", i), M{}))
	}
	e := newEnv(t, units)
	start := make(chan struct{})
	results := make([]string, n)
	codes := make([]int, n)
	var wg sync.WaitGroup
	for i := 0; i < n; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			var out, errb bytes.Buffer
			codes[i] = Run("ledger", []string{"assign", "-ledger", e.path, "-id", idOf(fmt.Sprintf("unit-%02d", i)), "-agent", fmt.Sprintf("hunter-%d", i)}, nil, &out, &errb)
			results[i] = out.String() + errb.String()
		}()
	}
	close(start)
	wg.Wait()

	oks := 0
	for i, r := range results {
		switch {
		case codes[i] == 0 && strings.HasPrefix(r, "OK: assign "):
			oks++
		case codes[i] == 1 && (strings.Contains(r, "another ledger operation is running") || strings.Contains(r, "changed while")):
		default:
			t.Errorf("unit %d: exit %d %q", i, codes[i], r)
		}
	}
	inProgress := 0
	for _, u := range asArrayOf(t, e.read()) {
		if isStr(u.Get("status"), "in_progress") {
			inProgress++
		}
	}
	if oks == 0 || oks != inProgress {
		t.Fatalf("%d OK results, %d units in progress", oks, inProgress)
	}
	if c, _, stderr := runValidateFile(e.path); c != 0 {
		t.Fatalf("ledger invalid: %s", stderr)
	}
	e.noTempFiles()
}
