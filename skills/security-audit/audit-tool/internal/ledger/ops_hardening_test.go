package ledger

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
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
