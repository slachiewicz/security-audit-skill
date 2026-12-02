package ledger

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"sync"
	"testing"
	"time"
)

const nodeValidator = "../../../validate-coverage-ledger.cjs"

type nodeResult struct {
	code           int
	stdout, stderr string
}

func runNode(t testing.TB, path string) nodeResult {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, "node", nodeValidator, path)
	var out, errb bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &errb
	err := cmd.Run()
	code := 0
	var exit *exec.ExitError
	switch {
	case errors.As(err, &exit):
		code = exit.ExitCode()
	case err != nil:
		t.Fatalf("node: %v", err)
	}
	return nodeResult{code, out.String(), errb.String()}
}

// compareWithNode runs both validators on each input and reports every
// difference in status, stdout, or stderr.
func compareWithNode(t *testing.T, inputs map[string][]byte, order []string) {
	dir := t.TempDir()
	type outcome struct{ node, goRes nodeResult }
	results := make([]outcome, len(order))
	var wg sync.WaitGroup
	sem := make(chan struct{}, 4)
	for i, name := range order {
		path := filepath.Join(dir, fmt.Sprintf("in-%d.json", i))
		if err := os.WriteFile(path, inputs[name], 0o600); err != nil {
			t.Fatal(err)
		}
		wg.Add(1)
		go func() {
			defer wg.Done()
			sem <- struct{}{}
			defer func() { <-sem }()
			results[i].node = runNode(t, path)
			code, stdout, stderr := runValidateFile(path)
			results[i].goRes = nodeResult{code, stdout, stderr}
		}()
	}
	wg.Wait()
	for i, name := range order {
		n, g := results[i].node, results[i].goRes
		if n != g {
			t.Errorf("%s: outputs differ\nnode: %d %q %.600q\ngo:   %d %q %.600q", name, n.code, n.stdout, n.stderr, g.code, g.stdout, g.stderr)
		}
	}
}

// reassignment enumeration from the JS test "accepts exactly the reassignment
// histories with independent participants".
type shape struct {
	owner       string // "" for a null owner
	checkOwners []string
}

func enumerate() (histories [][]shape, lives []shape) {
	agents := []string{"agent-a", "agent-b", "agent-c"}
	var checkSets [][]string
	for mask := 1; mask < 1<<len(agents); mask++ {
		var set []string
		for i, a := range agents {
			if mask&(1<<i) != 0 {
				set = append(set, a)
			}
		}
		checkSets = append(checkSets, set)
	}
	var attemptShapes []shape
	for _, owner := range agents {
		for _, set := range checkSets {
			attemptShapes = append(attemptShapes, shape{owner, set})
		}
	}
	lives = []shape{{"", nil}}
	for _, owner := range agents {
		lives = append(lives, shape{owner, nil})
		for _, set := range checkSets {
			lives = append(lives, shape{owner, set})
		}
	}
	histories = [][]shape{{}}
	for _, first := range attemptShapes {
		histories = append(histories, []shape{first})
		for _, second := range attemptShapes {
			histories = append(histories, []shape{first, second})
		}
	}
	return
}

func participants(s shape) map[string]bool {
	m := map[string]bool{}
	if s.owner != "" {
		m[s.owner] = true
	}
	for _, c := range s.checkOwners {
		m[c] = true
	}
	return m
}

func independent(shapes []shape) bool {
	for i, later := range shapes {
		for _, earlier := range shapes[:i] {
			seen := participants(earlier)
			for a := range participants(later) {
				if seen[a] {
					return false
				}
			}
		}
	}
	return true
}

func historyLedger(history []shape, live shape) []byte {
	attempts := A{}
	for i, s := range history {
		var checks A
		for _, c := range s.checkOwners {
			checks = append(checks, sourceCheck(c))
		}
		attempts = append(attempts, archivedAttempt(M{
			"wave": i + 1, "status": "covered", "agent_id": s.owner, "local_checks": checks, "unresolved": A{},
		}))
	}
	status := "covered"
	switch {
	case live.owner == "":
		status = "planned"
	case len(live.checkOwners) == 0:
		status = "in_progress"
	}
	over := M{"attempts": attempts, "wave": len(history) + 1, "status": status, "reviewed_paths": A{}, "local_checks": A{}}
	if live.owner != "" {
		over["agent_id"] = live.owner
	}
	if len(live.checkOwners) > 0 {
		over["reviewed_paths"] = A{"src/router.ts"}
		var checks A
		for _, c := range live.checkOwners {
			checks = append(checks, sourceCheck(c))
		}
		over["local_checks"] = checks
	}
	return ledgerOf(unit(over))
}

func TestReassignmentHistories(t *testing.T) {
	histories, lives := enumerate()
	accepted, rejected := 0, 0
	for _, h := range histories {
		for _, l := range lives {
			_, errs, fail := checkText(string(historyLedger(h, l)))
			if fail != "" {
				t.Fatal(fail)
			}
			valid := len(errs) == 0
			want := independent(append(append([]shape{}, h...), l))
			if valid != want {
				t.Fatalf("history %+v live %+v: validator says %v, independence says %v\n%v", h, l, valid, want, errs)
			}
			if valid {
				accepted++
			} else {
				rejected++
			}
		}
	}
	if accepted+rejected != len(histories)*len(lives) || len(histories)*len(lives) != 11575 || accepted == 0 || rejected == 0 {
		t.Fatalf("accepted %d rejected %d", accepted, rejected)
	}
	t.Logf("reassignment histories: %d accepted, %d rejected", accepted, rejected)
}

// TestMatchesNodeValidator feeds every fixture, and a deterministic sample of
// the reassignment histories, to both validators.
func TestMatchesNodeValidator(t *testing.T) {
	if _, err := exec.LookPath("node"); err != nil {
		t.Skip("node is not on PATH")
	}
	if _, err := os.Stat(nodeValidator); err != nil {
		t.Skipf("reference validator not found: %v", err)
	}
	inputs := map[string][]byte{}
	var order []string
	for _, f := range corpus() {
		name := "fixture " + f.name
		inputs[name] = f.data
		order = append(order, name)
	}
	histories, lives := enumerate()
	n := 0
	for _, h := range histories {
		for _, l := range lives {
			if n%39 == 0 {
				name := fmt.Sprintf("history %d", n)
				inputs[name] = historyLedger(h, l)
				order = append(order, name)
			}
			n++
		}
	}
	t.Logf("comparing %d inputs (%d fixtures)", len(order), len(corpus()))
	compareWithNode(t, inputs, order)
}
