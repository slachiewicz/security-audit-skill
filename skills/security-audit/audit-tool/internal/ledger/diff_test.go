package ledger

import (
	"testing"
)

// reassignment enumeration: the validator accepts exactly the reassignment
// histories whose participants are independent.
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
