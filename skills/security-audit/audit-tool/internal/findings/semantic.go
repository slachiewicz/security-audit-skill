package findings

import (
	"fmt"

	"audit-tool/internal/core"
)

var severityRank = map[string]int{
	"informational": 0, "low": 1, "medium": 2, "high": 3, "critical": 4,
}

const pathMessage = "must be a safe repository-relative source path; " + core.RefHint

func visibleString(v any) bool { return isString(v) && core.IsProse(v.(string)) }

func isKind(v any, kind string) bool { return get(v, "kind") == kind }

func collectFindingSemanticErrors(root any) *core.ErrList {
	errs := &core.ErrList{}
	findings, ok := root.([]any)
	if !ok {
		return errs
	}

	fingerprints := map[string]int{}
	previous, havePrevious := "", false
	for index, finding := range findings {
		if errs.Len() >= core.MaxErrors {
			break
		}
		if !isObject(finding) {
			continue
		}
		base := fmt.Sprintf("$[%d]", index)

		if fp, ok := get(finding, "fingerprint").(string); ok {
			if first, dup := fingerprints[fp]; dup {
				errs.Pushf("%s.fingerprint: duplicate of $[%d].fingerprint", base, first)
			} else {
				fingerprints[fp] = index
			}
			// Fingerprints order as Go strings, byte by byte.
			if havePrevious && previous > fp {
				errs.Push(base + ".fingerprint: findings must be sorted lexicographically")
			}
			previous, havePrevious = fp, true
		}

		for _, field := range []string{"trace", "evidence"} {
			list, _ := get(finding, field).([]any)
			for entryIndex, entry := range list {
				if !isObject(entry) {
					continue
				}
				if has(entry, "file") && !core.IsSafeRelativePath(get(entry, "file")) {
					errs.Pushf("%s.%s[%d].file: %s", base, field, entryIndex, pathMessage)
				}
			}
		}
		changes, _ := get(get(finding, "remediation"), "code_changes").([]any)
		for changeIndex, change := range changes {
			if has(change, "file_name") && !core.IsSafeRelativePath(get(change, "file_name")) {
				errs.Pushf("%s.remediation.code_changes[%d].file_name: %s", base, changeIndex, pathMessage)
			}
		}

		if trace, ok := get(finding, "trace").([]any); ok {
			checkTrace(trace, base, errs)
		}

		switch get(finding, "verdict") {
		case "confirmed":
			checkConfirmed(finding, base, errs)
		case "needs_validation":
			plan := get(finding, "validation_plan")
			if !visibleString(get(plan, "local")) && !visibleString(get(plan, "deployment")) {
				errs.Push(base + ".validation_plan: requires at least one visible local or deployment plan")
			}
		}
	}
	return errs
}

// checkTrace requires an entrypoint first, a sink last, and propagation
// between; a trace of one entry may be either end.
func checkTrace(trace []any, base string, errs *core.ErrList) {
	switch {
	case len(trace) == 1:
		if first := trace[0]; !isKind(first, "entrypoint") && !isKind(first, "sink") {
			errs.Push(base + `.trace[0].kind: a one-line trace must be "entrypoint" or "sink"`)
		}
	case len(trace) > 1:
		last := len(trace) - 1
		for i, entry := range trace {
			want := "propagation"
			switch i {
			case 0:
				want = "entrypoint"
			case last:
				want = "sink"
			}
			if truthy(entry) && !isKind(entry, want) {
				errs.Pushf(`%s.trace[%d].kind: must be %q, got %s`, base, i, want, core.Quote(get(entry, "kind")))
			}
		}
	}
}

func checkConfirmed(finding any, base string, errs *core.ErrList) {
	// The schema tells the two confirmed branches apart by evidence_basis, so a value that
	// fits neither gets its message here.
	basis := get(finding, "evidence_basis")
	if has(finding, "evidence_basis") && basis != "local" && basis != "source" {
		errs.Push(base + ".evidence_basis: invalid value " + core.Quote(basis) + ` (expected one of "local", "source")`)
	}
	severity := get(finding, "severity")
	overall, impact := get(severity, "overall_severity"), get(get(severity, "impact"), "score")
	o, okOverall := severityRank[str(overall)]
	i, okImpact := severityRank[str(impact)]
	if okOverall && okImpact && o > i {
		errs.Push(base + ".severity.overall_severity: cannot exceed demonstrated impact " + core.Quote(impact))
	}
}

// collectSourceOnlyErrors reports every confirmed record that rests on a
// local reproduction, which a run that executed nothing cannot have.
func collectSourceOnlyErrors(root any, limit int) []string {
	var msgs []string
	findings, _ := root.([]any)
	for index, finding := range findings {
		if len(msgs) >= limit {
			break
		}
		if isObject(finding) && get(finding, "verdict") == "confirmed" && get(finding, "evidence_basis") == "local" {
			msgs = append(msgs, fmt.Sprintf(`$[%d].evidence_basis: a source-only run cannot confirm from a local reproduction`, index))
		}
	}
	return msgs
}
