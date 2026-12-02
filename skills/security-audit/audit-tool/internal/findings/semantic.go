package findings

import (
	"fmt"

	"audit-tool/internal/core"
)

var severityRank = map[string]int{
	"informational": 0, "low": 1, "medium": 2, "high": 3, "critical": 4,
}

// isSafeRelativeSourcePath is the rule for a repository-relative source path:
// ASCII, with other characters written as %XX (see core.IsSafeRelativePath).
func isSafeRelativeSourcePath(v any) bool { return core.IsSafeRelativePath(v) }

const pathMessage = "must be a safe repository-relative source path; use ASCII and write other characters as %XX"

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
				if has(entry, "line") && !(core.IsInteger(get(entry, "line")) && num(get(entry, "line")) >= 1) {
					errs.Pushf("%s.%s[%d].line: must be a positive integer", base, field, entryIndex)
				}
				if has(entry, "file") && !isSafeRelativeSourcePath(get(entry, "file")) {
					errs.Pushf("%s.%s[%d].file: %s", base, field, entryIndex, pathMessage)
				}
			}
		}
		if remediation := get(finding, "remediation"); truthy(remediation) {
			changes, _ := get(remediation, "code_changes").([]any)
			for changeIndex, change := range changes {
				if truthy(change) && has(change, "file_name") && !isSafeRelativeSourcePath(get(change, "file_name")) {
					errs.Pushf("%s.remediation.code_changes[%d].file_name: %s", base, changeIndex, pathMessage)
				}
			}
		}

		if trace, ok := get(finding, "trace").([]any); ok {
			checkTrace(trace, base, errs)
		}

		switch get(finding, "verdict") {
		case "confirmed":
			checkConfirmed(finding, base, errs)
		case "needs_validation":
			if has(finding, "severity") {
				errs.Push(base + `: needs_validation finding must not contain "severity"`)
			}
			for _, forbidden := range []string{"execution", "remediation", "reason", "root_cause"} {
				if has(finding, forbidden) {
					errs.Push(base + ": needs_validation finding must not contain " + core.Quote(forbidden))
				}
			}
			plan := get(finding, "validation_plan")
			if !visibleString(get(plan, "local")) && !visibleString(get(plan, "deployment")) {
				errs.Push(base + ".validation_plan: requires at least one visible local or deployment plan")
			}
		case "rejected":
			for _, forbidden := range []string{"severity", "execution", "remediation", "blockers", "validation_plan", "root_cause"} {
				if has(finding, forbidden) {
					errs.Push(base + ": rejected finding must not contain " + core.Quote(forbidden))
				}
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
		if first := trace[0]; !(truthy(first) && (isKind(first, "entrypoint") || isKind(first, "sink"))) {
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
	for _, forbidden := range []string{"claimed_root_cause", "blockers", "validation_plan", "reason"} {
		if has(finding, forbidden) {
			errs.Push(base + ": confirmed finding must not contain " + core.Quote(forbidden))
		}
	}
	basis := get(finding, "evidence_basis")
	switch {
	case has(finding, "evidence_basis") && basis != "local" && basis != "source":
		errs.Push(base + ".evidence_basis: invalid value " + core.Quote(basis) + ` (expected one of "local", "source")`)
	case basis == "local":
		execution := get(finding, "execution")
		if !isObject(execution) || !visibleString(get(execution, "observed_result")) {
			errs.Push(base + ": confirmed finding requires a visible execution observed_result")
		}
		if has(finding, "source_proof") {
			errs.Push(base + ": confirmed finding with evidence_basis \"local\" must not contain \"source_proof\"")
		}
	case basis == "source":
		if !isObject(get(finding, "source_proof")) {
			errs.Push(base + ": confirmed finding with evidence_basis \"source\" requires \"source_proof\"")
		}
		if has(finding, "execution") {
			errs.Push(base + ": confirmed finding with evidence_basis \"source\" must not contain \"execution\"")
		}
	}
	remediation := get(finding, "remediation")
	if !isObject(remediation) || !visibleString(get(remediation, "strategy")) {
		errs.Push(base + ": confirmed finding requires visible remediation")
	}
	var overall, impact any = core.Undefined, core.Undefined
	if severity := get(finding, "severity"); truthy(severity) {
		overall = get(severity, "overall_severity")
		if imp := get(severity, "impact"); truthy(imp) {
			impact = get(imp, "score")
		}
	}
	o, okOverall := severityRank[str(overall)]
	i, okImpact := severityRank[str(impact)]
	if isString(overall) && isString(impact) && okOverall && okImpact && o > i {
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
