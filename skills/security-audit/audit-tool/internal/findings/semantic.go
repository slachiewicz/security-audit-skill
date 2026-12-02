package findings

import (
	"fmt"
	"regexp"
	"strings"
)

var severityRank = map[string]int{
	"informational": 0, "low": 1, "medium": 2, "high": 3, "critical": 4,
}

// windowsReserved is WINDOWS_RESERVED_COMPONENT. Go's (?i) folds with the
// Unicode simple case folding that JavaScript's /iu uses, so the Kelvin sign
// matches k in both.
var windowsReserved = regexp.MustCompile(`(?i)^(?:con|prn|aux|nul|clock\$|conin\$|conout\$|com[1-9\x{b9}\x{b2}\x{b3}]|lpt[1-9\x{b9}\x{b2}\x{b3}])(?:\.|$)`)

func isSafeRelativeSourcePath(v *value) bool {
	if !v.isString() || v.s == "" {
		return false
	}
	s := v.s
	if !hasValidUnicodeScalarValues(s) || !jsTrimmed(s) {
		return false
	}
	for i := 0; i < len(s); {
		r, size := nextCodePoint(s, i)
		if isPathForbidden(r) {
			return false
		}
		i += size
	}
	if strings.Contains(s, `\`) || strings.Contains(s, ":") {
		return false
	}
	if strings.HasPrefix(s, "/") || strings.HasPrefix(s, "~") {
		return false
	}
	for _, segment := range strings.Split(s, "/") {
		if segment == "" || segment == "." || segment == ".." {
			return false
		}
		if last := segment[len(segment)-1]; last == ' ' || last == '.' {
			return false
		}
		if windowsReserved.MatchString(segment) {
			return false
		}
	}
	return true
}

func isFindingObject(v *value) bool { return v.isObject() }

func collectFindingSemanticErrors(findings *value) *errList {
	errs := &errList{}
	if !findings.isArray() {
		return errs
	}

	fingerprints := map[string]int{}
	previous := ""
	havePrevious := false
	for index, finding := range findings.arr {
		if errs.len() >= limitValidationErrors {
			continue
		}
		if !isFindingObject(finding) {
			continue
		}
		base := fmt.Sprintf("$[%d]", index)

		if fp := finding.get("fingerprint"); fp.isString() {
			if first, dup := fingerprints[fp.s]; dup {
				errs.push(fmt.Sprintf("%s.fingerprint: duplicate of $[%d].fingerprint", base, first))
			} else {
				fingerprints[fp.s] = index
			}
			if havePrevious && compareUTF16(previous, fp.s) > 0 {
				errs.push(base + ".fingerprint: findings must be sorted lexicographically")
			}
			previous = fp.s
			havePrevious = true
		}

		for _, field := range []string{"trace", "evidence"} {
			list := finding.get(field)
			if !list.isArray() {
				continue
			}
			for entryIndex, entry := range list.arr {
				if !entry.isObject() {
					continue
				}
				if entry.has("line") {
					line := entry.props["line"]
					if !line.isInteger() || line.n < 1 {
						errs.push(fmt.Sprintf("%s.%s[%d].line: must be a positive integer", base, field, entryIndex))
					}
				}
				if entry.has("file") && !isSafeRelativeSourcePath(entry.props["file"]) {
					errs.push(fmt.Sprintf("%s.%s[%d].file: must be a safe repository-relative source path", base, field, entryIndex))
				}
			}
		}
		if remediation := finding.get("remediation"); remediation.truthy() {
			if changes := remediation.get("code_changes"); changes.isArray() {
				for changeIndex, change := range changes.arr {
					if change.truthy() && change.has("file_name") && !isSafeRelativeSourcePath(change.props["file_name"]) {
						errs.push(fmt.Sprintf("%s.remediation.code_changes[%d].file_name: must be a safe repository-relative source path", base, changeIndex))
					}
				}
			}
		}

		trace := finding.get("trace")
		if trace.isArray() && len(trace.arr) == 1 {
			first := trace.arr[0]
			ok := first.truthy() && (first.get("kind").isStringEqual("entrypoint") || first.get("kind").isStringEqual("sink"))
			if !ok {
				errs.push(base + `.trace[0].kind: a one-line trace must be "entrypoint" or "sink"`)
			}
		} else if trace.isArray() && len(trace.arr) > 1 {
			last := len(trace.arr) - 1
			if first := trace.arr[0]; first.truthy() && !first.get("kind").isStringEqual("entrypoint") {
				errs.push(base + `.trace[0].kind: must be "entrypoint", got ` + safeQuote(first.get("kind")))
			}
			if tail := trace.arr[last]; tail.truthy() && !tail.get("kind").isStringEqual("sink") {
				errs.push(fmt.Sprintf(`%s.trace[%d].kind: must be "sink", got %s`, base, last, safeQuote(tail.get("kind"))))
			}
			for i := 1; i < last; i++ {
				if mid := trace.arr[i]; mid.truthy() && !mid.get("kind").isStringEqual("propagation") {
					errs.push(fmt.Sprintf(`%s.trace[%d].kind: must be "propagation", got %s`, base, i, safeQuote(mid.get("kind"))))
				}
			}
		}

		verdict := finding.get("verdict")
		switch {
		case verdict.isStringEqual("confirmed"):
			for _, forbidden := range []string{"claimed_root_cause", "blockers", "validation_plan", "reason"} {
				if finding.has(forbidden) {
					errs.push(base + ": confirmed finding must not contain " + safeQuoteString(forbidden))
				}
			}
			basis := finding.get("evidence_basis")
			switch {
			case finding.has("evidence_basis") && !basis.isStringEqual("local") && !basis.isStringEqual("source"):
				errs.push(base + ".evidence_basis: invalid value " + safeQuote(basis) + ` (expected one of "local", "source")`)
			case basis.isStringEqual("local"):
				if !visibleString(finding.get("execution").get("observed_result")) || !finding.get("execution").isObject() {
					errs.push(base + ": confirmed finding requires a visible execution observed_result")
				}
				if finding.has("source_proof") {
					errs.push(base + ": confirmed finding with evidence_basis \"local\" must not contain \"source_proof\"")
				}
			case basis.isStringEqual("source"):
				if !finding.get("source_proof").isObject() {
					errs.push(base + ": confirmed finding with evidence_basis \"source\" requires \"source_proof\"")
				}
				if finding.has("execution") {
					errs.push(base + ": confirmed finding with evidence_basis \"source\" must not contain \"execution\"")
				}
			}
			if !visibleString(finding.get("remediation").get("strategy")) || !finding.get("remediation").isObject() {
				errs.push(base + ": confirmed finding requires visible remediation")
			}
			severity := finding.get("severity")
			var overall, impact *value
			if severity.truthy() {
				overall = severity.get("overall_severity")
				if imp := severity.get("impact"); imp.truthy() {
					impact = imp.get("score")
				}
			}
			if overall.isString() && impact.isString() {
				overallRank, okOverall := severityRank[overall.s]
				impactRank, okImpact := severityRank[impact.s]
				if okOverall && okImpact && overallRank > impactRank {
					errs.push(base + ".severity.overall_severity: cannot exceed demonstrated impact " + safeQuote(impact))
				}
			}
		case verdict.isStringEqual("needs_validation"):
			if finding.has("severity") {
				errs.push(base + `: needs_validation finding must not contain "severity"`)
			}
			for _, forbidden := range []string{"execution", "remediation", "reason", "root_cause"} {
				if finding.has(forbidden) {
					errs.push(base + ": needs_validation finding must not contain " + safeQuoteString(forbidden))
				}
			}
			plan := finding.get("validation_plan")
			if !visibleString(plan.get("local")) && !visibleString(plan.get("deployment")) {
				errs.push(base + ".validation_plan: requires at least one visible local or deployment plan")
			}
		case verdict.isStringEqual("rejected"):
			for _, forbidden := range []string{"severity", "execution", "remediation", "blockers", "validation_plan", "root_cause"} {
				if finding.has(forbidden) {
					errs.push(base + ": rejected finding must not contain " + safeQuoteString(forbidden))
				}
			}
		}
	}
	return errs
}

func visibleString(v *value) bool { return v.isString() && hasVisibleProse(v.s) }

// collectSourceOnlyErrors reports every confirmed record that rests on a
// local reproduction, which a run that executed nothing cannot have.
func collectSourceOnlyErrors(findings *value, limit int) []string {
	var msgs []string
	if !findings.isArray() {
		return nil
	}
	for index, finding := range findings.arr {
		if len(msgs) >= limit {
			break
		}
		if finding.isObject() && finding.get("verdict").isStringEqual("confirmed") && finding.get("evidence_basis").isStringEqual("local") {
			msgs = append(msgs, fmt.Sprintf(`$[%d].evidence_basis: a source-only run cannot confirm from a local reproduction`, index))
		}
	}
	return msgs
}
