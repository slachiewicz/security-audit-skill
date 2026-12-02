package ledger

import (
	"math"
	"strconv"
	"strings"
)

var requiredFields = []string{
	"coverage_id", "canonical_refs", "surface", "boundary", "subsystem", "attack_class",
	"starting_paths", "ordinary_attack_class_block", "selected_companion_blocks", "excluded_blocks",
	"prior_status", "attempts", "wave", "status", "agent_id", "reviewed_paths", "local_checks",
	"result_fingerprints", "unresolved",
}

var refFields = []string{"surface", "boundary", "subsystem", "attack_class"}

var statuses = setOf("planned", "not_applicable", "out_of_scope", "in_progress", "covered", "candidate", "blocked", "deferred")

var attemptStatuses = setOf("covered", "candidate", "blocked")

var attemptFields = []string{
	"wave", "status", "agent_id", "reviewed_paths", "local_checks",
	"result_fingerprints", "unresolved", "reassignment_reason",
}

var priorStatuses = setOf(
	"new", "prior_confirmed_same_source", "prior_confirmed_changed_source", "prior_needs_validation",
	"prior_deferred", "prior_blocked", "prior_out_of_scope", "prior_covered_same_source",
	"prior_covered_changed_source", "prior_rejected_claim_changed", "none",
)

func setOf(items ...string) map[string]bool {
	m := make(map[string]bool, len(items))
	for _, s := range items {
		m[s] = true
	}
	return m
}

// inSet reports whether v is a string member of the set, as Set.has does for
// a set of strings.
func inSet(m map[string]bool, v any) bool {
	s, ok := v.(string)
	return ok && m[s]
}

func isStr(v any, want string) bool {
	s, ok := v.(string)
	return ok && s == want
}

func isInteger(v any) bool {
	n, ok := v.(number)
	return ok && isFinite(n.f) && n.f == math.Floor(n.f)
}

func num(v any) float64 { return v.(number).f }

func asObject(v any) (*object, bool) { o, ok := v.(*object); return o, ok }

func asArray(v any) ([]any, bool) { a, ok := v.([]any); return a, ok }

type stringArrayOptions struct {
	allowEmpty  bool
	fingerprint bool
	pathValue   bool
}

func q(v any) string { return safeQuote(v) }

func validateStringArray(value any, location string, errs *errorList, opts stringArrayOptions) {
	arr, ok := asArray(value)
	if !ok {
		errs.push(location + ": expected array")
		return
	}
	if !opts.allowEmpty && len(arr) == 0 {
		errs.push(location + ": must not be empty")
	}
	if len(arr) > maxListItems {
		errs.pushf("%s: exceeds %d entries", location, maxListItems)
	}
	seen := map[string]bool{}
	for i, entry := range arr {
		if i >= maxListItems {
			break
		}
		entryLocation := location + "[" + strconv.Itoa(i) + "]"
		var valid bool
		kind := "text"
		if opts.pathValue {
			valid = isSafeRelativePath(entry)
			kind = "repository-relative path"
		} else {
			valid = isVisibleText(entry)
		}
		if !valid {
			errs.push(entryLocation + ": invalid " + kind)
		}
		s, isString := entry.(string)
		if opts.fingerprint && isString && !isFingerprint(s) {
			errs.push(entryLocation + ": invalid fingerprint")
		}
		if isString && seen[s] {
			errs.push(entryLocation + ": duplicate entry")
		}
		if isString {
			seen[s] = true
		}
	}
}

func validateChecks(value any, location string, errs *errorList) {
	arr, ok := asArray(value)
	if !ok {
		errs.push(location + ": expected array")
		return
	}
	if len(arr) > maxListItems {
		errs.pushf("%s: exceeds %d entries", location, maxListItems)
	}
	for i, c := range arr {
		if i >= maxListItems {
			break
		}
		base := location + "[" + strconv.Itoa(i) + "]"
		check, ok := asObject(c)
		if !ok {
			errs.push(base + ": expected object")
			continue
		}
		for _, field := range []string{"agent_id", "reviewed_paths", "invariant", "method", "result", "artifact"} {
			if !check.has(field) {
				errs.push(base + ": missing required field " + q(field))
			}
		}
		agent := check.get("agent_id")
		if !isSafeAgentID(agent) {
			errs.push(base + ".agent_id: expected a canonical lowercase agent ID")
		}
		validateStringArray(check.get("reviewed_paths"), base+".reviewed_paths", errs, stringArrayOptions{pathValue: true})
		if !isVisibleText(check.get("invariant")) {
			errs.push(base + ".invariant: invalid text")
		}
		method := check.get("method")
		isSource, isLocal := isStr(method, "source"), isStr(method, "local")
		if !isSource && !isLocal {
			errs.push(base + `.method: expected "source" or "local"`)
		}
		if !isVisibleText(check.get("result")) {
			errs.push(base + ".result: invalid text")
		}
		artifact := check.get("artifact")
		switch {
		case isSource && artifact != nil:
			errs.push(base + ".artifact: source-only check must use null")
		case isLocal:
			if !isOwnedArtifactPath(artifact, agent) {
				who := "<agent-id>"
				if isSafeAgentID(agent) {
					who = agent.(string)
				}
				errs.push(base + ".artifact: local check requires an artifact owned by agent " + q(who))
			}
		case !isSource && !isLocal && artifact != nil && !isSafeRelativePath(artifact):
			errs.push(base + ".artifact: expected null or a safe output-relative path")
		}
	}
}

func stringsIn(v any) []string {
	arr, ok := asArray(v)
	if !ok {
		return nil
	}
	var out []string
	for _, e := range arr {
		if s, ok := e.(string); ok {
			out = append(out, s)
		}
	}
	return out
}

func orderedSet(items []string) ([]string, map[string]bool) {
	seen := map[string]bool{}
	var order []string
	for _, s := range items {
		if !seen[s] {
			seen[s] = true
			order = append(order, s)
		}
	}
	return order, seen
}

func validateReviewedPathOwnership(unit *object, base string, errs *errorList) {
	_, pathsOK := asArray(unit.get("reviewed_paths"))
	checks, checksOK := asArray(unit.get("local_checks"))
	if !pathsOK || !checksOK {
		return
	}
	aggregate, aggregateSet := orderedSet(stringsIn(unit.get("reviewed_paths")))
	var owned []string
	for _, c := range checks {
		check, ok := asObject(c)
		if !ok {
			continue
		}
		if _, ok := asArray(check.get("reviewed_paths")); !ok {
			continue
		}
		owned = append(owned, stringsIn(check.get("reviewed_paths"))...)
	}
	ownedOrder, ownedSet := orderedSet(owned)
	for _, p := range aggregate {
		if !ownedSet[p] {
			errs.push(base + ".reviewed_paths: " + q(p) + " has no check owner")
		}
	}
	for _, p := range ownedOrder {
		if !aggregateSet[p] {
			errs.push(base + ".local_checks: owned path " + q(p) + " is absent from aggregate reviewed_paths")
		}
	}
}

func validateExcludedBlocks(value any, location string, errs *errorList) {
	arr, ok := asArray(value)
	if !ok {
		errs.push(location + ": expected array")
		return
	}
	if len(arr) > maxListItems {
		errs.pushf("%s: exceeds %d entries", location, maxListItems)
	}
	seen := map[string]bool{}
	for i, e := range arr {
		if i >= maxListItems {
			break
		}
		base := location + "[" + strconv.Itoa(i) + "]"
		entry, ok := asObject(e)
		if !ok {
			errs.push(base + ": expected object")
			continue
		}
		if !isVisibleText(entry.get("block")) {
			errs.push(base + ".block: invalid text")
		}
		if !isVisibleText(entry.get("reason")) {
			errs.push(base + ".reason: invalid text")
		}
		if s, ok := entry.get("block").(string); ok {
			if seen[s] {
				errs.push(base + ".block: duplicate entry")
			}
			seen[s] = true
		}
	}
}

// semanticKey is JSON.stringify of the five semantic fields, which are valid
// text here; a length prefix keeps the encoding unambiguous.
func semanticKey(unit *object) string {
	var b strings.Builder
	for _, f := range []string{"surface", "boundary", "subsystem", "attack_class"} {
		s, _ := unit.get(f).(string)
		b.WriteString(strconv.Itoa(len(s)) + ":" + s + "|")
	}
	if unit.has("lifecycle") {
		s, _ := unit.get("lifecycle").(string)
		b.WriteString("S" + strconv.Itoa(len(s)) + ":" + s)
	} else {
		b.WriteString("N")
	}
	return b.String()
}

func hasValidSemanticFields(unit *object) bool {
	for _, f := range refFields {
		if !isVisibleText(unit.get(f)) {
			return false
		}
	}
	return !unit.has("lifecycle") || isVisibleText(unit.get("lifecycle"))
}

// containsSame is Set.has over the array's elements: primitives compare by
// value, parsed objects and arrays never match another value.
func containsSame(items []any, v any) bool {
	for _, item := range items {
		switch a := item.(type) {
		case nil:
			if v == nil {
				return true
			}
		case bool:
			if b, ok := v.(bool); ok && a == b {
				return true
			}
		case string:
			if b, ok := v.(string); ok && a == b {
				return true
			}
		case number:
			if b, ok := v.(number); ok && a.f == b.f {
				return true
			}
		}
	}
	return false
}

func requireEmptyArray(unit *object, field, base string, errs *errorList) {
	if a, ok := asArray(unit.get(field)); ok && len(a) > 0 {
		errs.push(base + "." + field + ": unit with status " + q(unit.get("status")) + " must keep this array empty")
	}
}

func requireNonemptyArray(unit *object, field, base string, errs *errorList) {
	if a, ok := asArray(unit.get(field)); !ok || len(a) == 0 {
		errs.push(base + "." + field + ": unit with status " + q(unit.get("status")) + " requires entries")
	}
}

func validateStateInvariants(unit *object, base string, errs *errorList) {
	emptyEvidence := func() {
		requireEmptyArray(unit, "reviewed_paths", base, errs)
		requireEmptyArray(unit, "local_checks", base, errs)
	}
	requireOwner := func() {
		if !isSafeAgentID(unit.get("agent_id")) {
			errs.push(base + ".agent_id: unit with status " + q(unit.get("status")) + " requires a canonical lowercase agent ID")
		}
	}
	status := unit.get("status")
	if !isStr(status, "candidate") {
		requireEmptyArray(unit, "result_fingerprints", base, errs)
	}
	name, isString := status.(string)
	if !isString {
		return
	}
	switch name {
	case "planned":
		if unit.get("agent_id") != nil {
			errs.push(base + ".agent_id: planned unit must be unassigned")
		}
		emptyEvidence()
		requireEmptyArray(unit, "unresolved", base, errs)
	case "not_applicable", "out_of_scope", "deferred":
		if unit.get("agent_id") != nil {
			errs.push(base + ".agent_id: unit with status " + q(status) + " must be unassigned")
		}
		emptyEvidence()
		requireNonemptyArray(unit, "unresolved", base, errs)
	case "in_progress":
		requireOwner()
		emptyEvidence()
		requireEmptyArray(unit, "unresolved", base, errs)
	case "blocked":
		requireOwner()
		requireNonemptyArray(unit, "reviewed_paths", base, errs)
		requireNonemptyArray(unit, "local_checks", base, errs)
		requireNonemptyArray(unit, "unresolved", base, errs)
	case "covered":
		requireOwner()
		requireNonemptyArray(unit, "reviewed_paths", base, errs)
		requireNonemptyArray(unit, "local_checks", base, errs)
		requireEmptyArray(unit, "unresolved", base, errs)
	case "candidate":
		requireOwner()
		requireNonemptyArray(unit, "reviewed_paths", base, errs)
		requireNonemptyArray(unit, "local_checks", base, errs)
		requireNonemptyArray(unit, "result_fingerprints", base, errs)
	}
}

func validateAttempts(value any, unit *object, base string, errs *errorList) {
	arr, ok := asArray(value)
	if !ok {
		errs.push(base + ".attempts: expected array")
		return
	}
	if len(arr) > maxListItems {
		errs.pushf("%s.attempts: exceeds %d entries", base, maxListItems)
	}
	priorOwners := map[string]bool{}
	priorCheckOwners := map[string]bool{}
	priorArtifacts := map[string]bool{}
	previousWave := 0.0
	for index, a := range arr {
		if index >= maxListItems {
			break
		}
		attemptBase := base + ".attempts[" + strconv.Itoa(index) + "]"
		attempt, ok := asObject(a)
		if !ok {
			errs.push(attemptBase + ": expected object")
			continue
		}
		for _, field := range attemptFields {
			if !attempt.has(field) {
				errs.push(attemptBase + ": missing required field " + q(field))
			}
		}
		wave := attempt.get("wave")
		if !isInteger(wave) || num(wave) < 1 {
			errs.push(attemptBase + ".wave: expected a positive integer")
		} else {
			if num(wave) <= previousWave {
				errs.push(attemptBase + ".wave: archived attempt waves must be strictly increasing")
			}
			if isInteger(unit.get("wave")) && num(wave) >= num(unit.get("wave")) {
				errs.push(attemptBase + ".wave: archived attempt wave must precede current wave " + q(unit.get("wave")))
			}
			previousWave = num(wave)
		}
		if !inSet(attemptStatuses, attempt.get("status")) {
			errs.push(attemptBase + `.status: expected "covered", "candidate", or "blocked"`)
		}
		hasFreshOwner := false
		agent := attempt.get("agent_id")
		if !isSafeAgentID(agent) {
			errs.push(attemptBase + ".agent_id: archived attempt requires a canonical lowercase agent ID")
		} else if priorOwners[agent.(string)] {
			errs.push(attemptBase + ".agent_id: assignment owner must be fresh for each attempt")
		} else if priorCheckOwners[agent.(string)] {
			errs.push(attemptBase + ".agent_id: check owner from an earlier attempt cannot own a later attempt")
		} else {
			hasFreshOwner = true
		}
		validateStringArray(attempt.get("reviewed_paths"), attemptBase+".reviewed_paths", errs, stringArrayOptions{allowEmpty: true, pathValue: true})
		validateChecks(attempt.get("local_checks"), attemptBase+".local_checks", errs)
		validateReviewedPathOwnership(attempt, attemptBase, errs)
		validateStringArray(attempt.get("result_fingerprints"), attemptBase+".result_fingerprints", errs, stringArrayOptions{allowEmpty: true, fingerprint: true})
		validateStringArray(attempt.get("unresolved"), attemptBase+".unresolved", errs, stringArrayOptions{allowEmpty: true})
		if !isVisibleText(attempt.get("reassignment_reason")) {
			errs.push(attemptBase + ".reassignment_reason: invalid text")
		}
		validateStateInvariants(attempt, attemptBase, errs)

		checks, hasChecks := asArray(attempt.get("local_checks"))
		if hasChecks {
			for checkIndex, c := range checks {
				check, ok := asObject(c)
				if !ok {
					continue
				}
				loc := attemptBase + ".local_checks[" + strconv.Itoa(checkIndex) + "]"
				if inSet(priorOwners, check.get("agent_id")) {
					errs.push(loc + ".agent_id: prior assignment owner evidence must remain in its earlier attempt")
				} else if inSet(priorCheckOwners, check.get("agent_id")) {
					errs.push(loc + ".agent_id: check owner from an earlier attempt cannot add evidence to a later attempt")
				}
				if art, ok := check.get("artifact").(string); ok && priorArtifacts[art] {
					errs.push(loc + ".artifact: artifact from an earlier attempt cannot be reused")
				}
				if art, ok := check.get("artifact").(string); ok && isStr(check.get("method"), "local") {
					priorArtifacts[art] = true
				}
			}
		}
		if hasFreshOwner {
			priorOwners[agent.(string)] = true
		}
		// Bar this attempt's check owners only from later attempts: a hunter and a
		// verifier may each own several checks inside one attempt.
		if hasChecks {
			for _, c := range checks {
				if check, ok := asObject(c); ok && isSafeAgentID(check.get("agent_id")) {
					priorCheckOwners[check.get("agent_id").(string)] = true
				}
			}
		}
	}

	unitAgent := unit.get("agent_id")
	if isSafeAgentID(unitAgent) && priorOwners[unitAgent.(string)] {
		errs.push(base + ".agent_id: current assignment owner must be fresh after reassignment")
	} else if isSafeAgentID(unitAgent) && priorCheckOwners[unitAgent.(string)] {
		errs.push(base + ".agent_id: check owner from an archived attempt cannot own the current assignment")
	}
	if checks, ok := asArray(unit.get("local_checks")); ok {
		for index, c := range checks {
			check, ok := asObject(c)
			if !ok {
				continue
			}
			loc := base + ".local_checks[" + strconv.Itoa(index) + "]"
			if inSet(priorOwners, check.get("agent_id")) {
				errs.push(loc + ".agent_id: prior assignment owner evidence must remain in its archived attempt")
			} else if inSet(priorCheckOwners, check.get("agent_id")) {
				errs.push(loc + ".agent_id: check owner from an archived attempt cannot add evidence to the live state")
			}
			if art, ok := check.get("artifact").(string); ok && priorArtifacts[art] {
				errs.push(loc + ".artifact: artifact from an archived attempt cannot be reused")
			}
		}
	}
}

// canonicalCoverageID is canonicalCoverageId; ok is false where JS throws.
func canonicalCoverageID(refs *object) (string, bool) {
	fields := refFields
	if refs.has("lifecycle") {
		fields = append(append([]string{}, refFields...), "lifecycle")
	}
	if len(refs.keys) != len(fields) {
		return "", false
	}
	parts := make([]string, 0, len(fields))
	for _, f := range fields {
		if !refs.has(f) {
			return "", false
		}
		v := refs.get(f)
		if !isCanonicalRef(v) {
			return "", false
		}
		parts = append(parts, encodeCanonicalRef(v.(string)))
	}
	return strings.Join(parts, "::"), true
}

func collectUnitErrors(u any, index int) []string {
	errs := &errorList{}
	base := "$[" + strconv.Itoa(index) + "]"
	unit, ok := asObject(u)
	if !ok {
		return []string{base + ": expected object"}
	}

	for _, field := range requiredFields {
		if !unit.has(field) {
			errs.push(base + ": missing required field " + q(field))
		}
	}
	for _, field := range refFields {
		if !isVisibleText(unit.get(field)) {
			errs.push(base + "." + field + ": invalid text")
		}
	}
	if unit.has("lifecycle") && !isVisibleText(unit.get("lifecycle")) {
		errs.push(base + ".lifecycle: invalid text")
	}

	expectedID, haveID := "", false
	if refs, ok := asObject(unit.get("canonical_refs")); !ok {
		errs.push(base + ".canonical_refs: expected object")
	} else {
		expectedFields := refFields
		if refs.has("lifecycle") {
			expectedFields = append(append([]string{}, refFields...), "lifecycle")
		}
		for _, field := range expectedFields {
			if !refs.has(field) {
				errs.push(base + ".canonical_refs: missing required field " + q(field))
			} else if !isCanonicalRef(refs.get(field)) {
				errs.push(base + ".canonical_refs." + field + ": invalid canonical reference")
			}
		}
		for _, field := range refs.keys {
			found := false
			for _, e := range expectedFields {
				if e == field {
					found = true
				}
			}
			if !found {
				errs.push(base + ".canonical_refs: contains unexpected fields")
				break
			}
		}
		if unit.has("lifecycle") != refs.has("lifecycle") {
			errs.push(base + ": lifecycle and canonical_refs.lifecycle must appear together")
		}
		expectedID, haveID = canonicalCoverageID(refs)
	}
	if !isVisibleTextN(unit.get("coverage_id"), 65536) {
		errs.push(base + ".coverage_id: invalid text")
	} else if haveID && unit.get("coverage_id").(string) != expectedID {
		errs.push(base + ".coverage_id: expected canonical ID " + q(expectedID))
	}

	validateStringArray(unit.get("starting_paths"), base+".starting_paths", errs, stringArrayOptions{pathValue: true})
	if block := unit.get("ordinary_attack_class_block"); block != nil && !isVisibleText(block) {
		errs.push(base + ".ordinary_attack_class_block: expected null or non-empty text")
	}
	validateStringArray(unit.get("selected_companion_blocks"), base+".selected_companion_blocks", errs, stringArrayOptions{allowEmpty: true})
	validateExcludedBlocks(unit.get("excluded_blocks"), base+".excluded_blocks", errs)
	if selectedArr, ok := asArray(unit.get("selected_companion_blocks")); ok {
		if excluded, ok := asArray(unit.get("excluded_blocks")); ok {
			for blockIndex, e := range excluded {
				if entry, ok := asObject(e); ok && containsSame(selectedArr, entry.get("block")) {
					errs.push(base + ".excluded_blocks[" + strconv.Itoa(blockIndex) + "].block: block is also selected")
				}
			}
		}
	}

	if !inSet(priorStatuses, unit.get("prior_status")) {
		errs.push(base + ".prior_status: invalid value " + q(unit.get("prior_status")))
	}
	if !inSet(statuses, unit.get("status")) {
		errs.push(base + ".status: invalid value " + q(unit.get("status")))
	}
	if wave := unit.get("wave"); !isInteger(wave) || num(wave) < 1 {
		errs.push(base + ".wave: expected a positive integer")
	}
	if agent := unit.get("agent_id"); agent != nil && !isSafeAgentID(agent) {
		errs.push(base + ".agent_id: expected null or a safe agent ID")
	}

	validateAttempts(unit.get("attempts"), unit, base, errs)
	validateStringArray(unit.get("reviewed_paths"), base+".reviewed_paths", errs, stringArrayOptions{allowEmpty: true, pathValue: true})
	validateChecks(unit.get("local_checks"), base+".local_checks", errs)
	validateReviewedPathOwnership(unit, base, errs)
	validateStringArray(unit.get("result_fingerprints"), base+".result_fingerprints", errs, stringArrayOptions{allowEmpty: true, fingerprint: true})
	validateStringArray(unit.get("unresolved"), base+".unresolved", errs, stringArrayOptions{allowEmpty: true})

	validateStateInvariants(unit, base, errs)
	return errs.msgs
}

type idEntry struct {
	index int
	key   string
	keyOK bool
}

// validateDocument returns the capped, escaped validation errors of a parsed
// ledger.
func validateDocument(ledger any) []string {
	errs := &errorList{}
	arr, ok := asArray(ledger)
	if !ok {
		errs.push("$: expected a top-level array")
		return errs.msgs
	}
	if len(arr) > maxUnits {
		errs.pushf("$: exceeds %d coverage units", maxUnits)
		return errs.msgs
	}
	errs.push(preflightDocument(ledger)...)
	if errs.len() > 0 {
		return errs.msgs
	}

	ids := map[string]idEntry{}
	type semEntry struct {
		id    string
		index int
	}
	semantics := map[string]semEntry{}
	previousID, havePrevious := "", false
	for index := 0; index < len(arr) && errs.len() < maxValidationErr; index++ {
		errs.push(collectUnitErrors(arr[index], index)...)
		if errs.len() >= maxValidationErr {
			break
		}
		unit, ok := asObject(arr[index])
		if !ok {
			continue
		}
		id, ok := unit.get("coverage_id").(string)
		if !ok {
			continue
		}
		key, keyOK := "", false
		if hasValidSemanticFields(unit) {
			key, keyOK = semanticKey(unit), true
		}
		loc := "$[" + strconv.Itoa(index) + "]"
		if prev, dup := ids[id]; dup {
			qualifier := "duplicate coverage ID"
			if keyOK && prev.keyOK && prev.key != key {
				qualifier = "canonical identity collision with different semantic fields"
			}
			errs.push(loc + ".coverage_id: " + qualifier + " at $[" + strconv.Itoa(prev.index) + "]")
		} else {
			ids[id] = idEntry{index, key, keyOK}
		}
		if prev, seen := semantics[key]; keyOK && seen && prev.id != id {
			errs.push(loc + ".canonical_refs: semantic tuple already uses coverage ID " + q(prev.id) + " at $[" + strconv.Itoa(prev.index) + "]")
		} else if keyOK {
			semantics[key] = semEntry{id, index}
		}
		if havePrevious && compareUTF16(previousID, id) > 0 {
			errs.push(loc + ".coverage_id: units must be sorted lexicographically")
		}
		previousID, havePrevious = id, true
	}
	return errs.msgs
}
