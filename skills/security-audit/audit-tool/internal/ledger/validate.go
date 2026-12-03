package ledger

import (
	"fmt"
	"slices"
	"strconv"
	"strings"

	"audit-tool/internal/core"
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

// Limits of a ledger. The parser enforces them while it reads, so a document
// over a bound is never built.
var parseLimits = core.Limits{Depth: 64, Items: maxItems, TopItems: 10000, Fields: 1000, Values: 500000}

const (
	maxItems           = 1000 // elements of any array but the top-level one
	maxTextRunes       = 4096 // characters of a prose field
	maxBlockRefBytes   = 4096 // one block reference
	maxRefBytes        = 1024 // one canonical reference
	maxCoverageIDBytes = 65536
)

func setOf(items ...string) map[string]bool {
	m := make(map[string]bool, len(items))
	for _, s := range items {
		m[s] = true
	}
	return m
}

// inSet reports whether v is a string member of the set.
func inSet(m map[string]bool, v any) bool {
	s, ok := v.(string)
	return ok && m[s]
}

func isStr(v any, want string) bool {
	s, ok := v.(string)
	return ok && s == want
}

func isInteger(v any) bool { return core.IsInteger(v) }

func num(v any) float64 { return v.(core.Number).F }

func asObject(v any) (*core.Object, bool) { o, ok := v.(*core.Object); return o, ok }

func asArray(v any) ([]any, bool) { a, ok := v.([]any); return a, ok }

type stringArrayOptions struct {
	allowEmpty  bool
	fingerprint bool
	pathValue   bool
	blockRef    bool
}

func q(v any) string { return core.Quote(v) }

// proseKind is the message tail for a prose field the validator rejected.
const proseKind = "invalid text; must contain visible text without control or invisible characters (at most 4096 characters, no leading or trailing white space)"

func isVisibleText(v any) bool { return core.IsVisibleText(v, maxTextRunes) }

// isBlockRef is a block reference such as "ATTACK-CLASSES.md#Access control".
func isBlockRef(v any) bool { return core.IsASCIIRef(v, maxBlockRefBytes) }

func isCanonicalRef(v any) bool { return core.IsASCIIRef(v, maxRefBytes) }

func isOwnedArtifactPath(v any, agentID any) bool {
	if !core.IsSafeAgentID(agentID) || !core.IsSafeRelativePath(v) {
		return false
	}
	prefix := "agents/" + agentID.(string) + "/artifacts/"
	s := v.(string)
	return strings.HasPrefix(s, prefix) && len(s) > len(prefix)
}

// resultFiles are the result-channel names of HUNTING.md. Promoted into an
// agent's artifacts, they hold the agent's statement, never evidence.
var resultFiles = []string{"result.json", "result-2.json"}

// isResultFile reports whether an owned artifact path is a promoted result
// file. Case is ignored, since a case-insensitive file system resolves
// Result.json to the same file.
func isResultFile(v any, agentID any) bool {
	rest, ok := strings.CutPrefix(v.(string), "agents/"+agentID.(string)+"/artifacts/")
	if !ok {
		return false
	}
	for _, name := range resultFiles {
		if strings.EqualFold(rest, name) {
			return true
		}
	}
	return false
}

func validateStringArray(value any, location string, errs *core.ErrList, opts stringArrayOptions) {
	arr, ok := asArray(value)
	if !ok {
		errs.Push(location + ": expected array")
		return
	}
	if !opts.allowEmpty && len(arr) == 0 {
		errs.Push(location + ": must not be empty")
	}
	if len(arr) > maxItems {
		errs.Pushf("%s: exceeds %d entries", location, maxItems)
	}
	seen := map[string]bool{}
	for i, entry := range arr {
		if i >= maxItems {
			break
		}
		entryLocation := location + "[" + strconv.Itoa(i) + "]"
		var valid bool
		kind := proseKind
		switch {
		case opts.pathValue:
			valid = core.IsSafeRelativePath(entry)
			kind = "invalid repository-relative path; " + core.RefHint
		case opts.blockRef:
			valid = isBlockRef(entry)
			kind = "invalid reference; " + core.RefHint
		default:
			valid = isVisibleText(entry)
		}
		if !valid {
			errs.Push(entryLocation + ": " + kind)
		}
		s, isString := entry.(string)
		if opts.fingerprint && isString && !core.IsFingerprint(s) {
			errs.Push(entryLocation + ": invalid fingerprint")
		}
		if isString && seen[s] {
			errs.Push(entryLocation + ": duplicate entry")
		}
		if isString {
			seen[s] = true
		}
	}
}

func validateChecks(value any, location string, errs *core.ErrList) {
	arr, ok := asArray(value)
	if !ok {
		errs.Push(location + ": expected array")
		return
	}
	if len(arr) > maxItems {
		errs.Pushf("%s: exceeds %d entries", location, maxItems)
	}
	for i, c := range arr {
		if i >= maxItems {
			break
		}
		base := location + "[" + strconv.Itoa(i) + "]"
		check, ok := asObject(c)
		if !ok {
			errs.Push(base + ": expected object")
			continue
		}
		for _, field := range []string{"agent_id", "reviewed_paths", "invariant", "method", "result", "artifact"} {
			if !check.Has(field) {
				errs.Push(base + ": missing required field " + q(field))
			}
		}
		agent := check.Get("agent_id")
		if !core.IsSafeAgentID(agent) {
			errs.Push(base + ".agent_id: expected a canonical lowercase agent ID")
		}
		validateStringArray(check.Get("reviewed_paths"), base+".reviewed_paths", errs, stringArrayOptions{pathValue: true})
		if !isVisibleText(check.Get("invariant")) {
			errs.Push(base + ".invariant: " + proseKind)
		}
		method := check.Get("method")
		isSource, isLocal := isStr(method, "source"), isStr(method, "local")
		if !isSource && !isLocal {
			errs.Push(base + `.method: expected "source" or "local"`)
		}
		if !isVisibleText(check.Get("result")) {
			errs.Push(base + ".result: " + proseKind)
		}
		artifact := check.Get("artifact")
		switch {
		case isSource && artifact != nil:
			errs.Push(base + ".artifact: source-only check must use null")
		case isLocal:
			if !isOwnedArtifactPath(artifact, agent) {
				who := "<agent-id>"
				if core.IsSafeAgentID(agent) {
					who = agent.(string)
				}
				errs.Push(base + ".artifact: local check requires an artifact owned by agent " + q(who))
			} else if isResultFile(artifact, agent) {
				errs.Push(base + ".artifact: a promoted result file is the agent's statement, not evidence")
			}
		case !isSource && !isLocal && artifact != nil && !core.IsSafeRelativePath(artifact):
			errs.Push(base + ".artifact: expected null or a safe output-relative path; " + core.RefHint)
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

func validateReviewedPathOwnership(unit *core.Object, base string, errs *core.ErrList) {
	_, pathsOK := asArray(unit.Get("reviewed_paths"))
	checks, checksOK := asArray(unit.Get("local_checks"))
	if !pathsOK || !checksOK {
		return
	}
	aggregate, aggregateSet := orderedSet(stringsIn(unit.Get("reviewed_paths")))
	var owned []string
	for _, c := range checks {
		check, ok := asObject(c)
		if !ok {
			continue
		}
		if _, ok := asArray(check.Get("reviewed_paths")); !ok {
			continue
		}
		owned = append(owned, stringsIn(check.Get("reviewed_paths"))...)
	}
	ownedOrder, ownedSet := orderedSet(owned)
	for _, p := range aggregate {
		if !ownedSet[p] {
			errs.Push(base + ".reviewed_paths: " + q(p) + " has no check owner")
		}
	}
	for _, p := range ownedOrder {
		if !aggregateSet[p] {
			errs.Push(base + ".local_checks: owned path " + q(p) + " is absent from aggregate reviewed_paths")
		}
	}
}

func validateExcludedBlocks(value any, location string, errs *core.ErrList) {
	arr, ok := asArray(value)
	if !ok {
		errs.Push(location + ": expected array")
		return
	}
	if len(arr) > maxItems {
		errs.Pushf("%s: exceeds %d entries", location, maxItems)
	}
	seen := map[string]bool{}
	for i, e := range arr {
		if i >= maxItems {
			break
		}
		base := location + "[" + strconv.Itoa(i) + "]"
		entry, ok := asObject(e)
		if !ok {
			errs.Push(base + ": expected object")
			continue
		}
		if !isBlockRef(entry.Get("block")) {
			errs.Push(base + ".block: invalid reference; " + core.RefHint)
		}
		if !isVisibleText(entry.Get("reason")) {
			errs.Push(base + ".reason: " + proseKind)
		}
		if s, ok := entry.Get("block").(string); ok {
			if seen[s] {
				errs.Push(base + ".block: duplicate entry")
			}
			seen[s] = true
		}
	}
}

// semanticKey encodes the semantic fields, which are valid text here; a length
// prefix keeps the encoding unambiguous.
func semanticKey(unit *core.Object) string {
	var b strings.Builder
	for _, f := range []string{"surface", "boundary", "subsystem", "attack_class"} {
		s, _ := unit.Get(f).(string)
		b.WriteString(strconv.Itoa(len(s)) + ":" + s + "|")
	}
	if unit.Has("lifecycle") {
		s, _ := unit.Get("lifecycle").(string)
		b.WriteString("S" + strconv.Itoa(len(s)) + ":" + s)
	} else {
		b.WriteString("N")
	}
	return b.String()
}

func hasValidSemanticFields(unit *core.Object) bool {
	for _, f := range refFields {
		if !isVisibleText(unit.Get(f)) {
			return false
		}
	}
	return !unit.Has("lifecycle") || isVisibleText(unit.Get("lifecycle"))
}

func containsSame(items []any, v any) bool {
	return slices.ContainsFunc(items, func(item any) bool { return core.Equal(item, v) })
}

func requireEmptyArray(unit *core.Object, field, base string, errs *core.ErrList) {
	if a, ok := asArray(unit.Get(field)); ok && len(a) > 0 {
		errs.Push(base + "." + field + ": unit with status " + q(unit.Get("status")) + " must keep this array empty")
	}
}

func requireNonemptyArray(unit *core.Object, field, base string, errs *core.ErrList) {
	if a, ok := asArray(unit.Get(field)); !ok || len(a) == 0 {
		errs.Push(base + "." + field + ": unit with status " + q(unit.Get("status")) + " requires entries")
	}
}

func validateStateInvariants(unit *core.Object, base string, errs *core.ErrList) {
	emptyEvidence := func() {
		requireEmptyArray(unit, "reviewed_paths", base, errs)
		requireEmptyArray(unit, "local_checks", base, errs)
	}
	requireOwner := func() {
		if !core.IsSafeAgentID(unit.Get("agent_id")) {
			errs.Push(base + ".agent_id: unit with status " + q(unit.Get("status")) + " requires a canonical lowercase agent ID")
		}
	}
	status := unit.Get("status")
	if !isStr(status, "candidate") {
		requireEmptyArray(unit, "result_fingerprints", base, errs)
	}
	name, isString := status.(string)
	if !isString {
		return
	}
	switch name {
	case "planned":
		if unit.Get("agent_id") != nil {
			errs.Push(base + ".agent_id: planned unit must be unassigned")
		}
		emptyEvidence()
		requireEmptyArray(unit, "unresolved", base, errs)
	case "not_applicable", "out_of_scope", "deferred":
		if unit.Get("agent_id") != nil {
			errs.Push(base + ".agent_id: unit with status " + q(status) + " must be unassigned")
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

func validateAttempts(value any, unit *core.Object, base string, errs *core.ErrList) {
	arr, ok := asArray(value)
	if !ok {
		errs.Push(base + ".attempts: expected array")
		return
	}
	if len(arr) > maxItems {
		errs.Pushf("%s.attempts: exceeds %d entries", base, maxItems)
	}
	priorOwners := map[string]bool{}
	priorCheckOwners := map[string]bool{}
	priorArtifacts := map[string]bool{}
	previousWave := 0.0
	for index, a := range arr {
		if index >= maxItems {
			break
		}
		attemptBase := base + ".attempts[" + strconv.Itoa(index) + "]"
		attempt, ok := asObject(a)
		if !ok {
			errs.Push(attemptBase + ": expected object")
			continue
		}
		for _, field := range attemptFields {
			if !attempt.Has(field) {
				errs.Push(attemptBase + ": missing required field " + q(field))
			}
		}
		wave := attempt.Get("wave")
		if !isInteger(wave) || num(wave) < 1 {
			errs.Push(attemptBase + ".wave: expected a positive integer")
		} else {
			if num(wave) <= previousWave {
				errs.Push(attemptBase + ".wave: archived attempt waves must be strictly increasing")
			}
			if isInteger(unit.Get("wave")) && num(wave) >= num(unit.Get("wave")) {
				errs.Push(attemptBase + ".wave: archived attempt wave must precede current wave " + q(unit.Get("wave")))
			}
			previousWave = num(wave)
		}
		if !inSet(attemptStatuses, attempt.Get("status")) {
			errs.Push(attemptBase + `.status: expected "covered", "candidate", or "blocked"`)
		}
		hasFreshOwner := false
		agent := attempt.Get("agent_id")
		if !core.IsSafeAgentID(agent) {
			errs.Push(attemptBase + ".agent_id: archived attempt requires a canonical lowercase agent ID")
		} else if priorOwners[agent.(string)] {
			errs.Push(attemptBase + ".agent_id: assignment owner must be fresh for each attempt")
		} else if priorCheckOwners[agent.(string)] {
			errs.Push(attemptBase + ".agent_id: check owner from an earlier attempt cannot own a later attempt")
		} else {
			hasFreshOwner = true
		}
		validateStringArray(attempt.Get("reviewed_paths"), attemptBase+".reviewed_paths", errs, stringArrayOptions{allowEmpty: true, pathValue: true})
		validateChecks(attempt.Get("local_checks"), attemptBase+".local_checks", errs)
		validateReviewedPathOwnership(attempt, attemptBase, errs)
		validateStringArray(attempt.Get("result_fingerprints"), attemptBase+".result_fingerprints", errs, stringArrayOptions{allowEmpty: true, fingerprint: true})
		validateStringArray(attempt.Get("unresolved"), attemptBase+".unresolved", errs, stringArrayOptions{allowEmpty: true})
		if !isVisibleText(attempt.Get("reassignment_reason")) {
			errs.Push(attemptBase + ".reassignment_reason: " + proseKind)
		}
		validateStateInvariants(attempt, attemptBase, errs)

		checks, hasChecks := asArray(attempt.Get("local_checks"))
		attemptArtifacts := map[string]bool{}
		if hasChecks {
			for checkIndex, c := range checks {
				check, ok := asObject(c)
				if !ok {
					continue
				}
				loc := attemptBase + ".local_checks[" + strconv.Itoa(checkIndex) + "]"
				if inSet(priorOwners, check.Get("agent_id")) {
					errs.Push(loc + ".agent_id: prior assignment owner evidence must remain in its earlier attempt")
				} else if inSet(priorCheckOwners, check.Get("agent_id")) {
					errs.Push(loc + ".agent_id: check owner from an earlier attempt cannot add evidence to a later attempt")
				}
				if art, ok := check.Get("artifact").(string); ok && priorArtifacts[art] {
					errs.Push(loc + ".artifact: artifact from an earlier attempt cannot be reused")
				}
				if art, ok := check.Get("artifact").(string); ok && isStr(check.Get("method"), "local") {
					attemptArtifacts[art] = true
				}
			}
		}
		// Bar this attempt's artifacts only from later attempts: several checks
		// of one attempt may share an artifact.
		for art := range attemptArtifacts {
			priorArtifacts[art] = true
		}
		if hasFreshOwner {
			priorOwners[agent.(string)] = true
		}
		// Bar this attempt's check owners only from later attempts: a hunter and a
		// verifier may each own several checks inside one attempt.
		if hasChecks {
			for _, c := range checks {
				if check, ok := asObject(c); ok && core.IsSafeAgentID(check.Get("agent_id")) {
					priorCheckOwners[check.Get("agent_id").(string)] = true
				}
			}
		}
	}

	unitAgent := unit.Get("agent_id")
	if core.IsSafeAgentID(unitAgent) && priorOwners[unitAgent.(string)] {
		errs.Push(base + ".agent_id: current assignment owner must be fresh after reassignment")
	} else if core.IsSafeAgentID(unitAgent) && priorCheckOwners[unitAgent.(string)] {
		errs.Push(base + ".agent_id: check owner from an archived attempt cannot own the current assignment")
	}
	if checks, ok := asArray(unit.Get("local_checks")); ok {
		for index, c := range checks {
			check, ok := asObject(c)
			if !ok {
				continue
			}
			loc := base + ".local_checks[" + strconv.Itoa(index) + "]"
			if inSet(priorOwners, check.Get("agent_id")) {
				errs.Push(loc + ".agent_id: prior assignment owner evidence must remain in its archived attempt")
			} else if inSet(priorCheckOwners, check.Get("agent_id")) {
				errs.Push(loc + ".agent_id: check owner from an archived attempt cannot add evidence to the live state")
			}
			if art, ok := check.Get("artifact").(string); ok && priorArtifacts[art] {
				errs.Push(loc + ".artifact: artifact from an archived attempt cannot be reused")
			}
		}
	}
}

// canonicalCoverageID derives the coverage ID of a canonical_refs object; ok is
// false when it lacks a field or holds an invalid reference.
func canonicalCoverageID(refs *core.Object) (string, bool) {
	fields := refFields
	if refs.Has("lifecycle") {
		fields = append(append([]string{}, refFields...), "lifecycle")
	}
	if len(refs.Keys) != len(fields) {
		return "", false
	}
	parts := make([]string, 0, len(fields))
	for _, f := range fields {
		if !refs.Has(f) {
			return "", false
		}
		v := refs.Get(f)
		if !isCanonicalRef(v) {
			return "", false
		}
		parts = append(parts, encodeCanonicalRef(v.(string)))
	}
	return strings.Join(parts, "::"), true
}

func collectUnitErrors(u any, index int) []string {
	errs := &core.ErrList{}
	base := "$[" + strconv.Itoa(index) + "]"
	unit, ok := asObject(u)
	if !ok {
		return []string{base + ": expected object"}
	}

	for _, field := range requiredFields {
		if !unit.Has(field) {
			errs.Push(base + ": missing required field " + q(field))
		}
	}
	for _, field := range refFields {
		if !isVisibleText(unit.Get(field)) {
			errs.Push(base + "." + field + ": " + proseKind)
		}
	}
	if unit.Has("lifecycle") && !isVisibleText(unit.Get("lifecycle")) {
		errs.Push(base + ".lifecycle: " + proseKind)
	}

	expectedID, haveID := "", false
	if refs, ok := asObject(unit.Get("canonical_refs")); !ok {
		errs.Push(base + ".canonical_refs: expected object")
	} else {
		expectedFields := refFields
		if refs.Has("lifecycle") {
			expectedFields = append(append([]string{}, refFields...), "lifecycle")
		}
		for _, field := range expectedFields {
			if !refs.Has(field) {
				errs.Push(base + ".canonical_refs: missing required field " + q(field))
			} else if !isCanonicalRef(refs.Get(field)) {
				errs.Push(base + ".canonical_refs." + field + ": invalid canonical reference; " + core.RefHint)
			}
		}
		for _, field := range refs.Keys {
			found := false
			for _, e := range expectedFields {
				if e == field {
					found = true
				}
			}
			if !found {
				errs.Push(base + ".canonical_refs: contains unexpected fields")
				break
			}
		}
		if unit.Has("lifecycle") != refs.Has("lifecycle") {
			errs.Push(base + ": lifecycle and canonical_refs.lifecycle must appear together")
		}
		expectedID, haveID = canonicalCoverageID(refs)
	}
	if !core.IsEncodedID(unit.Get("coverage_id"), maxCoverageIDBytes) {
		errs.Push(base + ".coverage_id: invalid text")
	} else if haveID && unit.Get("coverage_id").(string) != expectedID {
		errs.Push(base + ".coverage_id: expected canonical ID " + q(expectedID))
	}

	validateStringArray(unit.Get("starting_paths"), base+".starting_paths", errs, stringArrayOptions{pathValue: true})
	if block := unit.Get("ordinary_attack_class_block"); block != nil && !isBlockRef(block) {
		errs.Push(base + ".ordinary_attack_class_block: expected null or a reference; " + core.RefHint)
	}
	validateStringArray(unit.Get("selected_companion_blocks"), base+".selected_companion_blocks", errs, stringArrayOptions{allowEmpty: true, blockRef: true})
	validateExcludedBlocks(unit.Get("excluded_blocks"), base+".excluded_blocks", errs)
	if selectedArr, ok := asArray(unit.Get("selected_companion_blocks")); ok {
		if excluded, ok := asArray(unit.Get("excluded_blocks")); ok {
			for blockIndex, e := range excluded {
				if entry, ok := asObject(e); ok && containsSame(selectedArr, entry.Get("block")) {
					errs.Push(base + ".excluded_blocks[" + strconv.Itoa(blockIndex) + "].block: block is also selected")
				}
			}
		}
	}

	if !inSet(priorStatuses, unit.Get("prior_status")) {
		errs.Push(base + ".prior_status: invalid value " + q(unit.Get("prior_status")))
	}
	if !inSet(statuses, unit.Get("status")) {
		errs.Push(base + ".status: invalid value " + q(unit.Get("status")))
	}
	if wave := unit.Get("wave"); !isInteger(wave) || num(wave) < 1 {
		errs.Push(base + ".wave: expected a positive integer")
	}
	if agent := unit.Get("agent_id"); agent != nil && !core.IsSafeAgentID(agent) {
		errs.Push(base + ".agent_id: expected null or a safe agent ID")
	}

	validateAttempts(unit.Get("attempts"), unit, base, errs)
	validateStringArray(unit.Get("reviewed_paths"), base+".reviewed_paths", errs, stringArrayOptions{allowEmpty: true, pathValue: true})
	validateChecks(unit.Get("local_checks"), base+".local_checks", errs)
	validateReviewedPathOwnership(unit, base, errs)
	validateStringArray(unit.Get("result_fingerprints"), base+".result_fingerprints", errs, stringArrayOptions{allowEmpty: true, fingerprint: true})
	validateStringArray(unit.Get("unresolved"), base+".unresolved", errs, stringArrayOptions{allowEmpty: true})

	validateStateInvariants(unit, base, errs)
	return errs.Msgs
}

type idEntry struct {
	index int
	key   string
	keyOK bool
}

// validateDocument returns the capped, escaped validation errors of a parsed
// ledger.
func validateDocument(ledger any) []string {
	errs := &core.ErrList{}
	arr, ok := asArray(ledger)
	if !ok {
		errs.Push("$: expected a top-level array")
		return errs.Msgs
	}
	ids := map[string]idEntry{}
	type semEntry struct {
		id    string
		index int
	}
	semantics := map[string]semEntry{}
	previousID, havePrevious := "", false
	for index := 0; index < len(arr) && errs.Len() < core.MaxErrors; index++ {
		errs.Push(collectUnitErrors(arr[index], index)...)
		if errs.Len() >= core.MaxErrors {
			break
		}
		unit, ok := asObject(arr[index])
		if !ok {
			continue
		}
		id, ok := unit.Get("coverage_id").(string)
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
			errs.Push(loc + ".coverage_id: " + qualifier + " at $[" + strconv.Itoa(prev.index) + "]")
		} else {
			ids[id] = idEntry{index, key, keyOK}
		}
		if prev, seen := semantics[key]; keyOK && seen && prev.id != id {
			errs.Push(loc + ".canonical_refs: semantic tuple already uses coverage ID " + q(prev.id) + " at $[" + strconv.Itoa(prev.index) + "]")
		} else if keyOK {
			semantics[key] = semEntry{id, index}
		}
		if havePrevious && previousID > id {
			errs.Push(loc + ".coverage_id: units must be sorted lexicographically")
		}
		previousID, havePrevious = id, true
	}
	return errs.Msgs
}

// encodeCanonicalRef percent-encodes every byte of a reference but the
// unreserved ASCII characters, so a coverage ID holds no separator.
func encodeCanonicalRef(s string) string {
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		if c := s[i]; c >= 'A' && c <= 'Z' || c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '-' || c == '.' || c == '_' || c == '~' {
			b.WriteByte(c)
		} else {
			fmt.Fprintf(&b, "%%%02X", c)
		}
	}
	return b.String()
}
