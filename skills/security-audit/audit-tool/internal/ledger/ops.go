package ledger

import (
	"bytes"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"
)

// The ledger command applies exactly one legal transition to one unit. It
// reads and validates the ledger, mutates the parsed tree, validates the
// result, and only then replaces the file atomically; every refusal leaves the
// file untouched.

const usageText = `Usage: audit-tool ledger <operation> -ledger <file> [flags]

Operations:
  assign     -id <coverage_id> -agent <agent_id>     planned -> in_progress
  close      -id <coverage_id> -result <file>        in_progress -> covered|candidate|blocked
  add-check  -id <coverage_id> -check <file> [-wave <n> | -fingerprint <fp>]
                                                     append a verifier check to the live candidate unit; with
                                                     -fingerprint, to a live covered, candidate, or blocked unit,
                                                     which becomes candidate and carries the fingerprint; with
                                                     -wave, to the archived candidate attempt of that wave
  reopen     -id <coverage_id> -reason <text>        archive a live attempt, wave+1, planned
  defer      -id <coverage_id> -reason <text>        planned -> deferred
  unassign   -id <coverage_id>                       in_progress -> planned, for a failed or malformed result
  annotate   -id <coverage_id> -unresolved <text>    append a reason to the unresolved list of a live candidate
`

type opFlags struct {
	ledger, id, agent, result, check, reason, wave, fingerprint, unresolved string
}

// refusal is a transition the ledger rules do not allow.
type refusal string

func (r refusal) Error() string { return string(r) }

func refuse(format string, args ...any) error { return refusal(fmt.Sprintf(format, args...)) }

func runOperation(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		fmt.Fprint(stderr, usageText)
		return 2
	}
	op := args[0]
	var f opFlags
	fs := flag.NewFlagSet("ledger "+op, flag.ContinueOnError)
	fs.SetOutput(stderr)
	fs.StringVar(&f.ledger, "ledger", "", "path of coverage-ledger.json")
	fs.StringVar(&f.id, "id", "", "coverage ID of the unit")
	var required []string
	switch op {
	case "assign":
		fs.StringVar(&f.agent, "agent", "", "agent ID of the new owner")
		required = []string{"ledger", "id", "agent"}
	case "close":
		fs.StringVar(&f.result, "result", "", "structured hunter result file")
		required = []string{"ledger", "id", "result"}
	case "add-check":
		fs.StringVar(&f.check, "check", "", "file holding one check object")
		fs.StringVar(&f.wave, "wave", "", "wave of the archived candidate attempt to append to (default: the live unit)")
		fs.StringVar(&f.fingerprint, "fingerprint", "", "fingerprint the check attaches to the live unit, which becomes candidate")
		required = []string{"ledger", "id", "check"}
	case "annotate":
		fs.StringVar(&f.unresolved, "unresolved", "", "text appended to the unresolved list of the live candidate")
		required = []string{"ledger", "id", "unresolved"}
	case "unassign":
		required = []string{"ledger", "id"}
	case "reopen", "defer":
		fs.StringVar(&f.reason, "reason", "", "reason recorded in the ledger")
		required = []string{"ledger", "id", "reason"}
	default:
		fmt.Fprintf(stderr, "audit-tool ledger: unknown operation %s\n", q(op))
		fmt.Fprint(stderr, usageText)
		return 2
	}
	if err := fs.Parse(args[1:]); err != nil {
		return 2
	}
	if fs.NArg() > 0 {
		fmt.Fprintf(stderr, "audit-tool ledger %s: unexpected argument %s\n", op, q(fs.Arg(0)))
		return 2
	}
	if f.wave != "" {
		if n, err := strconv.Atoi(f.wave); err != nil || n < 1 || strconv.Itoa(n) != f.wave {
			fmt.Fprintf(stderr, "audit-tool ledger %s: -wave must be a positive integer\n", op)
			return 2
		}
	}
	if f.wave != "" && f.fingerprint != "" {
		fmt.Fprintf(stderr, "audit-tool ledger %s: -fingerprint applies to the live unit and cannot be combined with -wave\n", op)
		return 2
	}
	values := map[string]string{"ledger": f.ledger, "id": f.id, "agent": f.agent, "result": f.result, "check": f.check, "reason": f.reason, "unresolved": f.unresolved}
	for _, name := range required {
		if values[name] == "" {
			fmt.Fprintf(stderr, "audit-tool ledger %s: -%s is required\n", op, name)
			return 2
		}
	}

	if err := apply(op, f, stderr); err != nil {
		var r refusal
		if errors.As(err, &r) {
			fmt.Fprintf(stderr, "refused: %s\n", r)
		} else {
			fmt.Fprintf(stderr, "audit-tool ledger %s: %s\n", op, readFailureReason(err))
		}
		return 1
	}
	fmt.Fprintf(stdout, "OK: %s %s\n", op, f.id)
	return 0
}

// apply performs one operation. Validation diagnostics go to stderr before the
// returned refusal.
func apply(op string, f opFlags, stderr io.Writer) error {
	contents, err := readFileWithinLimit(f.ledger)
	if err != nil {
		return refuse("cannot read ledger: %s", readFailureReason(err))
	}
	tree, errs, fail := checkText(contents)
	if fail != "" {
		fmt.Fprintln(stderr, fail)
		return refuse("ledger is not valid JSON of the expected shape")
	}
	if len(errs) > 0 {
		printErrors(stderr, errs)
		return refuse("ledger is invalid; fix it before applying a transition")
	}
	if hasDuplicateKeys(tree) {
		return refuse("ledger repeats an object key; rewriting would drop data")
	}
	units, _ := asArray(tree)
	var unit *object
	for _, u := range units {
		o, _ := asObject(u)
		if isStr(o.get("coverage_id"), f.id) {
			unit = o
			break
		}
	}
	if unit == nil {
		return refuse("no unit has coverage_id %s", q(f.id))
	}

	if err := transition(op, f, unit); err != nil {
		return err
	}

	if errs := validateDocument(tree); len(errs) > 0 {
		printErrors(stderr, errs)
		return refuse("the %s would make the ledger invalid", op)
	}
	out := append(marshalIndent(tree), '\n')
	if _, errs, fail := checkText(string(out)); fail != "" || len(errs) > 0 {
		if fail != "" {
			fmt.Fprintln(stderr, fail)
		}
		printErrors(stderr, errs)
		return refuse("the rewritten ledger does not validate")
	}
	return replaceFile(f.ledger, contents, out)
}

func transition(op string, f opFlags, unit *object) error {
	status, _ := unit.get("status").(string)
	need := func(allowed ...string) error {
		for _, a := range allowed {
			if status == a {
				return nil
			}
		}
		return refuse("unit %s has status %s; %s needs %s", q(f.id), q(status), op, joinOr(allowed))
	}
	switch op {
	case "assign":
		if err := need("planned"); err != nil {
			return err
		}
		unit.set("agent_id", f.agent)
		unit.set("status", "in_progress")
	case "unassign":
		if err := need("in_progress"); err != nil {
			return err
		}
		unit.set("agent_id", nil)
		unit.set("status", "planned")
	case "defer":
		if err := need("planned"); err != nil {
			return err
		}
		unit.set("status", "deferred")
		unit.set("unresolved", []any{f.reason})
	case "close":
		if err := need("in_progress"); err != nil {
			return err
		}
		return closeUnit(f, unit)
	case "add-check":
		if f.wave != "" {
			return addCheckToAttempt(f, unit)
		}
		if f.fingerprint != "" {
			if err := need("covered", "candidate", "blocked"); err != nil {
				return err
			}
		} else if err := need("candidate"); err != nil {
			return err
		}
		return addCheck(f, unit)
	case "annotate":
		if err := need("candidate"); err != nil {
			return err
		}
		return annotateUnit(f, unit)
	case "reopen":
		if err := need("covered", "candidate", "blocked"); err != nil {
			return err
		}
		return reopenUnit(f, unit)
	}
	return nil
}

func joinOr(items []string) string {
	switch len(items) {
	case 1:
		return items[0]
	case 2:
		return items[0] + " or " + items[1]
	}
	return items[0] + ", " + items[1] + ", or " + items[2]
}

// readJSONFile reads and parses a small side input (hunter result or check).
func readJSONFile(path string) (any, error) {
	contents, err := readFileWithinLimit(path)
	if err != nil {
		return nil, refuse("cannot read %s: %s", q(path), readFailureReason(err))
	}
	v, err := parseJSON(contents)
	if err != nil {
		return nil, refuse("%s is not valid JSON", q(path))
	}
	return v, nil
}

var checkFields = []string{"agent_id", "reviewed_paths", "invariant", "method", "result", "artifact"}

// normalizeCheck copies a check object into canonical field order and refuses
// fields the ledger does not define.
func normalizeCheck(v any, where string) (*object, error) {
	src, ok := asObject(v)
	if !ok {
		return nil, refuse("%s: expected a check object", where)
	}
	for _, k := range src.keys {
		known := false
		for _, f := range checkFields {
			known = known || f == k
		}
		if !known {
			return nil, refuse("%s: unexpected field %s", where, q(k))
		}
	}
	out := newObject()
	for _, k := range checkFields {
		if src.has(k) {
			out.set(k, src.get(k))
		}
	}
	return out, nil
}

func closeUnit(f opFlags, unit *object) error {
	root, err := readJSONFile(f.result)
	if err != nil {
		return err
	}
	obj, ok := asObject(root)
	if !ok {
		return refuse("%s: expected a hunter result object", q(f.result))
	}
	list, ok := asArray(obj.get("units"))
	if !ok {
		return refuse("%s: units is not an array", q(f.result))
	}
	var entry *object
	for _, e := range list {
		if o, ok := asObject(e); ok && isStr(o.get("coverage_id"), f.id) {
			if entry != nil {
				return refuse("%s lists coverage_id %s more than once", q(f.result), q(f.id))
			}
			entry = o
		}
	}
	if entry == nil {
		return refuse("%s has no unit with coverage_id %s", q(f.result), q(f.id))
	}
	disposition := entry.get("disposition")
	if !inSet(attemptStatuses, disposition) {
		return refuse("disposition %s is not covered, candidate, or blocked", q(disposition))
	}
	arrays := map[string][]any{}
	for _, field := range []string{"reviewed_paths", "checks", "candidate_fingerprints", "unresolved"} {
		a, ok := asArray(entry.get(field))
		if !ok {
			return refuse("result unit field %s is missing or not an array", q(field))
		}
		arrays[field] = a
	}
	checks := make([]any, 0, len(arrays["checks"]))
	for i, c := range arrays["checks"] {
		where := "checks[" + strconv.Itoa(i) + "]"
		n, err := normalizeCheck(c, where)
		if err != nil {
			return err
		}
		if owner := unit.get("agent_id"); !isStr(n.get("agent_id"), toString(owner)) || toString(owner) == "" {
			return refuse("%s: agent_id %s is not the assignment owner %s; verifier evidence arrives through add-check", where, q(n.get("agent_id")), q(owner))
		}
		if err := requireLocalArtifact(f.ledger, n, where); err != nil {
			return err
		}
		checks = append(checks, n)
	}
	unit.set("status", disposition)
	unit.set("reviewed_paths", arrays["reviewed_paths"])
	unit.set("local_checks", checks)
	unit.set("result_fingerprints", arrays["candidate_fingerprints"])
	unit.set("unresolved", arrays["unresolved"])
	return nil
}

func toString(v any) string {
	s, _ := v.(string)
	return s
}

func addCheck(f opFlags, unit *object) error {
	check, err := readCheck(f)
	if err != nil {
		return err
	}
	owner := toString(check.get("agent_id"))
	if owner != "" && isStr(unit.get("agent_id"), owner) {
		return refuse("check owner %s is the assignment owner of this unit; a verifier must be independent", q(owner))
	}
	if err := appendCheck(unit, check); err != nil {
		return err
	}
	if f.fingerprint != "" {
		prints, ok := asArray(unit.get("result_fingerprints"))
		if !ok {
			return refuse("unit result_fingerprints is not an array")
		}
		if !containsSame(prints, f.fingerprint) {
			unit.set("result_fingerprints", append(append([]any{}, prints...), f.fingerprint))
		}
		unit.set("status", "candidate")
	}
	return requireLocalArtifact(f.ledger, check, "check")
}

// annotateUnit appends a reason to the unresolved list of a live candidate.
func annotateUnit(f opFlags, unit *object) error {
	unresolved, ok := asArray(unit.get("unresolved"))
	if !ok {
		return refuse("unit unresolved is not an array")
	}
	if !containsSame(unresolved, f.unresolved) {
		unit.set("unresolved", append(append([]any{}, unresolved...), f.unresolved))
	}
	return nil
}

// requireLocalArtifact checks that a local check's artifact exists as a
// regular file below the directory that holds the ledger, reached through no
// symlink. A path the ledger validator rejects is left to it.
func requireLocalArtifact(ledgerPath string, check *object, where string) error {
	if !isStr(check.get("method"), "local") {
		return nil
	}
	if !isOwnedArtifactPath(check.get("artifact"), check.get("agent_id")) {
		return nil
	}
	artifact := check.get("artifact").(string)
	cur := filepath.Dir(ledgerPath)
	parts := strings.Split(artifact, "/")
	for i, part := range parts {
		cur = filepath.Join(cur, part)
		info, err := os.Lstat(cur)
		if err != nil {
			return refuse("%s: local artifact %s does not exist beside the ledger", where, q(artifact))
		}
		if info.Mode()&os.ModeSymlink != 0 {
			return refuse("%s: local artifact %s passes through a symlink at %s", where, q(artifact), q(strings.Join(parts[:i+1], "/")))
		}
		if i < len(parts)-1 && !info.IsDir() {
			return refuse("%s: local artifact %s: %s is not a directory", where, q(artifact), q(strings.Join(parts[:i+1], "/")))
		}
		if i == len(parts)-1 && !info.Mode().IsRegular() {
			return refuse("%s: local artifact %s is not a regular file", where, q(artifact))
		}
	}
	return nil
}

func readCheck(f opFlags) (*object, error) {
	root, err := readJSONFile(f.check)
	if err != nil {
		return nil, err
	}
	return normalizeCheck(root, "check")
}

// appendCheck adds a check to a unit or archived attempt and keeps its
// reviewed_paths equal to the union of its checks' paths.
func appendCheck(target, check *object) error {
	checks, ok := asArray(target.get("local_checks"))
	if !ok {
		return refuse("unit local_checks is not an array")
	}
	paths, ok := asArray(target.get("reviewed_paths"))
	if !ok {
		return refuse("unit reviewed_paths is not an array")
	}
	for _, c := range checks {
		if existing, ok := asObject(c); ok && sameCheck(existing, check) {
			return refuse("check duplicates one already recorded by %s", q(check.get("agent_id")))
		}
	}
	// The unit-level list is the union of the check paths: keep the order of
	// the existing entries and append the new check's paths.
	union := append([]any{}, paths...)
	_, seen := orderedSet(stringsIn(paths))
	for _, p := range stringsIn(check.get("reviewed_paths")) {
		if !seen[p] {
			seen[p] = true
			union = append(union, p)
		}
	}
	target.set("local_checks", append(append([]any{}, checks...), check))
	target.set("reviewed_paths", union)
	return nil
}

// sameCheck reports whether two checks agree on owner, invariant, method,
// result, artifact, and the set of reviewed paths.
func sameCheck(a, b *object) bool {
	for _, k := range []string{"agent_id", "invariant", "method", "result", "artifact"} {
		if string(marshalIndent(a.get(k))) != string(marshalIndent(b.get(k))) {
			return false
		}
	}
	pa, _ := orderedSet(stringsIn(a.get("reviewed_paths")))
	pb, _ := orderedSet(stringsIn(b.get("reviewed_paths")))
	if len(pa) != len(pb) {
		return false
	}
	_, seen := orderedSet(pa)
	for _, p := range pb {
		if !seen[p] {
			return false
		}
	}
	return true
}

// addCheckToAttempt appends an independently owned verifier check to the
// archived candidate attempt of the requested wave. The rest of an archived
// attempt stays immutable. The owner must not take part in any other attempt
// or in the live state, and must not be this attempt's assignment owner.
func addCheckToAttempt(f opFlags, unit *object) error {
	attempts, ok := asArray(unit.get("attempts"))
	if !ok {
		return refuse("unit attempts is not an array")
	}
	var attempt *object
	var others []*object
	for _, a := range attempts {
		o, ok := asObject(a)
		if ok && isInteger(o.get("wave")) && strconv.FormatFloat(num(o.get("wave")), 'f', 0, 64) == f.wave {
			attempt = o
		} else if ok {
			others = append(others, o)
		}
	}
	if attempt == nil {
		return refuse("unit %s has no archived attempt with wave %s", q(f.id), f.wave)
	}
	if status, _ := attempt.get("status").(string); status != "candidate" {
		return refuse("archived attempt of wave %s has status %s; add-check -wave needs candidate", f.wave, q(status))
	}
	check, err := readCheck(f)
	if err != nil {
		return err
	}
	owner, ok := check.get("agent_id").(string)
	if !ok {
		return refuse("check agent_id is missing or not a string")
	}
	if isStr(attempt.get("agent_id"), owner) {
		return refuse("check owner %s is the assignment owner of wave %s; a verifier must be independent", q(owner), f.wave)
	}
	for _, o := range append(others, unit) {
		if participates(o, owner) {
			return refuse("check owner %s already takes part in another attempt or in the live state of this unit", q(owner))
		}
	}
	if err := requireLocalArtifact(f.ledger, check, "check"); err != nil {
		return err
	}
	return appendCheck(attempt, check)
}

// participates reports whether agent owns the assignment or any check of an
// attempt or of the live unit.
func participates(o *object, agent string) bool {
	if isStr(o.get("agent_id"), agent) {
		return true
	}
	checks, _ := asArray(o.get("local_checks"))
	for _, c := range checks {
		if co, ok := asObject(c); ok && isStr(co.get("agent_id"), agent) {
			return true
		}
	}
	return false
}

func reopenUnit(f opFlags, unit *object) error {
	attempts, ok := asArray(unit.get("attempts"))
	if !ok {
		return refuse("unit attempts is not an array")
	}
	wave := unit.get("wave")
	if !isInteger(wave) || num(wave) < 1 || num(wave) >= 1<<53-1 {
		return refuse("unit wave %s cannot be incremented", q(wave))
	}
	attempt := newObject()
	attempt.set("wave", wave)
	for _, k := range []string{"status", "agent_id", "reviewed_paths", "local_checks", "result_fingerprints", "unresolved"} {
		attempt.set(k, unit.get(k))
	}
	attempt.set("reassignment_reason", f.reason)

	next := num(wave) + 1
	unit.set("attempts", append(append([]any{}, attempts...), attempt))
	unit.set("wave", number{f: next, raw: strconv.FormatFloat(next, 'f', 0, 64)})
	unit.set("status", "planned")
	unit.set("agent_id", nil)
	unit.set("reviewed_paths", []any{})
	unit.set("local_checks", []any{})
	unit.set("result_fingerprints", []any{})
	unit.set("unresolved", []any{})
	return nil
}

func propertyLocation(loc, key string) string {
	plain := key != ""
	for i := 0; i < len(key); i++ {
		c := key[i]
		letter := c == '_' || c >= 'A' && c <= 'Z' || c >= 'a' && c <= 'z'
		if !letter && (i == 0 || c < '0' || c > '9') {
			plain = false
		}
	}
	if plain {
		return loc + "." + key
	}
	return loc + "[" + q(key) + "]"
}

// firstDuplicateKey returns the location of the first object, in document
// order, that repeats a key, and the key.
func firstDuplicateKey(root any) (location, key string, found bool) {
	var walk func(v any, loc string) bool
	walk = func(v any, loc string) bool {
		switch t := v.(type) {
		case []any:
			for i, e := range t {
				if walk(e, loc+"["+strconv.Itoa(i)+"]") {
					return true
				}
			}
		case *object:
			if t.dup {
				location, key = loc, t.dupKey
				return true
			}
			for _, k := range t.keys {
				if walk(t.vals[k], propertyLocation(loc, k)) {
					return true
				}
			}
		}
		return false
	}
	found = walk(root, "$")
	return
}

func hasDuplicateKeys(root any) bool {
	stack := []any{root}
	for len(stack) > 0 {
		v := stack[len(stack)-1]
		stack = stack[:len(stack)-1]
		switch t := v.(type) {
		case []any:
			stack = append(stack, t...)
		case *object:
			if t.dup {
				return true
			}
			for _, k := range t.keys {
				stack = append(stack, t.vals[k])
			}
		}
	}
	return false
}

// replaceFile writes data next to path and renames it over path, after
// confirming the file still holds the bytes the transition was computed from.
func replaceFile(path, before string, data []byte) error {
	current, err := readFileWithinLimit(path)
	if err != nil || current != before {
		return refuse("the ledger changed while the transition was computed")
	}
	info, err := os.Stat(path)
	if err != nil {
		return errors.New(genericReadFailure)
	}
	dir := filepath.Dir(path)
	tmp, err := os.CreateTemp(dir, ".ledger-*.tmp")
	if err != nil {
		return refuse("cannot create a temporary file beside the ledger")
	}
	name := tmp.Name()
	cleanup := func() { tmp.Close(); os.Remove(name) }
	if _, err := io.Copy(tmp, bytes.NewReader(data)); err != nil {
		cleanup()
		return refuse("cannot write the temporary file")
	}
	if err := tmp.Chmod(info.Mode().Perm()); err != nil && !errors.Is(err, os.ErrInvalid) {
		cleanup()
		return refuse("cannot set the temporary file mode")
	}
	if err := tmp.Sync(); err != nil {
		cleanup()
		return refuse("cannot flush the temporary file")
	}
	if err := tmp.Close(); err != nil {
		os.Remove(name)
		return refuse("cannot close the temporary file")
	}
	if err := os.Rename(name, path); err != nil {
		os.Remove(name)
		return refuse("cannot replace the ledger")
	}
	if d, err := os.Open(dir); err == nil {
		d.Sync() // best effort: not supported for directories on every platform
		d.Close()
	}
	return nil
}
