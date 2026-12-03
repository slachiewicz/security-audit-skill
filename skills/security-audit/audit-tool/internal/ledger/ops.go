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

	"audit-tool/internal/core"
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
  undefer    -id <coverage_id>                       deferred -> planned, clearing unresolved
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
	case "unassign", "undefer":
		required = []string{"ledger", "id"}
	case "reopen", "defer":
		fs.StringVar(&f.reason, "reason", "", "reason recorded in the ledger")
		required = []string{"ledger", "id", "reason"}
	default:
		fmt.Fprintf(stderr, "audit-tool ledger: unknown operation %s\n", q(op))
		fmt.Fprint(stderr, usageText)
		return 2
	}
	if err := core.ParseFlags(fs, args[1:], stderr, usageText); err != nil {
		return 2
	}
	if fs.NArg() > 0 {
		fmt.Fprintf(stderr, "audit-tool ledger %s: unexpected argument %s\n", op, q(fs.Arg(0)))
		return 2
	}
	if f.wave != "" {
		if n, err := strconv.Atoi(f.wave); err != nil || n < 1 || n > core.MaxSafeInteger || strconv.Itoa(n) != f.wave {
			fmt.Fprintf(stderr, "audit-tool ledger %s: -wave must be a positive integer written as plain decimal digits\n", op)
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
			fmt.Fprintf(stderr, "audit-tool ledger %s: %s\n", op, core.ReadReason(err))
		}
		return 1
	}
	fmt.Fprintf(stdout, "OK: %s %s\n", op, f.id)
	return 0
}

// apply performs one operation. Validation diagnostics go to stderr before the
// returned refusal.
func apply(op string, f opFlags, stderr io.Writer) error {
	unlock, err := lockLedger(f.ledger)
	if err != nil {
		return err
	}
	defer unlock()
	contents, err := core.ReadFile(f.ledger, core.MaxInputBytes)
	if err != nil {
		return refuse("cannot read ledger: %s", core.ReadReason(err))
	}
	tree, errs, fail := checkText(contents)
	if fail != "" {
		fmt.Fprintln(stderr, fail)
		return refuse("ledger is not valid JSON of the expected shape")
	}
	if len(errs) > 0 {
		core.PrintErrors(stderr, errs)
		return refuse("ledger is invalid; fix it before applying a transition")
	}
	if _, _, dup := core.FirstDuplicate(tree); dup {
		return refuse("ledger repeats an object key; rewriting would drop data")
	}
	units, _ := asArray(tree)
	var unit *core.Object
	for _, u := range units {
		o, _ := asObject(u)
		if isStr(o.Get("coverage_id"), f.id) {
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
		core.PrintErrors(stderr, errs)
		return refuse("the %s would make the ledger invalid", op)
	}
	out := core.Marshal(tree)
	if _, errs, fail := checkText(out); fail != "" || len(errs) > 0 {
		if fail != "" {
			fmt.Fprintln(stderr, fail)
		}
		core.PrintErrors(stderr, errs)
		return refuse("the rewritten ledger does not validate")
	}
	return replaceFile(f.ledger, contents, out)
}

// lockLedger takes the exclusive lock of one ledger: it creates <ledger>.lock
// with O_EXCL and returns the function that removes it. Every operation holds
// the lock from its first read of the ledger to its replacement of the file.
func lockLedger(ledgerPath string) (unlock func(), err error) {
	lock := ledgerPath + ".lock"
	file, err := os.OpenFile(lock, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	switch {
	case errors.Is(err, os.ErrExist):
		return nil, refuse("another ledger operation is running on this ledger: %s exists; if none is running, a stale lock file may be removed by hand", q(filepath.Base(lock)))
	case err != nil:
		return nil, refuse("cannot create the lock file %s beside the ledger", q(filepath.Base(lock)))
	}
	file.Close()
	return func() { os.Remove(lock) }, nil
}

func transition(op string, f opFlags, unit *core.Object) error {
	status, _ := unit.Get("status").(string)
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
		unit.Set("agent_id", f.agent)
		unit.Set("status", "in_progress")
	case "unassign":
		if err := need("in_progress"); err != nil {
			return err
		}
		unit.Set("agent_id", nil)
		unit.Set("status", "planned")
	case "defer":
		if err := need("planned"); err != nil {
			return err
		}
		unit.Set("status", "deferred")
		unit.Set("unresolved", []any{f.reason})
	case "undefer":
		if err := need("deferred"); err != nil {
			return err
		}
		unit.Set("status", "planned")
		unit.Set("unresolved", []any{})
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
// It refuses a document that repeats an object key.
func readJSONFile(path string) (any, error) {
	contents, err := core.ReadFile(path, core.MaxInputBytes)
	if err != nil {
		return nil, refuse("cannot read %s: %s", q(path), core.ReadReason(err))
	}
	v, err := core.Parse(contents, core.Limits{Depth: 64})
	if err != nil {
		return nil, refuse("%s is not valid JSON", q(path))
	}
	if loc, key, dup := core.FirstDuplicate(v); dup {
		return nil, refuse("%s: %s", q(path), core.DuplicateMessage(loc, key))
	}
	return v, nil
}

var checkFields = []string{"agent_id", "reviewed_paths", "invariant", "method", "result", "artifact"}

// normalizeCheck copies a check object into canonical field order and refuses
// fields the ledger does not define.
func normalizeCheck(v any, where string) (*core.Object, error) {
	src, ok := asObject(v)
	if !ok {
		return nil, refuse("%s: expected a check object", where)
	}
	for _, k := range src.Keys {
		known := false
		for _, f := range checkFields {
			known = known || f == k
		}
		if !known {
			return nil, refuse("%s: unexpected field %s", where, q(k))
		}
	}
	out := core.NewObject()
	for _, k := range checkFields {
		if src.Has(k) {
			out.Set(k, src.Get(k))
		}
	}
	return out, nil
}

func closeUnit(f opFlags, unit *core.Object) error {
	root, err := readJSONFile(f.result)
	if err != nil {
		return err
	}
	obj, ok := asObject(root)
	if !ok {
		return refuse("%s: expected a hunter result object", q(f.result))
	}
	list, ok := asArray(obj.Get("units"))
	if !ok {
		return refuse("%s: units is not an array", q(f.result))
	}
	var entry *core.Object
	for _, e := range list {
		if o, ok := asObject(e); ok && isStr(o.Get("coverage_id"), f.id) {
			if entry != nil {
				return refuse("%s lists coverage_id %s more than once", q(f.result), q(f.id))
			}
			entry = o
		}
	}
	if entry == nil {
		return refuse("%s has no unit with coverage_id %s", q(f.result), q(f.id))
	}
	disposition := entry.Get("disposition")
	if !inSet(attemptStatuses, disposition) {
		return refuse("disposition %s is not covered, candidate, or blocked", q(disposition))
	}
	arrays := map[string][]any{}
	for _, field := range []string{"reviewed_paths", "checks", "candidate_fingerprints", "unresolved"} {
		a, ok := asArray(entry.Get(field))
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
		if owner := unit.Get("agent_id"); !isStr(n.Get("agent_id"), toString(owner)) || toString(owner) == "" {
			return refuse("%s: agent_id %s is not the assignment owner %s; verifier evidence arrives through add-check", where, q(n.Get("agent_id")), q(owner))
		}
		if err := requireLocalArtifact(f.ledger, n, where); err != nil {
			return err
		}
		checks = append(checks, n)
	}
	unit.Set("status", disposition)
	unit.Set("reviewed_paths", arrays["reviewed_paths"])
	unit.Set("local_checks", checks)
	unit.Set("result_fingerprints", arrays["candidate_fingerprints"])
	unit.Set("unresolved", arrays["unresolved"])
	return nil
}

func toString(v any) string {
	s, _ := v.(string)
	return s
}

func addCheck(f opFlags, unit *core.Object) error {
	check, err := readCheck(f)
	if err != nil {
		return err
	}
	owner := toString(check.Get("agent_id"))
	if owner != "" && isStr(unit.Get("agent_id"), owner) {
		return refuse("check owner %s is the assignment owner of this unit; a verifier must be independent", q(owner))
	}
	if err := appendCheck(unit, check); err != nil {
		return err
	}
	if f.fingerprint != "" {
		prints, ok := asArray(unit.Get("result_fingerprints"))
		if !ok {
			return refuse("unit result_fingerprints is not an array")
		}
		if !containsSame(prints, f.fingerprint) {
			unit.Set("result_fingerprints", append(append([]any{}, prints...), f.fingerprint))
		}
		unit.Set("status", "candidate")
	}
	return requireLocalArtifact(f.ledger, check, "check")
}

// annotateUnit appends a reason to the unresolved list of a live candidate.
func annotateUnit(f opFlags, unit *core.Object) error {
	unresolved, ok := asArray(unit.Get("unresolved"))
	if !ok {
		return refuse("unit unresolved is not an array")
	}
	if !containsSame(unresolved, f.unresolved) {
		unit.Set("unresolved", append(append([]any{}, unresolved...), f.unresolved))
	}
	return nil
}

// requireLocalArtifact checks that a local check's artifact exists as a
// regular file below the directory that holds the ledger, reached through no
// symlink. The recorded path spells non-ASCII characters as %XX escapes; the
// file on disk is looked up under the decoded name. A path the ledger
// validator rejects is left to it.
func requireLocalArtifact(ledgerPath string, check *core.Object, where string) error {
	if !isStr(check.Get("method"), "local") {
		return nil
	}
	if !isOwnedArtifactPath(check.Get("artifact"), check.Get("agent_id")) {
		return nil
	}
	artifact := check.Get("artifact").(string)
	cur := filepath.Dir(ledgerPath)
	parts := strings.Split(artifact, "/")
	for i, part := range parts {
		cur = filepath.Join(cur, core.DecodeRef(part))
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

func readCheck(f opFlags) (*core.Object, error) {
	root, err := readJSONFile(f.check)
	if err != nil {
		return nil, err
	}
	return normalizeCheck(root, "check")
}

// appendCheck adds a check to a unit or archived attempt and keeps its
// reviewed_paths equal to the union of its checks' paths.
func appendCheck(target, check *core.Object) error {
	checks, ok := asArray(target.Get("local_checks"))
	if !ok {
		return refuse("unit local_checks is not an array")
	}
	paths, ok := asArray(target.Get("reviewed_paths"))
	if !ok {
		return refuse("unit reviewed_paths is not an array")
	}
	for _, c := range checks {
		if existing, ok := asObject(c); ok && sameCheck(existing, check) {
			return refuse("check duplicates one already recorded by %s", q(check.Get("agent_id")))
		}
	}
	// The unit-level list is the union of the check paths: keep the order of
	// the existing entries and append the new check's paths.
	union := append([]any{}, paths...)
	_, seen := orderedSet(stringsIn(paths))
	for _, p := range stringsIn(check.Get("reviewed_paths")) {
		if !seen[p] {
			seen[p] = true
			union = append(union, p)
		}
	}
	target.Set("local_checks", append(append([]any{}, checks...), check))
	target.Set("reviewed_paths", union)
	return nil
}

// sameCheck reports whether two checks agree on owner, invariant, method,
// result, artifact, and the set of reviewed paths.
func sameCheck(a, b *core.Object) bool {
	for _, k := range []string{"agent_id", "invariant", "method", "result", "artifact"} {
		if !core.Equal(a.Get(k), b.Get(k)) {
			return false
		}
	}
	pa, _ := orderedSet(stringsIn(a.Get("reviewed_paths")))
	pb, _ := orderedSet(stringsIn(b.Get("reviewed_paths")))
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
func addCheckToAttempt(f opFlags, unit *core.Object) error {
	attempts, ok := asArray(unit.Get("attempts"))
	if !ok {
		return refuse("unit attempts is not an array")
	}
	var attempt *core.Object
	var others []*core.Object
	for _, a := range attempts {
		o, ok := asObject(a)
		if ok && isInteger(o.Get("wave")) && o.Get("wave").(core.Number).Raw == f.wave {
			attempt = o
		} else if ok {
			others = append(others, o)
		}
	}
	if attempt == nil {
		return refuse("unit %s has no archived attempt with wave %s", q(f.id), f.wave)
	}
	if status, _ := attempt.Get("status").(string); status != "candidate" {
		return refuse("archived attempt of wave %s has status %s; add-check -wave needs candidate", f.wave, q(status))
	}
	check, err := readCheck(f)
	if err != nil {
		return err
	}
	owner, ok := check.Get("agent_id").(string)
	if !ok {
		return refuse("check agent_id is missing or not a string")
	}
	if isStr(attempt.Get("agent_id"), owner) {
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
func participates(o *core.Object, agent string) bool {
	if isStr(o.Get("agent_id"), agent) {
		return true
	}
	checks, _ := asArray(o.Get("local_checks"))
	for _, c := range checks {
		if co, ok := asObject(c); ok && isStr(co.Get("agent_id"), agent) {
			return true
		}
	}
	return false
}

func reopenUnit(f opFlags, unit *core.Object) error {
	attempts, ok := asArray(unit.Get("attempts"))
	if !ok {
		return refuse("unit attempts is not an array")
	}
	wave := unit.Get("wave")
	if !isInteger(wave) || num(wave) < 1 || num(wave) >= core.MaxSafeInteger {
		return refuse("unit wave %s cannot be incremented", q(wave))
	}
	attempt := core.NewObject()
	attempt.Set("wave", wave)
	for _, k := range []string{"status", "agent_id", "reviewed_paths", "local_checks", "result_fingerprints", "unresolved"} {
		attempt.Set(k, unit.Get(k))
	}
	attempt.Set("reassignment_reason", f.reason)

	next := num(wave) + 1
	unit.Set("attempts", append(append([]any{}, attempts...), attempt))
	unit.Set("wave", core.Number{F: next, Raw: strconv.FormatFloat(next, 'f', 0, 64)})
	unit.Set("status", "planned")
	unit.Set("agent_id", nil)
	unit.Set("reviewed_paths", []any{})
	unit.Set("local_checks", []any{})
	unit.Set("result_fingerprints", []any{})
	unit.Set("unresolved", []any{})
	return nil
}

// replaceFile writes data next to path and renames it over path, after
// confirming the file still holds the bytes the transition was computed from.
func replaceFile(path string, before, data []byte) error {
	current, err := core.ReadFile(path, core.MaxInputBytes)
	if err != nil || !bytes.Equal(current, before) {
		return refuse("the ledger changed while the transition was computed")
	}
	info, err := os.Stat(path)
	if err != nil {
		return refuse("the ledger cannot be inspected")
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
