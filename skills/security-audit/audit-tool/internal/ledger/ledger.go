// Package ledger validates coverage-ledger.json and applies single legal
// transitions to it. The validator checks the structure, state table, and
// agent independence of the ledger; its rules, limits, messages, and exit
// codes are stable.
package ledger

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"strconv"

	"audit-tool/internal/runmeta"
)

// Run executes the subcommand and returns its exit status. name is
// "validate-ledger" or "ledger".
func Run(name string, args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	switch name {
	case "validate-ledger":
		return runValidate(args, stdout, stderr)
	case "ledger":
		return runOperation(args, stdout, stderr)
	}
	fmt.Fprintf(stderr, "audit-tool %s: unknown command\n", name)
	return 2
}

// checkText runs the text preflight, the parse, and the validation. fail is a
// complete "Failed to ..." line when the text cannot be validated at all;
// otherwise ledger is the parsed tree and errs the validation errors.
func checkText(contents string) (ledger any, errs []string, fail string) {
	if err := preflightJSONText(contents); err != nil {
		return nil, nil, "Failed to parse coverage ledger: " + err.Error()
	}
	ledger, err := parseJSON(contents)
	if err != nil {
		return nil, nil, "Failed to parse coverage ledger: invalid JSON syntax"
	}
	return ledger, validateDocument(ledger), ""
}

func printErrors(stderr io.Writer, errs []string) {
	for _, m := range errs {
		fmt.Fprintln(stderr, "ERROR:", m)
	}
	if len(errs) > 0 {
		capNote := ""
		if len(errs) == maxValidationErr {
			capNote = fmt.Sprintf("; output capped at %d", maxValidationErr)
		}
		fmt.Fprintf(stderr, "FAIL: %d validation error(s)%s\n", len(errs), capNote)
	}
}

func runValidate(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("validate-ledger", flag.ContinueOnError)
	fs.SetOutput(stderr)
	metadata := fs.String("run-metadata", "", "run-metadata.json whose execution_policy the ledger must respect")
	if err := fs.Parse(args); err != nil {
		return 1
	}
	if fs.NArg() == 0 || fs.Arg(0) == "" {
		fmt.Fprintln(stderr, "Usage: audit-tool validate-ledger [-run-metadata <run-metadata.json>] <path-to-coverage-ledger.json>")
		return 1
	}
	sourceOnly := false
	if *metadata != "" {
		var err error
		sourceOnly, err = runmeta.SourceOnly(*metadata, readFileWithinLimit)
		if err != nil {
			if errors.Is(err, runmeta.ErrMalformed) {
				fmt.Fprintln(stderr, "Failed to parse run metadata: expected a JSON object")
			} else {
				fmt.Fprintf(stderr, "Failed to read run metadata: %s\n", readFailureReason(err))
			}
			return 1
		}
	}
	contents, err := readFileWithinLimit(fs.Arg(0))
	if err != nil {
		fmt.Fprintf(stderr, "Failed to read coverage ledger: %s\n", readFailureReason(err))
		return 1
	}
	ledger, errs, fail := checkText(contents)
	if fail != "" {
		fmt.Fprintln(stderr, fail)
		return 1
	}
	if loc, key, dup := firstDuplicateKey(ledger); dup {
		printErrors(stderr, []string{loc + ": repeats object key " + q(key)})
		return 1
	}
	if sourceOnly && len(errs) < maxValidationErr {
		errs = append(errs, sourceOnlyErrors(ledger, maxValidationErr-len(errs))...)
	}
	if len(errs) > 0 {
		printErrors(stderr, errs)
		return 1
	}
	arr, _ := asArray(ledger)
	fmt.Fprintf(stdout, "PASS: %d coverage units valid\n", len(arr))
	return 0
}

// sourceOnlyErrors reports every local check, live or archived, in a ledger
// of a run that executed nothing.
func sourceOnlyErrors(ledger any, limit int) []string {
	var errs []string
	report := func(checks any, loc string) {
		list, _ := asArray(checks)
		for i, c := range list {
			if len(errs) >= limit {
				return
			}
			if check, ok := asObject(c); ok && isStr(check.get("method"), "local") {
				errs = append(errs, loc+".local_checks["+strconv.Itoa(i)+"].method: a source-only run cannot hold a local check")
			}
		}
	}
	units, _ := asArray(ledger)
	for i, u := range units {
		unit, ok := asObject(u)
		if !ok {
			continue
		}
		base := "$[" + strconv.Itoa(i) + "]"
		attempts, _ := asArray(unit.get("attempts"))
		for j, a := range attempts {
			if attempt, ok := asObject(a); ok {
				report(attempt.get("local_checks"), base+".attempts["+strconv.Itoa(j)+"]")
			}
		}
		report(unit.get("local_checks"), base)
	}
	return errs
}
