// Package ledger validates coverage-ledger.json and applies single legal
// transitions to it. The validator is a port of validate-coverage-ledger.cjs
// and keeps its rules, limits, messages, and exit codes.
package ledger

import (
	"fmt"
	"io"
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
	if len(args) == 0 || args[0] == "" {
		fmt.Fprintln(stderr, "Usage: audit-tool validate-ledger <path-to-coverage-ledger.json>")
		return 1
	}
	contents, err := readFileWithinLimit(args[0])
	if err != nil {
		fmt.Fprintf(stderr, "Failed to read coverage ledger: %s\n", readFailureReason(err))
		return 1
	}
	ledger, errs, fail := checkText(contents)
	if fail != "" {
		fmt.Fprintln(stderr, fail)
		return 1
	}
	if len(errs) > 0 {
		printErrors(stderr, errs)
		return 1
	}
	arr, _ := asArray(ledger)
	fmt.Fprintf(stdout, "PASS: %d coverage units valid\n", len(arr))
	return 0
}
