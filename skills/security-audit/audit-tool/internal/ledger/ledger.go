// Package ledger validates coverage-ledger.json and applies single legal
// transitions to it. The validator checks the structure, state table, and
// agent independence of the ledger; its rules, limits, and exit codes are
// stable.
//
// Identifiers and paths (canonical references, coverage IDs, agent IDs,
// fingerprints, block references, repository- and output-relative paths) are
// ASCII; a character outside ASCII is written as the %XX escapes of its UTF-8
// bytes. Prose fields may hold Unicode text without control or invisible
// characters. Coverage IDs sort as Go strings, byte by byte.
package ledger

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"strconv"

	"audit-tool/internal/core"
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

// checkText parses and validates the ledger text. fail is a complete "Failed
// to ..." line when the text cannot be validated at all; otherwise ledger is
// the parsed tree and errs the validation errors.
func checkText(contents []byte) (ledger any, errs []string, fail string) {
	ledger, err := core.Parse(contents, parseLimits)
	if err != nil {
		reason := "invalid JSON syntax"
		var limit core.LimitError
		if errors.As(err, &limit) {
			reason = limit.Error()
		}
		return nil, nil, "Failed to parse coverage ledger: " + reason
	}
	return ledger, validateDocument(ledger), ""
}

const validateUsage = "Usage: audit-tool validate-ledger -run-metadata <run-metadata.json> <path-to-coverage-ledger.json>\n" +
	"Full audits pass -run-metadata; it may be omitted only for a standalone check, and must not be empty.\n"

func runValidate(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("validate-ledger", flag.ContinueOnError)
	metadata := fs.String("run-metadata", "", "run-metadata.json whose execution_policy the ledger must respect")
	if err := core.ParseFlags(fs, args, stderr, validateUsage); err != nil {
		return 1
	}
	if fs.NArg() != 1 || fs.Arg(0) == "" {
		fmt.Fprint(stderr, validateUsage)
		return 1
	}
	sourceOnly := false
	given := false
	fs.Visit(func(f *flag.Flag) { given = given || f.Name == "run-metadata" })
	if given && *metadata == "" {
		fmt.Fprint(stderr, validateUsage)
		return 1
	}
	if given {
		var err error
		sourceOnly, err = runmeta.SourceOnly(*metadata)
		if err != nil {
			fmt.Fprintln(stderr, runmeta.Describe(err))
			return 1
		}
	}
	contents, err := core.ReadFile(fs.Arg(0), core.MaxInputBytes)
	if err != nil {
		fmt.Fprintf(stderr, "Failed to read coverage ledger: %s\n", core.ReadReason(err))
		return 1
	}
	ledger, errs, fail := checkText(contents)
	if fail != "" {
		fmt.Fprintln(stderr, fail)
		return 1
	}
	if loc, key, dup := core.FirstDuplicate(ledger); dup {
		core.PrintErrors(stderr, []string{core.DuplicateMessage(loc, key)})
		return 1
	}
	if sourceOnly && len(errs) < core.MaxErrors {
		errs = append(errs, sourceOnlyErrors(ledger, core.MaxErrors-len(errs))...)
	}
	if len(errs) > 0 {
		core.PrintErrors(stderr, errs)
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
			if check, ok := asObject(c); ok && isStr(check.Get("method"), "local") {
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
		attempts, _ := asArray(unit.Get("attempts"))
		for j, a := range attempts {
			if attempt, ok := asObject(a); ok {
				report(attempt.Get("local_checks"), base+".attempts["+strconv.Itoa(j)+"]")
			}
		}
		report(unit.Get("local_checks"), base)
	}
	return errs
}
