// Package findings implements the validate-findings command: it checks a
// findings.json file against the embedded report schema and the semantic
// rules that are clearer in code than in the schema. Limits and exit statuses
// are stable: 0 for a valid file, 1 for a rejected or unreadable one.
//
// File paths in a finding are ASCII; a character outside ASCII is written as
// the %XX escapes of its UTF-8 bytes. Prose fields may hold Unicode text
// without control or invisible characters. Fingerprints sort as Go strings,
// byte by byte.
package findings

import (
	_ "embed"
	"errors"
	"flag"
	"fmt"
	"io"

	"audit-tool/internal/core"
	"audit-tool/internal/runmeta"
)

//go:embed report-schema.json
var schemaJSON []byte

func loadSchema() (*core.Object, error) {
	doc, err := core.Parse(schemaJSON, core.Limits{})
	if err != nil {
		return nil, err
	}
	if errs := collectSchemaErrors(doc, "schema"); len(errs) > 0 {
		return nil, fmt.Errorf("unsupported or invalid report schema:\n%s", errs)
	}
	return doc.(*core.Object), nil
}

// Run executes the subcommand and returns its exit status.
func Run(name string, args []string, stdin io.Reader, stdout, stderr io.Writer) (status int) {
	fs := flag.NewFlagSet(name, flag.ContinueOnError)
	metadata := fs.String("run-metadata", "", "run-metadata.json whose execution_policy the findings must respect")
	usage := fmt.Sprintf("Usage: audit-tool %s -run-metadata <run-metadata.json> <path-to-findings.json>\n", name) +
		"Full audits pass -run-metadata; it may be omitted only for a standalone check, and must not be empty.\n"
	if err := core.ParseFlags(fs, args, stderr, usage); err != nil {
		return 1
	}
	if fs.NArg() != 1 || fs.Arg(0) == "" {
		fmt.Fprint(stderr, usage)
		return 1
	}
	sourceOnly := false
	given := false
	fs.Visit(func(f *flag.Flag) { given = given || f.Name == "run-metadata" })
	if given && *metadata == "" {
		fmt.Fprint(stderr, usage)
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

	schema, err := loadSchema()
	if err != nil {
		fmt.Fprintln(stderr, "Failed to load report-schema.json:", err.Error())
		return 1
	}

	contents, err := core.ReadFile(fs.Arg(0), core.MaxInputBytes)
	if err != nil {
		fmt.Fprintf(stderr, "Failed to read findings JSON: %s\n", core.ReadReason(err))
		return 1
	}
	findings, err := core.Parse(contents, parseLimits)
	if err != nil {
		reason := "invalid JSON syntax"
		var limit core.LimitError
		if errors.As(err, &limit) {
			reason = limit.Error()
		}
		fmt.Fprintf(stderr, "Failed to parse findings JSON: %s\n", reason)
		return 1
	}

	if loc, key, dup := core.FirstDuplicate(findings); dup {
		core.PrintErrors(stderr, []string{core.DuplicateMessage(loc, key)})
		return 1
	}

	var errs []string
	func() {
		defer func() {
			if recover() != nil {
				errs, status = nil, -1
			}
		}()
		errs = validateDocument(findings, schema)
		if room := core.MaxErrors - len(errs); sourceOnly && room > 0 {
			errs = append(errs, collectSourceOnlyErrors(findings, room)...)
		}
	}()
	if status == -1 {
		fmt.Fprintln(stderr, "Failed to validate findings JSON: unexpected validation error")
		return 1
	}
	if len(errs) > 0 {
		core.PrintErrors(stderr, errs)
		return 1
	}
	list, _ := findings.([]any)
	fmt.Fprintf(stdout, "PASS: %d findings valid\n", len(list))
	return 0
}
