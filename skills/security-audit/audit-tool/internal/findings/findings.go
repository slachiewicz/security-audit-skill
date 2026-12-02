// Package findings implements the validate-findings command: it checks a
// findings.json file against the embedded report schema and the semantic
// rules that are clearer in code than in the schema. It is a port of the
// original Node validator and keeps its messages, limits and exit statuses.
package findings

import (
	_ "embed"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"
	"unicode/utf8"
)

//go:embed report-schema.json
var schemaJSON []byte

type safeInputError string

func (e safeInputError) Error() string { return string(e) }

func loadSchema() (*value, error) {
	schema, err := parseJSON(string(schemaJSON))
	if err != nil {
		return nil, err
	}
	if errs := collectSchemaErrors(schema, "schema"); len(errs) > 0 {
		return nil, errors.New("unsupported or invalid report schema:\n" + strings.Join(errs, "\n"))
	}
	return schema, nil
}

// readInput opens name as a regular file that is not a symlink, bounded in
// size, and returns its contents as strict UTF-8 text.
func readInput(name string) (string, error) {
	before, err := os.Lstat(name)
	if err != nil {
		return "", err
	}
	if before.Mode()&os.ModeSymlink != 0 {
		return "", safeInputError("input must not be a symlink")
	}
	if !before.Mode().IsRegular() {
		return "", safeInputError("input must be a regular file")
	}
	file, err := os.OpenFile(name, os.O_RDONLY|openFlags, 0)
	if err != nil {
		return "", err
	}
	defer file.Close()
	after, err := file.Stat()
	if err != nil {
		return "", err
	}
	if !os.SameFile(before, after) {
		return "", safeInputError("input must not be a symlink")
	}
	if !after.Mode().IsRegular() {
		return "", safeInputError("input must be a regular file")
	}
	if after.Size() > limitInputBytes {
		return "", safeInputError(fmt.Sprintf("input exceeds %d byte limit", limitInputBytes))
	}
	data, err := io.ReadAll(io.LimitReader(file, limitInputBytes+1))
	if err != nil {
		return "", err
	}
	if len(data) > limitInputBytes {
		return "", safeInputError(fmt.Sprintf("input exceeds %d byte limit", limitInputBytes))
	}
	if !utf8.Valid(data) {
		return "", safeInputError("input is not valid UTF-8")
	}
	return string(data), nil
}

// Run executes the subcommand and returns its exit status.
func Run(name string, args []string, stdin io.Reader, stdout, stderr io.Writer) (status int) {
	if len(args) == 0 || args[0] == "" {
		fmt.Fprintf(stderr, "Usage: audit-tool %s <path-to-findings.json>\n", name)
		return 1
	}

	schema, err := loadSchema()
	if err != nil {
		fmt.Fprintln(stderr, "Failed to load report-schema.json:", err.Error())
		return 1
	}

	contents, err := readInput(args[0])
	if err != nil {
		reason := "input could not be opened or read safely"
		var safe safeInputError
		if errors.As(err, &safe) {
			reason = safe.Error()
		}
		fmt.Fprintf(stderr, "Failed to read findings JSON: %s\n", reason)
		return 1
	}

	if err := enforceJSONTextLimits(contents); err != nil {
		reason := "invalid JSON structure"
		var structure jsonStructureError
		if errors.As(err, &structure) {
			reason = structure.Error()
		}
		fmt.Fprintf(stderr, "Failed to parse findings JSON: %s\n", reason)
		return 1
	}

	findings, err := parseJSON(contents)
	if err != nil {
		fmt.Fprintln(stderr, "Failed to parse findings JSON: invalid JSON syntax")
		return 1
	}

	var errs []string
	func() {
		defer func() {
			if recover() != nil {
				errs = nil
				status = -1
			}
		}()
		errs = validateDocument(findings, schema)
	}()
	if status == -1 {
		fmt.Fprintln(stderr, "Failed to validate findings JSON: unexpected validation error")
		return 1
	}
	for _, message := range errs {
		fmt.Fprintln(stderr, "ERROR:", escapeUnsafeDiagnosticCharacters(message))
	}
	if len(errs) > 0 {
		capped := ""
		if len(errs) == limitValidationErrors {
			capped = fmt.Sprintf("; output capped at %d", limitValidationErrors)
		}
		fmt.Fprintf(stderr, "FAIL: %d validation error(s)%s\n", len(errs), capped)
		return 1
	}
	fmt.Fprintf(stdout, "PASS: %d findings valid\n", len(findings.arr))
	return 0
}
