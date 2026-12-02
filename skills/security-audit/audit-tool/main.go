// Command audit-tool is the security-audit skill's trusted parent-side tool:
// it validates run files, mutates the coverage ledger by legal transitions
// only, inventories formal artifacts, and promotes evidence out of scratch.
package main

import (
	"fmt"
	"io"
	"os"

	"audit-tool/internal/findings"
	"audit-tool/internal/ledger"
	"audit-tool/internal/promote"
	"audit-tool/internal/scan"
)

type command struct {
	summary string
	run     func(name string, args []string, stdin io.Reader, stdout, stderr io.Writer) int
}

var commands = map[string]command{
	"version":           {"print the digest of the sources this binary was built from", runVersion},
	"validate-findings": {"validate findings.json against the report schema", findings.Run},
	"validate-ledger":   {"validate coverage-ledger.json", ledger.Run},
	"ledger":            {"apply one legal transition to coverage-ledger.json", ledger.Run},
	"scan-formal":       {"inventory Lean, TLA+, and TLC files in a target, read-only", scan.Run},
	"promote": {"promote allowlisted scratch files into retained artifacts", func(_ string, args []string, stdin io.Reader, stdout, stderr io.Writer) int {
		return promote.Run(args, stdin, stdout, stderr)
	}},
}

var order = []string{"validate-findings", "validate-ledger", "ledger", "scan-formal", "promote", "version"}

func main() {
	os.Exit(dispatch(os.Args[1:], os.Stdin, os.Stdout, os.Stderr))
}

func dispatch(args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		usage(stderr)
		return 2
	}
	selected, ok := commands[args[0]]
	if !ok {
		usage(stderr)
		return 2
	}
	return selected.run(args[0], args[1:], stdin, stdout, stderr)
}

func usage(w io.Writer) {
	fmt.Fprintln(w, "Usage: audit-tool COMMAND [ARGUMENTS]")
	for _, name := range order {
		fmt.Fprintf(w, "  %-18s %s\n", name, commands[name].summary)
	}
}
