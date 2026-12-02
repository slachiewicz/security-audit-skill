// Package findings is not implemented yet.
package findings

import (
	"fmt"
	"io"
)

// Run executes the subcommand and returns its exit status.
func Run(name string, args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	fmt.Fprintf(stderr, "audit-tool %s: not implemented\n", name)
	return 2
}
