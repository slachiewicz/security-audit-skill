package main

import (
	_ "embed"
	"fmt"
	"io"
	"strings"
)

// sourceHash is the content of SOURCE-HASH at build time: a digest of the
// sources this binary was built from. The skill compares it with the
// SOURCE-HASH file it ships, so a stale or foreign binary is not used.
//
//go:embed SOURCE-HASH
var sourceHash string

func runVersion(_ string, args []string, _ io.Reader, stdout, stderr io.Writer) int {
	if len(args) != 0 {
		fmt.Fprintln(stderr, "Usage: audit-tool version")
		return 2
	}
	fmt.Fprintln(stdout, strings.TrimSpace(sourceHash))
	return 0
}
