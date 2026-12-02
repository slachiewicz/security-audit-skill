package core

import (
	"bytes"
	"errors"
	"flag"
	"fmt"
	"io"
	"strings"
)

// ParseFlags parses args into fs and, on failure, reports through stderr
// itself: the parse error and the usage text, every line escaped with
// EscapeDiagnostic, because the flag package would echo an undefined flag
// name or a bad value raw. It returns the error of fs.Parse. usage is printed
// first, then the flag defaults.
func ParseFlags(fs *flag.FlagSet, args []string, stderr io.Writer, usage string) error {
	fs.SetOutput(io.Discard)
	fs.Usage = func() {}
	err := fs.Parse(args)
	if err == nil {
		return nil
	}
	if !errors.Is(err, flag.ErrHelp) {
		fmt.Fprintf(stderr, "%s: %s\n", EscapeDiagnostic(fs.Name()), EscapeDiagnostic(err.Error()))
	}
	PrintUsage(fs, stderr, usage)
	return err
}

// PrintUsage writes usage and the flag defaults of fs to stderr, every line
// escaped with EscapeDiagnostic.
func PrintUsage(fs *flag.FlagSet, stderr io.Writer, usage string) {
	var defaults bytes.Buffer
	fs.SetOutput(&defaults)
	fs.PrintDefaults()
	fs.SetOutput(io.Discard)
	for line := range strings.Lines(usage + defaults.String()) {
		line = strings.ReplaceAll(strings.TrimSuffix(line, "\n"), "\t", "    ")
		fmt.Fprintln(stderr, EscapeDiagnostic(line))
	}
}
