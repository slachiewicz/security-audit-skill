package main

import (
	"bytes"
	"strings"
	"testing"
)

// hostileFlag is an undefined flag whose name carries an escape, a bell, a
// right-to-left override, and a next-line control.
const hostileFlag = "-bad\x1b[2J\x07\u202e\u0085name"

// Every command that parses flags reports a bad one without echoing its name
// raw: the output holds only printable ASCII and newlines.
func TestUndefinedFlagIsEchoedEscaped(t *testing.T) {
	for _, args := range [][]string{
		{"validate-findings", hostileFlag},
		{"validate-findings", "-run-metadata", "x", hostileFlag},
		{"validate-ledger", hostileFlag},
		{"promote", hostileFlag},
		{"ledger", "assign", hostileFlag},
		{"ledger", "close", hostileFlag},
		{"ledger", "add-check", hostileFlag},
		{"ledger", "reopen", hostileFlag},
		{"ledger", "defer", hostileFlag},
		{"ledger", "unassign", hostileFlag},
		{"ledger", "annotate", hostileFlag},
		{"ledger", "assign", "-id", hostileFlag},
		{"ledger", "assign", "-ledger", "x", "-id", "x", "-agent", "x", hostileFlag + "=v"},
		{"ledger", hostileFlag},
		{hostileFlag},
		{"scan-formal", hostileFlag},
	} {
		var stdout, stderr bytes.Buffer
		status := dispatch(args, strings.NewReader(""), &stdout, &stderr)
		if status == 0 {
			t.Errorf("%q: exit 0", args)
		}
		for _, out := range []string{stdout.String(), stderr.String()} {
			for i := 0; i < len(out); i++ {
				if c := out[i]; c != '\n' && (c < 0x20 || c > 0x7e) {
					t.Errorf("%q: byte %#x in %q", args, c, out)
					break
				}
			}
		}
	}
	var stderr bytes.Buffer
	dispatch([]string{"validate-findings", hostileFlag}, strings.NewReader(""), &bytes.Buffer{}, &stderr)
	if !strings.Contains(stderr.String(), `flag provided but not defined: -bad\u001b[2J\u0007\u202e\u0085name`) || !strings.Contains(stderr.String(), "Usage: audit-tool validate-findings") {
		t.Errorf("the escaped error and the usage must be printed: %q", stderr.String())
	}
}
