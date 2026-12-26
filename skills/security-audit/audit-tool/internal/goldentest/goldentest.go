// Package goldentest compares command output with the records of a golden file. Only tests
// import it, so SOURCE-HASH leaves it out.
package goldentest

import (
	"encoding/json"
	"flag"
	"os"
	"testing"
)

// update rewrites the golden files from the current output; review the diff.
var update = flag.Bool("update", false, "rewrite the golden files in testdata")

// Record is the observable output of one named case.
type Record struct {
	Name   string `json:"name"`
	Exit   int    `json:"exit"`
	Stdout string `json:"stdout"`
	Stderr string `json:"stderr"`
}

// Case is a named input and the command run on it.
type Case struct {
	Name string
	Run  func(t *testing.T) (exit int, stdout, stderr string)
}

// Compare requires the exact exit status and output recorded in the golden file at path for
// every case, and no record without a case.
func Compare(t *testing.T, path string, cases []Case) {
	t.Helper()
	if *update {
		var records []Record
		for _, c := range cases {
			exit, stdout, stderr := c.Run(t)
			records = append(records, Record{c.Name, exit, stdout, stderr})
		}
		out, err := json.MarshalIndent(records, "", " ")
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, append(out, '\n'), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var records []Record
	if err := json.Unmarshal(data, &records); err != nil {
		t.Fatal(err)
	}
	// Some cases are built from map iteration, so look records up by name.
	byName := map[string]Record{}
	for _, r := range records {
		if _, dup := byName[r.Name]; dup {
			t.Fatalf("duplicate golden record %q", r.Name)
		}
		byName[r.Name] = r
	}
	if len(records) != len(cases) {
		t.Fatalf("%d golden records for %d cases", len(records), len(cases))
	}
	for _, c := range cases {
		want, ok := byName[c.Name]
		if !ok {
			t.Fatalf("no golden record for %q", c.Name)
		}
		t.Run(c.Name, func(t *testing.T) {
			exit, stdout, stderr := c.Run(t)
			if exit != want.Exit {
				t.Errorf("exit %d, want %d", exit, want.Exit)
			}
			compareText(t, "stdout", want.Stdout, stdout)
			compareText(t, "stderr", want.Stderr, stderr)
		})
	}
}

// compareText reports the first difference; the outputs run to many kilobytes.
func compareText(t *testing.T, name, want, got string) {
	t.Helper()
	if got == want {
		return
	}
	i := 0
	for i < len(want) && i < len(got) && want[i] == got[i] {
		i++
	}
	from := max(0, i-60)
	t.Errorf("%s differs at byte %d (want %d bytes, got %d)\nwant ...%.600q\n got ...%.600q",
		name, i, len(want), len(got), want[from:], got[from:])
}
