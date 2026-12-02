package findings

import (
	"encoding/json"
	"flag"
	"os"
	"testing"
)

// testdata/fixtures.golden.json pins the observable output of every fixture.
// go test -update rewrites it from the current output; review the diff.
var update = flag.Bool("update", false, "rewrite testdata/fixtures.golden.json")

type goldenRecord struct {
	Name   string `json:"name"`
	Exit   int    `json:"exit"`
	Stdout string `json:"stdout"`
	Stderr string `json:"stderr"`
}

// TestFixturesGolden requires the exact exit status and output for every
// fixture. The records equal the reference validator's output, except for the
// fixtures about evidence_basis and source_proof, which postdate it, three
// fixtures without evidence_basis, which no longer also report a missing
// execution result, and the fixtures whose confirmed records pair a basis with
// the wrong proof field, which the schema's two confirmed branches now also
// reject.
func TestFixturesGolden(t *testing.T) {
	if *update {
		var records []goldenRecord
		for _, f := range fixtureList {
			status, stdout, stderr := runFile(materialize(t, f))
			records = append(records, goldenRecord{f.name, status, stdout, stderr})
		}
		out, err := json.MarshalIndent(records, "", " ")
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile("testdata/fixtures.golden.json", append(out, '\n'), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	data, err := os.ReadFile("testdata/fixtures.golden.json")
	if err != nil {
		t.Fatal(err)
	}
	var records []goldenRecord
	if err := json.Unmarshal(data, &records); err != nil {
		t.Fatal(err)
	}
	// Some fixtures are built from map iteration, so look records up by name.
	byName := map[string]goldenRecord{}
	for _, r := range records {
		if _, dup := byName[r.Name]; dup {
			t.Fatalf("duplicate golden record %q", r.Name)
		}
		byName[r.Name] = r
	}
	if len(byName) != len(fixtureList) {
		t.Fatalf("%d golden records for %d fixtures", len(byName), len(fixtureList))
	}
	for _, f := range fixtureList {
		want, ok := byName[f.name]
		if !ok {
			t.Fatalf("no golden record for fixture %q", f.name)
		}
		t.Run(f.name, func(t *testing.T) {
			status, stdout, stderr := runFile(materialize(t, f))
			if status != want.Exit || stdout != want.Stdout || stderr != want.Stderr {
				t.Fatalf("output differs from the golden record\nwant exit %d stdout %q stderr %q\n got exit %d stdout %q stderr %q",
					want.Exit, truncate(want.Stdout), truncate(want.Stderr), status, truncate(stdout), truncate(stderr))
			}
		})
	}
}
