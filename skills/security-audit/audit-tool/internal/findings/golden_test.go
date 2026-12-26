package findings

import (
	"testing"

	"audit-tool/internal/goldentest"
)

// TestFixturesGolden requires the exact exit status and output for every
// fixture.
func TestFixturesGolden(t *testing.T) {
	var cases []goldentest.Case
	for _, f := range fixtureList {
		cases = append(cases, goldentest.Case{Name: f.name, Run: func(t *testing.T) (int, string, string) {
			return runFile(materialize(t, f))
		}})
	}
	goldentest.Compare(t, "testdata/fixtures.golden.json", cases)
}
