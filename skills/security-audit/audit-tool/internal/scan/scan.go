// Package scan implements the scan-formal command: a read-only inventory of
// formal artifacts (Lean, TLA+, TLC configurations) in a target tree, with the
// constructs that widen what a proof or model check trusts, prune what it
// explores, or run code when the artifact is built. Rule ids, limits, and the
// output layout are stable, so the output can be compared across runs.
//
// A hit is a lead for FORMAL-MODELS-AND-PROOFS.md, never a finding, and a
// clean scan is not evidence of absence: a text filter is evaded by
// metaprogramming and string construction. Nothing is built, elaborated, or
// model-checked.
package scan

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"unicode"

	"audit-tool/internal/core"
)

// The walk itself is unbounded: every directory entry is visited, so a large
// repository is scanned in full. The remaining limits bound memory, matching
// time, and the size of the output, which ends up in a model's context.
const (
	limitFileBytes  = 2 * 1024 * 1024
	limitHits       = 1000
	limitTextLength = 160
	limitPathLength = 512
	limitLineLength = 4096
)

// Variables so that tests can exercise the limits on small trees.
var (
	limitScannedFiles = 100000
	limitDepth        = 256
)

var skippedDirectories = map[string]bool{".git": true, ".lake": true, "node_modules": true}

var otherFormalExtensions = map[string]bool{".dfy": true, ".fst": true, ".qnt": true, ".thy": true, ".v": true}

type scanError string

func (e scanError) Error() string { return string(e) }

type hit struct {
	Path string `json:"path"`
	Line int    `json:"line"`
	Rule string `json:"rule"`
	Text string `json:"text"`
}

// result is the report; its field order is the output order.
type result struct {
	Files struct {
		Lean        int `json:"lean"`
		Lake        int `json:"lake"`
		TLA         int `json:"tla"`
		TLCCfg      int `json:"tlc_cfg"`
		OtherFormal int `json:"other_formal"`
	} `json:"files"`
	Hits []hit `json:"hits"`
	// Counts holds every hit per rule, including those past the retained cap.
	Counts  map[string]int `json:"counts"`
	Skipped struct {
		Symlinks    int `json:"symlinks"`
		Directories int `json:"directories"`
		Unreadable  int `json:"unreadable_or_oversized"`
	} `json:"skipped"`
	// Truncated is set when a limit stopped the scan or dropped a hit.
	Truncated bool `json:"truncated"`
	// reasons says which limits cut the scan short; reported on stderr only.
	reasons []string
}

// readBounded returns the text of a regular file of at most limitFileBytes, or
// false when it cannot be read that way. The text is valid UTF-8: each run of
// invalid bytes becomes one U+FFFD, and a leading byte order mark is dropped.
func readBounded(name string) (string, bool) {
	file, info, err := core.OpenRegular(name)
	if err != nil {
		return "", false
	}
	defer file.Close()
	if info.Size() > limitFileBytes {
		return "", false
	}
	data, err := io.ReadAll(io.LimitReader(file, limitFileBytes+1))
	if err != nil || len(data) > limitFileBytes {
		return "", false
	}
	return strings.TrimPrefix(strings.ToValidUTF8(string(data), "\uFFFD"), "\uFEFF"), true
}

// clipPath cuts a reported path to limitPathLength runes. White space is kept
// as is, so paths that differ within the first limitPathLength runes stay
// distinct; two paths that share that prefix clip to the same reported path.
func clipPath(path string) string {
	clipped, cut := core.ClipRunes(path, limitPathLength)
	if cut {
		return clipped + "..."
	}
	return clipped
}

// clip collapses whitespace runs in a line and cuts it to limitTextLength
// runes.
func clip(line string) string {
	collapsed, cut := core.ClipRunes(strings.Join(strings.FieldsFunc(line, unicode.IsSpace), " "), limitTextLength)
	if cut {
		return collapsed + "..."
	}
	return collapsed
}

type scanner struct {
	result  result
	scanned int
}

// truncate records that a limit cut the scan short, and why.
func (s *scanner) truncate(format string, args ...any) {
	s.result.Truncated = true
	if reason := fmt.Sprintf(format, args...); !slices.Contains(s.result.reasons, reason) {
		s.result.reasons = append(s.result.reasons, reason)
	}
}

// skipUnreadable counts a formal file or directory that could not be read, or
// is over the size cap, and marks the result partial so the truncation warning
// fires: a target must not hide leads behind an unreadable entry.
func (s *scanner) skipUnreadable() {
	s.result.Skipped.Unreadable++
	s.truncate("unreadable or oversized formal files or directories")
}

func (s *scanner) addHit(relative string, line int, rule, text string) {
	s.result.Counts[rule]++
	if len(s.result.Hits) >= limitHits {
		s.truncate("more than %d hits; counts stay exact", limitHits)
		return
	}
	s.result.Hits = append(s.result.Hits, hit{clipPath(relative), line, rule, clip(text)})
}

// ruleLines splits text on "\n" only and cuts each line to limitLineLength runes,
// for the rules to match.
func ruleLines(text string) []string {
	out := strings.Split(text, "\n")
	for i, line := range out {
		out[i], _ = core.ClipRunes(line, limitLineLength)
	}
	return out
}

// hasContent reports whether a line has a character that is not white space;
// every pattern needs one to match.
func hasContent(line string) bool {
	return strings.IndexFunc(line, func(r rune) bool { return !unicode.IsSpace(r) }) >= 0
}

func (s *scanner) applyRules(relative string, original, stripped string, rules []rule) {
	originals := strings.Split(original, "\n")
	for index, line := range ruleLines(stripped) {
		if !hasContent(line) {
			continue
		}
		for _, r := range rules {
			if r.match(line) {
				s.addHit(relative, index+1, r.id, originals[index])
			}
		}
	}
}

// extension is the lower-cased suffix of a base name from its last dot, or ""
// for a name with no dot or only a leading one.
func extension(name string) string {
	dot := strings.LastIndex(name, ".")
	if dot <= 0 {
		return ""
	}
	return strings.ToLower(name[dot:])
}

// isLakeName reports whether name is one of the Lake project files.
func isLakeName(name string) bool {
	return name == "lakefile.lean" || name == "lakefile.toml" || name == "lake-manifest.json" || name == "lean-toolchain"
}

// isFormalName reports whether a base name looks like a formal artifact.
func isFormalName(name string) bool {
	switch extension(name) {
	case ".lean", ".tla", ".cfg":
		return true
	}
	return isLakeName(name) || otherFormalExtensions[extension(name)]
}

func (s *scanner) scanFile(absolute, relative, name string) {
	ext := extension(name)
	isLean := ext == ".lean"
	isLake := isLakeName(name)
	isTla := ext == ".tla"
	isCfg := ext == ".cfg"
	if otherFormalExtensions[ext] {
		s.result.Files.OtherFormal++
	}
	if !isLean && !isLake && !isTla && !isCfg {
		return
	}
	if s.scanned >= limitScannedFiles {
		s.truncate("more than %d formal files", limitScannedFiles)
		return
	}
	s.scanned++
	text, ok := readBounded(absolute)
	if !ok {
		s.skipUnreadable()
		return
	}
	if isLake {
		s.result.Files.Lake++
		if name == "lakefile.lean" {
			s.addHit(relative, 1, "lake-config-code", name)
		}
		if name != "lean-toolchain" {
			originals := strings.Split(text, "\n")
			for index, line := range ruleLines(text) {
				if lakeDependency.MatchString(line) {
					s.addHit(relative, index+1, "lake-network-dependency", originals[index])
				}
			}
		}
	}
	switch {
	case isLean:
		s.result.Files.Lean++
		s.applyRules(relative, text, stripCommentsAndStrings(text, "lean"), leanRules)
	case isTla:
		s.result.Files.TLA++
		s.applyRules(relative, text, stripCommentsAndStrings(text, "tla"), tlaRules)
	case isCfg:
		stripped := stripCommentsAndStrings(text, "tla")
		if !cfgEntry.MatchString(stripped) {
			return
		}
		s.result.Files.TLCCfg++
		s.applyRules(relative, text, stripped, cfgRules)
		if !cfgProperty.MatchString(stripped) {
			s.addHit(relative, 1, "tlc-no-property", name)
		}
	}
}

// walk visits a directory's entries in byte order of their names, which are
// valid UTF-8 as reported: each run of invalid bytes becomes one U+FFFD.
func (s *scanner) walk(directory, relativeDirectory string, depth int) {
	if depth > limitDepth {
		s.truncate("directories nested deeper than %d", limitDepth)
		return
	}
	dirEntries, err := os.ReadDir(directory)
	if err != nil {
		s.skipUnreadable()
		return
	}
	// name is the reported spelling; disk is the original on-disk name, which
	// is the only one that can be opened.
	type entry struct {
		name string
		disk string
		typ  os.FileMode
	}
	entries := make([]entry, len(dirEntries))
	for i, e := range dirEntries {
		entries[i] = entry{strings.ToValidUTF8(e.Name(), "�"), e.Name(), e.Type()}
	}
	slices.SortStableFunc(entries, func(a, b entry) int { return strings.Compare(a.name, b.name) })

	hasSpecification := slices.ContainsFunc(entries, func(e entry) bool {
		return e.typ.IsRegular() && strings.HasSuffix(strings.ToLower(e.name), ".tla")
	})
	for _, e := range entries {
		relative := e.name
		if relativeDirectory != "" {
			relative = relativeDirectory + "/" + e.name
		}
		absolute := filepath.Join(directory, e.disk)
		switch {
		case e.typ&os.ModeSymlink != 0:
			s.result.Skipped.Symlinks++
			if isFormalName(e.name) {
				s.truncate("symlinked formal files, which are not followed")
			}
		case e.typ.IsDir():
			if e.name == ".lake" {
				s.addHit(relative, 1, "lake-build-directory", e.name)
			}
			if skippedDirectories[e.name] {
				s.result.Skipped.Directories++
			} else {
				s.walk(absolute, relative, depth+1)
			}
		case e.typ.IsRegular():
			lower := strings.ToLower(e.name)
			if hasSpecification && (strings.HasSuffix(lower, ".class") || strings.HasSuffix(lower, ".jar")) {
				s.addHit(relative, 1, "tlc-java-override", e.name)
			}
			s.scanFile(absolute, relative, e.name)
		case !e.typ.IsDir() && isFormalName(e.name):
			// A FIFO, device or socket is never opened: opening a FIFO blocks.
			s.result.Skipped.Unreadable++
			s.truncate("special files with a formal name, which are not opened")
		}
	}
}

func scanTarget(root string) (*result, error) {
	root, err := filepath.Abs(root)
	if err != nil {
		return nil, scanError("target directory is not readable")
	}
	info, err := os.Lstat(root)
	if err != nil {
		return nil, scanError("target directory is not readable")
	}
	if !info.IsDir() {
		return nil, scanError("target must be a directory, not a symlink or file")
	}
	s := &scanner{result: result{Hits: []hit{}, Counts: map[string]int{}}}
	s.walk(root, "", 0)
	return &s.result, nil
}

// Run executes the subcommand and returns its exit status.
func Run(name string, args []string, stdin io.Reader, stdout, stderr io.Writer) (status int) {
	if len(args) == 0 || args[0] == "" {
		fmt.Fprintf(stderr, "Usage: audit-tool %s <target-directory>\n", name)
		return 1
	}
	var out *result
	var err error
	func() {
		defer func() {
			if recover() != nil {
				out, err = nil, errors.New("unexpected")
			}
		}()
		out, err = scanTarget(args[0])
	}()
	if err != nil {
		var known scanError
		if errors.As(err, &known) {
			fmt.Fprintf(stderr, "ERROR: %s\n", known)
		} else {
			fmt.Fprintln(stderr, "ERROR: unexpected scan failure")
		}
		return 1
	}
	fmt.Fprintln(stdout, serialize(out))
	for _, reason := range out.reasons {
		fmt.Fprintf(stderr, "WARNING: scan truncated: %s\n", reason)
	}
	return 0
}

// serialize renders the result as one line of ASCII JSON: target-controlled
// names and text cannot reach the terminal or a prompt as raw control or
// bidirectional characters.
func serialize(r *result) string {
	var b bytes.Buffer
	enc := json.NewEncoder(&b)
	enc.SetEscapeHTML(false)
	enc.Encode(r)
	return core.ASCIIOnly(strings.TrimSuffix(b.String(), "\n"))
}
