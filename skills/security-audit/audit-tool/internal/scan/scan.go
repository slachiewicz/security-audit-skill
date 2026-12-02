// Package scan implements the scan-formal command: a read-only inventory of
// formal artifacts (Lean, TLA+, TLC configurations) in a target tree, with the
// constructs that widen what a proof or model check trusts, prune what it
// explores, or run code when the artifact is built. It is a port of
// scan-formal-artifacts.cjs and keeps its rule ids, limits and output.
//
// A hit is a lead for FORMAL-MODELS-AND-PROOFS.md, never a finding, and a
// clean scan is not evidence of absence: a text filter is evaded by
// metaprogramming and string construction. Nothing is built, elaborated, or
// model-checked.
package scan

import (
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
)

const (
	limitVisitedEntries = 50000
	limitScannedFiles   = 5000
	limitFileBytes      = 2 * 1024 * 1024
	limitDepth          = 32
	limitHits           = 1000
	limitTextLength     = 160
	limitLineLength     = 4096
)

var skippedDirectories = map[string]bool{".git": true, ".lake": true, "node_modules": true}

var otherFormalExtensions = map[string]bool{".dfy": true, ".fst": true, ".qnt": true, ".thy": true, ".v": true}

type scanError string

func (e scanError) Error() string { return string(e) }

type hit struct {
	path string
	line int
	rule string
	text string
}

type result struct {
	files struct{ lean, lake, tla, tlcCfg, otherFormal int }
	hits  []hit
	// counts holds every hit per rule, including those past the retained cap.
	counts  map[string]int
	skipped struct{ symlinks, directories, unreadable int }
	// truncated is set when a limit stopped the scan or dropped a hit.
	truncated bool
}

func (r *result) sortedRules() []string {
	keys := make([]string, 0, len(r.counts))
	for key := range r.counts {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	return keys
}

// readBounded returns the decoded text of a regular file of at most
// limitFileBytes, or false when it cannot be read that way.
func readBounded(name string) ([]uint16, bool) {
	before, err := os.Lstat(name)
	if err != nil || !before.Mode().IsRegular() {
		return nil, false
	}
	file, err := os.OpenFile(name, os.O_RDONLY|openFlags, 0)
	if err != nil {
		return nil, false
	}
	defer file.Close()
	after, err := file.Stat()
	if err != nil || !os.SameFile(before, after) || !after.Mode().IsRegular() || after.Size() > limitFileBytes {
		return nil, false
	}
	buffer := make([]byte, min(limitFileBytes, after.Size())+1)
	total := 0
	for total < len(buffer) {
		count, err := file.Read(buffer[total:])
		total += count
		if err != nil {
			if errors.Is(err, io.EOF) {
				break
			}
			return nil, false
		}
		if count == 0 {
			break
		}
	}
	if total > limitFileBytes {
		return nil, false
	}
	return decodeLossy(buffer[:total], true), true
}

// clip collapses whitespace runs in a line and cuts it to limitTextLength code
// units, which can leave half of a surrogate pair at the end.
func clip(line []uint16) string {
	start, end := 0, len(line)
	for start < end && isJSSpace(rune(line[start])) {
		start++
	}
	for end > start && isJSSpace(rune(line[end-1])) {
		end--
	}
	collapsed := make([]uint16, 0, limitTextLength+1)
	for i := start; i < end && len(collapsed) <= limitTextLength; i++ {
		if isJSSpace(rune(line[i])) {
			for i+1 < end && isJSSpace(rune(line[i+1])) {
				i++
			}
			collapsed = append(collapsed, ' ')
		} else {
			collapsed = append(collapsed, line[i])
		}
	}
	if len(collapsed) > limitTextLength {
		return wtf8(collapsed[:limitTextLength]) + "..."
	}
	return wtf8(collapsed)
}

// splitLines returns the half-open [start, end) offsets of the lines of text,
// split on "\n" only.
func splitLines(text []uint16) [][2]int {
	var lines [][2]int
	start := 0
	for i, unit := range text {
		if unit == '\n' {
			lines = append(lines, [2]int{start, i})
			start = i + 1
		}
	}
	return append(lines, [2]int{start, len(text)})
}

func hasContent(line []uint16) bool {
	for _, unit := range line {
		if !isJSSpace(rune(unit)) {
			return true
		}
	}
	return false
}

type scanner struct {
	result  result
	visited int
	scanned int
}

func (s *scanner) addHit(relative string, line int, rule string, text []uint16) {
	s.result.counts[rule]++
	if len(s.result.hits) >= limitHits {
		s.result.truncated = true
		return
	}
	s.result.hits = append(s.result.hits, hit{relative, line, rule, clip(text)})
}

func (s *scanner) applyRules(relative string, original, stripped []uint16, rules []rule) {
	for index, span := range splitLines(stripped) {
		line := stripped[span[0]:span[1]]
		if len(line) > limitLineLength {
			line = line[:limitLineLength]
		}
		// Every pattern needs a non-space character to match.
		if !hasContent(line) {
			continue
		}
		clipped := matchable(line)
		for _, r := range rules {
			if r.match(clipped) {
				s.addHit(relative, index+1, r.id, original[span[0]:span[1]])
			}
		}
	}
}

// extension is path.extname for a base name, lower-cased.
func extension(name string) string {
	dot := strings.LastIndex(name, ".")
	if dot <= 0 {
		return ""
	}
	return strings.ToLower(name[dot:])
}

func (s *scanner) scanFile(absolute, relative, name string) {
	ext := extension(name)
	isLean := ext == ".lean"
	isLake := name == "lakefile.lean" || name == "lakefile.toml" || name == "lake-manifest.json" || name == "lean-toolchain"
	isTla := ext == ".tla"
	isCfg := ext == ".cfg"
	if otherFormalExtensions[ext] {
		s.result.files.otherFormal++
	}
	if !isLean && !isLake && !isTla && !isCfg {
		return
	}
	if s.scanned >= limitScannedFiles {
		s.result.truncated = true
		return
	}
	s.scanned++
	text, ok := readBounded(absolute)
	if !ok {
		s.result.skipped.unreadable++
		return
	}
	if isLake {
		s.result.files.lake++
		if name == "lakefile.lean" {
			s.addHit(relative, 1, "lake-config-code", units(name))
		}
		if name != "lean-toolchain" {
			for index, span := range splitLines(text) {
				line := text[span[0]:span[1]]
				if len(line) > limitLineLength {
					line = line[:limitLineLength]
				}
				if lakeDependency.MatchString(matchable(line)) {
					s.addHit(relative, index+1, "lake-network-dependency", text[span[0]:span[1]])
				}
			}
		}
	}
	switch {
	case isLean:
		s.result.files.lean++
		s.applyRules(relative, text, stripCommentsAndStrings(text, "lean"), leanRules)
	case isTla:
		s.result.files.tla++
		s.applyRules(relative, text, stripCommentsAndStrings(text, "tla"), tlaRules)
	case isCfg:
		stripped := stripCommentsAndStrings(text, "tla")
		whole := matchable(stripped)
		if !cfgEntry.MatchString(whole) {
			return
		}
		s.result.files.tlcCfg++
		s.applyRules(relative, text, stripped, cfgRules)
		if !cfgProperty.MatchString(whole) {
			s.addHit(relative, 1, "tlc-no-property", units(name))
		}
	}
}

type entry struct {
	name string // as Node would report it: invalid UTF-8 replaced by U+FFFD
	typ  os.FileMode
}

func (s *scanner) walk(directory, relativeDirectory string, depth int) {
	if depth > limitDepth {
		s.result.truncated = true
		return
	}
	dirEntries, err := os.ReadDir(directory)
	if err != nil {
		s.result.skipped.unreadable++
		return
	}
	entries := make([]entry, len(dirEntries))
	for i, e := range dirEntries {
		entries[i] = entry{wtf8(decodeLossy([]byte(e.Name()), false)), e.Type()}
	}
	sort.SliceStable(entries, func(i, j int) bool { return compareUTF16(entries[i].name, entries[j].name) < 0 })

	hasSpecification := false
	for _, e := range entries {
		if e.typ.IsRegular() && strings.HasSuffix(strings.ToLower(e.name), ".tla") {
			hasSpecification = true
			break
		}
	}
	for _, e := range entries {
		s.visited++
		if s.visited > limitVisitedEntries {
			s.result.truncated = true
			return
		}
		relative := e.name
		if relativeDirectory != "" {
			relative = relativeDirectory + "/" + e.name
		}
		absolute := filepath.Join(directory, e.name)
		switch {
		case e.typ&os.ModeSymlink != 0:
			s.result.skipped.symlinks++
		case e.typ.IsDir():
			if e.name == ".lake" {
				s.addHit(relative, 1, "lake-build-directory", units(e.name))
			}
			if skippedDirectories[e.name] {
				s.result.skipped.directories++
			} else {
				s.walk(absolute, relative, depth+1)
			}
		case e.typ.IsRegular():
			lower := strings.ToLower(e.name)
			if hasSpecification && (strings.HasSuffix(lower, ".class") || strings.HasSuffix(lower, ".jar")) {
				s.addHit(relative, 1, "tlc-java-override", units(e.name))
			}
			s.scanFile(absolute, relative, e.name)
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
	s := &scanner{result: result{counts: map[string]int{}}}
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
	return 0
}
