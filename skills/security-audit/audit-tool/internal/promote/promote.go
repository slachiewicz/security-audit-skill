// Package promote copies allowlisted files from an agent's scratch
// directory into its retained artifacts directory.
//
// Scratch is target-controlled after a sandboxed check, so nothing in it is
// trusted. Every path component is opened relative to a held directory handle
// (os.Root), which cannot leave that directory. os.Root resolves a symlink that
// stays inside the root, so each open is bracketed by Lstat and an identity
// comparison: an entry is used only if it is the same real directory or regular
// file that Lstat saw. A file is promoted only if it is regular, singly linked,
// unchanged, and within the declared byte limits. It implements the promotion
// procedure in SKILL.md, "Write isolation".
//
// The guarantees assume that no process can still write to scratch. A process
// that keeps swapping entries can defeat the link-count check.
package promote

import (
	"bufio"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"unicode/utf8"
)

const (
	exitPromoted = 0
	exitRejected = 1
	exitUsage    = 2

	maxPathBytes  = 4096
	maxComponents = 32
)

type promoted struct {
	Path   string `json:"path"`
	Bytes  int64  `json:"bytes"`
	SHA256 string `json:"sha256"`
}

type rejected struct {
	Path   string `json:"path"`
	Reason string `json:"reason"`
}

type report struct {
	Promoted []promoted `json:"promoted"`
	Rejected []rejected `json:"rejected"`
}

type limits struct {
	perFile int64
	total   int64
}

// Run executes the promote subcommand and returns its exit status.
func Run(args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	return run(args, stdin, stdout, stderr)
}

func run(args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	flags := flag.NewFlagSet("audit-tool promote", flag.ContinueOnError)
	flags.SetOutput(stderr)
	scratch := flags.String("scratch", "", "agent scratch directory (source)")
	artifacts := flags.String("artifacts", "", "agent artifacts directory (destination)")
	perFile := flags.Int64("max-file-bytes", 0, "largest file that may be promoted")
	total := flags.Int64("max-total-bytes", 0, "largest cumulative size of this promotion")
	hold := flags.Bool("hold", false, "open both directories now, then wait for a line on stdin before promoting")
	flags.Usage = func() {
		fmt.Fprintln(stderr, "Usage: audit-tool promote -scratch DIR -artifacts DIR -max-file-bytes N -max-total-bytes N [-hold] RELATIVE-PATH...")
		flags.PrintDefaults()
	}
	if err := flags.Parse(args); err != nil {
		return exitUsage
	}
	if *scratch == "" || *artifacts == "" || *perFile <= 0 || *total <= 0 || *total < *perFile || flags.NArg() == 0 {
		flags.Usage()
		return exitUsage
	}

	source, err := openRealDirectory(*scratch)
	if err != nil {
		fmt.Fprintf(stderr, "ERROR: scratch directory: %s\n", err)
		return exitUsage
	}
	defer source.Close()
	destination, err := openRealDirectory(*artifacts)
	if err != nil {
		fmt.Fprintf(stderr, "ERROR: artifacts directory: %s\n", err)
		return exitUsage
	}
	defer destination.Close()
	if err := distinct(*scratch, *artifacts); err != nil {
		fmt.Fprintf(stderr, "ERROR: %s\n", err)
		return exitUsage
	}

	if *hold {
		// Both directory handles are now retained. The parent runs the
		// sandboxed check and writes one line once every process has exited.
		fmt.Fprintln(stdout, `{"ready":true}`)
		if _, err := bufio.NewReader(stdin).ReadString('\n'); err != nil {
			fmt.Fprintln(stderr, "ERROR: stdin closed before the promote line; nothing promoted")
			return exitUsage
		}
	}

	result := promoteAll(source, destination, flags.Args(), limits{perFile: *perFile, total: *total})
	fmt.Fprintln(stdout, asciiJSON(result))
	if len(result.Rejected) > 0 {
		return exitRejected
	}
	return exitPromoted
}

func promoteAll(source, destination *os.Root, paths []string, lim limits) report {
	result := report{Promoted: []promoted{}, Rejected: []rejected{}}
	seen := map[string]bool{}
	remaining := lim.total
	for _, declared := range paths {
		if seen[declared] {
			result.Rejected = append(result.Rejected, rejected{Path: declared, Reason: "path is declared more than once"})
			continue
		}
		seen[declared] = true
		budget := min(lim.perFile, remaining)
		size, digest, err := promoteOne(source, destination, declared, budget)
		if err != nil {
			result.Rejected = append(result.Rejected, rejected{Path: declared, Reason: err.Error()})
			continue
		}
		remaining -= size
		result.Promoted = append(result.Promoted, promoted{Path: declared, Bytes: size, SHA256: digest})
	}
	return result
}

// splitDeclaredPath validates a scratch-relative path and returns its components.
func splitDeclaredPath(declared string) ([]string, error) {
	if declared == "" {
		return nil, errors.New("path is empty")
	}
	if len(declared) > maxPathBytes || !utf8.ValidString(declared) {
		return nil, errors.New("path is too long or not valid UTF-8")
	}
	for _, r := range declared {
		if r < 0x20 || r == 0x7f || r == '\\' || r == ':' {
			return nil, errors.New("path contains a control character, backslash, or colon")
		}
	}
	if strings.HasPrefix(declared, "/") {
		return nil, errors.New("path is absolute")
	}
	components := strings.Split(declared, "/")
	if len(components) > maxComponents {
		return nil, errors.New("path has too many components")
	}
	for _, component := range components {
		if component == "" || component == "." || component == ".." {
			return nil, errors.New("path has an empty, '.', or '..' component")
		}
		if strings.HasSuffix(component, ".") || strings.HasSuffix(component, " ") || windowsReserved(component) {
			return nil, errors.New("path has a component that is reserved or ends in a dot or space")
		}
	}
	return components, nil
}

// windowsReserved reports whether a component is a Windows device name, with
// or without an extension. Rejected everywhere so a run is portable.
func windowsReserved(component string) bool {
	base, _, _ := strings.Cut(strings.ToUpper(component), ".")
	switch base {
	case "CON", "PRN", "AUX", "NUL":
		return true
	}
	if len(base) == 4 && (strings.HasPrefix(base, "COM") || strings.HasPrefix(base, "LPT")) {
		return base[3] >= '1' && base[3] <= '9'
	}
	return false
}

// distinct rejects scratch and artifacts directories that are the same or nested.
func distinct(scratch, artifacts string) error {
	resolve := func(name string) (string, error) {
		absolute, err := filepath.Abs(name)
		if err != nil {
			return "", err
		}
		return filepath.EvalSymlinks(absolute)
	}
	a, errA := resolve(scratch)
	b, errB := resolve(artifacts)
	if errA != nil || errB != nil {
		return errors.New("scratch and artifacts directories cannot be resolved")
	}
	inside := func(parent, child string) bool {
		relative, err := filepath.Rel(parent, child)
		return err == nil && relative != ".." && !strings.HasPrefix(relative, ".."+string(filepath.Separator))
	}
	if inside(a, b) || inside(b, a) {
		return errors.New("scratch and artifacts directories must not be the same or nested")
	}
	return nil
}

// openRealDirectory opens a directory handle for a path whose last component
// must be a real directory, not a symlink to one. Its ancestors are trusted.
func openRealDirectory(name string) (*os.Root, error) {
	name = filepath.Clean(name)
	before, err := os.Lstat(name)
	if err != nil {
		return nil, errors.New("not accessible")
	}
	if !before.IsDir() {
		return nil, errors.New("not a real directory")
	}
	root, err := os.OpenRoot(name)
	if err != nil {
		return nil, errors.New("cannot be opened")
	}
	after, err := root.Stat(".")
	if err != nil || !os.SameFile(before, after) {
		root.Close()
		return nil, errors.New("changed while it was opened")
	}
	return root, nil
}

// descend opens one child directory of parent without following a symlink:
// the entry seen by Lstat must be a directory and must be the one opened.
func descend(parent *os.Root, component string) (*os.Root, error) {
	before, err := parent.Lstat(component)
	if errors.Is(err, os.ErrNotExist) {
		return nil, os.ErrNotExist
	}
	if err != nil {
		return nil, errors.New("parent component cannot be inspected")
	}
	if !before.IsDir() {
		return nil, errors.New("parent component is not a real directory")
	}
	child, err := parent.OpenRoot(component)
	if err != nil {
		return nil, errors.New("parent component cannot be opened")
	}
	after, err := child.Stat(".")
	if err != nil || !os.SameFile(before, after) {
		child.Close()
		return nil, errors.New("parent component changed while it was opened")
	}
	return child, nil
}

// walk returns the directory that holds the leaf. With create set it creates
// each missing directory exclusively and then verifies it like an existing one.
//
// The returned undo function removes the directories this call created, deepest
// first; Remove leaves a directory that is no longer empty.
func walk(root *os.Root, parents []string, create bool) (dir *os.Root, closeAll, undo func(), err error) {
	opened := []*os.Root{}
	type made struct {
		parent *os.Root
		name   string
	}
	created := []made{}
	closeAll = func() {
		for _, r := range opened {
			r.Close()
		}
	}
	undo = func() {
		for i := len(created) - 1; i >= 0; i-- {
			created[i].parent.Remove(created[i].name)
		}
	}
	current := root
	for _, component := range parents {
		if create {
			if _, err := current.Lstat(component); errors.Is(err, os.ErrNotExist) {
				if err := current.Mkdir(component, 0o700); err != nil {
					undo()
					closeAll()
					return nil, nil, nil, errors.New("destination directory cannot be created exclusively")
				}
				created = append(created, made{current, component})
			}
		}
		next, err := descend(current, component)
		if err != nil {
			undo()
			closeAll()
			if errors.Is(err, os.ErrNotExist) {
				return nil, nil, nil, errors.New("parent component does not exist")
			}
			return nil, nil, nil, err
		}
		opened = append(opened, next)
		current = next
	}
	return current, closeAll, undo, nil
}

// testHookAfterSourceVerified lets a test change scratch between verification
// and copy. It is nil outside tests.
var testHookAfterSourceVerified func()

type identity struct {
	info  os.FileInfo
	size  int64
	links uint64
}

// regularSingleLink checks an open file against the entry Lstat saw.
func regularSingleLink(file *os.File, seen os.FileInfo) (identity, error) {
	info, err := file.Stat()
	if err != nil {
		return identity{}, errors.New("file cannot be inspected")
	}
	if !info.Mode().IsRegular() {
		return identity{}, errors.New("not a regular file")
	}
	if seen != nil && !os.SameFile(seen, info) {
		return identity{}, errors.New("file changed while it was opened")
	}
	links, err := linkCount(file, info)
	if err != nil {
		return identity{}, errors.New("link count is unavailable")
	}
	if links == 0 {
		return identity{}, errors.New("file was unlinked while it was open")
	}
	if links != 1 {
		return identity{}, errors.New("file has more than one hard link")
	}
	return identity{info: info, size: info.Size(), links: links}, nil
}

func promoteOne(source, destination *os.Root, declared string, budget int64) (int64, string, error) {
	components, err := splitDeclaredPath(declared)
	if err != nil {
		return 0, "", err
	}
	parents, leaf := components[:len(components)-1], components[len(components)-1]

	sourceDir, closeSource, _, err := walk(source, parents, false)
	if err != nil {
		return 0, "", fmt.Errorf("source: %w", err)
	}
	defer closeSource()

	seen, err := sourceDir.Lstat(leaf)
	if err != nil {
		return 0, "", errors.New("source: file does not exist")
	}
	if !seen.Mode().IsRegular() {
		return 0, "", errors.New("source: not a regular file")
	}
	in, err := sourceDir.OpenFile(leaf, os.O_RDONLY|openNoFollowNonBlock, 0)
	if err != nil {
		return 0, "", errors.New("source: file cannot be opened")
	}
	defer in.Close()
	before, err := regularSingleLink(in, seen)
	if err != nil {
		return 0, "", fmt.Errorf("source: %w", err)
	}
	if before.size > budget {
		return 0, "", errors.New("source: file exceeds the per-file or cumulative byte limit")
	}
	// The name must still be the opened file: a link that was opened and then
	// unlinked would otherwise pass the link-count check.
	sameName := func() bool {
		again, err := sourceDir.Lstat(leaf)
		return err == nil && again.Mode().IsRegular() && os.SameFile(again, before.info)
	}
	if !sameName() {
		return 0, "", errors.New("source: entry changed while it was opened")
	}
	if testHookAfterSourceVerified != nil {
		testHookAfterSourceVerified()
	}

	destinationDir, closeDestination, undoDirectories, err := walk(destination, parents, true)
	if err != nil {
		return 0, "", fmt.Errorf("destination: %w", err)
	}
	defer closeDestination()

	out, err := destinationDir.OpenFile(leaf, os.O_WRONLY|os.O_CREATE|os.O_EXCL|openNoFollow, 0o600)
	if err != nil {
		undoDirectories()
		return 0, "", errors.New("destination: file already exists or cannot be created exclusively")
	}
	discard := func(reason error) (int64, string, error) {
		out.Close()
		destinationDir.Remove(leaf)
		undoDirectories()
		return 0, "", reason
	}
	if _, err := regularSingleLink(out, nil); err != nil {
		return discard(fmt.Errorf("destination: %w", err))
	}

	// Read one byte past the verified size so growth is detected, never copied.
	hash := sha256.New()
	copied, err := io.Copy(io.MultiWriter(out, hash), io.LimitReader(in, before.size+1))
	if err != nil {
		return discard(errors.New("copy failed"))
	}
	if copied != before.size {
		return discard(errors.New("source: file size changed during the copy"))
	}
	after, err := regularSingleLink(in, before.info)
	if err != nil {
		return discard(fmt.Errorf("source after copy: %w", err))
	}
	if after.size != before.size || !after.info.ModTime().Equal(before.info.ModTime()) || !sameName() {
		return discard(errors.New("source: file changed during the copy"))
	}
	if err := out.Sync(); err != nil {
		return discard(errors.New("destination: write could not be completed"))
	}
	if err := out.Close(); err != nil {
		destinationDir.Remove(leaf)
		undoDirectories()
		return 0, "", errors.New("destination: write could not be completed")
	}
	return copied, hex.EncodeToString(hash.Sum(nil)), nil
}

// asciiJSON renders v as one line of ASCII so a declared name cannot put raw
// control or bidirectional characters on a terminal or into a prompt.
func asciiJSON(v any) string {
	encoded, err := json.Marshal(v)
	if err != nil {
		return `{"promoted":[],"rejected":[{"path":"","reason":"result cannot be encoded"}]}`
	}
	var b strings.Builder
	for _, r := range string(encoded) {
		switch {
		case r < 0x7f:
			b.WriteRune(r)
		case r > 0xffff:
			r -= 0x10000
			fmt.Fprintf(&b, `\u%04x\u%04x`, 0xd800+(r>>10), 0xdc00+(r&0x3ff))
		default:
			fmt.Fprintf(&b, `\u%04x`, r)
		}
	}
	return b.String()
}
