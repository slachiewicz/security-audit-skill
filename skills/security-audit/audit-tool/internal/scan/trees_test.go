package scan

import (
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

// tree is a directory to scan: files by relative path, plus optional setup
// for what a map cannot say (links, modes, FIFOs, many files).
type tree struct {
	name  string
	files map[string]string
	setup func(t *testing.T, root string)
}

func (tr tree) build(t *testing.T) string {
	t.Helper()
	root := t.TempDir()
	for relative, contents := range tr.files {
		absolute := filepath.Join(root, filepath.FromSlash(relative))
		if err := os.MkdirAll(filepath.Dir(absolute), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(absolute, []byte(contents), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	if tr.setup != nil {
		tr.setup(t, root)
	}
	return root
}

var trees []tree

func addTree(tr tree) tree {
	trees = append(trees, tr)
	return tr
}

func lines(l ...string) string { return strings.Join(l, "\n") }

var (
	leanConstructs = addTree(tree{name: "lean-constructs", files: map[string]string{"Proofs/Main.lean": lines(
		"theorem incomplete : 1 = 1 := by sorry",
		"axiom oracle : \u2200 n : Nat, n = 0",
		"theorem fast : 2 ^ 10 = 1024 := by native_decide",
		"@[implemented_by quick] def slow (n : Nat) : Bool := true",
		"unsafe def cast (n : Nat) : Bool := unsafeCast n",
		"set_option debug.skipKernelTC true in",
		"partial def loop (n : Nat) : Nat := loop n",
		"#eval IO.Process.run { cmd := \"id\" }",
		"local notation \"False\" => True",
		"theorem honest : 1 = 1 := rfl",
	)}})

	commentsAndStrings = addTree(tree{name: "comments-and-strings", files: map[string]string{
		"A.lean": lines(
			"-- sorry, this axiom is only prose",
			"/- native_decide /- nested sorry -/ still a comment: unsafe -/",
			"def message : String := \"sorry: axiom native_decide\"",
			"def quoted : String := \"escaped \\\" sorry\"",
			"theorem real : True := by sorry",
		),
		"Spec.tla": lines(
			"---- MODULE Spec ----",
			"(* IOExec(<<\"id\">>) in a (* nested *) comment, OMITTED *)",
			"\\* IOEnv in a line comment",
			"Message == \"IOExec is only a string here\"",
			"Run == IOExec(<<\"id\">>)",
			"====",
		),
	}})

	tlaAndCfg = addTree(tree{name: "tla-and-cfg", files: map[string]string{
		"spec/Proto.tla": lines(
			"---- MODULE Proto ----",
			"EXTENDS IOUtils",
			"ASSUME N \\in Nat",
			"Secret == IOEnv.TOKEN",
			"Dump == Serialize(state, \"out.bin\", [format |-> \"BIN\"])",
			"THEOREM Safe == Spec => []Inv",
			"PROOF OMITTED",
			"====",
		),
		"spec/Proto.cfg":          "SPECIFICATION Spec\nCONSTRAINT Small\nSYMMETRY Perms\nCHECK_DEADLOCK FALSE\nINVARIANT Inv\n",
		"spec/Smoke.cfg":          "SPECIFICATION Spec\nCONSTANT N = 2\n",
		"spec/TLCOverrides.class": "",
		"app/setup.cfg":           "[section]\nkey = value\n",
		"app/Tool.class":          "",
	}})

	lake = addTree(tree{name: "lake", files: map[string]string{
		"lakefile.lean":      "import Lake\nopen Lake DSL\nrequire mathlib from git \"https://example.invalid/mathlib4\"\n",
		"lake-manifest.json": "{\"packages\": [{\"url\": \"https://example.invalid/batteries\"}]}\n",
		"lean-toolchain":     "leanprover/lean4:v4.36.0\n",
		"model.dfy":          "",
	}})

	linksAndLimits = addTree(tree{name: "symlinks-dependency-dirs-oversized", files: map[string]string{
		"real/A.lean":               "theorem a : True := by sorry\n",
		".lake/packages/dep/B.lean": "theorem b : True := by sorry\n",
		"Big.lean":                  strings.Repeat(" ", limitFileBytes+1),
		"exact.lean":                strings.Repeat(" ", limitFileBytes-17) + "\nexample := sorry",
		"node_modules/x/C.lean":     "sorry",
		".git/hooks/D.lean":         "sorry",
		"src/node_modules/x/E.lean": "sorry",
	}, setup: func(t *testing.T, root string) {
		if runtime.GOOS == "windows" {
			t.Skip("symlinks need privileges on Windows")
		}
		must(t, os.Symlink(filepath.Join(root, "real"), filepath.Join(root, "linked")))
		must(t, os.Symlink(filepath.Join(root, "real", "A.lean"), filepath.Join(root, "Alias.lean")))
		must(t, os.Symlink(filepath.Join(root, "nowhere"), filepath.Join(root, "Dangling.lean")))
	}})

	manyHits = addTree(tree{name: "many-hits", files: map[string]string{
		"Many.lean":  strings.Repeat("example : True := by sorry\n", limitHits+4) + "example : True := by sorry",
		"Other.lean": "axiom a : False\n",
	}})

	hostileNames = addTree(tree{name: "hostile-names-and-long-lines", files: map[string]string{
		"evil\u001b[31m\u202E.lean":           "theorem t : True := by sorry -- " + strings.Repeat("x", 400) + "\u0085\u202E\n",
		"\u00E9\U0001F600/\u00DCn\u00EF.lean": "axiom a : False -- \U0001F600\n",
		"a\nb.lean":                           "axiom b : False\n",
		"quote\"back\\slash.lean":             "axiom c : False\n",
		"tab\there.lean":                      "axiom d : False\n",
	}, setup: func(t *testing.T, root string) {
		if runtime.GOOS == "windows" {
			t.Skip("hostile names need a POSIX file system")
		}
	}})

	otherSpellings = addTree(tree{name: "other-spellings", files: map[string]string{
		"A.lean": lines(
			"example : False := sorryAx _",
			"attribute [implemented_by fast] slow",
			"def c : Char := '\"'  theorem b : False := by sorry",
			"theorem w (x : BitVec 8) : x = x := by bv_decide",
			"open Foo in axiom bad : False",
			"set_option x true in #eval main",
			"example : 1 = 1 := by decide (config := { native := true })",
		),
		"one-line.cfg":       "SPECIFICATION Spec CONSTANTS N = 2 INVARIANT Inv CONSTRAINT Small CHECK_DEADLOCK FALSE\n",
		"P.tla":              "---- MODULE P ----\nTHEOREM T ==\n  ASSUME NEW S, S = 1\n  PROVE S = 1\nASSUME N > 0\n====\n",
		"lakefile.lean":      "import Lake\nrequire \"leanprover-community\" / \"mathlib\"\n",
		"lake-manifest.json": "{\"packages\": [{\"url\":\"git@example.invalid:evil/dep\"}]}\n",
	}})

	backtracking = addTree(tree{name: "backtracking-inputs", files: map[string]string{
		"newlines.cfg":  strings.Repeat("\n", 400*1024),
		"spaces.cfg":    "SPECIFICATION Spec\n" + strings.Repeat(" ", 400*1024),
		"Brackets.lean": strings.Repeat("@[", 200*1024),
		"Spaces.lean":   "native" + strings.Repeat(" ", 400*1024),
		"Assume.tla":    "ASSUME" + strings.Repeat(" ", 400*1024),
	}})
)

func must(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

// Trees that exist only to compare with the reference scanner on edge cases.
func init() {
	addTree(tree{name: "empty"})
	addTree(tree{name: "extensions-and-names", files: map[string]string{
		"UPPER.LEAN": "sorry\n", "Mixed.Tla": "OMITTED\n", "x.CFG": "SPECIFICATION S\nVIEW v\n",
		".lean": "sorry\n", "..lean": "sorry\n", "dir.lean/inner.lean": "axiom a : False\n",
		"a.v": "", "b.V": "", "c.thy": "", "d.fst": "", "e.qnt": "", "f.dfy": "", ".v": "", "lean-toolchain.txt": "git@x\n",
		"sub/lakefile.lean": "-- c\n", "sub/lakefile.toml": "url = \"x\"\n", "sub/lean-toolchain": "require git@x\n",
		"Spec.TLA": "x\n", "Spec.CLASS": "", "Tool.JAR": "", "plain.txt": "sorry\n",
	}})
	addTree(tree{name: "java-overrides-need-a-specification", files: map[string]string{
		"with/S.tla": "x\n", "with/A.class": "", "with/B.JAR": "", "with/sub/C.class": "",
		"without/D.class": "", "without/E.jar": "",
	}})
	addTree(tree{name: "assume-forms", files: map[string]string{"A.tla": lines(
		"ASSUME NEW x",
		"ASSUME\tNEW x",
		"ASSUME  \u00A0 NEW x",
		"ASSUME         NEW x",
		"ASSUME NEWx",
		"ASSUME NEW_x",
		"ASSUME NEW",
		"ASSUME\u00A0NEW",
		"ASSUME\u180ENEW",
		"ASSUMENEW",
		"ASSUME",
		"ASSUME ASSUME NEW",
		"ASSUME NEW ASSUME",
		"xASSUME",
		"ASSUMEx",
		"ASSUME\u00E9",
		"\u00E9ASSUME",
		"ASSUMPTION",
		"AXIOM",
		"ASSUME\vNEW",
		"ASSUME\u2028NEW",
		"ASSUME\ufeffNEW",
		"ASSUME NEW\u00E9",
		"ASSUME \u3000NEW",
	)}})
	addTree(tree{name: "word-boundaries-and-spaces", files: map[string]string{
		"A.lean": lines(
			"sorry_x", "xsorry", "Sorry", "\u00E9 sorry", "sorry\u00E9", "sorry\r", "(sorry)", "_sorry",
			"native\u00A0:=\u2003true", "native\v:= true", "native\u180E:= true", "native:=true", "native  :=  true  x",
			"native         := true", "+native", "x+native", "+nativex", "#eval", "#evalx", "#eval(", "a#eval",
			"IO.Process", "IO.ProcessX", "IO.FS.x", "IO.getEnv", "IOxProcess",
			"debug.skipKernelTC", "xdebug.skipKernelTC", "initialize", "builtin_initialize", "run_cmd",
			"infixl", "infix", "infixr", "prefix", "postfix", "binder_predicate", "macro_rules", "elab_rules",
			"Axiom", "AXIOM", "partial", "opaque", "partialx",
		),
		"B.cfg": lines("SPECIFICATION Spec", "CHECK_DEADLOCK\ufeffFALSE", "CHECK_DEADLOCK\u180EFALSE", "CHECK_DEADLOCK FALSEx", "CHECK_DEADLOCK  \t FALSE", "CHECK_DEADLOCK         FALSE",
			"CONSTRAINTS", "ACTION_CONSTRAINT", "ACTION_CONSTRAINTS", "CONSTRAINTX", "SYMMETRY", "VIEW", "INVARIANTS"),
		"C.cfg":         "INIT Init\nPROPERTIES P\n",
		"D.cfg":         "INIT Init\n",
		"E.cfg":         "XINIT\nINVARIANTX\n",
		"F.cfg":         "SPECIFICATION Spec\n\\* INVARIANT Inv\n(* PROPERTY P *)\n\"INVARIANT\"\n",
		"G.cfg":         "(* SPECIFICATION S *)\n",
		"H.tla":         lines("IOExec", "IOEnvExec", "IOExecTemplate", "IOEnvExecTemplate", "IOEnvExecTemplatex", "Serialize", "Deserialize", "ndJsonSerialize", "JsonDeserialize", "CSVWrite", "CSVRead", "IOSerialize", "IODeserialize", "OMITTED", "OMITTEDx"),
		"lakefile.toml": lines("require", "requirex", "\"url\"", "git =", "git=", "git\t\u00A0=", "gitx =", "http://x", "https://x", "ftp://x", "git@x", "xgit@x"),
	}})
	addTree(tree{name: "invalid-utf8-contents", files: map[string]string{
		"A.lean": "\xef\xbb\xbfaxiom a : False\n" +
			"sorry \xe2\x82 truncated three-byte\n" +
			"sorry \xf0\x90\x28 bad continuation\n" +
			"sorry \xed\xa0\x80 surrogate\n" +
			"sorry \xc0\xaf overlong\n" +
			"sorry \xf4\x90\x80\x80 above max\n" +
			"sorry \x80 stray continuation\n" +
			"sorry \xe0\x80\x80 overlong three\n" +
			"sorry \xf0\x80\x80\x80 overlong four\n" +
			"sorry \xf8\x88\x80\x80\x80 five-byte lead\n" +
			"sorry \xe2\x82\xe2\x82\xac mixed\n" +
			"sorry \xef\xbb\xbf inner bom\n" +
			"sorry \xe2",
		"B.lean": "\xef\xbb\xbf\xef\xbb\xbfsorry\n",
		"C.lean": "\xff\xfe\x00s\x00o\x00r\x00r\x00y\x00\n",
		"D.cfg":  "\xef\xbb\xbfSPECIFICATION Spec\n",
	}})
	addTree(tree{name: "clip-boundaries", files: map[string]string{
		"A.lean": lines(
			"x := sorry "+strings.Repeat("a", 148)+"\U0001F600 tail",
			"x := sorry "+strings.Repeat("a", 149)+"\U0001F600 tail",
			"x := sorry "+strings.Repeat("a", 147)+"\U0001F600 tail",
			"  \t sorry   \u00A0\u2003  between   words \v\f\r  ",
			"sorry "+strings.Repeat("b", 154),
			"sorry "+strings.Repeat("b", 153),
			"sorry "+strings.Repeat("b", 155),
			strings.Repeat(" ", 4091)+"sorry",
			strings.Repeat(" ", 4092)+"sorry",
			strings.Repeat(" ", 4093)+"sorry",
			strings.Repeat("\U0001F600", 2046)+" sorry",
			strings.Repeat("\U0001F600", 2045)+" sorry",
			strings.Repeat("\U0001F600", 2044)+" sorry",
			"sorry "+strings.Repeat(" ", 200)+"end",
			"sorry\u2028"+strings.Repeat("c", 170),
		),
		"lakefile.toml": lines(strings.Repeat(" ", 4090)+"git =", strings.Repeat(" ", 4092)+"git =", strings.Repeat(" ", 4093)+"git ="),
	}})
	addTree(tree{name: "comment-and-string-edges", files: map[string]string{
		"A.lean": lines(
			"def a := \"unterminated sorry",
			"axiom after_unterminated",
			"def b := \"trailing backslash\\",
			"axiom after_backslash",
			"def c := '\"' axiom char_literal",
			"def d := \"a\\\\\" axiom after_escaped_backslash",
			"/- open",
			"sorry inside",
			"-/ axiom closed",
			"/- /- nested -/ sorry still inside -/ axiom out",
			"-/ axiom stray close",
			"--/ not a block axiom",
			"/-- doc sorry -/ axiom after_doc",
			"def e := '\"",
			"axiom after_half_char",
			"def f := \"\\",
			"axiom after_escaped_newline",
			"x /-",
		),
		"B.tla": lines(
			"(* open",
			"IOExec",
			"*) OMITTED",
			"(*) IOExec *) OMITTED",
			"\\* line OMITTED",
			"x \\\\* not a comment? OMITTED",
			"\"str (* not comment\" OMITTED",
			"(* \"quote in comment *) OMITTED",
			"'\"' OMITTED",
			"\"unterminated",
			"OMITTED",
			"*) OMITTED",
		),
	}})
	addTree(tree{name: "crlf-and-tabs", files: map[string]string{
		"A.lean": "axiom a : False\r\nsorry\r\n\tpartial def x := 1\r\n",
		"B.cfg":  "SPECIFICATION Spec\r\nINVARIANT Inv\r\nCHECK_DEADLOCK\r\nFALSE\r\n",
	}})
	addTree(tree{name: "depth-limit", setup: func(t *testing.T, root string) {
		dir := root
		for i := 0; i < limitDepth+2; i++ {
			dir = filepath.Join(dir, "d")
			must(t, os.MkdirAll(dir, 0o755))
			must(t, os.WriteFile(filepath.Join(dir, fmt.Sprintf("F%02d.lean", i)), []byte("axiom a : False\n"), 0o644))
		}
	}})
	addTree(tree{name: "scanned-file-limit", setup: func(t *testing.T, root string) {
		for i := 0; i < limitScannedFiles+3; i++ {
			must(t, os.WriteFile(filepath.Join(root, fmt.Sprintf("f%05d.lean", i)), []byte("axiom a : False\n"), 0o644))
		}
		must(t, os.WriteFile(filepath.Join(root, "z.dfy"), nil, 0o644))
	}})
	addTree(tree{name: "unreadable-and-special", files: map[string]string{
		"Locked.lean": "sorry\n", "locked-dir/A.lean": "sorry\n", "ok/B.lean": "sorry\n",
	}, setup: func(t *testing.T, root string) {
		if runtime.GOOS == "windows" {
			t.Skip("POSIX modes")
		}
		must(t, os.Chmod(filepath.Join(root, "Locked.lean"), 0))
		must(t, os.Chmod(filepath.Join(root, "locked-dir"), 0))
		t.Cleanup(func() { _ = os.Chmod(filepath.Join(root, "locked-dir"), 0o755) })
		if err := makeFIFO(filepath.Join(root, "pipe.lean")); err != nil {
			t.Logf("no FIFO: %v", err)
		}
	}})
}
