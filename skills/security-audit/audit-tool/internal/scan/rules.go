package scan

import (
	"regexp"
	"strings"
	"unicode/utf8"
)

// jsSpace is JavaScript's \s, which Go's \s (ASCII only, without \v) is not.
const jsSpace = `[\t\n\x0b\f\r \x{a0}\x{1680}\x{2000}-\x{200a}\x{2028}\x{2029}\x{202f}\x{205f}\x{3000}\x{feff}]`

// Word boundaries need no translation: JavaScript's \b without the u flag and
// Go's \b are both ASCII-only.
func compile(pattern string) *regexp.Regexp {
	return regexp.MustCompile(strings.ReplaceAll(pattern, `\s`, jsSpace))
}

// ruleDescriptions says what each rule id reports. Every id the scanner can
// emit is listed here and explained in FORMAL-MODELS-AND-PROOFS.md.
var ruleDescriptions = map[string]string{
	"lean-sorry":                 "Proof or definition is incomplete; the kernel accepts it through the sorryAx axiom.",
	"lean-axiom":                 "Declares an axiom; every theorem that depends on it is conditional on it.",
	"lean-native-eval":           "Trusts compiled code for a computation the kernel does not replay.",
	"lean-compiled-substitution": "Compiled code may differ from the definition the kernel sees.",
	"lean-unsafe":                "Unsafe code or casts outside the kernel's guarantees.",
	"lean-kernel-bypass":         "Adds declarations without kernel checking or edits the environment directly.",
	"lean-opaque-partial":        "Body is hidden from the logic, so a theorem cannot depend on what it computes.",
	"lean-build-exec":            "Runs code or reaches the process, file system, or network while the file is elaborated.",
	"lean-statement-surface":     "Syntax or macro that can change what a displayed statement elaborates to.",
	"lake-config-code":           "Lake configuration is a Lean program that runs when the project loads.",
	"lake-network-dependency":    "Dependency that Lake resolves over the network.",
	"lake-build-directory":       "Compiled proof artifacts and fetched dependencies are present in the tree; their contents are not scanned.",
	"tla-io-exec":                "TLC evaluates this operator by running an operating-system command.",
	"tla-io-file":                "TLC evaluates this operator by reading or writing a file.",
	"tla-io-env":                 "TLC evaluates this operator by reading the process environment.",
	"tla-proof-omitted":          "TLAPS proof obligation is asserted, not proved.",
	"tla-assumption":             "Assumption or axiom that every checked property is conditional on.",
	"tlc-state-pruning":          "Constraint removes states or transitions from the search.",
	"tlc-symmetry-view":          "State-space reduction that is unsound when misapplied, and for liveness under symmetry.",
	"tlc-deadlock-off":           "Deadlock checking is disabled.",
	"tlc-no-property":            "Configuration names a specification but no invariant or property.",
	"tlc-java-override":          "Java code beside a specification can replace an operator when TLC runs.",
}

// rule tests one clipped line. Go's RE2 has no lookahead and no backtracking,
// so every pattern runs in time linear in the line.
type rule struct {
	id    string
	match func(line string) bool
}

func pattern(id, expr string) rule {
	re := compile(expr)
	return rule{id, re.MatchString}
}

var leanRules = []rule{
	pattern("lean-sorry", `\b(?:sorry|sorryAx|admit)\b`),
	pattern("lean-axiom", `\baxiom\b`),
	pattern("lean-native-eval", `\b(?:native_decide|bv_decide|ofReduceBool|ofReduceNat|trustCompiler)\b|\+native\b|\bnative\s{0,8}:=\s{0,8}true\b`),
	pattern("lean-compiled-substitution", `\b(?:implemented_by|extern|csimp)\b`),
	pattern("lean-unsafe", `\b(?:unsafe|unsafeCast|lcProof|ptrAddrUnsafe)\b`),
	pattern("lean-kernel-bypass", `debug\.skipKernelTC|\b(?:addDeclWithoutChecking|modifyEnv|setEnv)\b`),
	pattern("lean-opaque-partial", `\b(?:partial|opaque)\b`),
	pattern("lean-build-exec", `#eval\b|\b(?:run_cmd|run_elab|run_meta|initialize|builtin_initialize)\b|\bIO\.(?:Process|FS|getEnv)\b`),
	pattern("lean-statement-surface", `\b(?:macro|macro_rules|elab|elab_rules|syntax|notation|infix|infixl|infixr|prefix|postfix|binder_predicate)\b`),
}

var (
	assumeWord     = regexp.MustCompile(`\bASSUME\b`)
	assumptionWord = regexp.MustCompile(`\b(?:AXIOM|ASSUMPTION)\b`)
)

// assumeNotNew reports whether the line holds an ASSUME that is not followed
// by NEW. It reproduces the lookahead (?!\s{1,8}NEW\b): the lookahead holds
// only when the whole whitespace run is one to eight characters long and NEW
// follows it at a word boundary.
func assumeNotNew(line string) bool {
	for _, span := range assumeWord.FindAllStringIndex(line, -1) {
		if !newFollows(line[span[1]:]) {
			return true
		}
	}
	return false
}

func newFollows(rest string) bool {
	spaces, offset := 0, 0
	for offset < len(rest) {
		r, size := utf8.DecodeRuneInString(rest[offset:])
		if !isJSSpace(r) {
			break
		}
		spaces++
		offset += size
	}
	if spaces < 1 || spaces > 8 || !strings.HasPrefix(rest[offset:], "NEW") {
		return false
	}
	after := rest[offset+3:]
	return after == "" || !isWordByte(after[0])
}

func isWordByte(c byte) bool {
	return c == '_' || (c >= '0' && c <= '9') || (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z')
}

func isJSSpace(r rune) bool {
	switch r {
	case '\t', '\n', '\v', '\f', '\r', ' ', 0xA0, 0x1680, 0x2028, 0x2029, 0x202F, 0x205F, 0x3000, 0xFEFF:
		return true
	}
	return r >= 0x2000 && r <= 0x200A
}

var tlaRules = []rule{
	pattern("tla-io-exec", `\bIO(?:Env)?Exec(?:Template)?\b`),
	pattern("tla-io-file", `\b(?:IOSerialize|IODeserialize|Serialize|Deserialize|ndJsonSerialize|ndJsonDeserialize|JsonSerialize|JsonDeserialize|CSVWrite|CSVRead)\b`),
	pattern("tla-io-env", `\bIOEnv\b`),
	pattern("tla-proof-omitted", `\bOMITTED\b`),
	{"tla-assumption", func(line string) bool { return assumptionWord.MatchString(line) || assumeNotNew(line) }},
}

// TLC reads a configuration as a token stream, so a keyword counts anywhere on a line.
var cfgRules = []rule{
	pattern("tlc-state-pruning", `\b(?:CONSTRAINTS?|ACTION_CONSTRAINTS?)\b`),
	pattern("tlc-symmetry-view", `\b(?:SYMMETRY|VIEW)\b`),
	pattern("tlc-deadlock-off", `\bCHECK_DEADLOCK\s{1,8}FALSE\b`),
}

var (
	cfgEntry       = compile(`\b(?:SPECIFICATION|INIT)\b`)
	cfgProperty    = compile(`\b(?:INVARIANTS?|PROPERTY|PROPERTIES)\b`)
	lakeDependency = compile(`\brequire\b|"url"|\bgit\s{0,8}=|https?://|git@`)
)
