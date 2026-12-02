#!/usr/bin/env node
"use strict";

// Read-only inventory of formal artifacts (Lean, TLA+, TLC configurations) in a
// target tree, with the constructs that widen what a proof or model check
// trusts, prune what it explores, or run code when the artifact is built.
//
// A hit is a lead for FORMAL-MODELS-AND-PROOFS.md, never a finding, and a clean
// scan is not evidence of absence: a text filter is evaded by metaprogramming
// and string construction. Never builds, elaborates, or model-checks anything.

const fs = require("node:fs");
const path = require("node:path");

const LIMITS = Object.freeze({
  visitedEntries: 50000,
  scannedFiles: 5000,
  fileBytes: 2 * 1024 * 1024,
  depth: 32,
  hits: 1000,
  textLength: 160,
  lineLength: 4096,
});

const SKIPPED_DIRECTORIES = new Set([".git", ".lake", "node_modules"]);
const OTHER_FORMAL_EXTENSIONS = new Set([".dfy", ".fst", ".qnt", ".thy", ".v"]);
const UTF8_DECODER = new TextDecoder("utf-8", { fatal: false });

const RULES = Object.freeze({
  "lean-sorry": "Proof or definition is incomplete; the kernel accepts it through the sorryAx axiom.",
  "lean-axiom": "Declares an axiom; every theorem that depends on it is conditional on it.",
  "lean-native-eval": "Trusts compiled code for a computation the kernel does not replay.",
  "lean-compiled-substitution": "Compiled code may differ from the definition the kernel sees.",
  "lean-unsafe": "Unsafe code or casts outside the kernel's guarantees.",
  "lean-kernel-bypass": "Adds declarations without kernel checking or edits the environment directly.",
  "lean-opaque-partial": "Body is hidden from the logic, so a theorem cannot depend on what it computes.",
  "lean-build-exec": "Runs code or reaches the process, file system, or network while the file is elaborated.",
  "lean-statement-surface": "Syntax or macro that can change what a displayed statement elaborates to.",
  "lake-config-code": "Lake configuration is a Lean program that runs when the project loads.",
  "lake-network-dependency": "Dependency that Lake resolves over the network.",
  "lake-build-directory": "Compiled proof artifacts and fetched dependencies are present in the tree; their contents are not scanned.",
  "tla-io-exec": "TLC evaluates this operator by running an operating-system command.",
  "tla-io-file": "TLC evaluates this operator by reading or writing a file.",
  "tla-io-env": "TLC evaluates this operator by reading the process environment.",
  "tla-proof-omitted": "TLAPS proof obligation is asserted, not proved.",
  "tla-assumption": "Assumption or axiom that every checked property is conditional on.",
  "tlc-state-pruning": "Constraint removes states or transitions from the search.",
  "tlc-symmetry-view": "State-space reduction that is unsound when misapplied, and for liveness under symmetry.",
  "tlc-deadlock-off": "Deadlock checking is disabled.",
  "tlc-no-property": "Configuration names a specification but no invariant or property.",
  "tlc-java-override": "Java code beside a specification can replace an operator when TLC runs.",
});

// Every pattern is applied to one clipped line and has no nested or
// overlapping quantifier, so matching stays linear on hostile input.
const LEAN_RULES = [
  ["lean-sorry", /\b(?:sorry|sorryAx|admit)\b/],
  ["lean-axiom", /\baxiom\b/],
  ["lean-native-eval", /\b(?:native_decide|bv_decide|ofReduceBool|ofReduceNat|trustCompiler)\b|\+native\b|\bnative\s{0,8}:=\s{0,8}true\b/],
  ["lean-compiled-substitution", /\b(?:implemented_by|extern|csimp)\b/],
  ["lean-unsafe", /\b(?:unsafe|unsafeCast|lcProof|ptrAddrUnsafe)\b/],
  ["lean-kernel-bypass", /debug\.skipKernelTC|\b(?:addDeclWithoutChecking|modifyEnv|setEnv)\b/],
  ["lean-opaque-partial", /\b(?:partial|opaque)\b/],
  ["lean-build-exec", /#eval\b|\b(?:run_cmd|run_elab|run_meta|initialize|builtin_initialize)\b|\bIO\.(?:Process|FS|getEnv)\b/],
  ["lean-statement-surface", /\b(?:macro|macro_rules|elab|elab_rules|syntax|notation|infix|infixl|infixr|prefix|postfix|binder_predicate)\b/],
];

const TLA_RULES = [
  ["tla-io-exec", /\bIO(?:Env)?Exec(?:Template)?\b/],
  ["tla-io-file", /\b(?:IOSerialize|IODeserialize|Serialize|Deserialize|ndJsonSerialize|ndJsonDeserialize|JsonSerialize|JsonDeserialize|CSVWrite|CSVRead)\b/],
  ["tla-io-env", /\bIOEnv\b/],
  ["tla-proof-omitted", /\bOMITTED\b/],
  ["tla-assumption", /\b(?:AXIOM|ASSUMPTION)\b|\bASSUME\b(?!\s{1,8}NEW\b)/],
];

// TLC reads a configuration as a token stream, so a keyword counts anywhere on a line.
const CFG_RULES = [
  ["tlc-state-pruning", /\b(?:CONSTRAINTS?|ACTION_CONSTRAINTS?)\b/],
  ["tlc-symmetry-view", /\b(?:SYMMETRY|VIEW)\b/],
  ["tlc-deadlock-off", /\bCHECK_DEADLOCK\s{1,8}FALSE\b/],
];

const CFG_ENTRY = /\b(?:SPECIFICATION|INIT)\b/;
const CFG_PROPERTY = /\b(?:INVARIANTS?|PROPERTY|PROPERTIES)\b/;
const LAKE_DEPENDENCY = /\brequire\b|"url"|\bgit\s{0,8}=|https?:\/\/|git@/;

class ScanError extends Error {}

// Replace comments and string contents with spaces, keeping line structure, so
// a keyword in prose or in a string literal is not reported as code.
function stripCommentsAndStrings(text, syntax) {
  const lineComment = syntax === "lean" ? "--" : "\\*";
  const blockOpen = syntax === "lean" ? "/-" : "(*";
  const blockClose = syntax === "lean" ? "-/" : "*)";
  let output = "";
  let depth = 0;
  let inString = false;
  let index = 0;
  while (index < text.length) {
    const character = text[index];
    if (character === "\n") {
      output += "\n";
      inString = false;
      index += 1;
    } else if (depth > 0) {
      if (text.startsWith(blockOpen, index)) {
        depth += 1;
        output += "  ";
        index += 2;
      } else if (text.startsWith(blockClose, index)) {
        depth -= 1;
        output += "  ";
        index += 2;
      } else {
        output += " ";
        index += 1;
      }
    } else if (inString) {
      if (character === "\\" && index + 1 < text.length && text[index + 1] !== "\n") {
        output += "  ";
        index += 2;
      } else {
        if (character === "\"") inString = false;
        output += character === "\"" ? "\"" : " ";
        index += 1;
      }
    } else if (syntax === "lean" && character === "'" && text[index + 1] === "\"" && text[index + 2] === "'") {
      output += "   ";
      index += 3;
    } else if (text.startsWith(blockOpen, index)) {
      depth = 1;
      output += "  ";
      index += 2;
    } else if (text.startsWith(lineComment, index)) {
      while (index < text.length && text[index] !== "\n") {
        output += " ";
        index += 1;
      }
    } else {
      if (character === "\"") inString = true;
      output += character;
      index += 1;
    }
  }
  return output;
}

function readBounded(file) {
  const noFollow = Number.isInteger(fs.constants.O_NOFOLLOW) ? fs.constants.O_NOFOLLOW : 0;
  const nonBlock = Number.isInteger(fs.constants.O_NONBLOCK) ? fs.constants.O_NONBLOCK : 0;
  let descriptor;
  try {
    descriptor = fs.openSync(file, fs.constants.O_RDONLY | noFollow | nonBlock);
  } catch {
    return null;
  }
  try {
    const stat = fs.fstatSync(descriptor);
    if (!stat.isFile() || stat.size > LIMITS.fileBytes) return null;
    const buffer = Buffer.allocUnsafe(Math.min(LIMITS.fileBytes, stat.size) + 1);
    let total = 0;
    while (total < buffer.length) {
      const count = fs.readSync(descriptor, buffer, total, buffer.length - total, null);
      if (count === 0) break;
      total += count;
    }
    if (total > LIMITS.fileBytes) return null;
    return UTF8_DECODER.decode(buffer.subarray(0, total));
  } catch {
    return null;
  } finally {
    fs.closeSync(descriptor);
  }
}

function clip(text) {
  const trimmed = text.trim().replace(/\s+/g, " ");
  return trimmed.length > LIMITS.textLength ? `${trimmed.slice(0, LIMITS.textLength)}...` : trimmed;
}

function scanTarget(root) {
  let rootStat;
  try {
    root = path.resolve(root);
    rootStat = fs.lstatSync(root);
  } catch {
    throw new ScanError("target directory is not readable");
  }
  if (!rootStat.isDirectory()) throw new ScanError("target must be a directory, not a symlink or file");

  const result = {
    files: { lean: 0, lake: 0, tla: 0, tlc_cfg: 0, other_formal: 0 },
    hits: [],
    counts: {},
    skipped: { symlinks: 0, directories: 0, unreadable_or_oversized: 0 },
    truncated: false,
  };
  let visited = 0;
  let scanned = 0;

  const addHit = (relative, line, rule, text) => {
    result.counts[rule] = (result.counts[rule] || 0) + 1;
    if (result.hits.length >= LIMITS.hits) {
      result.truncated = true;
      return;
    }
    result.hits.push({ path: relative, line, rule, text: clip(text) });
  };

  const applyRules = (relative, original, stripped, rules) => {
    const originalLines = original.split("\n");
    stripped.split("\n").forEach((line, index) => {
      const clipped = line.length > LIMITS.lineLength ? line.slice(0, LIMITS.lineLength) : line;
      for (const [rule, pattern] of rules) {
        if (pattern.test(clipped)) addHit(relative, index + 1, rule, originalLines[index] || "");
      }
    });
  };

  const scanFile = (absolute, relative, name) => {
    const extension = path.extname(name).toLowerCase();
    const isLean = extension === ".lean";
    const isLake = name === "lakefile.lean" || name === "lakefile.toml" || name === "lake-manifest.json" || name === "lean-toolchain";
    const isTla = extension === ".tla";
    const isCfg = extension === ".cfg";
    if (OTHER_FORMAL_EXTENSIONS.has(extension)) result.files.other_formal += 1;
    if (!isLean && !isLake && !isTla && !isCfg) return;
    if (scanned >= LIMITS.scannedFiles) {
      result.truncated = true;
      return;
    }
    scanned += 1;
    const text = readBounded(absolute);
    if (text === null) {
      result.skipped.unreadable_or_oversized += 1;
      return;
    }
    if (isLake) {
      result.files.lake += 1;
      if (name === "lakefile.lean") addHit(relative, 1, "lake-config-code", name);
      if (name !== "lean-toolchain") {
        text.split("\n").forEach((line, index) => {
          if (LAKE_DEPENDENCY.test(line.slice(0, LIMITS.lineLength))) addHit(relative, index + 1, "lake-network-dependency", line);
        });
      }
    }
    if (isLean) {
      result.files.lean += 1;
      applyRules(relative, text, stripCommentsAndStrings(text, "lean"), LEAN_RULES);
    } else if (isTla) {
      result.files.tla += 1;
      applyRules(relative, text, stripCommentsAndStrings(text, "tla"), TLA_RULES);
    } else if (isCfg) {
      const stripped = stripCommentsAndStrings(text, "tla");
      if (!CFG_ENTRY.test(stripped)) return;
      result.files.tlc_cfg += 1;
      applyRules(relative, text, stripped, CFG_RULES);
      if (!CFG_PROPERTY.test(stripped)) addHit(relative, 1, "tlc-no-property", name);
    }
  };

  const walk = (directory, relativeDirectory, depth) => {
    if (depth > LIMITS.depth) {
      result.truncated = true;
      return;
    }
    let entries;
    try {
      entries = fs.readdirSync(directory, { withFileTypes: true });
    } catch {
      result.skipped.unreadable_or_oversized += 1;
      return;
    }
    entries.sort((left, right) => (left.name < right.name ? -1 : left.name > right.name ? 1 : 0));
    const hasSpecification = entries.some((entry) => entry.isFile() && entry.name.toLowerCase().endsWith(".tla"));
    for (const entry of entries) {
      visited += 1;
      if (visited > LIMITS.visitedEntries) {
        result.truncated = true;
        return;
      }
      const relative = relativeDirectory === "" ? entry.name : `${relativeDirectory}/${entry.name}`;
      const absolute = path.join(directory, entry.name);
      if (entry.isSymbolicLink()) {
        result.skipped.symlinks += 1;
      } else if (entry.isDirectory()) {
        if (entry.name === ".lake") addHit(relative, 1, "lake-build-directory", entry.name);
        if (SKIPPED_DIRECTORIES.has(entry.name)) result.skipped.directories += 1;
        else walk(absolute, relative, depth + 1);
      } else if (entry.isFile()) {
        const lower = entry.name.toLowerCase();
        if (hasSpecification && (lower.endsWith(".class") || lower.endsWith(".jar"))) {
          addHit(relative, 1, "tlc-java-override", entry.name);
        }
        scanFile(absolute, relative, entry.name);
      }
    }
  };

  walk(root, "", 0);
  result.counts = Object.fromEntries(Object.entries(result.counts).sort(([left], [right]) => (left < right ? -1 : 1)));
  return result;
}

// One line of ASCII JSON: target-controlled names and text cannot reach the
// terminal or a prompt as raw control or bidirectional characters.
function serialize(value) {
  return JSON.stringify(value).replace(/[\u007f-\uffff]/g, (character) => `\\u${character.charCodeAt(0).toString(16).padStart(4, "0")}`);
}

function run(target) {
  if (typeof target !== "string" || target === "") {
    console.error("Usage: node scan-formal-artifacts.cjs <target-directory>");
    return 1;
  }
  let result;
  try {
    result = scanTarget(target);
  } catch (error) {
    console.error(error instanceof ScanError ? `ERROR: ${error.message}` : "ERROR: unexpected scan failure");
    return 1;
  }
  console.log(serialize(result));
  return 0;
}

module.exports = { LIMITS, RULES, scanTarget, serialize, stripCommentsAndStrings };

if (require.main === module) process.exit(run(process.argv[2]));
