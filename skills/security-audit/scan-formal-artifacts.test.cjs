const assert = require("node:assert/strict");
const fs = require("node:fs");
const os = require("node:os");
const path = require("node:path");
const { spawnSync } = require("node:child_process");
const test = require("node:test");
const { LIMITS, RULES, scanTarget, serialize, stripCommentsAndStrings } = require("./scan-formal-artifacts.cjs");

const scannerPath = path.join(__dirname, "scan-formal-artifacts.cjs");

function withTree(files, body) {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), "scan-formal-artifacts-"));
  try {
    for (const [relative, contents] of Object.entries(files)) {
      const absolute = path.join(root, relative);
      fs.mkdirSync(path.dirname(absolute), { recursive: true });
      fs.writeFileSync(absolute, contents);
    }
    return body(root);
  } finally {
    fs.rmSync(root, { recursive: true, force: true });
  }
}

function rulesAt(result, file) {
  return result.hits.filter((hit) => hit.path === file).map((hit) => `${hit.line}:${hit.rule}`);
}

test("reports Lean trust-widening and build-time constructs with their lines", () => {
  const lean = [
    "theorem incomplete : 1 = 1 := by sorry",
    "axiom oracle : ∀ n : Nat, n = 0",
    "theorem fast : 2 ^ 10 = 1024 := by native_decide",
    "@[implemented_by quick] def slow (n : Nat) : Bool := true",
    "unsafe def cast (n : Nat) : Bool := unsafeCast n",
    "set_option debug.skipKernelTC true in",
    "partial def loop (n : Nat) : Nat := loop n",
    "#eval IO.Process.run { cmd := \"id\" }",
    "local notation \"False\" => True",
    "theorem honest : 1 = 1 := rfl",
  ].join("\n");
  withTree({ "Proofs/Main.lean": lean }, (root) => {
    const result = scanTarget(root);
    assert.deepEqual(result.files, { lean: 1, lake: 0, tla: 0, tlc_cfg: 0, other_formal: 0 });
    assert.deepEqual(rulesAt(result, "Proofs/Main.lean"), [
      "1:lean-sorry",
      "2:lean-axiom",
      "3:lean-native-eval",
      "4:lean-compiled-substitution",
      "5:lean-unsafe",
      "6:lean-kernel-bypass",
      "7:lean-opaque-partial",
      "8:lean-build-exec",
      "9:lean-statement-surface",
    ]);
    assert.equal(result.counts["lean-sorry"], 1);
    assert.equal(result.truncated, false);
  });
});

test("ignores keywords in comments and string literals", () => {
  const lean = [
    "-- sorry, this axiom is only prose",
    "/- native_decide /- nested sorry -/ still a comment: unsafe -/",
    "def message : String := \"sorry: axiom native_decide\"",
    "def quoted : String := \"escaped \\\" sorry\"",
    "theorem real : True := by sorry",
  ].join("\n");
  const tla = [
    "---- MODULE Spec ----",
    "(* IOExec(<<\"id\">>) in a (* nested *) comment, OMITTED *)",
    "\\* IOEnv in a line comment",
    "Message == \"IOExec is only a string here\"",
    "Run == IOExec(<<\"id\">>)",
    "====",
  ].join("\n");
  withTree({ "A.lean": lean, "Spec.tla": tla }, (root) => {
    const result = scanTarget(root);
    assert.deepEqual(rulesAt(result, "A.lean"), ["5:lean-sorry"]);
    assert.deepEqual(rulesAt(result, "Spec.tla"), ["5:tla-io-exec"]);
  });
});

test("keeps line numbers stable when stripping comments and strings", () => {
  const text = "a /- x\ny -/ b\n\"s\ntail";
  const stripped = stripCommentsAndStrings(text, "lean");
  assert.equal(stripped.length, text.length);
  assert.equal(stripped.split("\n").length, text.split("\n").length);
  assert.equal(stripped.split("\n")[1].trim(), "b");
  assert.equal(stripped.split("\n")[3], "tail");
});

test("reports TLA+ escapes, TLC pruning, vacuous configurations, and Java overrides", () => {
  const tla = [
    "---- MODULE Proto ----",
    "EXTENDS IOUtils",
    "ASSUME N \\in Nat",
    "Secret == IOEnv.TOKEN",
    "Dump == Serialize(state, \"out.bin\", [format |-> \"BIN\"])",
    "THEOREM Safe == Spec => []Inv",
    "PROOF OMITTED",
    "====",
  ].join("\n");
  const pruned = "SPECIFICATION Spec\nCONSTRAINT Small\nSYMMETRY Perms\nCHECK_DEADLOCK FALSE\nINVARIANT Inv\n";
  const vacuous = "SPECIFICATION Spec\nCONSTANT N = 2\n";
  const unrelated = "[section]\nkey = value\n";
  withTree({
    "spec/Proto.tla": tla,
    "spec/Proto.cfg": pruned,
    "spec/Smoke.cfg": vacuous,
    "spec/TLCOverrides.class": "",
    "app/setup.cfg": unrelated,
    "app/Tool.class": "",
  }, (root) => {
    const result = scanTarget(root);
    assert.deepEqual(result.files, { lean: 0, lake: 0, tla: 1, tlc_cfg: 2, other_formal: 0 });
    assert.deepEqual(rulesAt(result, "spec/Proto.tla"), ["3:tla-assumption", "4:tla-io-env", "5:tla-io-file", "7:tla-proof-omitted"]);
    assert.deepEqual(rulesAt(result, "spec/Proto.cfg"), ["2:tlc-state-pruning", "3:tlc-symmetry-view", "4:tlc-deadlock-off"]);
    assert.deepEqual(rulesAt(result, "spec/Smoke.cfg"), ["1:tlc-no-property"]);
    assert.deepEqual(rulesAt(result, "spec/TLCOverrides.class"), ["1:tlc-java-override"]);
    assert.deepEqual(rulesAt(result, "app/setup.cfg"), []);
    assert.deepEqual(rulesAt(result, "app/Tool.class"), []);
  });
});

test("reports Lake configuration code and network dependencies", () => {
  withTree({
    "lakefile.lean": "import Lake\nopen Lake DSL\nrequire mathlib from git \"https://example.invalid/mathlib4\"\n",
    "lake-manifest.json": "{\"packages\": [{\"url\": \"https://example.invalid/batteries\"}]}\n",
    "lean-toolchain": "leanprover/lean4:v4.36.0\n",
    "model.dfy": "",
  }, (root) => {
    const result = scanTarget(root);
    assert.equal(result.files.lake, 3);
    assert.equal(result.files.lean, 1);
    assert.equal(result.files.other_formal, 1);
    assert(rulesAt(result, "lakefile.lean").includes("1:lake-config-code"));
    assert(rulesAt(result, "lakefile.lean").includes("3:lake-network-dependency"));
    assert.deepEqual(rulesAt(result, "lake-manifest.json"), ["1:lake-network-dependency"]);
    assert.deepEqual(rulesAt(result, "lean-toolchain"), []);
  });
});

test("skips symlinks, dependency directories, and oversized files", { skip: process.platform === "win32" }, () => {
  withTree({
    "real/A.lean": "theorem a : True := by sorry\n",
    ".lake/packages/dep/B.lean": "theorem b : True := by sorry\n",
    "Big.lean": Buffer.alloc(LIMITS.fileBytes + 1, 0x20),
  }, (root) => {
    fs.symlinkSync(path.join(root, "real"), path.join(root, "linked"));
    fs.symlinkSync(path.join(root, "real", "A.lean"), path.join(root, "Alias.lean"));
    const result = scanTarget(root);
    assert.deepEqual(result.hits.map((hit) => `${hit.path}:${hit.rule}`), [".lake:lake-build-directory", "real/A.lean:lean-sorry"]);
    assert.deepEqual(result.skipped, { symlinks: 2, directories: 1, unreadable_or_oversized: 1 });
    assert.throws(() => scanTarget(`${path.join(root, "linked")}${path.sep}`), /must be a directory/);
  });
});

test("caps retained hits and keeps exact counts", () => {
  const lines = Array.from({ length: LIMITS.hits + 5 }, () => "example : True := by sorry").join("\n");
  withTree({ "Many.lean": lines }, (root) => {
    const result = scanTarget(root);
    assert.equal(result.hits.length, LIMITS.hits);
    assert.equal(result.counts["lean-sorry"], LIMITS.hits + 5);
    assert.equal(result.truncated, true);
  });
});

test("clips long lines and emits ASCII-only JSON for hostile names and text", { skip: process.platform === "win32" }, () => {
  const hostileName = "evil\u001b[31m‮.lean";
  const files = {};
  files[hostileName] = `theorem t : True := by sorry -- ${"x".repeat(400)}\u0085‮\n`;
  withTree(files, (root) => {
    const result = scanTarget(root);
    assert.equal(result.hits.length, 1);
    assert(result.hits[0].text.length <= LIMITS.textLength + 3);
    const output = serialize(result);
    assert.match(output, /^[\x20-\x7e]*$/);
    assert.deepEqual(JSON.parse(output), result);
  });
});

test("documents every rule it can report", () => {
  const source = fs.readFileSync(scannerPath, "utf8");
  const reported = new Set([...source.matchAll(/"((?:lean|lake|tla|tlc)-[a-z-]+)"/g)].map((match) => match[1]));
  reported.delete("lean-toolchain");
  assert.deepEqual([...reported].sort(), Object.keys(RULES).sort());
  const companion = fs.readFileSync(path.join(__dirname, "FORMAL-MODELS-AND-PROOFS.md"), "utf8");
  for (const rule of Object.keys(RULES)) assert(companion.includes(`\`${rule}\``), `companion does not explain ${rule}`);
});

test("CLI prints one JSON line and fails cleanly on a bad target", () => {
  withTree({ "A.lean": "theorem a : True := by sorry\n" }, (root) => {
    const ok = spawnSync(process.execPath, [scannerPath, root], { encoding: "utf8", timeout: 5000 });
    assert.equal(ok.status, 0);
    assert.equal(ok.stdout.trim().split("\n").length, 1);
    assert.equal(JSON.parse(ok.stdout).counts["lean-sorry"], 1);

    const file = spawnSync(process.execPath, [scannerPath, path.join(root, "A.lean")], { encoding: "utf8", timeout: 5000 });
    assert.equal(file.status, 1);
    assert.match(file.stderr, /^ERROR: target must be a directory/);

    const missing = spawnSync(process.execPath, [scannerPath, path.join(root, "missing\u001b[31m")], { encoding: "utf8", timeout: 5000 });
    assert.equal(missing.status, 1);
    assert.equal(missing.stderr, "ERROR: target directory is not readable\n");

    const usage = spawnSync(process.execPath, [scannerPath], { encoding: "utf8", timeout: 5000 });
    assert.equal(usage.status, 1);
    assert.match(usage.stderr, /^Usage:/);
  });
});

test("reports forms that are not at the start of a line or use other spellings", () => {
  const lean = [
    "example : False := sorryAx _",
    "attribute [implemented_by fast] slow",
    "def c : Char := '\"'  theorem b : False := by sorry",
    "theorem w (x : BitVec 8) : x = x := by bv_decide",
    "open Foo in axiom bad : False",
    "set_option x true in #eval main",
    "example : 1 = 1 := by decide (config := { native := true })",
  ].join("\n");
  const cfg = "SPECIFICATION Spec CONSTANTS N = 2 INVARIANT Inv CONSTRAINT Small CHECK_DEADLOCK FALSE\n";
  const tla = "---- MODULE P ----\nTHEOREM T ==\n  ASSUME NEW S, S = 1\n  PROVE S = 1\nASSUME N > 0\n====\n";
  withTree({
    "A.lean": lean,
    "one-line.cfg": cfg,
    "P.tla": tla,
    "lakefile.lean": "import Lake\nrequire \"leanprover-community\" / \"mathlib\"\n",
    "lake-manifest.json": "{\"packages\": [{\"url\":\"git@example.invalid:evil/dep\"}]}\n",
  }, (root) => {
    const result = scanTarget(root);
    assert.deepEqual(rulesAt(result, "A.lean"), [
      "1:lean-sorry", "2:lean-compiled-substitution", "3:lean-sorry", "4:lean-native-eval",
      "5:lean-axiom", "6:lean-build-exec", "7:lean-native-eval",
    ]);
    assert.deepEqual(rulesAt(result, "one-line.cfg"), ["1:tlc-state-pruning", "1:tlc-deadlock-off"]);
    assert.deepEqual(rulesAt(result, "P.tla"), ["5:tla-assumption"]);
    assert(rulesAt(result, "lakefile.lean").includes("2:lake-network-dependency"));
    assert.deepEqual(rulesAt(result, "lake-manifest.json"), ["1:lake-network-dependency"]);
  });
});

test("stays fast on inputs built to make pattern matching backtrack", () => {
  const size = 400 * 1024;
  withTree({
    "newlines.cfg": "\n".repeat(size),
    "spaces.cfg": `SPECIFICATION Spec\n${" ".repeat(size)}`,
    "Brackets.lean": "@[".repeat(size / 2),
    "Spaces.lean": `native${" ".repeat(size)}`,
    "Assume.tla": `ASSUME${" ".repeat(size)}`,
  }, (root) => {
    const started = process.hrtime.bigint();
    scanTarget(root);
    const elapsedMs = Number(process.hrtime.bigint() - started) / 1e6;
    assert(elapsedMs < 2000, `scan took ${elapsedMs} ms`);
  });
});
