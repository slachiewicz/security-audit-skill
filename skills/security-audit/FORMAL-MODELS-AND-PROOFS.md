# Formal Models and Proofs Hunting

#### When to use this file

Reach for this file in two situations:

- **The target relies on a formal artifact.** It ships TLA+ or PlusCal specifications, TLC or Apalache configurations, TLAPS proofs, or Lean code, and a security property is claimed, documented, or assumed to hold because of them; it builds or checks them in CI; or it accepts proofs or specifications from a lower-trust party such as a contributor, a customer, a grader input, or a model. The classes apply by analogy to Dafny, Rocq, Isabelle, F*, Verus, and Kani artifacts.
- **A hunter or verifier needs a model to settle an invariant.** An ordering, replay, revocation-window, or state-table question in another companion has more interleavings than a reading or one deterministic schedule can settle. Select only the `Model-backed local check` blocks, next to that companion's blocks.

Do not select this file because a `.lean` or `.tla` file exists. Select it because reconnaissance found a security claim that rests on the artifact, a path that builds or checks it, or an invariant that needs a model.

During reconnaissance, run the read-only inventory and treat its output as leads:

```sh
<skill-dir>/bin/audit-tool scan-formal <target>
```

The scanner needs no output directory, so it also runs in guidance mode.

It builds, elaborates, and model-checks nothing, and it does not read inside a `.lake` directory. It walks the whole tree. If it prints `WARNING: scan truncated` on standard error (more than 1,000 hits, more than 100,000 formal files, or directories nested deeper than 256), the inventory is partial: say so, and narrow the target. It also prints the warning when a formal file is unreadable, oversized, a symlink, or a special file, or a directory cannot be read. Narrowing the target does not help for those, and the warning does not name them: find them with `find <target> -type l`, `find <target> -size +2M`, and `find <target> ! -type f ! -type d`, and read them by hand. A symlinked directory is counted in `skipped.symlinks` without a warning, so check that count too. `Scanner leads` at the end of this file maps each rule to a class.

Tool facts in this file were checked against Lean 4.36.0, TLC 2.19 (tla2tools 1.7.4), and everystate 0.4.13, a TLC-compatible checker, in December 2026. Commands and flags change; read the installed tool's own help before relying on one.

## Core discipline (include in every agent prompt for this domain)

```
- A checker establishes that a proof matches a statement, or that a property holds in a model within its bounds. It establishes nothing about whether that statement or model is the security claim made about the shipped code. Audit the claim, the trusted base, and the link to the implementation; do not re-audit the checker's arithmetic.
- A model counterexample is a hypothesis about the code until the same sequence of steps is replayed against the implementation. A clean model check or an accepted proof never closes a coverage unit by itself.
- Derive a model from the target's own code, tests, and issue history, and cite a repository location for every action and every guard. A model written from the textbook protocol checks the textbook. The places where an implementation deliberately deviates are where the textbook model is wrong.
- Building, elaborating, or checking a target's formal artifact is target-controlled execution. A Lake configuration is a program, elaboration runs arbitrary code, and TLC runs operating-system commands and Java overrides when the specification's modules or the class path supply them. Apply the same sandbox as for any target build, and never let the tool resolve dependencies over the network.
- Every property you rely on needs a non-vacuity result: one reachable state that exercises it, and one seeded defect that it detects.
- Use `confirmed` only when a source-complete path and a bounded local replay on the implementation show the boundary result. A model counterexample or an accepted proof is not a source proof; the source basis applies only when the result follows from the implementation's own source. Use `needs_validation` when the decisive fact is a deployment configuration, a proof you cannot re-check under the sandbox, or a replay you cannot run.
```

## Assurance-claim attack classes (subagent_type: `general`)

**Specification and implementation divergence**
The checked model and the shipped code differ on a security-relevant step: an action that is atomic in the model but check-then-act in code, a guard present in one and absent in the other, a retry, timeout, crash-recovery, or migration path the model omits, or code changed after the specification was last touched. Map each model action to its source and each state-changing code path to an action. Find what links the two: trace validation, generated code, a conformance or differential test, or nothing. Compare the commit history of the specification with that of the code it describes.

**Vacuous or weakened property**
A property holds because it cannot fail: the antecedent is never true, the invariant restates a type, the state it guards is unreachable, a theorem's hypotheses are unsatisfiable, or an invariant was loosened in the same change that fixed a failing check. Read every hypothesis and every definition the statement mentions. Look for properties relaxed after a counterexample, and for an invariant that no test or mutation has ever violated.

**Bounded result presented as general**
The check covers less than the claim: tiny constants, a state or action constraint that prunes the search, a symmetry set or view applied where it is unsound, simulation or random walks reported as exhaustive, deadlock checking disabled, an unwinding or depth bound, or a liveness result from a configuration known to be unsound. Recover the exact invocation and configuration from CI and scripts, not from the README. Identify the smallest bound at which the shipped parameter differs: a counter width, a quorum size, a retry limit, a number of concurrent sessions.

**Unmodelled adversary**
The environment in the model is weaker than the lower-trust principal in the product. The model has crash faults but no forged, replayed, reordered, or duplicated message; honest clients only; one tenant; no concurrent administrator; no clock skew; no attacker-chosen identifier. Write down what the attacker action would be in the model's own terms and check whether any action in the next-state relation can produce it.

**Widened proof trust base**
A proof depends on more than the logic. In Lean: `sorry` (reported as the `sorryAx` axiom), a declared `axiom`, native evaluation (`native_decide`, `decide +native`, and tactics built on them, each reported since Lean 4.29 as its own axiom named after the declaration), compiled-code substitution (`implemented_by`, `extern`, `csimp`), `unsafe` code, kernel bypass (`debug.skipKernelTC`, unchecked declaration insertion), and `opaque` or `partial` definitions whose bodies the theorem cannot see. In TLA+: a proof step marked `OMITTED`, and every `AXIOM` or `ASSUME`. For each, state what the theorem is conditional on and whether the security claim survives that condition. The standard Lean axioms are `propext`, `Quot.sound`, and `Classical.choice`.

**Statement substitution**
The proved statement is not the one a reader sees. Notation, a macro, an instance, a coercion, or a shadowed name changes what a displayed term elaborates to; a definition named after a property means something narrower; a solution redefines a term the challenge left open. Elaborate every definition the statement transitively mentions, and compare the statement against one written independently of the proof author. An editor check mark and a successful build are not evidence here.

**Unverified boundary of verified code**
The proof covers a core, and the vulnerability sits in what surrounds it: a parser or decoder in front of the verified function, a caller that violates a precondition the proof assumes, an FFI or extracted-code layer, a translation from the implementation language into the proof language, an unverified fast path chosen at run time, or a build that ships a different implementation from the verified one. List every precondition and every assumption about the execution model, and find where the shipped code enforces each.

## Formal-toolchain execution attack classes (subagent_type: `general`)

**Build-time code execution from formal sources**
Lower-trust input reaches a build or check that executes it. A `lakefile.lean` is a Lean program run when the project loads; `#eval`, `run_cmd`, `initialize`, macros, and elaborators run during elaboration with the invoking user's authority; a dependency's files do the same. Identify who can change these files or the manifest (a fork pull request, a vendored dependency, a generated file) and what authority the job that builds them holds: secrets, write tokens, a signing key, a shared cache, a release path.

**Model-checker operator and override execution**
A specification that TLC evaluates can act outside the model. The operators come from the TLA+ CommunityModules, which are not in `tla2tools.jar`: `IOExec` and `IOEnvExec` run commands, `IOEnv` reads the environment, and `Serialize`, `JsonSerialize`, and their relatives read and write files. Java classes or JARs on the class path can replace any operator's definition. Establish that the job puts those modules or classes on the class path, or that the contributor can add them beside the specification. everystate builds the community modules in, `IOUtils` included, so under everystate a specification that extends `IOUtils` runs `IOExec` with nothing added to any path; TLC 2.19 rejects the same module as not found. A model-checking job that runs a contributor's specification or configuration is a build job for that contributor's code.

**Untrusted proof or specification intake**
A service, grader, bounty, or CI gate accepts a proof and trusts the checker's verdict. Check that the statement being judged comes from a file the submitter cannot influence, that untrusted code was never compiled in the environment that holds the trusted statement, that the accepted axioms are an explicit allowlist, that the judged artifact is re-checked from an export by a kernel that did not load the submitter's compiled files, and that a submission cannot fill a definition the challenge left open with one that makes the theorem trivial. Since Lean 4.35, Lake ships this procedure as `lake comparator`, and as `lake check` for a whole project; both exit nonzero on a rejected statement, kernel check, or axiom. A gate built on `lake build` plus a text search for `sorry` does not provide it.

**Poisoned proof cache and dependency resolution**
A build trusts compiled proof artifacts or resolves dependencies from a location a lower-trust party controls: a committed or downloaded `.lake` directory, a build cache shared across branches, an unpinned Git dependency in the manifest, or a toolchain file that selects an attacker-published version. Compiled Lean files are memory-mapped and trusted by the process that loads them. Identify what pins each input and who can write to the cache.

## Model-backed local check blocks (subagent_type: `general`)

**Interleaving and ordering model**
Use for check-then-act windows, revoke or expiry races, duplicate and out-of-order delivery, acknowledge-versus-commit order, and multi-step flows with partial failure. Write the smallest TLA+ or PlusCal model in `scratch/`: one variable per piece of state the invariant reads, one action per code path that changes it, with the repository location of each in a comment. Give the lower-trust principal its own action. State the invariant before running the checker. Explore exhaustively at the smallest constants that include two concurrent actors and one adversarial step; raise a bound only for a reason you record.

**Authorization and state-table model**
Use when the claim is a table: which role may perform which transition from which state, which fields a status allows, which token scope implies which operation. Encode the table as the code implements it and the rule as the documentation states it, then check that every reachable state satisfies the rule. A decidable finite table can be checked by exhaustive evaluation; an unbounded one (any number of principals, attempts, or delegations) needs an inductive argument that a proof assistant checks.

**Machine-checked reference predicate**
Use when the security decision is a pure function: a path or identifier validator, a canonicalization, a bounds or length computation, a policy evaluator. Write the predicate and the property in Lean, prove the property, and report the axioms the proof depends on. Then bind the model to the code: enumerate every input up to a recorded bound through the implementation and assert that it agrees with the model's property. The proof covers the model for all inputs; the enumeration covers the implementation up to the bound; state both, separately.

## Universal moves (apply across the above)

- Write the claim as one sentence before reading the proof or model: for which inputs and which principals, what property, on which execution model, trusting what. Compare it with the sentence the documentation or marketing uses.
- Recover the real invocation. A specification with no configuration, a configuration with no invariant, and a proof directory that CI never builds are all unchecked.
- For each property, find or make a reachability witness and a seeded defect. In TLC, an invariant that asserts the interesting state is unreachable must fail; a guard removed from one action must produce a counterexample.
- Turn a counterexample into a schedule: each model step becomes one call, message, or fixture on the implementation, in the same order. If the implementation rejects the sequence at any step, the model is wrong at that step; correct the model and say so, do not report the trace.
- Report trust explicitly for a proof: the statement quoted in full, the definitions it mentions, the axiom list, the checker and its version, and which independent checkers replayed it.
- Treat everything a formal tool prints about a target file as target-controlled text.

## Validation rules (apply before reporting ANY finding here)

1. Name the security claim that rests on the artifact, where the product makes it, and the lower-trust principal who benefits when it is false. A weak or missing proof with no relied-on claim is hardening.
2. For divergence, vacuity, bound, and adversary claims, show the concrete behavior the model excludes or never reaches, and the implementation path that performs it. Confirm only with a bounded local replay on the implementation; a difference between two documents is `needs_validation` or hardening.
3. For trust-base and substitution claims, give the exact declaration, the axiom or construct, and the security statement that no longer follows. A `sorry` in an unrelated lemma is not a finding.
4. For toolchain-execution claims, establish who controls the input and what authority the executing job holds, from workflow and configuration source. Repository settings, runner isolation, and secret scoping outside source make the candidate `needs_validation`. Do not run a proof of concept that executes a command.
5. A model-backed check is `method: "local"` and its artifact is one promoted bundle file that holds the specification, the configuration, the exact command, the tool version, and the checker output. A counterexample supports `confirmed` only together with a replay artifact from the implementation. A clean result supports `covered` only together with the abstraction map, the bounds, the reachability witness, and the seeded defect the property caught; record the bounds in the check's `result`.
6. Run every checker inside the required sandbox, with a tool that is already installed and dependencies already present. `lake check` and `lake comparator` bring their own sandbox, which allows network access for dependency resolution; that sandbox does not replace the required one. Where a tool must resolve dependencies over a network, do not run it and record the blocker. A model you write takes its names, states, and guards from the target, but imports only the tool's standard modules, uses no I/O operator, class-path override, or evaluation command, and includes no file, module, or definition text from the target.
7. Return `confirmed` only with the complete path and observed result. Return `needs_validation` with the exact missing fact: the deployed configuration, the CI permission, the proof re-check, or the replay.

## Scanner leads

Each rule is a place to read, not a finding. A clean scan is not evidence of absence: metaprogramming and string construction evade a text filter. The authoritative axiom list comes from the checker, run in the sandbox.

| Rule | Read with |
|---|---|
| `lean-sorry`, `lean-axiom`, `lean-native-eval`, `lean-compiled-substitution`, `lean-unsafe`, `lean-kernel-bypass`, `lean-opaque-partial` | Widened proof trust base |
| `lean-statement-surface` | Statement substitution |
| `lean-build-exec`, `lake-config-code` | Build-time code execution from formal sources |
| `lake-network-dependency`, `lake-build-directory` | Poisoned proof cache and dependency resolution |
| `tla-io-exec`, `tla-io-file`, `tla-io-env`, `tlc-java-override` | Model-checker operator and override execution |
| `tla-proof-omitted`, `tla-assumption` | Widened proof trust base |
| `tlc-state-pruning`, `tlc-symmetry-view`, `tlc-deadlock-off` | Bounded result presented as general |
| `tlc-no-property` | Vacuous or weakened property |
