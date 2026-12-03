---
name: security-audit
description: Security guidance and vulnerability review for codebases, APIs, services, CLI tools, libraries, and daemons. Use for security questions, focused reviews, vulnerability research, security audits, or pen tests. Run the complete workflow only for explicit codebase audit or pen-test requests, full/comprehensive/end-to-end reviews, or requested report artifacts.
---

# Security Audit

Find vulnerabilities that violate a real trust boundary, then give owners the source evidence, safe reproduction, priority, and smallest effective fix. This is a defensive, source-first workflow. A candidate without a concrete affected principal, resource, or security outcome is not a confirmed finding.

## Operating modes

This skill is guidance by default. Loading it does not authorize the complete audit workflow or file creation.

- **Guidance mode**: For security questions, focused reviews, methodology, triage, or investigation of specific findings, use only the relevant parts of this skill. Do not automatically run all six phases, create an output directory, or write audit artifacts. You may launch focused agents when useful; they return results to the current task.
- **Full audit mode**: Use the complete workflow when the user explicitly asks to audit or pen-test a codebase, asks for a full, comprehensive, or end-to-end security review, or requests report artifacts. Run all six phases and write the files defined below.

If the request could mean either mode, ask one focused question before creating files or starting the complete workflow.

## Platform terminology

This skill is agent-neutral:

- **Parent** is the agent that coordinates the run and owns shared state.
- **Task tool** is the platform's delegation or sub-agent mechanism.
- **`research` agent** is a delegated agent for focused source exploration and factual verification.
- **`general` agent** is a delegated agent for broad investigation and bounded local execution.
- **`subagent_type:`** in a heading names which of these two delegated agent roles runs that work.

Use equivalent platform capabilities while preserving role, write-isolation, prompt, and independence boundaries.

## Universal execution safety

These rules apply in both operating modes. Source inspection is read-only. Run target-controlled builds, tests, processes, browsers, emulators, fuzzers, proof and model checks of target files, and fixture processing only inside an OS-enforced sandbox that provides all five of these controls:

- no external network; use only an isolated loopback namespace when the check needs local client/server traffic;
- an empty environment populated from an explicit allowlist with safe values, with scratch-local `HOME`, temporary directories, and caches other than the shared toolchain cache;
- a read-only target and toolchain;
- writes by the target-controlled process only inside its assigned `scratch/` directory; and
- explicit low CPU, memory, process, file-size, disk, and wall-clock limits.

The agent, outside the target-controlled process, may make a disposable source copy in an assigned `scratch/` directory when a build must write beside source. In guidance mode, do not retain target-controlled files. In full audit mode, only trusted parent-side code may promote the minimum non-secret result to retained `artifacts/` using the procedure under Write isolation. Never expose a retained output directory (other than the agent's own assigned `scratch/` and the read-only shared toolchain cache), another agent's directory, the host home directory, credentials, sockets, or shared services to target code. Do not install dependencies or let builds fetch them. Use only tools and dependencies already available locally. If every control cannot be enforced, do not execute target code: report the missing sandbox capability as a needs-validation blocker and give a safe validation plan.

On Linux, `<skill-dir>/sandbox/linux-bwrap.sh` provides the five controls with bubblewrap, a systemd user scope, `prlimit`, and a size-capped scratch image. `mount` creates the image at an agent's `scratch/`, `run` executes one command inside the sandbox, `umount` removes the image once promotion has run, and `selftest` trips each control with a negative test and prints the five `sandbox_controls` booleans. Fill `sandbox_controls` from that output, never from assumption; a `selftest` that prints no JSON means all five are false. The host needs bubblewrap 0.8.0 or later (`--disable-userns`), systemd 253 or later (`OOMPolicy` on a scope), and a user manager that delegates the memory, pids, and cpu controllers; on an older host `selftest` prints all five false and `run` refuses to start. For each agent the order is fixed: `mount` its scratch, start its `audit-tool promote -hold` helpers on the mounted scratch, launch the agent, write the promote lines once the agent has returned and its sandbox has terminated, wait for every helper to exit, then `umount`. macOS cannot enforce memory limits, so a Mac run is `source-only`: run an audit that needs execution on a Linux host with the skill installed.

A full audit records the outcome once, in `run-metadata.json`, as `sandbox_controls` and `execution_policy`, after reconnaissance and before any hunter is launched. In a `source-only` run no target-controlled code is executed. Hunters and verifiers are told so, `evidence_basis: "local"` cannot be produced, and a finding proven from source alone can still be `confirmed`. Every other check that needs execution leaves its record `needs_validation`, with the missing control named as the blocker. This never relaxes the rule above: execution needs all five controls.

In full audit mode, toolchain caches (compiler, package, and dependency caches) are shared. The parent populates them once before hunting, in one directory under the output directory, from the toolchain and from dependencies already present locally, copying package and compiler cache contents only and never credential or configuration files, without running any target-controlled build step, and exposes that directory to every sandbox read-only. A target-controlled build never writes to the shared cache; its own build outputs go to the agent's `scratch/`. An agent never copies a toolchain or dependency cache into `scratch/`. When a tool cannot keep its build outputs apart from the shared cache, record the check as blocked. For Go, `GOMODCACHE` is dependency source and may be the shared read-only cache (it is empty for a module with no requirements). `GOCACHE` holds build outputs, so it is not shared: each agent points it at an empty directory in its own `scratch/`, and that is not a blocker.

Use dummy principals, fixtures, and secrets. Do not probe deployed endpoints, external services, shared infrastructure, production identities, other users' data, or live control planes. Do not test availability against a live or shared process, publish artifacts, alter releases, spend paid API quota, or continue beyond the minimum local effect needed to establish a defect. If the decisive fact is outside source or the sandboxed fixture, report it as needing validation.

## Full audit setup

In full audit mode, resolve these values before reconnaissance:

- **Skill directory**: the absolute directory containing this `SKILL.md`.
- **Target**: the absolute repository root under review.
- **Repo name**: a stable repository identifier from the directory or local Git remote.
- **Output directory**: a new writable directory outside the target, defaulting to `~/security-audit-skill/<repo-name>/run-<N>`, where `<N>` is the next unused integer. Use a directory inside the target only when the user explicitly selects it and the parent verifies that version control ignores the whole directory. Otherwise stop and request an external path.
- **Source ref**: the reviewed commit and whether the worktree is dirty. Do not treat unreviewed generated or modified files as another revision.

### Write isolation

The parent creates and is the only writer of shared run files:

- `run-metadata.json`
- `architecture.md`
- `coverage-ledger.json`
- `findings.json`
- `REPORT.md`
- `FINDINGS-DETAIL.md`
- `NEEDS-VALIDATION.md`

Each hunter or verifier receives a unique root under `<output-dir>/agents/<agent-id>/`, with separate `scratch/` and `artifacts/` directories. Canonical agent IDs match `^[a-z0-9][a-z0-9_-]{0,63}$` and must not equal a Windows device name such as `con`, `prn`, `aux`, `nul`, `com1` through `com9`, or `lpt1` through `lpt9`. Lowercase IDs prevent case-fold collisions. The agent and every target-controlled process may write only to `scratch/`; retained `artifacts/` is parent-owned, is never exposed to the sandbox, and is writable only by trusted parent-side promotion code. Agents may not change shared files, target source, retained artifacts, or another agent's directory. Do not use `/tmp` or the host home directory as a writable fallback.

The parent, not the agent, fixes the allowlist before launch. For each hunter or verifier it chooses a small fixed set of generic scratch-relative file names, such as `evidence/check-1.txt` through `evidence/check-4.txt`, and explicit per-file and cumulative byte limits. The agent's prompt carries those names and limits, and the agent writes retained evidence only to those names. Before launching the agent, the parent starts `audit-tool promote -hold` for it with exactly those names, and writes the line to the helper after the agent's sandboxed work has ended. In a `source-only` run no file can be evidence, so the parent declares no evidence names. It still declares the result-file names `result.json` and `result-2.json` and starts the result helper, as the result channel in [HUNTING.md](HUNTING.md#result-channel) requires. A promoted result file is the agent's statement, never evidence, and no check cites it as `artifact`. After the sandbox and all its processes terminate, the parent promotes each allowlisted file separately. Promotion guarantees all of these outcomes:

- it promotes only the names the parent declared before launch;
- it never leaves the agent's `scratch/` and `artifacts/` directories;
- it uses an entry only if it is the same real directory or regular, singly linked file that was inspected before it was opened;
- every file is within the declared per-file and cumulative byte limits;
- the file is unchanged during the copy;
- the destination is created exclusively and never overwritten;
- nothing is retained from a rejected file; and
- it never recursively copies or globs scratch, and never extracts an archive.

`audit-tool promote` is the implementation. The parent uses it and nothing else. If any check is unavailable, cannot be enforced, or fails, discard the scratch entry; if it is decisive evidence, retain `needs_validation` with the exact promotion blocker.

`audit-tool/` is a Go program with no dependencies beyond the standard library, and the only tool this skill needs. Its `promote` command implements the procedure above; `validate-findings`, `validate-ledger`, `ledger`, and `scan-formal` are described where the workflow uses them. A run uses the prebuilt binary `<skill-dir>/bin/audit-tool` and needs no Go toolchain. `<skill-dir>/install.sh` builds that binary for the current machine with Go 1.27 or later, offline; run it once after installing or updating the skill.

Before reconnaissance, and before using the tool in guidance mode, the parent checks the binary against the sources shipped beside it:

```sh
<skill-dir>/bin/audit-tool version
cat <skill-dir>/audit-tool/SOURCE-HASH
```

The two lines must be identical. The check detects a stale or foreign binary, or one built without `install.sh`'s source check; it does not prove that the binary was built from those sources. If the binary is missing or the lines differ, run `<skill-dir>/install.sh` when `go version` reports Go 1.27 or later; otherwise stop and ask the user to run it on a machine of the same operating system and architecture, or to install Go. Never use a binary whose digest differs, and never build the tool into the output directory or an agent directory. The skill directory is never exposed to a sandbox.

Start it for an agent before launching that agent, with exactly the names in the agent's prompt, so that it opens and holds both directories, and write one line to its standard input only after the agent has returned and its sandbox and all its processes have terminated. Every run starts one helper for the result file; a `sandboxed-source-and-local-only` run starts a second one for evidence, with the evidence limits:

```sh
<skill-dir>/bin/audit-tool promote -hold \
  -scratch <output-dir>/agents/<agent-id>/scratch \
  -artifacts <output-dir>/agents/<agent-id>/artifacts \
  -max-file-bytes <N> -max-total-bytes <N> <scratch-relative-path>...
```

The helper never leaves the two held directories, and it uses an entry only if it is the same real directory or regular file it inspected before opening it. That holds only once nothing can write to scratch any more: a process that is still running there can defeat the hard-link check, so the line on standard input is the parent's statement that the sandbox is gone. The scratch and artifacts directories must not be the same or nested. It prints `{"ready":true}` once both directories are held, then one JSON line listing each `promoted` path with its byte count and SHA-256 and each `rejected` path with the reason. Exit status 0 means every declared file was promoted, 1 that at least one was rejected, and 2 that it could not start. Use a rejected file as evidence under no circumstances; its reason is the promotion blocker. A name the agent never wrote is reported rejected as absent; that is not a blocker unless a check relied on the file. The helper reads standard input, so run it as a long-lived process the parent can write one line to (a FIFO or a held pipe). Without a binary that passes the digest check, promotion and both validators are unavailable: do not substitute a copy command, and stop before reconnaissance.

For a reproduced check, record the command, exact test input, sandbox limits, and only the allowlisted environment variable names plus safe non-secret values needed to reproduce it. Never capture or copy the ambient environment, inherited variables, credential values, authentication state, or unrelated host paths. Launch from an empty environment rather than trying to redact one after execution.

The parent writes `run-metadata.json` before reconnaissance, with `sandbox_controls: null` and `execution_policy: "pending"`, and fills both after reconnaissance and before any hunter is launched. It holds at least `run_id`, `repo`, `target`, `source_ref`, `profile`, `scope_paths`, `budget` (null if unset), `reconnaissance` (`"parent"` or `"delegated"`, as [RECONNAISSANCE.md](RECONNAISSANCE.md) defines), `sandbox_controls`, `execution_policy`, selected companion files, prior-run paths, shared-file owners, `process_deviations: []`, `verifier_batches: []`, and `run_status: "in_progress"`. `process_deviations` lists each redelivery ([HUNTING.md](HUNTING.md#result-channel)) as `{"agent_id", "kind": "redelivery", "reason"}`; `verifier_batches` lists each verifier that took several records as `{"agent_id", "phase", "fingerprints"}`. Both validators check these two fields through `-run-metadata`: exactly those keys, `kind` `redelivery`, `phase` 3 or 5, 1 to 10 distinct fingerprints per batch, and no fingerprint in both a Phase 3 and a Phase 5 batch of one agent. `sandbox_controls` is an object of five booleans, `no_external_network`, `empty_allowlisted_environment`, `read_only_target_and_toolchain`, `scratch_only_writes`, and `resource_limits`, each filled from the parent's probe of the host (agent 1d, item 6, names what to probe), which establishes whether the platform enforces that control. A reading agent cannot answer this from the target. `execution_policy` is `"sandboxed-source-and-local-only"` when all five are true and `"source-only"` otherwise; until then it is `"pending"`. Both validators take `-run-metadata <output-dir>/run-metadata.json`, which the workflow requires in a full audit (the tool does not enforce it: omitting the flag skips the gate). The only valid `execution_policy` values are `pending`, `sandboxed-source-and-local-only`, and `source-only`; any other value is an error, so stop and fix the metadata rather than run without the gate. In a `source-only` run `validate-findings` rejects a `confirmed` record with `evidence_basis: "local"` and `validate-ledger` rejects a check with `method: "local"`.

Update metadata only when those facts change; candidate state belongs in the coverage ledger and `findings.json`.

## Full audit planning

The coverage, prior-run, profile, and budget requirements in this section apply only in full audit mode.

### Coverage and prior runs

No one pass is complete. Build a deterministic coverage plan before hunting and update it after every agent result. [RECONNAISSANCE.md](RECONNAISSANCE.md) defines the stable coverage units and [HUNTING.md](HUNTING.md) defines coverage-critic waves. The parent alone updates the ledger, and after seeding it changes unit state only through the `ledger` operations of `audit-tool`.

If prior runs exist, read every compatible `coverage-ledger.json` and `findings.json` before planning the current run:

1. Compare the relevant current source with each prior record and unit. A prior source ref alone is not evidence that a path is unchanged.
2. Carry a prior `confirmed` record into the current candidate set only when its relevant source and conditions are unchanged and its evidence still meets the current contract. Link it to a current ledger unit seeded `planned`, preserve its fingerprint, and exclude only that carried root cause from the hunter. The unit is hunted like any other. In Phase 3 the verifier's re-check is attached with `audit-tool ledger add-check -ledger <output-dir>/coverage-ledger.json -id <coverage_id> -check <file> -fingerprint <fingerprint>`, which moves the unit to `candidate`, and the carried record goes through the current final verification path. Only if the unit is still `planned` at Phase 3 (never assigned) does the parent `assign` it to the verifier and `close` it from a hunter-shaped result built from the verifier's check.
3. When relevant source for a prior `confirmed` record changed, create a current planned revalidation unit. Do not put that record on the hunter exclusion list. It remains confirmed only if current independent validation establishes the current path and result.
4. Make prior `needs_validation`, `deferred`, `blocked`, `out_of_scope`, and any changed-source unit current work. A still-external `needs_validation` record may be carried only after the current source trace is checked and linked by fingerprint to a current `planned` unit, which is hunted like any other; the Phase 3 verifier's re-check is attached with `add-check -fingerprint` as above, and the record keeps the unresolved blocker. These prior states never suppress a current unit.
5. A prior same-source covered unit may inform priority, but it remains visible in the current ledger. A prior `rejected` record suppresses only the unchanged failed claim, not coverage of its unit; changed evidence creates current work.
6. Read the prior profile and scope. A prior `quick` or scoped ledger contributes only its recorded evidence and gaps, never an implied "rest is fine."

If no prior ledger exists, say so in the final coverage statement. Never imply that one run exhausts the target.

### Run profiles and scope

During full audit setup, pick a profile from the user's request or propose one from the target's size and stakes. Record it in `run-metadata.json` (`profile`, `scope_paths`) and state it in the report. The default is `standard`.

- **`quick`** — a bounded pass for small targets, re-runs, or a fast first look. Coarsen ledger units to surface × boundary × attack class (subsystem uses the fixed canonical `profile/quick/all-in-scope-subsystems` identifier), run exactly one hunter wave followed by exactly one final coverage-critic pass, and use one fresh verifier per candidate, or per batch as Phase 3 allows, for both candidate validation and final record verification, plus one further fresh verifier for each record that verifier promotes to `confirmed` or materially changes (see Phase 3 in [VALIDATION-AND-REPORTING.md](VALIDATION-AND-REPORTING.md)). Do not launch a follow-up hunter wave: record the critic's accepted discoveries and reassignments as `deferred`.
- **`standard`** — the workflow as written. The Phase 3 verifier also performs the Phase 5 record checks; only a `confirmed` record with severity `high` or `critical`, or with `evidence_basis: "source"`, gets a separate fresh Phase 5 verifier. In every profile, a record that the Phase 3 verifier promotes to `confirmed` or materially changes goes to one further fresh verifier before it is final.
- **`deep`** — for high-stakes or large targets. Split ledger units per subsystem and lifecycle mode, run critic waves to a clean pass, keep candidate validation and final record verification as separate fresh agents for every record, and give `prior_covered_same_source` units an independent second pass.

A **scoped run** audits a subset: named paths, one subsystem, one companion domain, or the diff between two source refs. Seed ledger units only for in-scope surfaces and record everything else as `out_of_scope` — never as `covered`. A scoped or `quick` run must present itself as partial coverage.

Profiles change breadth and redundancy, never the evidence bar. Do not scale away the candidate gate, the source/local execution boundary, `needs_validation` discipline, schema validation, or independent verification of `confirmed` records.

#### Cost budget

The ledger makes spend countable: one unit is roughly one hunter assignment, and one surviving candidate is one verifier assignment (in `quick` and `standard`, one verifier may take up to 10 candidates, as Phase 3 in [VALIDATION-AND-REPORTING.md](VALIDATION-AND-REPORTING.md) allows), plus a second for every record in `deep`, for each `confirmed` record in `standard` that is `high`, `critical`, or source-basis, and, in every profile, for each record the Phase 3 verifier promotes to `confirmed` or materially changes. When the user sets a budget — or the parent proposes one for a large target — record `budget` in `run-metadata.json` as a maximum number of agent invocations across all phases.

Apply the strict budget gate before launching any reconnaissance agent. Reserve the reconnaissance calls it will delegate (four by default, none when the parent does reconnaissance), one final post-wave critic for `quick` or one post-wave plus one distinct final-clean critic for `standard`/`deep`, and at least one verifier call. Add focused reconnaissance only after repeating this gate for each extra call. If the requested budget cannot fund that minimum, launch no agent: ask for a larger budget, narrower scope, or different profile. If the request remains unchanged, set `run_status: "incomplete"` with `incomplete_reason: "budget_cannot_fund_reconnaissance_and_reserves"` and report that no audit pass ran.

Spend it in this order:

1. Count every delegated reconnaissance call, every post-wave critic, and the separate final-clean critic as agent invocations.
2. **Reserve critics and validation before hunting.** For `quick`, reserve its one post-wave final critic. Before every `standard` or `deep` hunter wave, reserve one immediate post-wave critic plus one distinct final-clean critic. Also reserve verifier cost from the profile (1 agent per expected candidate in `quick`, 2 per expected candidate in `deep`, and in `standard` 1 per expected candidate plus 1 per expected `confirmed` record that is `high`, `critical`, or source-basis; in every profile add 1 per expected promotion or material change. Use the 30% of the balance after critic reservation only when no candidate count can be estimated). Never assign hunters into either reserve.
3. Assign hunters to units in priority order until the hunting allowance is spent. Spend the reserved post-wave critic immediately after that wave; keep the final-clean and validation reserves intact.
4. Before a later wave, reserve its new post-wave critic again. If the remaining budget cannot cover the required critic calls and validation reserve, launch no hunters from that wave, mark its planned units `deferred` with reason `budget_cannot_reserve_critics_and_validation`, and use the retained final-clean critic to record the resulting gap.

Before wave 1, update the pre-recon estimate with seeded units, implied hunter count, mandatory critic calls, validation reserve, and whether the remaining budget covers the plan. If it clearly cannot, say so and propose either a tighter scope or a coarser profile instead of silently thinning evidence. If later facts consume the required final-critic reserve, launch no hunters, mark all planned work deferred, set the run incomplete with reason `critic_budget_exhausted`, and make no complete-coverage claim.

A strict total-agent budget can still be exceeded by an unexpectedly large candidate set or by a material Phase 5 replacement that needs another independent verifier. If the remaining budget cannot validate every candidate, stop hunting, validate candidates in fingerprint order while the budget permits, and set `run_status: "incomplete"` plus `incomplete_reason: "validation_budget_exhausted"`. Keep each unvalidated fingerprint linked to a `candidate` ledger unit and give that unit the unresolved reason with `audit-tool ledger annotate -id <coverage_id> -unresolved validation_budget_exhausted -ledger <output-dir>/coverage-ledger.json`. Do not put an unvalidated candidate in `findings.json`, relabel it `needs_validation`, or report the run as complete. Phase 6 may produce a partial report only if its first section states that candidate validation is incomplete and lists the affected fingerprints and units. Never exceed a user-set strict budget silently.

## Core principles

### Require a boundary and result

For every candidate, name the lower-trust principal, accepted input or action, intended control, crossed boundary, affected principal or resource, and concrete observed or owner-observable result. Do not elevate a missing best practice, guessed deployment behavior, generic parser crash, or self-impact into a security finding.

### Use bounded local evidence

Static analysis establishes the source path. Sandboxed local tests resolve behavior when all execution controls are available: a minimal function harness, existing unit test, small parser fixture, dummy-tenant integration test, locally rendered configuration, or bounded isolated-loopback client. Stop at a wrong return value, unauthorized dummy record, sanitizer finding, policy difference, or other minimum effect. A model check or a machine-checked proof is evidence about a model: it supports a verdict only together with the replay or conformance evidence that [FORMAL-MODELS-AND-PROOFS.md](FORMAL-MODELS-AND-PROOFS.md) requires. Do not extend the local check beyond the minimum boundary result or produce persistence, post-fault, or concealment material.

A `confirmed` record states its evidence basis. `evidence_basis: "local"` rests on a bounded local reproduction (`execution`). `evidence_basis: "source"` rests on a `source_proof` and is allowed only when the boundary result follows from repository source with no runtime, configuration, deployment, or environment fact left open. Each such fact that could have prevented the result is listed in `runtime_facts_ruled_out` with the source location that rules it out. Any fact source does not rule out makes the record `needs_validation`. A model counterexample or an accepted proof is not a source proof by itself.

### Respect source visibility

Deployment controls, proxy behavior, provider settings, browser headers, identity policy, broker ACLs, packaging, and topology are real controls. If they are required and absent from the repository, do not assume either presence or absence. Use `needs_validation` with the exact missing fact and a safe owner-observed or local plan.

### Separate priority from certainty

Only `confirmed` records receive severity, and each states whether it rests on local or source evidence. Likelihood and impact must reflect the demonstrated conditions and result; overall severity cannot exceed demonstrated impact. `needs_validation` means a specific source-grounded boundary hypothesis is blocked, not a low-confidence confirmed vulnerability, and it has no severity.

Calibrate overall severity with these anchors:

- **critical** — an unauthenticated actor gains code execution, full data-store access, or takeover of arbitrary accounts.
- **high** — an actor fully defeats an explicit security control with real consequences: authentication bypass, cross-tenant read or write, stored script execution affecting other users, authenticated code execution, or an unauthenticated remote stop of a shared service.
- **medium** — a real boundary violation with limited blast radius, uncommon preconditions, or consequences confined to a narrow resource set.
- **low** — disclosure of non-secret internals, or an effect requiring sustained effort for minimal gain.
- **informational** — a confirmed but minimal-impact observation, useful mainly as a prerequisite inside a larger finding.

The high/medium discriminator: does the demonstrated result fully defeat an explicit control for an action with real consequences, or only weaken it? If you cannot state the concrete damage, the severity is lower than it feels.

### Recommend the smallest effective source fix

For each confirmed finding, identify the invariant the code must enforce and the narrowest source change that enforces it at the last trusted decision point. Prefer specific repository-relative changes and regression tests over generic hardening advice. The audit describes fixes; it does not modify target source.

## Full audit workflow

In full audit mode, follow all six phases in order:

1. **Reconnaissance** — map the source, trust boundaries, local build paths, companion selections, prior evidence, and initial deterministic coverage ledger with [RECONNAISSANCE.md](RECONNAISSANCE.md).
2. **Coverage-led hunting waves** — assign isolated hunters from the ledger and collect structured candidate results with [HUNTING.md](HUNTING.md), [ATTACK-CLASSES.md](ATTACK-CLASSES.md), and the selected domain companions.
3. **Candidate validation** — consolidate fingerprints and give every candidate to a fresh source verifier as defined in [VALIDATION-AND-REPORTING.md](VALIDATION-AND-REPORTING.md).
4. **Structured output** — write all final `confirmed`, `needs_validation`, and `rejected` records to `findings.json`; validate it with `report-schema.json` and `audit-tool validate-findings -run-metadata <output-dir>/run-metadata.json`, and validate the coverage claim with `audit-tool validate-ledger -run-metadata <output-dir>/run-metadata.json`.
5. **Independent record verification** — verify final source claims with the number of fresh passes the profile sets, and reconcile corrections or state changes.
6. **Target-neutral report** — derive `REPORT.md`, `FINDINGS-DETAIL.md`, and `NEEDS-VALIDATION.md` from the final records, with no live-probe instructions.

Do not end the run before one of exactly two terminal states: (a) all Phase 6 artifacts are written and both validators pass, or (b) `run_status: "incomplete"` is recorded with its exact reason and the gap is disclosed in the report. Never stop mid-phase.

## Anti-patterns

1. Checklist deviations presented as vulnerabilities.
2. Defense-in-depth advice with no reachable boundary violation.
3. Live or shared-environment testing where bounded local evidence is insufficient.
4. Guessing provider, proxy, browser, identity, or deployment behavior not present in source.
5. Treating intended same-principal authority or self-impact as a cross-boundary result.
6. Reporting a model counterexample that was never replayed on the implementation, or closing a unit on a clean model check or an accepted proof alone.
7. Reporting a parser or runtime effect stronger than the observed effect.
8. Emitting prose-only hunter results that cannot be deduplicated or verified.
9. Re-reporting carried same-source prior confirmed records or using them as exemplars that anchor the hunt.
10. Assigning severity to `needs_validation` records.
11. Writing the report before independent verification or letting prose and JSON disagree.
12. Confirming from source while a configuration, deployment, input-dependent, or environment fact is still open.
