# Reconnaissance

### Phase 1: Map the source and plan coverage

The parent initializes `run-metadata.json` with `sandbox_controls: null` and `execution_policy: "pending"`, applies the strict pre-reconnaissance budget gate in `SKILL.md`, then creates agent scratch roots and the shared ledger before hunting. If the gate fails, record the incomplete status in metadata and launch no reconnaissance agent. Reconnaissance reads the target and locally available build/configuration state only. It does not contact deployed endpoints, external identity providers, registries, brokers, cloud APIs, or other shared services.

Launch several `research` agents in parallel. They return structured facts to the parent and do not write files.

When the target is small enough for the parent to read the relevant source itself (as a guide, under about 20,000 lines in scope, counting non-test, non-fixture source and documentation files in scope and not tests, golden fixtures, generated files, or schema copies, or a scoped run), the parent may answer the four prompts below itself in one pass instead of delegating. It still produces the same outputs: `architecture.md`, the seeded ledger, and the sandbox and promotion capability results of Agent 1d items 6 and 7 (the parent's own host probe), including `sandbox_controls`. Record `reconnaissance: "parent"` in `run-metadata.json` in that case, and `reconnaissance: "delegated"` otherwise.

**Agent 1a: Product, stack, and local operation**

```text
Read the target at <target>. Do not use network access. Return:
1. Product type, users, operators, and ordinary trust-sensitive actions.
2. Languages, frameworks, build system, runtimes, and locally visible deployment models.
3. Repository-relative entry points and subsystem boundaries.
4. Exact build and test commands that could run offline with local dependencies, their expected write locations, and the target-controlled inputs they process. Do not run them during reconnaissance.
5. Comparable software or protocol visible from local documentation and dependencies. If no useful comparison is source-grounded, say so.
6. Missing local toolchains or runtime facts that limit bounded execution.
7. Formal artifacts: specifications, model-checker configurations, proofs, and proof-project files, the security or correctness claim each is cited for, and the command and job that checks each. Do not build or check them during reconnaissance. The parent may add the output of the read-only `<skill-dir>/bin/audit-tool scan-formal <target>` as leads.
Return only source facts with repository-relative file:line references.
```

**Agent 1b: Principals, authority, and controls**

```text
Read all source that establishes identity, authorization, isolation, and privilege. Map:
1. Each lower-trust principal and the actions it has by design.
2. Authentication or peer identity at each entry surface.
3. Per-resource authorization and tenant/owner scope.
4. Process, browser, workload, CI, plugin, model/tool, device, or local-IPC authority.
5. Privilege changes, confirmation, revocation, recovery, and fallback paths.
6. Which controls are source-visible and which depend on an unobserved deployment fact.
Return trust boundaries and control locations with repository-relative file:line references. Do not infer live reachability.
```

**Agent 1c: Entry surfaces, copies, and sinks**

```text
Inventory every source-visible place external or lower-trust input enters:
- HTTP/browser, RPC/message/protocol, files/archive/document, CLI/env/config, plugins/dependencies/CI, cloud events/IAM selectors, model context/tool arguments, mobile/deep-link/webview, and local IPC.
For each surface, follow major transformations, stored or derived copies, and security-relevant sinks. Record source-visible limits and parallel paths to the same effect.
Return repository-relative paths and line numbers. Be complete, but do not execute or send inputs.
```

**Agent 1d: Local execution and deployment visibility**

```text
Read tests, build definitions, manifests, packaging, and maintained environment overlays. Return:
1. Small offline tests or existing fixtures that could validate trust boundaries with dummy data inside the required OS-enforced sandbox.
2. Processes that could use an isolated loopback network namespace without external or shared dependencies.
3. Commands that would fetch dependencies, publish artifacts, contact paid/provider APIs, or affect shared state; mark them prohibited for this run. A proof or model check that resolves dependencies or downloads a build cache is one of them.
4. Deployed controls and attachments that source cannot establish and therefore require needs_validation if decisive.
5. The final active source path for each deployment mode only where the repository selects it deterministically.
6. For each control, the parent-side probe of the host that shows whether the platform enforces it (on Linux, `<skill-dir>/sandbox/linux-bwrap.sh selftest`, whose JSON gives all five; elsewhere, for example `sandbox-exec`, `ulimit -v`, `ulimit -m`); the parent chooses and runs these host probes itself, and a research agent that only reads the target does not answer item 6. Nothing the agent returns becomes a command the parent runs. The controls: no external network (`no_external_network`), an empty allowlisted environment (`empty_allowlisted_environment`), read-only target and toolchain mounts (`read_only_target_and_toolchain`), scratch-only writes (`scratch_only_writes`), and explicit CPU, memory, process, file-size, disk, and wall-clock limits (`resource_limits`). Missing controls block target-controlled execution.
7. Whether trusted parent-side code can promote predeclared scratch files with path-confined no-follow descriptor traversal, nonblocking regular-file checks, no-follow traversal of every destination parent, exclusive regular-file destination creation, and explicit per-file and cumulative size bounds. Missing promotion controls block use of scratch files as evidence. `audit-tool promote` provides the procedure.
```

After reconnaissance and before any hunter is launched, the parent copies the five probe results of item 6 into `sandbox_controls` in `run-metadata.json` and replaces `"pending"` in `execution_policy` with `"sandboxed-source-and-local-only"` only when all five are true, otherwise with `"source-only"`. A `source-only` run executes no target-controlled code: it tells every hunter and verifier so, produces no `evidence_basis: "local"` record, may still confirm a finding proven from source alone, and leaves every other check that needs execution as `needs_validation` naming the missing control. Item 6 never loosens the rule that execution needs all five controls.

Add focused reconnaissance agents for materially distinct deployment modes or subsystems that these four do not map. Do not silently omit them: if the budget gate in `SKILL.md` blocks a focused agent, launch nothing for it, seed the unmapped area as a `deferred` ledger unit with reason `budget_cannot_fund_focused_reconnaissance`, and disclose the gap in the report. Use `budget_cannot_reserve_critics_and_validation` only for units a hunter wave cannot reach for that reason, and `hunter_result_discarded` for a unit whose hunter result was discarded as malformed when the budget allows no re-run.

## Prior-run input

Before selecting work, the parent reads every available prior `coverage-ledger.json` and `findings.json` for the same repo:

- Compare the source locations, controls, conditions, and source-derived identity for every prior record and unit against the current source.
- Carry an unchanged prior `confirmed` record into the current candidate set, with the same fingerprint, only when its relevant source, conditions, and qualifying evidence still apply. Link it to a current `planned` unit with `prior_status: "prior_confirmed_same_source"` and put only that root cause on the hunter exclusion list. The unit is hunted like any other. In Phase 3 the verifier's re-check is attached with `audit-tool ledger add-check -ledger <output-dir>/coverage-ledger.json -id <coverage_id> -check <file> -fingerprint <fingerprint>`, which moves the unit to `candidate` with the carried fingerprint. Only if the unit is still `planned` at Phase 3 (never assigned) does the parent `assign` it to the verifier and `close` it from a hunter-shaped result built from the verifier's check, with disposition `candidate`.
- Build a current planned `prior_confirmed_changed_source` revalidation unit when any relevant source or condition changed. Do not exclude that root cause from hunting or assume the prior verdict still applies.
- Build current work units for every prior `needs_validation`, `deferred`, `blocked`, `out_of_scope`, and changed-source unit. These states are priority input, never deduplication or suppression keys.
- Carry a still-blocked prior `needs_validation` record with the same fingerprint only after current source supports its trace. Link it to a current `planned` unit with `prior_status: "prior_needs_validation"`; the record keeps the unresolved blocker. The unit is hunted like any other, and the Phase 3 verifier's re-check is attached with `add-check -fingerprint <fingerprint>` exactly as for a carried confirmed record. Include the record in final verification.
- Treat prior rejected records as stale claims unless current evidence changes the failed trace or missing condition. An unchanged rejection suppresses only that exact claim, not review of the coverage unit.
- Record missing or incompatible ledgers instead of treating them as empty coverage.

State paths and source refs used in `run-metadata.json`. Summarize only the coverage consequences in `architecture.md`.

## Architecture summary and companion selection

The parent synthesizes `<output-dir>/architecture.md`, with a hard cap of about 1,000 words. Include:

1. Product, principals, normal authority, and protected resources.
2. The comparable-software baseline from Agent 1a, when one is source-grounded: what security trade-offs the comparable accepts. Use it to calibrate effort and severity, never to dismiss a demonstrated finding; if the comparable shares a defect pattern that has mattered in practice, that strengthens the finding. Omit this line when no meaningful comparable exists.
3. Tech stack, source-visible deployment paths, and offline build/test limits.
4. Entry surfaces and the important source-to-sink or lifecycle paths.
5. Trust boundaries and the strongest source-visible control on each.
6. Repository-relative starting paths.
7. Prior coverage gaps, changed-source and blocked revalidation targets, and same-source confirmed exclusions.
8. A short companion-selection summary derived from [ATTACK-CLASSES.md](ATTACK-CLASSES.md): selected files and the source-visible boundaries that require them.

Keep the assignment-level ordinary block, selected companion blocks, and excluded blocks with reasons in each ledger unit, not in `architecture.md`. This keeps the architecture cap valid for large runs and makes the exact hunter prompt map machine-checkable.

Do not select a companion file merely because the language or dependency name appears. Select it because reconnaissance found the trust-sensitive boundary described by its `When to use this file` section. Do not exclude a visible boundary just because another agent will review a related class.

## Deterministic coverage ledger

The parent writes `<output-dir>/coverage-ledger.json` as a top-level JSON array. Derive one unit for every material combination of entry surface, trust boundary, subsystem, and applicable ordinary or companion attack class at the granularity the run profile sets (`quick` uses one all-in-scope subsystem identity; `deep` adds lifecycle modes). For a scoped run, seed in-scope surfaces for assignment and retain discovered excluded surfaces as `out_of_scope` units so later full runs can turn them into current work.

Each dimension has a human label and a stable source-derived value in `canonical_refs`. Use the same canonical reference for the same source object across runs even if its display label changes. Suitable references include a repository-relative entry path plus exported scope, a route or message identity defined in source, the source control that defines a boundary, a repository package path, and the exact attack-class block reference. For a workflow unit whose surface is a Markdown section, `FILE.md#Heading` (the heading text as written) is an acceptable source-derived reference. A block reference is `FILE.md#` plus the exact class name as written in bold or as a heading in that file — a stable identifier matched against the file text, not a rendered HTML anchor. For companion section blocks, use the heading text before any parenthetical qualifier (for example `Core discipline`). Do not derive references by lowercasing or slugging display labels.

Derive `coverage_id` without lossy slugs:

1. Require every reference to be ASCII: printable characters, spaces allowed inside, none at either end, at most 1024 bytes as written. Write ASCII characters literally. Write a character outside ASCII as the `%XX` escapes of its UTF-8 bytes in uppercase hex, and a literal `%` as `%25`. The validator rejects an escape of any ASCII byte (`%2E`, `%2F`, `%41`, `%20`), every other `%`, and any non-ASCII byte, so each reference has exactly one spelling. The same rule holds for block references (at most 4096 bytes as written) and for repository- and output-relative paths (at most 4096 bytes as written) anywhere in the ledger. A path is also rejected when a segment, decoded, is empty, `.`, or `..`, holds a backslash or colon, ends in a dot or space, or names a Windows device (`CON`, `NUL`, `COM1` to `COM9`, `LPT1` to `LPT9`, the superscript forms `COM¹` to `LPT³`, with or without an extension); a path that starts with `/` or `~` is rejected too.
2. Percent-encode the reference once more with RFC 3986 rules: leave only `A-Z a-z 0-9 - . _ ~` unescaped and use uppercase `%HH` for every other byte, so a `%` already in the reference becomes `%25`.
3. Join encoded `surface`, `boundary`, `subsystem`, and `attack_class` references with `::`; append encoded `lifecycle` when present.

Use the fixed canonical value `profile/quick/all-in-scope-subsystems` for the quick profile's coarsened subsystem dimension. Do not include wave number, agent, verdict, severity, or line number in a reference or ID. Sort units lexicographically by `coverage_id` before each assignment. Fail on every duplicate ID. If duplicate IDs have different semantic fields, treat that as a canonical identity collision; never merge or silently overwrite them. The validator also rejects one semantic tuple represented by different canonical references.

Each unit records:

```json
{
  "coverage_id": "...",
  "canonical_refs": {
    "surface": "src/router.ts#POST /users/:id",
    "boundary": "src/authz.ts#requireOwner",
    "subsystem": "packages/api",
    "attack_class": "ATTACK-CLASSES.md#Access control"
  },
  "surface": "...",
  "boundary": "...",
  "subsystem": "...",
  "attack_class": "...",
  "starting_paths": ["repo/relative/path"],
  "ordinary_attack_class_block": "ATTACK-CLASSES.md#Access control",
  "selected_companion_blocks": ["FILE.md#section"],
  "excluded_blocks": [{"block": "FILE.md#section", "reason": "..."}],
  "prior_status": "new|prior_confirmed_same_source|prior_confirmed_changed_source|prior_needs_validation|prior_deferred|prior_blocked|prior_out_of_scope|prior_covered_same_source|prior_covered_changed_source|prior_rejected_claim_changed|none",
  "attempts": [],
  "wave": 1,
  "status": "planned",
  "agent_id": null,
  "reviewed_paths": [],
  "local_checks": [],
  "result_fingerprints": [],
  "unresolved": []
}
```

When `lifecycle` is material, add both `canonical_refs.lifecycle` and a human `lifecycle` field. `ordinary_attack_class_block` is null only when no ordinary block applies. The selected companion list includes each applicable class plus its companion `Core discipline`, `Universal moves`, and `Validation rules`; `excluded_blocks` records each block of the selected companion files that the unit does not use, and each companion file excluded after consideration (one entry for the file), each with the source fact that excludes it. It does not list every block of every file; an empty list is valid only when the unit uses every block of its selected companions and no companion was considered and excluded.

`wave` is 1 for units seeded before the first hunter wave. A unit a critic adds later starts at the number of the wave that will hunt it, the wave after the one the critic reviewed (so 2 after the first critic). The parent may add bookkeeping fields but keeps the semantic fields above stable. In `prior_status`, `new` marks a surface first seen in this run when compatible prior ledgers exist; `none` marks a unit seeded when no compatible prior ledger is available. Prior `deferred`, `blocked`, `out_of_scope`, and changed-source units initialize as current `planned` work when now in scope. A prior same-source covered unit remains visible in the current ledger; assign changed source, important lifecycle paths, and exact conflicts first, then use the coverage critic to decide whether it needs another pass.

`attempts` is an append-only archive for evidence-bearing assignments that a coverage critic reopens. Before reassignment, the `ledger reopen` operation appends the prior unit's exact `wave`, `status`, `agent_id`, `reviewed_paths`, `local_checks`, `result_fingerprints`, and `unresolved`, plus the critic's source-backed `reassignment_reason`. Only `blocked`, `covered`, and `candidate` states can be archived. Archived attempts retain the same state and evidence invariants as live units, use strictly increasing waves below the current wave, and retain their producing owners and artifacts. The next assignment increments `wave`, uses a fresh owner, and starts with empty live evidence. If the profile or budget prevents another assignment, increment `wave` and use live `deferred` state with null owner, empty evidence, and the stop reason. Never copy an archived owner's checks or artifacts into the live state. A later live terminal state contains only the new attempt's evidence.

An archived attempt is immutable except for one append: an independently owned verifier check may be added to an archived attempt whose `status` is `candidate`, with `audit-tool ledger add-check -ledger <output-dir>/coverage-ledger.json -id <coverage_id> -wave <n> -check <file>`. The check owner must not be the attempt's own assignment owner, and must not be an assignment owner or check owner of any other attempt or of the live state. The attempt's `reviewed_paths` stays the union of its checks' paths. A critic may reopen a unit that already carries verifier checks; those verifiers count as participants of the archived attempt and can own nothing else in the unit.

Enforce this state table exactly:

| Status | Unit `agent_id` | `reviewed_paths` / `local_checks` | `result_fingerprints` | `unresolved` |
|---|---|---|---|---|
| `planned` | null | empty | empty | empty |
| `not_applicable`, `out_of_scope`, `deferred` | null | empty | empty | nonempty reason |
| `in_progress` | canonical owner | empty | empty | empty |
| `blocked` | canonical owner | both nonempty owned partial evidence | empty | nonempty blocker |
| `covered` | canonical owner | both nonempty | empty | empty |
| `candidate` | canonical owner | both nonempty | nonempty | optional |

After seeding, the parent changes unit state only through `audit-tool ledger <operation> -ledger <output-dir>/coverage-ledger.json`, which applies one legal transition, validates the result, and replaces the file atomically or refuses and leaves it untouched:

- `assign -id <coverage_id> -agent <agent_id>`: `planned` to `in_progress` with that owner.
- `close -id <coverage_id> -result <file>`: `in_progress` to `covered`, `candidate`, or `blocked`, copying that unit's evidence from the hunter's structured result. It refuses a check not owned by the unit's assignment owner, and a `local` check whose artifact is not an existing regular file, reached through no symlink, below the directory that holds the ledger.
- `add-check -id <coverage_id> -check <file> [-wave <n> | -fingerprint <fp>]`: appends a verifier check to a live `candidate` unit, or with `-wave` to the archived `candidate` attempt of that wave. It refuses a check owned by the unit's assignment owner (or, with `-wave`, by a participant of another attempt), a check identical to one already present, and a `local` check whose artifact is missing as above. With `-fingerprint` it also takes a live `covered` or `blocked` unit: it adds the fingerprint if absent and sets the status to `candidate`, which is how a verifier attaches a carried prior record or a newly identified root cause to a unit that was already hunted.
- `reopen -id <coverage_id> -reason <text>`: archives a live `covered`, `candidate`, or `blocked` state in `attempts`, increments `wave`, and returns the unit to `planned`.
- `defer -id <coverage_id> -reason <text>`: `planned` to `deferred` with that reason.
- `undefer -id <coverage_id>`: `deferred` back to `planned`, and clears `unresolved`. Use it when a deferred unit becomes current work: a critic reassigns it, or budget that was missing is available again.
- `unassign -id <coverage_id>`: `in_progress` back to `planned` with no owner, for a failed or malformed hunter result.
- `annotate -id <coverage_id> -unresolved <text>`: appends a reason, such as `validation_budget_exhausted`, to the `unresolved` list of a live `candidate` unit if it is absent.

Operations on one ledger do not run concurrently. Each takes an exclusive lock for its whole read-modify-write by creating `<ledger file>.lock` (mode 0600) beside the ledger, and removes it on every exit path. If the lock file already exists, the operation refuses with exit status 1 and says that another ledger operation is running; run the operations one after the other. A lock left by a killed process can be removed by hand once no operation is running. `close` and `add-check` look a local check's artifact up under its decoded name: the recorded `agents/<id>/artifacts/caf%C3%A9.txt` is the file `café.txt` beside the ledger.

Only the two validators, `validate-findings` and `validate-ledger`, read `-run-metadata`; no `ledger` operation does, so `close` and `add-check` do not refuse a `local` check in a `source-only` run, and no operation removes one once added. In a `source-only` run the parent therefore never passes a hunter or verifier result that has a `method: "local"` check: it treats that result as malformed. The parent also copies the ledger before each operation, so it can restore the file if a bad check gets in. Hand-edit only to seed new units and to set bookkeeping fields the tool does not manage, then run `validate-ledger`.

Canonical agent IDs match `^[a-z0-9][a-z0-9_-]{0,63}$` and are not Windows device names. Lowercase is mandatory, so one ledger cannot contain case-fold aliases. The unit `agent_id` records the assignment owner. Every check records its own `agent_id` and nonempty `reviewed_paths`; the unit-level `reviewed_paths` is exactly their union. A source-only check uses `artifact: null`. A local check requires a regular file promoted only by trusted parent-side code under exactly `agents/<check.agent_id>/artifacts/`. This lets hunter and verifier checks coexist in one unit. Scratch paths, output-root files, symlinks, special files, and another check owner's artifacts are not evidence.

The ledger is the coverage claim. An architecture summary, agent count, or generic "auth reviewed" sentence is not coverage evidence. Phase 2 closes units only from the paths and checks in a hunter's structured result.

Run `<skill-dir>/bin/audit-tool validate-ledger -run-metadata <output-dir>/run-metadata.json <output-dir>/coverage-ledger.json` after seeding (the workflow requires `-run-metadata` on every validator call; the tool does not enforce it, since omitting the flag or the `execution_policy` field leaves the source-only gate off, so the parent passes it and records `execution_policy`; a value other than `pending`, `sandboxed-source-and-local-only`, or `source-only` is an error), after every hand edit, and before Phase 6; every `ledger` operation validates the file before and after its transition. The validator also rejects a ledger that repeats an object key anywhere, and the `ledger` operations do the same for a hunter result or check file. A `wave` is written as plain decimal digits of at most 2^53-1 (`2`, not `2.0`, `2e0`, or `+2`). Every prose field (surfaces, boundaries, reasons, invariants, results) follows the prose rule in [Phase 4 of VALIDATION-AND-REPORTING.md](VALIDATION-AND-REPORTING.md#phase-4-write-and-validate-findingsjson), at most 4096 characters with no white space at either end. The validator rejects input beyond 5 MiB, 64 nesting levels, 10,000 units, 1,000 entries in a nested collection, or 500,000 traversed values, and caps reported validation errors at 100. In practice the 5 MiB byte limit holds roughly 2,000-5,000 realistic units, so it binds before the 10,000-unit cap. Fix every error before assigning work or making a coverage claim.
