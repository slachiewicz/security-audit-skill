# Vulnerability Hunting

### Phase 2: Run coverage-led hunting waves

The parent assigns `planned` ledger units to `general` agents. Use enough focused hunters to cover the units without combining unrelated boundaries. One hunter may own closely related units in one subsystem; no unit may be silently unassigned because of an agent-count limit — a unit the budget cannot reach is explicitly `deferred` with reason `budget_cannot_reserve_critics_and_validation`.

When a budget or profile caps hunter count, assign units in priority order and record the ordering rationale in the ledger. Rank by: (1) unauthenticated or lowest-trust entry surfaces before authenticated ones; (2) boundaries protecting the most valuable resources (credentials, cross-tenant data, code execution, release authority); (3) prior-run gaps, revalidation targets, and changed source before same-source re-passes; (4) units whose class historically yields confirmed findings for this target type over speculative ones. Ties break lexicographically by `coverage_id` so runs stay deterministic.

Before launch, the parent creates each agent's `scratch/` and parent-owned `artifacts/` directories and runs `audit-tool ledger assign -ledger <output-dir>/coverage-ledger.json -id <coverage_id> -agent <agent_id>` for each assigned unit, which sets `in_progress` and a canonical lowercase `agent_id` and creates nothing on disk. It also fixes the agent's retained-file allowlist and starts `audit-tool promote -hold` for that agent as `SKILL.md` describes under Write isolation. Hunters read source and parent-provided context, write only to their unique `scratch/`, and deliver one structured result through the result channel below. They never write retained artifacts or edit target source, `architecture.md`, `coverage-ledger.json`, `findings.json`, or another agent's files.

## Required hunter prompt

Every hunter prompt contains these parts in this order:

1. A two-sentence role preamble: the hunter's goal is to find source-grounded security invariant failures in its assigned units, and it must deliver exactly one JSON object matching the structured-result contract at the end of this prompt through the result channel.
2. `architecture.md` verbatim.
3. Assigned coverage IDs, subsystem, boundary, repository-relative starting paths, and each unit's assignment block map from `coverage-ledger.json`.
4. The exact selected blocks, copied verbatim: each selected ordinary attack-class block from `ATTACK-CLASSES.md`, and from each selected companion its `Core discipline`, each chosen attack-class subsection, `Universal moves`, and `Validation rules`. Ordinary blocks are self-contained and carry no companion-style `Core discipline`, `Universal moves`, or `Validation rules` sections. Do not send block or companion names alone.
5. Explicit excluded ordinary and companion blocks with a reason for each exclusion.
6. The core hunting method below.
7. The core validation rules below.
8. Carried same-source prior confirmed exclusions, each limited to fingerprint, title, and root cause, plus peer-owned current coverage IDs that this hunter must not duplicate. Any other prior record the parent linked to an assigned unit, with its fingerprint, for `prior_record_status`.
9. The run's `execution_policy` and, for `source-only`, each missing sandbox control, with the instruction to execute no target code in that case. The unique scratch/artifact paths, safe agent ID, the predeclared scratch-relative file names the parent will promote (generic slots such as `evidence/check-1.txt`) and the per-file and cumulative promotion byte limits (in a `source-only` run, instead a statement that no evidence file is promoted), the result channel (write the result to scratch-relative `result.json` within 1048576 bytes, end with exactly the `result_file` message, and never paste the result), and the structured-result contract, including the Structured hunter result block below and the `confirmed` branches (one per evidence basis) and the `needs_validation` branch of `report-schema.json` copied verbatim.

The prompt may be a parent-owned file instead of inline Task text. The parent builds it by extracting the text verbatim (a script is fine), keeps it outside every agent directory and sandbox, and sends a Task prompt with the two-sentence role preamble and an instruction to read that file first, before anything else. The verbatim requirement above then applies to the file. The same holds for verifier and critic prompts.

A prompt may select several companion blocks when the same path crosses several domains. Keep their constraints together. Scope is the hunter's coverage obligation, not permission to duplicate excluded work. If an unexpected different boundary appears, return it under `uncovered` so the parent creates a stable ledger unit and assigns it in the next wave. An `uncovered` entry from a result the parent discarded may still seed a unit, but only after the parent checks the entry against source; record it with the discarded result as its origin.

#### Core hunting method — include in every hunter prompt

```text
## Defensive vulnerability-finding method

Your goal is to find source-grounded security invariant failures and the smallest fix,
not to expand harm beyond the boundary result. Stay within source review and bounded local execution.
Do not contact deployed endpoints, provider APIs, registries, identity systems,
message brokers, shared services, or other users. Use local dummy data only.

READ THE CODE AT DEPTH. Follow each assigned input through parsing, identity,
authorization, normalization, state, derived copies, and the final sink. Read sibling,
legacy, batch, retry, cancellation, migration, and error paths that produce the same
effect. Compare sibling controls for equivalence, not only presence, and compare what
one component guarantees with what the next component assumes.

WORK FROM A CONCRETE INVARIANT:
1. Name the lower-trust principal and starting capability.
2. Name the accepted value, action, state transition, or resource selector.
3. Locate the control that should reject, bind, isolate, limit, or revoke it.
4. Trace the exact source path after that decision.
5. Stop at the smallest affected dummy record, wrong return value, process-integrity
   effect, or locally observable shared-resource effect.
6. State a source-level change and regression case that enforce the invariant.

DEPTH BOUND: trace only paths that can reach your assigned boundary or whose
guarantees that boundary relies on. Stop a line of investigation as soon as the
invariant is settled either way, and record the result in your structured output —
a covered, candidate, or blocked disposition, or an `uncovered` entry — instead of
continuing to search.

TEST SAD PATHS AND DISAGREEMENTS. Check absent, empty, zero, negative, maximum,
over-limit, duplicate, mixed encoding, stale, revoked, reordered, concurrent,
partially migrated, failed dependency, and rollback state only where the interface
accepts them. Compare canonicalization and units at every parser or policy handoff.
For multi-step issues, treat each output as a prerequisite and do not assume a later
boundary. If any prerequisite is not established, record a blocker.

When a proposed high or critical candidate reveals a reusable root cause, search paths
owned by the assigned coverage IDs for lexical, structural, and logical variants.
Consolidate the same root cause, but establish each variant's conditions and impact
independently. Do not investigate peer-owned units. Return a variant with no current
coverage unit as `uncovered`.

USE THE NARROWEST LOCAL CHECK THAT SETTLES THE CLAIM. Run target-controlled builds,
tests, processes, browsers, emulators, fuzzers, proof and model checks of target files,
and fixture processing only inside the parent-approved OS-enforced sandbox, with
loopback only for a local fixture; if the sandbox or any of its controls is unavailable,
do not execute: return needs_validation with that exact blocker, unless the result follows from source alone and the candidate gate allows a source proof. Prefer an existing
unit test, minimal function harness, dummy-tenant service call, small malformed
fixture, deterministic race schedule, or locally rendered policy.
A model counterexample is a hypothesis until you replay it on the implementation.
When execution_policy is sandboxed-source-and-local-only, the sandbox provides all five
controls: no external network, an empty allowlisted environment, a read-only target and
toolchain, scratch-only writes, and resource limits. When it is source-only, execute no
target code; you may still run your own formatting script in scratch (python3 -I).
Do not install or fetch tools. Toolchain and dependency caches are shared, read-only, and populated by the parent:
never copy one into scratch, and write your own build outputs to scratch. If a tool
cannot keep its outputs apart from the shared cache, record the check as blocked.

Record the exact input, command, limits, and minimum result. For the environment,
record only allowlisted variable names and safe non-secret values needed to reproduce
the check. Never capture the ambient environment, inherited variables, credentials,
authentication state, or unrelated host paths. Write only to your scratch directory.
Write retained evidence only to the predeclared scratch-relative file names in
your prompt, within its byte limits; the parent alone promotes them, and no other
file is retained. A file the parent reports as rejected is not evidence: if it is decisive, return
needs_validation with the exact promotion blocker.
Never stress availability, invoke a live target, use a real credential, publish an
artifact, or continue past the minimum observed effect.

A deployment, browser, provider, broker, OS, proxy, package, secret, or identity fact
outside source is not proof either way. If one such fact is decisive, the
needs_validation record names the safe owner-observed check.
```

#### Core validation rules — include in every hunter prompt

```text
## Candidate gate

1. A candidate needs a complete repository-relative source trace and evidence for the
   claimed root cause, including the strongest source-visible control.
2. A proposed confirmed record needs a bounded local observed result (`evidence_basis:
   "local"`), or a source proof (`"source"`) only when the result follows from
   repository source with no runtime, configuration, deployment, or environment fact
   left open. Either way it needs meaningful impact across a stated boundary, complete
   conditions, and no visible preventing layer. A source proof lists every fact that
   could have prevented the result and the source location that rules it out; one
   that source does not rule out makes the candidate needs_validation.
3. Do not strengthen a crash into code execution, ordinary work into shared availability,
   or a same-principal action into privilege gain.
4. If a required fact is not source-visible or locally observable, use
   needs_validation. Name exact blockers; do not give it severity or speculative completion.
5. A missing best practice with no affected principal/resource is excluded or hardening,
   not a finding. A candidate disproved by source is not needs_validation.
6. Use the same source-derived fingerprint for the same root cause in every state.
   It must match `^[A-Za-z0-9][A-Za-z0-9._:/@+-]*$` and must not include a line,
   wave, agent, severity, or verdict.
7. Return an empty candidate array when nothing survives these gates.
```

## Local validation boundaries

Local execution is for confirmation, not impact expansion:

- **Allowed only in the required OS sandbox:** offline builds with present dependencies; isolated-loopback processes using dummy state; unit and integration tests; small fixture processing; sanitizers; bounded fuzz/regression tests; deterministic concurrency checks; model checks and proof checks with an installed tool, under the validation rules of `FORMAL-MODELS-AND-PROOFS.md`; local browser/emulator tests with dummy accounts; rendered manifests and policy evaluation with dummy identities; mocked external or paid calls.
- **Disallowed:** live or deployed traffic; requests to services not started for this isolated check; network dependency installation; real accounts or credentials; production data; shared queues, cloud resources, runners, registries, signing or release services; publishing; stress, saturation, or cost generation; any work after the minimum dummy-data boundary result.

The sandbox starts with an empty environment, gives target code no external network or host writable path, and enforces explicit low resource and time limits for every check, not only checks expected to be expensive. Scratch output remains target-controlled after exit. Promote it only with `audit-tool promote`, as `SKILL.md` describes. Missing any sandbox or promotion capability does not erase a source-grounded candidate; represent the exact blocker in `needs_validation`.

## Result channel

Hunters and verifiers deliver their results the same way, in every execution policy. The agent writes its result to the scratch-relative file `result.json` after its last sandboxed run, removing any existing entry at that name first; the helper refuses anything but a regular, singly linked file. Its final message is exactly `{"result_file":"result.json","bytes":<n>,"sha256":"<hex>"}`, where `bytes` and `sha256` describe that file. It never pastes the result into the message.

The parent declares `result.json` and `result-2.json` as promotion names in every run, `source-only` included, with a result limit of 1048576 bytes. Before launch it starts a result helper, `audit-tool promote -hold` for `result.json` with `-max-file-bytes 1048576 -max-total-bytes 1048576`, separate from any evidence helper. Once the agent has returned and its sandbox has terminated, it writes the line to that helper and reads only the promoted copy in `artifacts/`. Where scratch is a mounted image (`sandbox/linux-bwrap.sh`), the parent unmounts it only after every helper of that agent has exited. It discards the result when the helper rejects the file, or when the promoted byte count or SHA-256 differs from the final message. A promoted result file is the agent's statement, never evidence; no check cites it as `artifact`.

A delivery fault is a result in the wrong place or form (pasted into the message, written under another name, or not one JSON object), a name the parent did not declare, a byte count or SHA-256 that differs from the final message, a truncated file, or a structural refusal. A structural refusal is only one of these: invalid JSON, a missing required key, a value of the wrong type, or a set of `units` that differs from the assigned coverage IDs. A refusal about content (checks, owners, paths, artifacts, dispositions, verdicts) is not a delivery fault and is never redelivered. A wrong security conclusion is never a delivery fault. The parent never edits or completes a faulty result. It may ask the same agent once to redeliver as `result-2.json` by continuing that agent (SendMessage or the platform's equivalent), sending only the refusal text. Before that it starts a result helper for `result-2.json`. A continuation is not a new invocation. The parent records it in `run-metadata.json` as a `process_deviations` entry `{"agent_id", "kind": "redelivery", "reason"}`. A second fault, or a fault the parent does not send back, discards the result.

## Structured hunter result

Write exactly one JSON object, with no surrounding prose, to scratch-relative `result.json`, and end with the final message the result channel defines:

```json
{
  "units": [
    {
      "coverage_id": "one assigned ID",
      "disposition": "covered|candidate|blocked",
      "reviewed_paths": ["repo/relative/path"],
      "checks": [
        {
          "agent_id": "canonical owner of this check",
          "reviewed_paths": ["repo/relative/path owned by this check"],
          "invariant": "specific control checked for this unit",
          "method": "source|local",
          "result": "what source or the bounded check established",
          "artifact": "agents/<agent-id>/artifacts/file for local, null for source"
        }
      ],
      "candidate_fingerprints": [],
      "unresolved": []
    }
  ],
  "candidates": [],
  "hardening": ["concrete non-finding note"],
  "prior_record_status": [
    {
      "fingerprint": "prior record linked to an assigned unit",
      "status": "fixed|still_present|changed|not_reproduced",
      "evidence": [{"file": "repo/relative/path", "line": 1}]
    }
  ],
  "uncovered": [
    {
      "surface": "...",
      "boundary": "...",
      "subsystem": "...",
      "attack_class": "...",
      "starting_paths": ["repo/relative/path"],
      "reason": "why this needs its own deterministic coverage unit"
    }
  ]
}
```

The parent rejects a hunter result in which an assigned coverage ID is missing or repeated in `units`, or an unassigned ID appears. The tool checks only the one `-id` it closes, so it does not catch this. A result pasted into the final message or written under another name than `result.json` (or `result-2.json` on redelivery) is a delivery fault.

`prior_record_status` is optional. It holds one entry for each prior record the parent linked to an assigned unit, with its status and the current source location that shows it. It is the hunter's statement for planning and for the verifier; only a verifier changes a record's verdict. `ledger close` ignores it.

The tool refuses a hunter result unless all of these hold:

- It is one valid JSON object with no surrounding prose and no repeated key.
- `units` contains the `-id` being closed exactly once.
- Every check has its own `agent_id` and nonempty `reviewed_paths`, and every check's `agent_id` is the unit's assignment owner.
- Every check has the `artifact` key: `null` for `method: "source"`, a promoted file path for `method: "local"`.
- Each unit's `reviewed_paths` is exactly the union of its checks' `reviewed_paths`. A path that no check owns is an error.
- A `candidate` unit lists fingerprints; `covered` and `blocked` units list none.

Each `candidates` entry is schema-shaped except that it uses `proposed_verdict` in place of `verdict`:

- `proposed_verdict: "confirmed"`: include every field required by the `confirmed` branch of `report-schema.json` for its `evidence_basis` other than `verdict`: `fingerprint`, title, description, `root_cause`, `intended_behavior`, ordered `trace`, `evidence`, `conditions`, `evidence_basis`, `remediation`, `severity`, and `confidence`, plus either target-neutral `execution` (basis `local`) or `source_proof` (basis `source`), never both. The execution instructions describe only the bounded local check already performed. `payloads` holds the minimum test input, fixture, or native invocation. `observed_result` records actual local output. `source_proof.argument` states why the boundary result follows from the cited source alone, and `runtime_facts_ruled_out` lists each configuration, deployment, input-dependent, or environment fact that could have prevented it, with the source location that rules it out. Overall severity must not exceed the observed or source-proven impact.
- `proposed_verdict: "needs_validation"`: include every field required by that schema branch other than `verdict`: `fingerprint`, title, description, `claimed_root_cause`, ordered `trace`, `evidence`, nonempty `blockers`, and `validation_plan` with at least one applicable `local` or `deployment` step. Do not invent an inapplicable context. Do not include severity, execution, remediation, reason, or a confirmed `root_cause`. `deployment` is an owner-observed check, not a request to probe a live target.

Every assigned coverage ID appears exactly once in `units`. A `covered` unit needs an owner, nonempty `reviewed_paths` and `checks`, no unresolved fact, and no candidate. A `candidate` unit has the same owned evidence and is the only state that carries linked fingerprints. A `blocked` unit is an owned partial review with nonempty paths, checks, and unresolved facts but no fingerprint. All source paths are repository-relative, never absolute or traversal paths. A trace with several entries begins at `entrypoint`, ends at `sink`, and labels intermediate steps `propagation`. Every check has its own canonical lowercase `agent_id` and nonempty `reviewed_paths`; the unit-level list is exactly the union of those owned paths. A `source` check uses `artifact: null`. A `local` check uses one successfully parent-promoted regular file beneath `agents/<check.agent_id>/artifacts/`, which `ledger close` requires to exist as a regular file, reached through no symlink, below the directory that holds the ledger; this permits a verifier to add independently owned evidence without taking ownership from the hunter. Never link scratch, an output-root file, or another check owner's artifact.

## Parent consolidation and ledger update

The parent validates each unit result, maps it to exactly one assigned `coverage_id`, and applies it with `audit-tool ledger close -ledger <output-dir>/coverage-ledger.json -id <coverage_id> -result <file>`, which changes only that unit. Reject duplicate or absent IDs, unsafe unit or check agent IDs, source checks with artifacts, and local artifacts that trusted parent-side code did not promote into the check owner's artifacts subtree before the call. `close` refuses a result in which any check's `agent_id` is not the unit's assignment owner, because verifier evidence only ever arrives through `add-check`, and it copies the unit's `reviewed_paths`, its `checks` into `local_checks`, candidate fingerprints, and unresolved facts into the ledger, and refuses a result that would leave it invalid. Retain each hunter's `hardening` list in a parent bookkeeping field on the relevant units (outside the semantic fields, which the tool does not manage) so Phase 6 can report it. The notes are unverified agent output: before Phase 6 the parent re-checks each against source, and a note it cannot re-check goes into the report marked unverified. A delivery fault follows the result channel above; it never closes a unit. The parent validates every unit of a result before it closes any: it first runs `close` for each unit against a parent-owned copy of the ledger, and applies the result to the real ledger only when every unit closes there. When one unit is refused, no unit of that result is closed. A failed, malformed, or unsupported conclusion is not closed: the parent returns the unit to `planned` for reassignment with `audit-tool ledger unassign -ledger <output-dir>/coverage-ledger.json -id <coverage_id>`. When the budget allows no re-run, defer it with reason `hunter_result_discarded`. Untouched budget/profile units become unassigned `deferred` units with empty evidence and a reason through `audit-tool ledger defer -ledger <output-dir>/coverage-ledger.json -id <coverage_id> -reason <text>`; do not hide partial evidence in `deferred`. Run `audit-tool validate-ledger` after any hand edit; an invalid ledger cannot drive another assignment. This per-unit contract allows one hunter to close one unit while returning a candidate or blocker for another.

Consolidate candidate entries by fingerprint and then by root cause. One root cause that exposes several entry paths or effects is one candidate with the strongest complete trace. Related but independent missing controls use separate fingerprints. Record duplicate fingerprints in the relevant ledger unit and do not send duplicate candidates to validation.

## Coverage-critic waves

Immediately after each hunter wave, spend the reserved invocation on one fresh `research` post-wave coverage critic. It receives `architecture.md`, the full coverage ledger including each assignment block map, current candidate fingerprints and states, and the prior-ledger gap summary. It reads source but does not write or run targets. Require exactly this JSON:

```json
{
  "missing_units": [
    {
      "surface": "...",
      "boundary": "...",
      "subsystem": "...",
      "attack_class": "...",
      "starting_paths": ["repo/relative/path"],
      "selected_companion_blocks": ["FILE.md#section"],
      "excluded_blocks": [{"block": "FILE.md#section", "reason": "..."}],
      "reason": "source-backed coverage gap"
    }
  ],
  "reassign_ids": [{"coverage_id": "existing-id-that-did-not-close", "reason": "source-backed reason"}],
  "resolved_prior_leads": ["fingerprint"],
  "stop": false
}
```

The critic checks for unmapped entry points, unchecked parallel paths, missing lifecycle modes, selected companion classes without a unit, unjustified exclusions, units closed without paths/checks, and prior `needs_validation` or changed-source gaps that no unit addresses. It proposes coverage, not findings. `stop` is the critic's own assessment: `true` only when it accepts no `missing_units` and no `reassign_ids`; the parent's loop condition below, not `stop` alone, decides whether another wave runs. A result with `stop: true` and a nonempty `missing_units` or `reassign_ids` is malformed: discard it without repairing it, and re-run the critic with a fresh one when the budget permits, otherwise treat that pass as not clean. A `reassign_ids` entry without a nonempty `reason` is malformed in the same way. For each fingerprint in `resolved_prior_leads`, the parent marks the linked unit or prior-lead entry resolved in a bookkeeping field and records the critic's source-backed reason.

The parent rejects proposed units outside the review scope or source/local boundary, derives canonical IDs for accepted units, and deduplicates them against current units. Accepted units are new, so the parent seeds them by hand with `wave` set to the wave that will hunt them (the wave after the one the critic reviewed) and runs `validate-ledger`. A prior same-source completed unit may supply evidence; prior `deferred`, `blocked`, `out_of_scope`, or changed-source units become current work and never suppress an accepted unit. Fail rather than merge a canonical ID collision. A `reassign_ids` entry for a `deferred` unit is legitimate when its reason is source-backed, except in `quick`, which has no second wave and leaves the unit `deferred`. Otherwise run `audit-tool ledger undefer -ledger <output-dir>/coverage-ledger.json -id <coverage_id>`, which returns the unit to `planned`. An entry for a `planned` or `in_progress` unit needs nothing. For each legitimate `reassign_id` with live `blocked`, `covered`, or `candidate` evidence, run `audit-tool ledger reopen -ledger <output-dir>/coverage-ledger.json -id <coverage_id> -reason <text>` with the entry's `reason`, which appends that exact terminal record to the unit's `attempts` with that `reassignment_reason`. Its owner, checks, artifacts, fingerprints, and unresolved facts stay in that archive. The call increments the live `wave` and returns the unit to `planned` with empty live evidence; the next hunter must be a fresh owner and gets the unit through `assign`. The hunter's terminal result writes only its new evidence into the live fields. Never copy an archived owner's checks or artifacts into the new live attempt. A critic may reopen a unit that already carries verifier checks; they stay in the archived attempt, and those verifiers count as its participants. When a reopened candidate's fingerprint lives only in an archived attempt, its Phase 3 verifier's check is appended to that attempt with `audit-tool ledger add-check -ledger <output-dir>/coverage-ledger.json -id <coverage_id> -wave <n> -check <file>`, not to the live unit; where the fingerprint sits in more than one archived attempt, the check goes to the most recent of them (see `attempts` in [RECONNAISSANCE.md](RECONNAISSANCE.md)). Keep IDs sorted and validate the ledger before another assignment. In `standard` and `deep`, when the post-wave critic reports no accepted `missing_units` or legitimate `reassign_ids` and no `planned` units remain, spend the separately reserved invocation on a distinct final-clean critic. Complete coverage only when that critic also returns no accepted work. If the final-clean critic is not clean and no further wave can run, the coverage is not clean: `run_status` is `"complete"` only if the ledger's coverage is clean, otherwise `"incomplete"` with `incomplete_reason: "coverage_not_clean"`. If it finds work, queue it and repeat the wave, post-wave critic, and final-clean process. If time or resources force an early stop, `defer` every untouched unit, preserving the critic's reason, and disclose the gap in the report. Never use a silent wave or agent cap as evidence of complete coverage.

The run profile bounds this loop. A `quick` run has exactly one hunter wave followed by exactly one final critic pass. Seed each accepted `missing_unit` in the current ledger as `deferred` with reason `quick_profile_final_critic`. For each legitimate evidence-bearing `reassign_id`, run `reopen`, which archives the live terminal state in `attempts` and increments `wave`, then `defer` with reason `quick_profile_final_critic`, which leaves the live state unassigned and empty. The reopened candidate's fingerprint then lives only in the archived attempt, and its Phase 3 verifier check goes there with `add-check -wave <n>`, to the most recent attempt that holds the fingerprint; the live `deferred` unit stays empty. Do not launch a second hunter wave or another critic. In a scoped run, the critic still reports out-of-scope gaps it notices, but the parent records them as `out_of_scope` with the critic's reason instead of assigning them. The early-stop rule above is the same mechanism: `quick` is a pre-declared early stop, not evidence of complete coverage.

A budget bounds it the same way. Before assigning each wave, compare remaining budget against its hunter count, the validation reserve, the immediate post-wave critic, and the retained final-clean critic (`quick` reserves only its single final post-wave critic). Shrink the hunter wave to fit, taking units in priority order. If those mandatory reserves do not fit, launch no hunter from that wave and mark its planned units `deferred` with reason `budget_cannot_reserve_critics_and_validation`; if budget later allows them, `undefer` returns them to `planned`. Critic-proposed units enter the same ranked queue rather than extending the budget. If surviving candidates exceed the validation reserve, follow the incomplete-run rule in `SKILL.md`: stop hunting, validate in fingerprint order, retain unvalidated units as unresolved candidates, and never present them as findings.
