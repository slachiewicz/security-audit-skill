# Validation, Structured Output, Verification, and Reporting

### Phase 3: Independently validate every candidate

After the clean coverage-critic pass or an explicitly recorded early stop, consolidate Phase 2 candidates and carried same-source prior confirmations by stable fingerprint and root cause. Give every unique proposed `confirmed` and `needs_validation` candidate to a fresh `general` verifier that did not hunt it. A carried prior confirmation follows the same current verification path even though hunters exclude that unchanged root cause. A verifier may read hunter or prior artifacts but must re-read every cited current source location and independently run any decisive check it can reproduce safely.

Assign each verifier a canonical lowercase unique ID and `<output-dir>/agents/<verifier-id>/scratch/` plus parent-owned `artifacts/`. The verifier writes only to `scratch/` and never writes retained artifacts. The parent may write this prompt to a parent-owned file that the verifier reads first, as [HUNTING.md](HUNTING.md) describes for hunters; the verbatim requirement then applies to the file. It receives only the candidate, its linked coverage-unit checks and artifact paths, architecture facts needed to interpret the path, exact relevant companion validation blocks, the predeclared scratch-relative file names the parent will promote (generic slots such as `evidence/check-1.txt`) with the per-file and cumulative promotion byte limits (in a `source-only` run, instead a statement that no evidence file is promoted), the result channel from [HUNTING.md](HUNTING.md#result-channel), the source/local execution boundary, the run's `execution_policy` and any missing sandbox controls, the `confirmed` branches (one per evidence basis), `needs_validation`, and `rejected` branches of `report-schema.json` copied verbatim, and prior records with the same fingerprint. It must not receive another verifier's conclusion.

In `quick` and `standard`, this verifier also performs the Phase 5 record checks on the record it returns: append the two Phase 5 check lists to its prompt. In `deep`, it does not.

In `quick` and `standard`, one verifier may take up to 10 candidates of one subsystem or binding in one invocation, in Phase 3 or Phase 5. It returns `{"results":[...]}` with one object of that phase's shape per candidate, in input order. A candidate proposed or recorded as `confirmed` with severity `high` or `critical`, and every record in `deep`, gets its own verifier. A record's Phase 5 verifier never shares an agent with its Phase 3 verifier. A malformed or refused entry discards that entry only: the rest of the batch stands, and one bad entry never triggers redelivery of the batch. Evidence names are declared per record, under a prefix that is the record's position in the input (`1/check-1.txt`, `2/check-1.txt`), and an entry cites only names under its own prefix. The parent records each batch in `run-metadata.json` as a `verifier_batches` entry `{"agent_id", "phase", "fingerprints"}`. A batch whose verifier also performs the Phase 5 record checks (the merged pass of `quick` and `standard`) is recorded once, as phase 3; the validators reject one agent listed for the same fingerprint in both phases.

#### Candidate-verifier prompt

```text
You did not write this candidate. Try to refute it from repository source and bounded
local evidence. Do not contact deployed endpoints or external/shared services. Run
target-controlled code only inside the parent-approved OS-enforced sandbox, which
provides all five controls: no external network, an empty allowlisted environment,
a read-only target and toolchain, scratch-only writes, and resource limits. If the
sandbox or any of its controls is unavailable, do not execute: retain the exact
missing capability as a needs_validation blocker, unless the result follows from
source alone and the candidate gate allows a source proof. In a source-only run a
candidate is not demoted merely because nothing could be executed; you may still run
your own formatting script in scratch (python3 -I), never target code. Treat every
scratch entry as target-controlled after execution. Write only to your scratch
directory. Write retained evidence only to the predeclared scratch-relative file
names in your prompt, within its byte limits; the parent alone promotes them, and
no other file is retained. A file the parent reports as rejected is not evidence.

1. Verify every trace and evidence file, positive line number, scope, and description.
   Confirm the first entry is a real lower-trust entrypoint and the last is the
   claimed sink or boundary effect.
2. Reconstruct the strongest source-visible validation, identity, authorization,
   normalization, lifecycle, framework, and containment controls on the path.
   Where the architecture summary names a comparable baseline, note whether it
   shares the pattern — as calibration, never as grounds to dismiss.
3. For a proposed confirmed candidate, independently reproduce the minimum observed
   result when possible. Verify inputs, interface shape, conditions, and affected
   dummy principal/resource. Do not infer a stronger result or continue after it.
   A model counterexample or an accepted proof is not an observed result: require
   the replay on the implementation and the stated bounds, or do not confirm.
   For a proposed confirmed candidate with evidence_basis "source", re-derive the
   source_proof argument from the cited source alone, and re-read the source location
   that rules out each runtime_facts_ruled_out entry. Any configuration, deployment,
   input-dependent, or environment fact that source does not rule out makes the
   candidate needs_validation, not confirmed.
4. Verify that likelihood, impact, confidence, and the proposed source fix match only
   what the evidence establishes.
5. For a proposed needs_validation candidate, decide whether the blocker is genuinely
   outside source/local observation. If source refutes the trace, reject it. If the
   missing fact remains decisive, keep needs_validation and make the local and
   owner-observed plans exact and non-destructive.
6. Preserve the fingerprint for the same source-derived root cause across every state.

Write exactly one JSON object and no surrounding prose to scratch-relative result.json:
{"decision": "confirmed|needs_validation|rejected", "record": { ... }}
where record exactly matches the decision's verdict branch of the schema included
in this prompt (for confirmed, the branch of its evidence_basis). For several
candidates, write {"results": [ ... ]} with one such object per candidate, in input
order. A corrected record replaces the hunter's wording. End with exactly
{"result_file":"result.json","bytes":<n>,"sha256":"<hex>"} and never paste the result.
```

The result arrives through the result channel in [HUNTING.md](HUNTING.md#result-channel), with its delivery-fault and redelivery rule. The parent still never repairs a record.

A verifier can promote `needs_validation` to `confirmed` only after independently establishing the complete path and either the bounded observed result (`evidence_basis: "local"`) or a source proof with no runtime fact left open (`"source"`). Demote proposed confirmation to `needs_validation` when a specific deployment or runtime fact remains unknown. Use `rejected` when source, local behavior, a visible control, missing meaningful impact, or an impossible prerequisite refutes the claim. `needs_validation` is never a parking place for a speculative idea.

The parent checks that each verifier returned the same fingerprint unless it identified a genuinely different root cause, which it links to the unit with `add-check -fingerprint` as below. Merge corrections, record the decision in every linked coverage unit's bookkeeping field, and ensure there is one final record per fingerprint. Discard a malformed or prose-wrapped verifier result, after at most one redelivery, without repairing it; re-run that candidate with a fresh verifier when the budget permits, otherwise it remains an unvalidated ledger candidate under the incomplete-run rule.

In every profile, including `quick`, a record that this verifier promotes to `confirmed` from a proposed `needs_validation`, or whose root cause, trace, or demonstrated result it materially changes, goes to one further fresh verifier before it is final, exactly as the Phase 5 material-replacement rule requires. That verifier is a `general` agent, because it must reproduce any decisive local result; it did not hunt the candidate or perform the Phase 3 validation, rechecks the current source, independently reproduces any decisive local result under the execution boundary, and returns `verified` or another replacement in the Phase 5 shape.

The parent adds verifier evidence to the ledger with the `ledger add-check` operation, never by editing the file. The verifier returns only `decision` and `record`, so the parent builds the check file from them: `reviewed_paths` is the distinct `file` paths of the record's `trace` and `evidence`; `method` is `local` with the promoted evidence file as `artifact` when the verifier's allowlisted evidence file was promoted (never `result.json` or `result-2.json`, which `ledger` refuses), otherwise `source` with `artifact: null`; `invariant` and `result` come from the record's description and its observed result, source proof, or reason. In the check file, set `agent_id` to the verifier's canonical ID and list its nonempty repository-relative `reviewed_paths`. The unit-level `reviewed_paths` stays equal to the union across checks; `add-check` maintains it. Use `method: "source"` with `artifact: null` for source-only review. Use `method: "local"` only with a file successfully promoted by trusted parent-side code below `agents/<check.agent_id>/artifacts/`; `add-check` refuses a local check whose file does not exist there as a regular file. The unit retains its original assignment owner, so independently owned hunter and verifier checks can coexist; `add-check` refuses a check owned by that assignment owner and a check identical to one already present. Choose the form by where the candidate's fingerprint lives:

- A live `candidate` unit: `audit-tool ledger add-check -ledger <output-dir>/coverage-ledger.json -id <coverage_id> -check <file>`.
- A live `covered`, `candidate`, or `blocked` unit that does not carry the fingerprint yet, such as a carried prior record, whose unit was hunted like any other, or a different root cause the verifier identified: add `-fingerprint <fingerprint>` to the same command. It appends the check, adds the fingerprint if absent, and sets the unit to `candidate`.
- An archived attempt, because a critic reopened the unit (always in `quick`): `audit-tool ledger add-check -ledger <output-dir>/coverage-ledger.json -id <coverage_id> -wave <n> -check <file>`, which leaves the live unit unchanged. Where the fingerprint sits in more than one archived attempt, use the most recent of them. That verifier must not be the archived attempt's assignment owner, nor an assignment owner or check owner of any other attempt or of the live state; it becomes a participant of the archived attempt.

A critic may also have reopened a unit that already carries verifier checks, which stay with the archived attempt. A carried prior record's unit is hunted like any other, so its re-check uses the live forms above. Only if that unit is still `planned` at Phase 3 (never assigned) does the parent `assign` it to the verifier and `close` it from a hunter-shaped result built from the verifier's check, with disposition `candidate`.

If a strict total-agent budget cannot cover every candidate, set the run status to incomplete and follow the deterministic budget rule in `SKILL.md`. An unvalidated candidate remains only in the ledger, marked with `audit-tool ledger annotate -ledger <output-dir>/coverage-ledger.json -id <coverage_id> -unresolved validation_budget_exhausted`. It does not enter `findings.json` under any verdict.

### Phase 4: Write and validate `findings.json`

The parent writes all independently decided records to `<output-dir>/findings.json`, sorted by fingerprint. Include:

- `confirmed`: source-grounded vulnerabilities with an `evidence_basis`, complete local execution evidence or a source proof, conditions, specific remediation, likelihood/impact/overall severity, and confidence.
- `needs_validation`: source-grounded candidates with an exact unresolved blocker and at least one applicable local or owner-observed deployment plan.
- `rejected`: source-grounded candidates disproved during validation, retained so future runs do not repeat the unsupported claim without changed evidence.

Read `report-schema.json` immediately before writing. It uses `additionalProperties: false`; do not carry hunter wrapper fields into a record. Keep these verdict contracts distinct:

- A `confirmed` record uses `root_cause`, `intended_behavior`, `conditions`, `evidence_basis`, `remediation`, `severity`, and `confidence`. It must not use `claimed_root_cause`, `blockers`, `validation_plan`, or `reason`. With `evidence_basis: "local"` it carries `execution` and no `source_proof`. `execution` is target-neutral and uses the target's native interface: API/HTTP input, CLI call, library call, message, file fixture, browser action, rendered policy, or local harness as applicable. `observed_result` is nonempty and factual. With `evidence_basis: "source"` it carries `source_proof` (`argument` and a nonempty `runtime_facts_ruled_out`, each entry naming the fact and the source location that rules it out) and no `execution`. A source-basis record exists only when no runtime, configuration, deployment, or environment fact is left open.
- A `needs_validation` record uses `claimed_root_cause`, `trace`, `evidence`, `blockers`, and at least one nonempty `validation_plan.local` or `validation_plan.deployment` field. Include both only when both contexts can resolve distinct facts. It must not use severity, execution, remediation, reason, or confirmed root cause.
- A `rejected` record uses `claimed_root_cause`, `trace`, `evidence`, and `reason`. It must not use severity, execution, remediation, blockers, validation plan, or confirmed root cause.

Every record has a stable fingerprint, title, description, and repository-relative source paths. A path is ASCII, at most 4096 bytes as written, and has one spelling: write ASCII characters literally, a character outside ASCII as the `%XX` escapes of its UTF-8 bytes in uppercase hex, and a literal `%` as `%25`. The validator rejects the file for an escape of an ASCII byte (`%2E`, `%2F`, `%41`, `%20`), for any other `%`, and for a segment that, decoded, is empty, `.`, `..`, holds a backslash or colon, ends in a dot or space, or names a Windows device (`CON`, `COM1`, `COM¹`, and the like). A multi-step trace begins with `entrypoint`, ends with `sink`, and uses `propagation` only between them. One-entry traces use `entrypoint` or `sink`. Overall severity cannot exceed demonstrated impact.

Text fields hold prose, and one rule defines it, here and in the ledger. A prose string is valid UTF-8 in which every character is graphic (a letter, mark, number, punctuation, symbol, or space) or is a tab, line feed, or carriage return, and at least one character is a letter, number, punctuation mark, or symbol. The validator rejects control characters, format and invisible characters (zero-width space, soft hyphen, word joiner, byte order mark, bidirectional controls, default-ignorable characters), variation selectors, the line and paragraph separators U+2028 and U+2029, private-use characters, noncharacters, and unassigned code points. The one exception is U+200C and U+200D, which are allowed only when a letter or a combining mark stands immediately before and after, as Persian and Devanagari text needs. An emoji written with a variation selector (such as a red heart) or joined with a zero-width joiner (such as a family or a skin-tone profession sequence) is therefore rejected: name the thing in words, or use an emoji that is a single code point. The ledger applies the same rule to its text fields, capped at 4096 characters with no white space at either end.

Integer fields (`line`) are written as plain decimal digits with no sign, fraction, or exponent, and at most 2^53-1: `12` is valid, `12.0`, `1.2e1`, and `-12` are not. A JSON object may not repeat a key, in `findings.json` or in `run-metadata.json`, and `execution_policy` must be a string.

Run:

```sh
<skill-dir>/bin/audit-tool validate-findings -run-metadata <output-dir>/run-metadata.json <output-dir>/findings.json
<skill-dir>/bin/audit-tool validate-ledger -run-metadata <output-dir>/run-metadata.json <output-dir>/coverage-ledger.json
```

The workflow requires `-run-metadata` on every validator call. The tool does not enforce that: omitting the flag, or reading a metadata file without `execution_policy`, leaves the source-only gate off, so the parent must always pass it and record `execution_policy` first. Passing the flag with an empty value is a usage error, and an `execution_policy` other than `pending`, `sandboxed-source-and-local-only`, or `source-only` is an error. Fix every structural and semantic error before continuing. The findings validator rejects input beyond 5 MiB, 1,000 top-level findings, or 64 nesting levels, and caps reported error output at 100 messages. In a `source-only` run the findings validator also rejects a `confirmed` record with `evidence_basis: "local"`, and the ledger validator rejects any check with `method: "local"`, live or archived. Validator success proves format and ledger consistency only.

### Phase 5: Verify the final records with fresh eyes

Launch one fresh verifier, in parallel, for each final record that the run profile sends to a separate pass. It is a `research` agent, or a `general` agent when the record's basis is `local` or any decisive result needs execution to reproduce. Like the Phase 3 verifier, it receives a unique ID, its own `scratch/` and parent-owned `artifacts/`, the predeclared evidence names and limits (in a `source-only` run, a statement that no evidence file is promoted), and the result channel from [HUNTING.md](HUNTING.md#result-channel):

- `deep`: every `confirmed` and `needs_validation` record.
- `standard`: every `confirmed` record with severity `high` or `critical`, and every `confirmed` record with `evidence_basis: "source"` at any severity.
- `quick`: none, apart from the further verifier that Phase 3 requires for a promotion or a material change.

This verifier checks the structured record, not the hunter write-up, and remains inside source/local boundaries.

For every other record, Phase 3 and Phase 5 merge: the Phase 3 verifier also performs these record checks and returns the final schema-shaped record, so the record gets one fresh independent reviewer instead of two. In `standard`, that is each record whose final verdict is `needs_validation`, `rejected`, or `confirmed` with basis `local` and severity `informational`, `low`, or `medium`; in `quick`, every record, source-basis ones included. Every profile except `quick` gives a source-basis `confirmed` record the separate fresh verifier. A record that the Phase 3 verifier promoted to `confirmed` or materially changed also goes to the further verifier that Phase 3 requires, in every profile. Never skip independent review of a `confirmed` record in any profile.

For `confirmed`, require it to check:

1. Every repository-relative trace/evidence path, line, scope, and described operation.
2. Real entry interface and, for basis `local`, exact local input shape.
3. Every condition, parser/policy step, source-visible preventing layer, and, for basis `local`, the observed local result.
4. Affected principal/resource and demonstrated impact.
5. Severity separation: realistic likelihood, demonstrated impact, overall no greater than impact.
6. Remediation strategy and any `code_changes`, including whether the fix enforces the invariant without merely moving trust.
7. For basis `source`, re-derive `source_proof.argument` from source and re-read the location that rules out each `runtime_facts_ruled_out` entry. Replace the record with `needs_validation` when any such fact stays open.

For `needs_validation`, require it to check:

1. The source path is real and supports only the `claimed_root_cause` stated.
2. Every listed blocker is decisive and not already answerable locally.
3. The candidate names a boundary and a possible concrete result rather than a generic concern.
4. At least one validation-plan field is present and exact. `local` uses a bounded fixture; `deployment` asks an owner to observe a configuration, identity, route, policy, or runtime fact. Do not invent a plan for an inapplicable context, and never send audit traffic to a deployment.
5. The fingerprint matches prior/current records for the same root cause.

Each verifier writes exactly one JSON object to `result.json` through the result channel: `{"decision":"verified","fingerprint":"..."}` or `{"decision":"replace","reason":"...","record":{...}}`, with no surrounding prose, or for a batch `{"results":[...]}` of those objects in input order. The same delivery rule applies, and the parent still never repairs a record. A replacement record must match its `confirmed` (the branch of its `evidence_basis`), `needs_validation`, or `rejected` schema branch. Treat a malformed or prose-wrapped Phase 5 result the same way as in Phase 3: discard it without repairing it and re-run with a fresh verifier when the budget permits.

Do not apply a Phase 5 replacement as final when it promotes a record to a stronger verdict, including any promotion to `confirmed`, or materially changes the root cause, trace, execution input or observed result, demonstrated impact, or severity. Give that complete replacement to a new independent verifier (a `general` agent where it must reproduce a local result) that did not hunt, perform Phase 3 validation, or propose the Phase 5 replacement. The new verifier rechecks the current source and independently reproduces any decisive local result under the execution boundary, then returns `verified` or another replacement. Apply a material replacement only after this fresh verification. If another material replacement results, repeat with a fresh verifier. If budget or independence is unavailable, remove the disputed record from `findings.json`, keep its ledger unit as an unresolved candidate carrying the reason (`audit-tool ledger annotate -ledger <output-dir>/coverage-ledger.json -id <coverage_id> -unresolved <reason>`), and set `run_status: "incomplete"` with an exact `incomplete_reason`. Non-material wording or repository-line corrections may be applied directly when they do not change meaning or evidence.

After every applied replacement, rerun both validators and update the linked decisions in the ledger's bookkeeping fields. If a final verifier identifies a separate root cause, assign a new fingerprint, link it to its unit with `audit-tool ledger add-check -ledger <output-dir>/coverage-ledger.json -id <coverage_id> -check <file> -fingerprint <fingerprint>` while that unit is live `covered`, `candidate`, or `blocked`, and send it through independent candidate validation before inclusion. Set `run_status: "complete"` only when every ledger candidate has an independent final disposition, every retained record passes Phase 5, and coverage is clean (the final-clean critic returned no accepted work; in `quick`, which has no final-clean critic, its single final critic accepted no work). Otherwise set `run_status: "incomplete"`; when only coverage is not clean, use `incomplete_reason: "coverage_not_clean"` and state the coverage status in the report.

Do not verify only `confirmed` records. A misleading `needs_validation` handoff wastes owner time and can preserve a false premise.

### Phase 6: Produce target-neutral reports from final records

Only after Phase 5 passes for every record retained in `findings.json`, derive prose from the final records, the ledger, and the hunter `hardening` notes retained in ledger bookkeeping. The parent first re-checks each hardening note against source; a note it cannot re-check goes into the report marked unverified. An incomplete run may report independently verified records, but it must identify each unresolved ledger candidate and must not present it as a finding. The prose files never change a verdict, severity, blocker, or demonstrated impact.

#### `REPORT.md`

Write:

1. Run profile, scope, budget (if set) with agents spent versus planned, source ref, execution policy (`sandboxed-source-and-local-only` or `source-only`, naming each missing sandbox control in the second case), prior-run use, and explicit deferred and out-of-scope coverage. Name carried same-source confirmations and changed-source revalidations. A `quick`, scoped, budget-limited, or incomplete run states plainly that it is a partial pass. If candidate validation exhausted a strict budget, state that the run is incomplete and list every unvalidated fingerprint and linked unit; do not describe those candidates as findings. If the budget prevented a mandatory critic, state which critic did not run and make no clean-coverage claim. Generate the process-deviation text from `process_deviations` and `verifier_batches` in `run-metadata.json`: each redelivery with its agent and reason, whether verifiers were batched, and the largest batch size.
2. One short security posture summary.
3. A confirmed-findings table: severity, title, evidence basis (`local` or `source`), affected boundary, and one-line observed result or source-proof summary.
4. Each confirmed finding: its evidence basis, repository source location, lower-trust principal, target-native bounded reproduction (basis `local`) or the source proof and each runtime fact it rules out (basis `source`), conditions, actual result, impact, priority rationale, and smallest source fix.
5. A separate `NEEDS VALIDATION` table. Give each lead's title, repository trace, exact blocker, bounded local next step, and safe owner-observed deployment check. Do not assign severity or call it a confirmed vulnerability.
6. Separate hardening notes and positive source patterns.
7. Coverage summary from the ledger: covered, candidate, blocked, and deferred counts, plus important exclusions and the final critic result.

Do not describe rejected records as findings. Mention their fingerprints only when they explain a prior disagreement or coverage decision.

#### `FINDINGS-DETAIL.md`

For each confirmed `medium`, `high`, or `critical` record, copy the complete source path and target-neutral local reproduction:

- ordered repository-relative trace and evidence;
- dummy attacker/principal and affected dummy resource;
- the evidence basis;
- for basis `local`, native input, invocation, or fixture and exact bounded instructions, then the observed output and the security invariant it proves;
- for basis `source`, the `source_proof` argument and each ruled-out runtime fact with its source location, and the security invariant the source proves;
- conditions and containment;
- source-level remediation and regression case.

#### `NEEDS-VALIDATION.md`

For every unresolved record, copy the source trace, verified evidence, exact blocker, affected boundary, and each applicable bounded local or owner-observed resolution plan. Keep these as prioritized leads without severity. Do not turn them into live test guidance or assume the missing deployment fact.

HTTP is one possible native interface, not the default. A library finding may use a function call, a parser a fixture, a CLI a command, a desktop app an IPC or file action, and infrastructure a locally rendered policy. Do not require an endpoint, external account, or live environment that the target does not have.

Keep the report proportional to the evidence. A clean run may have zero confirmed records. State that result and the remaining coverage/validation limits without inventing LOW findings.
