# security-audit

A coding-agent skill that turns your agent into a security auditor. It orchestrates isolated agents through reconnaissance, coverage-led hunting, candidate validation, structured output, independent record verification, and target-neutral reporting.

This is the skill that seeded Cloudflare's vulnerability discovery harness, described in [Build your own vulnerability harness](https://blog.cloudflare.com/build-your-own-vulnerability-harness). The harness grew into a multi-stage, fleet-wide system; this skill is the single-repo starting point it evolved from.

## What it does

The skill runs a structured audit in six phases:

1. **Reconnaissance** -- map architecture, trust boundaries, input surfaces, prior evidence, and deterministic coverage in `architecture.md` and `coverage-ledger.json`.
2. **Coverage-led hunting** -- assign isolated hunters from ledger units, record their checks, and use coverage critics to find gaps.
3. **Candidate validation** -- give every unique candidate to a fresh verifier that tries to disprove it.
4. **Structured output** -- write `confirmed`, `needs_validation`, and `rejected` records to `findings.json` and validate them against `report-schema.json`.
5. **Independent record verification** -- fresh agents verify final source claims. Material replacements receive another independent verifier.
6. **Target-neutral reporting** -- derive `REPORT.md`, `FINDINGS-DETAIL.md`, and `NEEDS-VALIDATION.md` from the verified records and coverage ledger.

The parent runs `audit-tool validate-ledger` after seeding the ledger and after every hand edit, and changes unit state afterward only through the `ledger` operations of `audit-tool`. It runs `audit-tool validate-findings` in Phase 4 and again after every Phase 5 replacement.

The verdicts are distinct: `confirmed` has a complete source trace and either a bounded observed result or a source proof that leaves no runtime fact open, `needs_validation` has an exact unresolved fact and no severity, and `rejected` records a disproved candidate.

Multiple runs against the same repo are additive. The skill uses prior ledgers and findings to target gaps, revalidate changed source, and carry forward current-source evidence without treating stale or unresolved work as covered.

## Files

| File | Purpose |
|------|---------|
| `SKILL.md` | Setup, core principles, platform terminology, workflow overview, and audit anti-patterns |
| `RECONNAISSANCE.md` | Phase 1 reconnaissance prompts and synthesis instructions |
| `HUNTING.md` | Phase 2 orchestration, hunting methodology, and validation rules |
| `ATTACK-CLASSES.md` | Core, wildcard, and obvious-things attack prompts |
| `MEMORY-SAFETY-AND-BINARY.md` | Memory-safety, binary, and kernel hunting classes for native targets |
| `AI-AND-LLM.md` | Prompt-injection, agent/tool, and output-handling hunting classes for LLM-backed targets |
| `WEB-PROTOCOL-AND-AUTH.md` | HTTP request-framing, cache, and authentication-protocol hunting classes for HTTP-protocol and auth targets |
| `CLIENT-SIDE.md` | DOM-injection, messaging-trust, UI-redress, and prototype-pollution hunting classes for client-side/browser targets |
| `SUPPLY-CHAIN-AND-RELEASE.md` | Dependency, CI, release, signing, update, plugin, and extension hunting classes |
| `CLOUD-AND-DEPLOYMENT.md` | IAM, infrastructure-as-code, container, serverless, ingress, and runtime-configuration hunting classes |
| `PROTOCOLS-RPC-AND-MESSAGING.md` | RPC, serialization, queue, broker, webhook, and streaming-protocol hunting classes |
| `RESOURCE-EXHAUSTION-AND-AVAILABILITY.md` | Shared resource, quota, queue, worker, and operator-spend hunting classes |
| `DATA-ISOLATION-AND-LIFECYCLE.md` | Tenant isolation, cache, search, export, backup, migration, deletion, and restore hunting classes |
| `DESKTOP-MOBILE-AND-LOCAL-IPC.md` | Native app, deep-link, webview, exported-component, helper, daemon, and local-IPC hunting classes |
| `FORMAL-MODELS-AND-PROOFS.md` | Hunting classes for security claims that rest on TLA+ models or Lean proofs, for jobs that build or check them, and rules for using a model or proof as bounded local evidence |
| `VALIDATION-AND-REPORTING.md` | Phases 3–6 candidate validation, structured output, record verification, and reporting |
| `report-schema.json` | JSON schema for all three `findings.json` verdicts |
| `audit-tool/` | Go program, standard library only, with its commands and tests. `validate-findings` checks `findings.json` against `report-schema.json`. `validate-ledger` checks `coverage-ledger.json`. `ledger` applies one legal transition (`assign`, `close`, `add-check`, `reopen`, `defer`, `undefer`, `unassign`, `annotate`) to a ledger unit. `validate-findings` and `validate-ledger` require `-run-metadata <run-metadata.json>` in a full audit, and in a `source-only` run reject local-basis evidence. `scan-formal` is a read-only inventory of Lean, TLA+, and TLC files and the constructs that widen trust, prune the search, or run code at build time. `promote` copies allowlisted scratch files into retained artifacts: it never leaves the two held directories and rejects links, special files, changed files, and files over the byte limits. |
| `install.sh` | Builds `bin/audit-tool` for the current machine and checks its source digest |
| `sandbox/linux-bwrap.sh` | Linux execution sandbox (bubblewrap, systemd user scope, `prlimit`, size-capped scratch image) with a `selftest` that prints the five `sandbox_controls` |

## Installation

Install the skill with the [Skills CLI](https://skills.sh):

```bash
npx skills add https://github.com/cloudflare/security-audit-skill \
  --skill security-audit
```

Use `--global` for a user-level installation:

```bash
npx skills add https://github.com/cloudflare/security-audit-skill \
  --skill security-audit \
  --global
```

Run `npx skills --help` for agent-selection and non-interactive options.

Then build the tool for this machine, once, and again after every update of the skill:

```bash
<skill-dir>/install.sh
```

It needs Go 1.27 or later, downloads nothing, and writes `bin/audit-tool`, which version control ignores. The binary reports the digest of the sources it was built from (`audit-tool version`), and the skill refuses a binary whose digest differs from `audit-tool/SOURCE-HASH`. After changing a source file, refresh the digest with `go test -run TestSourceHash -update-source-hash .` in `audit-tool`.

## Usage

Start your coding agent in (or pointed at) the codebase you want to audit, then ask it to do a security audit:

```
security audit this codebase
```

```
find security vulnerabilities in ./src
```

```
do a security review, output to ~/audits/my-project
```

The skill activates automatically when the request matches its trigger (security audit, find vulnerabilities, pen-test the code, etc.). A direct codebase audit or pen-test request uses full audit mode. Security questions and focused vulnerability work use guidance mode unless you request report artifacts. In full audit mode, an unspecified output directory defaults to `~/security-audit-skill/<repo-name>/run-<N>`. The workflow writes inside the target repository only when you explicitly select a directory that version control ignores.

## Requirements

- A coding agent with a model that supports tool use and parallel sub-agents
- `audit-tool`, the only tool the skill needs, as a prebuilt binary in `skills/security-audit/bin/`. It validates the run files, updates the coverage ledger, inventories formal artifacts, and copies evidence out of a sandboxed check. Go 1.27 or later is needed only to build it, once per machine, with `install.sh`; a run of the skill needs no Go.
- An OS-enforced sandbox for target-controlled builds, tests, processes, browsers, emulators, fuzzers, proof and model checks of target files, and fixtures. It must disable external networking, use a sanitized allowlisted environment, enforce resource limits, and allow writes only to assigned scratch paths. Without these controls, the workflow keeps the lead as `needs_validation` instead of executing target code. On Linux, `sandbox/linux-bwrap.sh` provides them with bubblewrap, a systemd user manager with cgroup delegation, and `sudo` for mounting scratch images; macOS runs are `source-only`.

## Formal model of the workflow

[`formal/`](formal/) holds a TLA+ model and a Lean proof of one rule the coverage-ledger validator enforces: after a critic reopens a unit, no agent from an archived attempt takes part in a later one. The model found a gap in the rule as the validator implemented it, a test replays the counterexample on the validator, and the proof covers the corrected rule for any number of agents and attempts. The directory is not part of the installed skill.

## Design principles

- **Only confirm established boundary failures.** Keep a source-grounded blocked lead as `needs_validation` with its exact unresolved fact.
- **Adversarial validation.** The agent that checks a finding is never the agent that found it.
- **Severity requires impact.** Likelihood x impact, not deviation from a checklist.
- **Defense-in-depth gaps are not vulnerabilities.** If Layer A prevents the attack, the absence of Layer B is a hardening note.
- **Multiple runs improve coverage.** In our test runs, a single run found roughly half of the vulnerabilities that repeated runs found in total.

## Contact

Questions, feedback, or comparing notes on AI-driven security tooling: security-ai-research@cloudflare.com

## License

MIT -- see [LICENSE](LICENSE).
