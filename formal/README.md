# Formal model of ledger reassignment

This directory applies the method in [`FORMAL-MODELS-AND-PROOFS.md`](../skills/security-audit/FORMAL-MODELS-AND-PROOFS.md) to the skill's own workflow. It is not part of the installed skill.

## Claim

For one coverage-ledger unit, with any number of agents and any number of critic reassignments, `audit-tool validate-ledger` accepts a reassignment history only if no agent takes part in two different attempts, where an attempt's participants are its assignment owner and the owners of its checks. The claim covers the `attempts` archive and the live state. It trusts the abstraction below, a TLA+ model checker for the bounded result, and the Lean kernel plus the three standard axioms for the unbounded one.

Abstracted away: paths, artifacts, fingerprints, statuses other than their effect on who may add evidence, and every unit but one. A check is identified by its owner.

## What each piece establishes

| Piece | Establishes | Bound |
|---|---|---|
| `tla/LedgerIndependence.tla` with `Upstream.cfg` | The rule at upstream commit `c1c8a8c`, which bars only earlier assignment owners, lets a verifier of an archived attempt own the next attempt. TLC reports a six-state counterexample. | 6 agents, 3 waves |
| Same module with `Fixed.cfg` | Barring every earlier participant keeps the invariant over all reachable states (61,730 distinct states), including the `unassign`, `add-check -fingerprint`, and `add-check -wave` transitions of `audit-tool ledger`. | 6 agents, 3 waves |
| Same module with `Witness.cfg` | The search reaches a third attempt that has a verifier check while an archived attempt gained one too: the model is not vacuous. | 6 agents, 3 waves |
| `lean/Solution.lean` | `accept history = true ↔ Independent history` for the corrected rule, and a concrete history the upstream rule accepts although it is not independent. | none |
| Two Go tests in `skills/security-audit/audit-tool/internal/ledger`: the `verifier returns as owner` case of `TestPortedCases`, and `TestReassignmentHistories` | The validator rejects the counterexample, and accepts exactly the independent histories among those enumerated: every choice of owner and check owners, with archived attempts `covered` and the live state `planned`, `in_progress`, or `covered`. | 3 agents, 2 archived attempts plus the live state |

The model and the proof are about a model. Only the tests are about the validator. The model is narrower than the validator in two ways the tests cover: it gives every closed attempt a check by its owner, and the Lean history has no entry for an unassigned live state. The gap is in what the validator accepts; the workflow prose already asks for fresh agents. Upstream tracks it as issue 135.

## Reproduce

`formal/check.sh` runs [everystate](https://github.com/mattzcarey/everystate) 0.4.13, a TLC-compatible checker written in Rust, from `PATH` or from `EVERYSTATE`, and expects TLC's exit codes (0 and 12) and messages. The counts above were first produced with TLC 2.19 (tla2tools 1.7.4). everystate 0.4.13 reproduces them with the `Undefer` action included: 61,730 distinct states for `Fixed.cfg` and a six-state counterexample for `Upstream.cfg`. everystate rejects a prefix `UNION` followed by `\cup` at the same precedence level, so the model writes `(UNION ...) \cup Live`:

```sh
EVERYSTATE=/path/to/everystate formal/check.sh
```

Each release publishes a native binary per platform, so no Node or Rust toolchain is needed. For macOS on Apple silicon, the 0.4.13 archive's SHA-256 is the one the project's Homebrew formula pins:

```sh
curl -fLO https://github.com/mattzcarey/everystate/releases/download/v0.4.13/everystate-darwin-arm64.tar.gz
echo '007c7ecf51531580a227f0f8521ed36103b04bd64941be615057389d8305fb40  everystate-darwin-arm64.tar.gz' | shasum -a 256 -c -
tar -xzf everystate-darwin-arm64.tar.gz
```

The Linux archives are `everystate-linux-x64.tar.gz` (`5eed54097e679e41b8e669b2b701eaf6c9b56167fd51589d611f8330968f9691`) and `everystate-linux-arm64.tar.gz` (`932de13ec3686c40b46abca388408d61f9de7dba7a893144565ea3f658e16231`).

Lean 4.36.0, from `formal/lean`. `Challenge.lean` holds the statements with `sorry`, `Model.lean` the definitions they mention, and `comparator.json` the permitted axioms; read those three before trusting the result. `lake check` and `lake comparator` need `bwrap`, so they run on Linux only. Both exit 0 here, and `--paranoid` adds the four independent checkers bundled with Lean. `lake check` exits 1 on a project with a `sorry`, a declared axiom, or `native_decide`:

```sh
lake build
lake check
lake comparator --paranoid
```

The validator tests:

```sh
go -C skills/security-audit/audit-tool test ./internal/ledger -run 'TestPortedCases|TestReassignmentHistories'
```
