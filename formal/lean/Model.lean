/-!
# Reassignment histories of one coverage-ledger unit

Trusted definitions: read these before trusting any theorem stated over them.
They model `validateAttempts` in
`skills/security-audit/audit-tool/internal/ledger/validate.go`. A history lists the
archived attempts in wave order, followed by the live state as its last entry.
Agent IDs are natural numbers. Paths, artifacts, fingerprints, and statuses
are abstracted away, as in `formal/tla/LedgerIndependence.tla`.
-/

structure Attempt where
  owner : Nat
  checks : List Nat

/-- Every agent with evidence in the attempt: its owner and its check owners. -/
def Attempt.participants (a : Attempt) : List Nat := a.owner :: a.checks

/-- The validator's rule: an attempt is accepted when none of its participants
is barred, and all of its participants are barred from later attempts. -/
def acceptFrom (barred : List Nat) : List Attempt → Bool
  | [] => true
  | a :: rest =>
    a.participants.all (fun p => !barred.contains p) &&
      acceptFrom (a.participants ++ barred) rest

def accept (history : List Attempt) : Bool := acceptFrom [] history

/-- The rule at upstream commit c1c8a8c: only assignment owners are barred. -/
def acceptOwnersFrom (barred : List Nat) : List Attempt → Bool
  | [] => true
  | a :: rest =>
    a.participants.all (fun p => !barred.contains p) &&
      acceptOwnersFrom (a.owner :: barred) rest

def acceptOwners (history : List Attempt) : Bool := acceptOwnersFrom [] history

/-- No agent takes part in two different attempts. -/
def Independent : List Attempt → Prop
  | [] => True
  | a :: rest =>
    (∀ b ∈ rest, ∀ p ∈ a.participants, p ∉ b.participants) ∧ Independent rest

/-- The history TLC reports for `Upstream.cfg`: agent 2 verifies the first
attempt and then owns the second. -/
def verifierReturns : List Attempt := [⟨1, [1, 2]⟩, ⟨2, []⟩]
