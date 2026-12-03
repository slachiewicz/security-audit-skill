------------------------- MODULE LedgerIndependence -------------------------
(***************************************************************************)
(* One coverage-ledger unit across critic reassignments.                   *)
(*                                                                         *)
(* Claim under check: an agent that produced evidence in an archived       *)
(* attempt (as assignment owner or as the owner of a check) produces no    *)
(* evidence in any later attempt of the same unit.  The prose requires it  *)
(* ("a fresh owner", "a fresh verifier that did not hunt it", "never copy  *)
(* an archived owner's checks into the live state").                       *)
(*                                                                         *)
(* Abstraction map, to the attempt rules in                                *)
(* skills/security-audit/audit-tool/internal/ledger:                       *)
(*   Barred with Rule = "owners"        the priorOwners set                *)
(*   Barred with Rule = "participants"  priorOwners plus priorCheckOwners  *)
(*   Assign guard                       "current assignment owner must be  *)
(*                                       fresh after reassignment"         *)
(*   Verify guard                       "prior assignment owner evidence   *)
(*                                       must remain in its archived       *)
(*                                       attempt"                          *)
(*   Reopen                             RECONNAISSANCE.md, `attempts`      *)
(*   Unassign, Verify, VerifyArchived   audit-tool ledger unassign,        *)
(*                                      add-check [-fingerprint], and      *)
(*                                      add-check -wave                    *)
(* Abstracted away: paths, artifacts, fingerprints, waves other than the   *)
(* attempt count, and every unit but one.  A check is identified by its    *)
(* owner, so two checks by one agent are one element.                      *)
(***************************************************************************)
EXTENDS Naturals, Sequences, FiniteSets

CONSTANTS Agents,    \* canonical agent IDs
          None,      \* the null owner
          MaxWave,   \* bound on the live wave number
          Rule       \* "owners" or "participants"

ASSUME /\ None \notin Agents
       /\ MaxWave \in Nat \ {0}
       /\ Rule \in {"owners", "participants"}

VARIABLES status, owner, checks, attempts

vars == <<status, owner, checks, attempts>>

Terminal == {"covered", "candidate", "blocked"}
Statuses == Terminal \cup {"planned", "in_progress", "deferred"}

Participants(att) == {att.owner} \cup att.checks
Live == (IF owner = None THEN {} ELSE {owner}) \cup checks

ArchivedOwners == {attempts[i].owner : i \in DOMAIN attempts}
ArchivedParticipants == UNION {Participants(attempts[i]) : i \in DOMAIN attempts}

Barred == IF Rule = "owners" THEN ArchivedOwners ELSE ArchivedParticipants

Init == /\ status = "planned"
        /\ owner = None
        /\ checks = {}
        /\ attempts = <<>>

\* The parent assigns the unit to a hunter.
Assign(a) == /\ status = "planned"
             /\ a \notin Barred
             /\ status' = "in_progress"
             /\ owner' = a
             /\ UNCHANGED <<checks, attempts>>

\* The hunter returns a terminal result that carries its own check.
Close(s) == /\ status = "in_progress"
            /\ status' = s
            /\ checks' = {owner}
            /\ UNCHANGED <<owner, attempts>>

\* The parent takes back a unit whose hunter failed or returned a malformed result.
Unassign == /\ status = "in_progress"
            /\ status' = "planned"
            /\ owner' = None
            /\ UNCHANGED <<checks, attempts>>

\* A verifier that did not hunt the unit adds an independently owned check.
\* With a fingerprint this also turns a covered or blocked unit into a candidate.
Verify(v) == /\ status \in Terminal
             /\ v # owner
             /\ v \notin Barred
             /\ status' = "candidate"
             /\ checks' = checks \cup {v}
             /\ UNCHANGED <<owner, attempts>>

\* Everyone the rule keeps away from archived attempt i: the other attempts
\* and the live state.
BarredFrom(i) ==
    IF Rule = "owners"
    THEN {attempts[j].owner : j \in DOMAIN attempts \ {i}}
             \cup (IF owner = None THEN {} ELSE {owner})
    ELSE (UNION {Participants(attempts[j]) : j \in DOMAIN attempts \ {i}}) \cup Live

\* A verifier adds a check to an archived candidate attempt.
VerifyArchived(i, v) ==
    /\ attempts[i].status = "candidate"
    /\ v # attempts[i].owner
    /\ v \notin BarredFrom(i)
    /\ attempts' = [attempts EXCEPT ![i].checks = @ \cup {v}]
    /\ UNCHANGED <<status, owner, checks>>

\* A coverage critic reopens the unit: archive the live record, start empty.
Reopen == /\ status \in Terminal
          /\ Len(attempts) + 1 < MaxWave
          /\ attempts' = Append(attempts, [owner |-> owner, checks |-> checks, status |-> status])
          /\ status' = "planned"
          /\ owner' = None
          /\ checks' = {}

\* Profile or budget stops further assignment.
Defer == /\ status = "planned"
         /\ status' = "deferred"
         /\ UNCHANGED <<owner, checks, attempts>>

\* audit-tool ledger undefer returns a deferred unit to planned.
Undefer == /\ status = "deferred"
           /\ status' = "planned"
           /\ UNCHANGED <<owner, checks, attempts>>

Next == \/ \E a \in Agents : Assign(a) \/ Verify(a)
        \/ \E a \in Agents, i \in DOMAIN attempts : VerifyArchived(i, a)
        \/ \E s \in Terminal : Close(s)
        \/ Unassign
        \/ Reopen
        \/ Defer
        \/ Undefer

Spec == Init /\ [][Next]_vars

-----------------------------------------------------------------------------
TypeOK == /\ status \in Statuses
          /\ owner \in Agents \cup {None}
          /\ checks \subseteq Agents
          /\ attempts \in Seq([owner : Agents, checks : SUBSET Agents, status : Terminal])

\* The state table in RECONNAISSANCE.md, restricted to the modelled fields.
StateTable == /\ status \in {"planned", "deferred"} => owner = None /\ checks = {}
              /\ status = "in_progress" => owner # None /\ checks = {}
              /\ status \in Terminal => owner # None /\ owner \in checks

\* What validateAttempts enforces at commit c1c8a8c: owners only.
OwnersFresh == /\ \A i, j \in DOMAIN attempts :
                    i < j => /\ attempts[i].owner # attempts[j].owner
                             /\ attempts[i].owner \notin attempts[j].checks
               /\ ArchivedOwners \cap Live = {}

\* The claim.
Independence == /\ \A i, j \in DOMAIN attempts :
                     i < j => Participants(attempts[i]) \cap Participants(attempts[j]) = {}
                /\ ArchivedParticipants \cap Live = {}

\* Reachability witness, expected to be violated: a third attempt that has a
\* verifier check exists while an archived attempt also gained one.  A model
\* in which this holds explores nothing useful.
NoDeepState == ~(/\ Len(attempts) = 2
                 /\ status = "candidate"
                 /\ Cardinality(checks) = 2
                 /\ \E i \in DOMAIN attempts : Cardinality(attempts[i].checks) = 3)
=============================================================================
