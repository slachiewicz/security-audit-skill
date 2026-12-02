import Model

/-- The validator accepts exactly the independent histories, for any number of
agents and attempts. -/
theorem accept_iff_independent (history : List Attempt) :
    accept history = true ↔ Independent history := sorry

/-- The upstream rule accepts a history that is not independent. -/
theorem owners_rule_unsound :
    acceptOwners verifierReturns = true ∧ ¬ Independent verifierReturns := sorry
