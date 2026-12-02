import Model

theorem acceptFrom_iff (barred : List Nat) (history : List Attempt) :
    acceptFrom barred history = true ↔
      (∀ b ∈ history, ∀ p ∈ b.participants, p ∉ barred) ∧ Independent history := by
  induction history generalizing barred with
  | nil => simp [acceptFrom, Independent]
  | cons a rest ih =>
    simp only [acceptFrom, Bool.and_eq_true, ih, Independent]
    grind

theorem accept_iff_independent (history : List Attempt) :
    accept history = true ↔ Independent history := by
  simp [accept, acceptFrom_iff]

theorem owners_rule_unsound :
    acceptOwners verifierReturns = true ∧ ¬ Independent verifierReturns := by
  refine ⟨by decide, ?_⟩
  simp [verifierReturns, Independent, Attempt.participants]
