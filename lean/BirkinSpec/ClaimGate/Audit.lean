import BirkinSpec.ClaimGate

open BirkinSpec.ClaimGate

#check gate_admit_no_uncited
#check gate_admit_means_checked
#check gate_state_report_needs_action
#check gate_append_uncited_rejected
#check gate_prepend_uncited_rejected
#check gate_prose_prefix_neutral
#check gate_clarify_only_rejected
#check gate_hypothesis_needs_settle
#check postaudit_cannot_send
#check rejected_never_sent
#check postaudit_clean
#check postaudit_records_violation
#check evidence_is_external
#check gate_accepts_cited
#check gate_accepts_labelled_hypothesis
#check gate_rejects_uncited_zmk
#check gate_rejects_uncited_manual
#check gate_rejects_clarify_only

#print axioms gate_admit_no_uncited
#print axioms gate_admit_means_checked
#print axioms gate_state_report_needs_action
#print axioms gate_append_uncited_rejected
#print axioms gate_prepend_uncited_rejected
#print axioms gate_prose_prefix_neutral
#print axioms gate_clarify_only_rejected
#print axioms gate_hypothesis_needs_settle
#print axioms postaudit_cannot_send
#print axioms rejected_never_sent
#print axioms postaudit_clean
#print axioms postaudit_records_violation
#print axioms evidence_is_external
#print axioms gate_accepts_cited
#print axioms gate_accepts_labelled_hypothesis
#print axioms gate_rejects_uncited_zmk
#print axioms gate_rejects_uncited_manual
#print axioms gate_rejects_clarify_only

def requiredTheorems : List String := [
  "gate_admit_no_uncited",
  "gate_admit_means_checked",
  "gate_state_report_needs_action",
  "gate_append_uncited_rejected",
  "gate_prepend_uncited_rejected",
  "gate_prose_prefix_neutral",
  "gate_clarify_only_rejected",
  "gate_hypothesis_needs_settle",
  "postaudit_cannot_send",
  "rejected_never_sent",
  "postaudit_clean",
  "postaudit_records_violation",
  "evidence_is_external",
  "gate_accepts_cited",
  "gate_accepts_labelled_hypothesis",
  "gate_rejects_uncited_zmk",
  "gate_rejects_uncited_manual",
  "gate_rejects_clarify_only"
]

def main : IO Unit := do
  IO.println s!"audited {requiredTheorems.length} theorems by name"
  for n in requiredTheorems do
    IO.println s!"  {n}"
