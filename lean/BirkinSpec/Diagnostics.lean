/-
  BirkinSpec.Diagnostics — Proved diagnostic evaluators for all five workflow contracts.

  Each evaluator returns both a boolean `admitted` decision and structured human-readable
  denial reasons, accompanied by machine-checked equivalence theorems proving:
    1. `(evalX ...).admitted = <provedPredicate> ...`
    2. Rejection never succeeds silently: `(evalX ...).admitted = false -> (evalX ...).reasons ≠ []`
-/

import BirkinSpec.PlanContract
import BirkinSpec.ScopeContract
import BirkinSpec.AuthorityContract
import BirkinSpec.StageAdmission
import BirkinSpec.ReviewClosure
import BirkinSpec.OpsAdmission
import BirkinSpec.DeliveryWorkflow
import BirkinSpec.LoopConvergence
import BirkinSpec.UnitConvergence
import BirkinSpec.FanoutAdmission
import BirkinSpec.TypographyContract

namespace BirkinSpec

structure Verdict where
  admitted : Bool
  reasons  : List String
  deriving DecidableEq, Repr

private def finalizeVerdict (admitted : Bool) (reasons : List String) (fallback : String) : Verdict :=
  if admitted then
    { admitted := true, reasons := [] }
  else
    { admitted := false, reasons := if reasons.isEmpty then [fallback] else reasons }

theorem finalizeVerdict_admitted (a : Bool) (rs : List String) (fb : String) :
    (finalizeVerdict a rs fb).admitted = a := by
  cases a <;> rfl

theorem finalizeVerdict_rejected_nonempty (rs : List String) (fb : String) :
    (finalizeVerdict false rs fb).reasons ≠ [] := by
  unfold finalizeVerdict
  cases rs with
  | nil => simp
  | cons r rest => simp

/-! ## 1. Plan Contract Diagnostics -/

private def planOrderReasonsAux (seen : List String) : List PlanTask → List String
  | [] => []
  | t :: rest =>
    let dup := if seen.contains t.id then [s!"[PLAN_DUPLICATE_ID] duplicate task ID '{t.id}'"] else []
    let badDeps := t.dependsOn.filterMap fun d =>
      if seen.contains d then none
      else some s!"[PLAN_DAG_ORDER] task '{t.id}': dependency '{d}' must appear earlier in dependency order"
    dup ++ badDeps ++ planOrderReasonsAux (t.id :: seen) rest

private def planTaskReasons (tasks : List PlanTask) (questions : List BlockingQuestion)
    (t : PlanTask) : List String :=
  let r1 := if t.allowedPathsNonempty then [] else [s!"[PLAN_SCOPE_PATH] task '{t.id}': allowed_paths must be nonempty"]
  let r2 := if t.verificationNonempty then [] else [s!"[PLAN_VERIFICATION] task '{t.id}': verification must be nonempty"]
  let r3 :=
    if t.status == .done && !t.hasCompletionEvidence then
      [s!"[PLAN_DONE_EVIDENCE] task '{t.id}': done status requires nonempty completion_evidence"]
    else []
  let r4 :=
    if (t.status == .inProgress || t.status == .done) && !allPrereqsDone tasks t then
      [s!"[PLAN_PREREQ_UNMET] task '{t.id}': status '{reprStr t.status}' requires all dependencies to be done"]
    else []
  let r5 :=
    if (isQuestionBlocked questions t.id || hasBlockedPrereq tasks t)
        && !(t.status == .blocked || t.status == .superseded) then
      [s!"[PLAN_BLOCK_PROPAGATION] task '{t.id}': blocked dependency or blocking question requires blocked/superseded status"]
    else []
  r1 ++ r2 ++ r3 ++ r4 ++ r5

private def planQuestionReasons (tasks : List PlanTask) (questions : List BlockingQuestion) : List String :=
  questions.foldr (fun q acc =>
    let qr := q.blocks.filterMap fun tid =>
      match taskById tasks tid with
      | none => some s!"[PLAN_QUESTION_TARGET] question '{q.id}' references unknown task '{tid}'"
      | some t =>
        if t.status == .blocked then none
        else some s!"[PLAN_QUESTION_TARGET] question '{q.id}' blocks task '{tid}', which must have status 'blocked'"
    qr ++ acc) []

def evalPlan (tasks : List PlanTask) (questions : List BlockingQuestion) : Verdict :=
  let ok := planValid tasks questions
  let reasons :=
    (if tasks.isEmpty then ["[PLAN_TASKS_EMPTY] tasks must be a nonempty list"] else [])
    ++ planOrderReasonsAux [] tasks
    ++ (tasks.foldr (fun t acc => planTaskReasons tasks questions t ++ acc) [])
    ++ planQuestionReasons tasks questions
  finalizeVerdict ok reasons "[PLAN_KERNEL_CONTRACT] Plan failed BirkinSpec.planValid"

theorem evalPlan_admitted_eq (tasks : List PlanTask) (questions : List BlockingQuestion) :
    (evalPlan tasks questions).admitted = planValid tasks questions :=
  finalizeVerdict_admitted _ _ _

theorem evalPlan_rejected_nonempty {tasks : List PlanTask} {questions : List BlockingQuestion}
    (h : planValid tasks questions = false) :
    (evalPlan tasks questions).reasons ≠ [] := by
  unfold evalPlan
  rw [h]
  exact finalizeVerdict_rejected_nonempty _ _

def evalPlanDispatch (intent : PlanIntent) (tasks : List PlanTask)
    (questions : List BlockingQuestion) (tid : String) : Verdict :=
  let ok := canDispatchMutating intent tasks questions tid
  let intentReasons :=
    if intent == .implement then [] else ["Plan intent is 'plan-only', which forbids mutating dispatch"]
  let pv := evalPlan tasks questions
  let taskReasons :=
    match taskById tasks tid with
    | none => [s!"Task '{tid}' not found in plan"]
    | some t =>
      (if t.status == .ready then [] else [s!"Task '{tid}' has status '{reprStr t.status}', not 'ready'"])
      ++ (if isQuestionBlocked questions tid then [s!"Task '{tid}' is blocked by an open question"] else [])
      ++ (if hasBlockedPrereq tasks t then [s!"Task '{tid}' has a blocked dependency"] else [])
      ++ (if allPrereqsDone tasks t then [] else [s!"Task '{tid}' has unfinished dependencies"])
  finalizeVerdict ok (intentReasons ++ pv.reasons ++ taskReasons)
    s!"Task '{tid}' failed BirkinSpec.canDispatchMutating"

theorem evalPlanDispatch_admitted_eq (intent : PlanIntent) (tasks : List PlanTask)
    (questions : List BlockingQuestion) (tid : String) :
    (evalPlanDispatch intent tasks questions tid).admitted =
      canDispatchMutating intent tasks questions tid :=
  finalizeVerdict_admitted _ _ _

/-! ## 2. Scope Contract Diagnostics -/

def overlappingWritesList (myWrites otherWrites : List String) : List String :=
  myWrites.filter fun p => otherWrites.any fun q => writePathsOverlap p q

def evalScope (auth : PathAuthority) (ds : List PathDecision)
    (myWrites otherWrites : List String) : Verdict :=
  let ok := scopeAdmitted auth ds myWrites otherWrites
  let pathReasons := (ds.zipIdx).filterMap fun (d, idx) =>
    if pathAdmitted auth d then none
    else if !d.insideRoot then
      some s!"path[{idx}]: escapes checkout root or fails realpath containment"
    else if d.matchedForbidden then
      some s!"path[{idx}]: matches forbidden_paths"
    else
      some s!"path[{idx}]: outside allowed_paths for requested authority"
  let overlapReasons := (overlappingWritesList myWrites otherWrites).map fun p =>
    s!"write path '{p}' overlaps an active concurrent unit on the same checkout"
  finalizeVerdict ok (pathReasons ++ overlapReasons) "Scope failed BirkinSpec.scopeAdmitted"

theorem evalScope_admitted_eq (auth : PathAuthority) (ds : List PathDecision)
    (myWrites otherWrites : List String) :
    (evalScope auth ds myWrites otherWrites).admitted =
      scopeAdmitted auth ds myWrites otherWrites :=
  finalizeVerdict_admitted _ _ _

/-! ## 3. Authority Contract Diagnostics -/

def evalAuthority (req : DispatchRequest) : Verdict :=
  let ok := dispatchAdmitted req
  let r1 := if req.forbiddenModel then ["Model matches forbidden denylist pattern"] else []
  let r2 :=
    if tierWithinAuthority req then []
    else if req.requestedTier == .F then
      ["Tier F requires a write-capable role and explicit unit authorization"]
    else
      ["Requested tier exceeds role authority"]
  let r3 :=
    if refusalNoEscalation req then []
    else ["A refusal retry cannot escalate authority"]
  let r4 :=
    if decide (req.retriesAfterFirst ≤ maxRetriesAfterFirst) then []
    else ["Retry limit exceeded"]
  let r5 :=
    if reviewerIndependent req then []
    else ["Reviewer independence requires a distinct known model or runtime"]
  finalizeVerdict ok (r1 ++ r2 ++ r3 ++ r4 ++ r5) "Dispatch failed BirkinSpec.dispatchAdmitted"

theorem evalAuthority_admitted_eq (req : DispatchRequest) :
    (evalAuthority req).admitted = dispatchAdmitted req :=
  finalizeVerdict_admitted _ _ _

/-! ## 4. Stage & Sawyer Contract Diagnostics -/

def evalStage (stage : LifecycleStage) (ev : StageEvidence) : Verdict :=
  let ok := stageAdmitted stage ev
  let req (minRank : Nat) (cond : Bool) (msg : String) : List String :=
    if stage.rank ≥ minRank && !cond then [msg] else []
  let reasons :=
    req 0 ev.treeBoundOk "Working tree does not match verified tree digest"
    ++ req 1 ev.receiptChainOk "Receipt ledger chain verification failed"
    ++ req 1 ev.toolchainMatched "Toolchain pin manifest mismatch"
    ++ req 1 (decide (0 < ev.discoveredTests)) "Zero discovered tests cannot admit verified stage"
    ++ req 1 (decide (ev.discoveredTests ≤ ev.executedTests)) "Partial test execution (executed < discovered)"
    ++ req 2 ev.reviewPassed "Independent review evidence is missing or failed"
    ++ req 3 ev.sawyerStagedExact "Sawyer exact staging verification failed"
    ++ req 3 ev.sawyerExcludedClean "Sawyer exclusion whitelist verification failed"
    ++ req 3 (!ev.gpgSignRequired || ev.gpgSigValid) "Required GPG commit signature verification failed"
    ++ req 4 ev.remoteHeadMatches "Remote head does not match pushed commit"
    ++ req 5 ev.ciPassed "CI pass evidence is missing or failed"
    ++ req 6 ev.releaseAuthorized "Explicit release authorization evidence is missing"
  finalizeVerdict ok reasons "Stage failed BirkinSpec.stageAdmitted"

theorem evalStage_admitted_eq (stage : LifecycleStage) (ev : StageEvidence) :
    (evalStage stage ev).admitted = stageAdmitted stage ev :=
  finalizeVerdict_admitted _ _ _

/-! ## 5. Review Closure Diagnostics -/

private def duplicateKeyReasonsAux (seen : List String) : List CanonicalReviewItem → List String
  | [] => []
  | it :: rest =>
    let dup := if seen.contains it.itemKey then [s!"Duplicate canonical review key '{it.itemKey}'"] else []
    dup ++ duplicateKeyReasonsAux (it.itemKey :: seen) rest

def evalReviewClosure (requestReReview : Bool) (items : List CanonicalReviewItem) : Verdict :=
  let ok := if requestReReview then canRequestReReview items else reviewClosureValid items
  let dupReasons := duplicateKeyReasonsAux [] items
  let itemReasons := items.foldr (fun it acc =>
    let r1 := if it.classification == .unclassified then [s!"Unclassified review item '{it.itemKey}'"] else []
    let r2 :=
      if !it.replied then
        [s!"Review item '{it.itemKey}' requires a reply and resolved threads require its URL"]
      else []
    let r3 :=
      if it.classification == .mustFix && !it.fixVerified then
        [s!"Unverified fix for '{it.itemKey}'"]
      else []
    let r4 :=
      if requestReReview && it.classification == .needsClarification then
        [s!"Clarification required for '{it.itemKey}' before re-review"]
      else []
    r1 ++ r2 ++ r3 ++ r4 ++ acc) []
  finalizeVerdict ok (dupReasons ++ itemReasons) "Review state failed BirkinSpec.ReviewClosure"

theorem evalReviewClosure_admitted_eq (requestReReview : Bool) (items : List CanonicalReviewItem) :
    (evalReviewClosure requestReReview items).admitted =
      (if requestReReview then canRequestReReview items else reviewClosureValid items) :=
  finalizeVerdict_admitted _ _ _

/-! ## 6. Operational Blocker & Cutover Admission Diagnostics -/

def evalBlocker (ev : BlockerEvidence) : Verdict :=
  let ok := blockerAdmitted ev
  let r1 :=
    if ev.observedPremises == 0 then
      ["[BLOCKER_NO_OBSERVED_PREMISES] Escalation requires at least one machine-observed premise"]
    else []
  let r2 :=
    if ev.unverifiedAssumptions > 0 then
      [s!"[BLOCKER_UNVERIFIED_ASSUMPTION] {ev.unverifiedAssumptions} unverified assumption(s) block escalation"]
    else []
  let r3 :=
    if ev.remainingAuthorizedPaths > 0 then
      [s!"[BLOCKER_PATHS_UNEXHAUSTED] {ev.remainingAuthorizedPaths} authorized remediation path(s) remain unexhausted"]
    else []
  let r4 :=
    if ev.kind == .serviceReload && !ev.unitInspected then
      ["[BLOCKER_UNIT_UNINSPECTED] Service unit definition must be inspected before claiming a reload blocker"]
    else []
  let r5 :=
    if ev.kind == .serviceReload && !ev.processOwnerInspected then
      ["[BLOCKER_OWNER_UNINSPECTED] Live process owner must be inspected before claiming a reload blocker"]
    else []
  let r6 :=
    if ev.kind == .serviceReload && selfReloadAvailable ev then
      ["[BLOCKER_SELF_RELOAD_AVAILABLE] Self-service reload path is available (caller-owned auto-restart, passwordless sudo, or user unit); do not escalate to owner"]
    else []
  finalizeVerdict ok (r1 ++ r2 ++ r3 ++ r4 ++ r5 ++ r6) "Blocker failed BirkinSpec.blockerAdmitted"

theorem evalBlocker_admitted_eq (ev : BlockerEvidence) :
    (evalBlocker ev).admitted = blockerAdmitted ev :=
  finalizeVerdict_admitted _ _ _

theorem evalBlocker_rejected_nonempty {ev : BlockerEvidence} (h : blockerAdmitted ev = false) :
    (evalBlocker ev).reasons ≠ [] := by
  unfold evalBlocker
  rw [h]
  exact finalizeVerdict_rejected_nonempty _ _

def evalCutover (ev : CutoverEvidence) : Verdict :=
  let ok := cutoverAdmitted ev
  let r1 :=
    if !ev.configValid then
      ["[CUTOVER_CONFIG_INVALID] Service configuration validation failed or was not run"]
    else []
  let r2 :=
    if !ev.serviceActive then
      ["[CUTOVER_SERVICE_INACTIVE] Target service is not active and running"]
    else []
  let r3 :=
    if !ev.configReloaded then
      ["[CUTOVER_STALE_CONFIG] Running service predates on-disk config modification (reload required)"]
    else []
  let r4 :=
    if !ev.originHealthy then
      ["[CUTOVER_ORIGIN_UNHEALTHY] Direct origin health probe failed or was not verified"]
    else []
  let r5 :=
    if !ev.edgeProbeOk then
      ["[CUTOVER_EDGE_PROBE_FAILED] Public edge probe failed"]
    else []
  let r6 :=
    if ev.edgeAuthRedirectOnly && (!ev.configReloaded || !ev.originHealthy) then
      ["[CUTOVER_EDGE_REDIRECT_ONLY] Edge auth redirect (302) intercepts before origin and does not prove reload or origin health"]
    else []
  finalizeVerdict ok (r1 ++ r2 ++ r3 ++ r4 ++ r5 ++ r6) "Cutover failed BirkinSpec.cutoverAdmitted"

theorem evalCutover_admitted_eq (ev : CutoverEvidence) :
    (evalCutover ev).admitted = cutoverAdmitted ev :=
  finalizeVerdict_admitted _ _ _

theorem evalCutover_rejected_nonempty {ev : CutoverEvidence} (h : cutoverAdmitted ev = false) :
    (evalCutover ev).reasons ≠ [] := by
  unfold evalCutover
  rw [h]
  exact finalizeVerdict_rejected_nonempty _ _

/-! ## 7. Global Delivery Workflow Diagnostics -/

def evalDelivery (action : DeliveryAction) (ev : DeliveryEvidence) : Verdict :=
  let ok := deliveryAdmitted action ev
  let reasons :=
    match action with
    | .commit =>
      if !ev.prRequired || !ev.hasRemote || !ev.hasCommits || ev.isMergeCommit then []
      else
        (if ev.isProtectedBranch then
          ["[DELIVERY_PROTECTED_COMMIT] Direct commits to a protected default branch are forbidden; create a feature branch first (`git checkout -b <type>/<topic>`)."]
         else [])
        ++ (if !ev.isFeatureBranch then
          ["[DELIVERY_NOT_FEATURE_BRANCH] Committing requires a named feature branch (not a protected branch or detached HEAD)."]
         else [])
    | .push =>
      (if !ev.receiptsVerified then
        ["[DELIVERY_RECEIPTS_MISSING] Missing passing revision-pinned Birkin verification receipts for the pushed commit."]
       else [])
      ++ (if ev.prRequired && ev.isProtectedBranch then
        ["[DELIVERY_PROTECTED_PUSH] Direct push to a protected default branch is forbidden; push a feature branch and open a Pull Request."]
       else [])
      ++ (if ev.prRequired && !ev.isFeatureBranch then
        ["[DELIVERY_NOT_FEATURE_BRANCH] Pushing requires a non-protected feature branch when PR workflow is required."]
       else [])
    | .complete =>
      (if !ev.cleanTree then
        ["[DELIVERY_DIRTY_TREE] Working tree has uncommitted changes; commit and push on a feature branch before completing."]
       else [])
      ++ (if !ev.receiptsVerified then
        ["[DELIVERY_RECEIPTS_MISSING] Missing passing revision-pinned Birkin receipts for current HEAD."]
       else [])
      ++ (if ev.prRequired && ev.hasRemote && !ev.mergedViaPr then
        (if ev.isProtectedBranch then
          ["[DELIVERY_PROTECTED_UNMERGED] HEAD is on a protected branch with no verified merged PR; move work to a feature branch and open a PR."]
         else [])
        ++ (if !ev.isFeatureBranch then
          ["[DELIVERY_NOT_FEATURE_BRANCH] Completion requires a feature branch (or PR-merged HEAD) when PR workflow is required."]
         else [])
        ++ (if !ev.remoteHeadMatches then
          ["[DELIVERY_REMOTE_HEAD_MISMATCH] Feature branch HEAD is not pushed to remote."]
         else [])
        ++ (if !ev.prExists then
          ["[DELIVERY_PR_MISSING] No Pull Request exists for the pushed feature branch; create one with `gh pr create`."]
         else [])
        ++ (if ev.prExists && !ev.prHeadMatches then
          ["[DELIVERY_PR_HEAD_MISMATCH] Pull Request head SHA does not match current local HEAD; push latest commits to the PR branch."]
         else [])
       else [])
  finalizeVerdict ok reasons "Delivery failed BirkinSpec.deliveryAdmitted"

theorem evalDelivery_admitted_eq (action : DeliveryAction) (ev : DeliveryEvidence) :
    (evalDelivery action ev).admitted = deliveryAdmitted action ev :=
  finalizeVerdict_admitted _ _ _

theorem evalDelivery_rejected_nonempty {action : DeliveryAction} {ev : DeliveryEvidence}
    (h : deliveryAdmitted action ev = false) :
    (evalDelivery action ev).reasons ≠ [] := by
  unfold evalDelivery
  rw [h]
  exact finalizeVerdict_rejected_nonempty _ _

/-! ## 8. Global Self-Hosted Multilingual Typography Diagnostics -/

def evalTypography (ev : TypographyEvidence) : Verdict :=
  let ok := typographyAdmitted ev
  let reasons :=
    if !ev.isWebUiRepo then []
    else
      (if ev.externalFontCdnCount > 0 then
        [s!"[UI_EXTERNAL_FONT_CDN] Found {ev.externalFontCdnCount} external font CDN reference(s); self-host fonts via @fontsource* or local @font-face instead of external CDNs."]
       else [])
      ++ (if ev.bodyPaltCount > 0 then
        [s!"[UI_BODY_PALT_FORBIDDEN] Found {ev.bodyPaltCount} body-level 'palt' font-feature-settings rule(s); restrict 'palt' to headings (h1-h3) so Japanese punctuation rhythm stays intact."]
       else [])
      ++ (if ev.requireSelfHosted && !ev.hasFontImportInEntry then
        ["[UI_FONT_IMPORT_MISSING] Web/UI repository declares no self-hosted font imports (@fontsource*, @font-face, or next/font/local) in CSS/TS entrypoints."]
       else [])
      ++ (if ev.requireSelfHosted && ev.requireLatinFont && !ev.hasSelfHostedLatin then
        ["[UI_SELF_HOSTED_LATIN_FONT_MISSING] Web/UI repository must self-host a Latin UI sans font (e.g. @fontsource-variable/inter, @fontsource-variable/ibm-plex-sans, or local @font-face)."]
       else [])
      ++ (if ev.requireSelfHosted && ev.requireJapaneseFont && !ev.hasSelfHostedJapanese then
        ["[UI_SELF_HOSTED_JAPANESE_FONT_MISSING] Web/UI repository must self-host a Japanese font (e.g. @fontsource/ibm-plex-sans-jp or @fontsource/biz-udpgothic) instead of relying on OS fallbacks."]
       else [])
  finalizeVerdict ok reasons "Typography failed BirkinSpec.typographyAdmitted"

theorem evalTypography_admitted_eq (ev : TypographyEvidence) :
    (evalTypography ev).admitted = typographyAdmitted ev :=
  finalizeVerdict_admitted _ _ _

theorem evalTypography_rejected_nonempty {ev : TypographyEvidence}
    (h : typographyAdmitted ev = false) :
    (evalTypography ev).reasons ≠ [] := by
  unfold evalTypography
  rw [h]
  exact finalizeVerdict_rejected_nonempty _ _

/-! ## 9. PR CI & Review Convergence Loop Diagnostics -/

def evalLoop (ev : LoopEvidence) : Verdict :=
  let ok := loopConverged ev
  let reasons :=
    (if !ev.cleanTree then
      ["[LOOP_DIRTY_TREE] Working tree has uncommitted changes; commit and verify before converging."]
     else [])
    ++ (if !ev.receiptsVerified then
      ["[LOOP_RECEIPTS_MISSING] Missing passing revision-pinned Birkin receipts for current HEAD."]
     else [])
    ++ (if !ev.prExists then
      ["[LOOP_PR_MISSING] No Pull Request found for current branch/HEAD; push and open a PR."]
     else [])
    ++ (if ev.prExists && !ev.prOpenOrMerged then
      ["[LOOP_PR_CLOSED] Pull Request is closed without merge; reopen or open a fresh PR."]
     else [])
    ++ (if ev.prExists && !ev.prHeadMatches then
      ["[LOOP_PR_HEAD_MISMATCH] Pull Request head SHA does not match current local HEAD; push latest commits."]
     else [])
    ++ (if ev.requireCi && ev.ciFailed > 0 then
      [s!"[LOOP_CI_FAILED] {ev.ciFailed} CI check(s) failed on PR HEAD; inspect failed logs, fix, and push."]
     else [])
    ++ (if ev.requireCi && ev.ciPending > 0 then
      [s!"[LOOP_CI_PENDING] {ev.ciPending} CI check(s) still queued or in progress on PR HEAD."]
     else [])
    ++ (if ev.requireCi && ev.ciChecksObserved == 0 then
      ["[LOOP_CI_NO_CHECKS] Zero CI checks observed on PR HEAD; wait for CI registration or verify workflow triggers."]
     else [])
    ++ (if ev.requireZeroUnresolved && !ev.reviewsObserved then
      ["[LOOP_REVIEWS_UNOBSERVED] Pull Request review state was not completely observed (API rate-limited, 404, or unavailable); cannot admit while reviews are required."]
     else [])
    ++ (if ev.requireZeroUnresolved && ev.changesRequested > 0 then
      [s!"[LOOP_CHANGES_REQUESTED] {ev.changesRequested} reviewer(s) currently request changes on PR."]
     else [])
    ++ (if ev.requireZeroUnresolved && ev.unresolvedReviews > 0 then
      [s!"[LOOP_UNRESOLVED_REVIEWS] {ev.unresolvedReviews} unresolved review finding(s) remain on PR HEAD."]
     else [])
    ++ (if ev.rateLimited && !ev.allowRateLimited then
      ["[LOOP_RATE_LIMITED] GitHub API or automated reviewer rate limit reached (fail-closed; retry later or pass --allow-rate-limited)."]
     else [])
  finalizeVerdict ok reasons "PR loop failed BirkinSpec.loopConverged"

theorem evalLoop_admitted_eq (ev : LoopEvidence) :
    (evalLoop ev).admitted = loopConverged ev :=
  finalizeVerdict_admitted _ _ _

theorem evalLoop_rejected_nonempty {ev : LoopEvidence} (h : loopConverged ev = false) :
    (evalLoop ev).reasons ≠ [] := by
  unfold evalLoop
  rw [h]
  exact finalizeVerdict_rejected_nonempty _ _

/-! ## 10. Zero-Trust Unit Convergence Loop Diagnostics -/

def evalUnitConvergence (ev : UnitEvalEvidence) : Verdict :=
  let ok := unitAccepted ev
  let reasons :=
    (if !ev.evidenceBoundToTree then
      ["[UNIT_TREE_UNBOUND] Worker claimed tree digest does not match live working tree digest (stale or tampered evidence)."]
     else [])
    ++ (if !ev.definitionsDisclosed then
      ["[UNIT_DEFINITIONS_UNDISCLOSED] Verification checks must disclose explicit id, kind, command, pass_condition, and boundary."]
     else [])
    ++ (if !ev.checksReplayedByOrchestrator then
      ["[UNIT_CHECKS_NOT_REPLAYED] Orchestrator did not independently replay declared checks or verify tree-bound Birkin receipts; worker self-reports are never trusted."]
     else [])
    ++ (if !ev.workerClaimsMatchObserved then
      ["[UNIT_CLAIM_MISMATCH] Worker claimed check outcome contradicts independent orchestrator observation."]
     else [])
    ++ (if !ev.scopeVerified then
      ["[UNIT_SCOPE_VIOLATION] Live changed paths failed independent allowed_paths/forbidden_paths/overlap scope verification."]
     else [])
    ++ (if !ev.mutationClean then
      ["[UNIT_MUTATION_DIRTY] Partial or failed file mutation detected (failed_edits > 0 or baseline regression)."]
     else [])
    ++ (if ev.infraFailure then
      ["[UNIT_INFRA_FAILURE] Attempt hit external infrastructure failure (rate limit/timeout/auth); backoff instead of blind code retry."]
     else [])
    ++ (if ev.checkSetChanged then
      ["[UNIT_CHECK_SET_CHANGED] Disclosed verification check set changed compared to the prior attempt without explicit authorization; progress cannot be inferred across non-equivalent check sets."]
     else [])
    ++ (if ev.observedCheckCount == 0 then
      ["[UNIT_ZERO_CHECKS] Zero verification checks were independently observed; cannot accept without executable evidence."]
     else [])
    ++ (if ev.failedCheckCount > 0 then
      [s!"[UNIT_CHECKS_FAILED] {ev.failedCheckCount} independently observed check(s) failed."]
     else [])
    ++ (if ev.attempt == 0 || ev.maxAttempts == 0 || ev.attempt > ev.maxAttempts then
      [s!"[UNIT_ATTEMPT_BUDGET] Attempt {ev.attempt} is outside allowed bound 1..={ev.maxAttempts}."]
     else [])
    ++ (if ev.independentReviewRequired && !ev.independentReviewPassed then
      ["[UNIT_REVIEW_REQUIRED] Independent review is required for this unit and has not passed."]
     else [])
    ++ (if !ok && ev.repeatedFailureSignature then
      ["[UNIT_REPEATED_FAILURE_SIGNATURE] Current failure signature matches a prior attempt; blind retry is forbidden."]
     else [])
    ++ (if !ok && unitStalled ev then
      [s!"[UNIT_PROGRESS_STALLED] Failed check count did not strictly decrease (prev={ev.prevFailedCheckCount}, current={ev.failedCheckCount}); diagnostic pivot or stop required."]
     else [])
  finalizeVerdict ok reasons "Unit evaluation failed BirkinSpec.unitAccepted"

theorem evalUnitConvergence_admitted_eq (ev : UnitEvalEvidence) :
    (evalUnitConvergence ev).admitted = unitAccepted ev :=
  finalizeVerdict_admitted _ _ _

theorem evalUnitConvergence_rejected_nonempty {ev : UnitEvalEvidence} (h : unitAccepted ev = false) :
    (evalUnitConvergence ev).reasons ≠ [] := by
  unfold evalUnitConvergence
  rw [h]
  exact finalizeVerdict_rejected_nonempty _ _

/-! ## 11. Pre-Spawn Delegation & Fan-Out Admission Diagnostics -/

private def evalVerifierGroupReasons (req : FanoutRequest) (vg : VerifierGroup) : List String :=
  (if vg.verifierId.isEmpty || !vg.cardObserved then [s!"[FANOUT_VERIFIER_MISSING] Verifier card '{vg.verifierId}' was not observed on the Kanban board."] else [])
  ++ (if !vg.statusPending then [s!"[FANOUT_VERIFIER_STALE] Verifier card '{vg.verifierId}' must be in pending ('todo'/'ready') state before worker admission."] else [])
  ++ (if vg.verifierModel.isEmpty then [s!"[FANOUT_VERIFIER_MODEL_UNPINNED] Verifier card '{vg.verifierId}' must declare an explicitly pinned independent model."] else [])
  ++ (if decide (vg.workers.length < effectiveMinWorkersPerVerifier req) || decide (maxWorkersPerVerifier < vg.workers.length) then
        [s!"[FANOUT_VERIFIER_GROUP_SIZE] Verifier '{vg.verifierId}' covers {vg.workers.length} worker(s); expected {effectiveMinWorkersPerVerifier req}..={maxWorkersPerVerifier} workers per verifier."]
      else [])
  ++ (if !fanoutIdsUnique (vg.workers.map (fun w => w.workerId)) || !fanoutIdsUnique (vg.workers.map effectiveWorkerCardId) || vg.workers.any (fun w => effectiveWorkerCardId w == vg.verifierId) then
        [s!"[FANOUT_VERIFIER_GROUP_IDS] Verifier '{vg.verifierId}' contains duplicate worker/card IDs or Kanban card self-reference."]
      else [])
  ++ (vg.workers.filterMap fun w =>
        if workerLinkAdmitted vg w then none
        else if !w.cardObserved || w.workerId.isEmpty then
          some s!"[FANOUT_WORKER_CARD_MISSING] Worker card '{w.workerId}' was not observed on the Kanban board."
        else if !w.statusLive then
          some s!"[FANOUT_WORKER_CARD_STALE] Worker card '{w.workerId}' is not in an active/ready Kanban state."
        else if !w.linkedParent then
          some s!"[FANOUT_KANBAN_LINK_MISSING] Worker card '{w.workerId}' is not confirmed as a parent of verifier '{vg.verifierId}'."
        else
          some s!"[FANOUT_VERIFIER_NOT_INDEPENDENT] Verifier '{vg.verifierId}' does not have an independent pinned model or distinct explicit runtime from worker '{w.workerId}'.")

def evalFanout (req : FanoutRequest) : Verdict :=
  let ok := fanoutAdmitted req
  let base := if !req.payloadWellFormed then ["[FANOUT_MALFORMED_PAYLOAD] Malformed, spoofed, or unexpected delegation payload shape."] else []
  let surfaceReasons :=
    match req.surface with
    | .directDelegate =>
      (if req.hasPeerDependency then ["[FANOUT_PEER_DEPENDENCY_FORBIDDEN] Direct delegate_task forbids explicit peer dependencies (depends_on/after/blocked_by/requires); use a structured plan and Kanban board."] else [])
      ++ (if req.isControlAction then
            (if req.hasSpawnPayload || req.candidateCount != 0 then ["[FANOUT_CONTROL_SPAWN_MIXED] Control actions (list/stop/steer) cannot carry spawn payloads."] else [])
          else
            (if !req.runtimeStateObserved then ["[FANOUT_RUNTIME_UNOBSERVED] Trusted per-parent runtime subagent state was not observed; refusing unverified spawn."] else [])
            ++ (if req.isChildOrWorker then ["[FANOUT_NESTED_DELEGATION_FORBIDDEN] Delegated child sessions and Kanban workers cannot initiate nested fan-out."] else [])
            ++ (if !req.hasSpawnPayload || req.candidateCount == 0 then ["[FANOUT_EMPTY_SPAWN] Direct delegate_task spawn requires at least one non-empty unit."] else [])
            ++ (match req.directFanoutLimit with
                  | none => []
                  | some limit =>
                    if req.activeCount + req.pendingCount + req.candidateCount > limit then
                      [s!"[FANOUT_DIRECT_CAP_EXCEEDED] Direct delegate_task exceeds the configured per-parent cap of {limit} concurrent units (active={req.activeCount}, pending={req.pendingCount}, candidate={req.candidateCount}). Raise the owner limit or route 3+ parallel workers through a structured plan with Kanban verifiers (note: initial admission never proves review)."]
                    else []))
    | .structuredPlan =>
      (if !fanoutIdsUnique req.waveWorkerIds || !req.waveWorkerIds.all (fun wid => !wid.isEmpty) then
         ["[FANOUT_WAVE_IDS_INVALID] Plan active wave worker IDs must be non-empty and distinct."]
       else [])
      ++ (if req.waveWorkerIds.length < minPlanVerifierWave then []
          else
            (if req.noReceiptBypass then ["[FANOUT_NO_RECEIPT_BYPASS] 3+ worker fan-out admission forbids --no-receipt or disabled telemetry because mandatory review obligations must be durably recorded."] else [])
            ++ (if !req.kanbanObserved then ["[FANOUT_KANBAN_UNOBSERVED] 3+ active plan workers require verified Kanban card and verifier-link observations (initial admission never proves review)."] else [])
            ++ (if !planVerifierCoverageExact req.waveWorkerIds req.verifierGroups then
                  ["[FANOUT_VERIFIER_COVERAGE_INVALID] Active wave workers require disjoint, complete, exact coverage by confirmed Kanban verifiers."]
                else [])
            ++ (req.verifierGroups.foldr (fun vg acc => evalVerifierGroupReasons req vg ++ acc) []))
  finalizeVerdict ok (base ++ surfaceReasons) "[FANOUT_KERNEL_CONTRACT] Request failed BirkinSpec.fanoutAdmitted"

theorem evalFanout_admitted_eq (req : FanoutRequest) :
    (evalFanout req).admitted = fanoutAdmitted req :=
  finalizeVerdict_admitted _ _ _

theorem evalFanout_rejected_nonempty {req : FanoutRequest} (h : fanoutAdmitted req = false) :
    (evalFanout req).reasons ≠ [] := by
  unfold evalFanout
  rw [h]
  exact finalizeVerdict_rejected_nonempty _ _

end BirkinSpec
