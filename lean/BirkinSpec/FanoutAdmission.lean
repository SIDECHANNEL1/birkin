/-
  BirkinSpec.FanoutAdmission — Formally verified pre-spawn delegation and fan-out admission
  across direct Hermes `delegate_task` hooks and plan-driven `birkin unit admit` workflows.

  Proves fail-closed invariants:
  1. Malformed payloads and explicit peer dependencies on direct `delegate_task` calls
     always fail closed.
  2. Pure control calls (`list`, `stop`, `steer` with zero spawn payload and no peer
     dependency) are admitted even when concurrent slots are full, while control calls
     smuggling spawn payloads fail closed.
  3. Direct `delegate_task` spawns require observed runtime state, non-child/non-worker
     caller context, positive candidate count, and a non-exceeded delegation limit:
     `active + pending + candidate ≤ n` when the request pins a finite limit `some n`,
     and no occupancy bound at all when the request carries `none` (owner default =
     unlimited). A finite limit stays expressible for constrained (non-owner) callers.
  4. Structured plan waves with `< 3` distinct active implementers (`in_progress` plus
     candidate) admit without counting sequential `ready` backlogs.
  5. Structured plan waves with `3+` distinct active implementers reject `--no-receipt`
     bypasses and unobserved Kanban boards, require disjoint and complete verifier-group
     coverage over `effectiveMinWorkersPerVerifier ..= 4` workers per confirmed pending
     verifier card with a pinned independent model (distinct model or distinct explicit
     runtime), and latch mandatory post-execution review (`fanoutRequiresReview = true`).
     The per-verifier worker floor is owner-configurable upward only: a request may pin
     `planVerifierThreshold := some n`, but the kernel floor `minWorkersPerVerifier`
     always dominates (`n` below the floor is clamped up, never weakened).
  6. A passed initial admission never proves review (`initialAdmissionProvesReview = false`).
-/

namespace BirkinSpec

inductive FanoutSurface where
  | directDelegate
  | structuredPlan
  deriving DecidableEq, Repr

def minPlanVerifierWave : Nat := 3
def minWorkersPerVerifier : Nat := 2
def maxWorkersPerVerifier : Nat := 4

structure FanoutWorkerLink where
  workerId      : String
  workerCardId  : String := ""
  cardObserved  : Bool
  statusLive    : Bool
  linkedParent  : Bool
  workerModel   : String
  workerRuntime : String
  deriving DecidableEq, Repr

def effectiveWorkerCardId (w : FanoutWorkerLink) : String :=
  if w.workerCardId.isEmpty then w.workerId else w.workerCardId

structure VerifierGroup where
  verifierId      : String
  cardObserved    : Bool
  statusPending   : Bool
  verifierModel   : String
  verifierRuntime : String
  workers         : List FanoutWorkerLink
  deriving DecidableEq, Repr

structure FanoutRequest where
  surface              : FanoutSurface
  payloadWellFormed    : Bool
  isControlAction      : Bool
  hasSpawnPayload      : Bool
  hasPeerDependency    : Bool
  runtimeStateObserved : Bool
  isChildOrWorker      : Bool
  activeCount          : Nat
  pendingCount         : Nat
  candidateCount       : Nat
  noReceiptBypass      : Bool
  kanbanObserved       : Bool
  waveWorkerIds        : List String
  verifierGroups       : List VerifierGroup
  /-- Optional per-request direct-delegation limit. `none` (the default) admits an
      unbounded number of concurrent spawns; `some n` bounds `active + pending +
      candidate` by `n`. The owner configuration leaves this unset. -/
  directFanoutLimit    : Option Nat := none
  /-- Optional upward override of the per-verifier worker floor. `none` (the default)
      keeps `minWorkersPerVerifier`; `some n` raises the effective floor to
      `max minWorkersPerVerifier n`, so a request can never weaken it. -/
  planVerifierThreshold : Option Nat := none
  deriving DecidableEq, Repr

def fanoutIdsUniqueAux (seen : List String) : List String → Bool
  | [] => true
  | x :: rest => (!seen.contains x) && fanoutIdsUniqueAux (x :: seen) rest

def fanoutIdsUnique (xs : List String) : Bool :=
  fanoutIdsUniqueAux [] xs

def fanoutStrDistinct (a b : String) : Bool :=
  (!a.isEmpty) && (!b.isEmpty) && (a != b)

def effectiveMinWorkersPerVerifier (req : FanoutRequest) : Nat :=
  max minWorkersPerVerifier (req.planVerifierThreshold.getD 0)

def directFanoutWithinLimit (req : FanoutRequest) : Bool :=
  match req.directFanoutLimit with
  | none => true
  | some limit => decide (req.activeCount + req.pendingCount + req.candidateCount ≤ limit)

def workerIndependentOfVerifier (vg : VerifierGroup) (w : FanoutWorkerLink) : Bool :=
  (!vg.verifierModel.isEmpty)
  && (fanoutStrDistinct vg.verifierModel w.workerModel
      || fanoutStrDistinct vg.verifierRuntime w.workerRuntime)

def workerLinkAdmitted (vg : VerifierGroup) (w : FanoutWorkerLink) : Bool :=
  (!w.workerId.isEmpty)
  && w.cardObserved
  && w.statusLive
  && w.linkedParent
  && workerIndependentOfVerifier vg w

def verifierGroupAdmitted (req : FanoutRequest) (vg : VerifierGroup) : Bool :=
  (!vg.verifierId.isEmpty)
  && vg.cardObserved
  && vg.statusPending
  && (!vg.verifierModel.isEmpty)
  && decide (effectiveMinWorkersPerVerifier req ≤ vg.workers.length)
  && decide (vg.workers.length ≤ maxWorkersPerVerifier)
  && fanoutIdsUnique (vg.workers.map (fun w => w.workerId))
  && fanoutIdsUnique (vg.workers.map effectiveWorkerCardId)
  && (!vg.workers.any (fun w => effectiveWorkerCardId w == vg.verifierId))
  && vg.workers.all (workerLinkAdmitted vg)

def coveredGroupWorkerIds (groups : List VerifierGroup) : List String :=
  groups.foldr (fun vg acc => vg.workers.map (fun w => w.workerId) ++ acc) []

def coveredGroupWorkerCardIds (groups : List VerifierGroup) : List String :=
  groups.foldr (fun vg acc => vg.workers.map effectiveWorkerCardId ++ acc) []

def planVerifierCoverageExact (waveIds : List String) (groups : List VerifierGroup) : Bool :=
  let covered := coveredGroupWorkerIds groups
  let coveredCards := coveredGroupWorkerCardIds groups
  let verifiers := groups.map (fun vg => vg.verifierId)
  (!groups.isEmpty)
  && fanoutIdsUnique verifiers
  && fanoutIdsUnique coveredCards
  && (!verifiers.any (fun vid => coveredCards.contains vid))
  && fanoutIdsUnique covered
  && waveIds.all (fun wid => covered.contains wid)
  && covered.all (fun cid => waveIds.contains cid)

def directDelegateAdmitted (req : FanoutRequest) : Bool :=
  req.payloadWellFormed
  && (!req.hasPeerDependency)
  && (if req.isControlAction then
        (!req.hasSpawnPayload) && decide (req.candidateCount = 0)
      else
        req.runtimeStateObserved
        && (!req.isChildOrWorker)
        && req.hasSpawnPayload
        && decide (0 < req.candidateCount)
        && directFanoutWithinLimit req)

def structuredPlanAdmitted (req : FanoutRequest) : Bool :=
  req.payloadWellFormed
  && fanoutIdsUnique req.waveWorkerIds
  && req.waveWorkerIds.all (fun wid => !wid.isEmpty)
  && (if decide (req.waveWorkerIds.length < minPlanVerifierWave) then
        true
      else
        (!req.noReceiptBypass)
        && req.kanbanObserved
        && planVerifierCoverageExact req.waveWorkerIds req.verifierGroups
        && req.verifierGroups.all (verifierGroupAdmitted req))

def fanoutAdmitted (req : FanoutRequest) : Bool :=
  match req.surface with
  | .directDelegate => directDelegateAdmitted req
  | .structuredPlan => structuredPlanAdmitted req

def fanoutRequiresReview (req : FanoutRequest) : Bool :=
  match req.surface with
  | .directDelegate => false
  | .structuredPlan => decide (minPlanVerifierWave ≤ req.waveWorkerIds.length)

def initialAdmissionProvesReview (_req : FanoutRequest) : Bool :=
  false

theorem fanoutAdmitted_malformed_false (req : FanoutRequest)
    (h : req.payloadWellFormed = false) :
    fanoutAdmitted req = false := by
  cases hs : req.surface <;>
    simp [fanoutAdmitted, directDelegateAdmitted, structuredPlanAdmitted, hs, h]

theorem fanoutAdmitted_direct_control_ok (req : FanoutRequest)
    (hs : req.surface = .directDelegate)
    (hwf : req.payloadWellFormed = true)
    (hctrl : req.isControlAction = true)
    (hnospawn : req.hasSpawnPayload = false)
    (hnopeer : req.hasPeerDependency = false)
    (hcand : req.candidateCount = 0) :
    fanoutAdmitted req = true := by
  simp [fanoutAdmitted, directDelegateAdmitted, hs, hwf, hctrl, hnospawn, hnopeer, hcand]

theorem fanoutAdmitted_direct_control_with_spawn_false (req : FanoutRequest)
    (hs : req.surface = .directDelegate)
    (hctrl : req.isControlAction = true)
    (hspawn : req.hasSpawnPayload = true) :
    fanoutAdmitted req = false := by
  simp [fanoutAdmitted, directDelegateAdmitted, hs, hctrl, hspawn]

theorem fanoutAdmitted_direct_peer_dep_false (req : FanoutRequest)
    (hs : req.surface = .directDelegate)
    (hpeer : req.hasPeerDependency = true) :
    fanoutAdmitted req = false := by
  simp [fanoutAdmitted, directDelegateAdmitted, hs, hpeer]

theorem fanoutAdmitted_direct_child_spawn_false (req : FanoutRequest)
    (hs : req.surface = .directDelegate)
    (hctrl : req.isControlAction = false)
    (hchild : req.isChildOrWorker = true) :
    fanoutAdmitted req = false := by
  simp [fanoutAdmitted, directDelegateAdmitted, hs, hctrl, hchild]

theorem fanoutAdmitted_direct_unobserved_runtime_false (req : FanoutRequest)
    (hs : req.surface = .directDelegate)
    (hctrl : req.isControlAction = false)
    (hobs : req.runtimeStateObserved = false) :
    fanoutAdmitted req = false := by
  simp [fanoutAdmitted, directDelegateAdmitted, hs, hctrl, hobs]

theorem fanoutAdmitted_direct_exceeds_limit_false (req : FanoutRequest) (limit : Nat)
    (hs : req.surface = .directDelegate)
    (hctrl : req.isControlAction = false)
    (hlim : req.directFanoutLimit = some limit)
    (hgt : limit < req.activeCount + req.pendingCount + req.candidateCount) :
    fanoutAdmitted req = false := by
  have hnot : ¬(req.activeCount + req.pendingCount + req.candidateCount ≤ limit) := by
    omega
  have hd : decide (req.activeCount + req.pendingCount + req.candidateCount ≤ limit) = false :=
    decide_eq_false hnot
  simp [fanoutAdmitted, directDelegateAdmitted, directFanoutWithinLimit, hs, hctrl, hlim, hd]

theorem fanoutAdmitted_direct_within_limit_ok (req : FanoutRequest) (limit : Nat)
    (hs : req.surface = .directDelegate)
    (hwf : req.payloadWellFormed = true)
    (hctrl : req.isControlAction = false)
    (hspawn : req.hasSpawnPayload = true)
    (hnopeer : req.hasPeerDependency = false)
    (hobs : req.runtimeStateObserved = true)
    (hparent : req.isChildOrWorker = false)
    (hpos : 0 < req.candidateCount)
    (hlim : req.directFanoutLimit = some limit)
    (hle : req.activeCount + req.pendingCount + req.candidateCount ≤ limit) :
    fanoutAdmitted req = true := by
  have hd1 : decide (0 < req.candidateCount) = true := decide_eq_true hpos
  have hd2 : decide (req.activeCount + req.pendingCount + req.candidateCount ≤ limit) = true :=
    decide_eq_true hle
  simp [fanoutAdmitted, directDelegateAdmitted, directFanoutWithinLimit, hs, hwf, hctrl, hspawn,
    hnopeer, hobs, hparent, hd1, hlim, hd2]

theorem fanoutAdmitted_direct_unlimited_ok (req : FanoutRequest)
    (hs : req.surface = .directDelegate)
    (hwf : req.payloadWellFormed = true)
    (hctrl : req.isControlAction = false)
    (hspawn : req.hasSpawnPayload = true)
    (hnopeer : req.hasPeerDependency = false)
    (hobs : req.runtimeStateObserved = true)
    (hparent : req.isChildOrWorker = false)
    (hpos : 0 < req.candidateCount)
    (hlim : req.directFanoutLimit = none) :
    fanoutAdmitted req = true := by
  have hd1 : decide (0 < req.candidateCount) = true := decide_eq_true hpos
  simp [fanoutAdmitted, directDelegateAdmitted, directFanoutWithinLimit, hs, hwf, hctrl, hspawn,
    hnopeer, hobs, hparent, hd1, hlim]

theorem effectiveMinWorkersPerVerifier_ge_floor (req : FanoutRequest) :
    minWorkersPerVerifier ≤ effectiveMinWorkersPerVerifier req :=
  Nat.le_max_left _ _

theorem effectiveMinWorkersPerVerifier_override (req : FanoutRequest) (n : Nat)
    (hfloor : minWorkersPerVerifier ≤ n)
    (hthr : req.planVerifierThreshold = some n) :
    effectiveMinWorkersPerVerifier req = n := by
  unfold effectiveMinWorkersPerVerifier
  rw [hthr]
  exact Nat.max_eq_right hfloor

theorem verifierGroupAdmitted_below_floor_false (req : FanoutRequest) (vg : VerifierGroup)
    (hlt : vg.workers.length < effectiveMinWorkersPerVerifier req) :
    verifierGroupAdmitted req vg = false := by
  have hnot : ¬(effectiveMinWorkersPerVerifier req ≤ vg.workers.length) := by omega
  have hd : decide (effectiveMinWorkersPerVerifier req ≤ vg.workers.length) = false :=
    decide_eq_false hnot
  simp [verifierGroupAdmitted, hd]

theorem verifierGroupAdmitted_threshold_override_below_false (req : FanoutRequest)
    (vg : VerifierGroup) (n : Nat)
    (hfloor : minWorkersPerVerifier ≤ n)
    (hthr : req.planVerifierThreshold = some n)
    (hlt : vg.workers.length < n) :
    verifierGroupAdmitted req vg = false := by
  have heff : effectiveMinWorkersPerVerifier req = n :=
    effectiveMinWorkersPerVerifier_override req n hfloor hthr
  have hlt' : vg.workers.length < effectiveMinWorkersPerVerifier req := by rw [heff]; exact hlt
  exact verifierGroupAdmitted_below_floor_false req vg hlt'

theorem verifierGroupAdmitted_too_many_workers_false (req : FanoutRequest) (vg : VerifierGroup)
    (hgt : maxWorkersPerVerifier < vg.workers.length) :
    verifierGroupAdmitted req vg = false := by
  have hnot : ¬(vg.workers.length ≤ maxWorkersPerVerifier) := by omega
  have hd : decide (vg.workers.length ≤ maxWorkersPerVerifier) = false := decide_eq_false hnot
  simp [verifierGroupAdmitted, hd]

theorem verifierGroupAdmitted_unpinned_model_false (req : FanoutRequest) (vg : VerifierGroup)
    (hempty : vg.verifierModel.isEmpty = true) :
    verifierGroupAdmitted req vg = false := by
  simp [verifierGroupAdmitted, hempty]

theorem verifierGroupAdmitted_unindependent_worker_false (req : FanoutRequest) {vg : VerifierGroup}
    {w : FanoutWorkerLink} (hmem : w ∈ vg.workers)
    (hind : workerIndependentOfVerifier vg w = false) :
    verifierGroupAdmitted req vg = false := by
  unfold verifierGroupAdmitted
  cases hall : vg.workers.all (workerLinkAdmitted vg) with
  | false => simp
  | true =>
    have hw := List.all_eq_true.mp hall w hmem
    simp [workerLinkAdmitted, hind] at hw

theorem fanoutAdmitted_plan_below_three_ok (req : FanoutRequest)
    (hs : req.surface = .structuredPlan)
    (hwf : req.payloadWellFormed = true)
    (huniq : fanoutIdsUnique req.waveWorkerIds = true)
    (hne : req.waveWorkerIds.all (fun wid => !wid.isEmpty) = true)
    (hlt : req.waveWorkerIds.length < minPlanVerifierWave) :
    fanoutAdmitted req = true := by
  have hd : decide (req.waveWorkerIds.length < minPlanVerifierWave) = true := decide_eq_true hlt
  simp [fanoutAdmitted, structuredPlanAdmitted, hs, hwf, huniq, hne, hd]

theorem fanoutAdmitted_plan_three_without_kanban_false (req : FanoutRequest)
    (hs : req.surface = .structuredPlan)
    (hge : minPlanVerifierWave ≤ req.waveWorkerIds.length)
    (hno : req.kanbanObserved = false) :
    fanoutAdmitted req = false := by
  have hnot : ¬(req.waveWorkerIds.length < minPlanVerifierWave) := by omega
  have hd : decide (req.waveWorkerIds.length < minPlanVerifierWave) = false := decide_eq_false hnot
  simp [fanoutAdmitted, structuredPlanAdmitted, hs, hd, hno]

theorem fanoutAdmitted_plan_no_receipt_bypass_false (req : FanoutRequest)
    (hs : req.surface = .structuredPlan)
    (hge : minPlanVerifierWave ≤ req.waveWorkerIds.length)
    (hbypass : req.noReceiptBypass = true) :
    fanoutAdmitted req = false := by
  have hnot : ¬(req.waveWorkerIds.length < minPlanVerifierWave) := by omega
  have hd : decide (req.waveWorkerIds.length < minPlanVerifierWave) = false := decide_eq_false hnot
  simp [fanoutAdmitted, structuredPlanAdmitted, hs, hd, hbypass]

def sampleVerifiedThreeWorkerWave : FanoutRequest :=
  { surface := .structuredPlan
  , payloadWellFormed := true
  , isControlAction := false
  , hasSpawnPayload := true
  , hasPeerDependency := false
  , runtimeStateObserved := true
  , isChildOrWorker := false
  , activeCount := 2
  , pendingCount := 0
  , candidateCount := 1
  , noReceiptBypass := false
  , kanbanObserved := true
  , waveWorkerIds := ["t_w1", "t_w2", "t_w3"]
  , verifierGroups :=
      [ { verifierId := "t_v1"
        , cardObserved := true
        , statusPending := true
        , verifierModel := "model-verifier"
        , verifierRuntime := ""
        , workers :=
            [ { workerId := "t_w1", cardObserved := true, statusLive := true, linkedParent := true, workerModel := "model-worker", workerRuntime := "" }
            , { workerId := "t_w2", cardObserved := true, statusLive := true, linkedParent := true, workerModel := "model-worker", workerRuntime := "" }
            , { workerId := "t_w3", cardObserved := true, statusLive := true, linkedParent := true, workerModel := "model-worker", workerRuntime := "" }
            ]
        } ]
  }

theorem fanoutAdmitted_plan_three_verified_ok :
    (fanoutAdmitted sampleVerifiedThreeWorkerWave
     && fanoutRequiresReview sampleVerifiedThreeWorkerWave) = true := by
  decide

def sampleCardNamespaceDistinctWave : FanoutRequest :=
  { sampleVerifiedThreeWorkerWave with
    verifierGroups :=
      [ { verifierId := "t_w1"
        , cardObserved := true
        , statusPending := true
        , verifierModel := "model-verifier"
        , verifierRuntime := ""
        , workers :=
            [ { workerId := "t_w1", workerCardId := "card_w1", cardObserved := true, statusLive := true, linkedParent := true, workerModel := "model-worker", workerRuntime := "" }
            , { workerId := "t_w2", workerCardId := "card_w2", cardObserved := true, statusLive := true, linkedParent := true, workerModel := "model-worker", workerRuntime := "" }
            , { workerId := "t_w3", workerCardId := "card_w3", cardObserved := true, statusLive := true, linkedParent := true, workerModel := "model-worker", workerRuntime := "" }
            ]
        } ]
  }

theorem fanoutAdmitted_plan_verifier_card_matches_logical_task_ok :
    fanoutAdmitted sampleCardNamespaceDistinctWave = true := by
  decide

def sampleSharedCardWithinGroupGroup : VerifierGroup :=
  { verifierId := "t_v1"
  , cardObserved := true
  , statusPending := true
  , verifierModel := "model-verifier"
  , verifierRuntime := ""
  , workers :=
      [ { workerId := "t_w1", workerCardId := "card_shared", cardObserved := true, statusLive := true, linkedParent := true, workerModel := "model-worker", workerRuntime := "" }
      , { workerId := "t_w2", workerCardId := "card_shared", cardObserved := true, statusLive := true, linkedParent := true, workerModel := "model-worker", workerRuntime := "" }
      , { workerId := "t_w3", workerCardId := "card_w3", cardObserved := true, statusLive := true, linkedParent := true, workerModel := "model-worker", workerRuntime := "" }
      ]
  }

def sampleSharedCardWithinGroupWave : FanoutRequest :=
  { sampleVerifiedThreeWorkerWave with
    verifierGroups := [sampleSharedCardWithinGroupGroup]
  }

theorem fanoutAdmitted_plan_shared_card_within_group_false :
    (verifierGroupAdmitted sampleSharedCardWithinGroupWave sampleSharedCardWithinGroupGroup == false
     && planVerifierCoverageExact sampleSharedCardWithinGroupWave.waveWorkerIds sampleSharedCardWithinGroupWave.verifierGroups == false
     && fanoutAdmitted sampleSharedCardWithinGroupWave == false) = true := by
  decide

def sampleSharedCardAcrossGroupsWave : FanoutRequest :=
  { sampleVerifiedThreeWorkerWave with
    waveWorkerIds := ["t_w1", "t_w2", "t_w3", "t_w4"]
    verifierGroups :=
      [ { verifierId := "t_v1"
        , cardObserved := true
        , statusPending := true
        , verifierModel := "model-verifier-1"
        , verifierRuntime := ""
        , workers :=
            [ { workerId := "t_w1", workerCardId := "card_shared", cardObserved := true, statusLive := true, linkedParent := true, workerModel := "model-worker", workerRuntime := "" }
            , { workerId := "t_w2", workerCardId := "card_w2", cardObserved := true, statusLive := true, linkedParent := true, workerModel := "model-worker", workerRuntime := "" }
            ]
        }
      , { verifierId := "t_v2"
        , cardObserved := true
        , statusPending := true
        , verifierModel := "model-verifier-2"
        , verifierRuntime := ""
        , workers :=
            [ { workerId := "t_w3", workerCardId := "card_shared", cardObserved := true, statusLive := true, linkedParent := true, workerModel := "model-worker", workerRuntime := "" }
            , { workerId := "t_w4", workerCardId := "card_w4", cardObserved := true, statusLive := true, linkedParent := true, workerModel := "model-worker", workerRuntime := "" }
            ]
        } ]
  }

theorem fanoutAdmitted_plan_shared_card_across_groups_false :
    (sampleSharedCardAcrossGroupsWave.verifierGroups.all (verifierGroupAdmitted sampleSharedCardAcrossGroupsWave) == true
     && planVerifierCoverageExact sampleSharedCardAcrossGroupsWave.waveWorkerIds sampleSharedCardAcrossGroupsWave.verifierGroups == false
     && fanoutAdmitted sampleSharedCardAcrossGroupsWave == false) = true := by
  decide

def sampleMultiGroupDistinctCardsWave : FanoutRequest :=
  { sampleSharedCardAcrossGroupsWave with
    verifierGroups :=
      [ { verifierId := "t_v1"
        , cardObserved := true
        , statusPending := true
        , verifierModel := "model-verifier-1"
        , verifierRuntime := ""
        , workers :=
            [ { workerId := "t_w1", workerCardId := "card_w1", cardObserved := true, statusLive := true, linkedParent := true, workerModel := "model-worker", workerRuntime := "" }
            , { workerId := "t_w2", workerCardId := "card_w2", cardObserved := true, statusLive := true, linkedParent := true, workerModel := "model-worker", workerRuntime := "" }
            ]
        }
      , { verifierId := "t_v2"
        , cardObserved := true
        , statusPending := true
        , verifierModel := "model-verifier-2"
        , verifierRuntime := ""
        , workers :=
            [ { workerId := "t_w3", workerCardId := "card_w3", cardObserved := true, statusLive := true, linkedParent := true, workerModel := "model-worker", workerRuntime := "" }
            , { workerId := "t_w4", workerCardId := "card_w4", cardObserved := true, statusLive := true, linkedParent := true, workerModel := "model-worker", workerRuntime := "" }
            ]
        } ]
  }

theorem fanoutAdmitted_plan_multi_group_distinct_cards_ok :
    (sampleMultiGroupDistinctCardsWave.verifierGroups.all (verifierGroupAdmitted sampleMultiGroupDistinctCardsWave) == true
     && planVerifierCoverageExact sampleMultiGroupDistinctCardsWave.waveWorkerIds sampleMultiGroupDistinctCardsWave.verifierGroups == true
     && fanoutAdmitted sampleMultiGroupDistinctCardsWave == true) = true := by
  decide

def sampleUnlimitedWideDelegate : FanoutRequest :=
  { sampleVerifiedThreeWorkerWave with
    surface := .directDelegate
    isControlAction := false
    activeCount := 4
    pendingCount := 3
    candidateCount := 5
    waveWorkerIds := []
    verifierGroups := []
    directFanoutLimit := none
  }

theorem fanoutAdmitted_direct_unlimited_wide_ok :
    fanoutAdmitted sampleUnlimitedWideDelegate = true := by
  decide

theorem fanoutAdmitted_direct_finite_limit_two_rejects_wide :
    fanoutAdmitted { sampleUnlimitedWideDelegate with directFanoutLimit := some 2 } = false := by
  decide

theorem fanoutAdmitted_direct_finite_limit_twelve_admits_wide :
    fanoutAdmitted { sampleUnlimitedWideDelegate with directFanoutLimit := some 12 } = true := by
  decide

def sampleRaisedVerifierThresholdWave : FanoutRequest :=
  { sampleVerifiedThreeWorkerWave with planVerifierThreshold := some 4 }

theorem fanoutAdmitted_plan_raised_threshold_false :
    fanoutAdmitted sampleRaisedVerifierThresholdWave = false := by
  decide

def sampleSingleWorkerVerifierGroup : VerifierGroup :=
  { verifierId := "t_v1"
  , cardObserved := true
  , statusPending := true
  , verifierModel := "model-verifier"
  , verifierRuntime := ""
  , workers :=
      [ { workerId := "t_w1", cardObserved := true, statusLive := true, linkedParent := true, workerModel := "model-worker", workerRuntime := "" } ]
  }

def sampleFloorClampedWave : FanoutRequest :=
  { sampleVerifiedThreeWorkerWave with
    waveWorkerIds := ["t_w1"]
    verifierGroups := [sampleSingleWorkerVerifierGroup]
    planVerifierThreshold := some 1
  }

theorem fanoutAdmitted_plan_threshold_below_floor_clamped_false :
    (effectiveMinWorkersPerVerifier sampleFloorClampedWave = minWorkersPerVerifier
     && verifierGroupAdmitted sampleFloorClampedWave sampleSingleWorkerVerifierGroup = false) = true := by
  decide

theorem initialAdmissionProvesReview_always_false (req : FanoutRequest)
    (_h : fanoutAdmitted req = true) :
    initialAdmissionProvesReview req = false :=
  rfl

end BirkinSpec
