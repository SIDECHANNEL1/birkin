# AGENTS.md — Birkin Map

Last reviewed: 2026-12-14

Birkin is a native Rust verification engine (sub-10ms cold start) backed by a machine-checked Lean 4 formal specification kernel (`BirkinSpec`), serving multi-language repositories (Python, Go, Rust, Lean 4, TypeScript/JavaScript) and fail-closed verification of repository invariants (the Hermes runtime layer lives in SIDECHANNEL1/birkin-sidechannel).

## Repository Map

- Project specification: [.birkin/config.yaml](.birkin/config.yaml)
- Human overview & CLI reference: [README.md](README.md)
- Hermes policy example: [birkin-policy.example.yaml](birkin-policy.example.yaml)
- Formal proof kernel: [lean/lakefile.toml](lean/lakefile.toml) (`BirkinSpec.*` + `birkin-kernel` + `birkin-oracle`)
- CI pipeline: [.github/workflows/ci.yml](.github/workflows/ci.yml)

## Enforced Architecture DAG (`src/`)

Imports may only point downward; `birkin check` enforces this mechanically, `birkin prove` proves layer-DAG acyclicity and extracted import compliance in Lean 4, and `BirkinSpec.LayerDag` proves acyclicity for Birkin itself:

1. **core**: `constants.rs`, `glob.rs` (no internal imports)
2. **models**: `models.rs`, `project_models.rs`, `proof_models.rs`, `unit_models.rs`, `workflow_models.rs` -> `core`
3. **utils**: `arch_vacuity.rs`, `contracts/cadence.rs`, `config_utils.rs`, `fanout_io.rs`, `fanout_journal.rs`, `fanout_kanban.rs`, `fanout_state.rs`, `fanout_state_lock.rs`, `gate_audit.rs`, `git/`, `hermes_delegate_guard.rs`, `hermes_delegate_reconcile.rs`, `hermes_plugin.rs`, `hermes_skill_router.rs`, `hermes_stagnation.rs`, `contracts/skill_routing.rs`, `sensors/surface.rs`, `sensors/typography.rs`, `imports_parser.rs`, `rust_ast_imports.rs`, `swift_lex.rs`, `swiftpm/`, `lean_kernel.rs`, `lean_kernel_probe.rs`, `ledger.rs`, `prove/` -> `core`, `models`
4. **engines**: `static_check.rs`, `live.rs`, `model_sync.rs`, `drift.rs`, `falsify.rs`, `fanout_cancel.rs`, `fanout_certificate.rs`, `contracts/fanout.rs`, `guides.rs`, `lean_certify.rs`, `contracts/ops.rs`, `project_init.rs`, `sensors/mod.rs`, `sensors/deterministic.rs`, `sensors/semantic.rs`, `sensors/semantic.rs`, `verify.rs`, `contracts/plan.rs`, `contracts/scope.rs`, `contracts/authority.rs`, `contracts/stage.rs`, `contracts/delivery.rs`, `contracts/loop_convergence.rs`, `contracts/mod.rs`, `review_closure.rs`, `unit_convergence.rs`, `unit_runner.rs` -> `core`, `models`, `utils`
3. **utils**: `contracts/cadence.rs`, `config_utils.rs`, `fanout_io.rs`, `fanout_journal.rs`, `fanout_kanban.rs`, `fanout_state.rs`, `fanout_state_lock.rs`, `gate_audit.rs`, `git/`, `contracts/skill_routing.rs`, `sensors/surface.rs`, `sensors/typography.rs`, `imports_parser.rs`, `rust_ast_imports.rs`, `lean_kernel.rs`, `lean_kernel_probe.rs`, `ledger.rs`, `prove/` -> `core`, `models`
4. **engines**: `static_check.rs`, `falsify.rs`, `fanout_cancel.rs`, `fanout_certificate.rs`, `contracts/fanout.rs`, `guides.rs`, `lean_certify.rs`, `contracts/ops.rs`, `project_init.rs`, `sensors/mod.rs`, `sensors/deterministic.rs`, `sensors/semantic.rs`, `verify.rs`, `contracts/plan.rs`, `contracts/scope.rs`, `contracts/authority.rs`, `contracts/stage.rs`, `contracts/delivery.rs`, `contracts/loop_convergence.rs`, `contracts/mod.rs`, `review_closure.rs`, `unit_convergence.rs`, `unit_runner.rs` -> `core`, `models`, `utils`
5. **orchestration**: `client_sync.rs`, `gc.rs`, `steer.rs`, `hooks.rs`, `report.rs` -> `core`, `models`, `utils`, `engines`
6. **cli**: `cli/`, `cli/falsify.rs`, `cli/project.rs`, `cli/ops.rs`, `cli/workflow.rs`, `cli/workflow_ops.rs`, `cli/workflow_stage.rs`, `cli/workflow_unit.rs`, `cli/workflow_unit_eval.rs`, `lib.rs`, `main.rs` -> lower layers

A module directory may hold files in more than one layer (`src/prove/` does); `.birkin/config.yaml` is the source of truth for the per-path layers, and this list names the directory once.

## Formal Kernel (`lean/BirkinSpec/`)

Zero `sorry` placeholders permitted:

- `ExitCode.lean`: severity lattice laws and fail-closed `combineAll` monotonicity.
- `LayerDag.lean`: topological rank soundness and acyclicity of Birkin's 6-layer DAG.
- `Receipt.lean`: fail-closed hash-chain tamper detection and admission-gate invariants.
- `Policy.lean`: denylist dominance over allowlists and exact compression bounds.
- `CadenceContract.lean`: fail-closed fleet live-cadence defaults and silent-streak nudge bounds.
- `SkillRoutingContract.lean`: fail-closed fleet skill-routing bounds, turn-start hint budgets, and one-shot pre-tool gate invariants.
- `PlanContract.lean`, `ScopeContract.lean`, `AuthorityContract.lean`, `FanoutAdmission.lean`, `StageAdmission.lean`, `ReviewClosure.lean`, `OpsAdmission.lean`, `UnitConvergence.lean`: workflow, pre-spawn fan-out & Kanban verifier-group admission (where initial admission never proves review), zero-trust worker evaluation, anti-negative-loop convergence, and operational admission invariants.
- `Json.lean`, `Diagnostics.lean`, `Kernel.lean`: zero-dependency JSON codec, proved diagnostic equivalence theorems, and the production `birkin-kernel` executable (Mode A, ~10 ms, fail-closed) paired with `--certify` Lean kernel certificates (Mode B, ~0.3 s, `#print axioms` audited).
- `Oracle.lean`: legacy line-oriented `birkin-oracle` retained for differential checks.

## Non-Negotiable Invariants

- All repo prose (docs, comments, rules, briefs) must be in English.
- Fail closed: unknown policy/spec keys (`#[serde(deny_unknown_fields)]`), missing explicit specs, and provider/parse errors are never treated as approval.
- Never naively attach literal category words like `harness` to filesystem paths, config filenames, plugins, CLI flags, or identifiers — use Birkin's own identity (`.birkin/config.yaml`, `~/.hermes/plugins/birkin`).
- Keep `AGENTS.md` <= 140 lines and every code module <= 600 lines.
- Every custom regex or semantic rule must ship with both `examples_pass` and `examples_fail` fixtures and pass `birkin eval-rules`.
- Pair every new guard with both positive and negative (Proof-of-Life) tests.
- Protected gate artifacts (`workflow.protected_paths`: `.birkin/config.yaml`, `lean/spec-coverage.yaml`, `.github/workflows/**`, `tests/**/expected*.json`) cannot be altered to hide failures; `birkin check` (`PROTECTED_PATH_MODIFIED`) and plan validation (`PLAN_PROTECTED_PATH`) fail closed unless justified by a `Gate-Change-Justification: <reason>` trailer (>= 20 chars) on every offending commit (and in plan `constraints`/`outcome`).
- Swift/SwiftPM architecture checks fail closed on ambiguous manifests (`ARCH_SWIFTPM_MANIFEST_AMBIGUOUS`, `PROOF_SWIFTPM_MANIFEST_AMBIGUOUS`), unresolved local/declared/forbidden Swift imports (`ARCH_SWIFT_IMPORT_UNRESOLVED`, `PROOF_SWIFT_IMPORT_UNRESOLVED`), and vacuous layer configurations (`PROOF_ARCH_NO_EDGES`).
- Boundary rule (`no-hermes-layer-in-core` in `.birkin/config.yaml`): the Hermes/SIDECHANNEL runtime layer (`hermes_*`, `model_sync`, `live`, `drift`) lives in `SIDECHANNEL1/birkin-sidechannel` and must not be imported under `src/`.

## Canonical Admission Gate (Identical to CI)

```bash
cd lean && lake build && cd ..
cargo clippy --all-targets -- -D warnings
cargo test
cargo run --quiet -- eval-rules
cargo run --quiet -- check --no-receipt
cargo run --quiet -- prove --no-receipt
```

Before finishing work, record revision-pinned receipts and confirm verification:

```bash
birkin check --run-verify
birkin prove
birkin receipt verify --require check,verify,prove
```

Opt-in workflow contract commands (`--json`, `--no-receipt`, exit codes `0`/`1`/`5`):

```bash
birkin plan verify <plan.json>
birkin unit admit --plan <plan.json> --task <id> --role <role> --tier <R|W|F>
birkin unit cancel --plan <plan.json> --task <id> --reservation-id <id>
birkin unit verify-scope --plan <plan.json> --task <id> --staged
birkin unit evaluate --plan <plan.json> --task <id> --handoff <handoff.json> [--checks <checks.json>] [--history <history.jsonl>] [--certify]  # persists attempt history under ~/.birkin/ledger/unit-history/<repo-slug>.jsonl by default when --history is omitted
birkin stage verify --stage <stage> [--test-transcript <file>] [--sawyer-pack <pack.json>]
birkin sawyer verify --pack <pack.json> --phase <preflight|staged|post-push>
birkin review-closure verify <review-state.json> [--plan <plan.json> --task <id>] [--reviewer-identity <id>]
birkin blocker verify <blocker.json> [--certify]
birkin cutover verify <cutover.json> [--certify]
```
