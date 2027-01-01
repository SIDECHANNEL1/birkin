<h1 align="center">
  <img src="assets/logo/birkin-512.png" width="160" height="160" alt=""><br>
  Birkin
</h1>

Birkin checks a coding agent's changes against the rules of your Git repository. Define which modules may depend on each other, which instructions the agent should read, and which tests must pass. The same CLI can report a violation while the agent edits and record which checks passed for a specific revision in CI.

## Try it on Birkin itself

With Git, a Rust toolchain including Cargo, and the Lean 4 toolchain including Lake pinned in [lean/lean-toolchain](lean/lean-toolchain) (`leanprover/lean4:v4.36.0`), run the following in a terminal. Static repository checks run without Lean, while workflow contracts and fan-out admission use the matching `birkin-kernel` binary built from `lean/` and installed alongside `birkin`.

```sh
git clone https://github.com/SIDECHANNEL1/birkin.git
cd birkin
(cd lean && lake build)
cargo install --locked --path .
cp lean/.lake/build/bin/birkin-kernel ~/.cargo/bin/
birkin check --no-receipt
```

Cargo installs `birkin` in its `bin` directory (`~/.cargo/bin` by default), and copying `lean/.lake/build/bin/birkin-kernel` into that same directory keeps the sibling Lean decision kernel aligned across source updates. A clean checkout should report `status=PASS` and `findings=0`.

For example, Birkin's own policy keeps HTTP clients out of its static checks. Adding `use ureq;` to `src/constants.rs` produces this diagnostic, even though `ureq` is a valid dependency elsewhere in the crate. The command exits with code `1`.

```text
[ERROR] ARCH_FORBIDDEN_IMPORT:no-network-in-static-or-models (src/constants.rs:59): Pure static, schema, and parser modules must stay offline and never import HTTP clients. (found import `ureq`)
  remediation: Keep network I/O isolated to src/live.rs or src/semantic.rs.
```

## Use it in your repository

From the root of your own Git repository, preview the detected settings, then write the configuration and inspect the guide.

```sh
birkin init
birkin init --write
birkin guide
```

Birkin detects Python, Go, Rust, Lean, and JavaScript or TypeScript project files. In `.birkin/config.yaml`, review the detected test commands, point `orientation.entry_docs` at your agent instructions, and add the dependency boundaries your project needs. Commit the configuration with your project. Birkin's own [configuration](.birkin/config.yaml) shows a working layer map and the HTTP import rule above.

```sh
birkin check --run-verify
birkin prove
birkin receipt verify --require check,verify,prove
```

`check --run-verify` runs the configured shell commands as well as the built-in checks. `prove` compiles the repository's layer DAG, extracted import graph, declarative state machines, and boundary policies into a self-contained Lean 4 proof module, verifies it with Lean's kernel, and audits custom Lean projects with `#print axioms`. `receipt verify` checks the hash chain in the local ledger and looks for passing receipts matching the current revision, working tree, and configuration. Run these in the same CI job to use their exit codes as a merge condition.

## Agent integrations

| Integration | Command | When it runs |
| --- | --- | --- |
| Git | `birkin install-hooks --target git` | Before a commit |
| Claude Code | `birkin install-hooks --target claude` | After a tool call, via project-local settings |
| Hermes Agent | `birkin-hermes` (private) | The Hermes layer and its plugin installation live in `SIDECHANNEL1/birkin-sidechannel` |

## Other commands

| Command | Use |
| --- | --- |
| `birkin prove` | Compile repository architecture, state machines, and policies to Lean 4, verify them with Lean's kernel, and audit custom Lean projects. |
| `birkin audit` | Inspect repository readiness across seven areas, including architecture, proofs, and observability. |
| `birkin eval-rules` | Check custom rules against their passing and failing examples. |
| `birkin review --staged` | Run configured semantic review rules on a staged diff using an OpenAI-compatible endpoint. |
| `birkin steer` / `birkin gc` | Inspect recurring findings in the ledger and find rules to revisit. |
| `birkin plan verify <plan.json>` | Validate execution-plan DAG order, blocking propagation, and completion evidence. |
| `birkin unit admit --plan <plan.json> --task <id> --role <role> --tier <R\|W\|F>` | Atomically reserve a worker slot per repository and plan, verify plan dispatchability and role/tier authority, and enforce designated Kanban verifier coverage for waves of three or more workers. |
| `birkin unit cancel --plan <plan.json> --task <id> --reservation-id <id>` | Release an unstarted pending fan-out reservation token without erasing any latched review obligation. |
| `birkin unit evaluate --plan <plan.json> --task <id> --handoff <handoff.json>` | Replay or receipt-verify worker checks against the live Git tree, enforce post-admission review obligations, and classify convergence actions. |
| `birkin unit verify-scope --plan <plan.json> --task <id> [--staged]` | Verify changed or staged paths stay inside `allowed_paths` and disjoint from active units. |
| `birkin stage verify --stage <stage>` | Verify lifecycle stage admission from observed receipts, Git tree, toolchain pins, test transcripts, Sawyer state, and attested review/CI/release evidence. |
| `birkin sawyer verify --pack <pack.json> [--phase preflight\|staged\|post-push]` | Verify exact staging, exclusion whitelist, commit signature, and remote head readback. |
| `birkin review-closure verify <review-state.json> [--plan <plan.json> --task <id>] [--reviewer-identity <id>]` | Verify canonical review items are classified, replied with URLs where resolved, verified, clear of open clarifications, and optionally scoped to a plan task. |
| `birkin sync --check\|--apply --target-root <dir>` | Audit or deterministically sync version- and hash-stamped thin client adapters (`git`, `claude`, `skills`), exiting `4` on drift and refusing unmanaged files or symlinks. |
| `birkin-hermes static` / `live --probe` / `drift` / `sync-models` | Check Hermes configuration, live provider contracts, gateway drift, or sync provider model catalogs. These runtime commands live in `SIDECHANNEL1/birkin-sidechannel`. See the [example policy](birkin-policy.example.yaml). |

Workflow contract subcommands are opt-in per repository via the optional `workflow:` section in `.birkin/config.yaml` (`enabled_contracts`, `toolchain_pin_files`, `exclude_whitelist_path`, `test_runners`, `require_plan_receipt`). Existing configs without `workflow:` continue working unchanged. Every workflow subcommand supports `--json`, `--no-receipt`, `--certify`, and `--emit-proof <path>`, appends revision-bound hash-chained receipts when telemetry is enabled, and returns Birkin's standard exit codes (`0` pass, `1` contract violation, `5` missing kernel/Lean toolchain, schema, or I/O error). All workflow contract verdicts are evaluated directly by a single formally verified Lean 4 specification — Mode A executes the compiled native `birkin-kernel` binary (~10 ms, fail-closed, zero Rust decision mirrors) and Mode B (`--certify`) emits and kernel-typechecks a `.lean` proof certificate audited with `#print axioms` and recorded in the receipt ledger. In `birkin stage verify`, facts Birkin can observe directly (receipts, tree binding, toolchain pins, parsed test counts, Sawyer Git state, remote head) are never accepted as caller booleans, while external facts (`review_passed`, `ci_passed`, `release_authorized`) require explicit evidence files and are marked `attested` in both JSON output and ledger receipts. See [docs/workflow-contracts.md](docs/workflow-contracts.md) for the architecture, adapter sync contract, and incident-to-theorem evolution loop.

## Verification model

Birkin combines fast native sensors with a single-source Lean 4 formal kernel:

- **Fast local sensors (`birkin check`)**: Native Rust CLI (sub-10ms cold start, no Lean required at edit time).
- **Single-source Lean 4 workflow kernel (Mode A `birkin-kernel` + Mode B `--certify`)**: Workflow contract admission (`plan`, `scope`, `authority`, `stage`, `sawyer`, `review-closure`) delegates 100% of decisions to the Lean 4 specification (`BirkinSpec`) compiled into standalone `birkin-kernel` (Mode A, ~10 ms, zero Lean shared libraries, fail-closed) or kernel-typechecked on demand via `--certify` (Mode B, ~0.3 s, `#print axioms` audited, `proof_sha256` recorded in the ledger).
- **Per-repository formal proofs (`birkin prove`)**: Compiles `.birkin/config.yaml` (`architecture.layers`, `forbidden_imports`, `proofs.state_machines`, `proofs.policies`) together with extracted codebase import facts into a self-contained Lean 4 module, verifies every theorem strictly in Lean's kernel (no `sorry`, no `native_decide`, standard axioms only), and builds/audits repo-owned `proofs.lean_projects`.
- **Trusted Computing Base (TCB)**: Lean 4's kernel guarantees the workflow contract theorems, diagnostic equivalence, DAG acyclicity, compliance of the extracted import graph, exhaustive state-machine/policy safety, and axiom hygiene. Mode A additionally trusts Lean's native code generator; Mode B (`--certify`) removes code generation from the TCB by invoking Lean's type-checker directly. Rust handles I/O fact extraction (JSON parsing, symlink/realpath resolution, test-log parsing, Git readback) only.

### Protected gate artefacts

Birkin exists so a verification gate cannot be talked out of a failure. To stop an implementation task from altering the gate's own inputs to make a failure disappear, `workflow.protected_paths` in `.birkin/config.yaml` declares the protected gate artefacts:

- `.birkin/config.yaml` — the rules, layer boundaries, verify commands, and severities
- `lean/spec-coverage.yaml` — the Lean 4 axiom claims and per-surface coverage map
- `.github/workflows/**` — the CI workflows that define what actually runs
- `tests/**/expected*.json` — expected-output and golden test fixtures (none exist in this repository today; the glob stands as a declaration)

`birkin check` audits non-merge commits since the merge base with `origin/main` (falling back to `main`), the two-dot net diff `merge-base..HEAD`, and the working tree. Modifying or deleting a protected path fails with exit code `1` and rule `PROTECTED_PATH_MODIFIED`. Reducing or emptying `workflow.protected_paths` relative to the base revision fails with exit code `1` and rule `PROTECTED_PATHS_REDUCED` unless the reducing commit carries a valid trailer. Merge commits themselves are not required to carry a trailer, while the net diff still catches protected-path changes introduced or reverted by a merge resolution. If the commit range cannot be inspected (such as a shallow clone with no merge base or a checkout with neither `origin/main` nor `main`), `birkin check` emits a `PROTECTED_PATH_UNCHECKED` warning naming the reason while keeping exit code `0`. CI checks out full history (`fetch-depth: 0`) so the guard inspects the commits of the pull request. Plan validation (`birkin plan verify` and `birkin unit admit`) also fails closed with rule `PLAN_PROTECTED_PATH` if any task's `allowed_paths` covers a protected path.

To authorise a legitimate change, include a `Gate-Change-Justification: <reason>` commit trailer whose **reason** is at least 20 characters on every non-merge commit in the range that touches a protected path or reduces `workflow.protected_paths` (and in the plan's `constraints` or `outcome` when a plan task needs to edit one):

```text
Gate-Change-Justification: Add protected_paths guard and register gate_guard module
```

### Fan-out admission

Direct Hermes `delegate_task` hooks and plan-based `birkin unit admit` share the `BirkinSpec.FanoutAdmission` kernel contract. The direct `delegate_task` cap runs inside the Birkin Hermes plugin and applies only while that plugin is loaded in the host session, where it limits active, pending, and candidate spawns to two per parent while keeping `list`, `steer`, and `stop` controls usable. Only structural fields cross process boundaries, allow responses must carry an authenticated `birkin-kernel` envelope, and background dispatches with absent, partial, or duplicate IDs reconcile held slots through subagent lifecycle and registry observations without releasing live capacity on empty registries or timeouts.

Plan-based `birkin unit admit` runs in the CLI, serializes active and pending mutating reservations across processes per repository and canonical plan under `.git/birkin/fanout/`, and observes the Kanban board independently of whether the Hermes plugin is loaded. Only `birkin unit admit` inspects the board, so raw Hermes dispatcher runs that do not call `birkin unit admit` remain outside that board check. Card-aware plans may set an optional string `kanban_card_id` on each entry in `tasks` to map a logical task ID to a distinct Kanban card ID, and waves of three or more active or reserved workers must declare a top-level `verifier_cards` array of designated Kanban verifier card IDs in `plan.json`. Ordinary undesignated child cards never count as verifiers, while every designated verifier card must exist on `hermes kanban show <ID> --json` in `todo` or `ready` state with an assignee, a pinned `model_override` slug (`assignee` is a profile rather than a runtime), and bidirectional links covering two to four wave workers.

Initial admission checks pre-spawn state only and never proves review. Every member in a wave of three or more workers latches durable repo-scoped review state that survives `telemetry.ledger_path` and `BIRKIN_LEDGER_DIR` changes. Admission binds each reservation's Kanban card provenance for both explicit `kanban_card_id` mappings and task IDs that name a board card, preserves prior board provenance across retries, and treats older reservations lacking provenance conservatively by querying the card before permitting cancellation. If an admitted worker is aborted before starting, `birkin unit cancel` releases its pending concurrency slot when given the current `--reservation-id` only if the original bound card remains `todo` or `ready` with an unchanged pinned model (or if an unmapped local small-plan task was admitted without Hermes and remains unmapped), rejecting card remapping and failed or running board queries while preserving any latched review obligation.

```sh
birkin unit cancel --plan plan.json --task w3 --reservation-id res-a1b2c3d4-000003
birkin review-closure verify review.json --plan plan.json --task w1 --reviewer-identity anthropic/model-verifier
birkin unit evaluate --plan plan.json --task w1 --handoff handoff.json --checks checks.json
```

Review identity passed to `birkin review-closure verify` or declared in `review.json` is declared evidence checked against the assigned verifier model slug, not proof that the named model ran.

| Exit code | Meaning |
| --- | --- |
| `0` | Passed |
| `1` | Static, policy, or repository rule violation |
| `2` | Live contract violation |
| `3` | Live service unavailable or transient request failure |
| `4` | Runtime drift |
| `5` | Tool, I/O, or schema error |

## Development and feedback

For contributor checks, install Clippy and the Lean toolchain pinned in [lean/lean-toolchain](lean/lean-toolchain). From the repository root, run the same checks as [CI](.github/workflows/ci.yml).

```sh
(cd lean && lake build)
cargo clippy --all-targets -- -D warnings
cargo test
cargo run --quiet -- eval-rules
cargo run --quiet -- check --no-receipt
cargo run --quiet -- prove --no-receipt
```

For a false positive or an unexpected pass, [open an issue](https://github.com/SIDECHANNEL1/birkin/issues) with the Birkin version, the smallest rule and input that reproduce it, and the expected and actual output. The [repository map](AGENTS.md) lists implementation modules and contributor conventions.
