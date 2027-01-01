# Swift Language Support in Birkin — Final Design

- **Status**: Verified design ready for implementation (no repository files modified).
- **Measured against**: `SIDECHANNEL1/birkin` on branch `feat/swift-support` (`main` head `8a4eab61`).

---

## 1. Measured Problem and Verified Codebase Evidence

`SIDECHANNEL1/Unseen-Organon` is a Swift / Swift Package Manager (SwiftPM) repository whose delivery workflow (`birkin hook pre-push`, backed by [delivery.rs](file:///home/debian/work/birkin-swift/src/contracts/delivery.rs#L173-L202)) requires revision-pinned `check`, `verify`, and `prove` receipts. Today, Birkin cannot produce a non-vacuous architecture proof or deterministic sensor pass on a Swift tree:

1. **Schema validation rejects `swift`**:
   - [project_models.rs](file:///home/debian/work/birkin-swift/src/project_models.rs#L381-L386) defines `const VALID_LANGS: [&str; 6] = ["python", "go", "rust", "lean", "typescript", "javascript"]`. Setting `project.languages: [swift]` fails `ProjectSpec::validate()` with `Unsupported language 'swift' in project.languages`.
2. **`.swift` files are invisible to both `prove` and `check`**:
   - [scan.rs](file:///home/debian/work/birkin-swift/src/prove/scan.rs#L25-L27) (`CODE_EXTENSIONS`) omits `".swift"`, so `extract_codebase_facts_with_cache_mode` skips every `.swift` file at [scan.rs](file:///home/debian/work/birkin-swift/src/prove/scan.rs#L161).
   - [deterministic.rs](file:///home/debian/work/birkin-swift/src/sensors/deterministic.rs#L20-L26) omits `".swift"` from both `CODE_EXTENSIONS` (`:20-22`) and `TEXT_EXTENSIONS` (`:23-26`). Worse than `design-v1.md` noted, `scan_single_file` early-returns at [deterministic.rs](file:///home/debian/work/birkin-swift/src/sensors/deterministic.rs#L253-L255) when an extension is absent from `TEXT_EXTENSIONS` — meaning `.swift` files today bypass **all** file sensors (line budgets, layer boundaries, forbidden imports, secret scanning, English-prose checks, and even custom regex rules in [config.yaml](file:///home/debian/work/birkin-swift/.birkin/config.yaml#L423) that already list `"**/*.swift"`).
3. **Import dispatchers have no `.swift` arm**:
   - [imports_parser.rs](file:///home/debian/work/birkin-swift/src/imports_parser.rs#L520-L548) (`extract_imports_for_file_with_content`) and [imports_parser.rs](file:///home/debian/work/birkin-swift/src/imports_parser.rs#L550-L564) (`extract_imports_for_file`) fall through to `_ => (Vec::new(), None)` / `_ => Vec::new()`.
4. **Vacuous green Lean 4 architecture obligation**:
   - When `proofs.prove_architecture` is `true` and `architecture.layers` is non-empty, [lean.rs](file:///home/debian/work/birkin-swift/src/prove/lean.rs#L322-L388) sets `architecture_dag_proved = true` (`:366`) and emits `def repoLayerEdges : List LayerEdgeFact := []` (`:380-383`) whenever `layer_edges` is empty.
   - `theorem repo_imports_respect_layers` (`:384-386`) then proves `∀ e ∈ [], edgeAllowed repoLayers e.srcLayer e.dstLayer = true` trivially via `by decide`, and [ops.rs](file:///home/debian/work/birkin-swift/src/cli/ops.rs#L266-L283) records a `"PASS"` `"prove"` receipt constraining zero source dependencies.

### Corrections to Baseline Claims in the Brief and `design-v1.md`

Auditing `8a4eab61` directly revealed four discrepancies in the starting brief / `design-v1.md` that an implementer must account for:

- **Workspace layout ([Cargo.toml](file:///home/debian/work/birkin-swift/Cargo.toml#L1-L28))**: On `main` at `8a4eab61`, there is no `[workspace]` table and no `crates/birkin-rules` crate (`feat/rules-api` at `99ef07db` is not on `main`). `birkin` (`v0.9.0`) is a single crate.
- **Repository baseline counts**: At `8a4eab61` (and across the initial five-commit reviewed range `8a4eab6..fdf9655`: `95d6527`, `615f8f9`, `7e09367`, `9916bea`, `fdf9655`), a clean checkout has **3** pre-existing `ARCH_FILE_TOO_LARGE` warnings: [lean_kernel_probe.rs](file:///home/debian/work/birkin-swift/src/lean_kernel_probe.rs) (751 lines), [delivery.rs](file:///home/debian/work/birkin-swift/src/contracts/delivery.rs) (615 lines), and [autonomy_phase1.rs](file:///home/debian/work/birkin-swift/tests/autonomy_phase1.rs) (698 lines).
- **Tight 600-line module budgets (real sizes after round-2 fixes)**: [falsify.rs](file:///home/debian/work/birkin-swift/src/falsify.rs) is **599** lines, [loop_enforcement.rs](file:///home/debian/work/birkin-swift/src/loop_enforcement.rs) is **599**, [hook.rs](file:///home/debian/work/birkin-swift/src/cli/hook.rs) is **596**, [ledger.rs](file:///home/debian/work/birkin-swift/src/ledger.rs) is **594**, [swiftpm.rs](file:///home/debian/work/birkin-swift/src/swiftpm.rs) is **591**, [imports_parser.rs](file:///home/debian/work/birkin-swift/src/imports_parser.rs) is **585**, [deterministic.rs](file:///home/debian/work/birkin-swift/src/sensors/deterministic.rs) is **579**, [glob.rs](file:///home/debian/work/birkin-swift/src/glob.rs) is **574**, [swift_lex.rs](file:///home/debian/work/birkin-swift/src/swift_lex.rs) is **559**, [prove/mod.rs](file:///home/debian/work/birkin-swift/src/prove/mod.rs) is **526**, [prove/scan.rs](file:///home/debian/work/birkin-swift/src/prove/scan.rs) is **479**, and [arch_vacuity.rs](file:///home/debian/work/birkin-swift/src/arch_vacuity.rs) is **223**.
- **Protected gate artefact ([config.yaml](file:///home/debian/work/birkin-swift/.birkin/config.yaml#L893-L901))**: Adding `src/swiftpm.rs`, `src/swift_lex.rs`, and `src/arch_vacuity.rs` requires registering them in Birkin's own `utils` layer in `.birkin/config.yaml`, which is guarded by [guard.rs](file:///home/debian/work/birkin-swift/src/git/guard.rs#L14-L18). Every commit touching `.birkin/config.yaml` must carry a `Gate-Change-Justification: <reason>` trailer (`>= 20` characters).

---

## 2. Chosen Design and Rejected Alternatives

### 2.1 SwiftPM Manifest Parsing and Unified Swift Tokeniser (`src/swift_lex.rs`, `src/swiftpm.rs`)

**Chosen design**: A zero-dependency, stack-based Swift lexical scanner (`src/swift_lex.rs`, Layer 2 `utils`, 559 lines) and SwiftPM manifest indexer + unresolved-import safety net (`src/swiftpm.rs`, Layer 2 `utils`, 591 lines), shared between `Package.swift` / `Package@swift-*.swift` target indexing and `.swift` source import extraction.

1. **Unified stack-based Swift lexer (`lex_swift`)**:
   - Maintains an explicit mode stack (`Code`, `String { multiline, hashes, has_interp }`, `InterpCode { paren_depth }`) preserving 1-based line numbers.
   - Correctly strips `//` line comments, nested `/* ... /* ... */ ... */` block comments, SE-0354 bare regex literals `/.../`, `#/.../#` extended regex literals, `"..."` strings, `"""..."""` multiline strings, and `#"..."#` / `##"""..."""##` raw strings.
   - Recovers at newlines on unterminated single-line strings rather than swallowing the rest of the file, and lexes Unicode identifiers (`Über`, `Café`) as `TokenKind::Ident`.
   - Critically tracks `\( ... )` (and raw `\#( ... )`) interpolations on the stack so nested quotes or comments inside `"\(foo("/* bar */"))"` never prematurely close an outer string, and classifies any string containing an interpolation as `TokenKind::InterpolatedString` rather than `TokenKind::StringLiteral(String)`.
2. **Deterministic `Package.swift` and `Package@swift-*.swift` subset**:
   - Indexes both `Package.swift` and version-specific `Package@swift-*.swift` manifests without emitting false `DuplicateTargetName` errors when sibling manifests in the same package directory declare the same target and directory.
   - Locates `Package(...)` and extracts its `targets:` argument expression plus `Target.<kind>(...)` / `.target(...)` variable elements, top-level `let`/`var` array bindings, `+` concatenations, `+= [...]`, `.append(...)`, and `package.targets.append(...)` / `package.targets += [...]`. Compiler `#if` / `#elseif` / `#else` / `#endif` lines inside manifest arrays are treated as transparent trivia so targets in **all** conditional branches are indexed.
   - Recognises both implicit-member and qualified target constructors: `.target(`, `.executableTarget(`, `.testTarget(`, `.plugin(`, `.macro(`, `.systemLibrary(`, `.binaryTarget(`, and `Target.<kind>(`. Any unrecognised element or helper constructor (such as `.feature("Motor")`) emits an `UnrecognizedTargetElement` diagnostic rather than being dropped silently.
   - **Never descends into a target constructor's own `dependencies:` argument** and ignores `Package(..., products: [...])` (plus any `.plugin(...)` call carrying `targets:`, which is `Product.plugin` rather than `Target.plugin`).
   - Indexes both the target name and its SwiftPM `c99name` (`-` and spaces mapped to `_`, e.g. `Motor-Kit` -> `Motor_Kit`).
   - Default `path` when omitted is probed against the filesystem (`Sources/`, `Source/`, `src/`, `srcs/` for library/executable/macro/systemLibrary targets; `Tests/`, `Test/` for tests; `Plugins/`, `Plugin/` for plugins). If no accepted directory exists on disk, `dir` becomes `None` (and importing that target triggers the safety net below).
   - **Fail-closed ambiguity and unresolved-import safety net**:
     - Non-literal `name:`/`path:`, repo escapes, duplicate targets, unresolved expressions, unrecognised target elements, and malformed `Package(...)` calls record `SwiftManifestDiagnostic` and emit `ARCH_SWIFTPM_MANIFEST_AMBIGUOUS` / `PROOF_SWIFTPM_MANIFEST_AMBIGUOUS` whenever `architecture.layers` or `architecture.forbidden_imports` is active.
     - Whenever architecture rules are active and a `.swift` import resolves to `None`, `SwiftPackageIndex::unresolved_import_finding` emits `ARCH_SWIFT_IMPORT_UNRESOLVED` (`check`) / `PROOF_SWIFT_IMPORT_UNRESOLVED` (`prove`) if: (a) a matching directory exists in the repository (`Sources/<mod>`, `Source/<mod>`, `src/<mod>`, `<manifest_dir>/<mod>`, or any directory named `<mod>` inside the package's source roots), (b) the module/c99name matches a declared non-remote-binary target whose `dir` is `None`, (c) it is in `declared_deps` of the importing target and missing from the index (and not a remote `Package(dependencies:)` name), or (d) it matches an active `forbidden_imports` rule by name or path. Apple SDK and stdlib modules resolve to `None` without findings.

**Rejected alternatives**:
- *Invoking `swift package dump-package` when `swift` is on `PATH` and falling back to text parsing*: Rejected on three counts: (1) violates Required Outcome 5 (no external toolchain), (2) breaks cross-host determinism (the same Git tree would yield different edges depending on whether `swift` is installed), and (3) compiles `Package.swift` via `swiftc` (~0.5–3 s cold, may touch `.build/`), breaking sub-10 ms `check` / `post-edit` budgets.
- *Regex sweep over `Package.swift`*: Rejected because nested parentheses inside `dependencies: [.product(name: "X", package: "Y", condition: .when(platforms: [.macOS]))]` and Swift Settings break non-balanced regexes.
- *Separate comment stripper in `imports_parser.rs` (`design-v1.md` §4.3)*: Rejected because it duplicates the Swift lexer and pushes `src/imports_parser.rs` (564 lines) over the 600-line ceiling.

---

### 2.2 Swift Source Import Extraction

**Chosen design**: Token-stream statement scanning over `lex_swift(text)` inside `src/swiftpm.rs` (`parse_swift_raw_imports` + `extract_swift_imports_from_str`), wired into `src/imports_parser.rs`.

- Skips `#if` / `#elseif` / `#else` / `#endif` / `#warning` / `#error` / `#sourceLocation` directive headers (so `#if canImport(Foo)` is **never** treated as an import), while scanning all body statements inside `#if ... #else ... #endif` blocks (counting conditional imports as dependencies).
- At every statement start (beginning of file, after `;`, `{`, `}`, or newline not continuing `.`), consumes zero or more `@<ident>(...)` attributes (`@testable`, `@_exported`, `@preconcurrency`, `@_implementationOnly`, `@_spi(Internals)`) **and** Swift 6 access-level modifiers (`public`, `package`, `internal`, `fileprivate`, `private` — SE-0409, which `design-v1.md`'s regex missed completely).
- On `import`, consumes an optional declaration-kind keyword (`typealias`, `struct`, `class`, `enum`, `protocol`, `actor`, `func`, `var`, `let`) and reads the dotted module path `M(.Sub)*` (stripping optional backticks `` `M` ``).
- Sets `raw = "M"` or `"M.Sub"` (preserving `forbidden_imports` matching on submodules), `module = "M"`, and `resolved_path = pkg.module_dir("M").map(str::to_owned)`. System/Apple frameworks (`Foundation`, `SwiftUI`, `AppKit`, `Observation`) and remote packages resolve to `None`.
- Handles semicolon-separated `import A; import B` on one line and multi-line `@_spi(\n Internals\n)\npublic import Foo`.

**Rejected alternatives**:
- *Line-anchored regex from `design-v1.md` §4.3*: Rejected because it missed Swift 6 `public import` / `package import` / `internal import` / `private import` (SE-0409, a fail-open hole), missed second imports after `;` on one line, and could not handle multi-line `@_spi(...)` attributes cleanly.

---

### 2.3 Directory Destination Granularity and Layer Matching

**Chosen design**: Symmetric directory-root expansion at layer compilation time via `CompiledGlobSet::for_layer_paths(&layer.paths)` in [glob.rs](file:///home/debian/work/birkin-swift/src/glob.rs#L163-L185), used identically for both source and destination lookups in [scan.rs](file:///home/debian/work/birkin-swift/src/prove/scan.rs#L70) and [deterministic.rs](file:///home/debian/work/birkin-swift/src/sensors/deterministic.rs#L87-L101).

When compiling a `LayerSpec`'s `paths`, `CompiledGlobSet::for_layer_paths` derives a directory root **only from a literal prefix**: it splits each normalised pattern on `/` and keeps segments strictly before the first segment containing `*`, `?`, or `[`. When that prefix is non-empty and a wildcard segment follows, both the original pattern and `<prefix>` are compiled into the `CompiledGlobSet`:

- **Literal-prefix guarantee**: `Sources/Foo/**`, `Sources/Foo/*`, `Sources/Foo/**/*.swift`, `Sources/Foo/*.swift`, and `Sources/Motor/**/*` all derive `Sources/Foo` / `Sources/Motor`. Wildcard-first patterns (`**/*.test.ts`, `*/*.py`, `**/*.swift`, `*.ts`) have an empty literal prefix and derive nothing, so catch-all test layers never hijack unrelated source or destination paths.
- **No destination special-casing**: `layer_for_path` remains a single `set.is_match(rel)` call for both source files and destination paths, with zero per-edge `String` allocation.
- **Changelog — Go behaviour change**: [resolve_go_import](file:///home/debian/work/birkin-swift/src/imports_parser.rs#L344-L357) already resolves Go package imports to bare directories (`"internal/core"`), which previously failed to match `paths: ["internal/core/**"]` and passed silently. With `for_layer_paths` deriving `internal/core`, Go cross-layer directory imports are now classified and enforced by `check` and `prove`; existing Go repositories with cross-layer directory imports may newly report `ARCH_LAYER_VIOLATION` / `PROOF_ARCH_LAYER_VIOLATION`.

**Rejected alternatives**:
- *`format!("{dst}/x")` probe at destination match sites (`design-v1.md` §4.4)*: Rejected because it special-cases the destination side, allocates on every unresolved/fallback match, and **fails** when a user writes extension-scoped layer globs such as `Sources/SkydiveCore/**/*.swift` or `Sources/SkydiveCore/*.swift` (since `"x"` lacks `.swift`).
- *Using `glob_intersects_dir_prefix(dst, pat)` ([glob.rs](file:///home/debian/work/birkin-swift/src/glob.rs#L301))*: Rejected because `glob_intersects_dir_prefix("internal/foo", "internal/foo/sub/**")` returns `true`; in Go (or nested targets), if `sub` precedes `foo` in `architecture.layers`, importing parent directory `internal/foo` would misclassify into child layer `sub`.
- *Resolving to an arbitrary `.swift` member file inside the target directory*: Rejected because empty/C-only/excluded targets would fail open (`None`), and adding/renaming an unrelated file in the target would churn `details["target_file"]` and `ScopedImportFact.resolvedPath` in Lean source.
- *Changing `match_glob` globally so `dir/**` matches `dir`*: Rejected to keep `workflow.protected_paths` and `exclude_globs` semantics strictly unchanged.

---

### 2.4 Index Lifecycle and Caching

**Chosen design**: Build `SwiftPackageIndex` once per `check` or `prove` invocation (lazily — **only** when at least one `.swift` file is in scope, so non-Swift repositories do zero extra work; and in full-repo `check`/`prove`, directly from the already-walked target file list plus skipped-dir safety checks so no second `WalkDir` runs) and store **unresolved** `(line, raw)` items in `ProveImportCache`.

Auditing [scan_cache.rs](file:///home/debian/work/birkin-swift/src/prove/scan_cache.rs#L40-L63) and [scan.rs](file:///home/debian/work/birkin-swift/src/prove/scan.rs#L74-L134) overturned two assumptions in `design-v1.md` §4.7:
1. `ProveImportCache` does **not** store generic `ImportEdge`s; `CachedFileItems` (`#[serde(deny_unknown_fields)]`) has explicit per-language variants (`Rust`, `Go`, `Ts`, `Lean`) storing **unresolved** `CachedLineTarget { line, target }`. Without adding `CachedFileItems::Swift(Vec<CachedLineTarget>)` and `"swift"` in `expected_cache_lang` / `is_valid_import_entry`, `.swift` files are never cached.
2. Because `CachedFileItems::Swift` stores **unresolved** `(line, raw)` extracted purely from the `.swift` file's own bytes, and `resolve_cached_import_items` re-resolves every cached target live against the freshly built `SwiftPackageIndex` on each run (identical to Go re-resolving against `go.mod`), **a `Package.swift` edit never leaves stale target directories in `ProveImportCache`**! Downstream, `generated_obligation_cache_key` ([cache.rs](file:///home/debian/work/birkin-swift/src/prove/cache.rs#L312-L331)) hashes the compiled Lean `obligation_source` (which embeds the newly resolved `repoLayerEdges` and `repoScopedImports`), so any `Package.swift` edit that alters resolved edges automatically invalidates the Lean proof result cache as well.

**Rejected alternatives**:
- *Concatenating or salting `content_sha256` in `CachedImportFileEntry` with a `Package.swift` hash*: Concatenation (`"<sha>:<pkg_sha>"`) would fail `is_valid_sha256` (`s.len() == 64`, [scan_cache.rs](file:///home/debian/work/birkin-swift/src/prove/scan_cache.rs#L92-L94)); hashing them together is unnecessary churn on every `.swift` cache entry whenever `Package.swift` bumps a version or adds an unrelated test target, because `CachedFileItems::Swift` stores only unresolved syntax.
- *Persisting `SwiftPackageIndex` to disk*: Rejected; a repository has 1–5 tiny `Package.swift` files taking <0.2 ms to tokenise in memory.

---

### 2.5 Vacuity Guard (`PROOF_ARCH_NO_EDGES`) Across All Surfaces

**Chosen design**: Emit `PROOF_ARCH_NO_EDGES` with **`severity: "error"`** (exit code `EXIT_STATIC = 1`) in both `birkin prove` and full-repository `birkin check` (`files.is_none()`), for **every language**.

**Exact trigger predicate**:
When `!spec.architecture.layers.is_empty()` (and, in `prove`, `spec.proofs.prove_architecture` is `true`; in full-repo `check`, unconditionally whenever `architecture.layers` is non-empty so setting `prove_architecture: false` cannot hide vacuous layers in `check`):
```text
vacuous_layers := layered_code_files == 0
               || (cross_layer_edges == 0
                   && (forbidden_imports.is_empty() || scoped_import_facts == 0))
```
Why every clause is essential:
1. **`layered_code_files == 0`** catches unwalked languages **and** misspelled layer globs (`Source/SkydiveCore/**` instead of `Sources/SkydiveCore/**`), even when `forbidden_imports` produced scoped facts.
2. **Cross-layer counting (`src_layer != dst_layer`)**: Same-layer edges remain in the emitted `repoLayerEdges` Lean fact set, but only cross-layer edges count toward non-vacuity (`core -> core` alone cannot silence `PROOF_ARCH_NO_EDGES`).
3. **Single-layer & zero-cross-layer exemption**: A configuration declaring `layers` with zero cross-layer edges is vacuous unless it also declares `forbidden_imports` that produced at least one `ScopedImportFact`.

**Surface-by-surface verification and receipt admission**:
- **`birkin prove` ([prove/mod.rs](file:///home/debian/work/birkin-swift/src/prove/mod.rs))**: Checked before caching/marking `architecture_dag_proved`. When `vacuous_layers` holds, `PROOF_ARCH_NO_EDGES` (`category: "proof"`, `severity: "error"`) is pushed, `architecture_dag_proved` is forced to `false`, `store_proof_cache` is **not** called, `exit_code` becomes `EXIT_STATIC` (`1`), and [ops.rs](file:///home/debian/work/birkin-swift/src/cli/ops.rs) records a `"FAIL"` receipt with `cross_layer_edges_proved: 0`.
- **`birkin receipt verify` ([ledger.rs](file:///home/debian/work/birkin-swift/src/ledger.rs))**: Partial scans (`birkin check --files ...`) mark `meta.partial: true` on the recorded receipt, and `verify_receipts_for_current_state` / `verify_receipts_for_commit_sha` reject `meta.partial: true` for `--require check` (and `verify`). Under `prove_architecture: true` with declared layers, `--require prove` also rejects any `prove` receipt with `architecture_dag_proved: false` or `cross_layer_edges_proved: 0` (without active `forbidden_imports`). Keeping `check` vacuity enforcement unconditional even when `prove_architecture: false` ensures a vacuous configuration cannot assemble a valid `check,prove` receipt set.
- **`birkin check` ([deterministic.rs](file:///home/debian/work/birkin-swift/src/sensors/deterministic.rs#L471-L545))**: Runs **only when `files.is_none()`** (full-repo `birkin check`, `birkin audit`, `birkin gc`). Uses `rule: "PROOF_ARCH_NO_EDGES"`, `category: "architecture"`, `severity: "error"` — using `"architecture"` rather than `"proof"` ensures [guides.rs](file:///home/debian/work/birkin-swift/src/guides.rs#L398-L479) (`build_readiness_scorecard`) grades `scorecard.architecture.status = "FAIL"` and [gc.rs](file:///home/debian/work/birkin-swift/src/gc.rs#L30-L31) buckets it into `architecture_debt` (`build_readiness_scorecard` ignores `category == "proof"` in `sensor_findings`).
- **`birkin hook post-edit`, `birkin hook pre-commit`, `birkin check --files <paths>`**: Pass `files: Some(...)` to `run_project_sensors`. Suppressing `PROOF_ARCH_NO_EDGES` when `files.is_some()` is critical: committing an edit solely to a Layer-0 file (`Sources/SkydiveCore/Types.swift`, which imports only `Foundation`) scans 1 layered file and resolves 0 layer edges, and must not false-fail `pre-commit`.
- **Remediation text compatibility with `pre_tool_guard`**: [pre_tool_guard.rs](file:///home/debian/work/birkin-swift/src/pre_tool_guard.rs#L455-L464) (`PRETOOL_BIRKIN_PROOF_WEAKENING`) actively blocks agents from setting `prove_architecture: false`. Unlike `design-v1.md` §4.5, our remediation message **never** tells the user/agent to set `prove_architecture: false`; instead it reports `(languages, layered_code_files, total_import_edges)` and directs them to fix `architecture.layers[].paths`, ensure the module manifest (`Package.swift`, `go.mod`, `Cargo.toml`, etc.) is present, or remove unused multi-layer declarations if the repo has a single flat module.
- **CI parity ([gate_audit.rs](file:///home/debian/work/birkin-swift/src/gate_audit.rs#L252-L277))**: Add `"swift build"`, `"swift test"`, `"swiftlint"`, `"swiftformat"` to `TOKENS` (and `"swift package resolve"`, `"swift package reset"` to `SKIPS`) so CI parity catches Swift repositories whose CI runs Swift checks without declaring `verify.commands` locally.

**Rejected alternatives**:
- *Emitting `PROOF_ARCH_NO_EDGES` as a `warning` with a separate hard gate*: Rejected because `handle_prove` ([ops.rs](file:///home/debian/work/birkin-swift/src/cli/ops.rs#L252)) and `handle_check` ([project.rs](file:///home/debian/work/birkin-swift/src/cli/project.rs#L286)) compute `PASS` and append `"PASS"` ledger receipts whenever zero `"error"` findings exist. A warning would still mint a valid `prove` receipt that satisfies `receipt verify` and `pre-push`, requiring every downstream gate to special-case one warning rule.

---

### 2.6 Exhaustive Extension, Directory, and Classifier Audit

Beyond the 5 sites in `design-v1.md` §4.1, auditing the repository uncovered **9 additional sites** where languages, extensions, comments, test paths, subsystems, or ephemeral directories are classified:

| File & Verified Line | Purpose | Required Addition |
| --- | --- | --- |
| [project_models.rs](file:///home/debian/work/birkin-swift/src/project_models.rs#L39) | `default_secret_exempt()` | `"Tests/**"`, `"**/*Tests.swift"` (SwiftPM uses capitalised `Tests/`) |
| [project_models.rs](file:///home/debian/work/birkin-swift/src/project_models.rs#L52-L60) | `default_exclude_globs()` | `"**/.build/**"`, `"**/.swiftpm/**"` (prevents walking `.build/checkouts/**`) |
| [project_models.rs](file:///home/debian/work/birkin-swift/src/project_models.rs#L381) | `VALID_LANGS` | `"swift"` (`[&str; 7]`) |
| [project_init.rs](file:///home/debian/work/birkin-swift/src/project_init.rs#L74-L76) | `detect_project_spec()` | Detect `Package.swift` -> push `"swift"`, `swift-build` (`build`), `swift-test` (`test`) |
| [project_init.rs](file:///home/debian/work/birkin-swift/src/project_init.rs#L187-L194) | `file_line_exemptions` | `"**/Tests/**"`, `"**/*Tests.swift"` (glob matching in `glob.rs` is case-sensitive) |
| [scan.rs](file:///home/debian/work/birkin-swift/src/prove/scan.rs#L25-L27) | `CODE_EXTENSIONS` (`prove`) | `".swift"` |
| [scan_cache.rs](file:///home/debian/work/birkin-swift/src/prove/scan_cache.rs#L47-L54) & [:334-363](file:///home/debian/work/birkin-swift/src/prove/scan_cache.rs#L334-L363) | `CachedFileItems` & validator | `Swift(Vec<CachedLineTarget>)`, `"swift" => Some("swift")` |
| [deterministic.rs](file:///home/debian/work/birkin-swift/src/sensors/deterministic.rs#L20-L26) | `CODE_EXTENSIONS` & `TEXT_EXTENSIONS` | `".swift"` in both |
| [deterministic.rs](file:///home/debian/work/birkin-swift/src/sensors/deterministic.rs#L207-L212) | `is_comment_line()` | `".swift"` in `//` / `/*` / `*` arm (required for `INVARIANT_NON_ENGLISH_PROSE`) |
| [hook.rs](file:///home/debian/work/birkin-swift/src/cli/hook.rs#L129-L141) | `file_or_commit_markers` & `verify_markers` | `".swift"`, `"sources/"`, `"package.swift"` in file markers; `"swift"` in verify markers |
| [gate_audit.rs](file:///home/debian/work/birkin-swift/src/gate_audit.rs#L253-L265) | `SKIPS` & `TOKENS` (CI parity) | Skip `"swift package resolve"` / `"reset"`; match `"swift build"`, `"swift test"`, `"swiftlint"`, `"swiftformat"` |
| [loop_enforcement.rs](file:///home/debian/work/birkin-swift/src/loop_enforcement.rs#L32), [:148](file:///home/debian/work/birkin-swift/src/loop_enforcement.rs#L148), [:169](file:///home/debian/work/birkin-swift/src/loop_enforcement.rs#L169), [:380](file:///home/debian/work/birkin-swift/src/loop_enforcement.rs#L380) | Loop gates (`BACKEND_EXTS`, test paths, subsystems, prod stubs) | `".swift"` in `BACKEND_EXTS`; `base.ends_with("tests.swift")`; `"sources"` in `CONTAINERS` (so `Sources/A` and `Sources/B` count as 2 subsystems, not 1); `fatalError("TODO...")` stub regex |
| [verification_separation.rs](file:///home/debian/work/birkin-swift/src/verification_separation.rs#L81-L90) | `is_verification_surface_path()` | `fname.ends_with("tests.swift")` (`"Tests/"` already matches via lowercased `"tests"`) |
| [surface.rs](file:///home/debian/work/birkin-swift/src/sensors/surface.rs#L20-L23) & [:62-67](file:///home/debian/work/birkin-swift/src/sensors/surface.rs#L62-L67) | `DEFAULT_SKIP_DIRS` & `is_public_surface_path()` | `".build"`, `".swiftpm"` in skip dirs; `"package.swift"` in public metadata files |
| [falsify.rs](file:///home/debian/work/birkin-swift/src/falsify.rs#L18) | `SKIP_EPHEMERAL_DIRS` | `".build"` inline on line 18 (keeps `falsify.rs` at 599 lines `<= 600`) |

---

## 3. Exact Insertion Points and Signatures

### 3.1 New Module: `src/swiftpm.rs` (Layer 2: `utils`, <= 450 lines)

Registered as `pub mod swiftpm;` in [lib.rs](file:///home/debian/work/birkin-swift/src/lib.rs#L58) and added to `utils`, `no-network-in-static-or-models`, and `no-println-in-engines` in [config.yaml](file:///home/debian/work/birkin-swift/.birkin/config.yaml#L80) (plus listed in [AGENTS.md](file:///home/debian/work/birkin-swift/AGENTS.md#L27)). May import only `core` (`crate::glob::CompiledGlobSet`) and `models` (`crate::project_models::ProjectFinding`).

```rust
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SwiftTargetKind {
    Library,
    Executable,
    Test,
    Plugin,
    Macro,
    SystemLibrary,
    Binary,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SwiftTarget {
    pub name: String,
    pub dir: Option<String>, // None if path was non-literal or remote binaryTarget
    pub kind: SwiftTargetKind,
    pub declared_deps: Vec<String>,
    pub manifest_rel: String,
    pub line: usize,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SwiftManifestDiagKind {
    NonLiteralTargetName,
    NonLiteralTargetPath { target: String },
    PathEscapesRepo { target: String, raw_path: String },
    DuplicateTargetName { target: String, first_manifest: String, first_dir: String },
    UnresolvedTargetsExpr { ident: String },
    MalformedPackageCall,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SwiftManifestDiagnostic {
    pub manifest_rel: String,
    pub line: usize,
    pub kind: SwiftManifestDiagKind,
}

#[derive(Debug, Clone, Default)]
pub struct SwiftPackageIndex {
    targets: Vec<SwiftTarget>,
    by_module: BTreeMap<String, usize>,
    diagnostics: Vec<SwiftManifestDiagnostic>,
}

impl SwiftPackageIndex {
    /// Parse a single `Package.swift` source string at repo-relative path `manifest_rel`.
    pub fn parse_manifest(manifest_rel: &str, source: &str) -> Self;

    /// Build merged index from pre-collected repository files (filters `Package.swift`, skips `.build`/`.swiftpm`).
    pub fn from_files(resolved_root: &Path, files: &[PathBuf]) -> Self;

    /// Walk `repo_root` deterministically (`sort_by_file_name`) for `Package.swift`,
    /// skipping `.git`, `.birkin/cache`, `.build`, `.swiftpm`, and `excludes`.
    pub fn discover(repo_root: &Path, excludes: &CompiledGlobSet) -> Self;

    /// Resolve a Swift module name (first segment of `import Foo.Bar`) to its repo-relative target directory.
    pub fn module_dir(&self, module: &str) -> Option<&str>;

    /// Resolve a raw written import (`"Foo"` or `"Foo.Bar"`) to its repo-relative target directory.
    pub fn resolve_raw_import(&self, raw: &str) -> Option<String>;

    pub fn targets(&self) -> &[SwiftTarget];
    pub fn diagnostics(&self) -> &[SwiftManifestDiagnostic];

    /// Convert manifest ambiguity diagnostics into `ProjectFinding`s (`rule`, `category`: `"architecture"` or `"proof"`).
    pub fn ambiguity_findings(&self, rule: &str, category: &str) -> Vec<ProjectFinding>;
}

/// Extract unresolved `(line, raw_module_path)` pairs from `.swift` source text (`src/swift_lex.rs`).
pub fn parse_swift_raw_imports(text: &str) -> Vec<(usize, String)>;

/// Shared language-agnostic builder for `PROOF_ARCH_NO_EDGES` (`src/arch_vacuity.rs`),
/// keeping `deterministic.rs` (579 lines) and `prove/mod.rs` (526 lines) well under 600 lines.
pub fn maybe_arch_no_edges_finding(
    spec: &ProjectSpec,
    layered_code_files: usize,
    cross_layer_edges: usize,
    scoped_import_facts: usize,
    total_import_edges: usize,
    category: &str,
) -> Option<ProjectFinding>;
```

### 3.2 `src/glob.rs` (Layer 0: `core`)

Add `CompiledGlobSet::for_layer_paths` right after `CompiledGlobSet::new` ([glob.rs](file:///home/debian/work/birkin-swift/src/glob.rs#L164-L181)):

```rust
impl CompiledGlobSet {
    /// Compile layer path globs along with derived directory roots (`Sources/Foo/**` -> `Sources/Foo`,
    /// `Sources/Foo/**/*.swift` -> `Sources/Foo`) so directory-level module targets (SwiftPM, Go)
    /// match identically on source and destination paths without per-edge probing.
    pub fn for_layer_paths(patterns: &[String]) -> Self;
}
```
Update the two layer compilers to call `CompiledGlobSet::for_layer_paths(&l.paths)`:
- [deterministic.rs](file:///home/debian/work/birkin-swift/src/sensors/deterministic.rs#L87) (`CompiledSensorSpec::new`)
- [scan.rs](file:///home/debian/work/birkin-swift/src/prove/scan.rs#L227-L228) (`extract_codebase_facts_with_cache_mode`)

### 3.3 `src/imports_parser.rs` (Layer 2: `utils`, currently 564 lines -> ~576 lines)

Add `extract_swift_imports` and `extract_swift_imports_from_str`, and extend `extract_imports_for_file_with_content` ([imports_parser.rs](file:///home/debian/work/birkin-swift/src/imports_parser.rs#L520-L548)) with `swift_pkg: Option<&SwiftPackageIndex>`:

```rust
pub fn extract_swift_imports_from_str(
    repo_root: &Path,
    rel: &str,
    text: &str,
    swift_pkg: Option<&SwiftPackageIndex>,
) -> Vec<ImportEdge>;

pub fn extract_swift_imports(
    file_path: &Path,
    repo_root: &Path,
    swift_pkg: Option<&SwiftPackageIndex>,
) -> Vec<ImportEdge>;

pub fn extract_imports_for_file_with_content(
    file_path: &Path,
    repo_root: &Path,
    rel_path: &str,
    content: &str,
    go_module: Option<&str>,
    rust_cache: Option<&RustAstParseCache>,
    swift_pkg: Option<&SwiftPackageIndex>,
) -> (Vec<ImportEdge>, Option<CachedRustFileEntry>);
```
(`extract_imports_for_file` at `:550` keeps its 3-argument signature unchanged for existing callers, passing `None` so `extract_swift_imports` discovers `SwiftPackageIndex` on demand when `ext == ".swift"`.)

### 3.4 `src/prove/scan_cache.rs` & `src/prove/scan.rs` (Layers 2 & 3)

- In [scan_cache.rs](file:///home/debian/work/birkin-swift/src/prove/scan_cache.rs#L47-L54): add `Swift(Vec<CachedLineTarget>)` to `CachedFileItems`; in `expected_cache_lang` (`:334`) add `"swift" => Some("swift")`; in `is_valid_import_entry` (`:348`) validate `CachedFileItems::Swift(items) => expected_lang == "swift" && items.iter().all(|it| it.line >= 1 && !it.target.is_empty())`.
- In [scan.rs](file:///home/debian/work/birkin-swift/src/prove/scan.rs#L74-L135):
  - Thread `swift_pkg: Option<&SwiftPackageIndex>` into `resolve_cached_import_items` and `extract_imports_from_bytes_with_sha` (or add `extract_imports_from_bytes_with_context` and keep the existing `pub fn extract_imports_from_bytes_with_sha` wrapper delegating with `None` so existing tests in [prove_scan_cache_security.rs](file:///home/debian/work/birkin-swift/tests/prove_scan_cache_security.rs#L8) compile unchanged!).
  - Return `(Vec<LayerEdgeFact>, Vec<ScopedImportFact>, Vec<String>, usize, usize, Vec<ProjectFinding>)` internally (adding `layered_code_files: usize` alongside `total_edges`) via a helper `extract_codebase_facts_detailed`, while preserving the exact 5-tuple signature of `pub fn extract_codebase_facts_with_cache_mode` and `pub fn extract_codebase_facts` so all external test callers stay 100% source-compatible.
  - When architecture rules (`layers` or `forbidden_imports`) are active and `swift_pkg` is `Some(pkg)`, extend `counterexamples` with `pkg.ambiguity_findings("PROOF_SWIFTPM_MANIFEST_AMBIGUOUS", "proof")` and emit `PROOF_SWIFT_IMPORT_UNRESOLVED` for unresolved local/declared/forbidden Swift imports.

### 3.5 `src/prove/mod.rs` & `src/sensors/deterministic.rs` (Layer 3: `engines`)

- In [prove/mod.rs](file:///home/debian/work/birkin-swift/src/prove/mod.rs) (`run_prove_with_options`, 526 lines):
  - Call `extract_codebase_facts_detailed` to obtain `layered_code_files` and `cross_layer_edges_proved`.
  - If `spec.proofs.prove_architecture`, call `crate::arch_vacuity::maybe_arch_no_edges_finding(spec, layered_code_files, cross_layer_edges_proved, scoped_imports.len(), total_import_edges, "proof")`. When `Some(vacuity_finding)` is returned: push it to `findings`, push `EXIT_STATIC` to `codes`, force `architecture_dag_proved = false`, and suppress `store_proof_cache`.
- In [deterministic.rs](file:///home/debian/work/birkin-swift/src/sensors/deterministic.rs) (579 lines `<= 590`):
  - Track `is_layered_code: bool`, `cross_layer_edges: usize`, and `scoped_import_facts: usize` on `FileScanResult`.
  - Build `let swift_pkg = if arch_active { SwiftPackageIndex::build_for_scan(&resolved_root, &targets, files.is_some(), &excludes) } else { None };`.
  - If `arch_active`, extend `findings` with `swift_pkg` ambiguity findings (`"ARCH_SWIFTPM_MANIFEST_AMBIGUOUS"`, `"architecture"`) and `ARCH_SWIFT_IMPORT_UNRESOLVED`, and when `files.is_none()`, extend `findings` with `maybe_arch_no_edges_finding(spec, layered_files, cross_layer_edges, scoped_import_facts, total_import_edges, "architecture")`.

### 3.6 Lean 4 Prelude and Obligation Format

**Unchanged.** [prove_prelude.lean](file:///home/debian/work/birkin-swift/src/prove_prelude.lean) and [lean.rs](file:///home/debian/work/birkin-swift/src/prove/lean.rs) express Swift `LayerEdgeFact` and `ScopedImportFact` without modification.

---

## 4. Test List (Written Red-First)

Tests are authored before implementation in a new integration suite `tests/swift_support.rs`, plus one polyglot parser case added to [parsers_and_verify.rs](file:///home/debian/work/birkin-swift/tests/parsers_and_verify.rs) (which is on the explicit Windows CI test list in [ci.yml](file:///home/debian/work/birkin-swift/.github/workflows/ci.yml#L99)):

1. **`swift_imports_extract_modules_modifiers_and_skip_comments_strings_and_canimport`** (`tests/swift_support.rs` + mirror assertion in `tests/parsers_and_verify.rs`)
   - Fixture containing: `import Foundation`, `@testable import Core`, `public import Motor` (Swift 6 SE-0409), `@_spi(Internals) package import Core`, `import struct Core.Types`, `import A; import B` on one line, `#if os(macOS)\nimport AppKit\n#endif` (counted), `#if canImport(GhostMod)` without `import GhostMod` (not counted), `// import DecoyLine`, `/* outer /* import DecoyNested */ import DecoyOuter */`, `"""\nimport DecoyMultiline\n"""`, `#"import DecoyRaw"#`, and `"""\n\(fn("/* tricky */"))\nimport DecoyAfterInterp\n"""`.
   - Assert exact `(line, raw)` sequence and zero `Decoy*` or `GhostMod` hits.
2. **`swiftpm_index_reads_targets_hoisted_arrays_paths_defaults_and_ambiguities`** (`tests/swift_support.rs`)
   - `Package.swift` exercising: `let coreTargets: [Target] = [.target(name: "Core"), Target.target(name: "Custom", path: "Modules/Custom")]`, `Package(..., products: [.plugin(name: "BuildToolProduct", targets: ["BuildTool"])], targets: coreTargets + [.executableTarget(name: "App", dependencies: [.target(name: "Core")]), .testTarget(name: "CoreTests"), .plugin(name: "BuildTool", capability: .buildTool()), .macro(name: "Macros"), .target(name: computedName), .target(name: "Interp", path: "Sources/\(sub)")])`.
   - Assert `Core -> Some("Sources/Core")`, `Custom -> Some("Modules/Custom")`, `App -> Some("Sources/App")` (not shadowed by `.target(name: "Core")` in `dependencies:`), `CoreTests -> Some("Tests/CoreTests")`, `BuildTool -> Some("Plugins/BuildTool")` (not duplicated by `Product.plugin`), `Macros -> Some("Sources/Macros")`, and assert `Interp -> None` plus two `SwiftManifestDiagnostic` entries (`NonLiteralTargetName`, `NonLiteralTargetPath`).
3. **`swift_layer_violation_and_ambiguous_manifest_fail_check_and_prove`** (`tests/swift_support.rs`)
   - Fixture package `Sources/{Core,Motor,UI}` with `Package.swift`, `Sources/Motor/Engine.swift` (`import Core`), and `Sources/UI/View.swift` (`import Core` + disallowed `import Motor`), under layers `core` (`Sources/Core/**`), `motor` (`Sources/Motor/**/*.swift`, verifying extension-qualified glob matching!), and `ui` (`Sources/UI/**`, `allowed_dependencies: [core]`).
   - Assert `birkin check --json --no-receipt` exits `1` (`EXIT_STATIC`) with `ARCH_LAYER_VIOLATION` on `Sources/UI/View.swift` (`target_layer == "motor"`, `target_file == "Sources/Motor"`), and `birkin prove --json --no-receipt` exits `1` with `PROOF_ARCH_LAYER_VIOLATION` and `PROOF_KERNEL_REJECTED`.
   - Second sub-assertion: replace `Motor`'s manifest `path:` with a non-literal identifier `motorPath`; assert `check` and `prove` fail closed with `ARCH_SWIFTPM_MANIFEST_AMBIGUOUS` / `PROOF_SWIFTPM_MANIFEST_AMBIGUOUS` rather than silently passing.
4. **`swift_clean_layers_pass_and_the_proof_is_not_vacuous`** (**Anti-Vacuity Test**, `tests/swift_support.rs`)
   - Same 3-target fixture (`Core`, `Motor`, `UI`) with `import Motor` removed from `Sources/UI/View.swift` while `import Core` in both `Motor/Engine.swift` and `UI/View.swift` remains.
   - Assert `birkin check --json --no-receipt` exits `0` with `findings == []`.
   - Assert `birkin prove --json --no-receipt --emit <tmp>/obligation.lean` exits `0`, **and explicitly assert the anti-vacuity invariants**:
     - `report["architecture_dag_proved"] == true`
     - `report["layer_edges_proved"].as_u64().unwrap() >= 2` (specifically `2`: `motor -> core` and `ui -> core` — fails immediately if the edge set ever regresses to empty!)
     - emitted Lean source contains `{ srcLayer := "ui", dstLayer := "core" }` and `{ srcLayer := "motor", dstLayer := "core" }` inside `def repoLayerEdges`, and `axioms_audited` contains `"BirkinProof.repo_imports_respect_layers"`.
5. **`swift_prove_cache_re_resolves_when_package_swift_changes`** (`tests/swift_support.rs`)
   - Run `birkin prove` with an isolated external `ProveCacheMode::Dir` cache on a passing 2-target Swift package (`App -> Core`). Edit **only** `Package.swift` (repointing `Core` to `Sources/RestrictedCore` in a disallowed layer without touching `App.swift`); re-run with the warm cache and assert `PROOF_ARCH_LAYER_VIOLATION` fires immediately.
6. **`declared_layers_with_no_edges_are_reported_across_languages_but_not_on_partial_file_hooks`** (`tests/swift_support.rs`)
   - Positive vacuity catch (both Swift and Python/Rust, and both `layered_code_files == 0` typo globs and `layers.len() >= 2 && resolved_layer_edges == 0`): assert both `birkin check --json` (full scan) and `birkin prove --json` exit `1` with `PROOF_ARCH_NO_EDGES`, and `prove` sets `architecture_dag_proved == false`.
   - Negative hook regression check: run `run_project_sensors(root, &spec, Some(&[core_file]))` (`post-edit` / `pre-commit` single-file mode on Layer 0 `Core`) and assert `PROOF_ARCH_NO_EDGES` is **not** raised.
7. **`swift_language_is_accepted_detected_and_enforces_prose_secrets_and_ci_parity`** (`tests/swift_support.rs`)
   - `birkin init` on a directory with `Package.swift` detects `languages: ["swift"]`, `swift-build`, `swift-test`, `**/.build/**` exclusion, and `**/Tests/**` line exemption; `ProjectSpec::validate()` accepts `languages: [swift]`.
   - Verify `.swift` files trigger `INVARIANT_NON_ENGLISH_PROSE` on CJK `//` comments, `INVARIANT_SECRET_LEAK` on tokens, and `ADMISSION_CI_LOCAL_DRIFT` when `.github/workflows/ci.yml` runs `swift test` without local `verify.commands`.

---

## 5. Rollout Configuration for `Unseen-Organon`

In `SIDECHANNEL1/Unseen-Organon` (a separate PR in that repository once Birkin ships Swift support), `.birkin/config.yaml` needs:

```yaml
version: 1

project:
  name: unseen-organon
  languages:
    - swift
  exclude_globs:
    - ".git/**"
    - "**/.git/**"
    - "**/.build/**"
    - "**/.swiftpm/**"
    - "**/DerivedData/**"
    - "**/.birkin/ledger/**"
    - "**/.birkin/cache/**"

architecture:
  max_file_lines: 600
  file_line_exemptions:
    - "**/Tests/**"
    - "**/*Tests.swift"
  layers:
    - name: core
      paths: ["Sources/SkydiveCore/**"]
      allowed_dependencies: []
    - name: perception
      paths: ["Sources/SkydivePerception/**"]
      allowed_dependencies: [core]
    - name: audio
      paths: ["Sources/SkydiveAudio/**"]
      allowed_dependencies: [core]
    - name: motor
      paths: ["Sources/SkydiveMotor/**"]
      allowed_dependencies: [core]
    - name: providers
      paths: ["Sources/SkydiveProviders/**"]
      allowed_dependencies: [core]
    - name: orchestrator
      paths: ["Sources/SkydiveOrchestrator/**"]
      allowed_dependencies: [core, perception, audio, motor, providers]
    - name: ui
      paths: ["Sources/SkydiveUI/**"]
      allowed_dependencies: [core, orchestrator]
    - name: eval
      paths: ["Sources/SkydiveEval/**"]
      allowed_dependencies: [core, perception, motor, providers, orchestrator, ui]
    - name: app
      paths: ["Sources/SkydiveApp/**"]
      allowed_dependencies: [core, perception, audio, motor, providers, orchestrator, ui, eval]
  forbidden_imports:
    - id: no-test-or-fixture-imports-in-prod
      from_globs:
        - "Sources/SkydiveCore/**"
        - "Sources/SkydivePerception/**"
        - "Sources/SkydiveAudio/**"
        - "Sources/SkydiveMotor/**"
        - "Sources/SkydiveProviders/**"
        - "Sources/SkydiveOrchestrator/**"
        - "Sources/SkydiveUI/**"
        - "Sources/SkydiveEval/**"
        - "Sources/SkydiveApp/**"
      forbid_patterns:
        - "XCTest"
        - "Testing"
        - "Skydive*Fixture*"
        - "SkydiveProbe"
        - "SkydiveHIDInjector"
      message: "Production targets must not import test frameworks or standalone fixture executables."
      remediation: "Move shared helpers into SkydiveCore or SkydiveEval."

verify:
  commands:
    - name: swift-build
      cmd: "swift build"
      kind: build
      timeout_seconds: 300
    - name: swift-test
      cmd: "swift test"
      kind: test
      timeout_seconds: 300
  check_ci_parity: true

proofs:
  prove_architecture: true
```

*Why `exclude_globs` must be stated explicitly*: In Birkin, providing `project.exclude_globs` replaces `default_exclude_globs()`. Omitting `"**/.build/**"` on a repository where `swift build` has checked out remote dependencies into `.build/checkouts/` would cause `check` and `prove` to scan third-party packages. Standalone executable harnesses (`Skydive*Fixture`, `SkydiveProbe`, `SkydiveHIDInjector`) and `Tests/**` remain unlayered at the top while `no-test-or-fixture-imports-in-prod` prevents production layers from importing them.

---

## 6. Limits, Stated Plainly

1. **Target-level, not symbol- or file-level, granularity**: In Swift, `import Module` imports the entire SwiftPM target namespace, and files within the same target share declarations without `import`. `architecture.layers` in a Swift repository can only enforce boundaries between distinct SwiftPM targets, not between subfolders of a single target, and importing `SkydiveCore` for one value struct produces the same `LayerEdgeFact` as importing all of `SkydiveCore`.
2. **Protocol / closure dependency inversion is allowed by design**: If `Core` defines `protocol MotorDriving`, `Motor` conforms to it, `UI` depends only on `Core`, and `App` injects `Motor` into `UI` at runtime, the static module graph (`ui -> core`, `motor -> core`, `app -> {ui, motor, core}`) is legal and passes. Runtime call graphs through existential/generic dispatch are not modelled.
3. **Out-of-band runtime coupling cannot be observed**: `NotificationCenter` / `DistributedNotificationCenter`, URL schemes, XPC/Mach services, `UserDefaults`, Keychain, environment variables, pasteboard, and file handoffs create runtime coupling without `import` edges.
4. **Objective-C, C, and C++ sources and bridging headers are not parsed**: `#import` / `#include` directives in `.h`/`.m`/`.mm`/`.c`/`.cpp`, Xcode bridging headers, and dynamic Objective-C lookups (`NSClassFromString`, `NSSelectorFromString`) are not extracted (though a C `.systemLibrary` or ObjC target declared in `Package.swift` *is* resolved as a destination when imported from a `.swift` file).
5. **`@_spi` and declaration-specific imports collapse to the target**: `@_spi(Internals) import Foo` and `import struct Foo.Bar` both resolve to target `Foo`'s directory. Birkin does not check `@_spi` entitlement lists (though `forbidden_imports` `forbid_patterns` still sees `raw = "Foo.Bar"` when written in declaration-import form).
6. **Conditional compilation over-constrains**: Any `import` inside `#if ... #else ... #endif` is unconditionally counted across all platforms/flags; `#if canImport(Foo)` alone is ignored.
7. **Arbitrary Turing-complete Swift in `Package.swift` fails closed rather than evaluating**: Helper functions generating targets (`makeTargets()`), `ProcessInfo` environment branching, and string interpolation (`"\(prefix)Core"`) are not executed; Birkin refuses to guess and emits `ARCH_SWIFTPM_MANIFEST_AMBIGUOUS` / `PROOF_SWIFTPM_MANIFEST_AMBIGUOUS` when architecture rules are active (and `ARCH_SWIFT_IMPORT_UNRESOLVED` / `PROOF_SWIFT_IMPORT_UNRESOLVED` if local unresolved imports remain). Note that c99name mangling (`-`/spaces -> `_`) and versioned `Package@swift-*.swift` manifests **are** supported statically.
8. **Not a replacement for `swift build`**: Birkin checks repository layer rules; it does not verify that a Swift source file's `import` is declared in that target's `Package.swift` `dependencies:` array (`swift build` enforces that).

---

## 7. Open Questions and Recommendations

1. **Should `workflow.test_runners` (`birkin stage verify`) also gain a `"swift_test"` transcript parser?**
   - *Context*: `birkin check --run-verify` and `birkin prove` execute `swift build` / `swift test` by exit code via [verify.rs](file:///home/debian/work/birkin-swift/src/verify.rs) and need no transcript parser. However, if a Swift repo enables `workflow.enabled_contracts: [stage]`, [workflow_models.rs](file:///home/debian/work/birkin-swift/src/workflow_models.rs#L19-L27) currently only accepts `cargo_test`, `go_test`, `pytest`, `vitest`, `playwright`, `lake`, `generic` — neither XCTest (`Executed N tests, with 0 failures`) nor Swift Testing (`✔ Test run with N tests in M suites passed`) matches `generic`.
   - *Recommendation*: **Defer to a focused follow-up PR** unless `Unseen-Organon` enables `stage` in `workflow.enabled_contracts`; `Unseen-Organon`'s current blocker is `prove` + `pre-push` (`delivery` contract), which uses `verify` receipts rather than `stage` transcript parsing.
2. **Should unlayered local Swift targets (e.g. `SkydiveProbe` fixture executables) trigger a diagnostic if a *layered* target imports them?**
   - *Context*: Today, across all languages in Birkin ([scan.rs](file:///home/debian/work/birkin-swift/src/prove/scan.rs#L240-L241), [deterministic.rs](file:///home/debian/work/birkin-swift/src/sensors/deterministic.rs#L287-L288)), if `src_layer` is `Some(sl)` and `resolved_path` is `Some(dst)` whose path matches **no** declared layer (`dst_layer == None`), no layer edge or violation is emitted.
   - *Recommendation*: **Keep existing cross-language parity in this PR** (protecting against fixture imports via `forbidden_imports` as shown in §5), and consider an opt-in `architecture.forbid_imports_to_unlayered: true` toggle across all languages later.
3. **Versioned manifests (`Package@swift-*.swift`)**:
   - *Implemented in round 2*: Both `Package.swift` and `Package@swift-*.swift` manifests are indexed, so a module declared in a version-specific manifest resolves without false `DuplicateTargetName` diagnostics when sibling manifests share the same target and directory.

---

## 8. Implementation Plan (Commit Sequence)

Every commit keeps modules `<= 600` lines, preserves Birkin's self-check baseline (`findings = 3` pre-existing warnings, `0` errors, unchanged Lean theorem counts `19` / `275`), and carries `Gate-Change-Justification:` whenever `.birkin/config.yaml` is touched:

1. **Commit 1 — `test(swift): add red unit and integration suite for SwiftPM, imports, and vacuity`**
   - Create `tests/swift_support.rs` (Tests 1–7, including the named anti-vacuity test `swift_clean_layers_pass_and_the_proof_is_not_vacuous`) and add the Swift parser assertions to [parsers_and_verify.rs](file:///home/debian/work/birkin-swift/tests/parsers_and_verify.rs), compiled against minimal stub signatures in `src/swiftpm.rs` (+ `pub mod swiftpm;` in `src/lib.rs` and `.birkin/config.yaml` layer registration with `Gate-Change-Justification: Register src/swiftpm.rs in utils layer and offline static rules`).
   - *Test suite state*: Compiles cleanly (`cargo clippy --all-targets -- -D warnings` passes); all existing tests pass; the 7 new `swift_support` tests and the new `parsers_and_verify` Swift assertions fail **red** as expected.
2. **Commit 2 — `feat(swift): implement unified Swift lexer, SwiftPM index, and import extractor`**
   - Implement `lex_swift`, `SwiftPackageIndex` (`parse_manifest`, `from_files`, `discover`, `ambiguity_findings`), and `parse_swift_raw_imports` in `src/swiftpm.rs`; wire `".swift"` into [imports_parser.rs](file:///home/debian/work/birkin-swift/src/imports_parser.rs).
   - *Test suite state*: Tests 1 and 2 (`swift_imports_extract_...`, `swiftpm_index_reads_...`) and `tests/parsers_and_verify.rs` turn **green**; Tests 3–7 remain red.
3. **Commit 3 — `feat(swift): register Swift across sensors, prove scan, cache, and layer globs`**
   - Add `CompiledGlobSet::for_layer_paths` in [glob.rs](file:///home/debian/work/birkin-swift/src/glob.rs); register `"swift"` / `".swift"` / `.build` / `Tests` across all 15 sites in §2.6; add `CachedFileItems::Swift` in [scan_cache.rs](file:///home/debian/work/birkin-swift/src/prove/scan_cache.rs) and wire `SwiftPackageIndex` + manifest ambiguity findings into [scan.rs](file:///home/debian/work/birkin-swift/src/prove/scan.rs) and [deterministic.rs](file:///home/debian/work/birkin-swift/src/sensors/deterministic.rs); update [AGENTS.md](file:///home/debian/work/birkin-swift/AGENTS.md) and [README.md](file:///home/debian/work/birkin-swift/README.md).
   - *Test suite state*: Tests 1–5 and 7 (including anti-vacuity Test 4 and warm-cache invalidation Test 5) turn **green**; only Test 6 (`PROOF_ARCH_NO_EDGES`) remains red.
4. **Commit 4 — `feat(prove,check): fail closed with PROOF_ARCH_NO_EDGES on vacuous layer configs`**
   - Implement `maybe_arch_no_edges_finding` in `src/swiftpm.rs` and wire it into [prove/mod.rs](file:///home/debian/work/birkin-swift/src/prove/mod.rs) (suppressing `architecture_dag_proved` and `store_proof_cache` when vacuous) and full-repo (`files.is_none()`) scans in [deterministic.rs](file:///home/debian/work/birkin-swift/src/sensors/deterministic.rs).
   - *Test suite state*: **All** tests green (`cd lean && lake build`, `cargo clippy --all-targets -- -D warnings`, `cargo test`, `birkin eval-rules`, `birkin check` at `findings=2` warnings / `0` errors, `birkin prove` at full baseline theorem count, and `birkin receipt verify --require check,verify,prove` passing).
