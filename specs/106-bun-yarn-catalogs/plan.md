---
aliases:
  - Bun and Yarn catalogs plan
tags:
  - sdd
  - plan
  - ecosystem/npm
  - bun
  - yarn
created: 2026-12-02
status: shipped
related:
  - "[[spec]]"
  - "[[constitution]]"
  - "[[MOC-specs]]"
  - "[[046-pnpm-catalogs/spec|046 pnpm catalogs]]"
  - "[[078-pnpm-workspace-catalog-editing/plan|078 plan]]"
---

# Technical Plan: Bun and Yarn catalogs

> [!info] References
> **Spec**: [[spec]]. Crates: `deps-npm`, `deps-core` (nested JSON helper + `FileStamp`), `deps-cli` and `deps-lsp` (conformance pin, hover snapshots, and tests). Docs: book `npm.md` via `tech-writer`.
>
> Base `#2307` shipped in PR `#2333`; extended by `#2328` (Bun/Yarn catalog hover usage parity) and `#2329` (`patch:`/`exec:` -> `DependencySource::Workspace`) on branch `feat/2321-p2-p3-issue-batch`. All spec clarifications are resolved.

## 1. Architecture

### Approach

Generalize the shipped pnpm design (one npm `Ecosystem`, content-dispatched by manifest kind, one outcome taxonomy, one position parser) instead of adding a parallel Bun or Yarn path. The definition site becomes a typed value (`CatalogSource`); the two halves of the existing design generalize independently:

- **Reference side** (`package.json` member -> definition): `catalog::load` today walks ancestors for `pnpm-workspace.yaml`. It becomes a walk that probes each directory for any of three definition kinds and stops at the first directory that holds one (FR-001), then picks the kind by lock file or fixed precedence (FR-002).
- **Definition side** (catalog entries as dependencies): two new inputs feed the existing `CatalogEntry` origin: `.yarnrc.yml` (a new `NpmManifestKind::YarnRc`, YAML) and the four catalog locations inside a root `package.json` (JSON, read by the existing `PackageJson` parser as extra output). `classify_non_registry_specifier` also classifies `patch:` and `exec:` (including empty tails) as `DependencySource::Workspace` before `parse_npm_alias` and semver fallback across all four manifest/catalog locations (`#2329`).
- **Hover usage parity (`#2328`)**: `CatalogUsageCache` is keyed by `(PathBuf, CatalogSource)` over `WorkspaceUsageSpec` (`Direct` for `PnpmWorkspace` and catalog-declaring `PackageJson` via `WorkspaceMembers::from_package_json`; `SiblingPackageJson` for `YarnRc` with `FileStamp::of_path` invalidation on sibling `package.json`), while shadowed top-level Bun entries (`site.is_top_level_package_json() && parsed.typed().top_level_catalog_shadowed`) omit the usage line (`None`).

Both Yarn and pnpm files share one YAML shape for catalogs, so the existing position-aware event parser in `workspace.rs` is parameterized by an exhaustive `YamlCatalogFlavor { Pnpm, Yarn }` rather than copied. Bun's JSON is read with `deps_core::json_ast` (extended once with a nested-path helper) so positions and quoting come from the same AST used for dependency sections.

### Component Diagram

```mermaid
graph TD
    PJ[member package.json catalog: ref] --> RES[catalog::load: ancestor walk]
    RES --> PROBE[probe dir: CatalogSource kinds + lock file]
    PROBE --> PN[pnpm-workspace.yaml reader existing]
    PROBE --> YR[.yarnrc.yml reader YamlCatalogFlavor::Yarn]
    PROBE --> BJ[package.json catalog fields reader]
    PN --> CFG[CatalogDefinition cache by path mtime]
    YR --> CFG
    BJ --> CFG
    CFG --> APPLY[catalog::apply: CatalogOutcome + CatalogOrigin source]
    OPEN1[open .yarnrc.yml] --> K[NpmManifestKind::from_uri]
    OPEN2[open root package.json] --> K
    K --> YP[YAML parser flavor Yarn]
    K --> JP[package.json parser + catalog sections]
    YP --> DEP[NpmDependency origin CatalogEntry]
    JP --> DEP
    DEP --> PIPE[existing registry / diagnostics / hover / completion / code actions]
    DEP --> HOV[decorate_hover: WorkspaceUsageSpec -> CatalogUsageCache]
    HOV --> DIRECT[Direct: PnpmWorkspace | PackageJson]
    HOV --> SIB[SiblingPackageJson: YarnRc + FileStamp]
```

### Key Design Decisions

| ID | Decision | Choice | Rationale | Alternatives Considered |
|----|----------|--------|-----------|------------------------|
| D-1 | Routing | One ecosystem, three formats. Add `.yarnrc.yml` to npm `manifest_filenames()`; `NpmManifestKind` gains `YarnRc`; no new `EcosystemId` | 078 D-1 precedent; a second `Ecosystem` forces a new `EcosystemId` arm everywhere and duplicates registry and formatter wiring | Separate `deps-yarn`/`deps-bun` crates (rejected: same registry, same formatter, same semver) |
| D-2 | Definition kind | Exhaustive `CatalogSource { PnpmWorkspace, YarnRc, PackageJson }`, stored in the cached definition and on `CatalogOrigin` | NFR-MNT-002; messages and `related_information` name the right file; adding a manager breaks every match at compile time | Strings or bool flags (rejected: type-safety rule) |
| D-3 | Several kinds in one directory | Lock file decides (`pnpm-lock.yaml`, `yarn.lock`, `bun.lock`/`bun.lockb`, reusing the lock-file location logic of `native.rs::locate_root`/`lock_root`); with no deciding lock file the precedence is pnpm > Yarn > Bun. Confirmed 2026-12-02 (spec FR-002) | Extends the existing `lockless_manager` probe order (pnpm then bun then npm); a real project has one manager | Report ambiguity as a defect (rejected: noisy for transitional repos); consult all kinds and merge (rejected: shows versions no manager resolves, the 078 argument against merging) |
| D-4 | Bun double definition | Confirmed by live bun 1.4.5 probe: treat top-level `catalog(s)` and `workspaces.catalog(s)` as two sites of the same catalog and, if both define the same dependency name in the same catalog, Bun's rule is whole-object per definition site: when `workspaces` is an object declaring `catalog`/`catalogs`, only `workspaces.*` defines catalogs and all top-level `catalog`/`catalogs` are ignored (not per entry or per name); otherwise the top-level fields apply. Shadowed top-level entries stay located and checked as dependencies (FR-015) but are not used for resolution; no defect (spec FR-007) | Bun docs show both layouts but no precedence; Version Lens supports both | Merge silently; report a defect like pnpm (both depend on the probe) |
| D-5 | Yarn `catalogs.default` | Decision: accept `catalogs.default` as a silent synonym of `catalog:`; no duplicate-default defect (spec FR-008) | Keeps one parser; defect only where the manager has it | Fail closed (rejected without evidence) |
| D-6 | Where Bun entries come from | `parse_package_json_with_context` additionally reads the four JSON locations when the document is a root package.json and emits `NpmDependencyOrigin::CatalogEntry`; no new file kind for Bun | Bun's definition site is the same file as the manifest; one parse, one cache entry per document | A `BunRoot` manifest kind (rejected: a package.json is always a package.json, two parsers on one file) |
| D-7 | Resolution cache | Generalize `PnpmWorkspaceCache` to a `CatalogDefinitionCache` over `MtimeFileCache<CatalogDefinition>` keyed by path, with the parser chosen from the path's `CatalogSource` | NFR-PERF-001; reuses the capped, mtime-gated primitive; one cache for all three kinds | Three caches (rejected: DRY) |
| D-8 | Message text | `NoWorkspaceFile` keeps its name but its message names all three sites (FR-009); `MalformedWorkspaceFile` and the unknown-catalog / missing-entry messages name the file kind from `CatalogOrigin::source` | Additive: `CatalogOrigin` is `#[non_exhaustive]`, variants unchanged, so no public break beyond message text | Rename variants to `NoCatalogDefinition` (rejected unless review prefers it: public `#[non_exhaustive]` enum rename needs a CHANGELOG `### Breaking`) |
| D-9 | package.json refresh | `package.json` is not a watched config; referencing documents refresh on pull (046 FR-007); `.yarnrc.yml` is a watched config (`RewritesRequirements`) (spec FR-019) | A blanket watch re-parses every package.json on every package.json save | Pull-only refresh (046 FR-007 contract) as the minimum fallback |
| D-10 | Catalog hover usage (`#2328`) | `CatalogUsageCache` keyed by `(PathBuf, CatalogSource)` over `WorkspaceUsageSpec::{Direct, SiblingPackageJson}`; `NpmParseResult::workspace_members` stays `None` for `YarnRc` and is populated via `WorkspaceMembers::from_package_json` (bounded at `MAX_PACKAGE_GLOBS = 1000`) for catalog-declaring `PackageJson`; shadowed top-level Bun omits the line | Preserves `bun_yarn_catalogs.rs` `workspace_members == None` for `.yarnrc.yml` while giving Yarn instant `FileStamp` cache invalidation when sibling `package.json` changes | Re-walking `.yarnrc.yml` every 30s without `FileStamp`, or showing `0` on shadowed top-level Bun entries |
| D-11 | `patch:`/`exec:` specifiers (`#2329`) | Match `value.starts_with("patch:") || value.starts_with("exec:")` -> `DependencySource::Workspace` in `classify_non_registry_specifier` before `parse_npm_alias` and semver fallback | Matches `workspace:` semantics (including empty tails), stops spurious registry lookups and CWE-532 `Path` `Debug` leaks; `builtin:` stays deferred | Separate `DependencySource` variant; handling `builtin:` prematurely |

## 2. Project Structure

```
crates/deps-core/src/
└── json_ast.rs                 # + JsonAst::nested_section(path: &[&str]) -> Option<JsonSection>
crates/deps-npm/src/
├── types.rs                    # + NpmManifestKind::YarnRc, CatalogSource (+ Hash), CatalogSite::is_top_level_package_json()
├── catalog.rs                  # generalize load/apply/cache over CatalogSource; message text
├── workspace.rs                # parameterize event parser by YamlCatalogFlavor (Pnpm | Yarn)
├── workspace_members.rs        # + MAX_PACKAGE_GLOBS (1000), WorkspaceMembers::from_package_json()
├── catalog_usage.rs            # + WorkspaceUsageSpec, UsageFingerprint, CatalogUsageCache keyed by (PathBuf, CatalogSource)
├── package_catalog.rs          # read catalog/catalogs from package.json (4 sites) -> entries + top_level_shadowed
├── parser.rs                   # + workspace_members / top_level_catalog_shadowed; classify_non_registry_specifier patch:/exec:
├── ecosystem.rs                # manifest_filenames + YarnRc dispatch + watched_configs (.yarnrc.yml) + decorate_hover usage dispatch
├── ecosystem/lsp.rs            # catalog_hover_line / catalog_usage_line ("**Used by** N workspace package(s)")
└── native.rs                   # reuse parse_yarnrc settings for a .yarnrc.yml buffer (cooldown)
crates/deps-npm/tests/          # bun_catalogs.rs, yarn_catalogs.rs, acceptance_bun_yarn_catalog_usage.rs, acceptance_patch_exec_protocol.rs
crates/deps-npm/fuzz targets    # retarget YAML fuzz at Yarn flavor; JSON catalog reader
crates/deps-cli/tests/          # check/update on fixtures A, B, C
crates/deps-lsp/                # ecosystem_conformance!, bun_yarn_catalog_tests.rs + snapshots
```

## 3. Data Model

```rust
/// Which file kind holds a catalog definition.
pub enum CatalogSource { PnpmWorkspace, YarnRc, PackageJson }          // exhaustive

pub enum NpmManifestKind { PackageJson, PnpmWorkspace, YarnRc }       // from_uri, exhaustive

/// Extended exhaustively; each variant says where in its file the catalog is declared.
pub enum CatalogSite {
    TopLevelCatalog,        // pnpm/Yarn `catalog:`
    CatalogsDefault,        // pnpm `catalogs.default:` (Yarn per D-5)
    CatalogsNamed,          // pnpm/Yarn `catalogs.<name>:`
    PackageJsonCatalog,         // Bun top-level `catalog`
    PackageJsonCatalogs,        // Bun top-level `catalogs.<name>`
    WorkspacesCatalog,          // Bun `workspaces.catalog`
    WorkspacesCatalogs,         // Bun `workspaces.catalogs.<name>`
}

/// Parsed catalogs of one definition file (replaces PnpmWorkspaceConfig's private shape).
pub struct CatalogDefinition {
    source: CatalogSource,
    catalogs: HashMap<CatalogId, HashMap<String, ConfigEntry>>,
    defect: Option<ConfigDefect>,
    file: Option<Url>,
}

pub struct CatalogOrigin { /* existing fields */ pub source: Option<CatalogSource> }  // None for NoWorkspaceFile

enum YamlCatalogFlavor { Pnpm, Yarn }   // Pnpm reads packages:/overrides:; Yarn skips them

/// How workspace member globs are obtained for a catalog definition file (#2328).
pub(crate) enum WorkspaceUsageSpec {
    Direct { source: CatalogSource, members: WorkspaceMembers },
    SiblingPackageJson { root: PathBuf },
}

enum UsageFingerprint {
    Direct(WorkspaceMembers),
    SiblingPackageJson { package_json_stamp: Option<deps_core::FileStamp> },
}
// CatalogUsageCache { slots: DashMap<(PathBuf, CatalogSource), Slot> }
// NpmParseResult gains `#[cfg(feature = "lsp-responses")] pub(crate) top_level_catalog_shadowed: bool`
// and populates `workspace_members` for catalog-declaring PackageJson (stays None for YarnRc).
```

`NpmDependencyOrigin::CatalogEntry { id, site }` is unchanged. The definition file of an entry is implied by the document kind (and by `CatalogSource` on the reference side), so no new origin variant is needed and the exhaustive matches keep their shape; the only new arms are the added `CatalogSite` variants.

`ConfigDefect` gains no variant (D-5 decided: no Yarn duplicate-default defect; D-4 fallback reports no defect). `CatalogOutcome` gains no variant.

### Migrations

None. `PnpmWorkspaceConfig`, `PnpmWorkspaceCache` and `catalog::load` are public in `deps-npm`: if the rename to `CatalogDefinition`/`CatalogDefinitionCache` is exposed publicly, record it in CHANGELOG under `### Breaking` per the project's policy (versioning decision follows `project_breaking_change_version_bump_policy`: no bump in the feature PR). Keep the old names as the type names and only generalize internals if review prefers zero public churn.

## 4. API Design

No LSP protocol changes. Internal and crate-public signatures:

| Item | Signature (sketch) | Notes |
|------|--------------------|-------|
| `catalog::load` | `fn load(manifest_dir: Option<&Path>, cache: &CatalogDefinitionCache) -> Option<Arc<CatalogDefinition>>` | ancestor walk + kind selection (FR-001/FR-002) |
| `catalog::apply` | unchanged signature, `config: Option<&CatalogDefinition>` | sets `CatalogOrigin::source` |
| `package_catalog::read` | `fn read(content: &str, ast: &JsonAst, table: &LineOffsetTable) -> PackageCatalogs` | four JSON sites, positions, defects |
| `JsonAst::nested_section` | `fn nested_section(&self, path: &[&str]) -> Option<JsonSection<'_>>` | shared helper for any ecosystem needing a nested object (cross-ecosystem rule) |
| `NpmManifestKind::from_uri` | adds the `.yarnrc.yml` basename | exhaustive |
| `workspace::parse_yarn_rc_manifest` | like `parse_pnpm_workspace_manifest`, `YamlCatalogFlavor::Yarn` | catalog entries only |

## 5. Integration Points

| System | Direction | Protocol | Notes |
|--------|-----------|----------|-------|
| npm registry client, `.npmrc` routing | outbound | existing | catalog entries and references use it unchanged; routing resolved from the definition file's own directory |
| `bun.lock` / `yarn.lock` providers | read | existing lock providers | FR-017 in-use version; falls back to none |
| `native.rs` cooldown (`parse_yarnrc`, `bunfig.toml`) | read | existing | `.yarnrc.yml` buffer reuses the Yarn settings parser; Bun root package.json already uses `apply_to_manifest` |
| deps-cli walker | read | `registry.for_uri` | `.yarnrc.yml` and root package.json picked up through `manifest_filenames` |
| Watched-config path | event | LSP watcher | `.yarnrc.yml` added (RewritesRequirements); package.json per D-9 |

## 6. Security

- Input validation: YAML through `check_yaml_bounds`; JSON through `parse_json_checked` depth bound; reads through `fs_probe::read_to_string_capped`; per-entry `MAX_REQUIREMENT_LEN`; shared `MAX_DEPENDENCIES_PER_DOCUMENT` budget across regular and catalog entries (NFR-SEC-001).
- Output safety: every attacker-controlled fragment (catalog name, dependency name, raw specifier) goes through `sanitize_invisible` then `escape_markdown`/`markdown_code_span` for hover and plain-text bounding for diagnostics, reusing `catalog.rs`'s `sanitize_then` and `bounded`.
- Sensitive data: raw specifiers can be credential-shaped (git URL with token); `Debug` of new types redacts via `redact_declaration_key` (NFR-SEC-002).
- Filesystem: ancestor walk uses `fs_probe::config_ancestors`, never the process working directory for non-`file:` URIs; no symlink following beyond existing helpers.
- SSRF: no new network surface; registry URLs still pass the existing `net_policy` gate.

## 7. Testing Strategy

| Level | Framework | What to Test | Coverage Target |
|-------|-----------|-------------|-----------------|
| Unit | nextest | `package_catalog::read` for the four sites (array `workspaces`, object `workspaces`, null, wrong shape, duplicate keys, JSONC); `WorkspaceMembers::from_package_json` (array/object/omitted/bounded > `MAX_PACKAGE_GLOBS`); `SiblingPackageJson` `FileStamp` invalidation & malformed degradation; `patch:`/`exec:` (incl. bare) vs `builtin:` in `classify_non_registry_specifier`; Yarn flavor parser (plain/quoted/numeric/flow/alias/anchor/CRLF/BOM/non-ASCII); `CatalogSource` selection (lock file decides, precedence); message text per source | every FR path |
| Unit (exhaustive) | nextest | `CatalogSite`, `CatalogSource`, `NpmManifestKind`, `WorkspaceUsageSpec`, `UsageFingerprint` match coverage compiles without `_ =>` | compile-time |
| Integration | nextest + tempdir | fixtures A, B, C end to end through `NpmEcosystem::parse`, `generate_diagnostics`, hover, completion, code action; both-files-open de-duplication (FR-016); non-`file:` URI; oversized file; `acceptance_bun_yarn_catalog_usage.rs`; `acceptance_patch_exec_protocol.rs` | SC-001 to SC-004, SC-009..SC-011 |
| Snapshot | insta | hover and diagnostic text for pnpm, Bun, Yarn entry of the same package (cross-ecosystem consistency, SC-005, full snapshot incl. usage line) | `deps_lsp__bun_yarn_catalog_tests__catalog_entry_wording.snap` |
| CLI | deps-cli tests | `check` and `update` on fixtures A, B, C; `--fail-on` counting; exit codes | SC-001, SC-002 |
| Fuzz | cargo-fuzz | retarget the YAML fuzz target at the Yarn flavor; add a JSON catalog-reader target | no panic, bounded memory |
| Regression guard | nextest | existing pnpm 046/078 tests unchanged; `ecosystem_conformance!` pin updated for `manifest_filenames` | SC-006 |
| Live | LSP harness + `deps-cli` | Registry Integration Gate on npm with Bun and Yarn fixtures; probes for D-4, D-5, FR-017, FR-019 questions; record in `.local/testing/regressions.md`, `coverage.md`, npm playbook | SC-008 |

Hygiene: avoid `assert!(matches!(...))` (CI guard); use `assert_matches!` as `catalog.rs` tests do. Run `cargo hack --each-feature` per the feature-matrix rule before the PR, and the full check suite from `.claude/rules/branching.md`.

## 8. Performance Considerations

- Expected load: tens of catalog entries per file, one definition file per workspace.
- Bottlenecks: the ancestor walk now probes up to three filenames per directory (stat only) and, for `.yarnrc.yml`/package.json candidates, must read the file to know whether it declares a catalog. Mitigation: the fast path (no `catalog:` in the member) skips the walk entirely, and the mtime cache memoizes the "declares a catalog" decision per path so repeated parses cost one stat. A package.json ancestor without catalog fields is cached as "not a definition".
- Hover usage walk (`#2328`): `CatalogUsageCache` runs `SiblingPackageJson` `FileStamp::of_path` and `CatalogUsageIndex::build` inside `spawn_blocking`, deducting stat elapsed time from `CATALOG_USAGE_WAIT_BUDGET` (`budget.saturating_sub(started.elapsed())`) so handlers never block; `WorkspaceMembers::from_package_json` caps array iteration at `MAX_PACKAGE_GLOBS` (`1000`) prior to `PackageGlob::parse`.
- Optimization plan: none beyond the cache; verify via debug-log inspection (SC re-parse frequency) in the live gate.

## 9. Rollout Plan

Single PR (or a two-PR stack if review wants it): (1) typed groundwork + reference-side generalization + message fix, which alone removes the false warning for Bun and Yarn (US-001, US-006); (2) catalog entries as dependencies for Bun then Yarn. The pnpm paths are covered by unchanged tests at every step. No feature flag: the feature is inert for projects without Bun/Yarn catalogs (FR-022).

## 10. Constitution Compliance

Constitution is not yet created in this project (`specs/constitution.md` is referenced by CLAUDE.md as "not yet created"); the plan is checked against `CLAUDE.md` and `.claude/rules/*`.

| Principle | Status | Notes |
|-----------|--------|-------|
| Type safety, exhaustive enums, no `_ =>` | Compliant | `CatalogSource`, extended `CatalogSite`, `NpmManifestKind::YarnRc`, `YamlCatalogFlavor` |
| Cross-ecosystem consistency (reuse `deps-core` first) | Compliant | `JsonAst::nested_section` in `deps-core`; YAML parser reused, not copied; bounds and caps shared |
| `unsafe_code = forbid`, `thiserror`, `tracing` | Compliant | no new error type expected; reuse `DepsError` |
| No `serde_yaml`; `yaml-rust2` only | Compliant | Yarn flavor is the existing event parser |
| `catalog.rs` tests use `snapshot_guard` for fs probes | Compliant | new tests follow the same guard |
| Docs: `///` on every `pub` item with doctests; `book/` via `tech-writer` only | Planned | public additions documented; book delegated |
| CHANGELOG one line with PR link; breaking items under `### Breaking` | Planned | message text change and any public rename |
| Rustdoc gate with `-D warnings` incl. private items | Planned | no `[`Item`]` links to less-visible items |

## 11. Risks and Mitigations

| Risk | Impact | Probability | Mitigation |
|------|--------|-------------|------------|
| Bun top-level vs `workspaces` precedence (spec FR-007, D-4) | med | low | probed live (bun 1.4.5): whole-object `workspaces.*` wins; shadowed entries located, not resolved against; regression test per probe case |
| Yarn `catalogs.default` behavior differs from the decided silent synonym (FR-008, D-5) | low | med | decided: silent acceptance, no new defect kind; a live Yarn gate confirms |
| `.yarnrc.yml` as a manifest changes file-open behavior for every Yarn user (new diagnostics source) | med | med | silent when no `catalog`/`catalogs`; FR-022 test; release-age parsing untouched |
| Stale diagnostics in referencing documents after a root `package.json` catalog edit (FR-019, D-9) | low | med | decided: `package.json` is not watched; pull refresh (046 FR-007); `.yarnrc.yml` is watched |
| `lockless_manager`/precedence disagrees with the real manager in transitional repos (D-3) | low | med | lock file decides first; document the rule in the book; message names the file kind used |
| Walk stops at an unrelated nested package.json that declares its own `catalog` (nearest-wins) | low | low | spec edge case; same nearest-ancestor stance as pnpm; documented |
| `catalog:` value inside `overrides` / `resolutions` unresolved | low | med | resolved since #2327 (FR-024); other override values stay ignored |
| Public rename of `PnpmWorkspaceConfig`/cache | low | med | keep names or record under `### Breaking`; decide in review |
| In-use version attribution for Bun/Yarn entries is heuristic (FR-017) | low | med | show no version rather than a guessed one |
| Bun/Yarn hover usage counts omitted | resolved (`#2328`) | n/a | resolved on `feat/2321-p2-p3-issue-batch` via `CatalogUsageCache` over `WorkspaceUsageSpec::{Direct, SiblingPackageJson}` |
| Yarn `patch:`/`exec:` misclassified as semver/registry | resolved (`#2329`) | n/a | `classify_non_registry_specifier` maps `patch:`/`exec:` to `DependencySource::Workspace`; `builtin:` remains deferred |

All 8 spec clarifications are resolved (spec section 9). The Bun double-definition probe (D-4) is done and recorded in spec FR-007.

## 12. Contracts

| Item | Preconditions | Postconditions | Undefined behaviour |
|------|---------------|----------------|---------------------|
| `catalog::load(manifest_dir, cache)` | `manifest_dir` is `Some` only for a `file:` manifest | `None` when no ancestor directory (own directory included) holds any definition kind; otherwise the definition of the nearest such directory, kind chosen per FR-002; an unreadable or non-regular candidate file yields a defective definition with `ConfigDefect::Malformed`, never `None`; no probe outside the repository scope | none for several kinds without a lock file (pnpm > Yarn > Bun, D-3) |
| `catalog::apply(deps, config)` | `deps` come from one `package.json` parse; `config` is `load`'s result | every dependency whose raw requirement starts with `catalog:` ends with a `CatalogOrigin` and, unless `Resolved`, an unset `version_req` with its range retained; `CatalogOrigin::source` is `Some` iff a definition was found | `npm:<pkg>@catalog:<name>` combination form (unchanged, out of scope) |
| `package_catalog::read` | content already passed the JSON depth bound; `ast` parsed from the same content | returns entries for each declared site in document order, each with typed `CatalogId`, site, key range, and version range only for string values; a non-object `catalog`/`catalogs` marks that definition malformed; `workspaces` of array type contributes nothing; `null` is absent | duplicate keys beyond last-wins; extremely large objects past the dependency budget (truncated with notice) |
| `JsonAst::nested_section(path)` | `path` non-empty | `Some` only when every segment resolves to an object (last key wins at each level, as `find_last_prop`); positions identical in shape to `JsonAst::section` | an empty `path` (returns `None`) |
| `parse_yarn_rc_manifest(content, uri, ctx)` | `uri` basename is `.yarnrc.yml` | `Err` for invalid YAML or a bound breach (no findings replace stable results); `Ok` with catalog entries only (no `packages`/`overrides`), ranges exact per 078 FR-024 to FR-026; no entry for non-scalar values | multi-document YAML beyond the first document (only the first is read, as pnpm) |
| `NpmManifestKind::from_uri` | any URL | exactly one kind for every input; `.yarnrc.yml` and `pnpm-workspace.yaml` basenames map to their kind, everything else to `PackageJson` | n/a (total) |
| `CatalogOrigin::diagnostic_message(name)` | an origin produced by `apply` | `None` for `Resolved` and `NonSemverEntry`; otherwise a plain-text, sanitized, length-bounded message that names the file kind from `source` and never names `pnpm-workspace.yaml` for a Bun or Yarn source; `NoWorkspaceFile` names all three sites | n/a |
| `CatalogUsageCache::usage(spec, budget)` (`#2328`) | valid `WorkspaceUsageSpec` and wait `Duration` | `Direct` returns cached/walked `CatalogUsageIndex` keyed by `(root, CatalogSource)`; `SiblingPackageJson` stats `FileStamp::of_path(&root.join("package.json"))` inside `spawn_blocking` within `budget` and invalidates immediately (`stale = None`) on change/create/delete; `decorate_hover` omits usage line (`None`) when `site.is_top_level_package_json() && top_level_catalog_shadowed` | missing/malformed sibling `package.json` degrades to empty globs; `YarnRc` keeps `NpmParseResult::workspace_members == None`; glob arrays > `MAX_PACKAGE_GLOBS` truncate cleanly |
| `classify_non_registry_specifier(value)` (`#2329`) | specifier `&str` from `package.json`, Bun catalogs, `pnpm-workspace.yaml`, or `.yarnrc.yml` | `value.starts_with("patch:")` and `value.starts_with("exec:")` (including empty tails) yield `Some(DependencySource::Workspace)` before `parse_npm_alias` and semver fallback; no `Outdated` diagnostic, no update edit, no CWE-532 `Path` `Debug` exposure | Yarn `builtin:` stays unclassified (`None` -> `DependencySource::Registry`, deferred) |

## See Also

- [[spec]] — feature specification
- [[MOC-specs]] — all specifications
- [[046-pnpm-catalogs/spec|046 pnpm catalogs]] and [[078-pnpm-workspace-catalog-editing/plan|078 plan]] — the shipped design this plan generalizes
