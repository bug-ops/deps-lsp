---
aliases:
  - Bun and Yarn catalogs
  - catalog: protocol for Bun and Yarn
tags:
  - sdd
  - spec
  - enhancement
  - ecosystem/npm
  - bun
  - yarn
  - competitive-parity
  - priority/p2
created: 2026-12-02
status: shipped
related:
  - "[[plan]]"
  - "[[constitution]]"
  - "[[MOC-specs]]"
  - "[[046-pnpm-catalogs/spec|046 pnpm catalogs]]"
  - "[[078-pnpm-workspace-catalog-editing/spec|078 pnpm-workspace.yaml as a dependency file]]"
---

# Feature: Bun and Yarn catalogs (`catalog:` resolution and catalog entries as dependencies)

> [!info] Metadata
> **Author**: continuous-improvement research cycle (2026-12-02), parity gap plus false diagnostic
> **Type / priority**: enhancement, P2
> **Branch**: `feat/2321-p2-p3-issue-batch` (base #2307 shipped in PR #2333)
> **Issue**: #2307 (base), extended by #2328 and #2329
> **Phase**: shipped. Open `[NEEDS CLARIFICATION]` items: 0 (original 8 resolved 2026-12-02; OQ-8 updated and OQ-9 added 2026-12-04, section 9).

> [!abstract]
> deps-lsp resolves `catalog:` specifiers only against `pnpm-workspace.yaml` ([[046-pnpm-catalogs/spec|spec 046]],
> [[078-pnpm-workspace-catalog-editing/spec|spec 078]]). Bun and Yarn (>= 4.10) use the same `catalog:` /
> `catalog:<name>` protocol with different definition sites. For those projects deps-lsp today prints a false
> "requires a pnpm-workspace.yaml" warning on every member reference and never checks the catalog entries.
> This spec makes the catalog definition site a typed, per-package-manager concept so resolution, hints,
> diagnostics and updates work for all three managers, and the pnpm-specific message is no longer shown to a
> Bun or Yarn project.

## 1. Overview

### Problem Statement

A `catalog:` dependency value is a pointer into a version catalog. The catalog is defined in a different place
per package manager:

| Package manager | Definition site | Default catalog | Named catalogs | Member reference |
|---|---|---|---|---|
| pnpm (shipped, 046/078) | `pnpm-workspace.yaml` | `catalog:` or `catalogs.default:` | `catalogs.<name>:` | `catalog:` / `catalog:<name>` |
| Bun ([docs](https://bun.com/docs/pm/catalogs), Bun 1.4.5) | root `package.json`, either inside the `workspaces` object or at the top level | `catalog` | `catalogs.<name>` | `catalog:` / `catalog:<name>` in dependencies, devDependencies, optionalDependencies, peerDependencies and top-level `overrides` / `resolutions` (FR-024) |
| Yarn >= 4.10 ([docs](https://yarnpkg.com/features/catalogs)) | `.yarnrc.yml` | `catalog:` | `catalogs.<name>:` | `catalog:` / `catalog:<name>` |

deps-lsp reads only the first row. Live-verified 2026-12-02 with `deps-cli` built from HEAD `fb27d177`:

| Fixture | Content | Result |
|---|---|---|
| A: Bun, catalog under `workspaces` | `{"name":"fx-bun","workspaces":{"packages":["packages/*"],"catalog":{"left-pad":"1.0.0"},"catalogs":{"legacy":{"lodash":"4.17.0"}}},"dependencies":{"left-pad":"catalog:","lodash":"catalog:legacy"}}` | two false warnings: `` `catalog:` requires a pnpm-workspace.yaml in an ancestor directory; none was found `` (and the `catalog:legacy` variant) |
| B: Bun, top-level catalog | `{"name":"fx-bun2","catalog":{"left-pad":"1.0.0"},"catalogs":{"legacy":{"lodash":"4.17.0"}}}` | `No findings.` although `left-pad 1.0.0` is deprecated and `lodash 4.17.0` is outdated and vulnerable: catalog entries are never checked |
| C: Yarn 4 | `.yarnrc.yml` with `catalog: {left-pad: 1.0.0}` and `catalogs.legacy: {lodash: 4.17.0}`, plus `package.json` `{"dependencies":{"left-pad":"catalog:"}}` | the same false pnpm warning; `.yarnrc.yml` is never opened as a dependency file |

Two defects follow:

1. **False diagnostic.** The shipped outcome `NoWorkspaceFile` hard-codes "pnpm-workspace.yaml" in its message. A
   valid Bun or Yarn project is told its config is wrong.
2. **Blind spot.** The place where the user edits versions (Bun `package.json`, Yarn `.yarnrc.yml`) gets none of the
   outdated / deprecated / yanked / vulnerable / unknown signals that pnpm users get on `pnpm-workspace.yaml`
   since spec 078.

### Demand Signal

- Version Lens (GitLab `versionlens/vscode-versionlens`) 1.26.0 added Yarn `.yarnrc.yml` catalog CodeLens and Bun
  `workspaces.catalog(s)` in its default `dependencyProperties`; 1.30.0 (2026-10-21) added top-level
  `catalog` / `catalogs.*` and `workspaces.catalog(s)`.
- `zed-depsy` covers pnpm catalogs only, so full coverage is a differentiator.
- Dependabot-style tooling treats catalogs as first-class for pnpm; Bun and Yarn adoption of the same protocol
  is growing (Bun 1.4.x, Yarn 4.10+).

### Goal

When a `package.json` dependency value is `catalog:` or `catalog:<name>`, deps-lsp resolves it against the catalog
definition of the package manager in use (pnpm, Bun or Yarn), and the catalog entries themselves are checked as
dependencies at their definition site, with no pnpm-specific message for a Bun or Yarn project.

### Out of Scope

> [!danger] Excluded
> - Editing anything other than catalog entry version text (Bun `workspaces.packages`, Yarn settings, scripts).
> - Surfacing `overrides` / `resolutions` entries as dependencies in general: only string values starting with `catalog:`
>   directly under the top-level `overrides` / `resolutions` objects are read (FR-024); literal override versions, nested
>   override objects and non-string values are not surfaced. pnpm already does the general case in 078 follow-up F-1.
> - The `npm:<pkg>@catalog:<name>` combination form (same exclusion as 046).
> - Resolving `workspace:`, `patch:`, or `exec:` protocol targets against the registry or rewriting them via update actions (`classify_non_registry_specifier` marks them non-registry `DependencySource::Workspace` per FR-014); Yarn `builtin:` protocol handling remains out of scope / deferred.
> - Lockfile-based in-use version for Bun/Yarn catalog entries beyond what the existing Bun and Yarn lockfile
>   providers already give a `package.json` dependency (FR-017 states the exact scope).
> - Any edit under `crates/deps-zed` (separate repository).
> - Package managers other than pnpm, Bun and Yarn (npm has no catalogs).

## 2. User Stories

### US-001: Stop the false pnpm warning

AS A developer in a Bun or Yarn monorepo
I WANT `"left-pad": "catalog:"` to resolve against my own manager's catalog
SO THAT I am not told to create a `pnpm-workspace.yaml` I do not need.

**Acceptance criteria:**
```
GIVEN fixture A (Bun catalog under `workspaces`)
WHEN deps-cli check or the LSP processes package.json
THEN no message mentions pnpm-workspace.yaml
AND `left-pad: catalog:` resolves to 1.0.0 and `lodash: catalog:legacy` resolves to 4.17.0
```

### US-002: Catalog entries are checked where I edit them (Bun)

AS A Bun user
I WANT outdated, deprecated, yanked, vulnerable and unknown signals on each `catalog` / `catalogs.<name>` entry of
my root `package.json`
SO THAT a stale shared version is visible on the line that controls it.

**Acceptance criteria:**
```
GIVEN fixture B (top-level catalog and catalogs in package.json)
WHEN the file is opened or `deps-cli check` runs
THEN left-pad 1.0.0 gets a deprecated finding anchored on the "1.0.0" string of catalog.left-pad
AND lodash 4.17.0 gets outdated and vulnerability findings anchored on catalogs.legacy.lodash
```

### US-003: Catalog entries are checked where I edit them (Yarn)

AS A Yarn >= 4.10 user
I WANT the same signals on the `catalog:` and `catalogs:` entries of `.yarnrc.yml`
SO THAT I do not have to open each member package.json to learn a shared version is stale.

**Acceptance criteria:**
```
GIVEN fixture C (.yarnrc.yml with catalog and catalogs.legacy)
WHEN .yarnrc.yml is opened or deps-cli check runs
THEN each registry-resolvable entry gets the findings a package.json dependency would get, anchored on its own version text
```

### US-004: Update a catalog entry in place

AS A developer
I WANT an update code action on a catalog entry that rewrites only that entry's version text
SO THAT one edit updates every workspace package that references the catalog.

**Acceptance criteria:**
```
GIVEN an outdated entry in a Bun package.json catalog or a Yarn .yarnrc.yml catalog
WHEN I invoke the update code action
THEN only that entry's version text changes, preserving its quoting style, and no other byte changes
```

### US-005: Hover and completion inside a catalog

AS A developer adding a catalog entry
I WANT package-name completion on the key and version completion on the value
SO THAT catalogs get the assistance package.json dependencies get.

**Acceptance criteria:**
```
GIVEN the cursor on the value of `"catalog": {"lodash": "|"}` in a Bun package.json, or `lodash: |` under `catalog:` in .yarnrc.yml
WHEN completion is requested
THEN registry versions of lodash are offered, ranked like package.json version completion
```

### US-006: Accurate messages for a genuinely missing definition

AS A developer
I WANT a `catalog:` reference with no catalog definition anywhere to say where a definition could live
SO THAT the message helps whichever manager I use.

**Acceptance criteria:**
```
GIVEN a package.json with "left-pad": "catalog:" and no pnpm-workspace.yaml, no .yarnrc.yml catalog and no package.json catalog in any ancestor
WHEN diagnostics run
THEN the message names all three possible definition sites (FR-009), not only pnpm-workspace.yaml
```

### US-007: Workspace usage counts in Bun and Yarn catalog hover (`#2328`)

AS A Bun or Yarn monorepo developer
I WANT hovering a catalog entry in my root `package.json` or `.yarnrc.yml` to show how many workspace packages reference it
SO THAT Bun and Yarn catalogs have the same hover visibility as `pnpm-workspace.yaml`.

**Acceptance criteria:**
```
GIVEN a Bun root package.json (with workspaces.catalog(s) or top-level catalog(s)) or a Yarn .yarnrc.yml paired with sibling package.json
WHEN I hover a non-shadowed catalog entry
THEN hover renders "**Used by** N workspace package(s)" (or "**Used by** at least N workspace package(s)" when bounded/truncated, or "Not referenced by any workspace package" when 0)
  AND a shadowed top-level Bun entry (workspaces also declares catalogs) omits the usage line without walking workspace members
  AND creating, editing, or deleting a Yarn project's sibling package.json invalidates the cached count immediately
```

### US-008: Yarn `patch:` and `exec:` protocols bypass registry checks (`#2329`)

AS A Yarn or npm developer
I WANT `patch:` and `exec:` dependency specifiers (including bare `patch:` / `exec:`) treated as non-registry workspace sources
SO THAT deps-lsp never looks them up on npmjs.org, reports false outdated warnings, or overwrites them during bulk updates.

**Acceptance criteria:**
```
GIVEN dependencies or catalog entries in package.json, Bun catalogs, pnpm-workspace.yaml, or .yarnrc.yml using `patch:...`, `exec:...`, `patch:`, or `exec:`
WHEN parsed, diagnosed, or planned for bulk updates
THEN each classifies as DependencySource::Workspace with 0 Outdated diagnostics and 0 update edits
```

## 3. Functional Requirements

EARS notation. Priority: must / should / could. FR IDs continue the 046/078 vocabulary where the behavior is shared.

### 3.1 Definition-site discovery

### FR-001

WHEN a `package.json` containing a `catalog:` / `catalog:<name>` specifier is parsed THE SYSTEM SHALL locate the catalog definition by walking up from the manifest's directory (the manifest's own directory included) and stopping at the first directory that holds a catalog definition of any supported kind: a `pnpm-workspace.yaml`, a `.yarnrc.yml` that declares `catalog` or `catalogs`, or a `package.json` that declares `catalog`, `catalogs`, `workspaces.catalog` or `workspaces.catalogs`.

**Priority**: must

### FR-002

WHEN more than one kind of catalog definition exists in the directory chosen by FR-001 THE SYSTEM SHALL select the kind that matches the package manager inferred from the lock file of that directory (`pnpm-lock.yaml` -> pnpm, `yarn.lock` -> Yarn, `bun.lock` / `bun.lockb` -> Bun), and WHEN no lock file decides it THE SYSTEM SHALL apply the fixed precedence of the plan's decision D-3. The lock file in the chosen directory decides; the fixed precedence without a deciding lock file is pnpm > Yarn > Bun (the existing `lockless_manager` probe order extended). *Resolved 2026-12-02.*

**Priority**: must

### FR-003

THE SYSTEM SHALL represent the definition kind as one exhaustive enum (`CatalogSource`: pnpm workspace file, Yarn rc file, package.json) so every dispatch is an exhaustive `match` and a fourth manager forces each site to be revisited.

**Priority**: must

### 3.2 Reference resolution

### FR-004

WHEN a dependency value equals `catalog:` or `catalog:default` THE SYSTEM SHALL resolve it against the default catalog of the selected definition, and WHEN it is `catalog:<name>` against the named catalog, with the same outcome taxonomy as 046/078 (resolved, non-semver entry, malformed entry, malformed definition file, unknown catalog, missing entry, requirement too long, duplicate default catalog where the manager defines it).

**Priority**: must

### FR-005

WHEN a reference resolves to a semver range THE SYSTEM SHALL feed that range into the existing npm registry lookup and comparison machinery unchanged (no parallel version-comparison path), and WHEN it does not resolve THE SYSTEM SHALL leave the dependency's version requirement unset while retaining its range, so no update action can rewrite `catalog:` into a literal version (the 046 totality invariant).

**Priority**: must

### FR-006

WHEN a `catalog:` specifier appears in any dependency section Bun documents (dependencies, devDependencies, optionalDependencies, peerDependencies) THE SYSTEM SHALL resolve it exactly as it does for pnpm. A `catalog:` value in `overrides` / `resolutions` is resolved per FR-024.

**Priority**: must

### FR-007

WHEN Bun defines the default catalog both at the top level (`catalog`) and under `workspaces` (`workspaces.catalog`), or the same named catalog in both places, THE SYSTEM SHALL apply the behavior of plan D-4. Probed live with bun 1.4.5 (2026-12-02, developer-c, `bun install`, 4 fixtures plus a control): WHEN the root `package.json` `workspaces` is an object that declares `catalog` and/or `catalogs`, ONLY the `workspaces.*` fields define catalogs and ALL top-level `catalog`/`catalogs` are ignored wholesale (whole-object, not per entry and not per name); WHEN `workspaces` is an array or an object with no `catalog`/`catalogs` field, the top-level fields define the catalogs. Shadowed top-level entries stay located and checked as dependencies (FR-015) but are not used for resolution, and no defect is reported. *Resolved 2026-12-02.*

**Priority**: must

### FR-008

WHEN the Yarn rc file defines `catalogs.default` alongside `catalog:` THE SYSTEM SHALL apply the behavior of plan D-5. Yarn `catalogs.default` is accepted silently as a synonym of `catalog:`; no duplicate-default defect is reported. *Resolved 2026-12-02.*

**Priority**: should

### FR-009

WHEN no catalog definition is found by FR-001 THE SYSTEM SHALL report the existing `NoWorkspaceFile` outcome with a message that names every supported definition site (`pnpm-workspace.yaml`, a `catalog`/`catalogs` section of `.yarnrc.yml`, a `catalog`/`catalogs` field of a root `package.json`), and WHEN a definition is found but unusable THE SYSTEM SHALL name the file kind actually found in the malformed message. THE SYSTEM SHALL NOT mention `pnpm-workspace.yaml` in a message about a Bun or Yarn definition.

**Priority**: must

### FR-010

WHEN the definition file is a `package.json` or `.yarnrc.yml` THE SYSTEM SHALL cache its parsed catalogs with the same mtime-gated contract, size cap and nesting/expansion bounds as the pnpm catalog cache, and refresh referencing documents on the next pull (hover, diagnostics, completion, inlay hints, reparse).

**Priority**: must

### 3.3 Catalog entries as dependencies

### FR-011

WHEN a root `package.json` declares `catalog` (default) and/or `catalogs.<name>` at the top level, or under a `workspaces` object, THE SYSTEM SHALL treat each string-valued entry as a dependency of the corresponding catalog, positioned on the entry's key and version string, with typed catalog identity (`CatalogId`) and a definition site that records which of the four JSON locations declared it.

**Priority**: must

### FR-012

WHEN a `.yarnrc.yml` declares `catalog:` and/or `catalogs.<name>:` THE SYSTEM SHALL treat each entry as a dependency of the corresponding catalog, positioned on its key and version text for plain, quoted, numeric-looking, flow-style, aliased and anchored scalars exactly as 078 FR-024 to FR-026 specify for `pnpm-workspace.yaml`, by reusing the same YAML position parser.

**Priority**: must

### FR-013

WHEN a catalog entry is outdated, deprecated, yanked, vulnerable, unknown or unsatisfiable THE SYSTEM SHALL publish the same diagnostic categories, severities and messages as for an equivalent `package.json` dependency, provide inlay hints, hover, completion (package-name on keys, versions on values), update and vulnerability-fix code actions, "update all" action and code lens, and document links, each affecting only that entry's version text.

**Priority**: must

### FR-014

WHEN a dependency or catalog entry's value is a non-registry specifier (`npm:` alias, git, `file:`, `link:`, `portal:`, `workspace:`, `patch:`, `exec:` — including empty-tail `"patch:"` and `"exec:"` — URL, placeholder) THE SYSTEM SHALL classify `patch:` and `exec:` alongside `workspace:` in `classify_non_registry_specifier` as `DependencySource::Workspace` before `parse_npm_alias` and semver fallback across `package.json`, Bun catalogs, `pnpm-workspace.yaml`, and `.yarnrc.yml` (emitting no outdated diagnostics and no bulk update edits, while avoiding CWE-532 unredacted path logging), and WHEN an entry is non-scalar (object, array, number, boolean, null) THE SYSTEM SHALL skip that entry without affecting the rest of the file. Yarn `builtin:` stays unclassified / deferred.

**Priority**: must

Change record: [[106-bun-yarn-catalogs/changes/archive/2026-12-04-catalog-usage-and-patch-exec|delta, 2026-12-04]] (`#2329`).

### FR-015

WHEN the same package appears in more than one catalog (or in `catalog` and a `dependencies` section of the same root `package.json`) THE SYSTEM SHALL report each occurrence independently at its own location.

**Priority**: must

### FR-016

WHEN a `package.json` that defines a catalog is also the member that references it (a root manifest with both a `catalog` and `"dependencies": {"x": "catalog:"}`) THE SYSTEM SHALL resolve the reference against that same file's catalog (the walk starts at the manifest's own directory) and report the entry at most once at its definition (the 078 FR-021/FR-031 de-duplication policy: finding kept on the reference with a `(set in <file>, catalog <id>)` suffix and `related_information` pointing at the entry; one finding per entry at the definition).

**Priority**: must

### FR-017

THE SYSTEM SHALL resolve the in-use version of a catalog entry in a Bun package.json or a Yarn `.yarnrc.yml` through the existing lock file provider for the directory (Bun `bun.lock`, Yarn `yarn.lock`), selecting the locked version that satisfies the entry's own range, and WHERE the provider cannot attribute a locked version to a catalog entry THE SYSTEM SHALL show no in-use version rather than guess. The in-use version is derived only through the range-satisfies heuristic of 078 D-4; there is no exact lock-file attribution, and no version is shown when no locked version satisfies the entry's range. *Resolved 2026-12-02.*

**Priority**: should

### 3.4 Routing and surfaces

### FR-018

WHEN a document is named `.yarnrc.yml` THE SYSTEM SHALL route it to the npm ecosystem as a dependency file (a `YarnRc` manifest kind), parse only the `catalog` and `catalogs` sections, ignore every other key, and produce no finding for a file without those sections. WHEN a document is named `package.json` THE SYSTEM SHALL keep its current parsing and additionally read the four catalog locations of FR-011. A document SHALL NOT be handed to a parser of the wrong format.

**Priority**: must

### FR-019

WHEN a `.yarnrc.yml` is both an open dependency file and a watched config (it already carries release-age settings) THE SYSTEM SHALL do both, as for `pnpm-workspace.yaml` (078 FR-003), and WHEN a root `package.json` or `.yarnrc.yml` that defines a catalog is saved with a changed entry THE SYSTEM SHALL refresh the diagnostics of referencing open `package.json` documents (078 FR-023 parity, save-only, disk is the source). `package.json` is not registered as a watched config: referencing documents refresh on pull (046 FR-007). `.yarnrc.yml` is registered as a watched config (`RewritesRequirements`), like `pnpm-workspace.yaml`. *Resolved 2026-12-02.*

**Priority**: should

### FR-020

WHEN `deps-cli check` or `deps-cli update` walks a workspace THE SYSTEM SHALL process `.yarnrc.yml` and the catalog entries of root `package.json` files like any other manifest (routing through `registry.for_uri`), and an outdated entry is reported once from the definition and once from each referencing `package.json` (078 FR-034), with `--fail-on` counting each report.

**Priority**: must

### FR-021

WHEN the document has a non-`file:` URI THE SYSTEM SHALL still produce entry-level findings from the supplied text, resolve references to `NoWorkspaceFile` without reading the filesystem, and never probe the server process's working directory (078 FR-004, 046 invariant).

**Priority**: must

### FR-022

WHEN an existing `package.json` has no `catalog`, `catalogs` or `workspaces.catalog(s)` fields, or a `.yarnrc.yml` has no catalog sections, or a `pnpm-workspace.yaml` is processed THE SYSTEM SHALL behave exactly as before this feature.

**Priority**: must

### FR-023: Bun and Yarn catalog hover usage counts (`#2328`)

WHEN hovering a catalog entry in `pnpm-workspace.yaml`, a catalog-declaring root `package.json` (Bun), or `.yarnrc.yml` (Yarn) THE SYSTEM SHALL resolve workspace usage counts via `CatalogUsageIndex` / `CatalogUsageCache` keyed by `(PathBuf, CatalogSource)` over `WorkspaceUsageSpec`, rendering `"**Used by** N workspace package(s)"` (or `"**Used by** at least N workspace package(s)"` when truncated, or `"Not referenced by any workspace package"` when `0` and complete):
- `NpmManifestKind::PackageJson` → `WorkspaceUsageSpec::Direct { source: CatalogSource::PackageJson, members }` where `NpmParseResult::workspace_members` is populated via `WorkspaceMembers::from_package_json` (supporting `"workspaces": [...]` and `"workspaces": {"packages": [...]}`, bounded by `MAX_PACKAGE_GLOBS = 1000` before `PackageGlob::parse`, defaulting to empty globs when omitted so `Tally::add_manifest` still scans the root `package.json`);
- `NpmManifestKind::PnpmWorkspace` → `WorkspaceUsageSpec::Direct { source: CatalogSource::PnpmWorkspace, members }`;
- `NpmManifestKind::YarnRc` → `WorkspaceUsageSpec::SiblingPackageJson { root }` keeping `NpmParseResult::workspace_members == None`, computing `deps_core::FileStamp::of_path(&root.join("package.json"))` inside `spawn_blocking` (subtracted from `budget`) prior to `claim` so creating, editing, or deleting sibling `package.json` immediately invalidates the cache slot (`stale = None`), and reading `<root>/package.json` via `read_to_string_capped_no_follow` + `parse_json_checked` (degrading cleanly to empty globs on missing/malformed JSON).
- Shadowed top-level Bun catalog entries (`site.is_top_level_package_json() && parsed.typed().top_level_catalog_shadowed`): `decorate_hover` SHALL omit the usage line (`None`) without running any workspace walk.

**Priority**: must

Change record: [[106-bun-yarn-catalogs/changes/archive/2026-12-04-catalog-usage-and-patch-exec|delta, 2026-12-04]] (`#2328`).

### FR-024: Catalog references in `overrides` and `resolutions` (`#2327`)

WHEN a `package.json` has a top-level `overrides` or `resolutions` object whose entry value is a string starting with `catalog:` THE SYSTEM SHALL parse that entry as a dependency (`NpmDependencySection::Overrides` / `NpmDependencySection::Resolutions`, origin `Manifest`, `catalog_ref` set) and resolve it through the same catalog pass, hover and diagnostics as a `dependencies` reference (FR-005, FR-006). The pass applies to every parsed `package.json` (root or workspace member), not only the catalog-declaring root. Entries whose value is not a string starting with `catalog:` (literal versions, nested override objects, non-string values) are ignored and never reported as invalid declarations. The two sections have no `DependencyKind` (`kind()` returns `None`).

**Priority**: should

## 4. Non-Functional Requirements

### NFR-SEC-001

All parsing of `.yarnrc.yml` and of the extra `package.json` fields SHALL use the existing bounds: `check_yaml_bounds` for YAML, `parse_json_checked` nesting-depth for JSON, the capped read path (`fs_probe`) and `MAX_CACHED_FILE_BYTES`, the per-entry `MAX_REQUIREMENT_LEN` cap before `node_semver`, `MAX_PACKAGE_GLOBS` (`1000`) bounding `WorkspaceMembers::from_package_json` array iteration prior to `PackageGlob::parse`, and `MAX_DEPENDENCIES_PER_DOCUMENT` shared by regular and catalog entries (CWE-400; #1483, #1490, #2328). Catalog and package names rendered into diagnostics or hover go through the existing `sanitize_invisible` / `escape_markdown` / `truncate_for_diagnostic` pipeline (#1222, #1256, #1266).

### NFR-SEC-002

`Debug` for any new type that holds a raw specifier, catalog name or entry value SHALL redact via `redact_declaration_key`, as `CatalogName`/`CatalogOrigin` do (CWE-532, #1222); `patch:` and `exec:` specifiers map to `DependencySource::Workspace` so raw targets never touch `Path` `Debug` output or registry URLs (`#2329`).

### NFR-PERF-001

A definition file SHALL be parsed at most once per file-change event (mtime-gated cache), not per request, and handlers SHALL stay non-blocking. A `package.json` with no `catalog:` reference SHALL pay no extra filesystem call (the existing fast-path string check is preserved); the four extra catalog-field reads SHALL add no perceptible latency to `didOpen` for a typical manifest. For hover usage counts (`#2328`), `CatalogUsageCache` runs sibling `FileStamp::of_path` and `CatalogUsageIndex::build` inside `spawn_blocking` bounded within `CATALOG_USAGE_WAIT_BUDGET` (`budget.saturating_sub(started.elapsed())`).

### NFR-MNT-001

Shared behavior SHALL live in `deps-core` or the existing `deps-npm` catalog modules and not be re-implemented per source: one JSON catalog-field reader, one YAML position parser reused by pnpm and Yarn flavors, one `CatalogOutcome` taxonomy, one resolve function, and one `CatalogUsageCache` / `CatalogUsageIndex` over `WorkspaceUsageSpec`. The existing `catalog.rs` and the new definition readers SHALL NOT disagree about which entries exist (single interpretation per file kind, 078 NFR-004).

### NFR-MNT-002

Type safety: definition kind is the exhaustive `CatalogSource` (deriving `Hash` for `(PathBuf, CatalogSource)` usage cache keying); catalog identity stays `CatalogId` (default distinct from a catalog literally named `default`); `CatalogSite`, `WorkspaceUsageSpec`, and `UsageFingerprint` are exhaustive with no `_ =>` arm; no new stringly-typed dispatch and no `as_any()`-driven checks.

### NFR-COM-001

Existing pnpm behavior (046, 078) and literal-range `package.json` behavior SHALL NOT regress, except the deliberate message change of FR-009 (the `NoWorkspaceFile` text no longer names only pnpm), documented in CHANGELOG under the project's breaking-change policy if any public item changes shape.

### NFR-USE-001

Messages for a Bun or Yarn project SHALL name the file kind involved; no message may tell a Bun or Yarn user to create `pnpm-workspace.yaml`.

## 5. Data Model

| Entity | Description | Key attributes |
|--------|-------------|----------------|
| Catalog definition source | Which file kind holds a catalog definition | `CatalogSource`: pnpm workspace file, Yarn rc file, package.json |
| Catalog definition | Parsed catalogs of one definition file | source kind, file URL, catalogs keyed by `CatalogId`, defect (none / malformed / duplicate default) |
| Catalog site | Where inside the file a catalog is declared | pnpm: `catalog:`, `catalogs.default:`, `catalogs.<name>:`; Yarn: `catalog:`, `catalogs.<name>:`; Bun: top-level `catalog`, top-level `catalogs.<name>`, `workspaces.catalog`, `workspaces.catalogs.<name>` |
| Catalog entry | One package-to-range pair | name, specifier text, key range, version range, quoting style, classification (`DependencySource::Workspace` for `workspace:`, `patch:`, `exec:`) |
| Catalog origin | Result of resolving a `catalog:` reference (exists today) | specifier, `CatalogId`, outcome, entry location, new: `CatalogSource` of the definition used |
| `WorkspaceUsageSpec` / `UsageFingerprint` | Hover usage index source and cache-invalidation fingerprint (`CatalogUsageCache` keyed by `(PathBuf, CatalogSource)`) | `Direct { source, members }` (`PnpmWorkspace`, catalog-declaring `PackageJson`); `SiblingPackageJson { root }` with `FileStamp` (`YarnRc`); `NpmParseResult::top_level_catalog_shadowed` |

## 6. Edge Cases and Error Handling

| Scenario | Expected behavior |
|---|---|
| Fixture A: Bun `workspaces` object with `catalog` and `catalogs.legacy`, member references them | Both references resolve; no pnpm message (US-001) |
| Fixture B: top-level `catalog`/`catalogs` in a root package.json with no references | Entries become dependencies, checked, anchored on their own strings (US-002) |
| Fixture C: Yarn `.yarnrc.yml` catalogs plus member reference | Reference resolves; `.yarnrc.yml` entries are checked (US-003) |
| `workspaces` is an array (`["packages/*"]`), the common npm/Yarn/Bun shape | No catalog fields under `workspaces`; top-level `catalog`/`catalogs` still read; nothing panics |
| `workspaces` is an object without `catalog`/`catalogs` | Not a definition; the walk continues upward |
| Directory contains both `pnpm-workspace.yaml` and a package.json catalog | FR-002 selects by lock file, else the D-3 precedence; the unselected file is not consulted for resolution but its own entries are still checked when opened |
| `catalog` value is not an object (`"catalog": "x"`, array) | Treated as malformed for that definition: references report the malformed outcome naming package.json; no panic |
| `catalog` is `null` | Treated as absent (046 null rule), falls through to other definitions of the same catalog |
| Entry value is not a string (`"react": {"version": "^18"}`, number, bool) | Entry skipped (FR-014); a reference to it reports the malformed-entry outcome |
| Entry value is `catalog:` (recursive), `workspace:*`, `patch:...`, `exec:...` (incl. bare `patch:`/`exec:`), or a git URL | Non-registry `DependencySource`: hover only, no outdated diagnostic, no bulk update rewrite (`builtin:` remains `Registry` / deferred) |
| Shadowed top-level Bun catalog entry hovered | Usage line omitted (`None`) without walking workspace members |
| Bun `workspaces` omitted or object without `packages` | Empty member globs (`WorkspaceMembers::from_package_json`); root `package.json` still scanned for self-references |
| Bun `workspaces` glob array exceeds `MAX_PACKAGE_GLOBS` (`1000`) | Array capped before `PackageGlob::parse`; `Completeness::Truncated` renders `"**Used by** at least N workspace package(s)"` |
| Yarn `.yarnrc.yml` sibling `package.json` missing, malformed, edited, or deleted | Missing/malformed degrades cleanly to empty globs (`"Not referenced by any workspace package"`); create/edit/delete changes `FileStamp` and invalidates `CatalogUsageCache` immediately (`stale = None`) |
| Duplicate key inside a catalog object | Last key wins at resolution (matches `serde_json` and `find_last_prop`); both occurrences are located, the earlier one gets no edit action |
| JSONC comments or trailing commas in package.json | Handled by the existing JSONC AST; positions stay exact |
| `.yarnrc.yml` with unrelated settings (`npmScopes`, `nodeLinker`, `npmMinimalAgeGate`) | Ignored structurally; release-age parsing unchanged |
| `.yarnrc.yml` invalid YAML mid-edit | No entry-level findings, no panic; references report malformed outcome |
| `catalog:<name>` where `<name>` is absent | Unknown-catalog outcome, naming the file kind |
| Reference in a member whose nearest definition is a root `package.json` several levels up | Resolved through the walk; the entry location points at that file |
| A member package.json contains its own top-level `catalog` (nested workspace) | Nearest definition wins (FR-001), consistent with the pnpm nearest-ancestor rule |
| 7 MB crafted `.yarnrc.yml` or package.json, deep nesting, alias bomb | Rejected by existing bounds with a defective-file outcome; no memory spike |
| More than 5000 entries | Truncated at the shared cap with the standard notice |
| Scoped package with a scoped registry in an ancestor `.npmrc` | Registry routing resolved from the definition file's own directory |
| Registry unreachable | Same degradation as `package.json` |
| Non-`file:` URI | FR-021 |
| Bun `catalog:` used where the root declares no catalog and a sibling `pnpm-workspace.yaml` is absent | `NoWorkspaceFile` with the multi-site message (US-006) |

## 7. Success Criteria

| ID | Metric | Target |
|----|--------|--------|
| SC-001 | `deps-cli check .` on fixtures A and C | 0 messages mentioning `pnpm-workspace.yaml` (before: 2 per fixture) |
| SC-002 | `deps-cli check .` on fixture B and on fixture C's `.yarnrc.yml` | at least one finding per catalog entry that a literal `package.json` dependency of the same name would get (before: `No findings.`) |
| SC-003 | Position accuracy matrix: JSON locations (4 sites), YAML (plain, quoted, numeric, flow, alias, CRLF, BOM, non-ASCII, comments) | 100% exact ranges in a table-driven test |
| SC-004 | Update action on a Bun and a Yarn catalog entry | resulting file differs only in that scalar; re-parse yields the new range; idempotent |
| SC-005 | Cross-ecosystem consistency (pnpm vs Bun vs Yarn entry for the same package) | same wording, category and version-badge format |
| SC-006 | Regression: existing `deps-npm`, `deps-lsp`, `deps-cli` tests | pass unchanged except the FR-009 message expectations and the `manifest_filenames` conformance pin |
| SC-007 | Resource caps: 7 MB crafted `.yarnrc.yml`, deep package.json nesting, alias bomb | peak RSS within the #1483 bounds; no panic |
| SC-008 | Live gate against the real npm registry (project Registry Integration Gate) for one Bun and one Yarn fixture | hover, diagnostics and update action correct and recorded in `.local/testing/regressions.md` |
| SC-009 | Both-files-open scenario for a catalog entry and its reference | exactly the FR-016 outcome, verified live |
| SC-010 | Bun and Yarn catalog hover usage parity (`#2328`) | `"**Used by** N workspace package(s)"` / `"Not referenced by any workspace package"` matches pnpm; shadowed top-level Bun omits usage line; Yarn sibling `package.json` edit/delete invalidates cache immediately; `workspaces` array > `MAX_PACKAGE_GLOBS` truncates cleanly |
| SC-011 | `patch:` / `exec:` protocol classification (`#2329`) | Full and empty-tail `patch:` / `exec:` classify as `DependencySource::Workspace` across `package.json`, Bun catalogs, `pnpm-workspace.yaml`, and `.yarnrc.yml`, with 0 `Outdated` diagnostics and 0 update edits |
| SC-012 | `overrides` / `resolutions` catalog references (`#2327`) | `catalog:` / `catalog:<name>` string entries directly under top-level `overrides` / `resolutions` resolve against the catalog; literal and nested entries produce no dependency and no invalid-declaration finding (test `root_overrides_and_resolutions_catalog_references_resolve`) |

Change record: [[106-bun-yarn-catalogs/changes/archive/2026-12-04-catalog-usage-and-patch-exec|delta, 2026-12-04]] (`#2328`, `#2329`).

## 8. Agent Boundaries

### Always (without asking)
- Reuse `deps-core` helpers (`json_ast`, `yaml_walk`, `yaml_anchor`, `check_yaml_bounds`, `fs_probe::read_to_string_capped`, `MtimeFileCache`, `MAX_DEPENDENCIES_PER_DOCUMENT`) and the shipped `deps-npm` catalog types before writing new code.
- Keep `EcosystemId`, `NpmManifestKind`, `CatalogSource`, `CatalogSite` and `CatalogOutcome` matches exhaustive with no `_ =>` arm.
- Run the registry integration gate live and add the repro fixtures to `.local/testing/regressions.md`; update `.local/testing/coverage.md` and the npm playbook (in the main checkout, not a worktree, since `.local/` is gitignored).
- Update `CHANGELOG.md` (one line, PR link) and delegate the book `npm.md` / ecosystem-reference update to `tech-writer`.

### Ask First
- Adding any dependency, or any YAML/JSON parsing approach beyond `yaml-rust2` and `jsonc-parser` already in use.
- A new `EcosystemId` variant or second `Ecosystem` implementation (rejected in plan D-1).
- Merging definitions across managers or across the two Bun sites (FR-007), pending its clarification.
- Registering `package.json` as a watched config (FR-019).

### Never
- Edit files under `crates/deps-zed` or `book/` (the latter only via `tech-writer`).
- Weaken the YAML depth/expansion bounds, the capped read, the requirement-length cap, or the dependency cap.
- Emit a rewrite whose range was not computed from the scalar it replaces, or rewrite a `catalog:` reference into a literal version.
- Use `serde_yaml` / `serde_yml`, add `openssl-sys`, or use `unsafe`.
- Introduce stringly-typed catalog identity or definition-kind dispatch.
- Use `.local/specs/`.

## 9. Open Questions

> [!success] All clarifications resolved (2026-12-02; OQ-8 updated and OQ-9 added 2026-12-04)
> Each default proposed by the architect was approved by the user. No `[NEEDS CLARIFICATION]` item remains.

| # | Topic | Decision | Applied in |
|---|-------|----------|------------|
| 1 | Tie-break with several definition kinds and no deciding lock file | Lock file decides; otherwise pnpm > Yarn > Bun | FR-002, plan D-3 |
| 2 | Bun catalog at top level and under `workspaces` | Probed live (bun 1.4.5): `workspaces.*` catalog fields, when present, replace all top-level `catalog`/`catalogs` wholesale; shadowed entries stay located (FR-015), no defect, and omit hover usage line (`#2328`) | FR-007, FR-023, plan D-4 |
| 3 | Yarn `catalogs.default` | Silent synonym of `catalog:`; no duplicate-default defect | FR-008, plan D-5 |
| 4 | In-use version attribution (`bun.lock`, `yarn.lock`) | Range-satisfies heuristic only (078 D-4); no exact attribution; no version when none satisfies | FR-017 |
| 5 | Watched config versus restricted refresh | `package.json` not watched (pull refresh, 046 FR-007); `.yarnrc.yml` watched (`RewritesRequirements`) | FR-019, plan D-9 |
| 6 | Nested Bun layout root | Nearest ancestor `package.json` that declares any catalog field | FR-001 |
| 7 | Yarn rc discovery | Nearest ancestor `.yarnrc.yml` holding catalog sections; parent rc files are not merged | FR-001 |
| 8 | Yarn protocol prefixes | Implemented (`#2329` on `feat/2321-p2-p3-issue-batch`): `classify_non_registry_specifier` classifies `patch:` and `exec:` (including empty tails) as `DependencySource::Workspace` across `package.json`, Bun catalogs, `pnpm-workspace.yaml`, and `.yarnrc.yml`; `builtin:` remains deferred/out of scope | FR-014 |
| 9 | Bun and Yarn catalog hover usage parity (`#2328`) | Supersedes original Out-of-Scope deferral: `CatalogUsageIndex` / `CatalogUsageCache` keyed by `(PathBuf, CatalogSource)` over `WorkspaceUsageSpec` (`Direct` for pnpm/Bun, `SiblingPackageJson` with `FileStamp` invalidation for Yarn), omitting the usage line when `top_level_catalog_shadowed` | FR-023, plan §1–§12 |

## 10. See Also

- [[constitution]] — project principles
- [[MOC-specs]] — all specifications
- [[plan]] — technical design for this spec
- [[106-bun-yarn-catalogs/changes/archive/2026-12-04-catalog-usage-and-patch-exec|2026-12-04 delta]] — Bun/Yarn hover usage counts (`#2328`) and `patch:`/`exec:` protocol classification (`#2329`)
- [[046-pnpm-catalogs/spec|046 pnpm catalogs]] — outcome taxonomy, totality invariant and nearest-ancestor rule reused here
- [[078-pnpm-workspace-catalog-editing/spec|078 pnpm-workspace.yaml as a dependency file]] — YAML position parser, `CatalogEntry` origin, FR-031 de-duplication policy, CLI parity
- [Bun catalogs](https://bun.com/docs/pm/catalogs), [Yarn catalogs](https://yarnpkg.com/features/catalogs)
- Competitor: Version Lens 1.26.0 / 1.30.0 (GitLab `versionlens/vscode-versionlens`); `zed-depsy` (pnpm only)
