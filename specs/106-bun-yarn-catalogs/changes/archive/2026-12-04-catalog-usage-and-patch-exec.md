---
aliases:
  - Bun/Yarn catalog hover usage counts and patch/exec protocol
tags:
  - sdd
  - delta
  - ecosystem/npm
  - bun
  - yarn
created: 2026-12-04
status: archived
related:
  - "[[106-bun-yarn-catalogs/spec|106 Bun and Yarn catalogs]]"
---

# Delta: Bun/Yarn catalog hover usage counts and `patch:`/`exec:` protocol classification

> [!info] Scope
> Issues #2328 and #2329. Merged into [[106-bun-yarn-catalogs/spec|106 Bun and Yarn catalogs]] at spec sync (2026-12-04) on branch `feat/2321-p2-p3-issue-batch` (base #2307 shipped in PR #2333).

## ADDED

### FR-023: Catalog hover usage counts for Bun and Yarn (`#2328`)

WHEN hovering a non-shadowed catalog entry in `pnpm-workspace.yaml`, a catalog-declaring root `package.json` (Bun), or `.yarnrc.yml` (Yarn) THE SYSTEM SHALL render the same `"**Used by** N workspace package(s)"` / `"**Used by** at least N workspace package(s)"` / `"Not referenced by any workspace package"` hover line via `CatalogUsageIndex` and `CatalogUsageCache` (keyed by `(PathBuf, CatalogSource)`) dispatched exhaustively over `WorkspaceUsageSpec`:
- `NpmManifestKind::PackageJson` → `WorkspaceUsageSpec::Direct { source: CatalogSource::PackageJson, members }` where `NpmParseResult::workspace_members` is populated via `WorkspaceMembers::from_package_json` (supporting `"workspaces": [...]` and `"workspaces": {"packages": [...]}`, bounded by `MAX_PACKAGE_GLOBS = 1000` before `PackageGlob::parse`, defaulting to empty globs when omitted so `Tally::add_manifest` still scans the root `package.json`);
- `NpmManifestKind::PnpmWorkspace` → `WorkspaceUsageSpec::Direct { source: CatalogSource::PnpmWorkspace, members }`;
- `NpmManifestKind::YarnRc` → `WorkspaceUsageSpec::SiblingPackageJson { root }` keeping `NpmParseResult::workspace_members == None`, fingerprinting `FileStamp::of_path(&root.join("package.json"))` inside `spawn_blocking` (subtracted from `budget`) before `claim` for immediate cache invalidation (`stale = None`) on create/edit/delete of sibling `package.json`, and reading `<root>/package.json` via `read_to_string_capped_no_follow` + `parse_json_checked` (falling back to empty globs on missing/malformed JSON);
- Shadowed top-level Bun catalog entries (`site.is_top_level_package_json() && parsed.typed().top_level_catalog_shadowed`): `decorate_hover` omits the usage line (`None`) without walking workspace members.

## MODIFIED

### §1 Out of Scope (protocol references)

- **Old:** Resolving `workspace:` protocol references.
- **New:** Resolving `workspace:`, `patch:`, or `exec:` protocol targets against the registry or rewriting them via update actions (`classify_non_registry_specifier` classifies all three as `DependencySource::Workspace` so they bypass registry checks); Yarn `builtin:` protocol handling remains out of scope / deferred.

### FR-014

- **Old:** WHEN a catalog entry's value is a non-registry specifier (`npm:` alias, git, `file:`, `link:`, URL, placeholder) THE SYSTEM SHALL apply the classification already used for `package.json` dependencies, and WHEN it is non-scalar (object, array, number, boolean, null) THE SYSTEM SHALL skip that entry without affecting the rest of the file.
- **New:** WHEN a dependency or catalog entry's value is a non-registry specifier (`npm:` alias, git, `file:`, `link:`, `portal:`, `workspace:`, `patch:`, `exec:` — including bare `"patch:"` / `"exec:"` empty tails — URL, placeholder) THE SYSTEM SHALL classify `patch:` and `exec:` alongside `workspace:` as `DependencySource::Workspace` before `parse_npm_alias` and semver fallback across `package.json`, Bun catalogs, `pnpm-workspace.yaml`, and `.yarnrc.yml` (emitting no outdated diagnostics and no bulk update edits, while avoiding CWE-532 unredacted path logging), and WHEN an entry is non-scalar (object, array, number, boolean, null) THE SYSTEM SHALL skip that entry without affecting the rest of the file.

### §9 Open Questions: OQ-8 (`Yarn protocol prefixes`)

- **Old:** No special handling; the existing non-registry classifier applies unchanged; a mishandled prefix found later becomes a follow-up issue.
- **New:** Implemented (`#2329` on `feat/2321-p2-p3-issue-batch`): `classify_non_registry_specifier` classifies `value.starts_with("patch:") || value.starts_with("exec:")` (including empty tails) as `DependencySource::Workspace` across `package.json`, Bun catalogs, `pnpm-workspace.yaml`, and `.yarnrc.yml`; `builtin:` remains deferred/out of scope.

## REMOVED

- The §1 Out-of-Scope deferral `"The \"Used by N workspace packages\" hover line for Bun and Yarn catalogs"` (implemented by `#2328`).

## Deviations

- `NpmParseResult::workspace_members` stays `None` for `.yarnrc.yml` (preserving `bun_yarn_catalogs.rs` behavior) and for non-catalog `package.json` manifests; Yarn reads sibling `<root>/package.json` on demand through `WorkspaceUsageSpec::SiblingPackageJson`.
- Shadowed top-level Bun catalog entries omit the hover usage line altogether rather than showing a misleading `0` count.
- Yarn `builtin:` protocol remains unclassified (`DependencySource::Registry`) and deferred.
