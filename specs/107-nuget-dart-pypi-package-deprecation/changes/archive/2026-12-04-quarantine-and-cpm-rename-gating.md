---
aliases:
  - PyPI PEP 792 quarantined and NuGet CPM rename gating
tags:
  - sdd
  - delta
  - cross-ecosystem
  - ecosystem/pypi
  - ecosystem/nuget
  - deps-core
  - deps-cli
created: 2026-12-04
status: archived
related:
  - "[[107-nuget-dart-pypi-package-deprecation/spec|107 NuGet, Dart and PyPI package deprecation]]"
---

# Delta: PyPI PEP 792 quarantined and NuGet CPM single-file rename gating

> [!info] Scope
> Issues #2324 (user-approved `S3`/`L1`: first-class `Quarantined` finding + default `deps-cli check` gate) and #2330 (user-approved single-file NuGet CPM rename gating). Merged into [[107-nuget-dart-pypi-package-deprecation/spec|107 NuGet, Dart and PyPI package deprecation]] at spec sync (2026-12-04) on branch `feat/2321-p2-p3-issue-batch` (base #2308 shipped in PR #2333).

## ADDED

### FR-013: PyPI PEP 792 `quarantined` status (`#2324`)

WHEN a PyPI Simple API response carries `project-status.status` = `"quarantined"` (`Pep792Status::Quarantined`) THE SYSTEM SHALL expose `deps_core::Quarantine { reason }` (trimmed non-empty `reason`, no `replacement` field) via `Registry::fetch_version_catalog` (`VersionCatalog`) and `Version::quarantine()`, emit a non-suppressible `Severity::Error` diagnostic (`DiagnosticKind::Quarantined`, code `"quarantined-package"`, orthogonal to `Outdated`, `Yanked`, `Deprecated`, and `CMD_DOT_FOOTER`), render a `### Quarantined` hover section, and fail default `deps-cli check` runs via `Category::Quarantined` (`"quarantined"`) in `FailOnPolicy::default_categories()` (with SARIF rule id `"quarantined-package"`). Project-level quarantine SHALL survive `"versions": []`, `LookupMiss::NoComparableVersions`, `diff.version_changed`, transient `fetch_failed`, `SuppressedKinds::hides`, `RemovalStatus::Yanked`, and chained fallback index hops (`PypiRegistry::get_catalog_chained`), and SHALL clear only on a subsequent completed fetch that reports a non-quarantined status such as `"active"`.

### FR-014: NuGet CPM single-file rename gating (`#2330`)

THE SYSTEM SHALL add `Dependency::supports_single_file_rename(&self) -> bool` (default `true`) checked in `offered_replacement_name`, and track `PackageManagement { Direct, Central }` on `NuGetDependency`:
- `packages.config` → `Direct`;
- `Directory.Packages.props` → `Direct` if `<ManagePackageVersionsCentrally>` parses as `false`, else `Central`;
- `.csproj`/`.fsproj`/`.vbproj` → local `<ManagePackageVersionsCentrally>` (`true` → `Central`, `false` → `Direct`) overrides the nearest ancestor `Directory.Packages.props` (`CpmCache: MtimeFileCache<Option<bool>>` up to `config_ancestors`; `Some(true)` → `Central`, else `Direct`; non-`file:` URIs inspect only the local property without disk probing).

Under `PackageManagement::Central`, `"Replace with <name>"` quick-fixes are suppressed and hover omits `CMD_DOT_FOOTER` when rename was the sole quick-fix while preserving `"Suggested replacement: <name>"` prose inside `### Deprecated`. `NuGetEcosystem::watched_configs()` watches `"Directory.Packages.props"` (`WatchedConfigEffect::RewritesRequirements`, `ConfigReach::Subtree`) so edits refresh open project documents even when `DependencyDiff` is empty.

## MODIFIED

### US-004: Replace with a structured successor

- **Old:** GIVEN NuGet `alternatePackage.id` or Dart `replacedBy` naming a valid package name WHEN code actions are requested on the deprecation diagnostic THEN a QUICKFIX "Replace with <name>" rewrites only the dependency name range.
- **New:** GIVEN Dart `replacedBy` or NuGet `alternatePackage.id` on a `PackageManagement::Direct` manifest naming a valid package name WHEN code actions are requested on the deprecation diagnostic THEN a QUICKFIX "Replace with <name>" rewrites only the dependency name range; under NuGet `PackageManagement::Central`, no single-file replace quick-fix is offered while hover keeps `"Suggested replacement: <name>"` prose.

### FR-005

- **Old:** WHEN a `Deprecation` carries a replacement that passes `EcosystemFormatter::validate_package_name` for NuGet or Dart THE SYSTEM SHALL offer the existing "Replace with X" quick fix, by overriding `supports_package_rename()` to `true` for those two formatters only.
- **New:** WHEN a `Deprecation` carries a replacement that passes `EcosystemFormatter::validate_package_name` for NuGet or Dart AND `dep.supports_single_file_rename()` returns `true` THE SYSTEM SHALL offer the existing "Replace with X" quick fix (`NuGetFormatter`/`DartFormatter::supports_package_rename()` = `true`, gated per declaration by `Dependency::supports_single_file_rename()`).

### §6 Edge Cases and Error Handling: PyPI status `quarantined`

- **Old:** No deprecation finding (security signal, separate scope).
- **New:** No `Deprecation` finding; emits `DiagnosticKind::Quarantined` (`"quarantined-package"`, `Severity::Error`) and `### Quarantined` hover section, failing default `deps-cli check`; survives `"versions": []`, `NoComparableVersions`, `version_changed`, transient `fetch_failed`, per-package suppression, `RemovalStatus::Yanked`, and chained index hops; cleared on `"active"` re-fetch.

### §9 Open Questions: OQ-2 (`PyPI quarantined`)

- **Old:** No finding in this work; a separate follow-up issue (security, P3).
- **New:** User-approved `S3`/`L1` (#2324, implemented on `feat/2321-p2-p3-issue-batch`): first-class, non-suppressible `Error` finding (`DiagnosticKind::Quarantined`, `"quarantined-package"`), `deps_core::Quarantine { reason }` (no `replacement`), `### Quarantined` hover section, and `Category::Quarantined` (`"quarantined"`) in `FailOnPolicy::default_categories()` (surviving `"versions": []`, `NoComparableVersions`, and chained index hops).

## REMOVED

- The `Ask First` boundary restriction "Mapping PyPI `quarantined` to anything" (resolved and implemented under user-approved `S3`/`L1`).

## Deviations

- `Category::Quarantined` is included in `FailOnPolicy::default_categories()` (user-approved `S3`/`L1`), making `deps-cli check` exit 1 on quarantined PyPI packages by default.
- NuGet CPM rename gating (`#2330`) is scoped to single-file gating (`PackageManagement::Central`); multi-file `WorkspaceEdit` across `Directory.Packages.props` and referencing projects, `Directory.Build.props` `<ManagePackageVersionsCentrally>` inheritance, and MSBuild `<Import>` evaluation remain deferred.
