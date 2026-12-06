---
aliases:
  - Bun/Yarn catalog references in overrides and resolutions
tags:
  - sdd
  - delta
  - ecosystem/npm
  - bun
  - yarn
created: 2026-12-06
status: archived
related:
  - "[[106-bun-yarn-catalogs/spec|106 Bun and Yarn catalogs]]"
---

# Delta: `catalog:` references in `overrides` and `resolutions`

> [!info] Scope
> Issue #2327. Merged into [[106-bun-yarn-catalogs/spec|106 Bun and Yarn catalogs]] at spec sync (2026-12-06) on branch `feat/issue-2337/deps-nuget-packagereference-re`.

## ADDED

### FR-024: Catalog references in `overrides` and `resolutions` (`#2327`)

String values starting with `catalog:` directly under the top-level `overrides` / `resolutions` objects of any parsed `package.json` (root or member) become `NpmDependencySection::Overrides` / `Resolutions` dependencies resolved by the existing catalog pass. Literal values, nested override objects and non-string values are ignored without invalid-declaration findings. Priority: should.

### SC-012

Verified by `root_overrides_and_resolutions_catalog_references_resolve` (`crates/deps-npm/tests/bun_yarn_catalogs.rs`).

## MODIFIED

### §1 Out of Scope

- **Old:** `overrides` / `resolutions` as dependency sections (Bun root `overrides` referencing `catalog:` is resolved like any reference, per FR-006, but override entries are not surfaced as dependencies).
- **New:** Only `catalog:`-prefixed string entries directly under top-level `overrides` / `resolutions` are surfaced (FR-024); general override entries, nested objects and non-string values remain out of scope.

### FR-006

- **Old:** A `catalog:` value in a root `overrides` object is not a dependency section deps-lsp reads today and stays unchanged.
- **New:** A `catalog:` value in `overrides` / `resolutions` is resolved per FR-024.

## REMOVED

- The contradiction between §1 Out of Scope and FR-006 about Bun root `overrides`.
