---
tags:
  - sdd
  - delta
  - mcp
created: 2026-12-23
status: merged
related:
  - "[[109-mcp-server/spec|spec]]"
---

# Delta: routing batch

Changes to [[109-mcp-server/spec|spec 109]] from branch `2616-routing-batch`.

## ADDED

#### FR-019

WHEN a whole group of checks of a call is partial THE SYSTEM SHALL report it in `coverage_notices` (omitted when empty), a closed set:

- `{kind: "go_module_index_unavailable"}` from `check_manifest`, `resolve_latest` and `suggest_update`: the OSV endpoint is the operator's, the Go module index is unavailable and a `+incompatible` version was sent to OSV (#2620).
- `{kind: "operator_routing", setting}` from `check_manifest`: an operator setting may send the manifest's packages to another source, so they were not checked against public registries (FR-020). `setting` names a variable or kind of file, never a value, host or path.

**Priority**: must

#### FR-020

WHEN an operator's environment variable or user- or machine-level file sends the PyPI, Bundler, Dart, Composer, Maven or Gradle packages of a project to another source, or cannot be read or understood, THE SYSTEM SHALL report the affected dependencies as unresolved-repository in `deps-lsp`, `deps-cli` and `check_manifest`, ask no public registry for them, and name each responsible setting once (stderr at exit, one editor message per session, `coverage_notices`) (#2614; approved by the user). The evidence is that of [[110-mcp-library-docs/spec#NFR-SEC-007|110 NFR-SEC-007]]. For PyPI, an index chain that ends at or names `pypi.org` is dropped too. Unsaved text reads no project file. Without such a setting, results are unchanged.

**Priority**: must

## MODIFIED

### FR-005

Old:

plus all findings, a per-category summary and a coverage block;

New:

plus all findings, a per-category summary, a coverage block and `coverage_notices` (FR-019);

### FR-010

Old:

WHEN `resolve_latest` is called THE SYSTEM SHALL resolve the package

New:

WHEN `resolve_latest` is called (inputs `ecosystem`, `package`, optional `requirement` and `path`) THE SYSTEM SHALL resolve the package

### FR-010

Old:

(no `path` input)

New:

With `path`, a manifest inside the workspace root read as under FR-004, routing is judged by that manifest: a private declaration of the package in it, or in the workspace root it inherits from, gives `private_source`; the package need not be declared; a manifest of another ecosystem fails with `ecosystem_mismatch` (#2617).

### section 5

Old:

| Tool failure | Structured error | kind, message |

New:

| Tool failure | Structured error | kind, message |
| Coverage notice | A partial group of checks | kind, setting |

## REMOVED

- Known-limitation rows #2614, #2615, #2617, #2620.

## Deviations

- `coverage_notices` for Go is recorded by a task-local observer around each scanning tool, not by a query over versions.
- `resolve_latest` `path`: an undeclared package is judged by the manifest and then the workspace root; the root is followed whenever the member inherits.
- `OperatorRoutes::apply` takes the manifest URL; `deps-composer` `parse_sync` (reparse guard) applies no operator routing.
- npm, Deno, NuGet, Cargo and Go keep their own operator-configuration handling.
- Accepted: an index declared in `uv.toml` gives unresolved packages, while the same index in `pyproject.toml` keeps versions; one malformed npm or NuGet configuration file leaves the names below it unresolved.
