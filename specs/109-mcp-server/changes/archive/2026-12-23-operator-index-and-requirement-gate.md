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

# Delta: operator index (#2631)

Changes to [[109-mcp-server/spec|spec 109]] for #2631. Approved by the user.

## MODIFIED

### FR-020

Old:

WHEN an operator's environment variable or user- or machine-level file sends the PyPI, Bundler, Dart, Composer, Maven or Gradle packages of a project to another source, or cannot be read or understood, THE SYSTEM SHALL report the affected dependencies as unresolved-repository in `deps-lsp`, `deps-cli` and `check_manifest`, ask no public registry for them, and name each responsible setting once (stderr at exit, one editor message per session, `coverage_notices`) (#2614; approved by the user). The evidence is that of [[110-mcp-library-docs/spec#NFR-SEC-007|110 NFR-SEC-007]]. For PyPI, an index chain that ends at or names `pypi.org` is dropped too. Unsaved text reads no project file. Without such a setting, results are unchanged.

New:

WHEN an operator's environment variable or user- or machine-level file sends the PyPI, Bundler, Dart, Composer, Maven or Gradle packages of a project to another source, or cannot be read or understood, THE SYSTEM SHALL, except in the PyPI sole-index case below, report the affected dependencies as unresolved-repository in `deps-lsp`, `deps-cli` and `check_manifest`, ask no public registry for them, and name each responsible setting once (stderr at exit, one editor message per session, `coverage_notices`) (#2614; approved by the user). The evidence is that of [[110-mcp-library-docs/spec#NFR-SEC-007|110 NFR-SEC-007]]. For PyPI, an index chain that ends at or names `pypi.org` is dropped too. Unsaved text reads no project file. Without such a setting, results are unchanged.

WHEN the supported PyPI settings replace the default index with one usable URL and every other routing setting is silent, `deps-lsp` and `deps-cli` SHALL look up the plain registry dependencies at that index and ask no public registry for them; `check_manifest` SHALL still report them as unresolved-repository and send no request to that index ([[033-pypi-private-index-support/spec#Amendment r5: operator index (#2631)|033 r5]]; #2631; amendment approved by the user). The other five ecosystems are unchanged.

### Known limitations

Old:

| #2631 | The index an operator configured is not queried |

New:

| #2640 | Operator-configured indexes are queried only for PyPI, not for the other ecosystems; `check_manifest` never queries them (#2631) |
| #2641 | Only a PyPI setting that solely replaces the default index is queried; other PyPI operator settings stay unresolved |

## Deviations

- The [[109-mcp-server/plan|plan]] contract of `OperatorRouting::judge` now allows the opt-in `Index` route to carry a URL.
