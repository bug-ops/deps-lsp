---
tags:
  - sdd
  - delta
  - security
created: 2026-12-23
status: merged
related:
  - "[[084-unified-registry-trust-rule/spec|spec]]"
---

# Delta: PyPI operator tier (#2631)

Changes to [[084-unified-registry-trust-rule/spec|spec 084]].

## MODIFIED

### FR-008

Old:

- **FR-008**: Cargo, Go, npm, NuGet and Swift shall apply FR-001 to FR-007 through one shared implementation in `deps-core`.

New:

- **FR-008**: Cargo, Go, npm, NuGet, Swift and the PyPI operator-index tier shall apply FR-001 to FR-007 through one shared implementation in `deps-core`. For PyPI the operator declarations are the settings of [[033-pypi-private-index-support/spec#Amendment r5: operator index (#2631)|033 FR-015]], environment variables included; the tier is anonymous and origin-confined. **Exception to FR-001 (PyPI only)**: a manifest-declared URL equal to the operator's URL stays workspace-declared, with its own tier and workspace policy, which is stricter (#2631).
