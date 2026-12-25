---
tags:
  - sdd
  - delta
  - nuget
created: 2026-12-25
status: merged
related:
  - "[[035-nuget-private-feed-support/spec|spec]]"
---

# Delta: index notices

Changes to [[035-nuget-private-feed-support/spec|spec 035]] from branch `index-notices` (PR #2723).

## MODIFIED

| Requirement | Old | New |
|---|---|---|
| FR-004, FR-009 | `<clear/>` in `<disabledPackageSources>` and `<packageSourceCredentials>` not handled | drops earlier entries of the file and of farther project files, never the user profile's (#2663) |
| FR-018 | `<packageSourceMapping><clear/>` out of scope | applies to project-file rules; drops user-profile rules that name nuget.org, keeps the others |
| Known limitations | mapping `<clear/>` not honored | difference from NuGet in what a project `<clear/>` keeps |

## Deviations

| Deviation | Approved by |
|---|---|
| `<clear/>` in `<packageSourceCredentials>` is applied although NuGet rejects such a file; it follows the other sections | plan (approved by the user) |
