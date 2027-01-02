# Dart

`deps-dart` provides LSP support for Dart/Flutter projects using the Pub package manager.

## Basics

| | |
|---|---|
| Manifest file | `pubspec.yaml` |
| Lock file (in-use version) | `pubspec.lock` |
| Registry | pub.dev (`pub.dev/api/packages/{name}`) |
| Version syntax | pub_semver: SemVer 2.0.0 §11 prerelease precedence (numeric identifiers compare numerically, alphanumeric compare lexically, a prerelease sorts below its base release), plus significant `+N` build revisions |

```yaml
dependencies:
  http: ^1.2.0
  provider: ^6.1.1
```

Version ranges follow pub_semver:

- A caret allows changes up to the next breaking version: `^1.2.0` is `<2.0.0`, `^0.3.2` is
  `<0.4.0`, and `^0.0.3` is `<0.1.0`.
- A caret stands alone. pub rejects it next to another clause (`^1.0.0 <2.0.0`), so such a
  constraint is not judged: it is not reported as outdated, and no update rewrites it.
- An exclusive upper bound rejects the pre-releases of that version: `<2.0.0` does not admit
  `2.0.0-alpha`. The exception is a lower bound that is itself a pre-release of it, as in
  `>=2.0.0-alpha <2.0.0`. It also applies only to the tightest upper bound: `<=2.0.0-beta <2.0.0`
  admits `2.0.0-alpha`.
- Clauses can be separated by spaces, tabs or newlines, or written together
  (`>=1.0.0<2.0.0`), and `^ 1.2.0` means `^1.2.0`.

pub_semver requires all three version components, so `^0` and `^0.0` are not valid pub
constraints; an update writes the full version (`^0.3.2`).

Unlike Cargo, npm and Composer, a Dart update always writes the full version (`^0.13` becomes
`^1.6.0`): pub_semver rejects a partial caret such as `^1.6` or `^2`, so keeping the declared
precision would produce an invalid constraint.

Hovering a package's version constraint shows the latest pub.dev release and whether the
constraint is satisfied; an outdated dependency gets an inlay hint and a diagnostic with an
"Update to latest version" code action. `dependencies`, `dev_dependencies`, and
`dependency_overrides` are all parsed, along with YAML anchor/alias-based section reuse (see
below).

A `dependencies`, `dev_dependencies` or `dependency_overrides` value that is not a mapping is
[reported](../cross-ecosystem/version-diagnostics.md#skipped-invalid-declarations) at its key. An empty section is not reported.

## Custom/Private Registries (issue #980)

Unlike [Cargo](cargo.md)/[npm](npm.md)/[PyPI](pypi.md)/[Go](go.md)/[NuGet](nuget.md), `deps-dart`
does not fetch version data from a declared custom registry — it only *classifies* a dependency
as `DependencySource::CustomRegistry` instead of `Registry` so it stops being queried against the
public registry under its real name and stops rendering a misleading public-registry hover link.
See [Bundler](bundler.md#customprivate-registries-issue-980) for the equivalent `source "..."`
classification, which shares this same design. Such a dependency is not sent to OSV, and
[`--fail-on unchecked`](../cli.md#failing-on-unchecked-vulnerability-coverage) fails on it.

A dependency's `hosted:` value — either the `hosted: <url>` shorthand or the
`hosted: {name, url}` map form — classifies it as `CustomRegistry`, mirroring Bundler's
`source "..."` and Cargo's `registry = "..."` handling (#248). An explicit `hosted:
https://pub.dev` (or its legacy `pub.dartlang.org` alias) is recognized as the *default*
registry and stays `Registry` rather than being misclassified as custom just because
`hosted:` was written out explicitly.

**Known limitation**: no version data is fetched from the declared custom source — a
`CustomRegistry` dependency gets no hover version list, diagnostics, completion, or code
lens, the same degraded-but-honest behavior a declared-but-unqueried registry has always
had, just now applied to the correct dependencies instead of silently querying the wrong
ones.

## Your Own Mirror

If `PUB_HOSTED_URL` points at your company's pub mirror, `deps-cli` and `deps-lsp` ask it, not
pub.dev. It is queried over `https`, under the
[common rules](../cli.md#operator-index). No login is sent. In
[`deps-mcp`](../mcp.md#your-own-index), only `resolve_latest` queries it.

A dependency with its own `hosted:` URL is not affected.

## Discontinued Packages

A package its maintainers retired on pub.dev (`isDiscontinued: true`) gets the
[package deprecation diagnostic](../cross-ecosystem/version-diagnostics.md#package-deprecation-diagnostics-issue-205)
worded for pub.dev:

```
This package is discontinued
```

Severity comes from `diagnostics.deprecated_severity`, and the hover shows a `### Deprecated` section
labelled `*(discontinued)*`. The flag belongs to the package, so every version of it is affected. When
pub.dev names a successor in `replacedBy`, a `Replace with <package>` quick fix renames the dependency;
an empty `replacedBy`, or one containing inner whitespace or control characters, is ignored, as is
`replacedBy` on a package that is not discontinued.

## Version Comparison

`compare_versions` previously discarded everything after the first non-digit character in a
dot-separated segment, so a prerelease/qualifier version compared as *equal* to its stable
counterpart (`2.0.0-beta1` tied with `2.0.0`). Dart now applies proper prerelease-aware
ordering: SemVer 2.0.0 §11 precedence — numeric identifiers compare numerically, alphanumeric
identifiers compare lexically (ASCII), and a version with a prerelease sorts below its base
release. Applied both to "latest version" selection (pub.dev's response order) and to
constraint matching, so hover/completion sort order and outdated diagnostics are both
corrected.

Unlike SemVer 2.0.0 (and the other ecosystems), pub treats `+N` build revisions as distinct,
ordered releases: `0.8.13` < `0.8.13+1` < `0.8.13+23`, with build identifiers ordered like
prerelease identifiers and applied after prerelease. A `pubspec.lock` pin at `0.8.13+1` is
therefore reported outdated when pub.dev's latest is `0.8.13+23`, and the newest build revision
is selected as latest. See [Composer](composer.md#version-comparison) for the equivalent fix in that
ecosystem, which shares the same underlying bug class.

## YAML Anchor/Alias Resolution

`pubspec.yaml` supports YAML anchors (`&name`) and aliases (`*name`) for sharing structure
between sections, e.g. a shared `dependencies:` block reused via
`dev_dependencies: *shared_deps`. Aliasing an entire `dependencies:`/`dev_dependencies:`/
`dependency_overrides:` section, or an entire `environment:` mapping (not just its `sdk:`
value), resolves correctly — the aliased dependencies/`sdk:` constraint appear as if written
out in full, including when the same section is aliased more than once.

**Known limitation**: resolved-via-alias dependencies show no hover, diagnostics, completion,
inlay hints, or code lens, since no position in the aliasing occurrence's own text
corresponds to them (only the anchor's original definition does, which would be misleading
and — for a section aliased more than once — ambiguous). They still count toward the
document's dependency total (including the truncation cap), and are visible to anything
reading the parsed dependency list. A single dependency's own value aliasing a whole mapping
(`pkg: *shared_entry`, as opposed to the section or `environment:` key itself) is not
resolved at all — the dependency appears with a real name but no version/source info.
