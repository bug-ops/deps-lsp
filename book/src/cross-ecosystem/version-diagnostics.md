# Version Diagnostics

## Unsatisfiable Version Requirement

When a dependency's declared version requirement matches **zero published versions** — of
any kind, stable, prerelease, or yanked — deps-lsp shows a WARNING diagnostic:

```
No published version satisfies requirement '99'; latest is 1.0.214
```

This is distinct from `Unknown package` (the package itself was not found) and from the
"Newer version available" HINT (a satisfiable requirement that simply isn't pinned to the
latest release). The two are mutually exclusive on the same dependency — a requirement is
either up to date, outdated-but-satisfiable, or unsatisfiable, never more than one at once.

The check is always on (no configuration flag) across 12 of the 15 ecosystems — Cargo,
npm, Deno, PyPI, Go, Bundler, Dart, Maven, Gradle, Swift, Composer and NuGet. GitHub Actions,
GitLab CI/CD and pre-commit do not opt in (a pin is not a range, so there is no "requirement
satisfies zero versions" question to ask) — and is deliberately conservative:

- **Suppressed while versions are still loading**, or if the registry fetch failed — an
  empty/unknown version list means "don't know yet", not "nothing published".
- **Suppressed for path/git/URL/SDK/workspace dependencies** — their `version` field, if
  present, does not refer to something resolvable against the ecosystem's package registry
  at all (e.g. this project's own `deps-core = { path = ..., version = "0.10.1" }`, or
  Dart's `{ sdk: flutter, version: "^3.24.0" }`, which resolves against pub.dev's unrelated
  package literally named `flutter`).
- **Suppressed for an unresolved requirement** — a dangling Gradle version-catalog
  `version.ref` alias or an unexpanded Maven `${property}` was never actually checked
  against anything. The same applies to a `go.mod` query that only `go` can resolve (a branch
  name, a commit, `latest`, `>=v1.2.3`), which gets no "outdated" diagnostic or hint either.
- **A prerelease-only or yanked-only match still counts as satisfied** — neither triggers
  this WARNING. `foo = "2.0.0-beta.1"` is a deliberate opt-in, and a yanked version is still
  installable when pinned (Cargo resolves yanked versions present in the lock file); flagging
  either as unsatisfiable would be a false positive. A yanked-only match is not silent,
  though — it surfaces instead as the separate
  [Yanked Version Diagnostic](yanked-and-vulnerabilities.md#yanked-version-diagnostic).
- **Suppressed for requirement forms naming a version outside the fetched candidate list by
  construction**, not just failing to match one present in it — Go pseudo-versions and
  `dev-*`/`*-dev`/`@dev` Composer branches (never enumerable from the registry list at all),
  and Maven/Gradle `-SNAPSHOT`/`LATEST`/`RELEASE` (resolved via a different repository/side
  channel this registry never queries).
- **RubyGems exact pins are suppressed only when the pin does not exceed the highest
  published version.** RubyGems' `versions.json` omits yanked versions from the list with no
  flag to detect them, so a pin that could plausibly name a hidden yanked version is not
  flagged. A pin above every published version — a mistyped or genuinely unpublished version,
  e.g. `gem "foo", "99.0.0"` when `foo` tops out at `2.0` — is still flagged as unsatisfiable.
- Each ecosystem opts in by implementing a precise per-version-format comparator (the same
  crate its registry client already depends on: `semver` for Cargo/Swift, `node-semver` for
  npm, `pep440_rs` for PyPI, bracket-interval range parsers for Maven/Gradle/NuGet, and
  exact/pattern comparators for Go/Bundler/Dart/Composer) — not the same loose heuristic
  used for the "up to date" hint, which is intentionally permissive and would produce false
  positives if reused here (e.g. Cargo's `~1.0.999` reads as "up to date" against a latest
  of `1.0.214` under the loose same-major-minor heuristic, despite patch `999` never having
  been published).
- **Cargo, npm, and Swift additionally name a matching pre-release, if one exists.** These
  three ecosystems use a strict SemVer-style matcher that excludes prereleases unless the
  requirement itself names one — so a requirement like `^2.0.0` reads as fully unsatisfiable
  even when a `2.0.0-rc.1` has been published. The WARNING then appends a clause naming it:
  ```
  No published version satisfies requirement '^2.0.0'; latest is 1.5.0 (a pre-release,
  2.0.0-rc.1, is excluded by SemVer's default pre-release-matching rules; require it
  explicitly to use it)
  ```
  The hint is skipped when the requirement itself already names a pre-release (the real
  blocker there is version ordering, not pre-release exclusion) and when the only matching
  pre-release has been yanked. Maven/NuGet/Composer/Gradle's range-parsing model already
  admits prerelease qualifiers within a range and is unaffected.

**Not yet implemented:** a separate informational diagnostic for a requirement that only
matches prerelease versions.

## Unrecognised Requirement Syntax

deps-lsp and `deps-cli update` rewrite a requirement only when its syntax is positively recognised by
the ecosystem's own rules. A typo or a foreign form such as `foo:^1.0.0` or `=>1.0` stays exactly as
you wrote it: no update lens, "Update to" action, unsatisfiable fix or vulnerability fix writes over
it. `deps-cli update` reports the row as `skipped`
([reasons](../cli.md#selecting-one-semver-level---only)).

Such a requirement is not reported as outdated or unsatisfiable either, by the editor or by
`deps-cli check`.
`deps-cli update` is where you see it named. Fix the requirement by hand.

"Recognised" follows each ecosystem, so an operator valid in one can be refused in another: `~>1.0`
is fine in a `Gemfile` and refused in `Cargo.toml`. In Composer, `dev-*`, `*-dev` and `#reference`
forms are never rewritten.

## Code Action: Fix Unsatisfiable Requirement

A dependency flagged by the diagnostic above gets a `QUICKFIX` titled `Fix unsatisfiable
requirement: update to <version>`, targeting the same cached `latest` value the diagnostic
message names, so the action's title and the diagnostic text always agree on what "the
latest" is. The action is gated by the identical unsatisfiability check the diagnostic uses,
so the action never appears without the diagnostic. It is not offered while `latest` is
[held](#release-age-holds), and several further guards (a
yanked target, a no-op or still-unsatisfiable rewrite, a text collision with the
vulnerability fix) can independently suppress the action while the diagnostic itself stays up.

Like the vulnerability fix above, this action is computed before the registry fetch that
produces the plain update list. A registry error returned to this very request does not hide
it, but an unverified lookup (timed out, known to be failing, or over the interactive-fetch
cap) drops it, as for the vulnerability fix above. When the fetch does succeed, a target
the registry reports as yanked is dropped rather than offered. The rewritten text is
re-checked against the same unsatisfiability predicate before the action is returned, since an ecosystem that preserves operator style when rewriting a requirement
(PyPI, Gradle) can otherwise produce another still-unsatisfiable range; this re-check cannot
prove a rewrite it cannot evaluate is correct, so it holds for every rewrite the ecosystem's
own comparator can judge, not unconditionally.

If both this action and the vulnerability fix apply to the same dependency and would write
byte-identical text, the vulnerability fix (the more informative title) is kept and this one
is dropped. At most one action across the whole response is ever marked as the editor's
preferred quickfix, in priority order: vulnerability fix, then unsatisfiable-requirement fix,
then the REFACTOR item pointing at the newest available version.

Editors that support diagnostic-bound quickfixes get this automatically, the same way as the
vulnerability fix ([Code Action: Fix Vulnerability](yanked-and-vulnerabilities.md#code-action-fix-vulnerability)):
the action binds to any matching diagnostic the client already reported for an overlapping
range.

## Package Deprecation Diagnostics (issue #205)

The two yanked diagnostics above (see [Yanked Versions &
Vulnerabilities](yanked-and-vulnerabilities.md)) answer "is *this version* installable"; this
one answers a different, package-level question — "is the project itself still maintained" —
regardless of which version is declared or resolved. When the registry reports the package as
deprecated/abandoned (for NuGet, its latest version), `deps-lsp` shows a diagnostic (configurable via
`diagnostics.deprecated_severity`, default WARNING):

```
This package is deprecated: use String.prototype.padStart() instead
```

The hover popup gets a matching `### Deprecated` section with the same reason text and, when
the registry names one, a suggested replacement package. Derived entirely from data the
regular version fetch already retrieves — no extra registry request.

**Suppression against the yanked diagnostics above.** npm's yanked signal is itself sourced
from the same `deprecated` field this diagnostic reads, so a dependency pinned to an exact,
deprecated version would otherwise show two near-duplicate diagnostics. When this diagnostic
fires, it suppresses *both* yanked checks above for the same dependency — the in-use-version
check and the range-requirement-only-satisfiable-by-a-flagged-version check — but only when
the matched yanked finding's underlying signal is an advisory (`AdvisoryDeprecated`), never a
genuine hard yank/retraction. A package that is both deprecated *and* has a specific version
really withdrawn from resolution still shows both diagnostics; "the exact version you have was
pulled" is strictly more actionable than "the project is archived," and one must never hide
the other.

Each of the two yanked checks decides this independently from its own matched version's
`RemovalStatus` (issue #437) — the range check does not defer to, or require, the
in-use-version check's own finding. This matters once an ecosystem's per-version status can be
`AdvisoryDeprecated` for one version and `Yanked` for another within the same package (not
possible for npm/Composer today, since npm never reports a real yank and Composer's range
check never runs, but expected once PyPI's PEP 592 yanks and PEP 792 `project-status` coexist):
a range requirement satisfiable only by a genuinely yanked version still fires even when the
package's separately-tracked in-use/latest version is merely deprecated and its own diagnostic
was suppressed.

**"Replace with X" code action (Composer, NuGet, Dart).** When the registry names a successor
package in a structured field (Packagist's `abandoned`, NuGet's `alternatePackage.id`, pub.dev's
`replacedBy`), a `QUICKFIX` titled `Replace with <package>` rewrites the dependency's name
in place. NuGet offers it only for packages from `nuget.org` under direct version management —
neither a private feed's successor nor a project under
[Central Package Management](../ecosystems/nuget.md#deprecated-packages) is offered as a
single-file rename target (hover still shows `Suggested replacement:`). Not offered for PyPI,
whose `project-status` names no successor, and not for npm: its only successor signal is free-text
prose inside the
`deprecated` message, and regex-extracting a package name from registry-controlled text to
rewrite a manifest is a typosquatting vector — npm still gets the diagnostic and hover (the
message is shown verbatim, which is the useful part), just not an automated rename.

| Ecosystem | Works today? | Source |
| --------- | ------------- | ------ |
| npm | Yes | `deprecated` free-text message (no structured replacement — see above) |
| Composer | Yes, with replace action | `abandoned` (bare `true`, or a string naming a successor package) |
| NuGet | Yes, with replace action (direct management) | Registration `catalogEntry.deprecation`: `reasons` (`Legacy` reads "legacy package", `CriticalBugs` "critical bugs"), the feed's `message`, and `alternatePackage.id` as the replacement (suppressed under Central Package Management) |
| Dart | Yes, with replace action | pub.dev `isDiscontinued: true` (worded "This package is discontinued"); `replacedBy` is the replacement |
| PyPI | Yes | PEP 792 `project-status` of `deprecated` (with its `reason`) or `archived` (reads "project archived"); `active` and unknown statuses give no deprecation finding (`quarantined` emits its own error diagnostic — see below). No replacement is offered |
| Cargo, Go, Bundler, Maven, Gradle, Swift, Deno | Not yet | No registry-native package-level deprecation signal wired up yet |

### Quarantined Packages (`quarantined-package`)

Unlike `deprecated` or `archived` (which use `diagnostics.deprecated_severity` and can be
suppressed), a registry-reported quarantine (currently PyPI's PEP 792 `project-status` of
`quarantined`) is surfaced as a dedicated, non-suppressible **error** diagnostic
(`"quarantined-package"`): `Package is quarantined by registry` (followed by `: <reason>` when
present), with a `### Quarantined` hover section (`This package is quarantined by the registry.`,
never offering a `Replace with` rename) and included in `deps-cli check`'s default `--fail-on`
policy (`--fail-on quarantined`). See [PyPI](../ecosystems/pypi.md#deprecated-archived-and-quarantined-projects).

## Dependency-Count Ceiling Diagnostic (issue #796)

**All 15 ecosystems.** A manifest may declare far more dependency entries than any real
project has — an adversarial or malformed file with hundreds of thousands of declarations
would otherwise drive both server memory and outbound registry request volume linearly with
a number the manifest's author controls. Each ecosystem's own parser threads a shared
`deps_core::DependencyBudget` through its dependency-collecting loop(s), so the concrete
per-document dependency list it retains — the thing that stays resident in memory for the
life of the open document — never grows past `MAX_DEPENDENCIES_PER_DOCUMENT` (5000) in the
first place, rather than being truncated after an oversized list was already built and kept
around. `deps_core::ecosystem::parse_manifest_blocking` (the single chokepoint every
ecosystem's parse result flows through before reaching `deps-lsp`) wraps the result in a
`ParsedManifest` whose `dependencies()` is capped at that same limit as a belt-and-braces backstop on top, so hover,
completion, diagnostics, inlay hints, code lens, and the registry fetch fan-out all only
ever see the capped subset even if some ecosystem parser were ever added without wiring in
the budget itself. The largest real-world manifests sit in the low hundreds of dependencies,
so this leaves generous headroom for any legitimate project.

When a manifest exceeds the ceiling, only the first 5000 declared dependencies are tracked
and checked against the registry; the rest are silently untracked (parsing itself is not
rejected, unlike the unrelated 10MB file-size limit). An `INFORMATION`-severity diagnostic
is published at the top of the file naming the limit and the manifest's true dependency
count:

```
manifest declares 12000 dependencies, exceeding deps-lsp's per-document limit of 5000; only the first 5000 are tracked, fetched, and checked against the registry
```

This limit is hardcoded, not configurable — the same "security limit, not a user
preference" reasoning as the 10MB file-size cap.

## Lock-File Dependencies the Registry Cannot Answer

A dependency whose in-use version comes from a lock file is never shown as "up to date" just because the registry gave no answer. When the registry lookup for it fails, returns 404 or has no version comparable to the lock-file version, you get a notice (at most Information severity) and a warning inlay hint on the version, and the lock-file version stays in use:

| Cause | Notice | Inlay tooltip |
|-------|--------|---------------|
| Registry returned not found | `'<name>' not found in the registry; lock-file version in use` | `Package not found in the registry; latest version unknown` |
| No comparable registry version | `No registry version of '<name>' is comparable; lock-file version in use` | `No comparable registry version; latest version unknown` |
| Decided locally, no registry asked (for example a Go `GOPRIVATE` bypass) | `'<name>' was not looked up; lock-file version in use` | `Package not looked up; latest version unknown` |

The inlay hint reads `⚠ <lock-file version>`. Without a lock-file version, the same conditions follow the rules for `Unknown package` and failed lookups described in the ecosystem chapters. Transport failures and unattributed misses stay silent for lock-file dependencies.

## Unparseable Manifest Diagnostics

When the parser rejects a manifest, the server publishes a single file-level diagnostic at position 0:0 instead of silently showing nothing:

| Code | Severity | Cause |
|------|----------|-------|
| `nesting-too-deep` | ERROR | TOML, YAML or JSON nesting beyond the parser's depth guard |
| `parse-error` | WARNING | Any other syntax error |

This covers `package.json`, `composer.json` and `deno.json` as well: JSON nested deeper than the parser limit (512 levels for `deno.json`) reports `nesting-too-deep` rather than failing silently.

The diagnostic is cleared as soon as the document parses again or is closed.

## Skipped Invalid Declarations

A declaration the parser cannot turn into a dependency is reported instead of silently dropped.
It gets a Warning at its own position, for example
`declaration "guava" is not a well-formed coordinate and is not checked`. The other reasons are
`declares no coordinate`, `has an unsupported value`,
`imports a file that could not be followed` ([NuGet](../ecosystems/nuget.md#imports-and-shared-build-files))
and `is replaced by go.work` ([Go](../ecosystems/go.md#gowork-replacements)). A declaration with an empty name
reads `unnamed declaration ...`. A credential token with a known prefix (such as `ghp_`,
`github_pat_` or `glpat-`) is masked as `***` in these messages.

This applies to Cargo, npm, Composer, Deno, PyPI, Bundler (a `gem` call whose name is not a
literal), NuGet, Maven, Go, Swift, Gradle, [GitHub Actions](../ecosystems/github-actions.md#malformed-entries),
[pre-commit](../ecosystems/pre-commit.md#what-is-parsed) and
[GitLab CI/CD](../ecosystems/gitlab-ci.md#malformed-includes). A whole dependency section of the
wrong type is reported too, once, at its key, because nothing inside it is checked. For Dart, only
such sections are reported. `deps-cli check` reports the same text as an `other` finding, so
`--fail-on other` turns it into a failing run.

## Unexpanded Template Placeholders

A dependency name that is an unexpanded template placeholder (Maven/Gradle `$grp:x` or `${grp}`, NuGet `$(Pkg)`, npm `${pkg}`) is not a real package name in any ecosystem: it gets no registry link, no registry request and no OSV claim.

## Pins Ahead of the Latest Release

A dependency can be newer than the release shown as latest, most often because you pinned a
pre-release: `==2.1.0.dev1` or `==7.0.0rc3` in Python, `3.0.0-beta.1` in npm or Cargo. In every
ecosystem such a pin is kept unless it is yanked: it is not reported as outdated, and no update
moves it back to the older release. The "Update to" actions list only releases newer than the pin.

**Yanked pins are the exception.** A yanked version cannot be resolved, so the diagnostic reports it
as yanked, and `deps-cli update` and the "Update to" actions offer the latest release even though it
is older. A version that is only marked deprecated and still installs is not an exception.

For GitHub Actions, pre-commit and GitLab CI/CD, a ref newer than the latest release (such as
`v5.0.0-beta` while the latest is `v4.3.1`) likewise gets only newer releases under "Update to". A
SHA pin is judged by the tags of its commit, not by its comment. A ref that names no published tag,
and a commit ahead of the latest release, have their own rules, see
[Tag pins and release ordering](../ecosystems/github-actions.md#tag-pins-and-release-ordering).

## Release-Age Holds

A new release is often not the one you want to adopt on its first day. The newest version
(`latest`) is **held** when it is inside either window:

- the package manager's own window ([Cargo](../ecosystems/cargo.md#cargos-publish-age-window-min-publish-age),
  [npm, pnpm, Yarn, Bun](../ecosystems/npm.md#release-age-windows),
  [uv](../ecosystems/pypi.md#uvs-release-age-window-exclude-newer)), or
- the freshness cooldown (`freshness.cooldown_secs`, 3 days by default, or a
  [GOSSIP](gossip-signals.md) finding).

While `latest` is held, the **newest eligible version** takes its place: the first older version
that both windows clear, that has a known publish time and that is newer than the version in use.

| Where | What you see |
|---|---|
| Outdated diagnostic and `deps-cli check` | Names the eligible version and why `latest` is held, for example `... : 2.4.0 (3.0.0 published 1 day ago — still within the release cooldown window)`. No finding when there is nothing newer to move to, or the requirement already admits the eligible version |
| Inlay hint | Follows the diagnostic: the eligible version (the tooltip says why `latest` is held), or up to date |
| "Update N outdated dependencies" lens | Writes the eligible version, or skips the dependency (and leaves it out of the count) when there is none |
| Code actions | Never offer "Update to" a held version, nor an unsatisfiable-requirement fix that writes it. Eligible versions stay in the list |
| Security quick fix | Keeps its target and notes the hold in the title (`inside <setting>`, or `published ... ago, inside the release cooldown`) |
| `deps-cli update` | Writes the eligible version, or skips the dependency when there is none |
| Hover | Still shows the true `latest`, with the explanation |

- An eligible version that OSV has not checked yet is named with `(not yet verified against OSV)`.
- The diagnostic keeps reporting the held `latest` when the eligible version cannot be determined
  (for example a range requirement with no lock file, or an undated release in the way), when
  the eligible version is flagged by OSV, or when the in-use version is unknown.
- A `latest` that is itself flagged or not yet verified is reported as such, as without a window.
- For [Go](../ecosystems/go.md#when-a-date-cannot-be-checked) and
  [npm](../ecosystems/npm.md#when-publish-times-cannot-be-checked), a `latest` whose publish time
  could not be checked is held with no eligible version, and neither the lens, "Update to" nor
  `deps-cli update` writes it.
- The lens plans held dependencies the same way `deps-cli update` does. The eligible version is
  written only when it passes the same checks as any other update, including a check that the
  edited requirement does not still admit a newer, withheld release.

## CodeLens: "Update N Outdated Dependencies"

An open manifest with at least one outdated, safely-editable dependency shows a code lens at
the top of the document, titled `Update N outdated dependencies`. Clicking it applies a
single batch edit that rewrites every such dependency's version to the latest known
version, sharing the same "is this outdated" definition as diagnostics (a requirement
already satisfied by the latest version — e.g. Cargo's `^1.2` accepting `1.9` — is left
alone; that lag is the lock file's, not the manifest's, to fix).

When `latest` is [held by a release-age window](#release-age-holds), the lens and its command
write the newest eligible version instead, the one `deps-cli update` writes. They leave a
dependency alone when:

- its `latest` is not written (held, flagged by OSV or not yet verified against it) and there is
  no eligible version under a hold that can be written safely;
- it needs a substitute version but shares its name and name position with another dependency, so
  the two cannot be told apart;
- it is one of [Poetry's multiple constraints](../ecosystems/pypi.md#poetry-multiple-constraints);
- it is a [`go.mod` `exclude` or replaced version](../ecosystems/go.md#versions-that-are-never-rewritten);
- it is a [`go.mod` replacement target](../ecosystems/go.md#updating-a-replacement-target).

If you edit the file while the command is running, or the server has not finished processing your
latest edit, it applies nothing and warns
`deps-lsp: the document changed, no dependency updates were applied; run the command again`.

**Coverage caveat.** Before rewriting a dependency's declared version text, the feature
verifies the manifest span it is about to edit actually *is* that version literal. Some
ecosystems point the tracked span at something else instead:

- **`pom.xml`** dependencies versioned through a `<properties>` placeholder (`<version>${my.version}</version>`) are skipped — the span covers the placeholder, not a literal.
- **Gradle** dependencies versioned through a DSL variable (`"...:$myVersion"`, resolved from `gradle.properties`) or a `*.versions.toml` version-catalog alias (`version.ref = "spring"`) are skipped for the same reason.
- **`Package.swift`** dependencies declared with a two-literal range (`"1.0.0"..<"2.0.0"` or `"1.0.0"..."1.9.9"`) are skipped — the tracked span covers only the range's lower-bound literal, and rewriting that literal alone would invert the range (SwiftPM traps on `lowerBound > upperBound`, corrupting the whole manifest) rather than leave a merely-stale-but-valid declaration.

For a `pom.xml` property reference, a Gradle `$var`/`${var}` variable or a `version.ref` in `libs.versions.toml`, an outdated diagnostic still appears and ends with `no quick fix: the version is defined through a property or variable, edit it at its definition`. A NuGet version written with XML character references (`Version="1&#46;0&#46;0"`) gets `no quick fix: the version is written with XML character references, edit it by hand`.

For these, no lens appears even when the dependency is genuinely outdated — this is the
correct, conservative behavior (silently declining to edit is far better than corrupting a
build file), not a bug. The per-line "Update to latest version" code action shares the exact
same guard, so it declines the same way rather than corrupting these declarations.

`Package.swift`'s other declaration forms (`from:`, `.upToNextMajor`, `.upToNextMinor`,
`.exact` / `exact:`) were affected by this same guard through #367: each synthesizes a comparator
requirement (e.g. `.exact("4.50.0")` -> `=4.50.0`) that never textually matched the bare
version literal the tracked span actually points at, so the guard rejected every one of
them and both the lens and the code action silently did nothing. Fixed by having
`deps-swift` additionally report the bare literal (`Dependency::version_literal()`) the
guard should compare against; these four forms (for both `url:` and `id:` dependencies,
including trailing commas and `traits:`) now get a lens and code actions like any
other registry-form dependency (`.branch` / `branch:`, `.revision` / `revision:`, and
`.package(path:)` dependencies still have no version to update, same as any other ecosystem's
git/path dependency, and the two range forms above remain guard-skipped by design).

**Known divergence from inlay hints (accepted, documented).** Inlay hints use a
lock-file-aware "outdated" check (resolved version vs. latest), while the lens and
diagnostics use the manifest-requirement check described above. With a lagging lock file
and a requirement permissive enough to already accept the latest version, inlay hints can
render `❌ <version>` on a dependency with no matching diagnostic and no lens — the fix
in that case is regenerating the lock file, which only the package manager can do, so
there is nothing for the lens to edit. Unifying the two definitions is tracked as a
follow-up.
