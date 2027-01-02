# Bundler

`deps-bundler` provides LSP support for Ruby projects using Bundler.

## Basics

| | |
|---|---|
| Manifest file | `Gemfile` |
| Lock file (in-use version) | `Gemfile.lock` |
| Registry | RubyGems (`rubygems.org/api/v1`) |
| Version syntax | RubyGems' own `Gem::Version`/`Gem::Requirement` semantics, ported directly from RubyGems' source so ordering and `~>` (pessimistic operator) matching are exact, including prerelease tie-breaking |

```ruby
gem "rails", "~> 7.1.0"
gem "pg"
```

Hovering a gem's version string shows the latest RubyGems release and a link to its
rubygems.org page; an outdated requirement gets an inlay hint and a diagnostic with an
"Update to latest version" code action. Both modern `key: value` and legacy hash-rocket
`:key => value` option syntax (`group:`, `require:`, `platforms:`, `source:`, `git:`,
`path:`) are recognized identically.

Several statements on one line (`gem "a"; gem "b"`, or a one-line `group :test do ... end`) are
each read. A `{ ... }` block after a call with parentheses is read like `do ... end`. Everything
after `__END__` and text inside `=begin`/`=end` block comments is ignored.

Text inside heredocs and multi-line literals (`"..."`, `'...'`, `` `...` ``, `/.../`, and `%` forms
such as `%q`, `%Q`, `%w`, `%W`, `%i`, `%I`, `%r`, `%x`, `%s`, or bare `%` delimiters) is masked
across lines regardless of the preceding operator or earlier `/`, `%`, or `?` tokens. Character
literals (`?'`, `?"`), `#{...}` interpolations, and division or modulo operators are disambiguated so
they do not mask following `gem` lines.

If a non-comment multi-line literal reaches EOF unclosed, the lexer rolls back the unclosed tail
from its opening newline and re-scans it line by line so an unfinished quote or heredoc cannot hide
the rest of the file. A `gem` call whose name is not a string literal is
[reported](../cross-ecosystem/version-diagnostics.md#skipped-invalid-declarations).

A pre-release is offered as the latest version only when your requirement names a pre-release or
the gem has no stable release.

## Update Edits Keep the Constraint Operator (#1933)

An update edit keeps a `~>` constraint and its precision instead of collapsing it to an exact pin:
`~> 2.0` becomes `~> 3.2`, `~> 2.0.1` becomes `~> 3.2.8`. A security-fix or cooldown-fallback target
keeps the operator but writes the full version (`~> 2.0` becomes `~> 2.9.1`), so the range never
admits releases below the fix. A single `>=`/`>` becomes `>= <version>`; `~> 1.0, >= 1.0.1` becomes
`~> 1.9` when the picked version satisfies the lower bound. A bare version, an `=` pin, an upper
bound or any other multi-comparator requirement is still replaced by the bare version. The LSP
code actions and `deps-cli update` write identical text.

## Custom/Private Registries (issue #980)

Unlike [Cargo](cargo.md)/[npm](npm.md)/[PyPI](pypi.md)/[Go](go.md)/[NuGet](nuget.md), `deps-bundler`
and `deps-dart` do not fetch version data from a declared custom registry — they only *classify*
a dependency as `DependencySource::CustomRegistry` instead of `Registry` so it stops being queried
against the public registry under its real name and stops rendering a misleading public-registry
hover link.

**Bundler (`Gemfile`)**: a `source "<url>" do ... end` block (a comment after
`do` is tolerated), and the per-gem inline `source:`/`git:`/`path:` options
(modern `key:` and legacy hash-rocket `:key =>` forms both recognized — see
below), classify the gems they cover as `CustomRegistry`/`Git`/`Path` instead of
falling through to `Registry` and leaking the gem's name to rubygems.org. A gem
with no declared source still resolves against rubygems.org (`Registry`)
unchanged.

**Vulnerability scanning (Bundler).** A gem served by a mirror declared with a top-level
`source "<url>"` line or a per-gem `source:` option is not sent to OSV, because the mirror cannot
be verified as a copy of rubygems.org. The skip is reported: `deps-cli check` prints the
"vulnerability data not checked" stderr note and `--fail-on unchecked` fails the run. A gem in a
`source "<url>" do ... end` block is private: it is not scanned either, and `--fail-on unchecked`
fails on it. `git:`, `github:` and `path:` gems stay silent.

**Dart (`pubspec.yaml`)**: see [Dart](dart.md#customprivate-registries-issue-980) for the
equivalent `hosted:` classification.

**Known limitation**: neither ecosystem fetches version data from the declared
custom source — a `CustomRegistry` dependency gets no hover version list,
diagnostics, completion, or code lens, the same degraded-but-honest behavior a
declared-but-unqueried registry has always had, just now applied to the correct
dependencies instead of silently querying the wrong ones. `suppress_package_url`
(Bundler's `PackageRendering` impl) hides the rubygems.org hover link for any
non-`Registry` source, since rendering it would falsely imply the gem is
published there.

## Your Own Mirror

If Bundler is configured to use a mirror for rubygems.org, `deps-cli` and `deps-lsp` ask the mirror:

```bash
BUNDLE_MIRROR__HTTPS://RUBYGEMS__ORG/=https://gems.corp.example deps-cli check Gemfile
```

The mirror may be for `https://rubygems.org` or `all`, set by a `BUNDLE_MIRROR__*` variable or your
own Bundler configuration (`~/.bundle/config`, or the one `BUNDLE_USER_HOME` or
`BUNDLE_USER_CONFIG` names outside the project). It is queried over `https`, under the
[common rules](../cli.md#operator-index). The only login sent is a
user name and password written in the URL. In
[`deps-mcp`](../mcp.md#your-own-index), only `resolve_latest` queries it.

- A `FALLBACK_TIMEOUT` also lets Bundler use rubygems.org, so the packages stay unchecked.
- The mirror is asked through the compact index (`/info/<gem>`). A gem it answers 404 for is
  reported as not checked (`the configured index has no entry for this package, so it was not
  checked`), not as unknown.
- A mirror that redirects to rubygems.org gives no data.
- A mirror set in the project's `.bundle/config` is not queried.

## Legacy Hash-Rocket Option Syntax (issues #987, #988, #990)

Ruby's older `:key => value` option syntax is now recognized everywhere the
modern `key: value` form already was — per-gem `source:`/`git:`/`path:`/`github:`
options (classification above), `group:`, `require:`, and `platforms:`. A gem
declared with hash-rocket syntax previously fell through to `Registry` (for the
routing options) or was silently dropped (for `group:`/`require:`/`platforms:`)
instead of being recognized. A left word boundary on the key match also stops
`subgroup:`/`autorequire:`-style keys from being mistaken for `group:`/`require:`.
`VERSION_PATTERN` additionally tolerates a trailing comment after the closing
quote (`gem "rails", "~> 7.0" # pinned`), so a version requirement is no longer
silently dropped just because the line ends with a comment.

## Yanked-Version Diagnostics

Bundler participates in the cross-ecosystem
[yanked-version diagnostics](../cross-ecosystem/yanked-and-vulnerabilities.md) for the
in-use-version check (sourced from RubyGems' `yanked` field), but RubyGems' `versions.json`
never includes a `yanked` field on any entry for the *range-requirement* check — see
[Yanked Version Diagnostic](../cross-ecosystem/yanked-and-vulnerabilities.md#yanked-version-diagnostic)
for the full per-ecosystem coverage table.
