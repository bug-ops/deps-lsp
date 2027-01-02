# Composer

## Basics

Composer manifests are `composer.json`, with dependencies under `require` (production) and
`require-dev` (development):

```json
{
  "require": {
    "symfony/console": "^7.0",
    "monolog/monolog": "~3.5"
  }
}
```

Platform packages (`php`, `ext-*`, `lib-*`) are filtered out — they name a PHP runtime or
extension, not a Packagist package, and have no registry entry to resolve. Every remaining
entry is resolved against **Packagist**'s metadata API
(`repo.packagist.org/p2/{vendor}/{package}.json`), with hover showing the latest version,
license, and (if the maintainer flagged the package) an "abandoned" notice. Completion queries
Packagist's `packagist.org/search.json` endpoint. Version constraints use Composer's own
syntax — caret (`^7.0`, compatible up to the next major), tilde (`~3.5`, up to the next major;
`~3.5.1`, up to the next minor), exact pins, wildcards, hyphenated ranges (`1.0 - 2.0`, equivalent
to `>=1.0.0 <2.1.0`), and OR-separated alternatives (`1.0 || 2.0`, or the equivalent single-pipe
`1.0 | 2.0`) — compared with the stability-aware ordering described below. When a
`composer.lock` exists alongside the manifest, it is read to resolve each dependency's actual
in-use (installed) version, shown alongside the declared constraint.

A `require` or `require-dev` value that is not an object is [reported](../cross-ecosystem/version-diagnostics.md#skipped-invalid-declarations)
at its key. `null` and the empty array `[]`, which PHP tools write for an empty object, are not
reported.

## Exact Versions, Bounds and Stability Flags

A version without an operator is exact, even when it is partial: missing segments are zeros. Use a
wildcard for a whole series.

| Constraint | Admits |
|---|---|
| `1.2` | `1.2.0` only, so it is reported as outdated once `1.2.5` is the latest |
| `1.2.*` | the whole `1.2` series |

Without a lock file, a bare `1.2` is treated as version `1.2.0` for vulnerability scanning and
hover.

`<`, `>=` and the lower end of a hyphen range compare with the `-dev` form of a bound that names
no stability, as Composer does. `<2.0` therefore rejects `2.0.0-RC1`, and `>=2.0` admits
`2.0.0-beta1`.

A stability flag other than `@stable` also qualifies a `<`, `<=`, `>`, `>=` or `!=` bound that
names no stability of its own: `<2.0@beta` means `<2.0-beta`, so it admits `2.0.0-alpha`, while
`>=2.0@beta` does not. A flag belongs to the term it is written on. On `^`, `~`, wildcard and
exact constraints, such as `^8@beta`, it sets the lowest stability to select and leaves the range
as it is.

## Constraints That Are Left Alone

A constraint that names a development branch (`dev-main`, `2.5.x-dev`, with or without
`#<commit>`) is a deliberate pin. It is not reported as outdated and no update rewrites it, even
inside a union such as `^2.0 || dev-main`. The same holds for an operator Composer does not know
(`~>`, `=>`): it is not reported as unsatisfiable.

`==` and `<>` are understood, and a `#<reference>` suffix is ignored when versions are matched.

An inline alias is judged by its installed side: in `"2.0.0 as 2.1.0"`, `2.0.0` is scanned for
vulnerabilities and checked for newer releases. The alias is never rewritten.

Exact pins written with a stability flag, a reference or four segments (`7.4.0.0`) are scanned like
any exact pin.

## Version Comparison

`compare_versions` previously discarded everything after the first non-digit character in a
dot-separated segment, so a prerelease/qualifier version compared as *equal* to its stable
counterpart. Composer now applies proper stability-aware ordering: stability precedence `dev`
< `alpha` < `beta` < `RC` < `stable`, applied both to requirement-satisfaction comparison and
to "latest version" selection. `select_latest_matching`/`get_latest_matching` exclude
alpha/beta/RC releases by default (mirroring Composer's `minimum-stability: stable` default)
unless overridden; a wildcard/existence-check requirement still resolves a prerelease-only
package instead of reporting no version found. The effective stability floor is now manifest-
and dependency-aware: a per-dependency `@stability` flag (`^1.0@beta`) or a directly-pinned
prerelease version overrides the manifest's own `composer.json` `minimum-stability` field,
which in turn overrides the `stable` default — reflected consistently across diagnostics,
hover, completion, and code actions, via a shared `SelectionContext` rather than a
diagnostics-only path. Editing `minimum-stability` in an already-open document forces a full
re-fetch, so the other surfaces don't keep showing a stale "latest" behind the new stability
floor. Separator-less and dot/underscore-separated prerelease suffixes (`1.0.0RC1`,
`2.6.3.alpha`) classify consistently regardless of `v`/`V` prefix. Only Composer's own stability
words count: suffixes such as `-pre`, `-snapshot` or `-canary` do not mark a prerelease. A `minimum-stability` value
that isn't one of `dev`/`alpha`/`beta`/`RC`/`stable` (or isn't a string at all) now surfaces a
warning diagnostic pointing at the offending value; selection still falls back to `stable`.

Composer's update code actions and completion also preserve the requirement's own `v`-prefix
style instead of forcing the raw Packagist tag's prefix onto an unprefixed requirement (or vice
versa).

Update edits also keep the constraint operator, its precision and the trailing `@stability` flag
instead of collapsing the range to an exact pin (#1933): `^2.0` becomes `^3.12`, `~6.0` becomes
`~8.3`, `^5.0@beta` becomes `^8.1@beta`. A security-fix or cooldown-fallback target keeps the
operator but writes the full version (`^2.0` becomes `^2.9.1`); a prerelease target or a `^0.0.x`
caret also writes the full version. A single `>=`/`>` becomes `>= <version>`, and one operator
comparator plus satisfied lower bounds (`^2.0, >=2.1`) renders the operator comparator alone.
A trailing wildcard keeps its spelling and segment count (#1950): `2.*` becomes `3.*` and `2.0.*`
becomes `3.2.*` for a latest of 3.2.1; a security-fix or cooldown-fallback target or a prerelease
writes a bare pin. A bare version, an `||` alternative or an upper bound is still replaced by the
bare version, keeping the stability flag. The LSP code actions and
`deps-cli update` write identical text.

See [Dart](dart.md#version-comparison) for the equivalent fix in that ecosystem, which shares
the same underlying `compare_versions` bug class and was corrected in the same change.

## Non-Registry Dependency Sources

A `require` entry bound to a non-`vcs`-heuristic `repositories` entry is classified as
non-registry instead of defaulting to Packagist: a `package`-type repository (matched by
its embedded `package.name`), an `artifact`-type repository, and an `only`/`exclude`
wildcard-filtered `vcs`/`path` entry (Composer's `*` glob syntax, not just exact names). A
`{"packagist.org": false}` entry (in the `repositories` array, or the object form
`"repositories": {"packagist.org": false}` that `composer config repo.packagist false` writes;
the key `packagist` works too) disables the default registry outright. A
dependency resolved this way is never sent to Packagist, drops its public-registry hover
link, and is excluded from OSV vulnerability scanning against the public package name
(resolves #1202).

When Packagist is disabled and a registry-shaped repository such as a `composer`-type one remains,
that repository can serve any package name and cannot be verified as a Packagist mirror. The
skipped OSV scan is then reported: `deps-cli check` prints the "vulnerability data not checked"
stderr note and `--fail-on unchecked` fails the run. When only `vcs`, `path`, `artifact` or
`package` repositories remain, a package with no `only` binding is treated as private:
`--fail-on unchecked` fails on it. A package bound by `only` to a VCS or path repository stays silent.

A bare `vcs`/`path`/`artifact` repository entry with no `only` filter has no static
per-package name binding in `composer.json` itself (Composer tries every declared
repository, in order, for any required package) — an earlier vendor-substring URL heuristic
covered this case but produced false positives that silently disabled OSV scanning for
unrelated public packages sharing a GitHub org with a private repository's URL (e.g. one
`vcs` entry for `github.com/acme/internal` incorrectly reclassifying an unrelated public
`acme/`-scoped package too). The heuristic was removed rather than fixed. Instead, when a
bare repository of this kind is declared, an ancestor `composer.lock` (once `composer
install` has run) is cross-checked for the affected dependency's own recorded
`source.type`, and only `"path"` is trusted as a non-registry signal — never `"git"`, since
`composer.lock` records a `"git"` source for essentially every ordinary Packagist-resolved
package too (Packagist itself mirrors GitHub/GitLab/Bitbucket-hosted packages), so it cannot
distinguish a genuinely private package from an ordinary public one (resolves #1212). A package
whose lock entry also carries a `dist` block (and is not a `dev-*` version) counts as
registry-resolved even when its `source` is `"git"`.

**Known limitation**: the `vcs`-repository case from #1202's original report (a private
git-hosted package, no lockfile equivalent to Path's unambiguous signal) remains an accepted
gap, as does a lockless manifest (no `composer.lock` present) and the `artifact` repository
type (Composer's lock records an `artifact`-sourced package under `dist`, not `source`, so
this repository kind can never trigger the override).

## Your Own Mirror

Your global Composer `config.json` can replace Packagist. `deps-cli` and `deps-lsp` then
ask that repository when the file either redefines `packagist.org` as one `composer` repository:

```json
{ "repositories": { "packagist.org": { "type": "composer", "url": "https://repo.corp.example" } } }
```

or turns it off and adds exactly one `composer` repository. It is queried over `https`, under the
[common rules](../cli.md#operator-index). The only login sent is a
user name and password written in the URL. In
[`deps-mcp`](../mcp.md#your-own-index), only `resolve_latest` queries it.

The file is read from the home directory Composer itself uses: `COMPOSER_HOME` when set (it must lie
outside the project). Otherwise it is the first that exists of `~/.config/composer` (or
`$XDG_CONFIG_HOME/composer`, only when an `XDG_*` variable or `/etc/xdg` exists) and `~/.composer`.
On Windows it is `%APPDATA%\Composer`.

Its `packages.json` must give a `metadata-url` on the same origin, otherwise there is no data. Any
other change to the repositories, or two files that disagree, leaves the packages unchecked.

## Deprecation & Abandoned Packages

Composer's `abandoned` field powers two cross-ecosystem features rather than a
Composer-specific one — see [Package Deprecation
Diagnostics](../cross-ecosystem/version-diagnostics.md#package-deprecation-diagnostics-issue-205)
for the diagnostic and the "Replace with X" code action (free-text `abandoned` values containing
inner whitespace or control characters do not yield a replacement). `abandoned` does not
feed any yanked check: it is package-level rather than per-version, so Composer produces no
yanked diagnostic (see [Yanked-Version
Diagnostics](../cross-ecosystem/yanked-and-vulnerabilities.md#yanked-version-diagnostics)).

## Licensing

Composer's license arrives for free in its hot-path Packagist registry response, so it is
covered by both [License Hover](../cross-ecosystem/licensing.md#license-hover) and the
[License Policy Diagnostic](../cross-ecosystem/licensing.md#license-policy-diagnostic-issue-661)
with no dedicated pre-fetch.
