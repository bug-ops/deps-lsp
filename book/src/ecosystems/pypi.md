# PyPI

`deps-pypi` provides LSP support for Python projects, covering both TOML-based manifests and
pip's line-oriented requirements-file format from one crate.

## Basics

| | |
|---|---|
| Manifest files | `pyproject.toml` (PEP 621, PEP 735, Poetry, PEP 517/518 `build-system.requires`); `Pipfile` (`[packages]`, `[dev-packages]`); `requirements*.txt`, `*-requirements.txt`, `*.requirements.txt`, `constraints*.txt`; any `.txt` directly under a `requirements/` directory |
| Lock file (in-use version) | `poetry.lock`, `uv.lock`, `pdm.lock` or `Pipfile.lock` |
| Registry | PyPI — PEP 691 Simple API JSON (`pypi.org/simple/{package}/`) for version lookups, JSON API (`pypi.org/pypi/{package}/json`) for hover metadata |
| Version syntax | PEP 440 version specifiers, parsed via `pep440_rs`, plus [Poetry's shapes](#poetry-version-requirements); full PEP 508 requirement strings (extras, environment markers) via `pep508_rs` |

```toml
[project]
dependencies = [
    "requests>=2.31,<3",
    "numpy>=1.24; python_version>='3.9'",
]
```

### Lock files

When several lock files sit in one directory the first of `poetry.lock`, `uv.lock`, `pdm.lock`, `Pipfile.lock` wins; the manifest's directory is checked before its ancestors.

- `pdm.lock` needs `[metadata] lock_version` 4.x; all groups are read.
- `Pipfile.lock` needs `_meta.pipfile-spec` 6; `default` and `develop` are read, and only exact `==` pins count (git, path, editable and range entries show no in-use version).
- A `Pipfile` manifest is paired only with `Pipfile.lock` in its own directory or an ancestor; a `poetry.lock`, `uv.lock` or `pdm.lock` next to it is never consulted.
- `deps-cli update --lockfile regenerate` re-locks `Pipfile.lock` with `pipenv upgrade --lock-only <names>`; the `Pipfile` is never edited (see the CLI chapter).

### Pipfile

`[packages]` and `[dev-packages]` entries are read as a version string (`"*"` matches any version) or an inline table (`version`, `extras`, `markers`, `index`, `git` with `ref`, `path`, `file`). Git, path and `file` entries are non-registry sources. `[requires]` and custom pipenv categories are ignored.

The first `[[source]]` is the primary index and every named `[[source]]` can be chosen per package with `index = "<name>"`; both go through the same registry-access policy as Poetry sources, so a private package name is never sent to pypi.org. Other packages are routed to the primary index only; pipenv's search across all sources is not modelled.

Hover shows the requirement's PEP 440 satisfaction against the latest PyPI release, extras
(`requests[socks]`), and — when present — the environment marker in a readable "Active when:"
form (see [Environment Markers](#environment-markers-pep-508) below). The same PEP 508 parsing
machinery renders `requirements.txt` entries identically, so switching between `pyproject.toml`
and a requirements file changes nothing about hover/diagnostic/completion behavior for an
otherwise-identical requirement string.

## Pre-releases

Alpha, beta, release candidate and development releases (`2.0.0a1`, `2.0.0b1`, `2.0.0rc1`,
`2.0.0.dev1`) are all pre-releases. A stable release is preferred as the latest version and as an update
target, unless your requirement itself asks for a pre-release. A pin that is already ahead of that
release, such as `==2.1.0.dev1`, is kept unless it is yanked; see
[Pins Ahead of the Latest Release](../cross-ecosystem/version-diagnostics.md#pins-ahead-of-the-latest-release).

## Deprecated, Archived, and Quarantined Projects

A project can declare a lifecycle status (PEP 792 `project-status`) in the index response.
`deprecated` and `archived` projects get the
[package deprecation diagnostic](../cross-ecosystem/version-diagnostics.md#package-deprecation-diagnostics-issue-205)
(severity from `diagnostics.deprecated_severity`) and a `### Deprecated` hover section, for every version
of the project.

`quarantined` projects are surfaced as a dedicated, non-suppressible **error** diagnostic
(`"quarantined-package"`): `Package is quarantined by registry` (followed by `: <reason>` when a
non-empty reason is given) and a `### Quarantined` hover section (`This package is quarantined by the
registry.`, followed by the reason). The finding still fires when the index returns an empty
`"versions": []` list, and in a custom-index fallback chain an earlier hop returning `quarantined`
stops resolution immediately so a later hop cannot mask it. Neither `diagnostics.suppress` nor
`diagnostics.ignore` hides a quarantined diagnostic, and `deps-cli check` fails on `quarantined` by
default (`--fail-on` defaults to `vulnerable,yanked,unsatisfiable,quarantined`, and `--fail-on
quarantined` selects it explicitly).

| `project-status` | Diagnostic & Hover |
|---|---|
| `deprecated` | `deprecated-package` (configurable severity) and `### Deprecated`, showing the project's own `reason` when given |
| `archived` | `deprecated-package` (configurable severity) and `### Deprecated`, showing `project archived` followed by the reason when given |
| `quarantined` | `quarantined-package` (`Error`, non-suppressible; fails `deps-cli check` by default) and `### Quarantined` |
| `active`, an unknown value, or a malformed field | none |

PEP 792 names no successor, so no `Replace with` quick fix is offered for PyPI (for deprecated,
archived, or quarantined projects). These findings are separate from PEP 592 yanked releases.

## Poetry Version Requirements

Poetry's own spellings are read as version ranges, so a requirement that already admits the latest
release is not reported as outdated:

| Requirement | Meaning |
|---|---|
| `2.19.0`, `=2.19.0` | exactly 2.19.0 |
| `2.19.*` | any 2.19 release |
| `*` | any version |
| `^2.19` | `>=2.19,<3` |
| `~2.19` | `>=2.19,<2.20` |

Clauses separated by a comma or a space must all hold, so `>=2.0 <3` means `>=2.0,<3`; an
operator followed by a space (`^ 2.19`, `>= 2.0`) stays one clause. `||` or `|` joins alternatives,
and a version that satisfies any one of them is accepted:

```toml
[tool.poetry.dependencies]
urllib3 = "^1.26 || ^2.0"   # 1.26.x or any 2.x
```

A `.*` pattern, in `==` or `!=` clauses too, reads missing release segments of a candidate as
zeros, as PEP 440 requires. Version `1` therefore does not match `==1.2.*`, and does pass
`!=1.2.*`.

A dependency whose union already admits the latest release is not reported as outdated. A `!=`
exclusion in any alternative is honored when deps-lsp picks a
[release-age](../cross-ecosystem/version-diagnostics.md#release-age-holds) fallback version.

A union is never rewritten. One that does not admit the latest release is reported as outdated,
but "Update N outdated dependencies", `deps-cli update` and the per-line code actions all leave
the line unchanged, because one version cannot replace the alternatives without dropping some.
Edit it by hand.

An update keeps a bare, `^` or `~` requirement in its own style. With a latest release of 3.1.4:

```toml
[tool.poetry.dependencies]
requests = "2.19.0"  # becomes "3.1.4"
flask = "^2.1"       # becomes "^3.1"
click = "~2.1.0"     # becomes "~3.1.4"
```

`^` and `~` keep their precision. The full version is written when the shortened one would not
admit the target (a pre-release, for example) or would repeat the current text, and for a security
fix or a [release-age](../cross-ecosystem/version-diagnostics.md#release-age-holds) substitute.
Other shapes, such as `2.19.*` and multi-clause requirements (comma- or space-separated), are
rewritten as PEP 440 ranges. An `=2.19.0` pin keeps its spelling (`=3.1.4`).

`Pipfile` strings are read the same way, so `"*"` is never outdated.

The same rules apply when the requirement sits in an inline table, such as
`requests = { version = "^2.19", extras = ["socks"] }` in Poetry or a `Pipfile` entry with a
`version` key: the version is located in the file, so outdated and unsatisfiable findings are
reported for it.

## Poetry Multiple Constraints

Poetry lets one package carry different constraints for different environments:

```toml
[tool.poetry.dependencies]
numpy = [
  { version = "^1.24", python = "<3.12" },
  { version = "^1.26", python = ">=3.12" },
]
```

Each constraint is checked on its own, with its own diagnostics. Bulk updates never rewrite them,
because writing the same latest version into each would collapse the split:

- the "Update N outdated dependencies" lens leaves them out;
- `deps-cli update`, with or without `--security-only`, does not write an outdated or vulnerable
  one, reports `one of several version constraints of this package; rewriting it would collapse them`
  with each constraint's own current value and the target, and exits `1`. If the latest version is
  flagged by OSV.dev, unverified or fails a safety check, that reason is reported instead.

A per-line code action can still change one constraint, since you choose it explicitly.

## Wrong-Typed Sections

A dependency section of the wrong type is
[reported](../cross-ecosystem/version-diagnostics.md#skipped-invalid-declarations) as
`has an unsupported value` at its key. This covers `project.dependencies`,
`optional-dependencies` and `dependency-groups` (the table and each group), Poetry's
`dependencies`, `group` and each group, `build-system.requires`, and the `Pipfile` sections
`packages` and `dev-packages`.

## Custom/Private Indexes

A PyPI/pip dependency whose applicable index is overridden via `requirements.txt`
`--index-url`/`--extra-index-url`, Poetry's `[[tool.poetry.source]]`, PDM's
`[[tool.pdm.source]]`, or uv's `[tool.uv]` `index-url`, `extra-index-url`,
`[[tool.uv.index]]` (named or not) and `[tool.uv.sources]` gets the same hover/diagnostic/completion
value a plain `pypi.org` dependency gets — instead of showing no version data, or
(before this feature) silently checking the wrong (public) index.

**`uv.toml` is different.** An index declared in `pyproject.toml` is queried. An index declared in the
project's `uv.toml` is not: unless it is `explicit` or points at public PyPI, the PyPI packages are
left unchecked and you see a warning naming
[the setting](../cli.md#operator-registry-settings). Your own `uv.toml`, pip and PDM files and index
variables that leave public PyPI have the same effect, except in the cases described in
[Your own package index](#your-own-package-index) and [Several indexes](#several-indexes).

**Resolution order — the security-relevant rule**: whether an explicit
`--index-url` (or Poetry `primary`/`default`-priority source, or a uv index with
`default = true`) is present in the file determines the order every plain
dependency is checked in:

- **An explicit primary is declared**: that index is checked first, then every
  `--extra-index-url`/supplemental source, in declaration order. No implicit
  `pypi.org` hop is appended — `--index-url` *replaces* the default index (matching
  pip's own semantics), so a file that wants `pypi.org` reachable alongside an
  explicit primary must list it as an extra itself.
- **No explicit primary, but extras exist**: declared extras are checked *before*
  the implicit `pypi.org` fallback, which is always checked last. This is
  deliberately the reverse of what might seem intuitive, and is the whole point of
  this feature's design: it stops a private-only package's name from ever being
  sent to `pypi.org` before the user's own declared index has had a chance, and
  stops a same-named public package from silently shadowing a private one the user
  explicitly configured (the "dependency confusion" attack shape). This diverges
  from pip's own resolver, which pip's docs describe as having no defined
  precedence between `--index-url` and `--extra-index-url` and explicitly warn is
  unsafe for private packages for exactly this reason.

uv's `default = true` index follows this same "no explicit primary" shape: it is
uv's own lowest-priority, last-resort index — checked *after* every other declared
uv index, replacing the implicit `pypi.org` slot, never checked first the way an
explicit `--index-url` primary is.

**Vulnerability scanning.** A dependency routed through any configured index is not sent to OSV,
because the index cannot be verified as a mirror of PyPI. This covers a primary `--index-url` or uv
`default = true` index that replaces public PyPI, and also extras-only chains, supplemental sources,
named sources and uv indexes without `default = true`. The skip is reported: `deps-cli check` prints
the "vulnerability data not checked" stderr note and `--fail-on unchecked` fails the run. A
dependency with no index route at all stays silent. A Poetry or uv named source whose URL is the
public PyPI index is treated as plain PyPI and is scanned.

**uv `first-index` limit.** uv's default `first-index` strategy consults a non-default index
*before* PyPI, and a PyPI proxy declared without `default = true` is only an extra hop in the
chain. Such a dependency is reported like any other index route: the vulnerability-skip note
appears and `--fail-on unchecked` fails the run.

### Dependencies That Are Not Looked Up

Some settings say a package does not come from an index. Such a dependency gets no version list and
no advisories, from public PyPI or from a declared index:

- **`no-index`**: `--no-index` in a requirements file, or `no-index = true` under `[tool.uv]` or
  `[tool.uv.pip]`. A dependency bound to a named non-public index is still looked up there.
- **PDM package rules**: a package that the public source lists in `exclude_packages`, with no
  other source claiming it in `include_packages`, or one claimed by a `find_links` source. The
  `include_packages` and `exclude_packages` of a `[[tool.pdm.source]]` entry apply also when the
  entry has no `url` in the project because PDM's configuration supplies it.
- **`[tool.uv.sources]` without a single index**: `git`, `url`, `path` and `workspace` entries, and
  entries that name several indexes or mix kinds. A list whose entries all name the same declared
  index binds the dependency to it.

```toml
[project]
dependencies = ["requests>=2.31", "internal-lib"]

[tool.uv.sources]
internal-lib = { git = "https://git.example.com/team/internal-lib" }
```

Here `requests` is checked and `internal-lib` is not looked up.

**Poetry named sources**: a dependency declaring `source = "<name>"` (Poetry) or a
`[tool.uv.sources] <dep> = { index = "<name>" }` binding (uv) resolves directly
against that one named source, with no fallback to any other index — a deliberate,
single-hop route. A Poetry source with no `priority` key is treated as `primary`
(matching current Poetry documentation); `explicit`-priority Poetry sources and
`explicit = true` uv indexes are reachable only by name, never auto-included in the
extras chain.

**Authentication**: an index declared in a project file is queried without a login. A URL there
with a user name or password (`https://user:pass@…`) is rejected, and `.netrc` and `keyring` are
not read for it. To reach an index that needs a password, name it in your own settings; see
[Logins for your own index](../cli.md#operator-index-logins).

**HTML-only indexes.** Self-hosted indexes (devpi, Artifactory, Azure Artifacts) often serve only
the PEP 503 HTML Simple API, not the PEP 691 JSON one. Requests to a declared index send
`Accept: application/vnd.pypi.simple.v1+json, text/html;q=0.1`, and the format of the response is
detected from its body, so both kinds of index work. Yanked files (`data-yanked`) are honoured, and a project status declared through the PEP 792
`<meta name="pypi:project-status">` tag (with the optional `pypi:project-status-reason`) is honoured
too, so `deprecated`, `archived` and `quarantined` projects are reported as described in
[Deprecated, Archived, and Quarantined Projects](#deprecated-archived-and-quarantined-projects).
The public `pypi.org` lookup stays JSON-only. Files whose version strings are equal under PEP 440 are
listed as one version.

An HTML page counts as a package listing only when one of these holds:

- it lists at least one release file of the requested project;
- it carries the PEP 629 `<meta name="pypi:repository-version">` tag, in which case an empty
  listing is valid and resolution continues with the next index.

Any other HTML response, such as a single sign-on sign-in page or an unauthenticated landing page,
is a failed lookup. It halts the resolution chain: the package name is **not** passed on to the
next index or to `pypi.org`, which keeps private package names from leaking.

**Fail-closed on misconfiguration**: an explicit `--index-url`, Poetry
primary/named source, or uv `default`/named index that fails validation (not
`https`, malformed, or blocked by the reachability policy below) shows no version
data for every affected dependency — never a silent fallback to `pypi.org`. An
invalid `--extra-index-url`/supplemental/non-default entry, by contrast, is simply
dropped from the fallback chain (with a logged warning) rather than failing the
whole dependency closed, since an extra is additive/optional by definition — the
remaining valid hops (including the implicit `pypi.org` fallback, if applicable)
still serve the dependency.

An invalid or blocked uv `default = true` index is not an extra: it fails closed even when
valid extras are declared. Every dependency routed through the default chain is reported as
coming from an unverifiable custom registry, so version lookups stop for it (hover and inlay
hints show "not looked up"), the vulnerability scan is skipped, and `--fail-on unchecked` fails
the run. Dependencies bound to a named source are unaffected.

**Indexes that answer 403 for unknown packages.** Some indexes are plain S3-backed object stores
that return `403` instead of `404` for a package they do not host. The PyTorch CPU index
(`https://download.pytorch.org/whl/cpu`) is the common example. On a declared extra index or an
explicit primary, a `403` whose body holds the S3 `<Code>AccessDenied</Code>` error document in its
first 1 KiB is treated as "package not in this index", and the chain continues with the next hop.
The public `pypi.org` lookup never treats a `403` as a miss. Every other failure halts the chain
without falling through to `pypi.org`: any other `403` (empty body, a different body, or the marker
only after the first 1 KiB), `401`, 5xx responses, timeouts and transport errors.

**Residual risk for private S3 indexes.** S3 returns the same `AccessDenied` document when a bucket
policy (for example an IP or VPC condition) rejects the request, and `deps-lsp` cannot tell that
apart from "no such project". A private S3-backed index declared as `--extra-index-url` and
queried from outside its network (a developer off the VPN, say) therefore counts as a miss, and
with no explicit `--index-url` the package name is then sent to `pypi.org`. Do not declare such an
index as an extra: set it as the explicit `--index-url`, which replaces `pypi.org` instead of
leaving it as a later hop.

**Availability trade-off of the security fix above**: a genuine transport error
(timeout, 5xx, connection refused) on any hop — including a declared extra that
happens to be hop 0 in the no-explicit-primary case — halts resolution for that
dependency rather than silently falling through to the next hop. Applied to a file
with only `--extra-index-url` entries, an unreachable extra (a developer off the
corporate VPN, say) means every dependency in that file loses its version data,
including ordinary public ones with no relation to the private index. This is
intentional, not a bug: falling through on a transport failure would send every
affected package's name to `pypi.org` precisely when the private index is merely
unreachable — the same disclosure the resolution-order rule above exists to
prevent. A distinguishable log message ("extra index unreachable — resolution
halted, not falling back to pypi.org") accompanies this case so it can be told
apart from a genuinely missing package. The warning names the cause: a transport error, an HTTP
status error, or a response that is not a recognized index page.

**Reachability policy**: governed by the same `registries.workspace_registries`
setting documented in [Cargo](cargo.md#customprivate-registries), including its
[connect-time message](cargo.md#customprivate-registries) for a host that resolves to a blocked
address (a blocked index halts the chain with that message) — the same
`"public_only"`/`"off"`/`"all"` values, the same shared process-wide `HttpCache`
policy. Only *explicitly-declared* indexes (a primary, every extra, every named
source) are gated; the implicit `pypi.org` fallback used by the no-explicit-primary
case is never itself subject to this setting, since it is the same public-tier
client every plain dependency already uses. What this means in practice depends on
whether the file declares an explicit `--index-url` primary:

- **No explicit primary, extras only**: `workspace_registries = "off"` blocks
  every declared extra, and — since there is no implicit-fallback slot to lose —
  every plain dependency in the file degrades gracefully to resolving against
  `pypi.org` directly, exactly as if the file declared nothing at all.
- **An explicit `--index-url` primary**: an explicit primary *replaces* the
  default index rather than adding to it (FR-005(a)), so there is no implicit
  `pypi.org` hop to fall back to. If `off` blocks that primary, it fails closed
  (`CustomRegistry`, FR-006) and **every** dependency in the file loses version
  data — `off` does not silently degrade to public resolution here, unlike the
  extras-only case above.

**Known limitations**:
- Editing a file's index declarations does not take effect until it is next
  reparsed (edited, or the document reopened) — there is no dedicated file watcher
  for it yet.
- Index settings outside the manifest are queried only as described in
  [Your own package index](#your-own-package-index) and [Several indexes](#several-indexes).
- `-r`/`-c` include propagation is not implemented: a file included via `-r
  base.txt` does not inherit the includer's index declarations, and vice versa.
  An index declared in an included file is never queried (see
  [Indexes declared in other files](#indexes-declared-in-other-files)).
- Git, URL, path and workspace entries of `[tool.uv.sources]` are not read for their repository,
  revision or path; the dependency is only
  [left unchecked](#dependencies-that-are-not-looked-up).
- **Cosmetic limitation**: a plain dependency in an extras-only file is classified
  as resolved via the alternate-index chain at parse time, before the winning hop
  is actually known — if it ends up resolving via the implicit `pypi.org`
  fallback, its hover heading still omits the `pypi.org` project link (the same
  suppression a genuinely private dependency gets). No data-correctness impact.

## Indexes Declared in Other Files

Three kinds of file can declare an index without being the manifest you check:

- a requirements file included with `-r` or `-c`;
- the uv workspace root's `pyproject.toml`;
- `hatch.toml`, beside `pyproject.toml` or above it (and `[tool.hatch]` environment variables).

`deps-lsp` and `deps-cli` do not query an index declared there. They do stop asking public PyPI for
the names it can cover:

| The file declares | What happens to the manifest's dependencies |
|---|---|
| an extra index or `--find-links` | those with no declared source are not looked up |
| a replacement index, or `--no-index` | the same, and a chain that would reach `pypi.org` only as the implicit last resort is dropped |
| public PyPI only | nothing changes |

A dependency that is not looked up is reported as bound to a repository that cannot be queried,
including by `deps-cli check --fail-on unchecked`. So the members of a uv workspace whose root adds
an extra index are not checked against `pypi.org`. Declare the index in the manifest itself to have
it queried.

**When a file cannot be read**, such as a URL or `${VAR}` include, an unreadable included file, one
with an option that is not understood, or an unreadable or unparsable `hatch.toml` or `pyproject.toml`
above the project, the packages are still looked up as if it were not
there, and you get a note that names it:

```text
https://example.com/constraints.txt was not read, so an index it may name is ignored and PyPI packages were checked as without it
```

If your own settings already point away from public PyPI, the packages stay unchecked instead.
When those settings name [your own index](#your-own-package-index), the notice says what kept it
from being queried, once for each such file or include:

```text
${BASE}/constraints.txt was not read, so the PyPI index set by PIP_INDEX_URL is not queried and packages were not checked
```

An include that does not exist is ignored. `deps-mcp` reports unread files of a manifest as
[`index_source_unread` coverage notices](../mcp.md#coverage-notices).

## Your Own Package Index

If your company serves packages from a mirror such as devpi or Artifactory, you probably point pip or
uv at it outside the project. When all your settings do is replace public PyPI with it, `deps-cli`
and `deps-lsp` ask your index for versions, and never public PyPI. In `deps-mcp`, only
[`resolve_latest`](../mcp.md#your-own-index) asks your index; `check_manifest` keeps reporting these
packages as unchecked.

```bash
PIP_INDEX_URL=https://pypi.corp.example/simple deps-cli check requirements.txt
```

The editor integration reads the environment of the `deps-lsp` process.

**Settings that qualify**, and the manifests each one moves to your index:

| Setting | `pyproject.toml` | requirements files | `Pipfile` |
|---|---|---|---|
| `PIP_INDEX_URL`, `UV_INDEX_URL`, `UV_DEFAULT_INDEX` (also written `name=url`) | yes | yes | yes |
| `index-url` under `[global]` in your user or machine-wide `pip.conf`, or the file `PIP_CONFIG_FILE` names | yes | yes | yes |
| your user or `/etc` `uv.toml`, or the file `UV_CONFIG_FILE` names | yes | yes | no |
| `PDM_PYPI_URL`, or `pypi.url` in your user PDM configuration | yes | no | no |
| `PIPENV_PYPI_MIRROR` | no | no | yes |

A `uv.toml` qualifies with `index-url`, or with a single `[[index]]` that has `default = true` and
nothing beside `name` and `url`. The machine-wide `pip.conf` files are `/etc/pip.conf`,
`/etc/xdg/pip/pip.conf` and `/Library/Application Support/pip/pip.conf`. On Windows the `/etc` files never
name your index, although an index in them still keeps packages unchecked.

As in pip and uv, a default index of higher precedence that is public PyPI cancels a lower one: a
variable such as `PIP_INDEX_URL` or `UV_DEFAULT_INDEX` cancels the `index-url` of your user and
machine-wide files, and your user file cancels the machine-wide one. Extra indexes, command sections
such as `[install]` and project files cancel nothing.

All of them that are set must name the same URL. A setting that holds the public PyPI URL is ignored.
A variable that names a file must hold an absolute path to a file outside the project and its
repository. `XDG_CONFIG_HOME` and `APPDATA` paths inside the repository are not used either.

**The URL** must use `https` and must not contain a query, a fragment or `$`. Loopback, link-local
and cloud-metadata addresses are refused. A user name and password in it are used as the login.

**Everything else keeps the packages unchecked**, with a
[notice](../cli.md#operator-registry-settings) naming a setting:

- two different URLs, or a URL that breaks the rules above;
- `PIP_PYPI_URL`, `UV_PROXY_INDEX*`, the `*_NO_INDEX` and `*_FIND_LINKS` variables, or constraint
  and requirement variables that reroute;
- extra indexes that cannot be [searched](#several-indexes), or other source settings in any
  configuration file;
- an index in a virtual environment's `pip.conf`, in `ProgramData`, or in a project's `uv.toml` or
  `pdm.toml`;
- a `pip.conf` that pip cannot parse.

**Your index replaces only the default.** A dependency moves to it only when the manifest says
nothing about where it comes from. `PIPENV_PYPI_MIRROR` also replaces a `Pipfile` source that is
public PyPI. A dependency stays unchecked when:

- the file declares any index, public PyPI included, or `--no-index`, `--find-links` or a similar
  option (a `Pipfile` with a `[[source]]` is such a file, except as above);
- `[tool.uv.sources]` has an entry for it, or `[tool.uv.pip]` sets sources;
- a file included with `-r` or `-c` declares an index or a similar option, or is not read: included
  files are read up to 4 MiB in all, and a file on a network share is never opened;
- the uv workspace root declares an index, sets sources under `[tool.uv.pip]` or binds the
  dependency in `[tool.uv.sources]`;
- a Hatch `env-vars` table in `pyproject.toml` or `hatch.toml` sets an index variable.

Each of these also applies when the file cannot be read. None of them makes `deps-lsp` or `deps-cli` query the index that is named there.

A dependency whose declared source never reaches public PyPI is looked up there, as before.

**Logins.** An index that needs a password is sent the one from the URL, your uv or PDM settings,
netrc or `keyring`; see [Logins for your own index](../cli.md#operator-index-logins). A redirect away
from your index's origin is refused. An index that refuses access or returns nothing produces a
notice, and there is no fallback to public PyPI.

**Vulnerabilities are not checked.** Your index cannot be verified as a mirror of PyPI, so names are
not sent to OSV or deps.dev, and `deps-cli check --fail-on unchecked` fails on these dependencies.

**Lock files.** `deps-cli update --lockfile regenerate` starts no lock tool when a package it updates
comes from your index; see
[Regenerating the lockfile](../cli.md#regenerating-the-lockfile---lockfile-regenerate). uv writes the
full index URL into `uv.lock`, so keep tokens out of the URL path.

## Several Indexes

Suppose public packages come from PyPI and your internal ones from a company index that your
settings add beside it:

```bash
PIP_EXTRA_INDEX_URL=https://pypi.corp.example/simple deps-cli check requirements.txt
```

`deps-cli` and `deps-lsp` search both, the way the tool that reads the setting would. `deps-mcp`
does not search: it reports these packages as unchecked, and `resolve_latest` does not ask these
indexes.

| Tool | Indexes searched | How |
|---|---|---|
| pip | `index-url` and every `extra-index-url` (`PIP_EXTRA_INDEX_URL`, or `[global]` in your `pip.conf`); for each key, the highest level that sets it wins | all are asked and their versions combined |
| uv | `UV_INDEX`, `[[index]]`, `UV_EXTRA_INDEX_URL` and `extra-index-url` from your settings; the default index last | one after another; the first that answers wins |
| PDM | `pypi.url` and every `pypi.<name>.url` in your configuration | all are asked and their versions combined |

Public PyPI is searched too, unless a default index replaces it and no extra entry lists it again.
Which manifests move follows the [settings table](#your-own-package-index), and the rules for URLs
and [logins](../cli.md#operator-index-logins) apply to every index.

**pip and PDM.** The highest version over all indexes wins. A version on several indexes is listed
once, and is yanked only if every one yanks it. An index that answers `404`, or an S3
`AccessDenied` `403`, does not have the package.

> [!IMPORTANT]
> Any other failure of any index fails the lookup, with no versions. pip and PDM skip such an index
> and carry on. While your private index is unreachable (off the VPN, say), the public packages of
> the project are not checked either.

**uv.** The next index is asked only when the previous one answers `404` and its login was found or
is known not to exist (a `403` from `download.pytorch.org` counts too). An empty package page is an
answer. Everything else ends the lookup: `401`, other `403`s, server errors, timeouts, redirects to
another origin, unreadable pages, or a login that cannot be read.

An `[[index]]` may set `name`, `url`, `default`, `explicit`, `authenticate`, `publish-url`,
`cache-control` and `format = "simple"`. An `explicit = true` index is not searched.

**The packages stay unchecked**, with a notice, when:

- two tools disagree: their indexes, order or way of searching differ (pip and uv extra indexes set
  at once always do), or one names a single index and another a search;
- there are more than 8 indexes of your own, or one URL has two logins;
- an index comes from a file that is not yours, such as a project file;
- for uv, public PyPI is listed before another index, `UV_PROXY_INDEX*` is set, `index-strategy` is
  not `first-index`, or an `[[index]]` has any other key or value;
- for PDM, the project sets `respect-source-order = true`, a stored index has keys other than `url`,
  `username`, `password` and `type = "index"`, or `pypi.ignore_stored_index = true` is set while your
  configuration names an index;
- for pip, two files of the same level set different `extra-index-url` values.

A manifest that declares an index of its own keeps using it. As with a single index, searched
packages are not sent to OSV or deps.dev, and `update --lockfile regenerate` starts no lock tool for
them.

## uv's Release-Age Window (`exclude-newer`)

uv can ignore releases newer than a configured age or instant. deps-lsp reads the same settings
from the repository's `uv.toml` and `[tool.uv]` tables and treats a `latest` inside it the same
way as Cargo's `min-publish-age`: it explains the hold and moves to the newest eligible version,
see [Release-Age Holds](../cross-ecosystem/version-diagnostics.md#release-age-holds).

```toml
# pyproject.toml ([tool.uv]) or uv.toml (top level)
exclude-newer = "7 days"                        # relative window
# exclude-newer = "2026-01-01T00:00:00Z"        # fixed cutoff: later files are held indefinitely
exclude-newer-package = { requests = "2026-01-01T00:00:00Z", urllib3 = false }
```

- **Values:** a friendly span (`<integer> <unit>` with seconds, minutes, hours, days or weeks), a
  single-term ISO 8601 duration (`P2D`, `PT48H`, `P1W`) or an RFC 3339 timestamp. Calendar units
  (`1 month`, `P1M`), date-only values, signs, fractions and anything else are ignored with one
  logged warning per file. `0` and, for a package, `false` turn the window off.
- **Which file:** as in uv, only the nearest directory (the manifest's, then its parents) holding a
  `uv.toml` or a `pyproject.toml` with a `[tool.uv]` table is read; in that directory `uv.toml`
  wins and `[tool.uv]` is ignored. Nothing is merged with a farther directory. Inside the file a
  package entry in `exclude-newer-package` (names compared PEP 503-normalized) beats the global
  `exclude-newer`. An invalid value counts as absent.
- **Index-level windows:** `exclude-newer` under `[[tool.uv.index]]` (or `[[index]]` in
  `uv.toml`) applies to dependencies pinned to that index through `[tool.uv.sources]`, and to
  unpinned ones when the file's only non-explicit index is `default = true`; `false` turns it off.
  Precedence: package entry, then index, then global. An index-level `exclude-newer-package` is not
  read.
- **Workspaces:** a project that is a member of a workspace declared by a parent
  `pyproject.toml` (`[tool.uv.workspace]` `members` globs matched, `exclude` globs not) reads that
  root's file, and its own `[tool.uv]` is ignored, as in uv. A project outside the members keeps
  its own nearest file.
- **Scope and limits:** the search walks up from the manifest directory (depth-capped) and stops
  at your home directory, so your home directory's config and anything above it, and `UV_*`
  environment variables, are **ignored**. Only `pyproject.toml` documents get a window; `requirements.txt`, `Pipfile` and
  direct-URL, git or path dependencies do not. The hold is judged per version against its latest file upload
  time, so deps-lsp may report a hold that uv does not apply to a given file.
- Set `freshness.honor_native_cooldown` to `false` to ignore the window entirely.

## Environment Markers (PEP 508)

When a Python dependency is gated by an environment marker (e.g., `numpy>=1.24; python_version>='3.9'`), the hover popup displays:
```
Active when: python_version >= '3.9'
```
This helps you understand when conditional dependencies apply. Markers are shown for dependencies in `pyproject.toml` (PEP 621), Poetry `[tool.poetry.dependencies]` tables, and both PEP 621 requirement strings and Poetry string-form suffixes.

## `requirements.txt` / `constraints.txt`

Files matching `requirements*.txt`, `*-requirements.txt`, `*.requirements.txt`, or `constraints*.txt` — or any `.txt` file directly inside a directory literally named `requirements/` (e.g. `requirements/base.txt`, `requirements/dev.txt`) — are routed to the PyPI ecosystem and parsed line-by-line (pip's requirements file format), reusing the same PEP 508 machinery as `pyproject.toml` — hover, diagnostics, markers and extras render identically across both. Comments, blank lines, `\`-continuations (joined as pip joins them, wherever the line is split), per-requirement options (`--hash=...`), and recognized pip options (`-r`, `-c`, `-e`, `--index-url`, `--pre`, etc.) are handled; a `-r`/`-c`/`--requirement`/`--constraint` target is surfaced as a clickable `documentLink` resolved relative to the containing file's directory (ctrl/cmd-click to open it — its own dependencies are still checked only once it's open, not transitively from the referencing file). A pinned dependency (`django==5.0.1`) keeps its `==` pin on "update version" instead of widening to a range. Because neither the filename-pattern routing nor the `requirements/` directory convention is a fixed name, a non-manifest file that happens to match (e.g. a `product-requirements.txt` prose document, or a requirements-engineering docs file under an unrelated `requirements/` folder) is detected via a content heuristic and produces no hover/diagnostics/network requests — a file matched only via the `requirements/` directory convention requires a stronger signal (a recognized pip option, or a dependency with a version/URL) than a basename match does, since directory-name routing alone is weaker evidence that the file is really a Python manifest.

### Hash-pinned requirements

```text
requests==2.31.0 \
    --hash=sha256:<digest>
```

A requirement with `--hash` is checked and reported as outdated or vulnerable like any other, but
it is never rewritten: new hashes cannot be computed. Code actions leave it alone, and
`deps-cli update` (also with `--security-only`) lists it as `skipped`.
Update it by hand or with the tool that generated the file.

Updates to other requirements keep your spacing and parentheses: `requests (>= 2.0)` stays in that
shape.

## Package-Name Completion

Package-name completion (issue #419) serves unranked, alphabetically-sorted prefix
matches from an in-memory index of PyPI's full Simple API project list (~882k names,
no popularity ranking) — the same approach PyCharm's PyPI completion uses, since PyPI
removed its XML-RPC search API and offers no first-party ranked search. The index is
built lazily (on the first completion request in a Python manifest) and once per
process, not refreshed on a timer.

Nothing is suggested when your project or settings send the typed name elsewhere; see
[Package-Name Completion](../cross-ecosystem/conventions.md#package-name-completion).

Two behaviors worth knowing:
- **Completions insert the PEP 503 normalized spelling**, not the project's display
  spelling — `Django` is offered (and inserted) as `django`, `Zope.Interface` as
  `zope-interface`. This matches what `pip install` and both `poetry.lock`/`uv.lock`
  already normalize to.
- **Matching is prefix-only against the package name**, not a project's import name
  or description — typing `yaml` will not surface `pyyaml`, `sklearn` will not
  surface `scikit-learn`, and `bs4` will not surface `beautifulsoup4`. This is a
  known, common PyPI-specific expectation gap; a substring/import-name-aware search
  is tracked as a possible follow-up, not implemented here.

Because the index is capped and alphabetically sorted rather than ranked, the LSP
response for a package-name completion request sets `isIncomplete: true` so editors
re-query as the user keeps typing (`resolves #427`). This is scoped to the
package-name search itself — other completions in a Python manifest (versions,
comments, `[build-system]` positions) report `isIncomplete: false` like every other
ecosystem, since their result sets are already exhaustive.
