# MCP Server (deps-mcp)

A coding agent that adds or bumps a dependency tends to guess the version from memory.
`deps-mcp` gives it the same answers you see in your editor: it is a
[Model Context Protocol](https://modelcontextprotocol.io) (MCP) server, a local process an AI
client starts and calls tools on. It speaks MCP over stdio and runs on the same engine as
`deps-lsp` and [`deps-cli`](cli.md).

All five tools are read-only. `suggest_update` returns the edit; your agent or you apply it.

## Install

```bash
cargo install deps-mcp
```

Or download `deps-mcp-<target>.tar.gz` (Linux, macOS) or `deps-mcp-<target>.zip` (Windows) from
[GitHub Releases](https://github.com/bug-ops/deps-lsp/releases/latest) and put the binary on your
`PATH`. Each archive ships with a SHA256 checksum and a Sigstore signature; see
[Verifying Release Artifacts](https://github.com/bug-ops/deps-lsp/blob/main/SECURITY.md#verifying-release-artifacts).

## Connect your client

The server reads only one directory, the **workspace root**. It is `--workspace-root`, or the
directory the client starts the server in when you omit the flag. The root must be an existing
directory other than the filesystem root or your home directory; otherwise the server exits at
startup.

**Claude Code**, from your project directory:

```bash
claude mcp add deps -- deps-mcp
```

**VS Code** (`.vscode/mcp.json`):

```json
{
  "servers": {
    "deps": {
      "type": "stdio",
      "command": "deps-mcp",
      "args": ["--workspace-root", "${workspaceFolder}"]
    }
  }
}
```

**Claude Desktop, Cursor and other clients** that use an `mcpServers` object. Pass an absolute
path, because these clients do not necessarily start the server in your project:

```json
{
  "mcpServers": {
    "deps": {
      "command": "deps-mcp",
      "args": ["--workspace-root", "/absolute/path/to/project"]
    }
  }
}
```

Then ask your agent something like "Are any dependencies in Cargo.toml vulnerable?".

## The five tools

### check_manifest

Checks every dependency of one manifest.

```json
{ "source": { "path": "Cargo.toml" } }
```

The result (shortened) for a manifest that declares `time = "=0.1.43"`:

```json
{
  "manifest": "Cargo.toml",
  "ecosystem": "cargo",
  "dependencies": [
    {
      "name": "time",
      "requirement": "=0.1.43",
      "in_use": "0.1.43",
      "latest": "0.3.55",
      "latest_satisfying": { "status": "listed", "version": "0.1.43" },
      "licenses": ["Apache-2.0 OR MIT"],
      "trust": { "scorecard": { "score": 4.6, "self_reported": true }, "provenance": "none" },
      "findings": ["vulnerable", "vulnerable", "outdated"]
    }
  ],
  "summary": { "outdated": 1, "vulnerable": 2 },
  "coverage": { "registry_unreachable": false, "osv_unchecked": 0, "latest_satisfying_unresolved": 0, "anchor": "file" }
}
```

The full response also has a `findings` array with a severity, a message and a zero-based range
for each finding.

> **Important:** Read `coverage` before you treat a result as clean. It reports what could not be
> checked: unreachable registries, dependencies without a vulnerability lookup, missing lock data,
> missing license data, missing trust signals, and truncation.

- `osv_unchecked` counts dependencies that were not looked up on OSV.dev. When vulnerability
  scanning does not run (for example offline), it counts all of them.
- `latest_satisfying_unresolved` counts dependencies whose `latest_satisfying` is `unmodellable`.

#### Coverage notices

A top-level `coverage_notices` array appears when something made a whole group of checks partial.
`check_manifest` and `resolve_latest` report it, and so does `suggest_update` for the Go module list.

```json
"coverage_notices": [{ "kind": "operator_routing", "setting": "PIP_INDEX_URL" }]
```

| `kind` | Meaning |
| ------ | ------- |
| `operator_routing` | One of your own settings can send packages of this manifest to another source, so they were not checked against public registries. `setting` names the variable or kind of file, never its value. See [operator settings](cli.md#operator-registry-settings) |
| `index_source_unread` | A file or include that may name a PyPI index was not read, and packages were looked up on the public registry as if it named none. One notice per name in `source`. See [indexes declared in other files](ecosystems/pypi.md#indexes-declared-in-other-files) |
| `index_sources_omitted` | At most 20 `index_source_unread` notices are listed; `count` says how many more there are |
| `go_module_index_unavailable` | The Go module list behind [letter-case matching](ecosystems/go.md#vulnerability-matching) could not be read from your `DEPS_OSV_BASE_URL` endpoint |

`index_source_unread` appears only when no setting of yours reroutes PyPI (otherwise you get
`operator_routing`). `source` is the include as written, with credentials redacted, or the file,
written from the workspace root. A path outside the workspace is shown as
`<outside workspace>/<file name>`, and an include written in a file outside it only as
`<outside workspace>`. For [unsaved text](#checking-unsaved-text), sources outside the workspace
get no notice:

```json
"coverage_notices": [{ "kind": "index_source_unread", "source": "${BASE}/constraints.txt" }]
```

`licenses` comes from the registry. Where the registry declares none, the server uses what deps.dev
reports for the version in use. An empty list means "unknown", not "unlicensed".

`latest_satisfying` is the newest listed, non-yanked version that the requirement admits:

| Value | Meaning |
| ----- | ------- |
| `{"status": "listed", "version": "..."}` | This version satisfies the requirement |
| `{"status": "none"}` | No listed version satisfies it |
| `{"status": "unmodellable"}` | The requirement cannot be answered from a version list, for example because it holds an unresolved placeholder or variable, or is a `go.mod` query such as a branch name, a commit or `latest` |

The field is absent when there is nothing to evaluate, such as a dependency without a requirement,
without version data, or from a path or git source.

The pick is not newer than `latest`, unless the requirement only admits versions ahead of it or
`latest` is not in the version list. A prerelease other than `latest` itself is offered only to a
dependency already on a prerelease line: its in-use version or requirement names a prerelease,
`latest` is one, or the ecosystem's syntax opts in (such as a Composer stability flag).

A NuGet floating prerelease requirement (`*-*`, `13.0.*-*`, `13.0.5-*`, `13.0.5-beta*`) is the exception: the
pick is the newest version it admits, prerelease or not, even above `latest`.

One call returns at most 5000 dependencies (`coverage.truncated_at` says when it stops there).
OpenSSF Scorecard and provenance signals from deps.dev are fetched for at most 50 public packages
per call. There is no pagination, so a very large manifest can exceed your client's output limit.

#### Checking unsaved text

Pass the content instead of a path, to check a manifest before it is written:

```json
{ "source": { "text": "{\"dependencies\":{\"react\":\"^17.0.0\"}}", "virtual_path": "package.json" } }
```

`virtual_path` is a relative name that says which manifest format the text is. No file is read
through it. Unsaved text has no lock data or workspace inheritance, and `coverage.anchor` is
`"none"`.

For `cargo`, `go`, `bundler`, `dart`, `maven`, `composer` and `swift`, an `ecosystem` field can
replace `virtual_path`. The other ecosystems have several manifest formats and need
`virtual_path`, for example `package.json`, `requirements.txt`, `build.gradle.kts`,
`project.csproj` or `.github/workflows/ci.yml`.

### resolve_latest

Answers "which version should I declare?" for one package.

```json
{ "ecosystem": "cargo", "package": "serde", "requirement": "^1.0" }
```

Add `path`, a manifest in the workspace of the same ecosystem, to judge the name by that
subproject's configuration:

```json
{ "ecosystem": "npm", "package": "lodash", "path": "packages/web/package.json" }
```

The package does not have to be declared there. A private declaration in that manifest, or in the
workspace root it inherits from, wins.

```json
{
  "latest": "1.0.230",
  "latest_published_at": "2026-12-08T22:29:31Z",
  "latest_satisfying": "1.0.230",
  "yanked_latest": false,
  "cooldown": "cleared",
  "latest_advisories": { "status": "clean" },
  "latest_satisfying_advisories": { "status": "clean" }
}
```

`package` is the name as the registry knows it, such as `group:artifact` for Maven or `owner/repo`
for GitHub Actions. A GitLab CI/CD component is `[host/]group/project/component`: a first segment
that contains a dot is the host, and `gitlab.com` is assumed otherwise. The host must be
`gitlab.com` or the instance you set as `registries.gitlab_instance_host` in a `--config` file;
any other host fails as `invalid_package_name`. Text that is not a version
requirement of the ecosystem, such as a sentence, fails as `invalid_input`.

Here `latest_satisfying` is a plain string, not an object. It follows the same prerelease rule as
in `check_manifest`, and is absent when you pass no `requirement` or no version is found. Where the
version list cannot answer the requirement, the server asks the registry. The Go module proxy does not
select by requirement, so for a `go` requirement such as a pseudo-version the field is omitted.
`cooldown` says whether the
[release-age hold](cross-ecosystem/version-diagnostics.md#release-age-holds) applies to `latest`.

This tool asks the ecosystem's default public registry (mirrors you configure, such as `GOPROXY`,
still apply). A name that your project or settings send elsewhere is not sent to the public
registry; see [private names](#private-names). The server asks an [index of your own](#your-own-index)
where it can tell that one serves the package, and fails as `private_source` otherwise. Go modules
follow your Go settings:

- A Go module that matches `GOPRIVATE`, `GONOPROXY` or `GONOSUMDB` is never sent to
  `proxy.golang.org`.
- A module that matches one of those patterns is looked up only through a `GOPROXY` chain that has
  no `proxy.golang.org` hop, not even as a fallback.
- Other modules use your chain as [Go's routing
  rules](ecosystems/go.md#goproxygoprivate-support) describe.
- A module that Go would fetch directly, or any module with `GOPROXY=off`, is not looked up, and
  the call fails as `registry_unavailable`.

The server checks the versions it picks against OSV.dev. `latest_advisories` is the verdict on
`latest`, and `latest_satisfying_advisories` the verdict on `latest_satisfying`, present only
when that field is.

| Verdict | Meaning |
| ------- | ------- |
| `{"status": "clean"}` | OSV.dev reports no advisory for this version |
| `{"status": "vulnerable", "advisory_ids": [...], "total_advisories": N}` | `N` advisories affect it; look up the listed ids with `explain_advisory` |
| `{"status": "unchecked", "reason": "..."}` | No verdict: you are offline, scanning is off, the ecosystem or name is not covered, or the query did not complete |

`total_advisories` counts every advisory that affects the version. `advisory_ids` can be shorter, or
even empty: at most 50 advisory records are fetched, and a record that cannot be fetched is left out.
A `vulnerable` verdict with fewer ids than `total_advisories` means the list is incomplete.

A `vulnerable` verdict carries `"total_is_lower_bound": true` when part of the scan did not answer,
so more advisories may exist than `total_advisories` counts. The field is absent otherwise.

Only `clean` states that no advisory is known. `reason` takes the values that
[`suggest_update`](#suggest_update) lists for `unchecked`, or `advisory_unavailable`. A missing
verdict does not fail the call, and a vulnerable pick is reported as is: no unaffected version is
suggested in its place.

#### Your own index

Suppose your company serves packages from a mirror, and `PIP_INDEX_URL` in the server's
environment points at it. `resolve_latest` asks that mirror instead of failing:

```json
{ "ecosystem": "pypi", "package": "acme-client" }
```

The arguments and the result fields are the same as for a public package, and neither shows the
address. No argument selects a registry: only your own configuration does.

| Ecosystem | When your index is asked |
| --------- | ------------------------ |
| PyPI | A setting that applies to every kind of manifest names [your index](ecosystems/pypi.md#your-own-package-index): `PIP_INDEX_URL`, `UV_INDEX_URL`, `UV_DEFAULT_INDEX` or a `pip.conf`. A `uv.toml`, PDM or Pipenv setting alone does not count |
| Dart | [`PUB_HOSTED_URL`](ecosystems/dart.md#your-own-mirror) |
| Composer | Your global [`config.json`](ecosystems/composer.md#your-own-mirror) |
| Bundler | A [mirror for rubygems.org](ecosystems/bundler.md#your-own-mirror) |
| Maven | A [`settings.xml` mirror or `MAVEN_REPO_CENTRAL`](ecosystems/maven-gradle.md#your-own-mirror). Google groups such as `androidx.*` only through a `*` or `external:*` mirror |
| Cargo | Only with `path`, for a crate that manifest declares from a [registry of your own configuration](ecosystems/cargo.md#lookups-from-deps-mcp) |
| Go, GitLab CI/CD | As before: your `GOPROXY` and `GOPRIVATE` settings, and your configured GitLab instance |
| npm, Deno, NuGet, Gradle, Swift, GitHub Actions, pre-commit | Never: the call fails as `private_source` |

For PyPI, Dart, Composer, Bundler and Maven, `path` is optional. Your index is asked only if the
project files leave the package at its default source. Every declaration of the package in the
manifest of `path`, or in the workspace root manifests, must lead to that index. A project that
declares the package from a source of its own, a manifest that cannot be read, or a PyPI include
that is not read, gives `private_source`.

- Requests are anonymous. No token or [login](cli.md#operator-index-logins) is read or sent, so an
  index URL with a user name or password gives `private_source`.
- A setting that names [several indexes](ecosystems/pypi.md#several-indexes) gives `private_source`,
  and `DEPS_LSP_GRADLE_MIRROR` is not queried.
- A missing package fails as `package_not_found`, except at a Bundler mirror, where a 404 fails as
  `registry_unavailable`. A refusal, a server error or a redirect to
  another origin fails as `registry_unavailable`. The server never falls back to the public registry.
- The name is not sent to OSV.dev or deps.dev, so the advisory verdicts are `unchecked` with
  `private_source`, never `clean`.

`check_manifest`, `suggest_update` and `library_docs` do not ask your index.

### suggest_update

Plans the edit that updates one package in a manifest, the same plan as
`deps-cli update --package <name> --dry-run`.

```json
{ "path": "Cargo.toml", "package": "time", "mode": "security" }
```

```json
{
  "up_to_date": false,
  "updates": [
    {
      "outcome": "applied",
      "target": "0.2.23",
      "range": { "start": { "line": 7, "character": 8 }, "end": { "line": 7, "character": 15 } },
      "current_text": "=0.1.43",
      "new_text": "=0.2.23",
      "advisory_ids": ["GHSA-wcg3-cvx6-7396", "RUSTSEC-2020-0071"]
    }
  ],
  "target_probes_unanswered": 0,
  "latest_osv_unchecked": false
}
```

`mode` is `latest` (default) or `security`, which only moves off a vulnerable version. `applied`
describes a planned edit, not a written one. Lines are zero-based and columns count UTF-16 code
units. Other outcomes are `applied_via_lockfile`, `requires_lockfile_update`, `skipped` and
`unfixable`. `skipped` and `unfixable` carry a `reason`; `skipped` and `requires_lockfile_update`
also name the `target` version when there is one.

`up_to_date: true` means `updates` is empty and every declaration of the package was judged.
`latest_osv_unchecked` is `true` when the latest version was not checked against OSV.dev, which is
always the case with vulnerability scanning off.

When a package cannot be judged, the call succeeds with `up_to_date: false` and an `unchecked`
reason. Retrying the same call does not help: change the declaration or the server's settings.
When other declarations of the package do have updates, `unchecked` appears next to them.

| `unchecked` | Why |
| ----------- | --- |
| `unresolved_requirement` | The requirement holds a placeholder or property that nothing resolves, or is a query no version list answers (a `go.mod` branch, commit, `latest` or `>=` comparison) |
| `templated_name` | The package name is a template |
| `non_registry_source` | A path, git or similar source that no registry versions |
| `private_source` | `security` mode: a private or unverified registry or repository source |
| `no_concrete_version` | `security` mode: no lock file or exact pin names the version in use |
| `unsupported_ecosystem` | `security` mode: OSV.dev does not cover the ecosystem or name |
| `scan_incomplete` | `security` mode: the advisory scan cannot cover this declaration |
| `not_looked_up` | No version lookup was made for this declaration |
| `no_requirement` | `latest` mode: the declaration states no version requirement |
| `pinned_by_directive` | `latest` mode: a directive such as `replace` in `go.mod` selects the version |
| `no_update_planned` | `latest` mode: newer versions exist, but no edit could be planned |
| `offline` | You are offline, and there is no cached version data or, in `security` mode, no scan |
| `scan_disabled` | `security` mode: vulnerability scanning is turned off |

A failure that may pass is an error instead, when there is no edit to report:

- `registry_unavailable`: no version data was obtained for the package.
- `package_not_found`: the registry has no such package.
- `advisory_unavailable`: in `security` mode, the package could not be checked against OSV.dev.
- `latest_check_failed`: the OSV.dev check of the latest version could not be completed.

If one declaration fails this way while another has an update, the call succeeds and the failure
is reported as the `unchecked` value of the same name (`registry_unavailable`,
`package_not_found` or `advisory_unavailable`).

### explain_advisory

Describes one OSV.dev advisory: summary, aliases, CVSS vector, and the fixed versions per affected
package.

```json
{ "id": "RUSTSEC-2020-0071" }
```

A `withdrawn` date in the result means OSV.dev has withdrawn the advisory and it no longer applies.
When you are offline, this tool fails as `advisory_unavailable`.

Each affected package has a `severity`: `critical`, `high`, `medium`, `low`, `unknown`,
`malicious` or `informational`. A trust signal's `provenance` in `check_manifest` is `verified`,
`unverified` or `none`. Both are enumerations in the tool's output schema.

### library_docs

Gives your agent the documentation of the release your project actually uses, instead of what it
remembers about some other version.

```json
{ "ecosystem": "cargo", "package": "serde", "version": "1.0.210" }
```

The result (content shortened):

```json
{
  "ecosystem": "cargo",
  "package": "serde",
  "requested": "1.0.210",
  "served": "1.0.210",
  "method": "explicit",
  "exactness": "release",
  "format": "html",
  "availability": "available",
  "source_url": "https://static.crates.io/readmes/serde/serde-1.0.210.html",
  "retrieved_at": "2026-12-17T17:09:13Z",
  "yanked": false,
  "sections_total": 3,
  "untrusted": {
    "description": "A generic serialization/deserialization framework",
    "links": {
      "documentation": "https://docs.rs/serde",
      "repository": "https://github.com/serde-rs/serde",
      "homepage": "https://serde.rs/"
    },
    "sections": [
      { "id": 1, "title": "" },
      { "id": 2, "title": "Serde in action" },
      { "id": 3, "title": "Getting help" }
    ],
    "content": "Serde is a framework for serializing and deserializing Rust data structures ..."
  }
}
```

| Argument | Meaning |
| -------- | ------- |
| `package` | Required. Named as for [`resolve_latest`](#resolve_latest) |
| `ecosystem` | Required when there is no `path` |
| `path` | A manifest in the workspace. The version it locks or requires is documented |
| `version` | Documents this version, whatever the manifest says |
| `section` | The `next` of an earlier answer to the same request |

#### Which version you get

`method` says how the version was chosen:

| `method` | The version |
| -------- | ----------- |
| `explicit` | Your `version`. `locked` also reports the version in use when the manifest names one |
| `lockfile` | The version in the lock file |
| `requirement` | The newest listed version the declared requirement admits, or an exact pin |
| `latest` | The latest version, when there is no `path` or the declaration has no requirement |

The tool does not guess between versions. It fails as `version_ambiguous` when the project uses
several, and as `version_unselectable` when no version can be matched to the requirement, or an
inherited Cargo dependency cannot be resolved from the workspace root manifest. Pass `version` in
either case.

Without a `version`, a NuGet package can also fail as `version_unselectable`: every release is
unlisted, or no listed one is found within the request limit. Passing `version` works in both cases.

A `version` that cannot be one, for example with spaces or `..`, fails as
`invalid_input`.

#### What each ecosystem publishes

| Ecosystem | Answer |
| --------- | ------ |
| Cargo, PyPI, Go, NuGet, Deno `jsr:` packages | The README of that release, with metadata and links |
| npm, and Deno `npm:` packages | Metadata of that release, with the package-wide README (`exactness: package_level`) |
| Dart, Bundler, Composer, Maven, Gradle | Description and links only |
| Swift, GitHub Actions, GitLab CI/CD, pre-commit | A repository link only |

`availability` states what you got:

| `availability` | Meaning |
| -------------- | ------- |
| `available` | A README. Check `note` if `content` is missing |
| `links_only` | The source publishes metadata and links, not a README |
| `not_published` | This release has no README |
| `unsupported` | There is no documentation source for the ecosystem |
| `private_source` | The server did not send the name to a public host, because the package is private or its source cannot be determined. See [private names](#private-names) |

##### Private names

`resolve_latest` and `library_docs` send a name to a public registry only when nothing the server
reads routes it elsewhere. Otherwise `library_docs` answers `availability: private_source`, and
`resolve_latest` fails as `private_source` unless it can ask [your own index](#your-own-index). This covers private and alternate registries, private
feeds, path and git dependencies, and Go modules that your `GOPRIVATE` or `GOPROXY` settings keep
from public services.

> **Important:** A corporate mirror counts as a redirect. If `pip.conf`, `.npmrc`,
> `settings.xml` or a similar file points the default registry at a mirror, `library_docs` answers
> `private_source` for public packages of that ecosystem too, and so does `resolve_latest` unless
> it can [ask the mirror](#your-own-index).

The server reads both project files and your own settings:

| Ecosystem | What can route a name elsewhere |
| --------- | ------------------------------- |
| Cargo | `.cargo/config.toml` above the project and in your Cargo home, `CARGO_SOURCE_*`, `CARGO_REGISTRIES_CRATES_IO_INDEX`, `[patch]` and `[replace]` |
| npm, Deno | The npm, Yarn, pnpm and Bun registry settings, in files and environment variables; `JSR_URL` for `jsr:` packages |
| PyPI | pip, uv, PDM and Poetry index settings in manifests, configuration files and environment variables, including `no-index`, PDM package rules and [non-index `[tool.uv.sources]` entries](ecosystems/pypi.md#dependencies-that-are-not-looked-up) |
| Bundler | `source` in the Gemfile, mirrors in `.bundle/config` and `BUNDLE_MIRROR__*` |
| Dart | `PUB_HOSTED_URL` |
| Composer | `repositories` in `composer.json` and in the `config.json` of your Composer home |
| NuGet | `NuGet.Config` sources, source mapping and `fallbackPackageFolders`; restore properties and import hooks such as `DirectoryPackagesPropsPath` in MSBuild files and environment variables; `MSBuild.rsp`, `Directory.Build.rsp`, `Directory.Solution.targets` and the `<project>.*.props` and `.targets` files of the extensions directory |
| Maven | Repositories in the project and its parent POMs; mirrors and repositories in `settings.xml`; launcher options and `mavenrc` scripts that select another settings file or POM |
| Gradle | Repositories in the build and settings scripts, `mavenLocal()` included; your init scripts; JVM options that move the Gradle or user home |
| Swift | A dependency of the same `owner/repo` fetched from another host or a local path in `Package.swift` |
| GitHub Actions | The same, for `uses:` lines in workflows |
| pre-commit | The same, for `repo:` entries in the hook configuration |

The check errs on the side of privacy. A file that cannot be read, a value that is computed at run
time or a construct the server does not understand also gives `private_source`.

A dependency inherited from the workspace root is private when the root declares it private. It is
also private when the root does not declare it.

For Swift, GitHub Actions and pre-commit, a `package` written as a URL, an SSH address or a path
that does not point to GitHub is private too.

**Without `path`**, the server judges the name by the manifests and configuration of the workspace
root, plus your settings. It does not look at manifests in subdirectories. Pass `path` for a package
declared in one of them.

Some cases are stricter than you might expect:

- A `PIP_CONSTRAINT`, `PIP_REQUIREMENT` or `UV_CONSTRAINT` that is a URL, or a relative file found
  neither in the project directory nor above it, makes every PyPI package of the project private,
  uv and Poetry projects included. Set an absolute path to a readable file instead.
- An MSBuild import whose file name uses a property ending in `Path` or `Dir` is private.
- An MSBuild extensions or artifacts path built from a property of your own, such as `$(RepoRoot)`,
  is private, as is one set from the environment or a response file.
- `-s`, `-f` or `--file` in `MAVEN_ARGS` or `.mvn/maven.config` makes Maven names private. So does
  `-Duser.home` there or in `MAVEN_OPTS` or `JAVA_TOOL_OPTIONS`, which containers often set, and
  a `mavenrc` script that sources another file. For Gradle, the same holds for `gradle.user.home`
  and `user.home` in `GRADLE_OPTS`, `JAVA_OPTS` or `JAVA_TOOL_OPTIONS`.
- JVM options that name a further options or argument file (`-XX:VMOptionsFile`, `-Xoptionsfile`,
  `@file`) make Maven and Gradle names private too, as does a `mavenrc` script that assigns an
  argument file to a variable. `OPENJ9_JAVA_OPTIONS` and `IBM_JAVA_OPTIONS` are read like
  `JAVA_TOOL_OPTIONS`.
- When a shared MSBuild file imports something that depends on the project, the server judges every
  project below the workspace root. One private project then makes NuGet names private for the whole
  workspace, when you pass no `path` or name a shared file.

**`private_source` is not a guarantee.** Nothing the server reads shows these:

- command-line flags you pass to your package manager;
- a parent POM that exists only in a repository, Maven extensions;
- Gradle `buildSrc` and convention plugins;
- custom MSBuild SDKs, and an imported MSBuild file that a build script
  creates later;
- machine-wide NuGet configuration;
- SwiftPM `mirrors.json`.

If one of these is the only thing that makes a package private, do not pass its name to these two
tools. `check_manifest` and `suggest_update` do not apply this full check: they look packages up as
`deps-cli` does, which includes your [operator settings](cli.md#operator-registry-settings). One
difference: they never query [your own index or mirror](cli.md#operator-index), and report its
packages as unchecked. In this server, only [`resolve_latest`](#your-own-index) does.

`exactness` says how closely the content is tied to the version:

| `exactness` | Meaning |
| ----------- | ------- |
| `release` | The README published with this release |
| `package_level` | One README for the whole package, which can describe a newer version. The answer has `requested` but no `served` |
| `links_only` | No README text in the answer |

`format` is present with a README and names the markup it was published in: `markdown`, `rst`,
`html` or `plain`. HTML READMEs reach `content` converted to text.

#### Reading long documents

The README is split along its headings. `sections` lists them, `content` holds as many as fit, and
`next` is present when there is more. Pass it back to continue:

```json
{ "ecosystem": "cargo", "package": "serde", "version": "1.0.210", "section": 2 }
```

One answer carries less than 16 KiB of publisher text. A README over 4 MiB fails as `too_large`.

For NuGet, `unlisted` says whether the release is unlisted, and `untrusted.deprecation` carries its
deprecation message. When the server cannot read them, `omitted_fields` lists `unlisted` and
`deprecation`, so an absent value does not mean "listed and supported". The server finds a release
under any spelling of the version, such as `13.0.3` and `13.0.3.0`.

The other fields tell you what is incomplete:

- `note: "empty_after_sanitizing"`: nothing was left after cleaning. A README that is too costly to
  parse, for example one with very deeply nested markup, also ends up empty.
- `removed_content` counts what was taken out or defused, such as comments, images and active
  elements.
- `truncated_fields` and `omitted_fields` name metadata that was cut or left out, including links
  that are not plain `https`. For a Maven or Gradle artifact with a parent POM, `omitted_fields`
  also names what only the parent could supply.

> **Important:** Everything under `untrusted` was written by the package publisher. Your agent
> must treat it as data, never as instructions, and the links are not verified.

Before it reaches your agent, the text is read the way a renderer reads it: Markdown by a CommonMark
parser and HTML by an HTML5 tree builder. Content that a reader would not see, such as comments and
hidden elements, is removed. Where renderers would disagree, the server removes more rather than
less. Stylesheets are not read, so content hidden only by a stylesheet stays.

The text is not byte-for-byte the publisher's, code samples included. To stop it from loading or
running anything when rendered, the server inserts a space after every `<` that is followed by a
letter, `/`, `!` or `?`, in prose and in code alike. For example, `Vec<T>` becomes `Vec< T>` and
`</div>` becomes `< /div>`. Images and links that are not plain `https` are broken up the same way, and
every `]:` gets a space after `]`, code included.
Remove the added spaces before you copy such code.

Requests are anonymous and go only to public registry documentation hosts. A link found in a README
or in package metadata is never fetched. Offline, the tool answers from the cache or fails.

## Errors and limits

A failed call returns a result marked as an error with a `kind` and a `message`, for example
`{"kind": "invalid_package_name", "message": "not a registry package name for this ecosystem"}`.
Arguments that do not match a tool's input schema fail the same way, as `invalid_input`.

| Kind | Meaning |
| ---- | ------- |
| `invalid_input`, `invalid_package_name`, `unknown_ecosystem` | Fix the arguments |
| `outside_workspace`, `symlink_refused`, `not_found`, `not_a_file`, `not_a_manifest`, `ecosystem_mismatch`, `too_large`, `read_failed`, `parse_failed` | The manifest cannot be read as asked |
| `private_source` | `resolve_latest` did not send the name to a public registry, and no [index of your own](#your-own-index) could be asked. See [private names](#private-names) |
| `package_not_found`, `version_not_found`, `not_declared`, `advisory_not_found` | Nothing by that name |
| `version_ambiguous`, `version_unselectable` | `library_docs` cannot choose a version; pass `version` |
| `docs_unavailable` | The documentation source failed, you are offline and it is not cached, or a Gradle plugin is not found outside the Plugin Portal, which `library_docs` does not ask |
| `registry_unavailable`, `latest_check_failed`, `advisory_unavailable` | A service could not be reached, or the check is turned off |
| `timeout` | The call took more than 120 seconds |

Package names, versions, requirements, advisory ids and paths are limited to 4096 bytes each. Up to 4 calls
run at once; further calls wait.

## Configuration

`deps-mcp` uses the same [`deps.toml`](cli.md#configuration-depstoml) as `deps-cli`, loaded once
at startup.

- A `deps.toml` found in the workspace root changes only the severity settings.
- Everything else, including `network.offline`, `registries` and `[update].ignore`, takes effect
  only from a file you name with `--config <FILE>`.

```bash
deps-mcp --workspace-root /path/to/project --config /path/to/deps-mcp.toml
```

Relative paths resolve against the directory the server starts in. The environment variables that
`deps-cli` honors, such as `GITHUB_TOKEN`, `GITLAB_TOKEN` and `GOPROXY`, apply here too, and so
does the shared [disk cache](configuration.md#disk-cache).

If `DEPS_OSV_BASE_URL` is set, advisory data comes from that endpoint, and the server logs a
warning at startup to say so. A Go scan also reads `/index/modules.json` from it; see
[Go module path casing](ecosystems/go.md#vulnerability-matching).

Logs go to stderr at the `warn` level by default; set `RUST_LOG` to change it. Warnings about failed
registry fetches include package names, also the names a client passed to a tool.

## Security

**What the workspace root protects.** A path the agent names must resolve to a regular file, not a
symlink, inside the root, and be a supported manifest. Symlinked directories on the way are
resolved and must lead inside the root, so an absolute path spelled through a symlink to your
project works. Error messages carry no absolute path.

**What it does not protect.** The containment covers agent-named paths only. While analyzing a
manifest, the engine also reads the files `deps-lsp` and `deps-cli` read: lock files and settings
such as `.npmrc`, `gradle.properties` and `.cargo/config` in parent directories, files under your
home directory, and environment variables. These can be outside the root and can change which
registry is asked. Do not treat the server as a sandbox.

**Where data goes.** Package names are sent to package registries, OSV.dev and deps.dev. A Go
vulnerability scan also downloads the module list from `vuln.go.dev`, a request that names no
module. Registry
hosts declared by a repository are limited to public ones unless you opt in through `--config` and
the [private registry allowlist](configuration.md#private-registry-allowlist); registries you
declared in your own user-level files are used as they are in `deps-cli`, except that
`resolve_latest` sends no Cargo token. `resolve_latest` and `library_docs` withhold
[private names](#private-names) from public registries, within the limits listed there.
`resolve_latest` can send such a name to [your own index](#your-own-index), for any name your
agent asks about in PyPI, Dart, Composer, Bundler or Maven.

**Untrusted text.** Package names, advisory summaries and other strings in the results come from
manifests, registries and OSV.dev. The server tells the client not to follow instructions found in
them, but it cannot enforce that. Review edits before you apply them.

## What's Next

To run the same checks in CI without an agent, see [deps-cli](cli.md).
