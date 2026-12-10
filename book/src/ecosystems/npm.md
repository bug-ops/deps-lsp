# npm

`deps-npm` provides full LSP support for Node.js/JavaScript projects using npm, pnpm, or
Yarn — all three read the same `package.json` format.

## Basics

| | |
|---|---|
| Manifest file | `package.json`; `pnpm-workspace.yaml` and `.yarnrc.yml` for [catalog entries](#editing-pnpm-workspaceyaml-catalog-entries) (Bun keeps its catalogs in the root `package.json`, see [Bun and Yarn Catalogs](#bun-and-yarn-catalogs)) |
| Lock file (in-use version) | `package-lock.json` (versions 2 and 3), `pnpm-lock.yaml`, `yarn.lock` (Yarn v1 and Berry) or `bun.lock` (Bun 1.2+) |
| Registry | npm registry — packument API (`registry.npmjs.org/{package}`) for versions, search API (`registry.npmjs.org/-/v1/search`) for package-name search |
| Version syntax | node-semver ranges: `^`, `~`, `=`, `<`, `<=`, `>`, `>=`, `*`; an empty specifier (`""`) means `*` |

`deps-npm` parses `dependencies`, `devDependencies`, `peerDependencies`, and
`optionalDependencies`, tracking each entry's exact key/value byte span for accurate
hover/diagnostic/completion positioning.

Literal versions in `overrides` (nested objects and the `"."` key included) and in Yarn
`resolutions` are checked too. Values such as `$name` and `-` carry no version of their own and
are skipped. `pnpm.overrides` inside `package.json` is checked the same way as `overrides`.

A `peerDependencies` range lists the host versions your package supports, not a version it
installs. Bulk updates therefore report an outdated peer range and never rewrite it: `deps-cli
update` prints it as `skipped` (a peer requirement lists the host versions the package supports;
edit it by hand), without changing the exit code, and the "Update N outdated dependencies" code
lens leaves it out. You can still update a peer range with the per-line code action.

```json
{
  "dependencies": {
    "express": "^4.18.2"
  }
}
```

Hovering the version string shows the latest npm release and whether `^4.18.2` is satisfied;
an outdated dependency gets an inlay hint and a diagnostic with an "Update to latest version"
code action. Typing a version prefix completes from the real, live version list; typing a new
dependency name searches the npm registry. `watched_configs` covers `.npmrc`,
`pnpm-workspace.yaml` and `.yarnrc.yml` — editing any of them externally (e.g. `git checkout`) triggers a reparse
of every open `package.json` so pushed diagnostics stay current without waiting for the next
in-editor edit.

A `dependencies`, `devDependencies`, `peerDependencies` or `optionalDependencies` value that is
not an object is [reported](../cross-ecosystem/version-diagnostics.md#skipped-invalid-declarations) as `has an unsupported value` at its key.
A `null` section declares nothing and is not reported.

## Custom/Private Registries

An npm dependency whose scope (via `@scope:registry=`) or whose workspace (via a
top-level `registry=` override) resolves to a private/custom registry through
`.npmrc` gets the same hover/diagnostic/completion value a `registry.npmjs.org`
dependency gets — instead of showing no version data, or (before this feature)
silently checking the wrong (public) registry.

**Resolution**: besides [environment variables](#registry-environment-variables), `.npmrc` is
read from a two-tier hierarchy — the project tier
(walked from the opened `package.json`'s directory up to the filesystem root,
closest directory winning; a deliberate superset of npm's own project-root-only
read, chosen for monorepo ergonomics and mirroring Cargo's `.cargo/config.toml`
discovery — see [Cargo](cargo.md#customprivate-registries)) and the user tier
(`~/.npmrc`). A private registry from any source (environment, project or user file) beats a
public npmjs entry, however near that entry is; among private routes the environment wins, then
the nearest directory, then your user files. So a project `registry=https://registry.npmjs.org/`
does not override a private mirror in your `~/.npmrc`. The public registry is recognized by its
parsed `https` URL, as `registry.npmjs.org` or `registry.yarnpkg.com`. The global tier is read from the places listed under [Global npm config](#global-npm-config). A
`@scope:registry=` entry always takes precedence over a top-level `registry=`
override for a dependency in that scope. Scope keys are matched byte-exact, with
no case folding, matching npm's own lookup. A `${VAR}`-style placeholder in
either key's value is expanded from this LSP server's own process environment
only in your user configuration (`~/.npmrc`); there, an undefined variable makes
the whole entry invalid (same outcome as an invalid URL, below). A project
`.npmrc` value with a placeholder is rejected as invalid, never expanded. `deps-lsp` watches `.npmrc` for external changes (e.g. a `git
checkout`) and reparses every open `package.json` to refresh pushed
diagnostics, rather than waiting for that document's own next edit.

**Authentication**: phase 1 carries **no** authentication at all. `_authToken`,
`_auth`, `_password`, `_authIdent`, `always-auth`, and every `//<host>/:_*`
scoped-credential key are never parsed, held in memory, logged, or transmitted —
every alternate-registry request is unauthenticated. A follow-up spec is required
before any credential is wired up.

**Fail-closed on misconfiguration**: a `registry=`/`@scope:registry=` value that
is not a well-formed `https://` URL, carries userinfo, or is blocked by the
reachability policy below shows no version data for the affected dependency —
never a silent fallback to `registry.npmjs.org`, matching Cargo's equivalent
guarantee for a misconfigured registry alias.

**Vulnerability scanning.** A dependency routed by a top-level `registry=` entry (an Artifactory,
Nexus or Verdaccio proxy, or a mirror such as `registry.npmmirror.com`) is not sent to OSV, because
the registry cannot be verified as a mirror of npmjs. The skip is reported, not silent: `deps-cli check`
prints one stderr note with the count, and hover shows "Vulnerability data not checked". The same
applies to an invalid top-level `registry=` entry. Dependencies routed by an `@scope:registry=` entry are treated as private
and are not sent to OSV: hover says so and `--fail-on unchecked` fails on them. An explicit `registry=https://registry.npmjs.org/` is the public
registry itself: it is scanned like a dependency with no `.npmrc` at all and produces no note.

**Proxies.** A registry your user `~/.npmrc` declares (and a project `.npmrc` URL equal to one)
is an [operator-owned registry](../configuration.md#operator-owned-registries): it follows your
system proxy like the public registries. Registries only a project `.npmrc` declares stay
workspace-guarded and direct by default (see
[Proxies and guarded registry traffic](../configuration.md#proxies-and-guarded-registry-traffic)).

**Reachability policy**: a URL equal to one your `~/.npmrc` declares (after `${VAR}`
expansion), whichever `.npmrc` declared it in this workspace, is trusted and **ignores
`registries.workspace_registries`, including `"off"`**; it may resolve to a private address under
`"public_only"`. Equality is per URL, so the same host with another path is not trusted. Every
other URL is governed by the setting documented in [Cargo](cargo.md#customprivate-registries),
including its [connect-time message](cargo.md#customprivate-registries) for a host that resolves to
a blocked address. Setting `registries.workspace_registries` to `"all"` for npm's benefit also
widens it for Cargo, and vice versa; either way only the hosts in
`DEPS_LSP_PRIVATE_REGISTRY_HOSTS` become reachable (see
[Configuration](../configuration.md#private-registry-allowlist)).

A change to a `.npmrc` or `pnpm-workspace.yaml` reparses only the open manifests in that file's
directory and below, the ones the ancestor walk can reach. A change to the user-level `~/.npmrc`
(a `.npmrc` directly in your home directory) reparses every open npm and Deno document, wherever
it lives.

**Known limitations**:
- Package-*name* completion (typing a brand-new dependency) always searches
  `registry.npmjs.org`, even for a scope resolved to a private registry — the
  string being searched is a prefix the user typed into the name field, not a
  resolved private dependency name, so this is safe but not registry-aware.
- A dependency resolved to a private registry drops out of OSV vulnerability
  scanning (reported as unchecked) and loses its npmjs.com hover link (an advisory or link keyed to the
  public package name does not apply to a same-named private package) and its
  relative-age ("published N days ago") hover suffix.
- If none of the editor's `PATH`, supported version managers (Volta, mise, asdf, fnm, nvm, n, and
  Scoop), or standard OS installation prefixes locate `node` or `npm` (for example a custom
  shim or a project-local `.nvmrc`/`.tool-versions` outside those managers), a warning is logged
  once and lookups continue without global config; set `NPM_CONFIG_GLOBALCONFIG` to make the
  file visible. See [Global npm config](#global-npm-config).

### Registry Environment Variables

These variables set the default registry: `npm_config_registry`, `NPM_CONFIG_REGISTRY`,
`pnpm_config_registry`, `PNPM_CONFIG_REGISTRY`, `YARN_NPM_REGISTRY_SERVER`, `YARN_REGISTRY` and
`BUN_CONFIG_REGISTRY`. `npm_config_@scope:registry` (or the `NPM_CONFIG_` spelling) routes one
scope. The `npm_config_` variables match in any letter case (`Npm_Config_Registry` works), but only
the exact name: `npm_config_metrics-registry` is not a registry route. Deno `npm:` imports follow the
same rules.

Files named by environment variables are read as user-level configuration, like `~/.npmrc`:
`NPM_CONFIG_USERCONFIG`, `NPM_CONFIG_GLOBALCONFIG` and `$NPM_CONFIG_PREFIX/etc/npmrc` (any letter
case). Only absolute paths are read; a relative path is ignored.

**Exception under a package manager script.** npm and pnpm copy the project's own `.npmrc` keys
(`prefix`, `globalconfig`, `userconfig`) into the environment of every script as `npm_config_*`
variables, so under a script those variables name paths the repository chose. deps-lsp and
`deps-cli` detect a script run by any of these variables, matched in any letter case:
`npm_lifecycle_event`, `npm_execpath`, `npm_command`, `npm_package_json` and
`PNPM_SCRIPT_SRC_DIR`. In that case the files named by `NPM_CONFIG_USERCONFIG`,
`NPM_CONFIG_GLOBALCONFIG` and `NPM_CONFIG_PREFIX` are read at the project tier: `${VAR}` is not
expanded, the reachability policy applies, and `prefix=` and `globalconfig=` keys inside them are not
followed. `PREFIX` and `APPDATA` are not exported to scripts and keep the user tier.

### Global npm config

npm reads a global `etc/npmrc` under its prefix. deps-lsp reads every candidate below, because each
one can only add routes:

| Source | File read | Tier |
|---|---|---|
| `NPM_CONFIG_GLOBALCONFIG`, `NPM_CONFIG_PREFIX` | the file, or `<prefix>/etc/npmrc` | User; Project under a package manager script |
| `globalconfig=` or `prefix=` in `~/.npmrc` or the `NPM_CONFIG_USERCONFIG` file | the file, or `<prefix>/etc/npmrc` | User; not followed from the `NPM_CONFIG_USERCONFIG` file under a package manager script |
| `PREFIX` (exact case) | `$PREFIX/etc/npmrc` | User |
| `APPDATA` (Windows) | `%APPDATA%\npm\etc\npmrc` | User |
| `npm` or `node` on `PATH` (including Volta, mise, asdf, and Scoop shims), version manager fallbacks (Volta, mise, asdf, fnm, nvm, n, Scoop), or standard OS prefixes | npm's builtin `npmrc` (including its `prefix=` and `globalconfig=`) and `<node prefix>/etc/npmrc` | Project |

Files found through `PATH`, shim unwrapping, version manager fallbacks, or OS prefix fallbacks are
read strictly at the project tier (`ConfigTier::Project`): the reachability policy applies, `${VAR}`
placeholders are never expanded, and a `prefix=` or `globalconfig=` inside a builtin `npmrc` is
followed only when it is a literal absolute path without `${...}`. A private-network registry that
only such a file names is blocked unless you also declare it at the user level. `PATH` can lead
into the workspace (`node_modules/.bin` comes first in npm scripts), so it never earns trust.

To handle editors whose `PATH` holds shims or omits `node`/`npm` altogether (common for
GUI-launched editors on macOS), `deps-lsp` resolves global config statically without spawning any
subprocess:

- **Static shim unwrapping on `PATH`.** Raw `PATH` entries are inspected before canonicalization for
  **Volta** (`tools/user/platform.json`), **mise** (`config.toml`), **asdf** (`~/.tool-versions`),
  and Windows **Scoop** (`node.shim` / `npm.shim`).
- **Nodeless version-manager fallbacks.** When `PATH` locates no usable `node` or `npm`, `deps-lsp`
  inspects user installations for **Volta**, **mise**, **asdf**, **fnm** (`FNM_MULTISHELL_PATH` /
  `aliases/default`), **nvm** (`NVM_DIR` / `alias/default` / `NVM_SYMLINK`), **n** (`N_PREFIX`), and
  **Scoop** (`SCOOP` / `~/scoop` / `SCOOP_GLOBAL`), following at most 16 alias hops with cycle
  detection and a 64 KiB read cap per shim/config file.
- **OS prefix fallbacks.** If neither `PATH` nor user version managers find an installation,
  standard OS prefixes are probed (`/opt/homebrew`, `/usr/local`, `/home/linuxbrew/.linuxbrew`, and
  `/usr` on Unix; `%ProgramFiles%\nodejs` on Windows).

Unresolvable shims (unknown shim binaries, cyclic or >16-hop aliases, oversized files, or unsafe
version path components) are ignored, and a `prefix=` or `globalconfig=` in a project `.npmrc` is
ignored.

When none of these locates a global file, deps-lsp logs
`global npm config not located; set NPM_CONFIG_GLOBALCONFIG to have it read` once per process and
continues without it.

These variables only route: their URLs get the same trust as a project `.npmrc`, so the
[reachability policy](#customprivate-registries) applies. For a private host named only in the
environment, either declare the same URL in your `~/.npmrc`, or set
`registries.workspace_registries` to `"all"` and list the host in
[`DEPS_LSP_PRIVATE_REGISTRY_HOSTS`](../configuration.md#private-registry-allowlist).

## Registry Routes from Yarn, pnpm and Bun Config

You do not need to repeat your registry setup in `.npmrc`. These files are read beside it:

| File | Keys read |
|---|---|
| `.yarnrc` (Yarn classic) | `registry`, `"@scope:registry"` |
| `.yarnrc.yml` | `npmRegistryServer`, `npmScopes.<scope>.npmRegistryServer` |
| `pnpm-workspace.yaml` | `registry`, `registries` (scope or `default` to URL, or URL with a `scopes` list) |
| `bunfig.toml` | `[install] registry`, `[install.scopes]` |

```yaml
# .yarnrc.yml
npmScopes:
  acme:
    npmRegistryServer: "https://npm.acme.example"
```

`@acme/*` dependencies are now resolved against that registry instead of npmjs, including Deno
`npm:` imports.

- Only registry URLs are read, never tokens or passwords.
- In a project, these files count as project configuration, so a URL containing `${VAR}` is
  rejected.
- When the files in one directory disagree, a private registry wins over the public one.
- `~/.yarnrc`, `~/.yarnrc.yml` and `~/.bunfig.toml` are your user configuration. A private project route
  overrides them, and `~/.npmrc` comes first among them. A private route in one of them wins over
  a public npmjs entry in `~/.npmrc` or in the project.
- Among the files in your home directory, only `~/.npmrc`, `~/.yarnrc`, `~/.yarnrc.yml` and `~/.bunfig.toml` are
  trusted as user configuration. Routes in `~/bunfig.toml` and `~/pnpm-workspace.yaml` still count,
  but with project trust: no `${VAR}` expansion, and the reachability policy applies.
- `https://registry.yarnpkg.com` counts as the public registry.

## Lock Files

When several lock files sit next to a manifest, the first one in this order wins:
`package-lock.json`, then `pnpm-lock.yaml`, then `yarn.lock`, then `bun.lock`. A lock file that loses
is logged at debug level.

`yarn.lock` is read for both Yarn generations, so hover, inlay hints and OSV matching use the version
Yarn actually installed:

- **Yarn v1** (`# yarn lockfile v1`): one entry per header line. A header lists at most 256 package
  names; anything beyond is ignored.
- **Yarn Berry** (YAML with a top-level `__metadata`): supported for `__metadata.version` 4 to 8, a
  newer or older lock file is rejected with a parse error rather than guessed at. A `patch:` entry
  resolves to the version it patches, a `::__archiveUrl=` suffix is stripped from the version, and
  `workspace:` and `link:` entries are skipped.

`bun.lock` (the text lock file written by Bun 1.2 and later, JSONC with trailing commas) is read for
`lockfileVersion` 0 to 3; an absent, non-integer or newer version is rejected with a parse error naming
the value rather than guessed at. An empty or whitespace-only file yields no resolved versions. The
version comes from each entry's `name@version` label, so an `npm:` alias resolves under the real
registry name and a nested install (`is-odd/is-number`) records its own version next to the hoisted one.
`workspace:`, `link:`, `file:`, git and tarball entries are skipped, because Bun records no version for
them. The binary `bun.lockb` is not read; run `bun install --save-text-lockfile` to get a `bun.lock`.

### Several lock entries for one package

A lock file can hold more than one entry for a package that satisfies a manifest requirement (a
workspace member pinning an older copy, a transitive consumer's own range, a `foo/minimist` nested
install). The lock file does not say which copy was installed for your dependency, so the version
shown as in use is the **highest** satisfying entry, and every other satisfying entry is scanned
for advisories as well. An advisory that affects only another locked copy is reported as `also
locked at <version>`; see [Lock alternatives](../cross-ecosystem/yanked-and-vulnerabilities.md#lock-alternatives-issue-1981).

Each lock format attributes its entries to a workspace member as far as it records them, and the
entry belonging to the `package.json` you are looking at is preferred:

- **`package-lock.json`** knows where each copy lives. A copy nested under another package
  (`node_modules/foo/node_modules/minimist`) belongs to that package and is not a candidate for your
  dependency. The root `node_modules/<name>` entry belongs to the root, and
  `<member>/node_modules/<name>` to that workspace member; a member's own entry wins over another
  member's. A workspace folder entry (`packages/a`) has no owner.
- **`pnpm-lock.yaml`** lists the resolved version per importer, so a member's own importer entry is
  used; a `package.json` that is not a registered importer falls back to the nearest ancestor
  importer, then to the highest satisfying entry.
- **`bun.lock`** installs a member's own copy under `<workspace name>/<name>` and hoisted copies
  under the bare name (the root). A copy under any other prefix is nested under another package and
  is demoted exactly like `package-lock.json`'s: it is no longer reported as `also locked at` while a
  hoisted entry of the same name exists.
- **`yarn.lock`** (v1 and Berry) records which declared requirement each entry resolves, so the entry
  that lists your requirement text verbatim (`^1.2.0`, compared as written) is used.

When the preferred entry does not satisfy the requirement, the highest satisfying entry is used
instead, and every other satisfying entry stays an `also locked at` alternative.

## Release-Age Windows

When the project's package manager holds back young releases, a `latest` inside that window is
explained and not written (except as a security fix): hover names the setting, while `check`,
diagnostics and `deps-cli update` move to the newest eligible version, see
[Release-Age Holds](../cross-ecosystem/version-diagnostics.md#release-age-holds). With no
eligible version, `deps-cli update` skips the dependency (exit 0). A version already in the lock
file stays eligible. Which manager applies is decided by the lock file the
project resolves with (`package-lock.json`, `pnpm-lock.yaml`, `bun.lock`/`bun.lockb`, `yarn.lock`);
without one, a `pnpm-workspace.yaml` selects pnpm, a `bunfig.toml` selects Bun, otherwise npm.
Only that manager's own file in the project root (the directory of the lock file, else the
manifest's directory) is read; your home directory and environment variables never are.

| Manager | File | Setting | Unit |
|---------|------|---------|------|
| npm | `.npmrc` | `min-release-age`, or `before` (an absolute cutoff that wins when both are set) | days; RFC 3339 or `YYYY-MM-DD` |
| pnpm | `pnpm-workspace.yaml` | `minimumReleaseAge` (off when `minimumReleaseAgeStrict: false`) | minutes |
| Bun | `bunfig.toml` | `[install] minimumReleaseAge` | seconds |
| Yarn | `.yarnrc.yml` | `npmMinimalAgeGate`, and `npmScopes.<scope>.npmMinimalAgeGate` | minutes when bare, else `<n>ms`/`s`/`m`/`h`/`d`/`w` (fractions allowed) |

pnpm's and Yarn's built-in global defaults are never assumed: only a declared value applies.
Yarn's gate needs Yarn 4.10 or newer, and its per-scope keys Yarn 4.17 or newer. A per-scope key
under any `npmScopes.<scope>` entry proves 4.17 or newer (older Yarn rejects the key name,
whatever its value); only then does a scoped package whose scope entry lacks the key get Yarn's
own 1 day default (shown as `(Yarn default)`) instead of the global value. Scopes without an entry
use the global `npmMinimalAgeGate`; `0` turns a window off. `npmPreapprovedPackages` exempts by
name or `*` glob; an entry with a version range discards the whole list.
Exemptions (`min-release-age-exclude`, `minimumReleaseAgeExclude`, `minimumReleaseAgeExcludes`)
accept names, `name@version` and `*` wildcards (segment-scoped for npm); an entry the server cannot
interpret exactly discards the whole list, so the window holds more rather than less. A malformed
value (a fraction, a negative number, text) is ignored with a warning.

When a window applies, the server reads the package's full document for publish times even with
`freshness.enabled = false`, within the same cache, timeout and size limits as
the freshness signal, and through the same network policy as the version list. If a registry omits
publish times, the window does not apply to that package; a lookup that fails is different, see
[When publish times cannot be checked](#when-publish-times-cannot-be-checked). Because those
versions are now dated, a deprecated security-fix target is no longer steered onto a `latest`
that is younger than the default release cooldown (3 days), exactly as for Cargo. Without a
window, these settings add no request (the [freshness signal](#release-freshness-coverage) has its
own). `freshness.honor_native_cooldown = false` ignores
all of it.

## Non-Registry Dependency Sources

A dependency declared against a git repository, a local filesystem path, or a workspace
sibling is classified as such instead of defaulting to `registry.npmjs.org` — this covers
`git+ssh://`/`git+https://`/`git://` URLs, a bare HTTPS URL to a known git host
(GitHub/GitLab/Bitbucket) ending in `.git`, `github:`/`gitlab:`/`bitbucket:`/`gist:`
shorthand (`owner/repo[#ref]`), a direct tarball URL, `file:`/`link:`/`portal:`-prefixed and
bare local paths (`./`, `../`, `~/`, or a Windows drive letter), and `workspace:`, Yarn Berry
`patch:` (e.g. `patch:lodash@npm%3A4.17.21#./my.patch`), and `exec:` (e.g. `exec:./gen.js`) protocol
dependencies (including bare `patch:` / `exec:`). A dependency resolved this way is never sent to
the registry, is never reported as outdated or rewritten by updates (`deps-cli update`, code lens,
or per-line update actions), drops its public-registry hover link, and is excluded from OSV
vulnerability scanning against the public package name — matching the treatment Cargo already gives
a `git =`/`path =` dependency (resolves #1202, #2329).

`ssh://` URLs and the `git@host:owner/repo` form count as git sources too. Any other value that
contains `:` or `/` and matches no known protocol (a `jsr:` specifier or a malformed `npm:` alias,
for example) is never looked up or rewritten, and is reported as not checked.

An `npm:` prefix followed by a bare range, such as `"react": "npm:^18.0.0"`, is checked as the
package named by the key. An update changes the range and keeps the `npm:` prefix.

## `npm:` Alias Resolution

npm/pnpm/yarn let a `package.json` dependency install under a different local
import name than its registry package, via the `npm:` protocol prefix:
`"my-react": "npm:react@^18.0.0"` — `my-react` is the local key, `react` is the
real package to resolve, `^18.0.0` is its version requirement. Hover,
completion, diagnostics, code lens, inlay hints, `.npmrc` scoped-registry
routing, and OSV vulnerability lookups all resolve against the real package
name (`react`), while the local alias key stays the position anchor for
hover/diagnostic ranges in the editor (resolves #654). A scoped real package
name (`"my-pkg": "npm:@scope/pkg@^1.0.0"`) is supported the same way. A
dist-tag alias (`"npm:react@beta"`) or one with no version at all
(`"npm:react"`) resolves as an existence check (equivalent to a bare `"*"`
requirement) rather than a specific version comparison.

**Code actions/lens are not offered** for an `npm:`-aliased dependency: the
manifest text at the version position is the whole `npm:pkg@range` literal,
not just the range, so an automated rewrite would need to preserve the alias
prefix — not yet implemented. This is a deliberate, safe degradation (no
version data is lost, only the one-click fix), not a bug.
`deps-cli update` lists such a dependency as skipped with the reason that the declared version is
inside an alias specifier and must be edited by hand.

## Dist-Tag Specifiers

A dependency declared with a dist-tag instead of a range, such as `"typescript": "next"`,
`"react": "latest"` or `"vue": "beta"`, floats with the registry by definition. It is treated like
the dist-tag `npm:` alias above: an existence check, equivalent to `"*"`. It is never reported as
outdated and never rewritten by "Update all outdated dependencies" or `deps-cli update`. Specifiers
with a protocol, path or whitespace (`https://...`, `workspace:*`) are not dist-tags and keep their
own handling. The same applies to a dist-tag written in a pnpm, Yarn or Bun catalog entry or in
`pnpm-workspace.yaml` overrides.

**Known limitation**: the pnpm-catalog combination form
(`npm:<pkg>@catalog:<name>`) is not detected — see pnpm Catalogs below.

## pnpm Catalogs

A `package.json` dependency declared as `"catalog:"` (the default catalog) or
`"catalog:<name>"` (a named catalog) resolves against the nearest-ancestor
`pnpm-workspace.yaml`'s `catalog:`/`catalogs.<name>:` map — the same
hover/diagnostic/completion/inlay-hint experience a literal semver range gets,
instead of an unresolvable raw string.

**Resolution**: the nearest `pnpm-workspace.yaml` found walking up from the
`package.json`'s directory wins (matching pnpm's own `find-workspace-dir`
single-root-per-tree behavior — nested/multiple workspace roots are not
searched further). `catalog:` and `catalog:default` are equivalent references
to the default catalog, which may be defined either as a top-level `catalog:`
block or a `catalogs.default:` section (but never both — see below). `deps-lsp`
watches `pnpm-workspace.yaml` for external changes and reparses every open
`package.json` to refresh pushed diagnostics, rather than waiting for that
document's own next edit.

**Fail-closed, never destructive**: whenever a `catalog:` specifier does not
resolve to a parseable semver range — no `pnpm-workspace.yaml` found, the file
is malformed, the referenced catalog or entry doesn't exist, or the entry's
value isn't a semver range (`workspace:*`, a git URL) — the dependency's
version *requirement* is left unset while hover still renders an explanatory
message. This is a deliberate correctness guarantee, not a missing feature: an
unresolved catalog specifier must never be treated as a valid semver range,
since that would let the "Update all outdated dependencies" quick-fix silently
overwrite `"react": "catalog:"` with a literal version, destroying the catalog
reference.

**Update edits keep the operator**: an update to `^16.0.0` writes `^19.3.1`, and `~` and `=`
are kept the same way, and a bare or tilde partial version (`16`, `16.1`, `~16`) keeps its precision (`~16` with a latest of 19.3.1 becomes `~19`). Other range forms become the exact version. Prerelease versions are not
offered unless the registry's latest is a prerelease or the dependency is already on one.

A catalog entry whose value exceeds a length cap (256 bytes) is rejected
before it is even parsed as a semver range, closing a resource-exhaustion
vector in an unbounded `pnpm-workspace.yaml` entry — unlike the other
fail-closed cases above, this one *does* surface a diagnostic, since no real
catalog entry approaches this length.

**A misshapen catalog is isolated.** When a `catalog:` or `catalogs:` section has the wrong shape
(not a mapping in YAML, not an object in the root `package.json` of Bun), or one named catalog is
misshapen, only the references to that catalog are left unresolved, with a message naming the
section. Every other catalog keeps resolving. A file that cannot be parsed at all, or that repeats
a key, still marks every `catalog:` reference unresolved.

**Both a top-level `catalog:` block and a `catalogs.default:` section present**
is treated as unresolvable for *every* `catalog:` specifier in the workspace
(not only default-catalog references) — matching pnpm's own
`checkDefaultCatalogIsDefinedOnce`, which rejects the whole workspace manifest
in this situation before returning any catalog map at all; this deliberately
never per-key-merges the two sections.

**Known limitations**:
- The `npm:<pkg>@catalog:<name>` combination form (an `npm:` alias whose
  version is itself a catalog reference) is not resolved and is reported as not
  checked — the base `npm:` alias form (no catalog combination) *is* resolved,
  see `npm:` Alias Resolution above.
- A catalog entry whose value isn't a scalar string (e.g. a nested mapping)
  gets its own distinct "not a version string" message rather than being
  validated against pnpm's own schema further.
- The binary `bun.lockb` is not read for in-use/resolved-version detection; only the text
  `bun.lock` is (see [Lock Files](#lock-files)).
- A `package.json` that is not a registered pnpm importer inherits its nearest ancestor importer's
  entries (the same walk-up `node_modules` resolution uses), not an arbitrary importer's.

## Bun and Yarn Catalogs

`catalog:` and `catalog:<name>` references resolve the same way for Bun and Yarn as for pnpm. The
only difference is where the catalog is defined:

| Package manager | Catalog definition | Default catalog | Named catalogs |
|---|---|---|---|
| pnpm | `pnpm-workspace.yaml` | `catalog:` (or `catalogs.default:`) | `catalogs.<name>:` |
| Yarn (4.10+) | `.yarnrc.yml` | `catalog:` (or `catalogs.default:`) | `catalogs.<name>:` |
| Bun | the root `package.json` | `catalog` | `catalogs.<name>` |

Bun accepts both spellings at two places in the root `package.json`: at the top level, or inside
the `workspaces` object.

```json
{
  "name": "monorepo",
  "workspaces": {
    "packages": ["packages/*"],
    "catalog": { "react": "^18.3.0" },
    "catalogs": { "legacy": { "left-pad": "^1.0.0" } }
  }
}
```

A catalog reference is also resolved in the top-level `overrides` and `resolutions` of any `package.json` that is read, including a workspace member's (Bun and Yarn), for example `"resolutions": { "lodash": "catalog:legacy" }`. These entries then behave like the other catalog references.

A member `package.json` then writes `"react": "catalog:"` or `"left-pad": "catalog:legacy"`, and gets the
same hover, diagnostics, completion and inlay hints as a literal range.

**Which definition is used.** `deps-lsp` walks up from the member's directory and stops at the
first directory that holds a catalog definition: a `pnpm-workspace.yaml`, a `.yarnrc.yml` that
declares `catalog` or `catalogs`, or a `package.json` that declares `catalog`, `catalogs`,
`workspaces.catalog` or `workspaces.catalogs`. When one directory holds several kinds, the lock file in
that directory decides (`pnpm-lock.yaml` selects pnpm, `yarn.lock` selects Yarn, `bun.lock` or
`bun.lockb` selects Bun). Without a deciding lock file, pnpm wins over Yarn, and Yarn over Bun.

**Bun: `workspaces` replaces the top level.** When the root `workspaces` is an object that declares
`catalog` or `catalogs`, only the `workspaces.*` fields define catalogs, and every top-level `catalog` and
`catalogs` field is ignored as a whole (not entry by entry, and not name by name). When `workspaces`
is an array, or an object without those fields, the top-level fields define the catalogs. This is
how Bun itself resolves them. Ignored top-level entries still get their own findings as
dependencies, but no `catalog:` reference resolves against them and no defect is reported.

**Yarn: `catalogs.default`** is accepted as a synonym of `catalog:`. Unlike pnpm, defining both is not an
error.

**Editing the definition.** Open the definition file (`.yarnrc.yml` or the root `package.json`) and every
registry-resolvable entry gets inlay hints, diagnostics, hover, completion and update code actions on
its own version text. Hovering an active entry also shows `Used by N workspace packages` (or
`Not referenced by any workspace package`), using the root `package.json`'s `workspaces` globs for
Bun and the sibling `package.json`'s `workspaces` globs for Yarn (`.yarnrc.yml`), with the same
bounded walk and 30-second cache as [pnpm](#pnpm-overrides-and-catalog-usage). For Bun, when
`workspaces.catalog` or `workspaces.catalogs` shadows top-level `catalog`/`catalogs` entries, hover
omits the usage line on the shadowed top-level entries because no `catalog:` reference resolves
against them. One edit updates every member that references the entry, and `deps-cli update`
rewrites only the definition file.

The fail-closed rule from [pnpm Catalogs](#pnpm-catalogs) applies unchanged: a reference that does not
resolve never turns into a literal version. When no definition is found, the message names every
supported place (`pnpm-workspace.yaml`, a `catalog`/`catalogs` section of `.yarnrc.yml`, a
`catalog`/`catalogs` field of a root `package.json`). A message about a Bun or Yarn definition
names that file, never `pnpm-workspace.yaml`.

**Known limitations**:
- Like any manifest, a definition file tracks at most `MAX_DEPENDENCIES_PER_DOCUMENT` (5000) catalog entries; Bun's four `package.json` sites share that cap, and entries beyond it are not checked.
- The pnpm-only duplicate-default-catalog error exists for `pnpm-workspace.yaml` only.
- `.yarnrc.yml` catalog values with a protocol prefix are not given special treatment.
- Bun's in-use version comes from the text `bun.lock`, Yarn's from `yarn.lock`, and both use the
  range-satisfies heuristic: no version is shown when none of the locked versions satisfies the entry.

## Editing `pnpm-workspace.yaml` Catalog Entries

Catalog versions live in `pnpm-workspace.yaml`, so that is where you edit them. Open the file and
every registry-resolvable entry under `catalog:` or `catalogs.<name>:` gets the same inlay hints,
diagnostics, hover, completion, code actions and code lens as a `package.json` dependency,
positioned on the entry's own version text:

```yaml
packages:
  - "packages/*"

catalog:
  react: ^16.0.0        # outdated hint and diagnostic on ^16.0.0
  lodash: 4.17.0

catalogs:
  legacy:
    left-pad: ^1.0.0
```

- **Outdated, deprecated, yanked, vulnerable, unknown and unsatisfiable** findings use the same
  wording, severities and version-comparison rules as `package.json`.
- **Update code actions** replace only the version text of that entry and keep its quoting style
  (`react: "^16.0.0"` stays quoted). One edit updates every workspace package that references the
  catalog. "Update all outdated" covers every catalog in the file.
- **Completion** offers package names on the key and registry versions on the value.
- **In-use versions** come from the root `pnpm-lock.yaml`, found by walking up from the YAML file.
- `catalogs.default:` is read as the default catalog, exactly like a top-level `catalog:`.
  A catalog named `default` therefore can never be confused with another named catalog.

An entry that is not a registry range is classified like its `package.json` counterpart: an
`npm:` alias, a git URL or a `file:` path is not looked up, and an entry whose value is a mapping is
skipped without affecting the rest of the file. A placeholder such as `${REACT_VERSION}` and a YAML
alias (`react: *r`) get findings only; no rewrite is offered because there is no literal text to
replace safely. The `overrides:` section is read separately (see [pnpm Overrides and Catalog Usage](#pnpm-overrides-and-catalog-usage)); other sections of the file are ignored.

### Duplicate default catalog

pnpm rejects a workspace that defines both a top-level `catalog:` and `catalogs.default:`.
`deps-lsp` reports one error, `pnpm-duplicate-default-catalog`, anchored on the `catalogs.default`
key, and still shows findings for the entries of both sections. In `deps-cli` the finding is
classified as `other` and is not part of the default `--fail-on` set; gate on it with
`--fail-on other`.

### How the two files relate

An outdated catalog entry is a finding in two places: on the entry in `pnpm-workspace.yaml`, and on
each `"react": "catalog:"` reference in a `package.json`. To make this readable, the reference keeps
its finding, appends `(set in pnpm-workspace.yaml, catalog default)` to the message and links to the
entry through the diagnostic's related information. No rewrite is offered on the reference, since
rewriting it would replace the catalog specifier with a literal version. If three packages reference
the same entry, the YAML file still reports it once.

Saving `pnpm-workspace.yaml` refreshes the diagnostics of open `package.json` files that reference
it. The refresh reads the saved file, so an edit you have not saved yet does not propagate, and the
related-information location can be stale until the next save.

`deps-cli check` and `deps-cli update` process `pnpm-workspace.yaml` like any other manifest. An
outdated entry is therefore reported once from the YAML file and once from each referencing
`package.json`, and `--fail-on` counts each report.

### Connecting your editor

The server handles the file; your editor must send it to `deps-lsp`. In Neovim, `yaml` is already
in the `filetypes` list shown in [Editor Setup](../editor-setup.md#neovim). In VS Code, add
`pnpm-workspace.yaml` to your client's document selector (for example
`{ "language": "yaml", "pattern": "**/pnpm-workspace.yaml" }`). The Zed extension does not
associate the file with `deps-lsp` yet, because other language servers also claim the YAML language
there.

A syntactically invalid file produces no entry-level findings while you type, and the same size and
nesting limits as for other YAML manifests apply.

## pnpm Overrides and Catalog Usage

Entries of the `overrides:` section in `pnpm-workspace.yaml` are dependencies like catalog entries: they get hints, diagnostics and update actions, and `deps-cli check` and `update` treat them as targets. A selector key such as `bar>foo@<2` (parent chain, then `name@range`) is split by pnpm's rule: a `>` separates parents only when it does not follow a space, `|` or `@`, so `axios@>=0.8.1 <0.28.0` stays one selector. Values `-`, `$ref` and `catalog:` produce no dependency. **Known limitation**: when the lock file holds a single version of an override target that does not satisfy the override range, that version is shown as is.

Hovering an active catalog entry in `pnpm-workspace.yaml`, `.yarnrc.yml`, or a Bun root `package.json` shows `Used by N workspace packages` (or `Not referenced by any workspace package`). The count comes from a bounded walk of the workspace member globs (`packages:` in `pnpm-workspace.yaml`, or `workspaces` in the root/sibling `package.json`; no `..`, absolute paths or symlinks, `node_modules`, `target`, `dist`, `vendor` and dot directories skipped; at most 20,000 directory entries, 1,000 `package.json` files, 1 MiB per manifest and 2 seconds). When a bound is reached the hover says `Used by at least N workspace packages`. Shadowed top-level Bun catalog entries omit the line. The result is cached for 30 seconds and refreshed in the background, so hover never waits for a stale index.

## Package Name Validation

When a dependency in `package.json` fails to resolve against the npm registry, the diagnostic distinguishes between two cases instead of always reporting "Unknown package":

- **`Invalid package name '<name>': <reason>`** — the name itself violates npm's own naming rules (e.g. it starts with `.`/`_`, exceeds 214 characters, contains a character outside npm's URL-friendly set, or is a reserved name like `node_modules`).
- **`Unknown package '<name>'`** — the name is syntactically valid but was not found in the registry (typo, private/unpublished package, etc.).

The check is deliberately permissive: uppercase names are still accepted (npm only warns on those for legacy packages, never rejects), and it accepts every character npm's own `encodeURIComponent(segment) === segment` predicate accepts, including `! ' ( ) * - . _ ~` — not just alphanumerics and hyphens.

## Release-Freshness Coverage

npm's freshness signal (gated by `freshness.enabled`, default `true`) issues an **entire
additional full-packument fetch** per package, not a marginal delta — the abbreviated
packument `get_versions` already fetches carries no publish dates, so freshness attaches a
separately-fetched, TTL'd (1 hour) `{version: date}` map derived from the full packument's
`time` field instead. Setting `freshness.enabled: false` removes that whole request per
hover/completion round, not just a conditional revalidation. See
[NuGet](nuget.md#release-freshness-coverage) for the other half of this shared signal.

The freshness cooldown asks for publish times from `registry.npmjs.org` and from a registry you
declared yourself: a URL your `~/.npmrc` declares, including a project `.npmrc` URL equal to one.
The extra request above applies to both. A registry that only a project `.npmrc` declares is asked
only when a [release-age window](#release-age-windows) applies, so `freshness.cooldown_secs` alone
does not hold its releases.

### When publish times cannot be checked

While publish times are wanted (the freshness cooldown for `registry.npmjs.org` and registries you
declared yourself, or a [release-age window](#release-age-windows) for any registry),
`deps-lsp` does not assume that a release it cannot date is old enough. Publish times come from
the package's full document, which is large for long-lived packages. Up to 96 MiB of it is read
from every registry; how redirects are treated depends on who declared the registry:

| Registry | Redirects |
| -------- | --------- |
| `registry.npmjs.org` | A redirect to another host is not followed |
| One your `~/.npmrc` declares | Followed, also to another host |
| One only a project `.npmrc` declares | Every hop is checked against the [reachability policy](#customprivate-registries) |

The lookup also fails when the document cannot be parsed, when the request errors or times out,
and in offline mode. The `latest` of such a package is then
[held](../cross-ecosystem/version-diagnostics.md#release-age-holds):

- the diagnostic says `publish time could not be checked`, and no older version is named as
  eligible (hover says it too, except when only the package manager's window is active);
- the "Update N outdated dependencies" lens and "Update to" code actions do not write it;
- `deps-cli update` skips the dependency and exits `0` for it;
- a security quick fix stays available and notes the unchecked publish time in its title.

The freshness cooldown is on by default (3 days), so a package over the limit on
`registry.npmjs.org` or on a registry you declared yourself is not updated under default settings. Under a package manager's window, the version in use and exempt
versions stay eligible. To update such a package, turn off both windows (`freshness.enabled = false` and, if your
project declares one, `freshness.honor_native_cooldown = false`), or edit the version yourself.

A slow download does not cost you the version list. Hover and code actions wait up to 5 seconds
for the publish times. A diagnostics pass or `deps-cli` run waits up to
[`cache.fetch_timeout_secs`](../configuration.md#registry-response-cache) minus 200 ms. The
download is shared by everyone waiting for that package and continues for up to 30 seconds. At most
8 full documents are downloaded at once, and no more than 6 of them from one registry.

**Known limitation:** hung downloads delay other publish-time lookups for up to 30 seconds:

- 6 from one registry delay that registry's other lookups;
- two registries with hung downloads can fill all 8 places (6 + 2), which delays every registry,
  the public one included.

Meanwhile the delayed packages show `publish time could not be checked`. This is not cached for
them, so a later lookup gets their dates; a single `deps-cli` run reports them as not checked.

On a slow link, large packages such as `vite` and `next` can still miss the deadline and show
`publish time could not be checked`. Raise the timeout:

```json
{
  "cache": { "fetch_timeout_secs": 20 }
}
```

For `deps-cli`, put `fetch_timeout_secs = 20` under `[cache]` in a file passed with `--config`; an
auto-discovered `deps.toml` cannot change it.

If the publish times arrive after the editor stopped waiting, the editor keeps `publish time could not be checked` until it next fetches
that package, for example after you edit the manifest.

A failed request or timeout is retried after 5 minutes; an oversized or unparseable document after
1 hour. Deno `npm:` dependencies behave the same way.
