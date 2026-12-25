# NuGet

## Basics

NuGet is the ecosystem with the most manifest formats `deps-lsp` supports in one place —
`deps-nuget` recognizes all of them:

- **`.csproj`/`.fsproj`/`.vbproj`** (SDK-style project files) — modern `<PackageReference
  Include="..." Version="..." />` entries, in either attribute form or nested-element form
  (`<PackageReference Include="..."><Version>...</Version></PackageReference>`), plus
  `<PackageReference Update="..." Version="..." />` and Central Package Management
  `VersionOverride="..."` / `<VersionOverride>` overrides (see [Update, Remove, and VersionOverride](#update-remove-and-versionoverride)).
- **`Directory.Packages.props`** — .NET's **Central Package Management** file: a single
  `<PackageVersion Include="..." Version="..." />` list shared across every project in a
  repository, with individual `.csproj` files' `<PackageReference>` entries then referencing
  packages by name only (no version).
- **`packages.config`** — the legacy (pre-`PackageReference`) manifest format, still found in
  older .NET Framework projects; its `version="..."` attribute is an exact pin (unlike a bare
  `PackageReference` `Version`'s floor semantics), normalized internally to a bracketed
  `[1.0.0]` range so the same interval parser handles both forms.

- **`Directory.Build.props`/`Directory.Build.targets`**, and files pulled in with `<Import>` (see
  [Imports and shared build files](#imports-and-shared-build-files)).

In every MSBuild file, `PackageReference`, `PackageVersion`, `GlobalPackageReference` and
`PackageDownload` items are read. A `PackageDownload` version list (`[1.0.0];[2.0.0]`) is split.
Element and property names are matched case-insensitively, as MSBuild does.

An `Include` or `Update` list such as `Include="Serilog;Newtonsoft.Json"` is split into separate
packages. They share one `Version` attribute, so each is checked and reported as outdated, but
none gets a version edit.

```xml
<ItemGroup>
  <PackageReference Include="Newtonsoft.Json" Version="13.0.3" />
</ItemGroup>
```

Every dependency resolves against **nuget.org**'s V3 API (`api.nuget.org/v3/index.json`, a
service-index indirection that then points at further per-capability resource URLs — see
below) by default, unless a `NuGet.Config` redirects it to a private feed (see "Private/Custom
Feeds"). When a `packages.lock.json` (or per-project `packages.<name>.lock.json`) file is
present, it is read to resolve each dependency's in-use version; package ids compare
case-insensitively, as NuGet does, so a lock file entry `newtonsoft.json` matches a manifest
`Newtonsoft.Json`, and two spellings of one id in a manifest are fetched from the registry once.
NuGet versions follow
`Major.Minor.Patch[.Revision]` (1–4 numeric components) with SemVer2 prerelease precedence,
compared case-insensitively — no maintained Rust crate implements this scheme, so `deps-nuget`
hand-rolls its own comparator (the same pattern `deps-maven` uses for Maven's own scheme).

Recognised floating versions include `13.0.*`, `13.0.5-*`, `14.0.1-beta*` and `1*-*`. A `*`
directly after the major number without `-*` is not a float: NuGet reads `1*` as the minimum
version `10`, and so does `deps-nuget`. Without a lock file, `1*` is therefore checked for
vulnerabilities as `10`.

## Versions Held in a Property

A version written as exactly one `$(Name)` is read when the same file defines `Name` once:

```xml
<PropertyGroup>
  <SerilogVersion>3.1.0</SerilogVersion>
</PropertyGroup>
<ItemGroup>
  <PackageReference Include="Serilog" Version="$(SerilogVersion)" />
</ItemGroup>
```

Here `3.1.0` is checked as outdated and for vulnerabilities, with findings on the reference. No
update rewrites the reference or the property, so edit the definition by hand.

The value stays unknown, and the dependency is not checked, when the property:

- is defined more than once, or not in this file;
- has a `Condition` on it or on an enclosing element, or sits inside `<Target>` or `<Choose>`;
- is not a plain literal (it holds `$(`, `@(` or `%(`).

A redefinition in another file is not seen: `Directory.Packages.props`, `Directory.Build.targets`,
or a project that imports a props file and then sets the property itself. In that case the reported
version can differ from the one MSBuild restores.

An update keeps a stable floating version's wildcard and precision: `3.*` with a latest of
5.0.0 becomes `5.*` and `1.1.*` becomes `1.2.*`. A bounded interval such as `[2.0.0,3.0.0)` has
no update edit, so its diagnostic reads `Newer version outside the declared range (edit the
bounds manually)` instead of promising a quick fix. An open-ended interval such as `[1.0.0,)` already admits the newer
version, so its notice reads `Newer version available within the declared range`. Under `deps-cli update --security-only`, a bounded
interval resolves to the fix only at its inclusive lower bound (`[1.5.2,)` with target `1.5.2`); any
other bounded range is reported `unfixable` rather than `requires-lockfile-update`. With
`--lockfile regenerate`, a lock-file-only pin on a floating (`*`) declaration, or on a declaration whose
floor already equals the fix, is regenerated without a release-age bypass: the run pins the exact version,
restores, resets the lock file's `requested` field to the declared requirement and verifies it with a
locked-mode restore (`--force-evaluate` is never used). If any other dependency has a floating
requirement, including one inherited from `Directory.Build.props`, a `ProjectReference` or central
package management, the run is refused as `other-floating-requirements`. If the lock file cannot be put back to the declared requirement, the run fails as
`lockfile-pin-not-kept` and restores it. Other lock-file-only pins stay
untouched (see the CLI chapter).

## Imports and Shared Build Files

Packages added by an imported file belong to your project, so literal relative `.props` and
`.targets` imports are followed, up to 32 files per manifest:

```xml
<Import Project="build\common.props" />
```

Findings for those packages, outdated ones included, appear on the `<Import>` element. They cannot
be edited or renamed from there. A leading `$(MSBuildThisFileDirectory)` is understood. Change the version in the file that declares it. A custom file such as
`common.props` is not a manifest of its own, so `deps-cli check common.props` does not accept it.

An import that cannot be followed (a property such as `$(RepoRoot)`, a wildcard, an absolute path, a
missing file without a `Condition`) is reported as `imports a file that could not be followed`. It
counts as not checked. .NET toolchain imports such as `$(MSBuildToolsPath)` are ignored.

In the editor, saving an imported `.props` or `.targets` file refreshes the projects that import it.
This needs a client that supports watched-file notifications.

### Packages Found Only in the Lock File

A `Direct` entry in the project's `packages.lock.json` that no followed file declares (inherited
through an import that cannot be followed, for example) is checked too, with its finding on the
root `<Project>` element. This applies to `.csproj`, `.fsproj` and `.vbproj`. There is one entry per
distinct resolved version, checked at exactly that version. This includes a package you declare
yourself: when a multi-target project resolves it to several versions in `packages.lock.json`, every
resolved version is checked for vulnerabilities, not only the newest. A stale lock file can report a package
you removed. In the editor, a lock file change refreshes these entries. An inherited entry has no
declaration to edit, so it gets no "newer version" diagnostic or inlay hint; vulnerability and
deprecation findings are still reported.

These entries, imported packages and packages sharing an `Include` list are report-only: their
version is written elsewhere or shared, so no code action, completion or `deps-cli update` rewrites
it.

### Pre-commit hook

The repository's [`deps-lsp-check` hook](../cli.md#pre-commit-hook) runs on
`.csproj`/`.fsproj`/`.vbproj`, `Directory.Packages.props`, `Directory.Build.props`,
`Directory.Build.targets` and `packages.config`. Other imported files do not trigger it on their
own.

## Nested and Conditional `<Version>` Elements

MSBuild lets a project set an item's version in the `Version` attribute, in `<Version>` child
elements, or in both. This applies to `<PackageReference>` and to `<PackageVersion>` in
`Directory.Packages.props`. `deps-nuget` handles the cases as follows:

- **No conditional child:** the last `<Version>` child decides, as in MSBuild. Without children, the
  attribute is the version.
- **A conditional child and two or more candidates** (the attribute and the children together): no
  single version is knowable, so every candidate becomes its own dependency, in document order, each
  anchored on its own range. Each candidate is checked for vulnerabilities, and a vulnerable one gets
  a finding on its range.
- **Empty, undecodable or `$(Property)` candidates** collapse into one extra entry that has no
  requirement. It is reported as "not checked": nothing is known about it, so it is neither judged
  outdated nor scanned.

```xml
<PackageReference Include="Newtonsoft.Json">
  <Version Condition="'$(UseOld)' == 'true'">12.0.1</Version>
  <Version Condition="'$(UseOld)' != 'true'">13.0.3</Version>
</PackageReference>
```

Here `12.0.1` and `13.0.3` are both checked. Because each candidate is a dependency of its own,
hover and the outdated diagnostic can appear once per candidate.

**Updates.** Every candidate is checked for vulnerabilities, and each outdated one is flagged on its own
line. Items with several candidates are never rewritten in bulk: the code lens, "Update all outdated" and
`deps-cli update` leave them alone, because picking one version would collapse the conditions. `deps-cli
update` lists them in the plan as `one of several version constraints of this package; rewriting it would
collapse them`. To change one, use the per-position quick fix on that candidate. A single conditional child with no
other candidate is read as the version.

## `Update`, `Remove`, and `VersionOverride`

MSBuild project files and `Directory.Packages.props` also support item updates, removals, and
Central Package Management overrides:

- **`<PackageReference Update="...">`**: when it carries a `Version`/`<Version>` or
  `VersionOverride`/`<VersionOverride>`, `deps-nuget` checks it as a dependency. An unconditional
  `Update` supersedes any earlier same-file `Include` for the same package (case-insensitively), so
  that earlier `Include` is no longer checked or rewritten by updates. A conditional `Update` (or one
  with conditional version children) marks both the still-effective entry and the `Update` entry as
  multiple-constraint entries — each is checked individually, bulk updates leave them alone, and
  per-position quick fixes can still edit them.
- **Metadata-only updates, removals, and metadata blocks**: `<PackageReference Update="Foo"
  PrivateAssets="all" />` (no version or override), `<PackageReference Remove="..." />`, and
  elements inside `<ItemDefinitionGroup>` or `<Target>` without `Include`/`Update` are ignored
  without emitting invalid-declaration notices.
- **`VersionOverride` (Central Package Management)**: both the `VersionOverride="..."` attribute
  and `<VersionOverride>` child elements are supported on `<PackageReference>` (and
  `<PackageVersion>`). An unconditional `VersionOverride` masks `Version`/`<Version>` on the same
  item. When conditional `<VersionOverride>` children appear alongside `Version`/`<Version>` without
  an unconditional override, every candidate is checked and marked as a multiple-constraint entry.

## Deprecated Packages

nuget.org lets an author mark a package version deprecated. When the latest version of a package carries
that mark, `deps-lsp` shows the [package deprecation diagnostic](../cross-ecosystem/version-diagnostics.md#package-deprecation-diagnostics-issue-205)
(severity from `diagnostics.deprecated_severity`) and a `### Deprecated` hover section. The reason
text combines the registry's `reasons` (`Legacy` reads "legacy package", `CriticalBugs` reads "critical
bugs"; `Other` and unknown values add no text) with the author's message. The latest stable
version is checked even when it sits behind many newer pre-releases.

When the author names an alternate package, hover displays `Suggested replacement: <package>`, and
a `Replace with <package>` quick fix renames the dependency in place. That quick fix is offered
only for `nuget.org` packages under **direct** version management (`<PackageReference>` without
Central Package Management, `packages.config`, or a project/props file that sets
`<ManagePackageVersionsCentrally>false</ManagePackageVersionsCentrally>`):

- A private feed's deprecation is still reported, but its alternate package is never offered as a
  rename target. Whether a feed is nuget.org is decided by the feed's service index, so a
  `NuGet.Config` that declares nuget.org explicitly is trusted too.
- An alternate package whose id is not a valid NuGet package id is dropped: no hover line, no quick fix.
- Under **Central Package Management** (`Directory.Packages.props`, or a project governed by
  `<ManagePackageVersionsCentrally>true</ManagePackageVersionsCentrally>` declared locally or
  inherited from `Directory.Packages.props`), the `Replace with <package>` quick fix is suppressed
  so a single-file rename cannot leave `.csproj` and `Directory.Packages.props` out of sync
  (`NU1010`). Hover still shows `Suggested replacement: <package>`, while the `Cmd+.` footer is
  omitted when no code actions apply. The data comes from the registration hive, so a feed
without `RegistrationsBaseUrl`, or a failed registration request, gives no finding while the version
list stays intact. Detection does not depend on `freshness.enabled`; hover and the version lookup
share one registration walk.

## Private/Custom Feeds

A NuGet dependency whose applicable feed is overridden via a repository's
`NuGet.Config` `<packageSources>` (Azure Artifacts, GitHub Packages, an internal
Artifactory/BaGet/ProGet instance) gets the same hover/diagnostic/completion
value a plain `api.nuget.org` dependency gets, instead of always querying the
public feed regardless of what the project actually configures.

**Discovery — every in-repo ancestor file, merged root-to-leaf**: `deps-nuget`
walks upward from the manifest's directory toward the filesystem root (capped at
64 directories), checking `NuGet.Config`/`nuget.config`/`NuGet.config` at each
level, and merges **every** file it finds — not just the nearest one — applying
them in root-to-leaf order. A `<clear/>` anywhere in that chain is sticky for
every file below it: a repo-root `NuGet.Config` with `<clear/>` plus a private
feed stays cleared even for a subproject whose own `NuGet.Config` adds a second
feed without repeating `<clear/>`. The user-profile file is not part of this
walk (see Authentication below). If the walk reaches it, for a project below the
directory that holds it, it is still read once, as your user-level file, so its
credentials keep working. The machine-wide config is not read.

**Vulnerability scanning.** A dependency resolved through a plain feed chain is not sent to OSV,
because the feeds cannot be verified as a mirror of `nuget.org`. This covers a chain where
`<clear/>` or `<remove key="nuget.org"/>` left no `nuget.org` hop, and also an additive chain that
still reaches `nuget.org` next to an extra feed. The skip is reported through the "vulnerability
data not checked" stderr note of `deps-cli check` and `--fail-on unchecked`. A dependency
routed by a `<packageSourceMapping>` group is private: it is not scanned either, and
`--fail-on unchecked` fails on it.

**Order inside one file**: `<clear/>` in `<packageSources>` applies where it stands. An `<add>` or
`<remove>` before it in the same file has no effect, and those after it apply.

`<clear/>` also works in `<disabledPackageSources>`, `<packageSourceCredentials>` and
`<packageSourceMapping>`. It drops the entries before it in the same file, and those of project
files farther from the manifest; entries after it, and those of nearer files, stay. A `<clear/>`
inside a `<packageSource>` of the mapping does not count.

A project file's `<clear/>` never removes the credentials or disabled sources of your user profile.
After a mapping `<clear/>`, your profile's mapping rules stay too, so a repository cannot get a
privately mapped name asked elsewhere. The exception is a profile rule that names `nuget.org`: it
is dropped, because it would send the repository's own private names there. NuGet itself rejects a
file with `<clear/>` in `<packageSourceCredentials>`; here it applies as in the other sections.

**Additive by default**: a `NuGet.Config` with no `<clear/>` adds its declared
sources alongside the implicit `api.nuget.org` source, matching `nuget.exe`'s
own default-source-preservation behavior — a package present only on the new
feed and a package present only on `api.nuget.org` both keep resolving
correctly.

**`<packageSourceMapping>` (dependency-confusion defense) takes priority when
present**: NuGet 6.0+'s recommended `<packageSourceMapping>` element
(`<packageSource key="..."><package pattern="..." /></packageSource>`) is
honored when declared with at least one pattern — every dependency is then
routed by pattern match (bare `*`, a trailing-`*` prefix glob, or an exact id;
longest/most-specific match wins, exact beats prefix, ties make every tied
source eligible) instead of the additive chain above. A package matching no
pattern shows no version data (real NuGet fails restore with `NU1100` in this
case) rather than falling through to an unmapped feed — this is what actually
closes the dependency-confusion attack `<packageSourceMapping>` exists for:
without honoring it, an internal package name could still be looked up against
`api.nuget.org` on a cache miss. `<packageSourceMapping>` rules are merged
across the same root-to-leaf ancestor chain as `<packageSources>` — a broader
ancestor mapping rule is never silently dropped by a narrower leaf file's own
mapping. Only an explicit `<clear/>` drops the rules of farther project files. A mapping key that is the
literal `nuget.org` and names no declared `<packageSources>` entry resolves to the
real public feed rather than failing closed — the common real-world shape,
since `nuget.org` itself typically lives in the machine/user-profile config
this feature does not read.

**`<disabledPackageSources>`/`<packageSourceCredentials>`/`<remove>` are
respected**: a source disabled via `<disabledPackageSources><add key="..."
value="true" />`, removed via `<packageSources><remove key="..."/>`, or with an
associated `<packageSourceCredentials>` block is excluded from resolution
entirely. Excluding a source does **not** by itself mean the affected
dependency shows no data: with no `<clear/>` in the chain, the exclusion just
falls back to the implicit `api.nuget.org` default — the same additive-source
model FR-003 already documents, since the excluded source is simply treated as
if it had never been declared. It becomes a hard failure only when the chain
also has a `<clear/>` (or an explicit `<remove key="nuget.org"/>`) in effect,
leaving nothing for the exclusion to fall back to. Key matching is
case-insensitive and additionally compares against NuGet's `_xHHHH_`-encoded
child-element-name form (a source named `Corp Feed` appears as
`<Corp_x0020_Feed>` under `<packageSourceCredentials>`).

**Authentication (issue #561)**: a **user-profile-tier** `NuGet.Config`
(Windows `%APPDATA%\NuGet\NuGet.Config`; Unix `$XDG_CONFIG_HOME/NuGet/NuGet.Config`
if set, else `~/.config/NuGet/NuGet.Config`, else `~/.nuget/NuGet/NuGet.Config` —
the first-existing candidate, never merged) is now discovered once at server
start and its `<packageSourceCredentials>` `ClearTextPassword`/`Username`
values are parsed and expanded (`%ENV_VAR%` syntax, re-evaluated on every
resolve so rotating the variable's value takes effect without a file edit). A
credential declared there under key `K` attaches as a `Basic` `Authorization`
header to a repo-declared source **only when all of**: the repo entry's own
key overlaps exactly one user-profile credential; that credential's key
overlaps exactly one user-profile `<add>`; and the repo entry's URL is
**byte-identical** to that `<add>`'s URL (origin-level matching is
deliberately not enough — see below). Any partial match — same key, different
URL; an ambiguous double-match; a `%ENV_VAR%` that is unset; a DPAPI-encrypted
`<Password>` — fails the source closed exactly like an unauthenticated
credentialed source always has, **never** queried anonymously. A repo-tier
`<packageSourceCredentials>` block still forces the same unconditional
fail-closed behavior as before this feature, regardless of any user-profile
match.

Why full-URL equality, not origin equality: `pkgs.dev.azure.com` and
`nuget.pkg.github.com` are shared by every tenant/organization on that host. A
hostile repository could otherwise declare its *own* project's URL under the
same `key` your user profile trusts and receive your PAT on a same-origin,
different-project request. Requiring the exact URL closes that; it also means
the credential is never sent anywhere off the declared feed's origin, even
via a redirect a compromised or misconfigured service index tries to induce.

A credential named for the real `api.nuget.org` (e.g. an Azure-Artifacts
upstreaming setup) never forces a source closed and never attaches — that
lookup was already unauthenticated before this feature and stays that way,
since it is not the leak this feature closes (see "Corrections" below).

**`registries.nuget_user_profile_sources`** (default `false`): with the
setting off, a user-profile file contributes **credentials only** — its own
`<clear/>`/`<remove>`/`<disabledPackageSources>`/`<packageSourceMapping>`
reach no project, and a user-profile-only `<add>` (nothing in the repo names
it) is inert. Turning it on additionally makes such an `<add>` a routing hop
— covering the common `dotnet nuget add source` workflow with no
repo-committed `NuGet.Config` — at the cost of downgrading every dependency
resolved through it to `AlternateRegistry` (OSV/deps.dev/hover-trust
suppressed, same tradeoff any private feed already carries). A
`<disabledPackageSources>` entry in your own profile still withholds your
credential from a matching repo-declared source even with the setting off —
it only ever suppresses the credential, never machine-wide-disables that
source for other projects.

**Fail-closed on misconfiguration**: an invalid feed URL (non-https, userinfo,
malformed, a local/UNC filesystem path, or `protocolVersion="2"`) shows no
version data if it is the only remaining viable source, or is dropped (with a
logged warning) if other valid sources remain. A `<clear/>` that removes every
source down to zero — with or without an invalid entry left to name — is an
explicit fail-closed state, never a silent fallback to `api.nuget.org` (the
same issue #248/#502/#513 regression class Cargo/npm/PyPI already closed).

**Unreadable configuration.** A `NuGet.Config` that exists but cannot be read, such as a dangling
symlink or a directory in its place, is not treated as absent. Packages that would otherwise be
looked up on `api.nuget.org` are left unchecked. This applies to repository files, and to your
user-profile file when `registries.nuget_user_profile_sources` is on.

**Proxies.** A feed your user-profile `NuGet.Config` declares (and a repository source whose URL
equals one) is an [operator-owned registry](../configuration.md#operator-owned-registries): it
follows your system proxy like `api.nuget.org`, fetched over the same origin-confined transport,
and a credential bound to it still goes only to its declared origin. Feeds only a repository
declares stay workspace-guarded and direct by default (see
[Proxies and guarded registry traffic](../configuration.md#proxies-and-guarded-registry-traffic)).

**Reachability policy**: a source URL equal to one your user-profile `NuGet.Config` declares (and
has not removed or disabled there) is trusted and **ignores `registries.workspace_registries`,
including `"off"`**, whether or not `registries.nuget_user_profile_sources` routes that file; it
may resolve to a private address under `"public_only"`. Equality is per URL, so the same host
with another path is not trusted. Every other source is governed by the setting documented in
[Cargo](cargo.md#customprivate-registries), including its
[connect-time message](cargo.md#customprivate-registries) for a host that resolves to a blocked
address (a blocked feed halts the chain with that message). Additionally,
a workspace-declared feed's own service-index resource URLs
(`PackageBaseAddress`/`SearchQueryService`/`RegistrationsBaseUrl`) are
re-validated against this same policy before being trusted — NuGet's service
index is a two-hop indirection (a top-level feed URL resolves to a JSON
document naming further per-capability resource URLs) with no equivalent in
Cargo's/npm's/PyPI's single-URL registry model, so a validated top-level host
could otherwise redirect resolution to an internal host via its own service
index.

**Corrections (issue #561/#562)**: two limitations previously listed here are
now closed, not accepted risk:
- A workspace-declared/alternate feed's flat-container, service-index, and
  registration-hive fetches now go through an origin-pinned,
  connect-address-guarded transport — a redirect off the resolved
  `PackageBaseAddress`/`RegistrationsBaseUrl` to a different host is stopped,
  matching the guarantee `api.nuget.org` itself already had. Registration-hive
  enrichment (publish-time freshness, the hover-only `*(unlisted)*` marker) is
  no longer skipped for these feeds.
- **Wording fix, not a new claim**: the FR-008 public-index carve-out (a
  user-profile credential named for `nuget.org` never forces a source
  closed) is *not* a claim that querying `api.nuget.org` by package name is
  leak-free — it already leaks the name to Microsoft, which is the exact
  leak class #561 exists to close for a genuinely private feed. The
  carve-out exists only because `deps-lsp` already performs this
  unauthenticated public-index lookup today, and this feature must not
  regress that already-shipped behavior. A user who wants the public index
  itself treated as private should not declare it in `<packageSources>`.

**Known limitations**:
- Editing `NuGet.Config` does not take effect until the affected manifest is
  next reparsed — no dedicated file watcher. A user-profile config created
  after server start is picked up only on restart (discovered once, not
  re-walked per parse). Flipping `registries.nuget_user_profile_sources` via
  `workspace/didChangeConfiguration`, in contrast, re-parses already-open
  manifests immediately and purges an already-registered `AlternateRegistry`
  chain (issue #592) — only a direct `NuGet.Config` file edit still needs a
  reparse to be picked up.
- Authentication is user-profile-tier only (see above) — a repo-tier
  `NuGet.Config` can never carry a credential, even opt-in: a cloned
  repository controls both the credential-shaped value and the destination
  URL it would be sent to, an arbitrary-secret-exfiltration primitive no
  settings key can safely gate.
- DPAPI-encrypted `<Password>` values are permanently out of scope
  (Windows-only, not portably decryptable) — rejected at parse time, never
  silently dropped.
- The machine-wide config tier (`/etc/opt/NuGet/Config`,
  `%ProgramFiles(x86)%\NuGet\Config`) is not read — explicit non-goal, same
  cut as the user-profile-vs-repo boundary above.
- A dependency resolved to a private feed drops out of OSV vulnerability
  scanning, the deps.dev supply-chain signal, and the hover trust badge, and
  its hover heading omits the `nuget.org` package-page link (it would be
  misleading next to live private-feed data). Declaring
  `<packageSourceMapping>` narrows this considerably: only genuinely-private
  ids (ones that don't resolve to the real `api.nuget.org` source, identified
  by URL, never by a source's `key`) lose the signals. Without a mapping,
  adding one internal feed suppresses these signals for every dependency in
  the project, including ones still resolving from `api.nuget.org` via the
  implicit fallback hop.
- Package-name completion searches only `api.nuget.org` and never a private
  feed. It offers nothing when your configuration routes the name elsewhere; see
  [Package-Name Completion](../cross-ecosystem/conventions.md#package-name-completion).

## Release-Freshness Coverage

NuGet's freshness signal (gated by `freshness.enabled`, default `true`) works, but **only for
the newest ~8 versions of a package** — for any feed that exposes a `RegistrationsBaseUrl`
resource in its service index (nuget.org always does), ages come from walking the registration
hive's pages backwards from the newest, stopping once enough recent versions are covered. This
is a deliberate MVP trade-off, not an oversight: completion filters by the typed prefix
*before* truncating to the versions it renders, so a prefix that selects only older versions
(e.g. typing `6.` against a package whose newest release is `9.x`) renders those versions with
no age at all, even though hover on the same package shows ages normally (hover only ever
renders the newest ~8 anyway). A private V3 feed (Azure Artifacts, BaGet, GitHub Packages) that
omits `RegistrationsBaseUrl` entirely degrades to `published_at: None` for every version, with
the version list itself unaffected. Unlisted versions (the registration hive's `1900-01-01`
sentinel date) never render a bogus age. Added cost is typically zero extra round trips (the
version list and the registration index are fetched concurrently), one extra round trip when a
package's registration hive externalizes its last page.

See [npm](npm.md#release-freshness-coverage) for the other half of this shared signal — the two
ecosystems pay for freshness in very different ways.
