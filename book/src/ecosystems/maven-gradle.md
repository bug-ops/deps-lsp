# Maven & Gradle

Gradle resolves coordinates against the same Maven Central registry client Maven uses (adding
the Gradle Plugin Portal for plugin markers only), so most of Maven's behavior —
version comparison, range matching, freshness — applies identically to both ecosystems. This
chapter documents them together; ecosystem-specific notes are called out where they diverge.

## Basics

**Maven** manifests are `pom.xml` files. `deps-lsp` reads `<dependency>` entries under
`<dependencies>` and `<dependencyManagement>`, plus `<plugin>` entries under `<build><plugins>`:

```xml
<dependencies>
  <dependency>
    <groupId>org.apache.commons</groupId>
    <artifactId>commons-lang3</artifactId>
    <version>3.14.0</version>
  </dependency>
</dependencies>
```

A `<plugin>` without a `<groupId>` is checked under `org.apache.maven.plugins`, as Maven itself
does. A plugin's own `<dependencies>` are checked and updated like any other dependency (one
without a `<groupId>` is reported as declaring no coordinate). Elements nested in `<exclusions>`
or `<configuration>` never replace the coordinates or version of the entry around them.

Coordinates and versions written as `<![CDATA[...]]>` are read, and an update rewrites the text
inside the CDATA section. The same applies to `<properties>` values, repository `<url>` values
and the project's own coordinates. A value split into several text or CDATA fragments is read but
never rewritten.

XML character references (`&#46;`) and the five predefined entities (`&amp;`, `&lt;`, `&gt;`,
`&quot;`, `&apos;`) are decoded. A version written with one is checked like any other, but it is
never edited. An unknown entity (`&custom;`) or an invalid character reference makes the value
unreadable: in a `<groupId>`, `<artifactId>` or `<version>` it marks the dependency or plugin as
an invalid declaration, in another child element such as `<scope>` it is ignored, a property
with one is not defined (so a `${...}` use of it stays unresolved) and a repository URL with
one is ignored.

Hovering over `commons-lang3` or `3.14.0` queries **Maven Central**
(`repo1.maven.org/maven2`) for the artifact's `maven-metadata.xml`, showing the latest
release and recent version history. A `groupId` under `androidx.*`, `com.google.firebase.*`,
`com.google.android.*`, `com.google.gms.*`, or `com.android.*` resolves against **Google
Maven** (`dl.google.com/dl/android/maven2`) instead — Google does not mirror these artifacts
to Maven Central. The **Gradle Plugin Portal** (`plugins.gradle.org/m2`) is queried only by
Gradle, and only for a plugin marker (`<id>:<id>.gradle.plugin`); a `pom.xml` never reaches it.
A marker's versions are combined from Maven Central and the portal. A repository without the
marker is skipped, but any other failure fails the whole lookup, so a portal outage also affects
plugins that Maven Central has. A library published only on the portal (a `buildscript` `classpath`
artifact, say) is reported as unknown. Completion
for `<groupId>`/`<artifactId>`/`<version>` uses Maven Central's Solr search API
(`search.maven.org/solrsearch`). Maven has no lock file — the version written in `pom.xml` (or
resolved through a `${property}` reference, see below) is always the "in-use" version.

Inside a `pom.xml`, `${project.parent.groupId}`, `${project.parent.version}` and the `pom.*`
aliases resolve too. `<parent>` coordinates are kept apart from the project's own, and supply
`project.groupId` and `project.version` only when the project declares none.

**Gradle** manifests are `build.gradle` (Groovy DSL), `build.gradle.kts` (Kotlin DSL),
`settings.gradle`/`settings.gradle.kts` (for `pluginManagement {}` dependencies), and
any `*.versions.toml` file (the Gradle **version catalog** format, for example `gradle/libs.versions.toml` or `gradle/plugins.versions.toml`). Catalogs declared in `settings.gradle(.kts)` under another file name are recognized too (see [Version Catalogs](#version-catalogs-gradle)). A dependency declared in
any Gradle configuration — `implementation`, `api`, `testImplementation`,
`androidTestImplementation`, `compileOnly`, `classpath`, the legacy `compile`/`testCompile`/
`provided`, and their variant-prefixed forms — is recognized:

```kotlin
dependencies {
    implementation("com.google.guava:guava:33.0.0-jre")
    testImplementation("junit:junit:4.13.2")
}
```

Build scripts are read statement by statement, so a dependency may be written in any of the usual
notations, on one line or spread over several, and comments never produce dependencies:

```kotlin
dependencies {
    implementation("com.google.guava:guava:33.0.0-jre")                  // coordinate string
    implementation("org.slf4j:slf4j-api:2.0.9", "ch.qos.logback:logback-classic:1.4.14")  // several coordinates
    implementation(group = "org.apache.commons", name = "commons-lang3", version = "3.14.0")  // named arguments
    implementation("org.apache.commons", "commons-text", "1.11.0")       // Kotlin positional form
    // implementation("com.example:old:1.0")  <- ignored, it is a comment
}
```

```groovy
dependencies {
    implementation group: 'org.apache.commons', name: 'commons-lang3', version: '3.14.0'
    implementation 'com.google.guava:guava:33.0.0-jre', 'junit:junit:4.13.2'
}
```

Plugin versions are checked as well, through each plugin's marker artifact: in the top-level
`plugins {}` block of a build script or settings file, in `pluginManagement { plugins {} }`, and
in a version catalog's `[plugins]` section.

```kotlin
plugins {
    kotlin("jvm") version "1.9.22"
    id("com.github.ben-manes.versions") version "0.51.0"
}
```

A plugin version that is not a literal is reported as not checked.

Comments (`//` and `/* */`) are ignored in Groovy, Kotlin and `settings.gradle(.kts)` files, so
a commented-out dependency, repository or plugin never shows up in hover or diagnostics. A
`platform(...)` wrapper is looked through, and a call that cannot be read is reported as an invalid
declaration instead of being dropped silently.

These forms are read as well:

```groovy
dependencies {
    'implementation' 'com.google.guava:guava:33.0.0-jre'          // quoted configuration name
    add('implementation', 'junit:junit:4.13.2')                   // add(...)
    myCustomConf 'org.slf4j:slf4j-api:2.0.9'                      // any configuration
    implementation('org.apache.commons:commons-lang3') {
        version { strictly '3.14.0' }                             // rich version
    }
}
dependencies.implementation 'org.apache.commons:commons-text:1.11.0'
```

`create(...)`, `testFixtures(...)` and `kotlin(...)` arguments are read too. An argument that might
hold a coordinate but cannot be read (`ext.x`, `Deps.junit`, a bare variable) is reported as not
checked. Local references such as `project(":core")` or a version catalog accessor stay silent.

Calls to Gradle and Kotlin helpers such as `requireNotNull(...)`, `checkNotNull(...)`, `error(...)`,
`TODO(...)`, `evaluationDependsOn(...)` and the logging calls (`info`, `warn`, `debug`, `lifecycle`)
are not mistaken for custom configurations, so they are not reported as not checked.

A variable in a group or artifact name is resolved from the script's string variables and
`gradle.properties` in Gradle, and from `<properties>` in Maven. A name that cannot be resolved is
reported as not checked instead of being looked up. A version variable resolves the same way: the
script's own variables first, then `gradle.properties`.

Custom configurations are also read inside control flow (such as an `if` block) and
`constraints {}`. A call without parentheses such as `myConf dep` is reported as not checked.

A property chain such as `libs.guava` stays silent when its root is a version catalog or an object
of the build:

- a catalog declared by the nearest settings file, or the default `gradle/libs.versions.toml`;
- without a readable settings file, `libs` and any `*Libs`;
- `projects`, `sourceSets`, `configurations`, `layout` and `android`;
- `compose`, only when the script applies `org.jetbrains.compose` (in `plugins {}`, directly or
  through a catalog `alias(...)`, without `apply false`, or with `apply plugin`). A plugin applied
  by another script is not seen.

Any other chain, such as `deps.log4j` defined in a parent or applied script, is reported as not
checked.

```toml
# gradle/libs.versions.toml
[versions]
guava = "33.0.0-jre"
[libraries]
guava = { module = "com.google.guava:guava", version.ref = "guava" }
```

`deps-gradle`'s own parser dispatches by file name/extension into a dedicated Groovy, Kotlin,
`.properties`, `settings.gradle(.kts)`, or version-catalog sub-parser — but all of them resolve
coordinates through the *same* Maven Central registry client Maven uses (see the top of this
page), so hover/completion/diagnostics behavior described for Maven below applies to Gradle too
unless a section says otherwise.

Gradle's dependency locking (`gradle.lockfile`) supplies the in-use version, which is what
outdated/up-to-date diagnostics compare against. The lock file is read from the manifest's own
directory (a catalog in `gradle/*.versions.toml` also checks one level up, the project root),
and a lock file in an ancestor directory is never used for a build script.
`buildscript { dependencies { classpath(...) } }` dependencies resolve from
`buildscript-gradle.lockfile` and every other dependency from `gradle.lockfile`, so the same
coordinate can show a different version in each. A name locked only in the other file shows no
in-use version. When neither file exists, the legacy `gradle/dependency-locks/<configuration>.lockfile`
layout supplies the lock set (every file merged; `buildscript-*` files count as the build-script
scope, `settings-*` files are skipped). If scanning `gradle/dependency-locks/` encounters an
unreadable directory, permission error, or truncated listing (directory-walk gaps), `deps-lsp`
logs a warning and `deps-cli` reports each gap on stderr; when no lock file is found and walk gaps
occurred, the lock lookup is treated as failed rather than absent. Known limitation: classpath
dependencies show no lock-file version before the first registry fetch completes.

With `deps-cli update --lockfile regenerate`, a build on the legacy `gradle/dependency-locks` layout is
migrated to `gradle.lockfile`, because Gradle 7 and later cannot write the legacy layout. If the migration would
move unrelated modules, the run fails as `lock-state-drift` and restores every file; the same check applies to every `--update-locks` run, so a regeneration that gains or loses a coordinate other than the pinned ones is refused. A lock-file-only pin that Gradle locks at or above the fix version (a dynamic declaration resolving newer) is accepted; a pin made by a manifest edit must lock exactly the target. A version update on such a build works in one
run: the layout is migrated at the currently locked versions, then the edit is applied; a dependency locked at
several versions, or without a single declaration, is refused (`legacy-lock-layout`) until you migrate once
with `gradle :<project>:dependencies --update-locks <group:module>`, commit and rerun. Legacy lock files are then deleted
and reported as migrated or stale, and `--open-pr` commits the new `gradle.lockfile` and the deletions. A
legacy directory beside an existing `gradle.lockfile`, or one holding a `settings-*` lock, is refused with
an actionable message (see the CLI chapter).

## Version Catalogs (Gradle)

Catalog libraries are checked like any other Gradle dependency: outdated versions, vulnerabilities,
hover, inlay hints and code actions. Besides the table form shown above, the short notation
`alias = "group:artifact[:version]"` is supported:

```toml
# gradle/libs.versions.toml
[libraries]
guava = "com.google.guava:guava:33.0.0-jre"
```

A catalog declared in `settings.gradle(.kts)` under a name that does not end in `.versions.toml`
is recognized in the editor and in the CLI:

```kotlin
// settings.gradle.kts
dependencyResolutionManagement {
    versionCatalogs {
        create("tools") { from(files("gradle/tools.toml")) }
    }
}
```

The settings file is scanned with a tokenizer, so comments (`//`, `/* */`), string decoys, braces
inside strings and a `from(` call split across lines are handled correctly. The declared path
may lead out of the settings directory with `..` (a sibling `catalogs/` folder, say) and may have
a hidden name.

An unreadable `[libraries]` entry (malformed short notation, or a table without `module` or
`group` + `name`) produces a Warning diagnostic in the editor and in `deps-cli check` instead of
being dropped silently. A `libraries` or `plugins` key that is not a table is reported too,
once, at the key.

When you save a settings file, open documents are re-evaluated: a newly declared catalog is
checked with the text in your editor, and a catalog that is no longer declared has its
diagnostics cleared. This needs a client that supports watched-file notifications. The server
keeps the text of up to 256 not-yet-recognized documents (16 MiB in total). A document beyond
that is not picked up by the re-evaluation; a later request reads it from disk, so unsaved edits
show only after your next change.

Limits of settings-declared catalogs:

- The path must be relative, end in `.toml` and contain no `$` interpolation. At most 256
  declarations per settings file are honoured.
- Settings files are looked up in two places: up to the nearest 64 settings-bearing directories
  above the catalog (preserving composite and nested builds), and direct child directories of the
  catalog's two nearest parent directories for routing (sibling layouts). When determining which
  settings files govern a catalog's repositories, `deps-lsp` additionally searches downward via a
  bounded walk up to 6 levels below each of those ancestor directories (capped at 4,096 entries per
  directory, 8,192 directories, and 2,048 parsed settings files, skipping build outputs and
  dependency trees). Settings files elsewhere are not found.
- The sibling lookup never leaves the project: it stops at the outermost of the nearest `.git`
  directory and your workspace folder. In the CLI the second limit is the working directory for a
  file given by path or a directory inside it, and the walked directory for a directory outside it. Without either, it does not run. It also skips hidden and symlinked
  directories and reads a bounded number of entries and settings files.
- The CLI directory walk visits a hidden catalog only when a settings file found in the same walk
  declares it, and the catalog lies inside the walked directory.
- Any `*.toml` file handed to the Gradle parser is treated as a catalog.
- A `deps.toml` declared as a catalog is not loaded as `deps-cli`
  [configuration](../cli.md#configuration-depstoml); a warning on stderr says so.
- The pre-commit hook matches every `*.versions.toml` file, but not a settings-declared catalog with
  an arbitrary name such as `gradle/deps.toml`: staging only that file does not trigger the hook.
  Run `deps-cli check` on it directly (#2167).

## Non-Registry Dependency Sources (Maven)

A Maven `<dependency>` with `<scope>system</scope>` and a `<systemPath>` — an explicit
locally-provided JAR, never resolved from Maven Central — is classified as a non-registry
dependency instead of defaulting to Maven Central. A dependency resolved this way is never
sent to Central, drops its public-registry hover link, and is excluded from OSV
vulnerability scanning against the public artifact coordinates (resolves #1202). A
system-scope dependency with a missing or empty `<systemPath>` still falls back to
Central-resolvable, since scope alone isn't a locally-provided binding without a path.

A `<repositories>/<repository><url>file://...</url>` declaration is a second, independent
non-registry source: since Maven's `<repository>` element has no per-package binding (every
declared repository is tried, in order, for any dependency), each dependency in that
`pom.xml` is individually probed against the standard Maven repository layout
(`<group-path>/<artifact>/<version>/<artifact>-<version>.jar`) under every declared `file://`
repository directory, and only classified as non-registry when its jar is actually found
there (resolves #1503). A dependency with no matching jar under any `file://` repository — an
implicit Maven Central dependency declared in the same file, for example — keeps its normal
Central-resolvable classification; a version-range requirement (e.g. `[1.0,2.0)`) and a
`<plugin>` entry or its `<dependencies>` (which resolve through the separate
`<pluginRepositories>` config) are never probed this way. `${project.basedir}` (the pom.xml's own containing directory) resolves
correctly in the repository URL, but a `file://` URL that carries a host — a potential
Windows UNC path — is rejected outright rather than probed, since resolving it could make
Windows silently attempt SMB authentication against that host.

**Known limitation**: a `file://` repository that happens to mirror or cache Maven Central
(e.g. a local `~/.m2/repository` cache or an offline CI mirror declared as a `<repository>`)
causes every dependency whose jar is actually cached there to lose OSV/outdated coverage,
even though it is really a Central-sourced dependency — the probe has no way to distinguish
"genuinely local-only" from "a local mirror of a public registry." The probing pass also
spends a bounded total budget of filesystem checks across the whole document; once
exhausted, every remaining dependency keeps its current (usually `Registry`) classification,
so a genuinely local dependency declared very late in an unusually large `pom.xml` may be
missed.

**Gradle**: Gradle has no per-dependency local-source syntax analogous to Maven's
`systemPath` (`project(":core")`/`files()`/`fileTree()` dependencies are deliberately not
surfaced as version-checkable dependencies at all, so no Gradle dependency ever carries a
local source through this pipeline that way). Instead, a `repositories { <repo> { content {
include*(...) } } }` restriction (Gradle 6+,
Groovy and Kotlin DSL, including `maven("url") { }`/`url.set(uri("..."))` call-site
spellings and the paren-less Groovy form `includeGroup 'org.example'`) is read as a per-dependency non-registry classification signal: a dependency
whose group matches a `content {}` restriction scoped to a repository with an explicit URL
is classified as a custom-registry source the same way Maven's `systemPath` is (resolves
#1212). The common shorthand repos
`google()`/`mavenCentral()`/`gradlePluginPortal()`/`mavenLocal()` (which frequently carry
their own `content {}` filter, e.g. Android's canonical `google { content {
includeGroupByRegex("androidx.*") } }`) are never reclassified this way, since they are
themselves registry-shaped (the exception is `exclusiveContent` with `mavenLocal()`, below). A `content {}` restriction declared inside a `buildscript {}`
block (plugin resolution) never affects the project's own `dependencies {}` classification.
Versioned plugins are governed by the filters of `pluginManagement { repositories {} }` in the
root settings file instead, including those in scripts the settings file applies
(`apply from: "$rootDir/..."` or `"$settingsDir/..."` among them).
If that block lists repositories but none of `mavenCentral()`, `google()`, `gradlePluginPortal()`
or `jcenter()` (outside `exclusiveContent`), no plugin is looked up publicly. A public repository
written as a `maven { url ... }` counts as private here. Without the block, plugins are looked up
as usual.

A content filter counts only in the `repositories {}` body it appears in, not in a sibling body of
the same file.

Libraries are not looked up on Maven Central when every repository a build declares is private
(`maven { url ... }` without a content filter, `ivy`, `flatDir`, or `mavenLocal()` alone). They are
reported as unchecked, like other claimed dependencies below. A repository declared by the
URL of a known public host (`repo1.maven.org`, `repo.maven.apache.org`, `maven.google.com`,
`dl.google.com`, `plugins.gradle.org`) counts as public.

`includeGroupAndSubgroups("com.acme")` matches the group `com.acme` and every group below it, such
as `com.acme.tools`. When several restrictions match one dependency, the literal filters
(`includeGroup`, `includeGroupAndSubgroups`, `includeModule`) take precedence over
`includeGroupByRegex`, even one declared earlier, and a regex that cannot be evaluated comes last.
Within one of these levels, the first declared restriction wins.

`includeModuleByRegex`, `includeVersion` and `includeVersionByRegex` are read too. The version
argument is ignored, so every version of a matching module counts as claimed.

`exclusiveContent {}` works the same way: its `filter {}` binds the matching dependencies to the
`forRepository {}` repository. A public shorthand such as `google()` there stays public, but groups
bound to `mavenLocal()` are never looked up publicly.

`mavenContent {}` is read like `content {}`, as are the dotted (`repositories.maven { }`,
`repositories.exclusiveContent { }`), chained and parenthesized-closure forms.

Filters declared elsewhere in the build apply too. For a build script or version catalog,
`deps-lsp` and `deps-cli` read:

| Source | What is read |
|---|---|
| Nearest settings file | Its filters, except those under `pluginManagement {}` or `buildscript {}` |
| Root and parent build scripts | Every filter applies, including a root script renamed with a literal `rootProject.buildFileName` |
| Applied scripts | `apply from:`, `apply(from = ...)` and `apply { from(...) }` with a literal relative path, optionally via `rootDir`, `projectDir` or `file(...)`, or with a path built from a script variable or a `gradle.properties` value (`apply from: scriptPath`, `"${scriptDir}/repos.gradle"`) |
| Build logic | Sources under `src/main` in `buildSrc` and in literal `includeBuild(...)` paths of `pluginManagement`, plus top-level `includeBuild(...)` builds that define plugins (see below) |
| Relocated projects | The build scripts of a project's logical parents, for a project moved with `project(':x').projectDir = file(...)` |
| Settings declaring a catalog | For a catalog outside the build, the settings files that declare it and their build |

A build does not need a settings file: a build script next to `gradle/libs.versions.toml` governs
that catalog.

```groovy
repositories {
    exclusiveContent {
        forRepository { maven { url 'https://repo.example.com/maven' } }
        filter { includeGroup 'com.example.internal' }   // never looked up publicly
    }
    mavenCentral()
}
```

**When in doubt, nothing is sent to a public registry.**

- A filter that cannot be read (a variable or interpolated string as an argument, for example)
  claims every dependency in the file for that repository.
- A filtered repository whose URL is not a literal (`maven { url = repoUrl; content { ... } }`)
  still claims the dependencies its filter matches.
- A governing file that cannot be read, a remote `apply from:` script (`://` URL, written literally
  or produced by variable/property expansion, unless `registries.gradle_remote_scripts` is set to
  `"ignore_unfetched"`), or an applied script or build-logic source over 1 MiB, claims every
  dependency.
- A symlink in the sources of build logic (`src`, `src/main` or anything below) claims every
  dependency. Symlinks there are never followed.
- A content filter that cannot be tied to a repository claims every dependency: one outside a
  readable `repositories {}` block, or any filter method name in a Java plugin source.
- An exceeded budget claims every dependency: more than 32 applied scripts or 4 levels of nesting,
  8 included plugin builds, 256 build-logic sources or 32 MiB of governing files, and the limits
  on directories walked and filters kept.
- A catalog whose declaring settings files could not all be searched or read claims every
  dependency, unless it is the root build's `gradle/libs.versions.toml` or that build declares it.
- A symlinked or unreadable directory in the area searched for those settings files counts as not
  searched. Without a `.git` directory, a symlinked direct sibling of the catalog's project is
  read through the link, and the lookup is incomplete if its settings cannot be read. An unreadable
  directory owned by another user is ignored, but one owned by you makes the lookup incomplete. So
  does a directory not seen at any depth below the searched ancestors. Incomplete means public
  lookups are withheld.
- Past a per-file limit (64 filter regexes or 512 filters, 1 KiB per regex, 1 MiB compiled, 2 KiB
  per repository URL), what cannot be evaluated or kept is treated as unknown, not as public.

Claimed dependencies get no public version or vulnerability lookup. The public shorthands never
claim any. When a whole build is stopped, the log names the file that caused it, once, with the
text `no dependency is looked up publicly`.

[`deps-cli check --fail-on unchecked`](../cli.md#failing-on-unchecked-vulnerability-coverage) fails
for claimed dependencies, whether they are bound to a private repository with a literal URL or to
one that cannot be determined.

**Known limitations.** In these cases filters can be missed, so a private coordinate can reach a
public registry:

- A remote `apply from:` script (`://` URL) is not fetched: by default
  (`registries.gradle_remote_scripts = "fail_closed"`), the build fails closed and withholds all
  public dependency lookups with a logged warning; setting `registries.gradle_remote_scripts` to
  `"ignore_unfetched"` in [Configuration](../configuration.md#configuration-reference) opts out and
  logs a warning once without withholding public lookups. An `apply from:` path built from
  something other than a script variable or a `gradle.properties` value is still not followed (a
  warning is logged).
- Declaring settings files are searched up to 6 levels below each of the nearest 64 settings-bearing
  directories above a catalog (via a bounded walk capped at 4,096 entries per directory, 8,192
  directories, and 2,048 settings parses). A catalog outside those bounds is not governed by that
  settings file.

A top-level `includeBuild(...)` outside `pluginManagement` counts as build logic when the included
build defines plugins: its root script, or a script of a project its settings include, applies
`java-gradle-plugin`, `kotlin-dsl` or `groovy-gradle-plugin`, or declares `gradlePlugin {}`. This
covers the common `build-logic/convention` layout with no root script. An included build that has
a settings file is read only under `src/main` of its root and of the projects it includes
(`include(...)`, `includeFlat(...)` and `projectDir` remaps), so an `includeBuild("..")` no longer
scans a whole parent repository. A settings file that cannot be read or computes its projects falls
back to the full walk.

In the editor, static file watches cover `settings.gradle`, `settings.gradle.kts`, `build.gradle`,
`build.gradle.kts`, `gradle.properties`, and `gradle/libs.versions.toml`. In addition, each Gradle
parse registers **per-parse dynamic watches** (up to 256 per session when the editor supports
dynamic `workspace/didChangeWatchedFiles` registration, prioritizing exact files before directory
subtrees):

- Exact-file watches for declared `from(files(...))` version catalogs (registered even if the
  catalog file does not exist yet when the settings file is opened), applied `apply from:` scripts,
  and governing scripts such as a renamed root script or parent build script.
- Subtree watches for `<root>/buildSrc` (even if absent when opened) and discovered `build-logic` /
  plugin-producing `includeBuild(...)` roots.

Editing, creating, or deleting any of those files triggers a re-evaluation of open Gradle
documents.

An `includeBuild("..")` in a sample project's `pluginManagement` can still scan a whole parent
repository when that build's settings file cannot be read or computes its projects, which can
exhaust the budgets and stop every public lookup for the sample.

## Your Own Mirror

`deps-cli` and `deps-lsp` ask your Maven mirror instead of Maven Central when it is named by
`MAVEN_REPO_CENTRAL`, or by `~/.m2/settings.xml` or, on Linux and macOS, `/etc/maven/settings.xml`:

```xml
<settings>
  <mirrors>
    <mirror>
      <id>corp</id>
      <mirrorOf>central</mirrorOf>
      <url>https://maven.corp.example/repository/central</url>
    </mirror>
  </mirrors>
</settings>
```

It is queried over `https`, under the [common rules](../cli.md#operator-index). The only login sent
is a user name and password written in the mirror's URL. In
[`deps-mcp`](../mcp.md#your-own-index), only `resolve_latest` queries it, and only without a
login.

The settings file qualifies when exactly one mirror moves repositories elsewhere, it is not blocked,
its `mirrorOf` is `*`, `external:*` or `central`, and no other repository is declared. `<servers>`
credentials are not read, so a mirror that needs them and has no login in its URL gives no data.

A mirror of `central`, and `MAVEN_REPO_CENTRAL`, serve only artifacts that come from Maven Central.
Google Maven groups such as `androidx.*` are not asked there and stay unchecked. An unreadable
`MAVEN_REPO_CENTRAL` means no mirror is used.

<a id="gradle-mirror"></a>

### Gradle

Gradle has no variable for a mirror, and init scripts are code that these tools do not interpret, so
packages an init script reroutes stay unchecked. Name the mirror in `DEPS_LSP_GRADLE_MIRROR` to
check them:

```bash
DEPS_LSP_GRADLE_MIRROR=https://maven.corp.example/repository/all deps-cli check build.gradle
```

`deps-cli` and `deps-lsp` then ask the mirror for every dependency of a default repository, Google
and Plugin Portal artifacts included, whatever your init scripts and JVM options say. For these
dependencies they ask no public repository and send nothing to OSV or deps.dev, and they show no
license. Repositories that the build declares itself are handled as before.

- The URL follows the [common rules](../cli.md#operator-index). The
  [login](../cli.md#operator-index-logins) comes from the URL or netrc.
- A value that breaks the rules leaves these dependencies unchecked, with a notice that names the
  variable.
- There is no `deps.toml` key or editor option for it. The editor integration reads the environment
  of the `deps-lsp` process.
- `deps-mcp` does not use the mirror. With the variable set, it asks neither the mirror nor a public
  repository: `resolve_latest` fails with `private_source`, and `check_manifest` reports the packages
  as unchecked.

## Version Completion (Maven)

Version completion is offered for a self-closing `<version/>` tag, not just `<version>X</version>`
or an empty `<version></version>`: accepting a completion item there replaces the whole
`<version/>` span with `<version>X</version>` via an explicit text edit, rather than inserting text
at the cursor (which would otherwise land just after `/>` and corrupt the surrounding XML).

## Version Comparison

Versions are now ranked with correct Maven semantics:
- **Numeric segments outrank non-numeric qualifiers**: `33` > `r09` (previously the reverse)
- **Prerelease qualifiers sort below their base release**: `1.0-RC1` < `1.0` (previously the reverse)
- **Qualifier precedence**: `alpha` < `beta` < `milestone` < `rc`/`cr` < `snapshot` < `release` < `sp` (case-insensitive)
- **Numeric suffixes within qualifiers are compared numerically**: `M10` > `M2` (previously `M2` > `M10`)

These fixes ensure hover's "Recent versions" list and completion sort order match Maven's actual version ordering.

## `-jre` and `-android` Builds

Libraries such as Guava publish each release as two builds, `-jre` and `-android`. The build you
already use is kept: with `31.1-android` declared, the latest version is `33.8.0-android`, not
`33.8.0-jre`. This applies to diagnostics, inlay hints, code lenses, hover, update actions and
`deps-cli update`. Version completion also marks the declared build as `(latest)`.

- Each declaration keeps the build its own version names, even when the Gradle lock file holds the
  other one. The lock file decides only when the declared version names no build.
- A newer release published only for the other build is not reported. Releases without either
  suffix are still considered.
- A package declared with both builds gets the newest release of each declaration's own build.
- Without a lock file, a declaration without a suffix next to an `-android` one follows the
  registry's own latest release.
- A range names the build of its upper bound when that bound is closed:
  `[31.1-android,33.7.2-android]` keeps `-android`. A range with an open upper bound, such as
  `[31.1-android,33.7.2-android)`, names no build, so its "newer version" message can name the
  latest of the other build.

Security fixes keep a build too, but choose it differently: it comes from the declared version, or
from the registry's latest release if that names none, never from the lock file. See
[`--security-only`](../cli.md#default-mode-vs---security-only).

## Version Range Matching

`version_satisfies_requirement` recognizes bracket-interval range syntax instead of only exact string equality, so a dependency pinned to a range no longer always renders as "outdated":

- **Maven** (`pom.xml`): interval notation — `[1.0,2.0)`, `[1.0]` (exact pin), `[1.5,)`, `(,2.0]` — and top-level comma unions, e.g. `(,1.0),(1.2,)`. Bounds are compared with Maven's qualifier-aware ordering, so `[1.0-beta,2.0-rc)` orders correctly. A bare, non-bracketed requirement (`1.0`) is still Maven's "soft" recommended version and compared for plain equality, not as a range.
- **Gradle** (`build.gradle`, `build.gradle.kts`, `*.versions.toml`): the same bracket-interval syntax as Maven (no comma unions — Gradle's grammar doesn't have them), plus Gradle-specific forms: dynamic versions (`1.0+`, `2.10.+`), `latest.release`/`latest.integration` selectors, and Gradle's reversed-bracket exclusive notation (`]1.2,1.5]` for an exclusive lower bound, `[1.1,2.0[` for an exclusive upper bound).
- **Malformed input fails closed**: an unparseable range (unbalanced/stray brackets, an extra comma-separated component, a mismatched no-comma pin like `[1.0)`, or any unparseable member of a Maven union) is rejected as a whole — `version_satisfies_requirement` returns `false` rather than matching on a corrupted or partial parse.

## Unresolved Requirements

A requirement that couldn't be resolved to a concrete version (Maven's `${property}` missing from `<properties>`, Gradle's `$var`/`${var}` variable reference, or a Gradle version-catalog `version.ref` alias missing from `[versions]`) is treated as `RequirementStatus::Unresolved`, distinct from `UpToDate`/`Outdated`:

- **Diagnostics**: no "Newer version available" hint is shown — same as before, since the server can't verify either way.
- **Inlay hints**: no badge is shown at all, neither "up to date" nor "needs update" — showing "up to date" for a requirement that was never actually checked against the latest version would be misleading.
- **CodeLens "Update N outdated dependencies"** (see [Version
  Diagnostics](../cross-ecosystem/version-diagnostics.md#codelens-update-n-outdated-dependencies)):
  an unresolved requirement is also never counted or edited — it already fails the literal-span
  guard (the tracked span covers a placeholder/variable, not a version literal), so the two
  mechanisms agree independently rather than one depending on the other.

A dependency whose *name* still holds a placeholder after variables are resolved (Maven `${grp}`, Gradle `$grp:x`) is never looked up. It is reported as an invalid declaration, with no hover, registry request or OSV claim.

## Release-Freshness Coverage

Hover's "Recent versions" age suffix and completion's age `label_details` (gated by
`freshness.enabled`, default `true`) depend on Maven Central's `repo1.maven.org` HTML
directory listing, which is not available for every artifact source Maven/Gradle resolve
through:

- **Maven Central** (`repo1.maven.org`) — the directory listing is fetched and parsed;
  ages render normally.
- **Google Maven** (`dl.google.com`, `androidx.*`/`com.google.firebase.*`/
  `com.google.android.*`/`com.google.gms.*`/`com.android.*` group IDs) — the listing 404s
  for every artifact, so no extra request is even attempted; `published_at()` is always
  `None` and the version list itself is unaffected.
- **Gradle Plugin Portal** (`plugins.gradle.org`, queried alongside Maven Central for Gradle
  plugin markers) — the listing has no date column; same result as above.

This is intentional graceful degradation (US-003), not a bug. Go's coverage is partial too (see
[Release Dates and the Freshness Cooldown](go.md#release-dates-and-the-freshness-cooldown)).

## Supply-Chain Signals (Gradle)

Gradle dependencies get the same deps.dev signals as Maven, through deps.dev's `maven` system:
OpenSSF Scorecard and build provenance on hover, plus deprecation, the opt-in typosquat
similarity check, and the opt-in GOSSIP cooldown/low-usage signals. Library coordinates,
version-catalog `libraries`, and plugin markers
(`<id>:<id>.gradle.plugin`) are looked up; dependencies whose name contains an unresolved
`$variable` placeholder are skipped, and a plugin deps.dev does not index shows nothing (no
warning).

**Gradle coordinates, including those of internal repositories, are sent to deps.dev on hover
by default.** A dependency served by an internal repository declared with a plain
`repositories { maven { url = ... } }` block (no content filter) cannot be told apart from a
public one, so its `group:artifact` and version are included. Three independent settings gate
the deps.dev request classes: `supply_chain.enabled` (default on) covers the hover Scorecard,
provenance and deps.dev license lookup; `typosquat.enabled` and `gossip.enabled` (both
default off) cover the typosquat and GOSSIP lookups. Turn off whichever of them you have on to
send no Gradle coordinate to deps.dev. See [Supply-Chain Trust
Signal](../cross-ecosystem/yanked-and-vulnerabilities.md#supply-chain-trust-signal-issue-543).

## License Hover (Gradle)

Gradle's license hover shows the deps.dev SPDX license first and falls back to the Maven
Central POM when deps.dev has no record. The POM fetch follows the POM's `<parent>` coordinate
chain when a dependency's own POM declares no `<licenses>` block — see [License
Hover](../cross-ecosystem/licensing.md#license-hover) for the full cross-ecosystem picture and
the license policy diagnostic that consumes the same normalized data.
